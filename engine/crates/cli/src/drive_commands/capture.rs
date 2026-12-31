//! Standard capture is vendor-neutral. Opt-in direct fingerprinting cannot map or write.

use super::{
    check_cancel, failure, io_failure, open_error, open_native_scsi_device, AccessMode,
    CancelToken, DataTransfer, EngineError, ScsiRequest, ScsiResponse, ScsiTransport,
    DISCOVERY_INQUIRY,
};
use serde::Serialize;
use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::Path,
    time::Duration,
};
use uvrip_drive_init::scsi::has_benign_driver_status;

const FIRMWARE_DATE: &[u8] = &[0x46, 2, 1, 0x0c, 0, 0, 0, 0, 28, 0];

#[derive(Serialize)]
pub(super) struct Report {
    schema: &'static str,
    engine_version: &'static str,
    vendor: String,
    product: String,
    revision: String,
    firmware_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pioneer: Option<DirectEvidence>,
}

#[derive(Serialize)]
struct DirectEvidence {
    prefix_sha256: String,
    selector_sha256: String,
}

fn field(bytes: &[u8]) -> String {
    bytes
        .iter()
        .copied()
        .take_while(|b| *b != 0)
        .map(|b| {
            if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

fn valid(response: &ScsiResponse, requested: usize) -> bool {
    response.scsi_status == 0
        && response.host_status == 0
        && has_benign_driver_status(response)
        && response.transferred == response.data.len()
        && response.transferred.checked_add(response.residual) == Some(requested)
}

fn date(response: &ScsiResponse) -> Option<String> {
    let data = &response.data;
    if !valid(response, 28) || data.get(8..10)? != [1, 12] {
        return None;
    }
    let len = usize::from(*data.get(11)?);
    let declared = u32::from_be_bytes(*data.first_chunk()?);
    if !(8..=16).contains(&len) || (declared as usize) < 8 + len {
        return None;
    }
    let value = field(data.get(12..12 + len)?);
    ((8..=16).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())).then_some(value)
}

pub(super) fn collect<T: ScsiTransport<Error = io::Error>>(
    device: &str,
    fingerprint: bool,
    cancel: &CancelToken,
    open: impl FnOnce(&str, AccessMode) -> io::Result<T>,
) -> Result<Report, EngineError> {
    check_cancel(cancel)?;
    let mut transport = open(
        device,
        if fingerprint {
            AccessMode::Fingerprint
        } else {
            AccessMode::ReadOnly
        },
    )
    .map_err(|e| open_error(&e))?;
    let mut read = |cdb, size| {
        transport.execute(ScsiRequest {
            cdb,
            transfer: DataTransfer::Read(size),
            timeout: Duration::from_secs(10),
        })
    };
    let inquiry = read(DISCOVERY_INQUIRY, 96)
        .map_err(|e| io_failure("drive_capture_failed", "cannot read drive identity", &e))?;
    check_cancel(cancel)?;
    let data = &inquiry.data;
    if !valid(&inquiry, 96) || data.len() < 36 || data[0] != 5 || data[4] < 31 {
        return Err(failure(
            "drive_capture_failed",
            "Expected a complete optical drive identity.",
        ));
    }
    let firmware_date = read(FIRMWARE_DATE, 28).ok().as_ref().and_then(date);
    check_cancel(cancel)?;
    let pioneer = if fingerprint {
        let label = data[8..36].try_into().expect("validated inquiry length");
        let result = super::catalog::capture_fingerprint(&mut transport, cancel.as_atomic(), label);
        check_cancel(cancel)?;
        let evidence = result.map_err(|_| {
            failure(
                "drive_capture_failed",
                "Direct Pioneer fingerprint unavailable. No mapping or initialization attempted.",
            )
        })?;
        Some(DirectEvidence {
            prefix_sha256: evidence.prefix_sha256,
            selector_sha256: evidence.selector_sha256,
        })
    } else {
        None
    };
    check_cancel(cancel)?;
    Ok(Report {
        schema: if fingerprint {
            "uvrip.drive-report.v2"
        } else {
            "uvrip.drive-report.v1"
        },
        pioneer,
        engine_version: env!("CARGO_PKG_VERSION"),
        vendor: field(&data[8..16]),
        product: field(&data[16..32]),
        revision: field(&data[32..36]),
        firmware_date,
    })
}

fn save(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

pub(crate) fn run(
    device: &str,
    output: Option<&Path>,
    fingerprint: bool,
    stdout: &mut impl Write,
    cancel: &CancelToken,
) -> Result<(), EngineError> {
    let report = collect(device, fingerprint, cancel, open_native_scsi_device)?;
    let mut bytes = serde_json::to_vec_pretty(&report)
        .map_err(|_| failure("drive_capture_failed", "Could not encode the report."))?;
    bytes.push(b'\n');
    if let Some(path) = output {
        save(path, &bytes).map_err(|e| {
            io_failure(
                "drive_capture_failed",
                "cannot create a new report file",
                &e,
            )
        })?;
    } else {
        stdout
            .write_all(&bytes)
            .map_err(|e| io_failure("drive_output_failed", "cannot print the report", &e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drive_commands::tests::{bp60_identity, good_response, Replay, TestRecord};
    use serde_json::json;

    #[test]
    fn unknown_optical_drive_exports_only_standard_identity_fields() {
        let [mut inquiry, date] = bp60_identity();
        inquiry.data[8..16].copy_from_slice(b"EXAMPLE ");
        inquiry.data[36..52].copy_from_slice(b"hidden serial!!!");
        let mut commands = Vec::new();
        let report = collect("/dev/private", false, &CancelToken::new(), |_, access| {
            assert_eq!(access, AccessMode::ReadOnly);
            Ok(Replay {
                commands: &mut commands,
                responses: [Ok(inquiry), Ok(date)].into(),
            })
        })
        .unwrap();
        assert_eq!(commands, [0x12, 0x46]);
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            json!({
                "schema":"uvrip.drive-report.v1","engine_version":env!("CARGO_PKG_VERSION"),
                "vendor":"EXAMPLE","product":"BD-RE BP60NB10","revision":"1.02","firmware_date":"212005070935"
            })
        );
    }

    #[test]
    fn optional_date_failure_preserves_identity_and_rejected_inquiry_stops_early() {
        let [mut inquiry, _] = bp60_identity();
        inquiry.data.truncate(36);
        inquiry.data[4] = 31;
        inquiry.transferred = 36;
        inquiry.residual = 60;
        let mut commands = Vec::new();
        let report = collect("F:", false, &CancelToken::new(), |_, _| {
            Ok(Replay {
                commands: &mut commands,
                responses: [Ok(inquiry), Err(io::Error::other("unavailable"))].into(),
            })
        })
        .unwrap();
        assert_eq!(report.vendor, "HL-DT-ST");
        assert!(report.firmware_date.is_none());
        let [mut inquiry, _] = bp60_identity();
        inquiry.data[0] = 0;
        commands.clear();
        assert!(collect("F:", false, &CancelToken::new(), |_, _| Ok(Replay {
            commands: &mut commands,
            responses: [Ok(inquiry)].into(),
        }))
        .is_err());
        assert_eq!(commands, [0x12]);
    }

    #[test]
    fn pioneer_fingerprint_adds_only_two_hashes_from_direct_reads() {
        let label = b"ACME    BD-RE TEST      3.17";
        let [mut inquiry, date] = bp60_identity();
        let [mut again, _] = bp60_identity();
        inquiry.data[8..36].copy_from_slice(label);
        again.data[8..36].copy_from_slice(label);
        let mut commands = Vec::new();
        let report = collect("F:", true, &CancelToken::new(), |_, access| {
            assert_eq!(access, AccessMode::Fingerprint);
            Ok(Replay {
                commands: &mut commands,
                responses: [
                    Ok(inquiry),
                    Ok(date),
                    Ok(again),
                    Ok(good_response(vec![0; 48])),
                    Ok(good_response(vec![0; 164])),
                ]
                .into(),
            })
        })
        .unwrap();
        assert_eq!(commands, [0x12, 0x46, 0x12, 0x3c, 0x3c]);
        let report = serde_json::to_value(report).unwrap();
        assert_eq!(report["schema"], "uvrip.drive-report.v2");
        let pioneer = report["pioneer"].as_object().unwrap();
        assert_eq!(pioneer.len(), 2);
        for key in ["prefix_sha256", "selector_sha256"] {
            let digest = pioneer[key].as_str().unwrap();
            assert!(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn capture_never_overwrites_a_previous_report() {
        let record = TestRecord::new(42);
        assert_eq!(
            save(&record.0, b"overwrite").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&record.0).unwrap(), vec![0; 42]);
    }
}
