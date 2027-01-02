use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

use super::*;

const BP60: LgProfile = LgProfile::Bp60Nb10V102Nm00800;

fn parse_options(args: &[&str], initialize: bool) -> Result<Options, EngineError> {
    let args: Vec<_> = args.iter().map(|value| (*value).to_owned()).collect();
    parse(&args, initialize)
}

fn check_options() -> Options {
    parse_options(&["--device", "F:", "--json"], false).unwrap()
}

pub(super) fn good_response(data: Vec<u8>) -> ScsiResponse {
    ScsiResponse {
        transferred: data.len(),
        data,
        sense: Vec::new(),
        scsi_status: 0,
        host_status: 0,
        driver_status: 0,
        residual: 0,
    }
}

pub(super) fn bp60_identity() -> [ScsiResponse; 2] {
    lg_identity(
        b"HL-DT-STBD-RE BP60NB10  1.02NM00800",
        b"212005070935  \0\0",
    )
}

fn stock_lg_identity() -> [ScsiResponse; 2] {
    lg_identity(
        b"HL-DT-STBD-RE  BH16NS55 1.01N000500",
        b"211511051004  \0\0",
    )
}

fn lg_identity(model: &[u8; 35], date: &[u8; 16]) -> [ScsiResponse; 2] {
    let mut inquiry = vec![0; 96];
    inquiry[0] = 5;
    inquiry[4] = 0x5b;
    inquiry[8..43].copy_from_slice(model);
    let mut configuration = vec![0; 28];
    configuration[3] = 24;
    configuration[8..12].copy_from_slice(&[0x01, 0x0c, 0, 16]);
    configuration[12..].copy_from_slice(date);
    [good_response(inquiry), good_response(configuration)]
}

pub(super) struct Replay<'a> {
    pub(super) commands: &'a mut Vec<u8>,
    pub(super) responses: VecDeque<io::Result<ScsiResponse>>,
}

impl<'a> Replay<'a> {
    fn lg_discovery(
        commands: &'a mut Vec<u8>,
        [inquiry, configuration]: [ScsiResponse; 2],
    ) -> Self {
        Self {
            commands,
            responses: [good_response(inquiry.data.clone()), inquiry, configuration]
                .into_iter()
                .map(Ok)
                .collect(),
        }
    }

    fn inactive_stock_lg(commands: &'a mut Vec<u8>) -> Self {
        let mut drive = Self::lg_discovery(commands, stock_lg_identity());
        drive.responses.extend(stock_lg_identity().map(Ok));
        drive.responses.push_back(Ok(ScsiResponse {
            scsi_status: 2,
            residual: 64,
            ..good_response(Vec::new())
        }));
        drive
    }
}

impl ScsiTransport for Replay<'_> {
    type Error = io::Error;

    fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
        self.commands.push(request.cdb[0]);
        let response = self.responses.pop_front().expect("unexpected command");
        if let Ok(response) = &response {
            assert!(matches!(
                request.transfer,
                DataTransfer::Read(length) if length >= response.data.len()
            ));
        }
        response
    }
}

/// A uniquely named temporary file, removed on drop.
pub(super) struct TestRecord(pub(super) PathBuf);

impl TestRecord {
    pub(super) fn new(size: u64) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "drive-command-{}-{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .unwrap();
        let record = Self(path);
        file.set_len(size).unwrap();
        record
    }
}

impl Drop for TestRecord {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn frames(output: &[u8]) -> Vec<Value> {
    std::str::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn parses_both_commands_and_rejects_ambiguous_options() {
    assert_eq!(
        parse_options(&["--device=F:", "--json", "--cancel-on-stdin-eof"], true,).unwrap(),
        Options {
            device: "F:".to_owned(),
            initialize: true,
            prepare_read: false,
            json: true,
            cancel_on_stdin_eof: true,
        }
    );
    let invalid: &[&[&str]] = &[
        &[],
        &["--device"],
        &["--device", ""],
        &["--device", "  "],
        &["--device", "--json"],
        &["--device=-h"],
        &["--device", "F:", "--device=G:"],
        &["--device", "F:", "--decoded-record", "r.bin"],
        &["--device", "F:", "--json", "--json"],
        &["--device", "F:", "--json=true"],
        &[
            "--device",
            "F:",
            "--cancel-on-stdin-eof",
            "--cancel-on-stdin-eof",
        ],
        &["--device", "F:", "--initialize"],
    ];
    for args in invalid {
        assert!(
            matches!(
                parse_options(args, false),
                Err(EngineError::InvalidArguments(_))
            ),
            "{args:?}"
        );
    }
    assert!(parse_options(&["--device", "F:"], true).is_ok());
}

#[test]
fn busy_device_uses_the_established_drive_busy_error() {
    let error = run_with(
        &check_options(),
        &mut Vec::new(),
        &CancelToken::new(),
        |_, _| -> io::Result<Replay<'_>> { Err(io::ErrorKind::WouldBlock.into()) },
    )
    .unwrap_err();
    assert_eq!(error.error_code(), "drive_busy");
    assert_eq!(error.exit_code(), 10);
}

#[test]
fn lg_compatibility_opens_discovery_once_and_only_reads_standard_identity() {
    let (mut commands, mut output) = (Vec::new(), Vec::new());
    run_with(
        &check_options(),
        &mut output,
        &CancelToken::new(),
        |device, access| {
            assert_eq!(device, "F:");
            assert!(matches!(access, AccessMode::Discovery));
            Ok(Replay::lg_discovery(&mut commands, bp60_identity()))
        },
    )
    .unwrap();
    assert_eq!(commands, [0x12, 0x12, 0x46]);
    let frames = frames(&output);
    assert_eq!(frames.len(), 7);
    assert_eq!(frames[0]["type"], "scsi_intent");
    assert_eq!(frames[0]["opcode"], 0x12);
    assert!(frames[0].get("completion").is_none());
    assert_eq!(frames[1]["type"], "scsi_command");
    assert_eq!(frames[1]["cdb_hex"], "120000006000");
    assert_eq!(frames[1]["direction"], "read");
    assert_eq!(frames[1]["transport"], uvrip_scsi::TRANSPORT_NAME);
    assert_eq!(frames[1]["requested_bytes"], 96);
    assert_eq!(frames[1]["completion"]["transferred_bytes"], 96);
    for field in ["data", "host_status", "driver_status"] {
        assert!(frames[1]["completion"].get(field).is_none());
    }
    assert_eq!(frames[5]["opcode"], 0x46);
    assert_eq!(frames[6], expected_report("compatible", false, false));
}

#[test]
fn optical_rip_initializes_wh16ns60_103_with_patched_firmware_and_prepares_media_on_one_session() {
    fn identity() -> [ScsiResponse; 2] {
        lg_identity(
            b"HL-DT-STBD-RE  WH16NS60 1.03NM00600",
            b"212005081010  \0\0",
        )
    }
    fn status() -> ScsiResponse {
        let mut data = vec![0; 64];
        data[..4].copy_from_slice(&[0x66, 0xe1, 0x15, 0x9d]);
        data[12..20].copy_from_slice(&[0x4d, 0x4d, 0x6b, 0x76, 0x4c, 0x62, 0x44, 0x72]);
        good_response(data)
    }
    fn inactive(residual: usize) -> ScsiResponse {
        let mut response = good_response(vec![]);
        response.scsi_status = 2;
        response.residual = residual;
        response.sense = vec![0x70, 0, 5, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0x24, 0, 0, 0, 0, 0];
        response
    }
    struct RipReplay<'a> {
        replies: VecDeque<ScsiResponse>,
        commands: &'a mut Vec<Vec<u8>>,
    }
    impl ScsiTransport for RipReplay<'_> {
        type Error = io::Error;
        fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
            self.commands.push(request.cdb.to_vec());
            if request.cdb[0] == 0x3b {
                let profile = LgProfile::ALL
                    .into_iter()
                    .find(|p| p.id() == "wh16ns60-1.03-nm00600")
                    .unwrap();
                let expected = profile.bundled().unwrap();
                assert!(
                    matches!(request.transfer, DataTransfer::Write(bytes) if bytes == expected.payload())
                );
            }
            Ok(self.replies.pop_front().expect("unexpected command"))
        }
    }
    let [inquiry, _] = identity();
    let mut replies = VecDeque::from([inquiry]);
    replies.extend(identity());
    replies.extend(identity());
    let mut upload = good_response(vec![]);
    upload.transferred = 1888;
    replies.extend([inactive(64), upload, inactive(4), status(), status()]);
    replies.extend(identity());
    let mut media = vec![0; 32];
    media[1] = 30;
    media[4..7].copy_from_slice(b"DI\x01");
    media[12..15].copy_from_slice(b"BDU");
    media[16] = 9;
    replies.extend([status(), good_response(media), good_response(vec![0; 4])]);
    replies.extend((0..4).map(|_| good_response(vec![0; 2048])));
    let mut commands = Vec::new();
    assert_eq!(
        prepare_optical_drive_for_rip_with("/dev/sr0", &CancelToken::new(), |device, access| {
            assert_eq!(device, "/dev/sr0");
            assert!(matches!(access, AccessMode::ReadWrite));
            Ok(RipReplay {
                replies,
                commands: &mut commands,
            })
        })
        .unwrap(),
        DrivePreparation::Prepared
    );
    assert_eq!(
        commands.iter().map(|cdb| cdb[0]).collect::<Vec<_>>(),
        [
            0x12, 0x12, 0x46, 0x12, 0x46, 0x3c, 0x3b, 0x3c, 0x3c, 0x3c, 0x12, 0x46, 0x3c, 0xad,
            0x3c, 0x28, 0x28, 0x28, 0x28
        ]
    );
    assert_eq!(commands[14], [0x3c, 1, 0x44, 0x12, 2, 0, 0, 0, 4, 0]);
    for (index, lba) in [0u32, 512, 0, 0].iter().enumerate() {
        assert_eq!(&commands[15 + index][2..6], &lba.to_be_bytes());
    }
}

#[test]
fn lg_stock_firmware_is_identified_but_reported_unsupported() {
    let mut commands = Vec::new();
    let error = run_with(
        &check_options(),
        &mut Vec::new(),
        &CancelToken::new(),
        |_, access| {
            assert_eq!(access, AccessMode::Discovery);
            Ok(Replay::lg_discovery(&mut commands, stock_lg_identity()))
        },
    )
    .unwrap_err();
    assert_eq!(error.error_code(), "unsupported_drive_firmware");
    assert!(error.to_string().contains("stock firmware"), "{error}");
    assert!(
        error.to_string().contains("bh16ns55-1.01-n000500"),
        "{error}"
    );
    assert_eq!(commands, [0x12, 0x12, 0x46]);
}

#[test]
fn inactive_stock_lg_rejects_explicit_init_but_allows_rip_without_upload() {
    let init = parse_options(&["--device", "F:", "--json"], true).unwrap();
    let cancel = CancelToken::new();
    let mut commands = Vec::new();
    let expected_reads = [0x12, 0x12, 0x46, 0x12, 0x46, 0x3c];
    let error = run_with(&init, &mut Vec::new(), &cancel, |_, _| {
        Ok(Replay::inactive_stock_lg(&mut commands))
    })
    .unwrap_err();
    assert_eq!(error.error_code(), "unsupported_drive_firmware");
    assert_eq!(commands, expected_reads);

    commands.clear();
    let prepared = prepare_optical_drive_for_rip_with(&init.device, &cancel, |_, _| {
        Ok(Replay::inactive_stock_lg(&mut commands))
    })
    .unwrap();
    assert!(!prepared.is_prepared());
    assert_eq!(commands, expected_reads);
}

fn pioneer_inquiry() -> Vec<u8> {
    let mut inquiry = vec![0; 96];
    inquiry[0] = 5;
    inquiry[8..36].copy_from_slice(b"PIONEER BD-RW  BDR-XS08U1.03");
    inquiry
}

#[test]
fn pioneer_routing_uses_discovery_and_rejects_an_unpinned_firmware_prefix() {
    let (mut commands, mut output) = (Vec::new(), Vec::new());
    let error = run_with(
        &check_options(),
        &mut output,
        &CancelToken::new(),
        |_, access| {
            assert_eq!(access, AccessMode::Discovery);
            Ok(Replay {
                commands: &mut commands,
                responses: [
                    Ok(good_response(pioneer_inquiry())),
                    Ok(good_response(pioneer_inquiry())),
                    Ok(good_response(vec![0; 48])),
                ]
                .into(),
            })
        },
    )
    .unwrap_err();
    assert_eq!(error.error_code(), "drive_identity_rejected");
    assert_eq!(commands, [0x12, 0x12, 0x3c]);
    let frames = frames(&output);
    assert_eq!(frames.len(), 6);
    assert_eq!(frames[5]["cdb_hex"], "3c02f100000000003000");
}

#[test]
fn vendor_text_on_a_non_optical_device_does_not_trigger_pioneer_discovery() {
    let mut inquiry = pioneer_inquiry();
    inquiry[0] = 0;
    let (mut commands, mut output) = (Vec::new(), Vec::new());
    let error = run_with(
        &check_options(),
        &mut output,
        &CancelToken::new(),
        |_, _| {
            Ok(Replay {
                commands: &mut commands,
                responses: [Ok(good_response(inquiry))].into(),
            })
        },
    )
    .unwrap_err();
    assert_eq!(error.error_code(), "unsupported_drive_firmware");
    assert_eq!(commands, [0x12]);
}

#[test]
fn unexpected_completion_is_traced_without_a_success_frame() {
    let (mut commands, mut output) = (Vec::new(), Vec::new());
    let error = run_with(
        &check_options(),
        &mut output,
        &CancelToken::new(),
        |_, _| {
            Ok(Replay {
                commands: &mut commands,
                responses: [Ok(ScsiResponse {
                    scsi_status: 2,
                    residual: 96,
                    sense: vec![0x72, 5, 0x24, 0, 0, 0, 0, 0],
                    ..good_response(Vec::new())
                })]
                .into(),
            })
        },
    )
    .unwrap_err();
    assert_eq!(error.error_code(), "drive_completion_rejected");
    assert_eq!(commands, [0x12]);
    let frames = frames(&output);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[1]["completion"]["scsi_status"], 2);
    assert_eq!(frames[1]["completion"]["sense_hex"], "7205240000000000");
}

struct FailingFlush {
    writes_left: usize,
}

impl Write for FailingFlush {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writes_left = self
            .writes_left
            .checked_sub(1)
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(())
    }
}

#[test]
fn failed_intent_log_prevents_dispatch() {
    let mut commands = Vec::new();
    let error = run_with(
        &check_options(),
        &mut FailingFlush { writes_left: 0 },
        &CancelToken::new(),
        |_, _| Ok(Replay::lg_discovery(&mut commands, bp60_identity())),
    )
    .unwrap_err();
    assert_eq!(error.error_code(), "drive_output_failed");
    assert!(error.to_string().contains("The command was not sent."));
    assert_eq!(commands, [] as [u8; 0]);
}

#[test]
fn failed_completion_log_stops_later_commands() {
    let mut commands = Vec::new();
    let error = run_with(
        &check_options(),
        &mut FailingFlush { writes_left: 1 },
        &CancelToken::new(),
        |_, _| Ok(Replay::lg_discovery(&mut commands, bp60_identity())),
    )
    .unwrap_err();
    assert_eq!(error.error_code(), "drive_output_failed");
    assert!(error
        .to_string()
        .contains("command may have reached the drive"));
    assert_eq!(commands, [0x12]);
}

#[test]
fn native_permission_error_remains_primary_when_completion_log_fails() {
    let mut commands = Vec::new();
    let error = run_with(
        &check_options(),
        &mut FailingFlush { writes_left: 1 },
        &CancelToken::new(),
        |_, _| {
            Ok(Replay {
                commands: &mut commands,
                responses: [Err(io::ErrorKind::PermissionDenied.into())].into(),
            })
        },
    )
    .unwrap_err();
    assert!(matches!(error, EngineError::DeviceAccessDenied(_)));
    assert_eq!(commands, [0x12]);
}

#[test]
fn native_error_attempt_metadata_survives_when_logging_works() {
    let mut commands = Vec::new();
    let mut output = Vec::new();
    let error = run_with(
        &check_options(),
        &mut output,
        &CancelToken::new(),
        |_, _| {
            Ok(Replay {
                commands: &mut commands,
                responses: [Err(io::ErrorKind::PermissionDenied.into())].into(),
            })
        },
    )
    .unwrap_err();
    assert!(matches!(error, EngineError::DeviceAccessDenied(_)));
    assert_eq!(commands, [0x12]);
    let frames = frames(&output);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[1]["io_error_kind"], "PermissionDenied");
    assert!(frames[1].get("completion").is_none());
}

#[test]
fn pre_cancelled_command_never_opens_the_drive() {
    let cancel = CancelToken::new();
    cancel.cancel();
    let error = run_with(
        &check_options(),
        &mut Vec::new(),
        &cancel,
        |_, _| -> io::Result<Replay<'_>> { panic!("cancelled command opened a drive") },
    )
    .unwrap_err();
    assert_eq!(error, EngineError::Cancelled);
}

#[test]
fn cancellation_while_flushing_intent_prevents_dispatch() {
    struct CancelOnFlush<'a>(&'a CancelToken);

    impl Write for CancelOnFlush<'_> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.cancel();
            Ok(())
        }
    }

    let cancel = CancelToken::new();
    let mut commands = Vec::new();
    let error = run_with(
        &check_options(),
        &mut CancelOnFlush(&cancel),
        &cancel,
        |_, _| Ok(Replay::lg_discovery(&mut commands, bp60_identity())),
    )
    .unwrap_err();
    assert_cancellation(
        &error,
        "during the INQUIRY. No runtime upload was attempted.",
    );
    assert_eq!(commands, [] as [u8; 0]);
}

#[test]
fn cancellation_retains_the_upload_stage_and_available_device_state() {
    let cases = [
        (
            LgInitError::Cancelled { step: LgInitStep::Upload },
            "during the runtime upload. The upload may have reached the drive.",
        ),
        (
            LgInitError::Transport {
                step: LgInitStep::Upload,
                source: TraceError::Cancelled,
            },
            "during the runtime upload. The upload was not sent.",
        ),
        (
            LgInitError::Cancelled { step: LgInitStep::VerifySecond },
            "during the second runtime status verification. The upload completed. The runtime state remains unverified.",
        ),
    ];
    for (error, message) in cases {
        assert_cancellation(&init_error(&error), message);
    }
}

#[test]
fn cancellation_after_observing_an_outcome_retains_it_without_a_success_frame() {
    let cancel = CancelToken::new();
    cancel.cancel();
    for (outcome, message) in [
        (Outcome::Compatible, "matched a supported firmware profile"),
        (
            Outcome::AlreadyActive,
            "already active and its status was verified",
        ),
        (Outcome::Activated, "activated and its status was verified"),
    ] {
        let mut output = Vec::new();
        let error = write_report(
            &mut output,
            true,
            DriveProfile::Lg(BP60),
            outcome,
            &cancel,
            false,
        )
        .unwrap_err();
        assert_cancellation(&error, message);
        assert_eq!(output, [] as [u8; 0]);
    }
}

fn assert_cancellation(error: &EngineError, message: &str) {
    use crate::protocol::ErrorFrame;

    assert_eq!(error.exit_code(), 130);
    let frame = ErrorFrame::from_engine_error(error);
    assert_eq!(frame.code, "cancelled");
    assert!(frame.message.contains(message), "{}", frame.message);
}

#[test]
fn initialization_outcomes_only_claim_what_they_verify() {
    for (outcome, name, uploaded) in [
        (Outcome::AlreadyActive, "already_active", false),
        (Outcome::Activated, "activated", true),
    ] {
        let mut output = Vec::new();
        write_report(
            &mut output,
            true,
            DriveProfile::Lg(BP60),
            outcome,
            &CancelToken::new(),
            false,
        )
        .unwrap();
        assert_eq!(frames(&output), [expected_report(name, uploaded, true)]);
    }
}

#[test]
fn failed_terminal_write_reports_the_observed_runtime_state() {
    for json in [false, true] {
        let error = write_report(
            &mut FailingFlush { writes_left: 0 },
            json,
            DriveProfile::Lg(BP60),
            Outcome::Activated,
            &CancelToken::new(),
            false,
        )
        .unwrap_err();
        assert_eq!(error.error_code(), "drive_output_failed");
        assert!(error.to_string().contains("runtime activated"));
    }
}

#[test]
fn pioneer_reports_omit_the_drive_type_and_keep_the_model_and_profile_id() {
    for (id, model, revision) in [
        ("bd-rw-bdr-xs08u-1.03-ed7b7f59", "BDR-XS08U", "1.03"),
        ("bd-rw-bdr-xd08u-1.02-f97aee7e", "BDR-XD08U", "1.02"),
        ("asus-bw-12d1s-u-e402-a96f3f31", "ASUS BW-12D1S-U", "E402"),
    ] {
        let profile = DriveProfile::Pioneer(catalog::by_id(id).unwrap());
        assert_eq!(profile.details(), (model, revision, id));
    }
}

#[test]
fn pioneer_warm_result_reports_only_verified_state_and_cold_reports_both() {
    let id = "bd-rw-bdr-xs08u-1.03-ed7b7f59";
    let profile = DriveProfile::Pioneer(catalog::by_id(id).unwrap());
    for (outcome, name, uploaded, status, state) in [
        (Outcome::Compatible, "compatible", false, false, false),
        (Outcome::AlreadyActive, "already_active", false, false, true),
        (Outcome::Activated, "activated", true, true, true),
    ] {
        let mut output = Vec::new();
        write_report(
            &mut output,
            true,
            profile,
            outcome,
            &CancelToken::new(),
            false,
        )
        .unwrap();
        let frames = frames(&output);
        assert_eq!(frames[0]["model"], "BDR-XS08U");
        assert_eq!(frames[0]["profile"], id);
        assert_eq!(frames[0]["outcome"], name);
        assert_eq!(frames[0]["payload_submitted"], uploaded);
        assert_eq!(frames[0]["runtime_status_verified"], status);
        assert_eq!(frames[0]["state_verified"], state);
        assert_eq!(frames[0]["content_read_verified"], false);
    }
}

#[test]
fn pioneer_cancel_distinguishes_mapping_upload_and_trigger() {
    for (step, before_dispatch, message) in [
        (
            PioneerInitStep::MapSample,
            false,
            "firmware sample mapping may have changed",
        ),
        (
            PioneerInitStep::MapSample,
            true,
            "mapping command for this identity check was not sent",
        ),
        (
            PioneerInitStep::Upload,
            false,
            "upload may have reached the drive. The trigger has not been attempted",
        ),
        (
            PioneerInitStep::Trigger,
            true,
            "upload command completed. The trigger was not sent",
        ),
        (
            PioneerInitStep::Trigger,
            false,
            "trigger may have reached the drive",
        ),
    ] {
        let error = if before_dispatch {
            PioneerInitError::Transport {
                step,
                source: TraceError::Cancelled,
            }
        } else {
            PioneerInitError::Cancelled { step }
        };
        assert_cancellation(&pioneer_error(&error), message);
    }
}

fn expected_report(outcome: &str, uploaded: bool, status_verified: bool) -> Value {
    json!({
        "v": 1,
        "type": "result",
        "model": "BP60NB10",
        "firmware": "1.02",
        "profile": "bp60nb10-1.02-nm00800",
        "outcome": outcome,
        "payload_submitted": uploaded,
        "runtime_status_verified": status_verified,
        "content_read_verified": false,
        "read_setup_completed": false,
    })
}

#[test]
fn read_preparation_requires_initialization_and_rejects_duplicates() {
    assert!(parse_options(&["--device", "H:", "--prepare-read"], false).is_err());
    assert!(
        parse_options(&["--device", "H:", "--prepare-read"], true)
            .unwrap()
            .prepare_read
    );
    assert!(parse_options(
        &["--device", "H:", "--prepare-read", "--prepare-read"],
        true
    )
    .is_err());
}

#[test]
fn prepare_optical_drive_propagates_drive_busy() {
    let busy = prepare_optical_drive_for_rip_with(
        "L:",
        &CancelToken::new(),
        |_dev, _mode| -> io::Result<Replay<'_>> {
            Err(io::Error::new(io::ErrorKind::WouldBlock, "busy"))
        },
    );
    assert!(matches!(busy, Err(EngineError::DriveBusy(_))));
}

#[test]
fn automatic_initialization_does_not_hide_invalid_device_paths() {
    let result = prepare_optical_drive_for_rip_with(
        "E:/invalid",
        &CancelToken::new(),
        |_, _| -> io::Result<Replay<'_>> {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid optical path",
            ))
        },
    );
    assert!(result.is_err());
}

#[test]
fn automatic_lg_rip_prepares_media_even_when_runtime_is_already_active() {
    let status = || {
        let mut bytes = vec![0; 64];
        bytes[..4].copy_from_slice(&[0xf1, 0x14, 0x70, 0x25]);
        bytes[12..20].copy_from_slice(&[0x4d, 0x4d, 0x6b, 0x76, 0x4c, 0x62, 0x44, 0x72]);
        good_response(bytes)
    };
    let [inquiry, date] = bp60_identity();
    let mut replies = vec![good_response(inquiry.data.clone()), inquiry, date];
    replies.extend(bp60_identity());
    replies.push(status());
    replies.extend(bp60_identity());
    replies.push(status());
    let mut di = vec![0; 32];
    di[1] = 30;
    di[4..7].copy_from_slice(b"DI\x01");
    di[12..15].copy_from_slice(b"BDU");
    di[16] = 0x39;
    replies.push(good_response(di));
    replies.push(good_response(vec![0, 0, 0, 2]));
    for _ in 0..4 {
        replies.push(good_response(vec![0; 2048]));
    }
    let mut commands = Vec::new();
    assert_eq!(
        prepare_optical_drive_for_rip_with("E:", &CancelToken::new(), |_, mode| {
            assert_eq!(mode, AccessMode::ReadWrite);
            Ok(Replay {
                commands: &mut commands,
                responses: replies.into_iter().map(Ok).collect(),
            })
        })
        .unwrap(),
        DrivePreparation::Prepared
    );
    assert_eq!(&commands[9..], &[0xad, 0x3c, 0x28, 0x28, 0x28, 0x28]);
    let mut out = Vec::new();
    write_report(
        &mut out,
        true,
        DriveProfile::Lg(BP60),
        Outcome::AlreadyActive,
        &CancelToken::new(),
        true,
    )
    .unwrap();
    let report: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["read_setup_completed"], true);
    assert_eq!(report["payload_submitted"], false);
    assert_eq!(report["content_read_verified"], false);
}

#[test]
fn linux_sr_device_path_parses_forwards_and_maps_explicit_vs_rip_errors() {
    let check = parse_options(&["--device", "/dev/sr0", "--json"], false).unwrap();
    assert_eq!(check.device, "/dev/sr0");
    let init = parse_options(&["--device", "/dev/sr0", "--prepare-read", "--json"], true).unwrap();
    assert_eq!(init.device, "/dev/sr0");
    assert!(init.prepare_read);

    // Explicit commands surface PermissionDenied as device_access_denied (exit 12)
    // and WouldBlock as drive_busy (exit 10), forwarding `/dev/sr0` verbatim.
    let denied = run_with(
        &check,
        &mut Vec::new(),
        &CancelToken::new(),
        |device, access| -> io::Result<Replay<'_>> {
            assert_eq!(device, "/dev/sr0");
            assert_eq!(access, AccessMode::Discovery);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "EACCES on /dev/sr0",
            ))
        },
    )
    .unwrap_err();
    assert_eq!(denied.error_code(), "device_access_denied");
    assert_eq!(denied.exit_code(), 12);

    let busy = run_with(
        &init,
        &mut Vec::new(),
        &CancelToken::new(),
        |device, access| -> io::Result<Replay<'_>> {
            assert_eq!(device, "/dev/sr0");
            assert_eq!(access, AccessMode::ReadWrite);
            Err(io::Error::new(io::ErrorKind::WouldBlock, "reserved"))
        },
    )
    .unwrap_err();
    assert_eq!(busy.error_code(), "drive_busy");
    assert_eq!(busy.exit_code(), 10);

    // Automatic rip preparation keeps skipping PermissionDenied so unprivileged
    // read-only optical mounts still work, while propagating WouldBlock.
    let skipped = prepare_optical_drive_for_rip_with(
        "/dev/sr0",
        &CancelToken::new(),
        |device, access| -> io::Result<Replay<'_>> {
            assert_eq!(device, "/dev/sr0");
            assert_eq!(access, AccessMode::ReadWrite);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "EACCES on /dev/sr0",
            ))
        },
    )
    .unwrap();
    assert!(!skipped.is_prepared());

    let rip_busy = prepare_optical_drive_for_rip_with(
        "/dev/sr0",
        &CancelToken::new(),
        |device, access| -> io::Result<Replay<'_>> {
            assert_eq!(device, "/dev/sr0");
            assert_eq!(access, AccessMode::ReadWrite);
            Err(io::Error::new(io::ErrorKind::WouldBlock, "reserved"))
        },
    )
    .unwrap_err();
    assert_eq!(rip_busy.error_code(), "drive_busy");
    assert_eq!(rip_busy.exit_code(), 10);
}

#[test]
fn lg_oem_asus_bw16d1ht_and_hp_bu40n_dispatch_to_lg_while_non_catalog_asus_rejected() {
    for (inquiry_slice, date_slice, expected_model, expected_rev, expected_profile) in [
        (
            b"ASUS    BW-16D1HT       3.10WM01601",
            b"211901041014  \0\0",
            "BW-16D1HT",
            "3.10",
            "bw-16d1ht-3.10-wm01601",
        ),
        (
            b"hp HLDS BDRE   BU40N    BW42PM00100",
            b"211711291655  \0\0",
            "BU40N",
            "BW42",
            "bu40n-bw42-pm00100",
        ),
    ] {
        let identity = lg_identity(inquiry_slice, date_slice);
        let (mut commands, mut output) = (Vec::new(), Vec::new());
        run_with(
            &check_options(),
            &mut output,
            &CancelToken::new(),
            |_, access| {
                assert_eq!(access, AccessMode::Discovery);
                Ok(Replay::lg_discovery(&mut commands, identity))
            },
        )
        .unwrap();
        assert_eq!(commands, [0x12, 0x12, 0x46]);
        let frames = frames(&output);
        let report = frames.last().unwrap();
        assert_eq!(report["type"], "result");
        assert_eq!(report["outcome"], "compatible");
        assert_eq!(report["model"], expected_model);
        assert_eq!(report["firmware"], expected_rev);
        assert_eq!(report["profile"], expected_profile);
    }

    let [mut non_catalog_asus, _] = bp60_identity();
    non_catalog_asus.data[8..43].copy_from_slice(b"ASUS    DRW-24B1ST      1.000000000");
    let non_catalog_bytes = non_catalog_asus.data;
    let (mut commands, mut output) = (Vec::new(), Vec::new());
    let error = run_with(
        &check_options(),
        &mut output,
        &CancelToken::new(),
        |_, _| {
            Ok(Replay {
                commands: &mut commands,
                responses: [Ok(good_response(non_catalog_bytes.clone()))].into(),
            })
        },
    )
    .unwrap_err();
    assert_eq!(error.error_code(), "unsupported_drive_firmware");
    assert_eq!(commands, [0x12]);
}

#[test]
fn parse_trims_device_whitespace_consistently_with_other_commands() {
    let parsed = parse_options(&["--device", "  /dev/sr0  ", "--json"], false).unwrap();
    assert_eq!(parsed.device, "/dev/sr0");
    let inline = parse_options(&["--device=  /dev/disk4  "], true).unwrap();
    assert_eq!(inline.device, "/dev/disk4");
}

#[test]
fn generic_36_byte_optical_inquiry_skips_auto_prepare_while_truncated_lg_still_rejects() {
    let mut generic_inquiry = vec![0u8; 36];
    generic_inquiry[0] = 5;
    generic_inquiry[4] = 31;
    generic_inquiry[8..16].copy_from_slice(b"MATSHITA");
    generic_inquiry[16..32].copy_from_slice(b"BD-MLT UJ260AF  ");
    generic_inquiry[32..36].copy_from_slice(b"1.00");
    let generic_resp = ScsiResponse {
        transferred: 36,
        residual: 60,
        data: generic_inquiry,
        ..good_response(Vec::new())
    };
    let mut commands = Vec::new();
    let prepared = prepare_connected_drive(
        &mut Replay {
            commands: &mut commands,
            responses: [Ok(generic_resp)].into(),
        },
        &CancelToken::new(),
    )
    .expect("generic 36-byte optical INQUIRY must return Ok(NotPrepared) instead of aborting rip");
    assert!(!prepared.is_prepared());
    assert_eq!(commands, [0x12]);

    // A truncated 36-byte INQUIRY from a known LG vendor prefix must still be rejected as an
    // incomplete completion rather than silently treated as unsupported.
    let [mut lg_short, _] = bp60_identity();
    lg_short.data.truncate(36);
    lg_short.transferred = 36;
    lg_short.residual = 60;
    commands.clear();
    let err = prepare_connected_drive(
        &mut Replay {
            commands: &mut commands,
            responses: [Ok(lg_short)].into(),
        },
        &CancelToken::new(),
    )
    .expect_err("truncated LG INQUIRY must still fail completion check");
    assert_eq!(err.error_code(), "drive_completion_rejected");
}

#[test]
fn discover_identity_and_capture_accept_benign_driver_sense_and_reject_error_sense() {
    let make_inquiry_with_sense = |sense_key: u8| {
        let [mut inquiry, _] = bp60_identity();
        inquiry.driver_status = 0x08;
        inquiry.sense = vec![
            0x70, 0, sense_key, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        inquiry
    };

    let mut commands = Vec::new();
    let mut output = Vec::new();
    let [plain_inquiry, date] = bp60_identity();
    run_with(
        &check_options(),
        &mut output,
        &CancelToken::new(),
        |_, _| {
            Ok(Replay {
                commands: &mut commands,
                responses: [
                    Ok(make_inquiry_with_sense(0x01)),
                    Ok(plain_inquiry),
                    Ok(date),
                ]
                .into(),
            })
        },
    )
    .expect("benign DRIVER_SENSE (0x08) with recovered sense must succeed");

    // Capture must also accept benign DRIVER_SENSE (0x08).
    commands.clear();
    let [_, date2] = bp60_identity();
    let report = capture::collect("/dev/sr0", false, &CancelToken::new(), |_, _| {
        Ok(Replay {
            commands: &mut commands,
            responses: [Ok(make_inquiry_with_sense(0x01)), Ok(date2)].into(),
        })
    })
    .expect("capture-drive must accept benign DRIVER_SENSE");
    assert_eq!(serde_json::to_value(report).unwrap()["vendor"], "HL-DT-ST");

    // DRIVER_SENSE (0x08) with an error sense key (0x05 Illegal Request) must be rejected.
    commands.clear();
    let err = run_with(
        &check_options(),
        &mut Vec::new(),
        &CancelToken::new(),
        |_, _| {
            Ok(Replay {
                commands: &mut commands,
                responses: [Ok(make_inquiry_with_sense(0x05))].into(),
            })
        },
    )
    .expect_err("DRIVER_SENSE with Illegal Request must fail");
    assert_eq!(err.error_code(), "drive_completion_rejected");
}

mod pioneer;
