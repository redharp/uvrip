//! Synchronous `IOKit` task buffers and completion accounting.
use std::io;

use uvrip_drive_init::scsi::{DataTransfer, ScsiRequest, ScsiResponse};

use crate::{
    request::{validate_request, TransferDirection, CDB_CAPACITY, SENSE_CAPACITY},
    AccessMode,
};

use uvrip_transport::{
    limits::{
        DA_RETURN_NOT_PERMITTED, DA_RETURN_NOT_PRIVILEGED, IO_RETURN_BUSY,
        IO_RETURN_EXCLUSIVE_ACCESS, MACOS_UNMOUNT_TIMEOUT_MS,
    },
    DaClaimOutcome, DaUnmountOutcome, ExclusiveAccessOutcome, MacOsAcquireError, MacOsAcquirePlan,
    MacOsAcquireStep,
};

const DA_RETURN_NOT_FOUND: u32 = 0xf8da_000a;
const IO_NO_DEVICE: u32 = 0xe000_02c0;
const IO_NOT_PRIVILEGED: u32 = 0xe000_02c1;
const IO_UNSUPPORTED: u32 = 0xe000_02c7;
const IO_NOT_OPEN: u32 = 0xe000_02cd;
const IO_TIMEOUT: u32 = 0xe000_02d6;
const IO_OFFLINE: u32 = 0xe000_02d7;
const IO_NOT_READY: u32 = 0xe000_02d8;
const IO_NOT_ATTACHED: u32 = 0xe000_02d9;
const IO_NOT_PERMITTED: u32 = 0xe000_02e2;
const IO_ABORTED: u32 = 0xe000_02eb;
const IO_NOT_RESPONDING: u32 = 0xe000_02ed;

// Darwin <sys/errno.h> constants, verified at macOS compile time by _Static_assert in macos.c.
const DARWIN_EPERM: i32 = 1;
const DARWIN_ENOENT: i32 = 2;
const DARWIN_EACCES: i32 = 13;
const DARWIN_EBUSY: i32 = 16;
const DARWIN_EINVAL: i32 = 22;
const DARWIN_EAGAIN: i32 = 35;
const DARWIN_ENOTSUP: i32 = 45;
const DARWIN_EOPNOTSUPP: i32 = 102;

pub(super) const fn open_error_kind(errno: i32) -> io::ErrorKind {
    match errno {
        DARWIN_EINVAL => io::ErrorKind::InvalidInput,
        DARWIN_ENOENT => io::ErrorKind::NotFound,
        DARWIN_ENOTSUP | DARWIN_EOPNOTSUPP => io::ErrorKind::Unsupported,
        DARWIN_EPERM | DARWIN_EACCES => io::ErrorKind::PermissionDenied,
        DARWIN_EBUSY | DARWIN_EAGAIN => io::ErrorKind::WouldBlock,
        _ => io::ErrorKind::Other,
    }
}

fn acquire_error(error: MacOsAcquireError) -> io::Error {
    use MacOsAcquireError::{
        ClaimBusy, ClaimFailed, ExclusiveAccessExhausted, ExclusiveAccessFailed, UnmountBusy,
        UnmountFailed,
    };
    let kind = match error {
        UnmountBusy
        | ClaimBusy
        | ExclusiveAccessExhausted { .. }
        | ExclusiveAccessFailed {
            status: IO_RETURN_BUSY | IO_RETURN_EXCLUSIVE_ACCESS,
        } => io::ErrorKind::WouldBlock,
        ExclusiveAccessFailed {
            status: IO_UNSUPPORTED,
        } => io::ErrorKind::Unsupported,
        ExclusiveAccessFailed {
            status: IO_NO_DEVICE,
        }
        | UnmountFailed {
            status: DA_RETURN_NOT_FOUND,
        }
        | ClaimFailed {
            status: DA_RETURN_NOT_FOUND,
        } => io::ErrorKind::NotFound,
        ExclusiveAccessFailed {
            status: IO_NOT_PRIVILEGED | IO_NOT_PERMITTED,
        }
        | UnmountFailed {
            status: DA_RETURN_NOT_PRIVILEGED | DA_RETURN_NOT_PERMITTED,
        }
        | ClaimFailed {
            status: DA_RETURN_NOT_PRIVILEGED | DA_RETURN_NOT_PERMITTED,
        } => io::ErrorKind::PermissionDenied,
        UnmountFailed { status: IO_TIMEOUT }
        | ClaimFailed { status: IO_TIMEOUT }
        | ExclusiveAccessFailed { status: IO_TIMEOUT } => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

pub(super) fn acquire(
    arbitrate: bool,
    mut disk: impl FnMut(bool, u64) -> u32,
    mut exclusive: impl FnMut() -> u32,
) -> io::Result<()> {
    let mut plan = MacOsAcquirePlan::new(arbitrate);
    loop {
        match plan.next_step() {
            MacOsAcquireStep::UnmountWhole { timeout_ms, .. } => {
                plan.on_unmount(DaUnmountOutcome::from_status(disk(false, timeout_ms)))
            }
            MacOsAcquireStep::ClaimBestEffort => plan.on_claim(DaClaimOutcome::from_status(disk(
                true,
                MACOS_UNMOUNT_TIMEOUT_MS,
            ))),
            MacOsAcquireStep::ObtainExclusiveAccess { backoff_ms, .. } => {
                if backoff_ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                }
                plan.on_exclusive_access(ExclusiveAccessOutcome::from_status(exclusive()))
            }
            MacOsAcquireStep::Acquired { .. } => return Ok(()),
            MacOsAcquireStep::Failed(err) => return Err(acquire_error(err)),
        }
        .map_err(acquire_error)?;
    }
}

impl Task {
    pub fn supports_mmc(&self) -> bool {
        matches!(self.cdb[0], 0 | 0x12) || (self.cdb[0] == 0x46 && self.len >= 8)
    }
}

// Mirrors Task in macos.c. The caller owns the buffer until the task is released.
#[repr(C)]
pub(super) struct Task {
    pub cdb: [u8; CDB_CAPACITY],
    pub cdb_len: u8,
    pub write: bool,
    pub timeout_ms: u32,
    pub len: u32,
    pub data: *mut u8,
}

#[repr(C)]
pub(super) struct Reply {
    pub transferred: u64,
    pub result: u32,
    pub status: u8,
    pub sense_len: u8,
    pub sense: [u8; SENSE_CAPACITY],
    pub mmc: bool,
}

impl Default for Reply {
    fn default() -> Self {
        Self {
            transferred: u64::MAX,
            result: 0,
            status: 0xff,
            sense_len: 0,
            sense: [0; SENSE_CAPACITY],
            mmc: false,
        }
    }
}

fn extract_sense(sense: &[u8; SENSE_CAPACITY], sense_len: u8) -> Vec<u8> {
    let avail = usize::from(sense_len).min(sense.len());
    if avail == 0 || sense[0] == 0 {
        return Vec::new();
    }
    let len = if avail >= 8 {
        (8 + usize::from(sense[7])).min(avail)
    } else {
        avail
    };
    sense[..len].to_vec()
}

pub(super) fn execute(
    mode: AccessMode,
    request: &ScsiRequest<'_>,
    submit: impl FnOnce(&mut Task, &mut Reply) -> io::Result<()>,
) -> io::Result<ScsiResponse> {
    execute_with(mode, request, |task, _data, reply| submit(task, reply))
}

fn execute_with(
    mode: AccessMode,
    request: &ScsiRequest<'_>,
    submit: impl FnOnce(&mut Task, &mut [u8], &mut Reply) -> io::Result<()>,
) -> io::Result<ScsiResponse> {
    let validated = validate_request(mode, request)?;
    let mut data = match request.transfer {
        DataTransfer::Read(len) => vec![0; len],
        DataTransfer::Write(bytes) => bytes.to_vec(),
    };
    let mut task = Task {
        cdb: [0; CDB_CAPACITY],
        cdb_len: validated.cdb_len as u8,
        write: validated.direction == TransferDirection::DataOut,
        // Zero means no timeout in IOKit. Validation caps this at 120 seconds.
        timeout_ms: request.timeout.as_nanos().div_ceil(1_000_000) as u32,
        len: validated.transfer_len as u32,
        data: data.as_mut_ptr(),
    };
    task.cdb[..validated.cdb_len].copy_from_slice(request.cdb);
    // ReadOnly sessions must never escalate to ObtainExclusiveAccess.
    if mode == AccessMode::ReadOnly && !task.supports_mmc() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "nonexclusive macOS MMC interface does not support this SCSI command",
        ));
    }
    let mut reply = Reply::default();
    submit(&mut task, &mut data, &mut reply)?;
    if matches!(
        reply.result,
        IO_NO_DEVICE
            | IO_NOT_OPEN
            | IO_OFFLINE
            | IO_NOT_READY
            | IO_NOT_ATTACHED
            | IO_ABORTED
            | IO_NOT_RESPONDING
    ) {
        // ENXIO is the Unix disconnect signal consumed by optical recovery.
        return Err(io::Error::from_raw_os_error(6));
    }
    if reply.result == IO_TIMEOUT {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "SCSI {:#04x} timed out (IOReturn {:#010x})",
                request.cdb[0], reply.result
            ),
        ));
    }
    if reply.result != 0 || reply.status == 0xff {
        return Err(io::Error::other(format!(
            "SCSI {:#04x} failed (IOReturn {:#010x}, SCSI status {:#04x})",
            request.cdb[0], reply.result, reply.status
        )));
    }
    if reply.mmc {
        // Only nonexclusive MMC lacks a transfer count. A task always
        // reports the actual count, including extended INQUIRY bytes.
        reply.transferred = match (reply.status, request.cdb[0]) {
            (0, 0x12) => data.len().min(36) as u64,
            (0, 0x46) => {
                let header = data
                    .first_chunk()
                    .ok_or_else(|| io::Error::other("missing MMC header"))?;
                let len = u32::from_be_bytes(*header);
                if len != 0 && len < 4 {
                    return Err(io::Error::other("short MMC configuration header"));
                }
                (u64::from(len) + 4).min(data.len() as u64)
            }
            _ => 0,
        };
    }
    if reply.transferred > validated.transfer_len as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SCSI transfer count",
        ));
    }
    let transferred = reply.transferred as usize;
    if validated.direction == TransferDirection::DataIn {
        data.truncate(transferred);
    } else {
        data.clear();
    }
    let sense = if reply.status == 2 {
        extract_sense(&reply.sense, reply.sense_len)
    } else {
        Vec::new()
    };
    Ok(ScsiResponse {
        data,
        sense,
        scsi_status: reply.status,
        host_status: 0,
        driver_status: 0,
        transferred,
        residual: validated.transfer_len - transferred,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        mem::{offset_of, size_of},
        time::Duration,
    };
    use uvrip_drive_init::scsi::{current_sense, truncated_current_sense};
    use uvrip_transport::limits::{DA_RETURN_BUSY, DA_RETURN_EXCLUSIVE_ACCESS};

    #[test]
    fn reply_abi_layout_matches_macos_c_static_assert() {
        assert_eq!(size_of::<Reply>(), 80);
        assert_eq!(offset_of!(Reply, transferred), 0);
        assert_eq!(offset_of!(Reply, result), 8);
        assert_eq!(offset_of!(Reply, status), 12);
        assert_eq!(offset_of!(Reply, sense_len), 13);
        assert_eq!(offset_of!(Reply, sense), 14);
        assert_eq!(offset_of!(Reply, mmc), 78);
    }

    #[test]
    fn busy_unmount_stops_before_claim_and_unprivileged_claim_allows_access() {
        for busy in [DA_RETURN_BUSY, DA_RETURN_EXCLUSIVE_ACCESS] {
            let error = acquire(
                true,
                |claim, _| {
                    assert!(!claim);
                    busy
                },
                || panic!("busy volume"),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        }

        for claim_denied in [DA_RETURN_NOT_PRIVILEGED, DA_RETURN_NOT_PERMITTED] {
            let mut operations = Vec::new();
            let mut exclusive_calls = 0u32;
            acquire(
                true,
                |claim, _| {
                    operations.push(claim);
                    if claim {
                        claim_denied
                    } else {
                        0
                    }
                },
                || {
                    exclusive_calls += 1;
                    if exclusive_calls == 1 {
                        IO_RETURN_BUSY
                    } else {
                        0
                    }
                },
            )
            .unwrap();
            assert_eq!(operations, [false, true]);
            assert_eq!(exclusive_calls, 2);
        }

        assert_eq!(
            acquire(
                true,
                |claim, _| {
                    assert!(!claim);
                    DA_RETURN_NOT_PERMITTED
                },
                || panic!("unmount failed"),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            acquire(
                true,
                |claim, _| {
                    if claim {
                        DA_RETURN_EXCLUSIVE_ACCESS
                    } else {
                        0
                    }
                },
                || panic!("claim busy"),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn inquiry_limits_only_the_nonexclusive_reply_to_the_standard_structure() {
        let request = ScsiRequest {
            cdb: &[0x12, 0, 0, 0, 96, 0],
            transfer: DataTransfer::Read(96),
            timeout: Duration::from_secs(10),
        };
        for (mode, expected) in [(AccessMode::ReadOnly, 36), (AccessMode::Discovery, 84)] {
            let result = execute(mode, &request, |task, reply| {
                assert!(task.supports_mmc());
                reply.status = 0;
                reply.mmc = mode == AccessMode::ReadOnly;
                if !reply.mmc {
                    reply.transferred = 84;
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(
                (result.data.len(), result.residual),
                (expected, 96 - expected)
            );
        }
    }

    #[test]
    fn full_size_read12_keeps_fua_and_reports_a_short_transfer() {
        let request = ScsiRequest {
            cdb: &[0xa8, 8, 0, 0, 1, 2, 0, 0, 1, 0, 0, 0],
            transfer: DataTransfer::Read(512 * 1024),
            timeout: Duration::from_nanos(1),
        };
        let result = execute(AccessMode::OpticalRead, &request, |task, reply| {
            assert_eq!(&task.cdb[..usize::from(task.cdb_len)], request.cdb);
            assert!(!task.supports_mmc());
            assert!(!task.write);
            assert_eq!(task.len, 512 * 1024);
            assert_eq!(task.timeout_ms, 1);
            reply.status = 0;
            reply.transferred = 510 * 1024;
            Ok(())
        })
        .unwrap();
        assert_eq!(result.data.len(), 510 * 1024);
        assert_eq!(result.residual, 2048);
    }

    #[test]
    fn writes_obey_session_policy_and_never_echo_outgoing_data() {
        let request = ScsiRequest {
            cdb: &[0x3b, 2, 0, 0, 0, 0, 0, 0, 3, 0],
            transfer: DataTransfer::Write(&[1, 2, 3]),
            timeout: Duration::from_secs(30),
        };
        for mode in [
            AccessMode::ReadOnly,
            AccessMode::OpticalRead,
            AccessMode::Discovery,
            AccessMode::Fingerprint,
        ] {
            assert!(
                matches!(execute(mode, &request, |_, _| panic!("submitted a forbidden write")), Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
            );
        }
        let response = execute(AccessMode::ReadWrite, &request, |task, reply| {
            assert!(task.write);
            assert_eq!(task.len, 3);
            reply.status = 2;
            reply.sense_len = 8;
            reply.sense[..4].copy_from_slice(&[0x72, 5, 0x20, 0]);
            reply.transferred = 1;
            Ok(())
        })
        .unwrap();
        assert_eq!((response.transferred, response.residual), (1, 2));
        assert_eq!(response.data, [] as [u8; 0]);
        assert_eq!(response.sense, [0x72, 5, 0x20, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn autosense_preserves_64_byte_fixed_sense_18_byte_mmc_sense_and_empty_sense() {
        // Regression: macOS 64-byte autosense must preserve 32-byte fixed sense (sense[7] = 24),
        // cap 18-byte nonexclusive MMC sense cleanly, and never fabricate [0; 8] on empty sense.
        let request = ScsiRequest {
            cdb: &[0, 0, 0, 0, 0, 0],
            transfer: DataTransfer::Read(0),
            timeout: Duration::from_secs(10),
        };

        // 32-byte fixed sense via 64-byte SetAutoSenseDataBuffer
        let full = execute(AccessMode::OpticalRead, &request, |_, reply| {
            reply.status = 2;
            reply.transferred = 0;
            reply.sense_len = 64;
            reply.sense[0] = 0x70;
            reply.sense[2] = 0x05;
            reply.sense[7] = 24;
            reply.sense[12] = 0x26;
            reply.sense[13] = 0x00;
            reply.sense[31] = 0xab;
            Ok(())
        })
        .unwrap();
        assert_eq!(full.sense.len(), 32);
        assert_eq!(full.sense[31], 0xab);
        assert_eq!(current_sense(&full.sense), Some((5, 0x26, 0x00)));

        // 18-byte truncated sense from nonexclusive MMCDeviceInterface
        let mmc = execute(AccessMode::ReadOnly, &request, |_, reply| {
            reply.status = 2;
            reply.mmc = true;
            reply.sense_len = 18;
            reply.sense[0] = 0x70;
            reply.sense[2] = 0x05;
            reply.sense[7] = 24;
            reply.sense[12] = 0x26;
            reply.sense[13] = 0x00;
            Ok(())
        })
        .unwrap();
        assert_eq!(mmc.sense.len(), 18);
        assert_eq!(current_sense(&mmc.sense), None);
        assert_eq!(truncated_current_sense(&mmc.sense), Some((5, 0x26, 0x00)));

        // Zeroed sense buffer must return Vec::new(), never [0; 8]
        for sense_len in [0u8, 18, 64] {
            let empty = execute(AccessMode::OpticalRead, &request, |_, reply| {
                reply.status = 2;
                reply.transferred = 0;
                reply.sense_len = sense_len;
                reply.sense = [0; SENSE_CAPACITY];
                Ok(())
            })
            .unwrap();
            assert!(
                empty.sense.is_empty(),
                "zeroed sense with sense_len={sense_len} must decode to empty Vec"
            );
        }
    }

    #[test]
    fn readonly_mode_rejects_non_mmc_opcodes_without_escalating() {
        // Regression: AccessMode::ReadOnly must return Unsupported instead of
        // silently escalating to ObtainExclusiveAccess for non-MMC discovery CDBs.
        let non_mmc_requests = [
            ScsiRequest {
                cdb: &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                transfer: DataTransfer::Read(8),
                timeout: Duration::from_secs(10),
            },
            ScsiRequest {
                cdb: &[0x51, 0, 0, 0, 0, 0, 0, 0, 32, 0],
                transfer: DataTransfer::Read(32),
                timeout: Duration::from_secs(10),
            },
            ScsiRequest {
                cdb: &[0x03, 0, 0, 0, 18, 0],
                transfer: DataTransfer::Read(18),
                timeout: Duration::from_secs(10),
            },
            ScsiRequest {
                cdb: &[0x46, 0, 0, 0, 0, 0, 0, 0, 4, 0],
                transfer: DataTransfer::Read(4),
                timeout: Duration::from_secs(10),
            },
        ];
        for request in &non_mmc_requests {
            let err = execute(AccessMode::ReadOnly, request, |_, _| {
                panic!(
                    "ReadOnly must not submit non-MMC opcode {:02x}",
                    request.cdb[0]
                )
            })
            .err()
            .expect("expected Unsupported error for non-MMC command");
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        }
    }

    #[test]
    fn get_configuration_allows_zero_data_length_and_rejects_truncated_headers() {
        // Regression: GET CONFIGURATION with Data Length == 0 is valid MMC-6 (no matching features)
        // and returns the 4-byte header, while lengths 1..=3 remain rejected.
        let request = ScsiRequest {
            cdb: &[0x46, 2, 0, 0x40, 0, 0, 0, 0, 16, 0],
            transfer: DataTransfer::Read(16),
            timeout: Duration::from_secs(10),
        };

        let zero = execute_with(AccessMode::ReadOnly, &request, |_task, buf, reply| {
            buf[..4].copy_from_slice(&0u32.to_be_bytes());
            reply.status = 0;
            reply.mmc = true;
            Ok(())
        })
        .unwrap();
        assert_eq!(zero.data, [0, 0, 0, 0]);
        assert_eq!((zero.transferred, zero.residual), (4, 12));

        let normal = execute_with(AccessMode::ReadOnly, &request, |_task, buf, reply| {
            buf[..4].copy_from_slice(&4u32.to_be_bytes());
            buf[4..8].copy_from_slice(&[0, 0, 0, 0x40]);
            reply.status = 0;
            reply.mmc = true;
            Ok(())
        })
        .unwrap();
        assert_eq!(normal.data.len(), 8);
        assert_eq!((normal.transferred, normal.residual), (8, 8));

        for short in [1u32, 2, 3] {
            assert!(
                execute_with(AccessMode::ReadOnly, &request, |_task, buf, reply| {
                    buf[..4].copy_from_slice(&short.to_be_bytes());
                    reply.status = 0;
                    reply.mmc = true;
                    Ok(())
                })
                .is_err()
            );
        }
    }

    #[test]
    fn ioreturn_disconnect_and_timeout_codes_map_to_enxio_and_timed_out() {
        // Regression: IOKit disconnect/abort codes must surface as ENXIO (DriveLost) and
        // kIOReturnTimeout must surface as ErrorKind::TimedOut.
        let request = ScsiRequest {
            cdb: &[0x2b, 0, 0, 0, 0, 1, 0, 0, 0, 0],
            transfer: DataTransfer::Read(0),
            timeout: Duration::from_secs(10),
        };
        for disconnect_code in [
            IO_NO_DEVICE,
            IO_NOT_OPEN,
            IO_OFFLINE,
            IO_NOT_READY,
            IO_NOT_ATTACHED,
            IO_ABORTED,
            IO_NOT_RESPONDING,
        ] {
            let err = execute(AccessMode::OpticalRead, &request, |_, reply| {
                reply.result = disconnect_code;
                reply.status = 0xff;
                Ok(())
            })
            .err()
            .expect("expected ENXIO disconnect error");
            assert_eq!(
                err.raw_os_error(),
                Some(6),
                "expected ENXIO (6) for IOReturn {disconnect_code:#010x}"
            );
        }

        let timed_out = execute(AccessMode::OpticalRead, &request, |_, reply| {
            reply.result = IO_TIMEOUT;
            reply.status = 0xff;
            Ok(())
        })
        .err()
        .expect("expected TimedOut error");
        assert_eq!(timed_out.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn darwin_open_errno_maps_to_structured_error_kinds() {
        assert_eq!(open_error_kind(DARWIN_EINVAL), io::ErrorKind::InvalidInput);
        assert_eq!(open_error_kind(DARWIN_ENOENT), io::ErrorKind::NotFound);
        assert_eq!(open_error_kind(DARWIN_ENOTSUP), io::ErrorKind::Unsupported);
        assert_eq!(
            open_error_kind(DARWIN_EOPNOTSUPP),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            open_error_kind(DARWIN_EACCES),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            open_error_kind(DARWIN_EPERM),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(open_error_kind(DARWIN_EBUSY), io::ErrorKind::WouldBlock);
        assert_eq!(open_error_kind(DARWIN_EAGAIN), io::ErrorKind::WouldBlock);
        assert_eq!(open_error_kind(5), io::ErrorKind::Other);
    }

    #[test]
    fn no_data_command_rejects_missing_status_overrun_and_transport_failure() {
        let request = ScsiRequest {
            cdb: &[0x2b, 0, 0, 0, 0, 1, 0, 0, 0, 0],
            transfer: DataTransfer::Read(0),
            timeout: Duration::from_secs(15),
        };
        for (result, status, transferred) in [(0, 0xff, 0), (0, 0, 1), (1, 2, 0), (0, 0, u64::MAX)]
        {
            assert!(execute(AccessMode::OpticalRead, &request, |_, reply| {
                reply.result = result;
                reply.status = status;
                reply.transferred = transferred;
                Ok(())
            })
            .is_err());
        }
    }
}
