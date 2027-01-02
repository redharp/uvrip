//! Disc-dependent setup recovered from LOG operation 0x8318 / MODE operation 0x8308.
use super::catalog::{PreparedCatalogPayloads, ReadPayload};
use super::{diagnostic_sense, ScsiCompletionDetail};
use crate::scsi::{
    good, hex, read_sector_cdb, DataTransfer, ScsiRequest, ScsiTransport, COMMAND_TIMEOUT,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use thiserror::Error;

const TEST_UNIT_READY: &[u8] = &[0x00, 0, 0, 0, 0, 0];
const DEFAULT_WAIT_READY_POLL: Duration = Duration::from_millis(250);
const MAX_UNIT_ATTENTION_RETRIES: usize = 8;

#[derive(Debug, Error)]
pub enum PioneerReadError {
    #[error("Pioneer read preparation failed: {0}")]
    Failed(String),
}

/// Optional hardening and speed-mode controls for Pioneer per-disc read setup.
///
/// [`Default`] preserves the exact 14-command standalone replay sequence.
/// [`PioneerReadOptions::hardened`] enables readiness polling, error-path speed
/// restoration on clean SCSI failures, and skips redundant `SET CD SPEED` calls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PioneerReadOptions {
    /// Wait for `TEST UNIT READY` before querying media/speed state, absorbing
    /// Unit Attention (`06/xx/xx`) and Not Ready / Becoming Ready (`02/04/xx`).
    pub wait_ready_timeout: Option<Duration>,
    /// Delay between `TEST UNIT READY` polls when the drive is spinning up.
    pub wait_ready_poll: Duration,
    /// Best-effort restore the drive's original `F4[3]` speed mode if a clean
    /// SCSI rejection or pre-dispatch cancellation occurs after changing speed.
    /// Never sends follow-up commands after a transport error or uncertain dispatch.
    pub restore_speed_on_error: bool,
    /// Skip `SET CD SPEED` when the drive is already in the target mode.
    pub skip_redundant_speed_switch: bool,
    /// Optional final speed/quiet mode (`0..=3`) to apply when read setup finishes,
    /// instead of restoring the queried `F4[3]` mode.
    pub final_speed_mode: Option<u8>,
}

impl PioneerReadOptions {
    #[must_use]
    pub const fn hardened() -> Self {
        Self {
            wait_ready_timeout: Some(Duration::from_secs(15)),
            wait_ready_poll: DEFAULT_WAIT_READY_POLL,
            restore_speed_on_error: true,
            skip_redundant_speed_switch: true,
            final_speed_mode: None,
        }
    }
}

/// The drive's answer to the per-disc operation (`3C 02 77 12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscOperation {
    /// The source-built warm program confirmed the operation for this media:
    /// `AA0BE0FF` for arguments 1 and 2, `AAAAAAAA` for arguments 4 and 5.
    Succeeded,
    /// The warm program reported that the drive's disc operation failed
    /// (`BEFA10ED`).
    /// Protected reads that depend on this setup can return encrypted data.
    Failed,
    /// A warm program other than UVRIP's source build answered without the
    /// failure word. Its success word is not pinned, so nothing more is checked.
    Unverified,
}

const DISC_OPERATION_SUCCEEDED: [u8; 4] = [0xaa, 0x0b, 0xe0, 0xff];
const DISC_OPERATION_SKIPPED: [u8; 4] = [0xaa; 4];
const DISC_OPERATION_FAILED: [u8; 4] = [0xbe, 0xfa, 0x10, 0xed];

/// Returns `None` for an unexpected reply from the bundled program.
fn classify_disc_operation(
    reply: &[u8],
    argument: u8,
    check_success_reply: bool,
) -> Option<DiscOperation> {
    if reply == DISC_OPERATION_FAILED {
        return Some(DiscOperation::Failed);
    }
    if !check_success_reply {
        return Some(DiscOperation::Unverified);
    }
    // warm.S runs the disc operation for arguments 1 and 2 and answers
    // arguments 4 and 5 without running it.
    let expected = match argument {
        1 | 2 => DISC_OPERATION_SUCCEEDED,
        4 | 5 => DISC_OPERATION_SKIPPED,
        _ => return None,
    };
    (reply == expected).then_some(DiscOperation::Succeeded)
}

/// Polls read-only `TEST UNIT READY` (`00`) until the loaded disc is ready,
/// absorbing Unit Attention (`06/xx/xx`, e.g. media changed `06/28/00`) and
/// waiting through drive spin-up (`02/04/00`, `02/04/01`, `02/04/07`, `02/04/08`).
/// Fails immediately on missing media (`02/3A/xx`), other check conditions,
/// transport errors, or cancellation.
pub fn wait_unit_ready<T: ScsiTransport>(
    t: &mut T,
    cancel: &AtomicBool,
    max_wait: Duration,
    poll_interval: Duration,
) -> Result<(), PioneerReadError> {
    let poll = if poll_interval.is_zero() {
        DEFAULT_WAIT_READY_POLL
    } else {
        poll_interval
    };
    let start = Instant::now();
    let command_limit = COMMAND_TIMEOUT;
    // A zero wait permits one immediate probe, with no follow-up polls.
    let mut timeout = if max_wait.is_zero() {
        command_limit
    } else {
        max_wait.min(command_limit)
    };
    let mut unit_attentions = 0usize;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(PioneerReadError::Failed(
                "cancelled before TEST UNIT READY".into(),
            ));
        }
        let r = t
            .execute(ScsiRequest {
                cdb: TEST_UNIT_READY,
                transfer: DataTransfer::Read(0),
                timeout,
            })
            .map_err(|e| {
                PioneerReadError::Failed(format!("TEST UNIT READY transport error: {e}"))
            })?;
        if cancel.load(Ordering::Acquire) {
            return Err(PioneerReadError::Failed(
                "cancelled after TEST UNIT READY".into(),
            ));
        }
        if good(&r, 0, 0) {
            return Ok(());
        }
        let detail = ScsiCompletionDetail::from_response(&r);
        if r.scsi_status != 2 || r.host_status != 0 || !matches!(r.driver_status, 0 | 8) {
            return Err(PioneerReadError::Failed(format!(
                "TEST UNIT READY rejected ({detail})"
            )));
        }
        match diagnostic_sense(&r.sense) {
            Some((0x06, _, _)) => {
                unit_attentions += 1;
                if unit_attentions > MAX_UNIT_ATTENTION_RETRIES {
                    return Err(PioneerReadError::Failed(format!(
                        "TEST UNIT READY stayed in unit attention after {unit_attentions} checks ({detail})"
                    )));
                }
            }
            Some((0x02, 0x04, 0x00 | 0x01 | 0x07 | 0x08)) => {
                thread::sleep(poll.min(max_wait.saturating_sub(start.elapsed())));
            }
            Some((0x02, 0x3a, _)) => {
                return Err(PioneerReadError::Failed(format!(
                    "no disc present in drive ({detail})"
                )));
            }
            _ => {
                return Err(PioneerReadError::Failed(format!(
                    "TEST UNIT READY failed ({detail})"
                )));
            }
        }
        timeout = command_limit.min(max_wait.saturating_sub(start.elapsed()));
        if timeout.is_zero() {
            return Err(PioneerReadError::Failed(format!(
                "drive did not become ready within {}ms ({detail})",
                max_wait.as_millis()
            )));
        }
    }
}

fn verify_catalog_identity<T: ScsiTransport>(
    t: &mut T,
    verified_id: Option<&str>,
    runtime: &PreparedCatalogPayloads,
    cancel: &AtomicBool,
) -> Result<(), PioneerReadError> {
    let id = if let Some(id) = verified_id {
        id
    } else {
        super::catalog::identify_device(t, cancel)
            .map_err(|e| PioneerReadError::Failed(e.to_string()))?
            .entry()
            .id
    };
    if id != runtime.entry().id {
        return Err(PioneerReadError::Failed("identity mismatch".into()));
    }
    Ok(())
}

fn select_read_payload<'a, T: ScsiTransport>(
    t: &mut T,
    runtime: &'a PreparedCatalogPayloads,
    state: &[u8],
    cancel: &AtomicBool,
) -> Result<ReadPayload<'a>, PioneerReadError> {
    let resident = if let Some((cdb, len)) = runtime.resident_readback_cdb() {
        Some(
            command(
                t,
                cancel,
                "resident_readback",
                &cdb,
                DataTransfer::Read(len),
            )
            .map_err(|e| e.error)?,
        )
    } else {
        None
    };
    runtime
        .read_payload(state, resident.as_deref())
        .map_err(|e| PioneerReadError::Failed(e.to_string()))
}

/// Verifies that an already-active session is running the expected bundled
/// resident without issuing speed switches, warm uploads, `disc_operation`, or
/// refresh reads.
pub(super) fn verify_active_resident<T: ScsiTransport>(
    t: &mut T,
    verified_id: Option<&str>,
    runtime: &PreparedCatalogPayloads,
    cancel: &AtomicBool,
) -> Result<(), PioneerReadError> {
    verify_catalog_identity(t, verified_id, runtime, cancel)?;
    let state = command(
        t,
        cancel,
        "state_check",
        &runtime.entry().protocol.state_cdb,
        DataTransfer::Read(runtime.entry().protocol.state_len()),
    )
    .map_err(|e| e.error)?;
    if !runtime.entry().protocol.state_matches(&state) {
        return Err(PioneerReadError::Failed("runtime is not active".into()));
    }
    let _ = select_read_payload(t, runtime, &state, cancel)?;
    Ok(())
}

/// Repeat after a media change on the same session. The caller interprets
/// [`DiscOperation::Failed`] based on the drive state. Never retry an
/// uncertain command. Subsequent reads must bypass stale OS file caches.
pub(super) fn prepare_read<T: ScsiTransport>(
    t: &mut T,
    verified_id: Option<&str>,
    runtime: &PreparedCatalogPayloads,
    options: PioneerReadOptions,
    cancel: &AtomicBool,
) -> Result<DiscOperation, PioneerReadError> {
    let protocol = &runtime.entry().protocol.read;
    if runtime.warm().len() != protocol.upload_len() {
        return Err(PioneerReadError::Failed(format!(
            "profile read payload length mismatch (got {}, expected {})",
            runtime.warm().len(),
            protocol.upload_len()
        )));
    }
    if let Some(target_mode) = options.final_speed_mode.filter(|&mode| mode >= 4) {
        return Err(PioneerReadError::Failed(format!(
            "invalid final speed mode {target_mode} (expected 0..=3)"
        )));
    }
    if let Some(max_wait) = options.wait_ready_timeout {
        wait_unit_ready(t, cancel, max_wait, options.wait_ready_poll)?;
    }
    verify_catalog_identity(t, verified_id, runtime, cancel)?;
    let state = command(
        t,
        cancel,
        "state_check",
        &runtime.entry().protocol.state_cdb,
        DataTransfer::Read(runtime.entry().protocol.state_len()),
    )
    .map_err(|e| e.error)?;
    if !runtime.entry().protocol.state_matches(&state) {
        return Err(PioneerReadError::Failed("runtime is not active".into()));
    }
    let payload = select_read_payload(t, runtime, &state, cancel)?;
    let speed = command(
        t,
        cancel,
        "speed_query",
        protocol.speed_query(),
        DataTransfer::Read(256),
    )
    .map_err(|e| e.error)?;
    if speed[3] >= 4 {
        return Err(PioneerReadError::Failed(format!(
            "unrecognized speed state 0x{:02x}",
            speed[3]
        )));
    }
    let original_speed = speed[3];
    let final_speed = options.final_speed_mode.unwrap_or(original_speed);
    // Validate media before changing speed or uploading the operation buffer.
    let media = command(
        t,
        cancel,
        "media_query",
        protocol.media_query(),
        DataTransfer::Read(32),
    )
    .map_err(|e| e.error)?;
    let argument = protocol.media_argument(&media).ok_or_else(|| {
        PioneerReadError::Failed(format!(
            "unsupported Blu-ray disc information ({})",
            format_media_summary(&media)
        ))
    })?;

    let mut current_speed = original_speed;
    let switched_speed = if options.skip_redundant_speed_switch && original_speed == 3 {
        false
    } else {
        command(
            t,
            cancel,
            "speed_set(3)",
            &protocol.speed_command(3),
            DataTransfer::Write(&[]),
        )
        .map_err(|e| e.error)?;
        current_speed = 3;
        true
    };

    let disc_operation = run_disc_operation_and_refresh(t, &payload, protocol, argument, cancel)
        .map_err(|step_err| {
            if options.restore_speed_on_error && switched_speed && step_err.can_restore_speed {
                let _ = t.execute(ScsiRequest {
                    cdb: &protocol.speed_command(original_speed),
                    transfer: DataTransfer::Write(&[]),
                    timeout: COMMAND_TIMEOUT,
                });
            }
            step_err.error
        })?;

    if !options.skip_redundant_speed_switch || current_speed != final_speed {
        command(
            t,
            cancel,
            "speed_restore",
            &protocol.speed_command(final_speed),
            DataTransfer::Write(&[]),
        )
        .map_err(|e| e.error)?;
    }
    Ok(disc_operation)
}

struct StepFailure {
    error: PioneerReadError,
    /// True only when the transport itself remained healthy and no command is
    /// in an uncertain state (clean SCSI rejection or pre-dispatch cancellation).
    can_restore_speed: bool,
}

fn run_disc_operation_and_refresh<T: ScsiTransport>(
    t: &mut T,
    payload: &ReadPayload<'_>,
    protocol: &super::PioneerReadProfile,
    argument: u8,
    cancel: &AtomicBool,
) -> Result<DiscOperation, StepFailure> {
    let upload = protocol.upload_cdb();
    if protocol.expects_check_condition() {
        if cancel.load(Ordering::Acquire) {
            return Err(StepFailure {
                error: PioneerReadError::Failed("cancelled before upload".into()),
                can_restore_speed: true,
            });
        }
        let r = t
            .execute(ScsiRequest {
                cdb: upload,
                transfer: DataTransfer::Write(payload.bytes),
                timeout: COMMAND_TIMEOUT,
            })
            .map_err(|e| StepFailure {
                error: PioneerReadError::Failed(format!("warm_upload transport error: {e}")),
                can_restore_speed: false,
            })?;
        if !protocol.upload_matches(&r) {
            let detail = ScsiCompletionDetail::from_response(&r);
            return Err(StepFailure {
                error: PioneerReadError::Failed(format!(
                    "unexpected MODE SELECT completion during warm_upload; no retry ({detail})"
                )),
                can_restore_speed: r.host_status == 0,
            });
        }
        if cancel.load(Ordering::Acquire) {
            return Err(StepFailure {
                error: PioneerReadError::Failed("cancelled after warm_upload dispatch".into()),
                can_restore_speed: false,
            });
        }
    } else {
        command(
            t,
            cancel,
            "warm_upload",
            upload,
            DataTransfer::Write(payload.bytes),
        )?;
    }
    let reply = command(
        t,
        cancel,
        "disc_operation",
        &protocol.operation(argument),
        DataTransfer::Read(4),
    )?;
    // The caller interprets an explicit failure based on whether the drive was just activated.
    let disc_operation = classify_disc_operation(&reply, argument, payload.check_success_reply)
        .ok_or_else(|| StepFailure {
            error: PioneerReadError::Failed(format!(
                "unexpected disc_operation reply {} for media argument {argument}; \
                 the drive returned an unexpected response during read setup",
                hex(&reply)
            )),
            can_restore_speed: true,
        })?;
    // The successful refresh path reads sectors 0, 512, 0, 0 with FUA.
    for &lba in protocol.refresh_sectors() {
        command(
            t,
            cancel,
            &format!("refresh_read(lba={lba})"),
            &read_sector_cdb(lba),
            DataTransfer::Read(2048),
        )?;
    }
    Ok(disc_operation)
}

fn command<T: ScsiTransport>(
    t: &mut T,
    cancel: &AtomicBool,
    step: &str,
    cdb: &[u8],
    transfer: DataTransfer<'_>,
) -> Result<Vec<u8>, StepFailure> {
    if cancel.load(Ordering::Acquire) {
        return Err(StepFailure {
            error: PioneerReadError::Failed(format!(
                "cancelled before {step}; no further commands sent"
            )),
            can_restore_speed: true,
        });
    }
    let (n, received) = match transfer {
        DataTransfer::Read(n) => (n, n),
        DataTransfer::Write(b) => (b.len(), 0),
    };
    let r = t
        .execute(ScsiRequest {
            cdb,
            transfer,
            timeout: COMMAND_TIMEOUT,
        })
        .map_err(|e| StepFailure {
            error: PioneerReadError::Failed(format!("{step} transport error: {e}")),
            can_restore_speed: false,
        })?;
    if !good(&r, n, received) {
        let opcode = cdb.first().copied().unwrap_or(0);
        let detail = ScsiCompletionDetail::from_response(&r);
        return Err(StepFailure {
            error: PioneerReadError::Failed(format!(
                "unexpected command completion during {step} (cdb=0x{opcode:02x}, expected_xfer={n}, {detail}); no automatic retry"
            )),
            can_restore_speed: r.host_status == 0,
        });
    }
    if cancel.load(Ordering::Acquire) {
        return Err(StepFailure {
            error: PioneerReadError::Failed(format!("cancelled after {step} dispatch")),
            can_restore_speed: false,
        });
    }
    Ok(r.data)
}

fn format_media_summary(media: &[u8]) -> String {
    if media.len() < 17 {
        return format!("len={}", media.len());
    }
    let hdr_len = u16::from_be_bytes([media[0], media[1]]);
    let tag: String = media[4..7]
        .iter()
        .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
        .collect();
    let kind: String = media[12..15]
        .iter()
        .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
        .collect();
    format!(
        "hdr_len={hdr_len} tag={tag:?} type={kind:?} version=0x{:02x}",
        media[16]
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::pioneer::catalog;
    use crate::pioneer::PioneerProfile;
    use crate::scsi::ScsiResponse;
    use std::{collections::VecDeque, io};

    // Zero-filled buffers with the XS08U 1.03 transfer lengths.
    fn xs08_runtime() -> PreparedCatalogPayloads {
        let entry = catalog::by_id("bd-rw-bdr-xs08u-1.03-ed7b7f59").unwrap();
        PreparedCatalogPayloads::from_unpinned(entry, vec![0; 1280], vec![0; 1840], vec![0; 4])
            .unwrap()
    }

    struct ScriptedTransport {
        sent: Vec<Vec<u8>>,
        replies: VecDeque<io::Result<ScsiResponse>>,
    }

    impl ScriptedTransport {
        fn new(replies: Vec<io::Result<ScsiResponse>>) -> Self {
            Self {
                sent: Vec::new(),
                replies: replies.into(),
            }
        }
    }

    impl ScsiTransport for ScriptedTransport {
        type Error = io::Error;
        fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
            self.sent.push(request.cdb.to_vec());
            self.replies
                .pop_front()
                .expect("unexpected extra SCSI command")
        }
    }

    fn good(data: Vec<u8>, transferred: usize) -> ScsiResponse {
        ScsiResponse {
            data,
            transferred,
            sense: vec![],
            scsi_status: 0,
            host_status: 0,
            driver_status: 0,
            residual: 0,
        }
    }

    fn check_condition(sense: Vec<u8>, residual: usize) -> ScsiResponse {
        ScsiResponse {
            data: vec![],
            transferred: 0,
            sense,
            scsi_status: 2,
            host_status: 0,
            driver_status: 8,
            residual,
        }
    }

    fn fixed_sense(sk: u8, asc: u8, ascq: u8, add_len: u8) -> Vec<u8> {
        let mut s = vec![0u8; 18];
        s[0] = 0x70;
        s[2] = sk;
        s[7] = add_len;
        s[12] = asc;
        s[13] = ascq;
        s
    }

    fn speed_block(mode: u8) -> Vec<u8> {
        let mut b = vec![0u8; 256];
        b[3] = mode;
        b
    }

    fn bd_media() -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[1] = 30;
        b[4..7].copy_from_slice(b"DI\x01");
        b[12..15].copy_from_slice(b"BDO");
        b[16] = 9;
        b
    }

    #[test]
    fn standalone_read_setup_checks_identity_before_requesting_runtime_state() {
        let mut transport = ScriptedTransport::new(vec![Ok(good(vec![0; 96], 96))]);
        let result =
            catalog::prepare_read(&mut transport, &xs08_runtime(), &AtomicBool::new(false));
        assert!(result.is_err());
        assert_eq!(transport.sent, [crate::pioneer::INQUIRY]);
    }

    #[test]
    fn read_setup_rejects_a_different_profile_before_requesting_runtime_state() {
        let mut transport = ScriptedTransport::new(vec![]);
        let result = prepare_read(
            &mut transport,
            Some("bd-rw-bdr-xd08u-1.02-f97aee7e"),
            &xs08_runtime(),
            PioneerReadOptions::default(),
            &AtomicBool::new(false),
        );
        assert!(
            matches!(result, Err(PioneerReadError::Failed(message)) if message == "identity mismatch")
        );
    }

    #[test]
    fn media_mapping_rejects_unknown_formats() {
        let protocol = PioneerProfile::Xs08u103.read_setup();
        let mut b = [0u8; 32];
        b[1] = 30;
        b[4..7].copy_from_slice(b"DI\x01");
        b[12..15].copy_from_slice(b"BDO");
        for (version, arg) in [(1, 1), (2, 4), (4, 5), (9, 2)] {
            b[16] = version;
            assert_eq!(protocol.media_argument(&b), Some(arg));
        }
        b[16] = 3;
        assert_eq!(protocol.media_argument(&b), None);
        b[16] = 9;
        b[4] = 0;
        assert_eq!(protocol.media_argument(&b), None);
    }

    #[test]
    fn wait_unit_ready_absorbs_unit_attention_and_becoming_ready_with_truncated_sense() {
        // Regression: post-tray-close 06/28/00 (even with host-truncated sense[7]=24)
        // and 02/04/01 spin-up must settle cleanly before Phase 3 queries.
        let mut t = ScriptedTransport::new(vec![
            Ok(check_condition(fixed_sense(0x06, 0x28, 0x00, 24), 0)),
            Ok(check_condition(fixed_sense(0x02, 0x04, 0x01, 10), 0)),
            Ok(good(vec![], 0)),
        ]);
        wait_unit_ready(
            &mut t,
            &AtomicBool::new(false),
            Duration::from_millis(200),
            Duration::from_millis(1),
        )
        .unwrap();
        assert_eq!(t.sent.len(), 3);
        assert!(t.sent.iter().all(|cdb| cdb == TEST_UNIT_READY));
    }

    #[test]
    fn readiness_deadline_does_not_allow_an_extra_poll_after_spin_up_wait() {
        let mut transport = ScriptedTransport::new(vec![
            Ok(check_condition(fixed_sense(2, 4, 1, 10), 0)),
            Ok(good(vec![], 0)),
        ]);
        let error = wait_unit_ready(
            &mut transport,
            &AtomicBool::new(false),
            Duration::from_millis(5),
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(transport.sent.len(), 1);
        assert!(error.to_string().contains("02/04/01"));
    }

    #[test]
    fn wait_unit_ready_fails_fast_on_missing_media() {
        // Regression: 02/3A/00 (no disc) must not wait out the spin-up timeout.
        let mut t = ScriptedTransport::new(vec![Ok(check_condition(
            fixed_sense(0x02, 0x3a, 0x00, 10),
            0,
        ))]);
        let err = wait_unit_ready(
            &mut t,
            &AtomicBool::new(false),
            Duration::from_secs(5),
            Duration::from_millis(50),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(t.sent.len(), 1);
        assert!(err.contains("no disc present"), "unexpected err: {err}");
        assert!(err.contains("02/3a/00"), "missing sense in err: {err}");
    }

    #[test]
    fn hardened_read_setup_restores_speed_on_clean_refresh_failure_but_not_transport_error() {
        // Regression: a clean SCSI error during FUA refresh must restore F4[3] speed
        // mode and report step + sense; a transport error must send zero follow-up commands.
        let runtime = xs08_runtime();
        let options = PioneerReadOptions {
            wait_ready_timeout: Some(Duration::from_millis(50)),
            wait_ready_poll: Duration::from_millis(1),
            restore_speed_on_error: true,
            skip_redundant_speed_switch: true,
            final_speed_mode: None,
        };

        let mut clean_fail = ScriptedTransport::new(vec![
            Ok(good(vec![], 0)),                                          // TUR
            Ok(good(vec![0x4d, 0x4d, 0x6b, 0x76], 4)),                    // state_check
            Ok(good(speed_block(1), 256)),                                // F4 speed_query (mode 1)
            Ok(good(bd_media(), 32)),                                     // AD 01 media_query
            Ok(good(vec![], 0)),                                          // BB speed_set(3)
            Ok(good(vec![], 1840)),                                       // 4C warm_upload
            Ok(good(vec![0; 4], 4)),       // 3C 02 77 12 disc_operation
            Ok(good(vec![0; 2048], 2048)), // FUA lba 0
            Ok(check_condition(fixed_sense(0x03, 0x11, 0x00, 10), 2048)), // FUA lba 512 unreadable
            Ok(good(vec![], 0)),           // best-effort BB speed_restore(1)
        ]);
        let err = prepare_read(
            &mut clean_fail,
            Some(runtime.entry().id),
            &runtime,
            options,
            &AtomicBool::new(false),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("refresh_read(lba=512)"), "err: {err}");
        assert!(err.contains("sense=03/11/00"), "err: {err}");
        assert_eq!(
            clean_fail.sent.last().unwrap(),
            &[0xbb, 0, 255, 255, 255, 255, 0, 0, 0, 0, 0x81, 0]
        );

        let mut transport_fail = ScriptedTransport::new(vec![
            Ok(good(vec![], 0)),                               // TUR
            Ok(good(vec![0x4d, 0x4d, 0x6b, 0x76], 4)),         // state_check
            Ok(good(speed_block(1), 256)),                     // F4 speed_query (mode 1)
            Ok(good(bd_media(), 32)),                          // AD 01 media_query
            Ok(good(vec![], 0)),                               // BB speed_set(3)
            Ok(good(vec![], 1840)),                            // 4C warm_upload
            Ok(good(vec![0; 4], 4)),                           // 3C 02 77 12 disc_operation
            Err(io::Error::other("USB reset during refresh")), // FUA lba 0 transport failure
        ]);
        let err = prepare_read(
            &mut transport_fail,
            Some(runtime.entry().id),
            &runtime,
            options,
            &AtomicBool::new(false),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("refresh_read(lba=0)"), "err: {err}");
        assert_eq!(transport_fail.sent.len(), 8);
    }

    #[test]
    fn hardened_read_setup_skips_redundant_speed_switch_and_supports_final_mode_override() {
        let runtime = xs08_runtime();
        let options = PioneerReadOptions {
            wait_ready_timeout: None,
            wait_ready_poll: Duration::from_millis(1),
            restore_speed_on_error: true,
            skip_redundant_speed_switch: true,
            final_speed_mode: None,
        };
        let mut already_mode_3 = ScriptedTransport::new(vec![
            Ok(good(vec![0x4d, 0x4d, 0x6b, 0x76], 4)), // state_check
            Ok(good(speed_block(3), 256)),             // already mode 3
            Ok(good(bd_media(), 32)),                  // media_query
            Ok(good(vec![], 1840)),                    // warm_upload
            Ok(good(vec![0; 4], 4)),                   // disc_operation
            Ok(good(vec![0; 2048], 2048)),             // lba 0
            Ok(good(vec![0; 2048], 2048)),             // lba 512
            Ok(good(vec![0; 2048], 2048)),             // lba 0
            Ok(good(vec![0; 2048], 2048)),             // lba 0
        ]);
        prepare_read(
            &mut already_mode_3,
            Some(runtime.entry().id),
            &runtime,
            options,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(
            !already_mode_3.sent.iter().any(|cdb| cdb[0] == 0xbb),
            "unexpected SET CD SPEED when already in mode 3"
        );

        let override_options = PioneerReadOptions {
            final_speed_mode: Some(2),
            ..options
        };
        let mut with_override = ScriptedTransport::new(vec![
            Ok(good(vec![0x4d, 0x4d, 0x6b, 0x76], 4)), // state_check
            Ok(good(speed_block(1), 256)),             // mode 1
            Ok(good(bd_media(), 32)),                  // media_query
            Ok(good(vec![], 0)),                       // speed_set(3)
            Ok(good(vec![], 1840)),                    // warm_upload
            Ok(good(vec![0; 4], 4)),                   // disc_operation
            Ok(good(vec![0; 2048], 2048)),             // lba 0
            Ok(good(vec![0; 2048], 2048)),             // lba 512
            Ok(good(vec![0; 2048], 2048)),             // lba 0
            Ok(good(vec![0; 2048], 2048)),             // lba 0
            Ok(good(vec![], 0)),                       // final_speed_mode(2)
        ]);
        prepare_read(
            &mut with_override,
            Some(runtime.entry().id),
            &runtime,
            override_options,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(
            with_override.sent.last().unwrap(),
            &[0xbb, 0, 255, 255, 255, 255, 0, 0, 0, 0, 0x82, 0]
        );
    }

    #[test]
    fn disc_operation_replies_are_held_to_the_words_each_warm_program_sends() {
        use DiscOperation::{Failed, Succeeded, Unverified};
        let ok = DISC_OPERATION_SUCCEEDED;
        let skipped = DISC_OPERATION_SKIPPED;
        let failed = DISC_OPERATION_FAILED;
        for (reply, argument, check_success_reply, expected) in [
            (ok, 1, true, Some(Succeeded)),
            (ok, 2, true, Some(Succeeded)),
            (skipped, 4, true, Some(Succeeded)),
            (skipped, 5, true, Some(Succeeded)),
            (failed, 1, true, Some(Failed)),
            (failed, 4, true, Some(Failed)),
            // A word that belongs to the other branch, or none, did not come
            // from the source program as built.
            (ok, 4, true, None),
            (skipped, 1, true, None),
            ([0; 4], 2, true, None),
            (ok, 3, true, None),
            // Other warm programs are checked only for the failure word.
            (failed, 2, false, Some(Failed)),
            ([0; 4], 2, false, Some(Unverified)),
            (ok, 1, false, Some(Unverified)),
        ] {
            assert_eq!(
                classify_disc_operation(&reply, argument, check_success_reply),
                expected,
                "{reply:02x?} argument {argument} check_success_reply {check_success_reply}"
            );
        }
    }

    #[test]
    fn unexpected_disc_reply_restores_speed_without_refresh_reads() {
        let runtime = crate::pioneer::catalog::bundled("bdr-s12u-1.02-adef0f17").unwrap();
        let protocol = &runtime.entry().protocol;
        let crate::pioneer::catalog::StateRule::ByteNot { index, value } = protocol.state_rule
        else {
            panic!("BDR-S12U 1.02 uses the MODE SELECT state layout");
        };
        // The source resident's descriptor marks it as installed.
        let mut state = vec![0; 16];
        state[..4].copy_from_slice(&0x00dc_4e40_u32.to_be_bytes());
        assert_ne!(state[index], value);
        let warm_len = runtime.warm().len();
        let mut warm_upload = check_condition(vec![0x72, 5, 0x26, 0, 0, 0, 0, 0], 0);
        warm_upload.transferred = warm_len;
        let mut transport = ScriptedTransport::new(vec![
            Ok(good(state, 16)),           // state_check
            Ok(good(speed_block(1), 256)), // speed_query (mode 1)
            Ok(good(bd_media(), 32)),      // media_query (argument 2)
            Ok(good(vec![], 0)),           // speed_set(3)
            Ok(warm_upload),               // MODE SELECT warm_upload
            Ok(good(vec![0; 4], 4)),       // disc_operation: not a source word
            Ok(good(vec![], 0)),           // best-effort speed_restore(1)
        ]);
        let options = PioneerReadOptions {
            wait_ready_timeout: None,
            ..PioneerReadOptions::hardened()
        };
        let error = prepare_read(
            &mut transport,
            Some(runtime.entry().id),
            &runtime,
            options,
            &AtomicBool::new(false),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("unexpected disc_operation reply 00000000 for media argument 2"),
            "{error}"
        );
        assert!(!transport.sent.iter().any(|cdb| cdb[0] == 0x28));
        assert_eq!(
            transport.sent.last().unwrap(),
            &[0xbb, 0, 255, 255, 255, 255, 0, 0, 0, 0, 0x81, 0]
        );
    }

    #[test]
    fn prepare_read_aborts_before_writes_when_log_resident_mismatches() {
        let runtime = crate::pioneer::catalog::bundled("bd-rw-bdr-xs08u-1.03-ed7b7f59").unwrap();
        let mut wrong_resident = runtime.cold()[0x300..0x300 + 112].to_vec();
        wrong_resident[0] ^= 0xff;
        let mut transport = ScriptedTransport::new(vec![
            Ok(good(b"MMkv".to_vec(), 4)),
            Ok(good(wrong_resident, 112)),
        ]);
        let error = prepare_read(
            &mut transport,
            Some(runtime.entry().id),
            &runtime,
            PioneerReadOptions::default(),
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(error.to_string().contains("power-cycle"), "{error}");
        assert_eq!(transport.sent.len(), 2);
        assert_eq!(transport.sent[0], runtime.entry().protocol.state_cdb);
        assert_eq!(
            transport.sent[1],
            [0x3c, 0x02, 0x93, 0x3c, 0x4e, 0x10, 0, 0, 112, 0]
        );
    }

    #[test]
    fn verify_active_resident_confirms_ud04_resident_without_warm_upload_or_speed_commands() {
        // Regression: on an already-active bdr-ud04-1.14-bdef6e7a (Slimtype EB1 / BDR-UD04),
        // reconnect verification must confirm our bundled resident descriptor with read-only
        // state check only (zero MODE SELECT, zero 3C 02 77 12, zero SET CD SPEED, zero FUA).
        let runtime = crate::pioneer::catalog::bundled("bdr-ud04-1.14-bdef6e7a").unwrap();
        let mut active_state = vec![0u8; 16];
        active_state[..4].copy_from_slice(&0x00dc_4f00_u32.to_be_bytes());
        let mut ok_transport = ScriptedTransport::new(vec![Ok(good(active_state, 16))]);
        verify_active_resident(
            &mut ok_transport,
            Some(runtime.entry().id),
            &runtime,
            &AtomicBool::new(false),
        )
        .expect("matching UD04 resident must verify");
        assert_eq!(
            ok_transport.sent,
            [runtime.entry().protocol.state_cdb.to_vec()]
        );

        // Foreign resident must be rejected before any write.
        let mut foreign_state = vec![0u8; 16];
        foreign_state[..4].copy_from_slice(&0x00dc_4f1e_u32.to_be_bytes());
        let mut foreign_transport = ScriptedTransport::new(vec![Ok(good(foreign_state, 16))]);
        let err = verify_active_resident(
            &mut foreign_transport,
            Some(runtime.entry().id),
            &runtime,
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(err.to_string().contains("power-cycle"), "{err}");
        assert_eq!(
            foreign_transport.sent,
            [runtime.entry().protocol.state_cdb.to_vec()]
        );

        // Inactive stock ROM state (byte 1 == 0x5b) must fail as inactive.
        let mut stock_state = vec![0u8; 16];
        stock_state[..4].copy_from_slice(&0x005b_754a_u32.to_be_bytes());
        let mut stock_transport = ScriptedTransport::new(vec![Ok(good(stock_state, 16))]);
        let err = verify_active_resident(
            &mut stock_transport,
            Some(runtime.entry().id),
            &runtime,
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not active"), "{err}");
    }

    #[test]
    fn read_setup_command_accepts_linux_benign_driver_sense_and_rejects_error_sense() {
        // Regression: Linux SG_IO can report DRIVER_SENSE (0x08) on GOOD completions
        // with recovered-error (0x01) autosense during Pioneer FUA refresh reads.
        let mut recovered = good(vec![0; 2048], 2048);
        recovered.driver_status = 0x08;
        recovered.sense = fixed_sense(0x01, 0x17, 0x01, 10);
        let mut transport = ScriptedTransport::new(vec![Ok(recovered)]);
        let data = command(
            &mut transport,
            &AtomicBool::new(false),
            "refresh_read(lba=0)",
            &read_sector_cdb(0),
            DataTransfer::Read(2048),
        )
        .map_err(|failure| failure.error)
        .expect("benign DRIVER_SENSE with recovered error must pass");
        assert_eq!(data.len(), 2048);

        for bad_sense in [vec![], fixed_sense(0x05, 0x24, 0x00, 10)] {
            let mut rejected = good(vec![0; 2048], 2048);
            rejected.driver_status = 0x08;
            rejected.sense = bad_sense;
            let mut transport = ScriptedTransport::new(vec![Ok(rejected)]);
            assert!(
                command(
                    &mut transport,
                    &AtomicBool::new(false),
                    "refresh_read(lba=0)",
                    &read_sector_cdb(0),
                    DataTransfer::Read(2048),
                )
                .is_err(),
                "DRIVER_SENSE with empty or error sense must fail"
            );
        }
    }
}
