use std::{collections::VecDeque, io};

use super::{
    identify_lg_device, initialize_lg, profile::synthetic_runtime, DataTransfer, LgInitError,
    LgInitOutcome, LgInitStep, LgProfile, LgProfileError, ScsiRequest, ScsiResponse, ScsiTransport,
};
use std::sync::atomic::{AtomicBool, Ordering};

const BP60: LgProfile = LgProfile::Bp60Nb10V102Nm00800;
const WH16: LgProfile = LgProfile::Wh16Ns60V102Nm00100;
const BW16: LgProfile = LgProfile::Bw16D1HtV302W000800;

fn read_setup_responses() -> Vec<ScsiResponse> {
    let mut replies = Vec::from(bp60_identity());
    replies.push(bp60_status());
    replies.extend(media_responses());
    replies
}

fn media_responses() -> Vec<ScsiResponse> {
    let mut replies = Vec::new();
    // Public disc-information bytes captured from a BU40N.
    replies.push(good_read(vec![
        0x10, 2, 0, 0, 0x44, 0x49, 1, 0x18, 0, 0, 0x20, 0, 0x42, 0x44, 0x55, 0x32, 0x39, 5, 7, 0,
        0, 0x7b, 0, 0, 5, 6, 0x2f, 0xbf, 0, 0x10, 0, 0,
    ]));
    replies.push(good_read(vec![0, 0, 0, 2]));
    for _ in 0..4 {
        replies.push(good_read(vec![0; 2048]));
    }
    replies
}

#[test]
fn active_lg_requires_media_selector_before_refresh_reads() {
    let cancel = AtomicBool::new(false);
    let mut drive = Replay::new(read_setup_responses(), &cancel);
    super::prepare_lg_read(
        &mut drive,
        &synthetic_runtime(BP60, &test_upload()),
        &cancel,
    )
    .unwrap();
    assert!(drive.responses.is_empty());
    // Independent native trace: selector 12 argument 2, then FUA 0/512/0/0.
    assert_eq!(
        drive.commands[4],
        (
            vec![0x3c, 1, 0x44, 0x12, 2, 0, 0, 0, 4, 0],
            Transfer::Read(4)
        )
    );
    for (index, lba) in [0u32, 512, 0, 0].iter().enumerate() {
        let mut cdb = vec![0x28, 8, 0, 0, 0, 0, 0, 0, 1, 0];
        cdb[2..6].copy_from_slice(&lba.to_be_bytes());
        assert_eq!(drive.commands[index + 5], (cdb, Transfer::Read(2048)));
    }
}

#[test]
fn lg_read_setup_stops_at_every_short_transfer_or_cancellation() {
    for index in 0..9 {
        let cancel = AtomicBool::new(false);
        let mut replies = read_setup_responses();
        replies[index].data.pop();
        let mut drive = Replay::new(replies, &cancel);
        assert!(super::prepare_lg_read(
            &mut drive,
            &synthetic_runtime(BP60, &test_upload()),
            &cancel
        )
        .is_err());
        assert_eq!(drive.commands.len(), index + 1);
        let cancel = AtomicBool::new(false);
        let mut drive = Replay::new(read_setup_responses(), &cancel);
        drive.cancel_during_call = Some(index + 1);
        assert!(super::prepare_lg_read(
            &mut drive,
            &synthetic_runtime(BP60, &test_upload()),
            &cancel
        )
        .is_err());
        assert_eq!(drive.commands.len(), index + 1);
    }
}

#[test]
fn lg_read_setup_rejects_invalid_media_before_selector() {
    for field in [4, 12, 16] {
        let cancel = AtomicBool::new(false);
        let mut replies = read_setup_responses();
        replies[3].data[field] = 0;
        let mut drive = Replay::new(replies, &cancel);
        assert!(super::prepare_lg_read(
            &mut drive,
            &synthetic_runtime(BP60, &test_upload()),
            &cancel
        )
        .is_err());
        assert_eq!(drive.commands.len(), 4);
    }
}

fn test_upload() -> [u8; 1888] {
    let mut payload = [0xa5; 1888];
    payload[..4].copy_from_slice(b"test");
    payload[1884..].copy_from_slice(b"tail");
    payload
}

fn bp60_identity() -> [ScsiResponse; 2] {
    identity_responses(
        b"HL-DT-STBD-RE BP60NB10  1.02NM00800",
        b"212005070935  \0\0",
    )
}

fn identity_responses(identity: &[u8], date: &[u8]) -> [ScsiResponse; 2] {
    let mut inquiry = vec![0; 96];
    inquiry[0] = 5;
    inquiry[4] = 0x5b;
    inquiry[8..43].copy_from_slice(identity);
    let mut configuration = vec![0; 28];
    configuration[3] = 24;
    configuration[8..12].copy_from_slice(&[0x01, 0x0c, 0, 16]);
    configuration[12..].copy_from_slice(date);
    [good_read(inquiry), good_read(configuration)]
}

fn completion(data: Vec<u8>, transferred: usize) -> ScsiResponse {
    ScsiResponse {
        data,
        sense: Vec::new(),
        scsi_status: 0,
        host_status: 0,
        driver_status: 0,
        transferred,
        residual: 0,
    }
}

fn good_read(data: Vec<u8>) -> ScsiResponse {
    let transferred = data.len();
    completion(data, transferred)
}

fn check_condition(residual: usize) -> ScsiResponse {
    let mut sense = vec![0; 18];
    sense[0] = 0x70;
    sense[2] = 0x05;
    sense[7] = 10;
    sense[12] = 0x24;
    ScsiResponse {
        scsi_status: 2,
        residual,
        sense,
        ..completion(Vec::new(), 0)
    }
}

fn bp60_status() -> ScsiResponse {
    // Captured signature words in an otherwise fabricated reply.
    let mut data = vec![0x55; 64];
    data[..4].copy_from_slice(&[0xf1, 0x14, 0x70, 0x25]);
    data[12..20].copy_from_slice(&[0x4d, 0x4d, 0x6b, 0x76, 0x4c, 0x62, 0x44, 0x72]);
    good_read(data)
}

fn cold_responses() -> [ScsiResponse; 7] {
    let [inquiry, configuration] = bp60_identity();
    [
        inquiry,
        configuration,
        check_condition(64),
        completion(Vec::new(), 1888),
        check_condition(4),
        bp60_status(),
        bp60_status(),
    ]
}

#[derive(Debug, PartialEq, Eq)]
enum Transfer {
    Read(usize),
    Write(Vec<u8>),
}

struct Replay<'a> {
    responses: VecDeque<io::Result<ScsiResponse>>,
    commands: Vec<(Vec<u8>, Transfer)>,
    cancel: &'a AtomicBool,
    cancel_during_call: Option<usize>,
}

impl<'a> Replay<'a> {
    fn new(responses: impl IntoIterator<Item = ScsiResponse>, cancel: &'a AtomicBool) -> Self {
        Self {
            responses: responses.into_iter().map(Ok).collect(),
            commands: Vec::new(),
            cancel,
            cancel_during_call: None,
        }
    }

    fn initialize(&mut self, profile: LgProfile) -> Result<LgInitOutcome, LgInitError<io::Error>> {
        initialize_lg(
            self,
            &synthetic_runtime(profile, &test_upload()),
            self.cancel,
        )
    }

    fn assert_prefix(&self, commands: usize) {
        // CDBs and lengths come from the independent native harness's sequence.
        let expected: [(&[u8], Transfer); 7] = [
            (b"\x12\0\0\0\x60\0", Transfer::Read(96)),
            (b"\x46\0\x01\x0c\0\0\0\0\x1c\0", Transfer::Read(28)),
            (b"\x3c\x01\x44\0\0\0\0\0\x40\0", Transfer::Read(64)),
            (
                b"\x3b\x06\0\0\0\0\0\x07\x60\0",
                Transfer::Write(test_upload().to_vec()),
            ),
            (b"\x3c\x01\x45\0\0\0\0\0\x04\0", Transfer::Read(4)),
            (b"\x3c\x01\x44\0\0\0\0\0\x40\0", Transfer::Read(64)),
            (b"\x3c\x01\x44\0\0\0\0\0\x40\0", Transfer::Read(64)),
        ];
        assert_eq!(self.commands.len(), commands);
        for ((actual, transfer), (cdb, want)) in self.commands.iter().zip(&expected[..commands]) {
            assert_eq!(actual, cdb);
            assert_eq!(transfer, want);
        }
    }
}

impl ScsiTransport for Replay<'_> {
    type Error = io::Error;

    fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
        let transfer = match request.transfer {
            DataTransfer::Read(length) => Transfer::Read(length),
            DataTransfer::Write(bytes) => Transfer::Write(bytes.to_vec()),
        };
        self.commands.push((request.cdb.to_vec(), transfer));
        if self.cancel_during_call == Some(self.commands.len()) {
            self.cancel.store(true, Ordering::Release);
        }
        self.responses.pop_front().expect("unexpected SCSI command")
    }
}

#[test]
fn identifies_firmware_with_only_standard_reads() {
    let cancel = AtomicBool::new(false);
    let mut drive = Replay::new(bp60_identity(), &cancel);

    assert_eq!(identify_lg_device(&mut drive, &cancel).unwrap(), BP60);
    drive.assert_prefix(2);
}

#[test]
fn activates_with_the_exact_captured_command_sequence_and_one_upload() {
    let cancel = AtomicBool::new(false);
    let mut drive = Replay::new(cold_responses(), &cancel);

    assert_eq!(
        drive.initialize(BP60).unwrap(),
        LgInitOutcome::Activated(BP60)
    );
    drive.assert_prefix(7);
}

#[test]
fn accepts_current_descriptor_sense_with_linux_driver_sense_status() {
    let cancel = AtomicBool::new(false);
    let mut responses = cold_responses();
    responses[2].sense = vec![0x72, 5, 0x24, 0, 0, 0, 0, 0];
    responses[2].driver_status = 8;
    let mut drive = Replay::new(responses, &cancel);

    assert_eq!(
        drive.initialize(BP60).unwrap(),
        LgInitOutcome::Activated(BP60)
    );
    drive.assert_prefix(7);
}

#[test]
fn skips_upload_when_runtime_is_already_active() {
    let cancel = AtomicBool::new(false);
    let [inquiry, configuration] = bp60_identity();
    let mut drive = Replay::new([inquiry, configuration, bp60_status()], &cancel);

    assert_eq!(
        drive.initialize(BP60).unwrap(),
        LgInitOutcome::AlreadyActive(BP60)
    );
    drive.assert_prefix(3);
}

#[test]
fn active_wh16_resident_does_not_depend_on_an_available_cold_bundle() {
    let cancel = AtomicBool::new(false);
    let [inquiry, date] = identity_responses(
        b"HL-DT-STBD-RE  WH16NS60 1.03NM00600",
        b"212005081010  \0\0",
    );
    // Signature from the physical Wh16Ns60V103Nm00600 session after reopening the drive.
    let mut status = vec![0; 64];
    status[..4].copy_from_slice(&[0x66, 0xe1, 0x15, 0x9d]);
    status[12..20].copy_from_slice(b"MMkvLbDr");
    let mut drive = Replay::new([inquiry, date, good_read(status)], &cancel);
    let profile = LgProfile::Wh16Ns60V103Nm00600;
    let outcome = super::initialize_lg_with(
        &mut drive,
        profile,
        &cancel,
        std::time::Duration::ZERO,
        || Err::<super::PreparedLgRuntime, _>(LgProfileError::PayloadMismatch { id: profile.id() }),
    )
    .unwrap();
    assert_eq!(outcome, LgInitOutcome::AlreadyActive(profile));
    assert_eq!(drive.commands.len(), 3);
}

#[test]
fn inactive_lg_with_a_bad_bundle_stops_before_the_first_write() {
    let cancel = AtomicBool::new(false);
    let [inquiry, date] = bp60_identity();
    let mut drive = Replay::new([inquiry, date, check_condition(64)], &cancel);
    let result =
        super::initialize_lg_with(&mut drive, BP60, &cancel, std::time::Duration::ZERO, || {
            Err::<super::PreparedLgRuntime, _>(LgProfileError::PayloadMismatch { id: BP60.id() })
        });
    assert!(matches!(
        result,
        Err(LgInitError::Profile(LgProfileError::PayloadMismatch { .. }))
    ));
    drive.assert_prefix(3);
}

#[test]
fn rejects_an_unrecognized_firmware_date_before_any_vendor_command() {
    let cancel = AtomicBool::new(false);
    let mut identity = bp60_identity();
    identity[1].data[23] = b'6';
    let mut drive = Replay::new(identity, &cancel);

    assert!(matches!(
        drive.initialize(BP60),
        Err(LgInitError::Profile(LgProfileError::UnsupportedFirmware))
    ));
    drive.assert_prefix(2);
}

#[test]
fn rejects_prepared_runtime_for_a_different_profile_before_any_vendor_command() {
    let cancel = AtomicBool::new(false);
    let mut drive = Replay::new(bp60_identity(), &cancel);

    assert!(matches!(
        drive.initialize(WH16),
        Err(LgInitError::ProfileMismatch)
    ));
    drive.assert_prefix(2);
}

#[test]
fn rejects_short_received_data_even_with_zero_residual_and_full_transfer_count() {
    for (index, step) in [(0, LgInitStep::Inquiry), (5, LgInitStep::VerifyFirst)] {
        let cancel = AtomicBool::new(false);
        let mut responses = cold_responses();
        responses[index].data.pop();
        let mut drive = Replay::new(responses, &cancel);

        assert!(
            matches!(drive.initialize(BP60), Err(LgInitError::CompletionRejected { step: failed }) if failed == step)
        );
        drive.assert_prefix(index + 1);
    }
}

#[test]
fn rejects_short_or_uncertain_upload_without_probing_or_retrying() {
    for (transferred, residual) in [(1887, 1), (1887, 0), (1888, 1), (0, 0)] {
        let cancel = AtomicBool::new(false);
        let mut responses = cold_responses();
        responses[3].transferred = transferred;
        responses[3].residual = residual;
        let mut drive = Replay::new(responses, &cancel);

        assert!(matches!(
            drive.initialize(BP60),
            Err(LgInitError::CompletionRejected {
                step: LgInitStep::Upload
            })
        ));
        drive.assert_prefix(4);
    }
}

#[test]
fn rejects_unexpected_deferred_and_truncated_sense_before_writing() {
    let mut wrong_asc = check_condition(64).sense;
    wrong_asc[12] = 0x26;
    let mut deferred_fixed = check_condition(64).sense;
    deferred_fixed[0] = 0x71;
    let mut truncated_fixed = check_condition(64).sense;
    truncated_fixed.truncate(14);
    let deferred_descriptor = vec![0x73, 5, 0x24, 0, 0, 0, 0, 0];
    let truncated_descriptor = vec![0x72, 5, 0x24, 0, 0, 0, 0, 4];
    for sense in [
        wrong_asc,
        deferred_fixed,
        truncated_fixed,
        deferred_descriptor,
        truncated_descriptor,
    ] {
        let cancel = AtomicBool::new(false);
        let mut responses = cold_responses();
        responses[2].sense = sense;
        let mut drive = Replay::new(responses, &cancel);

        assert!(matches!(
            drive.initialize(BP60),
            Err(LgInitError::CompletionRejected {
                step: LgInitStep::InitialStatus
            })
        ));
        drive.assert_prefix(3);
    }
}

#[test]
fn rejects_an_unexpected_probe_completion_before_verifying() {
    let cancel = AtomicBool::new(false);
    let mut responses = cold_responses();
    responses[4] = good_read(vec![0; 4]);
    let mut drive = Replay::new(responses, &cancel);

    assert!(matches!(
        drive.initialize(BP60),
        Err(LgInitError::CompletionRejected {
            step: LgInitStep::Probe
        })
    ));
    drive.assert_prefix(5);
}

#[test]
fn rejects_an_active_reply_with_another_firmwares_status_word() {
    let cancel = AtomicBool::new(false);
    let mut responses = cold_responses();
    responses[2] = bp60_status();
    responses[2].data[..4].copy_from_slice(&[0xc0, 0xab, 0x26, 0x9e]);
    let mut drive = Replay::new(responses, &cancel);

    assert!(matches!(
        drive.initialize(BP60),
        Err(LgInitError::RuntimeStatusMismatch {
            step: LgInitStep::InitialStatus
        })
    ));
    drive.assert_prefix(3);
}

#[test]
fn rejects_a_bad_second_verification_after_a_good_first_reply() {
    let cancel = AtomicBool::new(false);
    let mut responses = cold_responses();
    responses[6].data[16] ^= 1;
    let mut drive = Replay::new(responses, &cancel);

    assert!(matches!(
        drive.initialize(BP60),
        Err(LgInitError::RuntimeStatusMismatch {
            step: LgInitStep::VerifySecond
        })
    ));
    drive.assert_prefix(7);
}

#[test]
fn rejects_host_and_driver_errors_on_expected_sense_and_good_completions() {
    for (index, step) in [(2, LgInitStep::InitialStatus), (3, LgInitStep::Upload)] {
        for (host_status, driver_status) in [(1, 0), (0, 4)] {
            let cancel = AtomicBool::new(false);
            let mut responses = cold_responses();
            responses[index].host_status = host_status;
            responses[index].driver_status = driver_status;
            let mut drive = Replay::new(responses, &cancel);

            assert!(
                matches!(drive.initialize(BP60), Err(LgInitError::CompletionRejected { step: failed }) if failed == step)
            );
            drive.assert_prefix(index + 1);
        }
    }
}

#[test]
fn cancellation_before_inquiry_sends_nothing() {
    let cancel = AtomicBool::new(true);
    let mut drive = Replay::new(cold_responses(), &cancel);

    assert!(matches!(
        drive.initialize(BP60),
        Err(LgInitError::Cancelled {
            step: LgInitStep::Inquiry
        })
    ));
    drive.assert_prefix(0);
}

#[test]
fn cancellation_stops_before_the_next_command_and_during_the_final_reply() {
    for (calls, step) in [
        (3, LgInitStep::InitialStatus),
        (4, LgInitStep::Upload),
        (7, LgInitStep::VerifySecond),
    ] {
        let cancel = AtomicBool::new(false);
        let mut drive = Replay::new(cold_responses(), &cancel);
        drive.cancel_during_call = Some(calls);

        assert!(
            matches!(drive.initialize(BP60), Err(LgInitError::Cancelled { step: cancelled }) if cancelled == step)
        );
        drive.assert_prefix(calls);
    }
}

#[test]
fn transport_error_during_upload_returns_source_and_sends_no_more_commands() {
    let cancel = AtomicBool::new(false);
    let mut drive = Replay::new(cold_responses(), &cancel);
    drive.responses[3] = Err(io::Error::new(
        io::ErrorKind::BrokenPipe,
        "device disconnected",
    ));

    assert!(
        matches!(drive.initialize(BP60), Err(LgInitError::Transport { step: LgInitStep::Upload, source }) if source.kind() == io::ErrorKind::BrokenPipe)
    );
    drive.assert_prefix(4);
}

#[test]
fn wh16ns60_103_selects_patched_build_and_rejects_stock_build() {
    let cancel = AtomicBool::new(false);
    let identity = identity_responses(
        b"HL-DT-STBD-RE  WH16NS60 1.03NM00600",
        b"212005081010  \0\0",
    );
    let mut drive = Replay::new(identity, &cancel);
    assert_eq!(
        identify_lg_device(&mut drive, &cancel).unwrap(),
        LgProfile::Wh16Ns60V103Nm00600
    );

    let identity = identity_responses(
        b"HL-DT-STBD-RE  WH16NS60 1.03N000600",
        b"212005081010  \0\0",
    );
    let mut drive = Replay::new(identity, &cancel);
    let runtime = synthetic_runtime(LgProfile::Wh16Ns60V103Nm00600, &test_upload());
    assert!(matches!(
        initialize_lg(&mut drive, &runtime, &cancel),
        Err(LgInitError::Profile(
            LgProfileError::FirmwareUpgradeRequired
        ))
    ));
    assert_eq!(drive.commands.len(), 2);
}

#[test]
fn invalid_firmware_build_code_is_rejected_before_vendor_commands() {
    let cancel = AtomicBool::new(false);
    let mut identity = identity_responses(
        b"HL-DT-STBD-RE  WH16NS60 1.03NM00600",
        b"212005081010  \0\0",
    );
    identity[0].data[37..39].copy_from_slice(b"FZ");
    let mut drive = Replay::new(identity, &cancel);
    let runtime = synthetic_runtime(LgProfile::Wh16Ns60V103Nm00600, &test_upload());
    assert!(matches!(
        initialize_lg(&mut drive, &runtime, &cancel),
        Err(LgInitError::Profile(LgProfileError::UnsupportedFirmware))
    ));
    assert_eq!(drive.commands.len(), 2);
}

#[test]
fn non_uhd_and_pre_crossflash_identities_are_not_admitted_by_the_uhd_catalog() {
    for (identity, date) in [
        (
            b"HL-DT-STBD-RE  WH16NS40 1.00N1A12A1",
            b"211304041441  \0\0",
        ),
        (
            b"HL-DT-STBD-RE BP50NB40  1.03NM00800",
            b"212005070917  \0\0",
        ),
        (
            b"HL-DT-STBD-RE BU50N     1.00NM00100",
            b"211711211006  \0\0",
        ),
    ] {
        let cancel = AtomicBool::new(false);
        let mut drive = Replay::new(identity_responses(identity, date), &cancel);
        assert!(matches!(
            identify_lg_device(&mut drive, &cancel),
            Err(LgInitError::Profile(LgProfileError::UnsupportedFirmware))
        ));
        assert_eq!(drive.commands.len(), 2);
    }
}

fn bw16_status() -> ScsiResponse {
    let mut status = vec![0; 64];
    // BW16D1HT 3.02's independently decoded status constants, not a live capture.
    status[..4].copy_from_slice(&[0x22, 0xa0, 0xbe, 0x7d]);
    status[12..20].copy_from_slice(&[0x4d, 0x4d, 0x6b, 0x76, 0x4c, 0x62, 0x44, 0x72]);
    good_read(status)
}

fn bw16_responses(status: ScsiResponse) -> [ScsiResponse; 3] {
    let [inquiry, date] = identity_responses(
        b"ASUS    BW-16D1HT       3.02W000800",
        b"211711241413  \0\0",
    );
    [inquiry, date, status]
}

#[test]
fn every_inactive_stock_build_stops_after_three_reads_without_resolving_a_runtime() {
    let cancel = AtomicBool::new(false);
    let mut checked = 0;
    for profile in LgProfile::ALL {
        let selector = profile.selector();
        // Identify stock builds by the catalog's build code, independently of protocol dispatch.
        if selector[32] != b'0' {
            continue;
        }
        let [inquiry, date] = identity_responses(&selector[3..38], &selector[38..]);
        let mut drive = Replay::new([inquiry, date, check_condition(64)], &cancel);
        let result = super::initialize_lg_with::<_, super::PreparedLgRuntime>(
            &mut drive,
            profile,
            &cancel,
            std::time::Duration::ZERO,
            || panic!("unexpected runtime lookup for {}", profile.id()),
        );
        assert!(
            matches!(
                result,
                Err(LgInitError::Profile(LgProfileError::RuntimeUnavailable { id })) if id == profile.id()
            ),
            "{}",
            profile.id()
        );
        assert_eq!(
            drive.commands,
            [
                (vec![0x12, 0, 0, 0, 96, 0], Transfer::Read(96)),
                (
                    vec![0x46, 0, 1, 0x0c, 0, 0, 0, 0, 28, 0],
                    Transfer::Read(28)
                ),
                (
                    vec![0x3c, 2, 0x77, 0, 0, 0, 0, 0, 64, 0],
                    Transfer::Read(64)
                ),
            ]
        );
        checked += 1;
    }
    assert_eq!(checked, 34);
}

#[test]
fn stock_status_errors_are_not_treated_as_missing_runtimes() {
    for (scsi, host, driver) in [(2, 1, 0), (2, 0, 4), (8, 0, 0)] {
        let cancel = AtomicBool::new(false);
        let mut status = check_condition(64);
        status.scsi_status = scsi;
        status.host_status = host;
        status.driver_status = driver;
        let mut drive = Replay::new(bw16_responses(status), &cancel);
        assert!(matches!(
            super::initialize_bundled_lg(&mut drive, BW16, &cancel),
            Err(LgInitError::CompletionRejected {
                step: LgInitStep::InitialStatus
            })
        ));
    }
}

#[test]
fn stock_firmware_rejects_a_different_active_runtime() {
    let cancel = AtomicBool::new(false);
    let mut drive = Replay::new(bw16_responses(bp60_status()), &cancel);
    assert!(matches!(
        super::initialize_bundled_lg(&mut drive, BW16, &cancel),
        Err(LgInitError::RuntimeStatusMismatch {
            step: LgInitStep::InitialStatus
        })
    ));
}

#[test]
fn active_stock_runtime_prepares_media_without_an_upload() {
    let cancel = AtomicBool::new(false);
    let mut replies = Vec::from(bw16_responses(bw16_status()));
    replies.extend(bw16_responses(bw16_status()));
    replies.extend(media_responses());
    let mut drive = Replay::new(replies, &cancel);
    assert_eq!(
        super::initialize_bundled_lg(&mut drive, BW16, &cancel).unwrap(),
        LgInitOutcome::AlreadyActive(BW16)
    );
    super::prepare_active_lg_read(&mut drive, BW16, &cancel).unwrap();
    assert!(drive
        .commands
        .iter()
        .all(|(_, transfer)| matches!(transfer, Transfer::Read(_))));
    assert_eq!(
        drive.commands[7],
        (
            vec![0x3c, 2, 0x77, 0x12, 2, 0, 0, 0, 4, 0],
            Transfer::Read(4)
        )
    );
    for (index, lba) in [0u32, 512, 0, 0].iter().enumerate() {
        assert_eq!(&drive.commands[index + 8].0[2..6], &lba.to_be_bytes());
        assert_eq!(drive.commands[index + 8].0[1], 8);
    }
}

#[test]
fn activation_requires_two_consecutive_matches_after_an_interrupted_poll() {
    for interruption in [
        Ok(check_condition(64)),
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "device reset")),
    ] {
        let cancel = AtomicBool::new(false);
        let mut drive = Replay::new(cold_responses(), &cancel);
        drive.responses.insert(6, interruption);
        drive.responses.push_back(Ok(bp60_status()));
        let outcome =
            super::initialize_lg_with(&mut drive, BP60, &cancel, std::time::Duration::ZERO, || {
                Ok(synthetic_runtime(BP60, &test_upload()))
            });
        assert!(matches!(outcome, Ok(LgInitOutcome::Activated(BP60))));
        assert_eq!(drive.commands.len(), 9);
        assert!(drive.commands[5..]
            .iter()
            .all(|command| command == &drive.commands[2]));
    }
}
