use super::*;
use std::io;
use std::time::Duration;

fn response(data: Vec<u8>, transferred: usize) -> ScsiResponse {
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

struct OneCall<'a> {
    calls: usize,
    cancel_after: Option<&'a AtomicBool>,
    fail: bool,
}
impl ScsiTransport for OneCall<'_> {
    type Error = io::Error;
    fn execute(&mut self, request: ScsiRequest<'_>) -> Result<ScsiResponse, Self::Error> {
        self.calls += 1;
        assert_eq!(request.timeout, Duration::from_secs(30));
        if let Some(cancel) = self.cancel_after {
            cancel.store(true, Ordering::Release);
        }
        if self.fail {
            return Err(io::Error::other("injected transport failure"));
        }
        match request.transfer {
            DataTransfer::Read(size) => Ok(response(vec![0; size], size)),
            DataTransfer::Write(bytes) => Ok(response(vec![], bytes.len())),
        }
    }
}

#[test]
fn completion_rejects_each_native_error_and_independent_length_channel() {
    for mutation in 0..7 {
        let mut value = response(vec![0; 32], 32);
        match mutation {
            0 => value.scsi_status = 2,
            1 => value.host_status = 1,
            2 => value.driver_status = 8,
            3 => value.residual = 1,
            4 => value.transferred = 31,
            5 => value.data.pop().map(|_| ()).unwrap(),
            _ => value.data.push(0),
        }
        assert!(matches!(
            require_good::<io::Error>(&value, PioneerInitStep::VerifyStatus, 32, 32),
            Err(PioneerInitError::CompletionRejected {
                step: PioneerInitStep::VerifyStatus,
                ..
            })
        ));
    }
    // A zero residual cannot excuse a short write, nor can returned bytes count as an outgoing transfer.
    assert!(!good(&response(vec![], 1279), 1280, 0));
    assert!(!good(&response(vec![1], 1280), 1280, 0));
}

#[test]
fn sample_mapping_requires_current_complete_sense_and_exact_failure_accounting() {
    let mut fixed = vec![0; 18];
    fixed[0] = 0x70;
    fixed[2] = 5;
    fixed[7] = 10;
    fixed[12] = 0x24;
    let descriptor = vec![0x72, 5, 0x24, 0, 0, 0, 0, 0];
    for sense in [fixed, descriptor] {
        let mut failure = response(vec![], 0);
        failure.scsi_status = 2;
        failure.residual = 164;
        failure.sense = sense;
        assert!(expected_sample_failure(&failure));
        failure.driver_status = 8;
        assert!(expected_sample_failure(&failure));
        for mutation in 0..10 {
            let mut value = response(vec![], 0);
            value.scsi_status = 2;
            value.residual = 164;
            value.sense = failure.sense.clone();
            match mutation {
                0 => value.scsi_status = 0,
                1 => value.host_status = 1,
                2 => value.driver_status = 1,
                3 => value.transferred = 1,
                4 => value.residual = 163,
                5 => value.data.push(0),
                6 => value.sense[0] += 1, // deferred sense must not authorize mapping
                7 => {
                    value.sense.pop();
                }
                8 => value.sense[7] = 255,
                _ => {
                    let offset = if value.sense[0] == 0x70 { 12 } else { 2 };
                    value.sense[offset] = 0x26;
                }
            }
            assert!(!expected_sample_failure(&value), "mutation {mutation}");
        }
    }
}

#[test]
fn cancellation_before_and_after_a_write_never_retries() {
    for before in [true, false] {
        let cancel = AtomicBool::new(before);
        let mut transport = OneCall {
            calls: 0,
            cancel_after: Some(&cancel),
            fail: false,
        };
        let result = send(
            &mut transport,
            &cancel,
            PioneerInitStep::Upload,
            UPLOAD,
            DataTransfer::Write(&[0; 1280]),
        );
        assert!(matches!(
            result,
            Err(PioneerInitError::Cancelled {
                step: PioneerInitStep::Upload
            })
        ));
        assert_eq!(transport.calls, usize::from(!before));
    }
}

#[test]
fn cancelled_initializer_never_begins_identity_or_upload() {
    let cancel = AtomicBool::new(true);
    let mut transport = OneCall {
        calls: 0,
        cancel_after: None,
        fail: false,
    };
    let runtime = catalog::PreparedCatalogPayloads::from_unpinned(
        catalog::by_id("bd-rw-bdr-xs08u-1.03-ed7b7f59").unwrap(),
        vec![0; 1280],
        vec![0; 1840],
        vec![0; 4],
    )
    .unwrap();
    assert!(matches!(
        catalog::initialize(&mut transport, &runtime, &cancel),
        Err(PioneerInitError::Cancelled {
            step: PioneerInitStep::Inquiry
        })
    ));
    assert_eq!(transport.calls, 0);
}

#[test]
fn read_propagates_transport_failure_without_retry() {
    let cancel = AtomicBool::new(false);
    let mut transport = OneCall {
        calls: 0,
        cancel_after: None,
        fail: true,
    };
    assert!(matches!(
        read(
            &mut transport,
            &cancel,
            PioneerInitStep::VerifyState,
            STATE,
            4
        ),
        Err(PioneerInitError::Transport {
            step: PioneerInitStep::VerifyState,
            ..
        })
    ));
    assert_eq!(transport.calls, 1);
}

#[test]
fn mode_select_accepts_only_expected_sense_and_consistent_endpoint_accounting() {
    for sense in [vec![0x72, 5, 0x26, 0, 0, 0, 0, 0], {
        let mut fixed = vec![0; 18];
        fixed[0] = 0x70;
        fixed[2] = 5;
        fixed[7] = 10;
        fixed[12] = 0x26;
        fixed
    }] {
        for (transferred, residual) in [(1248, 0), (0, 1248)] {
            for driver in [0, 8] {
                let mut expected = response(vec![], transferred);
                expected.residual = residual;
                expected.scsi_status = 2;
                expected.sense = sense.clone();
                expected.driver_status = driver;
                assert!(expected_mode_select_completion(&expected, 1248));
            }
            for mutation in 0..12 {
                let mut r = response(vec![], transferred);
                r.residual = residual;
                r.scsi_status = 2;
                r.sense = sense.clone();
                match mutation {
                    0 => r.scsi_status = 0,
                    1 => r.host_status = 1,
                    2 => r.driver_status = 1,
                    3 => {
                        r.transferred = 0;
                        r.residual = 0;
                    }
                    4 => {
                        r.transferred = 1248;
                        r.residual = 1248;
                    }
                    5 => {
                        r.transferred = 1;
                        r.residual = 1247;
                    }
                    6 => {
                        r.transferred = 1247;
                        r.residual = 1;
                    }
                    7 => r.data.push(0),
                    8 => r.sense[0] += 1,
                    9 => {
                        r.sense.pop();
                    }
                    10 => {
                        r.transferred = 1249;
                        r.residual = 0;
                    }
                    _ => {
                        let asc = if r.sense[0] == 0x70 { 12 } else { 2 };
                        r.sense[asc] = 0x24;
                    }
                }
                assert!(
                    !expected_mode_select_completion(&r, 1248),
                    "accounting {transferred}/{residual} mutation {mutation}"
                );
            }
        }
    }
}
