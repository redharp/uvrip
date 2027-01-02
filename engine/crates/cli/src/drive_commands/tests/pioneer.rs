use super::*;
use sha2::{Digest, Sha256};

struct Fixture {
    id: &'static str,
    label: &'static [u8; 28],
    date: &'static [u8; 12],
    platform: &'static [u8; 8],
    destination: &'static [u8; 8],
    sample: &'static str,
    hashes: [&'static str; 3],
    descriptor: u32,
    descriptor_offset: usize,
}

// Nonserial fingerprint fields and transfer hashes from the preserved K/N/I
// physical-test native.txt logs, respectively 13e8451c, 98b046b0 and 3b99365b.
const FIXTURES: &[Fixture] = &[
    Fixture {
        id: "bdr-s12u-1.02-adef0f17",
        descriptor: 0x00dc_4e40,
        descriptor_offset: 0,
        label: b"PIONEER BD-RW   BDR-S12U1.02",
        date: b" 22/03/07   ", platform: b"SAT 8F01", destination: b"ID43    ",
        sample: "00553d3e00553d3e00553d3e00553d3e00553d3e00553d3e0055320c00553d3e00553d3e00553d3e00553d3e00553d3e00553d3e00553d3e00553d3e00553d0200553d2600553d0e00553d1a00553d3200553d3e00553d5200553d5a00553d6200553d3e00553d3e00553d4600553d3e00553d3e00553d3e00553d3e00553d3e00553d3e00553c9200553c8a00553c9e00553ca600553cd600553ce200553cea00553cf6",
        hashes: ["4c6938d226d03dad9d911cd372d5535899ab029a88557f49bcae37e01cbb45e9", "ddae5cccfeb5854051233f1293e88f74810ed86642ccfd627ef9f945ec885b26", "4cb44e2762de2ffa06edcc4b84b62e385a5a63247cb9ce4bae4ab9c2ee18706a"],
    },
    Fixture {
        id: "bdr-xd08u-1.01-ad7e8c3a",
        descriptor: 0x00dc_4e10,
        descriptor_offset: 6,
        label: b"PIONEER BD-RW  BDR-XD08U1.01",
        date: b" 22/10/11   ", platform: b"SAT 9331", destination: b"ID05    ",
        sample: "00551e2600551e2600551e2600551e2600551e2600551e26005512f000551e2600551e2600551e2600551e2600551e2600551e2600551e2600551e2600551dea00551e0e00551df600551e0200551e1a00551e2600551e3a00551e4600551e5200551e2600551e2600551e2e00551e2600551e2600551e2600551e2600551e2600551e2600551d7600551d6e00551d8200551d8e00551dbe00551dca00551dd200551dde",
        hashes: ["a4d7be61eddf7c031809cf76d61088d4056f4f9c1987f65cd4820db3b9a964ba", "064ad62c2b1791c83274c5ddc25a7f95b0dc15719b51b3e86a8fddc8e06fb5c9", "163c051eec6fa8be404b054ebb8c3e910602b3c61b3cb50e970d0bc6338a6697"],
    },
    Fixture {
        id: "bdr-ud04-1.14-bdef6e7a",
        descriptor: 0x00dc_4f00,
        descriptor_offset: 0,
        label: b"PIONEER BD-RW   BDR-UD041.14",
        date: b" 20/06/15   ", platform: b"SAT 8A10", destination: b"GENERAL ",
        sample: "00552696005526960055269600552696005526960055269600551b7400552696005526960055269600552696005526960055269600552696005526960055265a0055267e00552666005526720055268a00552696005526aa005526b6005526c200552696005526960055269e005526960055269600552696005526960055269600552696005525e6005525de005525f2005525fe0055262e0055263a005526420055264e",
        hashes: ["20badad4edde19b39e2fa76bd81aa0c290b36e6e4e257957e2d79650e5e6f82c", "ea3cf7dd08243c1ba63207a62d12accd38d3d2b35c4fe47c77373a6ad4b21607", "e0fb953c800508047f7ecd5904984c4e2af7011a583a911ff8d1bb72fed819bd"],
    },
];

fn sample(fixture: &Fixture) -> Vec<u8> {
    fixture
        .sample
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

struct PioneerDrive<'a> {
    fixture: &'a Fixture,
    writes: &'a mut Vec<String>,
    commands: &'a mut Vec<Vec<u8>>,
    bad_status: bool,
    changed_selector: bool,
    initial_descriptor: Option<u32>,
    disc_reply: [u8; 4],
    pending_ua_reset: bool,
}

/// Reply words sent by the source warm program (`warm.S`) to `3C 02 77 12`.
const DISC_SUCCEEDED: [u8; 4] = [0xaa, 0x0b, 0xe0, 0xff];
const DISC_FAILED: [u8; 4] = [0xbe, 0xfa, 0x10, 0xed];

impl<'a> PioneerDrive<'a> {
    fn new(
        fixture: &'a Fixture,
        writes: &'a mut Vec<String>,
        commands: &'a mut Vec<Vec<u8>>,
    ) -> Self {
        Self {
            fixture,
            writes,
            commands,
            bad_status: false,
            changed_selector: false,
            initial_descriptor: None,
            disc_reply: DISC_SUCCEEDED,
            pending_ua_reset: false,
        }
    }
}

fn ua_reset_response(transfer: DataTransfer<'_>) -> ScsiResponse {
    let mut sense = vec![0u8; 18];
    sense[0] = 0x70;
    sense[2] = 0x06;
    sense[7] = 10;
    sense[12] = 0x29;
    let residual = match transfer {
        DataTransfer::Read(n) => n,
        DataTransfer::Write(b) => b.len(),
    };
    ScsiResponse {
        data: vec![],
        sense,
        scsi_status: 2,
        host_status: 0,
        driver_status: 8,
        transferred: 0,
        residual,
    }
}

impl ScsiTransport for PioneerDrive<'_> {
    type Error = io::Error;

    fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
        self.commands.push(request.cdb.to_vec());
        if self.pending_ua_reset && request.cdb[0] != 0x12 {
            self.pending_ua_reset = false;
            return Ok(ua_reset_response(request.transfer));
        }
        let entry = catalog::by_id(self.fixture.id).unwrap();
        let protocol = &entry.protocol;
        match request.transfer {
            DataTransfer::Write(bytes) => {
                assert!(!bytes.is_empty(), "speed 3 requires no speed mutation");
                let index = self.writes.len();
                assert!(index < 3, "unexpected extra upload");
                self.writes.push(format!("{:x}", Sha256::digest(bytes)));
                let mut response = good_response(vec![]);
                response.transferred = bytes.len();
                if index == 1 {
                    assert_eq!(request.cdb, protocol.trigger_cdb);
                } else {
                    assert_eq!(request.cdb[0], 0x55);
                    response.scsi_status = 2;
                    response.sense = vec![0x72, 5, 0x26, 0, 0, 0, 0, 0];
                }
                Ok(response)
            }
            DataTransfer::Read(size) => {
                let mut data = vec![0; size];
                match (request.cdb[0], size) {
                    (0x12, 96) => {
                        data[0] = 5;
                        data[4] = 91;
                        data[8..36].copy_from_slice(self.fixture.label);
                        data[36..48].copy_from_slice(self.fixture.date);
                    }
                    (0x3c, 48) if request.cdb[2] == 0xf1 => {
                        data[..16].copy_from_slice(b"TEST-SERIAL-0001");
                        data[16..24].copy_from_slice(self.fixture.platform);
                        data[32..40].copy_from_slice(self.fixture.destination);
                    }
                    (0x3c, 164) => {
                        data = sample(self.fixture);
                        if self.changed_selector {
                            data[163] ^= 1;
                        }
                    }
                    (0x3c, 16) => {
                        assert_eq!(request.cdb, protocol.state_cdb);
                        if self.writes.is_empty() && self.initial_descriptor.is_none() {
                            if let catalog::StateRule::ByteNot { index, value } =
                                protocol.state_rule
                            {
                                data[index] = value;
                            } else {
                                panic!("expected MODE SELECT state layout");
                            }
                        } else {
                            let offset = self.fixture.descriptor_offset;
                            let descriptor =
                                self.initial_descriptor.unwrap_or(self.fixture.descriptor);
                            data[offset..offset + 4].copy_from_slice(&descriptor.to_be_bytes());
                        }
                    }
                    (0x3c, 32) => {
                        assert_eq!(request.cdb, protocol.status_cdb);
                        let signature = protocol.status_words[0] ^ u32::from(self.bad_status);
                        data[..4].copy_from_slice(&signature.to_le_bytes());
                        data[12..16].copy_from_slice(&protocol.status_words[1].to_le_bytes());
                        data[16..20].copy_from_slice(&protocol.status_words[2].to_le_bytes());
                    }
                    (0, 0) => assert_eq!(request.cdb, [0; 6]),
                    (0x3c, 256) => data[3] = 3,
                    (0xad, 32) => {
                        data[1] = 30;
                        data[4..7].copy_from_slice(b"DI\x01");
                        data[12..15].copy_from_slice(b"BDO");
                        data[16] = 1;
                    }
                    (0x3c, 4) => {
                        assert_eq!(request.cdb[..4], [0x3c, 2, 0x77, 0x12]);
                        data.copy_from_slice(&self.disc_reply);
                    }
                    (0x28, 2048) => (),
                    _ => panic!("unexpected command: {:x?}", request.cdb),
                }
                Ok(good_response(data))
            }
        }
    }
}

#[test]
fn init_and_rip_upload_the_matching_programs() {
    for fixture in FIXTURES {
        for rip in [false, true] {
            let (mut writes, mut commands, mut output) = (vec![], vec![], vec![]);
            let cancel = CancelToken::new();
            let drive = PioneerDrive::new(fixture, &mut writes, &mut commands);
            let open = move |_: &str, access| {
                assert_eq!(access, AccessMode::ReadWrite);
                Ok(drive)
            };
            if rip {
                assert_eq!(
                    prepare_optical_drive_for_rip_with("F:", &cancel, open).unwrap(),
                    DrivePreparation::PreparedPioneer
                );
            } else {
                let options =
                    parse_options(&["--device", "F:", "--json", "--prepare-read"], true).unwrap();
                run_with(&options, &mut output, &cancel, open).unwrap();
                let report = frames(&output).pop().unwrap();
                assert_eq!(report["profile"], fixture.id);
                assert_eq!(report["read_setup_completed"], true);
            }
            assert_eq!(writes, fixture.hashes);
            assert_eq!(
                commands.iter().map(|cdb| cdb[0]).collect::<Vec<_>>(),
                [
                    0x12, 0x12, 0x3c, 0x3c, 0x3c, 0x55, 0x3b, 0x3c, 0x3c, 0, 0x3c, 0x3c, 0xad,
                    0x55, 0x3c, 0x28, 0x28, 0x28, 0x28
                ]
            );
        }
    }
}

#[test]
fn wrong_runtime_status_stops_media_setup() {
    for fixture in FIXTURES {
        let (mut writes, mut commands) = (vec![], vec![]);
        let options = parse_options(&["--device", "F:", "--json", "--prepare-read"], true).unwrap();
        let error = run_with(&options, &mut Vec::new(), &CancelToken::new(), |_, _| {
            Ok(PioneerDrive {
                bad_status: true,
                ..PioneerDrive::new(fixture, &mut writes, &mut commands)
            })
        })
        .unwrap_err();
        assert_eq!(error.error_code(), "drive_runtime_status_mismatch");
        assert_eq!(writes, fixture.hashes[..2]);
        assert_eq!(
            commands.iter().map(|cdb| cdb[0]).collect::<Vec<_>>(),
            [0x12, 0x12, 0x3c, 0x3c, 0x3c, 0x55, 0x3b, 0x3c]
        );
    }
}

#[test]
fn changed_firmware_sample_stops_upload() {
    for fixture in FIXTURES {
        let (mut writes, mut commands) = (vec![], vec![]);
        let options = parse_options(&["--device", "F:", "--json"], true).unwrap();
        let error = run_with(&options, &mut Vec::new(), &CancelToken::new(), |_, _| {
            Ok(PioneerDrive {
                changed_selector: true,
                ..PioneerDrive::new(fixture, &mut writes, &mut commands)
            })
        })
        .unwrap_err();
        assert_eq!(error.error_code(), "drive_identity_rejected");
        assert_eq!(writes, [] as [String; 0]);
        assert_eq!(
            commands.iter().map(|cdb| cdb[0]).collect::<Vec<_>>(),
            [0x12, 0x12, 0x3c, 0x3c]
        );
    }
}

/// Collects the names of diagnostic events emitted on this thread.
#[derive(Default)]
struct EventNames(std::sync::Mutex<Vec<&'static str>>);

impl uvrip_diag::Sink for EventNames {
    fn record(&self, event: &uvrip_diag::Event) {
        self.0.lock().unwrap().push(event.name);
    }
}

fn check_active_resident(disc_reply: [u8; 4]) {
    for fixture in FIXTURES {
        for rip in [false, true] {
            let (mut writes, mut commands, mut output) = (vec![], vec![], vec![]);
            let cancel = CancelToken::new();
            let drive = PioneerDrive {
                initial_descriptor: Some(fixture.descriptor),
                disc_reply,
                ..PioneerDrive::new(fixture, &mut writes, &mut commands)
            };
            let open = move |_: &str, access| {
                assert_eq!(access, AccessMode::ReadWrite);
                Ok(drive)
            };
            let events = std::sync::Arc::new(EventNames::default());
            let guard = uvrip_diag::install(events.clone());
            if rip {
                assert_eq!(
                    prepare_optical_drive_for_rip_with("F:", &cancel, open).unwrap(),
                    DrivePreparation::PreparedPioneer
                );
            } else {
                let options =
                    parse_options(&["--device", "F:", "--json", "--prepare-read"], true).unwrap();
                run_with(&options, &mut output, &cancel, open).unwrap();
                let report = frames(&output).pop().unwrap();
                assert_eq!(report["outcome"], "already_active");
                assert_eq!(report["read_setup_completed"], true);
            }
            drop(guard);
            // An already active drive keeps going after a failed disc operation,
            // with a warning in the rip log.
            assert_eq!(
                events.0.lock().unwrap().contains(&"disc_operation_failed"),
                disc_reply == DISC_FAILED
            );
            assert_eq!(writes, [fixture.hashes[2]]);
            assert_eq!(
                commands.iter().map(|cdb| cdb[0]).collect::<Vec<_>>(),
                [
                    0x12, 0x12, 0x3c, 0x3c, 0x3c, 0x3c, 0, 0x3c, 0x3c, 0xad, 0x55, 0x3c, 0x28,
                    0x28, 0x28, 0x28
                ]
            );
        }
    }
}

#[test]
fn active_runtime_only_needs_the_media_setup_program() {
    check_active_resident(DISC_SUCCEEDED);
}

#[test]
fn already_active_drive_warns_and_continues_after_a_failed_disc_operation() {
    // UD04 hardware sent BEFA10ED on a repeated setup while its reads completed.
    check_active_resident(DISC_FAILED);
}

#[test]
fn another_programs_resident_stops_before_any_upload() {
    for fixture in FIXTURES {
        for rip in [false, true] {
            let (mut writes, mut commands) = (vec![], vec![]);
            let cancel = CancelToken::new();
            let drive = PioneerDrive {
                initial_descriptor: Some(fixture.descriptor + 0x1e),
                ..PioneerDrive::new(fixture, &mut writes, &mut commands)
            };
            let open = move |_: &str, _| Ok(drive);
            let error = if rip {
                prepare_optical_drive_for_rip_with("F:", &cancel, open).unwrap_err()
            } else {
                let options =
                    parse_options(&["--device", "F:", "--json", "--prepare-read"], true).unwrap();
                run_with(&options, &mut Vec::new(), &cancel, open).unwrap_err()
            };
            assert_eq!(error.error_code(), "pioneer_read_setup_failed");
            assert!(error.to_string().contains("power-cycle"), "{error}");
            assert_eq!(writes, [] as [String; 0]);
        }
    }
}

fn run_fresh_activation(
    fixture: &Fixture,
    rip: bool,
    disc_reply: [u8; 4],
) -> (EngineError, Vec<u8>) {
    let (mut writes, mut commands) = (vec![], vec![]);
    let cancel = CancelToken::new();
    let drive = PioneerDrive {
        disc_reply,
        ..PioneerDrive::new(fixture, &mut writes, &mut commands)
    };
    let open = move |_: &str, _| Ok(drive);
    let error = if rip {
        prepare_optical_drive_for_rip_with("F:", &cancel, open).unwrap_err()
    } else {
        let options = parse_options(&["--device", "F:", "--json", "--prepare-read"], true).unwrap();
        run_with(&options, &mut Vec::new(), &cancel, open).unwrap_err()
    };
    assert_eq!(writes, fixture.hashes);
    (error, commands.iter().map(|cdb| cdb[0]).collect())
}

#[test]
fn a_failed_disc_operation_right_after_activation_stops_setup() {
    for fixture in FIXTURES {
        for rip in [false, true] {
            let (error, opcodes) = run_fresh_activation(fixture, rip, DISC_FAILED);
            assert_eq!(error.error_code(), "pioneer_disc_operation_failed");
            assert!(error.to_string().contains("BEFA10ED"), "{error}");
            assert_eq!(
                opcodes,
                [
                    0x12, 0x12, 0x3c, 0x3c, 0x3c, 0x55, 0x3b, 0x3c, 0x3c, 0, 0x3c, 0x3c, 0xad,
                    0x55, 0x3c, 0x28, 0x28, 0x28, 0x28
                ]
            );
        }
    }
}

#[test]
fn unexpected_disc_reply_stops_before_refresh_reads() {
    for fixture in FIXTURES {
        for rip in [false, true] {
            let (error, opcodes) = run_fresh_activation(fixture, rip, [0; 4]);
            assert_eq!(error.error_code(), "pioneer_read_setup_failed");
            assert!(
                error
                    .to_string()
                    .contains("unexpected disc_operation reply 00000000"),
                "{error}"
            );
            assert_eq!(
                opcodes,
                [
                    0x12, 0x12, 0x3c, 0x3c, 0x3c, 0x55, 0x3b, 0x3c, 0x3c, 0, 0x3c, 0x3c, 0xad,
                    0x55, 0x3c
                ]
            );
        }
    }
}

#[test]
fn reconnect_on_already_active_ud04_absorbs_reset_ua_and_skips_futile_repeated_warm_upload() {
    // Regression: after an in-place USB bus reset (06/29/00) or reopen_for_spot where
    // bdr-ud04-1.14-bdef6e7a (Slimtype EB1 / BDR-UD04) kept our bundled resident in SRAM,
    // reprepare must absorb pending UA via TUR, verify our resident descriptor, and NOT
    // send a second warm MODE SELECT upload, 3C 02 77 12 (which returns BEFA10ED on UD04),
    // SET CD SPEED, or FUA refresh reads.
    let ud04 = FIXTURES
        .iter()
        .find(|f| f.id == "bdr-ud04-1.14-bdef6e7a")
        .expect("UD04 fixture");
    let (mut writes, mut commands) = (vec![], vec![]);
    let cancel = CancelToken::new();
    let mut drive = PioneerDrive {
        initial_descriptor: Some(ud04.descriptor),
        disc_reply: DISC_FAILED,
        pending_ua_reset: true,
        ..PioneerDrive::new(ud04, &mut writes, &mut commands)
    };
    let events = std::sync::Arc::new(EventNames::default());
    let guard = uvrip_diag::install(events.clone());
    let prep = reprepare_connected_drive(&mut drive, &cancel).unwrap();
    drop(guard);

    assert_eq!(prep, DrivePreparation::PreparedPioneer);
    assert!(
        writes.is_empty(),
        "must not send warm upload on active reconnect"
    );
    assert!(events
        .0
        .lock()
        .unwrap()
        .contains(&"pioneer_reconnect_resident_active"));
    let opcodes: Vec<u8> = commands.iter().map(|cdb| cdb[0]).collect();
    assert_eq!(
        opcodes,
        [0x00, 0x00, 0x12, 0x12, 0x3c, 0x3c, 0x3c, 0x3c, 0x3c]
    );
    assert!(
        !commands.iter().any(|cdb| cdb[0] == 0x55
            || cdb[0] == 0xbb
            || cdb[0] == 0x28
            || cdb.starts_with(&[0x3c, 2, 0x77, 0x12])),
        "unexpected warm/speed/FUA command on already-active reconnect: {commands:02x?}"
    );
}

#[test]
fn reconnect_on_power_cycled_ud04_absorbs_reset_ua_and_runs_full_cold_and_warm_setup() {
    // Regression: after a real USB power-cycle that wiped SRAM on bdr-ud04-1.14-bdef6e7a,
    // reprepare must absorb 06/29/00 UA via TUR and run full cold + warm initialization.
    let ud04 = FIXTURES
        .iter()
        .find(|f| f.id == "bdr-ud04-1.14-bdef6e7a")
        .expect("UD04 fixture");
    let (mut writes, mut commands) = (vec![], vec![]);
    let cancel = CancelToken::new();
    let mut drive = PioneerDrive {
        initial_descriptor: None,
        disc_reply: DISC_SUCCEEDED,
        pending_ua_reset: true,
        ..PioneerDrive::new(ud04, &mut writes, &mut commands)
    };
    let prep = reprepare_connected_drive(&mut drive, &cancel).unwrap();
    assert_eq!(prep, DrivePreparation::PreparedPioneer);
    assert_eq!(writes, ud04.hashes);
    assert_eq!(commands[0], [0u8; 6]);
    assert_eq!(commands[1], [0u8; 6]);

    // Cold reconnect with BEFA10ED right after activation must still fail closed.
    let (mut fail_writes, mut fail_commands) = (vec![], vec![]);
    let mut failed_drive = PioneerDrive {
        initial_descriptor: None,
        disc_reply: DISC_FAILED,
        pending_ua_reset: true,
        ..PioneerDrive::new(ud04, &mut fail_writes, &mut fail_commands)
    };
    let err = reprepare_connected_drive(&mut failed_drive, &cancel).unwrap_err();
    assert_eq!(err.error_code(), "pioneer_disc_operation_failed");
}

#[test]
fn reconnect_rejects_foreign_active_resident_on_ud04_without_writing() {
    let ud04 = FIXTURES
        .iter()
        .find(|f| f.id == "bdr-ud04-1.14-bdef6e7a")
        .expect("UD04 fixture");
    let (mut writes, mut commands) = (vec![], vec![]);
    let mut drive = PioneerDrive {
        initial_descriptor: Some(ud04.descriptor + 0x1e),
        ..PioneerDrive::new(ud04, &mut writes, &mut commands)
    };
    let err = reprepare_connected_drive(&mut drive, &CancelToken::new()).unwrap_err();
    assert_eq!(err.error_code(), "pioneer_read_setup_failed");
    assert!(err.to_string().contains("power-cycle"), "{err}");
    assert_eq!(writes, [] as [String; 0]);
}
