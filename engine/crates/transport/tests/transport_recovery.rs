//! Integration and regression tests for `uvrip-transport` exercising all 5
//! `MockOpticalTransport` fault modes, OS transfer limits, drive leases, atomic
//! `.partial` staging, storage reservations, and multi-drive rip coordination.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use uvrip_testgen::mock_transport::{
    MockOpticalTransport, ReadRequest, TransportError as MockErr, TransportFault,
};
use uvrip_transport::{
    clamp_linux_transfer, clamp_macos_transfer, clamp_windows_transfer, decode_wdk_ioctl_access,
    parse_max_hw_sectors_kb, probe_filesystem_space, probe_publication_mode,
    validate_transfer_length, AdapterLimits, CancelFlag, CoordinatorError, Crc32SectorVerifier,
    DaClaimOutcome, DaUnmountOutcome, DamageCause, DriveKey, DriveLeaseRegistry,
    ExclusiveAccessOutcome, ExtentRange, LeaseError, LeaseKind, LimitsError, MacOsAcquireError,
    MacOsAcquirePlan, MacOsAcquireStep, NoopIntegrityVerifier, OpticalReadTransport,
    PartialFileGuard, RawReadOutcome, ReadFlags, RecoveringReader, RecoveryConfig, RecoveryError,
    RecoveryMode, RipCoordinator, SenseCode, SpeedPreset, StorageError, StorageReservationTracker,
    TransportError, WdkIoctlAccess, DEFAULT_HEADROOM_BYTES, DVD_ECC_BLOCK_SECTORS,
    IOCTL_CDROM_SET_SPEED, IOCTL_SCSI_PASS_THROUGH_DIRECT, IOCTL_STORAGE_CHECK_VERIFY2,
    IOCTL_STORAGE_QUERY_PROPERTY, LINUX_UDEV_RULE, MIN_DISPLACEMENT_SEEK_SECTORS,
    OPTICAL_SECTOR_BYTES,
};

fn make_sector(lba: u32) -> [u8; OPTICAL_SECTOR_BYTES] {
    let mut buf = [0u8; OPTICAL_SECTOR_BYTES];
    let tag = lba.to_le_bytes();
    for (idx, chunk) in buf.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let mixed = lba.wrapping_mul(31).wrapping_add(idx as u32);
        *chunk = mixed.to_le_bytes();
    }
    buf[0..4].copy_from_slice(&tag);
    buf
}

fn populated_mock(total_sectors: u32) -> (MockOpticalTransport, Vec<u8>, Crc32SectorVerifier) {
    let mut mock = MockOpticalTransport::new(total_sectors);
    let mut truth = Vec::with_capacity((total_sectors as usize) * OPTICAL_SECTOR_BYTES);
    let mut crc_verifier = Crc32SectorVerifier::new();
    for lba in 0..total_sectors {
        let sector = make_sector(lba);
        mock.write_sector(lba, sector);
        truth.extend_from_slice(&sector);
        crc_verifier.insert_sector(u64::from(lba), &sector);
    }
    (mock, truth, crc_verifier)
}

/// Test adapter connecting `uvrip_testgen::mock_transport::MockOpticalTransport`
/// to `uvrip_transport::OpticalReadTransport` with optional transient healing
/// and telemetry for speed changes, seeks, resets, and identity checks.
struct MockTransportAdapter {
    faulty: MockOpticalTransport,
    clean: Option<MockOpticalTransport>,
    heal_on_fua: bool,
    heal_after_seeks: Option<usize>,
    healed: bool,
    identity_ok: bool,
    speed_history: Vec<SpeedPreset>,
    seek_history: Vec<u64>,
    single_read_lbas: Vec<u64>,
    reset_calls: usize,
    identity_checks: usize,
}

impl MockTransportAdapter {
    fn new(faulty: MockOpticalTransport) -> Self {
        Self {
            faulty,
            clean: None,
            heal_on_fua: false,
            heal_after_seeks: None,
            healed: false,
            identity_ok: true,
            speed_history: Vec::new(),
            seek_history: Vec::new(),
            single_read_lbas: Vec::new(),
            reset_calls: 0,
            identity_checks: 0,
        }
    }

    fn with_clean_backup(mut self, clean: MockOpticalTransport) -> Self {
        self.clean = Some(clean);
        self
    }

    fn with_heal_on_fua(mut self) -> Self {
        self.heal_on_fua = true;
        self
    }

    fn with_heal_after_seeks(mut self, seeks: usize) -> Self {
        self.heal_after_seeks = Some(seeks);
        self
    }

    fn with_identity_ok(mut self, ok: bool) -> Self {
        self.identity_ok = ok;
        self
    }
}

impl OpticalReadTransport for MockTransportAdapter {
    fn read_sectors(
        &mut self,
        lba: u64,
        sector_count: u32,
        flags: ReadFlags,
    ) -> Result<RawReadOutcome, TransportError> {
        if sector_count == 1 {
            self.single_read_lbas.push(lba);
        }
        if self.heal_on_fua && flags.fua {
            self.healed = true;
        }
        if let Some(threshold) = self.heal_after_seeks {
            if self.seek_history.len() >= threshold {
                self.healed = true;
            }
        }

        let req = ReadRequest {
            lba: lba as u32,
            sector_count,
            fua: flags.fua,
        };
        let active = if self.healed {
            self.clean.as_mut().unwrap_or(&mut self.faulty)
        } else {
            &mut self.faulty
        };

        match active.read_sectors(req) {
            Ok(resp) => {
                let bytes_transferred = resp.data.len();
                Ok(RawReadOutcome {
                    data: resp.data,
                    bytes_transferred,
                    csw_residual: resp.reported_residual as u32,
                })
            }
            Err(MockErr::ScsiCheckCondition(s)) => Err(TransportError::Sense(SenseCode::new(
                s.sense_key,
                s.asc,
                s.ascq,
            ))),
            Err(MockErr::OutOfRange {
                lba,
                sector_count,
                total_sectors,
            }) => Err(TransportError::Io(format!(
                "out of range {lba}..+{sector_count} > {total_sectors}"
            ))),
        }
    }

    fn set_speed(&mut self, preset: SpeedPreset) -> Result<(), TransportError> {
        self.speed_history.push(preset);
        Ok(())
    }

    fn displacement_seek(&mut self, target_lba: u64) -> Result<(), TransportError> {
        self.seek_history.push(target_lba);
        Ok(())
    }

    fn reset_handle(&mut self) -> Result<(), TransportError> {
        self.reset_calls += 1;
        self.faulty.reconfirm_volatile_state();
        Ok(())
    }

    fn verify_identity(&mut self) -> Result<bool, TransportError> {
        self.identity_checks += 1;
        Ok(self.identity_ok)
    }
}

fn unique_temp_path(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("uvrip-transport-test-{pid}-{n}-{label}.mkv"))
}

// ---------------------------------------------------------------------------
// 1. BP60 short-transfer zero-residual guard & recovery
// ---------------------------------------------------------------------------

#[test]
fn validate_transfer_length_rejects_bp60_zero_residual_short_transfer() {
    // Regression: BP60 USB bridges return fewer bytes while reporting csw_residual == 0.
    let bp60_short = RawReadOutcome {
        data: vec![0xAA; 1024],
        bytes_transferred: 1024,
        csw_residual: 0,
    };
    assert_eq!(
        validate_transfer_length(2048, &bp60_short),
        Err(TransportError::ShortTransfer {
            requested: 2048,
            actual: 1024,
            csw_residual: 0,
        })
    );

    // Regression: buffer length mismatch even if OS counter claims full length.
    let buf_mismatch = RawReadOutcome {
        data: vec![0xBB; 2048],
        bytes_transferred: 4096,
        csw_residual: 0,
    };
    assert!(matches!(
        validate_transfer_length(4096, &buf_mismatch),
        Err(TransportError::ShortTransfer {
            requested: 4096,
            actual: 2048,
            csw_residual: 0,
        })
    ));

    // Regression: non-zero CSW residual must also be rejected even if buffer is zero-padded.
    let nonzero_residual = RawReadOutcome {
        data: vec![0u8; 2048],
        bytes_transferred: 2048,
        csw_residual: 512,
    };
    assert_eq!(
        validate_transfer_length(2048, &nonzero_residual),
        Err(TransportError::ShortTransfer {
            requested: 2048,
            actual: 1536,
            csw_residual: 512,
        })
    );

    let full = RawReadOutcome {
        data: vec![0xCC; 2048],
        bytes_transferred: 2048,
        csw_residual: 0,
    };
    assert_eq!(validate_transfer_length(2048, &full), Ok(()));
}

#[test]
fn bp60_short_transfer_zero_residual_recovers_on_retry_and_fails_closed_when_persistent() {
    // Transient short transfer heals on Stage 3 FUA retry.
    let (mut faulty, truth, _) = populated_mock(128);
    let (clean, _, _) = populated_mock(128);
    faulty.inject_fault(TransportFault::ShortTransferZeroResidual {
        lba: 42,
        returned_bytes: 1024,
    });

    let adapter = MockTransportAdapter::new(faulty)
        .with_clean_backup(clean)
        .with_heal_on_fua();
    let mut reader =
        RecoveringReader::new(adapter, NoopIntegrityVerifier, RecoveryConfig::default());
    let recovered = reader
        .read_range(0, 128)
        .expect("transient BP60 short transfer should recover cleanly on retry");

    assert_eq!(recovered.data, truth);
    assert!(recovered.damage_map.is_empty());
    assert_eq!(recovered.stats.salvaged_clean_sectors, 127);
    assert_eq!(recovered.stats.recovered_sectors, 1);
    assert!(recovered.stats.fua_reads >= 1);
    assert_eq!(
        reader.transport().speed_history.last(),
        Some(&SpeedPreset::Max)
    );

    // Persistent short transfer fails closed in VerifiedFailClosed mode.
    let (mut persistent_mock, _, _) = populated_mock(128);
    persistent_mock.inject_fault(TransportFault::ShortTransferZeroResidual {
        lba: 42,
        returned_bytes: 1024,
    });
    let mut strict_reader = RecoveringReader::new(
        MockTransportAdapter::new(persistent_mock),
        NoopIntegrityVerifier,
        RecoveryConfig::default(),
    );
    let err = strict_reader
        .read_range(0, 128)
        .expect_err("persistent BP60 short transfer must fail closed");
    match err {
        RecoveryError::UnrecoverableSector {
            lba,
            sense,
            cause,
            stats,
        } => {
            assert_eq!(lba, 42);
            assert_eq!(sense, None);
            assert_eq!(
                cause,
                DamageCause::ShortTransfer {
                    requested: OPTICAL_SECTOR_BYTES,
                    actual: 1024,
                    csw_residual: 0,
                }
            );
            assert_eq!(stats.salvaged_clean_sectors, 127);
            assert_eq!(stats.retry_attempts, 5);
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
    assert_eq!(
        strict_reader.transport().speed_history.last(),
        Some(&SpeedPreset::Max)
    );
}

// ---------------------------------------------------------------------------
// 2. Silent GOOD bit-flip caught by CRC-32 verifier -> bisected -> recovered
// ---------------------------------------------------------------------------

#[test]
fn silent_good_bit_flip_caught_by_crc32_bisected_and_recovered() {
    // Regression: USB bridge returns GOOD + residual 0 with 1 flipped bit in LBA 73.
    let (mut faulty, truth, crc_verifier) = populated_mock(128);
    let (clean, _, _) = populated_mock(128);
    faulty.inject_fault(TransportFault::SilentBitFlip {
        lba: 73,
        byte_offset: 511,
    });

    let adapter = MockTransportAdapter::new(faulty)
        .with_clean_backup(clean)
        .with_heal_on_fua();
    let mut reader =
        RecoveringReader::new(adapter, crc_verifier.clone(), RecoveryConfig::default());
    let recovered = reader
        .read_range(0, 128)
        .expect("transient silent bit flip should be caught by CRC-32 and recovered");

    assert_eq!(recovered.data, truth);
    assert!(recovered.damage_map.is_empty());
    assert_eq!(recovered.stats.ecc_bisection_reads, 4);
    assert_eq!(recovered.stats.single_sector_reads, 32);
    assert_eq!(recovered.stats.salvaged_clean_sectors, 127);
    assert_eq!(recovered.stats.recovered_sectors, 1);
    assert_eq!(
        reader.transport().speed_history.last(),
        Some(&SpeedPreset::Max)
    );

    // Persistent silent corruption must fail closed with IntegrityMismatch at exact LBA 73.
    let (mut persistent_flip, _, _) = populated_mock(128);
    persistent_flip.inject_fault(TransportFault::SilentBitFlip {
        lba: 73,
        byte_offset: 511,
    });
    let mut fail_reader = RecoveringReader::new(
        MockTransportAdapter::new(persistent_flip),
        crc_verifier,
        RecoveryConfig::default(),
    );
    let err = fail_reader
        .read_range(0, 128)
        .expect_err("persistent silent corruption must fail closed");
    assert!(matches!(
        err,
        RecoveryError::UnrecoverableSector {
            lba: 73,
            sense: None,
            cause: DamageCause::IntegrityMismatch,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// 3. 128-sector read bisection (128 -> 32 -> 1), VerifiedFailClosed vs Salvage
// ---------------------------------------------------------------------------

#[test]
fn bad_lba_bisects_128_to_32_to_1_salvaging_127_sectors_in_both_modes() {
    let (mut faulty_strict, _, _) = populated_mock(128);
    faulty_strict.inject_fault(TransportFault::MediumError {
        lba: 42,
        sense: (0x03, 0x11, 0x00),
    });

    let mut strict_reader = RecoveringReader::new(
        MockTransportAdapter::new(faulty_strict),
        NoopIntegrityVerifier,
        RecoveryConfig::default(),
    );
    let strict_err = strict_reader
        .read_range(0, 128)
        .expect_err("VerifiedFailClosed must reject unrecoverable LBA 42");

    // Verify exact bisection sequence in MockOpticalTransport history:
    // 128 -> four 32-sector BD ECC RUBs -> 32 single-sector reads only inside RUB [32..64).
    let history = strict_reader.transport().faulty.history();
    assert_eq!(history[0], ReadRequest::new(0, 128));
    assert_eq!(history[1], ReadRequest::new(0, 32));
    assert_eq!(history[2], ReadRequest::new(32, 32));
    for offset in 0..32u32 {
        assert_eq!(
            history[3 + offset as usize],
            ReadRequest::new(32 + offset, 1)
        );
    }
    assert_eq!(history[35], ReadRequest::new(64, 32));
    assert_eq!(history[36], ReadRequest::new(96, 32));

    match strict_err {
        RecoveryError::UnrecoverableSector {
            lba, sense, stats, ..
        } => {
            assert_eq!(lba, 42);
            assert_eq!(sense, Some(SenseCode::UNRECOVERED_READ_ERROR));
            assert_eq!(stats.ecc_bisection_reads, 4);
            assert_eq!(stats.single_sector_reads, 32);
            assert_eq!(stats.salvaged_clean_sectors, 127);
            assert_eq!(stats.unrecoverable_sectors, 1);
            assert_eq!(stats.retry_attempts, 5);
        }
        other => panic!("expected UnrecoverableSector, got {other:?}"),
    }

    // Now test Salvage mode on the same disc: exact DamageMap + 127 bit-exact clean sectors.
    let (mut faulty_salvage, truth, _) = populated_mock(128);
    faulty_salvage.inject_fault(TransportFault::MediumError {
        lba: 42,
        sense: (0x03, 0x11, 0x00),
    });
    let salvage_cfg = RecoveryConfig {
        mode: RecoveryMode::Salvage,
        ..RecoveryConfig::default()
    };
    let mut salvage_reader = RecoveringReader::new(
        MockTransportAdapter::new(faulty_salvage),
        NoopIntegrityVerifier,
        salvage_cfg,
    );
    let salvaged = salvage_reader
        .read_range(0, 128)
        .expect("Salvage mode returns salvaged data plus explicit DamageMap");

    assert_eq!(salvaged.stats.salvaged_clean_sectors, 127);
    assert_eq!(salvaged.stats.unrecoverable_sectors, 1);
    assert_eq!(salvaged.damage_map.total_damaged_sectors(), 1);
    assert!(salvaged.damage_map.contains_lba(42));
    assert_eq!(salvaged.damage_map.ranges.len(), 1);
    assert_eq!(salvaged.damage_map.ranges[0].start_lba, 42);
    assert_eq!(salvaged.damage_map.ranges[0].sector_count, 1);
    assert_eq!(
        salvaged.damage_map.ranges[0].cause,
        DamageCause::Sense(SenseCode::UNRECOVERED_READ_ERROR)
    );

    // Every non-damaged sector must match the ground truth bit-for-bit.
    for lba in 0..128usize {
        let start = lba * OPTICAL_SECTOR_BYTES;
        let end = start + OPTICAL_SECTOR_BYTES;
        if lba == 42 {
            assert_eq!(&salvaged.data[start..end], &[0u8; OPTICAL_SECTOR_BYTES]);
        } else {
            assert_eq!(&salvaged.data[start..end], &truth[start..end]);
        }
    }

    // DVD 16-sector ECC bisection check (64 -> 16 -> 1).
    let (mut dvd_mock, _, _) = populated_mock(64);
    dvd_mock.inject_fault(TransportFault::MediumError {
        lba: 20,
        sense: (0x03, 0x11, 0x05),
    });
    let dvd_cfg = RecoveryConfig {
        chunk_sectors: 64,
        ecc_block_sectors: DVD_ECC_BLOCK_SECTORS,
        mode: RecoveryMode::Salvage,
        ..RecoveryConfig::default()
    };
    let mut dvd_reader = RecoveringReader::new(
        MockTransportAdapter::new(dvd_mock),
        NoopIntegrityVerifier,
        dvd_cfg,
    );
    let dvd_out = dvd_reader.read_range(0, 64).expect("DVD salvage succeeds");
    assert_eq!(dvd_out.stats.ecc_bisection_reads, 4);
    assert_eq!(dvd_out.stats.single_sector_reads, 16);
    assert_eq!(dvd_out.stats.salvaged_clean_sectors, 63);
    assert!(dvd_out.damage_map.contains_lba(20));
}

// ---------------------------------------------------------------------------
// 4. 05/24/00 RejectFua -> >= 32 MiB displacement seek + speed step + alternation
// ---------------------------------------------------------------------------

#[test]
fn reject_fua_falls_back_to_32mib_seek_steps_speed_alternates_direction_and_restores_max() {
    // Two persistent bad LBAs (40 and 45) let us prove forward/reverse LBA alternation.
    let (mut faulty, _, _) = populated_mock(128);
    faulty.inject_fault(TransportFault::RejectFua);
    faulty.inject_fault(TransportFault::MediumError {
        lba: 40,
        sense: (0x03, 0x11, 0x00),
    });
    faulty.inject_fault(TransportFault::MediumError {
        lba: 45,
        sense: (0x03, 0x11, 0x00),
    });

    let mut reader = RecoveringReader::new(
        MockTransportAdapter::new(faulty),
        NoopIntegrityVerifier,
        RecoveryConfig::default(),
    );
    let err = reader
        .read_range(0, 128)
        .expect_err("persistent dual scratch fails closed");

    let stats = match err {
        RecoveryError::UnrecoverableSector { lba, stats, .. } => {
            assert_eq!(lba, 40);
            stats
        }
        other => panic!("expected UnrecoverableSector, got {other:?}"),
    };

    // FUA was attempted exactly once, rejected with 05/24/00, and permanently disabled.
    assert!(!reader.is_fua_supported());
    assert!(stats.fua_disabled_fallback);
    assert_eq!(stats.fua_reads, 1);
    assert_eq!(reader.transport().faulty.fua_reads(), 1);

    // 5 retry passes * 2 bad sectors = 10 displacement seeks, each >= 32 MiB (16,384 sectors).
    assert_eq!(stats.displacement_seeks, 10);
    assert_eq!(reader.transport().seek_history.len(), 10);
    for &target_lba in &reader.transport().seek_history {
        assert!(
            target_lba >= MIN_DISPLACEMENT_SEEK_SECTORS,
            "seek target {target_lba} was closer than 32 MiB ({MIN_DISPLACEMENT_SEEK_SECTORS} sectors)"
        );
    }

    // Speed stepped Medium2x -> Slow1x and restored Max on exit even on error!
    assert_eq!(
        reader.transport().speed_history,
        vec![SpeedPreset::Medium2x, SpeedPreset::Slow1x, SpeedPreset::Max]
    );
    assert_eq!(reader.current_speed(), SpeedPreset::Max);

    // Verify forward/reverse alternation across the 5 retry passes:
    // After 32 Stage-2 single-sector reads, Stage-3 reads are:
    // Pass 0 (fwd): 40 (FUA), 40 (fallback), 45
    // Pass 1 (rev): 45, 40
    // Pass 2 (fwd): 40, 45
    // Pass 3 (rev): 45, 40
    // Pass 4 (fwd): 40, 45
    assert_eq!(stats.reverse_passes, 2);
    let stage3_lbas = &reader.transport().single_read_lbas[32..];
    assert_eq!(stage3_lbas, &[40, 40, 45, 45, 40, 40, 45, 45, 40, 40, 45]);

    // Also prove recovery via displacement seek succeeds when scratch heals after 2 seeks.
    let (mut transient_fua, truth, _) = populated_mock(64);
    let (clean, _, _) = populated_mock(64);
    transient_fua.inject_fault(TransportFault::RejectFua);
    transient_fua.inject_fault(TransportFault::MediumError {
        lba: 10,
        sense: (0x03, 0x11, 0x00),
    });
    let adapter = MockTransportAdapter::new(transient_fua)
        .with_clean_backup(clean)
        .with_heal_after_seeks(2);
    let mut recover_reader = RecoveringReader::new(
        adapter,
        NoopIntegrityVerifier,
        RecoveryConfig {
            chunk_sectors: 64,
            ..RecoveryConfig::default()
        },
    );
    let ok = recover_reader
        .read_range(0, 64)
        .expect("displacement seek retry should recover transient scratch");
    assert_eq!(ok.data, truth);
    assert!(ok.stats.fua_disabled_fallback);
    assert_eq!(ok.stats.displacement_seeks, 2);
    assert_eq!(
        recover_reader.transport().speed_history,
        vec![SpeedPreset::Medium2x, SpeedPreset::Slow1x, SpeedPreset::Max]
    );
}

// ---------------------------------------------------------------------------
// 5. 06/29/00 UnitAttentionReset safety gate (verify_identity + max_resets = 2)
// ---------------------------------------------------------------------------

#[test]
fn unit_attention_reset_verifies_identity_and_enforces_reset_cap() {
    // Subtest A: Two 06/29/00 resets succeed when identity remains verified.
    let (mut mock_two, truth, _) = populated_mock(64);
    mock_two.inject_fault(TransportFault::UnitAttentionReset { after_reads: 0 });
    mock_two.inject_fault(TransportFault::UnitAttentionReset { after_reads: 1 });

    let mut reader = RecoveringReader::new(
        MockTransportAdapter::new(mock_two),
        NoopIntegrityVerifier,
        RecoveryConfig::default(),
    );
    let out = reader
        .read_range(0, 64)
        .expect("two resets within max_resets=2 with valid identity must recover");
    assert_eq!(out.data, truth);
    assert_eq!(out.stats.resets_performed, 2);
    assert_eq!(out.stats.identity_verifications, 2);
    assert_eq!(reader.transport().reset_calls, 2);
    assert_eq!(reader.transport().identity_checks, 2);
    assert!(reader.transport().faulty.volatile_state_intact());

    // Subtest B: verify_identity() == false MUST fail closed with IdentityChanged.
    let (mut mock_swap, _, _) = populated_mock(64);
    mock_swap.inject_fault(TransportFault::UnitAttentionReset { after_reads: 0 });
    let mut swapped_reader = RecoveringReader::new(
        MockTransportAdapter::new(mock_swap).with_identity_ok(false),
        NoopIntegrityVerifier,
        RecoveryConfig::default(),
    );
    let err = swapped_reader
        .read_range(0, 64)
        .expect_err("changed identity after reset must fail closed");
    assert!(matches!(
        err,
        RecoveryError::Transport {
            error: TransportError::IdentityChanged,
            ..
        }
    ));
    assert_eq!(swapped_reader.transport().reset_calls, 1);
    assert_eq!(swapped_reader.transport().identity_checks, 1);
    // Must not issue a second read after identity failure.
    assert_eq!(swapped_reader.transport().faulty.total_reads(), 1);

    // Subtest C: 3rd 06/29/00 reset exceeds max_resets=2 and fails closed without 3rd reset.
    let (mut mock_three, _, _) = populated_mock(64);
    mock_three.inject_fault(TransportFault::UnitAttentionReset { after_reads: 0 });
    mock_three.inject_fault(TransportFault::UnitAttentionReset { after_reads: 1 });
    mock_three.inject_fault(TransportFault::UnitAttentionReset { after_reads: 2 });

    let mut capped_reader = RecoveringReader::new(
        MockTransportAdapter::new(mock_three),
        NoopIntegrityVerifier,
        RecoveryConfig::default(),
    );
    let cap_err = capped_reader
        .read_range(0, 64)
        .expect_err("exceeding max_resets=2 must fail closed");
    assert!(matches!(
        cap_err,
        RecoveryError::Transport {
            error: TransportError::ResetLimitExceeded,
            ..
        }
    ));
    assert_eq!(capped_reader.session_resets(), 2);
    assert_eq!(capped_reader.transport().reset_calls, 2);
}

// ---------------------------------------------------------------------------
// 6. Unreferenced LBA skipped with 0 retries (DVD bad-sector trap)
// ---------------------------------------------------------------------------

#[test]
fn unreferenced_bad_lba_skipped_with_zero_retries_and_zero_reads() {
    // Regression: unreferenced DVD bad-sector trap at LBA 50 must never trigger retries.
    let (mut mock, truth, _) = populated_mock(128);
    mock.inject_fault(TransportFault::MediumError {
        lba: 50,
        sense: (0x03, 0x11, 0x05),
    });

    let cfg = RecoveryConfig {
        referenced_extents: Some(vec![ExtentRange::new(0, 50), ExtentRange::new(51, 77)]),
        ..RecoveryConfig::default()
    };
    let mut reader =
        RecoveringReader::new(MockTransportAdapter::new(mock), NoopIntegrityVerifier, cfg);
    let out = reader
        .read_range(0, 128)
        .expect("unreferenced bad sector must be skipped cleanly");

    assert_eq!(out.stats.unreferenced_sectors_skipped, 1);
    assert_eq!(out.stats.retry_attempts, 0);
    assert_eq!(out.stats.single_sector_reads, 0);
    assert!(out.damage_map.is_empty());

    // Confirm LBA 50 was never touched in any transport request.
    for req in reader.transport().faulty.history() {
        let end = req.lba + req.sector_count;
        assert!(
            !(req.lba <= 50 && 50 < end),
            "unreferenced LBA 50 was read by {req:?}"
        );
    }

    // Referenced sectors match ground truth; skipped LBA 50 remains zeroed.
    assert_eq!(
        &out.data[0..50 * OPTICAL_SECTOR_BYTES],
        &truth[0..50 * OPTICAL_SECTOR_BYTES]
    );
    assert_eq!(
        &out.data[50 * OPTICAL_SECTOR_BYTES..51 * OPTICAL_SECTOR_BYTES],
        &[0u8; OPTICAL_SECTOR_BYTES]
    );
    assert_eq!(
        &out.data[51 * OPTICAL_SECTOR_BYTES..128 * OPTICAL_SECTOR_BYTES],
        &truth[51 * OPTICAL_SECTOR_BYTES..128 * OPTICAL_SECTOR_BYTES]
    );
}

// ---------------------------------------------------------------------------
// 7. DriveLeaseRegistry mutual exclusion & multi-drive concurrency
// ---------------------------------------------------------------------------

#[test]
fn drive_lease_registry_enforces_same_drive_exclusion_and_multi_drive_concurrency() {
    let registry = DriveLeaseRegistry::new();
    let drive_a = DriveKey::WindowsPnp {
        instance_id: "SCSI\\CDROM&VEN_PIONEER\\1".to_owned(),
    };
    let drive_b = DriveKey::MacOsRegistry {
        registry_id: 0x1_0000_042A,
    };
    let drive_c = DriveKey::LinuxDevice {
        generic_dev_num: 2,
        disk_sequence: 19,
    };

    // Drive A Flash + Drive B Rip + Drive C Rip succeed concurrently.
    let flash_a = registry
        .acquire(drive_a.clone(), LeaseKind::ExclusiveFlash)
        .expect("acquire flash on A");
    let rip_b = registry
        .acquire(drive_b.clone(), LeaseKind::ExclusiveRip)
        .expect("acquire rip on B concurrently with flash on A");
    let rip_c = registry
        .acquire(drive_c.clone(), LeaseKind::ExclusiveRip)
        .expect("acquire rip on C concurrently");

    assert_eq!(registry.active_count(), 3);
    assert_eq!(registry.active_count_by_kind(LeaseKind::ExclusiveFlash), 1);
    assert_eq!(registry.active_count_by_kind(LeaseKind::ExclusiveRip), 2);

    // Same-drive conflicts fail fast with exact owner kind.
    assert_eq!(
        registry
            .acquire(drive_a.clone(), LeaseKind::ExclusiveRip)
            .unwrap_err(),
        LeaseError::DriveBusyFlashing {
            drive: drive_a.clone()
        }
    );
    assert_eq!(
        registry
            .acquire(drive_a.clone(), LeaseKind::ExclusiveFlash)
            .unwrap_err(),
        LeaseError::DriveBusyFlashing {
            drive: drive_a.clone()
        }
    );
    assert_eq!(
        registry
            .acquire(drive_b.clone(), LeaseKind::ExclusiveFlash)
            .unwrap_err(),
        LeaseError::DriveBusyRipping {
            drive: drive_b.clone()
        }
    );
    assert_eq!(
        registry
            .acquire(drive_b.clone(), LeaseKind::ExclusiveRip)
            .unwrap_err(),
        LeaseError::DriveBusyRipping {
            drive: drive_b.clone()
        }
    );

    // Dropping Drive A guard immediately allows Rip on Drive A.
    drop(flash_a);
    assert_eq!(registry.active_lease(&drive_a), None);
    let rip_a = registry
        .acquire(drive_a.clone(), LeaseKind::ExclusiveRip)
        .expect("drive A available immediately after flash guard drop");
    drop(rip_a);
    drop(rip_b);
    drop(rip_c);
    assert_eq!(registry.active_count(), 0);

    // Panic unwind must still release the lease cleanly via Drop.
    let reg_clone = registry.clone();
    let key_clone = drive_a.clone();
    let panicked = catch_unwind(AssertUnwindSafe(move || {
        let _guard = reg_clone
            .acquire(key_clone, LeaseKind::ExclusiveFlash)
            .expect("acquire before panic");
        panic!("simulated crash");
    }));
    assert!(panicked.is_err());
    assert_eq!(registry.active_lease(&drive_a), None);

    // Threaded race on identical GenericPath key: exactly one thread acquires at once.
    let shared_key = DriveKey::GenericPath("/dev/sr0".to_owned());
    let held = registry
        .acquire(shared_key.clone(), LeaseKind::ExclusiveRip)
        .expect("hold lease on main thread");
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let r = registry.clone();
            let k = shared_key.clone();
            thread::spawn(move || r.acquire(k, LeaseKind::ExclusiveFlash))
        })
        .collect();
    for h in handles {
        assert!(matches!(
            h.join().expect("thread join"),
            Err(LeaseError::DriveBusyRipping { .. })
        ));
    }
    held.release();
    assert_eq!(registry.active_count(), 0);
}

// ---------------------------------------------------------------------------
// 8. AdapterLimits (Win/macOS/Linux), WDK IOCTLs, udev, and MacOsAcquirePlan
// ---------------------------------------------------------------------------

#[test]
fn adapter_limits_enforce_os_clamping_and_macos_multisegment_fix() {
    // Windows regression: 128 KiB requires >= 33 physical pages; 32 pages clamps to 124 KiB!
    assert_eq!(
        clamp_windows_transfer(256 * 1024, 32, 256 * 1024),
        124 * 1024
    );
    assert_eq!(
        clamp_windows_transfer(256 * 1024, 33, 256 * 1024),
        128 * 1024
    );
    let win_32 = AdapterLimits::for_windows(256 * 1024, 32, 256 * 1024).expect("valid 32-page");
    assert_eq!(win_32.max_transfer_bytes, 124 * 1024);
    assert_eq!(win_32.max_sectors, 62);
    let win_33 = AdapterLimits::for_windows(256 * 1024, 33, 256 * 1024).expect("valid 33-page");
    assert_eq!(win_33.max_transfer_bytes, 128 * 1024);
    assert_eq!(win_33.max_sectors, 64);
    // Unaligned max_transfer_bytes rounds down to 2048 B sector multiple.
    assert_eq!(clamp_windows_transfer(130_000, 65, 256 * 1024), 129_024);
    assert!(matches!(
        AdapterLimits::for_windows(256 * 1024, 1, 256 * 1024),
        Err(LimitsError::BelowSingleSector { clamped_bytes: 0 })
    ));

    // macOS regression: multi-segment formula fixes old single-segment 4 KiB bug!
    // 32 segments * min(16 KiB page, 4 KiB seg) = 128 KiB (not 4 KiB or 64 KiB!).
    assert_eq!(
        clamp_macos_transfer(256 * 1024, 32, 4096, 16_384),
        128 * 1024
    );
    // Lower clamp to 64 KiB and upper clamp to 512 KiB.
    assert_eq!(clamp_macos_transfer(32 * 1024, 16, 4096, 16_384), 64 * 1024);
    assert_eq!(
        clamp_macos_transfer(2 * 1024 * 1024, 64, 65_536, 16_384),
        512 * 1024
    );
    let mac = AdapterLimits::for_macos(100_000, 64, 16_384, 16_384).expect("valid mac limits");
    assert_eq!(mac.max_transfer_bytes, 98_304);
    assert_eq!(mac.max_sectors, 48);

    // Linux sysfs clamping & rounding down odd KiB to 2048 B sectors.
    assert_eq!(parse_max_hw_sectors_kb("128\n"), Ok(128));
    assert_eq!(clamp_linux_transfer(127, 256 * 1024), 126 * 1024);
    assert_eq!(clamp_linux_transfer(512, 256 * 1024), 256 * 1024);
    let linux = AdapterLimits::for_linux_sysfs("  128\n", 256 * 1024).expect("valid linux sysfs");
    assert_eq!(linux.max_transfer_bytes, 128 * 1024);
    assert_eq!(linux.max_sectors, 64);
    assert!(parse_max_hw_sectors_kb("0\n").is_err());
    assert!(parse_max_hw_sectors_kb("not-a-number").is_err());

    // udev rule covers sr* and sg* with TYPE_ROM == 5 and uaccess.
    assert!(LINUX_UDEV_RULE.contains("sr[0-9]*"));
    assert!(LINUX_UDEV_RULE.contains("sg[0-9]*"));
    assert!(LINUX_UDEV_RULE.contains("ATTRS{type}==\"5\""));
    assert!(LINUX_UDEV_RULE.contains("TAG+=\"uaccess\""));

    // Verified WDK CTL_CODE privilege bits match non-admin vs read/write matrix.
    assert_eq!(
        decode_wdk_ioctl_access(IOCTL_STORAGE_QUERY_PROPERTY),
        WdkIoctlAccess::AnyAccess
    );
    assert_eq!(
        decode_wdk_ioctl_access(IOCTL_STORAGE_CHECK_VERIFY2),
        WdkIoctlAccess::AnyAccess
    );
    assert_eq!(
        decode_wdk_ioctl_access(IOCTL_CDROM_SET_SPEED),
        WdkIoctlAccess::ReadAccess
    );
    assert_eq!(
        decode_wdk_ioctl_access(IOCTL_SCSI_PASS_THROUGH_DIRECT),
        WdkIoctlAccess::ReadWriteAccess
    );
}

#[test]
fn macos_acquire_plan_continues_on_not_privileged_claim_and_retries_exclusive_twice() {
    // Regression: standard console users receive kDAReturnNotPrivileged from DADiskClaim;
    // acquisition MUST fall through to ObtainExclusiveAccess with 2x retry rather than aborting.
    let mut plan = MacOsAcquirePlan::new(true);
    assert_eq!(
        plan.next_step(),
        MacOsAcquireStep::UnmountWhole {
            timeout_ms: 10_000,
            force: false,
        }
    );
    assert_eq!(
        plan.on_unmount(DaUnmountOutcome::Unmounted),
        Ok(MacOsAcquireStep::ClaimBestEffort)
    );
    assert_eq!(
        plan.on_claim(DaClaimOutcome::NotPrivileged),
        Ok(MacOsAcquireStep::ObtainExclusiveAccess {
            attempt: 0,
            backoff_ms: 0,
        })
    );
    assert!(plan.claim_skipped_not_privileged());
    assert!(!plan.was_claimed());

    // Two transient busy failures trigger retries 1 and 2; 3rd attempt acquires.
    assert_eq!(
        plan.on_exclusive_access(ExclusiveAccessOutcome::BusyTransient),
        Ok(MacOsAcquireStep::ObtainExclusiveAccess {
            attempt: 1,
            backoff_ms: 150,
        })
    );
    assert_eq!(
        plan.on_exclusive_access(ExclusiveAccessOutcome::BusyTransient),
        Ok(MacOsAcquireStep::ObtainExclusiveAccess {
            attempt: 2,
            backoff_ms: 150,
        })
    );
    assert_eq!(
        plan.on_exclusive_access(ExclusiveAccessOutcome::Acquired),
        Ok(MacOsAcquireStep::Acquired {
            claimed: false,
            claim_skipped_not_privileged: true,
            exclusive_attempts: 3,
        })
    );
    assert!(plan.is_acquired());

    // Exhausting all 3 attempts (initial + 2 retries) fails cleanly.
    let mut exhausted = MacOsAcquirePlan::new(false);
    assert!(matches!(
        exhausted.next_step(),
        MacOsAcquireStep::ObtainExclusiveAccess { attempt: 0, .. }
    ));
    assert!(exhausted
        .on_exclusive_access(ExclusiveAccessOutcome::BusyTransient)
        .is_ok());
    assert!(exhausted
        .on_exclusive_access(ExclusiveAccessOutcome::BusyTransient)
        .is_ok());
    assert_eq!(
        exhausted.on_exclusive_access(ExclusiveAccessOutcome::BusyTransient),
        Err(MacOsAcquireError::ExclusiveAccessExhausted { attempts: 3 })
    );

    // Busy unmount fails cleanly without escalating to force unmount.
    let mut busy_unmount = MacOsAcquirePlan::new(true);
    assert_eq!(
        busy_unmount.on_unmount(DaUnmountOutcome::Busy),
        Err(MacOsAcquireError::UnmountBusy)
    );
}

// ---------------------------------------------------------------------------
// 9. PartialFileGuard, StorageReservationTracker, and RipCoordinator
// ---------------------------------------------------------------------------

#[test]
fn partial_file_guard_commits_atomically_and_unlinks_on_drop_or_panic() {
    // Atomic commit path.
    let commit_dest = unique_temp_path("commit");
    let mut guard = PartialFileGuard::create(&commit_dest).expect("create partial guard");
    let partial_path = guard.partial_path().to_path_buf();
    assert!(partial_path.exists());
    assert!(!commit_dest.exists());
    assert!(partial_path.to_string_lossy().ends_with(".mkv.partial"));

    guard
        .file_mut()
        .write_all(b"matroska-test-payload")
        .expect("write partial bytes");
    let final_path = guard.commit().expect("atomic commit");
    assert_eq!(final_path, commit_dest);
    assert!(commit_dest.exists());
    assert!(!partial_path.exists());
    assert_eq!(
        fs::read(&commit_dest).expect("read committed file"),
        b"matroska-test-payload"
    );
    let _ = fs::remove_file(&commit_dest);

    // Uncommitted drop unlinks partial file.
    let drop_dest = unique_temp_path("drop");
    let drop_partial = {
        let mut g = PartialFileGuard::create(&drop_dest).expect("create drop guard");
        g.file_mut().write_all(b"aborted").expect("write");
        let p = g.partial_path().to_path_buf();
        assert!(p.exists());
        p
    };
    assert!(!drop_partial.exists());
    assert!(!drop_dest.exists());

    // Panic unwind also leaves zero partial files.
    let panic_dest = unique_temp_path("panic");
    let panic_partial = uvrip_transport::coordinator::partial_path_for(&panic_dest);
    let dest_clone = panic_dest.clone();
    let res = catch_unwind(move || {
        let mut g = PartialFileGuard::create(&dest_clone).expect("create panic guard");
        g.file_mut().write_all(b"unwinding").expect("write");
        panic!("simulated rip crash");
    });
    assert!(res.is_err());
    assert!(!panic_partial.exists());
    assert!(!panic_dest.exists());
}

#[test]
fn os_filesystem_probe_and_commit_new_preserve_existing_outputs_with_zero_probe_residue() {
    let dir = unique_temp_path("probe-dir");
    fs::create_dir_all(&dir).expect("create probe dir");
    let nested = dir.join("not_yet_created").join("subdir");

    let root_space = probe_filesystem_space(&dir).expect("probe existing dir");
    let nested_space = probe_filesystem_space(&nested).expect("probe nonexistent child dir");
    assert_eq!(root_space.mount_key, nested_space.mount_key);
    assert!(root_space.available_bytes > 0);

    let file_anchor = dir.join("regular-file.bin");
    fs::write(&file_anchor, b"not-a-dir").expect("write anchor file");
    assert!(probe_filesystem_space(&file_anchor).is_err());
    fs::remove_file(&file_anchor).expect("remove anchor file");

    let _mode = probe_publication_mode(&dir).expect("probe publication mode");
    assert_eq!(
        fs::read_dir(&dir).expect("read probe dir").count(),
        0,
        "probe_publication_mode must leave zero temporary probe files"
    );

    let dest = dir.join("output.mkv");
    let mut first = PartialFileGuard::create(&dest).expect("create first partial");
    first.file_mut().write_all(b"first-complete-rip").unwrap();
    let published = first.commit_new().expect("commit_new on vacant path");
    assert_eq!(published, dest);
    assert_eq!(fs::read(&dest).unwrap(), b"first-complete-rip");
    assert!(!uvrip_transport::coordinator::partial_path_for(&dest).exists());

    let mut second = PartialFileGuard::create(&dest).expect("create second partial");
    second
        .file_mut()
        .write_all(b"second-clobber-attempt")
        .unwrap();
    let err = second
        .commit_new()
        .expect_err("commit_new must refuse to overwrite existing file");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&dest).unwrap(), b"first-complete-rip");
    assert!(!uvrip_transport::coordinator::partial_path_for(&dest).exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn storage_reservation_tracker_prevents_concurrent_oversubscription() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let tracker = StorageReservationTracker::new();
    assert_eq!(tracker.headroom_bytes(), DEFAULT_HEADROOM_BYTES);

    // 50 GiB available on /mnt/rips with 2 GiB headroom -> max aggregate reservation is 48 GiB.
    let res_a = tracker
        .reserve("/mnt/rips", 30 * GIB, 50 * GIB)
        .expect("first 30 GiB reservation fits");
    assert_eq!(tracker.reserved_bytes("/mnt/rips"), 30 * GIB);

    // Second concurrent rip asking for 20 GiB would need 30 + 20 + 2 = 52 GiB > 50 GiB.
    let err = tracker
        .reserve("/mnt/rips", 20 * GIB, 50 * GIB)
        .expect_err("concurrent oversubscription must be rejected");
    assert_eq!(
        err,
        StorageError::InsufficientSpace {
            mount_key: "/mnt/rips".to_owned(),
            available_bytes: 50 * GIB,
            already_reserved_bytes: 30 * GIB,
            requested_bytes: 20 * GIB,
            headroom_bytes: 2 * GIB,
        }
    );

    // Exact boundary (30 + 18 + 2 == 50 GiB) succeeds.
    let res_b = tracker
        .reserve("/mnt/rips", 18 * GIB, 50 * GIB)
        .expect("exact 18 GiB reservation fits");
    assert_eq!(tracker.reserved_bytes("/mnt/rips"), 48 * GIB);

    // Independent mount is accounted separately.
    let res_other = tracker
        .reserve("/mnt/nas", 40 * GIB, 50 * GIB)
        .expect("separate mount has independent space");
    assert_eq!(tracker.total_reserved_bytes(), 88 * GIB);

    // Dropping res_a frees 30 GiB immediately.
    drop(res_a);
    assert_eq!(tracker.reserved_bytes("/mnt/rips"), 18 * GIB);
    let res_c = tracker
        .reserve("/mnt/rips", 25 * GIB, 50 * GIB)
        .expect("25 GiB fits once first rip completes");
    drop(res_b);
    drop(res_c);
    drop(res_other);
    assert_eq!(tracker.total_reserved_bytes(), 0);
}

#[test]
fn rip_coordinator_enforces_concurrency_cap_flash_exclusion_and_cancel_all() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let leases = DriveLeaseRegistry::new();
    let coordinator = RipCoordinator::new(leases.clone());
    assert!(!coordinator.is_any_rip_active());
    assert!(!coordinator.is_any_flash_active());

    let d1 = DriveKey::GenericPath("/dev/sr0".to_owned());
    let d2 = DriveKey::GenericPath("/dev/sr1".to_owned());
    let d3 = DriveKey::GenericPath("/dev/sr2".to_owned());

    // Active flash on d3 blocks rip on d3 without blocking d1 or d2.
    let flash_d3 = leases
        .acquire(d3.clone(), LeaseKind::ExclusiveFlash)
        .expect("flash d3");
    assert!(coordinator.is_any_flash_active());
    assert!(matches!(
        coordinator.acquire_rip_job(d3.clone(), "/mnt/out", 10 * GIB, 100 * GIB),
        Err(CoordinatorError::Lease(
            LeaseError::DriveBusyFlashing { .. }
        ))
    ));

    // Acquire 2 concurrent rips (default cap = 2).
    let job1 = coordinator
        .acquire_rip_job(d1.clone(), "/mnt/out", 20 * GIB, 100 * GIB)
        .expect("rip job 1");
    let job2 = coordinator
        .acquire_rip_job(d2.clone(), "/mnt/out", 20 * GIB, 100 * GIB)
        .expect("rip job 2");
    assert!(coordinator.is_any_rip_active());
    assert_eq!(coordinator.active_rip_count(), 2);

    // Release flash on d3; 3rd concurrent rip still fails due to max_concurrent_rips=2
    // and must NOT leak d3's lease or storage reservation.
    drop(flash_d3);
    assert!(!coordinator.is_any_flash_active());
    assert_eq!(
        coordinator
            .acquire_rip_job(d3.clone(), "/mnt/out", 20 * GIB, 100 * GIB)
            .unwrap_err(),
        CoordinatorError::ConcurrencyLimitReached {
            max_concurrent_rips: 2
        }
    );
    assert_eq!(leases.active_lease(&d3), None);
    assert_eq!(coordinator.storage().reserved_bytes("/mnt/out"), 40 * GIB);

    // request_cancel_all() signals every active job AND halts an attached RecoveringReader.
    assert!(!job1.is_cancelled());
    assert!(!job2.is_cancelled());
    let signalled = coordinator.request_cancel_all();
    assert_eq!(signalled, 2);
    assert!(job1.is_cancelled());
    assert!(job2.is_cancelled());

    let (mock, _, _) = populated_mock(16);
    let mut cancelled_reader = RecoveringReader::new(
        MockTransportAdapter::new(mock),
        NoopIntegrityVerifier,
        RecoveryConfig::default(),
    )
    .with_cancel_flag(job1.cancel_flag());
    assert!(matches!(
        cancelled_reader.read_range(0, 16),
        Err(RecoveryError::Transport {
            error: TransportError::Cancelled,
            ..
        })
    ));

    // Dropping jobs clears activity, leases, and reserved storage cleanly.
    drop(job1);
    assert!(coordinator.is_any_rip_active());
    assert_eq!(coordinator.active_rip_count(), 1);
    drop(job2);
    assert!(!coordinator.is_any_rip_active());
    assert_eq!(coordinator.active_rip_count(), 0);
    assert_eq!(leases.active_count(), 0);
    assert_eq!(coordinator.storage().total_reserved_bytes(), 0);

    // Verify targeted cancel vs global cancel + CancelFlag standalone + JSON round-trip.
    let job_solo = coordinator
        .acquire_rip_job(d1.clone(), "/mnt/out", 10 * GIB, 100 * GIB)
        .expect("re-acquire d1");
    let job_other = coordinator
        .acquire_rip_job(d2.clone(), "/mnt/out", 10 * GIB, 100 * GIB)
        .expect("re-acquire d2");
    assert!(coordinator.request_cancel(job_solo.job_id()));
    assert!(job_solo.is_cancelled());
    assert!(!job_other.is_cancelled());
    assert!(!coordinator.request_cancel(999_999));
    drop(job_solo);
    drop(job_other);

    let flag = CancelFlag::new();
    let shared = flag.as_arc();
    assert!(!flag.is_cancelled());
    shared.store(true, Ordering::SeqCst);
    assert!(flag.is_cancelled());

    let mut damage_causes = BTreeMap::new();
    damage_causes.insert(
        "sense",
        DamageCause::Sense(SenseCode::UNRECOVERED_READ_ERROR),
    );
    let json = serde_json::to_string(&damage_causes).expect("serialize damage cause");
    let decoded: BTreeMap<String, DamageCause> =
        serde_json::from_str(&json).expect("deserialize damage cause");
    assert_eq!(
        decoded.get("sense"),
        Some(&DamageCause::Sense(SenseCode::UNRECOVERED_READ_ERROR))
    );
}

#[test]
fn session_persists_fua_fallback_and_reset_cap_and_coalesces_contiguous_damage() {
    // Regression: FUA disablement (05/24/00) and reset caps must persist across multiple
    // read_range calls within the same RecoveringReader session, mid-disc displacement seeks
    // must alternate backward/forward by >= 32 MiB, and contiguous bad LBAs in Salvage mode
    // must coalesce into a single DamageRange.
    let total = 20_128u32;
    let mut mock = MockOpticalTransport::new(total);
    for lba in 20_000..20_064 {
        mock.write_sector(lba, make_sector(lba));
    }
    mock.inject_fault(TransportFault::RejectFua);
    mock.inject_fault(TransportFault::MediumError {
        lba: 20_010,
        sense: (0x03, 0x11, 0x00),
    });
    mock.inject_fault(TransportFault::MediumError {
        lba: 20_011,
        sense: (0x03, 0x11, 0x00),
    });
    mock.inject_fault(TransportFault::MediumError {
        lba: 20_012,
        sense: (0x03, 0x11, 0x00),
    });
    mock.inject_fault(TransportFault::MediumError {
        lba: 20_040,
        sense: (0x03, 0x11, 0x05),
    });

    let cfg = RecoveryConfig {
        chunk_sectors: 32,
        mode: RecoveryMode::Salvage,
        max_retries: 2,
        ..RecoveryConfig::default()
    };
    let mut reader =
        RecoveringReader::new(MockTransportAdapter::new(mock), NoopIntegrityVerifier, cfg);

    // Call 1: [20_000..20_032) hits 05/24/00 once, disables FUA, and coalesces 20_010..=20_012.
    let first = reader.read_range(20_000, 32).expect("salvage call 1");
    assert_eq!(first.stats.fua_reads, 1);
    assert!(first.stats.fua_disabled_fallback);
    assert_eq!(first.damage_map.ranges.len(), 1);
    assert_eq!(first.damage_map.ranges[0].start_lba, 20_010);
    assert_eq!(first.damage_map.ranges[0].sector_count, 3);
    assert_eq!(first.damage_map.total_damaged_sectors(), 3);

    // Verify mid-disc bidirectional displacement seeks: pass 0 seeks backward (lba - 16384),
    // pass 1 seeks forward (lba + 16384).
    let seeks = &reader.transport().seek_history;
    assert_eq!(seeks.len(), 6);
    assert!(seeks[0] < 20_010 && 20_010 - seeks[0] >= MIN_DISPLACEMENT_SEEK_SECTORS);
    assert!(seeks[3] > 20_012 && seeks[3] - 20_012 >= MIN_DISPLACEMENT_SEEK_SECTORS);

    // Call 2: [20_032..20_064) MUST NOT send any FUA=1 read because session disabled it.
    let second = reader.read_range(20_032, 32).expect("salvage call 2");
    assert_eq!(second.stats.fua_reads, 0);
    assert!(second.stats.fua_disabled_fallback);
    assert_eq!(reader.transport().faulty.fua_reads(), 1);
    assert_eq!(second.damage_map.ranges.len(), 1);
    assert_eq!(second.damage_map.ranges[0].start_lba, 20_040);

    // Session reset cap must persist across separate read_range calls.
    let (mut reset_mock, _, _) = populated_mock(64);
    reset_mock.inject_fault(TransportFault::UnitAttentionReset { after_reads: 0 });
    reset_mock.inject_fault(TransportFault::UnitAttentionReset { after_reads: 2 });
    reset_mock.inject_fault(TransportFault::UnitAttentionReset { after_reads: 4 });
    let mut reset_reader = RecoveringReader::new(
        MockTransportAdapter::new(reset_mock),
        NoopIntegrityVerifier,
        RecoveryConfig::default(),
    );
    reset_reader
        .read_range(0, 32)
        .expect("call 1 absorbs reset 1");
    assert_eq!(reset_reader.session_resets(), 1);
    reset_reader
        .read_range(32, 32)
        .expect("call 2 absorbs reset 2");
    assert_eq!(reset_reader.session_resets(), 2);
    let err = reset_reader
        .read_range(0, 32)
        .expect_err("call 3 must hit session max_resets=2");
    assert!(matches!(
        err,
        RecoveryError::Transport {
            error: TransportError::ResetLimitExceeded,
            ..
        }
    ));
}
