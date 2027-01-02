//! Non-tautological integration tests for `uvrip-cdda`:
//! TOC/CD-Extra separation, binary-search pre-gaps, HTOA, Q-subchannel-only pre-emphasis,
//! offset-corrected cross-track continuity & Lead-In/Out overread fallback, secure
//! multi-pass recovery with cache defeat + C2 + speed stepdown, 24-bit de-emphasis &
//! HDCD companion outputs, `.cue` / `.log` / `dr.txt`, and BIN+CUE fixtures.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use uvrip_cdda::mock_source::{BinCueCddaDrive, InjectedSectorFault, MockCddaDrive};
use uvrip_cdda::pregap::scan_cdda_disc;
use uvrip_cdda::ripper::{rip_cdda_disc, CddaOutputFormat, CddaRipOptions};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("uvrip-cdda-test-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn showcase_scan_detects_cd_extra_htoa_subq_preemphasis_and_binary_searches_pregap() {
    // Regression: verifies Full TOC stops at Session 1 audio Lead-Out (LBA 750, ignoring
    // Session 2 data), HTOA audio is detected in 0..75, Track 1 Q-subchannel-only pre-emphasis
    // is caught despite TOC control=0, and Track 2 INDEX 00 (LBA 270) is found in O(log N) probes.
    let mut drive = MockCddaDrive::showcase_disc();
    let scan = scan_cdda_disc(&mut drive).expect("scan showcase CD-DA");

    assert!(scan.toc.is_cd_extra);
    assert_eq!(scan.toc.audio_leadout_lba, 750);
    assert_eq!(scan.toc.audio_tracks.len(), 3);
    assert_eq!(scan.toc.data_tracks.len(), 1);
    assert_eq!(scan.mcn.as_deref(), Some("0724355678904"));
    assert_eq!(
        scan.cd_text.album_title.as_deref(),
        Some("Red Book Sessions")
    );
    assert_eq!(
        scan.cd_text.album_performer.as_deref(),
        Some("The Red Book Quartet")
    );

    let htoa = scan.htoa.as_ref().expect("HTOA info");
    assert!(htoa.has_audio);
    assert_eq!(htoa.start_lba, 0);
    assert_eq!(htoa.end_lba, 75);

    // Track 1: pre-emphasis flagged ONLY in Q sub-channel (1980s pressing regression check).
    let t1 = &scan.tracks[0];
    assert!(!t1.pre_emphasis_toc);
    assert!(t1.pre_emphasis_subchannel);
    assert!(t1.pre_emphasis);
    assert_eq!(t1.pregap_sectors, 75);
    assert_eq!(t1.isrc.as_deref(), Some("USUVR8400001"));

    // Track 2: exact INDEX 00 pre-gap located at LBA 270 (30 sectors before INDEX 01 at 300).
    let t2 = &scan.tracks[1];
    assert_eq!(t2.index00_lba, Some(270));
    assert_eq!(t2.pregap_sectors, 30);
    assert!(!t2.pre_emphasis);

    // Track 3: no INDEX 00 pre-gap.
    assert_eq!(scan.tracks[2].index00_lba, None);
    assert_eq!(scan.tracks[2].pregap_sectors, 0);

    // Binary search must stay strictly O(log N), far fewer than linear 225-sector scan.
    assert!(
        scan.q_probes_issued <= 25,
        "expected O(log N) Q-subchannel probes, got {}",
        scan.q_probes_issued
    );
}

#[test]
fn read_offset_correction_preserves_cross_track_continuity_and_overread_fallback() {
    // Regression: verifies positive (+667 > 1 full sector) and negative (-472) drive read offsets
    // produce bit-exact Copy CRC32 & AccurateRip v1/v2 CRCs across track boundaries, while cleanly
    // probing Lead-In / Lead-Out overread and zero-padding when the drive rejects out-of-bounds LBAs.
    let cancel = AtomicBool::new(false);
    let ref_dir = TempDirGuard::new("offset-ref");
    let mut ref_drive = MockCddaDrive::showcase_disc();
    let ref_opts = CddaRipOptions {
        output_format: CddaOutputFormat::Wav,
        write_cue: false,
        write_log: false,
        write_dr_report: false,
        extract_htoa: false,
        ..CddaRipOptions::default()
    };
    let ref_summary = rip_cdda_disc(&mut ref_drive, ref_dir.path(), &ref_opts, &cancel, |_| {
        Ok(())
    })
    .unwrap();

    // Case 1: Positive offset (+667 samples) WITH Lead-Out overread supported -> all 3 tracks match 100%!
    let pos_dir = TempDirGuard::new("offset-pos-overread");
    let mut pos_drive = MockCddaDrive::showcase_disc();
    pos_drive.simulated_offset_samples = 667;
    pos_drive.allow_leadout_overread = true;
    let pos_opts = CddaRipOptions {
        read_offset_samples: 667,
        ..ref_opts.clone()
    };
    let pos_summary = rip_cdda_disc(&mut pos_drive, pos_dir.path(), &pos_opts, &cancel, |_| {
        Ok(())
    })
    .unwrap();
    assert_eq!(pos_summary.overread_leadout_supported, Some(true));
    for (a, b) in ref_summary.tracks.iter().zip(&pos_summary.tracks) {
        assert_eq!(
            a.copy_crc32, b.copy_crc32,
            "track {} CRC mismatch",
            a.track_number
        );
        assert_eq!(
            a.accuraterip, b.accuraterip,
            "track {} AR mismatch",
            a.track_number
        );
    }

    // Case 2: Positive offset (+667) WITHOUT Lead-Out overread -> Tracks 1 & 2 still bit-exact
    // across boundaries, Track 3 AccurateRip STILL matches (final 5 frames / 2940 samples trimmed!),
    // and overread fallback is cleanly recorded.
    let pos_pad_dir = TempDirGuard::new("offset-pos-pad");
    let mut pos_pad_drive = MockCddaDrive::showcase_disc();
    pos_pad_drive.simulated_offset_samples = 667;
    pos_pad_drive.allow_leadout_overread = false;
    let pos_pad_summary = rip_cdda_disc(
        &mut pos_pad_drive,
        pos_pad_dir.path(),
        &pos_opts,
        &cancel,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(pos_pad_summary.overread_leadout_supported, Some(false));
    assert_eq!(
        pos_pad_summary.tracks[0].copy_crc32,
        ref_summary.tracks[0].copy_crc32
    );
    assert_eq!(
        pos_pad_summary.tracks[1].copy_crc32,
        ref_summary.tracks[1].copy_crc32
    );
    assert_eq!(
        pos_pad_summary.tracks[2].accuraterip,
        ref_summary.tracks[2].accuraterip,
        "AccurateRip last-track 5-frame trim must remain invariant under zero-padded Lead-Out fallback"
    );

    // Case 3: Negative offset (-472) WITHOUT Lead-In overread -> Track 1 starts at LBA 75 so it reads
    // seamlessly from HTOA (LBA 74) without hitting Lead-In; extracting HTOA hits LBA -1 and falls back cleanly.
    let neg_dir = TempDirGuard::new("offset-neg-pad");
    let mut neg_drive = MockCddaDrive::showcase_disc();
    neg_drive.simulated_offset_samples = -472;
    neg_drive.allow_leadin_overread = false;
    let neg_opts = CddaRipOptions {
        read_offset_samples: -472,
        extract_htoa: true,
        ..ref_opts
    };
    let neg_summary = rip_cdda_disc(&mut neg_drive, neg_dir.path(), &neg_opts, &cancel, |_| {
        Ok(())
    })
    .unwrap();
    assert_eq!(neg_summary.overread_leadin_supported, Some(false));
    for (a, b) in ref_summary.tracks.iter().zip(&neg_summary.tracks) {
        assert_eq!(
            a.copy_crc32, b.copy_crc32,
            "neg offset track {} CRC mismatch",
            a.track_number
        );
        assert_eq!(
            a.accuraterip, b.accuraterip,
            "neg offset track {} AR mismatch",
            a.track_number
        );
    }
}

#[test]
fn secure_mode_defeats_cache_steps_down_speed_and_recovers_transient_c2_faults() {
    // Regression: verifies secure multi-pass mode catches transient sector corruption + C2 flags
    // behind a caching drive by seeking away to flush cache, stepping down CD speed via SET CD SPEED,
    // retrying, and recovering 100% bit-exact Track 2 audio (matching clean reference CRC).
    let cancel = AtomicBool::new(false);
    let clean_dir = TempDirGuard::new("secure-clean");
    let mut clean_drive = MockCddaDrive::showcase_disc();
    let base_opts = CddaRipOptions {
        output_format: CddaOutputFormat::Wav,
        selected_track: Some(2),
        write_cue: false,
        write_log: false,
        write_dr_report: false,
        extract_htoa: false,
        ..CddaRipOptions::default()
    };
    let clean_summary = rip_cdda_disc(
        &mut clean_drive,
        clean_dir.path(),
        &base_opts,
        &cancel,
        |_| Ok(()),
    )
    .unwrap();
    let expected_crc = clean_summary.tracks[0].copy_crc32;

    // Burst mode on a drive with transient corruption at LBA 310 receives the corrupted byte.
    let burst_dir = TempDirGuard::new("secure-burst-bad");
    let mut burst_drive = MockCddaDrive::showcase_disc();
    burst_drive.simulate_audio_cache = true;
    burst_drive.faults.insert(
        310,
        InjectedSectorFault {
            corrupt_reads_remaining: 2,
            xor_mask: 0x5A,
            report_c2: true,
            ..InjectedSectorFault::default()
        },
    );
    let burst_summary = rip_cdda_disc(
        &mut burst_drive,
        burst_dir.path(),
        &CddaRipOptions {
            use_c2: true,
            ..base_opts.clone()
        },
        &cancel,
        |_| Ok(()),
    )
    .unwrap();
    assert_ne!(burst_summary.tracks[0].copy_crc32, expected_crc);
    assert_eq!(burst_summary.tracks[0].c2_error_sectors, 1);

    // Secure mode + C2 defeats the cache via SEEK(10), steps down speed via SET CD SPEED,
    // and recovers the exact clean sector with zero suspicious sectors.
    let sec_dir = TempDirGuard::new("secure-recovered");
    let mut sec_drive = MockCddaDrive::showcase_disc();
    sec_drive.simulate_audio_cache = true;
    sec_drive.faults.insert(
        310,
        InjectedSectorFault {
            corrupt_reads_remaining: 2,
            xor_mask: 0x5A,
            report_c2: true,
            ..InjectedSectorFault::default()
        },
    );
    let sec_summary = rip_cdda_disc(
        &mut sec_drive,
        sec_dir.path(),
        &CddaRipOptions {
            secure: true,
            use_c2: true,
            max_retries: 8,
            ..base_opts
        },
        &cancel,
        |_| Ok(()),
    )
    .unwrap();

    let track = &sec_summary.tracks[0];
    assert_eq!(
        track.copy_crc32, expected_crc,
        "secure recovery must match clean reference CRC bit-for-bit"
    );
    assert_eq!(track.suspicious_sectors, 0);
    assert!(track.retries_performed >= 2);
    assert!(track.c2_error_sectors >= 1);
    assert!(sec_summary.cache_defeated);
    assert!(
        !sec_drive.seek_history_lba.is_empty(),
        "expected displacement SEEK(10) commands to flush cache"
    );
    assert!(
        sec_drive.speed_history_kbps.contains(&1411),
        "expected SET CD SPEED stepdown (8x = 1411 KB/s), got {:?}",
        sec_drive.speed_history_kbps
    );
    assert_eq!(
        sec_drive.speed_history_kbps.last().copied(),
        Some(0xFFFF),
        "speed must be restored to max (0xFFFF) on completion"
    );
}

#[test]
fn full_archival_rip_emits_flac_24bit_deemph_hdcd_cue_log_dr_and_htoa() {
    // Regression: verifies untouched 16/44.1 archival FLACs preserve PRE_EMPHASIS=1 and HDCD=1
    // tags while --deemphasize and --decode-hdcd emit companion 24-bit FLACs alongside valid
    // .cue, .log, dr.txt, and 00 - HTOA.flac artifacts.
    let cancel = AtomicBool::new(false);
    let out_dir = TempDirGuard::new("full-archival");
    let mut drive = MockCddaDrive::showcase_disc();
    let opts = CddaRipOptions {
        output_format: CddaOutputFormat::Flac,
        secure: true,
        use_c2: true,
        deemphasize: true,
        decode_hdcd: true,
        write_cue: true,
        write_log: true,
        write_dr_report: true,
        extract_htoa: true,
        ..CddaRipOptions::default()
    };

    let summary = rip_cdda_disc(&mut drive, out_dir.path(), &opts, &cancel, |_| Ok(())).unwrap();
    assert_eq!(summary.tracks.len(), 3);
    assert!(summary.htoa_path.as_ref().is_some_and(|p| p.is_file()));
    assert!(summary.dr_report_path.as_ref().is_some_and(|p| p.is_file()));
    assert!(summary.ctdb_parity.is_some());

    // Track 1: pre-emphasis detected -> untouched 16-bit FLAC (with PRE_EMPHASIS=1) + 24-bit de-emphasized FLAC.
    let t1 = &summary.tracks[0];
    assert!(t1.pre_emphasis);
    assert!(!t1.hdcd.detected);
    assert!(t1.archival_path.is_file());
    assert!(t1.deemphasized_path.as_ref().is_some_and(|p| p.is_file()));
    assert!(t1.hdcd_decoded_path.is_none());
    let t1_bytes = fs::read(&t1.archival_path).unwrap();
    assert!(
        t1_bytes
            .windows(b"PRE_EMPHASIS=1".len())
            .any(|w| w == b"PRE_EMPHASIS=1"),
        "archival Track 1 FLAC missing PRE_EMPHASIS=1 Vorbis Comment"
    );

    // Track 2: HDCD detected -> untouched 16-bit FLAC (with HDCD=1) + 24-bit HDCD-decoded FLAC.
    let t2 = &summary.tracks[1];
    assert!(!t2.pre_emphasis);
    assert!(t2.hdcd.detected);
    assert!(t2.deemphasized_path.is_none());
    assert!(t2.hdcd_decoded_path.as_ref().is_some_and(|p| p.is_file()));
    let t2_bytes = fs::read(&t2.archival_path).unwrap();
    assert!(
        t2_bytes.windows(b"HDCD=1".len()).any(|w| w == b"HDCD=1"),
        "archival Track 2 FLAC missing HDCD=1 Vorbis Comment"
    );

    // Verify .cue sheet contents.
    let cue_path = summary.cue_path.as_ref().expect(".cue path");
    let cue_text = fs::read_to_string(cue_path).unwrap();
    for expected in [
        "CATALOG 0724355678904",
        "REM DISCID ",
        "REM MUSICBRAINZ_DISCID ",
        "REM CTDB_TOCID ",
        "REM COMMENT \"UVRIP ",
        "FLAGS PRE",
        "ISRC USUVR8400001",
        "PREGAP 00:01:00",
        "INDEX 00 ",
        "INDEX 01 00:00:00",
    ] {
        assert!(
            cue_text.contains(expected),
            ".cue missing expected directive '{expected}':\n{cue_text}"
        );
    }

    // Verify .log contents.
    let log_path = summary.log_path.as_ref().expect(".log path");
    let log_text = fs::read_to_string(log_path).unwrap();
    for expected in [
        "MusicBrainz DiscID",
        "AccurateRip DiscIDs",
        "CTDB TOCID",
        "CTDB RS Parity",
        "Copy CRC32",
        "Test CRC32",
        "AccurateRip v1 / v2",
        "SubQ",
        "HDCD=Yes (TypeB, PE=on, LLE=-3.0 dB, TF=on)",
        "Official Album DR value",
    ] {
        assert!(
            log_text.contains(expected),
            ".log missing expected section '{expected}':\n{log_text}"
        );
    }
    assert!(
        !log_text.contains("Some(Type"),
        ".log must not emit raw Option Debug formatting for HDCD packet type:\n{log_text}"
    );
}

#[test]
fn secure_mode_recovers_scsi_medium_error_in_burst_with_progressive_speed_stepdown() {
    // Regression (Blocker #2): a SCSI Medium Error (03/11/00) on 1 sector inside a 26-sector
    // burst in --secure mode must fall back to sector-by-sector reads, tolerate transient SCSI
    // errors across retries while stepping speed down progressively (8x -> 4x -> 1x), recover
    // 100% bit-exact audio, and restore 0xFFFF speed on completion.
    let cancel = AtomicBool::new(false);
    let clean_dir = TempDirGuard::new("scsi-err-clean");
    let mut clean_drive = MockCddaDrive::showcase_disc();
    let base_opts = CddaRipOptions {
        output_format: CddaOutputFormat::Wav,
        selected_track: Some(2),
        write_cue: false,
        write_log: false,
        write_dr_report: false,
        extract_htoa: false,
        ..CddaRipOptions::default()
    };
    let expected_crc = rip_cdda_disc(
        &mut clean_drive,
        clean_dir.path(),
        &base_opts,
        &cancel,
        |_| Ok(()),
    )
    .unwrap()
    .tracks[0]
        .copy_crc32;

    // 6 consecutive Medium Errors on LBA 310:
    // Pass 1 burst (6->5) + Pass 1 single (5->4) + Pass 2 burst (4->3) + Pass 2 single (3->2)
    // + Retry 0 at 8x (2->1) + Retry 1 at 4x (1->0) -> Retry 2 at 1x succeeds + Retry 3 matches!
    let sec_dir = TempDirGuard::new("scsi-err-recovered");
    let mut drive = MockCddaDrive::showcase_disc();
    drive.simulate_audio_cache = true;
    drive.faults.insert(
        310,
        InjectedSectorFault {
            read_error_reads_remaining: 6,
            ..InjectedSectorFault::default()
        },
    );

    let summary = rip_cdda_disc(
        &mut drive,
        sec_dir.path(),
        &CddaRipOptions {
            secure: true,
            use_c2: true,
            max_retries: 8,
            ..base_opts
        },
        &cancel,
        |_| Ok(()),
    )
    .expect("secure mode must recover transient SCSI Medium Error across burst + retries");

    let track = &summary.tracks[0];
    assert_eq!(track.copy_crc32, expected_crc);
    assert_eq!(track.suspicious_sectors, 0);
    assert!(track.retries_performed >= 4);
    assert_eq!(
        drive.speed_history_kbps,
        vec![1411, 706, 176, 0xFFFF],
        "expected progressive 8x -> 4x -> 1x stepdown and 0xFFFF restore"
    );
}

#[test]
fn mid_track_cancellation_restores_drive_speed_after_stepdown() {
    // Regression (Minor #4): cancelling a secure rip mid-track after speed stepdown must still
    // restore drive speed to 0xFFFF on non-ScsiCddaTransport transports too.
    let cancel = AtomicBool::new(false);
    let out_dir = TempDirGuard::new("cancel-speed-restore");
    let mut drive = MockCddaDrive::showcase_disc();
    // Fault in first chunk of Track 2 (LBAs 300..326) forces speed stepdown to 1411 KB/s before
    // the first chunk's progress callback fires and cancels the rip.
    drive.faults.insert(
        305,
        InjectedSectorFault {
            corrupt_reads_remaining: 1,
            xor_mask: 0x33,
            report_c2: true,
            ..InjectedSectorFault::default()
        },
    );

    let opts = CddaRipOptions {
        output_format: CddaOutputFormat::Wav,
        selected_track: Some(2),
        secure: true,
        use_c2: true,
        write_cue: false,
        write_log: false,
        write_dr_report: false,
        extract_htoa: false,
        ..CddaRipOptions::default()
    };

    let res = rip_cdda_disc(&mut drive, out_dir.path(), &opts, &cancel, |prog| {
        if prog.sectors_done > 0 {
            cancel.store(true, Ordering::SeqCst);
        }
        Ok(())
    });

    assert!(matches!(res, Err(uvrip_cdda::CddaError::Cancelled)));
    assert!(
        drive.speed_history_kbps.contains(&1411),
        "expected speed stepdown before cancellation, got {:?}",
        drive.speed_history_kbps
    );
    assert_eq!(
        drive.speed_history_kbps.last().copied(),
        Some(0xFFFF),
        "mid-track cancellation must restore drive speed to 0xFFFF"
    );
}

#[test]
fn bincue_fixture_drive_scans_and_rips_deterministically() {
    // Regression: verifies local BIN+CUE fixtures parse track boundaries, FLAGS PRE, ISRC,
    // CATALOG, and audio sectors cleanly for offline CLI and integration workflows.
    let fixture_dir = TempDirGuard::new("bincue-src");
    let out_dir = TempDirGuard::new("bincue-out");

    // 150 sectors total (2 seconds = 2 tracks of 75 sectors each).
    let bin_bytes = vec![0x22u8; 150 * 2352];
    fs::write(fixture_dir.path().join("disc.bin"), &bin_bytes).unwrap();
    let cue = "\
CATALOG 0123456789012
PERFORMER \"Fixture Artist\"
TITLE \"Fixture Album\"
FILE \"disc.bin\" BINARY
  TRACK 01 AUDIO
    TITLE \"First Song\"
    FLAGS PRE
    ISRC USFIX2600001
    INDEX 01 00:00:00
  TRACK 02 AUDIO
    TITLE \"Second Song\"
    ISRC USFIX2600002
    INDEX 00 00:00:60
    INDEX 01 00:01:00
";
    let cue_path = fixture_dir.path().join("disc.cue");
    fs::write(&cue_path, cue).unwrap();

    let mut drive = BinCueCddaDrive::open(&cue_path).expect("open BIN+CUE");
    let scan = scan_cdda_disc(&mut drive).expect("scan BIN+CUE");
    assert_eq!(scan.tracks.len(), 2);
    assert_eq!(scan.mcn.as_deref(), Some("0123456789012"));
    assert_eq!(scan.cd_text.album_title.as_deref(), Some("Fixture Album"));
    assert!(scan.tracks[0].pre_emphasis);
    assert_eq!(scan.tracks[1].index00_lba, Some(60));
    assert_eq!(scan.tracks[1].pregap_sectors, 15);

    let cancel = AtomicBool::new(false);
    let summary = rip_cdda_disc(
        &mut drive,
        out_dir.path(),
        &CddaRipOptions {
            output_format: CddaOutputFormat::Flac,
            deemphasize: true,
            ..CddaRipOptions::default()
        },
        &cancel,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(summary.tracks.len(), 2);
    assert!(summary.tracks[0].deemphasized_path.is_some());
    assert!(summary.cue_path.as_ref().is_some_and(|p| p.is_file()));
    assert!(summary.log_path.as_ref().is_some_and(|p| p.is_file()));
}
