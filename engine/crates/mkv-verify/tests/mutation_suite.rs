//! Non-tautological mutation suite for `uvrip-mkv-verify` and
//! `uvrip-testgen` (Dolby Vision P7 STDL, TrueHD/Atmos MAT seams & MLP
//! checksums, forced PGS + EBML `Void` header pruning, LPCM + RFC 9559 flags,
//! 64-bit `CueClusterPosition`, UDF 2.50 mirror failover, BDMV MPLS/CLPI/M2TS,
//! and stateful `MockOpticalTransport` fault injection).

#![forbid(unsafe_code)]

use std::time::Instant;

use uvrip_mkv_verify::{verify_mkv_bytes, verify_mkv_file, TrackKind, VerifyIssue};
use uvrip_testgen::bdmv::{
    bdav_branch_synth, parse_bdav_packets, parse_clpi_ep_map, parse_mpls, BDAV_PACKET_SIZE,
    PID_AUDIO_TRUEHD, PID_SUBTITLE_PGS, PID_VIDEO_BL,
};
use uvrip_testgen::ebml::{ClusterSpec, MatroskaBuilder, SimpleBlockSpec, TrackSpec, TrackType};
use uvrip_testgen::mkv_fixtures::{
    big_endian_lpcm, corrupt_check_nibble, corrupt_restart_header_crc, corrupt_rpu_crc32,
    corrupt_substream_parity, corrupt_substream_parity_or_crc, dual_hevc_tracks,
    input_only_shift_breaking_advance, inverted_el_rpu_order, keyframe_on_minor_au,
    laced_truehd_block, missing_hvce_mapping, non_forced_object_in_forced_pgs,
    out_of_bounds_64bit_cue_mkv, truehd_extended_major_sync, unpruned_empty_forced_pgs_track,
    unshifted_input_timing_jump, valid_dv_p7_stdl_mkv, valid_forced_pgs_void_pruned_mkv,
    valid_lpcm_rfc9559_mkv, valid_truehd_seam_mkv, zero_default_duration,
    TRUEHD_48KHZ_DEFAULT_DURATION_NS,
};
use uvrip_testgen::mlp::{build_truehd_access_unit, SubstreamBuildConfig};
use uvrip_testgen::mlp::{
    check_nibble_fold, compute_check_nibble, mat_advance, restart_header_crc8, substream_crc8,
    substream_parity,
};
use uvrip_testgen::mock_transport::{
    MockOpticalTransport, ReadRequest, ScsiSense, TransportError, TransportFault,
};
use uvrip_testgen::udf250::{read_udf250_file, Udf250Builder, SECTOR_SIZE};

// ---------------------------------------------------------------------------
// 1. Valid Reference MKVs (All Pass Under 50 ms)
// ---------------------------------------------------------------------------

#[test]
fn valid_reference_mkvs_all_pass_under_50ms() {
    let start = Instant::now();

    let dv = valid_dv_p7_stdl_mkv();
    let dv_report = verify_mkv_bytes(&dv.bytes).expect("DV P7 STDL parse");
    assert!(dv_report.passed, "expected DV P7 STDL pass: {dv_report:?}");
    assert_eq!(dv_report.issues, Vec::<VerifyIssue>::new());
    assert_eq!(dv_report.timestamp_scale_ns, Some(100_000));
    assert_eq!(dv_report.tracks.len(), 1);
    assert_eq!(dv_report.tracks[0].track_type, TrackKind::Video);
    assert_eq!(dv_report.tracks[0].max_block_addition_id, 1);
    assert_eq!(
        dv_report.tracks[0].block_addition_types,
        vec!["dvcC".to_owned(), "hvcE".to_owned()]
    );

    let thd = valid_truehd_seam_mkv();
    let thd_report = verify_mkv_bytes(&thd.bytes).expect("TrueHD seam parse");
    assert!(
        thd_report.passed,
        "expected TrueHD seam pass: {thd_report:?}"
    );
    assert_eq!(thd_report.issues, Vec::<VerifyIssue>::new());
    assert_eq!(thd_report.tracks.len(), 1);
    assert!(!thd_report.tracks[0].flag_lacing);
    assert_eq!(
        thd_report.tracks[0].default_duration_ns,
        Some(TRUEHD_48KHZ_DEFAULT_DURATION_NS)
    );
    assert_eq!(thd_report.tracks[0].block_count, 8);

    let pgs_pruned = valid_forced_pgs_void_pruned_mkv();
    let pgs_unpruned = unpruned_empty_forced_pgs_track();
    // Regression check: in-place EBML Void pruning must NOT shift Cluster offsets
    // or alter total file byte length.
    assert_eq!(pgs_pruned.bytes.len(), pgs_unpruned.bytes.len());
    assert_eq!(pgs_pruned.cluster_positions, pgs_unpruned.cluster_positions);
    let pgs_report = verify_mkv_bytes(&pgs_pruned.bytes).expect("Forced PGS parse");
    assert!(
        pgs_report.passed,
        "expected Forced PGS pass: {pgs_report:?}"
    );
    assert_eq!(pgs_report.issues, Vec::<VerifyIssue>::new());
    assert_eq!(pgs_report.tracks.len(), 2);
    assert_eq!(pgs_report.tracks[1].codec_id, "S_HDMV/PGS");
    assert!(pgs_report.tracks[1].flag_forced);
    assert_eq!(pgs_report.tracks[1].block_count, 2);

    let lpcm = valid_lpcm_rfc9559_mkv();
    let lpcm_report = verify_mkv_bytes(&lpcm.bytes).expect("LPCM parse");
    assert!(lpcm_report.passed, "expected LPCM pass: {lpcm_report:?}");
    assert_eq!(lpcm_report.issues, Vec::<VerifyIssue>::new());
    let t = &lpcm_report.tracks[0];
    assert_eq!(t.codec_id, "A_PCM/INT/LIT");
    assert_eq!(t.language_bcp47.as_deref(), Some("en-US"));
    assert!(t.flag_commentary);
    assert!(t.flag_hearing_impaired);
    assert!(t.flag_visual_impaired);
    assert!(t.flag_original);

    let elapsed = start.elapsed();
    assert!(
        elapsed.as_millis() < 50,
        "generating and verifying all 4 valid reference MKVs took {elapsed:?} (>= 50 ms)"
    );
}

#[test]
fn file_and_byte_reports_agree_on_valid_and_mutated_media() {
    let path =
        std::env::temp_dir().join(format!("uvrip-mkv-verify-test-{}.mkv", std::process::id()));
    for (mkv, passed) in [
        (valid_dv_p7_stdl_mkv(), true),
        (corrupt_rpu_crc32(), false),
        (unshifted_input_timing_jump(), false),
        (non_forced_object_in_forced_pgs(), false),
        (out_of_bounds_64bit_cue_mkv(), false),
    ] {
        std::fs::write(&path, &mkv.bytes).expect("write temp mkv");
        let file_report = verify_mkv_file(&path);
        std::fs::remove_file(&path).expect("remove temp mkv");
        let file_report = file_report.expect("verify_mkv_file");
        let bytes_report = verify_mkv_bytes(&mkv.bytes).expect("verify_mkv_bytes");

        assert_eq!(file_report.passed, passed);
        assert_eq!(
            file_report.to_json().unwrap(),
            bytes_report.to_json().unwrap()
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Dolby Vision P7 STDL Negative Mutations
// ---------------------------------------------------------------------------

#[test]
fn mutation_dv_dual_hevc_tracks_rejected() {
    // A separate EL track leaves the base layer without its enhancement data.
    let mkv = dual_hevc_tracks();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse dual HEVC MKV");
    assert!(!report.passed);
    assert_eq!(
        report.issues,
        vec![VerifyIssue::DualHevcTracks {
            track_numbers: vec![1, 2],
        }]
    );
}

#[test]
fn mutation_dv_missing_hvce_mapping_rejected() {
    // Regression: catches omitted hvcE BlockAdditionMapping on DV P7 STDL track.
    let mkv = missing_hvce_mapping();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse missing hvcE MKV");
    assert!(!report.passed);
    assert_eq!(
        report.issues,
        vec![VerifyIssue::MissingHvceMapping { track_number: 1 }]
    );
}

#[test]
fn mutation_dv_inverted_el_rpu_order_rejected() {
    // Regression: catches NAL_UNSPEC62 (RPU) emitted before NAL_UNSPEC63 (EL).
    let mkv = inverted_el_rpu_order();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse inverted EL/RPU MKV");
    assert!(!report.passed);
    assert_eq!(
        report.issues,
        vec![VerifyIssue::InvertedElRpuOrder {
            track_number: 1,
            block_index: 0,
        }]
    );
}

#[test]
fn mutation_dv_corrupt_rpu_crc32_rejected() {
    // Regression: catches bit corruption in trailing 4-byte RPU IEEE CRC-32.
    let mkv = corrupt_rpu_crc32();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse corrupt RPU CRC MKV");
    assert!(!report.passed);
    assert_eq!(report.issues.len(), 1);
    assert!(
        matches!(
            report.issues[0],
            VerifyIssue::CorruptRpuCrc32 {
                track_number: 1,
                block_index: 0,
                expected,
                actual,
            } if expected != actual
        ),
        "unexpected issues: {:?}",
        report.issues
    );
}

// ---------------------------------------------------------------------------
// 3. TrueHD / Atmos MAT Timing & Unlaced Framing Negative Mutations
// ---------------------------------------------------------------------------

#[test]
fn mutation_truehd_laced_block_rejected() {
    // Regression: catches FlagLacing=1 and multi-AU laced TrueHD SimpleBlocks.
    let mkv = laced_truehd_block();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse laced TrueHD MKV");
    assert!(!report.passed);
    assert_eq!(
        report.issues,
        vec![
            VerifyIssue::TrueHdLacingForbidden {
                track_number: 1,
                block_index: None,
            },
            VerifyIssue::TrueHdLacingForbidden {
                track_number: 1,
                block_index: Some(1),
            },
        ]
    );
}

#[test]
fn mutation_truehd_zero_default_duration_rejected() {
    // Regression: catches missing/zero DefaultDuration breaking Media3 rechunking.
    let mkv = zero_default_duration();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse zero DefaultDuration MKV");
    assert!(!report.passed);
    assert_eq!(
        report.issues,
        vec![VerifyIssue::TrueHdInvalidDefaultDuration {
            track_number: 1,
            default_duration_ns: Some(0),
        }]
    );
}

#[test]
fn mutation_truehd_keyframe_on_minor_au_rejected() {
    // Regression: catches SimpleBlock keyframe bit (0x80) set on a non-major-sync AU.
    let mkv = keyframe_on_minor_au();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse keyframe minor AU MKV");
    assert!(!report.passed);
    assert_eq!(
        report.issues,
        vec![VerifyIssue::TrueHdKeyframeOnMinorAu {
            track_number: 1,
            block_index: 1,
        }]
    );
}

#[test]
fn mutation_truehd_unshifted_seam_clock_jump_rejected() {
    // Regression: catches a PlayItem seam joined without re-timing (+759 ms on
    // both clocks), which makes a bitstreaming AVR re-lock.
    let mkv = unshifted_input_timing_jump();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse unshifted jump MKV");
    assert!(!report.passed);
    assert!(
        matches!(
            report.issues[..],
            [VerifyIssue::TrueHdOutputTimingGap {
                track_number: 1,
                block_index: 4,
                expected_timing: 1520,
                actual_timing: 37_952,
                ..
            }]
        ),
        "unexpected issues: {:?}",
        report.issues
    );
}

#[test]
fn mutation_truehd_output_clock_jump_with_contiguous_input_rejected() {
    // Regression: contiguous input_timing does not hide an output clock that
    // keeps PlayItem 2's unshifted epoch.
    let mkv = input_only_shift_breaking_advance();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse input-only shift MKV");
    assert!(!report.passed);
    assert!(
        matches!(
            report.issues[..],
            [VerifyIssue::TrueHdOutputTimingGap {
                track_number: 1,
                block_index: 4,
                expected_timing: 1520,
                actual_timing: 37_952,
                ..
            }]
        ),
        "unexpected issues: {:?}",
        report.issues
    );
}

/// Real-disc `TrueHD` timing pattern: jittered `input_timing` (FIFO arrival
/// time) and a sample-exact Restart Header `output_timing` on each major sync.
fn jittered_truehd_mkv(drop_au: Option<usize>) -> Vec<u8> {
    let input_timings: [u16; 10] = [1000, 1040, 1080, 1120, 1146, 1211, 1240, 1279, 1318, 1365];
    let blocks = input_timings
        .iter()
        .enumerate()
        .filter(|(idx, _)| Some(*idx) != drop_au)
        .enumerate()
        .map(|(block, (idx, &input))| {
            let is_major = idx % 5 == 0;
            let au = build_truehd_access_unit(
                is_major,
                0,
                input,
                SubstreamBuildConfig {
                    has_restart_header: is_major,
                    output_timing: 1360 + 40 * idx as u16,
                    max_matrix_chan: 1,
                    crc_present: true,
                    corrupt_restart_crc_xor: 0,
                    corrupt_parity_xor: 0,
                    corrupt_substream_crc_xor: 0,
                },
                0,
            );
            let rel_ts = i16::try_from(block * 8).expect("block timestamp fits i16");
            SimpleBlockSpec::unlaced(1, rel_ts, is_major, au)
        })
        .collect();
    let mut builder = MatroskaBuilder::new();
    let mut track = TrackSpec::new(1, TrackType::Audio, "A_TRUEHD");
    track.flag_lacing = Some(false);
    track.default_duration_ns = Some(TRUEHD_48KHZ_DEFAULT_DURATION_NS);
    builder.tracks.push(track);
    builder.clusters.push(ClusterSpec {
        timestamp: 0,
        blocks,
    });
    builder.build().bytes
}

#[test]
fn truehd_jittered_input_timing_from_real_discs_passes() {
    // Regression: the verifier required |input_timing delta - 40| <= 40 and a
    // constant output-input advance, rejecting byte-exact copies of real discs.
    let report = verify_mkv_bytes(&jittered_truehd_mkv(None)).expect("parse jittered TrueHD");
    assert_eq!(report.issues, Vec::<VerifyIssue>::new());
}

#[test]
fn truehd_dropped_minor_au_before_major_sync_rejected() {
    // Regression: the muxer dropped the minor AU preceding each major sync
    // while the old input_timing checks could not tell it from normal jitter.
    let report = verify_mkv_bytes(&jittered_truehd_mkv(Some(4))).expect("parse dropped AU");
    assert_eq!(
        report.issues,
        vec![VerifyIssue::TrueHdOutputTimingGap {
            track_number: 1,
            block_index: 4,
            expected_timing: 1520,
            actual_timing: 1560,
            delta_samples: 40,
        }]
    );
}

#[test]
fn truehd_major_sync_extension_is_not_reported_as_corruption() {
    // Regression: Atmos major syncs carry an extension block, so their
    // substream directory starts past byte 32. Reading it at 32 flagged every
    // major sync of an intact rip.
    let mkv = truehd_extended_major_sync();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse extended major sync MKV");
    assert!(
        report.issues.is_empty(),
        "unexpected issues: {:?}",
        report.issues
    );
}

#[test]
fn mutation_truehd_corrupt_check_nibble_rejected() {
    // Regression: catches forgotten AU[0] top-4-bit check_nibble recomputation.
    let mkv = corrupt_check_nibble();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse corrupt check_nibble MKV");
    assert!(!report.passed);
    assert_eq!(report.issues.len(), 1);
    assert!(
        matches!(
            report.issues[0],
            VerifyIssue::TrueHdCorruptCheckNibble {
                track_number: 1,
                block_index: 1,
                actual_fold,
            } if actual_fold != 0x0F
        ),
        "unexpected issues: {:?}",
        report.issues
    );
}

#[test]
fn mutation_truehd_corrupt_restart_header_crc_rejected() {
    // Regression: catches stale Restart Header CRC-8 (poly 0x1D) after output_timing shift.
    let mkv = corrupt_restart_header_crc();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse corrupt restart CRC MKV");
    assert!(!report.passed);
    assert_eq!(report.issues.len(), 1);
    assert!(
        matches!(
            report.issues[0],
            VerifyIssue::TrueHdCorruptRestartHeaderCrc {
                track_number: 1,
                block_index: 4,
                substream_index: 0,
                expected,
                actual,
            } if expected != actual
        ),
        "unexpected issues: {:?}",
        report.issues
    );
}

#[test]
fn mutation_truehd_corrupt_substream_crc_rejected() {
    // Regression: catches stale substream trailing CRC-8 (poly 0x63, init 0xA2).
    let mkv = corrupt_substream_parity_or_crc();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse corrupt substream CRC MKV");
    assert!(!report.passed);
    assert_eq!(report.issues.len(), 1);
    assert!(
        matches!(
            report.issues[0],
            VerifyIssue::TrueHdCorruptSubstreamCrc {
                track_number: 1,
                block_index: 4,
                substream_index: 0,
                expected,
                actual,
            } if expected != actual
        ),
        "unexpected issues: {:?}",
        report.issues
    );
}

#[test]
fn mutation_truehd_corrupt_substream_parity_rejected() {
    // Regression: catches stale substream trailing XOR parity ((XOR payload) ^ 0xA9).
    let mkv = corrupt_substream_parity();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse corrupt substream parity MKV");
    assert!(!report.passed);
    assert_eq!(report.issues.len(), 1);
    assert!(
        matches!(
            report.issues[0],
            VerifyIssue::TrueHdCorruptSubstreamParity {
                track_number: 1,
                block_index: 4,
                substream_index: 0,
                expected,
                actual,
            } if expected != actual
        ),
        "unexpected issues: {:?}",
        report.issues
    );
}

// ---------------------------------------------------------------------------
// 4. Forced PGS & EBML Void Pruning Negative Mutations
// ---------------------------------------------------------------------------

#[test]
fn mutation_pgs_unpruned_empty_forced_track_rejected() {
    // Regression: catches empty provisional FlagForced=1 PGS track left unpruned.
    let mkv = unpruned_empty_forced_pgs_track();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse unpruned PGS MKV");
    assert!(!report.passed);
    assert_eq!(
        report.issues,
        vec![VerifyIssue::UnprunedEmptyForcedPgsTrack { track_number: 3 }]
    );
}

#[test]
fn mutation_pgs_non_forced_object_after_cropped_object_rejected() {
    // Regression: catches hardcoded single-object / fixed-8-byte PCS parsing that
    // misses a non-forced object following a 16-byte 0x80-cropped forced object.
    let mkv = non_forced_object_in_forced_pgs();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse non-forced PGS MKV");
    assert!(!report.passed);
    assert_eq!(
        report.issues,
        vec![VerifyIssue::NonForcedObjectInForcedPgs {
            track_number: 2,
            block_index: 0,
            object_index: 2,
        }]
    );
}

// ---------------------------------------------------------------------------
// 5. LPCM & 64-bit CueClusterPosition Negative Mutations
// ---------------------------------------------------------------------------

#[test]
fn mutation_lpcm_big_endian_rejected() {
    // Regression: catches Dec 3 Warcraft big-endian A_PCM/INT/BIG defect.
    let mkv = big_endian_lpcm();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse big-endian LPCM MKV");
    assert!(!report.passed);
    assert_eq!(
        report.issues,
        vec![VerifyIssue::BigEndianLpcm { track_number: 1 }]
    );
}

#[test]
fn mutation_64bit_cue_cluster_position_out_of_bounds_rejected() {
    // Regression: if CueClusterPosition were truncated to u32,
    // `(1u64 << 32) + valid_cluster_pos` would alias onto the valid cluster offset
    // and silently pass. Rejecting it proves full 64-bit CueClusterPosition checks.
    let mkv = out_of_bounds_64bit_cue_mkv();
    let report = verify_mkv_bytes(&mkv.bytes).expect("parse >4GiB cue MKV");
    assert!(!report.passed);
    assert_eq!(report.issues.len(), 1);
    assert!(
        matches!(
            report.issues[0],
            VerifyIssue::InvalidCueClusterPosition {
                cue_time: 0,
                position,
            } if position > u64::from(u32::MAX)
        ),
        "unexpected issues: {:?}",
        report.issues
    );
}

// ---------------------------------------------------------------------------
// 6. MLP Spec Math Verification
// ---------------------------------------------------------------------------

#[test]
fn mlp_helpers_satisfy_spec_identities_and_mod65536_wrap() {
    // Substream CRC-8 algebraic identity: unaugmented init 0xA2 shifted 8 bits
    // mod 0x163 equals 0x3C, so 1-byte payload [b] MUST equal 0x3C ^ b.
    for byte in [0x00u8, 0x5A, 0xFF, 0xA9] {
        assert_eq!(substream_crc8(&[byte]), 0x3C ^ byte);
        assert_eq!(substream_parity(&[byte]), byte ^ 0xA9);
    }

    // Paired constant shift across 16-bit wraparound keeps mat_advance invariant.
    let samples = 40u16;
    let in_a = 65_520u16;
    let out_a = in_a.wrapping_add(samples).wrapping_add(320);
    let shift = 12_345u16;
    let in_b = in_a.wrapping_add(shift);
    let out_b = out_a.wrapping_add(shift);
    assert_eq!(mat_advance(out_a, samples, in_a), 320);
    assert_eq!(mat_advance(out_b, samples, in_b), 320);

    // Check nibble computation always produces 0x0F fold.
    let mut hdr = [0x00, 0x18, 0x12, 0x34];
    let dir = [0x20, 0x0B];
    let nib = compute_check_nibble(hdr, &dir);
    hdr[0] |= nib << 4;
    assert_eq!(check_nibble_fold(hdr, &dir), 0x0F);

    // Restart header CRC-8 detects single-bit flip in output_timing while
    // ignoring top 2 prefix bits of byte 0.
    let mut a = [0xF1u8, 0xEA, 0x05, 0x50, 0x01, 0x10];
    let mut b = a;
    b[0] &= 0x3F; // clear leading params/restart bits outside [start_bit=2..]
    assert_eq!(
        restart_header_crc8(&a, 2, 46),
        restart_header_crc8(&b, 2, 46)
    );
    a[3] ^= 0x01; // flip LSB of output_timing
    assert_ne!(
        restart_header_crc8(&a, 2, 46),
        restart_header_crc8(&b, 2, 46)
    );
}

// ---------------------------------------------------------------------------
// 7. UDF 2.50 Metadata Partition (FT=250) -> Mirror (FT=251) Failover
// ---------------------------------------------------------------------------

#[test]
fn udf250_primary_read_and_mirror_failover_on_corruption() {
    let payload = b"SYNTHETIC_UNENCRYPTED_PLAYLIST_PAYLOAD_BYTES".to_vec();
    let mut builder = Udf250Builder::new("TEST_UDF_250");
    builder.add_file("BDMV/PLAYLIST/00800.mpls", payload.clone());
    let mut vol = builder.build();

    let clean = vol
        .read_file("BDMV/PLAYLIST/00800.mpls")
        .expect("primary FT=250 read");
    assert_eq!(clean.volume_label, "TEST_UDF_250");
    assert_eq!(clean.data, payload);
    assert!(!clean.used_metadata_mirror);

    // Corrupt FT=250 metadata stream block 0 (FSD) while keeping EFE intact:
    // reader must detect ECMA-167 CRC failure and fail over to FT=251 mirror.
    let mut stream_corrupt = vol.clone();
    stream_corrupt.corrupt_primary_metadata_block(0);
    let failover_stream = stream_corrupt
        .read_file("BDMV/PLAYLIST/00800.mpls")
        .expect("FT=251 mirror failover after FSD corruption");
    assert_eq!(failover_stream.data, payload);
    assert!(failover_stream.used_metadata_mirror);

    // Corrupt FT=250 EFE directly: reader must also fail over to FT=251 mirror.
    vol.corrupt_primary_metadata_efe();
    let failover_efe = vol
        .read_file("BDMV/PLAYLIST/00800.mpls")
        .expect("FT=251 mirror failover after EFE corruption");
    assert_eq!(failover_efe.data, payload);
    assert!(failover_efe.used_metadata_mirror);
}

#[test]
fn udf250_mirror_failover_over_mock_transport_medium_error() {
    let disc = bdav_branch_synth();
    let expected_mpls = disc.files["BDMV/PLAYLIST/00800.mpls"].clone();
    let vol = disc.to_udf250_volume();

    let mut transport = MockOpticalTransport::from_udf_volume(&vol);
    transport.inject_fault(TransportFault::MediumError {
        lba: vol.metadata_main_efe_lba,
        sense: ScsiSense::UNRECOVERED_READ_ERROR.as_tuple(),
    });

    let outcome = read_udf250_file(
        |lba| transport.read_single_sector(lba),
        "BDMV/PLAYLIST/00800.mpls",
    )
    .expect("read via FT=251 mirror after FT=250 03/11/00 MediumError");

    assert_eq!(outcome.volume_label, "BDAV_BRANCH_SYNTH");
    assert!(outcome.used_metadata_mirror);
    assert_eq!(outcome.data, expected_mpls);
}

// ---------------------------------------------------------------------------
// 8. BDMV MPLS / CLPI EP_map / 192-byte BDAV M2TS Parsing
// ---------------------------------------------------------------------------

#[test]
fn bdav_branch_synth_parses_mpls_clpi_ep_map_and_bdav_packets() {
    let disc = bdav_branch_synth();

    // Verify main playlist (5 PlayItems + seamless connection_condition + STN + SubPath type 10).
    let main_mpls =
        parse_mpls(&disc.files["BDMV/PLAYLIST/00800.mpls"]).expect("parse main 00800.mpls");
    assert_eq!(main_mpls.play_items.len(), 5);
    assert_eq!(main_mpls.play_items[0].clip_name, "00001");
    assert_eq!(main_mpls.play_items[0].connection_condition, 1);
    for (idx, item) in main_mpls.play_items.iter().enumerate().skip(1) {
        assert_eq!(item.clip_name, format!("{:05}", idx + 1));
        assert_eq!(item.connection_condition, 5);
        assert_eq!(item.video_streams[0].pid, PID_VIDEO_BL);
        assert_eq!(item.audio_streams[0].pid, PID_AUDIO_TRUEHD);
        assert_eq!(item.pg_streams[0].pid, PID_SUBTITLE_PGS);
    }
    assert_eq!(main_mpls.sub_paths.len(), 1);
    assert_eq!(main_mpls.sub_paths[0].sub_path_type, 10);
    assert_eq!(main_mpls.sub_paths[0].sub_play_items.len(), 5);

    // Verify decoy playlists exist and permute the 5 clips differently from main.
    let main_order: Vec<&str> = main_mpls
        .play_items
        .iter()
        .map(|p| p.clip_name.as_str())
        .collect();
    for decoy in 801..=810 {
        let key = format!("BDMV/PLAYLIST/{decoy:05}.mpls");
        let parsed = parse_mpls(&disc.files[&key]).expect("parse decoy mpls");
        let order: Vec<&str> = parsed
            .play_items
            .iter()
            .map(|p| p.clip_name.as_str())
            .collect();
        assert_eq!(order.len(), 5);
        assert_ne!(order, main_order, "decoy {key} must differ from main");
    }

    // Verify CLPI EP_map coarse+fine SPNs point directly at unencrypted Video PUSI
    // 192-byte BDAV packets, and interleaved AC-3 core (0x0B77) exists on audio PID.
    let clpi_bytes = &disc.files["BDMV/CLIPINF/00001.clpi"];
    let m2ts_bytes = &disc.files["BDMV/STREAM/00001.m2ts"];
    let (ep_pid, ep_entries) = parse_clpi_ep_map(clpi_bytes).expect("parse CLPI EP_map");
    assert_eq!(ep_pid, PID_VIDEO_BL);
    assert_eq!(ep_entries.len(), 2);

    let packets = parse_bdav_packets(m2ts_bytes).expect("parse 192-byte BDAV packets");
    assert!(packets.iter().all(|p| p.cpi == 0)); // strictly unencrypted
    for entry in &ep_entries {
        let pkt = packets[entry.spn as usize];
        assert_eq!(pkt.pid, PID_VIDEO_BL);
        assert!(pkt.pusi, "EP_map SPN {} must land on video PUSI", entry.spn);
        let raw_start = (entry.spn as usize) * BDAV_PACKET_SIZE;
        assert_eq!(m2ts_bytes[raw_start + 4], 0x47);
    }

    let has_ac3_sync = m2ts_bytes
        .as_chunks::<BDAV_PACKET_SIZE>()
        .0
        .iter()
        .filter(|c| u16::from_be_bytes([c[5] & 0x1F, c[6]]) == PID_AUDIO_TRUEHD)
        .any(|c| c.windows(2).any(|w| w == [0x0B, 0x77]));
    assert!(
        has_ac3_sync,
        "expected interleaved 0x0B77 AC-3 core on audio PID"
    );
}

// ---------------------------------------------------------------------------
// 9. Stateful MockOpticalTransport Fault Injection
// ---------------------------------------------------------------------------

#[test]
fn mock_transport_short_transfer_zero_residual_detected() {
    // Regression: reproduces BP60 USB-bridge short transfer falsely reporting residual=0.
    let mut transport = MockOpticalTransport::new(16);
    transport.write_sector(5, [0xAB; SECTOR_SIZE]);
    transport.inject_fault(TransportFault::ShortTransferZeroResidual {
        lba: 5,
        returned_bytes: 1024,
    });

    let resp = transport
        .read_sectors(ReadRequest::new(5, 1))
        .expect("short transfer still returns GOOD status");
    assert_eq!(resp.expected_bytes, SECTOR_SIZE);
    assert_eq!(resp.data.len(), 1024);
    assert_eq!(resp.reported_residual, 0);
    assert!(resp.is_short_transfer_zero_residual());
}

#[test]
fn mock_transport_medium_errors_and_reject_fua() {
    let mut transport = MockOpticalTransport::new(64);
    transport.inject_fault(TransportFault::MediumError {
        lba: 10,
        sense: (0x03, 0x11, 0x00),
    });
    transport.inject_fault(TransportFault::MediumError {
        lba: 20,
        sense: (0x03, 0x11, 0x05),
    });
    transport.inject_fault(TransportFault::RejectFua);

    // Multi-sector read spanning bad LBA 10 must return 03/11/00.
    assert_eq!(
        transport.read_sectors(ReadRequest::new(8, 4)),
        Err(TransportError::ScsiCheckCondition(
            ScsiSense::UNRECOVERED_READ_ERROR
        ))
    );
    // Single-sector read on LBA 20 must return 03/11/05.
    assert_eq!(
        transport.read_sectors(ReadRequest::new(20, 1)),
        Err(TransportError::ScsiCheckCondition(
            ScsiSense::LEC_UNCORRECTABLE_ERROR
        ))
    );
    // FUA=1 read must be rejected with 05/24/00 while normal read on clean LBA succeeds.
    assert_eq!(
        transport.read_sectors(ReadRequest::with_fua(0, 1)),
        Err(TransportError::ScsiCheckCondition(
            ScsiSense::INVALID_FIELD_IN_CDB
        ))
    );
    assert_eq!(transport.fua_reads(), 1);
    assert!(transport.read_sectors(ReadRequest::new(0, 1)).is_ok());
}

#[test]
fn mock_transport_silent_bit_flip_detected_by_crc() {
    let mut transport = MockOpticalTransport::new(16);
    let clean_sector = [0x5Au8; SECTOR_SIZE];
    let clean_crc = crc32fast::hash(&clean_sector);
    transport.write_sector(3, clean_sector);
    transport.inject_fault(TransportFault::SilentBitFlip {
        lba: 3,
        byte_offset: 777,
    });

    let resp = transport
        .read_sectors(ReadRequest::new(3, 1))
        .expect("silent bit flip returns GOOD");
    assert_eq!(resp.data.len(), SECTOR_SIZE);
    assert_eq!(resp.reported_residual, 0);
    assert_eq!(resp.data[777], 0x5A ^ 0x01);
    assert_ne!(crc32fast::hash(&resp.data), clean_crc);
}

#[test]
fn mock_transport_unit_attention_reset_clears_volatile_state() {
    let mut transport = MockOpticalTransport::new(16);
    transport.inject_fault(TransportFault::UnitAttentionReset { after_reads: 2 });

    assert!(transport.volatile_state_intact());
    assert!(transport.read_sectors(ReadRequest::new(0, 1)).is_ok());
    assert!(transport.read_sectors(ReadRequest::new(1, 1)).is_ok());
    assert!(transport.volatile_state_intact());

    // 3rd read (after_reads == 2) triggers one-shot 06/29/00 reset and clears volatile state.
    assert_eq!(
        transport.read_sectors(ReadRequest::new(2, 1)),
        Err(TransportError::ScsiCheckCondition(
            ScsiSense::POWER_ON_OR_RESET
        ))
    );
    assert_eq!(transport.reset_events(), 1);
    assert!(!transport.volatile_state_intact());

    // Stage 4 recovery reconfirms volatile session state, and subsequent reads proceed.
    transport.reconfirm_volatile_state();
    assert!(transport.volatile_state_intact());
    assert!(transport.read_sectors(ReadRequest::new(2, 1)).is_ok());
    assert_eq!(transport.total_reads(), 4);
    assert_eq!(transport.history().len(), 4);
}
