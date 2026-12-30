//! Non-tautological integration tests for `uvrip-bdmv-mux` container and
//! elementary-stream codecs (`ebml`, `dv_stdl`, `truehd`, `pgs`, `mkv`).
//!
//! Every container test muxes real elementary inputs through `MatroskaMuxer`
//! and verifies the resulting MKV bytes independently via
//! `uvrip_mkv_verify::verify_mkv_bytes` with 0 issues.

#![forbid(unsafe_code)]

use std::io::Cursor;

use uvrip_bdmv_mux::dv_stdl::{
    build_default_hvcc, escape_hevc_ebsp, parse_length_prefixed_nals, unescape_hevc_rbsp,
    wrap_rpu_rbsp_unspec62, DvP7Config, DvStdlError, DvStdlInterleaver, NalFraming,
    HEVC_NAL_TYPE_UNSPEC62_RPU, HEVC_NAL_TYPE_UNSPEC63_EL,
};
use uvrip_bdmv_mux::ebml::{
    encode_sint, encode_void_exact, id, write_simple_block, ChapterAtom, EbmlError, EditionEntry,
    LacingMode, TrackEntryConfig, TrackType, VideoSettings, DEFAULT_TIMESTAMP_SCALE_NS,
};
use uvrip_bdmv_mux::mkv::{MatroskaMuxer, MuxerConfig};
use uvrip_bdmv_mux::mpls::{CONNECTION_NON_SEAMLESS, CONNECTION_SEAMLESS};
use uvrip_bdmv_mux::pgs::{
    parse_pgs_segments, pgs_track_config, push_pgs_segment, ForcedPgsSplitter,
    PgsCompositionObject, PgsCropRect, PgsPcs, PGS_FLAG_CROPPED, PGS_FLAG_FORCED, PGS_SEG_END,
    PGS_SEG_ODS, PGS_SEG_PCS, PGS_SEG_PDS, PGS_SEG_WDS, PGS_STATE_EPOCH_START, PGS_STATE_NORMAL,
};
use uvrip_bdmv_mux::pipeline::{
    mux_bdmv_playlist, MemoryBdmvSource, MuxPipelineOptions, CODING_EAC3, CODING_EAC3_SECONDARY,
    CODING_HEVC,
};
use uvrip_bdmv_mux::truehd::{
    ac3_core_track_config, apply_paired_timing_shift, check_nibble_fold, is_major_sync_au,
    mat_advance, read_input_timing, read_restart_output_timing, sample_timestamp_ns,
    substream_directory_start, truehd_track_config, TrueHdSeamProcessor, PES_EXTENSION_TRUEHD,
    TRUEHD_44_1KHZ_DEFAULT_DURATION_NS, TRUEHD_48KHZ_DEFAULT_DURATION_NS,
};
use uvrip_mkv_verify::{verify_mkv_bytes, TrackKind, VerifyIssue};
use uvrip_testgen::bdmv::{
    build_pes_packet, encode_mpls, push_bdav_ts_packets, MplsSpec, PlayItemSpec, StnStream,
};
use uvrip_testgen::mlp::{
    build_major_sync_header, build_substream_segment, build_truehd_access_unit,
    compute_check_nibble, with_major_sync_extension, SubstreamBuildConfig,
};

// ---------------------------------------------------------------------------
// 1. EBML Exact Void & Signed Integer Boundary Tests
// ---------------------------------------------------------------------------

#[test]
fn ebml_void_exact_handles_vint_width_transitions_above_128_bytes() {
    // A single-byte VINT used to cap an EBML Void at 128 bytes.
    // Verify every VINT transition boundary from 2 bytes up through 65,536 bytes.
    assert_eq!(
        encode_void_exact(0),
        Err(EbmlError::VoidTooSmall { len: 0 })
    );
    assert_eq!(
        encode_void_exact(1),
        Err(EbmlError::VoidTooSmall { len: 1 })
    );

    let boundary_lengths = [
        2usize, 3, 127, 128, 129, 130, 255, 256, 16_384, 16_385, 16_386, 65_536,
    ];
    for len in boundary_lengths {
        let void = encode_void_exact(len).expect("valid EBML Void");
        assert_eq!(void.len(), len, "Void length mismatch for {len}");
        assert_eq!(void[0], 0xEC, "Void must start with 0xEC");

        // Decode the VINT size and verify it never hits reserved all-ones and
        // accounts for the exact remaining payload bytes.
        let width = (void[1].leading_zeros() as usize) + 1;
        assert!((1..=8).contains(&width));
        let mask = (1u8 << (8 - width)) - 1;
        let mut decoded = u64::from(void[1] & mask);
        for &b in &void[2..=width] {
            decoded = (decoded << 8) | u64::from(b);
        }
        let all_ones = (1u64 << (7 * width)) - 1;
        assert_ne!(
            decoded, all_ones,
            "Void of {len} bytes collided with reserved unknown-size VINT"
        );
        assert_eq!(1 + width + decoded as usize, len);
    }
}

#[test]
fn block_body_size_includes_the_second_track_vint_byte() {
    // Track 127 and a 127-byte body both exceed the one-byte VINT limit.
    let mut out = vec![];
    write_simple_block(&mut out, 127, -2, true, LacingMode::None, &[0x33; 122]).unwrap();
    assert_eq!(&out[..8], &[0xa3, 0x40, 0x7f, 0x40, 0x7f, 0xff, 0xfe, 0x80]);
    assert_eq!(&out[8..], &[0x33; 122]);
}

#[test]
fn ebml_sint_minimal_twos_complement_encoding() {
    // Regression: catches redundant leading sign-extension bytes or wrong sign bit.
    assert_eq!(encode_sint(0), vec![0x00]);
    assert_eq!(encode_sint(1), vec![0x01]);
    assert_eq!(encode_sint(-1), vec![0xFF]);
    assert_eq!(encode_sint(127), vec![0x7F]);
    assert_eq!(encode_sint(128), vec![0x00, 0x80]);
    assert_eq!(encode_sint(-128), vec![0x80]);
    assert_eq!(encode_sint(-129), vec![0xFF, 0x7F]);
    assert_eq!(encode_sint(i64::MIN), i64::MIN.to_be_bytes().to_vec());
    assert_eq!(encode_sint(i64::MAX), i64::MAX.to_be_bytes().to_vec());
}

// ---------------------------------------------------------------------------
// 2. Dolby Vision Profile 7 STDL Interleaver + MatroskaMuxer -> mkv-verify
// ---------------------------------------------------------------------------

fn build_rpu_nal(frame_index: u8, corrupt_crc: bool) -> Vec<u8> {
    let body = [0x19, 0x08, 0x00, 0x00, 0x01, frame_index, 0x42, 0x99];
    let mut crc = crc32fast::hash(&body);
    if corrupt_crc {
        crc ^= 0x0000_0001;
    }
    let mut rbsp = Vec::with_capacity(body.len() + 4);
    rbsp.extend_from_slice(&body);
    rbsp.extend_from_slice(&crc.to_be_bytes());
    if corrupt_crc {
        let mut nal = vec![0x7C, 0x01];
        nal.extend_from_slice(&escape_hevc_ebsp(&rbsp));
        nal
    } else {
        wrap_rpu_rbsp_unspec62(&rbsp).expect("valid RPU wrap")
    }
}

fn push_annex_b(out: &mut Vec<u8>, nal: &[u8]) {
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    out.extend_from_slice(nal);
}

#[test]
fn dv_p7_stdl_interleaved_mux_passes_mkv_verify() {
    // Regression: verifies single-track DV P7 STDL muxing strips EL AUD (type 35),
    // escapes EL payloads inside NAL_UNSPEC63 with 0x03 emulation prevention,
    // places NAL_UNSPEC63 strictly before NAL_UNSPEC62 even when input EL places
    // RPU first, preserves RPU IEEE CRC-32, and emits dvcC + hvcE + MaxBlockAdditionID=1.
    let interleaver = DvStdlInterleaver::new();

    // Frame 0: Annex-B BL IDR + Annex-B EL (with EL AUD, inverted RPU-before-EL
    // order, and emulation-prevention trigger bytes 0x00 0x00 0x01 / 0x00 0x00 0x03).
    let mut bl_frame0 = Vec::new();
    push_annex_b(&mut bl_frame0, &[0x40, 0x01, 0x0C, 0x01]); // VPS (type 32)
    push_annex_b(&mut bl_frame0, &[0x26, 0x01, 0xAA, 0xBB, 0x00, 0xCC]); // IDR_W_RADL (type 19)

    // Valid Annex-B EL EBSP containing emulation-prevention triplets (0x00 0x00 0x03)
    // that MUST be re-escaped to 0x00 0x00 0x03 0x03 inside NAL_UNSPEC63.
    let raw_el_idr = [
        0x26, 0x01, 0x55, 0x00, 0x00, 0x03, 0x01, 0x00, 0x00, 0x03, 0x00, 0x77, 0x88,
    ];
    let mut el_frame0 = Vec::new();
    push_annex_b(&mut el_frame0, &[0x46, 0x01, 0x10]); // EL AUD (type 35) — MUST be stripped
    push_annex_b(&mut el_frame0, &build_rpu_nal(0, false)); // RPU placed BEFORE EL in input
    push_annex_b(&mut el_frame0, &raw_el_idr);

    let interleaved0 = interleaver
        .interleave(
            &bl_frame0,
            NalFraming::AnnexB,
            &el_frame0,
            NalFraming::AnnexB,
        )
        .expect("interleave Annex-B frame 0");
    assert!(interleaved0.is_keyframe);
    assert_eq!(interleaved0.bl_nal_count, 2);
    assert_eq!(interleaved0.el_nal_count, 1);
    assert_eq!(interleaved0.rpu_nal_count, 1);
    assert_eq!(interleaved0.stripped_el_aud_count, 1);

    // Verify NAL_UNSPEC63 strictly precedes NAL_UNSPEC62, inserted 2 EBSP 0x03
    // bytes, and unescapes back to exact raw_el_idr.
    let out_nals =
        parse_length_prefixed_nals(&interleaved0.payload, 4).expect("parse interleaved NALs");
    assert_eq!(out_nals.len(), 4);
    assert_eq!((out_nals[2][0] >> 1) & 0x3F, HEVC_NAL_TYPE_UNSPEC63_EL);
    assert_eq!((out_nals[3][0] >> 1) & 0x3F, HEVC_NAL_TYPE_UNSPEC62_RPU);
    assert_eq!(out_nals[2].len(), 2 + raw_el_idr.len() + 2);
    assert_eq!(unescape_hevc_rbsp(&out_nals[2][2..]), raw_el_idr);

    // Frame 1: Length-prefixed BL TRAIL_R (non-keyframe) + length-prefixed EL
    // containing literal 0x00 0x00 0x01 to verify length-prefixed EBSP escaping.
    let bl_trail = [0x02, 0x01, 0xDE, 0xAD, 0xBE, 0xEF];
    let mut bl_frame1 = Vec::new();
    bl_frame1.extend_from_slice(&(bl_trail.len() as u32).to_be_bytes());
    bl_frame1.extend_from_slice(&bl_trail);

    let el_trail = [0x02, 0x01, 0x00, 0x00, 0x01, 0x22, 0x33, 0x44];
    let rpu1 = build_rpu_nal(1, false);
    let mut el_frame1 = Vec::new();
    el_frame1.extend_from_slice(&(el_trail.len() as u32).to_be_bytes());
    el_frame1.extend_from_slice(&el_trail);
    el_frame1.extend_from_slice(&(rpu1.len() as u32).to_be_bytes());
    el_frame1.extend_from_slice(&rpu1);

    let interleaved1 = interleaver
        .interleave(&bl_frame1, NalFraming::Auto, &el_frame1, NalFraming::Auto)
        .expect("interleave length-prefixed frame 1");
    assert!(!interleaved1.is_keyframe);
    let out_nals1 =
        parse_length_prefixed_nals(&interleaved1.payload, 4).expect("parse frame 1 NALs");
    assert_eq!(out_nals1[1].len(), 2 + el_trail.len() + 1);
    assert_eq!(unescape_hevc_rbsp(&out_nals1[1][2..]), el_trail);

    // Mux into Matroska with DV P7 BlockAdditionMappings + Chapters.
    let mut video_track = TrackEntryConfig::new(1, TrackType::Video, "V_MPEGH/ISO/HEVC");
    video_track.codec_private = Some(build_default_hvcc());
    video_track.default_duration_ns = Some(41_708_333);
    video_track.video = Some(VideoSettings::new(3840, 2160));
    DvP7Config::default().apply_to_track(&mut video_track);

    let mut cfg = MuxerConfig::new(vec![video_track]);
    cfg.chapters.push(EditionEntry {
        uid: 100,
        is_default: true,
        is_hidden: false,
        chapters: vec![ChapterAtom {
            uid: 101,
            time_start_ns: 0,
            time_end_ns: Some(83_416_666),
            title: "Chapter 1".to_owned(),
            language_bcp47: Some("en".to_owned()),
            hidden: false,
        }],
    });

    let mut muxer = MatroskaMuxer::new(Cursor::new(Vec::new()), cfg).expect("init DV muxer");
    muxer
        .write_packet(1, 0, interleaved0.is_keyframe, &interleaved0.payload)
        .expect("write frame 0");
    muxer
        .write_packet(
            1,
            41_708_333,
            interleaved1.is_keyframe,
            &interleaved1.payload,
        )
        .expect("write frame 1");
    let finished = muxer.finish().expect("finish DV muxer");
    let mkv_bytes = finished.writer.into_inner();

    let report = verify_mkv_bytes(&mkv_bytes).expect("verify DV P7 STDL MKV");
    assert!(report.passed, "DV P7 STDL verify failed: {report:?}");
    assert_eq!(report.issues, Vec::<VerifyIssue>::new());
    assert_eq!(report.timestamp_scale_ns, Some(DEFAULT_TIMESTAMP_SCALE_NS));
    assert_eq!(report.tracks.len(), 1);
    assert_eq!(report.tracks[0].track_type, TrackKind::Video);
    assert_eq!(report.tracks[0].max_block_addition_id, 1);
    assert_eq!(
        report.tracks[0].block_addition_types,
        vec!["dvcC".to_owned(), "hvcE".to_owned()]
    );
    assert_eq!(report.tracks[0].block_count, 2);
}

#[test]
fn dv_p7_stdl_rejects_corrupt_rpu_crc32() {
    // Regression: corrupt RPU CRC-32 must be rejected before muxing rather than
    // silently emitting an invalid Dolby Vision frame.
    let interleaver = DvStdlInterleaver::new();
    let mut bl = Vec::new();
    push_annex_b(&mut bl, &[0x26, 0x01, 0xAA, 0xBB]);
    let mut el = Vec::new();
    push_annex_b(&mut el, &[0x26, 0x01, 0x55, 0x66]);
    push_annex_b(&mut el, &build_rpu_nal(0, true));

    let err = interleaver
        .interleave(&bl, NalFraming::AnnexB, &el, NalFraming::AnnexB)
        .expect_err("corrupt RPU CRC-32 must fail");
    assert!(
        matches!(err, DvStdlError::CorruptRpuCrc32 { expected, actual } if expected != actual),
        "unexpected error: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 3. TrueHD/Atmos Seamless-Branching + AC-3 Core Split -> mkv-verify
// ---------------------------------------------------------------------------

/// Builds a valid 128-byte 48 kHz 32 kbps ATSC A/52 AC-3 core frame (`0x0B77`).
fn build_ac3_core_frame_48khz(tag: u8) -> Vec<u8> {
    let mut frame = vec![0u8; 128];
    frame[0] = 0x0B;
    frame[1] = 0x77;
    frame[4] = 0x00; // fscod=0 (48 kHz), frmsizecod=0 (64 words = 128 bytes)
    frame[5] = 0x40;
    frame[6] = tag;
    frame
}

fn build_au(is_major: bool, rate_code: u8, input_timing: u16, advance: u16) -> Vec<u8> {
    let spa: u16 = match rate_code {
        1 | 9 => 80,
        2 | 10 => 160,
        _ => 40,
    };
    let out_timing = input_timing.wrapping_add(spa).wrapping_add(advance);
    build_truehd_access_unit(
        is_major,
        rate_code,
        input_timing,
        SubstreamBuildConfig {
            has_restart_header: is_major,
            output_timing: out_timing,
            max_matrix_chan: 1,
            crc_present: true,
            corrupt_restart_crc_xor: 0,
            corrupt_parity_xor: 0,
            corrupt_substream_crc_xor: 0,
        },
        0,
    )
}

#[test]
fn truehd_two_playitem_seam_with_ac3_split_overlap_and_759ms_jump_passes_mkv_verify() {
    // Regression: verifies a 2-PlayItem TrueHD stream with interleaved 0x0B77
    // AC-3 core frames, 2 trailing minor overlap AUs in PlayItem 1, 1 leading
    // minor overlap AU in PlayItem 2, and a +759 ms (+36,432 samples at 48 kHz)
    // clock-epoch jump:
    // - Splits AC-3 core into companion A_AC3 track
    // - Prunes overlap minor AUs without dropping PlayItem 2's Major Sync
    // - Applies paired mod-65536 shift to input_timing AND Restart Header output_timing
    // - Recomputes check_nibble, Restart Header CRC-8 (0x1D), and Substream parity + CRC-8
    // - Passes uvrip_mkv_verify::verify_mkv_bytes with 0 issues.
    const ADVANCE: u16 = 320;
    const JUMP_759MS_SAMPLES: u16 = 36_432;

    // PlayItem 1: 4 active AUs (1000..1120) + 2 trailing minor overlap AUs (1160, 1200),
    // interleaved with 2 AC-3 core frames.
    let mut pi1_stream = Vec::new();
    pi1_stream.extend_from_slice(&build_ac3_core_frame_48khz(0xA1));
    pi1_stream.extend_from_slice(&build_au(true, 0, 1000, ADVANCE));
    pi1_stream.extend_from_slice(&build_au(false, 0, 1040, ADVANCE));
    pi1_stream.extend_from_slice(&build_au(false, 0, 1080, ADVANCE));
    pi1_stream.extend_from_slice(&build_ac3_core_frame_48khz(0xA2));
    pi1_stream.extend_from_slice(&build_au(false, 0, 1120, ADVANCE));
    // Trailing minor overlap AUs beyond PlayItem 1 out_time:
    pi1_stream.extend_from_slice(&build_au(false, 0, 1160, ADVANCE));
    pi1_stream.extend_from_slice(&build_au(false, 0, 1200, ADVANCE));

    // PlayItem 2: 1 leading minor overlap AU before Major Sync + 4 AUs jumped by +759 ms,
    // interleaved with 1 AC-3 core frame.
    let pi2_base = 1160u16.wrapping_add(JUMP_759MS_SAMPLES);
    let mut pi2_stream = Vec::new();
    pi2_stream.extend_from_slice(&build_au(false, 0, pi2_base.wrapping_sub(40), ADVANCE));
    pi2_stream.extend_from_slice(&build_ac3_core_frame_48khz(0xB1));
    pi2_stream.extend_from_slice(&build_au(true, 0, pi2_base, ADVANCE));
    pi2_stream.extend_from_slice(&build_au(false, 0, pi2_base.wrapping_add(40), ADVANCE));
    pi2_stream.extend_from_slice(&build_au(false, 0, pi2_base.wrapping_add(80), ADVANCE));
    pi2_stream.extend_from_slice(&build_au(false, 0, pi2_base.wrapping_add(120), ADVANCE));

    let mut proc = TrueHdSeamProcessor::with_seam_holdback(2);
    let mut all_thd = Vec::new();
    let mut all_ac3 = Vec::new();

    let b1 = proc
        .feed_interleaved_bytes(&pi1_stream)
        .expect("feed PlayItem 1");
    all_thd.extend(b1.truehd_aus);
    all_ac3.extend(b1.ac3_frames);

    // Signal PlayItem 1 -> 2 seam, pruning the 2 trailing minor overlap AUs.
    let b_seam = proc.begin_next_play_item(2).expect("seam PlayItem 1 -> 2");
    assert_eq!(b_seam.pruned_overlap_aus, 2);
    all_thd.extend(b_seam.truehd_aus);
    all_ac3.extend(b_seam.ac3_frames);

    let b2 = proc
        .feed_interleaved_bytes(&pi2_stream)
        .expect("feed PlayItem 2");
    all_thd.extend(b2.truehd_aus);
    all_ac3.extend(b2.ac3_frames);

    let b_end = proc.finish().expect("finish TrueHD processor");
    all_thd.extend(b_end.truehd_aus);
    all_ac3.extend(b_end.ac3_frames);

    // 2 trailing minor AUs + 1 leading minor AU pruned; all 8 real AUs retained.
    assert_eq!(proc.total_pruned_overlap_aus(), 3);
    assert_eq!(all_thd.len(), 8);
    assert_eq!(all_ac3.len(), 3);
    assert_eq!(all_ac3[0].data[6], 0xA1);
    assert_eq!(all_ac3[1].data[6], 0xA2);
    assert_eq!(all_ac3[2].data[6], 0xB1);
    assert_eq!(all_ac3[0].timestamp_ns, 0);
    assert_eq!(all_ac3[1].timestamp_ns, 32_000_000);
    assert_eq!(all_ac3[2].timestamp_ns, 64_000_000);

    // Verify contiguous shifted input_timing, exact rational timestamps, and keyframes.
    for (idx, au) in all_thd.iter().enumerate() {
        let expected_in = 1000u16.wrapping_add((idx as u16) * 40);
        assert_eq!(au.input_timing, expected_in);
        assert_eq!(read_input_timing(&au.data), Some(expected_in));
        assert_eq!(
            au.timestamp_ns,
            sample_timestamp_ns(idx as u64 * 40, 48_000)
        );
        assert_eq!(au.is_keyframe, idx == 0 || idx == 4);
        assert_eq!(au.default_duration_ns, TRUEHD_48KHZ_DEFAULT_DURATION_NS);
    }

    // Mux TrueHD (Track 1) + companion AC-3 core (Track 2) into Matroska.
    let thd_track = truehd_track_config(1, 48_000, 8);
    let ac3_track = ac3_core_track_config(2, 48_000, 6);
    let mut muxer = MatroskaMuxer::new(
        Cursor::new(Vec::new()),
        MuxerConfig::new(vec![thd_track, ac3_track]),
    )
    .expect("init TrueHD+AC3 muxer");

    for au in &all_thd {
        muxer
            .write_packet(1, au.timestamp_ns, au.is_keyframe, &au.data)
            .expect("write TrueHD AU");
    }
    for ac3 in &all_ac3 {
        muxer
            .write_packet(2, ac3.timestamp_ns, true, &ac3.data)
            .expect("write AC-3 core");
    }
    let finished = muxer.finish().expect("finish TrueHD+AC3 muxer");
    let mkv_bytes = finished.writer.into_inner();

    let report = verify_mkv_bytes(&mkv_bytes).expect("verify TrueHD+AC3 MKV");
    assert!(report.passed, "TrueHD+AC3 verify failed: {report:?}");
    assert_eq!(report.issues, Vec::<VerifyIssue>::new());
    assert_eq!(report.tracks.len(), 2);
    assert_eq!(report.tracks[0].codec_id, "A_TRUEHD");
    assert!(!report.tracks[0].flag_lacing);
    assert_eq!(
        report.tracks[0].default_duration_ns,
        Some(TRUEHD_48KHZ_DEFAULT_DURATION_NS)
    );
    assert_eq!(report.tracks[0].block_count, 8);
    assert_eq!(report.tracks[1].codec_id, "A_AC3");
    assert_eq!(report.tracks[1].block_count, 3);
}

#[test]
fn truehd_jittered_input_timing_inside_a_clip_keeps_every_au_byte_exact() {
    // Regression: real Blu-ray TrueHD input_timing is the encoder FIFO arrival
    // time and jitters (per-AU deltas 25..85). The seam processor
    // treated the minor AU before each major sync (delta -14 here) as a
    // duplicate and dropped it, so decoders rejected the next packet.
    let input_timings: [u16; 10] = [1000, 1040, 1080, 1120, 1146, 1211, 1240, 1279, 1318, 1365];
    let out0 = 1000u16 + 40 + 320;
    let aus: Vec<Vec<u8>> = input_timings
        .iter()
        .enumerate()
        .map(|(idx, &input)| {
            let is_major = idx % 5 == 0;
            // Majors carry the sample-exact output clock: out0 + 40 per AU.
            let output = out0 + 40 * idx as u16;
            build_au(
                is_major,
                0,
                input,
                output.wrapping_sub(input).wrapping_sub(40),
            )
        })
        .collect();
    assert_eq!(read_restart_output_timing(&aus[5], 1), Some(out0 + 200));

    let mut proc = TrueHdSeamProcessor::with_seam_holdback(2);
    let mut emitted = Vec::new();
    for au in &aus {
        let batch = proc
            .feed_pes_payload(au, Some(PES_EXTENSION_TRUEHD))
            .expect("feed TrueHD PES");
        emitted.extend(batch.truehd_aus);
    }
    emitted.extend(proc.finish().expect("finish").truehd_aus);

    assert_eq!(proc.total_pruned_overlap_aus(), 0);
    assert_eq!(emitted.len(), aus.len());
    for (idx, (au, original)) in emitted.iter().zip(&aus).enumerate() {
        assert_eq!(&au.data, original, "AU {idx} must pass through unmodified");
        assert_eq!(
            au.timestamp_ns,
            sample_timestamp_ns(idx as u64 * 40, 48_000)
        );
    }

    let mut muxer = MatroskaMuxer::new(
        Cursor::new(Vec::new()),
        MuxerConfig::new(vec![truehd_track_config(1, 48_000, 8)]),
    )
    .expect("init TrueHD muxer");
    for au in &emitted {
        muxer
            .write_packet(1, au.timestamp_ns, au.is_keyframe, &au.data)
            .expect("write TrueHD AU");
    }
    let mkv = muxer.finish().expect("finish muxer").writer.into_inner();
    let report = verify_mkv_bytes(&mkv).expect("verify jittered TrueHD MKV");
    assert_eq!(report.issues, Vec::<VerifyIssue>::new());
}

#[test]
fn truehd_never_drops_major_sync_and_handles_multi_substream_wraparound() {
    // Regression 1: pruning budget exceeding trailing minor count must NEVER drop a Major Sync.
    let mut proc = TrueHdSeamProcessor::with_seam_holdback(3);
    let _ = proc
        .push_au(build_au(true, 8, 65_500, 320))
        .expect("push 44.1k major");
    let _ = proc
        .push_au(build_au(false, 8, 65_500u16.wrapping_add(40), 320))
        .expect("push 44.1k minor");
    let seam = proc
        .begin_next_play_item(5)
        .expect("prune with large budget");
    assert_eq!(seam.pruned_overlap_aus, 1);
    assert_eq!(seam.truehd_aus.len(), 1);
    assert!(is_major_sync_au(&seam.truehd_aus[0].data));
    assert_eq!(
        seam.truehd_aus[0].default_duration_ns,
        TRUEHD_44_1KHZ_DEFAULT_DURATION_NS
    );

    // Regression 2: 2-substream Atmos-style AU crossing 16-bit wraparound shifts
    // BOTH substreams' Restart Headers and passes mkv-verify with 0 issues.
    let in_a: u16 = 65_520;
    let out_a = in_a.wrapping_add(40).wrapping_add(320);
    let sub0 = build_substream_segment(SubstreamBuildConfig {
        has_restart_header: true,
        output_timing: out_a,
        max_matrix_chan: 1,
        crc_present: true,
        corrupt_restart_crc_xor: 0,
        corrupt_parity_xor: 0,
        corrupt_substream_crc_xor: 0,
    });
    let sub1 = build_substream_segment(SubstreamBuildConfig {
        has_restart_header: true,
        output_timing: out_a,
        max_matrix_chan: 5,
        crc_present: true,
        corrupt_restart_crc_xor: 0,
        corrupt_parity_xor: 0,
        corrupt_substream_crc_xor: 0,
    });
    let end0_words = (sub0.len() / 2) as u16;
    let end1_words = ((sub0.len() / 2) + (sub1.len() / 2)) as u16;
    let dir0 = (0x2000u16 | (end0_words & 0x0FFF)).to_be_bytes();
    let dir1 = (0x2000u16 | (end1_words & 0x0FFF)).to_be_bytes();
    let dir = [dir0[0], dir0[1], dir1[0], dir1[1]];
    let ms = build_major_sync_header(0, 2);
    let total_bytes = 4 + ms.len() + dir.len() + sub0.len() + sub1.len();
    let size_words = (total_bytes / 2) as u16;
    let mut hdr = [
        ((size_words >> 8) & 0x0F) as u8,
        (size_words & 0xFF) as u8,
        (in_a >> 8) as u8,
        (in_a & 0xFF) as u8,
    ];
    hdr[0] |= compute_check_nibble(hdr, &dir) << 4;

    let mut au = Vec::with_capacity(total_bytes);
    au.extend_from_slice(&hdr);
    au.extend_from_slice(&ms);
    au.extend_from_slice(&dir);
    au.extend_from_slice(&sub0);
    au.extend_from_slice(&sub1);

    let shift: u16 = 29_104;
    let summary = apply_paired_timing_shift(&mut au, shift, 2).expect("shift 2-substream AU");
    assert_eq!(summary.restart_headers_shifted, 2);
    assert_eq!(summary.substream_crcs_recomputed, 2);
    assert_eq!(summary.new_input_timing, in_a.wrapping_add(shift));
    assert_eq!(
        mat_advance(out_a.wrapping_add(shift), 40, summary.new_input_timing),
        320
    );

    let mut muxer = MatroskaMuxer::new(
        Cursor::new(Vec::new()),
        MuxerConfig::new(vec![truehd_track_config(1, 48_000, 8)]),
    )
    .expect("init 2-substream muxer");
    muxer
        .write_packet(1, 0, true, &au)
        .expect("write shifted AU");
    let finished = muxer.finish().expect("finish 2-substream muxer");
    let report = verify_mkv_bytes(&finished.writer.into_inner()).expect("verify 2-substream MKV");
    assert!(report.passed, "2-substream verify failed: {report:?}");
    assert_eq!(report.issues, Vec::<VerifyIssue>::new());
}

// ---------------------------------------------------------------------------
// 4. Single-Pass Forced PGS Splitting & In-Place Void Pruning -> mkv-verify
// ---------------------------------------------------------------------------

fn build_synthetic_pgs_ds(comp_num: u16, state: u8, objects: &[PgsCompositionObject]) -> Vec<u8> {
    let pcs = PgsPcs {
        video_width: 1920,
        video_height: 1080,
        frame_rate: 0x10,
        composition_number: comp_num,
        composition_state: state,
        palette_update_flag: 0x00,
        palette_id: 0x00,
        objects: objects.to_vec(),
    };
    let mut out = Vec::new();
    push_pgs_segment(&mut out, PGS_SEG_PCS, &pcs.encode_payload());
    if !objects.is_empty() {
        // WDS defining windows 0 and 1
        let wds = [
            2, // 2 windows
            0, 0x00, 0x64, 0x03, 0x20, 0x01, 0x40, 0x00, 0x40, // window 0
            1, 0x00, 0x64, 0x03, 0x70, 0x01, 0x40, 0x00, 0x40, // window 1
        ];
        push_pgs_segment(&mut out, PGS_SEG_WDS, &wds);
        let pds = [0, 0, 0, 0xEB, 0x80, 0x80, 0xFF];
        push_pgs_segment(&mut out, PGS_SEG_PDS, &pds);
        for obj in objects {
            let id_be = obj.object_id.to_be_bytes();
            let ods = [id_be[0], id_be[1], 0, 0xC0, 0, 0, 4, 0, 2, 0, 2, 0x00, 0x00];
            push_pgs_segment(&mut out, PGS_SEG_ODS, &ods);
        }
    }
    push_pgs_segment(&mut out, PGS_SEG_END, &[]);
    out
}

fn init_pgs_void_pruning_muxer() -> (MatroskaMuxer<Cursor<Vec<u8>>>, u64, usize) {
    let mut video = TrackEntryConfig::new(1, TrackType::Video, "V_MPEGH/ISO/HEVC");
    video.codec_private = Some(build_default_hvcc());
    video.video = Some(VideoSettings::new(1920, 1080));

    let en_full = pgs_track_config(2, Some("en"), false, false);
    let fr_full = pgs_track_config(3, Some("fr"), false, false);
    let en_forced = pgs_track_config(4, Some("en"), true, true);
    let mut fr_forced = pgs_track_config(5, Some("fr"), true, true);
    // Make provisional Track 5's TrackEntry > 128 bytes to exercise 2-byte VINT Void.
    fr_forced.name = Some(
        "French Forced Subtitles (Provisional Single-Pass Trailing Track Exceeding 128 Bytes)"
            .to_owned(),
    );

    let mut muxer = MatroskaMuxer::new(
        Cursor::new(Vec::new()),
        MuxerConfig::new(vec![video, en_full, fr_full, en_forced, fr_forced]),
    )
    .expect("init PGS muxer");

    let (fr_forced_start, fr_forced_len) = muxer
        .track_entry_span(5)
        .expect("provisional track 5 span recorded");
    assert!(
        fr_forced_len > 128,
        "Track 5 span must exceed 128 B to exercise multi-byte VINT Void (got {fr_forced_len})"
    );

    // Write a video keyframe so Cluster 0 exists in the buffer.
    let mut video_frame = Vec::new();
    let idr = [0x26u8, 0x01, 0x12, 0x34, 0x56, 0x78];
    video_frame.extend_from_slice(&(idr.len() as u32).to_be_bytes());
    video_frame.extend_from_slice(&idr);
    muxer
        .write_packet(1, 0, true, &video_frame)
        .expect("write video frame");

    (muxer, fr_forced_start, fr_forced_len)
}

const fn pgs_obj(
    object_id: u16,
    window_id: u8,
    flags: u8,
    x: u16,
    y: u16,
    crop: Option<PgsCropRect>,
) -> PgsCompositionObject {
    PgsCompositionObject {
        object_id,
        window_id,
        flags,
        x,
        y,
        crop,
    }
}

fn write_mixed_en_pgs(muxer: &mut MatroskaMuxer<Cursor<Vec<u8>>>) {
    // English mixed normal+forced PGS:
    // Object 0: normal uncropped (8B), Object 1 (#2): forced + 0x80-cropped (16B),
    // Object 2 (#3): normal uncropped (8B) placed AFTER cropped object.
    let mut en_splitter = ForcedPgsSplitter::new();
    let expected_crop = PgsCropRect {
        x: 8,
        y: 4,
        width: 320,
        height: 64,
    };
    let en_ds1 = build_synthetic_pgs_ds(
        0,
        PGS_STATE_EPOCH_START,
        &[
            pgs_obj(10, 0, 0x00, 100, 800, None),
            pgs_obj(
                11,
                1,
                PGS_FLAG_CROPPED | PGS_FLAG_FORCED,
                100,
                880,
                Some(expected_crop),
            ),
            pgs_obj(12, 0, 0x00, 100, 960, None),
        ],
    );
    let split1 = en_splitter
        .process_display_set(100_000_000, &en_ds1)
        .expect("split en DS 1");
    assert!(en_splitter.has_forced_content());
    assert!(en_splitter.is_forced_active());
    assert!(!split1.synthesized_forced_clear);
    let forced1 = split1.forced_packet.expect("forced packet 1 emitted");

    let forced1_segs = parse_pgs_segments(&forced1.payload).expect("parse forced1 segments");
    let forced1_pcs = PgsPcs::parse(&forced1_segs[0].payload).expect("parse forced1 PCS");
    assert_eq!(forced1_pcs.objects.len(), 1);
    assert_eq!(forced1_pcs.objects[0].object_id, 11);
    assert!(forced1_pcs.objects[0].is_forced());
    assert!(forced1_pcs.objects[0].is_cropped());
    assert_eq!(forced1_pcs.objects[0].crop, Some(expected_crop));

    muxer
        .write_packet(
            2,
            split1.full_packet.timestamp_ns,
            true,
            &split1.full_packet.payload,
        )
        .expect("write en full DS 1");
    muxer
        .write_packet(4, forced1.timestamp_ns, true, &forced1.payload)
        .expect("write en forced DS 1");

    // English DS 2 switches to non-forced only -> must synthesize Clear PCS (num_objects == 0).
    let en_ds2 =
        build_synthetic_pgs_ds(1, PGS_STATE_NORMAL, &[pgs_obj(13, 0, 0x00, 100, 800, None)]);
    let split2 = en_splitter
        .process_display_set(1_500_000_000, &en_ds2)
        .expect("split en DS 2");
    assert!(!en_splitter.is_forced_active());
    assert!(split2.synthesized_forced_clear);
    let forced_clear = split2
        .forced_packet
        .expect("synthesized Clear PCS emitted on forced-window exit");
    let clear_segs = parse_pgs_segments(&forced_clear.payload).expect("parse clear segments");
    let clear_pcs = PgsPcs::parse(&clear_segs[0].payload).expect("parse clear PCS");
    assert_eq!(clear_pcs.objects.len(), 0);

    muxer
        .write_packet(
            2,
            split2.full_packet.timestamp_ns,
            true,
            &split2.full_packet.payload,
        )
        .expect("write en full DS 2");
    muxer
        .write_packet(4, forced_clear.timestamp_ns, true, &forced_clear.payload)
        .expect("write en forced Clear PCS");
}

fn write_normal_fr_pgs(muxer: &mut MatroskaMuxer<Cursor<Vec<u8>>>) {
    // French normal-only PGS: 0 forced objects -> provisional Track 5 stays empty.
    let mut fr_splitter = ForcedPgsSplitter::new();
    let fr_ds1 = build_synthetic_pgs_ds(
        0,
        PGS_STATE_EPOCH_START,
        &[PgsCompositionObject {
            object_id: 20,
            window_id: 0,
            flags: 0x00,
            x: 120,
            y: 850,
            crop: None,
        }],
    );
    let fr_split1 = fr_splitter
        .process_display_set(500_000_000, &fr_ds1)
        .expect("split fr DS 1");
    assert!(!fr_splitter.has_forced_content());
    assert!(fr_split1.forced_packet.is_none());
    muxer
        .write_packet(
            3,
            fr_split1.full_packet.timestamp_ns,
            true,
            &fr_split1.full_packet.payload,
        )
        .expect("write fr full DS 1");
}

#[test]
fn pgs_forced_splitter_and_inplace_void_pruning_zero_cluster_shift_passes_mkv_verify() {
    // Regression: verifies mixed normal+forced PGS (with a 16-byte 0x80-cropped
    // forced object as object #2 followed by a non-forced object #3), synthesized
    // Clear PCS on forced-window exit, AND single-pass in-place EBML Void pruning
    // of a >128-byte empty provisional forced track with ZERO Cluster byte shift.
    let (mut muxer, fr_forced_start, _fr_forced_len) = init_pgs_void_pruning_muxer();
    write_mixed_en_pgs(&mut muxer);
    write_normal_fr_pgs(&mut muxer);

    // Capture exact Cluster byte offset BEFORE finish() and verify Cluster magic in raw bytes.
    let cluster_offsets_before = muxer.cluster_file_offsets();
    assert_eq!(cluster_offsets_before.len(), 1);
    let pre_finish_bytes = muxer.writer().get_ref();
    for &off in &cluster_offsets_before {
        assert_eq!(
            &pre_finish_bytes[off as usize..off as usize + 4],
            id::CLUSTER,
            "expected Cluster ID at offset {off} before finish()"
        );
    }
    assert_eq!(
        pre_finish_bytes[fr_forced_start as usize],
        id::TRACK_ENTRY[0],
        "expected TrackEntry (0xAE) before finish()"
    );

    // Finish muxing: empty provisional Track 5 must be replaced in-place by Void
    // with ZERO shift to any Cluster byte offset!
    let finished = muxer.finish().expect("finish PGS muxer");
    assert_eq!(finished.pruned_tracks, vec![5]);
    assert_eq!(
        finished.cluster_file_offsets, cluster_offsets_before,
        "Cluster file offsets must remain bit-identical before vs after finish()"
    );

    let final_bytes = finished.writer.into_inner();
    for &off in &cluster_offsets_before {
        assert_eq!(
            &final_bytes[off as usize..off as usize + 4],
            id::CLUSTER,
            "Cluster ID shifted away from offset {off} after finish()"
        );
    }
    assert_eq!(
        final_bytes[fr_forced_start as usize],
        id::VOID[0],
        "pruned Track 5 span must start with EBML Void (0xEC)"
    );

    let report = verify_mkv_bytes(&final_bytes).expect("verify forced PGS MKV");
    assert!(report.passed, "forced PGS verify failed: {report:?}");
    assert_eq!(report.issues, Vec::<VerifyIssue>::new());
    assert_eq!(report.tracks.len(), 4);
    assert!(report.tracks.iter().all(|t| t.track_number != 5));
    let t4 = report
        .tracks
        .iter()
        .find(|t| t.track_number == 4)
        .expect("Track 4 present");
    assert!(t4.flag_forced);
    assert_eq!(t4.block_count, 2);
}

// ---------------------------------------------------------------------------
// 5. LPCM A_PCM/INT/LIT + RFC 9559 Track Flags -> mkv-verify
// ---------------------------------------------------------------------------

#[test]
fn lpcm_little_endian_with_rfc9559_flags_passes_mkv_verify() {
    // Regression: verifies little-endian LPCM (A_PCM/INT/LIT, never A_PCM/INT/BIG)
    // and full RFC 9559 track flags (LanguageBCP47, FlagCommentary,
    // FlagHearingImpaired, FlagVisualImpaired, FlagOriginal) across multi-cluster output.
    let mut track = TrackEntryConfig::new(1, TrackType::Audio, "A_PCM/INT/LIT");
    track.language_bcp47 = Some("en-US".to_owned());
    track.flag_commentary = true;
    track.flag_hearing_impaired = true;
    track.flag_visual_impaired = true;
    track.flag_original = true;
    track.flag_lacing = Some(false);
    track.default_duration_ns = Some(5_000_000);
    track.audio = Some(uvrip_bdmv_mux::ebml::AudioSettings::new(
        48_000.0,
        6,
        Some(24),
    ));

    let mut muxer = MatroskaMuxer::new(Cursor::new(Vec::new()), MuxerConfig::new(vec![track]))
        .expect("init LPCM muxer");

    // Write packets spanning 2 clusters (> 2.5s apart) to exercise multi-cluster Cues.
    let pcm_frame: Vec<u8> = (0u8..72).collect();
    muxer
        .write_packet(1, 0, true, &pcm_frame)
        .expect("write LPCM cluster 0");
    muxer
        .write_packet(1, 5_000_000, true, &pcm_frame)
        .expect("write LPCM frame 1");
    muxer
        .write_packet(1, 3_000_000_000, true, &pcm_frame)
        .expect("write LPCM cluster 1");

    let finished = muxer.finish().expect("finish LPCM muxer");
    assert_eq!(finished.cluster_positions.len(), 2);
    assert_eq!(finished.cue_count, 2);

    let report = verify_mkv_bytes(&finished.writer.into_inner()).expect("verify LPCM MKV");
    assert!(report.passed, "LPCM verify failed: {report:?}");
    assert_eq!(report.issues, Vec::<VerifyIssue>::new());
    assert_eq!(report.tracks.len(), 1);
    let t = &report.tracks[0];
    assert_eq!(t.codec_id, "A_PCM/INT/LIT");
    assert_eq!(t.language_bcp47.as_deref(), Some("en-US"));
    assert!(t.flag_commentary);
    assert!(t.flag_hearing_impaired);
    assert!(t.flag_visual_impaired);
    assert!(t.flag_original);
    assert!(!t.flag_lacing);
    assert_eq!(t.block_count, 3);
}

#[test]
fn pgs_streaming_pes_segments_and_mid_epoch_forced_cache_reuses_definitions() {
    // Regression: verifies segment-by-segment PES feeding (accumulating until END 0x80)
    // and mid-epoch forced activation that reuses earlier epoch WDS/PDS/ODS definitions.
    let mut splitter = ForcedPgsSplitter::new();

    // Epoch start Display Set defines window 0, palette 0, and object 7 (non-forced at t=0).
    let ds_epoch = build_synthetic_pgs_ds(
        0,
        PGS_STATE_EPOCH_START,
        &[PgsCompositionObject {
            object_id: 7,
            window_id: 0,
            flags: 0x00,
            x: 200,
            y: 900,
            crop: None,
        }],
    );
    let segs = parse_pgs_segments(&ds_epoch).expect("parse epoch segments");
    let mut emitted = Vec::new();
    for seg in &segs {
        let mut raw = Vec::new();
        push_pgs_segment(&mut raw, seg.seg_type, &seg.payload);
        emitted.extend(
            splitter
                .feed_pes_segments(100_000_000, &raw)
                .expect("feed segment"),
        );
    }
    assert_eq!(emitted.len(), 1);
    assert!(emitted[0].forced_packet.is_none());
    assert!(!splitter.has_forced_content());

    // Mid-epoch PCS-only Display Set activates object 7 as FORCED without repeating WDS/PDS/ODS.
    let mid_pcs = PgsPcs {
        video_width: 1920,
        video_height: 1080,
        frame_rate: 0x10,
        composition_number: 1,
        composition_state: PGS_STATE_NORMAL,
        palette_update_flag: 0x00,
        palette_id: 0x00,
        objects: vec![PgsCompositionObject {
            object_id: 7,
            window_id: 0,
            flags: PGS_FLAG_FORCED,
            x: 200,
            y: 900,
            crop: None,
        }],
    };
    let mut mid_ds = Vec::new();
    push_pgs_segment(&mut mid_ds, PGS_SEG_PCS, &mid_pcs.encode_payload());
    push_pgs_segment(&mut mid_ds, PGS_SEG_END, &[]);

    let mid_out = splitter
        .process_display_set(500_000_000, &mid_ds)
        .expect("process mid-epoch forced PCS");
    assert!(splitter.has_forced_content());
    let forced = mid_out.forced_packet.expect("forced packet synthesized");
    let forced_segs = parse_pgs_segments(&forced.payload).expect("parse forced segments");
    let types: Vec<u8> = forced_segs.iter().map(|s| s.seg_type).collect();
    assert_eq!(
        types,
        vec![
            PGS_SEG_PCS,
            PGS_SEG_WDS,
            PGS_SEG_PDS,
            PGS_SEG_ODS,
            PGS_SEG_END
        ],
        "mid-epoch forced DS must pull cached WDS/PDS/ODS from epoch"
    );
}

#[test]
fn truehd_play_item_end_ns_prunes_trailing_overlap_and_splits_short_ac3_stub() {
    // Regression: verifies PlayItem out_time boundary pruning without holdback
    // and discrete short AC-3 core PES splitting (matching bdmv_branch_synth stubs).
    let mut proc = TrueHdSeamProcessor::new();
    proc.set_play_item_end_ns(Some(1_666_666)); // exactly 2 AUs at 48 kHz

    let mut batch = Vec::new();
    for idx in 0u16..4 {
        let out = proc
            .push_au(build_au(idx == 0, 0, 1000 + idx * 40, 320))
            .expect("push AU");
        batch.extend(out.truehd_aus);
    }
    assert_eq!(batch.len(), 2);
    assert_eq!(proc.total_pruned_overlap_aus(), 2);

    // Discrete 8-byte synthetic AC-3 core PES stub (as emitted by bdmv_branch_synth).
    let ac3_stub = [0x0B, 0x77, 0x00, 0x00, 0x1C, 0x40, 0x00, 0x00];
    let split = proc
        .feed_interleaved_bytes(&ac3_stub)
        .expect("split short AC-3 stub");
    assert_eq!(split.truehd_aus, Vec::new());
    assert_eq!(split.ac3_frames.len(), 1);
    assert_eq!(split.ac3_frames[0].data, ac3_stub);
    assert_eq!(split.ac3_frames[0].sample_rate_hz, 48_000);
}

// ---------------------------------------------------------------------------
// 6. Blu-ray E-AC-3 (0x84 & 0xA1) Hybrid Core + Dependent -> mux_bdmv_playlist
// ---------------------------------------------------------------------------

fn encode_pes_pts_5bytes(pts_90khz: u64) -> [u8; 5] {
    let p = pts_90khz & ((1u64 << 33) - 1);
    [
        0x21 | ((((p >> 30) & 0x07) as u8) << 1),
        ((p >> 22) & 0xFF) as u8,
        0x01 | ((((p >> 15) & 0x7F) as u8) << 1),
        ((p >> 7) & 0xFF) as u8,
        0x01 | (((p & 0x7F) as u8) << 1),
    ]
}

/// Builds an HDMV `stream_id = 0xFD` PES packet carrying a `stream_id_extension`
/// (`0x71` AC-3 core or `0x72` dependent E-AC-3 extension).
fn build_hdmv_ext_pes_packet(pts_90khz: u64, stream_id_ext: u8, payload: &[u8]) -> Vec<u8> {
    let pts = encode_pes_pts_5bytes(pts_90khz);
    // Optional header data: 5B PTS + 1B ext_flags (0x01) + 1B field_len (0x81) + 1B ext_id
    let header_data_len = 8u8;
    let pes_packet_len = u16::try_from(3 + usize::from(header_data_len) + payload.len())
        .expect("PES payload fits in 16-bit length");
    let mut pes = Vec::with_capacity(6 + usize::from(pes_packet_len));
    pes.extend_from_slice(&[0x00, 0x00, 0x01, 0xFD]);
    pes.extend_from_slice(&pes_packet_len.to_be_bytes());
    pes.push(0x80);
    pes.push(0x81); // PTS only (0x80) | PES_extension_flag (0x01)
    pes.push(header_data_len);
    pes.extend_from_slice(&pts);
    pes.push(0x01); // PES_extension_flag_2
    pes.push(0x81); // marker + extension field length = 1
    pes.push(stream_id_ext);
    pes.extend_from_slice(payload);
    pes
}

fn build_ac3_5_1_core_frame(tag: u8) -> Vec<u8> {
    let mut frame = vec![0u8; 128];
    frame[0] = 0x0B;
    frame[1] = 0x77;
    frame[4] = 0x00; // fscod=0 (48 kHz), frmsizecod=0 (128 bytes)
    frame[5] = 8 << 3; // bsid=8
    frame[6] = 0b1110_0001; // acmod=7 (3/2) + lfeon=1 -> 6ch
    frame[7] = tag;
    frame
}

fn build_eac3_syncframe(
    strmtyp: u8,
    frame_size_bytes: usize,
    chanmap: Option<u16>,
    tag: u8,
) -> Vec<u8> {
    let frmsiz = ((frame_size_bytes / 2) - 1) as u16;
    let mut frame = vec![0u8; frame_size_bytes];
    frame[0] = 0x0B;
    frame[1] = 0x77;
    frame[2] = ((strmtyp & 0x03) << 6) | ((frmsiz >> 8) as u8 & 0x07);
    frame[3] = (frmsiz & 0xFF) as u8;
    // fscod=0 (48 kHz), numblkscod=3 (6 blocks), acmod=2 (2/0), lfeon=0
    frame[4] = (3 << 4) | (2 << 1);
    // bsid=16 (bits 7..3 = 10000), dialnorm top 3 bits = 000
    frame[5] = 16 << 3;
    // byte 6: dialnorm bottom 2 bits = 00, compre = 0, then if strmtyp==1: chanmape at bit 4
    if strmtyp == 1 {
        if let Some(mask) = chanmap {
            // bit 4 = chanmape(1), bits 3..0 = mask[15..12]
            frame[6] = 0x10 | ((mask >> 12) as u8 & 0x0F);
            frame[7] = ((mask >> 4) & 0xFF) as u8;
            frame[8] = ((mask & 0x0F) as u8) << 4;
        }
    }
    frame[frame_size_bytes - 1] = tag;
    frame
}

fn build_eac3_clip_m2ts(
    pid_video: u16,
    pid_primary: u16,
    pid_secondary: u16,
    au_count: u8,
    tag_base: u8,
) -> Vec<u8> {
    let mut m2ts = Vec::new();
    let (mut v_cc, mut p_cc, mut s_cc, mut arrival) = (0u8, 0u8, 0u8, 0u32);

    let mut bl_au = Vec::new();
    push_annex_b(&mut bl_au, &[0x26, 0x01, tag_base, 0x22, 0x33]);
    let v_pes = build_pes_packet(0xE0, 90_000, &bl_au);
    push_bdav_ts_packets(&mut m2ts, pid_video, &mut v_cc, &mut arrival, &v_pes);

    for i in 0..au_count {
        let pts = 90_000 + u64::from(i) * 2_880;
        let core = build_ac3_5_1_core_frame(tag_base + i);
        let dep = build_eac3_syncframe(1, 64, Some(0x0200), tag_base + 0x10 + i);
        let core_pes = build_hdmv_ext_pes_packet(pts, 0x71, &core);
        let dep_pes = build_hdmv_ext_pes_packet(pts, 0x72, &dep);
        push_bdav_ts_packets(&mut m2ts, pid_primary, &mut p_cc, &mut arrival, &core_pes);
        push_bdav_ts_packets(&mut m2ts, pid_primary, &mut p_cc, &mut arrival, &dep_pes);

        let sec = build_eac3_syncframe(0, 64, None, tag_base + 0x20 + i);
        let sec_pes = build_pes_packet(0xBD, pts, &sec);
        push_bdav_ts_packets(&mut m2ts, pid_secondary, &mut s_cc, &mut arrival, &sec_pes);
    }
    m2ts
}

fn build_eac3_play_item(
    clip_name: &str,
    connection_condition: u8,
    pid_video: u16,
    pid_primary: u16,
    pid_secondary: u16,
) -> PlayItemSpec {
    PlayItemSpec {
        clip_name: clip_name.to_owned(),
        connection_condition,
        in_time: 45_000,
        out_time: 90_000,
        video_streams: vec![StnStream {
            pid: pid_video,
            coding_type: CODING_HEVC,
            lang: *b"und",
        }],
        audio_streams: vec![
            StnStream {
                pid: pid_primary,
                coding_type: CODING_EAC3,
                lang: *b"eng",
            },
            StnStream {
                pid: pid_secondary,
                coding_type: CODING_EAC3_SECONDARY,
                lang: *b"fra",
            },
        ],
        pg_streams: Vec::new(),
    }
}

#[test]
fn a_last_frame_ending_in_a_cut_end_of_sequence_unit_still_muxes() {
    // Regression: a UHD disc ends its last frame with `00 00 01 48`, an HEVC
    // end-of-sequence unit cut to the first byte of its two-byte header. The rip
    // read the whole title and then failed with "invalid Annex-B framing".
    const PID_VIDEO: u16 = 0x1011;
    let mut m2ts = Vec::new();
    let (mut cc, mut arrival) = (0u8, 0u32);
    for (frame, pts) in [90_000_u64, 93_754].into_iter().enumerate() {
        let mut au = Vec::new();
        push_annex_b(&mut au, &[0x46, 0x01, 0x50]);
        push_annex_b(&mut au, &[0x26, 0x01, 0xAF, frame as u8, 0x33]);
        if frame == 1 {
            au.extend_from_slice(&[0x00, 0x00, 0x01, 0x48]);
        }
        let pes = build_pes_packet(0xE0, pts, &au);
        push_bdav_ts_packets(&mut m2ts, PID_VIDEO, &mut cc, &mut arrival, &pes);
    }
    let mpls = encode_mpls(&MplsSpec {
        play_items: vec![PlayItemSpec {
            clip_name: "00001".to_owned(),
            connection_condition: CONNECTION_NON_SEAMLESS,
            in_time: 45_000,
            out_time: 90_000,
            video_streams: vec![StnStream {
                pid: PID_VIDEO,
                coding_type: CODING_HEVC,
                lang: *b"und",
            }],
            audio_streams: Vec::new(),
            pg_streams: Vec::new(),
        }],
        sub_paths: Vec::new(),
    });
    let mut source = MemoryBdmvSource::default();
    source.insert_mpls("00001", mpls);
    source.insert_m2ts("00001", m2ts);
    let options = MuxPipelineOptions {
        interleave_dv_stdl: false,
        video_hvcc: build_default_hvcc(),
        ..MuxPipelineOptions::default()
    };

    let summary = mux_bdmv_playlist(&source, "00001", Cursor::new(Vec::new()), &options)
        .expect("the cut end-of-sequence unit does not stop the rip");

    let report = verify_mkv_bytes(&summary.finish.writer.into_inner()).expect("verify MKV");
    assert!(report.passed, "MKV verify failed: {report:?}");
    let video: Vec<_> = report
        .tracks
        .iter()
        .filter(|track| track.track_type == TrackKind::Video)
        .collect();
    assert_eq!(video.len(), 1);
    assert_eq!(video[0].block_count, 2);
}

#[test]
fn bluray_eac3_hybrid_core_and_dependent_mux_pipeline_passes_mkv_verify() {
    // Regression: verifies Blu-ray CODING_EAC3 (0x84, hybrid 0x71 AC-3 5.1 core
    // + 0x72 dependent E-AC-3 7.1 Lrs/Rrs) and CODING_EAC3_SECONDARY (0xA1,
    // standalone E-AC-3) demux across a 2-PlayItem seam through mux_bdmv_playlist
    // and produce verified unlaced A_EAC3 tracks with updated channel counts.
    const PID_VIDEO: u16 = 0x1011;
    const PID_EAC3_PRIMARY: u16 = 0x1100;
    const PID_EAC3_SECONDARY: u16 = 0x1101;

    let m2ts_01 = build_eac3_clip_m2ts(PID_VIDEO, PID_EAC3_PRIMARY, PID_EAC3_SECONDARY, 2, 0x10);
    let m2ts_02 = build_eac3_clip_m2ts(PID_VIDEO, PID_EAC3_PRIMARY, PID_EAC3_SECONDARY, 1, 0x40);

    let mpls = encode_mpls(&MplsSpec {
        play_items: vec![
            build_eac3_play_item(
                "00001",
                CONNECTION_NON_SEAMLESS,
                PID_VIDEO,
                PID_EAC3_PRIMARY,
                PID_EAC3_SECONDARY,
            ),
            build_eac3_play_item(
                "00002",
                CONNECTION_SEAMLESS,
                PID_VIDEO,
                PID_EAC3_PRIMARY,
                PID_EAC3_SECONDARY,
            ),
        ],
        sub_paths: Vec::new(),
    });

    let mut source = MemoryBdmvSource::default();
    source.insert_mpls("00001", mpls);
    source.insert_m2ts("00001", m2ts_01);
    source.insert_m2ts("00002", m2ts_02);

    let options = MuxPipelineOptions {
        interleave_dv_stdl: false,
        video_hvcc: build_default_hvcc(),
        ..MuxPipelineOptions::default()
    };
    let summary = mux_bdmv_playlist(&source, "00001", Cursor::new(Vec::new()), &options)
        .expect("mux E-AC-3 Blu-ray playlist");
    assert_eq!(summary.play_items_muxed, 2);

    let mkv_bytes = summary.finish.writer.into_inner();
    let report = verify_mkv_bytes(&mkv_bytes).expect("verify E-AC-3 MKV");
    assert!(report.passed, "E-AC-3 MKV verify failed: {report:?}");
    assert_eq!(report.issues, Vec::<VerifyIssue>::new());

    let eac3_tracks: Vec<_> = report
        .tracks
        .iter()
        .filter(|t| t.codec_id == "A_EAC3")
        .collect();
    assert_eq!(eac3_tracks.len(), 2);

    assert_eq!(eac3_tracks[0].track_type, TrackKind::Audio);
    assert_eq!(eac3_tracks[0].language_bcp47.as_deref(), Some("en"));
    assert!(!eac3_tracks[0].flag_lacing);
    assert_eq!(eac3_tracks[0].default_duration_ns, Some(32_000_000));
    assert_eq!(eac3_tracks[0].block_count, 3);

    assert_eq!(eac3_tracks[1].track_type, TrackKind::Audio);
    assert_eq!(eac3_tracks[1].language_bcp47.as_deref(), Some("fr"));
    assert!(!eac3_tracks[1].flag_lacing);
    assert_eq!(eac3_tracks[1].default_duration_ns, Some(32_000_000));
    assert_eq!(eac3_tracks[1].block_count, 3);

    // Verify TrackEntry Audio Channels elements were updated from the 6ch default
    // to 8ch (primary hybrid 5.1+2ch) and 2ch (secondary stereo E-AC-3).
    let header_end = summary.finish.cluster_file_offsets[0] as usize;
    let header_bytes = &mkv_bytes[..header_end];
    assert!(
        header_bytes.windows(3).any(|w| w == [0x9F, 0x81, 0x08]),
        "expected 8-channel Audio element in Tracks header for hybrid 7.1 E-AC-3"
    );
    assert!(
        header_bytes.windows(3).any(|w| w == [0x9F, 0x81, 0x02]),
        "expected 2-channel Audio element in Tracks header for stereo secondary E-AC-3"
    );
}

#[test]
fn timing_shift_handles_a_major_sync_with_an_extension_block() {
    // Atmos major syncs carry an extension block before the substream directory.
    let cfg = SubstreamBuildConfig {
        has_restart_header: true,
        output_timing: 1360,
        max_matrix_chan: 1,
        crc_present: true,
        corrupt_restart_crc_xor: 0,
        corrupt_parity_xor: 0,
        corrupt_substream_crc_xor: 0,
    };
    let mut au = with_major_sync_extension(&build_truehd_access_unit(true, 0, 1000, cfg, 0));
    assert_eq!(substream_directory_start(&au), 36);
    assert_eq!(read_restart_output_timing(&au, 1), Some(1360));

    let summary = apply_paired_timing_shift(&mut au, 500, 1).expect("shift extended major sync");
    assert_eq!(summary.restart_headers_shifted, 1);
    assert_eq!(read_input_timing(&au), Some(1500));
    assert_eq!(read_restart_output_timing(&au, 1), Some(1860));
    let header = [au[0], au[1], au[2], au[3]];
    assert_eq!(check_nibble_fold(header, &au[36..38]), 0x0F);
}
