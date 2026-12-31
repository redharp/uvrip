use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use uvrip_bdmv_mux::mpls::{
    CONNECTION_NON_SEAMLESS, CONNECTION_SEAMLESS, PID_DV_EL, SUB_PATH_TYPE_DV_EL,
};
use uvrip_bdmv_mux::pipeline::{
    mux_bdmv_playlist, BdmvSource, ClipChunkSink, DirBdmvSource, MemoryBdmvSource,
    MuxPipelineOptions, PipelineError, CODING_HEVC, CODING_LPCM, CODING_PGS, CODING_TRUEHD,
};
use uvrip_mkv_verify::{verify_mkv_bytes, TrackKind};
use uvrip_testgen::bdmv::{
    build_pes_packet, encode_clpi, encode_mpls, push_bdav_ts_packets, EpMapEntry, MplsSpec,
    PlayItemSpec, StnStream, SubPathSpec, SubPlayItemSpec,
};
use uvrip_testgen::mkv_fixtures::{
    build_hvcc_config, build_pgs_display_set, escape_hevc_ebsp, PgsCompositionObject,
};
use uvrip_testgen::mlp::{build_truehd_access_unit, SubstreamBuildConfig};

const PID_VIDEO_BL: u16 = 0x1011;
const PID_TRUEHD: u16 = 0x1100;
const PID_LPCM: u16 = 0x1101;
const PID_PGS_MIXED: u16 = 0x1200;
const PID_PGS_NORMAL_ONLY: u16 = 0x1201;

fn build_rpu_nal(frame_idx: u8) -> Vec<u8> {
    let mut rbsp = vec![0x19, 0x08, 0x09, frame_idx, 0x00, 0x00, 0x02, 0xAA];
    let crc = crc32fast::hash(&rbsp);
    rbsp.extend_from_slice(&crc.to_be_bytes());
    let escaped = escape_hevc_ebsp(&rbsp);
    let mut nal = Vec::with_capacity(2 + escaped.len());
    nal.extend_from_slice(&[0x7C, 0x01]);
    nal.extend_from_slice(&escaped);
    nal
}

fn annex_b_au(nals: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for nal in nals {
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        out.extend_from_slice(nal);
    }
    out
}

fn push_pes(
    out: &mut Vec<u8>,
    pid: u16,
    stream_id: u8,
    pts_90khz: u64,
    payload: &[u8],
    cc: &mut u8,
    arrival: &mut u32,
) {
    let pes = build_pes_packet(stream_id, pts_90khz, payload);
    push_bdav_ts_packets(out, pid, cc, arrival, &pes);
}

fn build_minimal_ac3_frame() -> Vec<u8> {
    // 48 kHz, frmsizecod = 0 (32 kbps -> 64 words = 128 bytes).
    let mut frame = vec![0x55u8; 128];
    frame[0] = 0x0B;
    frame[1] = 0x77;
    frame[4] = 0x00;
    frame
}

fn build_bd_lpcm_6ch_16bit_pes(sample_frames: usize) -> Vec<u8> {
    let payload_len = (sample_frames * 6 * 2) as u16;
    let mut out = Vec::with_capacity(4 + usize::from(payload_len));
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.push((9u8 << 4) | 1u8); // 5.1 (6ch), 48 kHz
    out.push(1u8 << 6); // 16-bit
    for f in 0..sample_frames {
        for ch in 0u16..6 {
            let sample = ((f as u16) << 4) | (ch + 1);
            out.extend_from_slice(&sample.to_be_bytes());
        }
    }
    out
}

#[allow(clippy::too_many_lines)]
fn build_synthetic_multi_clip_bdmv() -> MemoryBdmvSource {
    let mut src = MemoryBdmvSource::default();

    let mut m2ts_01 = Vec::new();
    let mut m2ts_01_el = Vec::new();
    let mut video_cc = 0u8;
    let mut dv_el_cc = 0u8;
    let mut truehd_cc = 0u8;
    let mut lpcm_cc = 0u8;
    let mut pgs_mixed_cc = 0u8;
    let mut pgs_plain_cc = 0u8;
    let mut arr_01 = 0u32;
    let mut arr_01_el = 0u32;

    // Skipped intro frame in Clip 00001 (at SPN 0, PTS 90_000 < in_time*2 = 180_000).
    let intro_bl = annex_b_au(&[&[0x26, 0x01, 0xDE, 0xAD]]);
    push_pes(
        &mut m2ts_01,
        PID_VIDEO_BL,
        0xE0,
        90_000,
        &intro_bl,
        &mut video_cc,
        &mut arr_01,
    );
    let ep_start_spn = (m2ts_01.len() / 192) as u32;

    // Clip 00001 active frames (in_time = 90_000 @ 45 kHz -> 180_000 @ 90 kHz).
    for i in 0..2u8 {
        let pts = 180_000 + u64::from(i) * 3_753;
        let bl_nal: &[u8] = if i == 0 {
            &[0x26, 0x01, 0x11, 0x22, 0x33]
        } else {
            &[0x02, 0x01, 0x44, 0x55, 0x66]
        };
        let bl_au = annex_b_au(&[bl_nal]);
        push_pes(
            &mut m2ts_01,
            PID_VIDEO_BL,
            0xE0,
            pts,
            &bl_au,
            &mut video_cc,
            &mut arr_01,
        );

        let el_aud = [0x46, 0x01, 0x10];
        let mut el_slice = vec![0x02, 0x01];
        el_slice.extend_from_slice(&escape_hevc_ebsp(&[0x00, 0x00, 0x01, i]));
        let rpu_nal = build_rpu_nal(i);
        let el_au = annex_b_au(&[&el_aud, &el_slice, &rpu_nal]);
        push_pes(
            &mut m2ts_01_el,
            PID_DV_EL,
            0xE0,
            pts,
            &el_au,
            &mut dv_el_cc,
            &mut arr_01_el,
        );
    }

    // Clip 00001 TrueHD + interleaved 0x0B77 AC-3 core (4 AUs: 1 major + 3 minor;
    // trailing 2 minor AUs will be pruned at the PlayItem seam by holdback).
    let mut thd_clip1 = Vec::new();
    thd_clip1.extend_from_slice(&build_minimal_ac3_frame());
    let advance = 320u16;
    for idx in 0..4u16 {
        let input_timing = 1000u16.wrapping_add(idx * 40);
        let output_timing = input_timing.wrapping_add(40).wrapping_add(advance);
        let au = build_truehd_access_unit(
            idx == 0,
            0,
            input_timing,
            SubstreamBuildConfig {
                has_restart_header: true,
                output_timing,
                max_matrix_chan: 1,
                crc_present: true,
                corrupt_restart_crc_xor: 0,
                corrupt_parity_xor: 0,
                corrupt_substream_crc_xor: 0,
            },
            0,
        );
        thd_clip1.extend_from_slice(&au);
    }
    push_pes(
        &mut m2ts_01,
        PID_TRUEHD,
        0xBD,
        180_000,
        &thd_clip1,
        &mut truehd_cc,
        &mut arr_01,
    );

    // Clip 00001 BD LPCM 6ch 16-bit
    let lpcm_pes = build_bd_lpcm_6ch_16bit_pes(8);
    push_pes(
        &mut m2ts_01,
        PID_LPCM,
        0xBD,
        180_000,
        &lpcm_pes,
        &mut lpcm_cc,
        &mut arr_01,
    );

    // Clip 00001 PGS mixed track: object 0 uncropped normal, object 1 cropped (0x80) forced (0x40),
    // followed by a normal-only Display Set that triggers a Clear PCS on the forced track.
    let ds_mixed = build_pgs_display_set(
        1,
        0x80,
        &[
            PgsCompositionObject {
                object_id: 1,
                window_id: 0,
                cropped: false,
                forced: false,
                x: 100,
                y: 800,
            },
            PgsCompositionObject {
                object_id: 2,
                window_id: 0,
                cropped: true,
                forced: true,
                x: 200,
                y: 900,
            },
        ],
    );
    push_pes(
        &mut m2ts_01,
        PID_PGS_MIXED,
        0xBD,
        185_000,
        &ds_mixed,
        &mut pgs_mixed_cc,
        &mut arr_01,
    );
    let ds_normal_clear = build_pgs_display_set(
        2,
        0x00,
        &[PgsCompositionObject {
            object_id: 3,
            window_id: 0,
            cropped: false,
            forced: false,
            x: 100,
            y: 800,
        }],
    );
    push_pes(
        &mut m2ts_01,
        PID_PGS_MIXED,
        0xBD,
        200_000,
        &ds_normal_clear,
        &mut pgs_mixed_cc,
        &mut arr_01,
    );

    // Clip 00001 normal-only PGS track (zero forced objects -> provisional forced track MUST be pruned!)
    let ds_only_normal = build_pgs_display_set(
        1,
        0x80,
        &[PgsCompositionObject {
            object_id: 4,
            window_id: 0,
            cropped: false,
            forced: false,
            x: 100,
            y: 800,
        }],
    );
    push_pes(
        &mut m2ts_01,
        PID_PGS_NORMAL_ONLY,
        0xBD,
        185_000,
        &ds_only_normal,
        &mut pgs_plain_cc,
        &mut arr_01,
    );

    // Clip 00002 (seamless PlayItem 1) with +759 ms TrueHD MAT clock-epoch jump (36,432 ticks @ 48 kHz)!
    let mut m2ts_02 = Vec::new();
    let mut m2ts_02_el = Vec::new();
    let mut clip2_video_cc = 0u8;
    let mut clip2_el_cc = 0u8;
    let mut clip2_truehd_cc = 0u8;
    let mut arr_02 = 0u32;
    let mut arr_02_el = 0u32;

    for i in 0..2u8 {
        let pts = 90_000 + u64::from(i) * 3_753;
        let bl_nal: &[u8] = if i == 0 {
            &[0x26, 0x01, 0x77, 0x88, 0x99]
        } else {
            &[0x02, 0x01, 0xAA, 0xBB, 0xCC]
        };
        let bl_au = annex_b_au(&[bl_nal]);
        push_pes(
            &mut m2ts_02,
            PID_VIDEO_BL,
            0xE0,
            pts,
            &bl_au,
            &mut clip2_video_cc,
            &mut arr_02,
        );

        let mut el_slice = vec![0x02, 0x01];
        el_slice.extend_from_slice(&escape_hevc_ebsp(&[0x00, 0x00, 0x02, i + 2]));
        let rpu_nal = build_rpu_nal(i + 2);
        let el_au = annex_b_au(&[&el_slice, &rpu_nal]);
        push_pes(
            &mut m2ts_02_el,
            PID_DV_EL,
            0xE0,
            pts,
            &el_au,
            &mut clip2_el_cc,
            &mut arr_02_el,
        );
    }

    let mut thd_clip2 = Vec::new();
    thd_clip2.extend_from_slice(&build_minimal_ac3_frame());
    let jumped_base = 1000u16.wrapping_add(36_432); // +759 ms epoch jump
    for idx in 0..3u16 {
        let input_timing = jumped_base.wrapping_add(idx * 40);
        let output_timing = input_timing.wrapping_add(40).wrapping_add(advance);
        let au = build_truehd_access_unit(
            idx == 0,
            0,
            input_timing,
            SubstreamBuildConfig {
                has_restart_header: true,
                output_timing,
                max_matrix_chan: 1,
                crc_present: true,
                corrupt_restart_crc_xor: 0,
                corrupt_parity_xor: 0,
                corrupt_substream_crc_xor: 0,
            },
            0,
        );
        thd_clip2.extend_from_slice(&au);
    }
    push_pes(
        &mut m2ts_02,
        PID_TRUEHD,
        0xBD,
        90_000,
        &thd_clip2,
        &mut clip2_truehd_cc,
        &mut arr_02,
    );

    // CLPI 00001 with EP_map pointing directly past the skipped intro to ep_start_spn!
    let clpi_01 = encode_clpi(
        PID_VIDEO_BL,
        &[
            EpMapEntry {
                pts_45khz: 45_000,
                spn: 0,
            },
            EpMapEntry {
                pts_45khz: 90_000,
                spn: ep_start_spn,
            },
        ],
    );
    let clpi_02 = encode_clpi(
        PID_VIDEO_BL,
        &[EpMapEntry {
            pts_45khz: 45_000,
            spn: 0,
        }],
    );

    // MPLS with 2 PlayItems + SubPath type == 10 (DV EL).
    let mpls = encode_mpls(&MplsSpec {
        play_items: vec![
            PlayItemSpec {
                clip_name: "00001".to_owned(),
                connection_condition: CONNECTION_NON_SEAMLESS,
                in_time: 90_000,
                out_time: 180_000,
                video_streams: vec![StnStream {
                    pid: PID_VIDEO_BL,
                    coding_type: CODING_HEVC,
                    lang: *b"und",
                }],
                audio_streams: vec![
                    StnStream {
                        pid: PID_TRUEHD,
                        coding_type: CODING_TRUEHD,
                        lang: *b"eng",
                    },
                    StnStream {
                        pid: PID_LPCM,
                        coding_type: CODING_LPCM,
                        lang: *b"jpn",
                    },
                ],
                pg_streams: vec![
                    StnStream {
                        pid: PID_PGS_MIXED,
                        coding_type: CODING_PGS,
                        lang: *b"eng",
                    },
                    StnStream {
                        pid: PID_PGS_NORMAL_ONLY,
                        coding_type: CODING_PGS,
                        lang: *b"fra",
                    },
                ],
            },
            PlayItemSpec {
                clip_name: "00002".to_owned(),
                connection_condition: CONNECTION_SEAMLESS,
                in_time: 45_000,
                out_time: 135_000,
                video_streams: vec![StnStream {
                    pid: PID_VIDEO_BL,
                    coding_type: CODING_HEVC,
                    lang: *b"und",
                }],
                audio_streams: vec![StnStream {
                    pid: PID_TRUEHD,
                    coding_type: CODING_TRUEHD,
                    lang: *b"eng",
                }],
                pg_streams: Vec::new(),
            },
        ],
        sub_paths: vec![SubPathSpec {
            sub_path_type: SUB_PATH_TYPE_DV_EL,
            is_repeat: false,
            sub_play_items: vec![
                SubPlayItemSpec {
                    clip_name: "00011".to_owned(),
                    connection_condition: CONNECTION_NON_SEAMLESS,
                    in_time: 90_000,
                    out_time: 180_000,
                    sync_play_item_id: 0,
                    sync_start_pts: 90_000,
                },
                SubPlayItemSpec {
                    clip_name: "00012".to_owned(),
                    connection_condition: CONNECTION_SEAMLESS,
                    in_time: 45_000,
                    out_time: 135_000,
                    sync_play_item_id: 1,
                    sync_start_pts: 45_000,
                },
            ],
        }],
    });

    src.insert_mpls("00100", mpls);
    src.insert_clpi("00001", clpi_01);
    src.insert_clpi("00002", clpi_02);
    src.insert_m2ts("00001", m2ts_01);
    src.insert_m2ts("00002", m2ts_02);
    src.insert_m2ts("00011", m2ts_01_el);
    src.insert_m2ts("00012", m2ts_02_el);
    src
}

#[test]
fn end_to_end_multi_clip_bdmv_to_mkv_passes_mkv_verify_with_zero_issues() {
    // Regression: verifies the full multi-PlayItem BDMV -> MKV pipeline handles
    // CLPI EP_map intro skip, SubPath type=10 DV P7 STDL, TrueHD +759 ms clock
    // jump + AC-3 core split + overlap pruning, LPCM LE, cropped forced-PGS +
    // empty forced-track Void pruning, and passes uvrip-mkv-verify cleanly.
    let src = build_synthetic_multi_clip_bdmv();
    let opts = MuxPipelineOptions {
        video_hvcc: build_hvcc_config(),
        ..MuxPipelineOptions::default()
    };

    let summary = mux_bdmv_playlist(&src, "00100.mpls", Cursor::new(Vec::new()), &opts)
        .expect("mux multi-clip BDMV playlist");

    assert_eq!(summary.play_items_muxed, 2);
    assert_eq!(
        summary.ep_map_seeks_used, 1,
        "Clip 00001 must seek via CLPI EP_map past the skipped intro"
    );
    assert_eq!(
        summary.video_frames_written, 4,
        "skipped intro frame must not be emitted; only 2 + 2 active frames"
    );
    assert_eq!(summary.dv_frames_interleaved, 4);
    assert!(
        summary.truehd_pruned_overlap_aus >= 1,
        "overlapping trailing minor TrueHD AUs at seam must be pruned"
    );
    assert_eq!(
        summary.ac3_core_frames_written, 2,
        "both interleaved 0x0B77 AC-3 core frames must be split to companion track"
    );
    assert_eq!(summary.lpcm_packets_written, 1);
    assert_eq!(summary.pgs_full_packets_written, 3);
    assert_eq!(
        summary.pgs_forced_packets_written, 2,
        "mixed PGS must emit 1 forced display set + 1 synthesized Clear PCS"
    );
    assert_eq!(
        summary.finish.pruned_tracks.len(),
        1,
        "normal-only PGS provisional forced track must be pruned in-place via Void"
    );

    let mkv_bytes = summary.finish.writer.into_inner();
    let report = verify_mkv_bytes(&mkv_bytes).expect("parse muxed MKV");
    assert!(
        report.passed,
        "muxed MKV must pass uvrip-mkv-verify with zero issues; got: {:?}",
        report.issues
    );
    assert_eq!(report.timestamp_scale_ns, Some(100_000));

    let hevc_tracks: Vec<_> = report
        .tracks
        .iter()
        .filter(|t| t.track_type == TrackKind::Video)
        .collect();
    assert_eq!(
        hevc_tracks.len(),
        1,
        "DV P7 STDL must emit exactly one HEVC video track (no dual-track regression)"
    );
    assert!(report.tracks.iter().any(|t| t.codec_id == "A_TRUEHD"));
    assert!(report.tracks.iter().any(|t| t.codec_id == "A_AC3"));
    assert!(report.tracks.iter().any(|t| t.codec_id == "A_PCM/INT/LIT"));
    assert!(!report.tracks.iter().any(|t| t.codec_id == "A_PCM/INT/BIG"));

    let forced_pgs: Vec<_> = report
        .tracks
        .iter()
        .filter(|t| t.codec_id == "S_HDMV/PGS" && t.flag_forced)
        .collect();
    assert_eq!(
        forced_pgs.len(),
        1,
        "only the populated forced-PGS track may remain after in-place Void pruning"
    );
}

struct CountingSource {
    inner: MemoryBdmvSource,
    clip_reads: RefCell<BTreeMap<String, usize>>,
}

impl BdmvSource for CountingSource {
    fn read_mpls(&self, playlist_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.inner.read_mpls(playlist_name)
    }

    fn read_clpi(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.inner.read_clpi(clip_name)
    }

    fn read_m2ts(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.inner.read_m2ts(clip_name)
    }

    fn stream_m2ts(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        *self
            .clip_reads
            .borrow_mut()
            .entry(clip_name.to_owned())
            .or_default() += 1;
        self.inner.stream_m2ts(clip_name, on_chunk)
    }
}

#[test]
fn dv_el_carried_in_the_base_clip_is_muxed_without_reading_the_clip_twice() {
    // Regression: UHD discs whose EL SubPath names the play item's own clip
    // were read end to end once to stage the EL and again to mux, doubling
    // rip time on an optical drive.
    let mut inner = build_synthetic_multi_clip_bdmv();
    for (base, el) in [("00001", "00011"), ("00002", "00012")] {
        let el_packets = inner.streams.remove(el).expect("EL clip");
        inner
            .streams
            .get_mut(base)
            .expect("base clip")
            .extend(el_packets);
        let mpls = inner.playlists.get_mut("00100").expect("playlist");
        let at = mpls
            .windows(el.len())
            .position(|window| window == el.as_bytes())
            .expect("EL sub-play item clip name");
        mpls[at..at + el.len()].copy_from_slice(base.as_bytes());
    }
    let src = CountingSource {
        inner,
        clip_reads: RefCell::default(),
    };
    let opts = MuxPipelineOptions {
        video_hvcc: build_hvcc_config(),
        ..MuxPipelineOptions::default()
    };

    let summary = mux_bdmv_playlist(&src, "00100.mpls", Cursor::new(Vec::new()), &opts)
        .expect("mux playlist with in-clip EL");

    assert_eq!(summary.video_frames_written, 4);
    assert_eq!(summary.dv_frames_interleaved, 4);
    assert!(
        src.clip_reads.borrow().values().all(|&reads| reads == 1),
        "each clip must be streamed once: {:?}",
        src.clip_reads.borrow()
    );
}

#[test]
fn dir_bdmv_source_matches_memory_source_byte_for_byte() {
    // Regression: ensures DirBdmvSource resolves BDMV/{PLAYLIST,CLIPINF,STREAM}
    // identically to MemoryBdmvSource and produces byte-identical verified MKVs.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root: PathBuf =
        std::env::temp_dir().join(format!("uvrip-bdmv-dir-test-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("BDMV/PLAYLIST")).expect("create PLAYLIST");
    fs::create_dir_all(root.join("BDMV/CLIPINF")).expect("create CLIPINF");
    fs::create_dir_all(root.join("BDMV/STREAM")).expect("create STREAM");

    let mem = build_synthetic_multi_clip_bdmv();
    for (k, v) in &mem.playlists {
        fs::write(root.join("BDMV/PLAYLIST").join(format!("{k}.mpls")), v).expect("write mpls");
    }
    for (k, v) in &mem.clips {
        fs::write(root.join("BDMV/CLIPINF").join(format!("{k}.clpi")), v).expect("write clpi");
    }
    for (k, v) in &mem.streams {
        fs::write(root.join("BDMV/STREAM").join(format!("{k}.m2ts")), v).expect("write m2ts");
    }

    let opts = MuxPipelineOptions {
        video_hvcc: build_hvcc_config(),
        ..MuxPipelineOptions::default()
    };
    let mem_mkv = mux_bdmv_playlist(&mem, "00100", Cursor::new(Vec::new()), &opts)
        .expect("mux from memory")
        .finish
        .writer
        .into_inner();
    let dir_src = DirBdmvSource::new(&root);
    let dir_mkv = mux_bdmv_playlist(&dir_src, "00100.mpls", Cursor::new(Vec::new()), &opts)
        .expect("mux from directory")
        .finish
        .writer
        .into_inner();

    let _ = fs::remove_dir_all(&root);

    assert_eq!(mem_mkv, dir_mkv);
    assert!(verify_mkv_bytes(&dir_mkv).expect("verify dir MKV").passed);
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn dir_bdmv_source_resolves_uppercase_extensions_and_lowercase_dirs_case_insensitively() {
    // Regression: on Linux and case-sensitive macOS volumes, BDMV backups with
    // uppercase extensions (.MPLS/.CLPI/.M2TS) or lowercase directories
    // (bdmv/playlist/clipinf/stream) previously failed with NotFound.
    let mut mem = build_synthetic_multi_clip_bdmv();
    let mpls_bytes = mem.playlists.remove("00100").expect("synthetic playlist");
    mem.insert_mpls("00800", mpls_bytes);

    let opts = MuxPipelineOptions {
        video_hvcc: build_hvcc_config(),
        ..MuxPipelineOptions::default()
    };
    let expected_mkv = mux_bdmv_playlist(&mem, "00800.mpls", Cursor::new(Vec::new()), &opts)
        .expect("mux from memory")
        .finish
        .writer
        .into_inner();

    let layouts = [
        ("uppercase-ext", "BDMV", "PLAYLIST", "CLIPINF", "STREAM"),
        ("lowercase-dirs", "bdmv", "playlist", "clipinf", "stream"),
    ];

    for (label, bdmv_dir, playlist_dir, clipinf_dir, stream_dir) in layouts {
        let guard = TempDirGuard::new(&format!("uvrip-bdmv-case-{label}"));
        let bdmv_root = guard.0.join(bdmv_dir);
        fs::create_dir_all(bdmv_root.join(playlist_dir)).expect("create playlist dir");
        fs::create_dir_all(bdmv_root.join(clipinf_dir)).expect("create clipinf dir");
        fs::create_dir_all(bdmv_root.join(stream_dir)).expect("create stream dir");

        for (k, v) in &mem.playlists {
            fs::write(bdmv_root.join(playlist_dir).join(format!("{k}.MPLS")), v)
                .expect("write MPLS");
        }
        for (k, v) in &mem.clips {
            fs::write(bdmv_root.join(clipinf_dir).join(format!("{k}.CLPI")), v)
                .expect("write CLPI");
        }
        for (k, v) in &mem.streams {
            fs::write(bdmv_root.join(stream_dir).join(format!("{k}.M2TS")), v).expect("write M2TS");
        }

        let dir_src = DirBdmvSource::new(&guard.0);
        assert_eq!(
            dir_src.read_mpls("00800").expect("read_mpls"),
            mem.playlists["00800"],
            "layout={label}"
        );
        assert_eq!(
            dir_src.read_clpi("00001").expect("read_clpi"),
            mem.clips["00001"],
            "layout={label}"
        );
        assert_eq!(
            dir_src.read_m2ts("00001").expect("read_m2ts"),
            mem.streams["00001"],
            "layout={label}"
        );

        let mut streamed = Vec::new();
        dir_src
            .stream_m2ts("00001", &mut |chunk, _, _| {
                streamed.extend_from_slice(chunk);
                Ok(())
            })
            .expect("stream_m2ts");
        assert_eq!(streamed, mem.streams["00001"], "layout={label}");

        let summary = mux_bdmv_playlist(&dir_src, "00800.mpls", Cursor::new(Vec::new()), &opts)
            .expect("mux case-insensitive BDMV directory");
        assert_eq!(
            summary.ep_map_seeks_used, 1,
            "EP_map seek must resolve CLPI case-insensitively for layout={label}"
        );
        let dir_mkv = summary.finish.writer.into_inner();
        assert_eq!(expected_mkv, dir_mkv, "layout={label}");
        assert!(
            verify_mkv_bytes(&dir_mkv).expect("verify dir MKV").passed,
            "layout={label}"
        );
    }
}

#[test]
fn dir_bdmv_source_rejects_path_traversal_and_fallback_symlinks() {
    // Regression: single-component validation must block traversal names, and
    // case-insensitive fallback resolution must not follow symlinks.
    let guard = TempDirGuard::new("uvrip-bdmv-safety");
    fs::create_dir_all(guard.0.join("BDMV/PLAYLIST")).expect("create PLAYLIST");
    fs::create_dir_all(guard.0.join("BDMV/CLIPINF")).expect("create CLIPINF");
    fs::create_dir_all(guard.0.join("BDMV/STREAM")).expect("create STREAM");
    let secret = guard.0.join("secret.mpls");
    fs::write(&secret, b"outside-bdmv").expect("write secret");

    let dir_src = DirBdmvSource::new(&guard.0);
    for bad in ["../secret", "sub/00800", r"sub\00800", "..", ".", ""] {
        assert!(
            matches!(
                dir_src.read_mpls(bad),
                Err(PipelineError::Io { ref source, .. })
                    if source.kind() == std::io::ErrorKind::InvalidInput
            ),
            "read_mpls must reject traversal name {bad:?}"
        );
        assert!(
            matches!(
                dir_src.read_clpi(bad),
                Err(PipelineError::Io { ref source, .. })
                    if source.kind() == std::io::ErrorKind::InvalidInput
            ),
            "read_clpi must reject traversal name {bad:?}"
        );
        assert!(
            matches!(
                dir_src.read_m2ts(bad),
                Err(PipelineError::Io { ref source, .. })
                    if source.kind() == std::io::ErrorKind::InvalidInput
            ),
            "read_m2ts must reject traversal name {bad:?}"
        );
        assert!(
            matches!(
                dir_src.stream_m2ts(bad, &mut |_, _, _| Ok(())),
                Err(PipelineError::Io { ref source, .. })
                    if source.kind() == std::io::ErrorKind::InvalidInput
            ),
            "stream_m2ts must reject traversal name {bad:?}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlinked exact-case and uppercase-extension files inside PLAYLIST must both be rejected.
        symlink(&secret, guard.0.join("BDMV/PLAYLIST/00800.MPLS")).expect("symlink file");
        assert!(
            matches!(
                dir_src.read_mpls("00800"),
                Err(PipelineError::Io { ref source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound
            ),
            "fallback file lookup must reject symlinked 00800.MPLS"
        );
        symlink(&secret, guard.0.join("BDMV/PLAYLIST/00801.mpls")).expect("symlink exact file");
        assert!(
            matches!(
                dir_src.read_mpls("00801"),
                Err(PipelineError::Io { ref source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound
            ),
            "exact-case lookup must reject symlinked 00801.mpls"
        );

        // Symlinked BDMV / bdmv / PLAYLIST directories must be rejected on both exact and fallback paths.
        let sym_guard = TempDirGuard::new("uvrip-bdmv-symdir");
        let real_bdmv = sym_guard.0.join("real_target");
        fs::create_dir_all(real_bdmv.join("PLAYLIST")).expect("create real target");
        fs::write(real_bdmv.join("PLAYLIST/00800.mpls"), b"linked-data").expect("write target");

        for (tag, dir_name) in [("lower", "bdmv"), ("upper", "BDMV")] {
            let disc_root = sym_guard.0.join(format!("disc-{tag}"));
            fs::create_dir_all(&disc_root).expect("create disc root");
            symlink(&real_bdmv, disc_root.join(dir_name)).expect("symlink bdmv dir");

            let sym_src = DirBdmvSource::new(&disc_root);
            assert!(
                matches!(
                    sym_src.read_mpls("00800"),
                    Err(PipelineError::Io { ref source, .. })
                        if source.kind() == std::io::ErrorKind::NotFound
                ),
                "BDMV dir lookup must reject symlinked {dir_name} dir"
            );
        }

        let sym_folder_disc = sym_guard.0.join("disc-sym-playlist");
        fs::create_dir_all(sym_folder_disc.join("BDMV")).expect("create BDMV");
        symlink(
            real_bdmv.join("PLAYLIST"),
            sym_folder_disc.join("BDMV/PLAYLIST"),
        )
        .expect("symlink PLAYLIST dir");
        let sym_folder_src = DirBdmvSource::new(&sym_folder_disc);
        assert!(
            matches!(
                sym_folder_src.read_mpls("00800"),
                Err(PipelineError::Io { ref source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound
            ),
            "exact folder lookup must reject symlinked PLAYLIST dir"
        );
    }
}
