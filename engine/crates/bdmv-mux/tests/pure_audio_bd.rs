//! End-to-end tests for Pure Audio Blu-ray muxing (`include_video = false`),
//! Matroska EBML `Tags`, chapter-to-track audio extraction (`.mka`, `.flac`,
//! `.wav`, `.m4a`), sample-exact LPCM splitting, `TrueHD` Major Sync boundaries,
//! DTS-HD MA XLL PBR closure, DR14 `dr.txt` generation, and no-clobber staging.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use uvrip_audio_dsp::TrackTags;
use uvrip_bdmv_mux::audio_extract::{
    extract_bdmv_audio_tracks, AudioExtractFormat, AudioExtractOptions,
};
use uvrip_bdmv_mux::ebml::{
    encode_tags, id, tags_from_track_tags, AudioSettings, ChapterAtom, EditionEntry,
    TrackEntryConfig, TrackType,
};
use uvrip_bdmv_mux::mkv::{MatroskaMuxer, MuxerConfig};
use uvrip_bdmv_mux::mpls::SUB_PATH_TYPE_DV_EL;
use uvrip_bdmv_mux::pipeline::{
    mux_bdmv_playlist, MemoryBdmvSource, MuxPipelineOptions, PipelineError, CODING_AC3,
    CODING_EAC3, CODING_HEVC, CODING_LPCM,
};
use uvrip_mkv_verify::{verify_mkv_bytes, verify_mkv_file, TrackKind};
use uvrip_testgen::bdmv::{
    build_pes_packet, build_pure_audio_bdmv_fixture, encode_mpls_with_marks, push_bdav_ts_packets,
    BdmvDisc, MplsSpec, PlayItemSpec, StnStream, SubPathSpec, SubPlayItemSpec,
    PID_PURE_AUDIO_DTS_HD_MA, PID_PURE_AUDIO_LPCM, PID_PURE_AUDIO_TRUEHD, PID_VIDEO_BL,
};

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

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn disc_to_memory_source(disc: &BdmvDisc) -> MemoryBdmvSource {
    let mut src = MemoryBdmvSource::default();
    for (rel, bytes) in &disc.files {
        if let Some(name) = rel.strip_prefix("BDMV/PLAYLIST/") {
            src.insert_mpls(name, bytes.clone());
        } else if let Some(name) = rel.strip_prefix("BDMV/CLIPINF/") {
            src.insert_clpi(name, bytes.clone());
        } else if let Some(name) = rel.strip_prefix("BDMV/STREAM/") {
            src.insert_m2ts(name, bytes.clone());
        }
    }
    src
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("read output file for sha256");
    hex::encode(Sha256::digest(&bytes))
}

fn extract_wav_data_chunk(wav_bytes: &[u8]) -> &[u8] {
    assert!(wav_bytes.len() >= 12 && &wav_bytes[0..4] == b"RIFF" && &wav_bytes[8..12] == b"WAVE");
    let mut pos = 12usize;
    while pos + 8 <= wav_bytes.len() {
        let id = &wav_bytes[pos..pos + 4];
        let size = u32::from_le_bytes(wav_bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        if id == b"data" {
            return &wav_bytes[pos..pos + size];
        }
        pos += size + (size & 1);
    }
    panic!("WAV missing data chunk");
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn ebml_tags_seekhead_entry_and_mkv_verify_round_trip() {
    // Regression: Matroska Tags (0x1254C367) must be indexed in SeekHead when
    // present, cleanly Void-padded in SeekHead when absent, and parsed identically
    // by uvrip-mkv-verify.
    let mut track = TrackEntryConfig::new(1, TrackType::Audio, "A_PCM/INT/LIT");
    track.flag_lacing = Some(false);
    track.audio = Some(AudioSettings::new(48_000.0, 2, Some(24)));

    let track_tags = TrackTags {
        title: Some("Overture".to_owned()),
        album: Some("Pure Audio Album".to_owned()),
        artist: Some("Test Ensemble".to_owned()),
        album_artist: Some("Test Ensemble".to_owned()),
        track_number: Some(1),
        track_total: Some(3),
        date: Some("2026".to_owned()),
        dynamic_range_dr: Some(12),
        replaygain_track_gain_db: Some(-4.25),
        ..TrackTags::default()
    };
    let mkv_tags = tags_from_track_tags(&track_tags);
    assert_eq!(mkv_tags.len(), 1);
    assert_eq!(mkv_tags[0].target_type_value, Some(30));
    assert_eq!(mkv_tags[0].target_type.as_deref(), Some("TRACK"));

    let encoded_tags = encode_tags(&mkv_tags).expect("encode tags");
    assert!(encoded_tags.starts_with(id::TAGS));

    let mut cfg = MuxerConfig::new(vec![track]);
    cfg.info.title = Some("Overture".to_owned());
    cfg.chapters.push(EditionEntry {
        uid: 1,
        is_default: true,
        is_hidden: false,
        chapters: vec![ChapterAtom {
            uid: 1,
            time_start_ns: 0,
            time_end_ns: Some(500_000_000),
            title: "Chapter 01".to_owned(),
            language_bcp47: Some("en".to_owned()),
            hidden: false,
        }],
    });
    cfg.tags = mkv_tags;

    let mut muxer = MatroskaMuxer::new(Cursor::new(Vec::new()), cfg).expect("init muxer");
    muxer
        .write_packet(1, 0, true, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
        .expect("write audio packet");
    let finished = muxer.finish().expect("finish muxer");
    let bytes = finished.writer.into_inner();

    // SeekHead must include SeekID = id::TAGS (`0x53 0xAB 0x84 0x12 0x54 0xC3 0x67`).
    let mut seek_id_tags = vec![0x53, 0xAB, 0x84];
    seek_id_tags.extend_from_slice(id::TAGS);
    assert!(
        find_subslice(&bytes, &seek_id_tags).is_some(),
        "SeekHead must reference id::TAGS when tags are non-empty"
    );

    let report = verify_mkv_bytes(&bytes).expect("verify tagged MKA");
    assert!(report.passed, "unexpected issues: {:?}", report.issues);
    assert_eq!(report.tracks.len(), 1);
    assert_eq!(report.tracks[0].track_type, TrackKind::Audio);
    assert!(report
        .tags
        .contains(&("TITLE".to_owned(), "Overture".to_owned())));
    assert!(report
        .tags
        .contains(&("ALBUM".to_owned(), "Pure Audio Album".to_owned())));
    assert!(report
        .tags
        .contains(&("ARTIST".to_owned(), "Test Ensemble".to_owned())));
    assert!(report
        .tags
        .contains(&("TRACKNUMBER".to_owned(), "1".to_owned())));
    assert!(report
        .tags
        .contains(&("TRACKTOTAL".to_owned(), "3".to_owned())));
    assert!(report
        .tags
        .contains(&("DYNAMIC RANGE".to_owned(), "12".to_owned())));
    assert!(report
        .tags
        .contains(&("REPLAYGAIN_TRACK_GAIN".to_owned(), "-4.25 dB".to_owned())));
}

#[test]
fn pipeline_include_video_false_emits_verified_audio_only_mka_and_skips_dv_subpath() {
    // Regression: include_video=false must drop all video PIDs (including required_pids),
    // skip out-of-mux DV EL subpath reads, embed Info.Title + Matroska Tags, and
    // produce a seekable .mka anchored on the first audio track that passes mkv-verify.
    let disc = build_pure_audio_bdmv_fixture();
    assert!(disc.files.contains_key("BDMV/META/DL/bdmt_eng.xml"));
    let src = disc_to_memory_source(&disc);

    let tags = TrackTags {
        album: Some("Synthetic Pure Audio Album".to_owned()),
        artist: Some("Test Ensemble".to_owned()),
        ..TrackTags::default()
    };
    let opts = MuxPipelineOptions {
        include_video: false,
        title: Some("Synthetic Pure Audio Album".to_owned()),
        tags: tags_from_track_tags(&tags),
        ..MuxPipelineOptions::default()
    };
    let summary = mux_bdmv_playlist(&src, "00001.mpls", Cursor::new(Vec::new()), &opts)
        .expect("audio-only mux");
    assert_eq!(summary.video_frames_written, 0);
    assert_eq!(summary.dv_frames_interleaved, 0);
    assert_eq!(summary.lpcm_packets_written, 300);
    assert_eq!(summary.truehd_aus_written, 1800);
    assert_eq!(summary.dts_aus_written, 140);
    assert_eq!(summary.chapters_written, 3);
    assert!(
        summary.finish.cue_count >= 1,
        "audio-only MKA must emit Cues anchored to the first audio track"
    );

    let mka_bytes = summary.finish.writer.into_inner();
    let report = verify_mkv_bytes(&mka_bytes).expect("verify audio-only MKA");
    assert!(report.passed, "MKA verify failed: {:?}", report.issues);
    assert!(
        report
            .tracks
            .iter()
            .all(|t| t.track_type == TrackKind::Audio),
        "include_video=false must omit all video tracks: {:?}",
        report.tracks
    );
    assert_eq!(report.tracks.len(), 4); // LPCM, TrueHD, AC-3 core, DTS-HD MA
    assert!(report
        .tags
        .contains(&("ALBUM".to_owned(), "Synthetic Pure Audio Album".to_owned())));
    assert!(report
        .tags
        .contains(&("ARTIST".to_owned(), "Test Ensemble".to_owned())));

    // Now add an out-of-mux DV EL SubPath pointing to a non-existent EL clip "00999".
    // With include_video=false, the pipeline must skip DV subpath spooling instead
    // of failing with MissingResource("STREAM/00999.m2ts").
    let mut dv_src = src;
    let dv_mpls = encode_mpls_with_marks(
        &MplsSpec {
            play_items: vec![PlayItemSpec {
                clip_name: "00001".to_owned(),
                connection_condition: 1,
                in_time: 45_056,
                out_time: 45_056 + 67_500,
                video_streams: vec![StnStream {
                    pid: PID_VIDEO_BL,
                    coding_type: CODING_HEVC,
                    lang: *b"und",
                }],
                audio_streams: vec![StnStream {
                    pid: PID_PURE_AUDIO_LPCM,
                    coding_type: CODING_LPCM,
                    lang: *b"eng",
                }],
                pg_streams: Vec::new(),
            }],
            sub_paths: vec![SubPathSpec {
                sub_path_type: SUB_PATH_TYPE_DV_EL,
                is_repeat: false,
                sub_play_items: vec![SubPlayItemSpec {
                    clip_name: "00999".to_owned(),
                    connection_condition: 1,
                    in_time: 45_056,
                    out_time: 45_056 + 67_500,
                    sync_play_item_id: 0,
                    sync_start_pts: 45_056,
                }],
            }],
        },
        &[(0, 45_056)],
        &BTreeMap::new(),
    );
    dv_src.insert_mpls("00002", dv_mpls);

    let dv_skip_summary = mux_bdmv_playlist(&dv_src, "00002.mpls", Cursor::new(Vec::new()), &opts)
        .expect("include_video=false must skip missing DV EL subpath clip");
    assert_eq!(dv_skip_summary.video_frames_written, 0);
    assert_eq!(dv_skip_summary.lpcm_packets_written, 300);
}

#[test]
fn extract_mka_split_chapters_verifies_truehd_and_dts_xll_pbr_closure() {
    // Regression: chapter-split .mka extraction across LPCM + TrueHD + DTS-HD MA
    // must keep TrueHD split strictly on Major Syncs (zero output_timing gaps or
    // CRC errors in mkv-verify), keep DTS-HD MA split strictly when XLL PBR is
    // closed (zero orphaned continuation AUs), embed per-track Tags, and match SHA-256.
    let disc = build_pure_audio_bdmv_fixture();
    let src = disc_to_memory_source(&disc);
    let out_dir = TempDirGuard::new("uvrip-pure-audio-mka");

    let opts = AudioExtractOptions {
        format: AudioExtractFormat::Mka,
        split_chapters: true,
        audio_pids: None,
        split_truehd_ac3_core: true,
        album_tags: TrackTags {
            album: Some("Pure Audio Suite".to_owned()),
            artist: Some("Test Ensemble".to_owned()),
            ..TrackTags::default()
        },
        chapter_titles: vec![
            "Overture".to_owned(),
            "Adagio".to_owned(),
            "Finale".to_owned(),
        ],
        write_dr_report: false,
    };

    let mut progress_points = Vec::new();
    let summary = extract_bdmv_audio_tracks(&src, "00001.mpls", out_dir.path(), &opts, |d, t| {
        progress_points.push((d, t));
        Ok(())
    })
    .expect("extract chapter-split MKA");

    assert_eq!(summary.tracks.len(), 3);
    assert_eq!(summary.dr_report_path, None);
    assert!(progress_points.last().is_some_and(|&(d, t)| d == t));

    let expected_names = ["01 - Overture.mka", "02 - Adagio.mka", "03 - Finale.mka"];
    let mut total_truehd_blocks = 0u64;
    let mut dts_blocks_per_chapter = Vec::new();
    let mut total_lpcm_samples = 0u64;

    for (idx, track) in summary.tracks.iter().enumerate() {
        assert_eq!(track.track_number, (idx + 1) as u32);
        assert_eq!(
            track.path.file_name().and_then(|n| n.to_str()),
            Some(expected_names[idx])
        );
        assert_eq!(track.metrics.sha256, sha256_file(&track.path));
        total_lpcm_samples += track.metrics.sample_frames;

        let report = verify_mkv_file(&track.path).expect("verify extracted chapter MKA");
        assert!(
            report.passed,
            "chapter {} MKA failed verification: {:?}",
            idx + 1,
            report.issues
        );
        assert!(report
            .tracks
            .iter()
            .all(|t| t.track_type == TrackKind::Audio));
        assert!(report
            .tags
            .contains(&("TITLE".to_owned(), track.title.clone())));
        assert!(report
            .tags
            .contains(&("ALBUM".to_owned(), "Pure Audio Suite".to_owned())));
        assert!(report
            .tags
            .contains(&("TRACKNUMBER".to_owned(), (idx + 1).to_string())));
        assert!(report
            .tags
            .contains(&("TRACKTOTAL".to_owned(), "3".to_owned())));

        let thd = report
            .tracks
            .iter()
            .find(|t| t.codec_id == "A_TRUEHD")
            .expect("TrueHD track");
        total_truehd_blocks += thd.block_count;

        let dts = report
            .tracks
            .iter()
            .find(|t| t.codec_id == "A_DTS")
            .expect("DTS-HD MA track");
        dts_blocks_per_chapter.push(dts.block_count);
    }

    assert_eq!(total_lpcm_samples, 72_000, "all LPCM samples preserved");
    assert_eq!(total_truehd_blocks, 1800, "all TrueHD AUs preserved");
    // In build_pure_audio_bdmv_fixture, DTS Frame 46 (490.67 ms) leaves XLL PBR
    // open across the 500 ms boundary, so Frame 47 (501.33 ms continuation) MUST
    // stay in Chapter 0 -> 48 frames (24 closed XLL pairs), Chapter 1 -> 46, Chapter 2 -> 46.
    assert_eq!(dts_blocks_per_chapter, vec![48, 46, 46]);

    // Ensure no leftover .partial files exist in output_dir.
    for entry in fs::read_dir(out_dir.path()).expect("read output dir") {
        let name = entry.expect("entry").file_name();
        assert!(
            !name.to_string_lossy().ends_with(".partial"),
            "leftover partial file: {name:?}"
        );
    }
}

#[test]
fn extract_truehd_mid_gop_chapter_defers_split_to_next_major_sync() {
    // Regression: when a chapter mark falls on a minor TrueHD AU mid-GOP (e.g.
    // 505 ms between Major Sync AU 600 at 500 ms and Major Sync AU 640 at 533.33 ms),
    // splitting must defer to Major Sync AU 640 so every chapter .mka starts on
    // a Major Sync with continuous MAT output_timing.
    const IN_45K: u32 = 45_056;
    let disc = build_pure_audio_bdmv_fixture();
    let mut src = disc_to_memory_source(&disc);
    // 505 ms = 22_725 ticks @ 45 kHz (mid-GOP: AU 606 is minor; next Major Sync is AU 640 @ 533.33 ms).
    let mid_gop_mpls = encode_mpls_with_marks(
        &MplsSpec {
            play_items: vec![PlayItemSpec {
                clip_name: "00001".to_owned(),
                connection_condition: 1,
                in_time: IN_45K,
                out_time: IN_45K + 67_500,
                video_streams: Vec::new(),
                audio_streams: vec![StnStream {
                    pid: PID_PURE_AUDIO_TRUEHD,
                    coding_type: 0x83,
                    lang: *b"eng",
                }],
                pg_streams: Vec::new(),
            }],
            sub_paths: Vec::new(),
        },
        &[(0, IN_45K), (0, IN_45K + 22_725)],
        &BTreeMap::new(),
    );
    src.insert_mpls("00010", mid_gop_mpls);

    let out_dir = TempDirGuard::new("uvrip-truehd-mid-gop");
    let opts = AudioExtractOptions {
        format: AudioExtractFormat::Mka,
        split_chapters: true,
        audio_pids: Some(BTreeSet::from([PID_PURE_AUDIO_TRUEHD])),
        ..AudioExtractOptions::default()
    };
    let summary =
        extract_bdmv_audio_tracks(&src, "00010.mpls", out_dir.path(), &opts, |_, _| Ok(()))
            .expect("extract TrueHD mid-GOP split");
    assert_eq!(summary.tracks.len(), 2);

    let r0 = verify_mkv_file(&summary.tracks[0].path).expect("verify track 1");
    let r1 = verify_mkv_file(&summary.tracks[1].path).expect("verify track 2");
    assert!(r0.passed, "track 1 failed: {:?}", r0.issues);
    assert!(r1.passed, "track 2 failed: {:?}", r1.issues);
    assert_eq!(r0.tracks[0].block_count, 640);
    assert_eq!(r1.tracks[0].block_count, 1160);
}

#[test]
#[allow(clippy::too_many_lines)]
fn extract_lpcm_wav_and_flac_mid_packet_sample_exact_split_and_dr_report() {
    // Regression: splitting LPCM across a chapter mark that falls inside a 240-sample
    // Blu-ray LPCM PES packet must slice PCM frames sample-exact without dropping or
    // duplicating a single sample, produce bit-exact concatenated PCM vs whole-title
    // WAV, write valid FLAC files with Vorbis Comments, and write dr.txt with DR14.
    const IN_45K: u32 = 45_056;
    let disc = build_pure_audio_bdmv_fixture();
    let mut src = disc_to_memory_source(&disc);
    // 502 ms = 22_590 ticks @ 45 kHz -> exact sample 24_096 (96 samples inside PES packet #100!).
    let mid_pkt_mpls = encode_mpls_with_marks(
        &MplsSpec {
            play_items: vec![PlayItemSpec {
                clip_name: "00001".to_owned(),
                connection_condition: 1,
                in_time: IN_45K,
                out_time: IN_45K + 67_500,
                video_streams: Vec::new(),
                audio_streams: vec![StnStream {
                    pid: PID_PURE_AUDIO_LPCM,
                    coding_type: CODING_LPCM,
                    lang: *b"eng",
                }],
                pg_streams: Vec::new(),
            }],
            sub_paths: Vec::new(),
        },
        &[(0, IN_45K), (0, IN_45K + 22_590), (0, IN_45K + 45_000)],
        &BTreeMap::new(),
    );
    src.insert_mpls("00011", mid_pkt_mpls);

    // 1. Whole-title WAV reference
    let whole_dir = TempDirGuard::new("uvrip-lpcm-whole-wav");
    let whole_opts = AudioExtractOptions {
        format: AudioExtractFormat::Wav,
        split_chapters: false,
        album_tags: TrackTags {
            album: Some("Sample Exact Test".to_owned()),
            artist: Some("Test Ensemble".to_owned()),
            ..TrackTags::default()
        },
        write_dr_report: false,
        ..AudioExtractOptions::default()
    };
    let whole_summary =
        extract_bdmv_audio_tracks(&src, "00011.mpls", whole_dir.path(), &whole_opts, |_, _| {
            Ok(())
        })
        .expect("whole WAV");
    assert_eq!(whole_summary.tracks.len(), 1);
    assert_eq!(whole_summary.tracks[0].metrics.sample_frames, 72_000);
    let whole_wav = fs::read(&whole_summary.tracks[0].path).expect("read whole WAV");
    let whole_pcm = extract_wav_data_chunk(&whole_wav);

    // 2. Chapter-split WAV across mid-packet boundary (24_096 | 23_904 | 24_000)
    let split_wav_dir = TempDirGuard::new("uvrip-lpcm-split-wav");
    let split_wav_opts = AudioExtractOptions {
        format: AudioExtractFormat::Wav,
        split_chapters: true,
        album_tags: whole_opts.album_tags.clone(),
        chapter_titles: vec![
            "Part 1".to_owned(),
            "Part 2".to_owned(),
            "Part 3".to_owned(),
        ],
        write_dr_report: true,
        ..AudioExtractOptions::default()
    };
    let wav_summary = extract_bdmv_audio_tracks(
        &src,
        "00011.mpls",
        split_wav_dir.path(),
        &split_wav_opts,
        |_, _| Ok(()),
    )
    .expect("split WAV");
    assert_eq!(wav_summary.tracks.len(), 3);
    let frame_counts: Vec<u64> = wav_summary
        .tracks
        .iter()
        .map(|t| t.metrics.sample_frames)
        .collect();
    assert_eq!(frame_counts, vec![24_096, 23_904, 24_000]);

    let mut concat_pcm = Vec::new();
    for t in &wav_summary.tracks {
        assert_eq!(t.metrics.sha256, sha256_file(&t.path));
        assert!(t.metrics.dr14.is_some());
        assert!(t.metrics.loudness.is_some());
        let bytes = fs::read(&t.path).expect("read split WAV");
        concat_pcm.extend_from_slice(extract_wav_data_chunk(&bytes));
    }
    assert_eq!(
        concat_pcm, whole_pcm,
        "concatenated split WAV PCM must be bit-identical to whole-title PCM"
    );

    let dr_path = wav_summary
        .dr_report_path
        .as_ref()
        .expect("dr.txt must be written for WAV");
    assert!(dr_path.exists());
    assert!(wav_summary.album_dr_score.is_some());
    let dr_text = fs::read_to_string(dr_path).expect("read dr.txt");
    assert!(dr_text.contains("Sample Exact Test"));
    assert!(dr_text.contains("Part 1"));
    assert!(dr_text.contains("Part 3"));

    // 3. Chapter-split FLAC with DR report and Vorbis Comments
    let flac_dir = TempDirGuard::new("uvrip-lpcm-split-flac");
    let flac_opts = AudioExtractOptions {
        format: AudioExtractFormat::Flac,
        split_chapters: true,
        album_tags: whole_opts.album_tags,
        chapter_titles: vec!["One".to_owned(), "Two".to_owned(), "Three".to_owned()],
        write_dr_report: true,
        ..AudioExtractOptions::default()
    };
    let flac_summary =
        extract_bdmv_audio_tracks(&src, "00011.mpls", flac_dir.path(), &flac_opts, |_, _| {
            Ok(())
        })
        .expect("split FLAC");
    assert_eq!(flac_summary.tracks.len(), 3);
    assert_eq!(
        flac_summary
            .tracks
            .iter()
            .map(|t| t.metrics.sample_frames)
            .collect::<Vec<_>>(),
        vec![24_096, 23_904, 24_000]
    );
    for t in &flac_summary.tracks {
        assert_eq!(t.codec, "FLAC");
        assert_eq!(t.metrics.sha256, sha256_file(&t.path));
        assert!(t.metrics.pcm_md5.is_some());
        assert!(t.metrics.dr14.is_some());
        assert!(t.metrics.loudness.is_some());
        let bytes = fs::read(&t.path).expect("read FLAC");
        assert!(bytes.starts_with(b"fLaC"), "valid FLAC magic");
        assert!(
            find_subslice(&bytes, b"Sample Exact Test").is_some(),
            "FLAC Vorbis Comment must carry ALBUM tag"
        );
    }
    assert!(flac_summary
        .dr_report_path
        .as_ref()
        .is_some_and(|p| p.exists()));
    assert!(flac_summary.album_dr_score.is_some());
}

#[test]
#[allow(clippy::too_many_lines)]
fn extract_m4a_truehd_ac3_and_codec_compatibility_rejections() {
    // Regression: M4A extraction must support TrueHD (mlpa/dmlp), E-AC-3, and AC-3,
    // while cleanly rejecting incompatible codec/format selections with actionable errors.
    let disc = build_pure_audio_bdmv_fixture();
    let src = disc_to_memory_source(&disc);

    // 1. TrueHD -> M4A (3 chapters)
    let m4a_dir = TempDirGuard::new("uvrip-pure-audio-m4a");
    let m4a_opts = AudioExtractOptions {
        format: AudioExtractFormat::M4a,
        split_chapters: true,
        audio_pids: Some(BTreeSet::from([PID_PURE_AUDIO_TRUEHD])),
        album_tags: TrackTags {
            album: Some("Atmos Showcase".to_owned()),
            artist: Some("Test Ensemble".to_owned()),
            ..TrackTags::default()
        },
        chapter_titles: vec!["Ch1".to_owned(), "Ch2".to_owned(), "Ch3".to_owned()],
        write_dr_report: false,
        ..AudioExtractOptions::default()
    };
    let m4a_summary =
        extract_bdmv_audio_tracks(&src, "00001.mpls", m4a_dir.path(), &m4a_opts, |_, _| Ok(()))
            .expect("extract TrueHD M4A");
    assert_eq!(m4a_summary.tracks.len(), 3);
    let mut total_samples = 0u64;
    for t in &m4a_summary.tracks {
        assert_eq!(t.codec, "TrueHD");
        assert_eq!(t.metrics.sha256, sha256_file(&t.path));
        total_samples += t.metrics.sample_frames;
        let bytes = fs::read(&t.path).expect("read M4A");
        assert!(find_subslice(&bytes, b"ftyp").is_some());
        assert!(find_subslice(&bytes, b"mlpa").is_some());
        assert!(find_subslice(&bytes, b"dmlp").is_some());
        assert!(find_subslice(&bytes, b"mdat").is_some());
    }
    assert_eq!(total_samples, 72_000);

    // 2. AC-3 & E-AC-3 -> M4A
    let mut ac3_src = MemoryBdmvSource::default();
    let mut m2ts = Vec::new();
    let mut ac3_cc = 0u8;
    let mut eac3_cc = 0u8;
    let mut arrival = 0u32;
    let mut ac3_frame = vec![0u8; 128];
    ac3_frame[0] = 0x0B;
    ac3_frame[1] = 0x77;
    ac3_frame[4] = 0x00;
    ac3_frame[5] = 8 << 3;
    ac3_frame[6] = 0b1110_0001;
    // Standalone E-AC-3 6-block 5.1 48 kHz frame (96 bytes).
    let mut eac3_frame = vec![0u8; 96];
    eac3_frame[0] = 0x0B;
    eac3_frame[1] = 0x77;
    eac3_frame[2] = 0x00;
    eac3_frame[3] = 47; // (47 + 1) * 2 = 96 bytes
    eac3_frame[4] = 0b0011_1111; // fscod=0 (48k), numblkscod=3 (6 blocks), acmod=7, lfeon=1
    eac3_frame[5] = 16 << 3; // bsid=16 (E-AC-3)

    for idx in 0u64..4 {
        let pts_90k = 90_000 + idx * 2880; // 32 ms per frame
        let ac3_pes = build_pes_packet(0xBD, pts_90k, &ac3_frame);
        push_bdav_ts_packets(&mut m2ts, 0x1100, &mut ac3_cc, &mut arrival, &ac3_pes);
        let eac3_pes = build_pes_packet(0xBD, pts_90k, &eac3_frame);
        push_bdav_ts_packets(&mut m2ts, 0x1101, &mut eac3_cc, &mut arrival, &eac3_pes);
    }
    let mpls = encode_mpls_with_marks(
        &MplsSpec {
            play_items: vec![PlayItemSpec {
                clip_name: "00001".to_owned(),
                connection_condition: 1,
                in_time: 45_000,
                out_time: 45_000 + 45_000,
                video_streams: Vec::new(),
                audio_streams: vec![
                    StnStream {
                        pid: 0x1100,
                        coding_type: CODING_AC3,
                        lang: *b"eng",
                    },
                    StnStream {
                        pid: 0x1101,
                        coding_type: CODING_EAC3,
                        lang: *b"eng",
                    },
                ],
                pg_streams: Vec::new(),
            }],
            sub_paths: Vec::new(),
        },
        &[(0, 45_000)],
        &BTreeMap::new(),
    );
    ac3_src.insert_mpls("00001", mpls);
    ac3_src.insert_m2ts("00001", m2ts);

    let ac3_dir = TempDirGuard::new("uvrip-ac3-m4a");
    let ac3_res = extract_bdmv_audio_tracks(
        &ac3_src,
        "00001.mpls",
        ac3_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::M4a,
            audio_pids: Some(BTreeSet::from([0x1100])),
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    )
    .expect("extract AC-3 M4A");
    assert_eq!(ac3_res.tracks.len(), 1);
    let ac3_m4a = fs::read(&ac3_res.tracks[0].path).expect("read AC-3 M4A");
    assert!(find_subslice(&ac3_m4a, b"dac3").is_some());

    let eac3_dir = TempDirGuard::new("uvrip-eac3-m4a");
    let eac3_res = extract_bdmv_audio_tracks(
        &ac3_src,
        "00001.mpls",
        eac3_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::M4a,
            audio_pids: Some(BTreeSet::from([0x1101])),
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    )
    .expect("extract E-AC-3 M4A");
    assert_eq!(eac3_res.tracks.len(), 1);
    let eac3_m4a = fs::read(&eac3_res.tracks[0].path).expect("read E-AC-3 M4A");
    assert!(find_subslice(&eac3_m4a, b"dec3").is_some());

    // 3. Incompatible codec rejections (actionable AudioExtract errors)
    let err_dir = TempDirGuard::new("uvrip-reject-codecs");
    let flac_on_truehd = extract_bdmv_audio_tracks(
        &src,
        "00001.mpls",
        err_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::Flac,
            audio_pids: Some(BTreeSet::from([PID_PURE_AUDIO_TRUEHD])),
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    );
    assert!(
        matches!(flac_on_truehd, Err(PipelineError::AudioExtract(ref msg)) if msg.contains("LPCM") && msg.contains("TrueHD")),
        "expected actionable LPCM error, got {flac_on_truehd:?}"
    );

    let m4a_on_lpcm = extract_bdmv_audio_tracks(
        &src,
        "00001.mpls",
        err_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::M4a,
            audio_pids: Some(BTreeSet::from([PID_PURE_AUDIO_LPCM])),
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    );
    assert!(
        matches!(m4a_on_lpcm, Err(PipelineError::AudioExtract(ref msg)) if msg.contains("flac") && msg.contains("mka")),
        "expected actionable M4A rejection for LPCM, got {m4a_on_lpcm:?}"
    );

    let m4a_on_dts = extract_bdmv_audio_tracks(
        &src,
        "00001.mpls",
        err_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::M4a,
            audio_pids: Some(BTreeSet::from([PID_PURE_AUDIO_DTS_HD_MA])),
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    );
    assert!(
        matches!(m4a_on_dts, Err(PipelineError::AudioExtract(ref msg)) if msg.contains("mka")),
        "expected actionable M4A rejection for DTS-HD MA, got {m4a_on_dts:?}"
    );
}

#[test]
fn extract_refuses_to_clobber_existing_files() {
    // Regression: atomic staging must refuse to overwrite an existing output file
    // and leave neither corrupted targets nor orphaned .partial files.
    let disc = build_pure_audio_bdmv_fixture();
    let src = disc_to_memory_source(&disc);
    let out_dir = TempDirGuard::new("uvrip-no-clobber");
    let existing = out_dir.path().join("01 - Track 01.mka");
    fs::write(&existing, b"existing-user-file").expect("seed existing output");

    let err = extract_bdmv_audio_tracks(
        &src,
        "00001.mpls",
        out_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::Mka,
            split_chapters: true,
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    )
    .expect_err("must refuse to clobber existing file");
    assert!(
        matches!(err, PipelineError::Io { ref source, .. } if source.kind() == std::io::ErrorKind::AlreadyExists),
        "expected AlreadyExists error, got {err:?}"
    );
    assert_eq!(
        fs::read(&existing).expect("read preserved file"),
        b"existing-user-file"
    );
}

fn find_audio_bit_depths_in_mkv(mkv_bytes: &[u8]) -> Vec<u8> {
    // EBML BitDepth element: ID `0x62 0x64`, 1-byte VINT size `0x81`, 1-byte uint value.
    mkv_bytes
        .windows(4)
        .filter(|w| w[0] == 0x62 && w[1] == 0x64 && w[2] == 0x81)
        .map(|w| w[3])
        .collect()
}

fn find_audio_channels_in_mkv(mkv_bytes: &[u8]) -> Vec<u8> {
    // EBML Channels element: ID `0x9F`, 1-byte VINT size `0x81`, 1-byte uint value.
    // Restrict search to the Tracks header prefix before the first Cluster (`0x1F 0x43 0xB6 0x75`).
    let header_end = find_subslice(mkv_bytes, id::CLUSTER).unwrap_or(mkv_bytes.len());
    mkv_bytes[..header_end]
        .windows(3)
        .filter(|w| w[0] == 0x9F && w[1] == 0x81)
        .map(|w| w[2])
        .collect()
}

#[test]
fn twenty_bit_bd_lpcm_writes_matroska_bit_depth_24_in_pipeline_and_extract() {
    // Regression: 20-bit Blu-ray LPCM is stored left-aligned in 3-byte (24-bit) LE
    // samples by `convert_bd_lpcm_packet`. Matroska `A_PCM/INT/LIT` must write
    // `BitDepth = 24` (wire sample storage width), NOT `20`, because FFmpeg/VLC/mpv
    // reject `BitDepth = 20` and fall back to `pcm_s16le` (1.5x corrupted audio).
    let mut m2ts = Vec::new();
    let mut cc = 0u8;
    let mut arrival = 0u32;

    // 20-bit / 96 kHz stereo BD LPCM (240 frames per packet -> 240 * 2 * 3 = 1440 bytes).
    let sample_frames: u16 = 240;
    let payload_len = sample_frames * 2 * 3;
    let mut lpcm_pes = Vec::with_capacity(4 + usize::from(payload_len));
    lpcm_pes.extend_from_slice(&payload_len.to_be_bytes());
    lpcm_pes.push((3u8 << 4) | 4u8); // stereo (3), 96 kHz (4)
    lpcm_pes.push(2u8 << 6); // depth_code = 2 -> 20-bit left-aligned in 3-byte BE
    for i in 0..i32::from(sample_frames) {
        let s: i32 = (i * 1024) << 4;
        let be = s.to_be_bytes();
        lpcm_pes.extend_from_slice(&be[1..4]); // L
        lpcm_pes.extend_from_slice(&be[1..4]); // R
    }
    for pkt_idx in 0u64..8 {
        let pes = build_pes_packet(0xBD, 90_000 + pkt_idx * 225, &lpcm_pes);
        push_bdav_ts_packets(&mut m2ts, 0x1100, &mut cc, &mut arrival, &pes);
    }

    let mpls = encode_mpls_with_marks(
        &MplsSpec {
            play_items: vec![PlayItemSpec {
                clip_name: "00001".to_owned(),
                connection_condition: 1,
                in_time: 45_000,
                out_time: 45_000 + 45_000,
                video_streams: Vec::new(),
                audio_streams: vec![StnStream {
                    pid: 0x1100,
                    coding_type: CODING_LPCM,
                    lang: *b"eng",
                }],
                pg_streams: Vec::new(),
            }],
            sub_paths: Vec::new(),
        },
        &[(0, 45_000)],
        &BTreeMap::new(),
    );
    let mut src = MemoryBdmvSource::default();
    src.insert_mpls("00001", mpls);
    src.insert_m2ts("00001", m2ts);

    // 1. Direct pipeline (`include_video = false`) must write BitDepth = 24.
    let pipe_opts = MuxPipelineOptions {
        include_video: false,
        ..MuxPipelineOptions::default()
    };
    let pipe_summary = mux_bdmv_playlist(&src, "00001.mpls", Cursor::new(Vec::new()), &pipe_opts)
        .expect("mux 20-bit LPCM pipeline");
    let pipe_bytes = pipe_summary.finish.writer.into_inner();
    assert!(verify_mkv_bytes(&pipe_bytes).expect("verify").passed);
    assert_eq!(
        find_audio_bit_depths_in_mkv(&pipe_bytes),
        vec![24],
        "pipeline Matroska A_PCM/INT/LIT BitDepth must be 24 for 20-bit 3-byte LPCM"
    );

    // 2. `extract_bdmv_audio_tracks` (.mka) must also write BitDepth = 24.
    let mka_dir = TempDirGuard::new("uvrip-20bit-mka");
    let mka_summary = extract_bdmv_audio_tracks(
        &src,
        "00001.mpls",
        mka_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::Mka,
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    )
    .expect("extract 20-bit LPCM MKA");
    assert_eq!(mka_summary.tracks[0].bits_per_sample, Some(24));
    let mka_bytes = fs::read(&mka_summary.tracks[0].path).expect("read 20-bit MKA");
    assert!(verify_mkv_bytes(&mka_bytes).expect("verify").passed);
    assert_eq!(
        find_audio_bit_depths_in_mkv(&mka_bytes),
        vec![24],
        "extracted MKA BitDepth must be 24 for 20-bit 3-byte LPCM"
    );

    // 3. WAV and FLAC still preserve valid 20-bit metadata via PcmFormat.
    let wav_dir = TempDirGuard::new("uvrip-20bit-wav");
    let wav_summary = extract_bdmv_audio_tracks(
        &src,
        "00001.mpls",
        wav_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::Wav,
            write_dr_report: false,
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    )
    .expect("extract 20-bit WAV");
    assert_eq!(wav_summary.tracks[0].bits_per_sample, Some(20));
}

#[test]
fn multi_pid_incompatible_codec_reports_codec_error_before_pid_count() {
    // Regression: passing multiple non-LPCM PIDs to FLAC/WAV (or multiple non-M4A
    // PIDs to M4A) must report the codec incompatibility clearly instead of blaming
    // the PID count ("2 PIDs selected").
    let disc = build_pure_audio_bdmv_fixture();
    let src = disc_to_memory_source(&disc);
    let out_dir = TempDirGuard::new("uvrip-multi-pid-incompat");

    let flac_err = extract_bdmv_audio_tracks(
        &src,
        "00001.mpls",
        out_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::Flac,
            audio_pids: Some(BTreeSet::from([
                PID_PURE_AUDIO_TRUEHD,
                PID_PURE_AUDIO_DTS_HD_MA,
            ])),
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    )
    .expect_err("FLAC on TrueHD + DTS-HD MA must fail");
    assert!(
        matches!(
            flac_err,
            PipelineError::AudioExtract(ref msg)
                if msg.contains("requires LPCM")
                    && msg.contains("TrueHD")
                    && msg.contains("DTS-HD MA")
                    && !msg.contains("2 PIDs selected")
        ),
        "expected codec incompatibility message, got {flac_err:?}"
    );

    let m4a_err = extract_bdmv_audio_tracks(
        &src,
        "00001.mpls",
        out_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::M4a,
            audio_pids: Some(BTreeSet::from([
                PID_PURE_AUDIO_LPCM,
                PID_PURE_AUDIO_DTS_HD_MA,
            ])),
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    )
    .expect_err("M4A on LPCM + DTS-HD MA must fail");
    assert!(
        matches!(
            m4a_err,
            PipelineError::AudioExtract(ref msg)
                if msg.contains("supports TrueHD, E-AC-3, and AC-3")
                    && msg.contains("LPCM")
                    && msg.contains("DTS-HD MA")
                    && !msg.contains("2 PIDs selected")
        ),
        "expected M4A codec incompatibility message, got {m4a_err:?}"
    );
}

#[test]
fn mka_extract_updates_truehd_channels_provisional_stereo_ac3_and_dts_96k_samples() {
    // Regression:
    // 1. TrueHD .mka track channels must reflect Major Sync channel count (6), not default 8.
    // 2. Provisional split AC-3 core track must be awaited before opening the muxer so a
    //    2.0 stereo AC-3 core arriving after the first TrueHD PES writes Channels = 2 (not 6).
    // 3. DTS-HD MA 96 kHz .mka must scale `sample_frames` to 96 kHz (140 * 1024 = 143_360).
    let disc = build_pure_audio_bdmv_fixture();
    let src = disc_to_memory_source(&disc);

    // 1. Check DTS-HD MA 96 kHz sample_frames scaling.
    let dts_dir = TempDirGuard::new("uvrip-dts-96k-samples");
    let dts_summary = extract_bdmv_audio_tracks(
        &src,
        "00001.mpls",
        dts_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::Mka,
            audio_pids: Some(BTreeSet::from([PID_PURE_AUDIO_DTS_HD_MA])),
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    )
    .expect("extract DTS-HD MA MKA");
    assert_eq!(dts_summary.tracks[0].sample_rate_hz, Some(96_000));
    assert_eq!(dts_summary.tracks[0].metrics.sample_frames, 140 * 1024);

    // 2. Check TrueHD 5.1 (6ch) + delayed 2.0 stereo AC-3 core in MKA Tracks header.
    let mut m2ts = Vec::new();
    let mut cc = 0u8;
    let mut arrival = 0u32;
    let au0 = uvrip_testgen::mlp::build_truehd_access_unit(
        true,
        0,
        1000,
        uvrip_testgen::mlp::SubstreamBuildConfig {
            has_restart_header: true,
            output_timing: 1360,
            max_matrix_chan: 1,
            crc_present: true,
            corrupt_restart_crc_xor: 0,
            corrupt_parity_xor: 0,
            corrupt_substream_crc_xor: 0,
        },
        0,
    );
    // Emit TrueHD PES first (no AC-3 yet), THEN a 2.0 stereo AC-3 core PES (`acmod = 2`, `lfeon = 0`).
    let thd_pes = build_pes_packet(0xBD, 90_000, &au0);
    push_bdav_ts_packets(&mut m2ts, 0x1100, &mut cc, &mut arrival, &thd_pes);
    let mut stereo_ac3 = vec![0u8; 128];
    stereo_ac3[0] = 0x0B;
    stereo_ac3[1] = 0x77;
    stereo_ac3[4] = 0x00;
    stereo_ac3[5] = 8 << 3;
    stereo_ac3[6] = 0b0100_0000; // acmod=2 (2/0 stereo), dsurmod=00, lfeon=0 -> 2ch
    let ac3_pes = build_pes_packet(0xBD, 90_075, &stereo_ac3);
    push_bdav_ts_packets(&mut m2ts, 0x1100, &mut cc, &mut arrival, &ac3_pes);

    let mpls = encode_mpls_with_marks(
        &MplsSpec {
            play_items: vec![PlayItemSpec {
                clip_name: "00001".to_owned(),
                connection_condition: 1,
                in_time: 45_000,
                out_time: 45_000 + 45_000,
                video_streams: Vec::new(),
                audio_streams: vec![StnStream {
                    pid: 0x1100,
                    coding_type: 0x83,
                    lang: *b"eng",
                }],
                pg_streams: Vec::new(),
            }],
            sub_paths: Vec::new(),
        },
        &[(0, 45_000)],
        &BTreeMap::new(),
    );
    let mut thd_src = MemoryBdmvSource::default();
    thd_src.insert_mpls("00001", mpls);
    thd_src.insert_m2ts("00001", m2ts);

    let thd_dir = TempDirGuard::new("uvrip-truehd-stereo-ac3");
    let thd_summary = extract_bdmv_audio_tracks(
        &thd_src,
        "00001.mpls",
        thd_dir.path(),
        &AudioExtractOptions {
            format: AudioExtractFormat::Mka,
            split_truehd_ac3_core: true,
            ..AudioExtractOptions::default()
        },
        |_, _| Ok(()),
    )
    .expect("extract TrueHD + stereo AC-3 MKA");
    assert_eq!(thd_summary.tracks[0].channels, Some(6));
    let mka_bytes = fs::read(&thd_summary.tracks[0].path).expect("read TrueHD MKA");
    assert!(verify_mkv_bytes(&mka_bytes).expect("verify").passed);
    assert_eq!(
        find_audio_channels_in_mkv(&mka_bytes),
        vec![6, 2],
        "Tracks header must record TrueHD=6ch (from Major Sync) and split AC-3 core=2ch"
    );
}
