//! Non-tautological end-to-end and specification-conformance tests for `uvrip-audio-dsp`.

use std::collections::BTreeMap;
use std::f64::consts::TAU;
use std::io::Cursor;

use sha2::{Digest, Sha256};

use uvrip_audio_dsp::flac::{encode_pcm_le_to_flac, inject_vorbis_comment, FlacWriter};
use uvrip_audio_dsp::loudness::{format_dr_report, Dr14Meter, LoudnessMeter};
use uvrip_audio_dsp::mp4_audio::{
    parse_dac3_from_ac3_frame, parse_dec3_from_eac3_frame, parse_dmlp_from_major_sync,
    Mp4AudioCodec, Mp4AudioWriter,
};
use uvrip_audio_dsp::wav::WavWriter;
use uvrip_audio_dsp::{AlbumDrEntry, AudioDspError, PcmFormat, TrackTags};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn push_sample_le(out: &mut Vec<u8>, bits_per_sample: u8, normalized: f64) {
    let clamped = normalized.clamp(-1.0, 1.0);
    match bits_per_sample {
        16 => {
            let v = (clamped * 32_767.0).round() as i16;
            out.extend_from_slice(&v.to_le_bytes());
        }
        20 => {
            // Blu-ray 20-bit LPCM is left-aligned in a 24-bit signed LE word (bottom 4 bits 0).
            let v20 = (clamped * 524_287.0).round() as i32;
            let v24 = v20 << 4;
            let le = v24.to_le_bytes();
            out.extend_from_slice(&le[..3]);
        }
        24 => {
            let v24 = (clamped * 8_388_607.0).round() as i32;
            let le = v24.to_le_bytes();
            out.extend_from_slice(&le[..3]);
        }
        other => panic!("unsupported test bit depth {other}"),
    }
}

fn generate_sine_pcm_le(
    sample_rate_hz: u32,
    channels: u8,
    bits_per_sample: u8,
    frames: usize,
    freq_hz: f64,
    amplitude: f64,
) -> Vec<u8> {
    let bps_bytes = if bits_per_sample <= 16 { 2 } else { 3 };
    let mut out = Vec::with_capacity(frames * usize::from(channels) * bps_bytes);
    for i in 0..frames {
        let phase = TAU * freq_hz * (i as f64) / f64::from(sample_rate_hz);
        let sample = amplitude * phase.sin();
        for _ in 0..channels {
            push_sample_le(&mut out, bits_per_sample, sample);
        }
    }
    out
}

fn db_to_amp(db: f64) -> f64 {
    10.0_f64.powf(db / 20.0)
}

fn sample_tags() -> TrackTags {
    TrackTags {
        title: Some("Nocturne No. 1".to_owned()),
        album: Some("Pure Audio Master".to_owned()),
        artist: Some("Quartet Alpha".to_owned()),
        album_artist: Some("Ensemble Prime".to_owned()),
        track_number: Some(3),
        track_total: Some(12),
        disc_number: Some(1),
        date: Some("2026".to_owned()),
        comment: Some("Odd Len".to_owned()),
        isrc: Some("USUVR2600003".to_owned()),
        ..TrackTags::default()
    }
}

// ============================================================================
// DR14 & EBU R128 / ReplayGain 2.0 tests
// ============================================================================

#[test]
fn dr14_full_scale_sine_measures_dr0_across_16_20_and_24_bit() {
    // Regression: missing the +3.01 dB AES17 sine calibration in block RMS yields DR3,
    // and normalizing left-aligned 20-bit BD LPCM by 2^19 instead of 2^23 yields +24 dBFS peaks.
    let sr = 48_000;
    let frames = sr as usize * 15; // 5 full 3-second blocks
    for bps in [16u8, 20, 24] {
        let pcm = generate_sine_pcm_le(sr, 2, bps, frames, 1_000.0, 1.0);
        let mut meter = Dr14Meter::new(sr, 2);
        meter.feed_pcm_le(bps, &pcm).expect("feed sine");
        let res = meter.finish().expect("DR14 result");

        assert_eq!(res.blocks_analyzed, 5, "bps={bps}");
        assert_eq!(res.dr_score, 0, "bps={bps} dr_exact={}", res.dr_exact);
        assert!(
            res.dr_exact.abs() < 0.05,
            "bps={bps} dr_exact={}",
            res.dr_exact
        );
        assert!(
            res.peak_dbfs.abs() < 0.05,
            "bps={bps} peak_dbfs={}",
            res.peak_dbfs
        );
        assert!(
            (res.rms_dbfs - (-3.0103)).abs() < 0.05,
            "bps={bps} rms_dbfs={}",
            res.rms_dbfs
        );
    }
}

#[test]
fn dr14_uses_second_highest_peak_top_20_percent_rms_and_discards_partial_tail() {
    // Regression: using the 1st-highest block peak instead of the 2nd-highest would report DR14
    // instead of DR13; failing to discard the trailing 1s partial block would collapse DR toward 0.
    let sr = 8_000u32;
    let block_frames = (sr * 3) as usize;
    let mut pcm = Vec::new();

    // 5 full 3-second blocks:
    //   block 0: quiet (-26 dB) with -12 dB peak
    //   block 1: -14 dB sine with 0.0 dB impulse (1st-highest peak)
    //   block 2: -14 dB sine with -1.0 dB impulse (2nd-highest peak)
    //   block 3: quiet (-26 dB)
    //   block 4: quiet (-26 dB)
    // Plus 1-second loud 0 dB partial tail (must be discarded!).
    let block_specs = [
        (-26.0, Some(-12.0)),
        (-14.0, Some(0.0)),
        (-14.0, Some(-1.0)),
        (-26.0, None),
        (-26.0, None),
    ];

    for (rms_db, spike_db) in block_specs {
        let amp = db_to_amp(rms_db);
        let spike_amp = spike_db.map(db_to_amp);
        for i in 0..block_frames {
            let s = if i == 100 {
                spike_amp.unwrap_or(0.0)
            } else {
                amp * (TAU * 500.0 * (i as f64) / f64::from(sr)).sin()
            };
            push_sample_le(&mut pcm, 24, s);
            push_sample_le(&mut pcm, 24, s);
        }
    }
    // Trailing 1-second full-scale block (< 3s) that MUST be discarded.
    let tail = generate_sine_pcm_le(sr, 2, 24, sr as usize, 500.0, 1.0);
    pcm.extend_from_slice(&tail);

    let mut meter = Dr14Meter::new(sr, 2);
    // Feed in awkward chunk sizes to verify streaming block-boundary handling.
    let frame_bytes = 6;
    for chunk in pcm.chunks(frame_bytes * 777) {
        meter.feed_pcm_le(24, chunk).expect("feed chunk");
    }
    let res = meter.finish().expect("DR14 result");

    assert_eq!(res.blocks_analyzed, 5);
    assert_eq!(
        res.dr_score, 13,
        "expected DR13, got exact {}",
        res.dr_exact
    );
    assert!(
        (res.dr_exact - 13.0).abs() < 0.15,
        "expected ~13.0 dB using 2nd-highest peak (-1 dB) vs -14 dB RMS, got {}",
        res.dr_exact
    );
    assert!(res.peak_dbfs.abs() < 0.05);
}

#[test]
fn dr14_short_track_under_3s_and_silent_lfe_channel() {
    // Regression: tracks shorter than 3s must still measure rather than returning None,
    // and an all-zero LFE channel in 5.1 music must not drag down the album/track DR score.
    let sr = 48_000u32;
    let frames = 24_000usize; // 0.5 seconds (< 3s)
    let base_amp = db_to_amp(-12.0);
    let mut pcm = Vec::with_capacity(frames * 6 * 3);

    for i in 0..frames {
        let s = if i == 500 {
            1.0
        } else {
            base_amp * (TAU * 1_000.0 * (i as f64) / f64::from(sr)).sin()
        };
        for ch in 0..6u8 {
            let val = if ch == 3 { 0.0 } else { s }; // ch 3 = silent LFE
            push_sample_le(&mut pcm, 24, val);
        }
    }

    let mut meter = Dr14Meter::new(sr, 6);
    meter.feed_pcm_le(24, &pcm).expect("feed 5.1");
    let res = meter.finish().expect("short track DR14");

    assert_eq!(res.blocks_analyzed, 1);
    assert_eq!(res.channel_dr.len(), 6);
    assert!(res.channel_dr[3].abs() < 1e-9);
    assert_eq!(res.dr_score, 12, "exact DR={}", res.dr_exact);
}

#[test]
fn loudness_meter_r128_replaygain_album_and_7_1_side_channels() {
    // Regression: ReplayGain 2.0 must equal `-18.0 - integrated_lufs`, album loudness must
    // combine track energies via EBU R128 multi-state integration, and 7.1 channels 6..7
    // must not be left `Unused` by ebur128's default channel map.
    let sr = 48_000u32;
    let frames = (sr * 4) as usize;
    let loud_pcm = generate_sine_pcm_le(sr, 2, 24, frames, 1_000.0, db_to_amp(-12.0));
    let quiet_pcm = generate_sine_pcm_le(sr, 2, 24, frames, 1_000.0, db_to_amp(-24.0));

    let mut m1 = LoudnessMeter::new(sr, 2).expect("m1");
    m1.feed_pcm_le(24, &loud_pcm).expect("feed m1");
    let r1 = m1.current_result().expect("r1");

    let mut m2 = LoudnessMeter::new(sr, 2).expect("m2");
    m2.feed_pcm_le(24, &quiet_pcm).expect("feed m2");
    let r2 = m2.current_result().expect("r2");

    // ITU-R BS.1770-4 K-weighting + -0.691 dB calibration yields exact -12.0 / -24.0 LUFS for
    // 1 kHz stereo sines at -12.0 / -24.0 dBFS.
    assert!(
        (r1.integrated_lufs - (-12.0)).abs() < 0.15,
        "r1 LUFS={}",
        r1.integrated_lufs
    );
    assert!(
        (r2.integrated_lufs - (-24.0)).abs() < 0.15,
        "r2 LUFS={}",
        r2.integrated_lufs
    );
    assert!((r1.replaygain_db - (-18.0 - r1.integrated_lufs)).abs() < 1e-9);
    assert!((r1.sample_peak - db_to_amp(-12.0)).abs() < 0.002);
    assert!((r1.true_peak_dbtp - (-12.0)).abs() < 0.2);

    let album = LoudnessMeter::album_loudness(&[&m1, &m2]).expect("album loudness");
    assert!(album.integrated_lufs > r2.integrated_lufs);
    assert!(album.integrated_lufs <= r1.integrated_lufs + 0.01);
    assert!((album.sample_peak - r1.sample_peak).abs() < 1e-6);
    assert!((album.replaygain_db - (-18.0 - album.integrated_lufs)).abs() < 1e-9);

    // 7.1 test: put signal ONLY in side surround channels (indices 6 and 7).
    let mut pcm_71 = Vec::with_capacity((sr as usize * 2) * 8 * 3);
    for i in 0..(sr as usize * 2) {
        let s = db_to_amp(-10.0) * (TAU * 1_000.0 * (i as f64) / f64::from(sr)).sin();
        for ch in 0..8u8 {
            push_sample_le(&mut pcm_71, 24, if ch >= 6 { s } else { 0.0 });
        }
    }
    let mut m71 = LoudnessMeter::new(sr, 8).expect("7.1 meter");
    m71.feed_pcm_le(24, &pcm_71).expect("feed 7.1");
    let r71 = m71.finish().expect("7.1 loudness");
    assert!(
        r71.integrated_lufs > -20.0,
        "7.1 side surround channels were ignored: LUFS={}",
        r71.integrated_lufs
    );
}

#[test]
fn loudness_meter_7ch_aligns_with_wav_channel_mask_6_1_vs_bd_7_0() {
    // Regression: standalone 7-channel PcmFormat defaults to 6.1 (`0x013F`, LFE on channel 3),
    // whereas Blu-ray `Surround7Ch` uses 7.0 (`0x0637`, BL on channel 3, no LFE). LoudnessMeter
    // must exclude channel 3 under default 6.1 mask and meter channel 3 under explicit 7.0 mask.
    let sr = 48_000u32;
    let frames = (sr * 2) as usize;
    let mut ch3_only_pcm = Vec::with_capacity(frames * 7 * 3);
    for i in 0..frames {
        let s = db_to_amp(-10.0) * (TAU * 1_000.0 * (i as f64) / f64::from(sr)).sin();
        for ch in 0..7u8 {
            push_sample_le(&mut ch3_only_pcm, 24, if ch == 3 { s } else { 0.0 });
        }
    }

    // Default 7ch mask (`0x013F` = 6.1): channel 3 is LFE -> excluded from integrated LUFS.
    let mut m61 = LoudnessMeter::new(sr, 7).expect("default 6.1 meter");
    m61.feed_pcm_le(24, &ch3_only_pcm).expect("feed 6.1");
    let r61 = m61.finish().expect("finish 6.1");
    assert!(
        r61.integrated_lufs <= -69.0,
        "expected default 7ch (6.1) to treat ch3 as LFE, got LUFS={}",
        r61.integrated_lufs
    );

    // Explicit Blu-ray 7.0 mask (`0x0637`): channel 3 is BL -> metered at full scale.
    let mut m70 = LoudnessMeter::with_channel_mask(sr, 7, Some(0x0637)).expect("7.0 meter");
    m70.feed_pcm_le(24, &ch3_only_pcm).expect("feed 7.0");
    let r70 = m70.finish().expect("finish 7.0");
    assert!(
        r70.integrated_lufs > -20.0,
        "expected explicit 7.0 mask to meter ch3 (BL), got LUFS={}",
        r70.integrated_lufs
    );

    // WavWriter must propagate `PcmFormat::channel_mask` into its internal LoudnessMeter.
    let mut fmt70 = PcmFormat::new(sr, 7, 24);
    fmt70.channel_mask = Some(0x0637);
    let mut wav =
        WavWriter::new(Cursor::new(Vec::new()), fmt70, TrackTags::default()).expect("wav");
    wav.write_pcm_le(&ch3_only_pcm).expect("write 7.0 wav");
    let (_, metrics) = wav.finish().expect("finish 7.0 wav");
    let wav_lufs = metrics.loudness.expect("loudness").integrated_lufs;
    assert!(
        (wav_lufs - r70.integrated_lufs).abs() < 1e-6,
        "WavWriter did not propagate 7.0 channel_mask: wav={wav_lufs} expected={}",
        r70.integrated_lufs
    );
}

#[test]
fn silence_metrics_are_finite_and_format_dr_report() {
    // Regression: non-finite -inf dBFS/LUFS values break JSON serialization downstream.
    let sr = 48_000u32;
    let silence = vec![0u8; sr as usize * 2 * 2];
    let mut dr = Dr14Meter::new(sr, 2);
    dr.feed_pcm_le(16, &silence).expect("feed silence dr");
    let dr_res = dr.finish().expect("silence dr");

    let mut lm = LoudnessMeter::new(sr, 2).expect("lm");
    lm.feed_pcm_le(16, &silence).expect("feed silence lm");
    let lm_res = lm.finish().expect("silence lm");

    assert!(dr_res.dr_exact.is_finite());
    assert!(dr_res.peak_dbfs.is_finite());
    assert!(dr_res.rms_dbfs.is_finite());
    assert!(dr_res.channel_dr.iter().all(|v| v.is_finite()));
    assert_eq!(dr_res.dr_score, 0);

    assert!(lm_res.integrated_lufs.is_finite());
    assert!(lm_res.loudness_range_lu.is_finite());
    assert!(lm_res.true_peak_dbtp.is_finite());
    assert!(lm_res.sample_peak.is_finite());
    assert!(lm_res.replaygain_db.is_finite());

    let entries = vec![
        AlbumDrEntry {
            track_number: 1,
            title: "Overture".to_owned(),
            duration_ns: 245_000_000_000,
            dr14: uvrip_audio_dsp::Dr14Result {
                dr_score: 14,
                dr_exact: 14.2,
                peak_dbfs: -0.5,
                rms_dbfs: -17.3,
                channel_dr: vec![14.2, 14.2],
                blocks_analyzed: 80,
            },
            loudness: Some(uvrip_audio_dsp::LoudnessResult {
                integrated_lufs: -16.8,
                loudness_range_lu: 9.4,
                true_peak_dbtp: -0.45,
                sample_peak: 0.944,
                replaygain_db: -1.2,
            }),
        },
        AlbumDrEntry {
            track_number: 2,
            title: "Finale".to_owned(),
            duration_ns: 185_000_000_000,
            dr14: uvrip_audio_dsp::Dr14Result {
                dr_score: 12,
                dr_exact: 12.0,
                peak_dbfs: -0.2,
                rms_dbfs: -15.1,
                channel_dr: vec![12.0, 12.0],
                blocks_analyzed: 60,
            },
            loudness: None,
        },
    ];
    let report = format_dr_report("Symphony No. 9", &entries);
    assert!(report.contains("Album: Symphony No. 9"));
    assert!(report.contains("01     DR14"));
    assert!(report.contains("04:05"));
    assert!(report.contains("-16.80 LUFS"));
    assert!(report.contains("-0.45 dBTP"));
    assert!(report.contains("02     DR12"));
    assert!(report.contains("Number of tracks: 2"));
    assert!(report.contains("Official DR value: DR13"));
}

// ============================================================================
// WAV writer tests with independent RIFF/WAVE parser
// ============================================================================

struct ParsedWav<'a> {
    fmt_payload: &'a [u8],
    data_payload: &'a [u8],
    info_tags: BTreeMap<[u8; 4], String>,
}

fn parse_wav(bytes: &[u8]) -> ParsedWav<'_> {
    assert!(bytes.len() >= 12, "WAV shorter than 12 bytes");
    assert_eq!(&bytes[0..4], b"RIFF");
    let riff_size = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    assert_eq!(
        riff_size + 8,
        bytes.len(),
        "RIFF size mismatch: header says {}, actual file len {}",
        riff_size + 8,
        bytes.len()
    );
    assert_eq!(&bytes[8..12], b"WAVE");

    let mut pos = 12usize;
    let mut fmt_payload = None;
    let mut data_payload = None;
    let mut info_tags = BTreeMap::new();

    while pos < bytes.len() {
        assert!(
            pos + 8 <= bytes.len(),
            "truncated RIFF chunk header at {pos}"
        );
        let fourcc: [u8; 4] = bytes[pos..pos + 4].try_into().unwrap();
        let size = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        assert!(
            pos + size <= bytes.len(),
            "chunk {fourcc:?} size {size} exceeds file bounds"
        );
        let payload = &bytes[pos..pos + size];
        pos += size;
        if !size.is_multiple_of(2) {
            assert!(pos < bytes.len(), "missing odd-length RIFF pad byte");
            assert_eq!(bytes[pos], 0, "RIFF pad byte must be 0x00");
            pos += 1;
        }

        match &fourcc {
            b"fmt " => fmt_payload = Some(payload),
            b"data" => data_payload = Some(payload),
            b"LIST" => {
                assert!(payload.len() >= 4 && &payload[0..4] == b"INFO");
                let mut lp = 4usize;
                while lp < payload.len() {
                    let sub_id: [u8; 4] = payload[lp..lp + 4].try_into().unwrap();
                    let sub_len =
                        u32::from_le_bytes(payload[lp + 4..lp + 8].try_into().unwrap()) as usize;
                    lp += 8;
                    let raw = &payload[lp..lp + sub_len];
                    assert_eq!(raw.last(), Some(&0), "INFO ZSTR must be NUL-terminated");
                    let text = std::str::from_utf8(&raw[..raw.len() - 1])
                        .expect("valid UTF-8")
                        .to_owned();
                    info_tags.insert(sub_id, text);
                    lp += sub_len;
                    if !sub_len.is_multiple_of(2) {
                        assert_eq!(payload[lp], 0);
                        lp += 1;
                    }
                }
            }
            _ => {}
        }
    }

    ParsedWav {
        fmt_payload: fmt_payload.expect("missing fmt chunk"),
        data_payload: data_payload.expect("missing data chunk"),
        info_tags,
    }
}

#[test]
fn wav_16bit_stereo_standard_pcm_list_info_and_exact_sha256() {
    let format = PcmFormat::new(48_000, 2, 16);
    let pcm = generate_sine_pcm_le(48_000, 2, 16, 24_000, 440.0, 0.5);
    let mut writer = WavWriter::new(Cursor::new(Vec::new()), format, sample_tags()).expect("new");
    for chunk in pcm.chunks(4 * 1_003) {
        writer.write_pcm_le(chunk).expect("write");
    }
    let (cursor, metrics) = writer.finish().expect("finish");
    let wav_bytes = cursor.into_inner();

    assert_eq!(metrics.bytes_written, wav_bytes.len() as u64);
    assert_eq!(metrics.sample_frames, 24_000);
    assert_eq!(metrics.duration_ns, 500_000_000);
    assert_eq!(metrics.sha256, sha256_hex(&wav_bytes));
    assert!(metrics.dr14.is_some());
    assert!(metrics.loudness.is_some());

    let parsed = parse_wav(&wav_bytes);
    assert_eq!(parsed.fmt_payload.len(), 16);
    assert_eq!(
        u16::from_le_bytes(parsed.fmt_payload[0..2].try_into().unwrap()),
        1
    );
    assert_eq!(
        u16::from_le_bytes(parsed.fmt_payload[2..4].try_into().unwrap()),
        2
    );
    assert_eq!(
        u32::from_le_bytes(parsed.fmt_payload[4..8].try_into().unwrap()),
        48_000
    );
    assert_eq!(
        u16::from_le_bytes(parsed.fmt_payload[12..14].try_into().unwrap()),
        4
    );
    assert_eq!(
        u16::from_le_bytes(parsed.fmt_payload[14..16].try_into().unwrap()),
        16
    );
    assert_eq!(parsed.data_payload, pcm.as_slice());

    assert_eq!(
        parsed.info_tags.get(b"INAM").map(String::as_str),
        Some("Nocturne No. 1")
    );
    assert_eq!(
        parsed.info_tags.get(b"IPRD").map(String::as_str),
        Some("Pure Audio Master")
    );
    assert_eq!(
        parsed.info_tags.get(b"IART").map(String::as_str),
        Some("Quartet Alpha")
    );
    assert_eq!(parsed.info_tags.get(b"ITRK").map(String::as_str), Some("3"));
    assert_eq!(
        parsed.info_tags.get(b"ICRD").map(String::as_str),
        Some("2026")
    );
    assert_eq!(
        parsed.info_tags.get(b"ICMT").map(String::as_str),
        Some("Odd Len")
    );
}

#[test]
fn wav_extensible_24bit_5_1_and_odd_length_20bit_mono_pad() {
    // 24-bit / 96 kHz 5.1 WAVEFORMATEXTENSIBLE
    let fmt51 = PcmFormat::new(96_000, 6, 24);
    let pcm51 = generate_sine_pcm_le(96_000, 6, 24, 960, 1_000.0, 0.25);
    let mut w51 =
        WavWriter::new(Cursor::new(Vec::new()), fmt51, TrackTags::default()).expect("new");
    w51.write_pcm_le(&pcm51).expect("write");
    let (c51, m51) = w51.finish().expect("finish");
    let b51 = c51.into_inner();
    assert_eq!(m51.sha256, sha256_hex(&b51));
    let p51 = parse_wav(&b51);
    assert_eq!(p51.fmt_payload.len(), 40);
    assert_eq!(
        u16::from_le_bytes(p51.fmt_payload[0..2].try_into().unwrap()),
        0xFFFE
    );
    assert_eq!(
        u16::from_le_bytes(p51.fmt_payload[14..16].try_into().unwrap()),
        24
    );
    assert_eq!(
        u16::from_le_bytes(p51.fmt_payload[16..18].try_into().unwrap()),
        22
    );
    assert_eq!(
        u16::from_le_bytes(p51.fmt_payload[18..20].try_into().unwrap()),
        24
    );
    assert_eq!(
        u32::from_le_bytes(p51.fmt_payload[20..24].try_into().unwrap()),
        0x003F
    );
    assert_eq!(
        &p51.fmt_payload[24..40],
        &[
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38,
            0x9B, 0x71
        ]
    );
    assert!(p51.info_tags.is_empty());

    // Regression: 20-bit mono with 3 frames = 9 bytes (odd data chunk length!) followed by LIST/INFO
    // must emit one 0x00 RIFF pad byte between `data` and `LIST` and still match exact SHA-256.
    let fmt20 = PcmFormat::new(48_000, 1, 20);
    let pcm20 = generate_sine_pcm_le(48_000, 1, 20, 3, 1_000.0, 0.5);
    assert_eq!(pcm20.len(), 9);
    let tags = TrackTags {
        title: Some("Odd".to_owned()),
        ..TrackTags::default()
    };
    let mut w20 = WavWriter::new(Cursor::new(Vec::new()), fmt20, tags).expect("new 20");
    w20.write_pcm_le(&pcm20).expect("write 20");
    let (c20, m20) = w20.finish().expect("finish 20");
    let b20 = c20.into_inner();
    assert_eq!(m20.sha256, sha256_hex(&b20));
    let p20 = parse_wav(&b20);
    assert_eq!(
        u16::from_le_bytes(p20.fmt_payload[14..16].try_into().unwrap()),
        24
    );
    assert_eq!(
        u16::from_le_bytes(p20.fmt_payload[18..20].try_into().unwrap()),
        20
    );
    assert_eq!(
        u32::from_le_bytes(p20.fmt_payload[20..24].try_into().unwrap()),
        0x0004
    );
    assert_eq!(p20.data_payload, pcm20.as_slice());
    assert_eq!(p20.info_tags.get(b"INAM").map(String::as_str), Some("Odd"));
}

#[test]
fn wav_rejects_empty_stream_and_unaligned_chunk() {
    let format = PcmFormat::new(48_000, 2, 16);
    let mut writer =
        WavWriter::new(Cursor::new(Vec::new()), format, TrackTags::default()).expect("new");
    assert!(matches!(
        writer.write_pcm_le(&[1, 2, 3]),
        Err(AudioDspError::InvalidFormat(_))
    ));
    assert!(matches!(writer.finish(), Err(AudioDspError::EmptyStream)));
}

// ============================================================================
// FLAC encoder & VORBIS_COMMENT tests with independent FLAC bitstream parser
// ============================================================================

struct ParsedFlac<'a> {
    sample_rate_hz: u32,
    channels: u8,
    bits_per_sample: u8,
    total_samples: u64,
    md5: [u8; 16],
    metadata_types: Vec<(u8, bool)>,
    vorbis_vendor: Option<String>,
    vorbis_fields: Vec<(String, String)>,
    frames: &'a [u8],
}

fn parse_flac(bytes: &[u8]) -> ParsedFlac<'_> {
    assert!(bytes.len() >= 42, "FLAC shorter than magic + STREAMINFO");
    assert_eq!(&bytes[0..4], b"fLaC");

    let mut pos = 4usize;
    let mut metadata_types = Vec::new();
    let mut streaminfo = None;
    let mut vorbis_vendor = None;
    let mut vorbis_fields = Vec::new();

    loop {
        assert!(pos + 4 <= bytes.len(), "truncated metadata block header");
        let head = bytes[pos];
        let is_last = (head & 0x80) != 0;
        let block_type = head & 0x7F;
        let len = (usize::from(bytes[pos + 1]) << 16)
            | (usize::from(bytes[pos + 2]) << 8)
            | usize::from(bytes[pos + 3]);
        pos += 4;
        assert!(pos + len <= bytes.len(), "truncated metadata block payload");
        let payload = &bytes[pos..pos + len];
        pos += len;
        metadata_types.push((block_type, is_last));

        match block_type {
            0 => {
                assert_eq!(len, 34);
                streaminfo = Some(payload);
            }
            4 => {
                let vendor_len = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                let vendor = std::str::from_utf8(&payload[4..4 + vendor_len])
                    .expect("UTF-8 vendor")
                    .to_owned();
                vorbis_vendor = Some(vendor);
                let mut vp = 4 + vendor_len;
                let count = u32::from_le_bytes(payload[vp..vp + 4].try_into().unwrap()) as usize;
                vp += 4;
                for _ in 0..count {
                    let flen = u32::from_le_bytes(payload[vp..vp + 4].try_into().unwrap()) as usize;
                    vp += 4;
                    let entry = std::str::from_utf8(&payload[vp..vp + flen]).expect("UTF-8 field");
                    vp += flen;
                    let (k, v) = entry.split_once('=').expect("KEY=VALUE format");
                    vorbis_fields.push((k.to_owned(), v.to_owned()));
                }
                assert_eq!(vp, payload.len(), "extra trailing bytes in VORBIS_COMMENT");
            }
            _ => {}
        }
        if is_last {
            break;
        }
    }

    let si = streaminfo.expect("missing STREAMINFO");
    let packed = u64::from_be_bytes(si[10..18].try_into().unwrap());
    let sample_rate_hz = ((packed >> 44) & 0x000F_FFFF) as u32;
    let channels = (((packed >> 41) & 0x07) + 1) as u8;
    let bits_per_sample = (((packed >> 36) & 0x1F) + 1) as u8;
    let total_samples = packed & 0x000F_FFFF_FFFF;
    let mut md5 = [0u8; 16];
    md5.copy_from_slice(&si[18..34]);

    ParsedFlac {
        sample_rate_hz,
        channels,
        bits_per_sample,
        total_samples,
        md5,
        metadata_types,
        vorbis_vendor,
        vorbis_fields,
        frames: &bytes[pos..],
    }
}

#[test]
fn flac_encodes_24bit_stereo_with_auto_dr_replaygain_tags_and_exact_hashes() {
    let format = PcmFormat::new(48_000, 2, 24);
    let frames = 24_000usize; // 0.5s, spans multiple 4096-sample FLAC frames
    let pcm = generate_sine_pcm_le(48_000, 2, 24, frames, 440.0, db_to_amp(-6.0));
    let (flac_bytes, metrics) =
        encode_pcm_le_to_flac(format, &pcm, &sample_tags()).expect("encode FLAC");

    assert_eq!(metrics.sample_frames, frames as u64);
    assert_eq!(metrics.duration_ns, 500_000_000);
    assert_eq!(metrics.bytes_written, flac_bytes.len() as u64);
    assert_eq!(metrics.sha256, sha256_hex(&flac_bytes));

    let parsed = parse_flac(&flac_bytes);
    assert_eq!(parsed.sample_rate_hz, 48_000);
    assert_eq!(parsed.channels, 2);
    assert_eq!(parsed.bits_per_sample, 24);
    assert_eq!(parsed.total_samples, frames as u64);
    assert_ne!(parsed.md5, [0u8; 16]);
    assert_eq!(
        metrics.pcm_md5.as_deref(),
        Some(hex::encode(parsed.md5).as_str())
    );
    assert_eq!(parsed.metadata_types, vec![(0, false), (4, true)]);
    assert_eq!(parsed.vorbis_vendor.as_deref(), Some("UVRIP"));

    // Verify first audio frame starts with fixed-blocksize FLAC sync code 0xFFF8.
    assert!(parsed.frames.len() >= 16);
    assert_eq!(&parsed.frames[0..2], &[0xFF, 0xF8]);

    // Verify tags + auto-populated DR14 and ReplayGain tags exist in VORBIS_COMMENT.
    let map: BTreeMap<String, String> = parsed.vorbis_fields.into_iter().collect();
    assert_eq!(map.get("TITLE").map(String::as_str), Some("Nocturne No. 1"));
    assert_eq!(
        map.get("ALBUM").map(String::as_str),
        Some("Pure Audio Master")
    );
    assert_eq!(map.get("ARTIST").map(String::as_str), Some("Quartet Alpha"));
    assert_eq!(map.get("TRACKNUMBER").map(String::as_str), Some("3"));
    assert_eq!(map.get("TRACKTOTAL").map(String::as_str), Some("12"));
    assert_eq!(
        map.get("DYNAMIC RANGE").map(String::as_str),
        Some(metrics.dr14.as_ref().unwrap().dr_score.to_string().as_str())
    );
    assert!(map.contains_key("REPLAYGAIN_TRACK_GAIN"));
    assert!(map.contains_key("REPLAYGAIN_TRACK_PEAK"));

    // Streaming chunk-invariance regression: feeding PCM in irregular chunks must produce
    // byte-for-byte identical FLAC output, identical PCM MD5, and identical SHA-256.
    let mut streamed =
        FlacWriter::new(Cursor::new(Vec::new()), format, sample_tags()).expect("new streamed");
    for chunk in pcm.chunks(6 * 1_111) {
        streamed.write_pcm_le(chunk).expect("write chunk");
    }
    let (streamed_cur, streamed_metrics) = streamed.finish().expect("finish streamed");
    assert_eq!(streamed_cur.into_inner(), flac_bytes);
    assert_eq!(streamed_metrics.sha256, metrics.sha256);
    assert_eq!(streamed_metrics.pcm_md5, metrics.pcm_md5);
}

#[test]
fn flac_supports_20bit_bd_lpcm_and_192khz_pure_audio_bluray() {
    // Regression 1: 20-bit BD LPCM (left-aligned in 24-bit LE) must shift >> 4 cleanly into
    // signed 20-bit range without triggering flacenc sample-range verification errors.
    let fmt20 = PcmFormat::new(48_000, 2, 20);
    let pcm20 = generate_sine_pcm_le(48_000, 2, 20, 5_000, 1_000.0, 0.9);
    let (flac20, m20) =
        encode_pcm_le_to_flac(fmt20, &pcm20, &TrackTags::default()).expect("20-bit");
    let p20 = parse_flac(&flac20);
    assert_eq!(p20.bits_per_sample, 20);
    assert_eq!(p20.total_samples, 5_000);
    assert_eq!(&p20.frames[0..2], &[0xFF, 0xF8]);
    assert_eq!(m20.sha256, sha256_hex(&flac20));

    // Regression 2: 192 kHz Pure Audio Blu-ray previously failed flacenc's 96 kHz StreamInfo cap.
    let fmt192 = PcmFormat::new(192_000, 2, 24);
    let pcm192 = generate_sine_pcm_le(192_000, 2, 24, 5_000, 1_000.0, 0.5);
    let (flac192, m192) =
        encode_pcm_le_to_flac(fmt192, &pcm192, &TrackTags::default()).expect("192 kHz FLAC");
    let p192 = parse_flac(&flac192);
    assert_eq!(p192.sample_rate_hz, 192_000);
    assert_eq!(p192.bits_per_sample, 24);
    assert_eq!(p192.total_samples, 5_000);
    assert_eq!(&p192.frames[0..2], &[0xFF, 0xF8]);
    // Frame header byte 2 low nibble encodes sample rate spec: 0b0011 == 192 kHz.
    assert_eq!(p192.frames[2] & 0x0F, 0b0011);
    assert_eq!(m192.sha256, sha256_hex(&flac192));

    // Multichannel 5.1 24-bit/96 kHz + explicit user tags preserved without overwrite.
    let fmt51 = PcmFormat::new(96_000, 6, 24);
    let pcm51 = generate_sine_pcm_le(96_000, 6, 24, 4_200, 440.0, 0.4);
    let explicit_tags = TrackTags {
        dynamic_range_dr: Some(17),
        replaygain_track_gain_db: Some(-3.25),
        replaygain_track_peak: Some(0.875),
        ..TrackTags::default()
    };
    let (flac51, m51) = encode_pcm_le_to_flac(fmt51, &pcm51, &explicit_tags).expect("5.1 FLAC");
    let p51 = parse_flac(&flac51);
    assert_eq!(p51.channels, 6);
    assert_eq!(p51.sample_rate_hz, 96_000);
    assert_eq!(p51.bits_per_sample, 24);
    assert_eq!(m51.sha256, sha256_hex(&flac51));
    let map51: BTreeMap<String, String> = p51.vorbis_fields.into_iter().collect();
    assert_eq!(map51.get("DYNAMIC RANGE").map(String::as_str), Some("17"));
    assert_eq!(
        map51.get("REPLAYGAIN_TRACK_GAIN").map(String::as_str),
        Some("-3.25 dB")
    );
    assert_eq!(
        map51.get("REPLAYGAIN_TRACK_PEAK").map(String::as_str),
        Some("0.875000")
    );
}

#[test]
fn flac_inject_vorbis_comment_updates_last_flags_and_preserves_other_blocks() {
    let format = PcmFormat::new(48_000, 1, 16);
    let pcm = generate_sine_pcm_le(48_000, 1, 16, 1_024, 440.0, 0.5);
    let (orig, _) = encode_pcm_le_to_flac(format, &pcm, &TrackTags::default()).expect("encode");
    let parsed_orig = parse_flac(&orig);

    // Construct a synthetic FLAC with STREAMINFO (0x00) + PADDING (0x81) + frames.
    let mut with_padding = Vec::new();
    with_padding.extend_from_slice(b"fLaC");
    with_padding.push(0x00); // STREAMINFO, not last
    with_padding.extend_from_slice(&[0, 0, 34]);
    with_padding.extend_from_slice(&orig[8..42]);
    with_padding.push(0x81); // PADDING (type 1), last
    with_padding.extend_from_slice(&[0, 0, 8]);
    with_padding.extend_from_slice(&[0u8; 8]);
    with_padding.extend_from_slice(parsed_orig.frames);

    let new_tags = TrackTags {
        title: Some("Injected Title".to_owned()),
        dynamic_range_dr: Some(15),
        ..TrackTags::default()
    };

    let injected = inject_vorbis_comment(&with_padding, &new_tags).expect("inject");
    let parsed = parse_flac(&injected);
    // STREAMINFO(not last) -> VORBIS_COMMENT(not last) -> PADDING(last)
    assert_eq!(
        parsed.metadata_types,
        vec![(0, false), (4, false), (1, true)]
    );
    assert_eq!(parsed.frames, parsed_orig.frames);
    let map: BTreeMap<String, String> = parsed.vorbis_fields.into_iter().collect();
    assert_eq!(map.get("TITLE").map(String::as_str), Some("Injected Title"));
    assert_eq!(map.get("DYNAMIC RANGE").map(String::as_str), Some("15"));

    // Calling inject_vorbis_comment a second time must replace rather than duplicate block type 4.
    let tags2 = TrackTags {
        title: Some("Replaced Title".to_owned()),
        ..TrackTags::default()
    };
    let replaced = inject_vorbis_comment(&injected, &tags2).expect("replace");
    let parsed2 = parse_flac(&replaced);
    assert_eq!(
        parsed2.metadata_types,
        vec![(0, false), (4, false), (1, true)]
    );
    let map2: BTreeMap<String, String> = parsed2.vorbis_fields.into_iter().collect();
    assert_eq!(
        map2.get("TITLE").map(String::as_str),
        Some("Replaced Title")
    );
    assert!(!map2.contains_key("DYNAMIC RANGE"));
}

// ============================================================================
// ISO-BMFF .m4a tests with recursive box parser & Dolby codec parsers
// ============================================================================

#[derive(Debug)]
struct Mp4Box<'a> {
    fourcc: [u8; 4],
    file_offset: usize,
    payload: &'a [u8],
    children: Vec<Mp4Box<'a>>,
}

fn is_container_box(fourcc: [u8; 4]) -> bool {
    matches!(
        &fourcc,
        b"moov" | b"trak" | b"mdia" | b"minf" | b"dinf" | b"stbl" | b"udta" | b"ilst"
    )
}

fn parse_mp4_boxes(buf: &[u8], base_offset: usize) -> Vec<Mp4Box<'_>> {
    let mut pos = 0usize;
    let mut boxes = Vec::new();
    while pos < buf.len() {
        assert!(
            pos + 8 <= buf.len(),
            "truncated MP4 box header at {}",
            base_offset + pos
        );
        let raw_size = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        let fourcc: [u8; 4] = buf[pos + 4..pos + 8].try_into().unwrap();
        let (hdr_len, total_size) = if raw_size == 1 {
            assert!(pos + 16 <= buf.len());
            let large = u64::from_be_bytes(buf[pos + 8..pos + 16].try_into().unwrap()) as usize;
            (16, large)
        } else {
            (8, raw_size)
        };
        assert!(
            total_size >= hdr_len && pos + total_size <= buf.len(),
            "box {:?} size {total_size} out of bounds at {}",
            std::str::from_utf8(&fourcc),
            base_offset + pos
        );
        let payload = &buf[pos + hdr_len..pos + total_size];
        let children = if is_container_box(fourcc) {
            parse_mp4_boxes(payload, base_offset + pos + hdr_len)
        } else if &fourcc == b"meta" {
            // `meta` is a FullBox (4-byte version+flags) followed by child boxes.
            parse_mp4_boxes(&payload[4..], base_offset + pos + hdr_len + 4)
        } else if &fourcc == b"stsd" {
            // `stsd` is a FullBox + 4-byte entry_count followed by sample entry boxes.
            parse_mp4_boxes(&payload[8..], base_offset + pos + hdr_len + 8)
        } else if matches!(&fourcc, b"mlpa" | b"ec-3" | b"ac-3") {
            // AudioSampleEntry has a 28-byte fixed header before child codec boxes.
            parse_mp4_boxes(&payload[28..], base_offset + pos + hdr_len + 28)
        } else if &fourcc == b"dref" {
            parse_mp4_boxes(&payload[8..], base_offset + pos + hdr_len + 8)
        } else {
            Vec::new()
        };

        boxes.push(Mp4Box {
            fourcc,
            file_offset: base_offset + pos,
            payload,
            children,
        });
        pos += total_size;
    }
    assert_eq!(pos, buf.len());
    boxes
}

fn find_box<'a>(boxes: &'a [Mp4Box<'a>], fourcc: [u8; 4]) -> Option<&'a Mp4Box<'a>> {
    for b in boxes {
        if b.fourcc == fourcc {
            return Some(b);
        }
        if let Some(found) = find_box(&b.children, fourcc) {
            return Some(found);
        }
    }
    None
}

fn build_synthetic_truehd_major_sync_au(
    rate_code: u8,
    chanmap_8ch: u16,
    peak_data_rate: u16,
) -> Vec<u8> {
    let mut au = vec![0u8; 40];
    // 4-byte AU header (length = 20 words = 40 bytes)
    au[0..2].copy_from_slice(&20u16.to_be_bytes());
    au[2..4].copy_from_slice(&0x0028u16.to_be_bytes());
    // 28-byte Major Sync at AU[4..32]
    au[4..8].copy_from_slice(&[0xF8, 0x72, 0x6F, 0xBA]);
    let format_info: u32 = (u32::from(rate_code & 0x0F) << 28) | u32::from(chanmap_8ch & 0x1FFF);
    au[8..12].copy_from_slice(&format_info.to_be_bytes());
    au[12..14].copy_from_slice(&[0xB7, 0x52]); // signature
    let vbr_peak: u16 = 0x8000 | (peak_data_rate & 0x7FFF);
    au[18..20].copy_from_slice(&vbr_peak.to_be_bytes());
    au[20] = 0x30; // 3 substreams
    au
}

fn build_synthetic_ac3_frame(
    fscod: u8,
    frmsizecod: u8,
    bsid: u8,
    bsmod: u8,
    acmod: u8,
    lfeon: bool,
    size_bytes: usize,
) -> Vec<u8> {
    let mut frame = vec![0u8; size_bytes];
    frame[0] = 0x0B;
    frame[1] = 0x77;
    frame[4] = ((fscod & 0x03) << 6) | (frmsizecod & 0x3F);
    frame[5] = ((bsid & 0x1F) << 3) | (bsmod & 0x07);
    // Pack acmod(3) + conditional mix levels + lfeon(1) into frame[6..8] MSB-first.
    let mut bits: u16 = u16::from(acmod & 0x07) << 13;
    let mut shift = 13usize;
    if (acmod & 1) != 0 && acmod != 1 {
        shift -= 2; // cmixlev = 0
    }
    if (acmod & 4) != 0 {
        shift -= 2; // surmixlev = 0
    }
    if acmod == 2 {
        shift -= 2; // dsurmod = 0
    }
    shift -= 1;
    if lfeon {
        bits |= 1 << shift;
    }
    frame[6..8].copy_from_slice(&bits.to_be_bytes());
    frame
}

struct SyntheticEac3Spec {
    strmtyp: u8,
    fscod: u8,
    numblkscod: u8,
    acmod: u8,
    lfeon: bool,
    bsid: u8,
    size_bytes: usize,
    dependent_chanmap: Option<u16>,
}

fn build_synthetic_eac3_frame(spec: &SyntheticEac3Spec) -> Vec<u8> {
    let frmsiz = (spec.size_bytes / 2) - 1;
    let mut frame = vec![0u8; spec.size_bytes];
    frame[0] = 0x0B;
    frame[1] = 0x77;
    frame[2] = ((spec.strmtyp & 0x03) << 6) | (((frmsiz >> 8) & 0x07) as u8);
    frame[3] = (frmsiz & 0xFF) as u8;
    frame[4] = ((spec.fscod & 0x03) << 6)
        | ((spec.numblkscod & 0x03) << 4)
        | ((spec.acmod & 0x07) << 1)
        | u8::from(spec.lfeon);
    frame[5] = (spec.bsid & 0x1F) << 3;
    // Bit 45..50: dialnorm(5)=0, bit 50: compre(1)=0, bit 51: chanmape(1), bits 52..68: chanmap(16).
    if let Some(mask) = spec.dependent_chanmap {
        // bit 51 is byte 6 bit 4 (MSB=0 => 51 = 6*8 + 3 => shift = 7 - 3 = 4)
        frame[6] |= 1 << 4;
        // 16-bit mask starts at bit 52 (byte 6 bits 3..0, byte 7 bits 7..0, byte 8 bits 7..4)
        frame[6] |= ((mask >> 12) & 0x0F) as u8;
        frame[7] = ((mask >> 4) & 0xFF) as u8;
        frame[8] = ((mask & 0x0F) << 4) as u8;
    }
    frame
}

fn assert_ilst_matches_sample_tags(tree: &[Mp4Box<'_>]) {
    let ilst = find_box(tree, *b"ilst").expect("missing ilst");
    let mut text_atoms = BTreeMap::new();
    let mut bin_atoms = BTreeMap::new();
    for atom in &ilst.children {
        // Each ilst atom wraps one `data` box (size[4] + "data"[4] + type[4] + locale[4] + value)
        assert_eq!(&atom.payload[4..8], b"data");
        let type_ind = u32::from_be_bytes(atom.payload[8..12].try_into().unwrap());
        let val = &atom.payload[16..];
        if type_ind == 1 {
            text_atoms.insert(atom.fourcc, std::str::from_utf8(val).unwrap().to_owned());
        } else {
            bin_atoms.insert(atom.fourcc, val.to_vec());
        }
    }
    assert_eq!(
        text_atoms
            .get(&[0xA9, b'n', b'a', b'm'])
            .map(String::as_str),
        Some("Nocturne No. 1")
    );
    assert_eq!(
        text_atoms
            .get(&[0xA9, b'a', b'l', b'b'])
            .map(String::as_str),
        Some("Pure Audio Master")
    );
    assert_eq!(
        text_atoms
            .get(&[0xA9, b'A', b'R', b'T'])
            .map(String::as_str),
        Some("Quartet Alpha")
    );
    assert_eq!(
        text_atoms.get(b"aART").map(String::as_str),
        Some("Ensemble Prime")
    );
    assert_eq!(
        text_atoms
            .get(&[0xA9, b'd', b'a', b'y'])
            .map(String::as_str),
        Some("2026")
    );
    assert_eq!(
        text_atoms
            .get(&[0xA9, b'c', b'm', b't'])
            .map(String::as_str),
        Some("Odd Len")
    );
    assert_eq!(
        text_atoms
            .get(&[0xA9, b't', b'o', b'o'])
            .map(String::as_str),
        Some("UVRIP")
    );
    assert_eq!(
        bin_atoms.get(b"trkn").map(Vec::as_slice),
        Some(&[0, 0, 0, 3, 0, 12, 0, 0][..])
    );
    assert_eq!(
        bin_atoms.get(b"disk").map(Vec::as_slice),
        Some(&[0, 0, 0, 1, 0, 0][..])
    );
}

fn assert_truehd_stbl_and_samples(tree: &[Mp4Box<'_>], out: &[u8], expected_aus: &[&Vec<u8>]) {
    let sync_box = find_box(tree, *b"stss").expect("missing stss");
    let sync_count = u32::from_be_bytes(sync_box.payload[4..8].try_into().unwrap()) as usize;
    assert_eq!(sync_count, 2);
    let sync_idx1 = u32::from_be_bytes(sync_box.payload[8..12].try_into().unwrap());
    let sync_idx2 = u32::from_be_bytes(sync_box.payload[12..16].try_into().unwrap());
    assert_eq!((sync_idx1, sync_idx2), (1, 4));

    let offset_box = find_box(tree, *b"stco").expect("missing stco");
    let size_box = find_box(tree, *b"stsz").expect("missing stsz");
    let chunk_map_box = find_box(tree, *b"stsc").expect("missing stsc");
    assert_eq!(
        u32::from_be_bytes(offset_box.payload[4..8].try_into().unwrap()),
        2
    );
    let sample_count = u32::from_be_bytes(size_box.payload[8..12].try_into().unwrap()) as usize;
    assert_eq!(sample_count, expected_aus.len());
    let sizes: Vec<usize> = (0..sample_count)
        .map(|i| {
            u32::from_be_bytes(size_box.payload[12 + i * 4..16 + i * 4].try_into().unwrap())
                as usize
        })
        .collect();
    assert_eq!(
        u32::from_be_bytes(chunk_map_box.payload[4..8].try_into().unwrap()),
        2
    );
    let chunk_sample_counts = [
        u32::from_be_bytes(chunk_map_box.payload[12..16].try_into().unwrap()) as usize,
        u32::from_be_bytes(chunk_map_box.payload[24..28].try_into().unwrap()) as usize,
    ];
    assert_eq!(chunk_sample_counts, [3, 2]);

    let mdat_start = tree[2].file_offset + 8;
    let mdat_end = tree[2].file_offset + 8 + tree[2].payload.len();
    let mut sample_idx = 0usize;
    for (c, &count_in_chunk) in chunk_sample_counts.iter().enumerate() {
        let mut cursor = u32::from_be_bytes(
            offset_box.payload[8 + c * 4..12 + c * 4]
                .try_into()
                .unwrap(),
        ) as usize;
        assert!(cursor >= mdat_start && cursor + 8 <= mdat_end);
        assert_eq!(
            &out[cursor + 4..cursor + 8],
            &[0xF8, 0x72, 0x6F, 0xBA],
            "stco chunk {c} offset {cursor} did not land on TrueHD Major Sync"
        );
        for _ in 0..count_in_chunk {
            let sz = sizes[sample_idx];
            assert_eq!(
                &out[cursor..cursor + sz],
                expected_aus[sample_idx].as_slice()
            );
            cursor += sz;
            sample_idx += 1;
        }
    }
    assert_eq!(sample_idx, expected_aus.len());
}

#[test]
fn mp4_truehd_96khz_7_1_round_trip_dmlp_stco_stss_and_ilst() {
    let ms1 = build_synthetic_truehd_major_sync_au(1, 0x001F, 0x1234); // 96 kHz, 7.1 (8ch)
    let minor1 = vec![
        0x00, 0x08, 0x00, 0x50, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let minor2 = vec![
        0x00, 0x08, 0x00, 0xA0, 0xCA, 0xFE, 0xBA, 0xBE, 9, 8, 7, 6, 5, 4, 3, 2,
    ];
    let ms2 = build_synthetic_truehd_major_sync_au(1, 0x001F, 0x1234);
    let minor3 = vec![
        0x00, 0x06, 0x01, 0x40, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    ];

    let (format_info, peak_rate, sr, ch) =
        parse_dmlp_from_major_sync(&ms1).expect("parse TrueHD major sync");
    assert_eq!(
        (format_info, peak_rate, sr, ch),
        (0x1000_001F, 0x1234, 96_000, 8)
    );

    let mut writer = Mp4AudioWriter::new(
        Mp4AudioCodec::TrueHd {
            format_info,
            peak_data_rate: peak_rate,
            sample_rate_hz: sr,
            channels: ch,
        },
        96_000,
        sample_tags(),
    )
    .expect("new Mp4AudioWriter");

    writer.push_sample(ms1.clone(), 80, true);
    writer.push_sample(minor1.clone(), 80, false);
    writer.push_sample(minor2.clone(), 80, false);
    writer.push_sample(ms2.clone(), 80, true);
    writer.push_sample(minor3.clone(), 80, false);

    let (out, metrics) = writer.finish_to_writer(Vec::new()).expect("finish m4a");
    assert_eq!(metrics.bytes_written, out.len() as u64);
    assert_eq!(metrics.sha256, sha256_hex(&out));
    assert_eq!(metrics.sample_frames, 400);
    assert_eq!(metrics.duration_ns, (400u64 * 1_000_000_000) / 96_000);

    let tree = parse_mp4_boxes(&out, 0);
    assert_eq!(tree.len(), 3);
    assert_eq!(&tree[0].fourcc, b"ftyp");
    assert_eq!(&tree[1].fourcc, b"moov");
    assert_eq!(&tree[2].fourcc, b"mdat");
    assert_eq!(&tree[0].payload[0..4], b"M4A ");

    let dmlp = find_box(&tree, *b"dmlp").expect("missing dmlp");
    assert_eq!(dmlp.payload.len(), 10);
    assert_eq!(
        u32::from_be_bytes(dmlp.payload[0..4].try_into().unwrap()),
        format_info
    );
    assert_eq!(
        u16::from_be_bytes(dmlp.payload[4..6].try_into().unwrap()),
        0x1234 << 1
    );
    assert_eq!(&dmlp.payload[6..10], &[0, 0, 0, 0]);
    let srat = find_box(&tree, *b"srat").expect("missing srat for 96 kHz");
    assert_eq!(
        u32::from_be_bytes(srat.payload[4..8].try_into().unwrap()),
        96_000
    );

    assert_truehd_stbl_and_samples(&tree, &out, &[&ms1, &minor1, &minor2, &ms2, &minor3]);
    assert_ilst_matches_sample_tags(&tree);
}

#[test]
fn mp4_eac3_standalone_and_bluray_hybrid_7_1_dec3() {
    // 1) Standalone E-AC-3 5.1, 48 kHz, 6 blocks (1536 samples), 768 kbps (3072 bytes).
    let eac3_frame = build_synthetic_eac3_frame(&SyntheticEac3Spec {
        strmtyp: 0,
        fscod: 0,
        numblkscod: 3,
        acmod: 7,
        lfeon: true,
        bsid: 16,
        size_bytes: 3072,
        dependent_chanmap: None,
    });
    let (eac3_dec3, sr, ch) = parse_dec3_from_eac3_frame(&eac3_frame).expect("parse E-AC-3");
    assert_eq!((sr, ch, eac3_dec3.len()), (48_000, 6, 5));
    let hdr = u16::from_be_bytes([eac3_dec3[0], eac3_dec3[1]]);
    assert_eq!(hdr >> 3, 768, "data_rate kbps");
    assert_eq!(hdr & 0x07, 0, "num_ind_sub == 0");
    let sub = u16::from_be_bytes([eac3_dec3[2], eac3_dec3[3]]);
    assert_eq!((sub >> 14) & 0x03, 0, "fscod");
    assert_eq!((sub >> 9) & 0x1F, 16, "bsid");
    assert_eq!((sub >> 1) & 0x07, 7, "acmod");
    assert_eq!(sub & 0x01, 1, "lfeon");
    assert_eq!(eac3_dec3[4], 0x00, "num_dep_sub == 0");

    let mut eac3_writer = Mp4AudioWriter::new(
        Mp4AudioCodec::Eac3 {
            dec3_payload: eac3_dec3.clone(),
            sample_rate_hz: sr,
            channels: ch,
        },
        48_000,
        TrackTags::default(),
    )
    .expect("new eac3 writer");
    eac3_writer.push_sample(eac3_frame.clone(), 1536, true);
    eac3_writer.push_sample(eac3_frame.clone(), 1536, true);
    let (eac3_m4a, eac3_metrics) = eac3_writer
        .finish_to_writer(Vec::new())
        .expect("finish eac3");
    assert_eq!(eac3_metrics.sha256, sha256_hex(&eac3_m4a));

    let eac3_tree = parse_mp4_boxes(&eac3_m4a, 0);
    assert_eq!(
        find_box(&eac3_tree, *b"dec3").unwrap().payload,
        eac3_dec3.as_slice()
    );
    assert!(find_box(&eac3_tree, *b"stss").is_none());
    let stco = find_box(&eac3_tree, *b"stco").unwrap();
    let off0 = u32::from_be_bytes(stco.payload[8..12].try_into().unwrap()) as usize;
    assert_eq!(&eac3_m4a[off0..off0 + 2], &[0x0B, 0x77]);

    // 2) Blu-ray hybrid AC-3 5.1 core (640 kbps, 2560 bytes) + dependent E-AC-3 7.1 (Lrs/Rrs chanmap 0x0200).
    let core_ac3 = build_synthetic_ac3_frame(0, 36, 8, 0, 7, true, 2560);
    let dep_eac3 = build_synthetic_eac3_frame(&SyntheticEac3Spec {
        strmtyp: 1,
        fscod: 0,
        numblkscod: 3,
        acmod: 7,
        lfeon: false,
        bsid: 16,
        size_bytes: 512,
        dependent_chanmap: Some(0x0200),
    });
    let mut hybrid_au = core_ac3.clone();
    hybrid_au.extend_from_slice(&dep_eac3);

    let (dec3_71, sr_71, ch_71) = parse_dec3_from_eac3_frame(&hybrid_au).expect("parse hybrid 7.1");
    assert_eq!((sr_71, ch_71, dec3_71.len()), (48_000, 8, 6));
    let dep_word = u16::from_be_bytes([dec3_71[4], dec3_71[5]]);
    assert_eq!((dep_word >> 9) & 0x0F, 1, "num_dep_sub == 1");
    assert_eq!(dep_word & 0x01FF, 0x0080, "chan_loc bit 7 for Lrs/Rrs");

    assert!(parse_dec3_from_eac3_frame(&core_ac3).is_err());
    assert!(parse_dac3_from_ac3_frame(&eac3_frame).is_err());
}

#[test]
fn mp4_ac3_dac3_and_error_validation() {
    let core_ac3 = build_synthetic_ac3_frame(0, 36, 8, 0, 7, true, 2560);
    let (ac3_dac3, ac3_sr, ac3_ch) = parse_dac3_from_ac3_frame(&core_ac3).expect("parse AC-3");
    assert_eq!((ac3_sr, ac3_ch, ac3_dac3.len()), (48_000, 6, 3));
    let packed =
        (u32::from(ac3_dac3[0]) << 16) | (u32::from(ac3_dac3[1]) << 8) | u32::from(ac3_dac3[2]);
    assert_eq!((packed >> 22) & 0x03, 0, "fscod");
    assert_eq!((packed >> 17) & 0x1F, 8, "bsid");
    assert_eq!((packed >> 14) & 0x07, 0, "bsmod");
    assert_eq!((packed >> 11) & 0x07, 7, "acmod");
    assert_eq!((packed >> 10) & 0x01, 1, "lfeon");
    assert_eq!((packed >> 5) & 0x1F, 18, "bit_rate_code = 36 >> 1");
    assert_eq!(packed & 0x1F, 0, "reserved");

    let mut ac3_writer = Mp4AudioWriter::new(
        Mp4AudioCodec::Ac3 {
            dac3_payload: ac3_dac3.clone(),
            sample_rate_hz: ac3_sr,
            channels: ac3_ch,
        },
        48_000,
        TrackTags::default(),
    )
    .expect("new ac3 writer");
    ac3_writer.push_sample(core_ac3, 1536, true);
    let (ac3_m4a, ac3_metrics) = ac3_writer.finish_to_writer(Vec::new()).expect("finish ac3");
    assert_eq!(ac3_metrics.sha256, sha256_hex(&ac3_m4a));
    let ac3_tree = parse_mp4_boxes(&ac3_m4a, 0);
    assert_eq!(
        find_box(&ac3_tree, *b"dac3").unwrap().payload,
        ac3_dac3.as_slice()
    );
    let ac3_stco = find_box(&ac3_tree, *b"stco").unwrap();
    let ac3_off0 = u32::from_be_bytes(ac3_stco.payload[8..12].try_into().unwrap()) as usize;
    assert_eq!(&ac3_m4a[ac3_off0..ac3_off0 + 2], &[0x0B, 0x77]);

    assert!(matches!(
        Mp4AudioWriter::new(
            Mp4AudioCodec::Ac3 {
                dac3_payload: ac3_dac3.clone(),
                sample_rate_hz: 48_000,
                channels: 6,
            },
            0,
            TrackTags::default()
        ),
        Err(AudioDspError::InvalidFormat(_))
    ));
    let empty_writer = Mp4AudioWriter::new(
        Mp4AudioCodec::Ac3 {
            dac3_payload: ac3_dac3,
            sample_rate_hz: 48_000,
            channels: 6,
        },
        48_000,
        TrackTags::default(),
    )
    .expect("valid empty writer");
    assert!(matches!(
        empty_writer.finish_to_writer(Vec::new()),
        Err(AudioDspError::EmptyStream)
    ));
}
