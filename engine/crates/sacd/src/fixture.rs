//! Synthetic Scarlet Book SACD ISO fixture builder for offline integration tests.
//!
//! Generates spec-conformant Master TOC (LSN 510 + copies 520/530 with multi-channel
//! `SACDText`), Stereo (`TWOCHTOC`) and optional 5.1 Multichannel (`MULCHTOC`) Area TOCs,
//! sigma-delta modulated DSD64 sine tones, plain DSD 3-in-14 and valid DST frames,
//! and optional 2064-byte raw frame wrapping.

use uvrip_audio_dsp::dsd::DSD64_SAMPLE_RATE_HZ;

use crate::network::SACD_SECTOR_SIZE;
use crate::reader::{MASTER_TOC_LSN, RAW2064_DATA_OFFSET, RAW2064_SECTOR_SIZE};

/// Scarlet Book DSD bytes per channel per 1/75 s frame.
pub const FRAME_BYTES_PER_CHANNEL: usize = 4704;

/// Audio coding mode for a synthetic Scarlet Book area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureCoding {
    /// Uncompressed DSD 3-in-14 sectors (`frame_format = 0`, `dst = false`).
    PlainDsd,
    /// DST-framed sectors (`frame_format = 3`, `dst = true`, valid ISO 14496-3 DST frames).
    DstUncompressedPayload,
    /// DST-framed sectors with real arithmetic-coded `DST_coded = 1` frames exercising
    /// the full prediction filter + arithmetic decoder path.
    DstArithmeticCoded,
}

/// One synthetic track inside an SACD area fixture.
#[derive(Debug, Clone)]
pub struct FixtureTrackSpec {
    pub title: String,
    pub performer: String,
    pub isrc: String,
    pub duration_frames: u32,
    pub freq_hz: f64,
    pub amplitude: f64,
}

/// Parameters for building a complete synthetic Scarlet Book SACD ISO.
#[derive(Debug, Clone)]
pub struct SyntheticSacdSpec {
    pub album_title: String,
    pub album_artist: String,
    pub catalog_number: String,
    pub release_year: u16,
    pub release_month: u8,
    pub release_day: u8,
    pub second_language_title: Option<(String, String)>,
    pub stereo_coding: FixtureCoding,
    pub stereo_tracks: Vec<FixtureTrackSpec>,
    pub multichannel_tracks: Option<(FixtureCoding, Vec<FixtureTrackSpec>)>,
}

impl Default for SyntheticSacdSpec {
    fn default() -> Self {
        Self {
            album_title: "Synthetic Audiophile Sessions".to_owned(),
            album_artist: "The Test Quartet".to_owned(),
            catalog_number: "UVR-SACD-001".to_owned(),
            release_year: 2026,
            release_month: 5,
            release_day: 14,
            second_language_title: Some(("fr".to_owned(), "Sessions Audiophiles".to_owned())),
            stereo_coding: FixtureCoding::PlainDsd,
            stereo_tracks: vec![
                FixtureTrackSpec {
                    title: "Opening Sine".to_owned(),
                    performer: "The Test Quartet".to_owned(),
                    isrc: "USUVR2600001".to_owned(),
                    duration_frames: 15, // 0.2 s
                    freq_hz: 1_000.0,
                    amplitude: 0.45,
                },
                FixtureTrackSpec {
                    title: "Second Movement".to_owned(),
                    performer: "The Test Quartet".to_owned(),
                    isrc: "USUVR2600002".to_owned(),
                    duration_frames: 15, // 0.2 s
                    freq_hz: 440.0,
                    amplitude: 0.35,
                },
            ],
            multichannel_tracks: Some((
                FixtureCoding::DstArithmeticCoded,
                vec![FixtureTrackSpec {
                    title: "Surround Overture".to_owned(),
                    performer: "The Test Quartet".to_owned(),
                    isrc: "USUVR2600101".to_owned(),
                    duration_frames: 8,
                    freq_hz: 880.0,
                    amplitude: 0.35,
                }],
            )),
        }
    }
}

/// Builds a complete 2048-byte-per-sector Scarlet Book SACD ISO image.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn build_synthetic_sacd_iso(spec: &SyntheticSacdSpec) -> Vec<u8> {
    const AREA_TOC_SECTORS: usize = 6;
    const TWOCH_TOC_LSN: usize = 540;

    let twoch_audio_lsn = TWOCH_TOC_LSN + AREA_TOC_SECTORS;
    let twoch_frames = build_area_frames(2, spec.stereo_coding, &spec.stereo_tracks);
    let twoch_sectors = pack_audio_sectors(&twoch_frames);
    let twoch_sector_count = twoch_sectors.len().max(1);

    let (mulch_info, total_sectors) =
        if let Some((mc_coding, mc_tracks)) = &spec.multichannel_tracks {
            let mulch_toc_lsn = twoch_audio_lsn + twoch_sector_count;
            let mulch_audio_lsn = mulch_toc_lsn + AREA_TOC_SECTORS;
            let mc_frames = build_area_frames(6, *mc_coding, mc_tracks);
            let mc_sectors = pack_audio_sectors(&mc_frames);
            let mc_sector_count = mc_sectors.len().max(1);
            let end_lsn = mulch_audio_lsn + mc_sector_count;
            (
                Some((
                    mulch_toc_lsn,
                    mulch_audio_lsn,
                    *mc_coding,
                    mc_tracks.as_slice(),
                    mc_sectors,
                )),
                end_lsn,
            )
        } else {
            (None, twoch_audio_lsn + twoch_sector_count)
        };

    let mut img = vec![0u8; total_sectors * SACD_SECTOR_SIZE];

    // Master TOC at LSN 510 (+ identical copies at LSN 520 and 530).
    let m = (MASTER_TOC_LSN as usize) * SACD_SECTOR_SIZE;
    put(&mut img, m, b"SACDMTOC");
    img[m + 8] = 1;
    img[m + 9] = 20;
    put16(&mut img, m + 16, 1); // album_set_size
    put16(&mut img, m + 18, 1); // album_sequence_number
    put_padded(&mut img, m + 24, 16, spec.catalog_number.as_bytes());
    put32(&mut img, m + 64, TWOCH_TOC_LSN as u32);
    put16(&mut img, m + 84, AREA_TOC_SECTORS as u16);
    if let Some((mulch_toc_lsn, _, _, _, _)) = &mulch_info {
        put32(&mut img, m + 72, *mulch_toc_lsn as u32);
        put16(&mut img, m + 86, AREA_TOC_SECTORS as u16);
    }
    put_padded(&mut img, m + 88, 16, spec.catalog_number.as_bytes());
    put16(&mut img, m + 120, spec.release_year);
    img[m + 122] = spec.release_month;
    img[m + 123] = spec.release_day;

    let text_channels = if spec.second_language_title.is_some() {
        2u8
    } else {
        1u8
    };
    img[m + 128] = text_channels;
    put(&mut img, m + 136, b"en\x02\x00");
    write_master_text_sector(
        &mut img,
        m + SACD_SECTOR_SIZE,
        &spec.album_title,
        &spec.album_artist,
    );
    if let Some((lang, alt_title)) = &spec.second_language_title {
        let mut loc = [b' ', b' ', 2u8, 0u8];
        for (dst, &src) in loc[..2].iter_mut().zip(lang.as_bytes()) {
            *dst = src;
        }
        put(&mut img, m + 140, &loc);
        write_master_text_sector(
            &mut img,
            m + 2 * SACD_SECTOR_SIZE,
            alt_title,
            &spec.album_artist,
        );
    }
    put(&mut img, m + 9 * SACD_SECTOR_SIZE, b"SACD_Man");

    let master_copy = img[m..m + 10 * SACD_SECTOR_SIZE].to_vec();
    for copy_lsn in [520usize, 530usize] {
        put(&mut img, copy_lsn * SACD_SECTOR_SIZE, &master_copy);
    }

    // Write 2-channel area TOC + audio sectors.
    write_area_toc(
        &mut img,
        TWOCH_TOC_LSN,
        *b"TWOCHTOC",
        2,
        0,
        spec.stereo_coding,
        &spec.stereo_tracks,
        twoch_audio_lsn,
        twoch_sector_count,
    );
    for (idx, sector) in twoch_sectors.iter().enumerate() {
        put(&mut img, (twoch_audio_lsn + idx) * SACD_SECTOR_SIZE, sector);
    }

    // Write optional 5.1 multichannel area TOC + audio sectors.
    if let Some((mulch_toc_lsn, mulch_audio_lsn, mc_coding, mc_tracks, mc_sectors)) = mulch_info {
        let mc_len = mc_sectors.len().max(1);
        write_area_toc(
            &mut img,
            mulch_toc_lsn,
            *b"MULCHTOC",
            6,
            4, // 5.1 loudspeaker configuration
            mc_coding,
            mc_tracks,
            mulch_audio_lsn,
            mc_len,
        );
        for (idx, sector) in mc_sectors.iter().enumerate() {
            put(&mut img, (mulch_audio_lsn + idx) * SACD_SECTOR_SIZE, sector);
        }
    }

    img
}

/// Wraps a plain 2048-byte SACD ISO into 2064-byte raw frames (12 B header + 2048 B + 4 B EDC).
#[must_use]
pub fn wrap_iso_as_raw2064(plain_iso: &[u8]) -> Vec<u8> {
    let sectors = plain_iso.len() / SACD_SECTOR_SIZE;
    let mut raw = vec![0u8; sectors * RAW2064_SECTOR_SIZE];
    for s in 0..sectors {
        let dst = s * RAW2064_SECTOR_SIZE;
        let src = s * SACD_SECTOR_SIZE;
        raw[dst..dst + 4].copy_from_slice(&(s as u32).to_be_bytes());
        raw[dst + RAW2064_DATA_OFFSET..dst + RAW2064_DATA_OFFSET + SACD_SECTOR_SIZE]
            .copy_from_slice(&plain_iso[src..src + SACD_SECTOR_SIZE]);
    }
    raw
}

fn write_master_text_sector(img: &mut [u8], base: usize, album_title: &str, album_artist: &str) {
    put(img, base, b"SACDText");
    let mut cursor = 64usize;
    // Item 0: album_title (offset 16), Item 1: album_artist (offset 18)
    put16(img, base + 16, cursor as u16);
    put(img, base + cursor, album_title.as_bytes());
    cursor += album_title.len() + 1;

    put16(img, base + 18, cursor as u16);
    put(img, base + cursor, album_artist.as_bytes());
}

#[allow(clippy::too_many_arguments)]
fn write_area_toc(
    img: &mut [u8],
    toc_lsn: usize,
    signature: [u8; 8],
    channels: u8,
    area_config: u8,
    coding: FixtureCoding,
    tracks: &[FixtureTrackSpec],
    audio_start_lsn: usize,
    audio_sectors: usize,
) {
    let a = toc_lsn * SACD_SECTOR_SIZE;
    let total_frames: u32 = tracks.iter().map(|t| t.duration_frames).sum();
    let frame_format = match coding {
        FixtureCoding::PlainDsd => 0u8,
        FixtureCoding::DstUncompressedPayload | FixtureCoding::DstArithmeticCoded => 3u8,
    };

    put(img, a, &signature);
    img[a + 8] = 1;
    img[a + 9] = 20;
    img[a + 20] = 4; // DSD64
    img[a + 21] = frame_format;
    img[a + 32] = channels;
    img[a + 33] = area_config;
    img[a + 34] = channels;
    put(img, a + 64, &timecode(total_frames));
    img[a + 69] = tracks.len() as u8;
    put32(img, a + 72, audio_start_lsn as u32);
    put32(img, a + 76, (audio_start_lsn + audio_sectors - 1) as u32);
    img[a + 80] = 1;
    put(img, a + 88, b"en\x02\x00");

    let ttxt = a + SACD_SECTOR_SIZE;
    put(img, ttxt, b"SACDTTxt");
    let igl = a + 2 * SACD_SECTOR_SIZE;
    put(img, igl, b"SACD_IGL");
    let trl1 = a + 4 * SACD_SECTOR_SIZE;
    put(img, trl1, b"SACDTRL1");
    let trl2 = a + 5 * SACD_SECTOR_SIZE;
    put(img, trl2, b"SACDTRL2");

    let mut cur_frame = 0u32;
    let mut text_cursor = 600usize;
    for (i, tr) in tracks.iter().enumerate() {
        put32(img, trl1 + 8 + 4 * i, audio_start_lsn as u32);
        put32(img, trl1 + 1028 + 4 * i, audio_sectors as u32);
        put(img, trl2 + 8 + 4 * i, &timecode(cur_frame));
        put(img, trl2 + 1028 + 4 * i, &timecode(tr.duration_frames));
        cur_frame += tr.duration_frames;

        put_padded(img, igl + 8 + 12 * i, 12, tr.isrc.as_bytes());
        put(img, igl + 3072 + 4 * i, &[1, 0, 0, 11]); // Jazz

        // Write track title (0x01) and performer (0x02) entries inside SACDTTxt.
        let need = 4 + 2 + tr.title.len() + 1 + 2 + tr.performer.len() + 1;
        if text_cursor + need < SACD_SECTOR_SIZE {
            put16(img, ttxt + 8 + 2 * i, text_cursor as u16);
            img[ttxt + text_cursor] = 2; // 2 items: title + performer
            let mut p = text_cursor + 4;
            img[ttxt + p] = 0x01; // Title
            img[ttxt + p + 1] = 0x20;
            put(img, ttxt + p + 2, tr.title.as_bytes());
            p += 2 + tr.title.len() + 1;

            img[ttxt + p] = 0x02; // Performer
            img[ttxt + p + 1] = 0x20;
            put(img, ttxt + p + 2, tr.performer.as_bytes());
            p += 2 + tr.performer.len() + 1;
            text_cursor = (p + 3) & !3;
        }
    }
}

struct PackedFrame {
    number: u32,
    dst: bool,
    data: Vec<u8>,
}

fn build_area_frames(
    channels: u8,
    coding: FixtureCoding,
    tracks: &[FixtureTrackSpec],
) -> Vec<PackedFrame> {
    let ch_count = usize::from(channels);
    let mut frames = Vec::new();
    let mut frame_no = 0u32;

    for tr in tracks {
        let mut sdm_states = vec![(0.0f64, 0.0f64); ch_count];
        let mut sample_idx = 0usize;
        let omega = 2.0 * std::f64::consts::PI * tr.freq_hz / f64::from(DSD64_SAMPLE_RATE_HZ);

        for _ in 0..tr.duration_frames {
            let mut interleaved = vec![0u8; ch_count * FRAME_BYTES_PER_CHANNEL];
            for byte_idx in 0..FRAME_BYTES_PER_CHANNEL {
                for (ch, (err1, err2)) in sdm_states.iter_mut().enumerate() {
                    let ch_phase = (ch as f64) * 0.25;
                    let mut byte = 0u8;
                    for bit_idx in 0..8usize {
                        let sample_pos = sample_idx + bit_idx;
                        let input = tr.amplitude * (omega * (sample_pos as f64) + ch_phase).sin();
                        let shaped = input + 2.0 * *err1 - *err2;
                        let (bit, quant) = if shaped >= 0.0 {
                            (1u8, 1.0)
                        } else {
                            (0u8, -1.0)
                        };
                        let err = (shaped - quant).clamp(-4.0, 4.0);
                        *err2 = *err1;
                        *err1 = err;
                        byte |= bit << (7 - bit_idx); // MSB-first Scarlet Book
                    }
                    interleaved[byte_idx * ch_count + ch] = byte;
                }
                sample_idx += 8;
            }

            let (dst, data) = match coding {
                FixtureCoding::PlainDsd => (false, interleaved),
                FixtureCoding::DstUncompressedPayload => {
                    // Valid ISO 14496-3 DST frame with DST_coded = 0 (1 byte 0x00 + raw DSD).
                    let mut payload = Vec::with_capacity(1 + interleaved.len());
                    payload.push(0x00);
                    payload.extend_from_slice(&interleaved);
                    (true, payload)
                }
                FixtureCoding::DstArithmeticCoded => (
                    true,
                    encode_minimal_arithmetic_dst_frame(channels, &interleaved),
                ),
            };

            frames.push(PackedFrame {
                number: frame_no,
                dst,
                data,
            });
            frame_no += 1;
        }
    }
    frames
}

/// Encodes an interleaved DSD frame into a genuine `DST_coded = 1` arithmetic-coded
/// ISO 14496-3 DST frame (1 shared segment, 1 zero-coefficient order-1 filter,
/// 1 uniform ptable `p = 128`, exact arithmetic codeword) so tests exercise the full
/// DST header parser, predictor, and arithmetic decoder in both `scarletbook` and `ffmpeg`.
fn encode_minimal_arithmetic_dst_frame(channels: u8, interleaved_dsd: &[u8]) -> Vec<u8> {
    let ch = usize::from(channels);
    let mut bits = Vec::with_capacity(256 + interleaved_dsd.len() * 8);
    let mut push_bits = |val: u32, n: u32| {
        for shift in (0..n).rev() {
            bits.push(((val >> shift) & 1) as u8);
        }
    };

    // Frame header (ISO 14496-3 / DST specification 5):
    push_bits(1, 1); // DST_coded = 1
    push_bits(1, 1); // SameSegm = 1 (ptable uses same segmentation as filter)
    push_bits(1, 1); // SameSegmAllCh = 1 (shared filter segmentation)
    push_bits(1, 1); // EndOfChannelSegmentation = 1 (1 segment covering full frame)
    push_bits(1, 1); // SameMap = 1 (ptable uses same table mapping as filter)
    push_bits(1, 1); // SameMapAllCh = 1 (shared filter mapping; 1 segment => 0 extra bits)
    for _ in 0..ch {
        push_bits(0, 1); // HalfProb[c] = 0
    }
    // Filter 0: order = 1 (stored as order - 1 = 0 in 7 bits), Coded = 0, coef[0] = 0 (9-bit tc)
    push_bits(0, 7); // PredOrder - 1 = 0 -> order 1
    push_bits(0, 1); // Coded = 0 (raw 9-bit signed coefficients)
    push_bits(0, 9); // Coef[0] = 0
                     // Ptable 0: len = 2 (stored as len - 1 = 1 in 6 bits, Coded = 0, entries [128, 128]).
                     // Using len = 2 ensures interoperability with both scarletbook and FFmpeg's dst decoder.
    push_bits(1, 6); // PtableLen - 1 = 1 -> len 2
    push_bits(0, 1); // Coded = 0
    push_bits(127, 7); // Ptable[0] - 1 = 127 -> p = 128
    push_bits(127, 7); // Ptable[1] - 1 = 127 -> p = 128

    // Arithmetic encode initialization symbol (e = 0, p = px = 1 for coef[0] = 0) followed by
    // all 37,632 * C bits in channel-interleaved bit order (Spred = 0 => sign = 0 => residual == bit).
    let mut lo = vec![0u8; 12];
    let mut a = 4095u32;
    let mut arith_encode = |e: u32, p: u32| {
        let q = (a >> 8) | ((a >> 7) & 1);
        let w0 = q * p;
        let w1 = a - w0;
        if e == 1 {
            a = w1;
        } else {
            arith_add(&mut lo, w1, 0);
            a = w0;
        }
        while a < 2048 {
            a <<= 1;
            lo.push(0);
        }
    };
    arith_encode(0, 1);

    for byte_idx in 0..FRAME_BYTES_PER_CHANNEL {
        for bit_idx in 0..8usize {
            let shift = 7 - bit_idx;
            for c in 0..ch {
                let bit = u32::from((interleaved_dsd[byte_idx * ch + c] >> shift) & 1);
                arith_encode(bit, 128);
            }
        }
    }

    // Flush arithmetic codeword: round up Lo / 2^11 if any of the bottom 11 bits are non-zero.
    let n = lo.len();
    if lo[n - 11..].iter().any(|&b| b != 0) {
        lo[n - 11..].fill(0);
        arith_add(&mut lo, 1, 11);
    }
    bits.push(0); // Leading 0 bit required by DST rule 15
    bits.extend_from_slice(&lo[..n - 11]);

    // Pack MSB-first bits into bytes.
    let mut out = Vec::with_capacity(bits.len().div_ceil(8));
    for chunk in bits.chunks(8) {
        let mut b = 0u8;
        for (i, &bit) in chunk.iter().enumerate() {
            b |= bit << (7 - i);
        }
        out.push(b);
    }
    out
}

fn arith_add(lo: &mut [u8], val: u32, shift: usize) {
    let mut carry = 0u32;
    let n = lo.len();
    let mut i = 0usize;
    while carry != 0 || (i < 32 && (val >> i) != 0) {
        let idx = n - 1 - shift - i;
        let bit = if i < 32 { (val >> i) & 1 } else { 0 };
        let sum = u32::from(lo[idx]) + bit + carry;
        lo[idx] = (sum & 1) as u8;
        carry = sum >> 1;
        i += 1;
    }
}

#[derive(Default)]
struct SectorPlan {
    dst: Option<bool>,
    starts: Vec<usize>,
    packets: Vec<(bool, usize, usize, usize)>,
    used: usize,
}

fn pack_audio_sectors(frames: &[PackedFrame]) -> Vec<[u8; SACD_SECTOR_SIZE]> {
    let mut plan: Vec<SectorPlan> = vec![SectorPlan::default()];
    for (idx, frame) in frames.iter().enumerate() {
        let mut off = 0usize;
        while off < frame.data.len() {
            let starting = off == 0;
            let cur = plan.last_mut().expect("non-empty sector plan");
            let flag = cur.dst.unwrap_or(frame.dst);
            let record_len = if flag { 4 } else { 3 };
            let need_new = cur.packets.len() == 7
                || (starting && (cur.starts.len() == 7 || flag != frame.dst));
            let header_len = 1
                + 2 * (cur.packets.len() + 1)
                + (cur.starts.len() + usize::from(starting)) * record_len;
            if need_new || header_len + cur.used >= SACD_SECTOR_SIZE {
                plan.push(SectorPlan::default());
                continue;
            }
            let take = (frame.data.len() - off)
                .min(SACD_SECTOR_SIZE - header_len - cur.used)
                .min(2047);
            cur.dst = Some(flag);
            if starting {
                cur.starts.push(idx);
            }
            cur.packets.push((starting, idx, off, take));
            cur.used += take;
            off += take;
        }
    }

    let mut packet_counts = vec![0u8; frames.len()];
    for sector in &plan {
        for &(_, idx, _, _) in &sector.packets {
            packet_counts[idx] = packet_counts[idx].saturating_add(1);
        }
    }

    plan.iter()
        .filter(|s| !s.packets.is_empty())
        .map(|s| {
            let mut out = [0u8; SACD_SECTOR_SIZE];
            let dst = s.dst.unwrap_or(false);
            out[0] = u8::from(dst) | ((s.starts.len() as u8) << 2) | ((s.packets.len() as u8) << 5);
            let mut at = 1usize;
            for &(start, _, _, len) in &s.packets {
                let word = (u16::from(start) << 15) | (2u16 << 11) | (len as u16);
                put16(&mut out, at, word);
                at += 2;
            }
            for &idx in &s.starts {
                put(&mut out, at, &timecode(frames[idx].number));
                at += 3;
                if dst {
                    out[at] = (packet_counts[idx].min(31)) << 2;
                    at += 1;
                }
            }
            for &(_, idx, off, len) in &s.packets {
                put(&mut out, at, &frames[idx].data[off..off + len]);
                at += len;
            }
            out
        })
        .collect()
}

fn timecode(frames: u32) -> [u8; 3] {
    [
        (frames / 4500) as u8,
        ((frames / 75) % 60) as u8,
        (frames % 75) as u8,
    ]
}

fn put(dst: &mut [u8], at: usize, bytes: &[u8]) {
    dst[at..at + bytes.len()].copy_from_slice(bytes);
}

fn put_padded(dst: &mut [u8], at: usize, max_len: usize, bytes: &[u8]) {
    let n = bytes.len().min(max_len);
    dst[at..at + n].copy_from_slice(&bytes[..n]);
}

fn put16(dst: &mut [u8], at: usize, v: u16) {
    put(dst, at, &v.to_be_bytes());
}

fn put32(dst: &mut [u8], at: usize, v: u32) {
    put(dst, at, &v.to_be_bytes());
}
