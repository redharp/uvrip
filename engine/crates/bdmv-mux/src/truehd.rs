//! Dolby `TrueHD` / Atmos seamless-branching MAT processor and interleaved
//! AC-3 (`0x0B77`) core splitter.
//!
//! Responsibilities:
//! - Splits interleaved `0x0B77` AC-3 core frames out of the Blu-ray `TrueHD`
//!   PID stream into a separate companion `A_AC3` stream for AVR fallback.
//! - Maintains an exact rational integer sample clock
//!   (`sample_idx * 1_000_000_000 / sample_rate_hz`), `FlagLacing = 0`,
//!   `1 AU / SimpleBlock`, `DefaultDuration = 833_333` (48/96/192 kHz) or
//!   `907_029` (44.1/88.2/176.4 kHz), and `keyframe` (`0x80`) strictly on
//!   `0xF8726FBA` / `0xF8726FBB` major syncs.
//! - Prunes trailing/leading minor overlap AUs only at `PlayItem` joins while
//!   NEVER dropping a major sync. Inside a clip every AU is passed through:
//!   `input_timing` is the encoder's FIFO arrival time and jitters around
//!   `samples_per_au` (real discs show per-AU deltas of 25..85 at 48 kHz), so it
//!   cannot identify duplicate AUs. Dropping any AU desynchronises the decoder.
//! - At a `PlayItem` join, applies one constant mod-65536 clock shift chosen so
//!   the next clip's Restart Header `output_timing` (the sample-exact output
//!   clock) continues the previous clip's clock. The same shift is applied to
//!   `input_timing` (`AU[2..4]`) and every substream Restart Header
//!   `output_timing`, so each AU's own `output - input` delay is unchanged,
//!   while recomputing all 3 checksums:
//!   1. AU header top 4-bit `check_nibble`
//!   2. Restart Header `CRC-8(poly 0x1D, init 0x00)`
//!   3. Substream trailing `parity (^ 0xA9)` and `CRC-8(poly 0x63, init 0xA2)`
//!      when `crc_present == 1`.

use std::collections::VecDeque;

use thiserror::Error;

use crate::ebml::{AudioSettings, TrackEntryConfig, TrackType};

/// `TrueHD` (`FBA`) 4-byte major sync word at `AU[4..8]`.
pub const TRUEHD_MAJOR_SYNC: [u8; 4] = [0xF8, 0x72, 0x6F, 0xBA];

/// Legacy MLP (`FBB`) 4-byte major sync word at `AU[4..8]`.
pub const MLP_MAJOR_SYNC: [u8; 4] = [0xF8, 0x72, 0x6F, 0xBB];

/// Interleaved AC-3 core 2-byte sync word (`0x0B77`).
pub const AC3_SYNC_WORD: [u8; 2] = [0x0B, 0x77];

/// Matroska `DefaultDuration` for 48 / 96 / 192 kHz `TrueHD` (`1/1200 s`).
pub const TRUEHD_48KHZ_DEFAULT_DURATION_NS: u64 = 833_333;

/// Matroska `DefaultDuration` for 44.1 / 88.2 / 176.4 kHz `TrueHD` (`40/44100 s`).
pub const TRUEHD_44_1KHZ_DEFAULT_DURATION_NS: u64 = 907_029;

/// Standard AC-3 frame sample count (ATSC A/52: 6 blocks * 256 samples).
pub const AC3_SAMPLES_PER_FRAME: u64 = 1536;

/// `TrueHD` Restart Header CRC-8 generator polynomial (`x^8 + x^4 + x^3 + x^2 + 1`).
pub const RESTART_CRC8_POLY: u8 = 0x1D;

/// `TrueHD` Restart Header CRC-8 initial value.
pub const RESTART_CRC8_INIT: u8 = 0x00;

/// `TrueHD` Substream trailing CRC-8 generator polynomial.
pub const SUBSTREAM_CRC8_POLY: u8 = 0x63;

/// `TrueHD` Substream trailing CRC-8 initial value.
pub const SUBSTREAM_CRC8_INIT: u8 = 0xA2;

/// `TrueHD` Substream trailing XOR parity mask.
pub const SUBSTREAM_PARITY_XOR: u8 = 0xA9;

/// ATSC A/52 Table 5.18 AC-3 frame sizes in 16-bit words, indexed by
/// `[fscod][frmsizecod]` (`fscod`: `0` = 48 kHz, `1` = 44.1 kHz, `2` = 32 kHz).
pub(crate) const AC3_FRAME_SIZE_WORDS: [[u16; 38]; 3] = [
    // 48 kHz
    [
        64, 64, 80, 80, 96, 96, 112, 112, 128, 128, 160, 160, 192, 192, 224, 224, 256, 256, 320,
        320, 384, 384, 448, 448, 512, 512, 640, 640, 768, 768, 896, 896, 1024, 1024, 1152, 1152,
        1280, 1280,
    ],
    // 44.1 kHz
    [
        69, 70, 87, 88, 104, 105, 121, 122, 139, 140, 174, 175, 208, 209, 243, 244, 278, 279, 348,
        349, 417, 418, 487, 488, 557, 558, 696, 697, 835, 836, 975, 976, 1114, 1115, 1253, 1254,
        1393, 1394,
    ],
    // 32 kHz
    [
        96, 96, 120, 120, 144, 144, 168, 168, 192, 192, 240, 240, 288, 288, 336, 336, 384, 384,
        480, 480, 576, 576, 672, 672, 768, 768, 960, 960, 1152, 1152, 1344, 1344, 1536, 1536, 1728,
        1728, 1920, 1920,
    ],
];

/// Errors returned while splitting or rewriting `TrueHD` / AC-3 streams.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TrueHdError {
    #[error("malformed TrueHD access unit: {0}")]
    MalformedAu(String),
    #[error("truncated interleaved TrueHD/AC-3 stream at byte offset {offset}")]
    TruncatedStream { offset: usize },
    #[error("unsupported TrueHD sample rate code {rate_code:#x}")]
    UnsupportedRateCode { rate_code: u8 },
}

/// Decoded `TrueHD` sample-rate parameters from a Major Sync `group1_samplerate` code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrueHdRateInfo {
    pub sample_rate_hz: u32,
    pub samples_per_au: u16,
    pub default_duration_ns: u64,
}

/// Maps a 4-bit `TrueHD` `group1_samplerate` code (`AU[8] >> 4`) to exact
/// sample rate, samples per AU, and Matroska `DefaultDuration`.
#[must_use]
pub const fn rate_info_from_code(rate_code: u8) -> Option<TrueHdRateInfo> {
    match rate_code {
        0 => Some(TrueHdRateInfo {
            sample_rate_hz: 48_000,
            samples_per_au: 40,
            default_duration_ns: TRUEHD_48KHZ_DEFAULT_DURATION_NS,
        }),
        1 => Some(TrueHdRateInfo {
            sample_rate_hz: 96_000,
            samples_per_au: 80,
            default_duration_ns: TRUEHD_48KHZ_DEFAULT_DURATION_NS,
        }),
        2 => Some(TrueHdRateInfo {
            sample_rate_hz: 192_000,
            samples_per_au: 160,
            default_duration_ns: TRUEHD_48KHZ_DEFAULT_DURATION_NS,
        }),
        8 => Some(TrueHdRateInfo {
            sample_rate_hz: 44_100,
            samples_per_au: 40,
            default_duration_ns: TRUEHD_44_1KHZ_DEFAULT_DURATION_NS,
        }),
        9 => Some(TrueHdRateInfo {
            sample_rate_hz: 88_200,
            samples_per_au: 80,
            default_duration_ns: TRUEHD_44_1KHZ_DEFAULT_DURATION_NS,
        }),
        10 => Some(TrueHdRateInfo {
            sample_rate_hz: 176_400,
            samples_per_au: 160,
            default_duration_ns: TRUEHD_44_1KHZ_DEFAULT_DURATION_NS,
        }),
        _ => None,
    }
}

/// Returns the Matroska `DefaultDuration` (`833_333` or `907_029` ns) for a
/// `TrueHD` sample rate in Hz.
#[must_use]
pub const fn default_duration_ns_for_sample_rate(sample_rate_hz: u32) -> u64 {
    match sample_rate_hz {
        44_100 | 88_200 | 176_400 => TRUEHD_44_1KHZ_DEFAULT_DURATION_NS,
        _ => TRUEHD_48KHZ_DEFAULT_DURATION_NS,
    }
}

/// Computes an exact rational integer timestamp in nanoseconds from a
/// cumulative audio sample index and sample rate:
/// `sample_idx * 1_000_000_000 / sample_rate_hz`.
#[must_use]
pub const fn sample_timestamp_ns(sample_idx: u64, sample_rate_hz: u32) -> u64 {
    if sample_rate_hz == 0 {
        return 0;
    }
    ((sample_idx as u128 * 1_000_000_000u128) / (sample_rate_hz as u128)) as u64
}

/// Builds a compliant Matroska `A_TRUEHD` `TrackEntryConfig` (`FlagLacing = 0`,
/// exact `DefaultDuration`, 24-bit audio settings).
#[must_use]
pub fn truehd_track_config(
    track_number: u64,
    sample_rate_hz: u32,
    channels: u64,
) -> TrackEntryConfig {
    let mut track = TrackEntryConfig::new(track_number, TrackType::Audio, "A_TRUEHD");
    track.flag_lacing = Some(false);
    track.default_duration_ns = Some(default_duration_ns_for_sample_rate(sample_rate_hz));
    track.audio = Some(AudioSettings::new(
        f64::from(sample_rate_hz),
        channels,
        Some(24),
    ));
    track
}

/// Builds a companion Matroska `A_AC3` `TrackEntryConfig` for the split Blu-ray
/// `0x0B77` AC-3 core stream (preserved for AVR fallback).
#[must_use]
pub fn ac3_core_track_config(
    track_number: u64,
    sample_rate_hz: u32,
    channels: u64,
) -> TrackEntryConfig {
    let mut track = TrackEntryConfig::new(track_number, TrackType::Audio, "A_AC3");
    track.flag_lacing = Some(false);
    track.default_duration_ns = Some(sample_timestamp_ns(AC3_SAMPLES_PER_FRAME, sample_rate_hz));
    track.audio = Some(AudioSettings::new(
        f64::from(sample_rate_hz),
        channels,
        None,
    ));
    track
}

/// Parsed ATSC A/52 AC-3 core syncframe metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ac3FrameInfo {
    pub sample_rate_hz: u32,
    pub frame_size_bytes: usize,
    pub duration_ns: u64,
}

/// Parses an ATSC A/52 AC-3 (`0x0B77`) syncframe header if valid.
#[must_use]
pub fn parse_ac3_header(data: &[u8]) -> Option<Ac3FrameInfo> {
    if data.len() < 5 || data[0] != AC3_SYNC_WORD[0] || data[1] != AC3_SYNC_WORD[1] {
        return None;
    }
    let fscod = usize::from((data[4] >> 6) & 0x03);
    let frmsizecod = usize::from(data[4] & 0x3F);
    if fscod >= 3 || frmsizecod >= 38 {
        return None;
    }
    let sample_rate_hz = match fscod {
        0 => 48_000,
        1 => 44_100,
        _ => 32_000,
    };
    let frame_size_bytes = usize::from(AC3_FRAME_SIZE_WORDS[fscod][frmsizecod]) * 2;
    let duration_ns = sample_timestamp_ns(AC3_SAMPLES_PER_FRAME, sample_rate_hz);
    Some(Ac3FrameInfo {
        sample_rate_hz,
        frame_size_bytes,
        duration_ns,
    })
}

/// Returns `true` if `au` begins with a `TrueHD` (`0xF8726FBA`) or MLP
/// (`0xF8726FBB`) major sync header.
#[must_use]
pub fn is_major_sync_au(au: &[u8]) -> bool {
    au.len() >= 32 && (au[4..8] == TRUEHD_MAJOR_SYNC || au[4..8] == MLP_MAJOR_SYNC)
}

/// Byte offset of the substream directory inside `au`: 4 for a minor AU and,
/// for a major sync, 32 plus the optional extension block that object-audio
/// (Atmos) streams carry — flagged by `AU[29] & 1` and sized as a 2-byte
/// header plus `AU[30] >> 4` 16-bit words.
#[must_use]
pub fn substream_directory_start(au: &[u8]) -> usize {
    if !is_major_sync_au(au) {
        return 4;
    }
    if au[4..8] == TRUEHD_MAJOR_SYNC && au[29] & 1 != 0 {
        34 + usize::from(au[30] >> 4) * 2
    } else {
        32
    }
}

/// Reads the 16-bit big-endian MAT `input_timing` (`AU[2..4]`).
#[must_use]
pub fn read_input_timing(au: &[u8]) -> Option<u16> {
    if au.len() < 4 {
        return None;
    }
    Some(u16::from_be_bytes([au[2], au[3]]))
}

/// Computes the MAT FIFO advance invariant:
/// `advance = (output_timing - samples_per_au - input_timing) & 0xFFFF`.
#[must_use]
pub const fn mat_advance(output_timing: u16, samples_per_au: u16, input_timing: u16) -> u16 {
    output_timing
        .wrapping_sub(samples_per_au)
        .wrapping_sub(input_timing)
}

/// Computes the top 4-bit AU `check_nibble` across `au_header[0..4]` (ignoring
/// the existing top 4 bits of `au_header[0]`) and `substream_dir`.
#[must_use]
pub fn compute_check_nibble(au_header: [u8; 4], substream_dir: &[u8]) -> u8 {
    let mut xor_byte = (au_header[0] & 0x0F) ^ au_header[1] ^ au_header[2] ^ au_header[3];
    for &b in substream_dir {
        xor_byte ^= b;
    }
    (((xor_byte >> 4) ^ xor_byte) ^ 0x0F) & 0x0F
}

/// Computes the folded `check_nibble` value across `au_header[0..4]` and
/// `substream_dir` (`0x0F` indicates a valid AU header).
#[must_use]
pub fn check_nibble_fold(au_header: [u8; 4], substream_dir: &[u8]) -> u8 {
    let mut xor_byte = au_header[0] ^ au_header[1] ^ au_header[2] ^ au_header[3];
    for &b in substream_dir {
        xor_byte ^= b;
    }
    ((xor_byte >> 4) ^ xor_byte) & 0x0F
}

/// Computes unaugmented MSB-first `CRC-8(poly = 0x1D, init = 0x00)` over
/// `bit_count` bits starting at `start_bit` in `buf`.
#[must_use]
pub fn restart_header_crc8(buf: &[u8], start_bit: usize, bit_count: usize) -> u8 {
    let mut crc = RESTART_CRC8_INIT;
    for offset in 0..bit_count {
        let bit_pos = start_bit + offset;
        let bit = (buf[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1;
        let carry = (crc & 0x80) != 0;
        crc = (crc << 1) | bit;
        if carry {
            crc ^= RESTART_CRC8_POLY;
        }
    }
    crc
}

/// Computes `TrueHD` substream trailing XOR parity: `(XOR payload) ^ 0xA9`.
#[must_use]
pub fn substream_parity(payload: &[u8]) -> u8 {
    let mut acc = 0u8;
    for &b in payload {
        acc ^= b;
    }
    acc ^ SUBSTREAM_PARITY_XOR
}

/// Computes `TrueHD` substream trailing `CRC-8(poly = 0x63, init = 0xA2)`.
#[must_use]
pub fn substream_crc8(payload: &[u8]) -> u8 {
    let mut crc = SUBSTREAM_CRC8_INIT;
    for &byte in payload {
        for bit_idx in (0..8).rev() {
            let bit = (byte >> bit_idx) & 1;
            let carry = (crc & 0x80) != 0;
            crc = (crc << 1) | bit;
            if carry {
                crc ^= SUBSTREAM_CRC8_POLY;
            }
        }
    }
    crc
}

fn read_bits_msb(buf: &[u8], start_bit: usize, count: usize) -> Option<u32> {
    if count > 32 || start_bit + count > buf.len() * 8 {
        return None;
    }
    let mut val = 0u32;
    for i in 0..count {
        let bit_pos = start_bit + i;
        let bit = u32::from((buf[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1);
        val = (val << 1) | bit;
    }
    Some(val)
}

fn write_bits_msb(buf: &mut [u8], start_bit: usize, value: u32, count: usize) {
    for i in 0..count {
        let bit_pos = start_bit + i;
        let byte_idx = bit_pos / 8;
        let bit_idx = 7 - (bit_pos % 8);
        let bit = ((value >> (count - 1 - i)) & 1) as u8;
        if bit != 0 {
            buf[byte_idx] |= 1 << bit_idx;
        } else {
            buf[byte_idx] &= !(1 << bit_idx);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SubstreamEntry {
    restart_nonexistent: bool,
    crc_present: bool,
    end_ptr_bytes: usize,
}

fn parse_substream_directory(
    au: &[u8],
    dir_start: usize,
    subs_count: usize,
) -> Result<(usize, Vec<SubstreamEntry>), TrueHdError> {
    let mut dir_pos = dir_start;
    let mut entries = Vec::with_capacity(subs_count);
    for _ in 0..subs_count {
        if dir_pos + 2 > au.len() {
            return Err(TrueHdError::MalformedAu(
                "substream directory truncated".to_owned(),
            ));
        }
        let word = u16::from_be_bytes([au[dir_pos], au[dir_pos + 1]]);
        dir_pos += 2;
        let extra_word = (word & 0x8000) != 0;
        let restart_nonexistent = (word & 0x4000) != 0;
        let crc_present = (word & 0x2000) != 0;
        let end_ptr_bytes = usize::from(word & 0x0FFF) * 2;
        if extra_word {
            if dir_pos + 2 > au.len() {
                return Err(TrueHdError::MalformedAu(
                    "extra substream directory word truncated".to_owned(),
                ));
            }
            dir_pos += 2;
        }
        entries.push(SubstreamEntry {
            restart_nonexistent,
            crc_present,
            end_ptr_bytes,
        });
    }
    Ok((dir_pos, entries))
}

/// Summary of an in-place paired mod-65536 timing shift applied to one AU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairedShiftSummary {
    pub old_input_timing: u16,
    pub new_input_timing: u16,
    pub restart_headers_shifted: usize,
    pub substream_crcs_recomputed: usize,
}

/// Applies a constant mod-65536 shift to BOTH `input_timing` (`AU[2..4]`) AND
/// every substream Restart Header `output_timing` inside `au`, keeping MAT
/// `advance` 100% invariant and recomputing all 3 checksums:
/// 1. AU top 4-bit `check_nibble`
/// 2. Each modified Restart Header `CRC-8(poly 0x1D, init 0x00)`
/// 3. Each modified substream's trailing `parity (^ 0xA9)` +
///    `CRC-8(poly 0x63, init 0xA2)` when `crc_present == 1`.
pub fn apply_paired_timing_shift(
    au: &mut [u8],
    shift: u16,
    known_substreams: usize,
) -> Result<PairedShiftSummary, TrueHdError> {
    if au.len() < 6 {
        return Err(TrueHdError::MalformedAu(format!(
            "AU too short ({} bytes)",
            au.len()
        )));
    }
    let size_words = (usize::from(au[0] & 0x0F) << 8) | usize::from(au[1]);
    let declared_len = size_words * 2;
    if declared_len != au.len() {
        return Err(TrueHdError::MalformedAu(format!(
            "AU declares {declared_len} bytes but buffer has {} bytes",
            au.len()
        )));
    }

    let is_major = is_major_sync_au(au);
    let dir_start = substream_directory_start(au);
    let subs_count = if is_major {
        let from_hdr = usize::from(au[20] >> 4);
        if from_hdr > 0 {
            from_hdr
        } else {
            known_substreams.max(1)
        }
    } else {
        known_substreams.max(1)
    };

    let (dir_end, sub_entries) = parse_substream_directory(au, dir_start, subs_count)?;

    let old_input_timing = u16::from_be_bytes([au[2], au[3]]);
    if shift == 0 {
        return Ok(PairedShiftSummary {
            old_input_timing,
            new_input_timing: old_input_timing,
            restart_headers_shifted: 0,
            substream_crcs_recomputed: 0,
        });
    }

    // 1. Shift AU input_timing and recompute AU[0] top 4-bit check_nibble.
    let new_input_timing = old_input_timing.wrapping_add(shift);
    au[2..4].copy_from_slice(&new_input_timing.to_be_bytes());
    let header_zero_nibble = [au[0] & 0x0F, au[1], au[2], au[3]];
    let nibble = compute_check_nibble(header_zero_nibble, &au[dir_start..dir_end]);
    au[0] = (nibble << 4) | (au[0] & 0x0F);

    // 2 & 3. Shift every substream Restart Header output_timing and recompute
    // Restart Header CRC-8 + substream trailing parity and CRC-8.
    let sub_base = dir_end;
    let mut prev_end = 0usize;
    let mut restart_headers_shifted = 0usize;
    let mut substream_crcs_recomputed = 0usize;

    for (sub_idx, entry) in sub_entries.iter().enumerate() {
        let end_bytes = entry.end_ptr_bytes;
        if end_bytes < prev_end || sub_base + end_bytes > au.len() {
            return Err(TrueHdError::MalformedAu(format!(
                "substream {sub_idx} end_ptr {end_bytes} out of bounds"
            )));
        }
        let sub = &mut au[sub_base + prev_end..sub_base + end_bytes];
        prev_end = end_bytes;

        let payload_len = if entry.crc_present {
            if sub.len() < 2 {
                return Err(TrueHdError::MalformedAu(format!(
                    "substream {sub_idx} shorter than 2-byte CRC footer"
                )));
            }
            sub.len() - 2
        } else {
            sub.len()
        };

        let mut modified_sub = false;
        if !entry.restart_nonexistent {
            let payload = &mut sub[..payload_len];
            if let Some(true) = shift_restart_header_in_place(payload, shift)? {
                restart_headers_shifted += 1;
                modified_sub = true;
            }
        }

        if modified_sub && entry.crc_present {
            let parity = substream_parity(&sub[..payload_len]);
            let crc = substream_crc8(&sub[..payload_len]);
            sub[payload_len] = parity;
            sub[payload_len + 1] = crc;
            substream_crcs_recomputed += 1;
        }
    }

    Ok(PairedShiftSummary {
        old_input_timing,
        new_input_timing,
        restart_headers_shifted,
        substream_crcs_recomputed,
    })
}

fn shift_restart_header_in_place(
    sub_payload: &mut [u8],
    shift: u16,
) -> Result<Option<bool>, TrueHdError> {
    let Some(params_present) = read_bits_msb(sub_payload, 0, 1) else {
        return Ok(None);
    };
    if params_present == 0 {
        return Ok(Some(false));
    }
    let Some(restart_present) = read_bits_msb(sub_payload, 1, 1) else {
        return Ok(None);
    };
    if restart_present == 0 {
        return Ok(Some(false));
    }

    let restart_start_bit = 2usize;
    let Some(sync_word) = read_bits_msb(sub_payload, restart_start_bit, 14) else {
        return Err(TrueHdError::MalformedAu(
            "truncated Restart Header sync".to_owned(),
        ));
    };
    if sync_word != 0x31EA && sync_word != 0x31EB && sync_word != 0x31EC {
        return Err(TrueHdError::MalformedAu(format!(
            "unexpected Restart Header sync {sync_word:#06x}"
        )));
    }

    let out_timing_bit = restart_start_bit + 14;
    let Some(old_out_u32) = read_bits_msb(sub_payload, out_timing_bit, 16) else {
        return Err(TrueHdError::MalformedAu(
            "truncated Restart Header output_timing".to_owned(),
        ));
    };
    let new_out = (old_out_u32 as u16).wrapping_add(shift);
    write_bits_msb(sub_payload, out_timing_bit, u32::from(new_out), 16);

    // min_chan(4) at +30, max_chan(4) at +34, max_matrix_chan(4) at +38
    let max_matrix_chan_bit = out_timing_bit + 16 + 8;
    let Some(max_matrix_chan) = read_bits_msb(sub_payload, max_matrix_chan_bit, 4) else {
        return Err(TrueHdError::MalformedAu(
            "truncated Restart Header channel fields".to_owned(),
        ));
    };

    // noise_shift(4) + noise_gen_seed(23) + reserved(19) + data_check_present(1)
    // + lossless_check(8) + reserved(16) + 6 * (max_matrix_chan + 1)
    let skip_after_matrix = 4 + 23 + 19 + 1 + 8 + 16 + 6 * (max_matrix_chan as usize + 1);
    let crc_bit_pos = max_matrix_chan_bit + 4 + skip_after_matrix;
    if crc_bit_pos + 8 > sub_payload.len() * 8 {
        return Err(TrueHdError::MalformedAu(
            "truncated Restart Header CRC-8".to_owned(),
        ));
    }

    let restart_bit_len = crc_bit_pos - restart_start_bit;
    let new_crc = restart_header_crc8(sub_payload, restart_start_bit, restart_bit_len);
    write_bits_msb(sub_payload, crc_bit_pos, u32::from(new_crc), 8);
    Ok(Some(true))
}

/// Reads the Restart Header `output_timing` of the first substream that carries
/// one, or `None` for minor AUs and AUs without a parsable Restart Header.
#[must_use]
pub fn read_restart_output_timing(au: &[u8], known_substreams: usize) -> Option<u16> {
    let is_major = is_major_sync_au(au);
    let dir_start = substream_directory_start(au);
    let subs_count = if is_major && au[20] >> 4 > 0 {
        usize::from(au[20] >> 4)
    } else {
        known_substreams.max(1)
    };
    let (dir_end, entries) = parse_substream_directory(au, dir_start, subs_count).ok()?;
    let mut prev_end = 0usize;
    for entry in entries {
        let end = entry.end_ptr_bytes;
        if end < prev_end || dir_end + end > au.len() {
            return None;
        }
        let sub = &au[dir_end + prev_end..dir_end + end];
        prev_end = end;
        if entry.restart_nonexistent || read_bits_msb(sub, 0, 2) != Some(0b11) {
            continue;
        }
        let sync = read_bits_msb(sub, 2, 14)?;
        if !matches!(sync, 0x31EA..=0x31EC) {
            return None;
        }
        return read_bits_msb(sub, 16, 16).map(|v| v as u16);
    }
    None
}

/// HDMV PES `stream_id_extension` carrying `TrueHD` access units.
pub const PES_EXTENSION_TRUEHD: u8 = 0x72;
/// HDMV PES `stream_id_extension` carrying the AC-3 core of a `TrueHD` stream.
pub const PES_EXTENSION_AC3_CORE: u8 = 0x76;

/// Raw packet split out of an interleaved Blu-ray `TrueHD` PID stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterleavedAudioUnit<'a> {
    TrueHdAu(&'a [u8]),
    Ac3Core {
        frame: &'a [u8],
        sample_rate_hz: u32,
        duration_ns: u64,
    },
}

/// Splits a raw Blu-ray `TrueHD` PID buffer (or single PES payload) into
/// individual `TrueHD` Access Units and interleaved `0x0B77` AC-3 core frames.
pub fn split_interleaved_stream(buf: &[u8]) -> Result<Vec<InterleavedAudioUnit<'_>>, TrueHdError> {
    split_units(buf, true)
}

/// Splits one PES payload using its HDMV `stream_id_extension` when present:
/// `0x72` payloads hold only `TrueHD` AUs (no `0x0B77` sniffing, so an AU whose
/// length/timing bytes happen to read `0B 77` is never misrouted), other
/// payloads fall back to [`split_interleaved_stream`].
pub fn split_pes_payload(
    buf: &[u8],
    stream_id_extension: Option<u8>,
) -> Result<Vec<InterleavedAudioUnit<'_>>, TrueHdError> {
    split_units(buf, stream_id_extension != Some(PES_EXTENSION_TRUEHD))
}

fn split_units(buf: &[u8], detect_ac3: bool) -> Result<Vec<InterleavedAudioUnit<'_>>, TrueHdError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        if detect_ac3
            && pos + 2 <= buf.len()
            && buf[pos] == AC3_SYNC_WORD[0]
            && buf[pos + 1] == AC3_SYNC_WORD[1]
        {
            if let Some(info) = parse_ac3_header(&buf[pos..]) {
                if pos + info.frame_size_bytes <= buf.len() {
                    out.push(InterleavedAudioUnit::Ac3Core {
                        frame: &buf[pos..pos + info.frame_size_bytes],
                        sample_rate_hz: info.sample_rate_hz,
                        duration_ns: info.duration_ns,
                    });
                    pos += info.frame_size_bytes;
                    continue;
                }
                if pos == 0 {
                    // Discrete short/synthetic AC-3 PES payload (e.g. 8-byte core stub).
                    out.push(InterleavedAudioUnit::Ac3Core {
                        frame: buf,
                        sample_rate_hz: info.sample_rate_hz,
                        duration_ns: info.duration_ns,
                    });
                    break;
                }
            } else if pos == 0 {
                out.push(InterleavedAudioUnit::Ac3Core {
                    frame: buf,
                    sample_rate_hz: 48_000,
                    duration_ns: sample_timestamp_ns(AC3_SAMPLES_PER_FRAME, 48_000),
                });
                break;
            }
        }

        if pos + 6 > buf.len() {
            return Err(TrueHdError::TruncatedStream { offset: pos });
        }
        let size_words = (usize::from(buf[pos] & 0x0F) << 8) | usize::from(buf[pos + 1]);
        let au_len = size_words * 2;
        if au_len < 6 || pos + au_len > buf.len() {
            return Err(TrueHdError::MalformedAu(format!(
                "invalid TrueHD AU length {au_len} at offset {pos} (remaining {})",
                buf.len() - pos
            )));
        }
        out.push(InterleavedAudioUnit::TrueHdAu(&buf[pos..pos + au_len]));
        pos += au_len;
    }
    Ok(out)
}

/// Processed `TrueHD` Access Unit ready to write as a single unlaced `SimpleBlock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessedTrueHdAu {
    pub data: Vec<u8>,
    pub timestamp_ns: u64,
    /// `true` ONLY on `0xF8726FBA` / `0xF8726FBB` Major Sync AUs.
    pub is_keyframe: bool,
    pub input_timing: u16,
    pub sample_rate_hz: u32,
    pub samples_per_au: u16,
    pub default_duration_ns: u64,
}

/// Processed companion AC-3 core frame split out of the `TrueHD` PID stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessedAc3Frame {
    pub data: Vec<u8>,
    pub timestamp_ns: u64,
    pub sample_rate_hz: u32,
    pub duration_ns: u64,
}

/// Output batch returned by [`TrueHdSeamProcessor`] feed/seam/finish operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrueHdBatchOutput {
    pub truehd_aus: Vec<ProcessedTrueHdAu>,
    pub ac3_frames: Vec<ProcessedAc3Frame>,
    pub pruned_overlap_aus: usize,
    pub last_applied_shift: Option<u16>,
}

/// Stateful `TrueHD` / Atmos seamless-branching processor and AC-3 core splitter.
#[derive(Debug, Clone)]
pub struct TrueHdSeamProcessor {
    sample_rate_hz: u32,
    samples_per_au: u16,
    default_duration_ns: u64,
    num_substreams: usize,
    emitted_sample_idx: u64,
    ac3_sample_idx: u64,
    ac3_sample_rate_hz: u32,
    last_emitted_input_timing: Option<u16>,
    next_output_timing: Option<u16>,
    active_timing_shift: u16,
    pending_seam: bool,
    play_item_end_ns: Option<u64>,
    seam_holdback_aus: usize,
    holdback_queue: VecDeque<Vec<u8>>,
    total_pruned_overlap_aus: usize,
}

impl Default for TrueHdSeamProcessor {
    fn default() -> Self {
        Self::new()
    }
}

impl TrueHdSeamProcessor {
    /// Creates a new processor with zero lookahead delay (immediate emission).
    #[must_use]
    pub fn new() -> Self {
        Self::with_seam_holdback(0)
    }

    /// Creates a processor holding up to `seam_holdback_aus` trailing AUs per
    /// `PlayItem` so trailing minor overlap AUs can be trimmed on
    /// [`Self::begin_next_play_item`] before emission.
    #[must_use]
    pub fn with_seam_holdback(seam_holdback_aus: usize) -> Self {
        Self {
            sample_rate_hz: 48_000,
            samples_per_au: 40,
            default_duration_ns: TRUEHD_48KHZ_DEFAULT_DURATION_NS,
            num_substreams: 1,
            emitted_sample_idx: 0,
            ac3_sample_idx: 0,
            ac3_sample_rate_hz: 48_000,
            last_emitted_input_timing: None,
            next_output_timing: None,
            active_timing_shift: 0,
            pending_seam: false,
            play_item_end_ns: None,
            seam_holdback_aus,
            holdback_queue: VecDeque::with_capacity(seam_holdback_aus + 1),
            total_pruned_overlap_aus: 0,
        }
    }

    /// Sets an optional cumulative end timestamp (in nanoseconds) for the active
    /// `PlayItem`; trailing minor AUs starting at or past this boundary are
    /// pruned automatically (major syncs are never pruned).
    pub fn set_play_item_end_ns(&mut self, end_ns: Option<u64>) {
        self.play_item_end_ns = end_ns;
    }

    /// Returns the total number of overlapping/duplicate minor AUs pruned across
    /// all `PlayItem` seams so far.
    #[must_use]
    pub const fn total_pruned_overlap_aus(&self) -> usize {
        self.total_pruned_overlap_aus
    }

    /// Returns the current detected `TrueHD` sample rate in Hz.
    #[must_use]
    pub const fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    /// Returns the current Matroska `DefaultDuration` in nanoseconds (`833_333`
    /// or `907_029`).
    #[must_use]
    pub const fn default_duration_ns(&self) -> u64 {
        self.default_duration_ns
    }

    /// Returns the cumulative emitted `TrueHD` sample count.
    #[must_use]
    pub const fn emitted_samples(&self) -> u64 {
        self.emitted_sample_idx
    }

    /// Returns the currently active mod-65536 MAT clock shift.
    #[must_use]
    pub const fn active_timing_shift(&self) -> u16 {
        self.active_timing_shift
    }

    /// Feeds raw interleaved Blu-ray `TrueHD` PID bytes (containing `TrueHD` AUs
    /// and/or interleaved `0x0B77` AC-3 core frames).
    pub fn feed_interleaved_bytes(
        &mut self,
        stream: &[u8],
    ) -> Result<TrueHdBatchOutput, TrueHdError> {
        self.feed_pes_payload(stream, None)
    }

    /// Feeds one PES payload from the Blu-ray `TrueHD` PID, routing it by its
    /// HDMV `stream_id_extension` (see [`split_pes_payload`]).
    pub fn feed_pes_payload(
        &mut self,
        stream: &[u8],
        stream_id_extension: Option<u8>,
    ) -> Result<TrueHdBatchOutput, TrueHdError> {
        let units = split_pes_payload(stream, stream_id_extension)?;
        let mut batch = TrueHdBatchOutput::default();
        for unit in units {
            match unit {
                InterleavedAudioUnit::Ac3Core {
                    frame,
                    sample_rate_hz,
                    duration_ns,
                } => {
                    self.ac3_sample_rate_hz = sample_rate_hz;
                    let ts_ns = sample_timestamp_ns(self.ac3_sample_idx, self.ac3_sample_rate_hz);
                    self.ac3_sample_idx += AC3_SAMPLES_PER_FRAME;
                    batch.ac3_frames.push(ProcessedAc3Frame {
                        data: frame.to_vec(),
                        timestamp_ns: ts_ns,
                        sample_rate_hz,
                        duration_ns,
                    });
                }
                InterleavedAudioUnit::TrueHdAu(au) => {
                    self.push_au_inner(au.to_vec(), &mut batch)?;
                }
            }
        }
        Ok(batch)
    }

    /// Feeds a single `TrueHD` Access Unit into the seam processor.
    pub fn push_au(&mut self, au: Vec<u8>) -> Result<TrueHdBatchOutput, TrueHdError> {
        let mut batch = TrueHdBatchOutput::default();
        self.push_au_inner(au, &mut batch)?;
        Ok(batch)
    }

    /// Signals a `PlayItem` seam boundary.
    ///
    /// - Drops up to `prune_trailing_minor_aus` trailing minor overlap AUs held
    ///   in the holdback buffer (stopping immediately if a Major Sync is reached
    ///   — Major Syncs are NEVER dropped).
    /// - Flushes remaining held AUs from the finishing `PlayItem`.
    /// - Arms seam transition so leading minor overlap AUs in the next
    ///   `PlayItem` are pruned and the next `PlayItem`'s first Major Sync
    ///   recomputes the paired mod-65536 clock shift.
    pub fn begin_next_play_item(
        &mut self,
        prune_trailing_minor_aus: usize,
    ) -> Result<TrueHdBatchOutput, TrueHdError> {
        let mut batch = TrueHdBatchOutput::default();
        let mut pruned_here = 0usize;
        while pruned_here < prune_trailing_minor_aus {
            let Some(back) = self.holdback_queue.back() else {
                break;
            };
            if is_major_sync_au(back) {
                // Never drop a Major Sync AU.
                break;
            }
            self.holdback_queue.pop_back();
            pruned_here += 1;
            self.total_pruned_overlap_aus += 1;
            batch.pruned_overlap_aus += 1;
        }

        while let Some(au) = self.holdback_queue.pop_front() {
            self.emit_single_au(au, &mut batch)?;
        }

        self.play_item_end_ns = None;
        self.pending_seam = self.last_emitted_input_timing.is_some();
        Ok(batch)
    }

    /// Flushes any remaining AUs from the holdback queue at end-of-stream.
    pub fn finish(&mut self) -> Result<TrueHdBatchOutput, TrueHdError> {
        let mut batch = TrueHdBatchOutput::default();
        while let Some(au) = self.holdback_queue.pop_front() {
            self.emit_single_au(au, &mut batch)?;
        }
        Ok(batch)
    }

    fn push_au_inner(
        &mut self,
        au: Vec<u8>,
        batch: &mut TrueHdBatchOutput,
    ) -> Result<(), TrueHdError> {
        if self.seam_holdback_aus == 0 {
            self.emit_single_au(au, batch)
        } else {
            self.holdback_queue.push_back(au);
            if self.holdback_queue.len() > self.seam_holdback_aus {
                if let Some(ready) = self.holdback_queue.pop_front() {
                    self.emit_single_au(ready, batch)?;
                }
            }
            Ok(())
        }
    }

    fn emit_single_au(
        &mut self,
        mut au: Vec<u8>,
        batch: &mut TrueHdBatchOutput,
    ) -> Result<(), TrueHdError> {
        if au.len() < 6 {
            return Err(TrueHdError::MalformedAu(format!(
                "TrueHD AU too short ({} bytes)",
                au.len()
            )));
        }

        let is_major = is_major_sync_au(&au);
        if is_major {
            let rate_code = au[8] >> 4;
            let info = rate_info_from_code(rate_code)
                .ok_or(TrueHdError::UnsupportedRateCode { rate_code })?;
            self.sample_rate_hz = info.sample_rate_hz;
            self.samples_per_au = info.samples_per_au;
            self.default_duration_ns = info.default_duration_ns;
            let subs = usize::from(au[20] >> 4);
            if subs > 0 {
                self.num_substreams = subs;
            }
        }

        let raw_in = read_input_timing(&au)
            .ok_or_else(|| TrueHdError::MalformedAu("missing input_timing".to_owned()))?;

        // Prune trailing minor AUs past PlayItem out_time (NEVER prune a major sync).
        if !is_major {
            if let Some(end_ns) = self.play_item_end_ns {
                let next_ts = sample_timestamp_ns(self.emitted_sample_idx, self.sample_rate_hz);
                if next_ts >= end_ns {
                    self.total_pruned_overlap_aus += 1;
                    batch.pruned_overlap_aus += 1;
                    return Ok(());
                }
            }
        }

        // At a PlayItem seam, prune leading minor overlap AUs before the next
        // PlayItem's Major Sync (NEVER prune a major sync).
        if self.pending_seam && !is_major {
            self.total_pruned_overlap_aus += 1;
            batch.pruned_overlap_aus += 1;
            return Ok(());
        }

        if self.pending_seam {
            // First Major Sync of the next PlayItem: choose one shift that makes
            // its output clock continue the previous PlayItem's output clock.
            let raw_out = read_restart_output_timing(&au, self.num_substreams);
            let new_shift = match (
                self.next_output_timing,
                raw_out,
                self.last_emitted_input_timing,
            ) {
                (Some(expected_out), Some(raw_out), _) => Some(expected_out.wrapping_sub(raw_out)),
                (_, _, Some(prev_in)) => Some(
                    prev_in
                        .wrapping_add(self.samples_per_au)
                        .wrapping_sub(raw_in),
                ),
                _ => None,
            };
            if let Some(shift) = new_shift {
                self.active_timing_shift = shift;
                batch.last_applied_shift = Some(shift);
            }
        }
        self.pending_seam = false;

        if self.active_timing_shift != 0 {
            apply_paired_timing_shift(&mut au, self.active_timing_shift, self.num_substreams)?;
        }

        let final_in = read_input_timing(&au)
            .ok_or_else(|| TrueHdError::MalformedAu("missing shifted input_timing".to_owned()))?;
        if let Some(out) = read_restart_output_timing(&au, self.num_substreams) {
            self.next_output_timing = Some(out);
        }
        self.next_output_timing = self
            .next_output_timing
            .map(|out| out.wrapping_add(self.samples_per_au));
        let timestamp_ns = sample_timestamp_ns(self.emitted_sample_idx, self.sample_rate_hz);
        self.emitted_sample_idx += u64::from(self.samples_per_au);
        self.last_emitted_input_timing = Some(final_in);

        batch.truehd_aus.push(ProcessedTrueHdAu {
            data: au,
            timestamp_ns,
            is_keyframe: is_major,
            input_timing: final_in,
            sample_rate_hz: self.sample_rate_hz,
            samples_per_au: self.samples_per_au,
            default_duration_ns: self.default_duration_ns,
        });
        Ok(())
    }
}
