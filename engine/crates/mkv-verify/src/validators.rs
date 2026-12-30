//! Independent pure-Rust elementary-stream and container validators for:
//! - Dolby Vision Profile 7 STDL (`dvcC`/`hvcE`, `NAL_UNSPEC63` before
//!   `NAL_UNSPEC62`, per-frame RPU IEEE CRC-32)
//! - `TrueHD` / Atmos unlaced framing, `DefaultDuration`, Restart Header
//!   `output_timing` continuity (no missing or duplicated AUs), AU
//!   `check_nibble`, Restart Header CRC-8, and substream parity + CRC-8
//! - Forced PGS (`S_HDMV/PGS` `FlagForced = 1`) empty-track pruning and
//!   multi-object cropped/uncropped `PCS` forced-bit compliance
//! - Little-endian LPCM (`A_PCM/INT/LIT` vs `A_PCM/INT/BIG`)
//! - 64-bit `CueClusterPosition` bounds and cluster-offset alignment

use std::collections::HashMap;

use crate::ebml_reader::{ParsedCue, ParsedSimpleBlock, ParsedTrack, SegmentMetadata};
use crate::VerifyIssue;

const FOURCC_DVCC: u64 = u32::from_be_bytes(*b"dvcC") as u64;
const FOURCC_DVVC: u64 = u32::from_be_bytes(*b"dvvC") as u64;
const FOURCC_HVCE: u64 = u32::from_be_bytes(*b"hvcE") as u64;

const TRUEHD_MAJOR_SYNC: [u8; 4] = [0xF8, 0x72, 0x6F, 0xBA];
const MLP_MAJOR_SYNC: [u8; 4] = [0xF8, 0x72, 0x6F, 0xBB];

const VALID_TRUEHD_DURATIONS_NS: [u64; 2] = [833_333, 907_029];

// Keep the structured report within the CLI protocol frame limit even if a
// malformed stream produces a new finding for every block.
const MAX_REPORTED_ISSUES: usize = 1024;

struct IssueSink<'a> {
    entries: &'a mut Vec<VerifyIssue>,
    remaining: &'a mut usize,
    truncated: &'a mut bool,
}

impl IssueSink<'_> {
    fn push(&mut self, issue: VerifyIssue) {
        if *self.remaining == 0 {
            *self.truncated = true;
        } else {
            self.entries.push(issue);
            *self.remaining -= 1;
        }
    }
}

enum CodecValidation {
    Hevc { nal_len_size: usize },
    TrueHd(TrueHdTrackState),
    ForcedPgs,
    None,
}

struct TrackValidation {
    codec: CodecValidation,
    block_count: usize,
    issues: Vec<VerifyIssue>,
}

pub struct Validation {
    tracks: Vec<TrackValidation>,
    tracks_by_number: HashMap<u64, Vec<usize>>,
    container_issues: Vec<VerifyIssue>,
    cue_issues: Vec<VerifyIssue>,
    remaining: usize,
    truncated: bool,
}

impl Validation {
    pub fn new(metadata: &SegmentMetadata) -> Self {
        let mut result = Self {
            tracks: Vec::new(),
            tracks_by_number: HashMap::new(),
            container_issues: Vec::new(),
            cue_issues: Vec::new(),
            remaining: MAX_REPORTED_ISSUES,
            truncated: false,
        };

        if !metadata.has_info {
            result
                .container_issues
                .push(VerifyIssue::MissingSegmentInfo);
        }
        if !metadata.has_tracks {
            result.container_issues.push(VerifyIssue::MissingTracks);
        }
        match metadata.timestamp_scale_ns {
            Some(0) => result
                .container_issues
                .push(VerifyIssue::InvalidTimestampScale { scale_ns: 0 }),
            None if metadata.has_info => result
                .container_issues
                .push(VerifyIssue::MissingTimestampScale),
            _ => {}
        }

        let hevc_tracks: Vec<u64> = metadata
            .tracks
            .iter()
            .filter(|track| track.codec_id == "V_MPEGH/ISO/HEVC")
            .map(|track| track.track_number)
            .collect();
        if hevc_tracks.len() > 1 {
            result.container_issues.push(VerifyIssue::DualHevcTracks {
                track_numbers: hevc_tracks,
            });
        }
        result.remaining -= result.container_issues.len();

        for track in &metadata.tracks {
            let mut entries = Vec::new();
            let mut issues = IssueSink {
                entries: &mut entries,
                remaining: &mut result.remaining,
                truncated: &mut result.truncated,
            };
            let codec = match track.codec_id.as_str() {
                "V_MPEGH/ISO/HEVC" => CodecValidation::Hevc {
                    nal_len_size: validate_hevc_track(track, &mut issues),
                },
                "A_TRUEHD" => CodecValidation::TrueHd(validate_truehd_track(track, &mut issues)),
                "S_HDMV/PGS" if track.flag_forced => CodecValidation::ForcedPgs,
                "A_PCM/INT/BIG" => {
                    issues.push(VerifyIssue::BigEndianLpcm {
                        track_number: track.track_number,
                    });
                    CodecValidation::None
                }
                _ => CodecValidation::None,
            };
            result
                .tracks_by_number
                .entry(track.track_number)
                .or_default()
                .push(result.tracks.len());
            result.tracks.push(TrackValidation {
                codec,
                block_count: 0,
                issues: entries,
            });
        }
        result
    }

    pub fn needs_payload(&self, track_number: u64) -> bool {
        self.tracks_by_number
            .get(&track_number)
            .is_some_and(|indices| {
                indices
                    .iter()
                    .any(|&i| !matches!(self.tracks[i].codec, CodecValidation::None))
            })
    }

    pub fn block(&mut self, block: &ParsedSimpleBlock<'_>) {
        let Some(indices) = self.tracks_by_number.get(&block.track_number) else {
            return;
        };
        for &index in indices {
            let track = &mut self.tracks[index];
            let block_index = track.block_count;
            track.block_count += 1;
            let mut issues = IssueSink {
                entries: &mut track.issues,
                remaining: &mut self.remaining,
                truncated: &mut self.truncated,
            };
            match &mut track.codec {
                CodecValidation::Hevc { nal_len_size } => {
                    validate_hevc_block(block, block_index, *nal_len_size, &mut issues);
                }
                CodecValidation::TrueHd(state) => {
                    validate_truehd_block(
                        block.track_number,
                        block_index,
                        block,
                        state,
                        &mut issues,
                    );
                }
                CodecValidation::ForcedPgs => validate_pgs_block(block, block_index, &mut issues),
                CodecValidation::None => {}
            }
        }
    }

    pub fn cue(&mut self, metadata: &SegmentMetadata, cue: ParsedCue) {
        if metadata
            .cluster_positions
            .binary_search(&cue.cue_cluster_position)
            .is_err()
        {
            IssueSink {
                entries: &mut self.cue_issues,
                remaining: &mut self.remaining,
                truncated: &mut self.truncated,
            }
            .push(VerifyIssue::InvalidCueClusterPosition {
                cue_time: cue.cue_time,
                position: cue.cue_cluster_position,
            });
        }
    }

    pub fn finish(mut self, metadata: &SegmentMetadata) -> (Vec<u64>, Vec<VerifyIssue>) {
        let mut counts = Vec::with_capacity(self.tracks.len());
        for (state, track) in self.tracks.into_iter().zip(&metadata.tracks) {
            counts.push(state.block_count as u64);
            self.container_issues.extend(state.issues);
            if state.block_count == 0 && matches!(state.codec, CodecValidation::ForcedPgs) {
                IssueSink {
                    entries: &mut self.container_issues,
                    remaining: &mut self.remaining,
                    truncated: &mut self.truncated,
                }
                .push(VerifyIssue::UnprunedEmptyForcedPgsTrack {
                    track_number: track.track_number,
                });
            }
        }
        self.container_issues.extend(self.cue_issues);
        if self.truncated {
            self.container_issues.push(VerifyIssue::IssueLimitReached);
        }
        (counts, self.container_issues)
    }
}

// ---------------------------------------------------------------------------
// Dolby Vision P7 STDL Validator
// ---------------------------------------------------------------------------

fn validate_hevc_track(track: &ParsedTrack, issues: &mut IssueSink<'_>) -> usize {
    let dv_mapping = track
        .block_addition_mappings
        .iter()
        .find(|m| matches!(m.mapping_type, Some(FOURCC_DVCC | FOURCC_DVVC)));
    let has_hvce = track
        .block_addition_mappings
        .iter()
        .any(|m| m.mapping_type == Some(FOURCC_HVCE));

    if let Some(dv) = dv_mapping {
        if dv.extra_data.len() < 5 {
            issues.push(VerifyIssue::InvalidDolbyVisionConfig {
                track_number: track.track_number,
                detail: format!("dvcC extra_data too short ({} bytes)", dv.extra_data.len()),
            });
        } else {
            let packed = u16::from_be_bytes([dv.extra_data[2], dv.extra_data[3]]);
            let dv_profile = ((packed >> 9) & 0x7F) as u8;
            let rpu_present = ((packed >> 2) & 1) != 0;
            let el_present = ((packed >> 1) & 1) != 0;
            let bl_present = (packed & 1) != 0;

            if dv_profile == 7 {
                if !(bl_present && el_present && rpu_present) {
                    issues.push(VerifyIssue::InvalidDolbyVisionConfig {
                        track_number: track.track_number,
                        detail: format!(
                            "DV P7 STDL requires bl_present/el_present/rpu_present all true (got bl={bl_present}, el={el_present}, rpu={rpu_present})"
                        ),
                    });
                }
                if track.max_block_addition_id < 1 {
                    issues.push(VerifyIssue::InvalidDolbyVisionConfig {
                        track_number: track.track_number,
                        detail: "DV P7 STDL requires MaxBlockAdditionID >= 1".to_owned(),
                    });
                }
                if el_present && !has_hvce {
                    issues.push(VerifyIssue::MissingHvceMapping {
                        track_number: track.track_number,
                    });
                }
            }
        }
    }

    if track.codec_private.len() >= 22 {
        usize::from(track.codec_private[21] & 0x03) + 1
    } else {
        4
    }
}

fn validate_hevc_block(
    block: &ParsedSimpleBlock<'_>,
    block_index: usize,
    nal_len_size: usize,
    issues: &mut IssueSink<'_>,
) {
    let track_number = block.track_number;
    let mut pos = 0usize;
    let data = block.payload;
    let mut seen_el_pos: Option<usize> = None;
    let mut seen_rpu_pos: Option<usize> = None;

    while pos + nal_len_size <= data.len() {
        let mut nal_len = 0usize;
        for i in 0..nal_len_size {
            nal_len = (nal_len << 8) | usize::from(data[pos + i]);
        }
        pos += nal_len_size;
        if nal_len == 0 || pos + nal_len > data.len() {
            break;
        }
        let nal = &data[pos..pos + nal_len];
        let nal_start = pos;
        pos += nal_len;

        if nal.len() < 2 {
            continue;
        }
        let nal_type = (nal[0] >> 1) & 0x3F;
        if nal_type == 63 {
            // NAL_UNSPEC63: Dolby Vision Enhancement Layer
            seen_el_pos.get_or_insert(nal_start);
        } else if nal_type == 62 {
            // NAL_UNSPEC62: Dolby Vision RPU
            seen_rpu_pos.get_or_insert(nal_start);
            validate_rpu_crc32(track_number, block_index, &nal[2..], issues);
        }
    }

    if let (Some(el_pos), Some(rpu_pos)) = (seen_el_pos, seen_rpu_pos) {
        if rpu_pos < el_pos {
            issues.push(VerifyIssue::InvertedElRpuOrder {
                track_number,
                block_index,
            });
        }
    }
}

fn unescape_hevc_rbsp(ebsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ebsp.len());
    let mut zero_run = 0usize;
    for &b in ebsp {
        if zero_run >= 2 && b == 0x03 {
            zero_run = 0;
            continue;
        }
        out.push(b);
        if b == 0 {
            zero_run += 1;
        } else {
            zero_run = 0;
        }
    }
    out
}

fn mpeg2_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn validate_rpu_crc32(
    track_number: u64,
    block_index: usize,
    ebsp: &[u8],
    issues: &mut IssueSink<'_>,
) {
    let rbsp = unescape_hevc_rbsp(ebsp);
    if rbsp.len() < 5 {
        issues.push(VerifyIssue::CorruptRpuCrc32 {
            track_number,
            block_index,
            expected: 0,
            actual: 0,
        });
        return;
    }

    // Primary check: trailing 4-byte big-endian IEEE CRC-32 over RPU payload.
    let split = rbsp.len() - 4;
    let actual_ieee = u32::from_be_bytes(rbsp[split..].try_into().unwrap());
    let expected_ieee = crc32fast::hash(&rbsp[..split]);
    if actual_ieee == expected_ieee {
        return;
    }

    // Compatibility check for real retail disc RPUs ending with 0x80 stop byte
    // (optionally followed by H.265 trailing_zero_8bits 0x00 padding) and using
    // MPEG-2 CRC-32 over trimmed[1..len-5].
    let trimmed_len = rbsp
        .iter()
        .rposition(|&b| b != 0x00)
        .map_or(0, |last_nonzero| last_nonzero + 1);
    let trimmed = &rbsp[..trimmed_len];
    if trimmed.len() >= 6 && trimmed[0] == 0x19 && trimmed[trimmed.len() - 1] == 0x80 {
        let crc_start = trimmed.len() - 5;
        let actual_mpeg2 =
            u32::from_be_bytes(trimmed[crc_start..crc_start + 4].try_into().unwrap());
        let expected_mpeg2 = mpeg2_crc32(&trimmed[1..crc_start]);
        if actual_mpeg2 == expected_mpeg2 {
            return;
        }
    }

    issues.push(VerifyIssue::CorruptRpuCrc32 {
        track_number,
        block_index,
        expected: expected_ieee,
        actual: actual_ieee,
    });
}

// ---------------------------------------------------------------------------
// TrueHD / Atmos MAT & MLP Validator
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    const fn remaining_bits(&self) -> usize {
        (self.data.len() * 8).saturating_sub(self.bit_pos)
    }

    fn read_bits(&mut self, count: usize) -> Option<u32> {
        if count > 32 || self.remaining_bits() < count {
            return None;
        }
        let mut val = 0u32;
        for _ in 0..count {
            let byte = self.data[self.bit_pos / 8];
            let bit = u32::from((byte >> (7 - (self.bit_pos % 8))) & 1);
            val = (val << 1) | bit;
            self.bit_pos += 1;
        }
        Some(val)
    }

    fn skip_bits(&mut self, count: usize) -> Option<()> {
        if self.remaining_bits() < count {
            return None;
        }
        self.bit_pos += count;
        Some(())
    }
}

fn verify_restart_crc8(buf: &[u8], start_bit: usize, bit_count: usize) -> u8 {
    let mut crc = 0x00u8;
    for offset in 0..bit_count {
        let bit_pos = start_bit + offset;
        let bit = (buf[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1;
        let carry = (crc & 0x80) != 0;
        crc = (crc << 1) | bit;
        if carry {
            crc ^= 0x1D;
        }
    }
    crc
}

fn verify_substream_parity(payload: &[u8]) -> u8 {
    let mut acc = 0u8;
    for &b in payload {
        acc ^= b;
    }
    acc ^ 0xA9
}

fn verify_substream_crc8(payload: &[u8]) -> u8 {
    let mut crc = 0xA2u8;
    for &byte in payload {
        for bit_idx in (0..8).rev() {
            let bit = (byte >> bit_idx) & 1;
            let carry = (crc & 0x80) != 0;
            crc = (crc << 1) | bit;
            if carry {
                crc ^= 0x63;
            }
        }
    }
    crc
}

fn samples_per_au_from_rate_code(rate_code: u8) -> Option<u16> {
    match rate_code {
        0 | 8 => Some(40),
        1 | 9 => Some(80),
        2 | 10 => Some(160),
        _ => None,
    }
}

struct TrueHdTrackState {
    num_substreams: Option<usize>,
    samples_per_au: u16,
    /// Output clock expected at the next AU: the last Restart Header
    /// `output_timing` plus `samples_per_au` per AU since. `input_timing` is
    /// the encoder's FIFO arrival time and legitimately jitters, so only the
    /// output clock identifies a missing or duplicated AU.
    next_output_timing: Option<u16>,
}

fn validate_truehd_track(track: &ParsedTrack, issues: &mut IssueSink<'_>) -> TrueHdTrackState {
    if track.flag_lacing {
        issues.push(VerifyIssue::TrueHdLacingForbidden {
            track_number: track.track_number,
            block_index: None,
        });
    }

    match track.default_duration_ns {
        Some(dur) if VALID_TRUEHD_DURATIONS_NS.contains(&dur) => {}
        other => {
            issues.push(VerifyIssue::TrueHdInvalidDefaultDuration {
                track_number: track.track_number,
                default_duration_ns: other,
            });
        }
    }

    TrueHdTrackState {
        num_substreams: None,
        samples_per_au: 40,
        next_output_timing: None,
    }
}

fn validate_truehd_block(
    track_number: u64,
    block_index: usize,
    block: &ParsedSimpleBlock<'_>,
    state: &mut TrueHdTrackState,
    issues: &mut IssueSink<'_>,
) {
    if block.lacing_code() != 0 {
        issues.push(VerifyIssue::TrueHdLacingForbidden {
            track_number,
            block_index: Some(block_index),
        });
        state.next_output_timing = None;
        return;
    }

    let au = block.payload;
    if au.len() < 6 {
        issues.push(VerifyIssue::TrueHdMalformedAu {
            track_number,
            block_index,
            detail: format!("AU too short ({} bytes)", au.len()),
        });
        state.next_output_timing = None;
        return;
    }

    let size_words = (usize::from(au[0] & 0x0F) << 8) | usize::from(au[1]);
    let au_byte_len = size_words * 2;
    if au_byte_len < au.len() && au_byte_len >= 6 {
        // Multiple AUs concatenated into a single SimpleBlock violates 1 AU / SimpleBlock.
        issues.push(VerifyIssue::TrueHdLacingForbidden {
            track_number,
            block_index: Some(block_index),
        });
        state.next_output_timing = None;
        return;
    }
    if au_byte_len != au.len() {
        issues.push(VerifyIssue::TrueHdMalformedAu {
            track_number,
            block_index,
            detail: format!(
                "AU header declares {au_byte_len} bytes but SimpleBlock has {} bytes",
                au.len()
            ),
        });
        state.next_output_timing = None;
        return;
    }

    let is_major_sync =
        au.len() >= 32 && (au[4..8] == TRUEHD_MAJOR_SYNC || au[4..8] == MLP_MAJOR_SYNC);

    if is_major_sync {
        if !block.is_keyframe() {
            issues.push(VerifyIssue::TrueHdMissingKeyframeOnMajorSync {
                track_number,
                block_index,
            });
        }
        if let Some(spa) = samples_per_au_from_rate_code(au[8] >> 4) {
            state.samples_per_au = spa;
        }
        let subs = usize::from(au[20] >> 4);
        if subs > 0 {
            state.num_substreams = Some(subs);
        }
    } else if block.is_keyframe() {
        issues.push(VerifyIssue::TrueHdKeyframeOnMinorAu {
            track_number,
            block_index,
        });
    }

    let restart_output_timing =
        validate_truehd_substreams(track_number, block_index, au, is_major_sync, state, issues);
    if let Some(actual_timing) = restart_output_timing {
        if let Some(expected_timing) = state.next_output_timing {
            if actual_timing != expected_timing {
                issues.push(VerifyIssue::TrueHdOutputTimingGap {
                    track_number,
                    block_index,
                    expected_timing,
                    actual_timing,
                    delta_samples: actual_timing.wrapping_sub(expected_timing).cast_signed(),
                });
            }
        }
        state.next_output_timing = Some(actual_timing);
    }
    state.next_output_timing = state
        .next_output_timing
        .map(|timing| timing.wrapping_add(state.samples_per_au));
}

struct SubstreamDirEntry {
    restart_nonexistent: bool,
    crc_present: bool,
    end_ptr_bytes: usize,
}

fn parse_substream_directory(
    track_number: u64,
    block_index: usize,
    au: &[u8],
    dir_start: usize,
    subs_count: usize,
    issues: &mut IssueSink<'_>,
) -> Option<(usize, Vec<SubstreamDirEntry>)> {
    let mut dir_pos = dir_start;
    let mut sub_entries = Vec::with_capacity(subs_count);
    for _ in 0..subs_count {
        if dir_pos + 2 > au.len() {
            issues.push(VerifyIssue::TrueHdMalformedAu {
                track_number,
                block_index,
                detail: "substream directory truncated".to_owned(),
            });
            return None;
        }
        let word = u16::from_be_bytes([au[dir_pos], au[dir_pos + 1]]);
        dir_pos += 2;
        let extra_word = (word & 0x8000) != 0;
        let restart_nonexistent = (word & 0x4000) != 0;
        let crc_present = (word & 0x2000) != 0;
        let end_ptr_bytes = usize::from(word & 0x0FFF) * 2;
        if extra_word {
            if dir_pos + 2 > au.len() {
                issues.push(VerifyIssue::TrueHdMalformedAu {
                    track_number,
                    block_index,
                    detail: "extra substream word truncated".to_owned(),
                });
                return None;
            }
            dir_pos += 2;
        }
        sub_entries.push(SubstreamDirEntry {
            restart_nonexistent,
            crc_present,
            end_ptr_bytes,
        });
    }
    Some((dir_pos, sub_entries))
}

/// Byte offset of the substream directory in a major-sync AU: 32 plus the
/// optional extension block that object-audio (Atmos) streams carry — flagged
/// by `AU[29] & 1` and sized as a 2-byte header plus `AU[30] >> 4` 16-bit words.
fn major_sync_directory_start(au: &[u8]) -> usize {
    if au[4..8] == TRUEHD_MAJOR_SYNC && au[29] & 1 != 0 {
        34 + usize::from(au[30] >> 4) * 2
    } else {
        32
    }
}

/// Validates the substream directory and checksums, returning the first
/// Restart Header `output_timing` found in the AU.
fn validate_truehd_substreams(
    track_number: u64,
    block_index: usize,
    au: &[u8],
    is_major_sync: bool,
    state: &TrueHdTrackState,
    issues: &mut IssueSink<'_>,
) -> Option<u16> {
    let dir_start = if is_major_sync {
        major_sync_directory_start(au)
    } else {
        4
    };
    let subs_count = state.num_substreams.unwrap_or(1);
    let (dir_pos, sub_entries) =
        parse_substream_directory(track_number, block_index, au, dir_start, subs_count, issues)?;

    // Validate AU check_nibble across AU[0..4] and Substream Directory.
    let mut xor_byte = au[0] ^ au[1] ^ au[2] ^ au[3];
    for &b in &au[dir_start..dir_pos] {
        xor_byte ^= b;
    }
    let fold = ((xor_byte >> 4) ^ xor_byte) & 0x0F;
    if fold != 0x0F {
        issues.push(VerifyIssue::TrueHdCorruptCheckNibble {
            track_number,
            block_index,
            actual_fold: fold,
        });
    }

    let sub_base = dir_pos;
    let mut prev_end = 0usize;
    let mut output_timing = None;
    for (sub_idx, entry) in sub_entries.iter().enumerate() {
        let end_bytes = entry.end_ptr_bytes;
        if end_bytes < prev_end || sub_base + end_bytes > au.len() {
            issues.push(VerifyIssue::TrueHdMalformedAu {
                track_number,
                block_index,
                detail: format!(
                    "substream {sub_idx} end_ptr {end_bytes} out of bounds (prev={prev_end}, avail={})",
                    au.len().saturating_sub(sub_base)
                ),
            });
            break;
        }
        let sub = &au[sub_base + prev_end..sub_base + end_bytes];
        prev_end = end_bytes;

        let sub_payload = if entry.crc_present {
            if sub.len() < 2 {
                issues.push(VerifyIssue::TrueHdMalformedAu {
                    track_number,
                    block_index,
                    detail: format!("substream {sub_idx} shorter than 2-byte CRC footer"),
                });
                continue;
            }
            let payload = &sub[..sub.len() - 2];
            let actual_parity = sub[sub.len() - 2];
            let actual_crc = sub[sub.len() - 1];
            let expected_parity = verify_substream_parity(payload);
            if actual_parity != expected_parity {
                issues.push(VerifyIssue::TrueHdCorruptSubstreamParity {
                    track_number,
                    block_index,
                    substream_index: sub_idx,
                    expected: expected_parity,
                    actual: actual_parity,
                });
            }
            let expected_crc = verify_substream_crc8(payload);
            if actual_crc != expected_crc {
                issues.push(VerifyIssue::TrueHdCorruptSubstreamCrc {
                    track_number,
                    block_index,
                    substream_index: sub_idx,
                    expected: expected_crc,
                    actual: actual_crc,
                });
            }
            payload
        } else {
            sub
        };

        if !entry.restart_nonexistent {
            let timing =
                validate_restart_header(track_number, block_index, sub_idx, sub_payload, issues);
            output_timing = output_timing.or(timing);
        }
    }
    output_timing
}

/// Validates a Restart Header's sync and CRC-8, returning its `output_timing`.
fn validate_restart_header(
    track_number: u64,
    block_index: usize,
    substream_index: usize,
    sub_payload: &[u8],
    issues: &mut IssueSink<'_>,
) -> Option<u16> {
    let mut br = BitReader::new(sub_payload);
    if br.read_bits(1)? == 0 || br.read_bits(1)? == 0 {
        return None;
    }
    let restart_start_bit = br.bit_pos; // 2
    let Some(sync_word) = br.read_bits(14) else {
        issues.push(VerifyIssue::TrueHdMalformedAu {
            track_number,
            block_index,
            detail: "truncated Restart Header sync".to_owned(),
        });
        return None;
    };
    if sync_word != 0x31EA && sync_word != 0x31EB && sync_word != 0x31EC {
        issues.push(VerifyIssue::TrueHdMalformedAu {
            track_number,
            block_index,
            detail: format!("unexpected Restart Header sync {sync_word:#06x}"),
        });
        return None;
    }
    let Some(output_timing_u32) = br.read_bits(16) else {
        issues.push(VerifyIssue::TrueHdMalformedAu {
            track_number,
            block_index,
            detail: "truncated Restart Header output_timing".to_owned(),
        });
        return None;
    };
    let output_timing = output_timing_u32 as u16;

    // min_chan(4), max_chan(4), max_matrix_chan(4), noise_shift(4)
    let _min_ch = br.read_bits(4)?;
    let _max_ch = br.read_bits(4)?;
    let max_matrix_chan = br.read_bits(4)?;
    // noise_shift(4) + noise_gen_seed(23) + reserved(19) + data_check_present(1)
    // + lossless_check(8) + reserved(16) + 6 * (max_matrix_chan + 1)
    let skip_count = 4 + 23 + 19 + 1 + 8 + 16 + 6 * (max_matrix_chan as usize + 1);
    if br.skip_bits(skip_count).is_none() {
        issues.push(VerifyIssue::TrueHdMalformedAu {
            track_number,
            block_index,
            detail: "truncated Restart Header body".to_owned(),
        });
        return None;
    }
    let restart_bit_len = br.bit_pos - restart_start_bit;
    let Some(actual_crc_u32) = br.read_bits(8) else {
        issues.push(VerifyIssue::TrueHdMalformedAu {
            track_number,
            block_index,
            detail: "truncated Restart Header CRC-8".to_owned(),
        });
        return None;
    };
    let actual_crc = actual_crc_u32 as u8;
    let expected_crc = verify_restart_crc8(sub_payload, restart_start_bit, restart_bit_len);
    if actual_crc != expected_crc {
        issues.push(VerifyIssue::TrueHdCorruptRestartHeaderCrc {
            track_number,
            block_index,
            substream_index,
            expected: expected_crc,
            actual: actual_crc,
        });
    }

    Some(output_timing)
}

// ---------------------------------------------------------------------------
// Forced PGS Validator
// ---------------------------------------------------------------------------

fn validate_pgs_block(
    block: &ParsedSimpleBlock<'_>,
    block_index: usize,
    issues: &mut IssueSink<'_>,
) {
    let track_number = block.track_number;
    let data = block.payload;
    let mut pos = 0usize;
    while pos + 3 <= data.len() {
        let seg_type = data[pos];
        let seg_len = usize::from(u16::from_be_bytes([data[pos + 1], data[pos + 2]]));
        pos += 3;
        if pos + seg_len > data.len() {
            issues.push(VerifyIssue::MalformedPgsSegment {
                track_number,
                block_index,
                detail: format!("PGS segment {seg_type:#04x} length {seg_len} exceeds block"),
            });
            break;
        }
        let payload = &data[pos..pos + seg_len];
        pos += seg_len;

        if seg_type == 0x16 {
            // Presentation Composition Segment (PCS).
            if payload.len() < 11 {
                issues.push(VerifyIssue::MalformedPgsSegment {
                    track_number,
                    block_index,
                    detail: format!("PCS payload too short ({} bytes)", payload.len()),
                });
                continue;
            }
            let num_objects = usize::from(payload[10]);
            let mut obj_pos = 11usize;
            for obj_idx in 0..num_objects {
                if obj_pos + 8 > payload.len() {
                    issues.push(VerifyIssue::MalformedPgsSegment {
                        track_number,
                        block_index,
                        detail: format!("PCS object {obj_idx} truncated at offset {obj_pos}"),
                    });
                    break;
                }
                let flags = payload[obj_pos + 3];
                let cropped = (flags & 0x80) != 0;
                let forced = (flags & 0x40) != 0;
                let obj_len = if cropped { 16 } else { 8 };
                if obj_pos + obj_len > payload.len() {
                    issues.push(VerifyIssue::MalformedPgsSegment {
                        track_number,
                        block_index,
                        detail: format!(
                            "cropped PCS object {obj_idx} truncated at offset {obj_pos}"
                        ),
                    });
                    break;
                }
                if !forced {
                    issues.push(VerifyIssue::NonForcedObjectInForcedPgs {
                        track_number,
                        block_index,
                        object_index: obj_idx,
                    });
                }
                obj_pos += obj_len;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retail_rpu_crc_validator_trims_trailing_zero_padding_after_stop_byte() {
        let payload = [0x08u8, 0x09, 0x01, 0x00, 0x00, 0x02, 0xAA];
        let crc = mpeg2_crc32(&payload).to_be_bytes();
        let mut ebsp = Vec::with_capacity(1 + payload.len() + 4 + 2);
        ebsp.push(0x19);
        ebsp.extend_from_slice(&payload);
        ebsp.extend_from_slice(&crc);
        ebsp.push(0x80);
        ebsp.push(0x00);

        let mut ok_issues = Vec::new();
        let mut remaining = 16;
        let mut truncated = false;
        let mut sink = IssueSink {
            entries: &mut ok_issues,
            remaining: &mut remaining,
            truncated: &mut truncated,
        };
        validate_rpu_crc32(1, 0, &ebsp, &mut sink);
        assert_eq!(ok_issues, Vec::<VerifyIssue>::new());

        let mut bad = ebsp;
        bad[1] ^= 0x01;
        let mut err_issues = Vec::new();
        let mut err_remaining = 16;
        let mut err_truncated = false;
        let mut err_sink = IssueSink {
            entries: &mut err_issues,
            remaining: &mut err_remaining,
            truncated: &mut err_truncated,
        };
        validate_rpu_crc32(1, 0, &bad, &mut err_sink);
        assert!(matches!(
            err_issues.as_slice(),
            [VerifyIssue::CorruptRpuCrc32 { .. }]
        ));
    }
}
