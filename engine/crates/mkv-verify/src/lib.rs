//! Pure-Rust EBML/Matroska and elementary-stream parity verifier.
//!
//! Validates Dolby Vision P7
//! STDL framing & RPU CRC-32, `TrueHD`/Atmos unlaced MAT timing & MLP checksums,
//! forced PGS tracks & EBML `Void` header pruning, LPCM endianness, RFC 9559
//! track flags, and 64-bit `CueClusterPosition` bounds.

#![forbid(unsafe_code)]

mod ebml_reader;
#[cfg(test)]
mod streaming_tests;
mod validators;

use std::fs::File;
use std::io::{Cursor, Read, Seek};
use std::path::Path;

use serde::Serialize;
use thiserror::Error;

use crate::ebml_reader::MatroskaReader;

/// High-level Matroska track kind (`TrackType` element `0x83`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackKind {
    Video,
    Audio,
    Subtitle,
    Other(u64),
}

impl From<u64> for TrackKind {
    fn from(value: u64) -> Self {
        match value {
            1 => Self::Video,
            2 => Self::Audio,
            17 => Self::Subtitle,
            other => Self::Other(other),
        }
    }
}

/// Summary of a parsed Matroska `TrackEntry` and its observed block count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct TrackSummary {
    pub track_number: u64,
    pub track_type: TrackKind,
    pub codec_id: String,
    pub language_bcp47: Option<String>,
    pub flag_default: bool,
    pub flag_forced: bool,
    pub flag_lacing: bool,
    pub flag_commentary: bool,
    pub flag_hearing_impaired: bool,
    pub flag_visual_impaired: bool,
    pub flag_original: bool,
    pub default_duration_ns: Option<u64>,
    pub max_block_addition_id: u64,
    pub block_addition_types: Vec<String>,
    pub block_count: u64,
}

/// Specific container or elementary-stream parity violation detected by the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum VerifyIssue {
    MissingSegmentInfo,
    MissingTracks,
    MissingTimestampScale,
    InvalidTimestampScale {
        scale_ns: u64,
    },
    DualHevcTracks {
        track_numbers: Vec<u64>,
    },
    MissingHvceMapping {
        track_number: u64,
    },
    InvalidDolbyVisionConfig {
        track_number: u64,
        detail: String,
    },
    InvertedElRpuOrder {
        track_number: u64,
        block_index: usize,
    },
    CorruptRpuCrc32 {
        track_number: u64,
        block_index: usize,
        expected: u32,
        actual: u32,
    },
    TrueHdLacingForbidden {
        track_number: u64,
        block_index: Option<usize>,
    },
    TrueHdInvalidDefaultDuration {
        track_number: u64,
        default_duration_ns: Option<u64>,
    },
    TrueHdKeyframeOnMinorAu {
        track_number: u64,
        block_index: usize,
    },
    TrueHdMissingKeyframeOnMajorSync {
        track_number: u64,
        block_index: usize,
    },
    /// A Restart Header `output_timing` does not continue the output clock of
    /// the preceding AUs: AUs are missing (positive delta) or duplicated
    /// (negative delta), or a `PlayItem` seam was joined without re-timing.
    TrueHdOutputTimingGap {
        track_number: u64,
        block_index: usize,
        expected_timing: u16,
        actual_timing: u16,
        delta_samples: i16,
    },
    TrueHdCorruptCheckNibble {
        track_number: u64,
        block_index: usize,
        actual_fold: u8,
    },
    TrueHdCorruptRestartHeaderCrc {
        track_number: u64,
        block_index: usize,
        substream_index: usize,
        expected: u8,
        actual: u8,
    },
    TrueHdCorruptSubstreamParity {
        track_number: u64,
        block_index: usize,
        substream_index: usize,
        expected: u8,
        actual: u8,
    },
    TrueHdCorruptSubstreamCrc {
        track_number: u64,
        block_index: usize,
        substream_index: usize,
        expected: u8,
        actual: u8,
    },
    TrueHdMalformedAu {
        track_number: u64,
        block_index: usize,
        detail: String,
    },
    UnprunedEmptyForcedPgsTrack {
        track_number: u64,
    },
    NonForcedObjectInForcedPgs {
        track_number: u64,
        block_index: usize,
        object_index: usize,
    },
    MalformedPgsSegment {
        track_number: u64,
        block_index: usize,
        detail: String,
    },
    BigEndianLpcm {
        track_number: u64,
    },
    InvalidCueClusterPosition {
        cue_time: u64,
        position: u64,
    },
    IssueLimitReached,
}

/// Verification report returned by [`verify_mkv_bytes`] and [`verify_mkv_file`].
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub passed: bool,
    pub timestamp_scale_ns: Option<u64>,
    pub tracks: Vec<TrackSummary>,
    pub issues: Vec<VerifyIssue>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<(String, String)>,
}

impl VerifyReport {
    /// Serializes this verification report as compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// Fatal container framing or I/O errors that prevent verification.
#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("I/O error reading MKV: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid EBML structure: {0}")]
    InvalidEbml(String),
    #[error("unexpected end of input at byte offset {offset} (needed {needed} more bytes)")]
    UnexpectedEof { offset: usize, needed: usize },
    #[error("missing EBML header element")]
    MissingEbmlHeader,
    #[error("missing Matroska Segment element")]
    MissingSegment,
    #[error("unsupported EBML DocType: {0}")]
    UnsupportedDocType(String),
}

fn format_fourcc(value: u64) -> String {
    if let Ok(v32) = u32::try_from(value) {
        let bytes = v32.to_be_bytes();
        if bytes.iter().all(u8::is_ascii_graphic) {
            return String::from_utf8_lossy(&bytes).into_owned();
        }
    }
    format!("{value:#x}")
}

/// Verifies an in-memory Matroska byte slice against all container and
/// elementary-stream invariants.
pub fn verify_mkv_bytes(bytes: &[u8]) -> Result<VerifyReport, VerifyError> {
    verify_reader(Cursor::new(bytes))
}

fn verify_reader(input: impl Read + Seek) -> Result<VerifyReport, VerifyError> {
    let reader = MatroskaReader::open(input)?;
    let (metadata, validation) = reader.verify_segment()?;
    let (block_counts, issues) = validation.finish(&metadata);

    let tracks = metadata
        .tracks
        .iter()
        .zip(block_counts)
        .map(|(t, block_count)| TrackSummary {
            track_number: t.track_number,
            track_type: TrackKind::from(t.track_type),
            codec_id: t.codec_id.clone(),
            language_bcp47: t.language_bcp47.clone(),
            flag_default: t.flag_default,
            flag_forced: t.flag_forced,
            flag_lacing: t.flag_lacing,
            flag_commentary: t.flag_commentary,
            flag_hearing_impaired: t.flag_hearing_impaired,
            flag_visual_impaired: t.flag_visual_impaired,
            flag_original: t.flag_original,
            default_duration_ns: t.default_duration_ns,
            max_block_addition_id: t.max_block_addition_id,
            block_addition_types: t
                .block_addition_mappings
                .iter()
                .filter_map(|m| m.mapping_type.map(format_fourcc))
                .collect(),
            block_count,
        })
        .collect();

    Ok(VerifyReport {
        passed: issues.is_empty(),
        timestamp_scale_ns: metadata.timestamp_scale_ns,
        tracks,
        issues,
        tags: metadata.tags,
    })
}

/// Verifies an MKV file without buffering the Segment or its collection of blocks.
pub fn verify_mkv_file(path: &Path) -> Result<VerifyReport, VerifyError> {
    verify_reader(File::open(path)?)
}
