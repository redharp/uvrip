//! Production pure-Rust EBML (RFC 8794) and Matroska (RFC 9559) element writer.
//!
//! Provides exact VINT encoding, arbitrary-length EBML `Void` (`0xEC`) framing
//! (`>= 2` bytes, lifting the 128-byte 1-byte-VINT ceiling for in-place header
//! pruning), RFC 9559 track flags, `BlockAdditionMapping`, `Chapters`, `Cluster`
//! / `SimpleBlock`, `SeekHead`, and 64-bit `CueClusterPosition` `Cues`.

use thiserror::Error;

/// Default Matroska `TimestampScale` in nanoseconds (0.1 ms = 100,000 ns).
pub const DEFAULT_TIMESTAMP_SCALE_NS: u64 = 100_000;

/// Maximum unsigned value encodable in an 8-byte EBML VINT data size
/// (`2^56 - 2`; `2^56 - 1` is reserved for unknown size).
pub const MAX_VINT_DATA_SIZE: u64 = (1u64 << 56) - 2;

/// EBML / Matroska element IDs (RFC 8794 and RFC 9559).
pub mod id {
    pub const EBML: &[u8] = &[0x1A, 0x45, 0xDF, 0xA3];
    pub const EBML_VERSION: &[u8] = &[0x42, 0x86];
    pub const EBML_READ_VERSION: &[u8] = &[0x42, 0xF7];
    pub const EBML_MAX_ID_LENGTH: &[u8] = &[0x42, 0xF2];
    pub const EBML_MAX_SIZE_LENGTH: &[u8] = &[0x42, 0xF3];
    pub const DOC_TYPE: &[u8] = &[0x42, 0x82];
    pub const DOC_TYPE_VERSION: &[u8] = &[0x42, 0x87];
    pub const DOC_TYPE_READ_VERSION: &[u8] = &[0x42, 0x85];

    pub const VOID: &[u8] = &[0xEC];

    pub const SEGMENT: &[u8] = &[0x18, 0x53, 0x80, 0x67];

    pub const SEEK_HEAD: &[u8] = &[0x11, 0x4D, 0x9B, 0x74];
    pub const SEEK: &[u8] = &[0x4D, 0xBB];
    pub const SEEK_ID: &[u8] = &[0x53, 0xAB];
    pub const SEEK_POSITION: &[u8] = &[0x53, 0xAC];

    pub const INFO: &[u8] = &[0x15, 0x49, 0xA9, 0x66];
    pub const SEGMENT_UUID: &[u8] = &[0x73, 0xA4];
    pub const TIMESTAMP_SCALE: &[u8] = &[0x2A, 0xD7, 0xB1];
    pub const DURATION: &[u8] = &[0x44, 0x89];
    pub const TITLE: &[u8] = &[0x7B, 0xA9];
    pub const MUXING_APP: &[u8] = &[0x4D, 0x80];
    pub const WRITING_APP: &[u8] = &[0x57, 0x41];

    pub const TRACKS: &[u8] = &[0x16, 0x54, 0xAE, 0x6B];
    pub const TRACK_ENTRY: &[u8] = &[0xAE];
    pub const TRACK_NUMBER: &[u8] = &[0xD7];
    pub const TRACK_UID: &[u8] = &[0x73, 0xC5];
    pub const TRACK_TYPE: &[u8] = &[0x83];
    pub const FLAG_ENABLED: &[u8] = &[0xB9];
    pub const FLAG_DEFAULT: &[u8] = &[0x88];
    pub const FLAG_FORCED: &[u8] = &[0x55, 0xAA];
    pub const FLAG_HEARING_IMPAIRED: &[u8] = &[0x55, 0xAB];
    pub const FLAG_VISUAL_IMPAIRED: &[u8] = &[0x55, 0xAC];
    pub const FLAG_TEXT_DESCRIPTIONS: &[u8] = &[0x55, 0xAD];
    pub const FLAG_ORIGINAL: &[u8] = &[0x55, 0xAE];
    pub const FLAG_COMMENTARY: &[u8] = &[0x55, 0xAF];
    pub const FLAG_LACING: &[u8] = &[0x9C];
    pub const DEFAULT_DURATION: &[u8] = &[0x23, 0xE3, 0x83];
    pub const MAX_BLOCK_ADDITION_ID: &[u8] = &[0x55, 0xEE];
    pub const NAME: &[u8] = &[0x53, 0x6E];
    pub const LANGUAGE: &[u8] = &[0x22, 0xB5, 0x9C];
    pub const LANGUAGE_BCP47: &[u8] = &[0x22, 0xB5, 0x9D];
    pub const CODEC_ID: &[u8] = &[0x86];
    pub const CODEC_PRIVATE: &[u8] = &[0x63, 0xA2];
    pub const CODEC_DELAY: &[u8] = &[0x56, 0xAA];
    pub const SEEK_PRE_ROLL: &[u8] = &[0x56, 0xBB];

    pub const VIDEO: &[u8] = &[0xE0];
    pub const PIXEL_WIDTH: &[u8] = &[0xB0];
    pub const PIXEL_HEIGHT: &[u8] = &[0xBA];
    pub const DISPLAY_WIDTH: &[u8] = &[0x54, 0xB0];
    pub const DISPLAY_HEIGHT: &[u8] = &[0x54, 0xBA];

    pub const AUDIO: &[u8] = &[0xE1];
    pub const SAMPLING_FREQUENCY: &[u8] = &[0xB5];
    pub const OUTPUT_SAMPLING_FREQUENCY: &[u8] = &[0x78, 0xB5];
    pub const CHANNELS: &[u8] = &[0x9F];
    pub const BIT_DEPTH: &[u8] = &[0x62, 0x64];

    pub const BLOCK_ADDITION_MAPPING: &[u8] = &[0x41, 0xE4];
    pub const BLOCK_ADD_ID_VALUE: &[u8] = &[0x41, 0xF0];
    pub const BLOCK_ADD_ID_NAME: &[u8] = &[0x41, 0xA4];
    pub const BLOCK_ADD_ID_TYPE: &[u8] = &[0x41, 0xE7];
    pub const BLOCK_ADD_ID_EXTRA_DATA: &[u8] = &[0x41, 0xED];

    pub const CLUSTER: &[u8] = &[0x1F, 0x43, 0xB6, 0x75];
    pub const TIMESTAMP: &[u8] = &[0xE7];
    pub const SIMPLE_BLOCK: &[u8] = &[0xA3];

    pub const CUES: &[u8] = &[0x1C, 0x53, 0xBB, 0x6B];
    pub const CUE_POINT: &[u8] = &[0xBB];
    pub const CUE_TIME: &[u8] = &[0xB3];
    pub const CUE_TRACK_POSITIONS: &[u8] = &[0xB7];
    pub const CUE_TRACK: &[u8] = &[0xF7];
    pub const CUE_CLUSTER_POSITION: &[u8] = &[0xF1];
    pub const CUE_RELATIVE_POSITION: &[u8] = &[0xF0];

    pub const CHAPTERS: &[u8] = &[0x10, 0x43, 0xA7, 0x70];
    pub const EDITION_ENTRY: &[u8] = &[0x45, 0xB9];
    pub const EDITION_UID: &[u8] = &[0x45, 0xBC];
    pub const EDITION_FLAG_HIDDEN: &[u8] = &[0x45, 0xBD];
    pub const EDITION_FLAG_DEFAULT: &[u8] = &[0x45, 0xDB];
    pub const CHAPTER_ATOM: &[u8] = &[0xB6];
    pub const CHAPTER_UID: &[u8] = &[0x73, 0xC4];
    pub const CHAPTER_TIME_START: &[u8] = &[0x91];
    pub const CHAPTER_TIME_END: &[u8] = &[0x92];
    pub const CHAPTER_FLAG_HIDDEN: &[u8] = &[0x98];
    pub const CHAPTER_DISPLAY: &[u8] = &[0x80];
    pub const CHAP_STRING: &[u8] = &[0x85];
    pub const CHAP_LANGUAGE: &[u8] = &[0x43, 0x7C];
    pub const CHAP_LANGUAGE_BCP47: &[u8] = &[0x43, 0x7D];

    pub const TAGS: &[u8] = &[0x12, 0x54, 0xC3, 0x67];
    pub const TAG: &[u8] = &[0x73, 0x73];
    pub const TARGETS: &[u8] = &[0x63, 0xC0];
    pub const TARGET_TYPE_VALUE: &[u8] = &[0x68, 0xCA];
    pub const TARGET_TYPE: &[u8] = &[0x63, 0xCA];
    pub const SIMPLE_TAG: &[u8] = &[0x67, 0xC8];
    pub const TAG_NAME: &[u8] = &[0x45, 0xA3];
    pub const TAG_LANGUAGE: &[u8] = &[0x44, 0x7A];
    pub const TAG_LANGUAGE_BCP47: &[u8] = &[0x44, 0x7B];
    pub const TAG_DEFAULT: &[u8] = &[0x44, 0x84];
    pub const TAG_STRING: &[u8] = &[0x44, 0x87];
}

/// Errors returned by EBML encoding primitives.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EbmlError {
    #[error("EBML VINT width {width} must be in 1..=8")]
    InvalidVintWidth { width: u8 },
    #[error("EBML VINT value {value} exceeds width {width} capacity {max}")]
    VintOverflow { value: u64, width: u8, max: u64 },
    #[error("EBML element ID {id:#x} is not a valid 1..=4 byte VINT")]
    InvalidElementId { id: u32 },
    #[error("EBML Void element requires at least 2 bytes (got {len})")]
    VoidTooSmall { len: usize },
    #[error("EBML Void length {len} exceeds 8-byte VINT maximum")]
    VoidTooLarge { len: usize },
}

/// Matroska `TrackType` (`0x83`) values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum TrackType {
    Video = 1,
    Audio = 2,
    Subtitle = 17,
}

/// `SimpleBlock` lacing mode bits (`(flags >> 1) & 0x03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LacingMode {
    None = 0x00,
    Xiph = 0x02,
    FixedSize = 0x04,
    Ebml = 0x06,
}

/// Returns the minimal VINT byte width (`1..=8`) required to encode `value`
/// without colliding with the reserved all-ones unknown-size marker.
pub fn vint_size_width(value: u64) -> Result<u8, EbmlError> {
    for width in 1u8..=8 {
        let max = (1u64 << (7 * u32::from(width))) - 2;
        if value <= max {
            return Ok(width);
        }
    }
    Err(EbmlError::VintOverflow {
        value,
        width: 8,
        max: MAX_VINT_DATA_SIZE,
    })
}

/// Encodes a 1..=4 byte EBML element ID from its canonical big-endian integer value.
pub fn write_element_id(out: &mut Vec<u8>, element_id: u32) -> Result<(), EbmlError> {
    let bytes = element_id.to_be_bytes();
    let first_nz = bytes
        .iter()
        .position(|&b| b != 0)
        .ok_or(EbmlError::InvalidElementId { id: element_id })?;
    let slice = &bytes[first_nz..];
    let width = slice.len();
    let marker_width = (slice[0].leading_zeros() as usize) + 1;
    if marker_width != width {
        return Err(EbmlError::InvalidElementId { id: element_id });
    }
    out.extend_from_slice(slice);
    Ok(())
}

/// Writes an unsigned integer as a minimal-width EBML VINT data size (`1..=8` bytes).
pub fn write_vint_size(out: &mut Vec<u8>, value: u64) -> Result<(), EbmlError> {
    let width = vint_size_width(value)?;
    write_vint_size_fixed(out, value, width)
}

/// Writes an unsigned integer as an EBML VINT data size of exact byte width (`1..=8`).
pub fn write_vint_size_fixed(out: &mut Vec<u8>, value: u64, width: u8) -> Result<(), EbmlError> {
    if !(1..=8).contains(&width) {
        return Err(EbmlError::InvalidVintWidth { width });
    }
    let max = (1u64 << (7 * u32::from(width))) - 2;
    if value > max {
        return Err(EbmlError::VintOverflow { value, width, max });
    }
    let marker = 1u64 << (7 * u32::from(width));
    let encoded = marker | value;
    let be = encoded.to_be_bytes();
    out.extend_from_slice(&be[8 - usize::from(width)..]);
    Ok(())
}

/// Returns the reserved EBML "unknown size" all-ones VINT of exact byte width (`1..=8`).
pub fn encode_vint_unknown(width: u8) -> Result<Vec<u8>, EbmlError> {
    if !(1..=8).contains(&width) {
        return Err(EbmlError::InvalidVintWidth { width });
    }
    let marker = 1u64 << (7 * u32::from(width));
    let all_ones = marker - 1;
    let be = (marker | all_ones).to_be_bytes();
    Ok(be[8 - usize::from(width)..].to_vec())
}

/// Encodes an unsigned integer in minimal big-endian bytes (`1..=8`).
#[must_use]
pub fn encode_uint(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let be = value.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
    be[first_nz..].to_vec()
}

/// Encodes a signed integer in minimal RFC 8794 two's-complement big-endian bytes (`1..=8`).
#[must_use]
pub fn encode_sint(value: i64) -> Vec<u8> {
    let be = value.to_be_bytes();
    let mut start = 0usize;
    while start < 7 {
        let cur = be[start];
        let next = be[start + 1];
        let redundant_pos = cur == 0x00 && (next & 0x80) == 0;
        let redundant_neg = cur == 0xFF && (next & 0x80) != 0;
        if redundant_pos || redundant_neg {
            start += 1;
        } else {
            break;
        }
    }
    be[start..].to_vec()
}

/// Writes an arbitrary raw EBML element (`element_id || vint(payload.len()) || payload`).
pub fn write_element(
    out: &mut Vec<u8>,
    element_id: &[u8],
    payload: &[u8],
) -> Result<(), EbmlError> {
    out.extend_from_slice(element_id);
    write_vint_size(out, payload.len() as u64)?;
    out.extend_from_slice(payload);
    Ok(())
}

/// Writes an unsigned integer element using minimal big-endian representation.
pub fn write_uint(out: &mut Vec<u8>, element_id: &[u8], value: u64) -> Result<(), EbmlError> {
    let bytes = encode_uint(value);
    write_element(out, element_id, &bytes)
}

/// Writes a fixed 8-byte unsigned integer element (ideal for in-place patched
/// `SeekPosition` and 64-bit `CueClusterPosition`).
pub fn write_uint_u64_fixed(
    out: &mut Vec<u8>,
    element_id: &[u8],
    value: u64,
) -> Result<(), EbmlError> {
    write_element(out, element_id, &value.to_be_bytes())
}

/// Writes a signed integer element using minimal two's-complement big-endian bytes.
pub fn write_sint(out: &mut Vec<u8>, element_id: &[u8], value: i64) -> Result<(), EbmlError> {
    let bytes = encode_sint(value);
    write_element(out, element_id, &bytes)
}

/// Writes an IEEE-754 32-bit floating-point element.
pub fn write_float32(out: &mut Vec<u8>, element_id: &[u8], value: f32) -> Result<(), EbmlError> {
    write_element(out, element_id, &value.to_be_bytes())
}

/// Writes an IEEE-754 64-bit floating-point element.
pub fn write_float64(out: &mut Vec<u8>, element_id: &[u8], value: f64) -> Result<(), EbmlError> {
    write_element(out, element_id, &value.to_be_bytes())
}

/// Writes a UTF-8 or ASCII string element.
pub fn write_string(out: &mut Vec<u8>, element_id: &[u8], value: &str) -> Result<(), EbmlError> {
    write_element(out, element_id, value.as_bytes())
}

/// Writes a binary element (alias for [`write_element`]).
pub fn write_binary(out: &mut Vec<u8>, element_id: &[u8], payload: &[u8]) -> Result<(), EbmlError> {
    write_element(out, element_id, payload)
}

/// Writes an EBML `Void` (`0xEC`) element spanning **exact** `len` total bytes
/// for ANY `len >= 2` (including VINT width transitions such as `128 -> 129`,
/// `16385 -> 16386`, etc., lifting the 128-byte 1-byte-VINT ceiling).
pub fn write_void_exact(out: &mut Vec<u8>, len: usize) -> Result<(), EbmlError> {
    if len < 2 {
        return Err(EbmlError::VoidTooSmall { len });
    }
    for width in 1u8..=8 {
        let header_len = 1 + usize::from(width);
        if len < header_len {
            continue;
        }
        let payload_len = len - header_len;
        let max_payload = (1u64 << (7 * u32::from(width))) - 2;
        if (payload_len as u64) <= max_payload {
            out.extend_from_slice(id::VOID);
            write_vint_size_fixed(out, payload_len as u64, width)?;
            out.resize(out.len() + payload_len, 0);
            return Ok(());
        }
    }
    Err(EbmlError::VoidTooLarge { len })
}

/// Encodes an exact-length EBML `Void` (`0xEC`) element into a freshly allocated buffer.
pub fn encode_void_exact(len: usize) -> Result<Vec<u8>, EbmlError> {
    let mut out = Vec::with_capacity(len);
    write_void_exact(&mut out, len)?;
    Ok(out)
}

/// Encodes a standard Matroska v4 EBML Header.
pub fn write_ebml_header(out: &mut Vec<u8>) -> Result<(), EbmlError> {
    let mut body = Vec::with_capacity(48);
    write_uint(&mut body, id::EBML_VERSION, 1)?;
    write_uint(&mut body, id::EBML_READ_VERSION, 1)?;
    write_uint(&mut body, id::EBML_MAX_ID_LENGTH, 4)?;
    write_uint(&mut body, id::EBML_MAX_SIZE_LENGTH, 8)?;
    write_string(&mut body, id::DOC_TYPE, "matroska")?;
    write_uint(&mut body, id::DOC_TYPE_VERSION, 4)?;
    write_uint(&mut body, id::DOC_TYPE_READ_VERSION, 2)?;
    write_element(out, id::EBML, &body)
}

/// Entry inside a Matroska `SeekHead` (`0x114D9B74`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeekEntry<'a> {
    pub element_id: &'a [u8],
    pub segment_position: u64,
}

/// Encodes a `SeekHead` element using fixed 8-byte `SeekPosition` payloads so
/// its byte length depends solely on entry count and ID widths (allowing
/// zero-shift in-place patching).
pub fn encode_seek_head(entries: &[SeekEntry<'_>]) -> Result<Vec<u8>, EbmlError> {
    let mut head_body = Vec::with_capacity(entries.len() * 24);
    for entry in entries {
        let mut seek_body = Vec::with_capacity(20);
        write_binary(&mut seek_body, id::SEEK_ID, entry.element_id)?;
        write_uint_u64_fixed(&mut seek_body, id::SEEK_POSITION, entry.segment_position)?;
        write_element(&mut head_body, id::SEEK, &seek_body)?;
    }
    let mut out = Vec::with_capacity(head_body.len() + 8);
    write_element(&mut out, id::SEEK_HEAD, &head_body)?;
    Ok(out)
}

/// Matroska `Info` (`0x1549A966`) metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct SegmentInfo {
    pub timestamp_scale_ns: u64,
    pub muxing_app: String,
    pub writing_app: String,
    pub title: Option<String>,
    pub segment_uuid: Option<[u8; 16]>,
    pub duration_scaled: Option<f64>,
}

impl Default for SegmentInfo {
    fn default() -> Self {
        Self {
            timestamp_scale_ns: DEFAULT_TIMESTAMP_SCALE_NS,
            muxing_app: "uvrip-bdmv-mux".to_owned(),
            writing_app: "uvrip-bdmv-mux".to_owned(),
            title: None,
            segment_uuid: None,
            duration_scaled: Some(0.0),
        }
    }
}

impl SegmentInfo {
    /// Encodes `Info` and returns `(encoded_bytes, duration_value_offset)` where
    /// `duration_value_offset` is the byte offset of the 8-byte IEEE-754 `f64`
    /// `Duration` payload inside `encoded_bytes` (when `duration_scaled` is `Some`).
    pub fn encode_with_duration_offset(&self) -> Result<(Vec<u8>, Option<usize>), EbmlError> {
        let mut body = Vec::with_capacity(96);
        write_uint(&mut body, id::TIMESTAMP_SCALE, self.timestamp_scale_ns)?;
        if let Some(ref uuid) = self.segment_uuid {
            write_binary(&mut body, id::SEGMENT_UUID, uuid)?;
        }
        if let Some(ref title) = self.title {
            write_string(&mut body, id::TITLE, title)?;
        }
        write_string(&mut body, id::MUXING_APP, &self.muxing_app)?;
        write_string(&mut body, id::WRITING_APP, &self.writing_app)?;

        let duration_rel_in_body = if let Some(dur) = self.duration_scaled {
            let elem_start = body.len();
            write_float64(&mut body, id::DURATION, dur)?;
            // Duration ID is 2 bytes (0x44 0x89), VINT size is 1 byte (0x88).
            Some(elem_start + id::DURATION.len() + 1)
        } else {
            None
        };

        let mut out = Vec::with_capacity(body.len() + 8);
        out.extend_from_slice(id::INFO);
        write_vint_size(&mut out, body.len() as u64)?;
        let body_offset = out.len();
        out.extend_from_slice(&body);
        Ok((out, duration_rel_in_body.map(|off| body_offset + off)))
    }
}

/// Matroska `BlockAdditionMapping` (`0x41E4`) descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockAdditionMapping {
    pub value: Option<u64>,
    pub name: String,
    pub mapping_type: u32,
    pub extra_data: Vec<u8>,
}

impl BlockAdditionMapping {
    /// Encodes this mapping as a `BlockAdditionMapping` master element.
    pub fn encode(&self) -> Result<Vec<u8>, EbmlError> {
        let mut body = Vec::with_capacity(self.name.len() + self.extra_data.len() + 24);
        if let Some(v) = self.value {
            write_uint(&mut body, id::BLOCK_ADD_ID_VALUE, v)?;
        }
        if !self.name.is_empty() {
            write_string(&mut body, id::BLOCK_ADD_ID_NAME, &self.name)?;
        }
        write_uint(
            &mut body,
            id::BLOCK_ADD_ID_TYPE,
            u64::from(self.mapping_type),
        )?;
        if !self.extra_data.is_empty() {
            write_binary(&mut body, id::BLOCK_ADD_ID_EXTRA_DATA, &self.extra_data)?;
        }
        let mut out = Vec::with_capacity(body.len() + 8);
        write_element(&mut out, id::BLOCK_ADDITION_MAPPING, &body)?;
        Ok(out)
    }
}

/// Video-specific Matroska track settings (`0xE0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoSettings {
    pub pixel_width: u64,
    pub pixel_height: u64,
    pub display_width: Option<u64>,
    pub display_height: Option<u64>,
}

impl VideoSettings {
    /// Creates `VideoSettings` with only `PixelWidth` and `PixelHeight` set.
    #[must_use]
    pub const fn new(pixel_width: u64, pixel_height: u64) -> Self {
        Self {
            pixel_width,
            pixel_height,
            display_width: None,
            display_height: None,
        }
    }
}

/// Audio-specific Matroska track settings (`0xE1`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioSettings {
    pub sampling_frequency: f64,
    pub output_sampling_frequency: Option<f64>,
    pub channels: u64,
    pub bit_depth: Option<u64>,
}

impl AudioSettings {
    /// Creates `AudioSettings` with sampling frequency, channel count, and optional bit depth.
    #[must_use]
    pub const fn new(sampling_frequency: f64, channels: u64, bit_depth: Option<u64>) -> Self {
        Self {
            sampling_frequency,
            output_sampling_frequency: None,
            channels,
            bit_depth,
        }
    }
}

/// Matroska `TrackEntry` (`0xAE`) configuration with full RFC 9559 track flags.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct TrackEntryConfig {
    pub track_number: u64,
    pub track_uid: u64,
    pub track_type: TrackType,
    pub codec_id: String,
    pub codec_private: Option<Vec<u8>>,
    pub codec_delay_ns: Option<u64>,
    pub seek_pre_roll_ns: Option<u64>,
    pub name: Option<String>,
    pub language: Option<String>,
    pub language_bcp47: Option<String>,
    pub flag_enabled: bool,
    pub flag_default: bool,
    pub flag_forced: bool,
    pub flag_hearing_impaired: bool,
    pub flag_visual_impaired: bool,
    pub flag_text_descriptions: bool,
    pub flag_original: bool,
    pub flag_commentary: bool,
    pub flag_lacing: Option<bool>,
    pub default_duration_ns: Option<u64>,
    pub max_block_addition_id: Option<u64>,
    pub video: Option<VideoSettings>,
    pub audio: Option<AudioSettings>,
    pub block_addition_mappings: Vec<BlockAdditionMapping>,
    /// Marks a provisional trailing track (such as a forced PGS track) that
    /// `MatroskaMuxer::finish` replaces in-place with EBML `Void` if 0 packets
    /// are written to it.
    pub provisional: bool,
}

impl TrackEntryConfig {
    /// Creates a minimal `TrackEntryConfig` with sensible defaults.
    #[must_use]
    pub fn new(track_number: u64, track_type: TrackType, codec_id: impl Into<String>) -> Self {
        Self {
            track_number,
            track_uid: 0x1000u64.wrapping_add(track_number),
            track_type,
            codec_id: codec_id.into(),
            codec_private: None,
            codec_delay_ns: None,
            seek_pre_roll_ns: None,
            name: None,
            language: None,
            language_bcp47: None,
            flag_enabled: true,
            flag_default: track_number == 1,
            flag_forced: false,
            flag_hearing_impaired: false,
            flag_visual_impaired: false,
            flag_text_descriptions: false,
            flag_original: false,
            flag_commentary: false,
            flag_lacing: None,
            default_duration_ns: None,
            max_block_addition_id: None,
            video: None,
            audio: None,
            block_addition_mappings: Vec::new(),
            provisional: false,
        }
    }

    /// Encodes this track as a complete `TrackEntry` (`0xAE`) element.
    pub fn encode(&self) -> Result<Vec<u8>, EbmlError> {
        let mut body = Vec::with_capacity(128);
        write_uint(&mut body, id::TRACK_NUMBER, self.track_number)?;
        write_uint(&mut body, id::TRACK_UID, self.track_uid)?;
        write_uint(&mut body, id::TRACK_TYPE, self.track_type as u64)?;
        write_uint(&mut body, id::FLAG_ENABLED, u64::from(self.flag_enabled))?;
        write_uint(&mut body, id::FLAG_DEFAULT, u64::from(self.flag_default))?;
        if self.flag_forced {
            write_uint(&mut body, id::FLAG_FORCED, 1)?;
        }
        if self.flag_hearing_impaired {
            write_uint(&mut body, id::FLAG_HEARING_IMPAIRED, 1)?;
        }
        if self.flag_visual_impaired {
            write_uint(&mut body, id::FLAG_VISUAL_IMPAIRED, 1)?;
        }
        if self.flag_text_descriptions {
            write_uint(&mut body, id::FLAG_TEXT_DESCRIPTIONS, 1)?;
        }
        if self.flag_original {
            write_uint(&mut body, id::FLAG_ORIGINAL, 1)?;
        }
        if self.flag_commentary {
            write_uint(&mut body, id::FLAG_COMMENTARY, 1)?;
        }
        if let Some(lacing) = self.flag_lacing {
            write_uint(&mut body, id::FLAG_LACING, u64::from(lacing))?;
        }
        if let Some(dur) = self.default_duration_ns {
            write_uint(&mut body, id::DEFAULT_DURATION, dur)?;
        }
        if let Some(max_add) = self.max_block_addition_id {
            write_uint(&mut body, id::MAX_BLOCK_ADDITION_ID, max_add)?;
        }
        if let Some(ref name) = self.name {
            write_string(&mut body, id::NAME, name)?;
        }
        if let Some(ref lang) = self.language {
            write_string(&mut body, id::LANGUAGE, lang)?;
        }
        if let Some(ref bcp47) = self.language_bcp47 {
            write_string(&mut body, id::LANGUAGE_BCP47, bcp47)?;
        }
        write_string(&mut body, id::CODEC_ID, &self.codec_id)?;
        if let Some(ref cp) = self.codec_private {
            write_binary(&mut body, id::CODEC_PRIVATE, cp)?;
        }
        if let Some(delay) = self.codec_delay_ns {
            write_uint(&mut body, id::CODEC_DELAY, delay)?;
        }
        if let Some(preroll) = self.seek_pre_roll_ns {
            write_uint(&mut body, id::SEEK_PRE_ROLL, preroll)?;
        }
        if let Some(v) = self.video {
            let mut vb = Vec::with_capacity(32);
            write_uint(&mut vb, id::PIXEL_WIDTH, v.pixel_width)?;
            write_uint(&mut vb, id::PIXEL_HEIGHT, v.pixel_height)?;
            if let Some(dw) = v.display_width {
                write_uint(&mut vb, id::DISPLAY_WIDTH, dw)?;
            }
            if let Some(dh) = v.display_height {
                write_uint(&mut vb, id::DISPLAY_HEIGHT, dh)?;
            }
            write_element(&mut body, id::VIDEO, &vb)?;
        }
        if let Some(a) = self.audio {
            let mut ab = Vec::with_capacity(40);
            write_float64(&mut ab, id::SAMPLING_FREQUENCY, a.sampling_frequency)?;
            if let Some(out_freq) = a.output_sampling_frequency {
                write_float64(&mut ab, id::OUTPUT_SAMPLING_FREQUENCY, out_freq)?;
            }
            write_uint(&mut ab, id::CHANNELS, a.channels)?;
            if let Some(bd) = a.bit_depth {
                write_uint(&mut ab, id::BIT_DEPTH, bd)?;
            }
            write_element(&mut body, id::AUDIO, &ab)?;
        }
        for mapping in &self.block_addition_mappings {
            body.extend_from_slice(&mapping.encode()?);
        }

        let mut out = Vec::with_capacity(body.len() + 8);
        write_element(&mut out, id::TRACK_ENTRY, &body)?;
        Ok(out)
    }
}

/// Encoded `Tracks` (`0x1654AE6B`) element plus exact byte spans of each child `TrackEntry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedTracks {
    pub bytes: Vec<u8>,
    pub entry_spans: Vec<(usize, usize)>,
}

/// Encodes a `Tracks` (`0x1654AE6B`) element and returns its bytes along with
/// `(offset_in_bytes, len)` spans for each encoded `TrackEntry`.
pub fn encode_tracks_with_spans(tracks: &[TrackEntryConfig]) -> Result<EncodedTracks, EbmlError> {
    let mut body = Vec::new();
    let mut rel_spans = Vec::with_capacity(tracks.len());
    for track in tracks {
        let start = body.len();
        let encoded = track.encode()?;
        body.extend_from_slice(&encoded);
        rel_spans.push((start, encoded.len()));
    }

    let mut out = Vec::with_capacity(body.len() + 12);
    out.extend_from_slice(id::TRACKS);
    write_vint_size(&mut out, body.len() as u64)?;
    let body_offset = out.len();
    out.extend_from_slice(&body);

    let entry_spans = rel_spans
        .into_iter()
        .map(|(rel, len)| (body_offset + rel, len))
        .collect();
    Ok(EncodedTracks {
        bytes: out,
        entry_spans,
    })
}

/// Encodes a single `SimpleBlock` (`0xA3`) element into `out`.
pub fn write_simple_block(
    out: &mut Vec<u8>,
    track_number: u64,
    relative_timestamp: i16,
    keyframe: bool,
    lacing: LacingMode,
    payload: &[u8],
) -> Result<(), EbmlError> {
    write_simple_block_header(
        out,
        track_number,
        relative_timestamp,
        keyframe,
        lacing,
        payload.len(),
    )?;
    out.extend_from_slice(payload);
    Ok(())
}

pub(crate) fn write_simple_block_header(
    out: &mut Vec<u8>,
    track_number: u64,
    relative_timestamp: i16,
    keyframe: bool,
    lacing: LacingMode,
    payload_len: usize,
) -> Result<(), EbmlError> {
    let track_width = vint_size_width(track_number)?;
    let body_len = u64::from(track_width) + 3 + payload_len as u64;
    out.extend_from_slice(id::SIMPLE_BLOCK);
    write_vint_size(out, body_len)?;
    write_vint_size_fixed(out, track_number, track_width)?;
    out.extend_from_slice(&relative_timestamp.to_be_bytes());
    out.push(lacing as u8 | if keyframe { 0x80 } else { 0 });
    Ok(())
}

/// A single `CuePoint` (`0xBB`) targeting a cluster offset relative to Segment data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CuePoint {
    pub cue_time: u64,
    pub cue_track: u64,
    pub cue_cluster_position: u64,
    pub cue_relative_position: Option<u64>,
}

/// Encodes a `Cues` (`0x1C53BB6B`) element using fixed 64-bit `CueClusterPosition`
/// fields (`u64` big-endian) for lossless `> 4 GiB` UHD Blu-ray seeking.
pub fn encode_cues(cues: &[CuePoint]) -> Result<Vec<u8>, EbmlError> {
    let mut cues_body = Vec::with_capacity(cues.len() * 32);
    for cue in cues {
        let mut pos_body = Vec::with_capacity(24);
        write_uint(&mut pos_body, id::CUE_TRACK, cue.cue_track)?;
        write_uint_u64_fixed(
            &mut pos_body,
            id::CUE_CLUSTER_POSITION,
            cue.cue_cluster_position,
        )?;
        if let Some(rel) = cue.cue_relative_position {
            write_uint(&mut pos_body, id::CUE_RELATIVE_POSITION, rel)?;
        }

        let mut point_body = Vec::with_capacity(32);
        write_uint(&mut point_body, id::CUE_TIME, cue.cue_time)?;
        write_element(&mut point_body, id::CUE_TRACK_POSITIONS, &pos_body)?;
        write_element(&mut cues_body, id::CUE_POINT, &point_body)?;
    }

    let mut out = Vec::with_capacity(cues_body.len() + 8);
    write_element(&mut out, id::CUES, &cues_body)?;
    Ok(out)
}

/// Matroska `ChapterAtom` (`0xB6`) descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChapterAtom {
    pub uid: u64,
    pub time_start_ns: u64,
    pub time_end_ns: Option<u64>,
    pub title: String,
    pub language_bcp47: Option<String>,
    pub hidden: bool,
}

/// Matroska `EditionEntry` (`0x45B9`) grouping one or more chapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditionEntry {
    pub uid: u64,
    pub is_default: bool,
    pub is_hidden: bool,
    pub chapters: Vec<ChapterAtom>,
}

/// Encodes a Matroska `Chapters` (`0x1043A770`) element containing `editions`.
pub fn encode_chapters(editions: &[EditionEntry]) -> Result<Vec<u8>, EbmlError> {
    let mut chapters_body = Vec::new();
    for edition in editions {
        let mut ed_body = Vec::new();
        write_uint(&mut ed_body, id::EDITION_UID, edition.uid)?;
        write_uint(
            &mut ed_body,
            id::EDITION_FLAG_HIDDEN,
            u64::from(edition.is_hidden),
        )?;
        write_uint(
            &mut ed_body,
            id::EDITION_FLAG_DEFAULT,
            u64::from(edition.is_default),
        )?;
        for ch in &edition.chapters {
            let mut disp_body = Vec::new();
            write_string(&mut disp_body, id::CHAP_STRING, &ch.title)?;
            if let Some(ref bcp47) = ch.language_bcp47 {
                write_string(&mut disp_body, id::CHAP_LANGUAGE_BCP47, bcp47)?;
            } else {
                write_string(&mut disp_body, id::CHAP_LANGUAGE, "und")?;
            }

            let mut atom_body = Vec::new();
            write_uint(&mut atom_body, id::CHAPTER_UID, ch.uid)?;
            write_uint(&mut atom_body, id::CHAPTER_TIME_START, ch.time_start_ns)?;
            if let Some(end_ns) = ch.time_end_ns {
                write_uint(&mut atom_body, id::CHAPTER_TIME_END, end_ns)?;
            }
            if ch.hidden {
                write_uint(&mut atom_body, id::CHAPTER_FLAG_HIDDEN, 1)?;
            }
            write_element(&mut atom_body, id::CHAPTER_DISPLAY, &disp_body)?;
            write_element(&mut ed_body, id::CHAPTER_ATOM, &atom_body)?;
        }
        write_element(&mut chapters_body, id::EDITION_ENTRY, &ed_body)?;
    }

    let mut out = Vec::with_capacity(chapters_body.len() + 8);
    write_element(&mut out, id::CHAPTERS, &chapters_body)?;
    Ok(out)
}

/// Single key/value Matroska `SimpleTag` (`0x67C8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleTag {
    pub name: String,
    pub value: String,
    pub language_bcp47: Option<String>,
}

/// Matroska `Tag` (`0x7373`) entry with optional target type value (`50` = Album, `30` = Track).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatroskaTag {
    pub target_type_value: Option<u64>,
    pub target_type: Option<String>,
    pub simple_tags: Vec<SimpleTag>,
}

/// Encodes a Matroska `Tags` (`0x1254C367`) element containing `tags`.
pub fn encode_tags(tags: &[MatroskaTag]) -> Result<Vec<u8>, EbmlError> {
    let mut tags_body = Vec::new();
    for tag in tags {
        if tag.simple_tags.is_empty() {
            continue;
        }
        let mut entry_body = Vec::new();

        let mut targets_body = Vec::new();
        if let Some(ttv) = tag.target_type_value {
            write_uint(&mut targets_body, id::TARGET_TYPE_VALUE, ttv)?;
        }
        if let Some(ref tt) = tag.target_type {
            if !tt.is_empty() {
                write_string(&mut targets_body, id::TARGET_TYPE, tt)?;
            }
        }
        write_element(&mut entry_body, id::TARGETS, &targets_body)?;

        for st in &tag.simple_tags {
            if st.name.trim().is_empty() {
                continue;
            }
            let mut simple_body = Vec::new();
            write_string(&mut simple_body, id::TAG_NAME, &st.name)?;
            if let Some(ref bcp47) = st.language_bcp47 {
                write_string(&mut simple_body, id::TAG_LANGUAGE_BCP47, bcp47)?;
            } else {
                write_string(&mut simple_body, id::TAG_LANGUAGE, "und")?;
            }
            write_uint(&mut simple_body, id::TAG_DEFAULT, 1)?;
            write_string(&mut simple_body, id::TAG_STRING, &st.value)?;
            write_element(&mut entry_body, id::SIMPLE_TAG, &simple_body)?;
        }

        write_element(&mut tags_body, id::TAG, &entry_body)?;
    }

    let mut out = Vec::with_capacity(tags_body.len() + 8);
    write_element(&mut out, id::TAGS, &tags_body)?;
    Ok(out)
}

/// Converts [`uvrip_audio_dsp::TrackTags`] into Matroska `Tags` entries using
/// standard `TargetTypeValue` (`30` = Track when `track_number` is set,
/// otherwise `50` = Album) and canonical uppercase `SimpleTag` keys.
#[must_use]
pub fn tags_from_track_tags(tags: &uvrip_audio_dsp::TrackTags) -> Vec<MatroskaTag> {
    let fields = tags.to_vorbis_fields();
    if fields.is_empty() {
        return Vec::new();
    }
    let (target_type_value, target_type) = if tags.track_number.is_some() {
        (Some(30), Some("TRACK".to_owned()))
    } else {
        (Some(50), Some("ALBUM".to_owned()))
    };
    let simple_tags = fields
        .into_iter()
        .map(|(name, value)| SimpleTag {
            name,
            value,
            language_bcp47: None,
        })
        .collect();
    vec![MatroskaTag {
        target_type_value,
        target_type,
        simple_tags,
    }]
}
