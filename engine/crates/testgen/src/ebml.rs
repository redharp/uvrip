//! Pure-Rust EBML VINT and Matroska element writer.

use std::fmt;

/// EBML / Matroska element IDs (RFC 8794 & RFC 9559).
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
    pub const TIMESTAMP_SCALE: &[u8] = &[0x2A, 0xD7, 0xB1];
    pub const MUXING_APP: &[u8] = &[0x4D, 0x80];
    pub const WRITING_APP: &[u8] = &[0x57, 0x41];
    pub const DURATION: &[u8] = &[0x44, 0x89];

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

    pub const VIDEO: &[u8] = &[0xE0];
    pub const PIXEL_WIDTH: &[u8] = &[0xB0];
    pub const PIXEL_HEIGHT: &[u8] = &[0xBA];

    pub const AUDIO: &[u8] = &[0xE1];
    pub const SAMPLING_FREQUENCY: &[u8] = &[0xB5];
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
}

/// Matroska track type constants (`TrackType` element `0x83`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum TrackType {
    Video = 1,
    Audio = 2,
    Subtitle = 17,
}

/// Lacing mode encoded in `SimpleBlock` flags bits 2..1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LacingMode {
    None = 0x00,
    Xiph = 0x02,
    FixedSize = 0x04,
    Ebml = 0x06,
}

/// Encodes an unsigned integer as a minimal-width EBML VINT data size
/// (avoiding the all-ones reserved "unknown size" value).
pub fn write_vint(out: &mut Vec<u8>, value: u64) {
    for width in 1u8..=8 {
        let max_val = (1u64 << (7 * u32::from(width))) - 2;
        if value <= max_val {
            write_vint_fixed(out, value, width);
            return;
        }
    }
    panic!("EBML VINT value {value} exceeds 56-bit maximum");
}

/// Encodes an unsigned integer as an EBML VINT of exact byte width (`1..=8`).
pub fn write_vint_fixed(out: &mut Vec<u8>, value: u64, width: u8) {
    assert!((1..=8).contains(&width), "EBML VINT width must be 1..=8");
    let max_val = (1u64 << (7 * u32::from(width))) - 2;
    assert!(
        value <= max_val,
        "EBML VINT value {value} exceeds width {width} capacity {max_val}"
    );
    let marker = 1u64 << (7 * u32::from(width));
    let encoded = marker | value;
    let be = encoded.to_be_bytes();
    out.extend_from_slice(&be[8 - usize::from(width)..]);
}

/// Encodes an unsigned integer payload using minimal big-endian bytes (`1..=8`).
#[must_use]
pub fn encode_uint(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let be = value.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
    be[first_nz..].to_vec()
}

/// Writes an arbitrary raw element (`element_id || vint(payload.len()) || payload`).
pub fn write_element(out: &mut Vec<u8>, element_id: &[u8], payload: &[u8]) {
    out.extend_from_slice(element_id);
    write_vint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

/// Writes an unsigned integer element.
pub fn write_uint(out: &mut Vec<u8>, element_id: &[u8], value: u64) {
    let bytes = encode_uint(value);
    write_element(out, element_id, &bytes);
}

/// Writes a fixed 8-byte unsigned integer element (useful for stable-width
/// `SeekPosition` and 64-bit `CueClusterPosition`).
pub fn write_uint_u64_fixed(out: &mut Vec<u8>, element_id: &[u8], value: u64) {
    write_element(out, element_id, &value.to_be_bytes());
}

/// Writes an IEEE-754 64-bit floating-point element.
pub fn write_float64(out: &mut Vec<u8>, element_id: &[u8], value: f64) {
    write_element(out, element_id, &value.to_be_bytes());
}

/// Writes a UTF-8 or ASCII string element.
pub fn write_string(out: &mut Vec<u8>, element_id: &[u8], value: &str) {
    write_element(out, element_id, value.as_bytes());
}

/// Writes an EBML `Void` (`0xEC`) element of exact total byte length (`>= 2`).
///
/// Handles the EBML VINT width boundary (for example, `total_bytes == 129`,
/// where a 1-byte VINT caps at 128 total bytes and a 2-byte VINT yields
/// `1 + 2 + 126 == 129`).
pub fn write_void_exact(out: &mut Vec<u8>, total_bytes: usize) {
    assert!(
        total_bytes >= 2,
        "EBML Void element requires at least 2 bytes (got {total_bytes})"
    );
    for width in 1u8..=8 {
        let header_len = 1 + usize::from(width);
        if total_bytes < header_len {
            continue;
        }
        let payload_len = total_bytes - header_len;
        let max_payload = (1u64 << (7 * u32::from(width))) - 2;
        if (payload_len as u64) <= max_payload {
            out.extend_from_slice(id::VOID);
            write_vint_fixed(out, payload_len as u64, width);
            out.resize(out.len() + payload_len, 0);
            return;
        }
    }
    panic!("cannot encode EBML Void of {total_bytes} bytes");
}

/// Writes a standard Matroska v4 EBML Header.
pub fn write_ebml_header(out: &mut Vec<u8>) {
    let mut body = Vec::new();
    write_uint(&mut body, id::EBML_VERSION, 1);
    write_uint(&mut body, id::EBML_READ_VERSION, 1);
    write_uint(&mut body, id::EBML_MAX_ID_LENGTH, 4);
    write_uint(&mut body, id::EBML_MAX_SIZE_LENGTH, 8);
    write_string(&mut body, id::DOC_TYPE, "matroska");
    write_uint(&mut body, id::DOC_TYPE_VERSION, 4);
    write_uint(&mut body, id::DOC_TYPE_READ_VERSION, 2);
    write_element(out, id::EBML, &body);
}

/// Matroska `BlockAdditionMapping` (`0x41E4`) descriptor.
#[derive(Debug, Clone)]
pub struct BlockAdditionMapping {
    pub value: u64,
    pub name: String,
    pub mapping_type: u32,
    pub extra_data: Vec<u8>,
}

impl BlockAdditionMapping {
    /// Encodes this mapping as a `BlockAdditionMapping` master element.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        write_uint(&mut body, id::BLOCK_ADD_ID_VALUE, self.value);
        if !self.name.is_empty() {
            write_string(&mut body, id::BLOCK_ADD_ID_NAME, &self.name);
        }
        write_uint(
            &mut body,
            id::BLOCK_ADD_ID_TYPE,
            u64::from(self.mapping_type),
        );
        if !self.extra_data.is_empty() {
            write_element(&mut body, id::BLOCK_ADD_ID_EXTRA_DATA, &self.extra_data);
        }
        let mut out = Vec::new();
        write_element(&mut out, id::BLOCK_ADDITION_MAPPING, &body);
        out
    }
}

/// Video-specific track settings (`0xE0`).
#[derive(Debug, Clone, Copy)]
pub struct VideoSettings {
    pub pixel_width: u64,
    pub pixel_height: u64,
}

/// Audio-specific track settings (`0xE1`).
#[derive(Debug, Clone, Copy)]
pub struct AudioSettings {
    pub sampling_frequency: f64,
    pub channels: u64,
    pub bit_depth: Option<u64>,
}

/// RFC 9559 track flags and Matroska `TrackEntry` (`0xAE`) builder.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct TrackSpec {
    pub track_number: u64,
    pub track_uid: u64,
    pub track_type: TrackType,
    pub codec_id: String,
    pub codec_private: Option<Vec<u8>>,
    pub name: Option<String>,
    pub language: Option<String>,
    pub language_bcp47: Option<String>,
    pub flag_enabled: bool,
    pub flag_default: bool,
    pub flag_forced: bool,
    pub flag_hearing_impaired: bool,
    pub flag_visual_impaired: bool,
    pub flag_original: bool,
    pub flag_commentary: bool,
    pub flag_lacing: Option<bool>,
    pub default_duration_ns: Option<u64>,
    pub max_block_addition_id: Option<u64>,
    pub video: Option<VideoSettings>,
    pub audio: Option<AudioSettings>,
    pub block_addition_mappings: Vec<BlockAdditionMapping>,
}

impl TrackSpec {
    /// Creates a minimal track specification with sensible defaults.
    #[must_use]
    pub fn new(track_number: u64, track_type: TrackType, codec_id: impl Into<String>) -> Self {
        Self {
            track_number,
            track_uid: 0x1000 + track_number,
            track_type,
            codec_id: codec_id.into(),
            codec_private: None,
            name: None,
            language: None,
            language_bcp47: None,
            flag_enabled: true,
            flag_default: track_number == 1,
            flag_forced: false,
            flag_hearing_impaired: false,
            flag_visual_impaired: false,
            flag_original: false,
            flag_commentary: false,
            flag_lacing: None,
            default_duration_ns: None,
            max_block_addition_id: None,
            video: None,
            audio: None,
            block_addition_mappings: Vec::new(),
        }
    }

    /// Encodes this track as a complete `TrackEntry` (`0xAE`) element.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        write_uint(&mut body, id::TRACK_NUMBER, self.track_number);
        write_uint(&mut body, id::TRACK_UID, self.track_uid);
        write_uint(&mut body, id::TRACK_TYPE, self.track_type as u64);
        write_uint(&mut body, id::FLAG_ENABLED, u64::from(self.flag_enabled));
        write_uint(&mut body, id::FLAG_DEFAULT, u64::from(self.flag_default));
        if self.flag_forced {
            write_uint(&mut body, id::FLAG_FORCED, 1);
        }
        if self.flag_hearing_impaired {
            write_uint(&mut body, id::FLAG_HEARING_IMPAIRED, 1);
        }
        if self.flag_visual_impaired {
            write_uint(&mut body, id::FLAG_VISUAL_IMPAIRED, 1);
        }
        if self.flag_original {
            write_uint(&mut body, id::FLAG_ORIGINAL, 1);
        }
        if self.flag_commentary {
            write_uint(&mut body, id::FLAG_COMMENTARY, 1);
        }
        if let Some(lacing) = self.flag_lacing {
            write_uint(&mut body, id::FLAG_LACING, u64::from(lacing));
        }
        if let Some(dur) = self.default_duration_ns {
            write_uint(&mut body, id::DEFAULT_DURATION, dur);
        }
        if let Some(max_add) = self.max_block_addition_id {
            write_uint(&mut body, id::MAX_BLOCK_ADDITION_ID, max_add);
        }
        if let Some(ref name) = self.name {
            write_string(&mut body, id::NAME, name);
        }
        if let Some(ref lang) = self.language {
            write_string(&mut body, id::LANGUAGE, lang);
        }
        if let Some(ref bcp47) = self.language_bcp47 {
            write_string(&mut body, id::LANGUAGE_BCP47, bcp47);
        }
        write_string(&mut body, id::CODEC_ID, &self.codec_id);
        if let Some(ref cp) = self.codec_private {
            write_element(&mut body, id::CODEC_PRIVATE, cp);
        }
        if let Some(v) = self.video {
            let mut vb = Vec::new();
            write_uint(&mut vb, id::PIXEL_WIDTH, v.pixel_width);
            write_uint(&mut vb, id::PIXEL_HEIGHT, v.pixel_height);
            write_element(&mut body, id::VIDEO, &vb);
        }
        if let Some(a) = self.audio {
            let mut ab = Vec::new();
            write_float64(&mut ab, id::SAMPLING_FREQUENCY, a.sampling_frequency);
            write_uint(&mut ab, id::CHANNELS, a.channels);
            if let Some(bd) = a.bit_depth {
                write_uint(&mut ab, id::BIT_DEPTH, bd);
            }
            write_element(&mut body, id::AUDIO, &ab);
        }
        for mapping in &self.block_addition_mappings {
            body.extend_from_slice(&mapping.encode());
        }

        let mut out = Vec::new();
        write_element(&mut out, id::TRACK_ENTRY, &body);
        out
    }
}

/// A single Matroska `SimpleBlock` inside a `Cluster`.
#[derive(Debug, Clone)]
pub struct SimpleBlockSpec {
    pub track_number: u64,
    pub relative_timestamp: i16,
    pub keyframe: bool,
    pub lacing: LacingMode,
    /// Raw payload bytes after the `SimpleBlock` flags byte (for laced blocks,
    /// includes `num_frames_minus_1` and lacing header/frames).
    pub payload: Vec<u8>,
}

impl SimpleBlockSpec {
    /// Creates a standard unlaced `SimpleBlock`.
    #[must_use]
    pub fn unlaced(
        track_number: u64,
        relative_timestamp: i16,
        keyframe: bool,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            track_number,
            relative_timestamp,
            keyframe,
            lacing: LacingMode::None,
            payload,
        }
    }

    /// Creates a fixed-size laced `SimpleBlock` packing `frames` (all equal size).
    #[must_use]
    pub fn fixed_laced(
        track_number: u64,
        relative_timestamp: i16,
        keyframe: bool,
        frames: &[&[u8]],
    ) -> Self {
        assert!(!frames.is_empty() && frames.len() <= 256);
        let mut payload = Vec::new();
        payload.push((frames.len() - 1) as u8);
        for frame in frames {
            payload.extend_from_slice(frame);
        }
        Self {
            track_number,
            relative_timestamp,
            keyframe,
            lacing: LacingMode::FixedSize,
            payload,
        }
    }

    /// Encodes the `SimpleBlock` element (`0xA3`).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + self.payload.len());
        write_vint(&mut body, self.track_number);
        body.extend_from_slice(&self.relative_timestamp.to_be_bytes());
        let mut flags = self.lacing as u8;
        if self.keyframe {
            flags |= 0x80;
        }
        body.push(flags);
        body.extend_from_slice(&self.payload);

        let mut out = Vec::new();
        write_element(&mut out, id::SIMPLE_BLOCK, &body);
        out
    }
}

/// A Matroska `Cluster` (`0x1F43B675`).
#[derive(Debug, Clone)]
pub struct ClusterSpec {
    pub timestamp: u64,
    pub blocks: Vec<SimpleBlockSpec>,
}

impl ClusterSpec {
    /// Encodes this cluster into raw EBML bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        write_uint(&mut body, id::TIMESTAMP, self.timestamp);
        for block in &self.blocks {
            body.extend_from_slice(&block.encode());
        }
        let mut out = Vec::new();
        write_element(&mut out, id::CLUSTER, &body);
        out
    }
}

/// Optional explicit Cue override (used to test 64-bit `CueClusterPosition` bounds).
#[derive(Debug, Clone, Copy)]
pub struct CueEntrySpec {
    pub cue_time: u64,
    pub cue_track: u64,
    pub cue_cluster_position: u64,
}

/// Complete Matroska document builder producing deterministic bytes with
/// accurate `SeekHead`, `Info`, `Tracks` (supporting in-place EBML `Void`
/// entries), `Cluster`s, and 64-bit `Cues`.
#[derive(Debug, Clone)]
pub struct MatroskaBuilder {
    pub timestamp_scale_ns: Option<u64>,
    pub duration_scaled: Option<f64>,
    pub tracks: Vec<TrackSpec>,
    /// Optional byte sizes of EBML `Void` (`0xEC`) gaps embedded inside `Tracks`
    /// (simulating single-pass in-place header pruning).
    pub track_void_gaps: Vec<usize>,
    pub clusters: Vec<ClusterSpec>,
    /// If `Some`, replaces auto-generated cues with these explicit entries.
    pub custom_cues: Option<Vec<CueEntrySpec>>,
}

/// Result of assembling a Matroska document, including exact segment offsets.
#[derive(Debug, Clone)]
pub struct BuiltMatroska {
    pub bytes: Vec<u8>,
    /// Byte offset in `bytes` where the `Segment` payload begins.
    pub segment_data_offset: usize,
    /// Byte offsets (relative to `segment_data_offset`) of each `Cluster`.
    pub cluster_positions: Vec<u64>,
    /// Byte offset (relative to `segment_data_offset`) of the `Tracks` element.
    pub tracks_position: u64,
    /// Byte offset (relative to `segment_data_offset`) of each encoded `TrackEntry`
    /// inside `bytes` (`(absolute_offset, byte_len)`), enabling true in-place
    /// EBML `Void` pruning verification.
    pub track_entry_spans: Vec<(usize, usize)>,
}

impl fmt::Display for BuiltMatroska {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BuiltMatroska({} bytes, {} clusters)",
            self.bytes.len(),
            self.cluster_positions.len()
        )
    }
}

impl MatroskaBuilder {
    /// Creates a builder using `TimestampScale = 100_000` ns (0.1 ms).
    #[must_use]
    pub fn new() -> Self {
        Self {
            timestamp_scale_ns: Some(100_000),
            duration_scaled: Some(10_000.0),
            tracks: Vec::new(),
            track_void_gaps: Vec::new(),
            clusters: Vec::new(),
            custom_cues: None,
        }
    }

    /// Encodes the full Matroska byte stream with accurate `SeekHead` and `Cues`.
    #[must_use]
    pub fn build(&self) -> BuiltMatroska {
        let info_bytes = self.encode_info();
        let (tracks_bytes, track_rel_spans) = self.encode_tracks();

        let encoded_clusters: Vec<Vec<u8>> =
            self.clusters.iter().map(ClusterSpec::encode).collect();

        // Build a fixed-size SeekHead template (3 entries: Info, Tracks, Cues)
        // with fixed 8-byte SeekPosition values so SeekHead size never shifts.
        let seek_head_placeholder =
            encode_seek_head(&[(id::INFO, 0), (id::TRACKS, 0), (id::CUES, 0)]);
        let seek_head_len = seek_head_placeholder.len();

        let info_pos = seek_head_len as u64;
        let tracks_pos = info_pos + info_bytes.len() as u64;
        let mut cursor = tracks_pos + tracks_bytes.len() as u64;

        let mut cluster_positions = Vec::with_capacity(encoded_clusters.len());
        for cl in &encoded_clusters {
            cluster_positions.push(cursor);
            cursor += cl.len() as u64;
        }
        let cues_pos = cursor;

        let cues_bytes = self.encode_cues(&cluster_positions);
        let seek_head_bytes = encode_seek_head(&[
            (id::INFO, info_pos),
            (id::TRACKS, tracks_pos),
            (id::CUES, cues_pos),
        ]);
        debug_assert_eq!(seek_head_bytes.len(), seek_head_len);

        let mut segment_data = Vec::with_capacity(cues_pos as usize + cues_bytes.len());
        segment_data.extend_from_slice(&seek_head_bytes);
        segment_data.extend_from_slice(&info_bytes);
        segment_data.extend_from_slice(&tracks_bytes);
        for cl in &encoded_clusters {
            segment_data.extend_from_slice(cl);
        }
        segment_data.extend_from_slice(&cues_bytes);

        let mut out = Vec::new();
        write_ebml_header(&mut out);
        out.extend_from_slice(id::SEGMENT);
        write_vint(&mut out, segment_data.len() as u64);
        let segment_data_offset = out.len();
        out.extend_from_slice(&segment_data);

        // Compute exact absolute byte spans of each TrackEntry inside `out`.
        let tracks_header_len = tracks_prefix_len(&tracks_bytes);
        let tracks_body_abs = segment_data_offset + tracks_pos as usize + tracks_header_len;
        let track_entry_spans = track_rel_spans
            .into_iter()
            .map(|(rel, len)| (tracks_body_abs + rel, len))
            .collect();

        BuiltMatroska {
            bytes: out,
            segment_data_offset,
            cluster_positions,
            tracks_position: tracks_pos,
            track_entry_spans,
        }
    }

    fn encode_info(&self) -> Vec<u8> {
        let mut body = Vec::new();
        if let Some(scale) = self.timestamp_scale_ns {
            write_uint(&mut body, id::TIMESTAMP_SCALE, scale);
        }
        write_string(&mut body, id::MUXING_APP, "uvrip-testgen");
        write_string(&mut body, id::WRITING_APP, "uvrip-testgen");
        if let Some(dur) = self.duration_scaled {
            write_float64(&mut body, id::DURATION, dur);
        }
        let mut out = Vec::new();
        write_element(&mut out, id::INFO, &body);
        out
    }

    fn encode_tracks(&self) -> (Vec<u8>, Vec<(usize, usize)>) {
        let mut body = Vec::new();
        let mut spans = Vec::with_capacity(self.tracks.len());
        for track in &self.tracks {
            let start = body.len();
            let encoded = track.encode();
            body.extend_from_slice(&encoded);
            spans.push((start, encoded.len()));
        }
        for &gap_len in &self.track_void_gaps {
            write_void_exact(&mut body, gap_len);
        }
        let mut out = Vec::new();
        write_element(&mut out, id::TRACKS, &body);
        (out, spans)
    }

    fn encode_cues(&self, cluster_positions: &[u64]) -> Vec<u8> {
        let entries: Vec<CueEntrySpec> = if let Some(ref custom) = self.custom_cues {
            custom.clone()
        } else {
            let cue_track = self.tracks.first().map_or(1, |t| t.track_number);
            self.clusters
                .iter()
                .zip(cluster_positions.iter())
                .map(|(cl, &pos)| CueEntrySpec {
                    cue_time: cl.timestamp,
                    cue_track,
                    cue_cluster_position: pos,
                })
                .collect()
        };

        let mut cues_body = Vec::new();
        for entry in entries {
            let mut pos_body = Vec::new();
            write_uint(&mut pos_body, id::CUE_TRACK, entry.cue_track);
            write_uint_u64_fixed(
                &mut pos_body,
                id::CUE_CLUSTER_POSITION,
                entry.cue_cluster_position,
            );

            let mut point_body = Vec::new();
            write_uint(&mut point_body, id::CUE_TIME, entry.cue_time);
            write_element(&mut point_body, id::CUE_TRACK_POSITIONS, &pos_body);
            write_element(&mut cues_body, id::CUE_POINT, &point_body);
        }

        let mut out = Vec::new();
        write_element(&mut out, id::CUES, &cues_body);
        out
    }
}

impl Default for MatroskaBuilder {
    fn default() -> Self {
        Self::new()
    }
}

fn encode_seek_head(entries: &[(&[u8], u64)]) -> Vec<u8> {
    let mut head_body = Vec::new();
    for &(seek_id, pos) in entries {
        let mut seek_body = Vec::new();
        write_element(&mut seek_body, id::SEEK_ID, seek_id);
        write_uint_u64_fixed(&mut seek_body, id::SEEK_POSITION, pos);
        write_element(&mut head_body, id::SEEK, &seek_body);
    }
    let mut out = Vec::new();
    write_element(&mut out, id::SEEK_HEAD, &head_body);
    out
}

fn tracks_prefix_len(tracks_element: &[u8]) -> usize {
    let size_first = tracks_element[id::TRACKS.len()];
    let vint_width = (size_first.leading_zeros() as usize) + 1;
    id::TRACKS.len() + vint_width
}
