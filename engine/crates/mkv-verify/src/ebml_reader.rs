//! Pure-Rust bounds-checked EBML and Matroska container parser.

use std::io::{BufReader, Read, Seek, SeekFrom};

use crate::validators::Validation;
use crate::VerifyError;

// EBML / Matroska Element IDs (big-endian VINT raw values).
pub const ID_EBML: u32 = 0x1A45_DFA3;
pub const ID_DOC_TYPE: u32 = 0x4282;

pub const ID_SEGMENT: u32 = 0x1853_8067;
pub const ID_INFO: u32 = 0x1549_A966;
pub const ID_TIMESTAMP_SCALE: u32 = 0x002A_D7B1;

pub const ID_TRACKS: u32 = 0x1654_AE6B;
pub const ID_TRACK_ENTRY: u32 = 0xAE;
pub const ID_TRACK_NUMBER: u32 = 0xD7;
pub const ID_TRACK_TYPE: u32 = 0x83;
pub const ID_FLAG_DEFAULT: u32 = 0x88;
pub const ID_FLAG_FORCED: u32 = 0x55AA;
pub const ID_FLAG_HEARING_IMPAIRED: u32 = 0x55AB;
pub const ID_FLAG_VISUAL_IMPAIRED: u32 = 0x55AC;
pub const ID_FLAG_ORIGINAL: u32 = 0x55AE;
pub const ID_FLAG_COMMENTARY: u32 = 0x55AF;
pub const ID_FLAG_LACING: u32 = 0x9C;
pub const ID_DEFAULT_DURATION: u32 = 0x0023_E383;
pub const ID_MAX_BLOCK_ADDITION_ID: u32 = 0x55EE;
pub const ID_LANGUAGE_BCP47: u32 = 0x0022_B59D;
pub const ID_CODEC_ID: u32 = 0x86;
pub const ID_CODEC_PRIVATE: u32 = 0x63A2;
pub const ID_BLOCK_ADDITION_MAPPING: u32 = 0x41E4;
pub const ID_BLOCK_ADD_ID_TYPE: u32 = 0x41E7;
pub const ID_BLOCK_ADD_ID_EXTRA_DATA: u32 = 0x41ED;

pub const ID_CLUSTER: u32 = 0x1F43_B675;
pub const ID_SIMPLE_BLOCK: u32 = 0xA3;

pub const ID_CUES: u32 = 0x1C53_BB6B;
pub const ID_CUE_POINT: u32 = 0xBB;
pub const ID_CUE_TIME: u32 = 0xB3;
pub const ID_CUE_TRACK_POSITIONS: u32 = 0xB7;
pub const ID_CUE_CLUSTER_POSITION: u32 = 0xF1;

pub const ID_TAGS: u32 = 0x1254_C367;
pub const ID_TAG: u32 = 0x7373;
pub const ID_SIMPLE_TAG: u32 = 0x67C8;
pub const ID_TAG_NAME: u32 = 0x45A3;
pub const ID_TAG_STRING: u32 = 0x4487;

/// Parsed `BlockAdditionMapping` record.
#[derive(Debug, Clone)]
pub struct ParsedBlockAdditionMapping {
    pub mapping_type: Option<u64>,
    pub extra_data: Vec<u8>,
}

/// Parsed `TrackEntry` metadata.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct ParsedTrack {
    pub track_number: u64,
    pub track_type: u64,
    pub codec_id: String,
    pub codec_private: Vec<u8>,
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
    pub block_addition_mappings: Vec<ParsedBlockAdditionMapping>,
}

/// Parsed Matroska `SimpleBlock`.
#[derive(Debug, Clone)]
pub struct ParsedSimpleBlock<'a> {
    pub track_number: u64,
    pub flags: u8,
    pub payload: &'a [u8],
}

impl ParsedSimpleBlock<'_> {
    /// Returns `true` if the `SimpleBlock` keyframe bit (`0x80`) is set.
    #[must_use]
    pub const fn is_keyframe(&self) -> bool {
        (self.flags & 0x80) != 0
    }

    /// Returns the raw lacing field (`(flags >> 1) & 0x03`, `0` = unlaced).
    #[must_use]
    pub const fn lacing_code(&self) -> u8 {
        (self.flags >> 1) & 0x03
    }
}

/// Parsed Matroska `CuePoint` position.
#[derive(Debug, Clone, Copy)]
pub struct ParsedCue {
    pub cue_time: u64,
    pub cue_cluster_position: u64,
}

/// Segment metadata required before validating media blocks.
pub struct SegmentMetadata {
    pub has_info: bool,
    pub has_tracks: bool,
    pub timestamp_scale_ns: Option<u64>,
    pub tracks: Vec<ParsedTrack>,
    pub cluster_positions: Vec<u64>,
    pub tags: Vec<(String, String)>,
}

const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_BLOCK_BYTES: usize = 64 * 1024 * 1024;
const MAX_CUE_POINT_BYTES: usize = 256 * 1024;
const MAX_TAGS_BYTES: usize = 4 * 1024 * 1024;
const MAX_TRACKS: usize = 1024;
const MAX_TAGS: usize = 4096;
const MAX_CLUSTER_POSITIONS: usize = 1024 * 1024;

#[derive(Clone, Copy)]
struct Element {
    id: u32,
    start: u64,
    payload: u64,
    end: u64,
}

pub struct MatroskaReader<R> {
    input: BufReader<R>,
    offset: u64,
    segment: Element,
}

const IO_BUFFER_BYTES: usize = 4 * 1024 * 1024;

impl<R: Read + Seek> MatroskaReader<R> {
    pub fn open(input: R) -> Result<Self, VerifyError> {
        let mut input = BufReader::with_capacity(IO_BUFFER_BYTES, input);
        let file_end = input.seek(SeekFrom::End(0))?;
        input.seek(SeekFrom::Start(0))?;
        let mut reader = Self {
            input,
            offset: 0,
            segment: Element {
                id: ID_SEGMENT,
                start: 0,
                payload: 0,
                end: 0,
            },
        };
        let mut saw_ebml = false;
        let mut buffer = Vec::new();
        while reader.offset < file_end {
            let element = reader.element(file_end)?;
            match element.id {
                ID_EBML => {
                    let data = reader.payload(element, &mut buffer, MAX_METADATA_BYTES)?;
                    parse_ebml_header(data, as_usize(element.payload))?;
                    saw_ebml = true;
                }
                ID_SEGMENT if saw_ebml => {
                    reader.segment = element;
                    return Ok(reader);
                }
                ID_SEGMENT => break,
                _ => reader.seek_to(element.end)?,
            }
        }
        Err(if saw_ebml {
            VerifyError::MissingSegment
        } else {
            VerifyError::MissingEbmlHeader
        })
    }

    /// Verifies segment metadata, clusters, and cues in a single sequential pass
    /// whenever `Info` and `Tracks` precede the first `Cluster` (the standard
    /// Matroska layout), avoiding a separate cluster-indexing seek pass across
    /// multi-gigabyte files. Falls back to the two-pass path when metadata
    /// appears after media clusters.
    pub fn verify_segment(mut self) -> Result<(SegmentMetadata, Validation), VerifyError> {
        self.seek_to(self.segment.payload)?;
        let mut metadata = SegmentMetadata {
            has_info: false,
            has_tracks: false,
            timestamp_scale_ns: None,
            tracks: Vec::new(),
            cluster_positions: Vec::new(),
            tags: Vec::new(),
        };
        let mut buffer = Vec::new();
        let mut remaining_track_bytes = MAX_METADATA_BYTES;
        let mut pending_cues = Vec::new();
        let mut cue_buffer = Vec::new();
        let mut validation: Option<Validation> = None;

        while self.offset < self.segment.end {
            let element = self.element(self.segment.end)?;
            match element.id {
                ID_INFO if validation.is_none() => {
                    let data = self.payload(element, &mut buffer, MAX_METADATA_BYTES)?;
                    parse_info(
                        data,
                        as_usize(element.payload),
                        &mut metadata.timestamp_scale_ns,
                    )?;
                    metadata.has_info = true;
                }
                ID_TRACKS if validation.is_none() => {
                    let data = self.payload(element, &mut buffer, remaining_track_bytes)?;
                    remaining_track_bytes -= data.len();
                    parse_tracks(data, as_usize(element.payload), &mut metadata.tracks)?;
                    metadata.has_tracks = true;
                }
                ID_INFO | ID_TRACKS => {
                    // Metadata arrived after a Cluster; fall back to two-pass verification.
                    let full_metadata = self.metadata()?;
                    let mut two_pass = Validation::new(&full_metadata);
                    self.validate_contents(&full_metadata, &mut two_pass)?;
                    return Ok((full_metadata, two_pass));
                }
                ID_CLUSTER => {
                    if validation.is_none() {
                        if !(metadata.has_info && metadata.has_tracks) {
                            let full_metadata = self.metadata()?;
                            let mut two_pass = Validation::new(&full_metadata);
                            self.validate_contents(&full_metadata, &mut two_pass)?;
                            return Ok((full_metadata, two_pass));
                        }
                        validation = Some(Validation::new(&metadata));
                    }
                    if metadata.cluster_positions.len() == MAX_CLUSTER_POSITIONS {
                        return Err(VerifyError::InvalidEbml("too many clusters".into()));
                    }
                    metadata
                        .cluster_positions
                        .push(element.start - self.segment.payload);
                    self.validate_cluster(
                        element,
                        &mut buffer,
                        validation.as_mut().expect("validation initialized"),
                    )?;
                }
                ID_CUES => {
                    while self.offset < element.end {
                        let cue = self.element(element.end)?;
                        if cue.id == ID_CUE_POINT {
                            let data = self.payload(cue, &mut cue_buffer, MAX_CUE_POINT_BYTES)?;
                            parse_cue_point(data, as_usize(cue.payload), &mut pending_cues)?;
                        } else {
                            self.seek_to(cue.end)?;
                        }
                    }
                }
                ID_TAGS => {
                    let data = self.payload(element, &mut buffer, MAX_TAGS_BYTES)?;
                    parse_tags(data, as_usize(element.payload), &mut metadata.tags)?;
                }
                _ => self.seek_to(element.end)?,
            }
        }

        let mut validation = validation.unwrap_or_else(|| Validation::new(&metadata));
        for cue in pending_cues {
            validation.cue(&metadata, cue);
        }
        Ok((metadata, validation))
    }

    // Metadata may follow clusters. Skip media data on this pass and index
    // exact Segment-relative cluster offsets for cue validation.
    pub fn metadata(&mut self) -> Result<SegmentMetadata, VerifyError> {
        self.seek_to(self.segment.payload)?;
        let mut result = SegmentMetadata {
            has_info: false,
            has_tracks: false,
            timestamp_scale_ns: None,
            tracks: Vec::new(),
            cluster_positions: Vec::new(),
            tags: Vec::new(),
        };
        let mut buffer = Vec::new();
        let mut remaining_track_bytes = MAX_METADATA_BYTES;
        while self.offset < self.segment.end {
            let element = self.element(self.segment.end)?;
            match element.id {
                ID_INFO => {
                    let data = self.payload(element, &mut buffer, MAX_METADATA_BYTES)?;
                    parse_info(
                        data,
                        as_usize(element.payload),
                        &mut result.timestamp_scale_ns,
                    )?;
                    result.has_info = true;
                }
                ID_TRACKS => {
                    let data = self.payload(element, &mut buffer, remaining_track_bytes)?;
                    remaining_track_bytes -= data.len();
                    parse_tracks(data, as_usize(element.payload), &mut result.tracks)?;
                    result.has_tracks = true;
                }
                ID_CLUSTER => {
                    if result.cluster_positions.len() == MAX_CLUSTER_POSITIONS {
                        return Err(VerifyError::InvalidEbml("too many clusters".into()));
                    }
                    result
                        .cluster_positions
                        .push(element.start - self.segment.payload);
                    self.seek_to(element.end)?;
                }
                ID_TAGS => {
                    let data = self.payload(element, &mut buffer, MAX_TAGS_BYTES)?;
                    parse_tags(data, as_usize(element.payload), &mut result.tags)?;
                }
                _ => self.seek_to(element.end)?,
            }
        }
        Ok(result)
    }

    pub fn validate_contents(
        &mut self,
        metadata: &SegmentMetadata,
        validation: &mut Validation,
    ) -> Result<(), VerifyError> {
        self.seek_to(self.segment.payload)?;
        let mut blocks = Vec::new();
        let mut cue_buffer = Vec::new();
        let mut parsed_cues = Vec::new();
        while self.offset < self.segment.end {
            let element = self.element(self.segment.end)?;
            match element.id {
                ID_CLUSTER => self.validate_cluster(element, &mut blocks, validation)?,
                ID_CUES => {
                    while self.offset < element.end {
                        let cue = self.element(element.end)?;
                        if cue.id == ID_CUE_POINT {
                            let data = self.payload(cue, &mut cue_buffer, MAX_CUE_POINT_BYTES)?;
                            parse_cue_point(data, as_usize(cue.payload), &mut parsed_cues)?;
                            for position in parsed_cues.drain(..) {
                                validation.cue(metadata, position);
                            }
                        } else {
                            self.seek_to(cue.end)?;
                        }
                    }
                }
                _ => self.seek_to(element.end)?,
            }
        }
        Ok(())
    }

    fn validate_cluster(
        &mut self,
        cluster: Element,
        buffer: &mut Vec<u8>,
        validation: &mut Validation,
    ) -> Result<(), VerifyError> {
        while self.offset < cluster.end {
            let element = self.element(cluster.end)?;
            if element.id != ID_SIMPLE_BLOCK {
                self.seek_to(element.end)?;
                continue;
            }

            let track_number = self.read_vint(element.end, false)?.ok_or_else(|| {
                VerifyError::InvalidEbml("unknown track number VINT in SimpleBlock".into())
            })?;
            let mut header = [0; 3];
            self.read_exact(element.end, &mut header)?;
            let payload = if validation.needs_payload(track_number) {
                self.payload(element, buffer, MAX_BLOCK_BYTES)?
            } else {
                self.seek_to(element.end)?;
                &[]
            };
            validation.block(&ParsedSimpleBlock {
                track_number,
                flags: header[2],
                payload,
            });
        }
        Ok(())
    }

    fn element(&mut self, parent_end: u64) -> Result<Element, VerifyError> {
        let start = self.offset;
        let id = self
            .read_vint(parent_end, true)?
            .expect("EBML element identifiers have no unknown-size marker");
        let size = self.read_vint(parent_end, false)?;
        let payload = self.offset;
        let size = size.unwrap_or(parent_end - payload);
        if size > parent_end - payload {
            return Err(VerifyError::UnexpectedEof {
                offset: as_usize(payload),
                needed: as_usize(size),
            });
        }
        Ok(Element {
            id: u32::try_from(id).expect("EBML ID limited to four bytes"),
            start,
            payload,
            end: payload + size,
        })
    }

    fn read_vint(&mut self, end: u64, is_id: bool) -> Result<Option<u64>, VerifyError> {
        let start = self.offset;
        let mut bytes = [0; 8];
        self.read_exact(end, &mut bytes[..1])?;
        let width = bytes[0].leading_zeros() as usize + 1;
        if bytes[0] == 0 || (is_id && width > 4) {
            return Err(VerifyError::InvalidEbml(format!(
                "invalid EBML VINT at offset {start}"
            )));
        }
        if end - start < width as u64 {
            return Err(VerifyError::UnexpectedEof {
                offset: as_usize(start),
                needed: width,
            });
        }
        self.read_exact(end, &mut bytes[1..width])?;
        if is_id {
            return Ok(Some(
                bytes[..width]
                    .iter()
                    .fold(0, |n, &b| (n << 8) | u64::from(b)),
            ));
        }
        let initial = u64::from(bytes[0] & ((1 << (8 - width)) - 1));
        let value = bytes[1..width]
            .iter()
            .fold(initial, |n, &b| (n << 8) | u64::from(b));
        Ok((value != (1u64 << (7 * width)) - 1).then_some(value))
    }

    fn payload<'a>(
        &mut self,
        element: Element,
        buffer: &'a mut Vec<u8>,
        limit: usize,
    ) -> Result<&'a [u8], VerifyError> {
        let len = element.end - self.offset;
        if len > limit as u64 {
            return Err(VerifyError::InvalidEbml(format!(
                "element {:#x} at byte {} exceeds the verification limit ({limit} bytes)",
                element.id, element.start,
            )));
        }
        buffer.resize(as_usize(len), 0);
        self.read_exact(element.end, buffer)?;
        Ok(buffer)
    }

    fn read_exact(&mut self, end: u64, bytes: &mut [u8]) -> Result<(), VerifyError> {
        let len = bytes.len() as u64;
        if len > end - self.offset {
            return Err(VerifyError::UnexpectedEof {
                offset: as_usize(self.offset),
                needed: bytes.len(),
            });
        }
        self.input.read_exact(bytes)?;
        self.offset += len;
        Ok(())
    }

    fn seek_to(&mut self, offset: u64) -> Result<(), VerifyError> {
        if let Ok(delta) = i64::try_from(i128::from(offset) - i128::from(self.offset)) {
            self.input.seek_relative(delta)?;
        } else {
            self.input.seek(SeekFrom::Start(offset))?;
        }
        self.offset = offset;
        Ok(())
    }
}

fn as_usize(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
    base_offset: usize,
}

impl<'a> Cursor<'a> {
    const fn new(data: &'a [u8], base_offset: usize) -> Self {
        Self {
            data,
            pos: 0,
            base_offset,
        }
    }

    const fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    const fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    const fn abs_offset(&self) -> usize {
        self.base_offset + self.pos
    }

    fn read_element_id(&mut self) -> Result<u32, VerifyError> {
        if self.is_empty() {
            return Err(VerifyError::UnexpectedEof {
                offset: self.abs_offset(),
                needed: 1,
            });
        }
        let first = self.data[self.pos];
        if first == 0 {
            return Err(VerifyError::InvalidEbml(format!(
                "zero leading byte in EBML element ID at offset {}",
                self.abs_offset()
            )));
        }
        let width = (first.leading_zeros() as usize) + 1;
        if width > 4 {
            return Err(VerifyError::InvalidEbml(format!(
                "EBML element ID width {width} exceeds 4 bytes at offset {}",
                self.abs_offset()
            )));
        }
        if self.remaining() < width {
            return Err(VerifyError::UnexpectedEof {
                offset: self.abs_offset(),
                needed: width,
            });
        }
        let mut id = 0u32;
        for i in 0..width {
            id = (id << 8) | u32::from(self.data[self.pos + i]);
        }
        self.pos += width;
        Ok(id)
    }

    /// Reads an EBML data size VINT, returning `None` for the reserved all-ones
    /// "unknown size" marker.
    fn read_vint_size(&mut self) -> Result<Option<u64>, VerifyError> {
        if self.is_empty() {
            return Err(VerifyError::UnexpectedEof {
                offset: self.abs_offset(),
                needed: 1,
            });
        }
        let first = self.data[self.pos];
        if first == 0 {
            return Err(VerifyError::InvalidEbml(format!(
                "zero leading byte in EBML VINT size at offset {}",
                self.abs_offset()
            )));
        }
        let width = (first.leading_zeros() as usize) + 1;
        if width > 8 {
            return Err(VerifyError::InvalidEbml(format!(
                "EBML VINT size width {width} exceeds 8 bytes at offset {}",
                self.abs_offset()
            )));
        }
        if self.remaining() < width {
            return Err(VerifyError::UnexpectedEof {
                offset: self.abs_offset(),
                needed: width,
            });
        }
        let mask = (1u8 << (8 - width)) - 1;
        let mut value = u64::from(first & mask);
        for i in 1..width {
            value = (value << 8) | u64::from(self.data[self.pos + i]);
        }
        self.pos += width;

        let all_ones = (1u64 << (7 * width)) - 1;
        if value == all_ones {
            Ok(None)
        } else {
            Ok(Some(value))
        }
    }

    fn read_element(&mut self) -> Result<(u32, usize, &'a [u8]), VerifyError> {
        let elem_rel_start = self.pos;
        let id = self.read_element_id()?;
        let size = self.read_vint_size()?;
        let slice = if let Some(len) = size {
            let len_usize = usize::try_from(len).map_err(|_| {
                VerifyError::InvalidEbml(format!(
                    "element {id:#x} size {len} exceeds address space"
                ))
            })?;
            if self.remaining() < len_usize {
                return Err(VerifyError::UnexpectedEof {
                    offset: self.abs_offset(),
                    needed: len_usize,
                });
            }
            let s = &self.data[self.pos..self.pos + len_usize];
            self.pos += len_usize;
            s
        } else {
            // Unknown size extends to the end of the enclosing slice.
            let s = &self.data[self.pos..];
            self.pos = self.data.len();
            s
        };
        Ok((id, elem_rel_start, slice))
    }
}

fn decode_uint(bytes: &[u8]) -> Result<u64, VerifyError> {
    if bytes.len() > 8 {
        return Err(VerifyError::InvalidEbml(format!(
            "EBML uint length {} exceeds 8 bytes",
            bytes.len()
        )));
    }
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

fn decode_string(bytes: &[u8]) -> String {
    let trimmed = match bytes.iter().position(|&b| b == 0) {
        Some(idx) => &bytes[..idx],
        None => bytes,
    };
    String::from_utf8_lossy(trimmed).into_owned()
}

fn parse_ebml_header(payload: &[u8], base: usize) -> Result<(), VerifyError> {
    let mut cur = Cursor::new(payload, base);
    let mut doc_type: Option<String> = None;
    while !cur.is_empty() {
        let (id, _, data) = cur.read_element()?;
        if id == ID_DOC_TYPE {
            doc_type = Some(decode_string(data));
        }
    }
    if let Some(dt) = doc_type {
        if dt != "matroska" && dt != "webm" {
            return Err(VerifyError::UnsupportedDocType(dt));
        }
    }
    Ok(())
}

fn parse_info(
    payload: &[u8],
    base: usize,
    timestamp_scale_ns: &mut Option<u64>,
) -> Result<(), VerifyError> {
    let mut cur = Cursor::new(payload, base);
    while !cur.is_empty() {
        let (id, _, data) = cur.read_element()?;
        if id == ID_TIMESTAMP_SCALE {
            *timestamp_scale_ns = Some(decode_uint(data)?);
        }
    }
    Ok(())
}

fn parse_tracks(
    payload: &[u8],
    base: usize,
    tracks: &mut Vec<ParsedTrack>,
) -> Result<(), VerifyError> {
    let mut cur = Cursor::new(payload, base);
    while !cur.is_empty() {
        let (id, _, data) = cur.read_element()?;
        let data_abs = base + (cur.pos - data.len());
        if id == ID_TRACK_ENTRY {
            if tracks.len() == MAX_TRACKS {
                return Err(VerifyError::InvalidEbml("too many track entries".into()));
            }
            tracks.push(parse_track_entry(data, data_abs)?);
        }
    }
    Ok(())
}

fn parse_track_entry(payload: &[u8], base: usize) -> Result<ParsedTrack, VerifyError> {
    let mut track = ParsedTrack {
        track_number: 0,
        track_type: 0,
        codec_id: String::new(),
        codec_private: Vec::new(),
        language_bcp47: None,
        flag_default: true,
        flag_forced: false,
        flag_lacing: true, // RFC 9559 default is 1 when FlagLacing is omitted
        flag_commentary: false,
        flag_hearing_impaired: false,
        flag_visual_impaired: false,
        flag_original: false,
        default_duration_ns: None,
        max_block_addition_id: 0,
        block_addition_mappings: Vec::new(),
    };

    let mut cur = Cursor::new(payload, base);
    while !cur.is_empty() {
        let (id, _, data) = cur.read_element()?;
        let data_abs = base + (cur.pos - data.len());
        match id {
            ID_TRACK_NUMBER => track.track_number = decode_uint(data)?,
            ID_TRACK_TYPE => track.track_type = decode_uint(data)?,
            ID_FLAG_DEFAULT => track.flag_default = decode_uint(data)? != 0,
            ID_FLAG_FORCED => track.flag_forced = decode_uint(data)? != 0,
            ID_FLAG_HEARING_IMPAIRED => track.flag_hearing_impaired = decode_uint(data)? != 0,
            ID_FLAG_VISUAL_IMPAIRED => track.flag_visual_impaired = decode_uint(data)? != 0,
            ID_FLAG_ORIGINAL => track.flag_original = decode_uint(data)? != 0,
            ID_FLAG_COMMENTARY => track.flag_commentary = decode_uint(data)? != 0,
            ID_FLAG_LACING => track.flag_lacing = decode_uint(data)? != 0,
            ID_DEFAULT_DURATION => track.default_duration_ns = Some(decode_uint(data)?),
            ID_MAX_BLOCK_ADDITION_ID => track.max_block_addition_id = decode_uint(data)?,
            ID_LANGUAGE_BCP47 => track.language_bcp47 = Some(decode_string(data)),
            ID_CODEC_ID => track.codec_id = decode_string(data),
            ID_CODEC_PRIVATE => track.codec_private = data.to_vec(),
            ID_BLOCK_ADDITION_MAPPING => {
                track
                    .block_addition_mappings
                    .push(parse_block_addition_mapping(data, data_abs)?);
            }
            _ => {}
        }
    }
    Ok(track)
}

fn parse_block_addition_mapping(
    payload: &[u8],
    base: usize,
) -> Result<ParsedBlockAdditionMapping, VerifyError> {
    let mut mapping = ParsedBlockAdditionMapping {
        mapping_type: None,
        extra_data: Vec::new(),
    };
    let mut cur = Cursor::new(payload, base);
    while !cur.is_empty() {
        let (id, _, data) = cur.read_element()?;
        match id {
            ID_BLOCK_ADD_ID_TYPE => mapping.mapping_type = Some(decode_uint(data)?),
            ID_BLOCK_ADD_ID_EXTRA_DATA => mapping.extra_data = data.to_vec(),
            _ => {}
        }
    }
    Ok(mapping)
}

fn parse_cue_point(
    payload: &[u8],
    base: usize,
    cues: &mut Vec<ParsedCue>,
) -> Result<(), VerifyError> {
    let mut cue_time = 0u64;
    let mut positions: Vec<u64> = Vec::new();
    let mut cur = Cursor::new(payload, base);
    while !cur.is_empty() {
        let (id, _, data) = cur.read_element()?;
        let data_abs = base + (cur.pos - data.len());
        match id {
            ID_CUE_TIME => cue_time = decode_uint(data)?,
            ID_CUE_TRACK_POSITIONS => {
                let mut tcur = Cursor::new(data, data_abs);
                let mut cue_cluster_pos = None;
                while !tcur.is_empty() {
                    let (tid, _, tdata) = tcur.read_element()?;
                    if tid == ID_CUE_CLUSTER_POSITION {
                        cue_cluster_pos = Some(decode_uint(tdata)?);
                    }
                }
                if let Some(pos) = cue_cluster_pos {
                    positions.push(pos);
                }
            }
            _ => {}
        }
    }
    for cue_cluster_position in positions {
        cues.push(ParsedCue {
            cue_time,
            cue_cluster_position,
        });
    }
    Ok(())
}

fn parse_tags(
    payload: &[u8],
    base: usize,
    tags: &mut Vec<(String, String)>,
) -> Result<(), VerifyError> {
    let mut cur = Cursor::new(payload, base);
    while !cur.is_empty() {
        let (id, _, data) = cur.read_element()?;
        let data_abs = base + (cur.pos - data.len());
        if id == ID_TAG {
            parse_tag_entry(data, data_abs, tags)?;
        }
    }
    Ok(())
}

fn parse_tag_entry(
    payload: &[u8],
    base: usize,
    tags: &mut Vec<(String, String)>,
) -> Result<(), VerifyError> {
    let mut cur = Cursor::new(payload, base);
    while !cur.is_empty() {
        let (id, _, data) = cur.read_element()?;
        let data_abs = base + (cur.pos - data.len());
        if id == ID_SIMPLE_TAG {
            parse_simple_tag(data, data_abs, tags)?;
        }
    }
    Ok(())
}

fn parse_simple_tag(
    payload: &[u8],
    base: usize,
    tags: &mut Vec<(String, String)>,
) -> Result<(), VerifyError> {
    let mut name: Option<String> = None;
    let mut value = String::new();
    let mut cur = Cursor::new(payload, base);
    while !cur.is_empty() {
        let (id, _, data) = cur.read_element()?;
        match id {
            ID_TAG_NAME => name = Some(decode_string(data)),
            ID_TAG_STRING => value = decode_string(data),
            _ => {}
        }
    }
    if let Some(tag_name) = name {
        if tags.len() < MAX_TAGS {
            tags.push((tag_name, value));
        }
    }
    Ok(())
}
