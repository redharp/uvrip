//! Single-pass HDMV PGS (`S_HDMV/PGS`) parser and forced-only subtitle splitter.
//!
//! Parses `PCS` (`0x16`), `WDS` (`0x17`), `PDS` (`0x14`), `ODS` (`0x15`), and
//! `END` (`0x80`) segments, walking every `PCS` composition object across both
//! 8-byte uncropped and 16-byte `0x80`-cropped layouts. Extracts `0x40` forced
//! objects into a provisional forced track and synthesizes a Clear `PCS`
//! (`num_composition_objects == 0`) on forced-window exit so forced subtitles
//! never linger on screen.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::ebml::{TrackEntryConfig, TrackType};

/// PGS Palette Definition Segment (`PDS`) type code.
pub const PGS_SEG_PDS: u8 = 0x14;
/// PGS Object Definition Segment (`ODS`) type code.
pub const PGS_SEG_ODS: u8 = 0x15;
/// PGS Presentation Composition Segment (`PCS`) type code.
pub const PGS_SEG_PCS: u8 = 0x16;
/// PGS Window Definition Segment (`WDS`) type code.
pub const PGS_SEG_WDS: u8 = 0x17;
/// PGS End of Display Set (`END`) type code.
pub const PGS_SEG_END: u8 = 0x80;

/// Composition object flag bit indicating 8 trailing crop bytes (16 bytes total).
pub const PGS_FLAG_CROPPED: u8 = 0x80;
/// Composition object flag bit indicating a forced subtitle object.
pub const PGS_FLAG_FORCED: u8 = 0x40;

/// `PCS` `composition_state` for Epoch Start.
pub const PGS_STATE_EPOCH_START: u8 = 0x80;
/// `PCS` `composition_state` for Acquisition Point.
pub const PGS_STATE_ACQUISITION: u8 = 0x40;
/// `PCS` `composition_state` for Normal case (including Clear `PCS`).
pub const PGS_STATE_NORMAL: u8 = 0x00;

/// Errors returned while parsing PGS segments or Display Sets.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PgsError {
    #[error("truncated PGS segment header at offset {offset}")]
    TruncatedSegmentHeader { offset: usize },
    #[error("PGS segment {seg_type:#04x} declared length {declared} exceeds remaining {remaining} bytes")]
    TruncatedSegmentPayload {
        seg_type: u8,
        declared: usize,
        remaining: usize,
    },
    #[error("malformed PCS segment: {0}")]
    MalformedPcs(String),
    #[error("malformed WDS segment: {0}")]
    MalformedWds(String),
    #[error("malformed PDS segment: {0}")]
    MalformedPds(String),
    #[error("malformed ODS segment: {0}")]
    MalformedOds(String),
    #[error("PGS Display Set missing PCS (0x16) segment")]
    MissingPcs,
}

/// A parsed raw PGS segment (`[seg_type, len_be_u16, payload...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgsSegment {
    pub seg_type: u8,
    pub payload: Vec<u8>,
}

/// Optional 8-byte cropping rectangle on a `0x80`-cropped `PCS` object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgsCropRect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

/// A single composition object inside a `PCS` (`0x16`) segment (8 bytes uncropped
/// or 16 bytes when `crop.is_some()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgsCompositionObject {
    pub object_id: u16,
    pub window_id: u8,
    pub flags: u8,
    pub x: u16,
    pub y: u16,
    pub crop: Option<PgsCropRect>,
}

impl PgsCompositionObject {
    /// Returns `true` if the `0x40` forced-on flag bit is set.
    #[must_use]
    pub const fn is_forced(&self) -> bool {
        (self.flags & PGS_FLAG_FORCED) != 0
    }

    /// Returns `true` if the `0x80` object-cropped flag bit is set (16-byte encoding).
    #[must_use]
    pub const fn is_cropped(&self) -> bool {
        (self.flags & PGS_FLAG_CROPPED) != 0
    }

    /// Serializes this composition object into `out` (8 bytes uncropped, 16 bytes cropped).
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.object_id.to_be_bytes());
        out.push(self.window_id);
        let mut flags = self.flags & !(PGS_FLAG_CROPPED);
        if self.crop.is_some() {
            flags |= PGS_FLAG_CROPPED;
        }
        out.push(flags);
        out.extend_from_slice(&self.x.to_be_bytes());
        out.extend_from_slice(&self.y.to_be_bytes());
        if let Some(crop) = self.crop {
            out.extend_from_slice(&crop.x.to_be_bytes());
            out.extend_from_slice(&crop.y.to_be_bytes());
            out.extend_from_slice(&crop.width.to_be_bytes());
            out.extend_from_slice(&crop.height.to_be_bytes());
        }
    }
}

/// Parsed Presentation Composition Segment (`PCS`, `0x16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgsPcs {
    pub video_width: u16,
    pub video_height: u16,
    pub frame_rate: u8,
    pub composition_number: u16,
    pub composition_state: u8,
    pub palette_update_flag: u8,
    pub palette_id: u8,
    pub objects: Vec<PgsCompositionObject>,
}

impl PgsPcs {
    /// Parses a `PCS` (`0x16`) payload, walking all `num_composition_objects`
    /// across both 8-byte uncropped and 16-byte `0x80`-cropped entries.
    pub fn parse(payload: &[u8]) -> Result<Self, PgsError> {
        if payload.len() < 11 {
            return Err(PgsError::MalformedPcs(format!(
                "PCS payload too short ({} bytes, need >= 11)",
                payload.len()
            )));
        }
        let video_width = u16::from_be_bytes([payload[0], payload[1]]);
        let video_height = u16::from_be_bytes([payload[2], payload[3]]);
        let frame_rate = payload[4];
        let composition_number = u16::from_be_bytes([payload[5], payload[6]]);
        let composition_state = payload[7];
        let palette_update_flag = payload[8];
        let palette_id = payload[9];
        let num_objects = usize::from(payload[10]);

        let mut objects = Vec::with_capacity(num_objects);
        let mut pos = 11usize;
        for idx in 0..num_objects {
            if pos + 8 > payload.len() {
                return Err(PgsError::MalformedPcs(format!(
                    "composition object {idx} truncated at offset {pos}"
                )));
            }
            let object_id = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
            let window_id = payload[pos + 2];
            let flags = payload[pos + 3];
            let x = u16::from_be_bytes([payload[pos + 4], payload[pos + 5]]);
            let y = u16::from_be_bytes([payload[pos + 6], payload[pos + 7]]);
            let cropped = (flags & PGS_FLAG_CROPPED) != 0;
            pos += 8;

            let crop = if cropped {
                if pos + 8 > payload.len() {
                    return Err(PgsError::MalformedPcs(format!(
                        "cropped composition object {idx} missing 8-byte crop rect at offset {pos}"
                    )));
                }
                let rect = PgsCropRect {
                    x: u16::from_be_bytes([payload[pos], payload[pos + 1]]),
                    y: u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]),
                    width: u16::from_be_bytes([payload[pos + 4], payload[pos + 5]]),
                    height: u16::from_be_bytes([payload[pos + 6], payload[pos + 7]]),
                };
                pos += 8;
                Some(rect)
            } else {
                None
            };

            objects.push(PgsCompositionObject {
                object_id,
                window_id,
                flags,
                x,
                y,
                crop,
            });
        }

        Ok(Self {
            video_width,
            video_height,
            frame_rate,
            composition_number,
            composition_state,
            palette_update_flag,
            palette_id,
            objects,
        })
    }

    /// Encodes this `PCS` back into its segment payload bytes (without the 3-byte segment header).
    #[must_use]
    pub fn encode_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(11 + self.objects.len() * 16);
        out.extend_from_slice(&self.video_width.to_be_bytes());
        out.extend_from_slice(&self.video_height.to_be_bytes());
        out.push(self.frame_rate);
        out.extend_from_slice(&self.composition_number.to_be_bytes());
        out.push(self.composition_state);
        out.push(self.palette_update_flag);
        out.push(self.palette_id);
        out.push(self.objects.len() as u8);
        for obj in &self.objects {
            obj.encode_into(&mut out);
        }
        out
    }
}

/// Parses a concatenated Matroska/PES PGS byte slice into individual segments.
pub fn parse_pgs_segments(data: &[u8]) -> Result<Vec<PgsSegment>, PgsError> {
    let mut segments = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + 3 > data.len() {
            return Err(PgsError::TruncatedSegmentHeader { offset: pos });
        }
        let seg_type = data[pos];
        let seg_len = usize::from(u16::from_be_bytes([data[pos + 1], data[pos + 2]]));
        pos += 3;
        if pos + seg_len > data.len() {
            return Err(PgsError::TruncatedSegmentPayload {
                seg_type,
                declared: seg_len,
                remaining: data.len() - pos,
            });
        }
        segments.push(PgsSegment {
            seg_type,
            payload: data[pos..pos + seg_len].to_vec(),
        });
        pos += seg_len;
    }
    Ok(segments)
}

/// Appends one framed PGS segment (`[seg_type, len_be_u16, payload...]`) to `out`.
pub fn push_pgs_segment(out: &mut Vec<u8>, seg_type: u8, payload: &[u8]) {
    out.push(seg_type);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Builds a compliant Matroska `S_HDMV/PGS` `TrackEntryConfig`.
#[must_use]
pub fn pgs_track_config(
    track_number: u64,
    language_bcp47: Option<&str>,
    flag_forced: bool,
    provisional: bool,
) -> TrackEntryConfig {
    let mut track = TrackEntryConfig::new(track_number, TrackType::Subtitle, "S_HDMV/PGS");
    track.flag_default = false;
    track.flag_forced = flag_forced;
    track.flag_lacing = Some(false);
    track.language_bcp47 = language_bcp47.map(str::to_owned);
    track.provisional = provisional;
    track
}

/// One emitted Matroska PGS Display Set packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgsDisplaySetPacket {
    pub timestamp_ns: u64,
    pub payload: Vec<u8>,
}

/// Result of processing one complete PGS Display Set through [`ForcedPgsSplitter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgsSplitOutput {
    /// Verbatim Display Set for the full (normal) PGS subtitle track.
    pub full_packet: PgsDisplaySetPacket,
    /// Optional filtered Display Set (forced objects only, or synthesized Clear
    /// `PCS` on forced-window exit) for the provisional trailing forced track.
    pub forced_packet: Option<PgsDisplaySetPacket>,
    /// `true` if `forced_packet` is a synthesized Clear `PCS` (`num_objects == 0`).
    pub synthesized_forced_clear: bool,
}

/// Single-pass forced-only PGS subtitle track splitter.
///
/// Streams Display Sets (or individual PGS segments terminated by `END 0x80`),
/// forwards the original Display Set untouched to the main PGS track, extracts
/// `0x40` forced objects (preserving 8-byte uncropped and 16-byte cropped
/// layouts) into the provisional forced track, and synthesizes a Clear `PCS`
/// whenever a forced display window ends.
#[derive(Debug, Clone, Default)]
pub struct ForcedPgsSplitter {
    forced_active: bool,
    forced_composition_number: u16,
    forced_objects_emitted: u64,
    forced_packets_emitted: u64,
    pending_segments: Vec<PgsSegment>,
    pending_pts_ns: Option<u64>,
    epoch_windows: BTreeMap<u8, [u8; 9]>,
    epoch_palettes: BTreeMap<u8, Vec<u8>>,
    epoch_objects: BTreeMap<u16, Vec<Vec<u8>>>,
}

impl ForcedPgsSplitter {
    /// Creates a new single-pass forced PGS splitter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if at least one forced composition object was emitted to
    /// the provisional forced track (when `false` at mux finish, the provisional
    /// forced `TrackEntry` MUST be pruned in-place via EBML `Void`).
    #[must_use]
    pub const fn has_forced_content(&self) -> bool {
        self.forced_objects_emitted > 0
    }

    /// Returns `true` if a forced subtitle is currently visible on screen.
    #[must_use]
    pub const fn is_forced_active(&self) -> bool {
        self.forced_active
    }

    /// Returns the total number of forced composition objects emitted so far.
    #[must_use]
    pub const fn forced_objects_emitted(&self) -> u64 {
        self.forced_objects_emitted
    }

    /// Returns the total number of forced Display Set packets emitted (including
    /// synthesized Clear `PCS` packets).
    #[must_use]
    pub const fn forced_packets_emitted(&self) -> u64 {
        self.forced_packets_emitted
    }

    /// Feeds one or more PGS segments from a streaming PES payload; emits a
    /// [`PgsSplitOutput`] as soon as an `END` (`0x80`) segment completes the
    /// Display Set.
    pub fn feed_pes_segments(
        &mut self,
        timestamp_ns: u64,
        raw_segments: &[u8],
    ) -> Result<Vec<PgsSplitOutput>, PgsError> {
        let parsed = parse_pgs_segments(raw_segments)?;
        let mut outputs = Vec::new();
        for seg in parsed {
            if self.pending_pts_ns.is_none() || seg.seg_type == PGS_SEG_PCS {
                self.pending_pts_ns = Some(timestamp_ns);
            }
            let is_end = seg.seg_type == PGS_SEG_END;
            self.pending_segments.push(seg);
            if is_end {
                let pts = self.pending_pts_ns.take().unwrap_or(timestamp_ns);
                let segments = std::mem::take(&mut self.pending_segments);
                outputs.push(self.process_parsed_display_set(pts, &segments)?);
            }
        }
        Ok(outputs)
    }

    /// Processes one complete PGS Display Set (ending in `END` `0x80`).
    pub fn process_display_set(
        &mut self,
        timestamp_ns: u64,
        raw_display_set: &[u8],
    ) -> Result<PgsSplitOutput, PgsError> {
        let segments = parse_pgs_segments(raw_display_set)?;
        self.process_parsed_display_set(timestamp_ns, &segments)
    }

    fn process_parsed_display_set(
        &mut self,
        timestamp_ns: u64,
        segments: &[PgsSegment],
    ) -> Result<PgsSplitOutput, PgsError> {
        let mut pcs: Option<PgsPcs> = None;
        let mut wds_segments: Vec<&[u8]> = Vec::new();
        let mut pds_segments: Vec<&[u8]> = Vec::new();
        let mut ods_segments: Vec<&[u8]> = Vec::new();

        for seg in segments {
            match seg.seg_type {
                PGS_SEG_PCS => pcs = Some(PgsPcs::parse(&seg.payload)?),
                PGS_SEG_WDS => wds_segments.push(&seg.payload),
                PGS_SEG_PDS => pds_segments.push(&seg.payload),
                PGS_SEG_ODS => ods_segments.push(&seg.payload),
                _ => {}
            }
        }

        let pcs = pcs.ok_or(PgsError::MissingPcs)?;
        let ds_cache = self.ingest_epoch_definitions(
            pcs.composition_state,
            &wds_segments,
            &pds_segments,
            &ods_segments,
        )?;

        let mut full_bytes = Vec::new();
        for seg in segments {
            push_pgs_segment(&mut full_bytes, seg.seg_type, &seg.payload);
        }
        let full_packet = PgsDisplaySetPacket {
            timestamp_ns,
            payload: full_bytes,
        };

        let forced_objects: Vec<PgsCompositionObject> = pcs
            .objects
            .iter()
            .copied()
            .filter(PgsCompositionObject::is_forced)
            .collect();

        if !forced_objects.is_empty() {
            let forced_bytes = self.build_forced_display_set(&pcs, &forced_objects, &ds_cache);
            self.forced_active = true;
            self.forced_objects_emitted += forced_objects.len() as u64;
            self.forced_packets_emitted += 1;

            return Ok(PgsSplitOutput {
                full_packet,
                forced_packet: Some(PgsDisplaySetPacket {
                    timestamp_ns,
                    payload: forced_bytes,
                }),
                synthesized_forced_clear: false,
            });
        }

        if self.forced_active {
            let clear_bytes = self.build_clear_display_set(&pcs);
            self.forced_active = false;
            self.forced_packets_emitted += 1;

            return Ok(PgsSplitOutput {
                full_packet,
                forced_packet: Some(PgsDisplaySetPacket {
                    timestamp_ns,
                    payload: clear_bytes,
                }),
                synthesized_forced_clear: true,
            });
        }

        Ok(PgsSplitOutput {
            full_packet,
            forced_packet: None,
            synthesized_forced_clear: false,
        })
    }

    fn ingest_epoch_definitions(
        &mut self,
        composition_state: u8,
        wds_segments: &[&[u8]],
        pds_segments: &[&[u8]],
        ods_segments: &[&[u8]],
    ) -> Result<DisplaySetDefs, PgsError> {
        if composition_state == PGS_STATE_EPOCH_START {
            self.epoch_windows.clear();
            self.epoch_palettes.clear();
            self.epoch_objects.clear();
        }

        let mut windows: BTreeMap<u8, [u8; 9]> = BTreeMap::new();
        for wds in wds_segments {
            parse_wds_entries(wds, &mut windows)?;
        }
        for (&wid, &entry) in &windows {
            self.epoch_windows.insert(wid, entry);
        }

        let mut palettes: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
        for pds in pds_segments {
            if pds.len() < 2 {
                return Err(PgsError::MalformedPds(format!(
                    "PDS payload too short ({} bytes)",
                    pds.len()
                )));
            }
            let palette_id = pds[0];
            palettes.insert(palette_id, (*pds).to_vec());
            self.epoch_palettes.insert(palette_id, (*pds).to_vec());
        }

        let mut objects: BTreeMap<u16, Vec<Vec<u8>>> = BTreeMap::new();
        for ods in ods_segments {
            if ods.len() < 4 {
                return Err(PgsError::MalformedOds(format!(
                    "ODS payload too short ({} bytes)",
                    ods.len()
                )));
            }
            let obj_id = u16::from_be_bytes([ods[0], ods[1]]);
            let seq_flag = ods[3];
            objects.entry(obj_id).or_default().push((*ods).to_vec());
            if (seq_flag & 0x80) != 0 {
                self.epoch_objects.insert(obj_id, vec![(*ods).to_vec()]);
            } else {
                self.epoch_objects
                    .entry(obj_id)
                    .or_default()
                    .push((*ods).to_vec());
            }
        }

        Ok(DisplaySetDefs {
            windows,
            palettes,
            objects,
        })
    }

    fn build_forced_display_set(
        &mut self,
        pcs: &PgsPcs,
        forced_objects: &[PgsCompositionObject],
        ds_defs: &DisplaySetDefs,
    ) -> Vec<u8> {
        let ref_windows: BTreeSet<u8> = forced_objects.iter().map(|o| o.window_id).collect();
        let ref_objects: BTreeSet<u16> = forced_objects.iter().map(|o| o.object_id).collect();

        let forced_state = if self.forced_active {
            pcs.composition_state
        } else {
            PGS_STATE_EPOCH_START
        };
        let forced_pcs = PgsPcs {
            video_width: pcs.video_width,
            video_height: pcs.video_height,
            frame_rate: pcs.frame_rate,
            composition_number: self.forced_composition_number,
            composition_state: forced_state,
            palette_update_flag: pcs.palette_update_flag,
            palette_id: pcs.palette_id,
            objects: forced_objects.to_vec(),
        };
        self.forced_composition_number = self.forced_composition_number.wrapping_add(1);

        let mut forced_bytes = Vec::new();
        push_pgs_segment(&mut forced_bytes, PGS_SEG_PCS, &forced_pcs.encode_payload());

        let mut win_entries: Vec<[u8; 9]> = Vec::new();
        for &wid in &ref_windows {
            if let Some(&entry) = ds_defs
                .windows
                .get(&wid)
                .or_else(|| self.epoch_windows.get(&wid))
            {
                win_entries.push(entry);
            }
        }
        if !win_entries.is_empty() {
            let mut wds_payload = Vec::with_capacity(1 + win_entries.len() * 9);
            wds_payload.push(win_entries.len() as u8);
            for entry in &win_entries {
                wds_payload.extend_from_slice(entry);
            }
            push_pgs_segment(&mut forced_bytes, PGS_SEG_WDS, &wds_payload);
        }

        if let Some(pds) = ds_defs
            .palettes
            .get(&pcs.palette_id)
            .or_else(|| self.epoch_palettes.get(&pcs.palette_id))
        {
            push_pgs_segment(&mut forced_bytes, PGS_SEG_PDS, pds);
        }

        for &oid in &ref_objects {
            if let Some(frags) = ds_defs
                .objects
                .get(&oid)
                .or_else(|| self.epoch_objects.get(&oid))
            {
                for frag in frags {
                    push_pgs_segment(&mut forced_bytes, PGS_SEG_ODS, frag);
                }
            }
        }

        push_pgs_segment(&mut forced_bytes, PGS_SEG_END, &[]);
        forced_bytes
    }

    fn build_clear_display_set(&mut self, pcs: &PgsPcs) -> Vec<u8> {
        let clear_pcs = PgsPcs {
            video_width: pcs.video_width,
            video_height: pcs.video_height,
            frame_rate: pcs.frame_rate,
            composition_number: self.forced_composition_number,
            composition_state: PGS_STATE_NORMAL,
            palette_update_flag: 0x00,
            palette_id: pcs.palette_id,
            objects: Vec::new(),
        };
        self.forced_composition_number = self.forced_composition_number.wrapping_add(1);

        let mut clear_bytes = Vec::with_capacity(17);
        push_pgs_segment(&mut clear_bytes, PGS_SEG_PCS, &clear_pcs.encode_payload());
        push_pgs_segment(&mut clear_bytes, PGS_SEG_END, &[]);
        clear_bytes
    }
}

struct DisplaySetDefs {
    windows: BTreeMap<u8, [u8; 9]>,
    palettes: BTreeMap<u8, Vec<u8>>,
    objects: BTreeMap<u16, Vec<Vec<u8>>>,
}

fn parse_wds_entries(payload: &[u8], out: &mut BTreeMap<u8, [u8; 9]>) -> Result<(), PgsError> {
    if payload.is_empty() {
        return Err(PgsError::MalformedWds("empty WDS payload".to_owned()));
    }
    let num_windows = usize::from(payload[0]);
    let expected = 1 + num_windows * 9;
    if payload.len() < expected {
        return Err(PgsError::MalformedWds(format!(
            "WDS declares {num_windows} windows (need {expected} bytes, got {})",
            payload.len()
        )));
    }
    for i in 0..num_windows {
        let start = 1 + i * 9;
        let mut entry = [0u8; 9];
        entry.copy_from_slice(&payload[start..start + 9]);
        out.insert(entry[0], entry);
    }
    Ok(())
}
