//! Single-pass streaming `MatroskaMuxer<W: Write + Seek>`.
//!
//! Writes `EBML` header, `Segment` (with 8-byte size placeholder), fixed-width
//! reserved `SeekHead`, `Info` (`TimestampScale = 100_000` ns by default, with
//! in-place patchable `Duration`), `Tracks` (recording exact file spans for
//! provisional trailing tracks such as forced PGS), and streaming `Cluster` /
//! `SimpleBlock` elements.
//!
//! On [`MatroskaMuxer::finish`], any provisional track with 0 written packets
//! is replaced **in-place** with an exact-length EBML `Void` (`0xEC`) element
//! so **zero `Cluster` bytes move**, followed by 64-bit `Cues`, optional
//! `Chapters`, and in-place patching of `SeekHead`, `Info.Duration`, and
//! `Segment` size.

use std::collections::HashMap;
use std::io::{Seek, SeekFrom, Write};

use thiserror::Error;

use crate::ebml::{
    self, encode_chapters, encode_cues, encode_seek_head, encode_tags, encode_tracks_with_spans,
    encode_vint_unknown, encode_void_exact, id, write_ebml_header, write_simple_block_header,
    write_uint, write_vint_size_fixed, write_void_exact, CuePoint, EbmlError, EditionEntry,
    LacingMode, MatroskaTag, SeekEntry, SegmentInfo, TrackEntryConfig, TrackType,
    DEFAULT_TIMESTAMP_SCALE_NS,
};

/// Default maximum cluster duration (2.5 s; safely inside `i16::MAX` ticks at
/// `100_000` ns `TimestampScale`, which spans `3.2767` s).
pub const DEFAULT_MAX_CLUSTER_DURATION_NS: u64 = 2_500_000_000;

/// Default maximum cluster byte size (5 MiB).
pub const DEFAULT_MAX_CLUSTER_BYTES: u64 = 5 * 1024 * 1024;

/// Default minimum elapsed cluster duration before a primary-track keyframe
/// starts a fresh GOP-aligned cluster (1.0 s).
pub const DEFAULT_MIN_KEYFRAME_CLUSTER_NS: u64 = 1_000_000_000;

/// Errors produced by [`MatroskaMuxer`].
#[derive(Debug, Error)]
pub enum MkvError {
    #[error("I/O error writing Matroska stream: {0}")]
    Io(#[from] std::io::Error),
    #[error("EBML encoding error: {0}")]
    Ebml(#[from] EbmlError),
    #[error("invalid muxer configuration: {0}")]
    InvalidConfig(String),
    #[error("unknown track number {0}")]
    UnknownTrack(u64),
    #[error("packet timestamp {timestamp_ns} ns cannot fit in cluster relative timestamp")]
    RelativeTimestampOverflow { timestamp_ns: u64 },
}

/// Configuration for [`MatroskaMuxer`].
#[derive(Debug, Clone)]
pub struct MuxerConfig {
    pub info: SegmentInfo,
    pub tracks: Vec<TrackEntryConfig>,
    pub chapters: Vec<EditionEntry>,
    pub tags: Vec<MatroskaTag>,
    pub max_cluster_duration_ns: u64,
    pub max_cluster_bytes: u64,
    pub min_keyframe_cluster_ns: u64,
}

impl MuxerConfig {
    /// Creates a `MuxerConfig` using `TimestampScale = 100_000` ns and the
    /// provided tracks.
    #[must_use]
    pub fn new(tracks: Vec<TrackEntryConfig>) -> Self {
        Self {
            info: SegmentInfo {
                timestamp_scale_ns: DEFAULT_TIMESTAMP_SCALE_NS,
                ..SegmentInfo::default()
            },
            tracks,
            chapters: Vec::new(),
            tags: Vec::new(),
            max_cluster_duration_ns: DEFAULT_MAX_CLUSTER_DURATION_NS,
            max_cluster_bytes: DEFAULT_MAX_CLUSTER_BYTES,
            min_keyframe_cluster_ns: DEFAULT_MIN_KEYFRAME_CLUSTER_NS,
        }
    }
}

/// Summary returned when [`MatroskaMuxer::finish`] completes.
#[derive(Debug)]
pub struct MuxFinishReport<W> {
    /// Underlying seekable writer positioned at end-of-file and flushed.
    pub writer: W,
    /// Absolute byte offset where `Segment` payload starts.
    pub segment_data_offset: u64,
    /// `Segment`-relative byte offsets of every written `Cluster`.
    pub cluster_positions: Vec<u64>,
    /// Absolute byte offsets of every written `Cluster` in the output stream.
    pub cluster_file_offsets: Vec<u64>,
    /// Track numbers of provisional tracks pruned in-place via EBML `Void`.
    pub pruned_tracks: Vec<u64>,
    /// Number of `CuePoint` records written in `Cues`.
    pub cue_count: usize,
    /// Total output byte length from stream start to end of `Segment`.
    pub total_bytes: u64,
    /// Maximum media end timestamp in nanoseconds written into `Info.Duration`.
    pub duration_ns: u64,
}

#[derive(Debug, Clone)]
struct TrackState {
    track_number: u64,
    provisional: bool,
    entry_file_start: u64,
    entry_byte_len: usize,
    default_duration_ns: Option<u64>,
    packet_count: u64,
}

#[derive(Debug, Clone, Copy)]
struct OpenCluster {
    cluster_rel_pos: u64,
    size_file_pos: u64,
    data_start_file_pos: u64,
    timestamp_ticks: u64,
    block_count: u64,
    data_bytes: u64,
    cued_this_cluster: bool,
}

/// Single-pass streaming Matroska muxer operating over any `W: Write + Seek`.
#[derive(Debug)]
pub struct MatroskaMuxer<W: Write + Seek> {
    writer: W,
    timestamp_scale_ns: u64,
    max_cluster_duration_ns: u64,
    max_cluster_bytes: u64,
    min_keyframe_cluster_ns: u64,

    stream_start_pos: u64,
    segment_size_pos: u64,
    segment_data_offset: u64,
    seek_head_file_pos: u64,
    seek_head_reserved_len: usize,
    info_rel_pos: u64,
    duration_file_pos: u64,
    tracks_rel_pos: u64,

    tracks: Vec<TrackState>,
    track_index: HashMap<u64, usize>,
    cue_track_number: u64,

    open_cluster: Option<OpenCluster>,
    cluster_positions: Vec<u64>,
    cues: Vec<CuePoint>,
    chapters: Vec<EditionEntry>,
    tags: Vec<MatroskaTag>,
    max_end_ns: u64,
    block_header: Vec<u8>,
}

impl<W: Write + Seek> MatroskaMuxer<W> {
    /// Initializes the Matroska header, `Segment`, reserved `SeekHead`, `Info`,
    /// and `Tracks` (recording exact byte spans of every `TrackEntry` for
    /// zero-shift in-place EBML `Void` pruning on [`Self::finish`]).
    pub fn new(mut writer: W, config: MuxerConfig) -> Result<Self, MkvError> {
        let track_index = validate_config(&config)?;
        let cue_track_number = select_cue_track(&config.tracks);
        let stream_start_pos = writer.stream_position()?;

        // 1. EBML Header + Segment header + 8-byte VINT size placeholder
        let mut header = Vec::with_capacity(64);
        write_ebml_header(&mut header)?;
        writer.write_all(&header)?;
        writer.write_all(id::SEGMENT)?;
        let segment_size_pos = writer.stream_position()?;
        writer.write_all(&encode_vint_unknown(8)?)?;
        let segment_data_offset = writer.stream_position()?;

        // 2. Reserved fixed-width SeekHead (5 entries: Info, Tracks, Cues, Chapters, Tags)
        let seek_head_file_pos = writer.stream_position()?;
        let placeholder_seek = encode_placeholder_seek_head()?;
        let seek_head_reserved_len = placeholder_seek.len();
        writer.write_all(&placeholder_seek)?;

        // 3. Segment Info (with in-place patchable 8-byte IEEE-754 f64 Duration)
        let info_file_pos = writer.stream_position()?;
        let info_rel_pos = info_file_pos - segment_data_offset;
        let mut info = config.info;
        info.duration_scaled = Some(0.0);
        let (info_bytes, dur_rel_offset) = info.encode_with_duration_offset()?;
        let duration_file_pos = info_file_pos
            + dur_rel_offset
                .ok_or_else(|| MkvError::InvalidConfig("missing Info.Duration slot".to_owned()))?
                as u64;
        writer.write_all(&info_bytes)?;

        // 4. Tracks (recording exact file spans for every TrackEntry)
        let tracks_file_pos = writer.stream_position()?;
        let tracks_rel_pos = tracks_file_pos - segment_data_offset;
        let encoded_tracks = encode_tracks_with_spans(&config.tracks)?;
        writer.write_all(&encoded_tracks.bytes)?;

        let tracks = config
            .tracks
            .iter()
            .zip(encoded_tracks.entry_spans)
            .map(|(t, (rel_start, len))| TrackState {
                track_number: t.track_number,
                provisional: t.provisional,
                entry_file_start: tracks_file_pos + rel_start as u64,
                entry_byte_len: len,
                default_duration_ns: t.default_duration_ns,
                packet_count: 0,
            })
            .collect();

        Ok(Self {
            writer,
            timestamp_scale_ns: info.timestamp_scale_ns,
            max_cluster_duration_ns: config.max_cluster_duration_ns.max(info.timestamp_scale_ns),
            max_cluster_bytes: config.max_cluster_bytes.max(1024),
            min_keyframe_cluster_ns: config.min_keyframe_cluster_ns,
            stream_start_pos,
            segment_size_pos,
            segment_data_offset,
            seek_head_file_pos,
            seek_head_reserved_len,
            info_rel_pos,
            duration_file_pos,
            tracks_rel_pos,
            tracks,
            track_index,
            cue_track_number,
            open_cluster: None,
            cluster_positions: Vec::new(),
            cues: Vec::new(),
            chapters: config.chapters,
            tags: config.tags,
            max_end_ns: 0,
            block_header: Vec::new(),
        })
    }

    /// Borrows the underlying writer (useful for inspecting written cluster
    /// positions before [`Self::finish`] performs in-place header pruning).
    #[must_use]
    pub const fn writer(&self) -> &W {
        &self.writer
    }

    /// Returns the absolute byte offset where `Segment` payload begins.
    #[must_use]
    pub const fn segment_data_offset(&self) -> u64 {
        self.segment_data_offset
    }

    /// Returns `Segment`-relative byte offsets of all `Cluster`s started so far.
    #[must_use]
    pub fn cluster_positions(&self) -> &[u64] {
        &self.cluster_positions
    }

    /// Returns absolute byte offsets of all `Cluster`s started so far.
    #[must_use]
    pub fn cluster_file_offsets(&self) -> Vec<u64> {
        self.cluster_positions
            .iter()
            .map(|&rel| self.segment_data_offset + rel)
            .collect()
    }

    /// Returns the recorded `(file_offset, byte_len)` span of `track_number`'s
    /// `TrackEntry` element inside `Tracks`.
    #[must_use]
    pub fn track_entry_span(&self, track_number: u64) -> Option<(u64, usize)> {
        let &idx = self.track_index.get(&track_number)?;
        let t = &self.tracks[idx];
        Some((t.entry_file_start, t.entry_byte_len))
    }

    /// Returns how many packets have been written to `track_number` so far.
    #[must_use]
    pub fn track_packet_count(&self, track_number: u64) -> Option<u64> {
        let &idx = self.track_index.get(&track_number)?;
        Some(self.tracks[idx].packet_count)
    }

    /// Sets or replaces the `Chapters` editions to emit on [`Self::finish`].
    pub fn set_chapters(&mut self, editions: Vec<EditionEntry>) {
        self.chapters = editions;
    }

    /// Sets or replaces the `Tags` entries to emit on [`Self::finish`].
    pub fn set_tags(&mut self, tags: Vec<MatroskaTag>) {
        self.tags = tags;
    }

    /// Streams one unlaced elementary-stream packet into a `Cluster` as a
    /// `SimpleBlock` (`0xA3`), rotating clusters and recording `Cues` as needed.
    pub fn write_packet(
        &mut self,
        track_number: u64,
        timestamp_ns: u64,
        keyframe: bool,
        data: &[u8],
    ) -> Result<(), MkvError> {
        let Some(&track_idx) = self.track_index.get(&track_number) else {
            return Err(MkvError::UnknownTrack(track_number));
        };

        let ts_ticks = timestamp_ns / self.timestamp_scale_ns;
        let max_cluster_ticks =
            (self.max_cluster_duration_ns / self.timestamp_scale_ns).min(i16::MAX as u64);
        let min_kf_ticks =
            (self.min_keyframe_cluster_ns / self.timestamp_scale_ns).min(i16::MAX as u64);

        let need_new_cluster = match self.open_cluster {
            None => true,
            Some(cl) => {
                let rel = i128::from(ts_ticks) - i128::from(cl.timestamp_ticks);
                let out_of_i16 = rel < i128::from(i16::MIN) || rel > i128::from(i16::MAX);
                let duration_exceeded = rel >= i128::from(max_cluster_ticks);
                let bytes_exceeded = cl.data_bytes >= self.max_cluster_bytes;
                let gop_boundary = keyframe
                    && track_number == self.cue_track_number
                    && cl.block_count > 0
                    && rel >= i128::from(min_kf_ticks);
                out_of_i16 || duration_exceeded || bytes_exceeded || gop_boundary
            }
        };

        if need_new_cluster {
            self.open_new_cluster(ts_ticks)?;
        }

        let cluster = self.open_cluster.as_mut().expect("cluster opened above");
        let rel_i128 = i128::from(ts_ticks) - i128::from(cluster.timestamp_ticks);
        let rel_ts = i16::try_from(rel_i128)
            .map_err(|_| MkvError::RelativeTimestampOverflow { timestamp_ns })?;

        self.block_header.clear();
        write_simple_block_header(
            &mut self.block_header,
            track_number,
            rel_ts,
            keyframe,
            LacingMode::None,
            data.len(),
        )?;
        self.writer.write_all(&self.block_header)?;
        self.writer.write_all(data)?;

        if keyframe && track_number == self.cue_track_number && !cluster.cued_this_cluster {
            self.cues.push(CuePoint {
                cue_time: ts_ticks,
                cue_track: track_number,
                cue_cluster_position: cluster.cluster_rel_pos,
                cue_relative_position: None,
            });
            cluster.cued_this_cluster = true;
        }

        cluster.block_count += 1;
        cluster.data_bytes += (self.block_header.len() + data.len()) as u64;

        let track = &mut self.tracks[track_idx];
        track.packet_count += 1;
        let pkt_end_ns = timestamp_ns.saturating_add(track.default_duration_ns.unwrap_or(0));
        if pkt_end_ns > self.max_end_ns {
            self.max_end_ns = pkt_end_ns;
        }
        Ok(())
    }

    /// Finalizes the Matroska stream in-place with zero `Cluster` offset shift:
    /// 1. Closes the active `Cluster` (patching its 8-byte VINT size).
    /// 2. Replaces every empty provisional `TrackEntry` span in-place with an
    ///    exact-length EBML `Void` (`0xEC`).
    /// 3. Appends 64-bit `Cues` and optional `Chapters`.
    /// 4. Patches `SeekHead`, `Info.Duration`, and `Segment` size in-place.
    pub fn finish(mut self) -> Result<MuxFinishReport<W>, MkvError> {
        self.close_current_cluster()?;
        let after_clusters_pos = self.writer.stream_position()?;

        // In-place EBML Void pruning of empty provisional tracks (e.g. S_forced
        // tracks with 0 packets). Never moves a single Cluster byte!
        let mut pruned_tracks = Vec::new();
        for track in &self.tracks {
            if track.provisional && track.packet_count == 0 {
                let void_bytes = encode_void_exact(track.entry_byte_len)?;
                debug_assert_eq!(void_bytes.len(), track.entry_byte_len);
                self.writer.seek(SeekFrom::Start(track.entry_file_start))?;
                self.writer.write_all(&void_bytes)?;
                pruned_tracks.push(track.track_number);
            }
        }

        self.writer.seek(SeekFrom::Start(after_clusters_pos))?;

        // Write 64-bit Cues
        let cues_rel_pos = if self.cues.is_empty() {
            None
        } else {
            let pos = self.writer.stream_position()? - self.segment_data_offset;
            let cues_bytes = encode_cues(&self.cues)?;
            self.writer.write_all(&cues_bytes)?;
            Some(pos)
        };

        // Write optional Chapters
        let chapters_rel_pos = if self.chapters.is_empty() {
            None
        } else {
            let pos = self.writer.stream_position()? - self.segment_data_offset;
            let chapters_bytes = encode_chapters(&self.chapters)?;
            self.writer.write_all(&chapters_bytes)?;
            Some(pos)
        };

        // Write optional Tags
        let has_tags = self
            .tags
            .iter()
            .any(|tag| tag.simple_tags.iter().any(|st| !st.name.trim().is_empty()));
        let tags_rel_pos = if has_tags {
            let pos = self.writer.stream_position()? - self.segment_data_offset;
            let tags_bytes = encode_tags(&self.tags)?;
            self.writer.write_all(&tags_bytes)?;
            Some(pos)
        } else {
            None
        };

        let segment_end_pos = self.writer.stream_position()?;

        // Patch SeekHead in-place (padding any unused reserved slots with Void)
        self.patch_seek_head(cues_rel_pos, chapters_rel_pos, tags_rel_pos)?;

        // Patch Info.Duration in-place
        let duration_scaled = (self.max_end_ns as f64) / (self.timestamp_scale_ns as f64);
        self.writer.seek(SeekFrom::Start(self.duration_file_pos))?;
        self.writer.write_all(&duration_scaled.to_be_bytes())?;

        // Patch Segment 8-byte VINT size in-place
        let segment_data_len = segment_end_pos - self.segment_data_offset;
        let mut seg_size_vint = Vec::with_capacity(8);
        write_vint_size_fixed(&mut seg_size_vint, segment_data_len, 8)?;
        self.writer.seek(SeekFrom::Start(self.segment_size_pos))?;
        self.writer.write_all(&seg_size_vint)?;

        self.writer.seek(SeekFrom::Start(segment_end_pos))?;
        self.writer.flush()?;

        let cluster_file_offsets = self
            .cluster_positions
            .iter()
            .map(|&rel| self.segment_data_offset + rel)
            .collect();

        Ok(MuxFinishReport {
            writer: self.writer,
            segment_data_offset: self.segment_data_offset,
            cluster_positions: self.cluster_positions,
            cluster_file_offsets,
            pruned_tracks,
            cue_count: self.cues.len(),
            total_bytes: segment_end_pos - self.stream_start_pos,
            duration_ns: self.max_end_ns,
        })
    }

    fn open_new_cluster(&mut self, timestamp_ticks: u64) -> Result<(), MkvError> {
        self.close_current_cluster()?;
        let cluster_file_pos = self.writer.stream_position()?;
        let cluster_rel_pos = cluster_file_pos - self.segment_data_offset;

        self.writer.write_all(id::CLUSTER)?;
        let size_file_pos = self.writer.stream_position()?;
        let unknown_vint_8 = encode_vint_unknown(8)?;
        self.writer.write_all(&unknown_vint_8)?;
        let data_start_file_pos = self.writer.stream_position()?;

        let mut ts_elem = Vec::with_capacity(12);
        write_uint(&mut ts_elem, id::TIMESTAMP, timestamp_ticks)?;
        self.writer.write_all(&ts_elem)?;

        self.cluster_positions.push(cluster_rel_pos);
        self.open_cluster = Some(OpenCluster {
            cluster_rel_pos,
            size_file_pos,
            data_start_file_pos,
            timestamp_ticks,
            block_count: 0,
            data_bytes: ts_elem.len() as u64,
            cued_this_cluster: false,
        });
        Ok(())
    }

    fn close_current_cluster(&mut self) -> Result<(), MkvError> {
        let Some(cl) = self.open_cluster.take() else {
            return Ok(());
        };
        let end_pos = self.writer.stream_position()?;
        let payload_len = end_pos - cl.data_start_file_pos;
        let mut size_vint = Vec::with_capacity(8);
        ebml::write_vint_size_fixed(&mut size_vint, payload_len, 8)?;
        self.writer.seek(SeekFrom::Start(cl.size_file_pos))?;
        self.writer.write_all(&size_vint)?;
        self.writer.seek(SeekFrom::Start(end_pos))?;
        Ok(())
    }

    fn patch_seek_head(
        &mut self,
        cues_rel_pos: Option<u64>,
        chapters_rel_pos: Option<u64>,
        tags_rel_pos: Option<u64>,
    ) -> Result<(), MkvError> {
        let mut seek_entries = Vec::with_capacity(5);
        seek_entries.push(SeekEntry {
            element_id: id::INFO,
            segment_position: self.info_rel_pos,
        });
        seek_entries.push(SeekEntry {
            element_id: id::TRACKS,
            segment_position: self.tracks_rel_pos,
        });
        if let Some(pos) = cues_rel_pos {
            seek_entries.push(SeekEntry {
                element_id: id::CUES,
                segment_position: pos,
            });
        }
        if let Some(pos) = chapters_rel_pos {
            seek_entries.push(SeekEntry {
                element_id: id::CHAPTERS,
                segment_position: pos,
            });
        }
        if let Some(pos) = tags_rel_pos {
            seek_entries.push(SeekEntry {
                element_id: id::TAGS,
                segment_position: pos,
            });
        }
        let mut seek_head_bytes = encode_seek_head(&seek_entries)?;
        if seek_head_bytes.len() < self.seek_head_reserved_len {
            let pad = self.seek_head_reserved_len - seek_head_bytes.len();
            write_void_exact(&mut seek_head_bytes, pad)?;
        }
        debug_assert_eq!(seek_head_bytes.len(), self.seek_head_reserved_len);
        self.writer.seek(SeekFrom::Start(self.seek_head_file_pos))?;
        self.writer.write_all(&seek_head_bytes)?;
        Ok(())
    }
}

fn validate_config(config: &MuxerConfig) -> Result<HashMap<u64, usize>, MkvError> {
    if config.info.timestamp_scale_ns == 0 {
        return Err(MkvError::InvalidConfig(
            "TimestampScale must be > 0".to_owned(),
        ));
    }
    if config.tracks.is_empty() {
        return Err(MkvError::InvalidConfig(
            "at least one track is required".to_owned(),
        ));
    }

    let mut track_index = HashMap::with_capacity(config.tracks.len());
    for (idx, t) in config.tracks.iter().enumerate() {
        if t.track_number == 0 {
            return Err(MkvError::InvalidConfig(
                "TrackNumber must be >= 1".to_owned(),
            ));
        }
        if track_index.insert(t.track_number, idx).is_some() {
            return Err(MkvError::InvalidConfig(format!(
                "duplicate TrackNumber {}",
                t.track_number
            )));
        }
    }
    Ok(track_index)
}

fn encode_placeholder_seek_head() -> Result<Vec<u8>, EbmlError> {
    encode_seek_head(&[
        SeekEntry {
            element_id: id::INFO,
            segment_position: 0,
        },
        SeekEntry {
            element_id: id::TRACKS,
            segment_position: 0,
        },
        SeekEntry {
            element_id: id::CUES,
            segment_position: 0,
        },
        SeekEntry {
            element_id: id::CHAPTERS,
            segment_position: 0,
        },
        SeekEntry {
            element_id: id::TAGS,
            segment_position: 0,
        },
    ])
}

fn select_cue_track(tracks: &[TrackEntryConfig]) -> u64 {
    if let Some(v) = tracks
        .iter()
        .find(|t| t.track_type == TrackType::Video && !t.provisional)
    {
        return v.track_number;
    }
    if let Some(a) = tracks
        .iter()
        .find(|t| t.track_type == TrackType::Audio && !t.provisional)
    {
        return a.track_number;
    }
    tracks
        .iter()
        .find(|t| !t.provisional)
        .map_or(tracks[0].track_number, |t| t.track_number)
}
