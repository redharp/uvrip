//! Blu-ray `PLAYLIST/*.mpls` (`MPLS0100`, `MPLS0200`, `MPLS0300`) parser.
//!
//! Parses every `PlayItem` (including per-`PlayItem` `STN` stream tables beyond
//! index 0 and multi-angle clips), every `SubPath` / `SubPlayItem` (including
//! `sub_path_type == 10` out-of-mux Dolby Vision Enhancement Layer and
//! `sub_path_type == 4` `TextST`), and `PlayListMark` chapter entries with
//! cumulative nanosecond timeline conversion.

use thiserror::Error;

/// `PlayItem` / `SubPlayItem` connection condition: non-seamless splice.
pub const CONNECTION_NON_SEAMLESS: u8 = 1;
/// `PlayItem` / `SubPlayItem` connection condition: seamless connection.
pub const CONNECTION_SEAMLESS: u8 = 5;
/// `PlayItem` / `SubPlayItem` connection condition: seamless bridge.
pub const CONNECTION_SEAMLESS_BRIDGE: u8 = 6;

/// `SubPath` type for `TextST` subtitles.
pub const SUB_PATH_TYPE_TEXTST: u8 = 4;
/// `SubPath` type for out-of-mux Dolby Vision Enhancement Layer (`0x1015`).
pub const SUB_PATH_TYPE_DV_EL: u8 = 10;

/// Standard BDAV Dolby Vision Enhancement Layer PID.
pub const PID_DV_EL: u16 = 0x1015;

/// `PlayListMark` type for chapter entry marks.
pub const MARK_TYPE_ENTRY: u8 = 1;

/// Supported MPLS format versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MplsVersion {
    /// `MPLS0100`
    V0100,
    /// `MPLS0200`
    V0200,
    /// `MPLS0300` (UHD BD-ROM 3.0)
    V0300,
}

/// Errors produced while parsing an MPLS playlist.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MplsError {
    /// Header is shorter than 40 bytes or has an unsupported magic string.
    #[error("invalid MPLS header magic")]
    InvalidMagic,
    /// A section offset or length points outside the input buffer.
    #[error("MPLS section truncated: {0}")]
    Truncated(&'static str),
    /// A field violates structural invariants.
    #[error("malformed MPLS field: {0}")]
    Malformed(&'static str),
}

/// Additional camera-angle clip reference inside a multi-angle `PlayItem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AngleClip {
    /// Five-character clip stem (e.g. `"00002"`).
    pub clip_name: String,
    /// Four-character stream codec identifier (e.g. `"M2TS"`).
    pub codec_id: String,
    /// Reference to clip STC sequence ID.
    pub ref_to_stc_id: u8,
}

/// Single stream entry parsed from a `PlayItem`'s `STN` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StnStream {
    /// Stream entry type (`1` = `PlayItem`, `2` = `SubPath`, `3`/`4` = in-mux `SubPath`).
    pub stream_type: u8,
    /// Elementary stream PID (e.g. `0x1011` BL, `0x1015` DV EL, `0x1100` audio).
    pub pid: u16,
    /// Optional `SubPath` index when `stream_type` is `2`, `3`, or `4`.
    pub ref_to_subpath_id: Option<u8>,
    /// Optional `SubClip` index when `stream_type` is `2`.
    pub ref_to_subclip_id: Option<u8>,
    /// BDAV stream coding type (`0x24` HEVC, `0x80` LPCM, `0x83` `TrueHD`, `0x86` DTS-HD MA, `0x90` PGS, etc.).
    pub coding_type: u8,
    /// ISO 639-2 three-byte ASCII language code (e.g. `*b"eng"`, `*b"und"`).
    pub language: [u8; 3],
    /// Raw attribute byte 1 (video format/frame-rate, audio format/rate, or `TextST` char code).
    pub format_byte: u8,
}

impl StnStream {
    /// Returns the 3-byte language code as a UTF-8 string when valid ASCII.
    #[must_use]
    pub fn language_str(&self) -> Option<&str> {
        if self.language.iter().all(u8::is_ascii_graphic) {
            std::str::from_utf8(&self.language).ok()
        } else {
            None
        }
    }
}

/// Complete per-`PlayItem` `STN` (Stream Number) table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StnTable {
    /// Primary video streams.
    pub primary_video: Vec<StnStream>,
    /// Primary audio streams.
    pub primary_audio: Vec<StnStream>,
    /// Presentation Graphics (PGS) and `TextST` subtitle streams.
    pub pg_streams: Vec<StnStream>,
    /// Interactive Graphics (IG) streams.
    pub ig_streams: Vec<StnStream>,
    /// Secondary audio streams.
    pub secondary_audio: Vec<StnStream>,
    /// Secondary video streams (including `0x1015` DV EL when listed here).
    pub secondary_video: Vec<StnStream>,
    /// `PiP` PG subtitle streams.
    pub pip_pg_streams: Vec<StnStream>,
    /// UHD BD-ROM 3.0 Dolby Vision Enhancement Layer streams (`num_dv` slot).
    pub dv_streams: Vec<StnStream>,
}

impl StnTable {
    /// Finds a Dolby Vision Enhancement Layer stream (`0x1015` or `dv_streams` entry).
    #[must_use]
    pub fn dv_el_stream(&self) -> Option<&StnStream> {
        self.dv_streams
            .iter()
            .chain(self.secondary_video.iter())
            .find(|s| s.pid == PID_DV_EL || s.coding_type == 0x24)
    }
}

/// Single `PlayItem` in an MPLS playlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayItem {
    /// Five-character clip stem (e.g. `"00001"`).
    pub clip_name: String,
    /// Four-character stream codec identifier (e.g. `"M2TS"`).
    pub codec_id: String,
    /// Whether additional multi-angle clips are declared.
    pub is_multi_angle: bool,
    /// Connection condition (`1` = non-seamless, `5` = seamless, `6` = seamless bridge).
    pub connection_condition: u8,
    /// Reference to the clip's STC sequence ID.
    pub ref_to_stc_id: u8,
    /// Presentation start time in 45 kHz ticks.
    pub in_time: u32,
    /// Presentation end time in 45 kHz ticks.
    pub out_time: u32,
    /// Additional angle clips when `is_multi_angle` is `true`.
    pub extra_angles: Vec<AngleClip>,
    /// Per-`PlayItem` `STN` stream table.
    pub stn: StnTable,
}

impl PlayItem {
    /// Duration of this `PlayItem` in 45 kHz ticks.
    #[must_use]
    pub const fn duration_45khz(&self) -> u64 {
        self.out_time.saturating_sub(self.in_time) as u64
    }

    /// Returns `true` when this `PlayItem` joins seamlessly (`5` or `6`).
    #[must_use]
    pub const fn is_seamless(&self) -> bool {
        self.connection_condition == CONNECTION_SEAMLESS
            || self.connection_condition == CONNECTION_SEAMLESS_BRIDGE
    }
}

/// Single `SubPlayItem` inside an MPLS `SubPath`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubPlayItem {
    /// Five-character clip stem (e.g. `"00101"`).
    pub clip_name: String,
    /// Four-character stream codec identifier (e.g. `"M2TS"`).
    pub codec_id: String,
    /// Connection condition (`1`, `5`, or `6`).
    pub connection_condition: u8,
    /// Whether multiple sub-clip entries are present.
    pub is_multi_clip: bool,
    /// Reference to the sub-clip's STC sequence ID.
    pub ref_to_stc_id: u8,
    /// Presentation start time in 45 kHz ticks.
    pub in_time: u32,
    /// Presentation end time in 45 kHz ticks.
    pub out_time: u32,
    /// Index of the main-path `PlayItem` this `SubPlayItem` synchronizes with.
    pub sync_play_item_id: u16,
    /// Main-path synchronization start PTS in 45 kHz ticks.
    pub sync_start_pts: u32,
}

impl SubPlayItem {
    /// Duration of this `SubPlayItem` in 45 kHz ticks.
    #[must_use]
    pub const fn duration_45khz(&self) -> u64 {
        self.out_time.saturating_sub(self.in_time) as u64
    }
}

/// Out-of-mux or secondary `SubPath` declared in an MPLS playlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubPath {
    /// `SubPath` type (`4` = `TextST`, `10` = out-of-mux Dolby Vision EL, etc.).
    pub sub_path_type: u8,
    /// Whether the `SubPath` repeats continuously.
    pub is_repeat: bool,
    /// Ordered `SubPlayItem` entries in this `SubPath`.
    pub sub_play_items: Vec<SubPlayItem>,
}

/// Single `PlayListMark` entry from the MPLS marks section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlayListMark {
    /// Mark identifier / reserved byte.
    pub mark_id: u8,
    /// Mark type (`1` = chapter entry mark, `2` = link point).
    pub mark_type: u8,
    /// Zero-based index into `MplsPlaylist::play_items`.
    pub ref_to_play_item_id: u16,
    /// Mark timestamp in 45 kHz ticks on the referenced `PlayItem`'s clock.
    pub mark_timestamp: u32,
    /// Referenced elementary stream PID (`0xFFFF` if unused).
    pub entry_es_pid: u16,
    /// Optional mark duration in 45 kHz ticks.
    pub duration: u32,
}

/// Resolved chapter entry on the cumulative multi-`PlayItem` timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChapterTimestamp {
    /// Zero-based chapter index among entry marks (`mark_type == 1`).
    pub chapter_index: usize,
    /// Referenced `PlayItem` index.
    pub play_item_id: u16,
    /// Cumulative timeline offset in 45 kHz ticks from playlist start.
    pub timestamp_45khz: u64,
    /// Cumulative timeline offset in nanoseconds from playlist start.
    pub timestamp_ns: u64,
}

/// Complete parsed MPLS playlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MplsPlaylist {
    /// Detected MPLS header version.
    pub version: MplsVersion,
    /// Ordered main-path `PlayItem`s.
    pub play_items: Vec<PlayItem>,
    /// Ordered `SubPath`s (e.g. out-of-mux DV EL `type == 10`, `TextST` `type == 4`).
    pub sub_paths: Vec<SubPath>,
    /// All parsed `PlayListMark` entries.
    pub marks: Vec<PlayListMark>,
}

/// Converts a 45 kHz tick count to nanoseconds using exact integer arithmetic.
#[must_use]
pub const fn ticks_45khz_to_ns(ticks: u64) -> u64 {
    ((ticks as u128 * 1_000_000_000u128) / 45_000u128) as u64
}

impl MplsPlaylist {
    /// Parses an `MPLS0100`, `MPLS0200`, or `MPLS0300` byte slice.
    pub fn parse(bytes: &[u8]) -> Result<Self, MplsError> {
        parse_mpls(bytes)
    }

    /// Total playlist duration across all `PlayItem`s in 45 kHz ticks.
    #[must_use]
    pub fn total_duration_45khz(&self) -> u64 {
        self.play_items.iter().map(PlayItem::duration_45khz).sum()
    }

    /// Total playlist duration across all `PlayItem`s in nanoseconds.
    #[must_use]
    pub fn total_duration_ns(&self) -> u64 {
        ticks_45khz_to_ns(self.total_duration_45khz())
    }

    /// True when a sub-play item is carried in its play item's own clip on
    /// the same timeline. Its packets then arrive during that clip's main
    /// read; staging them first would read the whole clip a second time.
    #[must_use]
    pub fn sub_item_arrives_with_play_item(&self, item: &SubPlayItem) -> bool {
        item.in_time == item.sync_start_pts
            && self
                .play_items
                .get(usize::from(item.sync_play_item_id))
                .is_some_and(|play_item| play_item.clip_name == item.clip_name)
    }

    /// Returns the first out-of-mux Dolby Vision Enhancement Layer `SubPath` (`type == 10`).
    #[must_use]
    pub fn dv_el_sub_path(&self) -> Option<&SubPath> {
        self.sub_paths
            .iter()
            .find(|sp| sp.sub_path_type == SUB_PATH_TYPE_DV_EL)
    }

    /// Returns all `TextST` `SubPath`s (`type == 4`).
    #[must_use]
    pub fn textst_sub_paths(&self) -> Vec<&SubPath> {
        self.sub_paths
            .iter()
            .filter(|sp| sp.sub_path_type == SUB_PATH_TYPE_TEXTST)
            .collect()
    }

    /// Computes cumulative timeline chapter entries for all `mark_type == 1` entry marks.
    #[must_use]
    pub fn chapters(&self) -> Vec<ChapterTimestamp> {
        let mut item_starts_45khz = Vec::with_capacity(self.play_items.len());
        let mut acc = 0u64;
        for item in &self.play_items {
            item_starts_45khz.push(acc);
            acc = acc.saturating_add(item.duration_45khz());
        }

        let mut chapters = Vec::new();
        for mark in &self.marks {
            if mark.mark_type != MARK_TYPE_ENTRY {
                continue;
            }
            let item_idx = usize::from(mark.ref_to_play_item_id);
            let Some(item) = self.play_items.get(item_idx) else {
                continue;
            };
            let rel_ticks = u64::from(mark.mark_timestamp.saturating_sub(item.in_time));
            let cum_ticks = item_starts_45khz[item_idx].saturating_add(rel_ticks);
            chapters.push(ChapterTimestamp {
                chapter_index: chapters.len(),
                play_item_id: mark.ref_to_play_item_id,
                timestamp_45khz: cum_ticks,
                timestamp_ns: ticks_45khz_to_ns(cum_ticks),
            });
        }
        chapters
    }

    /// Returns just the cumulative nanosecond chapter timestamps for all `mark_type == 1` marks.
    #[must_use]
    pub fn chapter_timestamps_ns(&self) -> Vec<u64> {
        self.chapters()
            .into_iter()
            .map(|c| c.timestamp_ns)
            .collect()
    }
}

/// Parses an `MPLS0100`, `MPLS0200`, or `MPLS0300` playlist from raw bytes.
pub fn parse_mpls(bytes: &[u8]) -> Result<MplsPlaylist, MplsError> {
    if bytes.len() < 40 {
        return Err(MplsError::InvalidMagic);
    }
    let version = match &bytes[0..8] {
        b"MPLS0100" => MplsVersion::V0100,
        b"MPLS0200" => MplsVersion::V0200,
        b"MPLS0300" => MplsVersion::V0300,
        _ => return Err(MplsError::InvalidMagic),
    };

    let playlist_start = read_be_u32(bytes, 8)? as usize;
    let mark_start = read_be_u32(bytes, 12)? as usize;

    let (play_items, sub_paths) = parse_playlist_section(bytes, playlist_start)?;
    let marks = if mark_start == 0 {
        Vec::new()
    } else {
        parse_marks_section(bytes, mark_start)?
    };

    Ok(MplsPlaylist {
        version,
        play_items,
        sub_paths,
        marks,
    })
}

fn parse_playlist_section(
    bytes: &[u8],
    playlist_start: usize,
) -> Result<(Vec<PlayItem>, Vec<SubPath>), MplsError> {
    if playlist_start.saturating_add(10) > bytes.len() {
        return Err(MplsError::Truncated("PlayList header"));
    }
    let section_len = read_be_u32(bytes, playlist_start)? as usize;
    let pl_end = playlist_start
        .checked_add(4)
        .and_then(|v| v.checked_add(section_len))
        .ok_or(MplsError::Malformed("PlayList section length overflow"))?;
    if pl_end > bytes.len() || section_len < 6 {
        return Err(MplsError::Truncated("PlayList body"));
    }

    let mut pos = playlist_start + 6; // skip section_len(4) + reserved(2)
    let num_play_items = usize::from(read_be_u16(bytes, pos)?);
    let num_sub_paths = usize::from(read_be_u16(bytes, pos + 2)?);
    pos += 4;

    let mut play_items = Vec::with_capacity(num_play_items);
    for _ in 0..num_play_items {
        play_items.push(parse_play_item(bytes, &mut pos, pl_end)?);
    }

    let mut sub_paths = Vec::with_capacity(num_sub_paths);
    for _ in 0..num_sub_paths {
        sub_paths.push(parse_sub_path(bytes, &mut pos, pl_end)?);
    }

    Ok((play_items, sub_paths))
}

fn parse_play_item(bytes: &[u8], pos: &mut usize, pl_end: usize) -> Result<PlayItem, MplsError> {
    if *pos + 2 > pl_end {
        return Err(MplsError::Truncated("PlayItem length"));
    }
    let item_len = usize::from(read_be_u16(bytes, *pos)?);
    *pos += 2;
    if *pos + item_len > pl_end || item_len < 34 {
        return Err(MplsError::Truncated("PlayItem payload"));
    }
    let pi = &bytes[*pos..*pos + item_len];
    *pos += item_len;

    let clip_name = String::from_utf8_lossy(&pi[0..5]).into_owned();
    let codec_id = String::from_utf8_lossy(&pi[5..9]).into_owned();
    let cc_word = u16::from_be_bytes([pi[9], pi[10]]);
    let is_multi_angle = ((cc_word >> 4) & 0x01) != 0;
    let connection_condition = (cc_word & 0x0F) as u8;
    let ref_to_stc_id = pi[11];
    let in_time = read_be_u32(pi, 12)?;
    let out_time = read_be_u32(pi, 16)?;

    let mut cursor = 32usize;
    let mut extra_angles = Vec::new();
    if is_multi_angle {
        if cursor + 2 > pi.len() {
            return Err(MplsError::Truncated("PlayItem multi-angle header"));
        }
        let num_angles = usize::from(pi[cursor]);
        cursor += 2; // num_angles(1) + flags(1)
        let extra_count = num_angles.saturating_sub(1);
        if cursor + extra_count * 10 > pi.len() {
            return Err(MplsError::Truncated("PlayItem angle clips"));
        }
        extra_angles.reserve(extra_count);
        for _ in 0..extra_count {
            let angle_clip = String::from_utf8_lossy(&pi[cursor..cursor + 5]).into_owned();
            let angle_codec = String::from_utf8_lossy(&pi[cursor + 5..cursor + 9]).into_owned();
            let angle_stc = pi[cursor + 9];
            cursor += 10;
            extra_angles.push(AngleClip {
                clip_name: angle_clip,
                codec_id: angle_codec,
                ref_to_stc_id: angle_stc,
            });
        }
    }

    if cursor + 2 > pi.len() {
        return Err(MplsError::Truncated("STN table length"));
    }
    let stn_len = usize::from(read_be_u16(pi, cursor)?);
    cursor += 2;
    if cursor + stn_len > pi.len() {
        return Err(MplsError::Truncated("STN table body"));
    }
    let stn = parse_stn_table(&pi[cursor..cursor + stn_len])?;

    Ok(PlayItem {
        clip_name,
        codec_id,
        is_multi_angle,
        connection_condition,
        ref_to_stc_id,
        in_time,
        out_time,
        extra_angles,
        stn,
    })
}

fn parse_stn_table(stn: &[u8]) -> Result<StnTable, MplsError> {
    if stn.is_empty() {
        return Ok(StnTable::default());
    }
    if stn.len() < 14 {
        return Err(MplsError::Truncated("STN table header"));
    }

    let num_primary_video = usize::from(stn[2]);
    let num_primary_audio = usize::from(stn[3]);
    let pg_count = usize::from(stn[4]);
    let ig_count = usize::from(stn[5]);
    let num_secondary_audio = usize::from(stn[6]);
    let num_secondary_video = usize::from(stn[7]);
    let num_pip_pg = usize::from(stn[8]);
    let num_dv = usize::from(stn[9]);

    let mut spos = 14usize;
    let primary_video = parse_stn_stream_list(stn, &mut spos, num_primary_video, 0)?;
    let primary_audio = parse_stn_stream_list(stn, &mut spos, num_primary_audio, 0)?;
    let pg_streams = parse_stn_stream_list(stn, &mut spos, pg_count, 0)?;
    let ig_streams = parse_stn_stream_list(stn, &mut spos, ig_count, 0)?;
    let secondary_audio = parse_stn_stream_list(stn, &mut spos, num_secondary_audio, 1)?;
    let secondary_video = parse_stn_stream_list(stn, &mut spos, num_secondary_video, 2)?;
    let pip_pg_streams = parse_stn_stream_list(stn, &mut spos, num_pip_pg, 0)?;
    let dv_streams = if num_dv > 0 && spos < stn.len() {
        parse_stn_stream_list(stn, &mut spos, num_dv, 0)?
    } else {
        Vec::new()
    };

    Ok(StnTable {
        primary_video,
        primary_audio,
        pg_streams,
        ig_streams,
        secondary_audio,
        secondary_video,
        pip_pg_streams,
        dv_streams,
    })
}

fn parse_stn_stream_list(
    stn: &[u8],
    spos: &mut usize,
    count: usize,
    max_comb_infos: usize,
) -> Result<Vec<StnStream>, MplsError> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(parse_single_stn_stream(stn, spos)?);
        for _ in 0..max_comb_infos {
            skip_optional_comb_info(stn, spos)?;
        }
    }
    Ok(out)
}

fn skip_optional_comb_info(stn: &[u8], spos: &mut usize) -> Result<(), MplsError> {
    // In BD-ROM STN tables, `comb_info` begins with `[num_refs, reserved(0)]`,
    // whereas a following `stream_entry` begins with `[entry_len, stream_type(1..=4)]`.
    if *spos + 2 <= stn.len() && stn[*spos + 1] == 0 {
        let num_refs = usize::from(stn[*spos]);
        let padded_refs = num_refs + (num_refs & 1);
        let skip = 2 + padded_refs;
        if *spos + skip > stn.len() {
            return Err(MplsError::Truncated("STN comb_info"));
        }
        *spos += skip;
    }
    Ok(())
}

fn parse_single_stn_stream(stn: &[u8], spos: &mut usize) -> Result<StnStream, MplsError> {
    if *spos >= stn.len() {
        return Err(MplsError::Truncated("STN stream_entry length"));
    }
    let entry_len = usize::from(stn[*spos]);
    *spos += 1;
    if *spos + entry_len > stn.len() || entry_len < 3 {
        return Err(MplsError::Truncated("STN stream_entry body"));
    }
    let entry = &stn[*spos..*spos + entry_len];
    *spos += entry_len;

    let stream_type = entry[0];
    let (pid, ref_to_subpath_id, ref_to_subclip_id) = match stream_type {
        2 if entry_len >= 5 => (
            u16::from_be_bytes([entry[3], entry[4]]),
            Some(entry[1]),
            Some(entry[2]),
        ),
        3 | 4 if entry_len >= 4 => (
            u16::from_be_bytes([entry[2], entry[3]]),
            Some(entry[1]),
            None,
        ),
        _ => (u16::from_be_bytes([entry[1], entry[2]]), None, None),
    };

    if *spos >= stn.len() {
        return Err(MplsError::Truncated("STN stream_attributes length"));
    }
    let attr_len = usize::from(stn[*spos]);
    *spos += 1;
    if *spos + attr_len > stn.len() || attr_len < 1 {
        return Err(MplsError::Truncated("STN stream_attributes body"));
    }
    let attr = &stn[*spos..*spos + attr_len];
    *spos += attr_len;

    let coding_type = attr[0];
    let format_byte = attr.get(1).copied().unwrap_or(0);
    let language = decode_stn_language(coding_type, attr);

    Ok(StnStream {
        stream_type,
        pid,
        ref_to_subpath_id,
        ref_to_subclip_id,
        coding_type,
        language,
        format_byte,
    })
}

fn decode_stn_language(coding_type: u8, attr: &[u8]) -> [u8; 3] {
    let is_ascii_alpha3 = |slice: &[u8]| slice.iter().all(u8::is_ascii_alphabetic);
    match coding_type {
        // PG (0x90) / IG (0x91): BD-ROM stores lang at attr[1..4] (with optional 0 pad at [4]),
        // while synthetic builders may store format byte at attr[1] and lang at attr[2..5].
        0x90 | 0x91 => {
            if attr.len() >= 4 && is_ascii_alpha3(&attr[1..4]) && (attr.len() == 4 || attr[4] == 0)
            {
                [attr[1], attr[2], attr[3]]
            } else if attr.len() >= 5 && is_ascii_alpha3(&attr[2..5]) {
                [attr[2], attr[3], attr[4]]
            } else {
                *b"und"
            }
        }
        // Audio, TextST (0x92), and video streams carry optional ISO 639-2 lang at attr[2..5].
        _ => {
            if attr.len() >= 5 && is_ascii_alpha3(&attr[2..5]) {
                [attr[2], attr[3], attr[4]]
            } else {
                *b"und"
            }
        }
    }
}

fn parse_sub_path(bytes: &[u8], pos: &mut usize, pl_end: usize) -> Result<SubPath, MplsError> {
    if *pos + 4 > pl_end {
        return Err(MplsError::Truncated("SubPath length"));
    }
    let path_len = read_be_u32(bytes, *pos)? as usize;
    *pos += 4;
    if *pos + path_len > pl_end || path_len < 6 {
        return Err(MplsError::Truncated("SubPath payload"));
    }
    let sp = &bytes[*pos..*pos + path_len];
    *pos += path_len;

    let sub_path_type = sp[1];
    let is_repeat = (u16::from_be_bytes([sp[2], sp[3]]) & 0x01) != 0;
    let num_sub_play_items = usize::from(sp[5]);
    let mut p = 6usize;
    let mut sub_play_items = Vec::with_capacity(num_sub_play_items);

    for _ in 0..num_sub_play_items {
        if p + 2 > sp.len() {
            return Err(MplsError::Truncated("SubPlayItem length"));
        }
        let sub_item_len = usize::from(read_be_u16(sp, p)?);
        p += 2;
        if p + sub_item_len > sp.len() || sub_item_len < 28 {
            return Err(MplsError::Truncated("SubPlayItem payload"));
        }
        let b = &sp[p..p + sub_item_len];
        p += sub_item_len;

        let clip_name = String::from_utf8_lossy(&b[0..5]).into_owned();
        let codec_id = String::from_utf8_lossy(&b[5..9]).into_owned();
        let flags = read_be_u32(b, 9)?;
        let is_multi_clip = (flags & 0x01) != 0;
        let connection_condition = ((flags >> 1) & 0x0F) as u8;
        let ref_to_stc_id = b[13];
        let in_time = read_be_u32(b, 14)?;
        let out_time = read_be_u32(b, 18)?;
        let sync_play_item_id = read_be_u16(b, 22)?;
        let sync_start_pts = read_be_u32(b, 24)?;

        sub_play_items.push(SubPlayItem {
            clip_name,
            codec_id,
            connection_condition,
            is_multi_clip,
            ref_to_stc_id,
            in_time,
            out_time,
            sync_play_item_id,
            sync_start_pts,
        });
    }

    Ok(SubPath {
        sub_path_type,
        is_repeat,
        sub_play_items,
    })
}

fn parse_marks_section(bytes: &[u8], mark_start: usize) -> Result<Vec<PlayListMark>, MplsError> {
    if mark_start.saturating_add(4) > bytes.len() {
        return Err(MplsError::Truncated("PlayListMark header"));
    }
    let section_len = read_be_u32(bytes, mark_start)? as usize;
    if section_len == 0 {
        return Ok(Vec::new());
    }
    let mark_end = mark_start
        .checked_add(4)
        .and_then(|v| v.checked_add(section_len))
        .ok_or(MplsError::Malformed("PlayListMark section length overflow"))?;
    if mark_end > bytes.len() || section_len < 2 {
        return Err(MplsError::Truncated("PlayListMark body"));
    }

    let num_marks = usize::from(read_be_u16(bytes, mark_start + 4)?);
    let mut pos = mark_start + 6;
    if pos + num_marks * 14 > mark_end {
        return Err(MplsError::Truncated("PlayListMark entries"));
    }

    let mut marks = Vec::with_capacity(num_marks);
    for _ in 0..num_marks {
        let m = &bytes[pos..pos + 14];
        pos += 14;
        marks.push(PlayListMark {
            mark_id: m[0],
            mark_type: m[1],
            ref_to_play_item_id: u16::from_be_bytes([m[2], m[3]]),
            mark_timestamp: read_be_u32(m, 4)?,
            entry_es_pid: u16::from_be_bytes([m[8], m[9]]),
            duration: read_be_u32(m, 10)?,
        });
    }

    Ok(marks)
}

fn read_be_u16(bytes: &[u8], offset: usize) -> Result<u16, MplsError> {
    let slice: [u8; 2] = bytes
        .get(offset..offset + 2)
        .ok_or(MplsError::Truncated("u16"))?
        .try_into()
        .map_err(|_| MplsError::Truncated("u16"))?;
    Ok(u16::from_be_bytes(slice))
}

fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32, MplsError> {
    let slice: [u8; 4] = bytes
        .get(offset..offset + 4)
        .ok_or(MplsError::Truncated("u32"))?
        .try_into()
        .map_err(|_| MplsError::Truncated("u32"))?;
    Ok(u32::from_be_bytes(slice))
}
