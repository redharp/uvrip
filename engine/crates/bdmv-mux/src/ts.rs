//! 192-byte BDAV MPEG-2 Transport Stream demuxer with multi-PID PES reassembly,
//! wrap-safe 33-bit 90 kHz PTS/DTS decoding, multi-`PlayItem` `in_time`/`out_time`
//! trimming, seam tagging, and out-of-mux `SubPath` (`0x1015` DV EL) support.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::clpi::ClpiFile;
use crate::mpls::{MplsPlaylist, SubPath, PID_DV_EL};

/// BDAV source packet length in bytes (4-byte `TP_extra_header` + 188-byte TS).
pub const BDAV_PACKET_SIZE: usize = 192;
/// Standard MPEG-2 TS sync byte.
pub const TS_SYNC_BYTE: u8 = 0x47;
/// Modulus of a 33-bit 90 kHz MPEG-2 PTS/DTS clock (`2^33`).
pub const PTS_MODULUS_90KHZ: u64 = 1u64 << 33;
/// Bitmask for a 33-bit 90 kHz MPEG-2 PTS/DTS timestamp (`0x1_FFFF_FFFF`).
pub const PTS_MASK_90KHZ: u64 = PTS_MODULUS_90KHZ - 1;
/// Largest PES packet reassembled per PID. Video PES may declare length 0 and
/// end only at the next PUSI; the largest legal UHD Blu-ray access unit is
/// bounded by the HEVC level 5.1 high-tier CPB (160 Mbit = 20 MB).
pub const MAX_PES_BYTES: usize = 32 * 1024 * 1024;

/// Errors produced by the BDAV MPEG-TS demuxer.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TsError {
    /// Input slice length is not a multiple of 192 bytes.
    #[error("BDAV buffer length {0} is not a multiple of {BDAV_PACKET_SIZE}")]
    UnalignedBuffer(usize),
    /// Requested clip start byte offset is unaligned or exceeds the clip buffer.
    #[error("invalid clip start byte offset {offset} for clip length {clip_len}")]
    InvalidStartOffset {
        /// Requested byte offset (must be a multiple of 192 and `<= clip_len`).
        offset: u64,
        /// Available clip byte length.
        clip_len: usize,
    },
    /// Missing `0x47` TS sync byte at offset `+4` of a BDAV packet.
    #[error("missing 0x47 sync byte at BDAV packet index {packet_index} (found {found:#04x})")]
    MissingSyncByte {
        /// Zero-based BDAV packet index within the slice.
        packet_index: usize,
        /// Observed byte at offset 4.
        found: u8,
    },
    /// Encrypted/scrambled TS packet encountered (strictly unencrypted scope).
    #[error("scrambled TS packet on PID {pid:#06x} at packet index {packet_index}")]
    ScrambledPacket {
        /// Elementary stream PID.
        pid: u16,
        /// Zero-based BDAV packet index.
        packet_index: usize,
    },
    /// Adaptation field length exceeds the 188-byte TS packet boundary.
    #[error("adaptation field length {af_len} exceeds TS packet bounds at index {packet_index}")]
    InvalidAdaptationField {
        /// Zero-based BDAV packet index.
        packet_index: usize,
        /// Declared adaptation field length byte.
        af_len: u8,
    },
    /// Referenced clip `.m2ts` bytes were not supplied by the caller.
    #[error("missing stream clip {0}")]
    MissingClip(String),
}

/// Reassembled PES packet extracted from a 192-byte BDAV MPEG-TS stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PesPacket {
    /// Elementary stream PID (e.g. `0x1011`, `0x1015`, `0x1100`, `0x1200`).
    pub pid: u16,
    /// MPEG-2 PES `stream_id` byte (e.g. `0xE0` video, `0xBD` private stream 1, `0xFD` extended).
    pub stream_id: u8,
    /// Optional 33-bit 90 kHz Presentation Time Stamp.
    pub pts_90khz: Option<u64>,
    /// Optional 33-bit 90 kHz Decoding Time Stamp.
    pub dts_90khz: Option<u64>,
    /// HDMV `stream_id_extension` from the PES extension field (e.g. `0x72`
    /// `TrueHD`, `0x76` its AC-3 core), when present.
    pub stream_id_extension: Option<u8>,
    /// Elementary stream payload bytes (after the PES header).
    pub payload: Vec<u8>,
    /// Zero-based `PlayItem` (or `SubPlayItem` `sync_play_item_id`) index.
    pub clip_index: usize,
    /// Connection condition of the `PlayItem` / `SubPlayItem` (`1`, `5`, or `6`).
    pub connection_condition: u8,
}

/// Single clip slice supplied to [`demux_bdav_packets`].
#[derive(Debug, Clone, Copy)]
pub struct PlayItemSource<'a> {
    /// Zero-based clip / `PlayItem` index.
    pub clip_index: usize,
    /// Connection condition (`1` non-seamless, `5` seamless, `6` seamless bridge).
    pub connection_condition: u8,
    /// Clip start time in 45 kHz ticks (from MPLS `in_time`).
    pub in_time_45khz: u32,
    /// Clip end time in 45 kHz ticks (from MPLS `out_time`).
    pub out_time_45khz: u32,
    /// Raw 192-byte BDAV `.m2ts` bytes.
    pub m2ts_bytes: &'a [u8],
    /// Precomputed byte offset into `m2ts_bytes` (e.g. from CLPI `EP_map` seek).
    pub start_byte_offset: u64,
}

/// Tagged boundary metadata recorded for each `PlayItem` seam during multi-clip demuxing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlayItemSeam {
    /// Zero-based `PlayItem` / `SubPlayItem` clip index.
    pub clip_index: usize,
    /// Connection condition (`1`, `5`, or `6`).
    pub connection_condition: u8,
    /// Index of the first emitted [`PesPacket`] belonging to this clip.
    pub first_packet_index: usize,
    /// Number of emitted [`PesPacket`]s belonging to this clip.
    pub packet_count: usize,
    /// Clip start time in 45 kHz ticks.
    pub in_time_45khz: u32,
    /// Clip end time in 45 kHz ticks.
    pub out_time_45khz: u32,
    /// Byte offset where scanning began in the `.m2ts` clip (`0` if unseeked).
    pub start_byte_offset: u64,
}

/// Aggregated output of multi-`PlayItem` or `SubPath` BDAV demuxing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemuxResult {
    /// Ordered reassembled PES packets across all processed clips.
    pub packets: Vec<PesPacket>,
    /// Seam metadata marking each clip's start offset, packet span, and connection condition.
    pub seams: Vec<PlayItemSeam>,
    /// Total MPEG-TS continuity counter discontinuities observed.
    pub continuity_errors: u64,
}

/// Converts a 45 kHz MPLS/CLPI tick timestamp into a 33-bit 90 kHz PES PTS.
#[must_use]
pub const fn pts_45khz_to_90khz(pts_45khz: u32) -> u64 {
    ((pts_45khz as u64) << 1) & PTS_MASK_90KHZ
}

/// Converts a 90 kHz PTS timestamp into nanoseconds using exact integer arithmetic.
#[must_use]
pub const fn pts_90khz_to_ns(pts_90khz: u64) -> u64 {
    ((pts_90khz as u128 * 1_000_000_000u128) / 90_000u128) as u64
}

/// Signed shortest distance `(a - b)` modulo `2^33` in `[-2^32, 2^32 - 1]`.
#[must_use]
pub const fn pts_diff_90khz(a: u64, b: u64) -> i64 {
    let raw = a.wrapping_sub(b) & PTS_MASK_90KHZ;
    if raw >= (1u64 << 32) {
        raw.cast_signed() - PTS_MODULUS_90KHZ.cast_signed()
    } else {
        raw.cast_signed()
    }
}

/// Wrap-safe half-open interval test: returns `true` when `pts` lies in `[start, end)` mod `2^33`.
#[must_use]
pub const fn pts_in_range_90khz(pts: u64, start: u64, end: u64) -> bool {
    pts_diff_90khz(pts, start) >= 0 && pts_diff_90khz(pts, end) < 0
}

/// Unwraps a 33-bit 90 kHz timestamp relative to a monotonic 64-bit reference timestamp.
#[must_use]
pub const fn unwrap_pts_90khz(reference_unwrapped: u64, pts_33bit: u64) -> u64 {
    let delta = pts_diff_90khz(pts_33bit, reference_unwrapped & PTS_MASK_90KHZ);
    reference_unwrapped.wrapping_add_signed(delta)
}

/// Decodes a 5-byte MPEG-2 PES 33-bit PTS or DTS field, validating the three marker bits.
#[must_use]
pub const fn decode_pes_timestamp_90khz(bytes: [u8; 5]) -> Option<u64> {
    if (bytes[0] & 0x01) == 0 || (bytes[2] & 0x01) == 0 || (bytes[4] & 0x01) == 0 {
        return None;
    }
    let p = ((((bytes[0] >> 1) & 0x07) as u64) << 30)
        | ((bytes[1] as u64) << 22)
        | ((((bytes[2] >> 1) & 0x7F) as u64) << 15)
        | ((bytes[3] as u64) << 7)
        | (((bytes[4] >> 1) & 0x7F) as u64);
    Some(p)
}

#[derive(Debug, Default)]
struct PidAssembler {
    last_cc: Option<u8>,
    buffer: Vec<u8>,
    active: bool,
    expected_pes_total: Option<usize>,
    in_window: bool,
}

/// Streaming 192-byte BDAV MPEG-TS demuxer for a single clip.
#[derive(Debug)]
pub struct BdavDemuxer {
    clip_index: usize,
    connection_condition: u8,
    pid_filter: Option<BTreeSet<u16>>,
    time_window_90khz: Option<(u64, u64)>,
    pids: BTreeMap<u16, PidAssembler>,
    continuity_errors: u64,
    oversized_pes_dropped: u64,
}

impl BdavDemuxer {
    /// Creates a new BDAV demuxer tagged with `clip_index` and `connection_condition`.
    #[must_use]
    pub const fn new(clip_index: usize, connection_condition: u8) -> Self {
        Self {
            clip_index,
            connection_condition,
            pid_filter: None,
            time_window_90khz: None,
            pids: BTreeMap::new(),
            continuity_errors: 0,
            oversized_pes_dropped: 0,
        }
    }

    /// Returns how many PES packets were discarded for exceeding [`MAX_PES_BYTES`].
    #[must_use]
    pub const fn oversized_pes_dropped(&self) -> u64 {
        self.oversized_pes_dropped
    }

    /// Restricts reassembly to the specified elementary stream PIDs.
    #[must_use]
    pub fn with_pid_filter(mut self, pids: impl IntoIterator<Item = u16>) -> Self {
        self.pid_filter = Some(pids.into_iter().collect());
        self
    }

    /// Restricts emitted PES packets to the 45 kHz presentation window `[in_time, out_time)`.
    #[must_use]
    pub const fn with_time_window_45khz(mut self, in_time_45khz: u32, out_time_45khz: u32) -> Self {
        let start = pts_45khz_to_90khz(in_time_45khz);
        let end = pts_45khz_to_90khz(out_time_45khz);
        if pts_diff_90khz(end, start) > 0 {
            self.time_window_90khz = Some((start, end));
        }
        self
    }

    /// Returns the number of MPEG-TS continuity counter discontinuities observed so far.
    #[must_use]
    pub const fn continuity_errors(&self) -> u64 {
        self.continuity_errors
    }

    /// Processes a slice of complete 192-byte BDAV packets, returning any completed PES packets.
    pub fn push_packets(&mut self, bdav_bytes: &[u8]) -> Result<Vec<PesPacket>, TsError> {
        if !bdav_bytes.len().is_multiple_of(BDAV_PACKET_SIZE) {
            return Err(TsError::UnalignedBuffer(bdav_bytes.len()));
        }

        let mut emitted = Vec::new();
        let (packets, _) = bdav_bytes.as_chunks::<BDAV_PACKET_SIZE>();
        for (pkt_idx, pkt) in packets.iter().enumerate() {
            let ts = &pkt[4..BDAV_PACKET_SIZE];
            if ts[0] != TS_SYNC_BYTE {
                return Err(TsError::MissingSyncByte {
                    packet_index: pkt_idx,
                    found: ts[0],
                });
            }
            let tei = (ts[1] & 0x80) != 0;
            if tei {
                continue;
            }
            let pusi = (ts[1] & 0x40) != 0;
            let pid = u16::from_be_bytes([ts[1] & 0x1F, ts[2]]);

            if !self.accepts_pid(pid) {
                continue;
            }

            let scrambling = (ts[3] >> 6) & 0x03;
            if scrambling != 0 {
                return Err(TsError::ScrambledPacket {
                    pid,
                    packet_index: pkt_idx,
                });
            }

            let afc = (ts[3] >> 4) & 0x03;
            let cc = ts[3] & 0x0F;

            let (discontinuity, payload) = match afc {
                1 => (false, &ts[4..]),
                2 => {
                    let af_len = usize::from(ts[4]);
                    if 5 + af_len > ts.len() {
                        return Err(TsError::InvalidAdaptationField {
                            packet_index: pkt_idx,
                            af_len: ts[4],
                        });
                    }
                    let disc = af_len >= 1 && (ts[5] & 0x80) != 0;
                    if disc {
                        let state = self.pids.entry(pid).or_default();
                        state.last_cc = None;
                    }
                    continue;
                }
                3 => {
                    let af_len = usize::from(ts[4]);
                    if 5 + af_len > ts.len() {
                        return Err(TsError::InvalidAdaptationField {
                            packet_index: pkt_idx,
                            af_len: ts[4],
                        });
                    }
                    let disc = af_len >= 1 && (ts[5] & 0x80) != 0;
                    (disc, &ts[5 + af_len..])
                }
                _ => continue,
            };

            self.ingest_ts_payload(pid, pusi, cc, discontinuity, payload, &mut emitted);
        }

        Ok(emitted)
    }

    /// Flushes all remaining assembled PES packets at clip end.
    pub fn finish(&mut self) -> Vec<PesPacket> {
        let mut emitted = Vec::new();
        let clip_index = self.clip_index;
        let connection_condition = self.connection_condition;
        let time_window = self.time_window_90khz;

        for (&pid, state) in &mut self.pids {
            if let Some(pes) =
                flush_pid_buffer(pid, state, clip_index, connection_condition, time_window)
            {
                emitted.push(pes);
            }
        }
        emitted
    }

    fn accepts_pid(&self, pid: u16) -> bool {
        if let Some(filter) = &self.pid_filter {
            return filter.contains(&pid);
        }
        // Skip PSI/Null PIDs when no explicit PID filter is set.
        !matches!(pid, 0x0000 | 0x0001 | 0x0002 | 0x001F | 0x0100 | 0x1FFF)
    }

    fn ingest_ts_payload(
        &mut self,
        pid: u16,
        pusi: bool,
        cc: u8,
        discontinuity: bool,
        payload: &[u8],
        emitted: &mut Vec<PesPacket>,
    ) {
        let clip_index = self.clip_index;
        let connection_condition = self.connection_condition;
        let time_window = self.time_window_90khz;
        let state = self.pids.entry(pid).or_default();

        if !discontinuity {
            if let Some(prev_cc) = state.last_cc {
                if cc == prev_cc && !pusi {
                    // Duplicate TS retransmission packet; ignore payload per ISO/IEC 13818-1.
                    return;
                }
                let expected = (prev_cc + 1) & 0x0F;
                if cc != expected {
                    self.continuity_errors += 1;
                    if !pusi {
                        state.buffer.clear();
                        state.active = false;
                        state.expected_pes_total = None;
                        state.last_cc = Some(cc);
                        return;
                    }
                }
            }
        }
        state.last_cc = Some(cc);

        if pusi {
            if let Some(pes) =
                flush_pid_buffer(pid, state, clip_index, connection_condition, time_window)
            {
                emitted.push(pes);
            }
            if !payload.is_empty() {
                state.buffer.clear();
                state.buffer.extend_from_slice(payload);
                state.active = true;
                state.expected_pes_total = inspect_pes_total_len(&state.buffer);
            }
        } else if state.active {
            if state.buffer.len() + payload.len() > MAX_PES_BYTES {
                // Unterminated (zero-length) PES that never sees its next PUSI:
                // drop it rather than growing without bound.
                state.buffer = Vec::new();
                state.active = false;
                state.expected_pes_total = None;
                self.oversized_pes_dropped += 1;
                return;
            }
            state.buffer.extend_from_slice(payload);
            if state.expected_pes_total.is_none() {
                state.expected_pes_total = inspect_pes_total_len(&state.buffer);
            }
        } else {
            return;
        }

        // If the PES start code prefix is absent once 6 bytes are present, discard (not PES).
        if state.active
            && state.buffer.len() >= 6
            && !(state.buffer[0] == 0x00 && state.buffer[1] == 0x00 && state.buffer[2] == 0x01)
        {
            state.buffer.clear();
            state.active = false;
            state.expected_pes_total = None;
            return;
        }

        if let Some(expected_total) = state.expected_pes_total {
            if state.buffer.len() >= expected_total {
                if let Some(pes) =
                    flush_pid_buffer(pid, state, clip_index, connection_condition, time_window)
                {
                    emitted.push(pes);
                }
            }
        }
    }
}

fn inspect_pes_total_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 6 || buf[0] != 0x00 || buf[1] != 0x00 || buf[2] != 0x01 {
        return None;
    }
    let declared = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    if declared == 0 {
        None
    } else {
        Some(6 + declared)
    }
}

fn flush_pid_buffer(
    pid: u16,
    state: &mut PidAssembler,
    clip_index: usize,
    connection_condition: u8,
    time_window: Option<(u64, u64)>,
) -> Option<PesPacket> {
    if !state.active || state.buffer.len() < 6 {
        state.buffer.clear();
        state.active = false;
        state.expected_pes_total = None;
        return None;
    }

    let raw = std::mem::take(&mut state.buffer);
    let expected = state.expected_pes_total.take();
    state.active = false;

    let slice = match expected {
        Some(total) if total <= raw.len() => &raw[..total],
        _ => &raw[..],
    };

    let packet = parse_pes_packet(pid, slice, clip_index, connection_condition)?;
    if let Some((start_90k, end_90k)) = time_window {
        match packet.pts_90khz {
            Some(pts) => {
                let inside = pts_in_range_90khz(pts, start_90k, end_90k);
                state.in_window = inside;
                if !inside {
                    return None;
                }
            }
            None => {
                if !state.in_window {
                    return None;
                }
            }
        }
    }
    Some(packet)
}

fn parse_pes_packet(
    pid: u16,
    buf: &[u8],
    clip_index: usize,
    connection_condition: u8,
) -> Option<PesPacket> {
    if buf.len() < 6 || buf[0] != 0x00 || buf[1] != 0x00 || buf[2] != 0x01 {
        return None;
    }
    let stream_id = buf[3];

    // Streams without the optional PES header per ISO/IEC 13818-1 Table 2-21.
    let has_optional_header = !matches!(
        stream_id,
        0xBC | 0xBE | 0xBF | 0xF0 | 0xF1 | 0xF2 | 0xF8 | 0xFF
    );
    if !has_optional_header {
        return Some(PesPacket {
            pid,
            stream_id,
            pts_90khz: None,
            dts_90khz: None,
            stream_id_extension: None,
            payload: buf[6..].to_vec(),
            clip_index,
            connection_condition,
        });
    }

    if buf.len() < 9 || (buf[6] & 0xC0) != 0x80 {
        return None;
    }
    let pts_dts_flags = (buf[7] >> 6) & 0x03;
    let header_data_len = usize::from(buf[8]);
    let payload_start = 9 + header_data_len;
    if payload_start > buf.len() {
        return None;
    }

    let (pts_90khz, dts_90khz) = match pts_dts_flags {
        0b10 if header_data_len >= 5 => {
            let pts_bytes: [u8; 5] = buf[9..14].try_into().ok()?;
            (decode_pes_timestamp_90khz(pts_bytes), None)
        }
        0b11 if header_data_len >= 10 => {
            let pts_bytes: [u8; 5] = buf[9..14].try_into().ok()?;
            let dts_bytes: [u8; 5] = buf[14..19].try_into().ok()?;
            (
                decode_pes_timestamp_90khz(pts_bytes),
                decode_pes_timestamp_90khz(dts_bytes),
            )
        }
        _ => (None, None),
    };
    let stream_id_extension = parse_stream_id_extension(buf[7], &buf[9..payload_start]);

    Some(PesPacket {
        pid,
        stream_id,
        pts_90khz,
        dts_90khz,
        stream_id_extension,
        payload: buf[payload_start..].to_vec(),
        clip_index,
        connection_condition,
    })
}

/// Walks the optional PES header fields (ISO/IEC 13818-1 Table 2-21) to the
/// `PES_extension_field_2` and returns its `stream_id_extension`.
fn parse_stream_id_extension(flags: u8, header: &[u8]) -> Option<u8> {
    if flags & 0x01 == 0 {
        return None;
    }
    let mut pos = 0usize;
    pos += match flags >> 6 {
        0b10 => 5,
        0b11 => 10,
        _ => 0,
    };
    for (bit, len) in [(0x20, 6), (0x10, 3), (0x08, 1), (0x04, 1), (0x02, 2)] {
        if flags & bit != 0 {
            pos += len;
        }
    }
    let ext_flags = *header.get(pos)?;
    pos += 1;
    if ext_flags & 0x80 != 0 {
        pos += 16;
    }
    if ext_flags & 0x40 != 0 {
        pos += 1 + usize::from(*header.get(pos)?);
    }
    if ext_flags & 0x20 != 0 {
        pos += 2;
    }
    if ext_flags & 0x10 != 0 {
        pos += 2;
    }
    if ext_flags & 0x01 == 0 {
        return None;
    }
    let field_len = header.get(pos)? & 0x7F;
    if field_len == 0 {
        return None;
    }
    let ext = header.get(pos + 1)?;
    // stream_id_extension_flag == 0 selects the 7-bit stream_id_extension form.
    (ext & 0x80 == 0).then_some(ext & 0x7F)
}

/// Demuxes multiple ordered `PlayItem` clips in sequence, seeking directly to
/// each clip's `start_byte_offset`, trimming PES packets to `[in_time, out_time)`,
/// and recording exact `PlayItem` seam boundaries.
pub fn demux_bdav_packets(
    clips: &[PlayItemSource<'_>],
    pid_filter: Option<&[u16]>,
) -> Result<DemuxResult, TsError> {
    let mut all_packets = Vec::new();
    let mut seams = Vec::with_capacity(clips.len());
    let mut continuity_errors = 0u64;

    for clip in clips {
        let start =
            usize::try_from(clip.start_byte_offset).map_err(|_| TsError::InvalidStartOffset {
                offset: clip.start_byte_offset,
                clip_len: clip.m2ts_bytes.len(),
            })?;
        if start > clip.m2ts_bytes.len() || !start.is_multiple_of(BDAV_PACKET_SIZE) {
            return Err(TsError::InvalidStartOffset {
                offset: clip.start_byte_offset,
                clip_len: clip.m2ts_bytes.len(),
            });
        }

        let mut demuxer = BdavDemuxer::new(clip.clip_index, clip.connection_condition)
            .with_time_window_45khz(clip.in_time_45khz, clip.out_time_45khz);
        if let Some(filter) = pid_filter {
            demuxer = demuxer.with_pid_filter(filter.iter().copied());
        }

        let first_packet_index = all_packets.len();
        let mut clip_packets = demuxer.push_packets(&clip.m2ts_bytes[start..])?;
        clip_packets.extend(demuxer.finish());
        let packet_count = clip_packets.len();
        all_packets.extend(clip_packets);
        continuity_errors += demuxer.continuity_errors();

        seams.push(PlayItemSeam {
            clip_index: clip.clip_index,
            connection_condition: clip.connection_condition,
            first_packet_index,
            packet_count,
            in_time_45khz: clip.in_time_45khz,
            out_time_45khz: clip.out_time_45khz,
            start_byte_offset: clip.start_byte_offset,
        });
    }

    Ok(DemuxResult {
        packets: all_packets,
        seams,
        continuity_errors,
    })
}

/// Demuxes all main-path `PlayItem` clips in `playlist`, using CLPI `EP_map` seek
/// offsets when `clpi_lookup` provides a parsed [`ClpiFile`] for a clip.
pub fn demux_playlist_clips<'a, FM, FC>(
    playlist: &MplsPlaylist,
    mut m2ts_lookup: FM,
    mut clpi_lookup: FC,
    pid_filter: Option<&[u16]>,
) -> Result<DemuxResult, TsError>
where
    FM: FnMut(&str) -> Option<&'a [u8]>,
    FC: FnMut(&str) -> Option<&'a ClpiFile>,
{
    let mut sources = Vec::with_capacity(playlist.play_items.len());
    for (idx, item) in playlist.play_items.iter().enumerate() {
        let m2ts_bytes = m2ts_lookup(&item.clip_name)
            .ok_or_else(|| TsError::MissingClip(item.clip_name.clone()))?;
        let seek_pid = item
            .stn
            .primary_video
            .first()
            .map_or(0x1011, |stream| stream.pid);
        let start_byte_offset = clpi_lookup(&item.clip_name)
            .and_then(|clpi| clpi.seek_byte_offset_for_in_time(seek_pid, item.in_time))
            .unwrap_or(0);
        sources.push(PlayItemSource {
            clip_index: idx,
            connection_condition: item.connection_condition,
            in_time_45khz: item.in_time,
            out_time_45khz: item.out_time,
            m2ts_bytes,
            start_byte_offset,
        });
    }
    demux_bdav_packets(&sources, pid_filter)
}

/// Demuxes an out-of-mux `SubPath` (such as `sub_path_type == 10` Dolby Vision EL
/// carrying PID `0x1015`) across its secondary `.m2ts` clips.
pub fn demux_subpath_clips<'a, FM, FC>(
    sub_path: &SubPath,
    mut m2ts_lookup: FM,
    mut clpi_lookup: FC,
    target_pid: u16,
) -> Result<DemuxResult, TsError>
where
    FM: FnMut(&str) -> Option<&'a [u8]>,
    FC: FnMut(&str) -> Option<&'a ClpiFile>,
{
    let mut sources = Vec::with_capacity(sub_path.sub_play_items.len());
    for spi in &sub_path.sub_play_items {
        let m2ts_bytes = m2ts_lookup(&spi.clip_name)
            .ok_or_else(|| TsError::MissingClip(spi.clip_name.clone()))?;
        let start_byte_offset = clpi_lookup(&spi.clip_name)
            .and_then(|clpi| clpi.seek_byte_offset_for_in_time(target_pid, spi.in_time))
            .unwrap_or(0);
        sources.push(PlayItemSource {
            clip_index: usize::from(spi.sync_play_item_id),
            connection_condition: spi.connection_condition,
            in_time_45khz: spi.in_time,
            out_time_45khz: spi.out_time,
            m2ts_bytes,
            start_byte_offset,
        });
    }
    let filter = [target_pid];
    demux_bdav_packets(&sources, Some(&filter))
}

/// Convenience wrapper demuxing an out-of-mux Dolby Vision Enhancement Layer
/// `SubPath` (`sub_path_type == 10`) on PID `0x1015`.
pub fn demux_subpath_dv_el<'a, FM, FC>(
    sub_path: &SubPath,
    m2ts_lookup: FM,
    clpi_lookup: FC,
) -> Result<DemuxResult, TsError>
where
    FM: FnMut(&str) -> Option<&'a [u8]>,
    FC: FnMut(&str) -> Option<&'a ClpiFile>,
{
    demux_subpath_clips(sub_path, m2ts_lookup, clpi_lookup, PID_DV_EL)
}
