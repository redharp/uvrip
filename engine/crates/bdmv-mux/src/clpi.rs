//! Blu-ray `CLIPINF/*.clpi` (`HDMV0100`, `HDMV0200`, `HDMV0300`) parser.
//!
//! Parses `ClipInfo`, `SequenceInfo`, `ProgramInfo`, and the full coarse + fine
//! `EP_map` table with exact `spn_ep = (coarse.spn_ep & !0x1ffff) + fine.spn_ep`
//! reconstruction so trimmed `PlayItem`s seek directly to `in_time` (`spn_ep * 192`).

use thiserror::Error;

/// BDAV source packet size in bytes (4-byte `TP_extra_header` + 188-byte TS).
pub const BDAV_SOURCE_PACKET_BYTES: u64 = 192;

/// Supported CLPI format versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClpiVersion {
    /// `HDMV0100`
    V0100,
    /// `HDMV0200`
    V0200,
    /// `HDMV0300` (UHD BD-ROM 3.0)
    V0300,
}

/// Errors produced while parsing a CLPI clip information file.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ClpiError {
    /// Header is shorter than 40 bytes or has an unsupported magic string.
    #[error("invalid CLPI header magic")]
    InvalidMagic,
    /// A section offset or length points outside the input buffer.
    #[error("CLPI section truncated: {0}")]
    Truncated(&'static str),
    /// A table or entry violates structural invariants.
    #[error("malformed CLPI field: {0}")]
    Malformed(&'static str),
}

/// Parsed `ClipInfo` metadata block (offset `40` in CLPI).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClipInfo {
    /// Clip stream type (`1` = AV stream).
    pub clip_stream_type: u8,
    /// Application type (`1` = main TS movie, etc.).
    pub application_type: u8,
    /// Whether ATC delta entries are present.
    pub is_atc_delta: bool,
    /// Transport stream recording rate in bytes per second.
    pub ts_recording_rate: u32,
    /// Total 192-byte BDAV source packets in the clip.
    pub number_of_source_packets: u32,
}

/// Single STC (System Time Clock) sequence inside an ATC sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StcSequence {
    /// PCR PID for this STC sequence.
    pub pcr_pid: u16,
    /// Starting BDAV source packet number (`SPN`) of this STC sequence.
    pub spn_stc_start: u32,
    /// Presentation start time in 45 kHz ticks.
    pub presentation_start_time: u32,
    /// Presentation end time in 45 kHz ticks.
    pub presentation_end_time: u32,
}

/// Single ATC (Arrival Time Clock) sequence inside `SequenceInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtcSequence {
    /// Starting BDAV source packet number (`SPN`) of this ATC sequence.
    pub spn_atc_start: u32,
    /// Starting STC ID offset.
    pub offset_stc_id: u8,
    /// STC sequences belonging to this ATC sequence.
    pub stc_sequences: Vec<StcSequence>,
}

/// Stream entry inside a `ProgramInfo` program sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramStreamInfo {
    /// Elementary stream PID.
    pub pid: u16,
    /// Coding type byte (e.g. `0x24` HEVC, `0x83` `TrueHD`, `0x86` DTS-HD MA).
    pub coding_type: u8,
    /// Raw stream coding info payload (including `coding_type` at index 0).
    pub coding_info: Vec<u8>,
}

/// Single program sequence inside `ProgramInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramSequence {
    /// Starting `SPN` of this program sequence.
    pub spn_program_sequence_start: u32,
    /// Program Map Table PID.
    pub program_map_pid: u16,
    /// Elementary streams in this program sequence.
    pub streams: Vec<ProgramStreamInfo>,
}

/// Raw coarse `EP_map` table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpCoarseEntry {
    /// First fine table index covered by this coarse entry.
    pub ref_to_ep_fine_id: usize,
    /// Top 14 bits (`[32:19]`) of the 33-bit 90 kHz PTS.
    pub pts_ep_coarse: u32,
    /// Coarse BDAV source packet number (upper bits `& !0x1ffff`).
    pub spn_ep: u32,
}

/// Raw fine `EP_map` table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpFineEntry {
    /// Angle-change point marker bit.
    pub is_angle_change_point: bool,
    /// I-picture end position offset code (3 bits).
    pub i_end_position_offset: u8,
    /// Fine 11 bits (`[19:9]`) of the 33-bit 90 kHz PTS.
    pub pts_ep_fine: u32,
    /// Low 17 bits (`0..=0x1ffff`) of the BDAV source packet number.
    pub spn_ep: u32,
}

/// Reconstructed random-access entry point from coarse + fine `EP_map` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpEntry {
    /// Presentation timestamp in 45 kHz ticks (matching MPLS `in_time` / `out_time`).
    pub pts_45khz: u32,
    /// Presentation timestamp in 90 kHz ticks.
    pub pts_90khz: u64,
    /// Reconstructed BDAV source packet number (`(coarse.spn_ep & !0x1ffff) + fine.spn_ep`).
    pub spn_ep: u32,
    /// Byte offset inside the `.m2ts` file (`u64::from(spn_ep) * 192`).
    pub byte_offset: u64,
    /// Angle-change point marker bit from the fine entry.
    pub is_angle_change_point: bool,
    /// I-picture end position offset code from the fine entry.
    pub i_end_position_offset: u8,
}

/// Complete `EP_map` table for a single elementary stream PID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpMapForPid {
    /// Elementary stream PID (e.g. `0x1011` primary video, `0x1015` DV EL).
    pub stream_pid: u16,
    /// `EP_stream_type` (4 bits, typically `1` for video).
    pub ep_stream_type: u8,
    /// Raw coarse entries.
    pub coarse: Vec<EpCoarseEntry>,
    /// Raw fine entries.
    pub fine: Vec<EpFineEntry>,
    /// Reconstructed entry points sorted by fine table index.
    pub entries: Vec<EpEntry>,
}

/// Complete parsed CLPI clip information file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClpiFile {
    /// Detected CLPI header version.
    pub version: ClpiVersion,
    /// Parsed `ClipInfo` block.
    pub clip_info: ClipInfo,
    /// Parsed ATC/STC sequences from `SequenceInfo` (empty if absent).
    pub sequence_info: Vec<AtcSequence>,
    /// Parsed program sequences from `ProgramInfo` (empty if absent).
    pub program_info: Vec<ProgramSequence>,
    /// Parsed `EP_map` tables keyed in order of stream PID entries.
    pub ep_maps: Vec<EpMapForPid>,
}

/// Reconstructs the exact BDAV source packet number from coarse and fine `EP_map` entries.
#[must_use]
pub const fn reconstruct_spn_ep(coarse_spn_ep: u32, fine_spn_ep: u32) -> u32 {
    (coarse_spn_ep & !0x1_FFFF) + (fine_spn_ep & 0x1_FFFF)
}

impl ClpiFile {
    /// Parses an `HDMV0100`, `HDMV0200`, or `HDMV0300` CLPI byte slice.
    pub fn parse(bytes: &[u8]) -> Result<Self, ClpiError> {
        parse_clpi(bytes)
    }

    /// Returns the `EP_map` table for `pid`, if present.
    #[must_use]
    pub fn ep_map_for_pid(&self, pid: u16) -> Option<&EpMapForPid> {
        self.ep_maps.iter().find(|m| m.stream_pid == pid)
    }

    /// Returns the highest `EP_map` entry for `pid` whose `pts_45khz <= in_time_45khz`.
    #[must_use]
    pub fn seek_entry_for_in_time(&self, pid: u16, in_time_45khz: u32) -> Option<&EpEntry> {
        let map = self.ep_map_for_pid(pid)?;
        map.entries
            .iter()
            .filter(|e| e.pts_45khz <= in_time_45khz)
            .max_by_key(|e| (e.pts_45khz, e.spn_ep))
    }

    /// Returns `spn_ep * 192` for the highest `EP_map` entry with `pts_45khz <= in_time_45khz`.
    ///
    /// Returns `None` if `pid` has no `EP_map` or every entry lies after `in_time_45khz`.
    #[must_use]
    pub fn seek_byte_offset_for_in_time(&self, pid: u16, in_time_45khz: u32) -> Option<u64> {
        self.seek_entry_for_in_time(pid, in_time_45khz)
            .map(|entry| u64::from(entry.spn_ep) * BDAV_SOURCE_PACKET_BYTES)
    }
}

/// Parses an `HDMV0100`, `HDMV0200`, or `HDMV0300` CLPI file from raw bytes.
pub fn parse_clpi(bytes: &[u8]) -> Result<ClpiFile, ClpiError> {
    if bytes.len() < 40 {
        return Err(ClpiError::InvalidMagic);
    }
    let version = match &bytes[0..8] {
        b"HDMV0100" => ClpiVersion::V0100,
        b"HDMV0200" => ClpiVersion::V0200,
        b"HDMV0300" => ClpiVersion::V0300,
        _ => return Err(ClpiError::InvalidMagic),
    };

    let seq_info_start = read_be_u32(bytes, 8)? as usize;
    let prog_info_start = read_be_u32(bytes, 12)? as usize;
    let cpi_start = read_be_u32(bytes, 16)? as usize;

    let clip_info = parse_clip_info(bytes)?;
    let sequence_info = if seq_info_start == 0 {
        Vec::new()
    } else {
        parse_sequence_info(bytes, seq_info_start)?
    };
    let program_info = if prog_info_start == 0 {
        Vec::new()
    } else {
        parse_program_info(bytes, prog_info_start)?
    };
    let ep_maps = if cpi_start == 0 {
        Vec::new()
    } else {
        parse_cpi_ep_maps(bytes, cpi_start)?
    };

    Ok(ClpiFile {
        version,
        clip_info,
        sequence_info,
        program_info,
        ep_maps,
    })
}

fn parse_clip_info(bytes: &[u8]) -> Result<ClipInfo, ClpiError> {
    if bytes.len() < 44 {
        return Ok(ClipInfo::default());
    }
    let len = read_be_u32(bytes, 40)? as usize;
    if len == 0 {
        return Ok(ClipInfo::default());
    }
    let body_end = 44usize
        .checked_add(len)
        .ok_or(ClpiError::Malformed("ClipInfo length overflow"))?;
    if body_end > bytes.len() {
        return Err(ClpiError::Truncated("ClipInfo body"));
    }
    let body = &bytes[44..body_end];
    if body.len() < 16 {
        return Ok(ClipInfo::default());
    }
    let clip_stream_type = body[2];
    let application_type = body[3];
    let flags = read_be_u32(body, 4)?;
    let is_atc_delta = (flags & 0x01) != 0;
    let ts_recording_rate = read_be_u32(body, 8)?;
    let number_of_source_packets = read_be_u32(body, 12)?;

    Ok(ClipInfo {
        clip_stream_type,
        application_type,
        is_atc_delta,
        ts_recording_rate,
        number_of_source_packets,
    })
}

fn parse_sequence_info(bytes: &[u8], start: usize) -> Result<Vec<AtcSequence>, ClpiError> {
    if start.saturating_add(4) > bytes.len() {
        return Err(ClpiError::Truncated("SequenceInfo length"));
    }
    let len = read_be_u32(bytes, start)? as usize;
    if len == 0 {
        return Ok(Vec::new());
    }
    let end = start
        .checked_add(4)
        .and_then(|v| v.checked_add(len))
        .ok_or(ClpiError::Malformed("SequenceInfo length overflow"))?;
    if end > bytes.len() || len < 2 {
        return Err(ClpiError::Truncated("SequenceInfo body"));
    }

    let atc_count = usize::from(bytes[start + 5]);
    let mut pos = start + 6;
    let mut atc_sequences = Vec::with_capacity(atc_count);
    for _ in 0..atc_count {
        if pos + 6 > end {
            return Err(ClpiError::Truncated("ATC sequence header"));
        }
        let atc_start_spn = read_be_u32(bytes, pos)?;
        let stc_count = usize::from(bytes[pos + 4]);
        let offset_stc_id = bytes[pos + 5];
        pos += 6;

        let mut stc_sequences = Vec::with_capacity(stc_count);
        for _ in 0..stc_count {
            if pos + 14 > end {
                return Err(ClpiError::Truncated("STC sequence entry"));
            }
            let pcr_pid = read_be_u16(bytes, pos)?;
            let stc_start_spn = read_be_u32(bytes, pos + 2)?;
            let presentation_start_time = read_be_u32(bytes, pos + 6)?;
            let presentation_end_time = read_be_u32(bytes, pos + 10)?;
            pos += 14;
            stc_sequences.push(StcSequence {
                pcr_pid,
                spn_stc_start: stc_start_spn,
                presentation_start_time,
                presentation_end_time,
            });
        }
        atc_sequences.push(AtcSequence {
            spn_atc_start: atc_start_spn,
            offset_stc_id,
            stc_sequences,
        });
    }
    Ok(atc_sequences)
}

fn parse_program_info(bytes: &[u8], start: usize) -> Result<Vec<ProgramSequence>, ClpiError> {
    if start.saturating_add(4) > bytes.len() {
        return Err(ClpiError::Truncated("ProgramInfo length"));
    }
    let len = read_be_u32(bytes, start)? as usize;
    if len == 0 {
        return Ok(Vec::new());
    }
    let end = start
        .checked_add(4)
        .and_then(|v| v.checked_add(len))
        .ok_or(ClpiError::Malformed("ProgramInfo length overflow"))?;
    if end > bytes.len() || len < 2 {
        return Err(ClpiError::Truncated("ProgramInfo body"));
    }

    let num_programs = usize::from(bytes[start + 5]);
    let mut pos = start + 6;
    let mut programs = Vec::with_capacity(num_programs);
    for _ in 0..num_programs {
        if pos + 8 > end {
            return Err(ClpiError::Truncated("ProgramSequence header"));
        }
        let spn_program_sequence_start = read_be_u32(bytes, pos)?;
        let program_map_pid = read_be_u16(bytes, pos + 4)?;
        let num_streams = usize::from(bytes[pos + 6]);
        pos += 8;

        let mut streams = Vec::with_capacity(num_streams);
        for _ in 0..num_streams {
            if pos + 3 > end {
                return Err(ClpiError::Truncated("ProgramInfo stream entry"));
            }
            let pid = read_be_u16(bytes, pos)?;
            let info_len = usize::from(bytes[pos + 2]);
            pos += 3;
            if pos + info_len > end {
                return Err(ClpiError::Truncated("ProgramInfo stream coding_info"));
            }
            let coding_info = bytes[pos..pos + info_len].to_vec();
            let coding_type = coding_info.first().copied().unwrap_or(0);
            pos += info_len;
            streams.push(ProgramStreamInfo {
                pid,
                coding_type,
                coding_info,
            });
        }

        programs.push(ProgramSequence {
            spn_program_sequence_start,
            program_map_pid,
            streams,
        });
    }
    Ok(programs)
}

fn parse_cpi_ep_maps(bytes: &[u8], cpi_start: usize) -> Result<Vec<EpMapForPid>, ClpiError> {
    if cpi_start.saturating_add(4) > bytes.len() {
        return Err(ClpiError::Truncated("CPI length"));
    }
    let cpi_len = read_be_u32(bytes, cpi_start)? as usize;
    if cpi_len == 0 {
        return Ok(Vec::new());
    }
    let cpi_end = cpi_start
        .checked_add(4)
        .and_then(|v| v.checked_add(cpi_len))
        .ok_or(ClpiError::Malformed("CPI length overflow"))?;
    if cpi_end > bytes.len() || cpi_len < 2 {
        return Err(ClpiError::Truncated("CPI body"));
    }

    let cpi_type = bytes[cpi_start + 5] & 0x0F;
    if cpi_type != 1 {
        return Ok(Vec::new());
    }

    let ep_base = cpi_start + 6;
    if ep_base + 2 > cpi_end {
        return Err(ClpiError::Truncated("EP_map header"));
    }
    let num_stream_pids = usize::from(bytes[ep_base + 1]);
    let pid_headers_end = ep_base
        .checked_add(2)
        .and_then(|v| v.checked_add(num_stream_pids * 12))
        .ok_or(ClpiError::Malformed("EP_map PID header overflow"))?;
    if pid_headers_end > cpi_end {
        return Err(ClpiError::Truncated("EP_map PID headers"));
    }

    let mut maps = Vec::with_capacity(num_stream_pids);
    for idx in 0..num_stream_pids {
        let hdr_off = ep_base + 2 + idx * 12;
        let stream_pid = read_be_u16(bytes, hdr_off)?;
        let mut packed_be = [0u8; 8];
        packed_be[2..8].copy_from_slice(&bytes[hdr_off + 2..hdr_off + 8]);
        let packed_48 = u64::from_be_bytes(packed_be);
        let ep_stream_type = ((packed_48 >> 34) & 0x0F) as u8;
        let num_coarse = ((packed_48 >> 18) & 0xFFFF) as usize;
        let num_fine = (packed_48 & 0x3_FFFF) as usize;
        let table_rel = read_be_u32(bytes, hdr_off + 8)? as usize;

        let table_start = ep_base
            .checked_add(table_rel)
            .ok_or(ClpiError::Malformed("EP_map table offset overflow"))?;
        maps.push(parse_ep_map_for_one_pid(
            bytes,
            cpi_end,
            table_start,
            stream_pid,
            ep_stream_type,
            num_coarse,
            num_fine,
        )?);
    }
    Ok(maps)
}

fn parse_ep_map_for_one_pid(
    bytes: &[u8],
    cpi_end: usize,
    table_start: usize,
    stream_pid: u16,
    ep_stream_type: u8,
    num_coarse: usize,
    num_fine: usize,
) -> Result<EpMapForPid, ClpiError> {
    let coarse_end = table_start
        .checked_add(4)
        .and_then(|v| v.checked_add(num_coarse * 8))
        .ok_or(ClpiError::Malformed("EP_map coarse table overflow"))?;
    if coarse_end > cpi_end {
        return Err(ClpiError::Truncated("EP_map coarse table"));
    }

    let fine_rel = read_be_u32(bytes, table_start)? as usize;
    let fine_start = table_start
        .checked_add(fine_rel)
        .ok_or(ClpiError::Malformed("EP_map fine offset overflow"))?;
    let fine_end = fine_start
        .checked_add(num_fine * 4)
        .ok_or(ClpiError::Malformed("EP_map fine table overflow"))?;
    if fine_end > cpi_end {
        return Err(ClpiError::Truncated("EP_map fine table"));
    }

    let mut coarse = Vec::with_capacity(num_coarse);
    for i in 0..num_coarse {
        let off = table_start + 4 + i * 8;
        let w0 = read_be_u32(bytes, off)?;
        let spn_ep = read_be_u32(bytes, off + 4)?;
        coarse.push(EpCoarseEntry {
            ref_to_ep_fine_id: (w0 >> 14) as usize,
            pts_ep_coarse: w0 & 0x3FFF,
            spn_ep,
        });
    }

    let mut fine = Vec::with_capacity(num_fine);
    for i in 0..num_fine {
        let foff = fine_start + i * 4;
        let fw = read_be_u32(bytes, foff)?;
        fine.push(EpFineEntry {
            is_angle_change_point: (fw >> 31) != 0,
            i_end_position_offset: ((fw >> 28) & 0x07) as u8,
            pts_ep_fine: (fw >> 17) & 0x07FF,
            spn_ep: fw & 0x1_FFFF,
        });
    }

    let mut entries = Vec::with_capacity(num_fine);
    for (fine_idx, fine_entry) in fine.iter().enumerate() {
        let coarse_entry = coarse
            .iter()
            .rev()
            .find(|c| c.ref_to_ep_fine_id <= fine_idx)
            .ok_or(ClpiError::Malformed(
                "missing coarse EP_map entry for fine index",
            ))?;
        let spn_ep = reconstruct_spn_ep(coarse_entry.spn_ep, fine_entry.spn_ep);
        let pts_90khz = (u64::from(coarse_entry.pts_ep_coarse) << 19)
            | (u64::from(fine_entry.pts_ep_fine) << 9);
        let pts_45khz = (pts_90khz >> 1) as u32;
        entries.push(EpEntry {
            pts_45khz,
            pts_90khz,
            spn_ep,
            byte_offset: u64::from(spn_ep) * BDAV_SOURCE_PACKET_BYTES,
            is_angle_change_point: fine_entry.is_angle_change_point,
            i_end_position_offset: fine_entry.i_end_position_offset,
        });
    }

    Ok(EpMapForPid {
        stream_pid,
        ep_stream_type,
        coarse,
        fine,
        entries,
    })
}

fn read_be_u16(bytes: &[u8], offset: usize) -> Result<u16, ClpiError> {
    let slice: [u8; 2] = bytes
        .get(offset..offset + 2)
        .ok_or(ClpiError::Truncated("u16"))?
        .try_into()
        .map_err(|_| ClpiError::Truncated("u16"))?;
    Ok(u16::from_be_bytes(slice))
}

fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32, ClpiError> {
    let slice: [u8; 4] = bytes
        .get(offset..offset + 4)
        .ok_or(ClpiError::Truncated("u32"))?
        .try_into()
        .map_err(|_| ClpiError::Truncated("u32"))?;
    Ok(u32::from_be_bytes(slice))
}
