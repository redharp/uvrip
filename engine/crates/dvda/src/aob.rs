//! DVD-Audio `.AOB` MPEG-2 Program Stream (2048-byte pack) demuxer.
//!
//! Parses 2048-byte MPEG-2 PS packs (`0x000001BA`), detects CPPM scrambling / CCI flags,
//! and extracts Private Stream 1 (`0xBD`) DVD-Audio LPCM (`0xA0`) and MLP (`0xA1`) payloads.

use thiserror::Error;

use crate::ifo::DVD_SECTOR_BYTES;

/// MPEG-2 Program Stream Pack Start Code (`0x000001BA`).
pub const PACK_START_CODE: [u8; 4] = [0x00, 0x00, 0x01, 0xBA];
/// MPEG-2 System Header Start Code (`0x000001BB`).
pub const SYSTEM_HEADER_START_CODE: [u8; 4] = [0x00, 0x00, 0x01, 0xBB];
/// MPEG-2 Private Stream 1 ID (`0xBD`) carrying DVD-Audio LPCM and MLP packets.
pub const STREAM_ID_PRIVATE_1: u8 = 0xBD;
/// MPEG-2 Padding Stream ID (`0xBE`).
pub const STREAM_ID_PADDING: u8 = 0xBE;
/// MPEG-2 Private Stream 2 ID (`0xBF`).
pub const STREAM_ID_PRIVATE_2: u8 = 0xBF;
/// DVD-Audio Private Stream 1 sub-stream ID for LPCM.
pub const SUBSTREAM_DVDA_LPCM: u8 = 0xA0;
/// DVD-Audio Private Stream 1 sub-stream ID for MLP.
pub const SUBSTREAM_DVDA_MLP: u8 = 0xA1;

/// Errors returned while demuxing DVD-Audio `.AOB` sectors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AobError {
    #[error("AOB sector length {0} is not 2048 bytes")]
    InvalidSectorLength(usize),
    #[error("missing MPEG-2 pack start code 0x000001BA")]
    MissingPackStartCode,
    #[error("malformed MPEG-2 PS packet: {0}")]
    MalformedPacket(String),
}

/// DVD-Audio Private Stream 1 sub-stream payload extracted from an `.AOB` sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AobSubstreamKind {
    /// `0xA0` DVD-Audio Linear PCM.
    Lpcm,
    /// `0xA1` DVD-Audio Meridian Lossless Packing (MLP).
    Mlp,
}

/// One extracted DVD-Audio Private Stream 1 (`0xBD`) packet from an `.AOB` sector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AobAudioPacket {
    pub kind: AobSubstreamKind,
    pub sub_stream_id: u8,
    pub continuity_counter: u8,
    pub pts_90khz: Option<u64>,
    pub pes_scrambling_control: u8,
    pub first_access_unit_pointer: u16,
    /// Full private header bytes starting at `sub_stream_id` (`0xA0` or `0xA1`).
    pub private_header: Vec<u8>,
    /// Elementary audio payload bytes (LPCM sample blocks or MLP stream bytes).
    pub payload: Vec<u8>,
}

/// Result of inspecting a single 2048-byte `.AOB` sector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AobSectorInfo {
    /// Whether any PES packet inside the sector has non-zero `PES_scrambling_control`
    /// indicating CPPM encryption.
    pub cppm_encrypted: bool,
    /// Byte `0x84` CCI byte from the sector when encrypted/present.
    pub cci_byte: u8,
    /// Extracted DVD-Audio LPCM / MLP packets from this sector.
    pub packets: Vec<AobAudioPacket>,
}

/// Inspects a raw 2048-byte `.AOB` sector to check whether its PES scrambling bits
/// indicate CPPM encryption before decryption.
#[must_use]
pub fn is_sector_cppm_encrypted(sector: &[u8]) -> bool {
    if sector.len() != DVD_SECTOR_BYTES || sector[0..4] != PACK_START_CODE {
        return false;
    }
    let stuffing = usize::from(sector[13] & 0x07);
    let mut pos = 14 + stuffing;
    if pos + 6 <= sector.len() && sector[pos..pos + 4] == SYSTEM_HEADER_START_CODE {
        let sys_len = usize::from(u16::from_be_bytes([sector[pos + 4], sector[pos + 5]]));
        pos = pos.saturating_add(6 + sys_len);
    }
    if pos + 9 <= sector.len()
        && sector[pos..pos + 3] == [0x00, 0x00, 0x01]
        && sector[pos + 3] == STREAM_ID_PRIVATE_1
    {
        let scrambling = (sector[pos + 6] >> 4) & 0x03;
        return scrambling != 0;
    }
    false
}

/// Demuxes a single (already-decrypted or unencrypted) 2048-byte `.AOB` pack sector.
pub fn parse_aob_sector(sector: &[u8]) -> Result<AobSectorInfo, AobError> {
    if sector.len() != DVD_SECTOR_BYTES {
        return Err(AobError::InvalidSectorLength(sector.len()));
    }
    if sector[0..4] != PACK_START_CODE {
        return Err(AobError::MissingPackStartCode);
    }

    let stuffing = usize::from(sector[13] & 0x07);
    let mut pos = 14 + stuffing;
    if pos > sector.len() {
        return Err(AobError::MalformedPacket(
            "pack stuffing length exceeds 2048-byte sector".to_owned(),
        ));
    }

    let mut cppm_encrypted = false;
    let mut packets = Vec::new();
    let cci_byte = sector[0x84];

    while pos + 6 <= sector.len() {
        if sector[pos..pos + 3] != [0x00, 0x00, 0x01] {
            break;
        }
        let stream_id = sector[pos + 3];
        let packet_len = usize::from(u16::from_be_bytes([sector[pos + 4], sector[pos + 5]]));
        let packet_end = pos + 6 + packet_len;
        if packet_end > sector.len() {
            return Err(AobError::MalformedPacket(format!(
                "PES stream {stream_id:#04x} length {packet_len} exceeds sector boundary"
            )));
        }

        if stream_id == 0xBB || stream_id == STREAM_ID_PADDING || stream_id == STREAM_ID_PRIVATE_2 {
            pos = packet_end;
            continue;
        }

        if stream_id == STREAM_ID_PRIVATE_1 {
            if packet_len < 3 {
                return Err(AobError::MalformedPacket(
                    "Private Stream 1 PES header truncated".to_owned(),
                ));
            }
            let flags1 = sector[pos + 6];
            let flags2 = sector[pos + 7];
            let hdr_data_len = usize::from(sector[pos + 8]);
            let pes_scrambling_control = (flags1 >> 4) & 0x03;
            if pes_scrambling_control != 0 {
                cppm_encrypted = true;
            }

            let opt_start = pos + 9;
            let payload_start = opt_start + hdr_data_len;
            if payload_start > packet_end {
                return Err(AobError::MalformedPacket(
                    "PES header_data_length exceeds PES packet".to_owned(),
                ));
            }

            let pts_90khz = if (flags2 & 0x80) != 0 && hdr_data_len >= 5 {
                Some(decode_pes_pts(&sector[opt_start..opt_start + 5]))
            } else {
                None
            };

            let sub_data = &sector[payload_start..packet_end];
            if let Some(pkt) = parse_dvda_substream(sub_data, pts_90khz, pes_scrambling_control)? {
                packets.push(pkt);
            }
        }

        pos = packet_end;
    }

    Ok(AobSectorInfo {
        cppm_encrypted,
        cci_byte,
        packets,
    })
}

fn parse_dvda_substream(
    sub_data: &[u8],
    pts_90khz: Option<u64>,
    pes_scrambling_control: u8,
) -> Result<Option<AobAudioPacket>, AobError> {
    if sub_data.len() < 4 {
        return Ok(None);
    }
    let sub_stream_id = sub_data[0];
    let kind = match sub_stream_id {
        SUBSTREAM_DVDA_LPCM => AobSubstreamKind::Lpcm,
        SUBSTREAM_DVDA_MLP => AobSubstreamKind::Mlp,
        _ => return Ok(None),
    };

    let continuity_counter = sub_data[1] & 0x1F;
    let extra_header_len = usize::from(u16::from_be_bytes([sub_data[2], sub_data[3]]));
    let min_extra = match kind {
        AobSubstreamKind::Lpcm => 8,
        AobSubstreamKind::Mlp => 2,
    };
    if extra_header_len < min_extra {
        return Err(AobError::MalformedPacket(format!(
            "DVD-Audio {sub_stream_id:#04x} private header extra length {extra_header_len} < {min_extra}"
        )));
    }
    let total_private_hdr = 4 + extra_header_len;
    if total_private_hdr > sub_data.len() {
        return Err(AobError::MalformedPacket(format!(
            "DVD-Audio {sub_stream_id:#04x} private header ({total_private_hdr} bytes) exceeds PES payload ({} bytes)",
            sub_data.len()
        )));
    }

    let first_access_unit_pointer = u16::from_be_bytes([sub_data[4], sub_data[5]]);
    let private_header = sub_data[..total_private_hdr].to_vec();
    let payload = sub_data[total_private_hdr..].to_vec();

    Ok(Some(AobAudioPacket {
        kind,
        sub_stream_id,
        continuity_counter,
        pts_90khz,
        pes_scrambling_control,
        first_access_unit_pointer,
        private_header,
        payload,
    }))
}

fn decode_pes_pts(b: &[u8]) -> u64 {
    let p32_30 = u64::from((b[0] >> 1) & 0x07) << 30;
    let p29_22 = u64::from(b[1]) << 22;
    let p21_15 = u64::from((b[2] >> 1) & 0x7F) << 15;
    let p14_7 = u64::from(b[3]) << 7;
    let p6_0 = u64::from((b[4] >> 1) & 0x7F);
    p32_30 | p29_22 | p21_15 | p14_7 | p6_0
}

fn encode_pes_pts(pts: u64) -> [u8; 5] {
    [
        0x21 | ((((pts >> 30) & 0x07) as u8) << 1),
        ((pts >> 22) & 0xFF) as u8,
        0x01 | ((((pts >> 15) & 0x7F) as u8) << 1),
        ((pts >> 7) & 0xFF) as u8,
        0x01 | (((pts & 0x7F) as u8) << 1),
    ]
}

/// Builds a 2048-byte MPEG-2 PS `.AOB` sector wrapping one DVD-Audio Private Stream 1
/// (`0xA0` LPCM or `0xA1` MLP) payload, padding any remaining bytes with a `0xBE` padding PES.
///
/// Useful for synthetic DVD-Audio fixture construction and round-trip testing.
pub fn build_aob_sector(
    private_header: &[u8],
    payload: &[u8],
    pts_90khz: Option<u64>,
    scrambling_control: u8,
) -> Result<[u8; DVD_SECTOR_BYTES], AobError> {
    let pes_opt_len = if pts_90khz.is_some() { 5usize } else { 0usize };
    let pes_body_len = 3 + pes_opt_len + private_header.len() + payload.len();
    let pes_total_len = 6 + pes_body_len;
    if 14 + pes_total_len > DVD_SECTOR_BYTES {
        return Err(AobError::MalformedPacket(format!(
            "AOB sector payload too large ({} bytes > {})",
            14 + pes_total_len,
            DVD_SECTOR_BYTES
        )));
    }

    let mut sec = [0u8; DVD_SECTOR_BYTES];
    // 14-byte MPEG-2 PS Pack Header
    sec[0..4].copy_from_slice(&PACK_START_CODE);
    sec[4] = 0x44; // MPEG-2 marker bits
    sec[5] = 0x00;
    sec[6] = 0x04;
    sec[7] = 0x00;
    sec[8] = 0x04;
    sec[9] = 0x01;
    sec[10..13].copy_from_slice(&[0x01, 0x89, 0xC3]); // mux rate
    sec[13] = 0xF8; // stuffing length = 0

    let mut pos = 14;
    sec[pos..pos + 4].copy_from_slice(&[0x00, 0x00, 0x01, STREAM_ID_PRIVATE_1]);
    sec[pos + 4..pos + 6].copy_from_slice(&(pes_body_len as u16).to_be_bytes());
    sec[pos + 6] = 0x80 | ((scrambling_control & 0x03) << 4);
    sec[pos + 7] = if pts_90khz.is_some() { 0x80 } else { 0x00 };
    sec[pos + 8] = pes_opt_len as u8;
    pos += 9;
    if let Some(pts) = pts_90khz {
        sec[pos..pos + 5].copy_from_slice(&encode_pes_pts(pts));
        pos += 5;
    }
    sec[pos..pos + private_header.len()].copy_from_slice(private_header);
    pos += private_header.len();
    sec[pos..pos + payload.len()].copy_from_slice(payload);
    pos += payload.len();

    let remaining = DVD_SECTOR_BYTES - pos;
    if remaining >= 6 {
        sec[pos..pos + 4].copy_from_slice(&[0x00, 0x00, 0x01, STREAM_ID_PADDING]);
        sec[pos + 4..pos + 6].copy_from_slice(&((remaining - 6) as u16).to_be_bytes());
        sec[pos + 6..].fill(0xFF);
    }

    Ok(sec)
}

/// Packs a byte stream of DVD-Audio LPCM or MLP data into sequential 2048-byte `.AOB` sectors.
pub fn pack_stream_into_aob_sectors(
    private_header_template: &[u8],
    elementary_stream: &[u8],
    first_pts_90khz: u64,
) -> Result<Vec<u8>, AobError> {
    // Max payload per sector with 5-byte PTS in PES header = 2048 - 14 - 14 - hdr_len.
    let max_chunk_with_pts =
        DVD_SECTOR_BYTES.saturating_sub(14 + 9 + 5 + private_header_template.len());
    let max_chunk_no_pts = DVD_SECTOR_BYTES.saturating_sub(14 + 9 + private_header_template.len());
    if max_chunk_with_pts == 0 || max_chunk_no_pts == 0 {
        return Err(AobError::MalformedPacket(
            "private header too large for 2048-byte AOB sector".to_owned(),
        ));
    }

    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut cc = 0u8;
    while offset < elementary_stream.len() || offset == 0 {
        let is_first = offset == 0;
        let cap = if is_first {
            max_chunk_with_pts
        } else {
            max_chunk_no_pts
        };
        let end = (offset + cap).min(elementary_stream.len());
        let mut hdr = private_header_template.to_vec();
        if hdr.len() >= 2 {
            hdr[1] = cc & 0x1F;
        }
        let sector = build_aob_sector(
            &hdr,
            &elementary_stream[offset..end],
            is_first.then_some(first_pts_90khz),
            0,
        )?;
        out.extend_from_slice(&sector);
        cc = cc.wrapping_add(1) & 0x1F;
        offset = end;
        if offset >= elementary_stream.len() {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demuxes_lpcm_and_mlp_aob_sectors_with_pts_and_scrambling_detection() {
        // Regression: verifies MPEG-2 PS pack header, PES PTS decoding, 0xA0/0xA1 private
        // header slicing, and CPPM PES scrambling flag detection.
        let lpcm_hdr = [
            SUBSTREAM_DVDA_LPCM,
            0x03,
            0x00,
            0x08, // 8 extra private header bytes
            0x00,
            0x04, // first_access_unit_pointer
            0x00, // emphasis/flags
            0x2F, // 24-bit G1, no G2
            0x1F, // 96 kHz G1, no G2
            0x00, // reserved
            0x01, // stereo
            0x80, // DRC
        ];
        let payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22];
        let pts = 0x1_2345_6789u64 & ((1u64 << 33) - 1);
        let sec = build_aob_sector(&lpcm_hdr, &payload, Some(pts), 0).unwrap();
        assert!(!is_sector_cppm_encrypted(&sec));

        let parsed = parse_aob_sector(&sec).unwrap();
        assert!(!parsed.cppm_encrypted);
        assert_eq!(parsed.packets.len(), 1);
        assert_eq!(parsed.packets[0].kind, AobSubstreamKind::Lpcm);
        assert_eq!(parsed.packets[0].continuity_counter, 3);
        assert_eq!(parsed.packets[0].pts_90khz, Some(pts));
        assert_eq!(parsed.packets[0].first_access_unit_pointer, 4);
        assert_eq!(parsed.packets[0].private_header, lpcm_hdr);
        assert_eq!(parsed.packets[0].payload, payload);

        // MLP sector with CPPM scrambling flag set.
        let mlp_hdr = [SUBSTREAM_DVDA_MLP, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
        let enc_sec = build_aob_sector(&mlp_hdr, &[0xF8, 0x72, 0x6F, 0xBB], None, 1).unwrap();
        assert!(is_sector_cppm_encrypted(&enc_sec));
        let enc_parsed = parse_aob_sector(&enc_sec).unwrap();
        assert!(enc_parsed.cppm_encrypted);
        assert_eq!(enc_parsed.packets[0].kind, AobSubstreamKind::Mlp);
    }
}
