//! Dolby Vision Profile 7 Single-Track Dual-Layer (STDL) 1:1 BL+EL interleaver.
//!
//! Converts separate HEVC Base Layer (BL) and Enhancement Layer (EL + RPU)
//! access units (Annex-B or length-prefixed) into compliant Matroska STDL
//! length-prefixed frames:
//! - Preserves BL NAL units
//! - Strips EL Access Unit Delimiters (`NAL_AUD`, type 35)
//! - Wraps EL NAL units in `NAL_UNSPEC63` (`0x7E 0x01`) with HEVC EBSP `0x03`
//!   emulation-prevention escaping strictly BEFORE `NAL_UNSPEC62` (`0x7C 0x01`) RPU
//! - Validates each `NAL_UNSPEC62` RPU trailing big-endian IEEE CRC-32 (with
//!   retail `0x80`-stop-byte MPEG-2 CRC-32 compatibility)
//! - Emits compliant `dvcC` + `hvcE` `BlockAdditionMapping`s and
//!   `MaxBlockAdditionID = 1`.

use thiserror::Error;

use crate::ebml::{BlockAdditionMapping, TrackEntryConfig};

/// `FourCC` `dvcC` (`BlockAddIDType` for Dolby Vision configuration).
pub const FOURCC_DVCC: u32 = u32::from_be_bytes(*b"dvcC");

/// `FourCC` `hvcE` (`BlockAddIDType` for HEVC Enhancement Layer configuration).
pub const FOURCC_HVCE: u32 = u32::from_be_bytes(*b"hvcE");

/// HEVC NAL unit type 35 (`AUD_NUT` — Access Unit Delimiter).
pub const HEVC_NAL_TYPE_AUD: u8 = 35;

/// HEVC NAL unit type 62 (`NAL_UNSPEC62` — Dolby Vision RPU).
pub const HEVC_NAL_TYPE_UNSPEC62_RPU: u8 = 62;

/// HEVC NAL unit type 63 (`NAL_UNSPEC63` — Dolby Vision Enhancement Layer).
pub const HEVC_NAL_TYPE_UNSPEC63_EL: u8 = 63;

/// 2-byte HEVC NAL header for `NAL_UNSPEC62` (Dolby Vision RPU: type 62, layer 0, tid 1).
pub const HEVC_HEADER_UNSPEC62_RPU: [u8; 2] = [0x7C, 0x01];

/// 2-byte HEVC NAL header for `NAL_UNSPEC63` (Dolby Vision EL: type 63, layer 0, tid 1).
pub const HEVC_HEADER_UNSPEC63_EL: [u8; 2] = [0x7E, 0x01];

/// Errors produced during Dolby Vision P7 STDL parsing or interleaving.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DvStdlError {
    #[error("invalid NAL length prefix width {width} (must be 1..=4)")]
    InvalidNalLengthSize { width: u8 },
    #[error("malformed HEVC NAL framing: {0}")]
    MalformedNalFraming(String),
    #[error("HEVC NAL unit too short ({len} bytes, need >= 2)")]
    ShortNalUnit { len: usize },
    #[error("NAL length {len} exceeds {width}-byte length prefix capacity")]
    NalTooLarge { len: usize, width: u8 },
    #[error("corrupt Dolby Vision RPU CRC-32 (expected {expected:#010x}, actual {actual:#010x})")]
    CorruptRpuCrc32 { expected: u32, actual: u32 },
    #[error("Dolby Vision P7 STDL access unit missing required Base Layer NALs")]
    EmptyBaseLayer,
    #[error("Dolby Vision P7 STDL access unit missing required Enhancement Layer NALs")]
    MissingEnhancementLayer,
    #[error("Dolby Vision P7 STDL access unit missing required RPU (NAL_UNSPEC62)")]
    MissingRpu,
}

/// Input HEVC access unit framing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NalFraming {
    /// Detect Annex-B (`0x000001` / `0x00000001`) vs 4-byte length-prefixed automatically.
    Auto,
    /// Annex-B byte stream with 3-byte or 4-byte start codes.
    AnnexB,
    /// Big-endian length-prefixed NAL units (`1..=4` byte length prefix).
    LengthPrefixed(u8),
}

/// Returns the 6-bit HEVC `nal_unit_type` from the first header byte.
#[must_use]
pub const fn hevc_nal_type(nal_header_byte0: u8) -> u8 {
    (nal_header_byte0 >> 1) & 0x3F
}

/// Returns `true` if `nal_type` is an HEVC IRAP (random-access keyframe) slice
/// (`BLA_W_LP = 16` through `CRA_NUT = 21`).
#[must_use]
pub const fn is_hevc_irap(nal_type: u8) -> bool {
    nal_type >= 16 && nal_type <= 21
}

/// Encodes RBSP bytes into HEVC EBSP by inserting `0x03` emulation-prevention
/// bytes before any `0x00`, `0x01`, `0x02`, or `0x03` following two `0x00` bytes.
#[must_use]
pub fn escape_hevc_ebsp(rbsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rbsp.len() + (rbsp.len() / 64) + 4);
    let mut zero_run = 0usize;
    for &b in rbsp {
        if zero_run >= 2 && b <= 0x03 {
            out.push(0x03);
            zero_run = 0;
        }
        out.push(b);
        if b == 0 {
            zero_run += 1;
        } else {
            zero_run = 0;
        }
    }
    out
}

/// Removes HEVC `0x03` emulation-prevention bytes from an EBSP slice, yielding RBSP.
#[must_use]
pub fn unescape_hevc_rbsp(ebsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ebsp.len());
    let mut zero_run = 0usize;
    for &b in ebsp {
        if zero_run >= 2 && b == 0x03 {
            zero_run = 0;
            continue;
        }
        out.push(b);
        if b == 0 {
            zero_run += 1;
        } else {
            zero_run = 0;
        }
    }
    out
}

/// Splits an Annex-B HEVC access unit (`0x000001` or `0x00000001` start codes)
/// into raw NAL unit slices (2-byte HEVC header + EBSP, excluding start codes).
pub fn parse_annex_b_nals(data: &[u8]) -> Result<Vec<&[u8]>, DvStdlError> {
    let mut starts = memchr::memmem::find_iter(data, &[0, 0, 1]);
    let Some(first) = starts.next() else {
        return Err(DvStdlError::MalformedNalFraming(
            "no Annex-B start code found".to_owned(),
        ));
    };
    let mut body_start = first + 3;
    let mut nals = Vec::new();
    for end in starts.chain(std::iter::once(data.len())) {
        let body = &data[body_start..end];
        // Consume only the optional fourth start-code byte. Additional zeros
        // can be part of an RPU and must survive until CRC validation.
        let nal = if end == data.len() {
            body
        } else {
            body.strip_suffix(&[0]).unwrap_or(body)
        };
        if nal.len() < 2 {
            return Err(DvStdlError::ShortNalUnit { len: nal.len() });
        }
        nals.push(nal);
        body_start = end + 3;
    }
    Ok(nals)
}

/// Splits a big-endian length-prefixed HEVC access unit into raw NAL unit slices.
pub fn parse_length_prefixed_nals(data: &[u8], length_size: u8) -> Result<Vec<&[u8]>, DvStdlError> {
    if !(1..=4).contains(&length_size) {
        return Err(DvStdlError::InvalidNalLengthSize { width: length_size });
    }
    let width = usize::from(length_size);
    let mut pos = 0usize;
    let mut nals = Vec::new();

    while pos < data.len() {
        if pos + width > data.len() {
            return Err(DvStdlError::MalformedNalFraming(format!(
                "truncated {width}-byte NAL length prefix at offset {pos}"
            )));
        }
        let mut nal_len = 0usize;
        for b in &data[pos..pos + width] {
            nal_len = (nal_len << 8) | usize::from(*b);
        }
        pos += width;
        if nal_len < 2 {
            return Err(DvStdlError::ShortNalUnit { len: nal_len });
        }
        if pos + nal_len > data.len() {
            return Err(DvStdlError::MalformedNalFraming(format!(
                "NAL length {nal_len} at offset {pos} exceeds remaining {} bytes",
                data.len() - pos
            )));
        }
        nals.push(&data[pos..pos + nal_len]);
        pos += nal_len;
    }

    if nals.is_empty() {
        return Err(DvStdlError::MalformedNalFraming(
            "empty HEVC access unit".to_owned(),
        ));
    }
    Ok(nals)
}

/// Parses an HEVC access unit using either explicit or auto-detected framing.
pub fn parse_hevc_nals(data: &[u8], framing: NalFraming) -> Result<Vec<&[u8]>, DvStdlError> {
    match framing {
        NalFraming::AnnexB => parse_annex_b_nals(data),
        NalFraming::LengthPrefixed(width) => parse_length_prefixed_nals(data, width),
        NalFraming::Auto => {
            if data.starts_with(&[0x00, 0x00, 0x01]) || data.starts_with(&[0x00, 0x00, 0x00, 0x01])
            {
                parse_annex_b_nals(data)
            } else {
                parse_length_prefixed_nals(data, 4)
            }
        }
    }
}

fn mpeg2_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Validates a Dolby Vision RPU (`NAL_UNSPEC62`) EBSP payload (excluding the
/// 2-byte `0x7C 0x01` HEVC NAL header) against its trailing big-endian IEEE
/// CRC-32 (or retail `0x80`-terminated MPEG-2 CRC-32).
pub fn validate_rpu_ebsp_crc32(ebsp: &[u8]) -> Result<(), DvStdlError> {
    let rbsp = unescape_hevc_rbsp(ebsp);
    validate_rpu_rbsp_crc32(&rbsp)
}

/// Validates an unescaped Dolby Vision RPU RBSP payload against its trailing
/// big-endian IEEE CRC-32 (or retail `0x80`-terminated MPEG-2 CRC-32).
pub fn validate_rpu_rbsp_crc32(rbsp: &[u8]) -> Result<(), DvStdlError> {
    if rbsp.len() < 5 {
        return Err(DvStdlError::CorruptRpuCrc32 {
            expected: 0,
            actual: 0,
        });
    }
    let split = rbsp.len() - 4;
    let actual_ieee = u32::from_be_bytes([
        rbsp[split],
        rbsp[split + 1],
        rbsp[split + 2],
        rbsp[split + 3],
    ]);
    let expected_ieee = crc32fast::hash(&rbsp[..split]);
    if actual_ieee == expected_ieee {
        return Ok(());
    }

    // Compatibility with retail disc RPUs ending in a 0x80 stop byte (optionally
    // followed by H.265 trailing_zero_8bits 0x00 padding) using MPEG-2 CRC-32
    // over trimmed[1..len-5].
    let trimmed_len = rbsp
        .iter()
        .rposition(|&b| b != 0x00)
        .map_or(0, |last_nonzero| last_nonzero + 1);
    let trimmed = &rbsp[..trimmed_len];
    if trimmed.len() >= 6 && trimmed[0] == 0x19 && trimmed[trimmed.len() - 1] == 0x80 {
        let crc_start = trimmed.len() - 5;
        let actual_mpeg2 = u32::from_be_bytes([
            trimmed[crc_start],
            trimmed[crc_start + 1],
            trimmed[crc_start + 2],
            trimmed[crc_start + 3],
        ]);
        let expected_mpeg2 = mpeg2_crc32(&trimmed[1..crc_start]);
        if actual_mpeg2 == expected_mpeg2 {
            return Ok(());
        }
    }

    Err(DvStdlError::CorruptRpuCrc32 {
        expected: expected_ieee,
        actual: actual_ieee,
    })
}

/// Wraps a raw HEVC Enhancement Layer NAL unit (2-byte header + EBSP) inside
/// `NAL_UNSPEC63` (`0x7E 0x01`) with HEVC EBSP `0x03` emulation-prevention escaping.
#[must_use]
pub fn wrap_el_nal_unspec63(el_nal: &[u8]) -> Vec<u8> {
    let escaped = escape_hevc_ebsp(el_nal);
    let mut out = Vec::with_capacity(2 + escaped.len());
    out.extend_from_slice(&HEVC_HEADER_UNSPEC63_EL);
    out.extend_from_slice(&escaped);
    out
}

/// Validates and wraps an unescaped RPU RBSP payload (including trailing CRC-32)
/// into a `NAL_UNSPEC62` (`0x7C 0x01`) EBSP NAL unit.
pub fn wrap_rpu_rbsp_unspec62(rpu_rbsp: &[u8]) -> Result<Vec<u8>, DvStdlError> {
    validate_rpu_rbsp_crc32(rpu_rbsp)?;
    let escaped = escape_hevc_ebsp(rpu_rbsp);
    let mut out = Vec::with_capacity(2 + escaped.len());
    out.extend_from_slice(&HEVC_HEADER_UNSPEC62_RPU);
    out.extend_from_slice(&escaped);
    Ok(out)
}

/// Builds a minimal compliant 23-byte HEVC `HEVCDecoderConfigurationRecord` (`hvcC`)
/// configured for 4-byte NAL length prefixes (`lengthSizeMinusOne = 3`).
#[must_use]
pub fn build_default_hvcc() -> Vec<u8> {
    let mut cfg = vec![0u8; 23];
    cfg[0] = 1; // configurationVersion
    cfg[1] = 0x02; // general_profile_idc = Main 10
    cfg[12] = 153; // general_level_idc = 5.1
    cfg[13] = 0xF0; // min_spatial_segmentation_idc
    cfg[15] = 0xFC; // parallelismType
    cfg[16] = 0xFD; // chromaFormat = 4:2:0
    cfg[17] = 0xFA; // bitDepthLumaMinus8 = 2 (10-bit)
    cfg[18] = 0xFA; // bitDepthChromaMinus8 = 2 (10-bit)
    cfg[21] = 0x0F; // lengthSizeMinusOne = 3 (4-byte NAL length prefix)
    cfg[22] = 0; // numOfArrays
    cfg
}

/// Builds a 24-byte `DOVIDecoderConfigurationRecord` (`dvcC`) for Dolby Vision
/// Profile 7 STDL (`bl_present = 1`, `el_present = 1`, `rpu_present = 1`,
/// `bl_compat_id = 6` by default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DvP7Config {
    pub dv_version_major: u8,
    pub dv_version_minor: u8,
    pub dv_profile: u8,
    pub dv_level: u8,
    pub rpu_present: bool,
    pub el_present: bool,
    pub bl_present: bool,
    pub bl_compat_id: u8,
    /// `HEVCDecoderConfigurationRecord` for the Enhancement Layer (`hvcE`).
    pub el_hvcc: Vec<u8>,
}

impl Default for DvP7Config {
    fn default() -> Self {
        Self {
            dv_version_major: 1,
            dv_version_minor: 0,
            dv_profile: 7,
            dv_level: 6,
            rpu_present: true,
            el_present: true,
            bl_present: true,
            bl_compat_id: 6,
            el_hvcc: build_default_hvcc(),
        }
    }
}

impl DvP7Config {
    /// Creates a Profile 7 STDL configuration with explicit EL `hvcC` bytes.
    #[must_use]
    pub fn new(dv_level: u8, el_hvcc: Vec<u8>) -> Self {
        Self {
            dv_level,
            el_hvcc,
            ..Self::default()
        }
    }

    /// Encodes the 24-byte `dvcC` (`DOVIDecoderConfigurationRecord`) payload.
    #[must_use]
    pub fn encode_dvcc(&self) -> Vec<u8> {
        let mut rec = vec![0u8; 24];
        rec[0] = self.dv_version_major;
        rec[1] = self.dv_version_minor;
        let packed = (u16::from(self.dv_profile & 0x7F) << 9)
            | (u16::from(self.dv_level & 0x3F) << 3)
            | (u16::from(self.rpu_present) << 2)
            | (u16::from(self.el_present) << 1)
            | u16::from(self.bl_present);
        rec[2..4].copy_from_slice(&packed.to_be_bytes());
        rec[4] = (self.bl_compat_id & 0x0F) << 4;
        rec
    }

    /// Builds compliant Matroska `BlockAdditionMapping` entries (`dvcC` + `hvcE`)
    /// with `BlockAddIDName` set for Dolby Vision P7 STDL.
    #[must_use]
    pub fn block_addition_mappings(&self) -> Vec<BlockAdditionMapping> {
        let mut mappings = Vec::with_capacity(2);
        mappings.push(BlockAdditionMapping {
            value: Some(1),
            name: "Dolby Vision configuration".to_owned(),
            mapping_type: FOURCC_DVCC,
            extra_data: self.encode_dvcc(),
        });
        if self.el_present {
            let hvce = if self.el_hvcc.is_empty() {
                build_default_hvcc()
            } else {
                self.el_hvcc.clone()
            };
            mappings.push(BlockAdditionMapping {
                value: Some(1),
                name: "HEVC Enhancement Layer".to_owned(),
                mapping_type: FOURCC_HVCE,
                extra_data: hvce,
            });
        }
        mappings
    }

    /// Applies `MaxBlockAdditionID = 1` and `dvcC` + `hvcE` mappings to `track`.
    pub fn apply_to_track(&self, track: &mut TrackEntryConfig) {
        track.max_block_addition_id = Some(1);
        track
            .block_addition_mappings
            .extend(self.block_addition_mappings());
    }
}

/// Output of interleaving one BL + EL (+ RPU) frame pair into STDL framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterleavedStdlFrame {
    /// Length-prefixed HEVC STDL frame payload ready for a Matroska `SimpleBlock`.
    pub payload: Vec<u8>,
    /// `true` if the Base Layer contained an HEVC IRAP slice (`BLA`/`IDR`/`CRA`).
    pub is_keyframe: bool,
    /// Number of Base Layer NAL units emitted.
    pub bl_nal_count: usize,
    /// Number of `NAL_UNSPEC63` Enhancement Layer NAL units emitted.
    pub el_nal_count: usize,
    /// Number of `NAL_UNSPEC62` RPU NAL units emitted.
    pub rpu_nal_count: usize,
    /// Number of EL `AUD` (type 35) NAL units stripped.
    pub stripped_el_aud_count: usize,
}

/// 1:1 Dolby Vision Profile 7 STDL Base Layer + Enhancement Layer interleaver.
#[derive(Debug, Clone, Copy)]
pub struct DvStdlInterleaver {
    /// Output NAL unit length-prefix width (`1..=4`; Matroska HEVC default is `4`).
    pub output_nal_length_size: u8,
    /// Require at least one `NAL_UNSPEC63` EL NAL per interleaved access unit.
    pub require_el: bool,
    /// Require at least one `NAL_UNSPEC62` RPU NAL per interleaved access unit.
    pub require_rpu: bool,
}

impl Default for DvStdlInterleaver {
    fn default() -> Self {
        Self {
            output_nal_length_size: 4,
            require_el: true,
            require_rpu: true,
        }
    }
}

impl DvStdlInterleaver {
    /// Creates a new STDL interleaver with standard 4-byte length-prefixed output.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            output_nal_length_size: 4,
            require_el: true,
            require_rpu: true,
        }
    }

    /// Interleaves one HEVC Base Layer access unit and one Enhancement Layer
    /// access unit (which carries EL HEVC NALs and embedded `NAL_UNSPEC62` RPU)
    /// into a single length-prefixed Dolby Vision P7 STDL frame.
    ///
    /// Guarantees strict NAL ordering: `[BL NALs...] -> [NAL_UNSPEC63 EL...] -> [NAL_UNSPEC62 RPU...]`.
    pub fn interleave(
        &self,
        bl_au: &[u8],
        bl_framing: NalFraming,
        el_au: &[u8],
        el_framing: NalFraming,
    ) -> Result<InterleavedStdlFrame, DvStdlError> {
        if !(1..=4).contains(&self.output_nal_length_size) {
            return Err(DvStdlError::InvalidNalLengthSize {
                width: self.output_nal_length_size,
            });
        }

        let bl_nals = parse_hevc_nals(bl_au, bl_framing)?;
        let el_nals = parse_hevc_nals(el_au, el_framing)?;

        let mut kept_bl: Vec<&[u8]> = Vec::with_capacity(bl_nals.len());
        let mut wrapped_el: Vec<Vec<u8>> = Vec::with_capacity(el_nals.len());
        let mut kept_rpu: Vec<&[u8]> = Vec::new();
        let mut is_keyframe = false;
        let mut stripped_el_aud_count = 0usize;

        for nal in bl_nals {
            let ntype = hevc_nal_type(nal[0]);
            if is_hevc_irap(ntype) {
                is_keyframe = true;
            }
            match ntype {
                HEVC_NAL_TYPE_UNSPEC63_EL => wrapped_el.push(nal.to_vec()),
                HEVC_NAL_TYPE_UNSPEC62_RPU => {
                    validate_rpu_ebsp_crc32(&nal[2..])?;
                    kept_rpu.push(nal);
                }
                _ => kept_bl.push(nal),
            }
        }

        for nal in el_nals {
            let ntype = hevc_nal_type(nal[0]);
            match ntype {
                HEVC_NAL_TYPE_AUD => {
                    stripped_el_aud_count += 1;
                }
                HEVC_NAL_TYPE_UNSPEC62_RPU => {
                    validate_rpu_ebsp_crc32(&nal[2..])?;
                    kept_rpu.push(nal);
                }
                HEVC_NAL_TYPE_UNSPEC63_EL => {
                    // Already encapsulated as NAL_UNSPEC63; avoid double-wrapping.
                    wrapped_el.push(nal.to_vec());
                }
                _ => {
                    wrapped_el.push(wrap_el_nal_unspec63(nal));
                }
            }
        }

        if kept_bl.is_empty() {
            return Err(DvStdlError::EmptyBaseLayer);
        }
        if self.require_el && wrapped_el.is_empty() {
            return Err(DvStdlError::MissingEnhancementLayer);
        }
        if self.require_rpu && kept_rpu.is_empty() {
            return Err(DvStdlError::MissingRpu);
        }

        let est_cap = bl_au.len() + el_au.len() + 32;
        let mut payload = Vec::with_capacity(est_cap);

        for nal in &kept_bl {
            push_length_prefixed_nal(&mut payload, nal, self.output_nal_length_size)?;
        }
        for el_nal in &wrapped_el {
            push_length_prefixed_nal(&mut payload, el_nal, self.output_nal_length_size)?;
        }
        for rpu_nal in &kept_rpu {
            push_length_prefixed_nal(&mut payload, rpu_nal, self.output_nal_length_size)?;
        }

        Ok(InterleavedStdlFrame {
            payload,
            is_keyframe,
            bl_nal_count: kept_bl.len(),
            el_nal_count: wrapped_el.len(),
            rpu_nal_count: kept_rpu.len(),
            stripped_el_aud_count,
        })
    }
}

fn push_length_prefixed_nal(out: &mut Vec<u8>, nal: &[u8], width: u8) -> Result<(), DvStdlError> {
    let max_len: usize = match width {
        1 => u8::MAX as usize,
        2 => u16::MAX as usize,
        3 => 0x00FF_FFFF,
        4 => u32::MAX as usize,
        _ => return Err(DvStdlError::InvalidNalLengthSize { width }),
    };
    if nal.len() > max_len {
        return Err(DvStdlError::NalTooLarge {
            len: nal.len(),
            width,
        });
    }
    let len_be = (nal.len() as u32).to_be_bytes();
    out.extend_from_slice(&len_be[4 - usize::from(width)..]);
    out.extend_from_slice(nal);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annex_b_keeps_rpu_padding_and_rejects_adjacent_start_codes() {
        let access_unit = [
            0, 0, 1, 0x7c, 1, 0x80, 0, // RPU ending in one padding byte
            0, 0, 0, 1, 0x02, 1, 0, 0, 3, 1, 0,
        ];
        assert_eq!(
            parse_annex_b_nals(&access_unit).unwrap(),
            [&[0x7c, 1, 0x80, 0][..], &[2, 1, 0, 0, 3, 1, 0][..]]
        );
        assert!(matches!(
            parse_annex_b_nals(&[0, 0, 1, 0, 0, 0, 1, 2, 1]),
            Err(DvStdlError::ShortNalUnit { len: 0 })
        ));
    }

    #[test]
    fn retail_rpu_with_trailing_zero_padding_after_stop_byte_passes_and_corrupt_fails() {
        // Regression: retail Dolby Vision RPUs may carry H.265 trailing_zero_8bits
        // (0x00) padding after the 0x80 RBSP stop byte.
        let payload = [0x08u8, 0x09, 0x01, 0x00, 0x00, 0x02, 0xAA];
        let crc = mpeg2_crc32(&payload).to_be_bytes();
        let mut rbsp = Vec::with_capacity(1 + payload.len() + 4 + 3);
        rbsp.push(0x19);
        rbsp.extend_from_slice(&payload);
        rbsp.extend_from_slice(&crc);
        rbsp.push(0x80);
        rbsp.push(0x00);

        validate_rpu_rbsp_crc32(&rbsp).expect("single trailing 0x00 after 0x80 must pass");
        rbsp.push(0x00);
        validate_rpu_rbsp_crc32(&rbsp).expect("multiple trailing 0x00 bytes after 0x80 must pass");

        let mut bad_crc = rbsp.clone();
        bad_crc[1] ^= 0x01;
        assert!(validate_rpu_rbsp_crc32(&bad_crc).is_err());

        let mut bad_tail = rbsp;
        bad_tail.push(0x01);
        assert!(validate_rpu_rbsp_crc32(&bad_tail).is_err());
    }
}
