//! ECMA-167 / OSTA UDF 1.02–2.60 binary descriptor parsers, tag checksum and
//! ITU-T CRC-16 (`0x1021`, init `0x0000`) verification, and OSTA CS0 string decoding.

use crate::error::UdfError;

/// Standard optical logical sector size in bytes.
pub const SECTOR_SIZE: usize = 2048;

/// Primary Anchor Volume Descriptor Pointer LBA.
pub const AVDP_PRIMARY_LBA: u64 = 256;

// ECMA-167 Descriptor Tag Identifiers.
pub const TAG_PVD: u16 = 1;
pub const TAG_AVDP: u16 = 2;
pub const TAG_VDP: u16 = 3;
pub const TAG_IUVD: u16 = 4;
pub const TAG_PD: u16 = 5;
pub const TAG_LVD: u16 = 6;
pub const TAG_USD: u16 = 7;
pub const TAG_TD: u16 = 8;
pub const TAG_LVID: u16 = 9;
pub const TAG_FSD: u16 = 256;
pub const TAG_FID: u16 = 257;
pub const TAG_AED: u16 = 258;
pub const TAG_IE: u16 = 259;
pub const TAG_TE: u16 = 260;
pub const TAG_FE: u16 = 261;
pub const TAG_EFE: u16 = 266;

// ECMA-167 / UDF ICB File Types.
pub const ICB_FT_DIRECTORY: u8 = 4;
pub const ICB_FT_FILE: u8 = 5;
pub const ICB_FT_SYMLINK: u8 = 12;
pub const ICB_FT_METADATA_MAIN: u8 = 250;
pub const ICB_FT_METADATA_MIRROR: u8 = 251;
pub const ICB_FT_METADATA_BITMAP: u8 = 252;

// ECMA-167 4/14.4.3 File Identifier Descriptor characteristics flags.
pub const FID_CHAR_HIDDEN: u8 = 0x01;
pub const FID_CHAR_DIRECTORY: u8 = 0x02;
pub const FID_CHAR_DELETED: u8 = 0x04;
pub const FID_CHAR_PARENT: u8 = 0x08;
pub const FID_CHAR_METADATA: u8 = 0x10;

// Allocation descriptor type values (`icb_flags & 0x07`).
pub const AD_TYPE_SHORT: u16 = 0;
pub const AD_TYPE_LONG: u16 = 1;
pub const AD_TYPE_EXTENDED: u16 = 2;
pub const AD_TYPE_INLINE: u16 = 3;

const fn build_crc16_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC16_TABLE: [u16; 256] = build_crc16_table();

/// Computes the ECMA-167 / OSTA UDF CRC-ITU-T (CCITT polynomial `0x1021`,
/// initial value `0x0000`, MSB-first, no reflection, no final XOR).
#[must_use]
pub fn udf_crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        let idx = ((crc >> 8) as u8) ^ byte;
        crc = (crc << 8) ^ CRC16_TABLE[usize::from(idx)];
    }
    crc
}

/// Computes the ECMA-167 8-bit descriptor tag checksum:
/// `(sum(tag[0..4]) + sum(tag[5..16])) mod 256`.
#[must_use]
pub const fn descriptor_tag_checksum(tag: &[u8; 16]) -> u8 {
    let mut sum = 0u8;
    let mut i = 0usize;
    while i < 16 {
        if i != 4 {
            sum = sum.wrapping_add(tag[i]);
        }
        i += 1;
    }
    sum
}

/// Parsed and verified 16-byte ECMA-167 descriptor tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorTag {
    pub tag_id: u16,
    pub descriptor_version: u16,
    pub tag_checksum: u8,
    pub tag_serial_number: u16,
    pub descriptor_crc: u16,
    pub descriptor_crc_length: u16,
    pub tag_location: u32,
}

/// Parses and verifies an ECMA-167 descriptor tag's 8-bit checksum and
/// CRC-ITU-T over `descriptor_crc_length` bytes starting at offset 16.
pub fn parse_descriptor_tag(buf: &[u8], location: u64) -> Result<DescriptorTag, UdfError> {
    if buf.len() < 16 {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "buffer shorter than 16-byte descriptor tag",
        });
    }
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&buf[0..16]);

    let tag_id = u16::from_le_bytes([raw[0], raw[1]]);
    let descriptor_version = u16::from_le_bytes([raw[2], raw[3]]);
    let tag_checksum = raw[4];
    let tag_serial_number = u16::from_le_bytes([raw[6], raw[7]]);
    let descriptor_crc = u16::from_le_bytes([raw[8], raw[9]]);
    let descriptor_crc_length = u16::from_le_bytes([raw[10], raw[11]]);
    let tag_location = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);

    // Reject zeroed sectors: an all-zero tag trivially satisfies checksum=0 and crc_len=0.
    if tag_id == 0 || descriptor_version == 0 {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "zero tag ID or descriptor version",
        });
    }

    if tag_checksum != descriptor_tag_checksum(&raw) {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "descriptor tag checksum mismatch",
        });
    }

    let crc_end = 16usize.saturating_add(usize::from(descriptor_crc_length));
    if crc_end > buf.len() {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "descriptor CRC length exceeds buffer bounds",
        });
    }

    let actual_crc = udf_crc16(&buf[16..crc_end]);
    if actual_crc != descriptor_crc {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "descriptor CRC-ITU-T mismatch",
        });
    }

    Ok(DescriptorTag {
        tag_id,
        descriptor_version,
        tag_checksum,
        tag_serial_number,
        descriptor_crc,
        descriptor_crc_length,
        tag_location,
    })
}

/// Verifies an ECMA-167 descriptor tag and asserts that its `tag_id` equals `expected`.
pub fn expect_descriptor_tag(
    buf: &[u8],
    expected: u16,
    location: u64,
) -> Result<DescriptorTag, UdfError> {
    let tag = parse_descriptor_tag(buf, location)?;
    if tag.tag_id != expected {
        return Err(UdfError::InvalidDescriptorTag {
            location,
            expected,
            actual: tag.tag_id,
        });
    }
    Ok(tag)
}

/// Decodes variable-length OSTA CS0 `dcharacters` (`0x08` 8-bit Latin-1 or
/// `0x10` 16-bit big-endian UTF-16BE).
pub fn decode_cs0_bytes(bytes: &[u8]) -> Result<String, UdfError> {
    let Some((&compression_id, payload)) = bytes.split_first() else {
        return Ok(String::new());
    };

    match compression_id {
        0x08 => Ok(payload.iter().map(|&b| char::from(b)).collect()),
        0x10 => {
            if !payload.len().is_multiple_of(2) {
                return Err(UdfError::InvalidCs0String(
                    "16-bit CS0 payload has odd byte count",
                ));
            }
            let (pairs, _) = payload.as_chunks::<2>();
            let units = pairs
                .iter()
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
            let mut out = String::with_capacity(payload.len() / 2);
            for decoded in char::decode_utf16(units) {
                let ch = decoded.map_err(|_| {
                    UdfError::InvalidCs0String("unpaired UTF-16BE surrogate in CS0 string")
                })?;
                out.push(ch);
            }
            Ok(out)
        }
        0xFE | 0xFF if payload.is_empty() => Ok(String::new()),
        _ => Err(UdfError::InvalidCs0String(
            "unsupported OSTA CS0 compression ID",
        )),
    }
}

/// Decodes a fixed-length OSTA CS0 `dstring` field whose trailing byte stores
/// the encoded byte length (including the leading compression ID).
pub fn decode_cs0_dstring(field: &[u8]) -> Result<String, UdfError> {
    if field.len() < 2 {
        return Ok(String::new());
    }
    let len = usize::from(field[field.len() - 1]);
    if len == 0 {
        return Ok(String::new());
    }
    if len >= field.len() {
        return Err(UdfError::InvalidCs0String(
            "dstring length byte exceeds field size",
        ));
    }
    let mut s = decode_cs0_bytes(&field[..len])?;
    while s.ends_with('\0') {
        s.pop();
    }
    Ok(s)
}

/// Parses an ISO/ECMA-167 Volume Recognition Sequence sector identifier
/// (e.g. `BEA01`, `NSR02`, `NSR03`, `TEA01`, `CD001`) if well-formed.
#[must_use]
pub fn parse_vrs_identifier(sector: &[u8]) -> Option<[u8; 5]> {
    if sector.len() < 7 || sector[0] != 0 || sector[6] != 1 {
        return None;
    }
    let mut ident = [0u8; 5];
    ident.copy_from_slice(&sector[1..6]);
    if ident.iter().all(u8::is_ascii_alphanumeric) {
        Some(ident)
    } else {
        None
    }
}

/// 8-byte ECMA-167 `extent_ad` (byte length + starting physical LBA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentAd {
    pub length: u32,
    pub location: u32,
}

impl ExtentAd {
    /// Parses an 8-byte `extent_ad`.
    #[must_use]
    pub fn parse(bytes: &[u8; 8]) -> Self {
        Self {
            length: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            location: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }
}

/// 6-byte ECMA-167 `lb_addr` (logical block number + partition reference number).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LbAddr {
    pub logical_block_number: u32,
    pub partition_reference_number: u16,
}

impl LbAddr {
    /// Parses a 6-byte `lb_addr`.
    #[must_use]
    pub fn parse(bytes: &[u8; 6]) -> Self {
        Self {
            logical_block_number: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            partition_reference_number: u16::from_le_bytes([bytes[4], bytes[5]]),
        }
    }
}

/// Upper 2-bit allocation extent classification (`raw_length >> 30`, ECMA-167 4/14.14.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentType {
    /// `0`: Recorded and allocated data extent.
    RecordedAndAllocated,
    /// `1`: Allocated but not recorded (reads as zeros).
    NotRecordedAllocated,
    /// `2`: Sparse — not recorded and not allocated (reads as zeros).
    NotRecordedNotAllocated,
    /// `3`: Continuation pointer to an Allocation Extent Descriptor (Tag 258).
    NextAllocationExtent,
}

impl ExtentType {
    /// Extracts `(extent_type, byte_length)` from a 32-bit encoded extent length.
    #[must_use]
    pub const fn decode_length(raw_length: u32) -> (Self, u32) {
        let kind = match raw_length >> 30 {
            0 => Self::RecordedAndAllocated,
            1 => Self::NotRecordedAllocated,
            2 => Self::NotRecordedNotAllocated,
            _ => Self::NextAllocationExtent,
        };
        (kind, raw_length & 0x3FFF_FFFF)
    }
}

/// 8-byte ECMA-167 `short_ad` (within the ICB's own partition).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortAd {
    pub extent_type: ExtentType,
    pub length: u32,
    pub position: u32,
}

impl ShortAd {
    /// Parses an 8-byte `short_ad`.
    #[must_use]
    pub fn parse(bytes: &[u8; 8]) -> Self {
        let raw_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let (extent_type, length) = ExtentType::decode_length(raw_len);
        let position = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Self {
            extent_type,
            length,
            position,
        }
    }
}

/// 16-byte ECMA-167 `long_ad` (cross-partition extent reference).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongAd {
    pub extent_type: ExtentType,
    pub length: u32,
    pub location: LbAddr,
}

impl LongAd {
    /// Parses a 16-byte `long_ad`.
    #[must_use]
    pub fn parse(bytes: &[u8; 16]) -> Self {
        let raw_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let (extent_type, length) = ExtentType::decode_length(raw_len);
        let location = LbAddr::parse(&[bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9]]);
        Self {
            extent_type,
            length,
            location,
        }
    }
}

/// 20-byte ECMA-167 `ext_ad` (Extended Allocation Descriptor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedAd {
    pub extent_type: ExtentType,
    pub extent_length: u32,
    pub recorded_length: u32,
    pub information_length: u32,
    pub location: LbAddr,
}

impl ExtendedAd {
    /// Parses a 20-byte `ext_ad`.
    #[must_use]
    pub fn parse(bytes: &[u8; 20]) -> Self {
        let raw_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let (extent_type, extent_length) = ExtentType::decode_length(raw_len);
        let recorded_length = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let information_length = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let location = LbAddr::parse(&[
            bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17],
        ]);
        Self {
            extent_type,
            extent_length,
            recorded_length,
            information_length,
            location,
        }
    }
}

/// Allocation descriptor encoding selected by `icb_flags & 0x07`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationDescriptorType {
    /// `0`: 8-byte `ShortAd` entries.
    Short,
    /// `1`: 16-byte `LongAd` entries.
    Long,
    /// `2`: 20-byte `ExtendedAd` entries.
    Extended,
    /// `3`: Inline/immediate file or directory bytes inside the FE/EFE.
    Inline,
}

impl AllocationDescriptorType {
    /// Decodes `icb_flags & 0x07`.
    pub fn from_icb_flags(icb_flags: u16) -> Result<Self, UdfError> {
        match icb_flags & 0x07 {
            AD_TYPE_SHORT => Ok(Self::Short),
            AD_TYPE_LONG => Ok(Self::Long),
            AD_TYPE_EXTENDED => Ok(Self::Extended),
            AD_TYPE_INLINE => Ok(Self::Inline),
            other => Err(UdfError::UnsupportedAllocationDescriptorType(other)),
        }
    }
}

/// Anchor Volume Descriptor Pointer (Tag 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorVolumeDescriptorPointer {
    pub tag: DescriptorTag,
    pub main_vds: ExtentAd,
    pub reserve_vds: ExtentAd,
}

/// Parses an Anchor Volume Descriptor Pointer (Tag 2).
pub fn parse_avdp(buf: &[u8], location: u64) -> Result<AnchorVolumeDescriptorPointer, UdfError> {
    let tag = expect_descriptor_tag(buf, TAG_AVDP, location)?;
    if buf.len() < 32 {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "AVDP shorter than 32 bytes",
        });
    }
    Ok(AnchorVolumeDescriptorPointer {
        tag,
        main_vds: ExtentAd::parse(read_array::<8>(buf, 16)),
        reserve_vds: ExtentAd::parse(read_array::<8>(buf, 24)),
    })
}

/// Primary Volume Descriptor (Tag 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryVolumeDescriptor {
    pub tag: DescriptorTag,
    pub volume_descriptor_sequence_number: u32,
    pub primary_volume_descriptor_number: u32,
    pub volume_identifier: String,
    pub volume_set_identifier: String,
}

/// Parses a Primary Volume Descriptor (Tag 1).
pub fn parse_pvd(buf: &[u8], location: u64) -> Result<PrimaryVolumeDescriptor, UdfError> {
    let tag = expect_descriptor_tag(buf, TAG_PVD, location)?;
    if buf.len() < 200 {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "PVD shorter than 200 bytes",
        });
    }
    Ok(PrimaryVolumeDescriptor {
        tag,
        volume_descriptor_sequence_number: read_u32_le(buf, 16),
        primary_volume_descriptor_number: read_u32_le(buf, 20),
        volume_identifier: decode_cs0_dstring(&buf[24..56])?,
        volume_set_identifier: decode_cs0_dstring(&buf[72..200])?,
    })
}

/// Volume Descriptor Pointer (Tag 3) chaining a VDS to a continuation extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeDescriptorPointer {
    pub tag: DescriptorTag,
    pub volume_descriptor_sequence_number: u32,
    pub next_vds: ExtentAd,
}

/// Parses a Volume Descriptor Pointer (Tag 3).
pub fn parse_vdp(buf: &[u8], location: u64) -> Result<VolumeDescriptorPointer, UdfError> {
    let tag = expect_descriptor_tag(buf, TAG_VDP, location)?;
    if buf.len() < 28 {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "VDP shorter than 28 bytes",
        });
    }
    Ok(VolumeDescriptorPointer {
        tag,
        volume_descriptor_sequence_number: read_u32_le(buf, 16),
        next_vds: ExtentAd::parse(read_array::<8>(buf, 20)),
    })
}

/// Partition Descriptor (Tag 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionDescriptor {
    pub tag: DescriptorTag,
    pub volume_descriptor_sequence_number: u32,
    pub partition_flags: u16,
    pub partition_number: u16,
    pub access_type: u32,
    pub partition_start_lba: u32,
    pub partition_length_sectors: u32,
}

/// Parses a Partition Descriptor (Tag 5).
pub fn parse_pd(buf: &[u8], location: u64) -> Result<PartitionDescriptor, UdfError> {
    let tag = expect_descriptor_tag(buf, TAG_PD, location)?;
    if buf.len() < 196 {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "PD shorter than 196 bytes",
        });
    }
    Ok(PartitionDescriptor {
        tag,
        volume_descriptor_sequence_number: read_u32_le(buf, 16),
        partition_flags: read_u16_le(buf, 20),
        partition_number: read_u16_le(buf, 22),
        access_type: read_u32_le(buf, 184),
        partition_start_lba: read_u32_le(buf, 188),
        partition_length_sectors: read_u32_le(buf, 192),
    })
}

/// UDF 2.50–2.60 Type 2 Metadata Partition Map (`*UDF Metadata Partition`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataPartitionMap {
    pub volume_sequence_number: u16,
    pub partition_number: u16,
    pub metadata_file_lbn: u32,
    pub metadata_mirror_lbn: u32,
    pub metadata_bitmap_lbn: u32,
    pub alloc_unit_size: u32,
    pub alignment_unit_size: u16,
    pub flags: u8,
}

impl MetadataPartitionMap {
    /// Returns `true` when the Duplicate Metadata Flag (bit 0) is set.
    #[must_use]
    pub const fn has_duplicate_metadata(&self) -> bool {
        (self.flags & 0x01) != 0
    }
}

/// Entry inside a Logical Volume Descriptor's Partition Map table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartitionMap {
    /// Type 1 Physical Partition Map (6 bytes).
    Physical {
        volume_sequence_number: u16,
        partition_number: u16,
    },
    /// Type 2 Metadata Partition Map (64 bytes, `*UDF Metadata Partition`).
    Metadata(MetadataPartitionMap),
    /// Any other Type 2 partition map (preserved so partition map indices remain exact).
    OtherType2 {
        identifier: String,
        volume_sequence_number: u16,
        partition_number: u16,
    },
    /// Unrecognized partition map type.
    Unknown { map_type: u8 },
}

/// Logical Volume Descriptor (Tag 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalVolumeDescriptor {
    pub tag: DescriptorTag,
    pub volume_descriptor_sequence_number: u32,
    pub logical_volume_identifier: String,
    pub logical_block_size: u32,
    pub fsd_extent: LongAd,
    pub partition_maps: Vec<PartitionMap>,
}

/// Parses a Logical Volume Descriptor (Tag 6) including Type 1 Physical and
/// Type 2 Metadata Partition Maps.
pub fn parse_lvd(buf: &[u8], location: u64) -> Result<LogicalVolumeDescriptor, UdfError> {
    let tag = expect_descriptor_tag(buf, TAG_LVD, location)?;
    if buf.len() < 440 {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "LVD shorter than 440 bytes",
        });
    }

    let volume_descriptor_sequence_number = read_u32_le(buf, 16);
    let logical_volume_identifier = decode_cs0_dstring(&buf[84..212])?;
    let logical_block_size = read_u32_le(buf, 212);
    let fsd_extent = LongAd::parse(read_array::<16>(buf, 248));
    let map_table_length = read_u32_le(buf, 264) as usize;
    let map_count = read_u32_le(buf, 268) as usize;

    let table_end = 440usize
        .checked_add(map_table_length)
        .filter(|&end| end <= buf.len())
        .ok_or(UdfError::CorruptDescriptor {
            location,
            reason: "LVD partition map table exceeds descriptor buffer",
        })?;

    let mut partition_maps = Vec::with_capacity(map_count.min(16));
    let mut pos = 440usize;
    for _ in 0..map_count {
        if pos + 2 > table_end {
            return Err(UdfError::CorruptDescriptor {
                location,
                reason: "truncated LVD partition map header",
            });
        }
        let map_type = buf[pos];
        let map_len = usize::from(buf[pos + 1]);
        if map_len < 2 || pos + map_len > table_end {
            return Err(UdfError::CorruptDescriptor {
                location,
                reason: "invalid LVD partition map entry length",
            });
        }
        let entry = &buf[pos..pos + map_len];
        let parsed = match map_type {
            1 => {
                if map_len < 6 {
                    return Err(UdfError::CorruptDescriptor {
                        location,
                        reason: "Type 1 partition map shorter than 6 bytes",
                    });
                }
                PartitionMap::Physical {
                    volume_sequence_number: read_u16_le(entry, 2),
                    partition_number: read_u16_le(entry, 4),
                }
            }
            2 => {
                if map_len < 64 {
                    return Err(UdfError::CorruptDescriptor {
                        location,
                        reason: "Type 2 partition map shorter than 64 bytes",
                    });
                }
                let raw_ident = trim_zero_tail(&entry[5..28]);
                if raw_ident == b"*UDF Metadata Partition" {
                    PartitionMap::Metadata(MetadataPartitionMap {
                        volume_sequence_number: read_u16_le(entry, 36),
                        partition_number: read_u16_le(entry, 38),
                        metadata_file_lbn: read_u32_le(entry, 40),
                        metadata_mirror_lbn: read_u32_le(entry, 44),
                        metadata_bitmap_lbn: read_u32_le(entry, 48),
                        alloc_unit_size: read_u32_le(entry, 52),
                        alignment_unit_size: read_u16_le(entry, 56),
                        flags: entry[58],
                    })
                } else {
                    PartitionMap::OtherType2 {
                        identifier: String::from_utf8_lossy(raw_ident).into_owned(),
                        volume_sequence_number: read_u16_le(entry, 36),
                        partition_number: read_u16_le(entry, 38),
                    }
                }
            }
            other => PartitionMap::Unknown { map_type: other },
        };
        partition_maps.push(parsed);
        pos += map_len;
    }

    Ok(LogicalVolumeDescriptor {
        tag,
        volume_descriptor_sequence_number,
        logical_volume_identifier,
        logical_block_size,
        fsd_extent,
        partition_maps,
    })
}

/// Terminating Descriptor (Tag 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminatingDescriptor {
    pub tag: DescriptorTag,
}

/// Parses a Terminating Descriptor (Tag 8).
pub fn parse_td(buf: &[u8], location: u64) -> Result<TerminatingDescriptor, UdfError> {
    let tag = expect_descriptor_tag(buf, TAG_TD, location)?;
    Ok(TerminatingDescriptor { tag })
}

/// File Set Descriptor (Tag 256).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSetDescriptor {
    pub tag: DescriptorTag,
    pub logical_volume_identifier: String,
    pub file_set_identifier: String,
    pub root_icb: LongAd,
    pub next_extent: LongAd,
}

/// Parses a File Set Descriptor (Tag 256).
pub fn parse_fsd(buf: &[u8], location: u64) -> Result<FileSetDescriptor, UdfError> {
    let tag = expect_descriptor_tag(buf, TAG_FSD, location)?;
    if buf.len() < 480 {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "FSD shorter than 480 bytes",
        });
    }
    Ok(FileSetDescriptor {
        tag,
        logical_volume_identifier: decode_cs0_dstring(&buf[112..240])?,
        file_set_identifier: decode_cs0_dstring(&buf[304..336])?,
        root_icb: LongAd::parse(read_array::<16>(buf, 400)),
        next_extent: LongAd::parse(read_array::<16>(buf, 448)),
    })
}

/// Allocation descriptors or inline payload extracted from a `FileEntry` / `ExtendedFileEntry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEntryAllocation {
    ShortAds(Vec<ShortAd>),
    LongAds(Vec<LongAd>),
    ExtendedAds(Vec<ExtendedAd>),
    Inline(Vec<u8>),
}

/// Parsed File Entry (Tag 261) or Extended File Entry (Tag 266).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub tag: DescriptorTag,
    /// `false` for Tag 261 (`FileEntry`), `true` for Tag 266 (`ExtendedFileEntry`).
    pub is_extended: bool,
    pub file_type: u8,
    pub icb_flags: u16,
    pub ad_type: AllocationDescriptorType,
    pub information_length: u64,
    pub unique_id: u64,
    pub allocation: FileEntryAllocation,
}

/// Parses a File Entry (Tag 261).
pub fn parse_file_entry(buf: &[u8], location: u64) -> Result<FileEntry, UdfError> {
    let tag = expect_descriptor_tag(buf, TAG_FE, location)?;
    parse_file_entry_body(buf, tag, false, location)
}

/// Parses an Extended File Entry (Tag 266).
pub fn parse_extended_file_entry(buf: &[u8], location: u64) -> Result<FileEntry, UdfError> {
    let tag = expect_descriptor_tag(buf, TAG_EFE, location)?;
    parse_file_entry_body(buf, tag, true, location)
}

/// Parses either a File Entry (Tag 261) or an Extended File Entry (Tag 266).
pub fn parse_icb_entry(buf: &[u8], location: u64) -> Result<FileEntry, UdfError> {
    let tag = parse_descriptor_tag(buf, location)?;
    match tag.tag_id {
        TAG_FE => parse_file_entry_body(buf, tag, false, location),
        TAG_EFE => parse_file_entry_body(buf, tag, true, location),
        actual => Err(UdfError::InvalidDescriptorTag {
            location,
            expected: TAG_EFE,
            actual,
        }),
    }
}

fn parse_file_entry_body(
    buf: &[u8],
    tag: DescriptorTag,
    is_extended: bool,
    location: u64,
) -> Result<FileEntry, UdfError> {
    let (uid_off, ea_len_off, ad_len_off, fixed_len) = if is_extended {
        (200usize, 208usize, 212usize, 216usize)
    } else {
        (160usize, 168usize, 172usize, 176usize)
    };

    if buf.len() < fixed_len {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "FileEntry/ExtendedFileEntry header truncated",
        });
    }

    let file_type = buf[27];
    let icb_flags = read_u16_le(buf, 34);
    let ad_type = AllocationDescriptorType::from_icb_flags(icb_flags)?;
    let information_length = read_u64_le(buf, 56);
    let unique_id = read_u64_le(buf, uid_off);
    let ea_len = read_u32_le(buf, ea_len_off) as usize;
    let ad_len = read_u32_le(buf, ad_len_off) as usize;

    let ad_start = fixed_len
        .checked_add(ea_len)
        .ok_or(UdfError::CorruptDescriptor {
            location,
            reason: "extended attributes length overflow",
        })?;
    let ad_end = ad_start
        .checked_add(ad_len)
        .filter(|&end| end <= buf.len())
        .ok_or(UdfError::CorruptDescriptor {
            location,
            reason: "allocation descriptors exceed FE/EFE buffer",
        })?;

    let allocation = parse_allocation_slice(&buf[ad_start..ad_end], ad_type, location)?;

    Ok(FileEntry {
        tag,
        is_extended,
        file_type,
        icb_flags,
        ad_type,
        information_length,
        unique_id,
        allocation,
    })
}

/// Allocation Extent Descriptor (Tag 258) carrying continuation extents for an FE/EFE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationExtentDescriptor {
    pub tag: DescriptorTag,
    pub previous_allocation_extent_location: u32,
    pub allocation: FileEntryAllocation,
}

/// Parses an Allocation Extent Descriptor (Tag 258) using the owning FE/EFE's
/// `ad_type` (`Short`, `Long`, or `Extended`).
pub fn parse_aed(
    buf: &[u8],
    ad_type: AllocationDescriptorType,
    location: u64,
) -> Result<AllocationExtentDescriptor, UdfError> {
    let tag = expect_descriptor_tag(buf, TAG_AED, location)?;
    if buf.len() < 24 {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "AED shorter than 24 bytes",
        });
    }
    if ad_type == AllocationDescriptorType::Inline {
        return Err(UdfError::InvalidExtent(
            "inline ICB cannot reference an Allocation Extent Descriptor",
        ));
    }

    let previous_allocation_extent_location = read_u32_le(buf, 16);
    let ad_len = read_u32_le(buf, 20) as usize;
    let ad_end = 24usize
        .checked_add(ad_len)
        .filter(|&end| end <= buf.len())
        .ok_or(UdfError::CorruptDescriptor {
            location,
            reason: "AED allocation descriptor length exceeds buffer",
        })?;

    let allocation = parse_allocation_slice(&buf[24..ad_end], ad_type, location)?;
    Ok(AllocationExtentDescriptor {
        tag,
        previous_allocation_extent_location,
        allocation,
    })
}

fn parse_allocation_slice(
    ad_bytes: &[u8],
    ad_type: AllocationDescriptorType,
    location: u64,
) -> Result<FileEntryAllocation, UdfError> {
    match ad_type {
        AllocationDescriptorType::Short => {
            if !ad_bytes.len().is_multiple_of(8) {
                return Err(UdfError::CorruptDescriptor {
                    location,
                    reason: "ShortAD table length not a multiple of 8",
                });
            }
            let (chunks, _) = ad_bytes.as_chunks::<8>();
            Ok(FileEntryAllocation::ShortAds(
                chunks.iter().map(ShortAd::parse).collect(),
            ))
        }
        AllocationDescriptorType::Long => {
            if !ad_bytes.len().is_multiple_of(16) {
                return Err(UdfError::CorruptDescriptor {
                    location,
                    reason: "LongAD table length not a multiple of 16",
                });
            }
            let (chunks, _) = ad_bytes.as_chunks::<16>();
            Ok(FileEntryAllocation::LongAds(
                chunks.iter().map(LongAd::parse).collect(),
            ))
        }
        AllocationDescriptorType::Extended => {
            if !ad_bytes.len().is_multiple_of(20) {
                return Err(UdfError::CorruptDescriptor {
                    location,
                    reason: "ExtendedAD table length not a multiple of 20",
                });
            }
            let (chunks, _) = ad_bytes.as_chunks::<20>();
            Ok(FileEntryAllocation::ExtendedAds(
                chunks.iter().map(ExtendedAd::parse).collect(),
            ))
        }
        AllocationDescriptorType::Inline => Ok(FileEntryAllocation::Inline(ad_bytes.to_vec())),
    }
}

/// File Identifier Descriptor (Tag 257).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileIdentifierDescriptor {
    pub tag: DescriptorTag,
    pub file_version_number: u16,
    pub file_characteristics: u8,
    pub icb: LongAd,
    pub file_id: String,
    /// Total 4-byte padded record length in the directory stream.
    pub padded_len: usize,
}

impl FileIdentifierDescriptor {
    /// Returns `true` when the hidden flag (`0x01`) is set.
    #[must_use]
    pub const fn is_hidden(&self) -> bool {
        (self.file_characteristics & FID_CHAR_HIDDEN) != 0
    }

    /// Returns `true` when the directory flag (`0x02`) is set.
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        (self.file_characteristics & FID_CHAR_DIRECTORY) != 0
    }

    /// Returns `true` when the deleted flag (`0x04`) is set.
    #[must_use]
    pub const fn is_deleted(&self) -> bool {
        (self.file_characteristics & FID_CHAR_DELETED) != 0
    }

    /// Returns `true` when the parent-directory (`..`) flag (`0x08`) is set.
    #[must_use]
    pub const fn is_parent(&self) -> bool {
        (self.file_characteristics & FID_CHAR_PARENT) != 0
    }
}

/// Parses a single File Identifier Descriptor (Tag 257) at the start of `buf`,
/// returning the parsed FID along with its 4-byte padded entry stride.
pub fn parse_fid(buf: &[u8], location: u64) -> Result<(FileIdentifierDescriptor, usize), UdfError> {
    if buf.len() < 38 {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "FID shorter than 38-byte minimum header",
        });
    }
    let tag = expect_descriptor_tag(buf, TAG_FID, location)?;
    let file_version_number = read_u16_le(buf, 16);
    let file_characteristics = buf[18];
    let l_fi = usize::from(buf[19]);
    let icb = LongAd::parse(read_array::<16>(buf, 20));
    let l_iu = usize::from(read_u16_le(buf, 36));

    let name_start = 38usize
        .checked_add(l_iu)
        .ok_or(UdfError::CorruptDescriptor {
            location,
            reason: "FID implementation use length overflow",
        })?;
    let unpadded = name_start
        .checked_add(l_fi)
        .ok_or(UdfError::CorruptDescriptor {
            location,
            reason: "FID length overflow",
        })?;
    let padded_len = (unpadded + 3) & !3;

    if padded_len > buf.len() {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "FID record exceeds directory buffer",
        });
    }
    if 16usize.saturating_add(usize::from(tag.descriptor_crc_length)) > padded_len {
        return Err(UdfError::CorruptDescriptor {
            location,
            reason: "FID CRC length exceeds padded record stride",
        });
    }

    let file_id = decode_cs0_bytes(&buf[name_start..unpadded])?;

    Ok((
        FileIdentifierDescriptor {
            tag,
            file_version_number,
            file_characteristics,
            icb,
            file_id,
            padded_len,
        },
        padded_len,
    ))
}

/// Parses an entire directory FID byte stream up to its `information_length`.
pub fn parse_fid_stream(
    dir_bytes: &[u8],
    location: u64,
) -> Result<Vec<FileIdentifierDescriptor>, UdfError> {
    let mut fids = Vec::new();
    let mut pos = 0usize;
    while pos < dir_bytes.len() {
        let (fid, stride) = parse_fid(&dir_bytes[pos..], location)?;
        fids.push(fid);
        pos += stride;
    }
    Ok(fids)
}

fn trim_zero_tail(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().rposition(|&b| b != 0).map_or(0, |idx| idx + 1);
    &bytes[..end]
}

fn read_array<const N: usize>(buf: &[u8], offset: usize) -> &[u8; N] {
    buf[offset..offset + N]
        .try_into()
        .expect("slice bounds already validated")
}

fn read_u16_le(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(*read_array::<2>(buf, offset))
}

fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(*read_array::<4>(buf, offset))
}

fn read_u64_le(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(*read_array::<8>(buf, offset))
}
