//! Sparse in-memory unencrypted UDF 2.50 volume builder and mirror-failover reader.
//!
//! Emits real ECMA-167 descriptors with tag checksums and ITU-T CRC-16
//! (`poly = 0x1021`), Volume Recognition Sequence (`BEA01`/`NSR03`/`TEA01`),
//! Anchor Volume Descriptor Pointer (LBA 256), Primary/Partition/Logical Volume
//! Descriptors, Metadata Partition (`FT=250`), and disjoint Metadata Mirror
//! (`FT=251`) for deterministic failover testing.

use std::collections::BTreeMap;

use thiserror::Error;

/// Standard optical sector size in bytes.
pub const SECTOR_SIZE: usize = 2048;

/// Main VDS start LBA.
pub const MVDS_START_LBA: u32 = 32;
/// Reserve VDS start LBA.
pub const RVDS_START_LBA: u32 = 48;
/// Anchor Volume Descriptor Pointer LBA.
pub const AVDP_LBA: u32 = 256;
/// Physical Partition 0 start LBA.
pub const PARTITION_START_LBA: u32 = 272;

// ECMA-167 Descriptor Tag IDs.
pub const TAG_PVD: u16 = 1;
pub const TAG_AVDP: u16 = 2;
pub const TAG_PD: u16 = 5;
pub const TAG_LVD: u16 = 6;
pub const TAG_TD: u16 = 8;
pub const TAG_FSD: u16 = 256;
pub const TAG_FID: u16 = 257;
pub const TAG_EFE: u16 = 266;

// UDF 2.50 ICB File Types.
pub const ICB_FT_DIRECTORY: u8 = 4;
pub const ICB_FT_FILE: u8 = 5;
pub const ICB_FT_METADATA_MAIN: u8 = 250;
pub const ICB_FT_METADATA_MIRROR: u8 = 251;

/// Errors raised while parsing or reading from a UDF 2.50 volume.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UdfError {
    #[error("missing or unreadable sector at LBA {lba}: {reason}")]
    SectorRead { lba: u32, reason: String },
    #[error("invalid Volume Recognition Sequence (expected BEA01/NSR03/TEA01)")]
    InvalidVrs,
    #[error("invalid descriptor tag at LBA {lba} (expected tag {expected}, got {actual})")]
    InvalidDescriptorTag {
        lba: u32,
        expected: u16,
        actual: u16,
    },
    #[error("descriptor CRC/checksum mismatch at LBA {lba}")]
    CorruptDescriptor { lba: u32 },
    #[error("missing required UDF descriptor: {0}")]
    MissingDescriptor(&'static str),
    #[error("both Metadata Partition (FT=250) and Metadata Mirror (FT=251) failed")]
    MetadataUnavailable,
    #[error("file not found in UDF volume: {0}")]
    FileNotFound(String),
}

/// Computes ECMA-167 / OSTA UDF CRC-16 (`poly = 0x1021`, `init = 0x0000`, MSB-first).
#[must_use]
pub fn udf_crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Computes the ECMA-167 8-bit descriptor tag checksum (sum mod 256 of bytes
/// `0..4` and `5..16`).
#[must_use]
pub fn descriptor_tag_checksum(tag: &[u8; 16]) -> u8 {
    let mut sum = 0u8;
    for (i, &b) in tag.iter().enumerate() {
        if i != 4 {
            sum = sum.wrapping_add(b);
        }
    }
    sum
}

/// Stamps a valid 16-byte ECMA-167 descriptor tag at the start of `buf`.
pub fn write_descriptor_tag(buf: &mut [u8], tag_id: u16, tag_location: u32, crc_len: u16) {
    debug_assert!(buf.len() >= 16 + usize::from(crc_len));
    let crc = udf_crc16(&buf[16..16 + usize::from(crc_len)]);
    let mut tag = [0u8; 16];
    tag[0..2].copy_from_slice(&tag_id.to_le_bytes());
    tag[2..4].copy_from_slice(&3u16.to_le_bytes()); // DescriptorVersion = 3 (UDF 2.50)
    tag[5] = 0;
    tag[6..8].copy_from_slice(&1u16.to_le_bytes()); // TagSerialNumber = 1
    tag[8..10].copy_from_slice(&crc.to_le_bytes());
    tag[10..12].copy_from_slice(&crc_len.to_le_bytes());
    tag[12..16].copy_from_slice(&tag_location.to_le_bytes());
    tag[4] = descriptor_tag_checksum(&tag);
    buf[0..16].copy_from_slice(&tag);
}

/// Verifies an ECMA-167 descriptor tag checksum and CRC-16, returning `tag_id`.
pub fn verify_descriptor_tag(buf: &[u8], lba_for_error: u32) -> Result<u16, UdfError> {
    if buf.len() < 16 {
        return Err(UdfError::CorruptDescriptor { lba: lba_for_error });
    }
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&buf[0..16]);
    if tag[4] != descriptor_tag_checksum(&tag) {
        return Err(UdfError::CorruptDescriptor { lba: lba_for_error });
    }
    let tag_id = u16::from_le_bytes([tag[0], tag[1]]);
    let expected_crc = u16::from_le_bytes([tag[8], tag[9]]);
    let crc_len = usize::from(u16::from_le_bytes([tag[10], tag[11]]));
    if 16 + crc_len > buf.len() {
        return Err(UdfError::CorruptDescriptor { lba: lba_for_error });
    }
    let actual_crc = udf_crc16(&buf[16..16 + crc_len]);
    if actual_crc != expected_crc {
        return Err(UdfError::CorruptDescriptor { lba: lba_for_error });
    }
    Ok(tag_id)
}

fn write_dstring(dst: &mut [u8], text: &str) {
    dst.fill(0);
    if dst.len() < 2 || text.is_empty() {
        return;
    }
    let max_chars = dst.len() - 2;
    let bytes = text.as_bytes();
    let copy_len = bytes.len().min(max_chars);
    dst[0] = 8; // OSTA CS0 8-bit compression ID
    dst[1..=copy_len].copy_from_slice(&bytes[..copy_len]);
    dst[dst.len() - 1] = (copy_len + 1) as u8;
}

fn read_dstring(src: &[u8]) -> String {
    if src.len() < 2 {
        return String::new();
    }
    let len = usize::from(src[src.len() - 1]);
    if len <= 1 || len >= src.len() {
        return String::new();
    }
    if src[0] == 8 {
        String::from_utf8_lossy(&src[1..len]).into_owned()
    } else {
        String::new()
    }
}

fn write_entity_id(dst: &mut [u8], ident: &[u8], suffix: &[u8]) {
    dst.fill(0);
    let id_len = ident.len().min(23);
    dst[1..=id_len].copy_from_slice(&ident[..id_len]);
    let suf_len = suffix.len().min(8);
    dst[24..24 + suf_len].copy_from_slice(&suffix[..suf_len]);
}

/// Sparse in-memory unencrypted UDF 2.50 optical disc image.
#[derive(Debug, Clone)]
pub struct Udf250Volume {
    pub volume_label: String,
    pub sectors: BTreeMap<u32, [u8; SECTOR_SIZE]>,
    pub total_sectors: u32,
    /// Physical LBA of the `FT=250` Metadata File Extended File Entry.
    pub metadata_main_efe_lba: u32,
    /// Physical LBA of the `FT=251` Metadata Mirror File Extended File Entry.
    pub metadata_mirror_efe_lba: u32,
    /// Physical starting LBA of the primary Metadata Partition payload blocks.
    pub metadata_main_data_lba: u32,
    /// Physical starting LBA of the mirror Metadata Partition payload blocks.
    pub metadata_mirror_data_lba: u32,
    /// Number of 2048-byte blocks in the Metadata Partition.
    pub metadata_block_count: u32,
}

/// Result of reading a file from a UDF 2.50 volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdfReadOutcome {
    pub volume_label: String,
    pub data: Vec<u8>,
    pub used_metadata_mirror: bool,
}

/// Builder for a sparse unencrypted UDF 2.50 volume.
#[derive(Debug, Clone)]
pub struct Udf250Builder {
    volume_label: String,
    files: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Default)]
struct DirNode {
    subdirs: BTreeMap<String, DirNode>,
    files: BTreeMap<String, Vec<u8>>,
}

impl Udf250Builder {
    /// Creates a new UDF 2.50 volume builder with the given volume label.
    #[must_use]
    pub fn new(volume_label: impl Into<String>) -> Self {
        Self {
            volume_label: volume_label.into(),
            files: BTreeMap::new(),
        }
    }

    /// Adds a file at a POSIX-style path (e.g. `"BDMV/PLAYLIST/00800.mpls"`).
    pub fn add_file(&mut self, path: impl AsRef<str>, data: Vec<u8>) -> &mut Self {
        let normalized = path.as_ref().trim_start_matches('/').replace('\\', "/");
        self.files.insert(normalized, data);
        self
    }

    /// Materializes all ECMA-167 / UDF 2.50 descriptors, Metadata Partition
    /// (`FT=250`), Metadata Mirror (`FT=251`), and file data sectors.
    #[must_use]
    pub fn build(&self) -> Udf250Volume {
        let mut root = DirNode::default();
        for (path, data) in &self.files {
            let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            if parts.is_empty() {
                continue;
            }
            let mut cursor = &mut root;
            for dir in &parts[..parts.len() - 1] {
                cursor = cursor.subdirs.entry((*dir).to_owned()).or_default();
            }
            cursor
                .files
                .insert(parts[parts.len() - 1].to_owned(), data.clone());
        }

        // Phase 1: Assign Metadata Partition block indices (block 0 = FSD).
        // We collect metadata blocks and file data extents in two passes so
        // file data LBAs sit cleanly after both metadata copies in Partition 0.
        let mut meta_blocks: Vec<[u8; SECTOR_SIZE]> = vec![[0u8; SECTOR_SIZE]]; // slot 0 = FSD
        let mut pending_file_extents: Vec<(usize, Vec<u8>)> = Vec::new();
        let root_efe_block =
            Self::build_dir_tree(&root, 1, &mut meta_blocks, &mut pending_file_extents);
        debug_assert_eq!(root_efe_block, 1);

        // Populate FSD at metadata block 0.
        let mut fsd = [0u8; SECTOR_SIZE];
        write_dstring(&mut fsd[304..336], "OSTA UDF");
        // RootDirectoryICB (LongAD at bytes 400..416): len=2048, loc=1, part=1.
        write_long_ad(&mut fsd[400..416], SECTOR_SIZE as u32, root_efe_block, 1);
        write_entity_id(
            &mut fsd[416..448],
            b"*OSTA UDF Compliant",
            &[0x50, 0x02, 0x03],
        );
        write_descriptor_tag(&mut fsd, TAG_FSD, 0, 496);
        meta_blocks[0] = fsd;

        // Partition 0 relative block layout:
        //   0                        : FT=250 Metadata File EFE
        //   1                        : FT=251 Metadata Mirror File EFE
        //   2 .. 2+M                 : Primary Metadata Stream (M blocks)
        //   2+M .. 2+2M              : Mirror Metadata Stream (M blocks)
        //   2+2M ..                  : Regular file data extents
        let meta_count = meta_blocks.len() as u32;
        let meta_main_rel_start: u32 = 2;
        let meta_mirror_rel_start: u32 = 2 + meta_count;
        let mut next_data_rel: u32 = 2 + 2 * meta_count;

        let mut sectors: BTreeMap<u32, [u8; SECTOR_SIZE]> = BTreeMap::new();

        // Phase 2: Lay out regular file data extents in Partition 0 and patch
        // each File EFE's LongAD + re-stamp its descriptor tag CRC-16.
        for (file_efe_meta_idx, data) in pending_file_extents {
            let file_len = data.len() as u32;
            let data_start_rel = next_data_rel;
            let sector_count = if data.is_empty() {
                0
            } else {
                data.len().div_ceil(SECTOR_SIZE) as u32
            };
            for s in 0..sector_count {
                let mut sec = [0u8; SECTOR_SIZE];
                let start = (s as usize) * SECTOR_SIZE;
                let end = (start + SECTOR_SIZE).min(data.len());
                sec[..end - start].copy_from_slice(&data[start..end]);
                sectors.insert(PARTITION_START_LBA + data_start_rel + s, sec);
            }
            next_data_rel += sector_count;

            let efe = &mut meta_blocks[file_efe_meta_idx];
            // Write LongAD at offset 216 (length = file_len, loc = data_start_rel, part = 0).
            write_long_ad(&mut efe[216..232], file_len, data_start_rel, 0);
            write_descriptor_tag(efe, TAG_EFE, file_efe_meta_idx as u32, 216);
        }

        // Write both Primary and Mirror metadata streams into Partition 0.
        for (idx, block) in meta_blocks.iter().enumerate() {
            let offset = idx as u32;
            sectors.insert(PARTITION_START_LBA + meta_main_rel_start + offset, *block);
            sectors.insert(PARTITION_START_LBA + meta_mirror_rel_start + offset, *block);
        }

        // Write FT=250 (Primary Metadata File EFE) at Partition 0 block 0.
        let main_efe = build_metadata_file_efe(
            ICB_FT_METADATA_MAIN,
            0,
            meta_main_rel_start,
            meta_count * SECTOR_SIZE as u32,
        );
        sectors.insert(PARTITION_START_LBA, main_efe);

        // Write FT=251 (Metadata Mirror File EFE) at Partition 0 block 1.
        let mirror_efe = build_metadata_file_efe(
            ICB_FT_METADATA_MIRROR,
            1,
            meta_mirror_rel_start,
            meta_count * SECTOR_SIZE as u32,
        );
        sectors.insert(PARTITION_START_LBA + 1, mirror_efe);

        let partition_len = next_data_rel.max(64);
        let total_sectors = PARTITION_START_LBA + partition_len + 16;
        write_volume_descriptors(&mut sectors, &self.volume_label, partition_len);

        Udf250Volume {
            volume_label: self.volume_label.clone(),
            sectors,
            total_sectors,
            metadata_main_efe_lba: PARTITION_START_LBA,
            metadata_mirror_efe_lba: PARTITION_START_LBA + 1,
            metadata_main_data_lba: PARTITION_START_LBA + meta_main_rel_start,
            metadata_mirror_data_lba: PARTITION_START_LBA + meta_mirror_rel_start,
            metadata_block_count: meta_count,
        }
    }

    fn build_dir_tree(
        node: &DirNode,
        parent_efe_block: u32,
        meta_blocks: &mut Vec<[u8; SECTOR_SIZE]>,
        pending_files: &mut Vec<(usize, Vec<u8>)>,
    ) -> u32 {
        let dir_efe_idx = meta_blocks.len() as u32;
        meta_blocks.push([0u8; SECTOR_SIZE]); // placeholder for this dir's EFE

        // Collect child entries: (name, is_dir, child_efe_block).
        let mut children: Vec<(String, bool, u32)> = Vec::new();
        for (sub_name, sub_node) in &node.subdirs {
            let sub_efe = Self::build_dir_tree(sub_node, dir_efe_idx, meta_blocks, pending_files);
            children.push((sub_name.clone(), true, sub_efe));
        }
        for (file_name, data) in &node.files {
            let file_efe_idx = meta_blocks.len() as u32;
            let mut file_efe = [0u8; SECTOR_SIZE];
            init_efe_header(&mut file_efe, ICB_FT_FILE, data.len() as u64, 1, 16);
            meta_blocks.push(file_efe);
            pending_files.push((file_efe_idx as usize, data.clone()));
            children.push((file_name.clone(), false, file_efe_idx));
        }

        // Serialize directory FID stream into one or more 2048-byte metadata blocks.
        let fid_blocks_start = meta_blocks.len() as u32;
        let mut fid_stream = Vec::new();
        // Parent FID (characteristics bit 3 = 0x08 | dir 0x02 = 0x0A).
        let loc = fid_blocks_start + (fid_stream.len() / SECTOR_SIZE) as u32;
        append_fid(&mut fid_stream, 0x0A, "", parent_efe_block, loc);
        for (name, is_dir, child_efe) in &children {
            let characteristics = if *is_dir { 0x02 } else { 0x00 };
            let entry_loc = fid_blocks_start + (fid_stream.len() / SECTOR_SIZE) as u32;
            append_fid(
                &mut fid_stream,
                characteristics,
                name,
                *child_efe,
                entry_loc,
            );
        }

        let fid_sector_count = fid_stream.len().div_ceil(SECTOR_SIZE).max(1);
        for s in 0..fid_sector_count {
            let mut sec = [0u8; SECTOR_SIZE];
            let start = s * SECTOR_SIZE;
            let end = (start + SECTOR_SIZE).min(fid_stream.len());
            if start < end {
                sec[..end - start].copy_from_slice(&fid_stream[start..end]);
            }
            meta_blocks.push(sec);
        }

        // Finalize this directory's EFE pointing to its FID blocks in Partition 1.
        let mut dir_efe = [0u8; SECTOR_SIZE];
        init_efe_header(
            &mut dir_efe,
            ICB_FT_DIRECTORY,
            fid_stream.len() as u64,
            1, // LongAD
            16,
        );
        write_long_ad(
            &mut dir_efe[216..232],
            fid_stream.len() as u32,
            fid_blocks_start,
            1,
        );
        write_descriptor_tag(&mut dir_efe, TAG_EFE, dir_efe_idx, 216);
        meta_blocks[dir_efe_idx as usize] = dir_efe;
        dir_efe_idx
    }
}

fn write_volume_descriptors(
    sectors: &mut BTreeMap<u32, [u8; SECTOR_SIZE]>,
    volume_label: &str,
    partition_len: u32,
) {
    sectors.insert(16, build_vrs_sector(*b"BEA01"));
    sectors.insert(17, build_vrs_sector(*b"NSR03"));
    sectors.insert(18, build_vrs_sector(*b"TEA01"));

    for base_lba in [MVDS_START_LBA, RVDS_START_LBA] {
        sectors.insert(base_lba, build_pvd(base_lba, volume_label));
        sectors.insert(
            base_lba + 1,
            build_pd(base_lba + 1, PARTITION_START_LBA, partition_len),
        );
        sectors.insert(base_lba + 2, build_lvd(base_lba + 2, volume_label, 0, 1));
        sectors.insert(base_lba + 3, build_td(base_lba + 3));
    }

    sectors.insert(AVDP_LBA, build_avdp(AVDP_LBA));
}

fn build_vrs_sector(ident: [u8; 5]) -> [u8; SECTOR_SIZE] {
    let mut sec = [0u8; SECTOR_SIZE];
    sec[0] = 0; // StructureType
    sec[1..6].copy_from_slice(&ident);
    sec[6] = 1; // StructureVersion
    sec
}

fn build_pvd(lba: u32, volume_label: &str) -> [u8; SECTOR_SIZE] {
    let mut sec = [0u8; SECTOR_SIZE];
    sec[16..20].copy_from_slice(&0u32.to_le_bytes()); // VDSN
    sec[20..24].copy_from_slice(&0u32.to_le_bytes()); // PVDN
    write_dstring(&mut sec[24..56], volume_label);
    sec[56..58].copy_from_slice(&1u16.to_le_bytes()); // VolumeSequenceNumber
    sec[58..60].copy_from_slice(&1u16.to_le_bytes()); // MaxVolumeSequenceNumber
    sec[60..62].copy_from_slice(&2u16.to_le_bytes()); // InterchangeLevel
    sec[62..64].copy_from_slice(&2u16.to_le_bytes()); // MaxInterchangeLevel
    sec[64..68].copy_from_slice(&1u32.to_le_bytes());
    sec[68..72].copy_from_slice(&1u32.to_le_bytes());
    write_dstring(&mut sec[72..200], "00000000UVRIP_SYNTH");
    write_descriptor_tag(&mut sec, TAG_PVD, lba, 496);
    sec
}

fn build_pd(lba: u32, part_start: u32, part_len: u32) -> [u8; SECTOR_SIZE] {
    let mut sec = [0u8; SECTOR_SIZE];
    sec[16..20].copy_from_slice(&1u32.to_le_bytes()); // VDSN
    sec[20..22].copy_from_slice(&1u16.to_le_bytes()); // PartitionFlags (allocated)
    sec[22..24].copy_from_slice(&0u16.to_le_bytes()); // PartitionNumber = 0
    write_entity_id(&mut sec[24..56], b"+NSR03", &[]);
    sec[184..188].copy_from_slice(&1u32.to_le_bytes()); // AccessType = read-only
    sec[188..192].copy_from_slice(&part_start.to_le_bytes());
    sec[192..196].copy_from_slice(&part_len.to_le_bytes());
    write_descriptor_tag(&mut sec, TAG_PD, lba, 496);
    sec
}

fn build_lvd(
    lba: u32,
    volume_label: &str,
    meta_file_rel: u32,
    meta_mirror_rel: u32,
) -> [u8; SECTOR_SIZE] {
    let mut sec = [0u8; SECTOR_SIZE];
    sec[16..20].copy_from_slice(&2u32.to_le_bytes()); // VDSN
    write_dstring(&mut sec[84..212], volume_label);
    sec[212..216].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
    write_entity_id(
        &mut sec[216..248],
        b"*OSTA UDF Compliant",
        &[0x50, 0x02, 0x03],
    );
    // LogicalVolumeContentsUse: FSD LongAD -> len=2048, block=0, partition=1 (Metadata).
    write_long_ad(&mut sec[248..264], SECTOR_SIZE as u32, 0, 1);
    sec[264..268].copy_from_slice(&70u32.to_le_bytes()); // MapTableLength = 6 + 64
    sec[268..272].copy_from_slice(&2u32.to_le_bytes()); // NumberOfPartitionMaps = 2

    // Partition Map 0: Type 1 Physical Partition (6 bytes at offset 440).
    sec[440] = 1; // Type 1
    sec[441] = 6; // Length
    sec[442..444].copy_from_slice(&1u16.to_le_bytes()); // VolumeSequenceNumber
    sec[444..446].copy_from_slice(&0u16.to_le_bytes()); // PartitionNumber = 0

    // Partition Map 1: Type 2 Metadata Partition Map (64 bytes at offset 446).
    let m = &mut sec[446..510];
    m[0] = 2; // Type 2
    m[1] = 64; // Length
    write_entity_id(&mut m[4..36], b"*UDF Metadata Partition", &[0x50, 0x02]);
    m[36..38].copy_from_slice(&1u16.to_le_bytes()); // VolumeSequenceNumber
    m[38..40].copy_from_slice(&0u16.to_le_bytes()); // Backing Physical PartitionNumber = 0
    m[40..44].copy_from_slice(&meta_file_rel.to_le_bytes());
    m[44..48].copy_from_slice(&meta_mirror_rel.to_le_bytes());
    m[48..52].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // No bitmap
    m[52..56].copy_from_slice(&32u32.to_le_bytes()); // AllocationUnitSize (32 blocks)
    m[56..58].copy_from_slice(&32u16.to_le_bytes()); // AlignmentUnitSize
    m[58] = 0x01; // Duplicate Metadata Flag

    write_descriptor_tag(&mut sec, TAG_LVD, lba, 494);
    sec
}

fn build_td(lba: u32) -> [u8; SECTOR_SIZE] {
    let mut sec = [0u8; SECTOR_SIZE];
    write_descriptor_tag(&mut sec, TAG_TD, lba, 496);
    sec
}

fn build_avdp(lba: u32) -> [u8; SECTOR_SIZE] {
    let mut sec = [0u8; SECTOR_SIZE];
    // Main VDS Extent: length = 16 * 2048, location = 32.
    sec[16..20].copy_from_slice(&(16 * SECTOR_SIZE as u32).to_le_bytes());
    sec[20..24].copy_from_slice(&MVDS_START_LBA.to_le_bytes());
    // Reserve VDS Extent: length = 16 * 2048, location = 48.
    sec[24..28].copy_from_slice(&(16 * SECTOR_SIZE as u32).to_le_bytes());
    sec[28..32].copy_from_slice(&RVDS_START_LBA.to_le_bytes());
    write_descriptor_tag(&mut sec, TAG_AVDP, lba, 496);
    sec
}

fn init_efe_header(
    sec: &mut [u8; SECTOR_SIZE],
    file_type: u8,
    info_len: u64,
    ad_flags: u16,
    alloc_desc_len: u32,
) {
    // ICBTag at bytes 16..36 (20 bytes):
    //   16..20 PriorRecordedNumberOfDirectEntries
    //   20..22 StrategyType (4)
    //   22..24 StrategyParameter
    //   24..26 MaxNumberOfEntries (1)
    //   26     Reserved
    //   27     FileType (4=dir, 5=file, 250=meta main, 251=meta mirror)
    //   34..36 Flags (bits 2..0: 0=ShortAD, 1=LongAD)
    sec[20..22].copy_from_slice(&4u16.to_le_bytes());
    sec[24..26].copy_from_slice(&1u16.to_le_bytes());
    sec[27] = file_type;
    sec[34..36].copy_from_slice(&ad_flags.to_le_bytes());

    // InformationLength at 56..64; ObjectSize at 64..72.
    sec[56..64].copy_from_slice(&info_len.to_le_bytes());
    sec[64..72].copy_from_slice(&info_len.to_le_bytes());
    // LengthOfExtendedAttributes (208..212) = 0.
    // LengthOfAllocationDescriptors (212..216).
    sec[212..216].copy_from_slice(&alloc_desc_len.to_le_bytes());
}

fn build_metadata_file_efe(
    file_type: u8,
    tag_loc: u32,
    data_rel_start: u32,
    byte_len: u32,
) -> [u8; SECTOR_SIZE] {
    let mut sec = [0u8; SECTOR_SIZE];
    init_efe_header(&mut sec, file_type, u64::from(byte_len), 0, 8);
    // ShortAD at bytes 216..224: extent_len(4) + extent_pos(4).
    sec[216..220].copy_from_slice(&byte_len.to_le_bytes());
    sec[220..224].copy_from_slice(&data_rel_start.to_le_bytes());
    write_descriptor_tag(&mut sec, TAG_EFE, tag_loc, 208);
    sec
}

fn write_long_ad(dst: &mut [u8], extent_len: u32, block_num: u32, partition_ref: u16) {
    dst[0..4].copy_from_slice(&extent_len.to_le_bytes());
    dst[4..8].copy_from_slice(&block_num.to_le_bytes());
    dst[8..10].copy_from_slice(&partition_ref.to_le_bytes());
    dst[10..16].fill(0);
}

fn append_fid(out: &mut Vec<u8>, characteristics: u8, name: &str, icb_block: u32, tag_loc: u32) {
    let mut name_bytes = Vec::new();
    if !name.is_empty() {
        name_bytes.push(8); // CS0 8-bit compression
        name_bytes.extend_from_slice(name.as_bytes());
    }
    let unpadded = 38 + name_bytes.len();
    let padded = (unpadded + 3) & !3;
    let mut fid = vec![0u8; padded];
    fid[16..18].copy_from_slice(&1u16.to_le_bytes()); // FileVersionNumber
    fid[18] = characteristics;
    fid[19] = name_bytes.len() as u8;
    // ICB LongAD at 20..36 (partition 1 = Metadata Partition).
    write_long_ad(&mut fid[20..36], SECTOR_SIZE as u32, icb_block, 1);
    fid[36..38].copy_from_slice(&0u16.to_le_bytes()); // LengthOfImplementationUse
    fid[38..38 + name_bytes.len()].copy_from_slice(&name_bytes);
    write_descriptor_tag(&mut fid, TAG_FID, tag_loc, (padded - 16) as u16);
    out.extend_from_slice(&fid);
}

impl Udf250Volume {
    /// Returns a sector by LBA, or `None` if unallocated (sparse zero sector).
    #[must_use]
    pub fn sector(&self, lba: u32) -> Option<&[u8; SECTOR_SIZE]> {
        self.sectors.get(&lba)
    }

    /// Corrupts a byte inside the primary Metadata Partition (`FT=250`) to test
    /// deterministic failover to the Metadata Mirror (`FT=251`).
    pub fn corrupt_primary_metadata_efe(&mut self) {
        if let Some(sec) = self.sectors.get_mut(&self.metadata_main_efe_lba) {
            sec[20] ^= 0xFF;
        }
    }

    /// Corrupts a byte inside the primary Metadata Partition's FSD block
    /// (relative block 0 of `FT=250`), leaving `FT=250`'s EFE intact so failover
    /// must trigger during metadata stream read.
    pub fn corrupt_primary_metadata_block(&mut self, relative_block: u32) {
        let lba = self.metadata_main_data_lba + relative_block;
        if let Some(sec) = self.sectors.get_mut(&lba) {
            sec[32] ^= 0xFF;
        }
    }

    /// Reads a file directly from this in-memory volume with automatic
    /// `FT=250` -> `FT=251` Metadata Mirror failover.
    pub fn read_file(&self, path: &str) -> Result<UdfReadOutcome, UdfError> {
        read_udf250_file(
            |lba| {
                Ok(self
                    .sectors
                    .get(&lba)
                    .copied()
                    .unwrap_or([0u8; SECTOR_SIZE]))
            },
            path,
        )
    }
}

struct ParsedVds {
    volume_label: String,
    part_start: u32,
    meta_main_rel: u32,
    meta_mirror_rel: u32,
    fsd_block: u32,
}

fn parse_vds<F>(
    read_sector: &mut F,
    mvds_loc: u32,
    mvds_sectors: u32,
) -> Result<ParsedVds, UdfError>
where
    F: FnMut(u32) -> Result<[u8; SECTOR_SIZE], String>,
{
    let mut volume_label = None;
    let mut part_start = None;
    let mut meta_main_rel = None;
    let mut meta_mirror_rel = None;
    let mut fsd_block = 0u32;

    for offset in 0..mvds_sectors {
        let lba = mvds_loc + offset;
        let sec = read_sector(lba).map_err(|reason| UdfError::SectorRead { lba, reason })?;
        match verify_descriptor_tag(&sec, lba)? {
            TAG_PVD => volume_label = Some(read_dstring(&sec[24..56])),
            TAG_PD => part_start = Some(u32::from_le_bytes(sec[188..192].try_into().unwrap())),
            TAG_LVD => {
                fsd_block = u32::from_le_bytes(sec[252..256].try_into().unwrap());
                let map_len =
                    usize::from(u32::from_le_bytes(sec[264..268].try_into().unwrap()) as u16);
                let mut mpos = 440usize;
                let mend = (440 + map_len).min(SECTOR_SIZE);
                while mpos + 2 <= mend {
                    let mtype = sec[mpos];
                    let mlen = usize::from(sec[mpos + 1]);
                    if mlen == 0 || mpos + mlen > mend {
                        break;
                    }
                    if mtype == 2
                        && mlen == 64
                        && &sec[mpos + 5..mpos + 28] == b"*UDF Metadata Partition"
                    {
                        meta_main_rel = Some(u32::from_le_bytes(
                            sec[mpos + 40..mpos + 44].try_into().unwrap(),
                        ));
                        meta_mirror_rel = Some(u32::from_le_bytes(
                            sec[mpos + 44..mpos + 48].try_into().unwrap(),
                        ));
                    }
                    mpos += mlen;
                }
            }
            TAG_TD => break,
            _ => {}
        }
    }

    Ok(ParsedVds {
        volume_label: volume_label.ok_or(UdfError::MissingDescriptor("PVD"))?,
        part_start: part_start.ok_or(UdfError::MissingDescriptor("PD"))?,
        meta_main_rel: meta_main_rel.ok_or(UdfError::MissingDescriptor("LVD FT=250"))?,
        meta_mirror_rel: meta_mirror_rel.ok_or(UdfError::MissingDescriptor("LVD FT=251"))?,
        fsd_block,
    })
}

/// Reads a file from any sector-addressable UDF 2.50 source (in-memory volume
/// or `MockOpticalTransport`), validating VRS, AVDP, PVD, PD, LVD, and failing
/// over automatically from Metadata Partition (`FT=250`) to Metadata Mirror
/// (`FT=251`) on read error or ECMA-167 CRC/tag corruption.
pub fn read_udf250_file<F>(mut read_sector: F, path: &str) -> Result<UdfReadOutcome, UdfError>
where
    F: FnMut(u32) -> Result<[u8; SECTOR_SIZE], String>,
{
    let fetch = |reader: &mut F, lba: u32| -> Result<[u8; SECTOR_SIZE], UdfError> {
        reader(lba).map_err(|reason| UdfError::SectorRead { lba, reason })
    };

    let s16 = fetch(&mut read_sector, 16)?;
    let s17 = fetch(&mut read_sector, 17)?;
    let s18 = fetch(&mut read_sector, 18)?;
    if &s16[1..6] != b"BEA01" || &s17[1..6] != b"NSR03" || &s18[1..6] != b"TEA01" {
        return Err(UdfError::InvalidVrs);
    }

    let avdp = fetch(&mut read_sector, AVDP_LBA)?;
    let avdp_tag = verify_descriptor_tag(&avdp, AVDP_LBA)?;
    if avdp_tag != TAG_AVDP {
        return Err(UdfError::InvalidDescriptorTag {
            lba: AVDP_LBA,
            expected: TAG_AVDP,
            actual: avdp_tag,
        });
    }
    let mvds_len = u32::from_le_bytes(avdp[16..20].try_into().unwrap());
    let mvds_loc = u32::from_le_bytes(avdp[20..24].try_into().unwrap());
    let mvds_sectors = (mvds_len / SECTOR_SIZE as u32).min(32);

    let vds = parse_vds(&mut read_sector, mvds_loc, mvds_sectors)?;

    let (data, used_metadata_mirror) = match resolve_path_via_metadata(
        &mut read_sector,
        vds.part_start,
        vds.meta_main_rel,
        ICB_FT_METADATA_MAIN,
        vds.fsd_block,
        path,
    ) {
        Ok(data) => (data, false),
        Err(UdfError::FileNotFound(e)) => return Err(UdfError::FileNotFound(e)),
        Err(_) => {
            let data = resolve_path_via_metadata(
                &mut read_sector,
                vds.part_start,
                vds.meta_mirror_rel,
                ICB_FT_METADATA_MIRROR,
                vds.fsd_block,
                path,
            )
            .map_err(|err| match err {
                UdfError::FileNotFound(p) => UdfError::FileNotFound(p),
                _ => UdfError::MetadataUnavailable,
            })?;
            (data, true)
        }
    };

    Ok(UdfReadOutcome {
        volume_label: vds.volume_label,
        data,
        used_metadata_mirror,
    })
}

fn resolve_path_via_metadata<F>(
    read_sector: &mut F,
    part_start: u32,
    meta_efe_rel: u32,
    expected_ft: u8,
    fsd_block: u32,
    path: &str,
) -> Result<Vec<u8>, UdfError>
where
    F: FnMut(u32) -> Result<[u8; SECTOR_SIZE], String>,
{
    let efe_lba = part_start + meta_efe_rel;
    let meta_efe = read_sector(efe_lba).map_err(|reason| UdfError::SectorRead {
        lba: efe_lba,
        reason,
    })?;
    let tag_id = verify_descriptor_tag(&meta_efe, efe_lba)?;
    if tag_id != TAG_EFE || meta_efe[27] != expected_ft {
        return Err(UdfError::CorruptDescriptor { lba: efe_lba });
    }
    let meta_stream_len = u32::from_le_bytes(meta_efe[216..220].try_into().unwrap());
    let meta_stream_rel = u32::from_le_bytes(meta_efe[220..224].try_into().unwrap());
    let meta_stream_blocks = meta_stream_len / SECTOR_SIZE as u32;

    let read_meta_block = |reader: &mut F, block_idx: u32| -> Result<[u8; SECTOR_SIZE], UdfError> {
        if block_idx >= meta_stream_blocks {
            return Err(UdfError::CorruptDescriptor {
                lba: part_start + meta_stream_rel + block_idx,
            });
        }
        let lba = part_start + meta_stream_rel + block_idx;
        reader(lba).map_err(|reason| UdfError::SectorRead { lba, reason })
    };

    // Read FSD.
    let fsd = read_meta_block(read_sector, fsd_block)?;
    if verify_descriptor_tag(&fsd, part_start + meta_stream_rel + fsd_block)? != TAG_FSD {
        return Err(UdfError::CorruptDescriptor {
            lba: part_start + meta_stream_rel + fsd_block,
        });
    }
    let mut current_efe_block = u32::from_le_bytes(fsd[404..408].try_into().unwrap());

    let parts: Vec<&str> = path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(UdfError::FileNotFound(path.to_owned()));
    }

    // Walk directories via FIDs.
    for &component in &parts {
        let dir_efe = read_meta_block(read_sector, current_efe_block)?;
        let dir_lba = part_start + meta_stream_rel + current_efe_block;
        if verify_descriptor_tag(&dir_efe, dir_lba)? != TAG_EFE || dir_efe[27] != ICB_FT_DIRECTORY {
            return Err(UdfError::CorruptDescriptor { lba: dir_lba });
        }
        let fid_len = u32::from_le_bytes(dir_efe[216..220].try_into().unwrap()) as usize;
        let fid_start_block = u32::from_le_bytes(dir_efe[220..224].try_into().unwrap());
        let fid_block_count = fid_len.div_ceil(SECTOR_SIZE);

        let mut dir_bytes = Vec::with_capacity(fid_len);
        for b in 0..fid_block_count {
            let sec = read_meta_block(read_sector, fid_start_block + b as u32)?;
            dir_bytes.extend_from_slice(&sec);
        }
        dir_bytes.truncate(fid_len);

        let fid_lba = part_start + meta_stream_rel + fid_start_block;
        current_efe_block = find_entry_in_dir(&dir_bytes, fid_lba, component, path)?;
    }

    // Read target File EFE and fetch its Partition 0 data extent.
    let file_efe = read_meta_block(read_sector, current_efe_block)?;
    let file_lba = part_start + meta_stream_rel + current_efe_block;
    if verify_descriptor_tag(&file_efe, file_lba)? != TAG_EFE || file_efe[27] != ICB_FT_FILE {
        return Err(UdfError::CorruptDescriptor { lba: file_lba });
    }
    let file_len = u32::from_le_bytes(file_efe[216..220].try_into().unwrap()) as usize;
    let extent_rel = u32::from_le_bytes(file_efe[220..224].try_into().unwrap());
    let sector_count = file_len.div_ceil(SECTOR_SIZE);
    let mut out = Vec::with_capacity(file_len);
    for s in 0..sector_count {
        let lba = part_start + extent_rel + s as u32;
        let sec = read_sector(lba).map_err(|reason| UdfError::SectorRead { lba, reason })?;
        let remaining = file_len - out.len();
        out.extend_from_slice(&sec[..remaining.min(SECTOR_SIZE)]);
    }
    Ok(out)
}

fn find_entry_in_dir(
    dir_bytes: &[u8],
    fid_lba: u32,
    component: &str,
    full_path: &str,
) -> Result<u32, UdfError> {
    let mut pos = 0usize;
    while pos + 38 <= dir_bytes.len() {
        let fid_tag = verify_descriptor_tag(&dir_bytes[pos..], fid_lba)?;
        if fid_tag != TAG_FID {
            return Err(UdfError::CorruptDescriptor { lba: fid_lba });
        }
        let characteristics = dir_bytes[pos + 18];
        let name_len = usize::from(dir_bytes[pos + 19]);
        let impl_len = usize::from(u16::from_le_bytes([
            dir_bytes[pos + 36],
            dir_bytes[pos + 37],
        ]));
        let rec_len = (38 + impl_len + name_len + 3) & !3;
        if pos + rec_len > dir_bytes.len() {
            break;
        }
        if (characteristics & 0x0C) == 0 && name_len > 1 && dir_bytes[pos + 38 + impl_len] == 8 {
            let name = String::from_utf8_lossy(
                &dir_bytes[pos + 39 + impl_len..pos + 38 + impl_len + name_len],
            );
            if name == component {
                return Ok(u32::from_le_bytes(
                    dir_bytes[pos + 24..pos + 28].try_into().unwrap(),
                ));
            }
        }
        pos += rec_len;
    }
    Err(UdfError::FileNotFound(full_path.to_owned()))
}
