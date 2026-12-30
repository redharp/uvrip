//! Sector readers and read-only UDF 1.02–2.60 volume parser with Main->Reserve
//! VDS failover and transparent Metadata Partition (`FT=250`) -> Metadata Mirror
//! (`FT=251`) failover.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use uvrip_transport::{
    BlockIntegrityVerifier, OpticalReadTransport, RecoveringReader, RecoveryConfig,
};

use crate::descriptors::{
    parse_aed, parse_avdp, parse_descriptor_tag, parse_fid_stream, parse_fsd, parse_icb_entry,
    parse_lvd, parse_pd, parse_pvd, parse_td, parse_vdp, AnchorVolumeDescriptorPointer, ExtentAd,
    ExtentType, FileEntry, FileEntryAllocation, FileIdentifierDescriptor, FileSetDescriptor,
    LbAddr, LogicalVolumeDescriptor, LongAd, MetadataPartitionMap, PartitionDescriptor,
    PartitionMap, PrimaryVolumeDescriptor, AVDP_PRIMARY_LBA, ICB_FT_DIRECTORY,
    ICB_FT_METADATA_MAIN, ICB_FT_METADATA_MIRROR, SECTOR_SIZE, TAG_LVD, TAG_PD, TAG_PVD, TAG_TD,
    TAG_VDP,
};
use crate::error::UdfError;

const MAX_VDS_SECTORS: u32 = 256;
const MAX_VDP_HOPS: usize = 16;
const MAX_AED_HOPS: usize = 4096;

/// Abstract random-access optical sector reader delivering 2048-byte sectors.
pub trait SectorReader {
    /// Reads a single 2048-byte logical sector at physical `lba`.
    fn read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], UdfError>;

    /// Returns the total number of 2048-byte sectors in the backing media, if known.
    fn sector_count(&self) -> Option<u64>;
}

impl<R: SectorReader + ?Sized> SectorReader for &mut R {
    fn read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], UdfError> {
        (**self).read_sector(lba)
    }

    fn sector_count(&self) -> Option<u64> {
        (**self).sector_count()
    }
}

/// Zero-copy [`SectorReader`] over an in-memory ISO/UDF byte slice.
#[derive(Debug, Clone, Copy)]
pub struct SliceSectorReader<'a> {
    data: &'a [u8],
}

impl<'a> SliceSectorReader<'a> {
    /// Creates a zero-copy sector reader over `data`.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Returns the underlying image byte slice.
    #[must_use]
    pub const fn as_slice(&self) -> &'a [u8] {
        self.data
    }
}

impl SectorReader for SliceSectorReader<'_> {
    fn read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], UdfError> {
        let total = (self.data.len() / SECTOR_SIZE) as u64;
        if lba >= total {
            return Err(UdfError::OutOfBounds {
                lba,
                sector_count: total,
            });
        }
        let start =
            usize::try_from(lba * SECTOR_SIZE as u64).map_err(|_| UdfError::OutOfBounds {
                lba,
                sector_count: total,
            })?;
        let mut buf = [0u8; SECTOR_SIZE];
        buf.copy_from_slice(&self.data[start..start + SECTOR_SIZE]);
        Ok(buf)
    }

    fn sector_count(&self) -> Option<u64> {
        Some((self.data.len() / SECTOR_SIZE) as u64)
    }
}

/// Seekable [`SectorReader`] backed by a local [`std::fs::File`] or raw image file.
#[derive(Debug)]
pub struct FileSectorReader {
    file: File,
    sectors: Option<u64>,
}

impl FileSectorReader {
    /// Opens an existing image file at `path` for read-only sector access.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, UdfError> {
        let file = File::open(path).map_err(|source| UdfError::Io { lba: None, source })?;
        Self::new(file)
    }

    /// Wraps an already-open [`File`], probing its sector length when available.
    pub fn new(mut file: File) -> Result<Self, UdfError> {
        let byte_len = file
            .metadata()
            .ok()
            .map(|m| m.len())
            .filter(|&len| len > 0)
            .or_else(|| file.seek(SeekFrom::End(0)).ok().filter(|&len| len > 0));
        let sectors = byte_len.map(|len| len / SECTOR_SIZE as u64);
        Ok(Self { file, sectors })
    }

    /// Returns a shared reference to the underlying [`File`].
    #[must_use]
    pub const fn file(&self) -> &File {
        &self.file
    }

    /// Consumes the reader and returns the underlying [`File`].
    #[must_use]
    pub fn into_file(self) -> File {
        self.file
    }
}

impl SectorReader for FileSectorReader {
    fn read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], UdfError> {
        if let Some(total) = self.sectors {
            if lba >= total {
                return Err(UdfError::OutOfBounds {
                    lba,
                    sector_count: total,
                });
            }
        }
        let byte_offset =
            lba.checked_mul(SECTOR_SIZE as u64)
                .ok_or_else(|| UdfError::SectorRead {
                    lba,
                    reason: "byte offset overflow".to_owned(),
                })?;
        self.file
            .seek(SeekFrom::Start(byte_offset))
            .map_err(|source| UdfError::Io {
                lba: Some(lba),
                source,
            })?;
        let mut buf = [0u8; SECTOR_SIZE];
        self.file
            .read_exact(&mut buf)
            .map_err(|source| UdfError::Io {
                lba: Some(lba),
                source,
            })?;
        Ok(buf)
    }

    fn sector_count(&self) -> Option<u64> {
        self.sectors
    }
}

/// Optical [`SectorReader`] wrapping [`uvrip_transport::RecoveringReader`]
/// so transfer-length validation, retries, speed stepping, and reset gates apply
/// transparently to every UDF sector read.
#[derive(Debug)]
pub struct TransportSectorReader<T, V> {
    reader: RecoveringReader<T, V>,
    total_sectors: Option<u64>,
}

impl<T, V> TransportSectorReader<T, V>
where
    T: OpticalReadTransport,
    V: BlockIntegrityVerifier,
{
    /// Wraps a preconfigured [`RecoveringReader`].
    #[must_use]
    pub const fn new(reader: RecoveringReader<T, V>, total_sectors: Option<u64>) -> Self {
        Self {
            reader,
            total_sectors,
        }
    }

    /// Constructs a [`TransportSectorReader`] directly from transport, verifier, and recovery config.
    #[must_use]
    pub const fn from_transport(
        transport: T,
        verifier: V,
        config: RecoveryConfig,
        total_sectors: Option<u64>,
    ) -> Self {
        Self {
            reader: RecoveringReader::new(transport, verifier, config),
            total_sectors,
        }
    }

    /// Returns a shared reference to the wrapped [`RecoveringReader`].
    #[must_use]
    pub const fn inner(&self) -> &RecoveringReader<T, V> {
        &self.reader
    }

    /// Returns a mutable reference to the wrapped [`RecoveringReader`].
    #[must_use]
    pub fn inner_mut(&mut self) -> &mut RecoveringReader<T, V> {
        &mut self.reader
    }

    /// Consumes the reader and returns the wrapped [`RecoveringReader`].
    #[must_use]
    pub fn into_inner(self) -> RecoveringReader<T, V> {
        self.reader
    }
}

impl<T, V> SectorReader for TransportSectorReader<T, V>
where
    T: OpticalReadTransport,
    V: BlockIntegrityVerifier,
{
    fn read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], UdfError> {
        if let Some(total) = self.total_sectors {
            if lba >= total {
                return Err(UdfError::OutOfBounds {
                    lba,
                    sector_count: total,
                });
            }
        }
        let recovered = self
            .reader
            .read_range(lba, 1)
            .map_err(|source| UdfError::Transport { lba, source })?;
        if !recovered.damage_map.is_empty() {
            return Err(UdfError::SectorRead {
                lba,
                reason: format!("unrecoverable sector in damage map at LBA {lba}"),
            });
        }
        if recovered.data.len() != SECTOR_SIZE {
            return Err(UdfError::SectorRead {
                lba,
                reason: format!(
                    "unexpected recovered sector size {} (expected {SECTOR_SIZE})",
                    recovered.data.len()
                ),
            });
        }
        let mut buf = [0u8; SECTOR_SIZE];
        buf.copy_from_slice(&recovered.data);
        Ok(buf)
    }

    fn sector_count(&self) -> Option<u64> {
        self.total_sectors
    }
}

/// Directory entry returned by [`UdfVolume::list_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdfDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_hidden: bool,
    pub icb: LongAd,
}

/// Metadata summary returned by [`UdfVolume::stat`] and [`UdfVolume::stat_icb`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdfFileMeta {
    pub is_dir: bool,
    pub size: u64,
    pub file_type: u8,
    pub unique_id: u64,
    pub is_inline: bool,
    pub extent_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataSource {
    Primary,
    Mirror,
}

impl MetadataSource {
    const fn other(self) -> Self {
        match self {
            Self::Primary => Self::Mirror,
            Self::Mirror => Self::Primary,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PhysicalExtent {
    extent_type: ExtentType,
    byte_len: u64,
    recorded_len: u64,
    start_lbn: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DataExtent {
    extent_type: ExtentType,
    byte_len: u64,
    recorded_len: u64,
    partition_ref: u16,
    start_lbn: u32,
}

#[derive(Debug, Clone)]
enum ResolvedAllocation {
    Inline(Vec<u8>),
    Extents(Vec<DataExtent>),
}

#[derive(Debug, Clone)]
struct MetadataPartitionState {
    backing_start_lba: u32,
    backing_length_sectors: u32,
    map: MetadataPartitionMap,
    primary_extents: Option<Vec<PhysicalExtent>>,
    mirror_extents: Option<Vec<PhysicalExtent>>,
    prefer_mirror: bool,
}

#[derive(Debug, Clone)]
enum ResolvedPartition {
    Physical { start_lba: u32, length_sectors: u32 },
    Metadata(MetadataPartitionState),
    Unsupported,
}

struct ParsedVds {
    pvd: PrimaryVolumeDescriptor,
    lvd: LogicalVolumeDescriptor,
    partitions: BTreeMap<u16, PartitionDescriptor>,
}

/// Read-only ECMA-167 / UDF 1.02–2.60 filesystem volume reader.
#[derive(Debug)]
pub struct UdfVolume<R: SectorReader> {
    reader: R,
    avdp_lba: u64,
    volume_label: String,
    logical_volume_identifier: String,
    partitions: Vec<ResolvedPartition>,
    root_icb: LongAd,
    vds_failover_used: bool,
    metadata_failover_used: bool,
}

impl<R: SectorReader> UdfVolume<R> {
    /// Opens a UDF 1.02–2.60 volume from `reader`.
    ///
    /// Probes AVDP at LBA 256 (falling back to `N-257` and `N-1` when sector count
    /// is known), parses Main VDS with automatic failover to Reserve VDS, and
    /// mounts physical plus optional Metadata Partition (`FT=250`) with transparent
    /// failover to Metadata Mirror (`FT=251`).
    pub fn open(mut reader: R) -> Result<Self, UdfError> {
        let (avdp_lba, avdp) = locate_avdp(&mut reader)?;

        let (vds, vds_failover_used) =
            if let Ok(vds) = parse_vds_sequence(&mut reader, avdp.main_vds) {
                (vds, false)
            } else {
                let reserve = parse_vds_sequence(&mut reader, avdp.reserve_vds)
                    .map_err(|_| UdfError::VdsUnavailable)?;
                (reserve, true)
            };

        if vds.lvd.logical_block_size != SECTOR_SIZE as u32 {
            return Err(UdfError::UnsupportedBlockSize(vds.lvd.logical_block_size));
        }

        let partitions = resolve_partitions(&vds.lvd, &vds.partitions)?;
        let volume_label = if vds.pvd.volume_identifier.is_empty() {
            vds.lvd.logical_volume_identifier.clone()
        } else {
            vds.pvd.volume_identifier
        };

        let mut volume = Self {
            reader,
            avdp_lba,
            volume_label,
            logical_volume_identifier: vds.lvd.logical_volume_identifier,
            partitions,
            root_icb: LongAd {
                extent_type: ExtentType::RecordedAndAllocated,
                length: 0,
                location: LbAddr {
                    logical_block_number: 0,
                    partition_reference_number: 0,
                },
            },
            vds_failover_used,
            metadata_failover_used: false,
        };

        let fsd = volume.read_fsd(vds.lvd.fsd_extent.location)?;
        volume.root_icb = fsd.root_icb;
        Ok(volume)
    }

    /// Returns the volume label parsed from PVD (falling back to LVD if empty).
    #[must_use]
    pub fn volume_label(&self) -> &str {
        &self.volume_label
    }

    /// Returns the LVD logical volume identifier.
    #[must_use]
    pub fn logical_volume_identifier(&self) -> &str {
        &self.logical_volume_identifier
    }

    /// Returns the physical LBA from which the Anchor Volume Descriptor Pointer was loaded.
    #[must_use]
    pub const fn avdp_lba(&self) -> u64 {
        self.avdp_lba
    }

    /// Returns `true` if Main VDS failed and Reserve VDS was used instead.
    #[must_use]
    pub const fn vds_failover_used(&self) -> bool {
        self.vds_failover_used
    }

    /// Returns `true` if any metadata read failed over from `FT=250` to `FT=251`.
    #[must_use]
    pub const fn metadata_failover_used(&self) -> bool {
        self.metadata_failover_used
    }

    /// Returns `true` when the volume includes a UDF 2.50+ Type 2 Metadata Partition.
    #[must_use]
    pub fn has_metadata_partition(&self) -> bool {
        self.partitions
            .iter()
            .any(|p| matches!(p, ResolvedPartition::Metadata(_)))
    }

    /// Returns a shared reference to the underlying [`SectorReader`].
    #[must_use]
    pub const fn reader(&self) -> &R {
        &self.reader
    }

    /// Returns a mutable reference to the underlying [`SectorReader`].
    #[must_use]
    pub fn reader_mut(&mut self) -> &mut R {
        &mut self.reader
    }

    /// Consumes the volume and returns the underlying [`SectorReader`].
    #[must_use]
    pub fn into_reader(self) -> R {
        self.reader
    }

    /// Lists entries in the directory at `path` using case-insensitive traversal,
    /// skipping deleted (`0x04`) and parent (`0x08`) FIDs.
    pub fn list_dir(&mut self, path: &str) -> Result<Vec<UdfDirEntry>, UdfError> {
        let dir_icb = self.resolve_path(path)?;
        let fids = self.read_directory_fids(dir_icb, path)?;
        Ok(fids
            .into_iter()
            .filter(|fid| !fid.is_deleted() && !fid.is_parent())
            .map(|fid| {
                let is_dir = fid.is_directory();
                let is_hidden = fid.is_hidden();
                UdfDirEntry {
                    name: fid.file_id,
                    is_dir,
                    is_hidden,
                    icb: fid.icb,
                }
            })
            .collect())
    }

    /// Returns metadata for the file or directory at `path`.
    pub fn stat(&mut self, path: &str) -> Result<UdfFileMeta, UdfError> {
        let icb = self.resolve_path(path)?;
        self.stat_icb(icb)
    }

    /// Returns metadata directly for an already-resolved ICB address (e.g. from [`UdfDirEntry::icb`]).
    pub fn stat_icb(&mut self, icb: LbAddr) -> Result<UdfFileMeta, UdfError> {
        self.with_metadata_failover(icb.partition_reference_number, |vol, source| {
            let entry = vol.read_icb_with_source(icb, source)?;
            let alloc =
                vol.resolve_entry_allocation(&entry, icb.partition_reference_number, source)?;
            let (is_inline, extent_count) = match alloc {
                ResolvedAllocation::Inline(_) => (true, 0),
                ResolvedAllocation::Extents(extents) => (false, extents.len()),
            };
            Ok(UdfFileMeta {
                is_dir: entry.file_type == ICB_FT_DIRECTORY,
                size: entry.information_length,
                file_type: entry.file_type,
                unique_id: entry.unique_id,
                is_inline,
                extent_count,
            })
        })
    }

    /// Reads the entire contents of the regular file at `path`.
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, UdfError> {
        let icb = self.resolve_path(path)?;
        let (entry, alloc) = self.load_file_for_read(icb, path)?;
        let total_len = usize::try_from(entry.information_length)
            .map_err(|_| UdfError::InvalidExtent("file length exceeds addressable memory"))?;
        self.read_allocation_range(&alloc, entry.information_length, 0, total_len, None)
    }

    /// Reads bytes in `[offset, offset + len)` from the regular file at `path`,
    /// reading only the optical sectors that overlap the requested byte range
    /// across fragmented extents.
    pub fn read_file_range(
        &mut self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, UdfError> {
        let icb = self.resolve_path(path)?;
        let (entry, alloc) = self.load_file_for_read(icb, path)?;
        self.read_allocation_range(&alloc, entry.information_length, offset, len, None)
    }

    pub(crate) fn visit_file_chunks<E>(
        &mut self,
        path: &str,
        chunk_len: usize,
        map_error: impl Fn(UdfError) -> E,
        mut visit: impl FnMut(&[u8], u64, u64) -> Result<(), E>,
    ) -> Result<(), E> {
        debug_assert_ne!(chunk_len, 0);
        let icb = self.resolve_path(path).map_err(&map_error)?;
        let (entry, allocation) = self.load_file_for_read(icb, path).map_err(&map_error)?;
        let total = entry.information_length;
        let mut done = 0;
        while done < total {
            let bytes = self
                .read_allocation_range(&allocation, total, done, chunk_len, None)
                .map_err(&map_error)?;
            done += bytes.len() as u64;
            visit(&bytes, done, total)?;
        }
        Ok(())
    }

    fn load_file_for_read(
        &mut self,
        icb: LbAddr,
        path: &str,
    ) -> Result<(FileEntry, ResolvedAllocation), UdfError> {
        self.with_metadata_failover(icb.partition_reference_number, |vol, source| {
            let entry = vol.read_icb_with_source(icb, source)?;
            if entry.file_type == ICB_FT_DIRECTORY {
                return Err(UdfError::IsADirectory(path.to_owned()));
            }
            let alloc =
                vol.resolve_entry_allocation(&entry, icb.partition_reference_number, source)?;
            Ok((entry, alloc))
        })
    }

    fn resolve_path(&mut self, path: &str) -> Result<LbAddr, UdfError> {
        let mut components: Vec<&str> = Vec::new();
        for part in path.split(['/', '\\']) {
            match part {
                "" | "." => {}
                ".." => {
                    components.pop();
                }
                name => components.push(name),
            }
        }

        let mut current = self.root_icb.location;
        for component in components {
            let fids = self.read_directory_fids(current, path)?;
            let matched = find_matching_fid(&fids, component)
                .ok_or_else(|| UdfError::FileNotFound(path.to_owned()))?;
            current = matched.icb.location;
        }
        Ok(current)
    }

    fn read_fsd(&mut self, loc: LbAddr) -> Result<FileSetDescriptor, UdfError> {
        self.with_metadata_failover(loc.partition_reference_number, |vol, source| {
            let (sector, phys_lba) = vol.read_partition_block(loc, source)?;
            parse_fsd(&sector, phys_lba)
        })
    }

    fn read_icb_with_source(
        &mut self,
        icb: LbAddr,
        source: MetadataSource,
    ) -> Result<FileEntry, UdfError> {
        let (sector, phys_lba) = self.read_partition_block(icb, source)?;
        parse_icb_entry(&sector, phys_lba)
    }

    fn read_directory_fids(
        &mut self,
        dir_icb: LbAddr,
        path_for_error: &str,
    ) -> Result<Vec<FileIdentifierDescriptor>, UdfError> {
        self.with_metadata_failover(dir_icb.partition_reference_number, |vol, source| {
            let entry = vol.read_icb_with_source(dir_icb, source)?;
            if entry.file_type != ICB_FT_DIRECTORY {
                return Err(UdfError::NotADirectory(path_for_error.to_owned()));
            }
            let alloc =
                vol.resolve_entry_allocation(&entry, dir_icb.partition_reference_number, source)?;
            let dir_len = usize::try_from(entry.information_length)
                .map_err(|_| UdfError::InvalidExtent("directory length exceeds memory"))?;
            let dir_bytes = vol.read_allocation_range(
                &alloc,
                entry.information_length,
                0,
                dir_len,
                Some(source),
            )?;
            parse_fid_stream(&dir_bytes, u64::from(dir_icb.logical_block_number))
        })
    }

    fn resolve_entry_allocation(
        &mut self,
        entry: &FileEntry,
        icb_part_ref: u16,
        source: MetadataSource,
    ) -> Result<ResolvedAllocation, UdfError> {
        match &entry.allocation {
            FileEntryAllocation::Inline(bytes) => Ok(ResolvedAllocation::Inline(bytes.clone())),
            initial => {
                let mut extents = Vec::new();
                let mut current_alloc = initial.clone();
                let mut hops = 0usize;

                loop {
                    let next_aed =
                        collect_data_extents(&current_alloc, icb_part_ref, &mut extents)?;
                    let Some((aed_loc, aed_byte_len)) = next_aed else {
                        break;
                    };
                    hops += 1;
                    if hops > MAX_AED_HOPS {
                        return Err(UdfError::AedChainLimitExceeded);
                    }
                    let aed_buf = self.read_aed_buffer(aed_loc, aed_byte_len, source)?;
                    let aed = parse_aed(
                        &aed_buf,
                        entry.ad_type,
                        u64::from(aed_loc.logical_block_number),
                    )?;
                    current_alloc = aed.allocation;
                }

                Ok(ResolvedAllocation::Extents(extents))
            }
        }
    }

    fn read_aed_buffer(
        &mut self,
        aed_loc: LbAddr,
        aed_byte_len: u32,
        source: MetadataSource,
    ) -> Result<Vec<u8>, UdfError> {
        let block_count = (aed_byte_len as usize).div_ceil(SECTOR_SIZE).max(1);
        if block_count > 64 {
            return Err(UdfError::InvalidExtent(
                "AED extent exceeds 64 logical blocks",
            ));
        }
        let mut buf = Vec::with_capacity(block_count * SECTOR_SIZE);
        for offset in 0..block_count {
            let lbn = aed_loc
                .logical_block_number
                .checked_add(offset as u32)
                .ok_or(UdfError::InvalidExtent("AED LBN overflow"))?;
            let (sector, _) = self.read_partition_block(
                LbAddr {
                    logical_block_number: lbn,
                    partition_reference_number: aed_loc.partition_reference_number,
                },
                source,
            )?;
            buf.extend_from_slice(&sector);
        }
        Ok(buf)
    }

    fn read_allocation_range(
        &mut self,
        alloc: &ResolvedAllocation,
        file_size: u64,
        offset: u64,
        len: usize,
        pinned_source: Option<MetadataSource>,
    ) -> Result<Vec<u8>, UdfError> {
        if len == 0 || offset >= file_size {
            return Ok(Vec::new());
        }
        let to_read = (file_size - offset).min(len as u64) as usize;
        match alloc {
            ResolvedAllocation::Inline(bytes) => {
                let start = usize::try_from(offset)
                    .map_err(|_| UdfError::InvalidExtent("inline offset overflow"))?;
                let mut out = Vec::with_capacity(to_read);
                if start < bytes.len() {
                    let copy_end = (start + to_read).min(bytes.len());
                    out.extend_from_slice(&bytes[start..copy_end]);
                }
                out.resize(to_read, 0);
                Ok(out)
            }
            ResolvedAllocation::Extents(extents) => {
                let req_start = offset;
                let req_end = offset + to_read as u64;
                let mut out = Vec::with_capacity(to_read);
                let mut logical_pos = 0u64;

                for ext in extents {
                    let ext_start = logical_pos;
                    let ext_end = ext_start
                        .checked_add(ext.byte_len)
                        .ok_or(UdfError::InvalidExtent("extent byte span overflow"))?;
                    logical_pos = ext_end;

                    if ext_end <= req_start {
                        continue;
                    }
                    if ext_start >= req_end {
                        break;
                    }

                    let ov_start = ext_start.max(req_start);
                    let ov_end = ext_end.min(req_end);
                    let local_start = ov_start - ext_start;
                    let local_end = ov_end - ext_start;

                    if ext.extent_type != ExtentType::RecordedAndAllocated {
                        out.resize(out.len() + (local_end - local_start) as usize, 0);
                        continue;
                    }

                    let recorded_end = local_end.min(ext.recorded_len);
                    if local_start < recorded_end {
                        let first_blk = local_start / SECTOR_SIZE as u64;
                        let last_blk = (recorded_end - 1) / SECTOR_SIZE as u64;
                        for blk in first_blk..=last_blk {
                            let lbn = ext
                                .start_lbn
                                .checked_add(u32::try_from(blk).map_err(|_| {
                                    UdfError::InvalidExtent("extent block index overflow")
                                })?)
                                .ok_or(UdfError::InvalidExtent("extent LBN overflow"))?;
                            let addr = LbAddr {
                                logical_block_number: lbn,
                                partition_reference_number: ext.partition_ref,
                            };
                            let (sector, _) = match pinned_source {
                                Some(src) => self.read_partition_block(addr, src)?,
                                None => self.read_partition_block_auto(addr)?,
                            };
                            let blk_start = blk * SECTOR_SIZE as u64;
                            let blk_end = blk_start + SECTOR_SIZE as u64;
                            let s_start = (local_start.max(blk_start) - blk_start) as usize;
                            let s_end = (recorded_end.min(blk_end) - blk_start) as usize;
                            out.extend_from_slice(&sector[s_start..s_end]);
                        }
                    }
                    if local_end > recorded_end {
                        let pad = (local_end - local_start.max(recorded_end)) as usize;
                        out.resize(out.len() + pad, 0);
                    }
                }

                // ECMA-167 permits unallocated tail up to information_length (reads as zeros).
                out.resize(to_read, 0);
                Ok(out)
            }
        }
    }

    fn read_partition_block_auto(
        &mut self,
        addr: LbAddr,
    ) -> Result<([u8; SECTOR_SIZE], u64), UdfError> {
        self.with_metadata_failover(addr.partition_reference_number, |vol, source| {
            vol.read_partition_block(addr, source)
        })
    }

    fn read_partition_block(
        &mut self,
        addr: LbAddr,
        source: MetadataSource,
    ) -> Result<([u8; SECTOR_SIZE], u64), UdfError> {
        let idx = usize::from(addr.partition_reference_number);
        let Some(part) = self.partitions.get(idx) else {
            return Err(UdfError::InvalidPartitionReference(
                addr.partition_reference_number,
            ));
        };

        match part {
            ResolvedPartition::Physical {
                start_lba,
                length_sectors,
                ..
            } => {
                if addr.logical_block_number >= *length_sectors {
                    return Err(UdfError::InvalidExtent(
                        "logical block number exceeds physical partition bounds",
                    ));
                }
                let phys_lba = u64::from(*start_lba) + u64::from(addr.logical_block_number);
                let sector = self.reader.read_sector(phys_lba)?;
                Ok((sector, phys_lba))
            }
            ResolvedPartition::Metadata(_) => {
                self.ensure_metadata_extents_loaded(idx, source)?;
                let ResolvedPartition::Metadata(state) = &self.partitions[idx] else {
                    unreachable!("partition variant already matched")
                };
                let extents = match source {
                    MetadataSource::Primary => state
                        .primary_extents
                        .as_deref()
                        .ok_or(UdfError::MetadataUnavailable)?,
                    MetadataSource::Mirror => state
                        .mirror_extents
                        .as_deref()
                        .ok_or(UdfError::MetadataUnavailable)?,
                };
                let backing_start = state.backing_start_lba;
                let backing_len = state.backing_length_sectors;
                let target_byte = u64::from(addr.logical_block_number) * SECTOR_SIZE as u64;

                let mut cursor = 0u64;
                for ext in extents {
                    let ext_end = cursor
                        .checked_add(ext.byte_len)
                        .ok_or(UdfError::InvalidExtent("metadata extent span overflow"))?;
                    if target_byte < ext_end {
                        let local_byte = target_byte - cursor;
                        if ext.extent_type != ExtentType::RecordedAndAllocated
                            || local_byte >= ext.recorded_len
                        {
                            return Ok(([0u8; SECTOR_SIZE], 0));
                        }
                        let blk_off = (local_byte / SECTOR_SIZE as u64) as u32;
                        let rel_lbn = ext
                            .start_lbn
                            .checked_add(blk_off)
                            .ok_or(UdfError::InvalidExtent("metadata physical LBN overflow"))?;
                        if rel_lbn >= backing_len {
                            return Err(UdfError::InvalidExtent(
                                "metadata extent exceeds backing physical partition",
                            ));
                        }
                        let phys_lba = u64::from(backing_start) + u64::from(rel_lbn);
                        let sector = self.reader.read_sector(phys_lba)?;
                        return Ok((sector, phys_lba));
                    }
                    cursor = ext_end;
                }

                Err(UdfError::InvalidExtent(
                    "metadata block index exceeds metadata stream length",
                ))
            }
            ResolvedPartition::Unsupported => Err(UdfError::InvalidPartitionReference(
                addr.partition_reference_number,
            )),
        }
    }

    fn ensure_metadata_extents_loaded(
        &mut self,
        part_idx: usize,
        source: MetadataSource,
    ) -> Result<(), UdfError> {
        let (already_loaded, backing_start, backing_len, efe_lbn, expected_ft) = {
            let ResolvedPartition::Metadata(state) = &self.partitions[part_idx] else {
                return Err(UdfError::InvalidPartitionReference(part_idx as u16));
            };
            match source {
                MetadataSource::Primary => (
                    state.primary_extents.is_some(),
                    state.backing_start_lba,
                    state.backing_length_sectors,
                    state.map.metadata_file_lbn,
                    ICB_FT_METADATA_MAIN,
                ),
                MetadataSource::Mirror => (
                    state.mirror_extents.is_some(),
                    state.backing_start_lba,
                    state.backing_length_sectors,
                    state.map.metadata_mirror_lbn,
                    ICB_FT_METADATA_MIRROR,
                ),
            }
        };

        if already_loaded {
            return Ok(());
        }
        if efe_lbn == u32::MAX {
            return Err(UdfError::MissingDescriptor("Metadata Mirror (FT=251)"));
        }
        if efe_lbn >= backing_len {
            return Err(UdfError::InvalidExtent(
                "metadata file EFE LBN exceeds backing partition",
            ));
        }

        let efe_phys_lba = u64::from(backing_start) + u64::from(efe_lbn);
        let sector = self.reader.read_sector(efe_phys_lba)?;
        let entry = parse_icb_entry(&sector, efe_phys_lba)?;
        if entry.file_type != expected_ft {
            return Err(UdfError::UnexpectedFileType {
                location: efe_phys_lba,
                expected: expected_ft,
                actual: entry.file_type,
            });
        }

        let extents = self.resolve_metadata_file_extents(&entry, backing_start, backing_len)?;
        if let ResolvedPartition::Metadata(state) = &mut self.partitions[part_idx] {
            match source {
                MetadataSource::Primary => state.primary_extents = Some(extents),
                MetadataSource::Mirror => state.mirror_extents = Some(extents),
            }
        }
        Ok(())
    }

    fn resolve_metadata_file_extents(
        &mut self,
        entry: &FileEntry,
        backing_start: u32,
        backing_len: u32,
    ) -> Result<Vec<PhysicalExtent>, UdfError> {
        let mut extents = Vec::new();
        let mut current = entry.allocation.clone();
        let mut hops = 0usize;

        loop {
            let next_aed = match &current {
                FileEntryAllocation::Inline(_) => {
                    return Err(UdfError::InvalidExtent(
                        "metadata file cannot use inline allocation",
                    ));
                }
                FileEntryAllocation::ShortAds(ads) => {
                    let mut cont = None;
                    for ad in ads {
                        if ad.extent_type == ExtentType::NextAllocationExtent {
                            cont = Some((ad.position, ad.length));
                            break;
                        }
                        extents.push(PhysicalExtent {
                            extent_type: ad.extent_type,
                            byte_len: u64::from(ad.length),
                            recorded_len: u64::from(ad.length),
                            start_lbn: ad.position,
                        });
                    }
                    cont
                }
                FileEntryAllocation::LongAds(ads) => {
                    let mut cont = None;
                    for ad in ads {
                        if ad.extent_type == ExtentType::NextAllocationExtent {
                            cont = Some((ad.location.logical_block_number, ad.length));
                            break;
                        }
                        extents.push(PhysicalExtent {
                            extent_type: ad.extent_type,
                            byte_len: u64::from(ad.length),
                            recorded_len: u64::from(ad.length),
                            start_lbn: ad.location.logical_block_number,
                        });
                    }
                    cont
                }
                FileEntryAllocation::ExtendedAds(ads) => {
                    let mut cont = None;
                    for ad in ads {
                        if ad.extent_type == ExtentType::NextAllocationExtent {
                            cont = Some((ad.location.logical_block_number, ad.extent_length));
                            break;
                        }
                        extents.push(PhysicalExtent {
                            extent_type: ad.extent_type,
                            byte_len: u64::from(ad.extent_length),
                            recorded_len: u64::from(ad.recorded_length),
                            start_lbn: ad.location.logical_block_number,
                        });
                    }
                    cont
                }
            };

            let Some((aed_rel_lbn, aed_byte_len)) = next_aed else {
                break;
            };
            hops += 1;
            if hops > MAX_AED_HOPS {
                return Err(UdfError::AedChainLimitExceeded);
            }
            let blocks = (aed_byte_len as usize).div_ceil(SECTOR_SIZE).max(1);
            if blocks > 64 {
                return Err(UdfError::InvalidExtent(
                    "metadata AED extent exceeds 64 logical blocks",
                ));
            }
            let mut aed_buf = Vec::with_capacity(blocks * SECTOR_SIZE);
            for offset in 0..blocks {
                let rel = aed_rel_lbn
                    .checked_add(offset as u32)
                    .filter(|&l| l < backing_len)
                    .ok_or(UdfError::InvalidExtent(
                        "metadata AED exceeds backing partition bounds",
                    ))?;
                let phys_lba = u64::from(backing_start) + u64::from(rel);
                aed_buf.extend_from_slice(&self.reader.read_sector(phys_lba)?);
            }
            let aed = parse_aed(
                &aed_buf,
                entry.ad_type,
                u64::from(backing_start) + u64::from(aed_rel_lbn),
            )?;
            current = aed.allocation;
        }

        if extents.is_empty() {
            return Err(UdfError::InvalidExtent(
                "metadata file contains zero extents",
            ));
        }
        Ok(extents)
    }

    fn with_metadata_failover<T, F>(&mut self, part_ref: u16, mut op: F) -> Result<T, UdfError>
    where
        F: FnMut(&mut Self, MetadataSource) -> Result<T, UdfError>,
    {
        let idx = usize::from(part_ref);
        let meta_info = match self.partitions.get(idx) {
            Some(ResolvedPartition::Metadata(state)) => Some((
                state.prefer_mirror,
                state.map.metadata_mirror_lbn != u32::MAX,
            )),
            _ => None,
        };

        let Some((prefer_mirror, has_mirror)) = meta_info else {
            return op(self, MetadataSource::Primary);
        };

        let first = if prefer_mirror {
            MetadataSource::Mirror
        } else {
            MetadataSource::Primary
        };

        match op(self, first) {
            Ok(value) => Ok(value),
            Err(err) if !err.is_metadata_failover_eligible() => Err(err),
            Err(first_err) => {
                let second = first.other();
                if second == MetadataSource::Mirror && !has_mirror {
                    return Err(first_err);
                }
                match op(self, second) {
                    Ok(value) => {
                        if second == MetadataSource::Mirror {
                            self.metadata_failover_used = true;
                            if let Some(ResolvedPartition::Metadata(state)) =
                                self.partitions.get_mut(idx)
                            {
                                state.prefer_mirror = true;
                            }
                        }
                        Ok(value)
                    }
                    Err(err2) if !err2.is_metadata_failover_eligible() => Err(err2),
                    Err(_) => Err(UdfError::MetadataUnavailable),
                }
            }
        }
    }
}

fn locate_avdp<R: SectorReader>(
    reader: &mut R,
) -> Result<(u64, AnchorVolumeDescriptorPointer), UdfError> {
    let mut candidates = Vec::with_capacity(3);
    candidates.push(AVDP_PRIMARY_LBA);
    if let Some(total) = reader.sector_count() {
        if total > 257 {
            let n_minus_257 = total - 257;
            if n_minus_257 != AVDP_PRIMARY_LBA {
                candidates.push(n_minus_257);
            }
        }
        if total > 0 {
            let n_minus_1 = total - 1;
            if !candidates.contains(&n_minus_1) {
                candidates.push(n_minus_1);
            }
        }
    }

    let mut last_err = UdfError::MissingDescriptor("AVDP");
    for lba in candidates {
        match reader
            .read_sector(lba)
            .and_then(|sec| parse_avdp(&sec, lba))
        {
            Ok(avdp) => return Ok((lba, avdp)),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

fn parse_vds_sequence<R: SectorReader>(
    reader: &mut R,
    initial_extent: ExtentAd,
) -> Result<ParsedVds, UdfError> {
    let mut pvd: Option<PrimaryVolumeDescriptor> = None;
    let mut lvd: Option<LogicalVolumeDescriptor> = None;
    let mut partitions: BTreeMap<u16, PartitionDescriptor> = BTreeMap::new();

    let mut current_extent = initial_extent;
    let mut hops = 0usize;

    loop {
        let sector_count = (current_extent.length / SECTOR_SIZE as u32).min(MAX_VDS_SECTORS);
        if sector_count == 0 {
            break;
        }
        let mut next_extent: Option<ExtentAd> = None;

        for offset in 0..sector_count {
            let lba = u64::from(current_extent.location) + u64::from(offset);
            let sector = reader.read_sector(lba)?;
            let tag = parse_descriptor_tag(&sector, lba)?;

            match tag.tag_id {
                TAG_PVD => {
                    let parsed = parse_pvd(&sector, lba)?;
                    let replace = pvd.as_ref().is_none_or(|prev| {
                        parsed.volume_descriptor_sequence_number
                            >= prev.volume_descriptor_sequence_number
                    });
                    if replace {
                        pvd = Some(parsed);
                    }
                }
                TAG_PD => {
                    let parsed = parse_pd(&sector, lba)?;
                    let replace = partitions.get(&parsed.partition_number).is_none_or(|prev| {
                        parsed.volume_descriptor_sequence_number
                            >= prev.volume_descriptor_sequence_number
                    });
                    if replace {
                        partitions.insert(parsed.partition_number, parsed);
                    }
                }
                TAG_LVD => {
                    let parsed = parse_lvd(&sector, lba)?;
                    let replace = lvd.as_ref().is_none_or(|prev| {
                        parsed.volume_descriptor_sequence_number
                            >= prev.volume_descriptor_sequence_number
                    });
                    if replace {
                        lvd = Some(parsed);
                    }
                }
                TAG_VDP => {
                    let vdp = parse_vdp(&sector, lba)?;
                    next_extent = Some(vdp.next_vds);
                    break;
                }
                TAG_TD => {
                    let _ = parse_td(&sector, lba)?;
                    break;
                }
                _ => {}
            }
        }

        if let Some(ext) = next_extent {
            hops += 1;
            if hops > MAX_VDP_HOPS {
                return Err(UdfError::VdpChainLimitExceeded);
            }
            current_extent = ext;
        } else {
            break;
        }
    }

    let pvd = pvd.ok_or(UdfError::MissingDescriptor("PVD"))?;
    let lvd = lvd.ok_or(UdfError::MissingDescriptor("LVD"))?;
    if partitions.is_empty() {
        return Err(UdfError::MissingDescriptor("PD"));
    }

    Ok(ParsedVds {
        pvd,
        lvd,
        partitions,
    })
}

fn resolve_partitions(
    lvd: &LogicalVolumeDescriptor,
    pds: &BTreeMap<u16, PartitionDescriptor>,
) -> Result<Vec<ResolvedPartition>, UdfError> {
    let mut resolved = Vec::with_capacity(lvd.partition_maps.len());
    for (idx, map) in lvd.partition_maps.iter().enumerate() {
        match map {
            PartitionMap::Physical {
                partition_number, ..
            } => {
                let pd = pds
                    .get(partition_number)
                    .ok_or(UdfError::InvalidPartitionReference(idx as u16))?;
                resolved.push(ResolvedPartition::Physical {
                    start_lba: pd.partition_start_lba,
                    length_sectors: pd.partition_length_sectors,
                });
            }
            PartitionMap::Metadata(meta) => {
                let pd = pds
                    .get(&meta.partition_number)
                    .ok_or(UdfError::InvalidPartitionReference(idx as u16))?;
                resolved.push(ResolvedPartition::Metadata(MetadataPartitionState {
                    backing_start_lba: pd.partition_start_lba,
                    backing_length_sectors: pd.partition_length_sectors,
                    map: *meta,
                    primary_extents: None,
                    mirror_extents: None,
                    prefer_mirror: false,
                }));
            }
            PartitionMap::OtherType2 { .. } | PartitionMap::Unknown { .. } => {
                resolved.push(ResolvedPartition::Unsupported);
            }
        }
    }
    Ok(resolved)
}

fn collect_data_extents(
    alloc: &FileEntryAllocation,
    icb_part_ref: u16,
    out: &mut Vec<DataExtent>,
) -> Result<Option<(LbAddr, u32)>, UdfError> {
    match alloc {
        FileEntryAllocation::Inline(_) => Err(UdfError::InvalidExtent(
            "unexpected inline allocation while collecting extents",
        )),
        FileEntryAllocation::ShortAds(ads) => {
            for ad in ads {
                if ad.extent_type == ExtentType::NextAllocationExtent {
                    return Ok(Some((
                        LbAddr {
                            logical_block_number: ad.position,
                            partition_reference_number: icb_part_ref,
                        },
                        ad.length,
                    )));
                }
                out.push(DataExtent {
                    extent_type: ad.extent_type,
                    byte_len: u64::from(ad.length),
                    recorded_len: u64::from(ad.length),
                    partition_ref: icb_part_ref,
                    start_lbn: ad.position,
                });
            }
            Ok(None)
        }
        FileEntryAllocation::LongAds(ads) => {
            for ad in ads {
                if ad.extent_type == ExtentType::NextAllocationExtent {
                    return Ok(Some((ad.location, ad.length)));
                }
                out.push(DataExtent {
                    extent_type: ad.extent_type,
                    byte_len: u64::from(ad.length),
                    recorded_len: u64::from(ad.length),
                    partition_ref: ad.location.partition_reference_number,
                    start_lbn: ad.location.logical_block_number,
                });
            }
            Ok(None)
        }
        FileEntryAllocation::ExtendedAds(ads) => {
            for ad in ads {
                if ad.extent_type == ExtentType::NextAllocationExtent {
                    return Ok(Some((ad.location, ad.extent_length)));
                }
                out.push(DataExtent {
                    extent_type: ad.extent_type,
                    byte_len: u64::from(ad.extent_length),
                    recorded_len: u64::from(ad.recorded_length),
                    partition_ref: ad.location.partition_reference_number,
                    start_lbn: ad.location.logical_block_number,
                });
            }
            Ok(None)
        }
    }
}

fn find_matching_fid<'a>(
    fids: &'a [FileIdentifierDescriptor],
    component: &str,
) -> Option<&'a FileIdentifierDescriptor> {
    let active = |fid: &&FileIdentifierDescriptor| !fid.is_deleted() && !fid.is_parent();
    if let Some(exact) = fids
        .iter()
        .filter(active)
        .find(|fid| fid.file_id == component)
    {
        return Some(exact);
    }
    if let Some(ascii_ci) = fids
        .iter()
        .filter(active)
        .find(|fid| fid.file_id.eq_ignore_ascii_case(component))
    {
        return Some(ascii_ci);
    }
    let lowered = component.to_lowercase();
    fids.iter()
        .filter(active)
        .find(|fid| fid.file_id.to_lowercase() == lowered)
}
