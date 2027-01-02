//! Pure-Rust read-only UDF 1.02–2.60 optical filesystem reader with
//! Main->Reserve VDS failover and Metadata Partition (`FT=250`) to Mirror
//! (`FT=251`) automatic failover.

#![forbid(unsafe_code)]

pub mod bdmv_source;
pub mod descriptors;
pub mod dvda_source;
pub mod error;
pub mod volume;

pub use bdmv_source::{ChunkRereadPolicy, UdfAacsMetadata, UdfBdmvSource, BAD_DATA_REREAD_DELAYS};
pub use descriptors::{
    decode_cs0_bytes, decode_cs0_dstring, descriptor_tag_checksum, expect_descriptor_tag,
    parse_aed, parse_avdp, parse_descriptor_tag, parse_extended_file_entry, parse_fid,
    parse_fid_stream, parse_file_entry, parse_fsd, parse_icb_entry, parse_lvd, parse_pd, parse_pvd,
    parse_td, parse_vdp, parse_vrs_identifier, udf_crc16, AllocationDescriptorType,
    AllocationExtentDescriptor, AnchorVolumeDescriptorPointer, DescriptorTag, ExtendedAd, ExtentAd,
    ExtentType, FileEntry, FileEntryAllocation, FileIdentifierDescriptor, FileSetDescriptor,
    LbAddr, LogicalVolumeDescriptor, LongAd, MetadataPartitionMap, PartitionDescriptor,
    PartitionMap, PrimaryVolumeDescriptor, ShortAd, TerminatingDescriptor, VolumeDescriptorPointer,
    AD_TYPE_EXTENDED, AD_TYPE_INLINE, AD_TYPE_LONG, AD_TYPE_SHORT, AVDP_PRIMARY_LBA,
    FID_CHAR_DELETED, FID_CHAR_DIRECTORY, FID_CHAR_HIDDEN, FID_CHAR_METADATA, FID_CHAR_PARENT,
    ICB_FT_DIRECTORY, ICB_FT_FILE, ICB_FT_METADATA_BITMAP, ICB_FT_METADATA_MAIN,
    ICB_FT_METADATA_MIRROR, ICB_FT_SYMLINK, SECTOR_SIZE, TAG_AED, TAG_AVDP, TAG_EFE, TAG_FE,
    TAG_FID, TAG_FSD, TAG_IE, TAG_IUVD, TAG_LVD, TAG_LVID, TAG_PD, TAG_PVD, TAG_TD, TAG_TE,
    TAG_USD, TAG_VDP,
};
pub use dvda_source::{UdfDvdaSource, DEFAULT_AOB_CHUNK_SECTORS};
pub use error::UdfError;
pub use volume::{
    ChunkRereadAction, FileSectorReader, SectorReader, SliceSectorReader, TransportSectorReader,
    UdfDirEntry, UdfFileMeta, UdfVolume, DEFAULT_RAW_DEVICE_MAX_CHUNK_SECTORS,
};
