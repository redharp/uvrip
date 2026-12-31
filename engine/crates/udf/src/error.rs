//! Error types for the pure-Rust UDF 1.02–2.60 filesystem reader.

use thiserror::Error;
use uvrip_transport::RecoveryError;

/// Errors returned while opening, traversing, or reading a UDF volume.
#[derive(Debug, Error)]
pub enum UdfError {
    /// Sector read failure from an abstract [`crate::SectorReader`].
    #[error("sector read failed at LBA {lba}: {reason}")]
    SectorRead { lba: u64, reason: String },

    /// Requested LBA lies past the end of the image or partition.
    #[error("LBA {lba} is out of bounds (sector count: {sector_count})")]
    OutOfBounds { lba: u64, sector_count: u64 },

    /// Standard filesystem I/O error on an image file reader.
    #[error("I/O error reading UDF image (lba={lba:?}): {source}")]
    Io {
        lba: Option<u64>,
        #[source]
        source: std::io::Error,
    },

    /// Optical recovery transport error from [`uvrip_transport::RecoveringReader`].
    #[error("optical transport error at LBA {lba}: {source}")]
    Transport {
        lba: u64,
        #[source]
        source: RecoveryError,
    },

    /// Descriptor tag checksum, CRC-ITU-T, or structural bounds check failed.
    #[error("corrupt UDF descriptor at location {location}: {reason}")]
    CorruptDescriptor { location: u64, reason: &'static str },

    /// Valid descriptor tag did not match the expected ECMA-167 Tag ID.
    #[error(
        "unexpected UDF descriptor tag at location {location}: expected {expected}, got {actual}"
    )]
    InvalidDescriptorTag {
        location: u64,
        expected: u16,
        actual: u16,
    },

    /// File Entry / Extended File Entry carried an unexpected ICB file type.
    #[error("unexpected ICB file type at location {location}: expected {expected}, got {actual}")]
    UnexpectedFileType {
        location: u64,
        expected: u8,
        actual: u8,
    },

    /// Invalid OSTA CS0 `dstring` or `dcharacters` encoding.
    #[error("invalid OSTA CS0 string: {0}")]
    InvalidCs0String(&'static str),

    /// Required volume or filesystem descriptor was absent.
    #[error("missing required UDF descriptor: {0}")]
    MissingDescriptor(&'static str),

    /// Logical volume uses a logical block size other than 2048 bytes.
    #[error("unsupported UDF logical block size: {0} bytes (expected 2048)")]
    UnsupportedBlockSize(u32),

    /// Unsupported ICB allocation descriptor type (`icb_flags & 0x07`).
    #[error("unsupported ICB allocation descriptor type: {0}")]
    UnsupportedAllocationDescriptorType(u16),

    /// Partition reference number did not match any LVD partition map or backing PD.
    #[error("invalid UDF partition reference number: {0}")]
    InvalidPartitionReference(u16),

    /// Allocation extent offset or length exceeded partition or image bounds.
    #[error("invalid UDF allocation extent: {0}")]
    InvalidExtent(&'static str),

    /// Neither Main VDS nor Reserve VDS produced a valid descriptor set.
    #[error("both Main VDS and Reserve VDS failed validation")]
    VdsUnavailable,

    /// Neither Primary Metadata (`FT=250`) nor Metadata Mirror (`FT=251`) succeeded.
    #[error("both Metadata Partition (FT=250) and Metadata Mirror (FT=251) failed")]
    MetadataUnavailable,

    /// Requested path did not exist in the UDF directory tree.
    #[error("path not found in UDF volume: {0}")]
    FileNotFound(String),

    /// Expected a directory while traversing or listing a path, found a regular file.
    #[error("path is not a directory: {0}")]
    NotADirectory(String),

    /// Expected a regular file when reading bytes, found a directory.
    #[error("path is a directory: {0}")]
    IsADirectory(String),

    /// Allocation Extent Descriptor (Tag 258) continuation chain exceeded safety limit.
    #[error("Allocation Extent Descriptor (Tag 258) chain exceeded safety limit")]
    AedChainLimitExceeded,

    /// Volume Descriptor Pointer (Tag 3) continuation chain exceeded safety limit.
    #[error("Volume Descriptor Pointer (Tag 3) chain exceeded safety limit")]
    VdpChainLimitExceeded,
}

impl UdfError {
    /// Returns `true` when this error is a fatal transport failure (drive lost,
    /// cancellation, identity change, reset limit exceeded, etc.) that must
    /// propagate verbatim rather than triggering fallback probes or being
    /// replaced by a generic descriptor error.
    #[must_use]
    pub const fn is_fatal_transport(&self) -> bool {
        matches!(
            self,
            Self::Transport {
                source: RecoveryError::Transport { .. },
                ..
            }
        )
    }

    /// Returns `true` when this error indicates a localized media or descriptor
    /// failure that can be retried transparently against the Metadata Mirror (`FT=251`).
    ///
    /// Logical lookup errors (`FileNotFound`, `NotADirectory`, `IsADirectory`)
    /// and all fatal transport errors (`RecoveryError::Transport { .. }`) are
    /// never masked by mirror failover.
    #[must_use]
    pub const fn is_metadata_failover_eligible(&self) -> bool {
        match self {
            Self::SectorRead { .. }
            | Self::OutOfBounds { .. }
            | Self::Io { .. }
            | Self::CorruptDescriptor { .. }
            | Self::InvalidDescriptorTag { .. }
            | Self::UnexpectedFileType { .. }
            | Self::InvalidCs0String(_)
            | Self::InvalidExtent(_)
            | Self::UnsupportedAllocationDescriptorType(_)
            | Self::AedChainLimitExceeded => true,
            Self::Transport { source, .. } => {
                matches!(source, RecoveryError::UnrecoverableSector { .. })
            }
            Self::MissingDescriptor(_)
            | Self::UnsupportedBlockSize(_)
            | Self::InvalidPartitionReference(_)
            | Self::VdsUnavailable
            | Self::MetadataUnavailable
            | Self::FileNotFound(_)
            | Self::NotADirectory(_)
            | Self::IsADirectory(_)
            | Self::VdpChainLimitExceeded => false,
        }
    }
}
