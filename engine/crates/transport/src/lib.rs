//! Unprivileged optical transport contracts, per-drive mutual-exclusion leases,
//! OS transfer-limit clamping, 6-stage scratched-disc recovery, and rip coordination.

#![deny(unsafe_code)]

pub mod coordinator;
pub mod io_contract;
pub mod lease;
pub mod ledger;
pub mod limits;
#[allow(unsafe_code)]
mod platform;
pub mod read_profile;
pub mod recovery;

pub use coordinator::{
    probe_publication_mode, publish_file_no_clobber, CancelFlag, CoordinatorError, MountBudget,
    PartialFileGuard, PublicationMode, RipCoordinator, RipJobGuard, SpaceReservationGuard,
    StorageError, StorageReservationTracker, DEFAULT_HEADROOM_BYTES, DEFAULT_MAX_CONCURRENT_RIPS,
};
pub use io_contract::{
    validate_transfer_length, OpticalReadTransport, RawReadOutcome, ReadFlags, SenseCode,
    SpeedPreset, TransportError,
};
pub use lease::{
    resolve_platform_drive_key, DriveKey, DriveLeaseGuard, DriveLeaseRegistry, LeaseError,
    LeaseKind,
};
pub use ledger::{CombinedReservationGuard, SpaceLedger, VolumeReservationRequest};
pub use limits::{
    clamp_linux_transfer, clamp_linux_transfer_with_segments, clamp_macos_transfer,
    clamp_windows_transfer, decode_wdk_ioctl_access, parse_max_hw_sectors_kb, round_down_to_sector,
    AdapterLimits, DaClaimOutcome, DaUnmountOutcome, ExclusiveAccessOutcome, LimitsError,
    MacOsAcquireError, MacOsAcquirePlan, MacOsAcquireStep, WdkIoctlAccess, DA_RETURN_BUSY,
    DA_RETURN_EXCLUSIVE_ACCESS, DA_RETURN_NOT_PERMITTED, DA_RETURN_NOT_PRIVILEGED,
    IOCTL_CDROM_SET_SPEED, IOCTL_SCSI_PASS_THROUGH_DIRECT, IOCTL_STORAGE_CHECK_VERIFY2,
    IOCTL_STORAGE_QUERY_PROPERTY, IO_RETURN_BUSY, IO_RETURN_EXCLUSIVE_ACCESS, LINUX_UDEV_RULE,
    MACOS_MAX_TRANSFER_BYTES, MACOS_MIN_TRANSFER_BYTES, OPTICAL_SECTOR_BYTES,
};
pub use platform::{
    drop_page_cache_range, match_macos_mountpoint_in_table, open_raw_device_readonly,
    open_unbuffered_read, probe_device_size_bytes, probe_filesystem_space, FilesystemSpace,
};
#[cfg(target_os = "macos")]
pub use platform::{list_macos_mounts, resolve_macos_mountpoint};
pub use read_profile::{ReadCommand, ReadProfile, ReadProfileError, MAX_READ_PROFILE_FILE_BYTES};
pub use recovery::{
    BlockIntegrityVerifier, Crc32SectorVerifier, DamageCause, DamageMap, DamageRange, ExtentRange,
    NoopIntegrityVerifier, PersistentRetry, RecoveredRead, RecoveringReader, RecoveryConfig,
    RecoveryError, RecoveryMode, RecoveryStats, BD_ECC_BLOCK_SECTORS, DEFAULT_CHUNK_SECTORS,
    DEFAULT_MAX_RESETS, DEFAULT_MAX_RETRIES, DVD_ECC_BLOCK_SECTORS, MIN_DISPLACEMENT_SEEK_SECTORS,
};
