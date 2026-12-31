//! OS optical transfer-limit clamping, WDK non-admin IOCTL constants, Linux
//! sysfs/udev helpers, and the macOS `DiskArbitration` acquire state machine.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Standard optical user-data sector size (2048 bytes).
pub const OPTICAL_SECTOR_BYTES: usize = 2048;

/// Standard 4 KiB page size used in Windows `MaximumPhysicalPages` accounting.
pub const WINDOWS_PAGE_BYTES: usize = 4096;

/// Default maximum transfer cap for Windows and Linux bulk optical reads (256 KiB).
pub const DEFAULT_TRANSFER_CAP_BYTES: usize = 256 * 1024;

/// Historical minimum reference transfer size for macOS `SCSITask` reads (64 KiB).
///
/// [`clamp_macos_transfer`] clamps downward only so controllers reporting a smaller
/// hardware limit (e.g. 32 KiB) are never overrun.
pub const MACOS_MIN_TRANSFER_BYTES: usize = 64 * 1024;

/// Maximum clamped transfer size for macOS `SCSITask` reads (512 KiB).
pub const MACOS_MAX_TRANSFER_BYTES: usize = 512 * 1024;

/// Verified WDK `IOCTL_STORAGE_QUERY_PROPERTY` (`FILE_ANY_ACCESS`).
pub const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;

/// Verified WDK `IOCTL_STORAGE_CHECK_VERIFY2` (`FILE_ANY_ACCESS`).
pub const IOCTL_STORAGE_CHECK_VERIFY2: u32 = 0x002D_0800;

/// Verified WDK `IOCTL_CDROM_SET_SPEED` (`FILE_READ_ACCESS`).
pub const IOCTL_CDROM_SET_SPEED: u32 = 0x0002_4060;

/// Verified WDK `IOCTL_SCSI_PASS_THROUGH_DIRECT` (`FILE_READ_ACCESS | FILE_WRITE_ACCESS`).
pub const IOCTL_SCSI_PASS_THROUGH_DIRECT: u32 = 0x0004_D014;

/// Linux udev rules granting console-user `uaccess` on optical `sr*` and `sg*`
/// devices (`TYPE_ROM == 5`) without root or SUID helpers.
pub const LINUX_UDEV_RULE: &str = "\
SUBSYSTEM==\"block\", KERNEL==\"sr[0-9]*\", ATTRS{type}==\"5\", TAG+=\"uaccess\"\n\
SUBSYSTEM==\"scsi_generic\", KERNEL==\"sg[0-9]*\", ATTRS{type}==\"5\", TAG+=\"uaccess\"\n";

/// macOS `DiskArbitration` `kDAReturnBusy`.
pub const DA_RETURN_BUSY: u32 = 0xF8DA_0002;

/// macOS `DiskArbitration` `kDAReturnExclusiveAccess`.
pub const DA_RETURN_EXCLUSIVE_ACCESS: u32 = 0xF8DA_0004;

/// macOS `DiskArbitration` `kDAReturnNotPermitted`.
pub const DA_RETURN_NOT_PERMITTED: u32 = 0xF8DA_0008;

/// macOS `DiskArbitration` `kDAReturnNotPrivileged`.
pub const DA_RETURN_NOT_PRIVILEGED: u32 = 0xF8DA_0009;

/// macOS `IOKit` `kIOReturnExclusiveAccess` transient busy code.
pub const IO_RETURN_EXCLUSIVE_ACCESS: u32 = 0xE000_02C5;

/// macOS `IOKit` `kIOReturnBusy` transient busy code.
pub const IO_RETURN_BUSY: u32 = 0xE000_02D5;

/// Default timeout for `DADiskUnmount` (10 seconds).
pub const MACOS_UNMOUNT_TIMEOUT_MS: u64 = 10_000;

/// Backoff between `ObtainExclusiveAccess` retries (150 ms).
pub const MACOS_EXCLUSIVE_RETRY_BACKOFF_MS: u64 = 150;

/// Maximum retry count after the initial `ObtainExclusiveAccess` attempt.
pub const MACOS_EXCLUSIVE_MAX_RETRIES: u8 = 6;

/// Errors returned while parsing or validating OS transport limits.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LimitsError {
    /// Sysfs `max_hw_sectors_kb` file was empty, malformed, or zero.
    #[error("invalid Linux max_hw_sectors_kb value: {0:?}")]
    InvalidSysfsValue(String),
    /// Clamped transfer budget could not fit even a single 2048-byte sector.
    #[error("clamped transfer size {clamped_bytes} B is smaller than one 2048 B optical sector")]
    BelowSingleSector { clamped_bytes: usize },
}

/// Required Windows handle access decoded from `CTL_CODE` bits `[15:14]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WdkIoctlAccess {
    /// `FILE_ANY_ACCESS` (0) — works with `FILE_READ_ATTRIBUTES`.
    AnyAccess,
    /// `FILE_READ_ACCESS` (1) — works on unprivileged `GENERIC_READ` handles.
    ReadAccess,
    /// `FILE_WRITE_ACCESS` (2).
    WriteAccess,
    /// `FILE_READ_ACCESS | FILE_WRITE_ACCESS` (3) — fails with `ERROR_ACCESS_DENIED`
    /// on `GENERIC_READ`-only handles.
    ReadWriteAccess,
}

/// Decodes the Windows `CTL_CODE` required access bits `[15:14]`.
#[must_use]
pub const fn decode_wdk_ioctl_access(ioctl: u32) -> WdkIoctlAccess {
    match (ioctl >> 14) & 0x03 {
        0 => WdkIoctlAccess::AnyAccess,
        1 => WdkIoctlAccess::ReadAccess,
        2 => WdkIoctlAccess::WriteAccess,
        _ => WdkIoctlAccess::ReadWriteAccess,
    }
}

/// Rounds `bytes` down to an exact multiple of [`OPTICAL_SECTOR_BYTES`] (2048 B).
#[must_use]
pub const fn round_down_to_sector(bytes: usize) -> usize {
    (bytes / OPTICAL_SECTOR_BYTES) * OPTICAL_SECTOR_BYTES
}

#[must_use]
const fn min_usize(a: usize, b: usize) -> usize {
    if a < b {
        a
    } else {
        b
    }
}

/// Clamps a Windows optical transfer size against `STORAGE_ADAPTER_DESCRIPTOR`
/// properties and `cap_bytes`, rounding down to 2048-byte sector multiples.
///
/// Enforces `min(cap_bytes, max_transfer_bytes, max_physical_pages.saturating_sub(1) * 4096)`
/// because an unaligned transfer of `N` pages can span `N + 1` physical pages
/// (so 128 KiB requires at least 33 physical pages; 32 pages clamps to 124 KiB).
#[must_use]
pub const fn clamp_windows_transfer(
    max_transfer_bytes: usize,
    max_physical_pages: usize,
    cap_bytes: usize,
) -> usize {
    let page_budget = max_physical_pages
        .saturating_sub(1)
        .saturating_mul(WINDOWS_PAGE_BYTES);
    let raw = min_usize(cap_bytes, min_usize(max_transfer_bytes, page_budget));
    round_down_to_sector(raw)
}

/// Clamps a macOS `SCSITask` transfer size using the multi-segment formula:
/// `min(MACOS_MAX_TRANSFER_BYTES, max_byte_count_read, max_seg_count_read.saturating_sub(1) * min(page_size, max_seg_byte_count_read))`,
/// reserving one scatter-gather segment for unaligned heap buffers, clamping
/// downward only (never overrunning a smaller controller limit), and rounding
/// down to 2048-byte sector multiples.
#[must_use]
pub const fn clamp_macos_transfer(
    max_byte_count_read: usize,
    max_seg_count_read: usize,
    max_seg_byte_count_read: usize,
    page_size: usize,
) -> usize {
    let per_segment = min_usize(page_size, max_seg_byte_count_read);
    let segment_budget = max_seg_count_read
        .saturating_sub(1)
        .saturating_mul(per_segment);
    let raw = min_usize(max_byte_count_read, segment_budget);
    let bounded = min_usize(raw, MACOS_MAX_TRANSFER_BYTES);
    round_down_to_sector(bounded)
}

/// Clamps a Linux block/SG optical transfer size against sysfs
/// `queue/max_hw_sectors_kb` and `cap_bytes`, rounding down to 2048-byte sectors.
#[must_use]
pub const fn clamp_linux_transfer(max_hw_sectors_kb: usize, cap_bytes: usize) -> usize {
    let hw_bytes = max_hw_sectors_kb.saturating_mul(1024);
    round_down_to_sector(min_usize(cap_bytes, hw_bytes))
}

/// Clamps a Linux block/SG optical transfer size against sysfs
/// `queue/max_hw_sectors_kb`, `queue/max_segments` (reserving one scatter-gather
/// segment for unaligned host buffers), host `page_size`, and `cap_bytes`,
/// rounding down to 2048-byte sectors.
#[must_use]
pub const fn clamp_linux_transfer_with_segments(
    max_hw_sectors_kb: usize,
    max_segments: usize,
    page_size: usize,
    cap_bytes: usize,
) -> usize {
    let hw_bytes = max_hw_sectors_kb.saturating_mul(1024);
    let segment_budget = max_segments.saturating_sub(1).saturating_mul(page_size);
    let raw = min_usize(cap_bytes, min_usize(hw_bytes, segment_budget));
    round_down_to_sector(raw)
}

/// Parses Linux `/sys/block/sr*/queue/max_hw_sectors_kb` text.
pub fn parse_max_hw_sectors_kb(raw: &str) -> Result<usize, LimitsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LimitsError::InvalidSysfsValue(raw.to_owned()));
    }
    let parsed = trimmed
        .parse::<usize>()
        .map_err(|_| LimitsError::InvalidSysfsValue(raw.to_owned()))?;
    if parsed == 0 {
        return Err(LimitsError::InvalidSysfsValue(raw.to_owned()));
    }
    Ok(parsed)
}

/// Validated per-adapter optical transfer parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterLimits {
    /// Clamped maximum transfer size in bytes (always a non-zero multiple of 2048).
    pub max_transfer_bytes: usize,
    /// Clamped maximum transfer size in 2048-byte optical sectors.
    pub max_sectors: u32,
    /// Required host buffer alignment in bytes.
    pub alignment_bytes: usize,
}

impl AdapterLimits {
    /// Builds validated [`AdapterLimits`] from clamped transfer bytes and alignment.
    pub fn from_clamped_bytes(
        clamped_bytes: usize,
        alignment_bytes: usize,
    ) -> Result<Self, LimitsError> {
        let sector_aligned = round_down_to_sector(clamped_bytes);
        if sector_aligned < OPTICAL_SECTOR_BYTES {
            return Err(LimitsError::BelowSingleSector {
                clamped_bytes: sector_aligned,
            });
        }
        Ok(Self {
            max_transfer_bytes: sector_aligned,
            max_sectors: (sector_aligned / OPTICAL_SECTOR_BYTES) as u32,
            alignment_bytes: alignment_bytes.max(OPTICAL_SECTOR_BYTES),
        })
    }

    /// Builds Windows [`AdapterLimits`] using [`clamp_windows_transfer`].
    pub fn for_windows(
        max_transfer_bytes: usize,
        max_physical_pages: usize,
        cap_bytes: usize,
    ) -> Result<Self, LimitsError> {
        let clamped = clamp_windows_transfer(max_transfer_bytes, max_physical_pages, cap_bytes);
        Self::from_clamped_bytes(clamped, WINDOWS_PAGE_BYTES)
    }

    /// Builds macOS [`AdapterLimits`] using [`clamp_macos_transfer`].
    pub fn for_macos(
        max_byte_count_read: usize,
        max_seg_count_read: usize,
        max_seg_byte_count_read: usize,
        page_size: usize,
    ) -> Result<Self, LimitsError> {
        let clamped = clamp_macos_transfer(
            max_byte_count_read,
            max_seg_count_read,
            max_seg_byte_count_read,
            page_size,
        );
        Self::from_clamped_bytes(clamped, page_size.max(WINDOWS_PAGE_BYTES))
    }

    /// Builds Linux [`AdapterLimits`] using [`clamp_linux_transfer`].
    pub fn for_linux(max_hw_sectors_kb: usize, cap_bytes: usize) -> Result<Self, LimitsError> {
        let clamped = clamp_linux_transfer(max_hw_sectors_kb, cap_bytes);
        Self::from_clamped_bytes(clamped, WINDOWS_PAGE_BYTES)
    }

    /// Builds Linux [`AdapterLimits`] using [`clamp_linux_transfer_with_segments`].
    pub fn for_linux_with_segments(
        max_hw_sectors_kb: usize,
        max_segments: usize,
        page_size: usize,
        cap_bytes: usize,
    ) -> Result<Self, LimitsError> {
        let clamped = clamp_linux_transfer_with_segments(
            max_hw_sectors_kb,
            max_segments,
            page_size,
            cap_bytes,
        );
        Self::from_clamped_bytes(clamped, page_size.max(WINDOWS_PAGE_BYTES))
    }

    /// Parses Linux sysfs `max_hw_sectors_kb` and builds [`AdapterLimits`].
    pub fn for_linux_sysfs(raw_sysfs: &str, cap_bytes: usize) -> Result<Self, LimitsError> {
        let kb = parse_max_hw_sectors_kb(raw_sysfs)?;
        Self::for_linux(kb, cap_bytes)
    }
}

/// Outcome reported by macOS `DADiskUnmount`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaUnmountOutcome {
    /// Whole disc unmounted cleanly.
    Unmounted,
    /// Volume is busy (`kDAReturnBusy` / `kDAReturnExclusiveAccess`); must surface
    /// cleanly without force-unmount.
    Busy,
    /// Other `DiskArbitration` status code.
    Failed(u32),
}

impl DaUnmountOutcome {
    /// Classifies a raw macOS `DAReturn` unmount status code.
    #[must_use]
    pub const fn from_status(status: u32) -> Self {
        match status {
            0 => Self::Unmounted,
            DA_RETURN_BUSY | DA_RETURN_EXCLUSIVE_ACCESS => Self::Busy,
            code => Self::Failed(code),
        }
    }
}

/// Outcome reported by best-effort macOS `DADiskClaim`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaClaimOutcome {
    /// Disc claimed until exclusive `SCSITask` access is established.
    Claimed,
    /// Standard console user received `kDAReturnNotPrivileged` (`0xF8DA_0009`) or
    /// `kDAReturnNotPermitted` (`0xF8DA_0008`); continue immediately to
    /// `ObtainExclusiveAccess`.
    NotPrivileged,
    /// Another process holds a `DiskArbitration` claim (`kDAReturnBusy` or
    /// `kDAReturnExclusiveAccess`).
    Busy,
    /// Unexpected `DiskArbitration` failure status.
    Failed(u32),
}

impl DaClaimOutcome {
    /// Classifies a raw macOS `DAReturn` claim status code.
    #[must_use]
    pub const fn from_status(status: u32) -> Self {
        match status {
            0 => Self::Claimed,
            DA_RETURN_BUSY | DA_RETURN_EXCLUSIVE_ACCESS => Self::Busy,
            DA_RETURN_NOT_PRIVILEGED | DA_RETURN_NOT_PERMITTED => Self::NotPrivileged,
            code => Self::Failed(code),
        }
    }
}

/// Outcome reported by macOS `SCSITaskDeviceInterface::ObtainExclusiveAccess`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExclusiveAccessOutcome {
    /// Exclusive `SCSITask` access acquired; in-kernel logical unit drivers quiesced.
    Acquired,
    /// Transient `kIOReturnExclusiveAccess` (`0xE000_02C5`) or `kIOReturnBusy`
    /// (`0xE000_02D5`); eligible for bounded retry.
    BusyTransient,
    /// Non-retryable `IOKit` status code.
    Failed(u32),
}

impl ExclusiveAccessOutcome {
    /// Classifies a raw macOS `IOReturn` status code from `ObtainExclusiveAccess`.
    #[must_use]
    pub const fn from_status(status: u32) -> Self {
        match status {
            0 => Self::Acquired,
            IO_RETURN_EXCLUSIVE_ACCESS | IO_RETURN_BUSY => Self::BusyTransient,
            code => Self::Failed(code),
        }
    }
}

/// Terminal error from [`MacOsAcquirePlan`].
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MacOsAcquireError {
    /// `DADiskUnmount` reported `kDAReturnBusy`; never escalates automatically to force unmount.
    #[error("macOS DiskArbitration unmount failed: volume busy (0xF8DA0002)")]
    UnmountBusy,
    /// `DADiskUnmount` failed with an unexpected status code.
    #[error("macOS DiskArbitration unmount failed with status {status:#010x}")]
    UnmountFailed { status: u32 },
    /// `DADiskClaim` reported `kDAReturnBusy`.
    #[error("macOS DiskArbitration claim failed: disc busy (0xF8DA0002)")]
    ClaimBusy,
    /// `DADiskClaim` failed with a non-`NotPrivileged` status code.
    #[error("macOS DiskArbitration claim failed with status {status:#010x}")]
    ClaimFailed { status: u32 },
    /// `ObtainExclusiveAccess` stayed transiently busy across all retries.
    #[error("macOS ObtainExclusiveAccess remained busy after {attempts} attempts")]
    ExclusiveAccessExhausted { attempts: u8 },
    /// `ObtainExclusiveAccess` failed with a non-retryable `IOKit` status code.
    #[error("macOS ObtainExclusiveAccess failed with status {status:#010x}")]
    ExclusiveAccessFailed { status: u32 },
    /// Caller delivered an outcome that did not match the current state.
    #[error("invalid macOS acquire state transition")]
    InvalidTransition,
}

/// Next action requested by [`MacOsAcquirePlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MacOsAcquireStep {
    /// Call `DADiskUnmount` with `kDADiskUnmountOptionWhole` (never force).
    UnmountWhole { timeout_ms: u64, force: bool },
    /// Call best-effort `DADiskClaim` (continues on `NotPrivileged`).
    ClaimBestEffort,
    /// Call `ObtainExclusiveAccess` (with optional retry backoff before attempts > 0).
    ObtainExclusiveAccess { attempt: u8, backoff_ms: u64 },
    /// Exclusive `SCSITask` access acquired.
    Acquired {
        claimed: bool,
        claim_skipped_not_privileged: bool,
        exclusive_attempts: u8,
    },
    /// Acquisition terminated with an error.
    Failed(MacOsAcquireError),
}

/// Deterministic macOS `DiskArbitration` unmount -> best-effort claim ->
/// `ObtainExclusiveAccess` (6x retry) state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacOsAcquirePlan {
    step: MacOsAcquireStep,
    claimed: bool,
    claim_skipped_not_privileged: bool,
    exclusive_retries_remaining: u8,
    exclusive_attempts: u8,
}

impl MacOsAcquirePlan {
    /// Creates a new acquire plan.
    ///
    /// When `has_whole_media` is `false` (empty tray), `DiskArbitration` steps
    /// are skipped and acquisition starts directly at `ObtainExclusiveAccess`.
    #[must_use]
    pub const fn new(has_whole_media: bool) -> Self {
        let initial_step = if has_whole_media {
            MacOsAcquireStep::UnmountWhole {
                timeout_ms: MACOS_UNMOUNT_TIMEOUT_MS,
                force: false,
            }
        } else {
            MacOsAcquireStep::ObtainExclusiveAccess {
                attempt: 0,
                backoff_ms: 0,
            }
        };

        Self {
            step: initial_step,
            claimed: false,
            claim_skipped_not_privileged: false,
            exclusive_retries_remaining: MACOS_EXCLUSIVE_MAX_RETRIES,
            exclusive_attempts: 0,
        }
    }

    /// Returns the next required step or terminal state.
    #[must_use]
    pub const fn next_step(&self) -> MacOsAcquireStep {
        self.step
    }

    /// Returns `true` once exclusive access has been acquired.
    #[must_use]
    pub const fn is_acquired(&self) -> bool {
        matches!(self.step, MacOsAcquireStep::Acquired { .. })
    }

    /// Returns `true` if `DADiskClaim` succeeded before exclusive access.
    #[must_use]
    pub const fn was_claimed(&self) -> bool {
        self.claimed
    }

    /// Returns `true` if `DADiskClaim` returned `NotPrivileged` and fell through cleanly.
    #[must_use]
    pub const fn claim_skipped_not_privileged(&self) -> bool {
        self.claim_skipped_not_privileged
    }

    /// Advances the state machine with the outcome of `DADiskUnmount`.
    pub fn on_unmount(
        &mut self,
        outcome: DaUnmountOutcome,
    ) -> Result<MacOsAcquireStep, MacOsAcquireError> {
        if !matches!(self.step, MacOsAcquireStep::UnmountWhole { .. }) {
            return Err(MacOsAcquireError::InvalidTransition);
        }

        match outcome {
            DaUnmountOutcome::Unmounted => {
                self.step = MacOsAcquireStep::ClaimBestEffort;
                Ok(self.step)
            }
            DaUnmountOutcome::Busy
            | DaUnmountOutcome::Failed(DA_RETURN_BUSY | DA_RETURN_EXCLUSIVE_ACCESS) => {
                let err = MacOsAcquireError::UnmountBusy;
                self.step = MacOsAcquireStep::Failed(err);
                Err(err)
            }
            DaUnmountOutcome::Failed(status) => {
                let err = MacOsAcquireError::UnmountFailed { status };
                self.step = MacOsAcquireStep::Failed(err);
                Err(err)
            }
        }
    }

    /// Advances the state machine with the outcome of best-effort `DADiskClaim`.
    ///
    /// [`DaClaimOutcome::NotPrivileged`] (including `kDAReturnNotPrivileged` and
    /// `kDAReturnNotPermitted`) is intentionally treated as non-fatal and
    /// transitions straight to `ObtainExclusiveAccess`.
    pub fn on_claim(
        &mut self,
        outcome: DaClaimOutcome,
    ) -> Result<MacOsAcquireStep, MacOsAcquireError> {
        if !matches!(self.step, MacOsAcquireStep::ClaimBestEffort) {
            return Err(MacOsAcquireError::InvalidTransition);
        }

        match outcome {
            DaClaimOutcome::Claimed => {
                self.claimed = true;
                self.step = MacOsAcquireStep::ObtainExclusiveAccess {
                    attempt: 0,
                    backoff_ms: 0,
                };
                Ok(self.step)
            }
            DaClaimOutcome::NotPrivileged
            | DaClaimOutcome::Failed(DA_RETURN_NOT_PRIVILEGED | DA_RETURN_NOT_PERMITTED) => {
                self.claimed = false;
                self.claim_skipped_not_privileged = true;
                self.step = MacOsAcquireStep::ObtainExclusiveAccess {
                    attempt: 0,
                    backoff_ms: 0,
                };
                Ok(self.step)
            }
            DaClaimOutcome::Busy
            | DaClaimOutcome::Failed(DA_RETURN_BUSY | DA_RETURN_EXCLUSIVE_ACCESS) => {
                let err = MacOsAcquireError::ClaimBusy;
                self.step = MacOsAcquireStep::Failed(err);
                Err(err)
            }
            DaClaimOutcome::Failed(status) => {
                let err = MacOsAcquireError::ClaimFailed { status };
                self.step = MacOsAcquireStep::Failed(err);
                Err(err)
            }
        }
    }

    /// Advances the state machine with the outcome of `ObtainExclusiveAccess`.
    pub fn on_exclusive_access(
        &mut self,
        outcome: ExclusiveAccessOutcome,
    ) -> Result<MacOsAcquireStep, MacOsAcquireError> {
        if !matches!(self.step, MacOsAcquireStep::ObtainExclusiveAccess { .. }) {
            return Err(MacOsAcquireError::InvalidTransition);
        }

        self.exclusive_attempts = self.exclusive_attempts.saturating_add(1);

        match outcome {
            ExclusiveAccessOutcome::Acquired => {
                self.step = MacOsAcquireStep::Acquired {
                    claimed: self.claimed,
                    claim_skipped_not_privileged: self.claim_skipped_not_privileged,
                    exclusive_attempts: self.exclusive_attempts,
                };
                Ok(self.step)
            }
            ExclusiveAccessOutcome::BusyTransient
            | ExclusiveAccessOutcome::Failed(IO_RETURN_EXCLUSIVE_ACCESS | IO_RETURN_BUSY) => {
                if self.exclusive_retries_remaining > 0 {
                    self.exclusive_retries_remaining -= 1;
                    self.step = MacOsAcquireStep::ObtainExclusiveAccess {
                        attempt: self.exclusive_attempts,
                        backoff_ms: MACOS_EXCLUSIVE_RETRY_BACKOFF_MS,
                    };
                    Ok(self.step)
                } else {
                    let err = MacOsAcquireError::ExclusiveAccessExhausted {
                        attempts: self.exclusive_attempts,
                    };
                    self.step = MacOsAcquireStep::Failed(err);
                    Err(err)
                }
            }
            ExclusiveAccessOutcome::Failed(status) => {
                let err = MacOsAcquireError::ExclusiveAccessFailed { status };
                self.step = MacOsAcquireStep::Failed(err);
                Err(err)
            }
        }
    }
}
