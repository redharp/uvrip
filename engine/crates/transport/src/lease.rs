//! Per-drive mutual-exclusion leases preventing flash and rip sessions from
//! contending on the same physical optical drive while allowing concurrent
//! operations on distinct drives.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical cross-platform physical identity for an optical drive.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DriveKey {
    /// Windows Plug-and-Play device instance ID.
    WindowsPnp { instance_id: String },
    /// macOS `IORegistry` entry ID (`IORegistryEntryGetRegistryEntryID`).
    MacOsRegistry { registry_id: u64 },
    /// Linux SCSI generic device number and kernel `diskseq`.
    LinuxDevice {
        generic_dev_num: u64,
        disk_sequence: u64,
    },
    /// Fallback canonical device path when platform identity is unavailable.
    GenericPath(String),
}

impl fmt::Display for DriveKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WindowsPnp { instance_id } => write!(f, "win-pnp:{instance_id}"),
            Self::MacOsRegistry { registry_id } => write!(f, "macos-reg:{registry_id:#x}"),
            Self::LinuxDevice {
                generic_dev_num,
                disk_sequence,
            } => write!(f, "linux-dev:{generic_dev_num}:seq={disk_sequence}"),
            Self::GenericPath(path) => write!(f, "path:{path}"),
        }
    }
}

/// Exclusive operation class held on a drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LeaseKind {
    /// Exclusive firmware maintenance lease.
    ExclusiveFlash,
    /// Exclusive optical reading/ripping lease.
    ExclusiveRip,
}

/// Fail-fast error returned when a drive is already leased.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseError {
    /// The drive already has an active [`LeaseKind::ExclusiveFlash`] lease.
    #[error("drive {drive} is busy flashing")]
    DriveBusyFlashing { drive: DriveKey },
    /// The drive already has an active [`LeaseKind::ExclusiveRip`] lease.
    #[error("drive {drive} is busy ripping")]
    DriveBusyRipping { drive: DriveKey },
}

/// Thread-safe per-drive mutual-exclusion registry.
///
/// Enforces fail-fast conflict detection on identical [`DriveKey`] values across
/// flash and rip operations while permitting concurrent leases on distinct drives.
#[derive(Debug, Clone, Default)]
pub struct DriveLeaseRegistry {
    leases: Arc<Mutex<HashMap<DriveKey, LeaseKind>>>,
}

impl DriveLeaseRegistry {
    /// Creates an empty [`DriveLeaseRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempts to acquire an exclusive lease for `key`.
    ///
    /// Fails immediately without blocking if `key` already has an active lease.
    pub fn acquire(&self, key: DriveKey, kind: LeaseKind) -> Result<DriveLeaseGuard, LeaseError> {
        let mut guard = self.leases.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.get(&key).copied() {
            return Err(match existing {
                LeaseKind::ExclusiveFlash => LeaseError::DriveBusyFlashing { drive: key },
                LeaseKind::ExclusiveRip => LeaseError::DriveBusyRipping { drive: key },
            });
        }
        guard.insert(key.clone(), kind);
        drop(guard);

        Ok(DriveLeaseGuard {
            leases: Arc::clone(&self.leases),
            key,
            kind,
            released: false,
        })
    }

    /// Returns the active [`LeaseKind`] for `key`, if any.
    #[must_use]
    pub fn active_lease(&self, key: &DriveKey) -> Option<LeaseKind> {
        let guard = self.leases.lock().unwrap_or_else(PoisonError::into_inner);
        guard.get(key).copied()
    }

    /// Returns the total number of currently active drive leases.
    #[must_use]
    pub fn active_count(&self) -> usize {
        let guard = self.leases.lock().unwrap_or_else(PoisonError::into_inner);
        guard.len()
    }

    /// Returns the number of currently active leases matching `kind`.
    #[must_use]
    pub fn active_count_by_kind(&self, kind: LeaseKind) -> usize {
        let guard = self.leases.lock().unwrap_or_else(PoisonError::into_inner);
        guard.values().filter(|&&active| active == kind).count()
    }

    /// Returns `true` if at least one drive holds a lease of `kind`.
    #[must_use]
    pub fn has_any_lease_of_kind(&self, kind: LeaseKind) -> bool {
        self.active_count_by_kind(kind) > 0
    }
}

/// RAII handle holding an exclusive drive lease.
///
/// Automatically releases the drive in [`DriveLeaseRegistry`] when dropped,
/// including during stack unwinding.
#[derive(Debug)]
pub struct DriveLeaseGuard {
    leases: Arc<Mutex<HashMap<DriveKey, LeaseKind>>>,
    key: DriveKey,
    kind: LeaseKind,
    released: bool,
}

impl DriveLeaseGuard {
    /// Returns the leased [`DriveKey`].
    #[must_use]
    pub const fn drive_key(&self) -> &DriveKey {
        &self.key
    }

    /// Returns the acquired [`LeaseKind`].
    #[must_use]
    pub const fn kind(&self) -> LeaseKind {
        self.kind
    }

    /// Explicitly releases the lease before scope exit.
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if !self.released {
            let mut guard = self.leases.lock().unwrap_or_else(PoisonError::into_inner);
            guard.remove(&self.key);
            self.released = true;
        }
    }
}

impl Drop for DriveLeaseGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}
