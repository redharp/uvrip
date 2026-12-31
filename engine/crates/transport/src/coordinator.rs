//! Atomic `.partial` output staging, concurrent multi-drive storage reservation
//! accounting, and multi-drive rip coordination with global cancellation guards.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::lease::{DriveKey, DriveLeaseGuard, DriveLeaseRegistry, LeaseError, LeaseKind};
use crate::ledger::{CombinedReservationGuard, SpaceLedger, VolumeReservationRequest};
use crate::platform::{is_no_clobber_fallback_error, try_atomic_no_clobber_rename};

static NEXT_TRACKER_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Default unallocated disk headroom required beyond active reservations (2 GiB).
pub const DEFAULT_HEADROOM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Default maximum number of concurrent active rip jobs.
pub const DEFAULT_MAX_CONCURRENT_RIPS: usize = 2;

/// No-clobber publication strategy supported by a destination directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationMode {
    /// OS-native atomic no-clobber rename or `hard_link`; zero extra copy space needed.
    AtomicZeroCopy,
    /// Filesystem lacks both atomic no-overwrite rename and hard links; publication falls
    /// back to `create_new(true)` + copy + `sync_all`, temporarily requiring +1x output space.
    CreateNewCopyFallback,
}

trait PublicationOps {
    fn atomic_rename_noreplace(&self, src: &Path, dest: &Path) -> io::Result<()>;
    fn hard_link(&self, src: &Path, dest: &Path) -> io::Result<()>;
    fn remove_file(&self, path: &Path) -> io::Result<()>;
}

struct OsPublicationOps;

impl PublicationOps for OsPublicationOps {
    fn atomic_rename_noreplace(&self, src: &Path, dest: &Path) -> io::Result<()> {
        try_atomic_no_clobber_rename(src, dest)
    }

    fn hard_link(&self, src: &Path, dest: &Path) -> io::Result<()> {
        fs::hard_link(src, dest)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }
}

/// Probes whether `dir` supports zero-copy atomic no-clobber publication
/// (`renameat2(RENAME_NOREPLACE)` / `renamex_np(RENAME_EXCL)` / `MoveFileExW(..., 0)`
/// or `hard_link`), cleaning up temporary probe entries automatically.
pub fn probe_publication_mode(dir: &Path) -> io::Result<PublicationMode> {
    struct ProbeCleanup([PathBuf; 2]);
    impl Drop for ProbeCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0[0]);
            let _ = fs::remove_file(&self.0[1]);
        }
    }

    let pid = std::process::id();
    let seq = NEXT_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let src = dir.join(format!(".uvrip-probe-{pid}-{seq}-a"));
    let dst = dir.join(format!(".uvrip-probe-{pid}-{seq}-b"));
    let _cleanup = ProbeCleanup([src.clone(), dst.clone()]);

    let file = OpenOptions::new().write(true).create_new(true).open(&src)?;
    drop(file);

    match try_atomic_no_clobber_rename(&src, &dst) {
        Ok(()) => return Ok(PublicationMode::AtomicZeroCopy),
        Err(err) if is_no_clobber_fallback_error(&err) => {}
        Err(err) => return Err(err),
    }

    match fs::hard_link(&src, &dst) {
        Ok(()) => Ok(PublicationMode::AtomicZeroCopy),
        Err(err) if is_no_clobber_fallback_error(&err) => {
            Ok(PublicationMode::CreateNewCopyFallback)
        }
        Err(err) => Err(err),
    }
}

/// Publishes `src` to `dest` without ever overwriting an existing `dest`.
///
/// Attempts OS-native no-overwrite rename (`renameat2(..., RENAME_NOREPLACE)` on Linux,
/// `renamex_np(..., RENAME_EXCL)` on macOS, `MoveFileExW(..., 0)` on Windows), falls back
/// to `hard_link` + unlink, and on filesystems without hard links or atomic no-clobber
/// rename (e.g. exFAT/FAT/SMB shares) falls back to `create_new(true)` + streamed copy
/// + `sync_all` + unlink.
pub fn publish_file_no_clobber(src: &Path, dest: &Path) -> io::Result<()> {
    publish_file_no_clobber_with(src, dest, &OsPublicationOps, &|r, w| io::copy(r, w))
}

fn publish_file_no_clobber_with<F>(
    src: &Path,
    dest: &Path,
    ops: &dyn PublicationOps,
    copy_fn: &F,
) -> io::Result<()>
where
    F: Fn(&mut File, &mut File) -> io::Result<u64>,
{
    match ops.atomic_rename_noreplace(src, dest) {
        Ok(()) => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Err(err),
        Err(err) if is_no_clobber_fallback_error(&err) => {}
        Err(err) => return Err(err),
    }

    match ops.hard_link(src, dest) {
        Ok(()) => {
            let _ = ops.remove_file(src);
            return Ok(());
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Err(err),
        Err(err) if is_no_clobber_fallback_error(&err) => {}
        Err(err) => return Err(err),
    }

    copy_create_new_and_sync(src, dest, ops, copy_fn)
}

fn copy_create_new_and_sync<F>(
    src: &Path,
    dest: &Path,
    ops: &dyn PublicationOps,
    copy_fn: &F,
) -> io::Result<()>
where
    F: Fn(&mut File, &mut File) -> io::Result<u64>,
{
    struct DestCleanup<'a> {
        path: &'a Path,
        keep: bool,
    }
    impl Drop for DestCleanup<'_> {
        fn drop(&mut self) {
            if !self.keep {
                let _ = fs::remove_file(self.path);
            }
        }
    }

    let mut reader = File::open(src)?;
    let mut out = OpenOptions::new().write(true).create_new(true).open(dest)?;
    let mut cleanup = DestCleanup {
        path: dest,
        keep: false,
    };
    copy_fn(&mut reader, &mut out)?;
    out.sync_all()?;
    drop(out);
    drop(reader);
    cleanup.keep = true;
    let _ = ops.remove_file(src);
    Ok(())
}

/// Returns the staging partial path `<dest>.partial` preserving any existing extension.
#[must_use]
pub fn partial_path_for(dest: &Path) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(".partial");
    PathBuf::from(os)
}

/// RAII guard for atomic `<dest>.partial` file staging.
///
/// Writes into `<dest>.partial`. Calling [`Self::commit`] calls `sync_data()`
/// and atomically renames `<dest>.partial` to `<dest>`. Dropping an uncommitted
/// guard (due to error, cancellation, or panic) unlinks `<dest>.partial`.
#[derive(Debug)]
pub struct PartialFileGuard {
    dest_path: PathBuf,
    partial_path: PathBuf,
    file: Option<File>,
    committed: bool,
}

impl PartialFileGuard {
    /// Creates a new `<dest>.partial` staging file exclusively (`create_new`).
    pub fn create(dest: impl Into<PathBuf>) -> io::Result<Self> {
        let dest_path = dest.into();
        let partial_path = partial_path_for(&dest_path);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial_path)?;

        Ok(Self {
            dest_path,
            partial_path,
            file: Some(file),
            committed: false,
        })
    }

    /// Returns a shared reference to the underlying staging [`File`].
    #[must_use]
    pub fn file(&self) -> &File {
        self.file
            .as_ref()
            .expect("PartialFileGuard file handle is open until commit or drop")
    }

    /// Returns a mutable reference to the underlying staging [`File`].
    #[must_use]
    pub fn file_mut(&mut self) -> &mut File {
        self.file
            .as_mut()
            .expect("PartialFileGuard file handle is open until commit or drop")
    }

    /// Returns the final destination path `<dest>`.
    #[must_use]
    pub fn dest_path(&self) -> &Path {
        &self.dest_path
    }

    /// Returns the active staging path `<dest>.partial`.
    #[must_use]
    pub fn partial_path(&self) -> &Path {
        &self.partial_path
    }

    /// Flushes data with `sync_data()`, closes the file handle, and atomically
    /// renames `<dest>.partial` to `<dest>`.
    pub fn commit(mut self) -> io::Result<PathBuf> {
        if let Some(file) = self.file.take() {
            file.sync_data()?;
            drop(file);
        }
        fs::rename(&self.partial_path, &self.dest_path)?;
        self.committed = true;
        Ok(self.dest_path.clone())
    }

    /// Publishes the complete file when the destination is vacant without overwriting
    /// existing outputs. Uses OS-native no-clobber rename (`renameat2(RENAME_NOREPLACE)`,
    /// `renamex_np(RENAME_EXCL)`, or `MoveFileExW(..., 0)`), falling back to `hard_link`
    /// and then `create_new(true)` + copy + `sync_all` on filesystems without hard links.
    pub fn commit_new(mut self) -> io::Result<PathBuf> {
        if let Some(file) = self.file.take() {
            file.sync_data()?;
            drop(file);
        }
        publish_file_no_clobber(&self.partial_path, &self.dest_path)?;
        self.committed = true;
        Ok(self.dest_path.clone())
    }

    /// Explicitly aborts staging and unlinks `<dest>.partial`.
    pub fn abort(self) {
        drop(self);
    }
}

impl Drop for PartialFileGuard {
    fn drop(&mut self) {
        // Close handle before unlinking for cross-platform safety.
        drop(self.file.take());
        if !self.committed {
            let _ = fs::remove_file(&self.partial_path);
        }
    }
}

/// Errors returned by [`StorageReservationTracker`].
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageError {
    /// Insufficient available bytes once active concurrent reservations and headroom are counted.
    #[error(
        "insufficient space on {mount_key}: available={available_bytes} B, \
         already_reserved={already_reserved_bytes} B, requested={requested_bytes} B, \
         headroom={headroom_bytes} B"
    )]
    InsufficientSpace {
        mount_key: String,
        available_bytes: u64,
        already_reserved_bytes: u64,
        requested_bytes: u64,
        headroom_bytes: u64,
    },
}

/// Storage requirement for a single filesystem volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountBudget {
    pub mount_key: String,
    pub required_bytes: u64,
    pub available_bytes: u64,
}

/// Thread-safe tracker aggregating active byte reservations per mount/root
/// plus a configurable headroom margin so concurrent rips cannot oversubscribe
/// destination storage.
#[derive(Debug, Clone)]
pub struct StorageReservationTracker {
    tracker_id: u64,
    reservations: Arc<Mutex<HashMap<String, u64>>>,
    headroom_bytes: u64,
}

impl Default for StorageReservationTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageReservationTracker {
    /// Creates a tracker using [`DEFAULT_HEADROOM_BYTES`] (2 GiB).
    #[must_use]
    pub fn new() -> Self {
        Self::with_headroom(DEFAULT_HEADROOM_BYTES)
    }

    /// Creates a tracker with an explicit headroom requirement in bytes.
    #[must_use]
    pub fn with_headroom(headroom_bytes: u64) -> Self {
        Self {
            tracker_id: NEXT_TRACKER_ID.fetch_add(1, Ordering::Relaxed),
            reservations: Arc::new(Mutex::new(HashMap::new())),
            headroom_bytes,
        }
    }

    /// Returns this tracker's process-unique identifier.
    #[must_use]
    pub const fn tracker_id(&self) -> u64 {
        self.tracker_id
    }

    /// Returns the configured headroom margin in bytes.
    #[must_use]
    pub const fn headroom_bytes(&self) -> u64 {
        self.headroom_bytes
    }

    /// Reserves `requested_bytes` on `mount_key` if
    /// `already_reserved + requested_bytes + headroom_bytes <= available_bytes`.
    pub fn reserve(
        &self,
        mount_key: impl Into<String>,
        requested_bytes: u64,
        available_bytes: u64,
    ) -> Result<SpaceReservationGuard, StorageError> {
        let mut guards = self.reserve_budgets(&[MountBudget {
            mount_key: mount_key.into(),
            required_bytes: requested_bytes,
            available_bytes,
        }])?;
        Ok(guards.pop().expect("single budget produces single guard"))
    }

    /// Atomically checks and reserves one or more volume budgets under a single lock.
    ///
    /// Budgets sharing the same `mount_key` are coalesced automatically so same-volume
    /// output + scratch requirements sum their requested bytes and apply headroom once.
    pub fn reserve_budgets(
        &self,
        budgets: &[MountBudget],
    ) -> Result<Vec<SpaceReservationGuard>, StorageError> {
        if budgets.is_empty() {
            return Ok(Vec::new());
        }

        let mut aggregated: Vec<(String, u64, u64)> = Vec::new();
        for budget in budgets {
            if let Some(existing) = aggregated
                .iter_mut()
                .find(|entry| entry.0 == budget.mount_key)
            {
                existing.1 = existing.1.saturating_add(budget.required_bytes);
                existing.2 = existing.2.min(budget.available_bytes);
            } else {
                aggregated.push((
                    budget.mount_key.clone(),
                    budget.required_bytes,
                    budget.available_bytes,
                ));
            }
        }

        let mut guard = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        for (mount_key, requested_bytes, available_bytes) in &aggregated {
            let already_reserved = guard.get(mount_key).copied().unwrap_or(0);
            let required = already_reserved
                .saturating_add(*requested_bytes)
                .saturating_add(self.headroom_bytes);
            if required > *available_bytes {
                return Err(StorageError::InsufficientSpace {
                    mount_key: mount_key.clone(),
                    available_bytes: *available_bytes,
                    already_reserved_bytes: already_reserved,
                    requested_bytes: *requested_bytes,
                    headroom_bytes: self.headroom_bytes,
                });
            }
        }

        let mut guards = Vec::with_capacity(aggregated.len());
        for (mount_key, requested_bytes, _) in aggregated {
            let already_reserved = guard.get(&mount_key).copied().unwrap_or(0);
            guard.insert(
                mount_key.clone(),
                already_reserved.saturating_add(requested_bytes),
            );
            guards.push(SpaceReservationGuard {
                reservations: Arc::clone(&self.reservations),
                mount_key,
                reserved_bytes: requested_bytes,
                released: false,
            });
        }

        Ok(guards)
    }

    /// Returns total currently reserved bytes for `mount_key`.
    #[must_use]
    pub fn reserved_bytes(&self, mount_key: &str) -> u64 {
        let guard = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.get(mount_key).copied().unwrap_or(0)
    }

    /// Returns total reserved bytes summed across all mounts.
    #[must_use]
    pub fn total_reserved_bytes(&self) -> u64 {
        let guard = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.values().copied().fold(0u64, u64::saturating_add)
    }
}

/// RAII handle releasing reserved disk space in [`StorageReservationTracker`] on drop.
#[derive(Debug)]
pub struct SpaceReservationGuard {
    reservations: Arc<Mutex<HashMap<String, u64>>>,
    mount_key: String,
    reserved_bytes: u64,
    released: bool,
}

impl SpaceReservationGuard {
    /// Returns the mount/root key for this reservation.
    #[must_use]
    pub fn mount_key(&self) -> &str {
        &self.mount_key
    }

    /// Returns the number of bytes reserved by this guard.
    #[must_use]
    pub const fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    /// Explicitly releases the reservation before scope exit.
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if !self.released {
            let mut guard = self
                .reservations
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(current) = guard.get_mut(&self.mount_key) {
                *current = current.saturating_sub(self.reserved_bytes);
                if *current == 0 {
                    guard.remove(&self.mount_key);
                }
            }
            self.released = true;
        }
    }
}

impl Drop for SpaceReservationGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Lock-free per-job cancellation flag backed by `Arc<AtomicBool>`.
#[derive(Debug, Clone, Default)]
pub struct CancelFlag(Arc<AtomicBool>);

impl CancelFlag {
    /// Creates an uncancelled flag.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    /// Wraps an existing `Arc<AtomicBool>`.
    #[must_use]
    pub const fn from_arc(flag: Arc<AtomicBool>) -> Self {
        Self(flag)
    }

    /// Returns a cloned handle to the underlying `Arc<AtomicBool>`.
    #[must_use]
    pub fn as_arc(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0)
    }

    /// Signals cancellation.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Errors returned by [`RipCoordinator`].
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoordinatorError {
    /// Drive is already leased for flashing or ripping.
    #[error(transparent)]
    Lease(#[from] LeaseError),
    /// Destination storage cannot safely fit the rip plus headroom.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// Active rip count already reached `max_concurrent_rips`.
    #[error("maximum concurrent rips reached ({max_concurrent_rips})")]
    ConcurrencyLimitReached { max_concurrent_rips: usize },
    /// Advisory cross-process reservation ledger I/O error.
    #[error("storage reservation ledger error: {0}")]
    LedgerIo(String),
}

#[derive(Debug)]
struct ActiveJobEntry {
    cancel_flag: CancelFlag,
}

#[derive(Debug)]
struct CoordinatorState {
    max_concurrent_rips: usize,
    next_job_id: u64,
    pending_acquisitions: usize,
    active_jobs: HashMap<u64, ActiveJobEntry>,
}

struct PendingSlotGuard {
    state: Arc<Mutex<CoordinatorState>>,
    active: bool,
}

impl PendingSlotGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingSlotGuard {
    fn drop(&mut self) {
        if self.active {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.pending_acquisitions = state.pending_acquisitions.saturating_sub(1);
            self.active = false;
        }
    }
}

/// Coordinates multi-drive ripping with per-drive mutual-exclusion leases,
/// bounded concurrent rip slots, aggregate storage reservations, and global
/// cancellation/activity queries for updater and window-close guards.
#[derive(Debug, Clone)]
pub struct RipCoordinator {
    leases: DriveLeaseRegistry,
    storage: StorageReservationTracker,
    state: Arc<Mutex<CoordinatorState>>,
}

impl RipCoordinator {
    /// Creates a coordinator with [`DEFAULT_MAX_CONCURRENT_RIPS`] (2) and
    /// default [`StorageReservationTracker`] (2 GiB headroom).
    #[must_use]
    pub fn new(leases: DriveLeaseRegistry) -> Self {
        Self::with_config(
            leases,
            DEFAULT_MAX_CONCURRENT_RIPS,
            StorageReservationTracker::new(),
        )
    }

    /// Creates a coordinator with explicit concurrency limit and storage tracker.
    #[must_use]
    pub fn with_config(
        leases: DriveLeaseRegistry,
        max_concurrent_rips: usize,
        storage: StorageReservationTracker,
    ) -> Self {
        Self {
            leases,
            storage,
            state: Arc::new(Mutex::new(CoordinatorState {
                max_concurrent_rips,
                next_job_id: 1,
                pending_acquisitions: 0,
                active_jobs: HashMap::new(),
            })),
        }
    }

    /// Returns the shared [`DriveLeaseRegistry`].
    #[must_use]
    pub const fn leases(&self) -> &DriveLeaseRegistry {
        &self.leases
    }

    /// Returns the shared [`StorageReservationTracker`].
    #[must_use]
    pub const fn storage(&self) -> &StorageReservationTracker {
        &self.storage
    }

    /// Returns the configured maximum concurrent rip slot count.
    #[must_use]
    pub fn max_concurrent_rips(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.max_concurrent_rips
    }

    /// Returns the number of currently active rip jobs.
    #[must_use]
    pub fn active_rip_count(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.active_jobs.len()
    }

    /// Returns `true` if at least one rip job is currently active.
    ///
    /// Used by desktop updater install guards and Tier-2 window-close prompts.
    #[must_use]
    pub fn is_any_rip_active(&self) -> bool {
        self.active_rip_count() > 0
    }

    /// Returns `true` if any drive holds an [`LeaseKind::ExclusiveFlash`] lease.
    ///
    /// Used by Tier-1 hard window-close protection.
    #[must_use]
    pub fn is_any_flash_active(&self) -> bool {
        self.leases.has_any_lease_of_kind(LeaseKind::ExclusiveFlash)
    }

    /// Acquires all RAII resources for a new rip job:
    /// 1. Exclusive rip lease on `drive` (fails fast if flashing or ripping).
    /// 2. Concurrent rip slot within `max_concurrent_rips`.
    /// 3. Storage reservation on `mount_key` (accounting for concurrent rips + headroom).
    ///
    /// If any step fails, previously acquired guards drop cleanly without leaking.
    pub fn acquire_rip_job(
        &self,
        drive: DriveKey,
        mount_key: impl Into<String>,
        estimated_bytes: u64,
        available_bytes: u64,
    ) -> Result<RipJobGuard, CoordinatorError> {
        self.acquire_rip_job_budgets(
            drive,
            &[MountBudget {
                mount_key: mount_key.into(),
                required_bytes: estimated_bytes,
                available_bytes,
            }],
        )
    }

    /// Acquires a rip job with one or more in-process volume budgets (e.g. output + scratch).
    pub fn acquire_rip_job_budgets(
        &self,
        drive: DriveKey,
        budgets: &[MountBudget],
    ) -> Result<RipJobGuard, CoordinatorError> {
        self.acquire_rip_job_with(drive, || {
            Ok(RipSpaceReservation::InProcess(
                self.storage.reserve_budgets(budgets)?,
            ))
        })
    }

    /// Acquires a rip job reserving space across BOTH this coordinator and peer
    /// `uvrip` processes via `ledger`.
    pub fn acquire_rip_job_with_ledger(
        &self,
        drive: DriveKey,
        ledger: &SpaceLedger,
        requests: &[VolumeReservationRequest],
    ) -> Result<RipJobGuard, CoordinatorError> {
        self.acquire_rip_job_with(drive, || {
            let guard = ledger
                .reserve_volumes(&self.storage, requests)
                .map_err(|err| CoordinatorError::LedgerIo(err.to_string()))??;
            Ok(RipSpaceReservation::Ledger(guard))
        })
    }

    fn acquire_rip_job_with(
        &self,
        drive: DriveKey,
        reserve_space: impl FnOnce() -> Result<RipSpaceReservation, CoordinatorError>,
    ) -> Result<RipJobGuard, CoordinatorError> {
        let lease_guard = self.leases.acquire(drive, LeaseKind::ExclusiveRip)?;

        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state
                .active_jobs
                .len()
                .saturating_add(state.pending_acquisitions)
                >= state.max_concurrent_rips
            {
                return Err(CoordinatorError::ConcurrencyLimitReached {
                    max_concurrent_rips: state.max_concurrent_rips,
                });
            }
            state.pending_acquisitions = state.pending_acquisitions.saturating_add(1);
        }
        let mut pending_slot = PendingSlotGuard {
            state: Arc::clone(&self.state),
            active: true,
        };

        // Release `self.state` before running potentially blocking cross-process
        // `SpaceLedger::reserve_volumes` so `is_any_rip_active()` and
        // `request_cancel_all()` never deadlock behind a peer's `MountLock`.
        let space_guard = reserve_space()?;

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        pending_slot.disarm();
        state.pending_acquisitions = state.pending_acquisitions.saturating_sub(1);
        let job_id = state.next_job_id;
        state.next_job_id = state.next_job_id.saturating_add(1);
        let cancel_flag = CancelFlag::new();
        state.active_jobs.insert(
            job_id,
            ActiveJobEntry {
                cancel_flag: cancel_flag.clone(),
            },
        );
        drop(state);

        Ok(RipJobGuard {
            job_id,
            cancel_flag,
            lease_guard,
            space_guard,
            state: Arc::clone(&self.state),
            released: false,
        })
    }

    /// Requests cancellation of a single active rip job by ID.
    ///
    /// Returns `true` if the job was active and signalled.
    #[must_use]
    pub fn request_cancel(&self, job_id: u64) -> bool {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = guard.active_jobs.get(&job_id) {
            entry.cancel_flag.cancel();
            true
        } else {
            false
        }
    }

    /// Requests cancellation of every active rip job and returns how many were signalled.
    pub fn request_cancel_all(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for entry in guard.active_jobs.values() {
            entry.cancel_flag.cancel();
        }
        guard.active_jobs.len()
    }
}

#[derive(Debug)]
enum RipSpaceReservation {
    InProcess(Vec<SpaceReservationGuard>),
    Ledger(CombinedReservationGuard),
}

/// RAII handle representing an active rip job coordinated by [`RipCoordinator`].
///
/// Releasing or dropping this guard automatically frees the concurrency slot,
/// storage reservation, and drive lease.
#[derive(Debug)]
pub struct RipJobGuard {
    job_id: u64,
    cancel_flag: CancelFlag,
    lease_guard: DriveLeaseGuard,
    space_guard: RipSpaceReservation,
    state: Arc<Mutex<CoordinatorState>>,
    released: bool,
}

impl RipJobGuard {
    /// Returns the unique coordinator job ID.
    #[must_use]
    pub const fn job_id(&self) -> u64 {
        self.job_id
    }

    /// Returns the leased [`DriveKey`].
    #[must_use]
    pub const fn drive_key(&self) -> &DriveKey {
        self.lease_guard.drive_key()
    }

    /// Returns a cloned [`CancelFlag`] for passing into recovery/read loops.
    #[must_use]
    pub fn cancel_flag(&self) -> CancelFlag {
        self.cancel_flag.clone()
    }

    /// Returns `true` if cancellation has been requested for this job.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel_flag.is_cancelled()
    }

    /// Returns the total reserved disk bytes held across all volumes by this job.
    #[must_use]
    pub fn reserved_bytes(&self) -> u64 {
        match &self.space_guard {
            RipSpaceReservation::InProcess(guards) => guards
                .iter()
                .map(SpaceReservationGuard::reserved_bytes)
                .fold(0u64, u64::saturating_add),
            RipSpaceReservation::Ledger(guard) => guard.total_reserved_bytes(),
        }
    }

    /// Returns the primary mount/root key reserved by this job.
    #[must_use]
    pub fn mount_key(&self) -> &str {
        match &self.space_guard {
            RipSpaceReservation::InProcess(guards) => {
                guards.first().map_or("", SpaceReservationGuard::mount_key)
            }
            RipSpaceReservation::Ledger(guard) => guard.primary_mount_key(),
        }
    }
}

impl Drop for RipJobGuard {
    fn drop(&mut self) {
        if !self.released {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.active_jobs.remove(&self.job_id);
            self.released = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "uvrip-coordinator-test-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct SimulatedUnsupportedOps {
        fail_atomic_rename: Option<io::ErrorKind>,
        fail_hard_link: Option<io::ErrorKind>,
        raw_errno: Option<i32>,
    }

    impl SimulatedUnsupportedOps {
        fn unsupported_err(&self, kind: io::ErrorKind) -> io::Error {
            if let Some(code) = self.raw_errno {
                io::Error::from_raw_os_error(code)
            } else {
                io::Error::from(kind)
            }
        }
    }

    impl PublicationOps for SimulatedUnsupportedOps {
        fn atomic_rename_noreplace(&self, src: &Path, dest: &Path) -> io::Result<()> {
            if let Some(kind) = self.fail_atomic_rename {
                Err(self.unsupported_err(kind))
            } else {
                OsPublicationOps.atomic_rename_noreplace(src, dest)
            }
        }

        fn hard_link(&self, src: &Path, dest: &Path) -> io::Result<()> {
            if let Some(kind) = self.fail_hard_link {
                Err(self.unsupported_err(kind))
            } else {
                OsPublicationOps.hard_link(src, dest)
            }
        }

        fn remove_file(&self, path: &Path) -> io::Result<()> {
            OsPublicationOps.remove_file(path)
        }
    }

    #[test]
    fn commit_new_preserves_existing_destination_and_cleans_partial() {
        let dir = TempDir::new("preserve-existing");
        let dest = dir.path().join("title_00.mkv");
        fs::write(&dest, b"existing-precious-rip").expect("write existing output");

        let mut guard = PartialFileGuard::create(&dest).expect("create partial");
        let partial_path = guard.partial_path().to_path_buf();
        guard
            .file_mut()
            .write_all(b"new-rip-payload")
            .expect("write partial");

        let err = guard
            .commit_new()
            .expect_err("commit_new must refuse to clobber existing output");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(&dest).expect("read preserved output"),
            b"existing-precious-rip"
        );
        assert!(
            !partial_path.exists(),
            ".partial file must be unlinked after AlreadyExists rejection"
        );
    }

    #[test]
    fn non_hardlink_fallback_publishes_vacant_preserves_existing_and_cleans_copy_error() {
        let dir = TempDir::new("non-hardlink-fallback");
        #[cfg(unix)]
        let raw_errno = Some(libc::EOPNOTSUPP);
        #[cfg(windows)]
        let raw_errno = Some(50); // ERROR_NOT_SUPPORTED
        #[cfg(not(any(unix, windows)))]
        let raw_errno = None;

        let ops = SimulatedUnsupportedOps {
            fail_atomic_rename: Some(io::ErrorKind::Unsupported),
            fail_hard_link: Some(io::ErrorKind::Unsupported),
            raw_errno,
        };

        // 1. Both atomic rename and hard_link unsupported (exFAT/FAT/SMB simulation):
        //    create_new(true) + copy + sync publishes cleanly and unlinks src.
        let src_ok = dir.path().join("movie.mkv.partial");
        let dst_ok = dir.path().join("movie.mkv");
        fs::write(&src_ok, b"streamed-mkv-bytes-12345").expect("write partial");
        publish_file_no_clobber_with(&src_ok, &dst_ok, &ops, &|r, w| io::copy(r, w))
            .expect("create_new copy fallback must succeed");
        assert_eq!(
            fs::read(&dst_ok).expect("read published"),
            b"streamed-mkv-bytes-12345"
        );
        assert!(
            !src_ok.exists(),
            "source partial must be removed after copy"
        );

        // 2. When target already exists on non-hardlink filesystem, create_new(true)
        //    strictly preserves existing file without clobbering.
        let src_dup = dir.path().join("movie.mkv.partial");
        fs::write(&src_dup, b"should-not-overwrite").expect("write second partial");
        let err = publish_file_no_clobber_with(&src_dup, &dst_ok, &ops, &|r, w| io::copy(r, w))
            .expect_err("existing dest must not be overwritten in fallback path");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(&dst_ok).expect("existing dest untouched"),
            b"streamed-mkv-bytes-12345"
        );

        // 3. Simulated StorageFull mid-copy removes incomplete destination instead of
        //    leaving a truncated file behind.
        let src_full = dir.path().join("full.mkv.partial");
        let dst_full = dir.path().join("full.mkv");
        fs::write(&src_full, b"partial-data").expect("write partial");
        let copy_err = publish_file_no_clobber_with(&src_full, &dst_full, &ops, &|_, _| {
            Err(io::Error::from(io::ErrorKind::StorageFull))
        })
        .expect_err("copy failure must propagate");
        assert_eq!(copy_err.kind(), io::ErrorKind::StorageFull);
        assert!(
            !dst_full.exists(),
            "incomplete destination created during failed copy fallback must be removed"
        );
    }

    #[test]
    fn hardlink_fallback_runs_when_atomic_rename_is_unsupported() {
        let dir = TempDir::new("hardlink-fallback");
        #[cfg(unix)]
        let raw_errno = Some(libc::ENOSYS);
        #[cfg(windows)]
        let raw_errno = Some(1); // ERROR_INVALID_FUNCTION
        #[cfg(not(any(unix, windows)))]
        let raw_errno = None;

        let ops = SimulatedUnsupportedOps {
            fail_atomic_rename: Some(io::ErrorKind::Unsupported),
            fail_hard_link: None,
            raw_errno,
        };
        let src = dir.path().join("clip.mkv.partial");
        let dst = dir.path().join("clip.mkv");
        fs::write(&src, b"hardlink-fallback-payload").expect("write partial");
        publish_file_no_clobber_with(&src, &dst, &ops, &|r, w| io::copy(r, w))
            .expect("hard_link fallback must succeed");
        assert_eq!(fs::read(&dst).unwrap(), b"hardlink-fallback-payload");
        assert!(!src.exists(), "hard_link fallback must unlink partial src");
    }

    #[test]
    fn reserve_budgets_coalesces_same_volume_and_separates_distinct_volumes() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let tracker = StorageReservationTracker::with_headroom(2 * GIB);

        // Same mount: 20 GiB output + 20 GiB scratch + 2 GiB headroom = 42 GiB > 40 GiB -> reject.
        let err = tracker
            .reserve_budgets(&[
                MountBudget {
                    mount_key: "vol-a".to_owned(),
                    required_bytes: 20 * GIB,
                    available_bytes: 40 * GIB,
                },
                MountBudget {
                    mount_key: "vol-a".to_owned(),
                    required_bytes: 20 * GIB,
                    available_bytes: 40 * GIB,
                },
            ])
            .expect_err("same-volume output + scratch + headroom must exceed 40 GiB");
        assert_eq!(
            err,
            StorageError::InsufficientSpace {
                mount_key: "vol-a".to_owned(),
                available_bytes: 40 * GIB,
                already_reserved_bytes: 0,
                requested_bytes: 40 * GIB,
                headroom_bytes: 2 * GIB,
            }
        );
        assert_eq!(tracker.total_reserved_bytes(), 0);

        // Separate volumes: 20 GiB on vol-a (40 GiB free) + 20 GiB on vol-b (40 GiB free) fits!
        let guards = tracker
            .reserve_budgets(&[
                MountBudget {
                    mount_key: "vol-a".to_owned(),
                    required_bytes: 20 * GIB,
                    available_bytes: 40 * GIB,
                },
                MountBudget {
                    mount_key: "vol-b".to_owned(),
                    required_bytes: 20 * GIB,
                    available_bytes: 40 * GIB,
                },
            ])
            .expect("separate-volume output and scratch must fit independently");
        assert_eq!(tracker.reserved_bytes("vol-a"), 20 * GIB);
        assert_eq!(tracker.reserved_bytes("vol-b"), 20 * GIB);

        // If second volume in a batch lacks space, first volume must NOT be reserved (atomic rollback).
        let rollback_err = tracker
            .reserve_budgets(&[
                MountBudget {
                    mount_key: "vol-a".to_owned(),
                    required_bytes: 5 * GIB,
                    available_bytes: 40 * GIB,
                },
                MountBudget {
                    mount_key: "vol-b".to_owned(),
                    required_bytes: 25 * GIB,
                    available_bytes: 40 * GIB,
                },
            ])
            .expect_err("insufficient scratch volume must roll back output reservation");
        assert_eq!(
            rollback_err,
            StorageError::InsufficientSpace {
                mount_key: "vol-b".to_owned(),
                available_bytes: 40 * GIB,
                already_reserved_bytes: 20 * GIB,
                requested_bytes: 25 * GIB,
                headroom_bytes: 2 * GIB,
            }
        );
        assert_eq!(tracker.reserved_bytes("vol-a"), 20 * GIB);
        assert_eq!(tracker.reserved_bytes("vol-b"), 20 * GIB);
        drop(guards);
        assert_eq!(tracker.total_reserved_bytes(), 0);
    }

    #[test]
    fn space_ledger_tracks_peer_reservations_and_deducts_on_disk_partial_bytes() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let ledger_dir = TempDir::new("ledger");
        let partial_dir = TempDir::new("ledger-partial");
        let ledger = SpaceLedger::in_dir(ledger_dir.path());

        let tracker_a = StorageReservationTracker::with_headroom(2 * GIB);
        let tracker_b = StorageReservationTracker::with_headroom(2 * GIB);

        let partial_a = partial_dir.path().join("movie_a.mkv.partial");
        fs::write(&partial_a, vec![0u8; 1024]).expect("write 1 KiB partial");

        let guard_a = ledger
            .reserve_volumes(
                &tracker_a,
                &[VolumeReservationRequest {
                    mount_key: "shared-vol".to_owned(),
                    required_bytes: 30 * GIB,
                    available_bytes: 50 * GIB,
                    partial_path: Some(partial_a),
                }],
            )
            .expect("ledger io")
            .expect("first tracker fits");

        // Second independent coordinator/process sees 30 GiB - 1 KiB remaining reserved -> 20 GiB + 2 GiB fails.
        let err = ledger
            .reserve_volumes(
                &tracker_b,
                &[VolumeReservationRequest {
                    mount_key: "shared-vol".to_owned(),
                    required_bytes: 20 * GIB,
                    available_bytes: 50 * GIB,
                    partial_path: None,
                }],
            )
            .expect("ledger io")
            .expect_err("peer tracker must observe concurrent reservation");
        assert!(matches!(err, StorageError::InsufficientSpace { .. }));

        drop(guard_a);
        let guard_b = ledger
            .reserve_volumes(
                &tracker_b,
                &[VolumeReservationRequest {
                    mount_key: "shared-vol".to_owned(),
                    required_bytes: 20 * GIB,
                    available_bytes: 50 * GIB,
                    partial_path: None,
                }],
            )
            .expect("ledger io")
            .expect("space freed after peer drops");
        drop(guard_b);
    }

    #[test]
    fn coordinator_activity_and_cancel_do_not_block_during_space_reservation() {
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;

        let leases = DriveLeaseRegistry::new();
        let coordinator =
            RipCoordinator::with_config(leases, 2, StorageReservationTracker::with_headroom(0));

        // Start one active job first so we can verify `is_any_rip_active()` and
        // `request_cancel_all()` both run unimpeded while job 2 waits on space reservation.
        let job1 = coordinator
            .acquire_rip_job(
                DriveKey::GenericPath("/dev/sr0".to_owned()),
                "vol-1",
                1024,
                8192,
            )
            .expect("job 1");

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let coord_worker = coordinator.clone();
        let handle = thread::spawn(move || {
            coord_worker.acquire_rip_job_with(
                DriveKey::GenericPath("/dev/sr1".to_owned()),
                move || {
                    entered_tx.send(()).expect("signal entered");
                    release_rx.recv().expect("wait release");
                    Ok(RipSpaceReservation::InProcess(Vec::new()))
                },
            )
        });

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker entered reserve_space");

        // Must not deadlock on `self.state` while worker is blocked in `reserve_space`.
        assert!(coordinator.is_any_rip_active());
        assert_eq!(coordinator.active_rip_count(), 1);
        assert_eq!(coordinator.request_cancel_all(), 1);
        assert!(job1.is_cancelled());

        // Pending acquisition still counts against max_concurrent_rips=2 so a 3rd job fails fast.
        assert_eq!(
            coordinator
                .acquire_rip_job(
                    DriveKey::GenericPath("/dev/sr2".to_owned()),
                    "vol-1",
                    1024,
                    8192,
                )
                .unwrap_err(),
            CoordinatorError::ConcurrencyLimitReached {
                max_concurrent_rips: 2,
            }
        );

        release_tx.send(()).expect("release worker");
        let job2 = handle.join().expect("join worker").expect("job 2 acquired");
        assert_eq!(coordinator.active_rip_count(), 2);
        drop(job2);
        drop(job1);
        assert!(!coordinator.is_any_rip_active());
    }

    #[cfg(unix)]
    #[test]
    fn coordinator_queries_do_not_deadlock_while_peer_holds_mount_lock() {
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;

        let ledger_dir = TempDir::new("mount-lock-order");
        let ledger = SpaceLedger::in_dir(ledger_dir.path());
        let mount_key = "contended-vol";
        let lock_path = ledger_dir.path().join(format!(
            "uvrip-lock-{}.lock",
            crate::ledger::mount_hash(mount_key)
        ));
        let peer_lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .expect("open peer mount lock");
        crate::platform::flock_exclusive_blocking(&peer_lock_file).expect("hold peer mount lock");

        let leases = DriveLeaseRegistry::new();
        let coordinator =
            RipCoordinator::with_config(leases, 2, StorageReservationTracker::with_headroom(0));

        let (started_tx, started_rx) = mpsc::channel();
        let coord_worker = coordinator.clone();
        let ledger_worker = ledger.clone();
        let worker = thread::spawn(move || {
            started_tx.send(()).expect("notify start");
            coord_worker.acquire_rip_job_with_ledger(
                DriveKey::GenericPath("/dev/sr0".to_owned()),
                &ledger_worker,
                &[VolumeReservationRequest {
                    mount_key: mount_key.to_owned(),
                    required_bytes: 1024,
                    available_bytes: 8192,
                    partial_path: None,
                }],
            )
        });

        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker started");
        // Give the worker a moment to enter blocking `flock` inside `reserve_volumes`.
        thread::sleep(Duration::from_millis(50));

        // While the worker is blocked on the peer's `MountLock`, coordinator queries and
        // global cancellation must return immediately rather than blocking on `self.state`.
        let (done_tx, done_rx) = mpsc::channel();
        let coord_probe = coordinator.clone();
        let probe = thread::spawn(move || {
            let active = coord_probe.is_any_rip_active();
            let cancelled = coord_probe.request_cancel_all();
            done_tx.send((active, cancelled)).expect("send probe");
        });
        let (active, cancelled) = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("coordinator queries must not block behind MountLock");
        probe.join().expect("join probe");
        assert!(!active);
        assert_eq!(cancelled, 0);

        // Release peer lock -> worker finishes cleanly.
        drop(peer_lock_file);
        let job = worker
            .join()
            .expect("join worker")
            .expect("worker acquires rip job after MountLock release");
        assert!(coordinator.is_any_rip_active());
        drop(job);
    }
}
