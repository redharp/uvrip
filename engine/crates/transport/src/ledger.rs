//! Cross-process advisory storage reservation ledger preventing concurrent
//! `uvrip` processes from oversubscribing the same filesystem volume.

use std::env;
#[cfg(unix)]
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::coordinator::{MountBudget, StorageError, StorageReservationTracker};
#[cfg(windows)]
use crate::platform::WindowsMutexGuard;
#[cfg(unix)]
use crate::platform::{current_euid, flock_exclusive_blocking, flock_try_exclusive};

static NEXT_LEDGER_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
struct LedgerRecord {
    pid: u32,
    tracker_id: u64,
    mount_key: String,
    reserved_bytes: u64,
    partial_path: Option<PathBuf>,
}

impl LedgerRecord {
    fn encode(&self) -> Vec<u8> {
        let mount_hex = encode_hex(self.mount_key.as_bytes());
        let partial_hex = self
            .partial_path
            .as_deref()
            .map_or_else(String::new, |p| encode_hex(p.to_string_lossy().as_bytes()));
        format!(
            "v1\n{}\n{}\n{}\n{}\n{}\n",
            self.pid, self.tracker_id, self.reserved_bytes, mount_hex, partial_hex
        )
        .into_bytes()
    }

    fn decode(raw: &str) -> Option<Self> {
        let mut lines = raw.lines();
        if lines.next()? != "v1" {
            return None;
        }
        let pid = lines.next()?.parse::<u32>().ok()?;
        let tracker_id = lines.next()?.parse::<u64>().ok()?;
        let reserved_bytes = lines.next()?.parse::<u64>().ok()?;
        let mount_bytes = decode_hex(lines.next()?)?;
        let mount_key = String::from_utf8(mount_bytes).ok()?;
        let partial_line = lines.next().unwrap_or("");
        let partial_path = if partial_line.is_empty() {
            None
        } else {
            let bytes = decode_hex(partial_line)?;
            Some(PathBuf::from(String::from_utf8(bytes).ok()?))
        };
        Some(Self {
            pid,
            tracker_id,
            mount_key,
            reserved_bytes,
            partial_path,
        })
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

/// Request to verify and reserve space on one filesystem volume across both
/// the in-process coordinator and concurrent `uvrip` processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeReservationRequest {
    pub mount_key: String,
    pub required_bytes: u64,
    pub available_bytes: u64,
    pub partial_path: Option<PathBuf>,
}

/// Cross-process storage reservation directory using OS-enforced advisory locks
/// (`flock` on Unix; `FILE_SHARE_READ | FILE_FLAG_DELETE_ON_CLOSE` on Windows) so
/// crashed or `SIGKILL`ed processes never leave stale space locks behind.
#[derive(Debug, Clone)]
pub struct SpaceLedger {
    dir: PathBuf,
}

impl Default for SpaceLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SpaceLedger {
    /// Uses `UVRIP_RESERVATION_DIR` when set; on Unix prefers an absolute
    /// `$XDG_RUNTIME_DIR/uvrip-space-reservations` and otherwise a per-UID
    /// directory inside `std::env::temp_dir()`; on non-Unix falls back to a
    /// directory inside `std::env::temp_dir()`.
    #[must_use]
    pub fn new() -> Self {
        #[cfg(unix)]
        let dir = resolve_default_ledger_dir_unix(
            env::var_os("UVRIP_RESERVATION_DIR").as_deref(),
            env::var_os("XDG_RUNTIME_DIR").as_deref(),
            &env::temp_dir(),
            current_euid(),
        );
        #[cfg(not(unix))]
        let dir = env::var_os("UVRIP_RESERVATION_DIR")
            .filter(|v| !v.is_empty())
            .map_or_else(
                || env::temp_dir().join("uvrip-space-reservations"),
                PathBuf::from,
            );
        Self { dir }
    }

    /// Creates a ledger rooted at an explicit directory (useful for isolated tests).
    #[must_use]
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Returns the ledger directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Atomically checks available space against BOTH `tracker` (in-process) AND live
    /// peer processes in this ledger, then acquires both in-process and cross-process guards.
    pub fn reserve_volumes(
        &self,
        tracker: &StorageReservationTracker,
        requests: &[VolumeReservationRequest],
    ) -> io::Result<Result<CombinedReservationGuard, StorageError>> {
        if requests.is_empty() {
            return Ok(Ok(CombinedReservationGuard {
                in_process: Vec::new(),
                _external: Vec::new(),
            }));
        }

        ensure_ledger_dir(&self.dir)?;

        // Coalesce requests targeting the same mount_key and sort keys deterministically
        // so cross-process volume locks are always acquired in canonical order.
        let mut sorted_keys: Vec<String> = requests.iter().map(|r| r.mount_key.clone()).collect();
        sorted_keys.sort();
        sorted_keys.dedup();

        let _locks = self.acquire_mount_locks(&sorted_keys)?;

        let pid = std::process::id();
        let tracker_id = tracker.tracker_id();
        let mut budgets = Vec::with_capacity(sorted_keys.len());
        let mut ledger_entries = Vec::new();

        for mount_key in &sorted_keys {
            let mut total_required = 0u64;
            let mut min_available = u64::MAX;
            let mut primary_partial = None;
            for req in requests.iter().filter(|r| &r.mount_key == mount_key) {
                total_required = total_required.saturating_add(req.required_bytes);
                min_available = min_available.min(req.available_bytes);
                if primary_partial.is_none() {
                    primary_partial.clone_from(&req.partial_path);
                }
            }

            let external_reserved = self.scan_external_reserved(mount_key, pid, tracker_id)?;
            let effective_available = min_available.saturating_sub(external_reserved);

            budgets.push(MountBudget {
                mount_key: mount_key.clone(),
                required_bytes: total_required,
                available_bytes: effective_available,
            });
            ledger_entries.push((
                mount_key.clone(),
                total_required,
                primary_partial,
                min_available,
                external_reserved,
            ));
        }

        let in_process = match tracker.reserve_budgets(&budgets) {
            Ok(guards) => guards,
            Err(StorageError::InsufficientSpace {
                mount_key,
                already_reserved_bytes,
                requested_bytes,
                headroom_bytes,
                ..
            }) => {
                let (_, _, _, raw_available, external_reserved) = ledger_entries
                    .iter()
                    .find(|entry| entry.0 == mount_key)
                    .expect("failed mount_key came from budgets");
                return Ok(Err(StorageError::InsufficientSpace {
                    mount_key,
                    available_bytes: *raw_available,
                    already_reserved_bytes: already_reserved_bytes
                        .saturating_add(*external_reserved),
                    requested_bytes,
                    headroom_bytes,
                }));
            }
        };

        let mut external_guards = Vec::with_capacity(ledger_entries.len());
        for (mount_key, reserved_bytes, partial_path, _, _) in ledger_entries {
            let record = LedgerRecord {
                pid,
                tracker_id,
                mount_key: mount_key.clone(),
                reserved_bytes,
                partial_path,
            };
            external_guards.push(self.write_record(&mount_key, &record)?);
        }

        Ok(Ok(CombinedReservationGuard {
            in_process,
            _external: external_guards,
        }))
    }

    fn acquire_mount_locks(&self, mount_keys: &[String]) -> io::Result<Vec<MountLock>> {
        let mut locks = Vec::with_capacity(mount_keys.len());
        for key in mount_keys {
            locks.push(acquire_mount_lock(&self.dir, key)?);
        }
        Ok(locks)
    }

    fn scan_external_reserved(
        &self,
        mount_key: &str,
        current_pid: u32,
        current_tracker_id: u64,
    ) -> io::Result<u64> {
        let prefix = format!("uvrip-resv-{}-", mount_hash(mount_key));
        let mut total_external = 0u64;
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return Ok(0);
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with(&prefix)
                || !Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("resv"))
            {
                continue;
            }
            if let Some(record) = read_live_record(&path)? {
                if record.mount_key == mount_key
                    && !(record.pid == current_pid && record.tracker_id == current_tracker_id)
                {
                    let already_on_disk = record
                        .partial_path
                        .as_deref()
                        .and_then(|p| fs::metadata(p).ok())
                        .map_or(0, |m| m.len())
                        .min(record.reserved_bytes);
                    let remaining = record.reserved_bytes.saturating_sub(already_on_disk);
                    total_external = total_external.saturating_add(remaining);
                }
            }
        }
        Ok(total_external)
    }

    fn write_record(&self, mount_key: &str, record: &LedgerRecord) -> io::Result<SpaceLedgerGuard> {
        let hash = mount_hash(mount_key);
        let payload = record.encode();
        for _ in 0..32 {
            let seq = NEXT_LEDGER_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = self
                .dir
                .join(format!("uvrip-resv-{hash}-{}-{seq}.resv", record.pid));
            match create_locked_record_file(&path, &payload) {
                Ok(file) => {
                    return Ok(SpaceLedgerGuard {
                        file: Some(file),
                        path,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique storage reservation record",
        ))
    }
}

/// Holds both the in-process `StorageReservationTracker` guards and the
/// cross-process advisory-locked ledger files until the rip finishes or aborts.
#[derive(Debug)]
pub struct CombinedReservationGuard {
    in_process: Vec<crate::coordinator::SpaceReservationGuard>,
    _external: Vec<SpaceLedgerGuard>,
}

impl CombinedReservationGuard {
    /// Returns the total bytes reserved across all volumes by this guard.
    #[must_use]
    pub fn total_reserved_bytes(&self) -> u64 {
        self.in_process
            .iter()
            .map(crate::coordinator::SpaceReservationGuard::reserved_bytes)
            .fold(0u64, u64::saturating_add)
    }

    /// Returns the primary volume key reserved by this guard.
    #[must_use]
    pub fn primary_mount_key(&self) -> &str {
        self.in_process
            .first()
            .map_or("", crate::coordinator::SpaceReservationGuard::mount_key)
    }
}

#[derive(Debug)]
struct SpaceLedgerGuard {
    file: Option<File>,
    path: PathBuf,
}

impl Drop for SpaceLedgerGuard {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
#[must_use]
fn resolve_default_ledger_dir_unix(
    override_dir: Option<&OsStr>,
    xdg_runtime_dir: Option<&OsStr>,
    temp_dir: &Path,
    euid: u32,
) -> PathBuf {
    if let Some(dir) = override_dir.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(xdg) = xdg_runtime_dir
        .filter(|v| !v.is_empty())
        .map(Path::new)
        .filter(|p| p.is_absolute())
    {
        return xdg.join("uvrip-space-reservations");
    }
    temp_dir.join(format!("uvrip-space-reservations-{euid}"))
}

#[cfg(unix)]
fn ensure_ledger_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn ensure_ledger_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)
}

pub(crate) fn mount_hash(mount_key: &str) -> String {
    // Stable 64-bit FNV-1a hex digest so lock/record filenames stay short and FS-safe.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in mount_key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

#[cfg(unix)]
struct MountLock {
    _file: File,
}

#[cfg(unix)]
fn acquire_mount_lock(dir: &Path, mount_key: &str) -> io::Result<MountLock> {
    let lock_path = dir.join(format!("uvrip-lock-{}.lock", mount_hash(mount_key)));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    flock_exclusive_blocking(&file)?;
    Ok(MountLock { _file: file })
}

#[cfg(unix)]
fn create_locked_record_file(path: &Path, payload: &[u8]) -> io::Result<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)?;
    flock_exclusive_blocking(&file)?;
    file.write_all(payload)?;
    file.flush()?;
    Ok(file)
}

#[cfg(unix)]
fn read_live_record(path: &Path) -> io::Result<Option<LedgerRecord>> {
    let mut file = match OpenOptions::new().read(true).open(path) {
        Ok(file) => file,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    if flock_try_exclusive(&file)? {
        // Acquired exclusive lock -> previous holder died; unlink stale file.
        drop(file);
        let _ = fs::remove_file(path);
        return Ok(None);
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    Ok(LedgerRecord::decode(&raw))
}

#[cfg(windows)]
struct MountLock {
    _guard: WindowsMutexGuard,
}

#[cfg(windows)]
fn acquire_mount_lock(_dir: &Path, mount_key: &str) -> io::Result<MountLock> {
    let name = format!(r"Local\UVRIP-SpaceLock-{}", mount_hash(mount_key));
    let guard = WindowsMutexGuard::acquire(&name)?;
    Ok(MountLock { _guard: guard })
}

#[cfg(windows)]
fn create_locked_record_file(path: &Path, payload: &[u8]) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_DELETE: u32 = 4;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)?;
    file.write_all(payload)?;
    file.flush()?;
    Ok(file)
}

#[cfg(windows)]
fn read_live_record(path: &Path) -> io::Result<Option<LedgerRecord>> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const FILE_SHARE_DELETE: u32 = 4;

    let mut file = match OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut raw = String::new();
    if file.read_to_string(&mut raw).is_err() {
        return Ok(None);
    }
    Ok(LedgerRecord::decode(&raw))
}

#[cfg(not(any(unix, windows)))]
struct MountLock;

#[cfg(not(any(unix, windows)))]
fn acquire_mount_lock(_dir: &Path, _mount_key: &str) -> io::Result<MountLock> {
    Ok(MountLock)
}

#[cfg(not(any(unix, windows)))]
fn create_locked_record_file(path: &Path, payload: &[u8]) -> io::Result<File> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(payload)?;
    file.flush()?;
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn read_live_record(path: &Path) -> io::Result<Option<LedgerRecord>> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Ok(None);
    };
    Ok(LedgerRecord::decode(&raw))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn unix_default_ledger_dir_prefers_override_then_absolute_xdg_then_per_uid_temp() {
        let tmp = Path::new("/tmp");
        assert_eq!(
            resolve_default_ledger_dir_unix(
                Some(OsStr::new("/custom/ledger")),
                Some(OsStr::new("/run/user/1000")),
                tmp,
                1000,
            ),
            PathBuf::from("/custom/ledger")
        );
        assert_eq!(
            resolve_default_ledger_dir_unix(None, Some(OsStr::new("/run/user/1000")), tmp, 1000),
            PathBuf::from("/run/user/1000/uvrip-space-reservations")
        );
        // Empty or relative XDG_RUNTIME_DIR must be ignored in favor of per-UID temp dir.
        assert_eq!(
            resolve_default_ledger_dir_unix(None, Some(OsStr::new("")), tmp, 1000),
            PathBuf::from("/tmp/uvrip-space-reservations-1000")
        );
        assert_eq!(
            resolve_default_ledger_dir_unix(None, Some(OsStr::new("relative/runtime")), tmp, 1000),
            PathBuf::from("/tmp/uvrip-space-reservations-1000")
        );
        assert_eq!(
            resolve_default_ledger_dir_unix(None, None, tmp, 4242),
            PathBuf::from("/tmp/uvrip-space-reservations-4242")
        );
    }

    #[test]
    fn unix_space_ledger_creates_0700_dir_and_reads_readonly_0444_records() {
        use std::os::unix::fs::PermissionsExt;

        let seq = NEXT_LEDGER_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = env::temp_dir().join(format!(
            "uvrip-ledger-uid-test-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let ledger_dir = root.join("ledger");

        // SpaceLedger::new() must point inside an absolute XDG_RUNTIME_DIR or per-UID dir.
        let default_ledger = SpaceLedger::new();
        let default_name = default_ledger
            .dir()
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("");
        assert!(
            default_name == "uvrip-space-reservations"
                || default_name == format!("uvrip-space-reservations-{}", current_euid())
                || env::var_os("UVRIP_RESERVATION_DIR").is_some_and(|v| !v.is_empty()),
            "unexpected default SpaceLedger dir: {}",
            default_ledger.dir().display()
        );

        let ledger = SpaceLedger::in_dir(&ledger_dir);
        let tracker = StorageReservationTracker::with_headroom(0);
        let initial_guard = ledger
            .reserve_volumes(
                &tracker,
                &[VolumeReservationRequest {
                    mount_key: "mode-check".to_owned(),
                    required_bytes: 1024,
                    available_bytes: 8192,
                    partial_path: None,
                }],
            )
            .expect("ledger io")
            .expect("fits");
        let mode = fs::metadata(&ledger_dir)
            .expect("ledger dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "ledger directory must be created with 0o700");
        drop(initial_guard);

        // Write a locked .resv record from a peer tracker and make it 0o444 (read-only).
        let peer_record = LedgerRecord {
            pid: std::process::id(),
            tracker_id: tracker.tracker_id().saturating_add(999),
            mount_key: "ro-vol".to_owned(),
            reserved_bytes: 4096,
            partial_path: None,
        };
        let ro_path = ledger_dir.join(format!("uvrip-resv-{}-peer-ro.resv", mount_hash("ro-vol")));
        let locked_file =
            create_locked_record_file(&ro_path, &peer_record.encode()).expect("create locked resv");
        fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o444)).expect("chmod 0444");

        // read_live_record must succeed via O_RDONLY + flock on a 0o444 file.
        let decoded = read_live_record(&ro_path)
            .expect("read_live_record on 0444")
            .expect("live locked record decoded");
        assert_eq!(decoded.mount_key, "ro-vol");
        assert_eq!(decoded.reserved_bytes, 4096);

        // Verify reserve_volumes observes the 0o444 peer reservation (4096 + 4096 > 6000).
        let err = ledger
            .reserve_volumes(
                &tracker,
                &[VolumeReservationRequest {
                    mount_key: "ro-vol".to_owned(),
                    required_bytes: 4096,
                    available_bytes: 6000,
                    partial_path: None,
                }],
            )
            .expect("ledger io")
            .expect_err("must account for 0o444 peer reservation");
        assert!(matches!(err, StorageError::InsufficientSpace { .. }));

        // Foreign unreadable 0o000 .resv file must be skipped gracefully (when non-root).
        let foreign_path =
            ledger_dir.join(format!("uvrip-resv-{}-foreign.resv", mount_hash("ro-vol")));
        fs::write(&foreign_path, b"foreign").expect("write foreign resv");
        fs::set_permissions(&foreign_path, fs::Permissions::from_mode(0o000)).expect("chmod 0000");
        if current_euid() != 0 {
            assert!(read_live_record(&foreign_path)
                .expect("PermissionDenied must be skipped")
                .is_none());
        }

        let _ = fs::set_permissions(&foreign_path, fs::Permissions::from_mode(0o600));
        let _ = fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o600));
        drop(locked_file);
        let _ = fs::remove_dir_all(&root);
    }
}
