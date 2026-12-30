//! OS-specific filesystem free-space probing, volume identification,
//! non-clobber atomic rename primitives, and cross-process advisory locks.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Probed filesystem identity and unprivileged free space for a directory path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesystemSpace {
    /// Canonical volume/mount identifier shared by all paths on the same filesystem.
    pub mount_key: String,
    /// Bytes currently available to the calling user on that filesystem.
    pub available_bytes: u64,
}

/// Resolves the deepest existing directory ancestor for `path` so preflight space
/// probes work accurately even when `--output` subdirectories do not exist yet.
pub(crate) fn resolve_probe_anchor(path: &Path) -> io::Result<PathBuf> {
    let abs = if path.as_os_str().is_empty() {
        env::current_dir()?
    } else if path.is_relative() {
        env::current_dir()?.join(path)
    } else {
        path.to_path_buf()
    };

    let mut last_err: Option<io::Error> = None;
    for ancestor in abs.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        match fs::metadata(ancestor) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("path {} is not a directory", ancestor.display()),
                    ));
                }
                return Ok(fs::canonicalize(ancestor).unwrap_or_else(|_| ancestor.to_path_buf()));
            }
            Err(err) => last_err = Some(err),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no existing directory ancestor for {}", abs.display()),
        )
    }))
}

/// Probes real filesystem free space and canonical volume identity for `path`.
pub fn probe_filesystem_space(path: &Path) -> io::Result<FilesystemSpace> {
    let anchor = resolve_probe_anchor(path)?;
    probe_filesystem_space_anchored(&anchor)
}

/// Attempts an OS-native atomic rename that strictly refuses to overwrite `dest`.
pub(crate) fn try_atomic_no_clobber_rename(src: &Path, dest: &Path) -> io::Result<()> {
    try_atomic_no_clobber_rename_impl(src, dest)
}

/// Returns `true` when `err` indicates that the filesystem or kernel lacks
/// atomic no-clobber rename or hard-link support (or crosses filesystems),
/// and never returns `true` for `AlreadyExists`.
#[must_use]
pub(crate) fn is_no_clobber_fallback_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::AlreadyExists {
        return false;
    }
    if matches!(
        err.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::CrossesDevices
    ) {
        return true;
    }
    is_no_clobber_fallback_os_error(err)
}

#[cfg(unix)]
mod imp {
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;
    #[cfg(target_os = "macos")]
    use std::path::PathBuf;

    use super::FilesystemSpace;

    fn path_to_cstring(path: &Path) -> io::Result<CString> {
        CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains interior NUL byte",
            )
        })
    }

    pub(super) fn probe_filesystem_space_anchored(anchor: &Path) -> io::Result<FilesystemSpace> {
        let meta = fs::metadata(anchor)?;
        let mount_key = format!("unix-dev:{}", meta.dev());
        let c_path = path_to_cstring(anchor)?;
        let mut stat = MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: `c_path` is a live NUL-terminated path string and `stat` points
        // to aligned, writable `libc::statvfs` storage.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `statvfs` returned 0 and fully initialized `stat`.
        let stat = unsafe { stat.assume_init() };
        let block_size = if stat.f_frsize > 0 {
            u128::from(stat.f_frsize)
        } else {
            u128::from(stat.f_bsize)
        };
        let available_bytes =
            u64::try_from(u128::from(stat.f_bavail).saturating_mul(block_size)).unwrap_or(u64::MAX);
        Ok(FilesystemSpace {
            mount_key,
            available_bytes,
        })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn try_atomic_no_clobber_rename_impl(src: &Path, dest: &Path) -> io::Result<()> {
        let src_c = path_to_cstring(src)?;
        let dest_c = path_to_cstring(dest)?;
        // SAFETY: Both C strings are live and NUL-terminated for the duration of
        // the `SYS_renameat2` syscall with `AT_FDCWD` and `RENAME_NOREPLACE`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                src_c.as_ptr(),
                libc::AT_FDCWD,
                dest_c.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn try_atomic_no_clobber_rename_impl(src: &Path, dest: &Path) -> io::Result<()> {
        let src_c = path_to_cstring(src)?;
        let dest_c = path_to_cstring(dest)?;
        // SAFETY: Both C strings are live and NUL-terminated; `RENAME_EXCL`
        // requests exclusive non-overwriting rename on macOS.
        let rc = unsafe { libc::renamex_np(src_c.as_ptr(), dest_c.as_ptr(), libc::RENAME_EXCL) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn try_atomic_no_clobber_rename_impl(_src: &Path, _dest: &Path) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub(super) fn is_no_clobber_fallback_os_error(err: &io::Error) -> bool {
        const FALLBACK_ERRNOS: [libc::c_int; 7] = [
            libc::EXDEV,
            libc::ENOTSUP,
            libc::EOPNOTSUPP,
            libc::ENOSYS,
            libc::EPERM,
            libc::EINVAL,
            libc::EMLINK,
        ];
        err.raw_os_error()
            .is_some_and(|code| FALLBACK_ERRNOS.contains(&code))
    }

    /// Blocking exclusive `flock(2)` on an open file descriptor, retrying `EINTR`.
    pub(crate) fn flock_exclusive_blocking(file: &File) -> io::Result<()> {
        let fd = file.as_raw_fd();
        loop {
            // SAFETY: `fd` is an open, borrowed descriptor from `file`.
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
    }

    /// Non-blocking exclusive `flock(2)` returning `Ok(true)` if acquired,
    /// `Ok(false)` if another open file description already holds the lock.
    pub(crate) fn flock_try_exclusive(file: &File) -> io::Result<bool> {
        let fd = file.as_raw_fd();
        loop {
            // SAFETY: `fd` is an open, borrowed descriptor from `file`.
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(true);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => {
                    return Ok(false);
                }
                _ => return Err(err),
            }
        }
    }

    /// Resolves a macOS `/dev/diskN` or `/dev/rdiskN` block path to its mounted
    /// `/Volumes/<DISC>` directory using `statfs(2)`.
    #[cfg(target_os = "macos")]
    pub fn resolve_macos_mountpoint(device: &str) -> Option<PathBuf> {
        let trimmed = device.trim();
        let normalized_dev = if let Some(rest) = trimmed.strip_prefix("/dev/rdisk") {
            format!("/dev/disk{rest}")
        } else if trimmed.starts_with("/dev/disk") {
            trimmed.to_owned()
        } else {
            return None;
        };

        let entries = fs::read_dir("/Volumes").ok()?;
        for entry in entries.flatten() {
            let vol_path = entry.path();
            let Ok(c_vol) = path_to_cstring(&vol_path) else {
                continue;
            };
            let mut buf = MaybeUninit::<libc::statfs>::uninit();
            // SAFETY: `c_vol` is live and NUL-terminated; `buf` is valid `statfs` storage.
            let rc = unsafe { libc::statfs(c_vol.as_ptr(), buf.as_mut_ptr()) };
            if rc != 0 {
                continue;
            }
            // SAFETY: `statfs` succeeded and initialized `buf`.
            let buf = unsafe { buf.assume_init() };
            let mnt_from = c_char_buf_to_string(&buf.f_mntfromname);
            let mnt_on = c_char_buf_to_string(&buf.f_mntonname);
            let is_mount_root = Path::new(&mnt_on) == vol_path;
            let matches_dev = mnt_from == normalized_dev
                || mnt_from
                    .strip_prefix(&normalized_dev)
                    .is_some_and(|suffix| suffix.starts_with('s'));
            if is_mount_root && matches_dev {
                return Some(vol_path);
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    fn c_char_buf_to_string(buf: &[libc::c_char]) -> String {
        let bytes: Vec<u8> = buf
            .iter()
            .take_while(|&&ch| ch != 0)
            .map(|&ch| ch.to_ne_bytes()[0])
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::Path;
    use std::ptr;

    use super::FilesystemSpace;

    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SAME_DEVICE: i32 = 17;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_CALL_NOT_IMPLEMENTED: i32 = 120;

    const INFINITE: u32 = 0xFFFF_FFFF;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_ABANDONED: u32 = 0x0000_0080;

    fn path_to_wide(path: &Path) -> io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains interior NUL character",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    fn decode_wide_cstr(buf: &[u16]) -> String {
        let len = buf.iter().position(|&unit| unit == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    pub(super) fn probe_filesystem_space_anchored(anchor: &Path) -> io::Result<FilesystemSpace> {
        let wide = path_to_wide(anchor)?;
        let mut available_bytes: u64 = 0;
        // SAFETY: `wide` is live and NUL-terminated; `available_bytes` is live stack storage.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &raw mut available_bytes,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut mount_buf = vec![0u16; wide.len().max(260) + 16];
        // SAFETY: Both buffers are live and lengths match `mount_buf.len()`.
        let got_mount = unsafe {
            GetVolumePathNameW(
                wide.as_ptr(),
                mount_buf.as_mut_ptr(),
                u32::try_from(mount_buf.len()).unwrap_or(u32::MAX),
            )
        };
        let mount_key = if got_mount != 0 {
            let mount_str = decode_wide_cstr(&mount_buf);
            let mount_wide: Vec<u16> = mount_str.encode_utf16().chain([0]).collect();
            let mut guid_buf = [0u16; 64];
            // SAFETY: `mount_wide` is NUL-terminated and `guid_buf` is 64 UTF-16 units.
            let got_guid = unsafe {
                GetVolumeNameForVolumeMountPointW(mount_wide.as_ptr(), guid_buf.as_mut_ptr(), 64)
            };
            if got_guid != 0 {
                format!(
                    "win-vol:{}",
                    decode_wide_cstr(&guid_buf).to_ascii_lowercase()
                )
            } else {
                format!("win-mount:{}", mount_str.to_ascii_lowercase())
            }
        } else {
            format!("win-path:{}", anchor.to_string_lossy().to_ascii_lowercase())
        };

        Ok(FilesystemSpace {
            mount_key,
            available_bytes,
        })
    }

    pub(super) fn try_atomic_no_clobber_rename_impl(src: &Path, dest: &Path) -> io::Result<()> {
        let src_w = path_to_wide(src)?;
        let dest_w = path_to_wide(dest)?;
        // SAFETY: Both UTF-16 strings are live and NUL-terminated. `dwFlags = 0`
        // omits both `MOVEFILE_REPLACE_EXISTING` and `MOVEFILE_COPY_ALLOWED`.
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dest_w.as_ptr(), 0) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn is_no_clobber_fallback_os_error(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(
                ERROR_INVALID_FUNCTION
                    | ERROR_NOT_SAME_DEVICE
                    | ERROR_NOT_SUPPORTED
                    | ERROR_CALL_NOT_IMPLEMENTED
            )
        )
    }

    /// RAII lock backed by a Windows named mutex that automatically releases
    /// on drop (and recovers cleanly via `WAIT_ABANDONED` if a peer crashed).
    pub(crate) struct WindowsMutexGuard(OwnedHandle);

    impl WindowsMutexGuard {
        pub(crate) fn acquire(name: &str) -> io::Result<Self> {
            let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
            // SAFETY: `wide` is live and NUL-terminated; security attributes are optional.
            let raw = unsafe { CreateMutexW(ptr::null(), 0, wide.as_ptr()) };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `CreateMutexW` returned a valid uniquely-owned handle.
            let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
            // SAFETY: `handle` is a live synchronization mutex handle.
            let wait = unsafe { WaitForSingleObject(handle.as_raw_handle(), INFINITE) };
            if wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED {
                Ok(Self(handle))
            } else {
                Err(io::Error::last_os_error())
            }
        }
    }

    impl Drop for WindowsMutexGuard {
        fn drop(&mut self) {
            // SAFETY: This thread holds the mutex until `ReleaseMutex` runs.
            unsafe {
                let _ = ReleaseMutex(self.0.as_raw_handle());
            }
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            directory_name: *const u16,
            free_bytes_available_to_caller: *mut u64,
            total_number_of_bytes: *mut u64,
            total_number_of_free_bytes: *mut u64,
        ) -> i32;

        fn GetVolumePathNameW(
            file_name: *const u16,
            volume_path_name: *mut u16,
            buffer_length: u32,
        ) -> i32;

        fn GetVolumeNameForVolumeMountPointW(
            volume_mount_point: *const u16,
            volume_name: *mut u16,
            buffer_length: u32,
        ) -> i32;

        fn MoveFileExW(
            existing_file_name: *const u16,
            new_file_name: *const u16,
            flags: u32,
        ) -> i32;

        fn CreateMutexW(
            mutex_attributes: *const c_void,
            initial_owner: i32,
            name: *const u16,
        ) -> RawHandle;

        fn WaitForSingleObject(handle: RawHandle, milliseconds: u32) -> u32;

        fn ReleaseMutex(handle: RawHandle) -> i32;
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::io;
    use std::path::Path;

    use super::FilesystemSpace;

    pub(super) fn probe_filesystem_space_anchored(_anchor: &Path) -> io::Result<FilesystemSpace> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub(super) fn try_atomic_no_clobber_rename_impl(_src: &Path, _dest: &Path) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub(super) fn is_no_clobber_fallback_os_error(_err: &io::Error) -> bool {
        false
    }
}

use imp::{
    is_no_clobber_fallback_os_error, probe_filesystem_space_anchored,
    try_atomic_no_clobber_rename_impl,
};

#[cfg(target_os = "macos")]
pub use imp::resolve_macos_mountpoint;
#[cfg(windows)]
pub(crate) use imp::WindowsMutexGuard;
#[cfg(unix)]
pub(crate) use imp::{flock_exclusive_blocking, flock_try_exclusive};
