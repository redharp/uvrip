//! OS-specific filesystem free-space probing, volume identification,
//! unbuffered file and raw optical device helpers, non-clobber atomic rename
//! primitives, and cross-process advisory locks.

use std::env;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

/// Linux `BTRFS_SUPER_MAGIC` (`statfs.f_type`) for grouping subvolumes by `f_fsid`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) const LINUX_BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;

/// Probed filesystem identity and unprivileged free space for a directory path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesystemSpace {
    /// Canonical volume/mount identifier shared by all paths on the same filesystem.
    pub mount_key: String,
    /// Bytes currently available to the calling user on that filesystem.
    pub available_bytes: u64,
}

/// Computes available filesystem bytes from 64-bit block count and block size
/// without 32-bit truncation, saturating at `u64::MAX`.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
#[must_use]
pub(crate) const fn compute_available_bytes(blocks_available: u64, block_size: u64) -> u64 {
    let product = (blocks_available as u128).saturating_mul(block_size as u128);
    if product > u64::MAX as u128 {
        u64::MAX
    } else {
        product as u64
    }
}

/// Builds a Linux filesystem reservation key that groups Btrfs subvolumes
/// sharing the same filesystem (`f_fsid`) onto one pool while falling back to
/// `unix-dev:{dev}` on other filesystems or when `f_fsid` is zero.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[must_use]
pub(crate) fn linux_mount_key(dev: u64, fs_type: u64, fsid: u64) -> String {
    if fs_type == LINUX_BTRFS_SUPER_MAGIC && fsid != 0 {
        format!("unix-fsid:{fsid:016x}")
    } else {
        format!("unix-dev:{dev}")
    }
}

/// Builds a macOS filesystem reservation key that groups sibling APFS volumes
/// (`diskNsM`) under their shared APFS container (`macos-apfs:diskN`) so they
/// draw from one reservation pool.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[must_use]
pub(crate) fn macos_mount_key(dev: u64, fstypename: &str, mntfromname: &str) -> String {
    if fstypename.eq_ignore_ascii_case("apfs") {
        if let Some(container) = macos_apfs_container(mntfromname) {
            return format!("macos-apfs:{container}");
        }
    }
    format!("unix-dev:{dev}")
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[must_use]
fn macos_apfs_container(mntfromname: &str) -> Option<&str> {
    let trimmed = mntfromname.trim().trim_end_matches('/');
    let stripped = trimmed
        .strip_prefix("/dev/r")
        .or_else(|| trimmed.strip_prefix("/dev/"))
        .unwrap_or(trimmed);
    let after_disk = stripped.strip_prefix("disk")?;
    let digit_len = after_disk.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return None;
    }
    let rest = &after_disk[digit_len..];
    if rest.is_empty()
        || (rest.starts_with('s') && rest.as_bytes().get(1).is_some_and(u8::is_ascii_digit))
    {
        Some(&stripped[..4 + digit_len])
    } else {
        None
    }
}

#[must_use]
fn normalize_macos_device_path(device: &str) -> Option<String> {
    let trimmed = device.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("/dev/rdisk")
        .or_else(|| trimmed.strip_prefix("/dev/disk"))?;
    if !rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some(format!("/dev/disk{rest}"))
}

/// Normalizes a macOS disk/slice device path (`/dev/rdisk4`, `/dev/disk4/`,
/// `/dev/disk4s1`, `/dev/disk4s1s1`) to its whole-disk path (`/dev/disk4`).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[must_use]
pub(crate) fn normalize_macos_whole_disk(device: &str) -> Option<String> {
    let normalized = normalize_macos_device_path(device)?;
    let after_disk = normalized.strip_prefix("/dev/disk")?;
    let digit_len = after_disk.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return None;
    }
    let rest = &after_disk[digit_len..];
    if rest.is_empty()
        || (rest.starts_with('s') && rest.as_bytes().get(1).is_some_and(u8::is_ascii_digit))
    {
        Some(format!("/dev/disk{}", &after_disk[..digit_len]))
    } else {
        None
    }
}

/// Matches a macOS block or raw device path (`/dev/diskN`, `/dev/rdiskN`,
/// `/dev/diskN/`, or `/dev/diskNsM`) against a `(mountpoint, mntfromname)`
/// mount table without touching the filesystem.
#[must_use]
pub fn match_macos_mountpoint_in_table(
    device: &str,
    mounts: &[(PathBuf, String)],
) -> Option<PathBuf> {
    let normalized_dev = normalize_macos_device_path(device)?;
    let mut slice_match: Option<PathBuf> = None;

    for (mountpoint, mnt_from) in mounts {
        let Some(normalized_from) = normalize_macos_device_path(mnt_from) else {
            continue;
        };
        if normalized_from == normalized_dev {
            return Some(mountpoint.clone());
        }
        if slice_match.is_none()
            && normalized_from
                .strip_prefix(&normalized_dev)
                .is_some_and(|suffix| {
                    suffix.starts_with('s')
                        && suffix.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
                })
        {
            slice_match = Some(mountpoint.clone());
        }
    }
    slice_match
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[must_use]
pub(crate) const fn is_windows_no_clobber_fallback_code(code: i32) -> bool {
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SAME_DEVICE: i32 = 17;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    const ERROR_CALL_NOT_IMPLEMENTED: i32 = 120;
    const ERROR_TOO_MANY_LINKS: i32 = 1142;

    matches!(
        code,
        ERROR_INVALID_FUNCTION
            | ERROR_NOT_SAME_DEVICE
            | ERROR_NOT_SUPPORTED
            | ERROR_INVALID_PARAMETER
            | ERROR_CALL_NOT_IMPLEMENTED
            | ERROR_TOO_MANY_LINKS
    )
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

/// Opens `path` read-only requesting OS unbuffered/direct I/O when supported,
/// returning `(file, direct_io_enabled)`.
///
/// - Windows: opens with `FILE_FLAG_NO_BUFFERING` (`(file, true)`).
/// - Linux: opens with `libc::O_DIRECT`; falls back to buffered `File::open`
///   (`(file, false)`) on `EINVAL` or `EOPNOTSUPP` (e.g. `tmpfs`, `procfs`, FUSE).
/// - macOS: opens with `File::open` and applies `fcntl(F_NOCACHE, 1)`
///   (`(file, true)` on success, `(file, false)` on `ENOTSUP`/`EINVAL`/`ENOTTY`).
/// - Other OS: buffered `File::open` (`(file, false)`).
pub fn open_unbuffered_read(path: &Path) -> io::Result<(File, bool)> {
    open_unbuffered_read_impl(path)
}

/// Hints to the OS that cached pages in `[offset, offset + len)` of `file` are
/// no longer needed (best-effort; errors are ignored).
pub fn drop_page_cache_range(file: &File, offset: u64, len: u64) {
    drop_page_cache_range_impl(file, offset, len);
}

/// Opens a raw optical/block device read-only for sector inspection.
///
/// On Linux, opens with `O_RDONLY | O_NONBLOCK | O_CLOEXEC` and rejects
/// non-seekable character device nodes (such as `/dev/sg*`) with
/// [`io::ErrorKind::InvalidInput`].
pub fn open_raw_device_readonly(path: &Path) -> io::Result<File> {
    open_raw_device_readonly_impl(path)
}

/// Probes the total byte capacity of an opened raw block/optical device.
///
/// Returns `None` for regular files, non-block nodes, or unsupported platforms.
#[must_use]
pub fn probe_device_size_bytes(file: &File) -> Option<u64> {
    probe_device_size_bytes_impl(file)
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
    #[cfg(target_os = "linux")]
    use std::fs::OpenOptions;
    use std::fs::{self, File};
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;
    #[cfg(target_os = "macos")]
    use std::path::PathBuf;

    use super::{compute_available_bytes, FilesystemSpace};

    fn path_to_cstring(path: &Path) -> io::Result<CString> {
        CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains interior NUL byte",
            )
        })
    }

    #[cfg(target_os = "linux")]
    fn fsid_to_u64(fsid: &libc::fsid_t) -> u64 {
        let mut bytes = [0u8; 8];
        let copy_len = std::mem::size_of::<libc::fsid_t>().min(bytes.len());
        // SAFETY: `fsid` is an initialized `libc::fsid_t` (`[c_int; 2]`, no padding)
        // and `copy_len <= size_of::<libc::fsid_t>()` and `<= bytes.len()`.
        unsafe {
            std::ptr::copy_nonoverlapping(
                std::ptr::from_ref(fsid).cast::<u8>(),
                bytes.as_mut_ptr(),
                copy_len,
            );
        }
        u64::from_le_bytes(bytes)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn probe_filesystem_space_anchored(anchor: &Path) -> io::Result<FilesystemSpace> {
        let meta = fs::metadata(anchor)?;
        let c_path = path_to_cstring(anchor)?;
        let mut stat = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `c_path` is a live NUL-terminated path string and `stat` points
        // to aligned, writable `libc::statfs` storage.
        let rc = unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `statfs` returned 0 and fully initialized `stat`.
        let stat = unsafe { stat.assume_init() };
        // `f_frsize` and `f_bsize` are signed (`__fsword_t`) on glibc and `c_ulong` on musl.
        #[allow(clippy::useless_conversion)]
        let block_size = u64::try_from(stat.f_frsize)
            .ok()
            .filter(|&v| v > 0)
            .or_else(|| u64::try_from(stat.f_bsize).ok())
            .unwrap_or(0);
        // `fsblkcnt_t` is `u64` on 64-bit Linux and `u32` on 32-bit Linux.
        #[allow(clippy::useless_conversion)]
        let blocks_avail = u64::from(stat.f_bavail);
        let available_bytes = compute_available_bytes(blocks_avail, block_size);
        // `f_type` is signed on glibc (`__fsword_t`) and unsigned on musl (`c_ulong`).
        #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
        let fs_type = (stat.f_type as u64) & 0xFFFF_FFFF;
        let mount_key = super::linux_mount_key(meta.dev(), fs_type, fsid_to_u64(&stat.f_fsid));
        Ok(FilesystemSpace {
            mount_key,
            available_bytes,
        })
    }

    #[cfg(target_os = "macos")]
    pub(super) fn probe_filesystem_space_anchored(anchor: &Path) -> io::Result<FilesystemSpace> {
        let meta = fs::metadata(anchor)?;
        let c_path = path_to_cstring(anchor)?;
        let mut stat = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `c_path` is a live NUL-terminated path string and `stat` points
        // to aligned, writable 64-bit `libc::statfs` storage (`statfs$INODE64`).
        let rc = unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `statfs` returned 0 and fully initialized `stat`.
        let stat = unsafe { stat.assume_init() };
        let available_bytes = compute_available_bytes(stat.f_bavail, u64::from(stat.f_bsize));
        let fstypename = c_char_buf_to_string(&stat.f_fstypename);
        let mntfromname = c_char_buf_to_string(&stat.f_mntfromname);
        let mount_key = super::macos_mount_key(meta.dev(), &fstypename, &mntfromname);
        Ok(FilesystemSpace {
            mount_key,
            available_bytes,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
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
        #[allow(clippy::useless_conversion)]
        let block_size = if stat.f_frsize > 0 {
            u64::from(stat.f_frsize)
        } else {
            u64::from(stat.f_bsize)
        };
        #[allow(clippy::useless_conversion)]
        let blocks_avail = u64::from(stat.f_bavail);
        let available_bytes = compute_available_bytes(blocks_avail, block_size);
        Ok(FilesystemSpace {
            mount_key,
            available_bytes,
        })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn open_unbuffered_read_impl(path: &Path) -> io::Result<(File, bool)> {
        use std::os::unix::fs::OpenOptionsExt;

        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECT)
            .open(path)
        {
            Ok(file) => Ok((file, true)),
            Err(err)
                if err
                    .raw_os_error()
                    .is_some_and(|code| code == libc::EINVAL || code == libc::EOPNOTSUPP) =>
            {
                Ok((File::open(path)?, false))
            }
            Err(err) => Err(err),
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn open_unbuffered_read_impl(path: &Path) -> io::Result<(File, bool)> {
        let file = File::open(path)?;
        // SAFETY: `file.as_raw_fd()` is an open, borrowed descriptor and
        // `F_NOCACHE` takes a single `c_int` flag (`1` disables page caching).
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1 as libc::c_int) };
        if rc != -1 {
            return Ok((file, true));
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL | libc::ENOTTY)
        ) {
            Ok((file, false))
        } else {
            Err(err)
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn open_unbuffered_read_impl(path: &Path) -> io::Result<(File, bool)> {
        Ok((File::open(path)?, false))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn drop_page_cache_range_impl(file: &File, offset: u64, len: u64) {
        let clamped_offset = libc::off_t::try_from(offset).unwrap_or(libc::off_t::MAX);
        let clamped_len = libc::off_t::try_from(len).unwrap_or(libc::off_t::MAX);
        // SAFETY: `file.as_raw_fd()` is an open, borrowed descriptor and
        // `posix_fadvise(POSIX_FADV_DONTNEED)` accepts scalar arguments only.
        let _ = unsafe {
            libc::posix_fadvise(
                file.as_raw_fd(),
                clamped_offset,
                clamped_len,
                libc::POSIX_FADV_DONTNEED,
            )
        };
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn drop_page_cache_range_impl(_file: &File, _offset: u64, _len: u64) {}

    #[cfg(target_os = "linux")]
    pub(super) fn open_raw_device_readonly_impl(path: &Path) -> io::Result<File> {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        if file.metadata()?.file_type().is_char_device() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "character device is not seekable",
            ));
        }
        Ok(file)
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn open_raw_device_readonly_impl(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn probe_device_size_bytes_impl(file: &File) -> Option<u64> {
        use std::os::unix::fs::FileTypeExt;

        // Linux `_IOR(0x12, 114, size_t)`: 0x8008_1272 on 64-bit, 0x8004_1272 on 32-bit.
        #[allow(clippy::cast_possible_wrap)]
        const BLKGETSIZE64: libc::Ioctl =
            (0x8000_1272_u32 | ((std::mem::size_of::<usize>() as u32) << 16)) as libc::Ioctl;

        if !file.metadata().ok()?.file_type().is_block_device() {
            return None;
        }
        let mut bytes: u64 = 0;
        // SAFETY: `file` is an open block device descriptor and `BLKGETSIZE64`
        // writes a single `u64` into the live `bytes` stack local.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), BLKGETSIZE64, &raw mut bytes) };
        if rc == 0 && bytes > 0 {
            Some(bytes)
        } else {
            None
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn probe_device_size_bytes_impl(file: &File) -> Option<u64> {
        const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x4004_6418;
        const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x4008_6419;

        let mut block_count: u64 = 0;
        let mut block_size: u32 = 0;
        // SAFETY: `file.as_raw_fd()` is an open descriptor; `DKIOCGETBLOCKCOUNT`
        // writes a `u64` and `DKIOCGETBLOCKSIZE` writes a `u32`.
        let rc_count =
            unsafe { libc::ioctl(file.as_raw_fd(), DKIOCGETBLOCKCOUNT, &raw mut block_count) };
        if rc_count != 0 {
            return None;
        }
        let rc_size =
            unsafe { libc::ioctl(file.as_raw_fd(), DKIOCGETBLOCKSIZE, &raw mut block_size) };
        if rc_size != 0 {
            return None;
        }
        block_count
            .checked_mul(u64::from(block_size))
            .filter(|&bytes| bytes > 0)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn probe_device_size_bytes_impl(_file: &File) -> Option<u64> {
        None
    }

    /// Returns the effective Unix user ID (`geteuid(2)`).
    #[must_use]
    pub(crate) fn current_euid() -> u32 {
        // SAFETY: `geteuid(2)` takes no arguments and cannot fail.
        unsafe { libc::geteuid() }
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

    /// Lists mounted macOS filesystems as deterministically sorted
    /// `(mountpoint, mntfromname)` pairs using non-blocking `getfsstat(MNT_NOWAIT)`.
    #[cfg(target_os = "macos")]
    #[must_use]
    pub fn list_macos_mounts() -> Vec<(PathBuf, String)> {
        // SAFETY: Passing NULL/0 queries the current mounted filesystem count.
        let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        let Ok(count_usize) = usize::try_from(count) else {
            return Vec::new();
        };
        if count_usize == 0 {
            return Vec::new();
        }
        let cap = count_usize.saturating_add(8);
        let Some(byte_len) = cap.checked_mul(std::mem::size_of::<libc::statfs>()) else {
            return Vec::new();
        };
        let Ok(bufsize) = libc::c_int::try_from(byte_len) else {
            return Vec::new();
        };
        let mut entries: Vec<MaybeUninit<libc::statfs>> = (0..cap)
            .map(|_| MaybeUninit::<libc::statfs>::uninit())
            .collect();
        // SAFETY: `entries` provides `bufsize` writable bytes aligned for `libc::statfs`.
        let actual = unsafe {
            libc::getfsstat(
                entries.as_mut_ptr().cast::<libc::statfs>(),
                bufsize,
                libc::MNT_NOWAIT,
            )
        };
        let Ok(actual_usize) = usize::try_from(actual) else {
            return Vec::new();
        };
        let filled = actual_usize.min(cap);
        let mut mounts = Vec::with_capacity(filled);
        for slot in &entries[..filled] {
            // SAFETY: `getfsstat` initialized the first `filled` entries.
            let entry = unsafe { slot.assume_init_ref() };
            let mnt_on = PathBuf::from(c_char_buf_to_string(&entry.f_mntonname));
            let mnt_from = c_char_buf_to_string(&entry.f_mntfromname);
            mounts.push((mnt_on, mnt_from));
        }
        mounts.sort();
        mounts
    }

    /// Resolves a macOS `/dev/diskN` or `/dev/rdiskN` block path to its mounted
    /// directory using non-blocking `getfsstat(MNT_NOWAIT)`.
    #[cfg(target_os = "macos")]
    #[must_use]
    pub fn resolve_macos_mountpoint(device: &str) -> Option<PathBuf> {
        let mounts = list_macos_mounts();
        super::match_macos_mountpoint_in_table(device, &mounts)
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
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::Path;
    use std::ptr;

    use super::FilesystemSpace;

    const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
    const DRIVE_CDROM: u32 = 5;

    const INFINITE: u32 = 0xFFFF_FFFF;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_ABANDONED: u32 = 0x0000_0080;

    #[repr(C)]
    struct GetLengthInformation {
        length: i64,
    }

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

    pub(super) fn open_unbuffered_read_impl(path: &Path) -> io::Result<(File, bool)> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_NO_BUFFERING)
            .open(path)?;
        Ok((file, true))
    }

    pub(super) fn drop_page_cache_range_impl(_file: &File, _offset: u64, _len: u64) {}

    pub(super) fn open_raw_device_readonly_impl(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    pub(super) fn probe_device_size_bytes_impl(file: &File) -> Option<u64> {
        let mut info = GetLengthInformation { length: 0 };
        let mut returned: u32 = 0;
        let out_size = u32::try_from(std::mem::size_of::<GetLengthInformation>()).ok()?;
        // SAFETY: `file.as_raw_handle()` is an open handle, `info` is live
        // writable `GET_LENGTH_INFORMATION` storage of size `out_size`, and
        // `returned` is a live `u32`.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                IOCTL_DISK_GET_LENGTH_INFO,
                ptr::null(),
                0,
                (&raw mut info).cast::<c_void>(),
                out_size,
                &raw mut returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 && returned >= out_size && info.length > 0 {
            u64::try_from(info.length).ok()
        } else {
            None
        }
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
        err.raw_os_error()
            .is_some_and(super::is_windows_no_clobber_fallback_code)
    }

    /// Returns `true` when `root` (e.g. `D:\`) refers to a Windows optical
    /// (`DRIVE_CDROM`) drive rather than a fixed, network, or RAM volume.
    #[must_use]
    pub(crate) fn is_windows_cdrom_root(root: &str) -> bool {
        let wide: Vec<u16> = root.encode_utf16().chain([0]).collect();
        // SAFETY: `wide` is a live NUL-terminated UTF-16 root path string.
        unsafe { GetDriveTypeW(wide.as_ptr()) == DRIVE_CDROM }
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

        fn GetDriveTypeW(root_path_name: *const u16) -> u32;

        fn DeviceIoControl(
            device: RawHandle,
            io_control_code: u32,
            in_buffer: *const c_void,
            in_buffer_size: u32,
            out_buffer: *mut c_void,
            out_buffer_size: u32,
            bytes_returned: *mut u32,
            overlapped: *mut c_void,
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
    use std::fs::File;
    use std::io;
    use std::path::Path;

    use super::FilesystemSpace;

    pub(super) fn probe_filesystem_space_anchored(_anchor: &Path) -> io::Result<FilesystemSpace> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub(super) fn open_unbuffered_read_impl(path: &Path) -> io::Result<(File, bool)> {
        Ok((File::open(path)?, false))
    }

    pub(super) fn drop_page_cache_range_impl(_file: &File, _offset: u64, _len: u64) {}

    pub(super) fn open_raw_device_readonly_impl(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    pub(super) fn probe_device_size_bytes_impl(_file: &File) -> Option<u64> {
        None
    }

    pub(super) fn try_atomic_no_clobber_rename_impl(_src: &Path, _dest: &Path) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub(super) fn is_no_clobber_fallback_os_error(_err: &io::Error) -> bool {
        false
    }
}

use imp::{
    drop_page_cache_range_impl, is_no_clobber_fallback_os_error, open_raw_device_readonly_impl,
    open_unbuffered_read_impl, probe_device_size_bytes_impl, probe_filesystem_space_anchored,
    try_atomic_no_clobber_rename_impl,
};

#[cfg(unix)]
pub(crate) use imp::{current_euid, flock_exclusive_blocking, flock_try_exclusive};
#[cfg(windows)]
pub(crate) use imp::{is_windows_cdrom_root, WindowsMutexGuard};
#[cfg(target_os = "macos")]
pub use imp::{list_macos_mounts, resolve_macos_mountpoint};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_available_bytes_preserves_values_above_16_tib_and_saturates() {
        // Regression: 32-bit statvfs::f_bavail wraps volumes above 16 TiB (2^32 * 4096 B).
        let blocks = (1u64 << 32) + 1024;
        let expected = blocks * 4096;
        assert!(expected > 16 * 1024 * 1024 * 1024 * 1024);
        assert_eq!(compute_available_bytes(blocks, 4096), expected);
        assert_eq!(compute_available_bytes(u64::MAX, 4096), u64::MAX);
    }

    #[test]
    fn match_macos_mountpoint_in_table_handles_raw_slices_slashes_custom_mounts_and_disk40() {
        let mounts = vec![
            (PathBuf::from("/"), "/dev/disk3s1s1".to_owned()),
            (PathBuf::from("/Volumes/OTHER"), "/dev/disk40".to_owned()),
            (
                PathBuf::from("/Volumes/OTHER_SLICE"),
                "/dev/disk40s1".to_owned(),
            ),
            (
                PathBuf::from("/mnt/optical/BD_DISC"),
                "/dev/disk4s1".to_owned(),
            ),
        ];

        assert_eq!(
            match_macos_mountpoint_in_table("/dev/disk4", &mounts),
            Some(PathBuf::from("/mnt/optical/BD_DISC"))
        );
        assert_eq!(
            match_macos_mountpoint_in_table("/dev/rdisk4", &mounts),
            Some(PathBuf::from("/mnt/optical/BD_DISC"))
        );
        assert_eq!(
            match_macos_mountpoint_in_table("/dev/disk4/", &mounts),
            Some(PathBuf::from("/mnt/optical/BD_DISC"))
        );
        assert_eq!(
            match_macos_mountpoint_in_table("/dev/disk4s1", &mounts),
            Some(PathBuf::from("/mnt/optical/BD_DISC"))
        );
        // Must not match `/dev/disk40` or `/dev/disk40s1` when searching for `/dev/disk4` alone.
        let disk40_only = vec![
            (PathBuf::from("/Volumes/OTHER"), "/dev/disk40".to_owned()),
            (
                PathBuf::from("/Volumes/OTHER_SLICE"),
                "/dev/disk40s1".to_owned(),
            ),
        ];
        assert_eq!(
            match_macos_mountpoint_in_table("/dev/disk4", &disk40_only),
            None
        );
        assert_eq!(
            match_macos_mountpoint_in_table("/dev/disk40", &disk40_only),
            Some(PathBuf::from("/Volumes/OTHER"))
        );
        assert_eq!(match_macos_mountpoint_in_table("/dev/disk", &mounts), None);
    }

    #[test]
    fn unix_mount_keys_group_btrfs_subvolumes_and_apfs_sibling_volumes() {
        // Linux Btrfs subvolumes have distinct st_dev values but share f_fsid.
        let subvol_home = linux_mount_key(42, LINUX_BTRFS_SUPER_MAGIC, 0x1122_3344_5566_7788);
        let subvol_tmp = linux_mount_key(43, LINUX_BTRFS_SUPER_MAGIC, 0x1122_3344_5566_7788);
        let other_btrfs = linux_mount_key(44, LINUX_BTRFS_SUPER_MAGIC, 0x8877_6655_4433_2211);
        assert_eq!(subvol_home, subvol_tmp);
        assert!(subvol_home.starts_with("unix-fsid:"));
        assert_ne!(subvol_home, other_btrfs);

        // Zero fsid or non-Btrfs falls back to unix-dev:{dev}.
        assert_eq!(
            linux_mount_key(42, LINUX_BTRFS_SUPER_MAGIC, 0),
            "unix-dev:42"
        );
        assert_eq!(linux_mount_key(99, 0xEF53, 0x1122_3344), "unix-dev:99");

        // macOS sibling APFS volumes share one container pool.
        let apfs_data = macos_mount_key(10, "apfs", "/dev/disk3s5");
        let apfs_vm = macos_mount_key(11, "apfs", "/dev/disk3s6");
        let apfs_snap = macos_mount_key(12, "apfs", "/dev/disk3s1s1");
        let apfs_other = macos_mount_key(13, "apfs", "/dev/disk30s1");
        assert_eq!(apfs_data, "macos-apfs:disk3");
        assert_eq!(apfs_data, apfs_vm);
        assert_eq!(apfs_data, apfs_snap);
        assert_eq!(apfs_other, "macos-apfs:disk30");

        // Non-APFS volumes stay distinct by st_dev.
        assert_eq!(macos_mount_key(14, "exfat", "/dev/disk3s1"), "unix-dev:14");
    }

    #[test]
    fn windows_no_clobber_fallback_codes_include_invalid_parameter_and_too_many_links() {
        for code in [1, 17, 50, 87, 120, 1142] {
            assert!(
                is_windows_no_clobber_fallback_code(code),
                "Windows error {code} should trigger no-clobber fallback"
            );
        }
        for non_fallback in [5, 80, 183] {
            assert!(
                !is_windows_no_clobber_fallback_code(non_fallback),
                "Windows error {non_fallback} must not trigger fallback"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_unbuffered_read_sets_o_direct_falls_back_on_einval_and_drops_page_cache() {
        use std::io::Write;
        use std::os::unix::io::AsRawFd;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let path = env::temp_dir().join(format!(
            "uvrip-odirect-test-{}-{}.bin",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        {
            let mut f = File::create(&path).expect("create test file");
            f.write_all(&vec![0xAB; 4096]).expect("write test page");
        }

        let (file, direct) = open_unbuffered_read(&path).expect("open_unbuffered_read");
        // SAFETY: `F_GETFL` on a live borrowed fd takes no extra arguments.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0, "F_GETFL failed");
        if direct {
            assert_ne!(
                flags & libc::O_DIRECT,
                0,
                "direct_io_enabled=true must have O_DIRECT set on fd"
            );
        } else {
            assert_eq!(
                flags & libc::O_DIRECT,
                0,
                "direct_io_enabled=false must not have O_DIRECT set on fd"
            );
        }

        // Verify drop_page_cache_range succeeds and clamps huge values safely.
        drop_page_cache_range(&file, 0, 4096);
        drop_page_cache_range(&file, u64::MAX, u64::MAX);
        assert_eq!(probe_device_size_bytes(&file), None);

        drop(file);
        let _ = fs::remove_file(&path);

        // Deterministically verify EINVAL fallback on procfs (and tmpfs if /dev/shm is writable).
        let (proc_file, proc_direct) =
            open_unbuffered_read(Path::new("/proc/self/stat")).expect("procfs fallback");
        assert!(
            !proc_direct,
            "procfs rejects O_DIRECT with EINVAL and must fall back to buffered read"
        );
        // SAFETY: `F_GETFL` on a live borrowed fd takes no extra arguments.
        let proc_flags = unsafe { libc::fcntl(proc_file.as_raw_fd(), libc::F_GETFL) };
        assert!(proc_flags >= 0);
        assert_eq!(proc_flags & libc::O_DIRECT, 0);
        drop(proc_file);

        // If /dev/shm exists and is writable, also verify consistency with F_GETFL
        // (older kernels reject O_DIRECT on tmpfs with EINVAL; Linux >= 6.13 allows it).
        if Path::new("/dev/shm").is_dir() {
            let shm_path = Path::new("/dev/shm").join(format!(
                "uvrip-odirect-shm-{}-{}.bin",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            if fs::write(&shm_path, b"tmpfs").is_ok() {
                let (shm_file, shm_direct) =
                    open_unbuffered_read(&shm_path).expect("tmpfs open_unbuffered_read");
                // SAFETY: `F_GETFL` on a live borrowed fd takes no extra arguments.
                let shm_flags = unsafe { libc::fcntl(shm_file.as_raw_fd(), libc::F_GETFL) };
                assert!(shm_flags >= 0);
                assert_eq!((shm_flags & libc::O_DIRECT) != 0, shm_direct);
                drop(shm_file);
                let _ = fs::remove_file(&shm_path);
            }
        }

        // open_raw_device_readonly must reject character devices (like /dev/null or /dev/sg*).
        let err = open_raw_device_readonly(Path::new("/dev/null"))
            .expect_err("character device must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
