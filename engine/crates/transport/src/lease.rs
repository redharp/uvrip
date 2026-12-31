//! Per-drive mutual-exclusion leases preventing flash and rip sessions from
//! contending on the same physical optical drive while allowing concurrent
//! operations on distinct drives.

use std::collections::HashMap;
use std::fmt;
#[cfg(any(target_os = "linux", all(test, unix)))]
use std::fs;
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;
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
    /// Canonical Linux sysfs SCSI device path shared by `/dev/sr*`, `/dev/sg*`,
    /// and any mountpoint backed by that optical drive.
    LinuxSysfs { path: String },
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
            Self::LinuxSysfs { path } => write!(f, "linux-sysfs:{path}"),
            Self::GenericPath(path) => write!(f, "path:{path}"),
        }
    }
}

impl DriveKey {
    /// Normalizes Windows drive root, device, extended-length, and subpath forms
    /// (`D:`, `D:\`, `\\.\D:`, `\\?\D:\BDMV`, `d:\bdmv`, `\\.\CdRom0`) into one
    /// canonical [`DriveKey`] so every reference to the same drive collides.
    #[must_use]
    pub fn from_windows_path(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }

        // Network shares (`\\?\UNC\...`, `\\.\UNC\...`, `\\server\share`) have no local drive root.
        if trimmed.len() >= 8
            && (trimmed[..8].eq_ignore_ascii_case(r"\\?\UNC\")
                || trimmed[..8].eq_ignore_ascii_case(r"\\.\UNC\"))
        {
            return None;
        }

        let after_prefix = if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
            rest
        } else if let Some(rest) = trimmed.strip_prefix(r"\\.\") {
            if let Some(cdrom_num) = strip_ascii_prefix_ignore_case(rest, "cdrom") {
                let digits = cdrom_num.trim_end_matches(['\\', '/']);
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Some(Self::GenericPath(format!(r"\\.\CDROM{digits}")));
                }
            }
            rest
        } else {
            trimmed
        };

        let bytes = after_prefix.as_bytes();
        if bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
        {
            let letter = bytes[0].to_ascii_uppercase() as char;
            return Some(Self::GenericPath(format!("{letter}:\\")));
        }

        None
    }

    /// Resolves a Linux optical device node (`/dev/sr*`, `/dev/sg*`, or a symlink
    /// to one) to its canonical sysfs SCSI device [`DriveKey`].
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn from_linux_device_node(path: &Path) -> Option<Self> {
        resolve_linux_device_node_with(
            path,
            Path::new("/sys"),
            &mut |p| fs::canonicalize(p).ok(),
            &mut linux_stat_device_node,
        )
    }
}

/// Resolves a platform drive, device node, or mounted disc path to a canonical
/// physical [`DriveKey`] so mounted paths, raw block devices, and SCSI generic
/// nodes for the same optical drive collide in [`DriveLeaseRegistry`].
///
/// - Linux: resolves mounted paths under `/proc/self/mounts` backed by an optical
///   `/dev/sr*` device (canonicalizing symlinked mount sources and unescaping
///   octal sequences), then maps `/dev/sr*` and `/dev/sg*` nodes through
///   `/sys/dev/{block|char}/{major}:{minor}/device` to [`DriveKey::LinuxSysfs`].
/// - Windows: normalizes optical (`DRIVE_CDROM`) drive paths (`D:`, `D:\`,
///   `\\.\D:`, `\\?\D:\BDMV`, `d:\bdmv`) to a single uppercase drive-root key
///   (`D:\`) and normalizes `\\.\CDROM*` device paths, returning `None` for
///   non-optical fixed-disk paths so concurrent local rips never collide.
/// - macOS: normalizes `/dev/rdiskN`, `/dev/diskN`, and `/dev/diskNsM` device
///   paths to `/dev/diskN`, returning `None` for non-device local paths so
///   mounted local directories stay distinct.
#[must_use]
pub fn resolve_platform_drive_key(path: &Path) -> Option<DriveKey> {
    resolve_platform_drive_key_impl(path)
}

#[cfg(any(windows, test))]
#[must_use]
fn resolve_windows_drive_key_with(
    raw: &str,
    mut is_cdrom_root: impl FnMut(&str) -> bool,
) -> Option<DriveKey> {
    let key = DriveKey::from_windows_path(raw)?;
    match &key {
        DriveKey::GenericPath(normalized) if normalized.starts_with(r"\\.\CDROM") => Some(key),
        DriveKey::GenericPath(root) if is_cdrom_root(root) => Some(key),
        _ => None,
    }
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn resolve_platform_drive_key_impl(path: &Path) -> Option<DriveKey> {
    let mounts_text = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    resolve_linux_drive_key_with(
        path,
        &mounts_text,
        Path::new("/sys"),
        |p| fs::canonicalize(p).ok(),
        linux_stat_device_node,
    )
}

#[cfg(target_os = "macos")]
fn resolve_platform_drive_key_impl(path: &Path) -> Option<DriveKey> {
    let raw = path.to_string_lossy();
    let whole_disk = crate::platform::normalize_macos_whole_disk(&raw)?;
    Some(DriveKey::GenericPath(whole_disk))
}

#[cfg(windows)]
fn resolve_platform_drive_key_impl(path: &Path) -> Option<DriveKey> {
    let raw = path.to_string_lossy();
    if DriveKey::from_windows_path(&raw).is_some() {
        return resolve_windows_drive_key_with(&raw, crate::platform::is_windows_cdrom_root);
    }
    let canonical = std::fs::canonicalize(path).ok()?;
    resolve_windows_drive_key_with(
        &canonical.to_string_lossy(),
        crate::platform::is_windows_cdrom_root,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn resolve_platform_drive_key_impl(_path: &Path) -> Option<DriveKey> {
    None
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxDevNodeKind {
    Block,
    Char,
}

#[cfg(target_os = "linux")]
fn linux_stat_device_node(path: &Path) -> Option<(LinuxDevNodeKind, u32, u32)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let meta = fs::metadata(path).ok()?;
    let file_type = meta.file_type();
    let kind = if file_type.is_block_device() {
        LinuxDevNodeKind::Block
    } else if file_type.is_char_device() {
        LinuxDevNodeKind::Char
    } else {
        return None;
    };
    let (major, minor) = linux_dev_major_minor(meta.rdev());
    Some((kind, major, minor))
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[must_use]
const fn linux_dev_major_minor(rdev: u64) -> (u32, u32) {
    let major =
        (((rdev & 0x0000_0000_000f_ff00) >> 8) | ((rdev & 0xffff_f000_0000_0000) >> 32)) as u32;
    let minor = ((rdev & 0x0000_0000_0000_00ff) | ((rdev & 0x0000_0fff_fff0_0000) >> 12)) as u32;
    (major, minor)
}

#[cfg(any(target_os = "linux", test))]
#[must_use]
fn unescape_proc_mounts_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if (b'0'..=b'3').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(any(target_os = "linux", test))]
#[must_use]
fn find_mount_source_for_path(target: &Path, mounts_text: &str) -> Option<PathBuf> {
    let mut best_match: Option<(usize, PathBuf)> = None;
    for line in mounts_text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(raw_source) = fields.next() else {
            continue;
        };
        let Some(raw_mount) = fields.next() else {
            continue;
        };
        let mount_path = PathBuf::from(unescape_proc_mounts_field(raw_mount));
        if target.starts_with(&mount_path) {
            let depth = mount_path.as_os_str().len();
            if best_match
                .as_ref()
                .is_none_or(|(best_depth, _)| depth >= *best_depth)
            {
                let source = PathBuf::from(unescape_proc_mounts_field(raw_source));
                best_match = Some((depth, source));
            }
        }
    }
    best_match.map(|(_, source)| source)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[must_use]
fn is_linux_sr_device_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(|name| name.strip_prefix("sr"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[must_use]
fn is_linux_optical_device_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(|name| name.strip_prefix("sr").or_else(|| name.strip_prefix("sg")))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[must_use]
fn sysfs_is_optical_rom(sysfs_root: &Path, kind: LinuxDevNodeKind, major: u32, minor: u32) -> bool {
    let kind_dir = match kind {
        LinuxDevNodeKind::Block => "block",
        LinuxDevNodeKind::Char => "char",
    };
    let type_path = sysfs_root
        .join("dev")
        .join(kind_dir)
        .join(format!("{major}:{minor}"))
        .join("device")
        .join("type");
    fs::read_to_string(type_path).is_ok_and(|raw| raw.trim() == "5")
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn resolve_linux_device_node_with<FCanon, FStat>(
    dev_path: &Path,
    sysfs_root: &Path,
    canonicalize_path: &mut FCanon,
    stat_device: &mut FStat,
) -> Option<DriveKey>
where
    FCanon: FnMut(&Path) -> Option<PathBuf>,
    FStat: FnMut(&Path) -> Option<(LinuxDevNodeKind, u32, u32)>,
{
    let canonical_dev = canonicalize_path(dev_path).unwrap_or_else(|| dev_path.to_path_buf());
    let is_named_optical = is_linux_optical_device_name(&canonical_dev);

    let (kind, major, minor) = stat_device(&canonical_dev)?;
    let is_rom = sysfs_is_optical_rom(sysfs_root, kind, major, minor);
    if !is_named_optical && !is_rom {
        return None;
    }

    let kind_dir = match kind {
        LinuxDevNodeKind::Block => "block",
        LinuxDevNodeKind::Char => "char",
    };
    let sysfs_device_link = sysfs_root
        .join("dev")
        .join(kind_dir)
        .join(format!("{major}:{minor}"))
        .join("device");
    if let Some(sysfs_canonical) = canonicalize_path(&sysfs_device_link) {
        return Some(DriveKey::LinuxSysfs {
            path: sysfs_canonical.to_string_lossy().into_owned(),
        });
    }

    if is_named_optical {
        return Some(DriveKey::GenericPath(
            canonical_dev.to_string_lossy().into_owned(),
        ));
    }
    None
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn resolve_linux_drive_key_with<FCanon, FStat>(
    path: &Path,
    mounts_text: &str,
    sysfs_root: &Path,
    mut canonicalize_path: FCanon,
    mut stat_device: FStat,
) -> Option<DriveKey>
where
    FCanon: FnMut(&Path) -> Option<PathBuf>,
    FStat: FnMut(&Path) -> Option<(LinuxDevNodeKind, u32, u32)>,
{
    let canonical = canonicalize_path(path).unwrap_or_else(|| path.to_path_buf());

    if let Some(key) = resolve_linux_device_node_with(
        &canonical,
        sysfs_root,
        &mut canonicalize_path,
        &mut stat_device,
    ) {
        return Some(key);
    }

    let mount_source = find_mount_source_for_path(&canonical, mounts_text)?;
    let canonical_source = canonicalize_path(&mount_source).unwrap_or(mount_source);
    if !is_linux_sr_device_name(&canonical_source) {
        let (kind, major, minor) = stat_device(&canonical_source)?;
        if kind != LinuxDevNodeKind::Block || !sysfs_is_optical_rom(sysfs_root, kind, major, minor)
        {
            return None;
        }
    }

    resolve_linux_device_node_with(
        &canonical_source,
        sysfs_root,
        &mut canonicalize_path,
        &mut stat_device,
    )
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

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    #[test]
    fn windows_drive_key_normalizes_all_drive_forms_to_collide_in_registry() {
        let expected = DriveKey::GenericPath(r"D:\".to_owned());
        for variant in [
            "D:",
            r"D:\",
            "D:/",
            r"\\.\D:",
            r"\\.\D:\",
            r"\\?\D:\BDMV",
            r"\\?\D:",
            r"d:\bdmv",
            "d:/BDMV/STREAM/00001.m2ts",
        ] {
            assert_eq!(
                DriveKey::from_windows_path(variant),
                Some(expected.clone()),
                "Windows variant {variant:?} must normalize to D:\\"
            );
            assert_eq!(
                resolve_windows_drive_key_with(variant, |root| root == r"D:\"),
                Some(expected.clone()),
                "DRIVE_CDROM resolver must normalize optical variant {variant:?}"
            );
        }

        // Fixed-disk folders/ISOs on C:\ must NOT collapse to one shared DriveKey.
        assert_eq!(
            resolve_windows_drive_key_with(r"C:\rips\movie1\BDMV", |root| root == r"D:\"),
            None
        );
        assert_eq!(
            resolve_windows_drive_key_with(r"\\.\CdRom0", |_| false),
            Some(DriveKey::GenericPath(r"\\.\CDROM0".to_owned()))
        );

        let registry = DriveLeaseRegistry::new();
        let rip = registry
            .acquire(
                DriveKey::from_windows_path(r"\\?\D:\BDMV").unwrap(),
                LeaseKind::ExclusiveRip,
            )
            .expect("lease mounted Windows path");
        assert!(matches!(
            registry.acquire(
                DriveKey::from_windows_path(r"\\.\d:").unwrap(),
                LeaseKind::ExclusiveFlash,
            ),
            Err(LeaseError::DriveBusyRipping { .. })
        ));
        drop(rip);

        assert_eq!(
            DriveKey::from_windows_path(r"\\.\CdRom0"),
            DriveKey::from_windows_path(r"\\.\cdrom0")
        );
        assert_eq!(DriveKey::from_windows_path(r"\\?\UNC\server\share"), None);
        assert_eq!(DriveKey::from_windows_path(r"\\server\share\BDMV"), None);
        assert_eq!(DriveKey::from_windows_path("/dev/sr0"), None);
    }

    #[test]
    fn proc_mounts_unescapes_octal_sequences_and_respects_path_boundaries() {
        assert_eq!(
            unescape_proc_mounts_field(r"/media/user/My\040BD\040Disc\134One"),
            r"/media/user/My BD Disc\One"
        );
        let mounts = "\
/dev/sda1 / ext4 rw 0 0\n\
/dev/sr0 /media/user/My\\040BD udf ro 0 0\n\
/dev/sr1 /media/user/My\\040BD2 udf ro 0 0\n";
        assert_eq!(
            find_mount_source_for_path(Path::new("/media/user/My BD/BDMV"), mounts),
            Some(PathBuf::from("/dev/sr0"))
        );
        assert_eq!(
            find_mount_source_for_path(Path::new("/media/user/My BD2/BDMV"), mounts),
            Some(PathBuf::from("/dev/sr1"))
        );
        assert_eq!(
            find_mount_source_for_path(Path::new("/home/user/BDMV"), mounts),
            Some(PathBuf::from("/dev/sda1"))
        );
    }

    #[cfg(unix)]
    struct FakeLinuxSysfs {
        root: PathBuf,
        drive0_target: PathBuf,
        drive1_target: PathBuf,
        disk_target: PathBuf,
        block_drive0_link: PathBuf,
        char_drive0_link: PathBuf,
        block_drive1_link: PathBuf,
        char_drive1_link: PathBuf,
        disk_link: PathBuf,
    }

    #[cfg(unix)]
    impl FakeLinuxSysfs {
        fn new() -> Self {
            use std::os::unix::fs::symlink;

            static SEQ: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "uvrip-sysfs-drivekey-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&root);

            let drive0_target = root.join("devices/pci0000:00/target2:0:0/2:0:0:0");
            let drive1_target = root.join("devices/pci0000:00/target2:0:1/2:0:1:0");
            let disk_target = root.join("devices/pci0000:00/target0:0:0/0:0:0:0");
            fs::create_dir_all(&drive0_target).unwrap();
            fs::create_dir_all(&drive1_target).unwrap();
            fs::create_dir_all(&disk_target).unwrap();
            fs::write(drive0_target.join("type"), "5\n").unwrap();
            fs::write(drive1_target.join("type"), "5\n").unwrap();
            fs::write(disk_target.join("type"), "0\n").unwrap();

            let block_drive0_link = root.join("dev/block/11:0/device");
            let char_drive0_link = root.join("dev/char/21:2/device");
            let block_drive1_link = root.join("dev/block/11:1/device");
            let char_drive1_link = root.join("dev/char/21:3/device");
            let disk_link = root.join("dev/block/8:1/device");

            for (link, target) in [
                (&block_drive0_link, &drive0_target),
                (&char_drive0_link, &drive0_target),
                (&block_drive1_link, &drive1_target),
                (&char_drive1_link, &drive1_target),
                (&disk_link, &disk_target),
            ] {
                fs::create_dir_all(link.parent().unwrap()).unwrap();
                symlink(target, link).unwrap();
            }

            Self {
                root,
                drive0_target,
                drive1_target,
                disk_target,
                block_drive0_link,
                char_drive0_link,
                block_drive1_link,
                char_drive1_link,
                disk_link,
            }
        }

        fn canonicalize(&self, p: &Path) -> Option<PathBuf> {
            match p.to_str() {
                Some("/dev/cdrom") => Some(PathBuf::from("/dev/sr0")),
                Some("/dev/sr0" | "/dev/sg2" | "/dev/sr1" | "/dev/sg3" | "/dev/sda1") => {
                    Some(p.to_path_buf())
                }
                _ if p == self.block_drive0_link || p == self.char_drive0_link => {
                    Some(self.drive0_target.clone())
                }
                _ if p == self.block_drive1_link || p == self.char_drive1_link => {
                    Some(self.drive1_target.clone())
                }
                _ if p == self.disk_link => Some(self.disk_target.clone()),
                _ => fs::canonicalize(p).ok(),
            }
        }
    }

    #[cfg(unix)]
    impl Drop for FakeLinuxSysfs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[cfg(unix)]
    fn fake_linux_stat(p: &Path) -> Option<(LinuxDevNodeKind, u32, u32)> {
        match p.to_str() {
            Some("/dev/sr0") => Some((LinuxDevNodeKind::Block, 11, 0)),
            Some("/dev/sg2") => Some((LinuxDevNodeKind::Char, 21, 2)),
            Some("/dev/sr1") => Some((LinuxDevNodeKind::Block, 11, 1)),
            Some("/dev/sg3") => Some((LinuxDevNodeKind::Char, 21, 3)),
            Some("/dev/sda1") => Some((LinuxDevNodeKind::Block, 8, 1)),
            _ => None,
        }
    }

    #[cfg(unix)]
    #[test]
    fn linux_mounted_path_sr_symlink_and_sg_resolve_to_identical_key_and_collide() {
        let sysfs = FakeLinuxSysfs::new();
        let mounts = "\
/dev/sda1 / ext4 rw 0 0\n\
/dev/cdrom /media/alice/My\\040Disc udf ro 0 0\n";
        let resolve = |raw: &str| {
            resolve_linux_drive_key_with(
                Path::new(raw),
                mounts,
                &sysfs.root,
                |p| sysfs.canonicalize(p),
                fake_linux_stat,
            )
        };

        let key_mount = resolve("/media/alice/My Disc/BDMV").expect("mounted disc path resolves");
        let key_block0 = resolve("/dev/sr0").expect("/dev/sr0 resolves");
        let key_cdrom = resolve("/dev/cdrom").expect("/dev/cdrom symlink resolves");
        let key_generic0 = resolve("/dev/sg2").expect("/dev/sg2 resolves");

        assert!(matches!(key_mount, DriveKey::LinuxSysfs { .. }));
        assert_eq!(key_mount, key_block0);
        assert_eq!(key_mount, key_cdrom);
        assert_eq!(key_mount, key_generic0);

        // Drive 1 resolves to a distinct key shared by /dev/sr1 and /dev/sg3.
        let key_block1 = resolve("/dev/sr1").expect("/dev/sr1 resolves");
        let key_generic1 = resolve("/dev/sg3").expect("/dev/sg3 resolves");
        assert_eq!(key_block1, key_generic1);
        assert_ne!(key_mount, key_block1);

        // Regular filesystem path on /dev/sda1 must NOT resolve as an optical drive key.
        assert_eq!(resolve("/home/alice/rips/BDMV"), None);

        // Verify mounted path, /dev/sr0, and /dev/sg2 all collide in DriveLeaseRegistry
        // while a second physical drive can be leased concurrently.
        let registry = DriveLeaseRegistry::new();
        let rip_mount = registry
            .acquire(key_mount, LeaseKind::ExclusiveRip)
            .expect("acquire rip via mounted path");
        assert!(matches!(
            registry.acquire(key_block0, LeaseKind::ExclusiveFlash),
            Err(LeaseError::DriveBusyRipping { .. })
        ));
        assert!(matches!(
            registry.acquire(key_generic0, LeaseKind::ExclusiveFlash),
            Err(LeaseError::DriveBusyRipping { .. })
        ));
        let rip_drive1 = registry
            .acquire(key_block1, LeaseKind::ExclusiveRip)
            .expect("second physical optical drive can be leased concurrently");
        drop(rip_drive1);
        drop(rip_mount);

        // Verify Linux rdev major/minor bit decoding matches kernel encoding.
        assert_eq!(linux_dev_major_minor(11 << 8), (11, 0));
        assert_eq!(linux_dev_major_minor((21 << 8) | 2), (21, 2));
    }

    #[test]
    fn macos_whole_disk_normalizer_unifies_raw_block_and_slice() {
        for variant in ["/dev/rdisk4", "/dev/disk4", "/dev/disk4/", "/dev/disk4s1"] {
            assert_eq!(
                crate::platform::normalize_macos_whole_disk(variant),
                Some("/dev/disk4".to_owned()),
                "macOS variant {variant:?} must normalize to /dev/disk4"
            );
        }
        assert_eq!(
            crate::platform::normalize_macos_whole_disk("/dev/disk"),
            None
        );
    }
}
