//! Mounted sources only. No optical transport is opened here.

use crate::{Error, Result, metadata};
use std::path::{Path, PathBuf};

const fn unavailable(message: &'static str) -> Error {
    Error::new("mounted_source_required", message)
}

/// Resolves a mounted folder, Windows drive/device root, or a device with one
/// Linux or macOS mount.
pub fn mounted_source(input: &Path) -> Result<PathBuf> {
    #[cfg(windows)]
    if let Some(root) = input.to_str().and_then(windows_drive_root) {
        return metadata::input_root(&root);
    }
    if input.is_dir() {
        return metadata::input_root(input);
    }
    #[cfg(target_os = "linux")]
    if input.starts_with("/dev") {
        return linux_mount(input);
    }
    #[cfg(target_os = "macos")]
    if input.to_str().is_some_and(is_macos_disk_device) {
        return macos_mount_with(input, uvrip_transport::resolve_macos_mountpoint);
    }
    Err(unavailable("provide a mounted Blu-ray folder"))
}

#[cfg(any(windows, test))]
fn windows_drive_root(raw: &str) -> Option<PathBuf> {
    let stripped = raw
        .strip_prefix(r"\\.\")
        .or_else(|| raw.strip_prefix(r"\\?\"))
        .unwrap_or(raw);
    if let [letter, b':'] | [letter, b':', b'\\' | b'/'] = stripped.as_bytes()
        && letter.is_ascii_alphabetic()
    {
        let drive = letter.to_ascii_uppercase() as char;
        Some(PathBuf::from(format!("{drive}:\\")))
    } else {
        None
    }
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_disk_device(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("/dev/disk")
        .or_else(|| trimmed.strip_prefix("/dev/rdisk"))
        .is_some_and(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))
}

#[cfg(any(target_os = "macos", test))]
fn macos_mount_with(
    input: &Path,
    resolver: impl FnOnce(&str) -> Option<PathBuf>,
) -> Result<PathBuf> {
    let raw = input
        .to_str()
        .ok_or_else(|| unavailable("the optical device path is invalid"))?;
    let mount =
        resolver(raw.trim()).ok_or_else(|| unavailable("the optical device is not mounted"))?;
    metadata::input_root(&mount)
}

#[cfg(target_os = "linux")]
fn linux_mount(input: &Path) -> Result<PathBuf> {
    use std::fs::File;
    use std::io::Read;

    const MAX_MOUNTINFO: u64 = 4 * 1024 * 1024;
    let mut contents = String::new();
    File::open("/proc/self/mountinfo")
        .and_then(|file| file.take(MAX_MOUNTINFO + 1).read_to_string(&mut contents))
        .map_err(|_| unavailable("mount information is unavailable"))?;
    if contents.len() as u64 > MAX_MOUNTINFO {
        return Err(unavailable("mount information exceeds the size limit"));
    }
    linux_mount_from_mountinfo(input, &contents)
}

#[cfg(target_os = "linux")]
fn linux_mount_from_mountinfo(input: &Path, contents: &str) -> Result<PathBuf> {
    let target = input
        .canonicalize()
        .map_err(|_| unavailable("the optical device is unavailable"))?;
    let mut found = None;
    for line in contents.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left = left.split_whitespace();
        if left.nth(3) != Some("/") {
            continue;
        }
        let Some(mount) = left.next() else { continue };
        let Some(source) = right.split_whitespace().nth(1) else {
            continue;
        };
        let Ok(source_path) = mount_field(source) else {
            continue;
        };
        if source_path.canonicalize().ok().as_ref() == Some(&target) {
            let mount = mount_field(mount)?;
            if found.as_ref().is_some_and(|old| old != &mount) {
                return Err(unavailable(
                    "choose one of the device's mounted folders explicitly",
                ));
            }
            found = Some(mount);
        }
    }
    metadata::input_root(&found.ok_or_else(|| unavailable("the optical device is not mounted"))?)
}

#[cfg(target_os = "linux")]
fn mount_field(raw: &str) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.as_bytes().iter();
    while let Some(&value) = bytes.next() {
        if value == b'\\' {
            let mut number = 0_u8;
            for _ in 0..3 {
                let digit = bytes
                    .next()
                    .copied()
                    .filter(|byte| (b'0'..=b'7').contains(byte));
                let digit = digit.ok_or_else(|| unavailable("invalid escaped mount path"))?;
                number = number
                    .checked_mul(8)
                    .and_then(|n| n.checked_add(digit - b'0'))
                    .ok_or_else(|| unavailable("invalid escaped mount path"))?;
            }
            out.push(number);
        } else {
            out.push(value);
        }
    }
    Ok(PathBuf::from(std::ffi::OsString::from_vec(out)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_MOUNT_TEST: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let id = NEXT_MOUNT_TEST.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("uvrip-mount-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn windows_drive_root_normalizes_letter_and_device_prefix_forms() {
        // Regression: \\.\X: and \\.\X:\ must normalize to X:\ alongside bare X:,
        // while non-drive device names and subdirectories remain untouched.
        for input in [
            "e:", "E:", r"E:\", "E:/", r"\\.\e:", r"\\.\E:", r"\\.\E:\", r"\\.\e:/", r"\\?\E:",
            r"\\?\E:\",
        ] {
            assert_eq!(
                windows_drive_root(input),
                Some(PathBuf::from(r"E:\")),
                "input={input}"
            );
        }
        for rejected in [
            r"\\.\CdRom0",
            r"\\.\PhysicalDrive0",
            r"E:\BDMV",
            r"\\.\E:\BDMV",
            "1:",
            "",
            "/dev/sr0",
        ] {
            assert_eq!(windows_drive_root(rejected), None, "input={rejected}");
        }
    }

    #[test]
    fn macos_mount_resolution_recognizes_disk_nodes_and_surfaces_unmounted_error() {
        // Regression: macOS /dev/disk* and /dev/rdisk* selectors must resolve via
        // mountpoint lookup and return mounted_source_required when unmounted.
        assert!(is_macos_disk_device("/dev/disk4"));
        assert!(is_macos_disk_device("/dev/rdisk4"));
        assert!(is_macos_disk_device("/dev/disk12s1"));
        assert!(is_macos_disk_device(" /dev/rdisk3s2 "));
        assert!(!is_macos_disk_device("/dev/disk"));
        assert!(!is_macos_disk_device("/dev/sr0"));
        assert!(!is_macos_disk_device("/Volumes/DISC"));

        let root = temp_test_dir("macos");
        let vol = root.join("MY_DISC");
        fs::create_dir_all(&vol).unwrap();
        let expected = vol.canonicalize().unwrap();

        let mounts = vec![
            (PathBuf::from("/"), "/dev/disk3s1s1".to_owned()),
            (vol.clone(), "/dev/disk4s1".to_owned()),
        ];
        let resolved = macos_mount_with(Path::new("/dev/rdisk4"), |dev| {
            uvrip_transport::match_macos_mountpoint_in_table(dev, &mounts)
        })
        .unwrap();
        assert_eq!(resolved, expected);

        let err = macos_mount_with(Path::new("/dev/disk5"), |dev| {
            uvrip_transport::match_macos_mountpoint_in_table(dev, &mounts)
        })
        .unwrap_err();
        assert_eq!(err.code, "mounted_source_required");
        assert_eq!(err.message, "the optical device is not mounted");

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_mountinfo_resolves_symlinked_optical_devices_and_escaped_mount_paths() {
        // Regression: /dev/cdrom -> sr0 relative symlinks and octal-escaped mount
        // directories (\040) must resolve to the canonical mounted root, while
        // multi-mount ambiguity and unmounted devices fail cleanly.
        use std::os::unix::fs::symlink;

        let root = temp_test_dir("linux");
        let dev_dir = root.join("dev");
        let mnt_dir = root.join("mnt/My Disc");
        let mnt_dir_2 = root.join("mnt/Other");
        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&mnt_dir).unwrap();
        fs::create_dir_all(&mnt_dir_2).unwrap();

        let sr0 = dev_dir.join("sr0");
        fs::write(&sr0, b"").unwrap();
        let cdrom = dev_dir.join("cdrom");
        symlink("sr0", &cdrom).unwrap();

        let escaped_mnt = mnt_dir.to_string_lossy().replace(' ', r"\040");
        let mountinfo = format!(
            "20 1 0:19 / /proc rw - proc proc rw\n\
             42 20 11:0 / {escaped_mnt} ro - udf {} ro\n",
            sr0.display()
        );

        let expected = mnt_dir.canonicalize().unwrap();
        assert_eq!(
            linux_mount_from_mountinfo(&cdrom, &mountinfo).unwrap(),
            expected
        );

        // Also match when mountinfo records the symlink and caller passes canonical /dev/sr0.
        let symlink_mountinfo = format!(
            "42 20 11:0 / {escaped_mnt} ro - udf {} ro\n",
            cdrom.display()
        );
        assert_eq!(
            linux_mount_from_mountinfo(&sr0, &symlink_mountinfo).unwrap(),
            expected
        );

        // Unmounted device returns mounted_source_required.
        let err = linux_mount_from_mountinfo(&cdrom, "20 1 0:19 / /proc rw - proc proc rw\n")
            .unwrap_err();
        assert_eq!(err.code, "mounted_source_required");
        assert_eq!(err.message, "the optical device is not mounted");

        // Multiple distinct mounts for the same device fail with explicit-folder guidance.
        let multi = format!(
            "{mountinfo}43 20 11:0 / {} ro - udf {} ro\n",
            mnt_dir_2.display(),
            cdrom.display()
        );
        let err = linux_mount_from_mountinfo(&cdrom, &multi).unwrap_err();
        assert_eq!(err.code, "mounted_source_required");

        let _ = fs::remove_dir_all(&root);
    }
}
