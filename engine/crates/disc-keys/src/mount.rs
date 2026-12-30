//! Mounted sources only. No optical transport is opened here.

use crate::{Error, Result, metadata};
use std::path::{Path, PathBuf};

const fn unavailable(message: &'static str) -> Error {
    Error::new("mounted_source_required", message)
}

/// Resolves a mounted folder, Windows drive root, or a device with one Linux mount.
pub fn mounted_source(input: &Path) -> Result<PathBuf> {
    #[cfg(windows)]
    if let Some(raw) = input.to_str()
        && raw.len() == 2
        && raw.as_bytes()[0].is_ascii_alphabetic()
        && raw.as_bytes()[1] == b':'
    {
        return metadata::input_root(&PathBuf::from(format!("{raw}\\")));
    }
    if input.is_dir() {
        return metadata::input_root(input);
    }
    #[cfg(target_os = "linux")]
    if input.starts_with("/dev") {
        return linux_mount(input);
    }
    Err(unavailable("provide a mounted Blu-ray folder"))
}

#[cfg(target_os = "linux")]
fn linux_mount(input: &Path) -> Result<PathBuf> {
    use std::fs::File;
    use std::io::Read;

    const MAX_MOUNTINFO: u64 = 4 * 1024 * 1024;
    let target = input
        .canonicalize()
        .map_err(|_| unavailable("the optical device is unavailable"))?;
    let mut contents = String::new();
    File::open("/proc/self/mountinfo")
        .and_then(|file| file.take(MAX_MOUNTINFO + 1).read_to_string(&mut contents))
        .map_err(|_| unavailable("mount information is unavailable"))?;
    if contents.len() as u64 > MAX_MOUNTINFO {
        return Err(unavailable("mount information exceeds the size limit"));
    }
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
        if mount_field(source)?.canonicalize().ok().as_ref() == Some(&target) {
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
