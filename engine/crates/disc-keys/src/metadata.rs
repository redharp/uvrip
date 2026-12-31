// Adapted from the first-party UVRIP native worker keys.rs.
// Source SHA-256: 0999daa36c2babb90538a06b4d1b768dbcbf255baf7576e7d5b51e2b781fdc1a

use crate::{Error, Key, MAX_CANDIDATES, Result};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_UNIT_KEY_FILE: u64 = 1024 * 1024;
const MAX_DIRECTORY_ENTRIES: usize = 8192;
const fn fail(code: &'static str, message: &'static str) -> Error {
    Error::new(code, message)
}

#[cfg(windows)]
fn is_link_like(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_type().is_symlink() || metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_link_like(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

fn member(root: &Path, dir: &Path, name: &str, directory: bool) -> Result<Option<PathBuf>> {
    let mut selected = None;
    for (index, entry) in dir
        .read_dir()
        .map_err(|_| fail("aacs_metadata", "cannot read AACS directory"))?
        .enumerate()
    {
        if index == MAX_DIRECTORY_ENTRIES {
            return Err(fail(
                "aacs_metadata",
                "AACS directory exceeds the entry limit",
            ));
        }
        let entry = entry.map_err(|_| fail("aacs_metadata", "cannot read AACS directory entry"))?;
        if !entry.file_name().eq_ignore_ascii_case(name) {
            continue;
        }
        let path = entry.path();
        let info = fs::symlink_metadata(&path)
            .map_err(|_| fail("aacs_metadata", "cannot open AACS metadata"))?;
        if selected.is_some()
            || is_link_like(&info)
            || (directory && !info.is_dir())
            || (!directory && !info.is_file())
        {
            return Err(fail("aacs_metadata", "ambiguous or unsafe AACS path"));
        }
        let path = path
            .canonicalize()
            .map_err(|_| fail("aacs_metadata", "cannot resolve AACS metadata"))?;
        if !path.starts_with(root) {
            return Err(fail(
                "aacs_metadata",
                "AACS metadata is outside the disc root",
            ));
        }
        selected = Some(path);
    }
    Ok(selected)
}

fn media_file(root: &Path, directory: &Path, name: &str) -> Result<Option<PathBuf>> {
    if let Some(path) = member(root, directory, name, false)? {
        return Ok(Some(path));
    }
    if let Some(backup) = member(root, directory, "DUPLICATE", true)?
        && let Some(path) = member(root, &backup, name, false)?
    {
        return Ok(Some(path));
    }
    Ok(None)
}

fn required_media_file(root: &Path, directory: &Path, name: &str) -> Result<PathBuf> {
    media_file(root, directory, name)?
        .ok_or_else(|| fail("aacs_metadata", "required AACS metadata is missing"))
}

fn read_unit_key_file(path: &Path) -> Result<Vec<u8>> {
    let file =
        File::open(path).map_err(|_| fail("aacs_metadata", "cannot open the unit key file"))?;
    let len = file
        .metadata()
        .map_err(|_| fail("aacs_metadata", "cannot inspect the unit key file"))?
        .len();
    if !(26..=MAX_UNIT_KEY_FILE).contains(&len) {
        return Err(fail("aacs_metadata", "invalid unit key file size"));
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(len + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| fail("aacs_metadata", "cannot read the unit key file"))?;
    if bytes.len() as u64 != len {
        return Err(fail("aacs_metadata", "unit key file changed while reading"));
    }
    Ok(bytes)
}

fn read_mkb_header(path: &Path) -> Result<([u8; 12], u64)> {
    let mut file =
        File::open(path).map_err(|_| fail("aacs_metadata", "cannot open the media key block"))?;
    let mut header = [0u8; 12];
    file.read_exact(&mut header)
        .map_err(|_| fail("aacs_metadata", "truncated media key block header"))?;
    let size = file
        .metadata()
        .map_err(|_| fail("aacs_metadata", "cannot inspect the media key block"))?
        .len();
    Ok((header, size))
}

fn stride_from_mkb_header(header: [u8; 12], mkb_len: u64) -> Result<usize> {
    let length = u32::from_be_bytes([0, header[1], header[2], header[3]]);
    if header[0] != 0x10 || length < 12 || u64::from(length) > mkb_len {
        return Err(fail("aacs_metadata", "invalid media key block type record"));
    }
    match u32::from_be_bytes(header[4..8].try_into().unwrap()) {
        0x0004_1003 => Ok(48),
        0x4814_1003 => Ok(64),
        _ => Err(fail(
            "aacs_unsupported",
            "only AACS 1.0 and 2.0 prerecorded media are supported",
        )),
    }
}

fn encrypted_unit_keys(bytes: &[u8], stride: usize) -> Result<Vec<Key>> {
    if bytes.len() < 26 || bytes[16] != 1 || bytes[17] != 1 {
        return Err(fail(
            "aacs_unsupported",
            "expected a single BDMV application in the unit key file",
        ));
    }
    if bytes[18] & 0x80 != 0 {
        return Err(fail(
            "aacs_unsupported",
            "sequence-key and unified media key blocks are unsupported",
        ));
    }
    let offset = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    let titles = usize::from(u16::from_be_bytes(bytes[24..26].try_into().unwrap()));
    let title_end = 26 + titles * 4;
    let block = bytes
        .get(offset..)
        .filter(|block| offset.is_multiple_of(16) && offset >= title_end && block.len() >= 48)
        .ok_or_else(|| fail("aacs_metadata", "invalid unit key block bounds"))?;
    let count = usize::from(u16::from_be_bytes(block[..2].try_into().unwrap()));
    if count == 0 || count > MAX_CANDIDATES {
        return Err(fail(
            "aacs_unsupported",
            "disc CPS unit count is outside the supported range",
        ));
    }
    let end = 48 + stride * (count - 1) + 16;
    if block.len() < end {
        return Err(fail(
            "aacs_metadata",
            "truncated encrypted unit key records",
        ));
    }

    Ok((0..count)
        .map(|index| {
            let start = 48 + stride * index;
            block[start..start + 16].try_into().unwrap()
        })
        .collect())
}

pub(crate) fn input_root(input: &Path) -> Result<PathBuf> {
    let info = fs::symlink_metadata(input).map_err(|_| {
        fail(
            "mounted_source_required",
            "cannot inspect the mounted disc folder",
        )
    })?;
    if !info.is_dir() || is_link_like(&info) {
        return Err(fail(
            "mounted_source_required",
            "choose a regular mounted disc folder",
        ));
    }
    let root = input.canonicalize().map_err(|_| {
        fail(
            "mounted_source_required",
            "cannot resolve the mounted disc folder",
        )
    })?;
    if root
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("BDMV"))
    {
        return root
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| fail("mounted_source_required", "BDMV has no disc root"));
    }
    Ok(root)
}

pub(crate) struct MediaKeys {
    pub(crate) bytes: Vec<u8>,
    pub(crate) wrapped: Vec<Key>,
    pub(crate) stride: usize,
}

fn contains_bd_plus(directory: &Path) -> Result<bool> {
    let items = directory
        .read_dir()
        .map_err(|_| fail("aacs_metadata", "cannot inspect disc protection markers"))?;
    for (index, item) in items.enumerate() {
        if index == MAX_DIRECTORY_ENTRIES {
            return Err(fail(
                "aacs_metadata",
                "disc directory exceeds the entry limit",
            ));
        }
        let name = item
            .map_err(|_| fail("aacs_metadata", "cannot inspect a disc protection marker"))?
            .file_name();
        if name.eq_ignore_ascii_case("BDSVM") || name.eq_ignore_ascii_case("BDPLUS") {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn parse_media_keys(
    unit_key_bytes: Vec<u8>,
    mkb_header: [u8; 12],
    mkb_len: u64,
    has_bd_plus: bool,
) -> Result<MediaKeys> {
    if has_bd_plus {
        return Err(fail(
            "unsupported_protection",
            "BD+ discs are outside the sampled transport validator",
        ));
    }
    if !(26..=MAX_UNIT_KEY_FILE).contains(&(unit_key_bytes.len() as u64)) {
        return Err(fail("aacs_metadata", "invalid unit key file size"));
    }
    let stride = stride_from_mkb_header(mkb_header, mkb_len)?;
    let wrapped = encrypted_unit_keys(&unit_key_bytes, stride)?;
    Ok(MediaKeys {
        bytes: unit_key_bytes,
        wrapped,
        stride,
    })
}

pub(crate) fn read_media_keys(root: &Path) -> Result<MediaKeys> {
    let has_bd_plus = contains_bd_plus(root)?
        || match member(root, root, "BDMV", true)? {
            Some(bdmv) => contains_bd_plus(&bdmv)?,
            None => false,
        };
    if has_bd_plus {
        return parse_media_keys(Vec::new(), [0; 12], 0, true);
    }
    let directory = member(root, root, "AACS", true)?
        .ok_or_else(|| fail("aacs_metadata", "AACS metadata directory is missing"))?;
    let unit_path = required_media_file(root, &directory, "UNIT_KEY_RO.INF")?;
    let mkb_path = required_media_file(root, &directory, "MKB_RO.INF")?;
    let bytes = read_unit_key_file(&unit_path)?;
    let (mkb_header, mkb_len) = read_mkb_header(&mkb_path)?;
    parse_media_keys(bytes, mkb_header, mkb_len, false)
}

pub(crate) fn clip_source(root: &Path, clip: &Path) -> Result<PathBuf> {
    let mut parts = Vec::with_capacity(3);
    for component in clip.components() {
        match component {
            std::path::Component::Normal(part) => parts.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::Prefix(_)
            | std::path::Component::RootDir
            | std::path::Component::ParentDir => {
                return Err(fail(
                    "source_io",
                    "choose an M2TS file directly in the mounted disc STREAM directory",
                ));
            }
        }
    }
    let [bdmv_part, stream_part, file_part] = parts.as_slice() else {
        return Err(fail(
            "source_io",
            "choose an M2TS file directly in the mounted disc STREAM directory",
        ));
    };
    if !bdmv_part.eq_ignore_ascii_case("BDMV") || !stream_part.eq_ignore_ascii_case("STREAM") {
        return Err(fail(
            "source_io",
            "choose an M2TS file directly in the mounted disc STREAM directory",
        ));
    }
    let Some(file_name) = file_part.to_str() else {
        return Err(fail(
            "source_io",
            "choose an M2TS file directly in the mounted disc STREAM directory",
        ));
    };
    if !Path::new(file_name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("m2ts"))
    {
        return Err(fail(
            "source_io",
            "choose an M2TS file directly in the mounted disc STREAM directory",
        ));
    }
    let bdmv = member(root, root, "BDMV", true)?
        .ok_or_else(|| fail("source_io", "BDMV directory is missing"))?;
    let stream = member(root, &bdmv, "STREAM", true)?
        .ok_or_else(|| fail("source_io", "STREAM directory is missing"))?;
    let path = member(root, &stream, file_name, false)?
        .ok_or_else(|| fail("source_io", "cannot inspect the selected clip"))?;
    if path.parent() != Some(stream.as_path())
        || !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("m2ts"))
    {
        return Err(fail(
            "source_io",
            "choose an M2TS file directly in the mounted disc STREAM directory",
        ));
    }
    Ok(path)
}
