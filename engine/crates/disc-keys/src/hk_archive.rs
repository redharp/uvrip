//! Bounded, read-only import of HKD members from a user-supplied TAR archive.
//!
//! Nothing is extracted to disk. Only root-level `hkd_XXXXXXXX.bin` regular
//! members are selected; all archive headers and bounds are checked.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

const BLOCK: usize = 512;
const MAX_CACHE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MEMBERS: usize = 65_536;
const MAX_PART_BYTES: usize = 4 * 1024 * 1024;

pub(crate) struct CachePart {
    pub number: u32,
    pub bytes: Vec<u8>,
}

pub(crate) fn read_cache(path: &Path) -> Result<Vec<CachePart>, &'static str> {
    let before = std::fs::metadata(path).map_err(|_| "cannot inspect the local HK cache")?;
    if !before.is_file() || !(1024..=MAX_CACHE_BYTES).contains(&before.len()) {
        return Err("HK cache must be a regular TAR file within the size limit");
    }
    let file = File::open(path).map_err(|_| "cannot open the local HK cache")?;
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect the local HK cache")?;
    let length = metadata.len();
    if !metadata.is_file() || !(1024..=MAX_CACHE_BYTES).contains(&length) {
        return Err("HK cache must be a regular TAR file within the size limit");
    }
    let mut reader = BufReader::new(file.take(length + 1));
    read_archive(&mut reader, length)
}

fn octal(field: &[u8]) -> Result<usize, &'static str> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    if field[end..].iter().any(|b| !matches!(b, 0 | b' ')) {
        return Err("invalid TAR numeric field");
    }
    let digits = field[..end].trim_ascii();
    if digits.is_empty() {
        return Ok(0);
    }
    digits.iter().try_fold(0usize, |value, &digit| {
        if !(b'0'..=b'7').contains(&digit) {
            return Err("unsupported TAR numeric field");
        }
        value
            .checked_mul(8)
            .and_then(|v| v.checked_add(usize::from(digit - b'0')))
            .ok_or("TAR numeric field overflows")
    })
}

fn part_number(header: &[u8; BLOCK]) -> Option<u32> {
    let name = &header[..100];
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    let name = std::str::from_utf8(&name[..end]).ok()?;
    let number = name.strip_prefix("hkd_")?.strip_suffix(".bin")?;
    if number.len() != 8 || !number.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // Do not interpret a USTAR prefix as a root-level member.
    if header[257..262] == *b"ustar" && header[345..500].iter().any(|b| *b != 0) {
        return None;
    }
    u32::from_str_radix(number, 16).ok()
}

fn exact(reader: &mut impl Read, bytes: &mut [u8]) -> Result<(), &'static str> {
    reader
        .read_exact(bytes)
        .map_err(|_| "HK cache is truncated or unreadable")
}

fn read_archive(reader: &mut impl Read, length: u64) -> Result<Vec<CachePart>, &'static str> {
    if !length.is_multiple_of(BLOCK as u64) {
        return Err("HK cache TAR size is not block aligned");
    }
    let mut offset = 0u64;
    let mut parts = Vec::new();
    let mut numbers = BTreeSet::new();
    for member_index in 0..=MAX_MEMBERS {
        let mut header = [0u8; BLOCK];
        exact(reader, &mut header)?;
        offset += BLOCK as u64;
        if header == [0; BLOCK] {
            if length.saturating_sub(offset) < BLOCK as u64 {
                return Err("HK cache TAR terminator is incomplete");
            }
            while offset < length {
                exact(reader, &mut header)?;
                if header != [0; BLOCK] {
                    return Err("HK cache contains data after its TAR terminator");
                }
                offset += BLOCK as u64;
            }
            let mut extra = [0u8; 1];
            if reader
                .read(&mut extra)
                .map_err(|_| "cannot finish reading the HK cache")?
                != 0
            {
                return Err("HK cache changed while reading");
            }
            if parts.is_empty() {
                return Err("TAR file contains no supported HKD cache members");
            }
            parts.sort_unstable_by_key(|part: &CachePart| part.number);
            return Ok(parts);
        }
        if member_index == MAX_MEMBERS {
            return Err("HK cache exceeds the TAR member limit");
        }
        let checksum = octal(&header[148..156])?;
        let actual: usize = header
            .iter()
            .enumerate()
            .map(|(index, &value)| {
                if (148..156).contains(&index) {
                    usize::from(b' ')
                } else {
                    usize::from(value)
                }
            })
            .sum();
        if actual != checksum {
            return Err("HK cache TAR header checksum does not match");
        }
        if !matches!(header[156], 0 | b'0') {
            return Err("HK cache contains an unsupported TAR member type");
        }
        let size = octal(&header[124..136])?;
        let padded = size
            .checked_add(BLOCK - 1)
            .ok_or("TAR member size overflows")?
            / BLOCK
            * BLOCK;
        if padded as u64 > length.saturating_sub(offset) {
            return Err("HK cache TAR member exceeds archive bounds");
        }
        let number = part_number(&header);
        if number.is_some() && size > MAX_PART_BYTES {
            return Err("HKD cache member exceeds the size limit");
        }
        if let Some(number) = number {
            if !numbers.insert(number) {
                return Err("HK cache contains duplicate HKD member numbers");
            }
            let mut bytes = vec![0; size];
            exact(reader, &mut bytes)?;
            let mut padding = [0; BLOCK];
            exact(reader, &mut padding[..padded - size])?;
            parts.push(CachePart { number, bytes });
        } else {
            let mut discard = [0; BLOCK];
            for _ in 0..padded / BLOCK {
                exact(reader, &mut discard)?;
            }
        }
        offset += padded as u64;
    }
    Err("HK cache exceeds the TAR member limit")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(name: &str, bytes: &[u8]) -> Vec<u8> {
        let mut header = [0u8; BLOCK];
        header[..name.len()].copy_from_slice(name.as_bytes());
        let size = format!("{:011o}\0", bytes.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[156] = b'0';
        header[148..156].fill(b' ');
        let checksum: usize = header.iter().map(|&b| usize::from(b)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        let mut result = header.to_vec();
        result.extend_from_slice(bytes);
        result.resize(result.len().div_ceil(BLOCK) * BLOCK, 0);
        result
    }

    fn archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut data = Vec::new();
        for (name, bytes) in members {
            data.extend(member(name, bytes));
        }
        data.resize(data.len() + 2 * BLOCK, 0);
        data
    }

    #[test]
    fn imports_only_root_hkd_members_without_extracting() {
        let input = archive(&[
            ("hkd_00000201.bin", b"second"),
            ("other.tgz", b"ignore"),
            ("../hkd_00000202.bin", b"ignore"),
            ("hkd_00000200.bin", b"first"),
        ]);
        let parts = read_archive(&mut input.as_slice(), input.len() as u64).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(
            (parts[0].number, parts[0].bytes.as_slice()),
            (0x200, b"first".as_slice())
        );
        assert_eq!(parts[1].bytes, b"second");
    }

    #[test]
    fn rejects_corrupt_truncated_and_ambiguous_archives() {
        let input = archive(&[("hkd_00000200.bin", b"record")]);
        let mut corrupt = input.clone();
        corrupt[0] ^= 1;
        assert!(read_archive(&mut corrupt.as_slice(), corrupt.len() as u64).is_err());
        assert!(
            read_archive(
                &mut &input[..input.len() - BLOCK],
                (input.len() - BLOCK) as u64
            )
            .is_err()
        );
        let duplicate = archive(&[("hkd_00000200.bin", b"one"), ("hkd_00000200.bin", b"two")]);
        assert!(read_archive(&mut duplicate.as_slice(), duplicate.len() as u64).is_err());
        let mut appended = input;
        appended.extend_from_slice(&[1; BLOCK]);
        assert!(read_archive(&mut appended.as_slice(), appended.len() as u64).is_err());
    }

    #[test]
    fn rejects_non_octal_numeric_fields() {
        assert!(octal(b"0008\0 ").is_err());
        assert!(octal(b"123\0garbage").is_err());
        assert_eq!(octal(b" 00123\0 ").unwrap(), 0o123);
    }
}
