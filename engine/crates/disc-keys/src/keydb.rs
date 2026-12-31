// Adapted from the first-party UVRIP native worker keys.rs.
// Source SHA-256: 0999daa36c2babb90538a06b4d1b768dbcbf255baf7576e7d5b51e2b781fdc1a

use crate::{Error, Key, MAX_CANDIDATES, Result};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use uvrip_crypto::Aes128;

const MAX_KEYDB_BYTES: u64 = 128 * 1024 * 1024;
const MAX_KEYDB_ROW: usize = 64 * 1024;
const FILE_TOO_LARGE: Error = fail(
    "keydb_invalid",
    "local KEYDB exceeds the 128 MiB file limit",
);

#[derive(Default)]
pub(crate) struct Entry {
    pub(crate) units: Vec<Key>,
    pub(crate) volume: Vec<Key>,
}

const fn fail(code: &'static str, message: &'static str) -> Error {
    Error::new(code, message)
}

pub(crate) fn load(path: &Path, disc_id: &[u8; 20], unit_count: usize) -> Result<Entry> {
    let check_file = |metadata: fs::Metadata| {
        if !metadata.is_file() {
            return Err(fail("keydb_invalid", "local KEYDB must be a regular file"));
        }
        if metadata.len() > MAX_KEYDB_BYTES {
            return Err(FILE_TOO_LARGE);
        }
        Ok(())
    };
    check_file(
        fs::metadata(path)
            .map_err(|_| fail("keydb_invalid", "cannot inspect the local KEYDB file"))?,
    )?;
    let file =
        File::open(path).map_err(|_| fail("keydb_invalid", "cannot open the local KEYDB file"))?;
    check_file(
        file.metadata()
            .map_err(|_| fail("keydb_invalid", "cannot inspect the opened KEYDB file"))?,
    )?;
    keydb_entry(file, disc_id, unit_count)
}

fn trim_comment(data: &[u8]) -> &[u8] {
    data.split(|&byte| byte == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii()
}

fn strip_hex_prefix(data: &[u8]) -> &[u8] {
    data.strip_prefix(b"0x")
        .or_else(|| data.strip_prefix(b"0X"))
        .unwrap_or(data)
}

fn from_hex<const N: usize>(data: &[u8]) -> Option<[u8; N]> {
    let data = strip_hex_prefix(data.trim_ascii());
    if data.len() != N * 2 {
        return None;
    }
    let mut decoded = [0; N];
    for (out, pair) in decoded.iter_mut().zip(data.as_chunks::<2>().0) {
        let digit = |byte| (byte as char).to_digit(16).map(|value| value as u8);
        *out = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(decoded)
}

fn separate(bytes: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|&byte| byte == delimiter)?;
    Some((&bytes[..at], &bytes[at + 1..]))
}

pub(crate) fn append_unique(keys: &mut Vec<Key>, key: Key) -> Result<()> {
    if !keys.contains(&key) {
        if keys.len() == MAX_CANDIDATES {
            return Err(fail("keydb_invalid", "disc has too many candidate keys"));
        }
        keys.push(key);
    }
    Ok(())
}

fn collect_fields(fields: &[u8], count: usize, entry: &mut Entry) -> Result<()> {
    let mut fields = fields.split(|&byte| byte == b'|').skip(1).peekable();
    while let Some(field) = fields.next() {
        let flag = field.trim_ascii();
        if flag.eq_ignore_ascii_case(b"V") {
            let key = fields
                .next()
                .and_then(|data| from_hex(trim_comment(data)))
                .ok_or_else(|| {
                    fail(
                        "keydb_invalid",
                        "matching local KEYDB entry has an invalid volume key field",
                    )
                })?;
            append_unique(&mut entry.volume, key)?;
        } else if flag.eq_ignore_ascii_case(b"U") {
            let mut numbered = false;
            while let Some((number, hex)) = fields
                .peek()
                .and_then(|field| separate(trim_comment(field), b'-'))
            {
                let ordinal = std::str::from_utf8(number.trim_ascii())
                    .ok()
                    .and_then(|text| text.parse::<usize>().ok());
                let Some(ordinal) = ordinal else { break };
                numbered = true;
                let key = from_hex(hex).ok_or_else(|| {
                    fail(
                        "keydb_invalid",
                        "matching local KEYDB entry has an invalid unit key field",
                    )
                })?;
                if (1..=count).contains(&ordinal) {
                    append_unique(&mut entry.units, key)?;
                }
                fields.next();
            }
            if !numbered {
                return Err(fail(
                    "keydb_invalid",
                    "matching local KEYDB entry has no numbered unit key field",
                ));
            }
        }
    }
    Ok(())
}

// Drain the whole physical line, but retain only a bounded prefix for matching.
// Count discarded bytes and line endings against the file limit.
fn read_keydb_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> std::io::Result<usize> {
    line.clear();
    let mut read = 0;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(read);
        }
        let len = buf
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or(buf.len());
        let keep = len.min(MAX_KEYDB_ROW + 1 - line.len());
        line.extend_from_slice(&buf[..keep]);
        read += len;
        if let Some(&ending) = buf.get(len) {
            reader.consume(len + 1);
            if ending == b'\r' && reader.fill_buf()?.first() == Some(&b'\n') {
                reader.consume(1);
                read += 1;
            }
            return Ok(read + 1);
        }
        reader.consume(len);
    }
}

pub(crate) fn keydb_entry(reader: impl Read, disc_id: &[u8; 20], count: usize) -> Result<Entry> {
    let mut reader = BufReader::new(reader.take(MAX_KEYDB_BYTES + 1));
    let mut pending = Vec::new();
    let mut line = Vec::new();
    let mut entry = Entry::default();
    let mut total = 0;
    let mut matched = false;
    loop {
        let read = read_keydb_line(&mut reader, &mut line)
            .map_err(|_| fail("keydb_invalid", "cannot read the local KEYDB file"))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > MAX_KEYDB_BYTES {
            return Err(FILE_TOO_LARGE);
        }
        let oversized = line.len() > MAX_KEYDB_ROW;
        let line = line.trim_ascii();
        let (fragment, continues) = match line.strip_suffix(b"\\") {
            Some(fragment) => (fragment, true),
            None => (line, false),
        };
        let fields = if pending.is_empty() {
            let fragment = fragment.strip_prefix(b"\xef\xbb\xbf").unwrap_or(fragment);
            let Some((id, fields)) = separate(fragment, b'=') else {
                continue;
            };
            if from_hex::<20>(id).as_ref() != Some(disc_id) {
                continue;
            }
            matched = true;
            fields
        } else {
            fragment
        };
        if oversized || pending.len() + fields.len() > MAX_KEYDB_ROW {
            return Err(fail(
                "keydb_invalid",
                "matching local KEYDB entry exceeds the 64 KiB limit",
            ));
        }
        pending.extend_from_slice(fields);
        if !continues {
            collect_fields(&pending, count, &mut entry)?;
            pending.clear();
        }
    }
    if !pending.is_empty() {
        return Err(fail(
            "keydb_invalid",
            "matching local KEYDB entry is truncated",
        ));
    }
    if !matched {
        return Err(fail(
            "key_unavailable",
            "local KEYDB has no entry for this disc",
        ));
    }
    Ok(entry)
}

pub(crate) fn resolve(entry: Entry, encrypted: &[Key]) -> Result<Vec<Key>> {
    if entry.units.len() > MAX_CANDIDATES || entry.volume.len() > MAX_CANDIDATES {
        return Err(fail("keydb_invalid", "disc has too many candidate keys"));
    }
    let mut candidates = entry.units;
    let mut known: BTreeSet<Key> = candidates.iter().copied().collect();
    for volume in entry.volume {
        let cipher = Aes128::new(&volume);
        for slot in encrypted {
            let key = cipher.decrypt(slot);
            if known.insert(key) {
                if candidates.len() == MAX_CANDIDATES {
                    return Err(fail("keydb_invalid", "disc has too many candidate keys"));
                }
                candidates.push(key);
            }
        }
    }
    if candidates.is_empty() {
        return Err(fail(
            "key_unavailable",
            "matching local KEYDB entry has no usable unit key or volume key",
        ));
    }
    Ok(candidates)
}
