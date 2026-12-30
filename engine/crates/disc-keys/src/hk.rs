//! HKD framing, plaintext unit candidates, and disc-selected wrapped volumes.
//! Candidate presence is not a successful protected disc read.

use std::collections::BTreeSet;
use std::path::Path;

use crate::{DiscKeyContext, Error, Key, Result, UnitKeyCandidates, hk_archive, hk_wrapped};

const MAX_RECORDS: usize = 1_000_000;
const MAX_KEYS: usize = 65_536;

/// Non-secret coverage of the supplied cache. Unsupported records are retained
/// as counts so callers can explain why a cache might not resolve a disc.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HkCacheSummary {
    pub members: usize,
    pub records: usize,
    pub direct_unit_records: usize,
    pub plain_multi_records: usize,
    pub wrapped_records: usize,
    /// Recognized single-block type-0 volume records, including other discs.
    pub wrapped_volume_records: usize,
    /// Selected volume records actually unwrapped for this disc.
    pub decoded_wrapped_records: usize,
    /// Wrapped tag-0 records whose disc selector matches (or is a wildcard).
    pub matching_wrapped_records: usize,
    pub other_records: usize,
    pub unique_candidates: usize,
}

/// Imports plaintext unit candidates and matching wrapped volume candidates.
///
/// The wrapped volume subset is selected by the disc's HK fingerprint. The
/// returned pool must pass protected-unit validation before being usable.
pub fn resolve_hk_cache(
    context: &DiscKeyContext,
    path: &Path,
) -> Result<(UnitKeyCandidates, HkCacheSummary)> {
    context.verify_current()?;
    let parts = hk_archive::read_cache(path).map_err(invalid)?;
    let mut summary = HkCacheSummary {
        members: parts.len(),
        ..HkCacheSummary::default()
    };
    let mut unique = BTreeSet::new();
    let mut volumes = BTreeSet::new();
    for part in parts {
        parse_part(
            &part.bytes,
            &mut unique,
            &mut volumes,
            &mut summary,
            context.hk_selector(),
        )?;
    }
    if unique.is_empty() && volumes.is_empty() {
        return Err(Error::new(
            "hk_cache_unsupported",
            "HK cache contains no supported key records for this disc",
        ));
    }
    let candidates =
        context.resolve_hk_material(unique.into_iter().collect(), volumes.into_iter().collect())?;
    summary.unique_candidates = candidates.len();
    Ok((candidates, summary))
}

fn parse_part(
    bytes: &[u8],
    keys: &mut BTreeSet<Key>,
    volumes: &mut BTreeSet<Key>,
    summary: &mut HkCacheSummary,
    disc_selector: u32,
) -> Result<()> {
    let mut offset = 0usize;
    if bytes.is_empty() {
        return Err(invalid("empty HKD cache member"));
    }
    while offset < bytes.len() {
        let header = bytes
            .get(offset..offset + 8)
            .ok_or_else(|| invalid("truncated HKD section header"))?;
        if &header[..3] != b"HKD" {
            return Err(invalid("HKD section signature does not match"));
        }
        let tag = header[3];
        let blocks = usize::from(u16::from_be_bytes([header[4], header[5]])) + 1;
        let records = usize::from(u16::from_be_bytes([header[6], header[7]])) + 1;
        let record_bytes = blocks
            .checked_mul(16)
            .and_then(|n| n.checked_add(4))
            .ok_or_else(|| invalid("HKD record size overflows"))?;
        let length = records
            .checked_mul(record_bytes)
            .ok_or_else(|| invalid("HKD section size overflows"))?;
        offset += 8;
        let end = offset
            .checked_add(length)
            .ok_or_else(|| invalid("HKD section bounds overflow"))?;
        let section = bytes
            .get(offset..end)
            .ok_or_else(|| invalid("HKD section exceeds member bounds"))?;
        summary.records = summary
            .records
            .checked_add(records)
            .filter(|n| *n <= MAX_RECORDS)
            .ok_or_else(|| invalid("HK cache exceeds the record limit"))?;
        for record in section.chunks_exact(record_bytes) {
            let flags = u32::from_be_bytes(record[..4].try_into().expect("checked record header"));
            if tag == 2 && blocks == 1 && flags == 1 {
                summary.direct_unit_records += 1;
                let value = record[4..20].try_into().expect("checked direct key record");
                keys.insert(value);
            } else if flags & 0x8000_0000 != 0 {
                summary.wrapped_records += 1;
                let selector = flags & 0x00ff_ffff;
                let supported = tag == 0 && blocks == 1 && flags >> 24 == 0x80;
                if supported {
                    summary.wrapped_volume_records += 1;
                }
                if tag == 0 && (selector == 0 || disc_selector == 0 || selector == disc_selector) {
                    summary.matching_wrapped_records += 1;
                    if supported {
                        let wrapped = record[4..20].try_into().expect("checked wrapped volume");
                        volumes.insert(hk_wrapped::unwrap_volume(&wrapped));
                        summary.decoded_wrapped_records += 1;
                    }
                }
            } else if matches!(tag, 0x80 | 0x83) && blocks >= 2 {
                // Independent KEYDB correlation finds unit keys in these
                // plaintext multi-block records. Their other blocks remain
                // candidates until protected transport validation rejects them.
                summary.plain_multi_records += 1;
                for block in record[4..].as_chunks::<16>().0 {
                    keys.insert(*block);
                }
            } else {
                summary.other_records += 1;
            }
            if keys.len() > MAX_KEYS || volumes.len() > crate::MAX_CANDIDATES {
                return Err(invalid("HK cache exceeds the candidate limit"));
            }
        }
        offset = end;
    }
    Ok(())
}

const fn invalid(message: &'static str) -> Error {
    Error::new("hk_cache_invalid", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sections_and_keeps_wrapped_volumes_separate_from_unit_keys() {
        let mut data = vec![b'H', b'K', b'D', 0, 0, 0, 0, 0];
        data.extend_from_slice(&0x8000_0001u32.to_be_bytes());
        data.extend_from_slice(&[0x13; 16]);
        data.extend_from_slice(&[b'H', b'K', b'D', 2, 0, 0, 0, 1]);
        for _ in 0..2 {
            data.extend_from_slice(&1u32.to_be_bytes());
            data.extend_from_slice(&[0x37; 16]);
        }
        data.extend_from_slice(&[b'H', b'K', b'D', 0x83, 0, 1, 0, 0]);
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&[0x42; 32]);
        let mut keys = BTreeSet::new();
        let mut summary = HkCacheSummary::default();
        let mut volumes = BTreeSet::new();
        parse_part(&data, &mut keys, &mut volumes, &mut summary, 1).unwrap();
        assert_eq!(summary.matching_wrapped_records, 1);
        assert_eq!(summary.wrapped_volume_records, 1);
        assert_eq!(summary.decoded_wrapped_records, 1);
        assert_eq!(volumes.len(), 1);
        let mut unmatched = HkCacheSummary::default();
        parse_part(
            &data,
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            &mut unmatched,
            2,
        )
        .unwrap();
        assert_eq!(unmatched.matching_wrapped_records, 0);
        assert_eq!(unmatched.decoded_wrapped_records, 0);
        assert_eq!(
            keys.into_iter().collect::<Vec<_>>(),
            vec![[0x37; 16], [0x42; 16]]
        );
        assert_eq!(
            (
                summary.records,
                summary.direct_unit_records,
                summary.plain_multi_records,
                summary.wrapped_records,
                summary.other_records
            ),
            (4, 2, 1, 1, 0)
        );
    }

    #[test]
    fn rejects_truncated_sections_and_wrong_shapes_do_not_supply_keys() {
        for length in 0..28 {
            let mut data = vec![b'H', b'K', b'D', 2, 0, 0, 0, 0];
            data.extend_from_slice(&1u32.to_be_bytes());
            data.extend_from_slice(&[0x37; 16]);
            assert!(
                parse_part(
                    &data[..length],
                    &mut BTreeSet::new(),
                    &mut BTreeSet::new(),
                    &mut HkCacheSummary::default(),
                    1
                )
                .is_err()
            );
        }
        let mut data = vec![b'H', b'K', b'D', 2, 0, 0, 0, 0];
        data.extend_from_slice(&2u32.to_be_bytes());
        data.extend_from_slice(&[0x37; 16]);
        let mut keys = BTreeSet::new();
        parse_part(
            &data,
            &mut keys,
            &mut BTreeSet::new(),
            &mut HkCacheSummary::default(),
            1,
        )
        .unwrap();
        assert!(keys.is_empty());
        data[0] = b'X';
        assert!(
            parse_part(
                &data,
                &mut keys,
                &mut BTreeSet::new(),
                &mut HkCacheSummary::default(),
                1
            )
            .is_err()
        );
    }
}
