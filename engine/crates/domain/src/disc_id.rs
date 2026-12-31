//! Deterministic open disc-identity hashes computed purely from file listings
//! (`thediscdb_content_hash` and `matrix256`), with zero media-payload reads.

use std::borrow::Cow;

use sha2::{Digest, Sha256};

use crate::md5::Md5;

fn bare_filename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn is_m2ts_filename(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.is_empty() && ext.eq_ignore_ascii_case("m2ts"))
}

/// Computes the `TheDiscDB` Blu-ray content hash: lowercase MD5 hex over the
/// 8-byte little-endian byte sizes of all `*.m2ts` entries sorted by bare filename.
///
/// Non-`.m2ts` entries are ignored, and leading directory prefixes (with either
/// `/` or `\` separators) are stripped so bare names and full paths hash identically.
#[must_use]
pub fn thediscdb_content_hash(entries: &[(&str, u64)]) -> String {
    let mut m2ts: Vec<(String, &str, u64)> = entries
        .iter()
        .filter_map(|&(path, size)| {
            let bare = bare_filename(path);
            is_m2ts_filename(bare).then(|| (bare.to_ascii_lowercase(), bare, size))
        })
        .collect();
    m2ts.sort_unstable();

    let mut hasher = Md5::new();
    for (_, _, size) in m2ts {
        hasher.update(&size.to_le_bytes());
    }
    hex::encode(hasher.finalize())
}

fn normalize_separators(path: &str) -> Cow<'_, str> {
    if path.contains('\\') {
        Cow::Owned(path.replace('\\', "/"))
    } else {
        Cow::Borrowed(path)
    }
}

/// Computes the `matrix256` disc-tree hash: lowercase SHA-256 hex over sorted
/// `<path>\0<size>\n` records, normalizing `\` path separators to `/` so
/// Windows and Unix listings produce identical digests.
#[must_use]
pub fn matrix256(entries: &[(&str, u64)]) -> String {
    let mut sorted: Vec<(Cow<'_, str>, u64)> = entries
        .iter()
        .map(|&(path, size)| (normalize_separators(path), size))
        .collect();
    sorted.sort_unstable();

    let mut hasher = Sha256::new();
    for (path, size) in sorted {
        hasher.update(path.as_bytes());
        hasher.update(b"\0");
        hasher.update(size.to_string().as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}
