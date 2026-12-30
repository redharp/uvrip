//! Zero-JVM static BD-J manifest and text inspector (`dcx.xml`,
//! `playlists.xml`, `.properties`, and plain manifest files).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Category of static BD-J manifest file inspected without launching a JVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BdjManifestKind {
    DcxXml,
    PlaylistsXml,
    OtherXml,
    Properties,
    ManifestText,
}

/// A single extracted playlist reference with source file provenance.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BdjPlaylistHint {
    pub playlist: String,
    pub source_path: String,
    pub manifest_kind: BdjManifestKind,
}

/// Aggregated result from scanning static BD-J manifests.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StaticBdjHints {
    /// Deduplicated, sorted normalized playlist names (e.g. `"00800.mpls"`).
    pub playlists: Vec<String>,
    /// Deduplicated, sorted provenance records.
    pub hints: Vec<BdjPlaylistHint>,
    /// Number of input files inspected.
    pub files_scanned: usize,
}

impl StaticBdjHints {
    /// Returns `true` when no valid playlist declarations were discovered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.playlists.is_empty()
    }

    /// Returns the discovered playlists as a sorted set.
    #[must_use]
    pub fn playlist_set(&self) -> BTreeSet<String> {
        self.playlists.iter().cloned().collect()
    }
}

fn classify_manifest(path: &str) -> BdjManifestKind {
    let bare = path.rsplit(['/', '\\']).next().unwrap_or(path);
    if bare.eq_ignore_ascii_case("dcx.xml") {
        BdjManifestKind::DcxXml
    } else if bare.eq_ignore_ascii_case("playlists.xml") {
        BdjManifestKind::PlaylistsXml
    } else if std::path::Path::new(bare)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xml"))
    {
        BdjManifestKind::OtherXml
    } else if std::path::Path::new(bare)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("properties"))
    {
        BdjManifestKind::Properties
    } else {
        BdjManifestKind::ManifestText
    }
}

fn is_xml_kind(kind: BdjManifestKind) -> bool {
    matches!(
        kind,
        BdjManifestKind::DcxXml | BdjManifestKind::PlaylistsXml | BdjManifestKind::OtherXml
    )
}

fn strip_xml_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        if let Some(end) = after.find("-->") {
            rest = &after[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn parse_exact_five_digit_mpls(token: &str) -> Option<String> {
    let trimmed = token.trim().trim_matches(|ch| ch == '"' || ch == '\'');
    let bytes = trimmed.as_bytes();
    if bytes.len() == 5 && bytes.iter().all(u8::is_ascii_digit) {
        return Some(format!("{trimmed}.mpls"));
    }
    if bytes.len() == 10
        && bytes[..5].iter().all(u8::is_ascii_digit)
        && bytes[5..].eq_ignore_ascii_case(b".mpls")
    {
        return Some(format!("{}.mpls", &trimmed[..5]));
    }
    None
}

fn extract_explicit_mpls_tokens(text: &str, out: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    if len < 10 {
        return;
    }

    let mut i = 5;
    while i + 5 <= len {
        if bytes[i..i + 5].eq_ignore_ascii_case(b".mpls") {
            let digits_start = i - 5;
            let digits_valid = bytes[digits_start..i].iter().all(u8::is_ascii_digit);
            let left_boundary_ok =
                digits_start == 0 || !is_invalid_left_boundary(bytes[digits_start - 1]);
            let right_boundary_ok = i + 5 == len || !is_invalid_right_boundary(bytes[i + 5]);

            if digits_valid && left_boundary_ok && right_boundary_ok {
                let digits = &text[digits_start..i];
                out.insert(format!("{digits}.mpls"));
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

const fn is_invalid_left_boundary(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.'
}

const fn is_invalid_right_boundary(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_playlist_key(raw_key: &str) -> bool {
    let key = raw_key.trim().to_ascii_lowercase();
    if key.is_empty() {
        return false;
    }
    let last_segment = key
        .rsplit(['.', '_', '-', ':', '/'])
        .next()
        .unwrap_or(key.as_str());
    matches!(
        last_segment,
        "playlist" | "playlists" | "playlistid" | "mainplaylist" | "mpls"
    ) || key.ends_with("playlist_id")
        || key.ends_with("playlist.id")
        || key.ends_with("playlist-id")
}

fn extract_kv_declarations(text: &str, out: &mut BTreeSet<String>) {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with("//")
        {
            continue;
        }

        extract_explicit_mpls_tokens(line, out);

        let split_pos = line.find(['=', ':']);
        let Some(pos) = split_pos else {
            continue;
        };
        let key = &line[..pos];
        if !is_playlist_key(key) {
            continue;
        }
        let value = line[pos + 1..].trim();
        for item in value.split([',', ';']) {
            if let Some(playlist) = parse_exact_five_digit_mpls(item) {
                out.insert(playlist);
            }
        }
    }
}

fn is_xml_playlist_tag(tag_name: &str) -> bool {
    let bare = tag_name
        .rsplit(':')
        .next()
        .unwrap_or(tag_name)
        .to_ascii_lowercase();
    matches!(bare.as_str(), "playlist" | "mpls" | "mainplaylist")
}

fn extract_xml_declarations(xml: &str, out: &mut BTreeSet<String>) {
    let clean = strip_xml_comments(xml);
    extract_explicit_mpls_tokens(&clean, out);

    let bytes = clean.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let Some(rel_end) = clean[i..].find('>') else {
            break;
        };
        let tag_end = i + rel_end;
        let tag_inner = clean[i + 1..tag_end].trim();

        if tag_inner.is_empty()
            || tag_inner.starts_with('/')
            || tag_inner.starts_with('?')
            || tag_inner.starts_with('!')
        {
            i = tag_end + 1;
            continue;
        }

        let self_closing = tag_inner.ends_with('/');
        let header = tag_inner.trim_end_matches('/').trim();
        let mut parts = header.splitn(2, char::is_whitespace);
        let tag_name = parts.next().unwrap_or("");
        if let Some(attrs) = parts.next() {
            extract_xml_attribute_playlists(attrs, out);
        }

        if !self_closing && is_xml_playlist_tag(tag_name) {
            let body_start = tag_end + 1;
            if let Some(rel_close) = clean[body_start..].find('<') {
                let body = &clean[body_start..body_start + rel_close];
                if let Some(playlist) = parse_exact_five_digit_mpls(body) {
                    out.insert(playlist);
                }
            }
        }

        i = tag_end + 1;
    }
}

fn extract_xml_attribute_playlists(attrs: &str, out: &mut BTreeSet<String>) {
    let bytes = attrs.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let attr_name = &attrs[name_start..i];
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' {
            i += 1;
            continue;
        }
        i += 1;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            while i < len && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        i += 1;
        let val_start = i;
        while i < len && bytes[i] != quote {
            i += 1;
        }
        let attr_val = &attrs[val_start..i];
        if i < len {
            i += 1;
        }

        if is_playlist_key(attr_name) {
            for item in attr_val.split([',', ';']) {
                if let Some(playlist) = parse_exact_five_digit_mpls(item) {
                    out.insert(playlist);
                }
            }
        }
    }
}

/// Scans static BD-J manifest files (`dcx.xml`, `playlists.xml`, `.properties`,
/// and text manifests) for explicit `NNNNN.mpls` and `playlist=NNNNN`
/// declarations without invoking any JVM.
///
/// Results are deduplicated and sorted, ignoring commented-out or malformed
/// entries.
#[must_use]
pub fn scan_static_bdj_manifests(files: &[(&str, &str)]) -> StaticBdjHints {
    let mut all_playlists = BTreeSet::new();
    let mut hints = BTreeSet::new();

    for &(path, contents) in files {
        let kind = classify_manifest(path);
        let mut found = BTreeSet::new();

        if is_xml_kind(kind) {
            extract_xml_declarations(contents, &mut found);
        } else {
            extract_kv_declarations(contents, &mut found);
        }

        for playlist in found {
            all_playlists.insert(playlist.clone());
            hints.insert(BdjPlaylistHint {
                playlist,
                source_path: path.to_string(),
                manifest_kind: kind,
            });
        }
    }

    StaticBdjHints {
        playlists: all_playlists.into_iter().collect(),
        hints: hints.into_iter().collect(),
        files_scanned: files.len(),
    }
}
