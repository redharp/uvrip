//! Blu-ray Disc Library (`BDMV/META/DL/bdmt_*.xml`) metadata parsing,
//! UTF-8 / UTF-16 BOM decoding, and HDMV TOC-to-playlist mapping.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use uvrip_playlist::{parse_index_bdmv, parse_movie_object_bdmv, IndexObjectRef};
use uvrip_udf::{SectorReader, UdfBdmvSource};

const MAX_BDMT_XML_BYTES: u64 = 262_144;

/// Parsed Blu-ray Disc Library (`BDMV/META/DL/bdmt_*.xml`) metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BdmtMetadata {
    /// Human-readable disc title from `<di:title><di:name>...</di:name></di:title>`.
    pub disc_name: Option<String>,
    /// Optional 1-indexed Blu-ray title names from `<di:titleName titleNumber="N">`.
    pub title_names: BTreeMap<u16, String>,
}

pub(crate) fn decode_xml_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn is_generic_disc_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "" | "BDMV" | "BDMV_DISC" | "BDROM" | "BD-ROM" | "BLU-RAY" | "BLU-RAY DISC" | "DISC"
    )
}

fn is_bdmt_xml_filename(name: &str) -> Option<(bool, String)> {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("bdmt_")
        && Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("xml"))
    {
        let is_eng = lower == "bdmt_eng.xml";
        Some((!is_eng, lower))
    } else {
        None
    }
}

pub(crate) fn read_bdmt_from_dir(bdmv_root: &Path) -> BdmtMetadata {
    let Some(dl_dir) = super::resolve_child_entry(bdmv_root, "META", true)
        .and_then(|meta| super::resolve_child_entry(&meta, "DL", true))
    else {
        return BdmtMetadata::default();
    };
    let Ok(entries) = fs::read_dir(&dl_dir) else {
        return BdmtMetadata::default();
    };
    let mut xml_files: Vec<(bool, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if let Some((non_eng, lower)) = is_bdmt_xml_filename(name_str) {
            xml_files.push((non_eng, lower, entry.path()));
        }
    }
    xml_files.sort();
    for (_, _, path) in xml_files {
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_BDMT_XML_BYTES {
            continue;
        }
        if let Ok(bytes) = fs::read(&path) {
            let contents = decode_xml_bytes(&bytes);
            let parsed = parse_bdmt_xml(&contents);
            if parsed.disc_name.is_some() || !parsed.title_names.is_empty() {
                return parsed;
            }
        }
    }
    BdmtMetadata::default()
}

pub(crate) fn read_bdmt_from_udf<R: SectorReader>(source: &mut UdfBdmvSource<R>) -> BdmtMetadata {
    let vol = source.volume_mut();
    let (prefix, entries) = match vol.list_dir("BDMV/META/DL") {
        Ok(entries) => ("BDMV/META/DL", entries),
        Err(_) => match vol.list_dir("META/DL") {
            Ok(entries) => ("META/DL", entries),
            Err(_) => return BdmtMetadata::default(),
        },
    };

    let mut xml_files: Vec<(bool, String, String)> = Vec::new();
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        if let Some((non_eng, lower)) = is_bdmt_xml_filename(&entry.name) {
            xml_files.push((non_eng, lower, format!("{prefix}/{}", entry.name)));
        }
    }
    xml_files.sort();

    for (_, _, rel_path) in xml_files {
        let Ok(meta) = vol.stat(&rel_path) else {
            continue;
        };
        if meta.size > MAX_BDMT_XML_BYTES {
            continue;
        }
        if let Ok(bytes) = vol.read_file(&rel_path) {
            let contents = decode_xml_bytes(&bytes);
            let parsed = parse_bdmt_xml(&contents);
            if parsed.disc_name.is_some() || !parsed.title_names.is_empty() {
                return parsed;
            }
        }
    }
    BdmtMetadata::default()
}

/// Parses Blu-ray Disc Library metadata (`BDMV/META/DL/bdmt_*.xml`) to extract
/// the disc title (`<di:name>`) and optional 1-indexed TOC `<di:titleName>` map.
#[must_use]
pub fn parse_bdmt_xml(xml: &str) -> BdmtMetadata {
    let mut out = BdmtMetadata::default();

    // Extract disc title from <di:title>...<di:name>...</di:name></di:title>
    // (or bare <name>...</name> inside <title> / <discinfo>).
    let search_region = extract_first_tag_body(xml, "di:title")
        .or_else(|| extract_first_tag_body(xml, "title"))
        .unwrap_or(xml);
    if let Some(raw_name) = extract_first_tag_body(search_region, "di:name")
        .or_else(|| extract_first_tag_body(search_region, "name"))
    {
        let cleaned = clean_xml_text(raw_name);
        if !is_generic_disc_name(&cleaned) {
            out.disc_name = Some(cleaned);
        }
    }

    // Extract <di:titleName titleNumber="N">...</di:titleName> entries.
    for (attrs, body) in extract_all_tags(xml, "di:titleName")
        .into_iter()
        .chain(extract_all_tags(xml, "titleName"))
    {
        if let Some(title_num) = parse_xml_u16_attr(attrs, "titleNumber") {
            if title_num > 0 {
                let cleaned = clean_xml_text(body);
                if !cleaned.is_empty() {
                    out.title_names.entry(title_num).or_insert(cleaned);
                }
            }
        }
    }

    out
}

fn extract_first_tag_body<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    extract_all_tags(xml, tag)
        .into_iter()
        .next()
        .map(|(_, body)| body)
}

fn extract_all_tags<'a>(xml: &'a str, tag: &str) -> Vec<(&'a str, &'a str)> {
    let mut results = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let open_needle = format!("<{}", tag.to_ascii_lowercase());
    let close_needle = format!("</{}>", tag.to_ascii_lowercase());
    let mut cursor = 0usize;

    while let Some(rel_start) = lower[cursor..].find(&open_needle) {
        let start = cursor + rel_start;
        let after_name = start + open_needle.len();
        let next_byte = lower.as_bytes().get(after_name).copied();
        if !matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
            cursor = after_name;
            continue;
        }
        let Some(rel_gt) = lower[after_name..].find('>') else {
            break;
        };
        let gt_idx = after_name + rel_gt;
        if gt_idx > after_name && xml.as_bytes()[gt_idx - 1] == b'/' {
            cursor = gt_idx + 1;
            continue;
        }
        let attrs = &xml[after_name..gt_idx];
        let body_start = gt_idx + 1;
        let Some(rel_end) = lower[body_start..].find(&close_needle) else {
            break;
        };
        let body_end = body_start + rel_end;
        results.push((attrs, &xml[body_start..body_end]));
        cursor = body_end + close_needle.len();
    }
    results
}

fn parse_xml_u16_attr(attrs: &str, attr_name: &str) -> Option<u16> {
    let lower = attrs.to_ascii_lowercase();
    let needle = format!("{}=", attr_name.to_ascii_lowercase());
    let idx = lower.find(&needle)?;
    let rest = attrs[idx + needle.len()..].trim_start();
    let quote = rest.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let after_quote = &rest[1..];
    let end = after_quote.find(char::from(quote))?;
    after_quote[..end].trim().parse::<u16>().ok()
}

fn clean_xml_text(raw: &str) -> String {
    let decoded = decode_xml_entities(raw);
    let mut out = String::with_capacity(decoded.len());
    let mut last_space = false;
    for ch in decoded.trim().chars() {
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out
}

fn decode_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                if let Some(ch) = u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(ch);
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            _ if entity.starts_with('#') => {
                if let Some(ch) = entity[1..].parse::<u32>().ok().and_then(char::from_u32) {
                    out.push(ch);
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

pub(crate) fn map_bdmt_titles_to_playlists(
    title_names: &BTreeMap<u16, String>,
    index_bdmv: Option<&[u8]>,
    movie_object_bdmv: Option<&[u8]>,
) -> BTreeMap<String, String> {
    let mut mapped = BTreeMap::new();
    if title_names.is_empty() {
        return mapped;
    }
    let (Some(index_bytes), Some(mobj_bytes)) = (index_bdmv, movie_object_bdmv) else {
        return mapped;
    };
    let (Ok(index), Ok(mobj)) = (
        parse_index_bdmv(index_bytes),
        parse_movie_object_bdmv(mobj_bytes),
    ) else {
        return mapped;
    };

    for (&title_number, name) in title_names {
        let Some(entry) = index
            .titles
            .get(usize::from(title_number.saturating_sub(1)))
        else {
            continue;
        };
        let IndexObjectRef::Hdmv { object_id, .. } = entry.target else {
            continue;
        };
        let Some(object) = mobj.objects.get(usize::from(object_id)) else {
            continue;
        };
        let mut playlists = BTreeSet::new();
        for cmd in &object.commands {
            // HDMV Branch(0) / Play(2) / PlayPL(0), PlayPL_PI(1), play by mark (2) with immediate operand 1.
            if cmd.grp() == 0
                && cmd.sub_grp() == 2
                && cmd.imm_op1()
                && matches!(cmd.branch_opt(), 0..=2)
                && cmd.dst <= 99_999
            {
                playlists.insert(format!("{:05}.mpls", cmd.dst));
            }
        }
        if playlists.len() == 1 {
            if let Some(playlist) = playlists.into_iter().next() {
                mapped.entry(playlist).or_insert_with(|| name.clone());
            }
        }
    }
    mapped
}

pub(crate) fn format_toc_title_name(disc_label: &str, toc_name: &str) -> String {
    let trimmed_toc = toc_name.trim();
    let trimmed_disc = disc_label.trim();
    if trimmed_disc.is_empty()
        || trimmed_disc.eq_ignore_ascii_case("BDMV_DISC")
        || trimmed_toc
            .to_ascii_lowercase()
            .contains(&trimmed_disc.to_ascii_lowercase())
    {
        trimmed_toc.to_owned()
    } else {
        format!("{trimmed_disc} — {trimmed_toc}")
    }
}
