//! CD-Text (`READ TOC` format `0x05`) 18-byte R-W pack parser and
//! `READ SUB-CHANNEL` (`0x02` MCN/UPC, `0x03` per-track ISRC) parsers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::CddaError;

const PACK_TYPE_TITLE: u8 = 0x80;
const PACK_TYPE_PERFORMER: u8 = 0x81;
const PACK_TYPE_SONGWRITER: u8 = 0x82;
const PACK_TYPE_COMPOSER: u8 = 0x83;
const PACK_TYPE_ARRANGER: u8 = 0x84;
const PACK_TYPE_MESSAGE: u8 = 0x85;
const PACK_TYPE_UPC_ISRC: u8 = 0x8E;
const PACK_TYPE_SIZE_INFO: u8 = 0x8F;

/// Character encoding advertised by CD-Text Size Information pack (`0x8F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CdTextEncoding {
    #[default]
    Iso8859_1,
    Ascii,
    ShiftJis,
}

/// Parsed CD-Text metadata for block 0 (primary language).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdTextMetadata {
    pub encoding: CdTextEncoding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_performer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_songwriter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_composer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_arranger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upc_ean: Option<String>,
    /// Per-track titles keyed by 1-based track number.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub track_titles: BTreeMap<u8, String>,
    /// Per-track performers keyed by 1-based track number.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub track_performers: BTreeMap<u8, String>,
    /// Per-track songwriters keyed by 1-based track number.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub track_songwriters: BTreeMap<u8, String>,
    /// Per-track composers keyed by 1-based track number.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub track_composers: BTreeMap<u8, String>,
    /// Per-track ISRCs keyed by 1-based track number.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub track_isrcs: BTreeMap<u8, String>,
}

impl CdTextMetadata {
    /// Returns `true` if no album or track metadata fields were populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.album_title.is_none()
            && self.album_performer.is_none()
            && self.album_songwriter.is_none()
            && self.album_composer.is_none()
            && self.album_arranger.is_none()
            && self.album_message.is_none()
            && self.upc_ean.is_none()
            && self.track_titles.is_empty()
            && self.track_performers.is_empty()
            && self.track_songwriters.is_empty()
            && self.track_composers.is_empty()
            && self.track_isrcs.is_empty()
    }
}

/// Computes the Red Book CD-Text CRC-16 (CRC-CCITT polynomial `0x1021`, init `0x0000`, final XOR `0xFFFF`).
#[must_use]
pub fn cdtext_pack_crc16(pack16: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in pack16 {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc ^ 0xFFFF
}

/// Parses an MMC `READ TOC (0x43)` Format `0x05` (CD-Text) response buffer.
///
/// Validates non-zero pack CRCs, extracts block 0 R-W 18-byte packs (`0x80` Title,
/// `0x81` Performer, `0x82` Songwriter, `0x83` Composer, `0x84` Arranger, `0x85` Message,
/// `0x8E` UPC/ISRC, `0x8F` Size Info), resolves `\t` repeat markers, and decodes
/// ISO-8859-1 / ASCII / Shift-JIS-safe UTF-8 text.
#[allow(clippy::too_many_lines)]
pub fn parse_cdtext(raw: &[u8]) -> Result<CdTextMetadata, CddaError> {
    if raw.len() < 4 {
        return Ok(CdTextMetadata::default());
    }
    let declared_len = usize::from(u16::from_be_bytes([raw[0], raw[1]])).saturating_add(2);
    let body = &raw[4..raw.len().min(declared_len)];
    if body.len() < 18 {
        return Ok(CdTextMetadata::default());
    }

    let mut encoding = CdTextEncoding::Iso8859_1;
    let mut dbcc_seen = false;
    // Collect raw byte streams per pack type (starting at track number from first pack).
    let mut streams: BTreeMap<u8, (u8, Vec<u8>)> = BTreeMap::new();

    for pack in body.as_chunks::<18>().0 {
        let pack_type = pack[0];
        let ext_flag = (pack[1] & 0x80) != 0;
        let track_no = pack[1] & 0x7F;
        let dbcc = (pack[3] & 0x80) != 0;
        let block_no = (pack[3] >> 4) & 0x07;

        // Only decode primary language block (block 0) and non-extension packs.
        if ext_flag || block_no != 0 {
            continue;
        }

        // Verify CRC-16 when non-zero (some legacy mastering tools leave CRC bytes as 0x0000).
        let stored_crc = u16::from_be_bytes([pack[16], pack[17]]);
        if stored_crc != 0 && stored_crc != cdtext_pack_crc16(&pack[..16]) {
            return Err(CddaError::InvalidCdText(format!(
                "CD-Text pack type {pack_type:#04x} failed CRC-16 check (stored={stored_crc:#06x})"
            )));
        }

        if pack_type == PACK_TYPE_SIZE_INFO {
            if track_no == 0 {
                encoding = match pack[4] {
                    0x01 => CdTextEncoding::Ascii,
                    0x80 => CdTextEncoding::ShiftJis,
                    _ => CdTextEncoding::Iso8859_1,
                };
            }
            continue;
        }

        if !matches!(
            pack_type,
            PACK_TYPE_TITLE
                | PACK_TYPE_PERFORMER
                | PACK_TYPE_SONGWRITER
                | PACK_TYPE_COMPOSER
                | PACK_TYPE_ARRANGER
                | PACK_TYPE_MESSAGE
                | PACK_TYPE_UPC_ISRC
        ) {
            continue;
        }

        dbcc_seen |= dbcc;
        let entry = streams
            .entry(pack_type)
            .or_insert_with(|| (track_no, Vec::new()));
        entry.1.extend_from_slice(&pack[4..16]);
    }

    let mut meta = CdTextMetadata {
        encoding,
        ..CdTextMetadata::default()
    };

    for (pack_type, (start_track, payload)) in streams {
        let strings = split_cdtext_strings(&payload, dbcc_seen, encoding);
        let mut prev_value: Option<String> = None;

        for (offset, raw_text) in strings.into_iter().enumerate() {
            let Ok(track_num) = u8::try_from(usize::from(start_track) + offset) else {
                break;
            };
            if track_num > 99 {
                break;
            }
            let resolved = if raw_text == "\t" {
                prev_value.clone().unwrap_or_default()
            } else {
                raw_text
            };
            let trimmed = resolved.trim().to_owned();
            if trimmed.is_empty() {
                continue;
            }
            prev_value = Some(trimmed.clone());

            match (pack_type, track_num) {
                (PACK_TYPE_TITLE, 0) => meta.album_title = Some(trimmed),
                (PACK_TYPE_TITLE, t) => {
                    meta.track_titles.insert(t, trimmed);
                }
                (PACK_TYPE_PERFORMER, 0) => meta.album_performer = Some(trimmed),
                (PACK_TYPE_PERFORMER, t) => {
                    meta.track_performers.insert(t, trimmed);
                }
                (PACK_TYPE_SONGWRITER, 0) => meta.album_songwriter = Some(trimmed),
                (PACK_TYPE_SONGWRITER, t) => {
                    meta.track_songwriters.insert(t, trimmed);
                }
                (PACK_TYPE_COMPOSER, 0) => meta.album_composer = Some(trimmed),
                (PACK_TYPE_COMPOSER, t) => {
                    meta.track_composers.insert(t, trimmed);
                }
                (PACK_TYPE_ARRANGER, 0) => meta.album_arranger = Some(trimmed),
                (PACK_TYPE_MESSAGE, 0) => meta.album_message = Some(trimmed),
                (PACK_TYPE_UPC_ISRC, 0) => meta.upc_ean = Some(trimmed),
                (PACK_TYPE_UPC_ISRC, t) => {
                    meta.track_isrcs.insert(t, trimmed);
                }
                _ => {}
            }
        }
    }

    Ok(meta)
}

fn split_cdtext_strings(payload: &[u8], dbcc: bool, encoding: CdTextEncoding) -> Vec<String> {
    let mut out = Vec::new();
    if dbcc {
        let mut cur = Vec::new();
        for pair in payload.as_chunks::<2>().0 {
            if pair == &[0, 0] {
                out.push(decode_cdtext_bytes(&cur, encoding));
                cur.clear();
            } else {
                cur.extend_from_slice(pair);
            }
        }
    } else {
        let mut cur = Vec::new();
        for &b in payload {
            if b == 0 {
                out.push(decode_cdtext_bytes(&cur, encoding));
                cur.clear();
            } else {
                cur.push(b);
            }
        }
    }
    out
}

fn decode_cdtext_bytes(bytes: &[u8], encoding: CdTextEncoding) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    match encoding {
        CdTextEncoding::Iso8859_1 => bytes.iter().map(|&b| char::from(b)).collect(),
        CdTextEncoding::Ascii => String::from_utf8_lossy(bytes).into_owned(),
        CdTextEncoding::ShiftJis => {
            // Try valid UTF-8 first; otherwise safely decode ASCII + JIS X 0201 half-width
            // katakana (0xA1..=0xDF -> U+FF61..=U+FF9F) with lossless/safe fallback.
            if let Ok(s) = std::str::from_utf8(bytes) {
                return s.to_owned();
            }
            let mut out = String::with_capacity(bytes.len());
            let mut i = 0usize;
            while i < bytes.len() {
                let b = bytes[i];
                if b < 0x80 {
                    out.push(char::from(b));
                    i += 1;
                } else if (0xA1..=0xDF).contains(&b) {
                    if let Some(ch) = char::from_u32(0xFF61 + u32::from(b - 0xA1)) {
                        out.push(ch);
                    }
                    i += 1;
                } else if i + 1 < bytes.len() {
                    // Double-byte Shift-JIS character: preserve valid UTF-8 output safely.
                    out.push(char::REPLACEMENT_CHARACTER);
                    i += 2;
                } else {
                    out.push(char::REPLACEMENT_CHARACTER);
                    i += 1;
                }
            }
            out
        }
    }
}

/// Encodes album and track metadata into a valid MMC `READ TOC` Format `0x05` CD-Text buffer
/// (with valid CRC-CCITT per 18-byte pack), used for deterministic fixtures and round-trip tests.
#[must_use]
pub fn encode_cdtext(meta: &CdTextMetadata, track_count: u8) -> Vec<u8> {
    let mut packs: Vec<[u8; 18]> = Vec::new();
    let mut seq = 0u8;

    let push_field = |packs: &mut Vec<[u8; 18]>, seq: &mut u8, pack_type: u8, items: &[String]| {
        if items.iter().all(String::is_empty) {
            return;
        }
        let mut bytes = Vec::new();
        let mut track_starts = Vec::new();
        for (idx, text) in items.iter().enumerate() {
            track_starts.push((idx as u8, bytes.len()));
            for ch in text.chars() {
                let cp = u32::from(ch);
                if cp <= 0xFF {
                    bytes.push(cp as u8);
                } else {
                    bytes.extend_from_slice(ch.encode_utf8(&mut [0u8; 4]).as_bytes());
                }
            }
            bytes.push(0);
        }
        for (chunk_idx, chunk) in bytes.chunks(12).enumerate() {
            let start_byte = chunk_idx * 12;
            let track_no = track_starts
                .iter()
                .rev()
                .find(|&&(_, pos)| pos <= start_byte)
                .map_or(0, |&(t, _)| t);
            let char_pos = start_byte.saturating_sub(
                track_starts
                    .iter()
                    .rev()
                    .find(|&&(_, pos)| pos <= start_byte)
                    .map_or(0, |&(_, p)| p),
            );
            let mut pack = [0u8; 18];
            pack[0] = pack_type;
            pack[1] = track_no & 0x7F;
            pack[2] = *seq;
            pack[3] = u8::try_from(char_pos).unwrap_or(15).min(15);
            pack[4..4 + chunk.len()].copy_from_slice(chunk);
            let crc = cdtext_pack_crc16(&pack[..16]);
            pack[16..18].copy_from_slice(&crc.to_be_bytes());
            packs.push(pack);
            *seq = seq.wrapping_add(1);
        }
    };

    let build_series = |album: Option<&String>, tracks: &BTreeMap<u8, String>| -> Vec<String> {
        let mut out = Vec::with_capacity(usize::from(track_count) + 1);
        out.push(album.cloned().unwrap_or_default());
        for t in 1..=track_count {
            out.push(tracks.get(&t).cloned().unwrap_or_default());
        }
        out
    };

    push_field(
        &mut packs,
        &mut seq,
        PACK_TYPE_TITLE,
        &build_series(meta.album_title.as_ref(), &meta.track_titles),
    );
    push_field(
        &mut packs,
        &mut seq,
        PACK_TYPE_PERFORMER,
        &build_series(meta.album_performer.as_ref(), &meta.track_performers),
    );
    push_field(
        &mut packs,
        &mut seq,
        PACK_TYPE_SONGWRITER,
        &build_series(meta.album_songwriter.as_ref(), &meta.track_songwriters),
    );
    push_field(
        &mut packs,
        &mut seq,
        PACK_TYPE_COMPOSER,
        &build_series(meta.album_composer.as_ref(), &meta.track_composers),
    );
    push_field(
        &mut packs,
        &mut seq,
        PACK_TYPE_UPC_ISRC,
        &build_series(meta.upc_ean.as_ref(), &meta.track_isrcs),
    );

    let data_len = u16::try_from(2 + packs.len() * 18).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(4 + packs.len() * 18);
    out.extend_from_slice(&data_len.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    for pack in packs {
        out.extend_from_slice(&pack);
    }
    out
}

/// Parses an MMC `READ SUB-CHANNEL (0x42)` Format `0x02` (Media Catalog Number / UPC-EAN) response.
#[must_use]
pub fn parse_subchannel_mcn(raw: &[u8]) -> Option<String> {
    if raw.len() < 22 || raw[4] != 0x02 || (raw[8] & 0x80) == 0 {
        return None;
    }
    let mcn_bytes = &raw[9..22];
    let text: String = mcn_bytes
        .iter()
        .take_while(|&&b| b != 0)
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|&b| char::from(b))
        .collect();
    if text.len() == 13 && text.bytes().all(|b| b.is_ascii_digit()) && text != "0000000000000" {
        Some(text)
    } else {
        None
    }
}

/// Parses an MMC `READ SUB-CHANNEL (0x42)` Format `0x03` (Track ISRC) response.
#[must_use]
pub fn parse_subchannel_isrc(raw: &[u8]) -> Option<String> {
    if raw.len() < 21 || raw[4] != 0x03 || (raw[8] & 0x80) == 0 {
        return None;
    }
    let isrc_bytes = &raw[9..21];
    let text: String = isrc_bytes
        .iter()
        .take_while(|&&b| b != 0)
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|&b| char::from(b).to_ascii_uppercase())
        .collect();
    if text.len() == 12 {
        Some(text)
    } else {
        None
    }
}

/// Encodes a 24-byte MMC `READ SUB-CHANNEL` Format `0x02` (MCN) response for test fixtures.
#[must_use]
pub fn encode_subchannel_mcn(mcn: Option<&str>) -> Vec<u8> {
    let mut out = vec![0u8; 24];
    out[2..4].copy_from_slice(&20u16.to_be_bytes());
    out[4] = 0x02;
    if let Some(code) = mcn.filter(|s| s.len() == 13) {
        out[8] = 0x80; // MCVAL = 1
        out[9..22].copy_from_slice(code.as_bytes());
    }
    out
}

/// Encodes a 24-byte MMC `READ SUB-CHANNEL` Format `0x03` (ISRC) response for test fixtures.
#[must_use]
pub fn encode_subchannel_isrc(track: u8, isrc: Option<&str>) -> Vec<u8> {
    let mut out = vec![0u8; 24];
    out[2..4].copy_from_slice(&20u16.to_be_bytes());
    out[4] = 0x03;
    out[6] = track;
    if let Some(code) = isrc.filter(|s| s.len() == 12) {
        out[8] = 0x80; // TCVAL = 1
        out[9..21].copy_from_slice(code.as_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdtext_roundtrips_iso8859_1_packs_and_rejects_corrupt_crc() {
        // Regression: verifies multi-pack string concatenation across 12-byte boundaries,
        // ISO-8859-1 accented characters, UPC/ISRC fields, and CRC-16 corruption rejection.
        let mut expected = CdTextMetadata {
            encoding: CdTextEncoding::Iso8859_1,
            album_title: Some("Café Electronique".to_owned()),
            album_performer: Some("Ensemble Étoile".to_owned()),
            album_songwriter: Some("J. S. Bach".to_owned()),
            album_composer: Some("Claude Debussy".to_owned()),
            upc_ean: Some("0724355678904".to_owned()),
            ..CdTextMetadata::default()
        };
        expected
            .track_titles
            .insert(1, "Prélude en Ré Majeur".to_owned());
        expected.track_titles.insert(2, "Nocturne No. 2".to_owned());
        expected
            .track_performers
            .insert(1, "Ensemble Étoile".to_owned());
        expected
            .track_performers
            .insert(2, "Soloist Alpha".to_owned());
        expected.track_isrcs.insert(1, "USUVR8400001".to_owned());
        expected.track_isrcs.insert(2, "USUVR8400002".to_owned());

        let mut encoded = encode_cdtext(&expected, 2);
        let parsed = parse_cdtext(&encoded).expect("parse valid CD-Text");
        assert_eq!(parsed, expected);

        // Corrupt a payload byte without updating CRC-16 -> must return InvalidCdText.
        encoded[8] ^= 0x01;
        assert!(matches!(
            parse_cdtext(&encoded),
            Err(CddaError::InvalidCdText(_))
        ));
    }

    #[test]
    fn cdtext_resolves_tab_repeat_marker_and_shift_jis_halfwidth_katakana() {
        // Regression: TAB (`\t`) repeats previous track's string per Red Book Annex J, and
        // Shift-JIS encoding (`0x80` in Size Info pack `0x8F`) decodes safely without panicking.
        let mut size_pack = [0u8; 18];
        size_pack[0] = PACK_TYPE_SIZE_INFO;
        size_pack[4] = 0x80; // Shift-JIS
        let crc = cdtext_pack_crc16(&size_pack[..16]);
        size_pack[16..18].copy_from_slice(&crc.to_be_bytes());

        // Performer pack: album="ﾃｽﾄ", track1="\t" (repeats album), track2="\t" (repeats track1).
        // JIS X 0201 half-width katakana: 0xC3='ﾃ', 0xBD='ｽ', 0xC4='ﾄ'.
        let mut perf_pack = [0u8; 18];
        perf_pack[0] = PACK_TYPE_PERFORMER;
        perf_pack[4..12].copy_from_slice(&[0xC3, 0xBD, 0xC4, 0x00, b'\t', 0x00, b'\t', 0x00]);
        let crc2 = cdtext_pack_crc16(&perf_pack[..16]);
        perf_pack[16..18].copy_from_slice(&crc2.to_be_bytes());

        let mut raw = vec![0x00, 38, 0, 0];
        raw.extend_from_slice(&size_pack);
        raw.extend_from_slice(&perf_pack);

        let parsed = parse_cdtext(&raw).unwrap();
        assert_eq!(parsed.encoding, CdTextEncoding::ShiftJis);
        assert_eq!(parsed.album_performer.as_deref(), Some("ﾃｽﾄ"));
        assert_eq!(
            parsed.track_performers.get(&1).map(String::as_str),
            Some("ﾃｽﾄ")
        );
        assert_eq!(
            parsed.track_performers.get(&2).map(String::as_str),
            Some("ﾃｽﾄ")
        );
    }

    #[test]
    fn parses_subchannel_mcn_and_isrc_respecting_valid_flags() {
        // Regression: MCN/ISRC responses with MCVAL/TCVAL bit 7 clear or all-zero MCN must return None.
        let mcn_buf = encode_subchannel_mcn(Some("0724355678904"));
        assert_eq!(
            parse_subchannel_mcn(&mcn_buf).as_deref(),
            Some("0724355678904")
        );
        let invalid_mcn = encode_subchannel_mcn(Some("0000000000000"));
        assert_eq!(parse_subchannel_mcn(&invalid_mcn), None);
        assert_eq!(parse_subchannel_mcn(&encode_subchannel_mcn(None)), None);

        let isrc_buf = encode_subchannel_isrc(1, Some("USUVR8400001"));
        assert_eq!(
            parse_subchannel_isrc(&isrc_buf).as_deref(),
            Some("USUVR8400001")
        );
        assert_eq!(
            parse_subchannel_isrc(&encode_subchannel_isrc(1, None)),
            None
        );
    }

    #[test]
    fn cdtext_is_empty_reflects_arranger_and_message_fields() {
        // Regression (Minor #3): discs carrying only CD-Text arranger (`0x84`) or message (`0x85`)
        // packs must not report `is_empty() == true`.
        let mut meta = CdTextMetadata::default();
        assert!(meta.is_empty());

        meta.album_arranger = Some("Arranger Name".to_owned());
        assert!(!meta.is_empty());

        meta.album_arranger = None;
        meta.album_message = Some("Remastered 1986".to_owned());
        assert!(!meta.is_empty());
    }
}
