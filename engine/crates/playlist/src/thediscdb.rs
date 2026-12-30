//! Open `TheDiscDB` index loader, hash lookup (`thediscdb_content_hash` and
//! `matrix256`), and mandatory structural cross-validation against scanned
//! Blu-ray titles.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uvrip_domain::disc_id::{matrix256, thediscdb_content_hash};
use uvrip_domain::{parse_segment_map, MediaType, TitleInfo};

use crate::normalize_playlist_name;

/// Default maximum runtime delta (in seconds) allowed between a `TheDiscDB`
/// title row and a scanned `.mpls` title during mandatory cross-validation.
pub const DEFAULT_DURATION_TOLERANCE_SECONDS: u64 = 2;

/// Error returned while loading or serializing a `TheDiscDB` JSON index.
#[derive(Debug, Error)]
pub enum DiscDbError {
    #[error("failed to parse or serialize TheDiscDB JSON index: {0}")]
    Json(#[from] serde_json::Error),
}

/// Logical role of a title entry inside a `TheDiscDB` disc record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscTitleKind {
    #[serde(alias = "MainMovie", alias = "mainmovie", alias = "movie")]
    MainMovie,
    #[serde(alias = "Episode")]
    Episode,
    #[serde(alias = "Extra", alias = "Extras", alias = "extras")]
    Extra,
    #[serde(alias = "Trailer")]
    Trailer,
    #[serde(alias = "DeletedScene", alias = "deletedscene")]
    DeletedScene,
    #[default]
    #[serde(other)]
    Unknown,
}

impl DiscTitleKind {
    /// Returns `true` for primary content titles (`MainMovie` or `Episode`).
    #[must_use]
    pub const fn is_primary_content(self) -> bool {
        matches!(self, Self::MainMovie | Self::Episode)
    }
}

/// Which open disc hash(es) matched a `DiscDbEntry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscHashMatchKind {
    Both,
    ContentHash,
    Matrix256,
}

/// A single title row inside a `TheDiscDB` disc record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscDbTitle {
    #[serde(alias = "sourceFile")]
    pub source_file: String,
    #[serde(default, alias = "segmentMap")]
    pub segment_map: String,
    #[serde(alias = "durationSeconds", alias = "duration")]
    pub duration_seconds: u64,
    #[serde(default, alias = "title", alias = "label")]
    pub name: String,
    #[serde(default, alias = "type", alias = "itemType")]
    pub kind: DiscTitleKind,
    #[serde(default)]
    pub season: Option<u32>,
    #[serde(default)]
    pub episode: Option<u32>,
    #[serde(default)]
    pub edition: Option<String>,
}

/// A disc entry stored inside a `DiscDbIndex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscDbEntry {
    #[serde(default, alias = "contentHash")]
    pub content_hash: Option<String>,
    #[serde(default)]
    pub matrix256: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub year: Option<u16>,
    #[serde(default, alias = "mediaType")]
    pub media_type: Option<MediaType>,
    #[serde(default)]
    pub titles: Vec<DiscDbTitle>,
}

/// Compact offline `TheDiscDB` lookup index.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiscDbIndex {
    #[serde(default, alias = "schemaVersion")]
    pub schema_version: u32,
    #[serde(default)]
    pub entries: Vec<DiscDbEntry>,
}

/// Disc hash lookup query for `DiscDbIndex`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscDbQuery {
    pub content_hash: Option<String>,
    pub matrix256: Option<String>,
}

impl DiscDbQuery {
    /// Computes both open disc hashes (`thediscdb_content_hash` and `matrix256`)
    /// directly from a disc file listing `(path, size_bytes)`.
    #[must_use]
    pub fn from_disc_files(files: &[(&str, u64)]) -> Self {
        let content_hash = thediscdb_content_hash(files);
        let matrix = matrix256(files);
        Self {
            content_hash: Some(content_hash),
            matrix256: Some(matrix),
        }
    }
}

/// Configuration controlling Stage 1 `TheDiscDB` cross-validation strictness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossValidationConfig {
    pub duration_tolerance_seconds: u64,
}

impl Default for CrossValidationConfig {
    fn default() -> Self {
        Self {
            duration_tolerance_seconds: DEFAULT_DURATION_TOLERANCE_SECONDS,
        }
    }
}

/// Diagnostic explaining why a `DiscDbTitle` row was rejected during mandatory
/// cross-validation against scanned `TitleInfo` entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum CrossValidationFailure {
    InvalidSourceFile {
        raw_source_file: String,
    },
    MissingScannedPlaylist {
        source_file: String,
    },
    InvalidDbSegmentMap {
        source_file: String,
        raw_segment_map: String,
    },
    MissingScannedSegmentMap {
        source_file: String,
        scanned_title_index: u32,
    },
    SegmentMapMismatch {
        source_file: String,
        scanned_title_index: u32,
        db_segments: Vec<u32>,
        scanned_segments: Vec<u32>,
    },
    InvalidDuration {
        source_file: String,
        scanned_title_index: u32,
        db_duration_seconds: u64,
        scanned_duration_seconds: u64,
    },
    DurationMismatch {
        source_file: String,
        scanned_title_index: u32,
        db_duration_seconds: u64,
        scanned_duration_seconds: u64,
        tolerance_seconds: u64,
    },
}

/// A `TheDiscDB` title row that passed `source_file`, `segment_map`, and
/// `duration_seconds` cross-validation against a scanned disc title.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedDiscDbTitle {
    pub source_file: String,
    pub scanned_title_index: u32,
    pub segment_map: Vec<u32>,
    pub duration_seconds: u64,
    pub name: String,
    pub kind: DiscTitleKind,
    pub season: Option<u32>,
    pub episode: Option<u32>,
    pub edition: Option<String>,
}

/// Result of looking up and cross-validating a disc against `DiscDbIndex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscDbMatch {
    pub match_kind: DiscHashMatchKind,
    pub disc_title: String,
    pub year: Option<u16>,
    pub media_type: Option<MediaType>,
    pub content_hash: Option<String>,
    pub matrix256: Option<String>,
    pub verified_titles: Vec<VerifiedDiscDbTitle>,
    pub rejected_titles: Vec<CrossValidationFailure>,
}

impl DiscDbMatch {
    /// Returns the sorted set of all cross-validated normalized playlist names.
    #[must_use]
    pub fn verified_playlists(&self) -> BTreeSet<String> {
        self.verified_titles
            .iter()
            .map(|item| item.source_file.clone())
            .collect()
    }

    /// Returns the sorted set of cross-validated primary content playlist names
    /// (`MainMovie` / `Episode`), falling back to all verified playlists when no
    /// row carries an explicit primary kind.
    #[must_use]
    pub fn primary_verified_playlists(&self) -> BTreeSet<String> {
        let primary: BTreeSet<String> = self
            .verified_titles
            .iter()
            .filter(|item| item.kind.is_primary_content())
            .map(|item| item.source_file.clone())
            .collect();
        if primary.is_empty() {
            self.verified_playlists()
        } else {
            primary
        }
    }
}

fn normalize_hash(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

fn scanned_title_playlist(title: &TitleInfo) -> Option<String> {
    normalize_playlist_name(&title.playlist)
        .or_else(|| normalize_playlist_name(&title.source_filename))
}

fn cross_validate_row(
    row: &DiscDbTitle,
    scanned_titles: &[TitleInfo],
    config: CrossValidationConfig,
) -> Result<VerifiedDiscDbTitle, CrossValidationFailure> {
    let Some(source_file) = normalize_playlist_name(&row.source_file) else {
        return Err(CrossValidationFailure::InvalidSourceFile {
            raw_source_file: row.source_file.clone(),
        });
    };

    let Some(db_segments) = parse_segment_map(row.segment_map.trim(), &source_file) else {
        return Err(CrossValidationFailure::InvalidDbSegmentMap {
            source_file,
            raw_segment_map: row.segment_map.clone(),
        });
    };

    let matching_scanned: Vec<&TitleInfo> = scanned_titles
        .iter()
        .filter(|title| scanned_title_playlist(title).as_deref() == Some(source_file.as_str()))
        .collect();

    if matching_scanned.is_empty() {
        return Err(CrossValidationFailure::MissingScannedPlaylist { source_file });
    }

    let mut best_failure: Option<(u8, CrossValidationFailure)> = None;

    for scanned in matching_scanned {
        let Some(scanned_segments) =
            parse_segment_map(scanned.segment_map.trim(), &scanned.playlist)
        else {
            record_best_failure(
                &mut best_failure,
                1,
                CrossValidationFailure::MissingScannedSegmentMap {
                    source_file: source_file.clone(),
                    scanned_title_index: scanned.index,
                },
            );
            continue;
        };

        if scanned_segments != db_segments {
            record_best_failure(
                &mut best_failure,
                2,
                CrossValidationFailure::SegmentMapMismatch {
                    source_file: source_file.clone(),
                    scanned_title_index: scanned.index,
                    db_segments: db_segments.clone(),
                    scanned_segments,
                },
            );
            continue;
        }

        if row.duration_seconds == 0 || scanned.duration_seconds == 0 {
            record_best_failure(
                &mut best_failure,
                3,
                CrossValidationFailure::InvalidDuration {
                    source_file: source_file.clone(),
                    scanned_title_index: scanned.index,
                    db_duration_seconds: row.duration_seconds,
                    scanned_duration_seconds: scanned.duration_seconds,
                },
            );
            continue;
        }

        let delta = scanned.duration_seconds.abs_diff(row.duration_seconds);
        if delta > config.duration_tolerance_seconds {
            record_best_failure(
                &mut best_failure,
                4,
                CrossValidationFailure::DurationMismatch {
                    source_file: source_file.clone(),
                    scanned_title_index: scanned.index,
                    db_duration_seconds: row.duration_seconds,
                    scanned_duration_seconds: scanned.duration_seconds,
                    tolerance_seconds: config.duration_tolerance_seconds,
                },
            );
            continue;
        }

        return Ok(VerifiedDiscDbTitle {
            source_file,
            scanned_title_index: scanned.index,
            segment_map: scanned_segments,
            duration_seconds: scanned.duration_seconds,
            name: row.name.clone(),
            kind: row.kind,
            season: row.season,
            episode: row.episode,
            edition: row.edition.clone(),
        });
    }

    Err(best_failure.map_or(
        CrossValidationFailure::MissingScannedPlaylist { source_file },
        |(_, failure)| failure,
    ))
}

fn record_best_failure(
    slot: &mut Option<(u8, CrossValidationFailure)>,
    rank: u8,
    failure: CrossValidationFailure,
) {
    if slot.as_ref().is_none_or(|(prev, _)| rank > *prev) {
        *slot = Some((rank, failure));
    }
}

impl DiscDbIndex {
    /// Parses a `DiscDbIndex` from a JSON string.
    pub fn from_json_str(json: &str) -> Result<Self, DiscDbError> {
        Ok(serde_json::from_str(json)?)
    }

    /// Serializes this `DiscDbIndex` to a JSON string.
    pub fn to_json_string(&self) -> Result<String, DiscDbError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Looks up a matching `DiscDbEntry` by `thediscdb_content_hash` and/or
    /// `matrix256`, preferring entries matching both hashes and rejecting
    /// entries whose declared hash actively contradicts the query.
    #[must_use]
    pub fn lookup_by_hashes(
        &self,
        content_hash: Option<&str>,
        matrix256_hash: Option<&str>,
    ) -> Option<(DiscHashMatchKind, &DiscDbEntry)> {
        let q_content = normalize_hash(content_hash);
        let q_matrix = normalize_hash(matrix256_hash);
        if q_content.is_none() && q_matrix.is_none() {
            return None;
        }

        let mut content_only_hit: Option<&DiscDbEntry> = None;
        let mut matrix_only_hit: Option<&DiscDbEntry> = None;

        for entry in &self.entries {
            let e_content = normalize_hash(entry.content_hash.as_deref());
            let e_matrix = normalize_hash(entry.matrix256.as_deref());

            let content_matches = match (&q_content, &e_content) {
                (Some(q), Some(e)) => {
                    if q != e {
                        continue;
                    }
                    true
                }
                _ => false,
            };

            let matrix_matches = match (&q_matrix, &e_matrix) {
                (Some(q), Some(e)) => {
                    if q != e {
                        continue;
                    }
                    true
                }
                _ => false,
            };

            match (content_matches, matrix_matches) {
                (true, true) => return Some((DiscHashMatchKind::Both, entry)),
                (true, false) => {
                    if content_only_hit.is_none() {
                        content_only_hit = Some(entry);
                    }
                }
                (false, true) => {
                    if matrix_only_hit.is_none() {
                        matrix_only_hit = Some(entry);
                    }
                }
                (false, false) => {}
            }
        }

        content_only_hit
            .map(|entry| (DiscHashMatchKind::ContentHash, entry))
            .or_else(|| matrix_only_hit.map(|entry| (DiscHashMatchKind::Matrix256, entry)))
    }

    /// Looks up a matching `DiscDbEntry` directly from a disc file listing by
    /// computing `thediscdb_content_hash` and `matrix256`.
    #[must_use]
    pub fn lookup_from_disc_files(
        &self,
        files: &[(&str, u64)],
    ) -> Option<(DiscHashMatchKind, &DiscDbEntry)> {
        let query = DiscDbQuery::from_disc_files(files);
        self.lookup_by_hashes(query.content_hash.as_deref(), query.matrix256.as_deref())
    }

    /// Looks up a disc by hash query and cross-validates every `DiscDbTitle`
    /// row against `scanned_titles` (`source_file`, `segment_map`, and
    /// `duration_seconds` within `config.duration_tolerance_seconds`).
    #[must_use]
    pub fn match_disc(
        &self,
        query: &DiscDbQuery,
        scanned_titles: &[TitleInfo],
        config: CrossValidationConfig,
    ) -> Option<DiscDbMatch> {
        let (match_kind, entry) =
            self.lookup_by_hashes(query.content_hash.as_deref(), query.matrix256.as_deref())?;

        let mut verified_titles = Vec::new();
        let mut rejected_titles = Vec::new();

        for row in &entry.titles {
            match cross_validate_row(row, scanned_titles, config) {
                Ok(verified) => verified_titles.push(verified),
                Err(failure) => rejected_titles.push(failure),
            }
        }

        Some(DiscDbMatch {
            match_kind,
            disc_title: entry.title.clone(),
            year: entry.year,
            media_type: entry.media_type,
            content_hash: normalize_hash(entry.content_hash.as_deref()),
            matrix256: normalize_hash(entry.matrix256.as_deref()),
            verified_titles,
            rejected_titles,
        })
    }

    /// Computes open disc hashes from `files`, looks up the disc in this index,
    /// and cross-validates every row against `scanned_titles`.
    #[must_use]
    pub fn match_disc_files(
        &self,
        files: &[(&str, u64)],
        scanned_titles: &[TitleInfo],
        config: CrossValidationConfig,
    ) -> Option<DiscDbMatch> {
        let query = DiscDbQuery::from_disc_files(files);
        self.match_disc(&query, scanned_titles, config)
    }
}
