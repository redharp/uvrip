//! Backend-neutral drive, title, compatibility, and track-selection models
//! matching the `UVRIP v0.4.1` JSON contract.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when parsing a CLI or configuration enum value fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid {kind} value '{value}' (expected {expected})")]
pub struct ParseModeError {
    pub kind: &'static str,
    pub value: String,
    pub expected: &'static str,
}

/// Optical drive status snapshot matching `UVRIP` `DriveInfo.to_dict()`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DriveInfo {
    pub id: String,
    pub disc_index: u32,
    pub name: String,
    pub device: String,
    #[serde(default)]
    pub disc_name: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub status_text: String,
}

/// Scanned disc title metadata matching `UVRIP` `TitleInfo.to_dict()`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TitleInfo {
    pub index: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub duration_seconds: u64,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub chapters: u32,
    #[serde(default)]
    pub playlist: String,
    #[serde(default)]
    pub source_filename: String,
    #[serde(default)]
    pub selected: bool,
    #[serde(default)]
    pub segment_map: String,
}

fn default_compat_status() -> String {
    "unknown".to_string()
}

fn default_compat_message() -> String {
    "Compatibility has not been checked yet".to_string()
}

/// Optical drive compatibility report matching `UVRIP` `CompatibilityInfo.to_dict()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityInfo {
    #[serde(default)]
    pub manufacturer: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub firmware_version: String,
    #[serde(default)]
    pub firmware_type: String,
    #[serde(default)]
    pub firmware_support: String,
    #[serde(default)]
    pub drive_init_status: String,
    #[serde(default)]
    pub drive_init_mode: String,
    #[serde(default)]
    pub bd_raw_data_read: bool,
    #[serde(default = "default_compat_status")]
    pub status: String,
    #[serde(default = "default_compat_message")]
    pub message: String,
}

impl Default for CompatibilityInfo {
    fn default() -> Self {
        Self {
            manufacturer: String::new(),
            product: String::new(),
            revision: String::new(),
            platform: String::new(),
            firmware_version: String::new(),
            firmware_type: String::new(),
            firmware_support: String::new(),
            drive_init_status: String::new(),
            drive_init_mode: String::new(),
            bd_raw_data_read: false,
            status: default_compat_status(),
            message: default_compat_message(),
        }
    }
}

/// Audio track retention policy for ripping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioMode {
    #[default]
    All,
    Preferred,
}

impl AudioMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Preferred => "preferred",
        }
    }
}

impl fmt::Display for AudioMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AudioMode {
    type Err = ParseModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "preferred" => Ok(Self::Preferred),
            _ => Err(ParseModeError {
                kind: "audio mode",
                value: s.to_string(),
                expected: "all or preferred",
            }),
        }
    }
}

/// Subtitle track retention policy for ripping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubtitleMode {
    #[default]
    All,
    Preferred,
    None,
}

impl SubtitleMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Preferred => "preferred",
            Self::None => "none",
        }
    }
}

impl fmt::Display for SubtitleMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SubtitleMode {
    type Err = ParseModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "preferred" => Ok(Self::Preferred),
            "none" => Ok(Self::None),
            _ => Err(ParseModeError {
                kind: "subtitle mode",
                value: s.to_string(),
                expected: "all, preferred, or none",
            }),
        }
    }
}

/// Lightweight metadata describing an audio or subtitle track candidate.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrackDescriptor {
    pub index: u32,
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub is_forced: bool,
    #[serde(default)]
    pub is_commentary: bool,
}

fn default_preferred_languages() -> Vec<String> {
    vec!["eng".to_string()]
}

const fn default_true() -> bool {
    true
}

/// Parses a comma-separated list of language codes into normalized lowercase tokens.
#[must_use]
pub fn parse_languages_csv(csv: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in csv.split(',') {
        let code = raw.trim().to_ascii_lowercase();
        if !code.is_empty() && !out.contains(&code) {
            out.push(code);
        }
    }
    out
}

/// Audio/subtitle selection policy with a guard against producing mute rips on
/// foreign-language discs when preferred audio languages do not match any track.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackSelectionPolicy {
    #[serde(default)]
    pub audio_mode: AudioMode,
    #[serde(default)]
    pub subtitle_mode: SubtitleMode,
    #[serde(default = "default_preferred_languages")]
    pub preferred_languages: Vec<String>,
    #[serde(default = "default_true")]
    pub keep_primary_audio_if_none_match: bool,
}

impl Default for TrackSelectionPolicy {
    fn default() -> Self {
        Self {
            audio_mode: AudioMode::All,
            subtitle_mode: SubtitleMode::All,
            preferred_languages: default_preferred_languages(),
            keep_primary_audio_if_none_match: true,
        }
    }
}

impl TrackSelectionPolicy {
    /// Builds a policy from CLI flags, defaulting `keep_primary_audio_if_none_match` to `true`.
    #[must_use]
    pub fn from_flags(
        audio_mode: AudioMode,
        subtitle_mode: SubtitleMode,
        languages_csv: &str,
    ) -> Self {
        let parsed = parse_languages_csv(languages_csv);
        Self {
            audio_mode,
            subtitle_mode,
            preferred_languages: if parsed.is_empty() {
                default_preferred_languages()
            } else {
                parsed
            },
            keep_primary_audio_if_none_match: true,
        }
    }

    /// Returns true if `language` matches any configured preferred language tag.
    #[must_use]
    pub fn matches_preferred_language(&self, language: &str) -> bool {
        let normalized = language.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return false;
        }
        let base = normalized.split('-').next().unwrap_or(normalized.as_str());
        self.preferred_languages.iter().any(|pref| {
            let p = pref.trim().to_ascii_lowercase();
            if p.is_empty() {
                return false;
            }
            let p_base = p.split('-').next().unwrap_or(p.as_str());
            normalized == p || base == p || normalized == p_base
        })
    }

    /// Selects audio track indices according to `audio_mode` and `preferred_languages`.
    ///
    /// When `audio_mode == AudioMode::Preferred`, no track matches `preferred_languages`,
    /// and `keep_primary_audio_if_none_match` is `true`, falls back to the primary
    /// non-commentary audio track so foreign-language discs never silently produce a mute rip.
    #[must_use]
    pub fn select_audio_tracks(&self, tracks: &[TrackDescriptor]) -> Vec<u32> {
        if tracks.is_empty() {
            return Vec::new();
        }
        match self.audio_mode {
            AudioMode::All => tracks.iter().map(|track| track.index).collect(),
            AudioMode::Preferred => {
                let matched: Vec<u32> = tracks
                    .iter()
                    .filter(|track| self.matches_preferred_language(&track.language))
                    .map(|track| track.index)
                    .collect();
                if !matched.is_empty() || !self.keep_primary_audio_if_none_match {
                    return matched;
                }
                let primary = tracks
                    .iter()
                    .find(|track| track.is_default && !track.is_commentary)
                    .or_else(|| tracks.iter().find(|track| !track.is_commentary))
                    .or_else(|| tracks.iter().find(|track| track.is_default))
                    .unwrap_or(&tracks[0]);
                vec![primary.index]
            }
        }
    }

    /// Selects subtitle track indices according to `subtitle_mode` and `preferred_languages`.
    #[must_use]
    pub fn select_subtitle_tracks(&self, tracks: &[TrackDescriptor]) -> Vec<u32> {
        match self.subtitle_mode {
            SubtitleMode::All => tracks.iter().map(|track| track.index).collect(),
            SubtitleMode::None => Vec::new(),
            SubtitleMode::Preferred => tracks
                .iter()
                .filter(|track| self.matches_preferred_language(&track.language))
                .map(|track| track.index)
                .collect(),
        }
    }
}
