//! Shared SCSI optical read profile contract (`ReadCommand` and `ReadProfile`).

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::limits::OPTICAL_SECTOR_BYTES;
use crate::recovery::{PersistentRetry, RecoveryConfig};

/// Maximum byte size accepted for a JSON read profile file (16 KiB).
pub const MAX_READ_PROFILE_FILE_BYTES: u64 = 16 * 1024;

/// SCSI optical read command used to fetch logical sectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReadCommand {
    /// 10-byte `READ(10)` (`0x28`).
    Read10,
    /// 12-byte `READ(12)` (`0xa8`).
    Read12,
}

impl ReadCommand {
    /// Returns the SCSI opcode byte (`0x28` for `READ(10)`, `0xa8` for `READ(12)`).
    #[must_use]
    pub const fn opcode(self) -> u8 {
        match self {
            Self::Read10 => 0x28,
            Self::Read12 => 0xa8,
        }
    }

    /// Returns the lowercase wire/CLI identifier (`"read10"` or `"read12"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read10 => "read10",
            Self::Read12 => "read12",
        }
    }

    #[must_use]
    const fn scsi_label(self) -> &'static str {
        match self {
            Self::Read10 => "READ(10)",
            Self::Read12 => "READ(12)",
        }
    }
}

impl fmt::Display for ReadCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReadCommand {
    type Err = ReadProfileError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("read10") {
            Ok(Self::Read10)
        } else if s.eq_ignore_ascii_case("read12") {
            Ok(Self::Read12)
        } else {
            Err(ReadProfileError::InvalidCommand(s.to_owned()))
        }
    }
}

/// Errors returned when constructing or loading a [`ReadProfile`].
#[derive(Debug, Error)]
pub enum ReadProfileError {
    /// Unrecognized SCSI read command name.
    #[error("unknown read command '{0}': expected 'read10' or 'read12'")]
    InvalidCommand(String),
    /// Sector count per SCSI read falls outside `1..=256`.
    #[error(
        "chunk_sectors {0} out of range (expected {min}..={max})",
        min = ReadProfile::MIN_CHUNK_SECTORS,
        max = ReadProfile::MAX_CHUNK_SECTORS
    )]
    InvalidChunkSectors(u32),
    /// JSON syntax, type, unknown-field, or range validation failure.
    #[error("invalid read profile JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// Profile path exists but is not a regular file.
    #[error("read profile '{}' is not a regular file", path.display())]
    NotRegularFile { path: PathBuf },
    /// Profile file exceeds [`MAX_READ_PROFILE_FILE_BYTES`].
    #[error(
        "read profile '{}' exceeds the {max_bytes}-byte size limit",
        path.display()
    )]
    FileTooLarge { path: PathBuf, max_bytes: u64 },
    /// Underlying filesystem error opening or reading the profile file.
    #[error("failed to read profile '{}': {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Validated SCSI read command and sector chunk size shared across transport,
/// UDF streaming, CLI, and emulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadProfile {
    pub command: ReadCommand,
    #[serde(deserialize_with = "deserialize_chunk_sectors")]
    chunk_sectors: u32,
}

fn deserialize_chunk_sectors<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let n = u32::deserialize(deserializer)?;
    if !(ReadProfile::MIN_CHUNK_SECTORS..=ReadProfile::MAX_CHUNK_SECTORS).contains(&n) {
        return Err(serde::de::Error::custom(format!(
            "chunk_sectors must be between {} and {}",
            ReadProfile::MIN_CHUNK_SECTORS,
            ReadProfile::MAX_CHUNK_SECTORS
        )));
    }
    Ok(n)
}

impl Default for ReadProfile {
    fn default() -> Self {
        Self::STANDARD
    }
}

impl ReadProfile {
    /// Minimum sectors per optical read request (2 KiB).
    pub const MIN_CHUNK_SECTORS: u32 = 1;
    /// Maximum sectors per optical read request (512 KiB).
    pub const MAX_CHUNK_SECTORS: u32 = 256;

    /// Standard preset: `READ(12)` with 32 sectors (64 KiB) per request.
    pub const STANDARD: Self = Self {
        command: ReadCommand::Read12,
        chunk_sectors: 32,
    };

    /// Compact preset: `READ(10)` with 16 sectors (32 KiB) per request.
    pub const COMPACT: Self = Self {
        command: ReadCommand::Read10,
        chunk_sectors: 16,
    };

    /// Constructs a validated [`ReadProfile`], enforcing `chunk_sectors` in `1..=256`.
    pub fn new(command: ReadCommand, chunk_sectors: u32) -> Result<Self, ReadProfileError> {
        if !(Self::MIN_CHUNK_SECTORS..=Self::MAX_CHUNK_SECTORS).contains(&chunk_sectors) {
            return Err(ReadProfileError::InvalidChunkSectors(chunk_sectors));
        }
        Ok(Self {
            command,
            chunk_sectors,
        })
    }

    /// Returns the number of 2048-byte sectors requested per bulk read.
    #[must_use]
    pub const fn chunk_sectors(self) -> u32 {
        self.chunk_sectors
    }

    /// Returns the bulk read transfer size in bytes (`chunk_sectors * 2048`).
    #[must_use]
    pub const fn chunk_bytes(self) -> usize {
        self.chunk_sectors as usize * OPTICAL_SECTOR_BYTES
    }

    /// Parses and validates a [`ReadProfile`] from a JSON byte slice.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, ReadProfileError> {
        Ok(serde_json::from_slice(bytes)?)
    }

    /// Parses and validates a [`ReadProfile`] from a JSON string.
    pub fn from_json_str(text: &str) -> Result<Self, ReadProfileError> {
        Ok(serde_json::from_str(text)?)
    }

    /// Loads and validates a [`ReadProfile`] from a regular JSON file (`<= 16 KiB`).
    pub fn from_file(path: &Path) -> Result<Self, ReadProfileError> {
        let meta = fs::metadata(path).map_err(|source| ReadProfileError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !meta.is_file() {
            return Err(ReadProfileError::NotRegularFile {
                path: path.to_path_buf(),
            });
        }
        if meta.len() > MAX_READ_PROFILE_FILE_BYTES {
            return Err(ReadProfileError::FileTooLarge {
                path: path.to_path_buf(),
                max_bytes: MAX_READ_PROFILE_FILE_BYTES,
            });
        }
        let file = File::open(path).map_err(|source| ReadProfileError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let opened_meta = file.metadata().map_err(|source| ReadProfileError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !opened_meta.is_file() {
            return Err(ReadProfileError::NotRegularFile {
                path: path.to_path_buf(),
            });
        }
        let mut bytes = Vec::new();
        file.take(MAX_READ_PROFILE_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|source| ReadProfileError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if bytes.len() as u64 > MAX_READ_PROFILE_FILE_BYTES {
            return Err(ReadProfileError::FileTooLarge {
                path: path.to_path_buf(),
                max_bytes: MAX_READ_PROFILE_FILE_BYTES,
            });
        }
        Self::from_json_slice(&bytes)
    }

    /// Resolves a preset name (`"standard"` or `"compact"`, case-insensitive) or
    /// loads a JSON profile from a regular file path.
    pub fn from_spec(spec: &str) -> Result<Self, ReadProfileError> {
        if spec.eq_ignore_ascii_case("standard") {
            Ok(Self::STANDARD)
        } else if spec.eq_ignore_ascii_case("compact") {
            Ok(Self::COMPACT)
        } else {
            Self::from_file(Path::new(spec))
        }
    }

    /// Builds a [`RecoveryConfig`] using this profile's `chunk_sectors`, with
    /// [`PersistentRetry`] for sectors the first retry passes cannot read.
    #[must_use]
    pub fn recovery_config(self) -> RecoveryConfig {
        RecoveryConfig {
            chunk_sectors: self.chunk_sectors,
            persistent: Some(PersistentRetry::default()),
            ..Default::default()
        }
    }

    /// Formats a concise human-readable label for logs and UI summaries.
    #[must_use]
    pub fn label(self) -> String {
        let preset = if self == Self::STANDARD {
            "Standard"
        } else if self == Self::COMPACT {
            "Compact"
        } else {
            "Custom"
        };
        let unit = if self.chunk_sectors == 1 {
            "sector"
        } else {
            "sectors"
        };
        format!(
            "{preset} ({}, {} {unit})",
            self.command.scsi_label(),
            self.chunk_sectors
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "uvrip-read-profile-test-{}-{id}-{tag}.json",
            std::process::id()
        ))
    }

    #[test]
    fn command_opcodes_strings_and_case_insensitive_parsing() {
        assert_eq!(ReadCommand::Read10.opcode(), 0x28);
        assert_eq!(ReadCommand::Read12.opcode(), 0xa8);
        assert_eq!(ReadCommand::Read10.as_str(), "read10");
        assert_eq!(ReadCommand::Read12.as_str(), "read12");
        assert_eq!(ReadCommand::Read10.to_string(), "read10");
        assert_eq!(ReadCommand::Read12.to_string(), "read12");

        for (raw, expected) in [
            ("read10", ReadCommand::Read10),
            ("READ10", ReadCommand::Read10),
            ("Read12", ReadCommand::Read12),
            ("read12", ReadCommand::Read12),
        ] {
            assert_eq!(raw.parse::<ReadCommand>().unwrap(), expected);
        }
        for bad in ["", "read16", "read(10)", "read10 "] {
            assert!(matches!(
                bad.parse::<ReadCommand>(),
                Err(ReadProfileError::InvalidCommand(_))
            ));
        }
    }

    #[test]
    fn presets_labels_chunk_bytes_and_recovery_config() {
        assert_eq!(ReadProfile::default(), ReadProfile::STANDARD);
        assert_eq!(ReadProfile::STANDARD.command, ReadCommand::Read12);
        assert_eq!(ReadProfile::STANDARD.chunk_sectors(), 32);
        assert_eq!(ReadProfile::STANDARD.chunk_bytes(), 32 * 2048);
        assert_eq!(
            ReadProfile::STANDARD.label(),
            "Standard (READ(12), 32 sectors)"
        );
        assert_eq!(ReadProfile::STANDARD.recovery_config().chunk_sectors, 32);

        assert_eq!(ReadProfile::COMPACT.command, ReadCommand::Read10);
        assert_eq!(ReadProfile::COMPACT.chunk_sectors(), 16);
        assert_eq!(ReadProfile::COMPACT.chunk_bytes(), 16 * 2048);
        assert_eq!(
            ReadProfile::COMPACT.label(),
            "Compact (READ(10), 16 sectors)"
        );
        assert_eq!(ReadProfile::COMPACT.recovery_config().chunk_sectors, 16);

        let custom = ReadProfile::new(ReadCommand::Read10, 64).unwrap();
        assert_eq!(custom.label(), "Custom (READ(10), 64 sectors)");
        assert_eq!(custom.chunk_bytes(), 64 * 2048);

        let single = ReadProfile::new(ReadCommand::Read12, 1).unwrap();
        assert_eq!(single.label(), "Custom (READ(12), 1 sector)");
        assert_eq!(
            ReadProfile::new(ReadCommand::Read12, 256)
                .unwrap()
                .chunk_bytes(),
            512 * 1024
        );
    }

    #[test]
    fn json_round_trip_and_validation_rejects_out_of_range_and_unknown_fields() {
        // Regression: malformed or out-of-range read profiles must never silently clamp or fallback.
        let custom = ReadProfile::new(ReadCommand::Read10, 64).unwrap();
        let json = serde_json::to_string(&custom).unwrap();
        assert_eq!(ReadProfile::from_json_str(&json).unwrap(), custom);
        assert_eq!(
            ReadProfile::from_json_slice(json.as_bytes()).unwrap(),
            custom
        );

        assert!(matches!(
            ReadProfile::new(ReadCommand::Read10, 0),
            Err(ReadProfileError::InvalidChunkSectors(0))
        ));
        assert!(matches!(
            ReadProfile::new(ReadCommand::Read12, 257),
            Err(ReadProfileError::InvalidChunkSectors(257))
        ));

        for invalid in [
            r#"{"command":"read10","chunk_sectors":0}"#,
            r#"{"command":"read12","chunk_sectors":257}"#,
            r#"{"command":"read16","chunk_sectors":16}"#,
            r#"{"command":"read12","chunk_sectors":32,"extra":true}"#,
            r#"{"command":"read12"}"#,
        ] {
            assert!(
                matches!(
                    ReadProfile::from_json_str(invalid),
                    Err(ReadProfileError::Json(_))
                ),
                "expected JSON error for {invalid}"
            );
        }
    }

    #[test]
    fn from_spec_and_from_file_enforce_presets_regular_files_and_size_limit() {
        // Regression: prevents directory/oversized-file loading and confirms preset dispatch.
        assert_eq!(
            ReadProfile::from_spec("standard").unwrap(),
            ReadProfile::STANDARD
        );
        assert_eq!(
            ReadProfile::from_spec("STANDARD").unwrap(),
            ReadProfile::STANDARD
        );
        assert_eq!(
            ReadProfile::from_spec("Compact").unwrap(),
            ReadProfile::COMPACT
        );

        let dir_err = ReadProfile::from_file(&std::env::temp_dir()).unwrap_err();
        assert!(matches!(dir_err, ReadProfileError::NotRegularFile { .. }));

        let valid_path = temp_path("valid");
        fs::write(&valid_path, r#"{"command":"read10","chunk_sectors":48}"#).unwrap();
        let loaded = ReadProfile::from_spec(valid_path.to_str().unwrap()).unwrap();
        let _ = fs::remove_file(&valid_path);
        assert_eq!(loaded, ReadProfile::new(ReadCommand::Read10, 48).unwrap());

        let oversized_path = temp_path("oversized");
        let mut oversized = String::from(r#"{"command":"read12","chunk_sectors":32}"#);
        oversized.push_str(&" ".repeat((MAX_READ_PROFILE_FILE_BYTES as usize) + 1));
        fs::write(&oversized_path, oversized).unwrap();
        let size_err = ReadProfile::from_file(&oversized_path).unwrap_err();
        let _ = fs::remove_file(&oversized_path);
        assert!(matches!(size_err, ReadProfileError::FileTooLarge { .. }));
    }
}
