//! Local disc-key resolution and transport sampling for mounted Blu-ray sources.
#![forbid(unsafe_code)]

pub mod content_file;
mod crypto;
mod hash;
mod hk;
mod hk_archive;
mod hk_fingerprint;
mod hk_wrapped;
mod keydb;
mod metadata;
mod mount;
mod sample;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use uvrip_crypto::sha1;

pub use hk::{HkCacheSummary, resolve_hk_cache};
pub use mount::mounted_source;
pub use sample::{SampleValidation, UnitDecryptor, UnitSummary, validate_m2ts_sample};

/// Number of bytes in one aligned Blu-ray content-protection unit.
pub const AACS_UNIT_BYTES: usize = crypto::AACS_UNIT;

pub(crate) type Key = [u8; 16];
pub(crate) const MAX_CANDIDATES: usize = 256;
pub(crate) const MAX_HK_CANDIDATES: usize = 65_536;

/// Stable diagnostic fields that never include key material or key file paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    pub code: &'static str,
    pub message: &'static str,
}

impl Error {
    #[must_use]
    pub const fn new(code: &'static str, message: &'static str) -> Self {
        Self { code, message }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

enum DiscKeySource {
    Mounted(PathBuf),
    Udf,
}

/// Bounded AACS metadata from the same disc used for validation or export.
pub struct DiscKeyContext {
    source: DiscKeySource,
    disc_id: [u8; 20],
    unit_key_sha256: String,
    wrapped: Vec<Key>,
    hk_selector: u32,
    stride: usize,
}

impl DiscKeyContext {
    fn from_media(
        source: DiscKeySource,
        media: metadata::MediaKeys,
        expected_unit_key_sha256: Option<&str>,
    ) -> Result<Self> {
        let unit_key_sha256 = hash::digest_hex(&media.bytes);
        if expected_unit_key_sha256.is_some_and(|expected| expected != unit_key_sha256) {
            return Err(stale());
        }
        let hk_selector = hk_fingerprint::selector(&media.wrapped);
        Ok(Self {
            source,
            disc_id: sha1::digest(&media.bytes),
            unit_key_sha256,
            wrapped: media.wrapped,
            hk_selector,
            stride: media.stride,
        })
    }

    /// Opens metadata from a mounted disc and optionally enforces its scan-time digest.
    pub fn open(root: &Path, expected_unit_key_sha256: Option<&str>) -> Result<Self> {
        let root = metadata::input_root(root)?;
        let media = metadata::read_media_keys(&root)?;
        Self::from_media(
            DiscKeySource::Mounted(root),
            media,
            expected_unit_key_sha256,
        )
    }

    /// Builds a key context from bounded AACS metadata bytes read from a raw UDF volume.
    pub fn from_media_bytes(
        unit_key_bytes: Vec<u8>,
        mkb_header: [u8; 12],
        mkb_len: u64,
        has_bd_plus: bool,
        expected_unit_key_sha256: Option<&str>,
    ) -> Result<Self> {
        let media = metadata::parse_media_keys(unit_key_bytes, mkb_header, mkb_len, has_bd_plus)?;
        Self::from_media(DiscKeySource::Udf, media, expected_unit_key_sha256)
    }

    /// Returns the disc identifier used by local KEYDB entries.
    #[must_use]
    pub fn disc_id(&self) -> &[u8; 20] {
        &self.disc_id
    }

    /// Returns the SHA-256 of the unit-key metadata for stale-selection binding.
    #[must_use]
    pub fn unit_key_sha256(&self) -> &str {
        &self.unit_key_sha256
    }

    /// Returns the number of wrapped content-protection unit slots on the disc.
    #[must_use]
    pub fn unit_slot_count(&self) -> usize {
        self.wrapped.len()
    }

    /// Low 24-bit HKD selector for this exact mounted disc's key metadata.
    pub(crate) fn hk_selector(&self) -> u32 {
        self.hk_selector
    }

    /// Starts an in-process decryptor bound to this disc's metadata.
    pub fn decryptor(&self, keys: &UnitKeyCandidates) -> Result<UnitDecryptor> {
        self.verify_current()?;
        if self.unit_key_sha256 != keys.unit_key_sha256 || self.stride != keys.stride {
            return Err(stale());
        }
        Ok(UnitDecryptor::new(keys.values.clone()))
    }

    /// Rechecks the media key metadata before using or publishing a prepared result.
    pub fn verify_current(&self) -> Result<()> {
        match &self.source {
            DiscKeySource::Mounted(root) => {
                let media = metadata::read_media_keys(root).map_err(|_| stale())?;
                if self.stride != media.stride
                    || self.unit_key_sha256 != hash::digest_hex(&media.bytes)
                {
                    return Err(stale());
                }
                Ok(())
            }
            DiscKeySource::Udf => Ok(()),
        }
    }

    /// Resolves a regular M2TS file within this mounted disc's STREAM directory.
    pub fn resolve_clip_path(&self, clip: &Path) -> Result<PathBuf> {
        match &self.source {
            DiscKeySource::Mounted(root) => metadata::clip_source(root, clip),
            DiscKeySource::Udf => Err(Error::new(
                "mounted_source_required",
                "clip path resolution requires a mounted disc",
            )),
        }
    }

    /// Shared resolver for providers that have already matched this disc's identity.
    pub(crate) fn resolve_material(
        &self,
        unit: Vec<Key>,
        volume: Vec<Key>,
    ) -> Result<UnitKeyCandidates> {
        self.verify_current()?;
        let values = keydb::resolve(
            keydb::Entry {
                units: unit,
                volume,
            },
            &self.wrapped,
        )?;
        Ok(UnitKeyCandidates {
            unit_key_sha256: self.unit_key_sha256.clone(),
            stride: self.stride,
            values,
        })
    }

    /// Resolves bounded unit and volume candidates from a recognized HK source.
    pub(crate) fn resolve_hk_material(
        &self,
        mut values: Vec<Key>,
        volumes: Vec<Key>,
    ) -> Result<UnitKeyCandidates> {
        self.verify_current()?;
        if values.len() > MAX_HK_CANDIDATES || volumes.len() > MAX_CANDIDATES {
            return Err(Error::new(
                "hk_invalid",
                "local HK cache exceeds the candidate limit",
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        values.retain(|value| seen.insert(*value));
        for volume in volumes {
            let cipher = uvrip_crypto::Aes128::new(&volume);
            for slot in &self.wrapped {
                let unit = cipher.decrypt(slot);
                if seen.insert(unit) {
                    if values.len() == MAX_HK_CANDIDATES {
                        return Err(Error::new(
                            "hk_invalid",
                            "HK cache exceeds the candidate limit",
                        ));
                    }
                    values.push(unit);
                }
            }
        }
        if values.is_empty() {
            return Err(Error::new(
                "key_unavailable",
                "local HK cache has no usable unit key",
            ));
        }
        Ok(UnitKeyCandidates {
            unit_key_sha256: self.unit_key_sha256.clone(),
            stride: self.stride,
            values,
        })
    }
}

/// Opaque candidate keys. The in-process decryptor is the only public consumer.
pub struct UnitKeyCandidates {
    unit_key_sha256: String,
    stride: usize,
    values: Vec<Key>,
}

impl UnitKeyCandidates {
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// Resolves matching unit or volume key material from a private local KEYDB file.
pub fn resolve_keydb(context: &DiscKeyContext, path: &Path) -> Result<UnitKeyCandidates> {
    context.verify_current()?;
    let entry = keydb::load(path, context.disc_id(), context.unit_slot_count())?;
    context.resolve_material(entry.units, entry.volume)
}

const fn stale() -> Error {
    Error::new("stale_media", "the mounted disc key metadata changed")
}
