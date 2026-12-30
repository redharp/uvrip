//! Runtime payloads for LG drives with supported patched firmware (MT1959 Thumb).
//!
//! Every build includes 30 runtimes for patched firmware.
//! The 34 recognized stock firmware profiles have no bundled runtime.

mod programs;

use super::{IntegrityError, Payload};

/// Exact byte length of every LG `WRITE BUFFER` (`0x3b`, mode 6) container.
pub const UPLOAD_LEN: usize = 1888;

/// SHA-256 of the normalised `fz-source-family-v2/family.json` report that generated `programs.rs`.
/// `python_version` and build-dependent ELF hashes are excluded.
pub const FAMILY_MANIFEST_SHA256: &str =
    "fc322dca1699567d101a3bb5171b771170fe1f103f6cbb284609826e5f190133";

/// A runtime for one exact LG patched firmware build.
pub struct LgProgram {
    id: &'static str,
    payload: &'static Payload,
    payload_sha256: &'static str,
    resident_sha256: &'static str,
    retained_payload_sha256: &'static str,
}

impl LgProgram {
    /// The drive-init profile ID, such as `wh16ns60-1.03-nm00600`.
    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }

    #[must_use]
    pub const fn payload_sha256(&self) -> &'static str {
        self.payload_sha256
    }

    #[must_use]
    pub const fn resident_sha256(&self) -> &'static str {
        self.resident_sha256
    }

    /// Reference transfer hash used to match this runtime to its catalog row.
    /// The compiled runtime has its own hash in [`Self::payload_sha256`].
    #[must_use]
    pub const fn retained_payload_sha256(&self) -> &'static str {
        self.retained_payload_sha256
    }

    /// Expands the 1,888-byte container and verifies its length and SHA-256 pin
    /// on every call.
    pub fn expand(&self) -> Result<Vec<u8>, IntegrityError> {
        if self.payload.len != UPLOAD_LEN {
            return Err(IntegrityError {
                id: self.id,
                part: "container",
            });
        }
        self.payload
            .checked_bytes(self.id, "container", self.payload_sha256)
    }
}

/// Looks up a bundled runtime by exact LG firmware profile ID.
#[must_use]
pub fn find(id: &str) -> Option<&'static LgProgram> {
    programs::PROGRAMS.iter().find(|p| p.id == id)
}

/// Returns all 30 bundled LG runtimes in ascending id order.
#[must_use]
pub fn all() -> &'static [LgProgram] {
    programs::PROGRAMS
}

/// Total number of bundled LG runtimes (always 30).
#[must_use]
pub const fn count() -> usize {
    programs::PROGRAMS.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payload::sha256_matches;

    #[test]
    fn all_lg_patched_firmware_containers_are_sorted_unique_and_verified() {
        assert_eq!(count(), 30);
        let mut prev = "";
        for program in all() {
            assert!(program.id() > prev, "unsorted/duplicate {}", program.id());
            prev = program.id();
            let bytes = program.expand().expect("valid LG runtime container");
            assert_eq!(bytes.len(), UPLOAD_LEN);
            assert!(sha256_matches(&bytes, program.payload_sha256()));
            assert_ne!(program.payload_sha256(), program.retained_payload_sha256());
            assert_eq!(find(program.id()).map(LgProgram::id), Some(program.id()));
        }
        assert!(find("bh16ns55-1.01-n000500").is_none());
        assert!(find("").is_none());
    }

    #[test]
    fn damaged_lg_patched_firmware_container_is_rejected() {
        let valid = find("wh16ns60-1.03-nm00600").unwrap();
        let damaged = LgProgram {
            id: valid.id,
            payload: valid.payload,
            payload_sha256: "0000000000000000000000000000000000000000000000000000000000000000",
            resident_sha256: valid.resident_sha256,
            retained_payload_sha256: valid.retained_payload_sha256,
        };
        assert_eq!(
            damaged.expand(),
            Err(IntegrityError {
                id: "wh16ns60-1.03-nm00600",
                part: "container"
            })
        );
    }
}
