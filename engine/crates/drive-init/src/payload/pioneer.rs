//! Pioneer runtimes for activation and media setup.

mod programs;

use super::{IntegrityError, Payload};

/// Base address for Pioneer LOG `READ BUFFER` (`0x93`) RAM offsets.
pub const LOG_RAM_BASE: u32 = 0x00a0_0000;

/// Exclusive upper bound for 24-bit Pioneer LOG `READ BUFFER` (`0x93`) RAM offsets.
pub const LOG_RAM_END: u32 = 0x0100_0000;

/// Exact byte length of a Pioneer LOG resident image at `resident_base`.
pub const LOG_RESIDENT_LEN: usize = 112;

/// How an already-active Pioneer drive is matched before selecting a warm upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResidentCheck {
    /// MODE SELECT checks a four-byte descriptor in the drive's state reply.
    Descriptor { offset: usize, descriptor: u32 },
    /// LOG SELECT checks the full 112-byte runtime because several programs
    /// can return the same four-byte marker.
    LogReadback {
        address: u32,
        source_sha256: &'static str,
    },
}

/// Expanded buffers with checked SHA-256 hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PioneerPayloads {
    pub cold: Vec<u8>,
    pub warm: Vec<u8>,
    pub trigger: Vec<u8>,
}

/// One Pioneer runtime. The cold program starts the runtime and the trigger
/// activates it. The warm program prepares a disc once the runtime is active.
#[derive(Clone, Copy)]
pub struct PioneerProgram {
    id: &'static str,
    resident: ResidentCheck,
    cold: &'static Payload,
    warm: &'static Payload,
    trigger: &'static Payload,
    cold_sha256: &'static str,
    warm_sha256: &'static str,
    trigger_sha256: &'static str,
}

impl PioneerProgram {
    /// The drive-init catalog ID, such as `bdr-s12u-1.02-adef0f17`.
    #[must_use]
    pub const fn id(&self) -> &'static str {
        self.id
    }

    #[must_use]
    pub const fn resident(&self) -> ResidentCheck {
        self.resident
    }

    #[must_use]
    pub const fn cold_sha256(&self) -> &'static str {
        self.cold_sha256
    }

    #[must_use]
    pub const fn warm_sha256(&self) -> &'static str {
        self.warm_sha256
    }

    #[must_use]
    pub const fn trigger_sha256(&self) -> &'static str {
        self.trigger_sha256
    }

    /// Expands `cold`, `warm`, and `trigger` and checks every SHA-256 pin and
    /// LOG readback address range on every call.
    pub fn expand(&self) -> Result<PioneerPayloads, IntegrityError> {
        if let ResidentCheck::LogReadback { address, .. } = self.resident {
            let end = address.checked_add(LOG_RESIDENT_LEN as u32);
            if address < LOG_RAM_BASE || end.is_none_or(|e| e > LOG_RAM_END) {
                return Err(IntegrityError {
                    id: self.id,
                    part: "resident_address",
                });
            }
        }
        Ok(PioneerPayloads {
            cold: self.cold.checked_bytes(self.id, "cold", self.cold_sha256)?,
            warm: self.warm.checked_bytes(self.id, "warm", self.warm_sha256)?,
            trigger: self
                .trigger
                .checked_bytes(self.id, "trigger", self.trigger_sha256)?,
        })
    }
}

/// Looks up the compiled source-built bundle for a Pioneer catalog id.
#[must_use]
pub fn find(id: &str) -> Option<PioneerProgram> {
    programs::PROGRAMS.iter().find(|p| p.id == id).copied()
}

/// Iterates over all compiled Pioneer bundles.
pub fn iter() -> impl Iterator<Item = PioneerProgram> {
    programs::PROGRAMS.iter().copied()
}

#[must_use]
pub const fn count() -> usize {
    programs::PROGRAMS.len()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn rejects_invalid_hashes_for_each_transfer() {
        let mut damaged = find("bdr-s12u-1.02-adef0f17").unwrap();
        damaged.cold_sha256 = "0000000000000000000000000000000000000000000000000000000000000000";
        assert_eq!(
            damaged.expand(),
            Err(IntegrityError {
                id: "bdr-s12u-1.02-adef0f17",
                part: "cold"
            })
        );

        let mut damaged = find("bdr-s12u-1.02-adef0f17").unwrap();
        damaged.warm_sha256 = damaged.cold_sha256;
        assert_eq!(damaged.expand().unwrap_err().part, "warm");
        let mut damaged = find("bdr-s12u-1.02-adef0f17").unwrap();
        damaged.trigger_sha256 = damaged.warm_sha256;
        assert_eq!(damaged.expand().unwrap_err().part, "trigger");
    }

    #[test]
    fn rejects_readback_addresses_outside_ram() {
        let mut bad_addr = find("bdr-s12u-1.02-adef0f17").unwrap();
        bad_addr.resident = ResidentCheck::LogReadback {
            address: LOG_RAM_BASE - 1,
            source_sha256: "",
        };
        assert_eq!(
            bad_addr.expand(),
            Err(IntegrityError {
                id: "bdr-s12u-1.02-adef0f17",
                part: "resident_address"
            })
        );

        bad_addr.resident = ResidentCheck::LogReadback {
            address: LOG_RAM_END - (LOG_RESIDENT_LEN as u32) + 1,
            source_sha256: "",
        };
        assert_eq!(
            bad_addr.expand(),
            Err(IntegrityError {
                id: "bdr-s12u-1.02-adef0f17",
                part: "resident_address"
            })
        );
    }

    #[test]
    fn all_compiled_pioneer_profiles_are_unique_and_expand_cleanly() {
        let mut seen = BTreeSet::new();
        for program in iter() {
            assert!(seen.insert(program.id()), "duplicate {}", program.id());
            program.expand().expect("valid Pioneer bundle");
            assert_eq!(find(program.id()).map(|p| p.id()), Some(program.id()));
        }
        assert_eq!(seen.len(), count());
        assert_eq!(count(), 89);
        assert!(find("").is_none());
    }
}
