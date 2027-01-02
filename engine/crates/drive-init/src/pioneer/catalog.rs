//! Catalog-driven preparation and checked protocols for reviewed Pioneer firmware.
//!
//! Catalog membership establishes reviewed static contracts, not successful
//! hardware initialization. Every hardware operation requires an exact live selector.

use crate::payload::pioneer::{
    self as payloads, PioneerProgram, ResidentCheck, LOG_RAM_BASE, LOG_RESIDENT_LEN,
};
use crate::payload::sha256_matches;
use std::sync::atomic::AtomicBool;
use thiserror::Error;

use super::profile::PioneerProfileError;
use super::{
    DiscOperation, PioneerInitError, PioneerReadError, PioneerReadOptions, PioneerReadProfile,
    ScsiTransport,
};

#[derive(Debug)]
pub struct CatalogEntry {
    /// Model, firmware revision and status signature, such as `bdr-s12u-1.02-adef0f17`.
    pub id: &'static str,
    pub firmware_name: &'static str,
    pub firmware_version: &'static str,
    cold: BufferSpec,
    warm: BufferSpec,
    trigger: BufferSpec,
    pub protocol: CatalogProtocol,
    pub identities: &'static [CatalogIdentitySpec],
}

#[derive(Debug)]
struct BufferSpec {
    len: usize,
}

#[derive(Debug)]
pub struct CatalogIdentitySpec {
    pub inquiry: [u8; 28],
    pub prefix_sha256: &'static str,
    pub selector_sha256: &'static str,
    pub mapped_sample: bool,
    pub allow_mapping: bool,
}

#[derive(Debug)]
pub struct CatalogProtocol {
    pub cold_cdb: [u8; 10],
    pub trigger_cdb: [u8; 10],
    pub status_cdb: [u8; 10],
    pub state_cdb: [u8; 10],
    pub state_rule: StateRule,
    pub status_words: [u32; 3],
    pub read: PioneerReadProfile,
}

#[derive(Debug)]
pub enum StateRule {
    Word([u8; 4]),
    ByteNot { index: usize, value: u8 },
}

impl CatalogProtocol {
    #[must_use]
    pub fn state_len(&self) -> usize {
        match self.state_rule {
            StateRule::Word(_) => 4,
            StateRule::ByteNot { .. } => 16,
        }
    }
    #[must_use]
    pub fn state_matches(&self, data: &[u8]) -> bool {
        if data.len() != self.state_len() {
            return false;
        }
        match self.state_rule {
            StateRule::Word(word) => data == word,
            StateRule::ByteNot { index, value } => data.get(index).is_some_and(|b| *b != value),
        }
    }
    #[must_use]
    pub fn status_matches(&self, data: &[u8]) -> bool {
        data.len() == 32
            && [0, 12, 16]
                .into_iter()
                .zip(self.status_words)
                .all(|(offset, word)| data[offset..offset + 4] == word.to_le_bytes())
    }
}

include!("catalog_table.rs");

/// Looks up generated protocol metadata without guessing from a model name.
#[must_use]
pub fn by_id(id: &str) -> Option<&'static CatalogEntry> {
    CATALOG.iter().find(|e| e.id == id)
}

mod fingerprint;
mod identity;
pub use fingerprint::{capture_fingerprint, Fingerprint};
pub use identity::{identify_device, supports_inquiry, CatalogIdentity};

/// Confirms the exact firmware identity before checking for an active runtime.
/// Returns true when this call uploaded and activated the runtime.
pub fn initialize<T: ScsiTransport>(
    transport: &mut T,
    runtime: &PreparedCatalogPayloads,
    cancel: &AtomicBool,
) -> Result<bool, PioneerInitError<T::Error>> {
    let identity = identify_device(transport, cancel)?;
    initialize_identified(transport, &identity, runtime, cancel)
}

/// Runs the checked initializer using an identity already verified on the same
/// continuously held transport session, avoiding redundant identity/mapping commands.
pub fn initialize_identified<T: ScsiTransport>(
    transport: &mut T,
    identity: &CatalogIdentity,
    runtime: &PreparedCatalogPayloads,
    cancel: &AtomicBool,
) -> Result<bool, PioneerInitError<T::Error>> {
    if identity.entry().id != runtime.entry().id {
        return Err(PioneerInitError::ProfileMismatch);
    }
    super::initialize_matched_runtime(transport, runtime, cancel)
}

/// Completes media read setup on a continuously held, initialized session.
pub fn prepare_read<T: ScsiTransport>(
    transport: &mut T,
    runtime: &PreparedCatalogPayloads,
    cancel: &AtomicBool,
) -> Result<DiscOperation, PioneerReadError> {
    super::read_setup::prepare_read(
        transport,
        None,
        runtime,
        PioneerReadOptions::default(),
        cancel,
    )
}

/// Completes media read setup on a continuously held, already-identified and
/// initialized session with configurable readiness wait and speed restoration.
pub fn prepare_read_identified<T: ScsiTransport>(
    transport: &mut T,
    identity: &CatalogIdentity,
    runtime: &PreparedCatalogPayloads,
    options: PioneerReadOptions,
    cancel: &AtomicBool,
) -> Result<DiscOperation, PioneerReadError> {
    super::read_setup::prepare_read(
        transport,
        Some(identity.entry().id),
        runtime,
        options,
        cancel,
    )
}

/// Verifies that an already-active session is still running the bundled UVRIP
/// resident without repeating warm upload, `disc_operation`, speed switching,
/// or FUA refresh reads.
pub fn verify_active_resident_identified<T: ScsiTransport>(
    transport: &mut T,
    identity: &CatalogIdentity,
    runtime: &PreparedCatalogPayloads,
    cancel: &AtomicBool,
) -> Result<(), PioneerReadError> {
    super::read_setup::verify_active_resident(transport, Some(identity.entry().id), runtime, cancel)
}

/// Every reviewed Pioneer catalog entry.
#[must_use]
pub fn entries() -> &'static [CatalogEntry] {
    CATALOG
}

pub struct PreparedCatalogPayloads {
    entry: &'static CatalogEntry,
    cold: Vec<u8>,
    warm: Vec<u8>,
    trigger: Vec<u8>,
    resident_check: Option<ResidentCheck>,
}

impl PreparedCatalogPayloads {
    /// Supplies independently built programs for an exact catalog protocol.
    /// The caller owns code provenance; initialization still verifies live identity
    /// and all existing command completions. Bundled preparation remains pinned.
    pub fn from_unpinned(
        entry: &'static CatalogEntry,
        cold: Vec<u8>,
        warm: Vec<u8>,
        trigger: Vec<u8>,
    ) -> Result<Self, CatalogPreparationError> {
        for (kind, actual, expected) in [
            ("cold", cold.len(), entry.cold.len),
            ("warm", warm.len(), entry.warm.len),
            ("trigger", trigger.len(), entry.trigger.len),
        ] {
            if actual != expected {
                return Err(CatalogPreparationError::SourceLength {
                    kind,
                    actual,
                    expected,
                });
            }
        }
        Ok(Self {
            entry,
            cold,
            warm,
            trigger,
            resident_check: None,
        })
    }

    #[must_use]
    pub fn entry(&self) -> &'static CatalogEntry {
        self.entry
    }

    #[must_use]
    pub fn cold(&self) -> &[u8] {
        &self.cold
    }

    #[must_use]
    pub fn warm(&self) -> &[u8] {
        &self.warm
    }

    #[must_use]
    pub fn trigger(&self) -> &[u8] {
        &self.trigger
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CatalogPreparationError {
    #[error("source {kind} program has {actual} bytes; protocol requires {expected}")]
    SourceLength {
        kind: &'static str,
        actual: usize,
        expected: usize,
    },
    #[error("profile is not in the reviewed Pioneer catalog")]
    UnrecognizedProfile,
    #[error("this build has no UVRIP runtime for Pioneer profile {id}")]
    RuntimeUnavailable { id: &'static str },
    #[error(
        "the drive is running a different runtime. Please power-cycle the drive before retrying"
    )]
    UnverifiedResident,
    #[error(transparent)]
    Preparation(#[from] PioneerProfileError),
}

/// The upload and reply policy for the current disc.
pub(super) struct ReadPayload<'a> {
    pub(super) bytes: &'a [u8],
    /// Only the bundled program has a known success reply for each media type.
    pub(super) check_success_reply: bool,
}

impl PreparedCatalogPayloads {
    pub(super) fn resident_readback_cdb(&self) -> Option<([u8; 10], usize)> {
        match self.resident_check {
            Some(ResidentCheck::LogReadback { address, .. }) => Some(log_resident_cdb(address)),
            Some(ResidentCheck::Descriptor { .. }) | None => None,
        }
    }

    pub(super) fn read_payload(
        &self,
        state: &[u8],
        resident: Option<&[u8]>,
    ) -> Result<ReadPayload<'_>, CatalogPreparationError> {
        // An active drive can be running a different program. Verify the
        // resident before sending a bundled upload to it.
        let compatible = match self.resident_check {
            Some(ResidentCheck::Descriptor { offset, descriptor }) => {
                state.get(offset..offset + 4) == Some(descriptor.to_be_bytes().as_slice())
            }
            Some(ResidentCheck::LogReadback { source_sha256, .. }) => {
                resident.is_some_and(|bytes| {
                    bytes.len() == LOG_RESIDENT_LEN && sha256_matches(bytes, source_sha256)
                })
            }
            // Caller-supplied payloads have no bundled resident or reply pins.
            None => true,
        };
        if !compatible {
            return Err(CatalogPreparationError::UnverifiedResident);
        }
        Ok(ReadPayload {
            bytes: self.warm(),
            check_success_reply: self.resident_check.is_some(),
        })
    }
}

/// Expands and checks the source-built runtime for a catalog entry on every call.
pub fn bundled(id: &str) -> Result<PreparedCatalogPayloads, CatalogPreparationError> {
    let entry = by_id(id).ok_or(CatalogPreparationError::UnrecognizedProfile)?;
    let program = payloads::find(entry.id)
        .ok_or(CatalogPreparationError::RuntimeUnavailable { id: entry.id })?;
    prepare_runtime(entry, program)
}

fn log_resident_cdb(address: u32) -> ([u8; 10], usize) {
    let offset = (address - LOG_RAM_BASE).to_be_bytes();
    (
        [
            0x3c,
            0x02,
            0x93,
            offset[1],
            offset[2],
            offset[3],
            0,
            0,
            LOG_RESIDENT_LEN as u8,
            0,
        ],
        LOG_RESIDENT_LEN,
    )
}

fn prepare_runtime(
    entry: &'static CatalogEntry,
    program: PioneerProgram,
) -> Result<PreparedCatalogPayloads, CatalogPreparationError> {
    let invalid = || PioneerProfileError::PayloadMismatch { id: entry.id };
    if program.id() != entry.id {
        return Err(invalid().into());
    }
    let payloads = program.expand().map_err(|_| invalid())?;
    let mut ready = PreparedCatalogPayloads::from_unpinned(
        entry,
        payloads.cold,
        payloads.warm,
        payloads.trigger,
    )?;
    ready.resident_check = Some(program.resident());
    Ok(ready)
}

#[cfg(test)]
mod bundled_tests {
    use super::*;
    #[test]
    fn caller_supplied_payloads_keep_their_bytes_and_reply_policy() {
        let runtime = bundled("bdr-ud04-1.14-bdef6e7a").unwrap();
        let mut custom_warm = runtime.warm().to_vec();
        custom_warm[0x100] ^= 1;
        let explicit = PreparedCatalogPayloads::from_unpinned(
            runtime.entry(),
            runtime.cold().to_vec(),
            custom_warm.clone(),
            runtime.trigger().to_vec(),
        )
        .unwrap();
        let mut other_state = [0; 16];
        other_state[..4].copy_from_slice(&0x00dc_4f1e_u32.to_be_bytes());
        let selected = explicit.read_payload(&other_state, None).unwrap();
        assert_eq!(selected.bytes, custom_warm);
        assert!(!selected.check_success_reply);
    }

    #[test]
    fn mode_profile_requires_a_matching_resident_descriptor() {
        let runtime = bundled("bdr-ud04-1.14-bdef6e7a").unwrap();
        let mut state = [0; 16];
        state[..4].copy_from_slice(&0x00dc_4f00_u32.to_be_bytes());
        let selected = runtime.read_payload(&state, None).unwrap();
        assert_eq!(selected.bytes, runtime.warm());
        assert!(selected.check_success_reply);
        state[..4].copy_from_slice(&0x00dc_4f1e_u32.to_be_bytes());
        assert!(matches!(
            runtime.read_payload(&state, None),
            Err(CatalogPreparationError::UnverifiedResident)
        ));
    }

    #[test]
    fn every_profile_has_a_complete_bundle() {
        assert_eq!(payloads::count(), CATALOG.len());
        let mut log_count = 0;
        let mut mode_count = 0;
        for entry in CATALOG {
            assert!(payloads::find(entry.id).is_some());
            let ready = bundled(entry.id).unwrap();
            assert!(ready.resident_check.is_some());
            assert_eq!(ready.cold().len(), entry.cold.len);
            assert_eq!(ready.warm().len(), entry.warm.len);
            assert_eq!(ready.trigger().len(), entry.trigger.len);
            if let Some((cdb, len)) = ready.resident_readback_cdb() {
                assert_eq!(cdb[..3], [0x3c, 0x02, 0x93]);
                assert_eq!(len, LOG_RESIDENT_LEN);
                log_count += 1;
            } else {
                mode_count += 1;
            }
        }
        assert_eq!(log_count, 25);
        assert_eq!(mode_count, 64);
    }

    #[test]
    fn log_profile_requires_exact_resident_readback() {
        let ready = bundled("bd-rw-bdr-xs08u-1.03-ed7b7f59").unwrap();
        let (cdb, len) = ready
            .resident_readback_cdb()
            .expect("XS08U 1.03 LOG readback CDB");
        assert_eq!(cdb, [0x3c, 0x02, 0x93, 0x3c, 0x4e, 0x10, 0, 0, 112, 0]);
        assert_eq!(len, 112);

        // generate_cold.py embeds the exact 112-byte resident at cold[0x300..0x370].
        let source_resident = &ready.cold()[0x300..0x300 + 112];
        let state = b"MMkv";
        let selected = ready.read_payload(state, Some(source_resident)).unwrap();
        assert_eq!(selected.bytes, ready.warm());
        assert!(selected.check_success_reply);
        assert!(matches!(
            ready.read_payload(state, None),
            Err(CatalogPreparationError::UnverifiedResident)
        ));
        let mut flipped = source_resident.to_vec();
        flipped[64] ^= 1;
        assert!(matches!(
            ready.read_payload(state, Some(&flipped)),
            Err(CatalogPreparationError::UnverifiedResident)
        ));
        assert!(matches!(
            ready.read_payload(state, Some(&source_resident[..111])),
            Err(CatalogPreparationError::UnverifiedResident)
        ));
    }

    #[test]
    fn bundled_program_rejects_the_wrong_profile() {
        let program = payloads::find("bdr-s12u-1.02-adef0f17").unwrap();
        let entry = by_id(program.id()).unwrap();
        let other = by_id("bdr-xd08u-1.01-ad7e8c3a").unwrap();
        assert!(prepare_runtime(other, program).is_err());
        assert!(prepare_runtime(entry, program).is_ok());
    }

    #[test]
    fn unknown_profiles_have_no_runtime() {
        assert!(matches!(
            bundled(""),
            Err(CatalogPreparationError::UnrecognizedProfile)
        ));
    }
}
