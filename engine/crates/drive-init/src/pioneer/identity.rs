use sha2::{Digest, Sha256};
use thiserror::Error;

use super::profile::PioneerProfile;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PioneerIdentityError {
    #[error("{field} reply has {actual} bytes; expected {expected}")]
    Length {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("unsupported Pioneer peripheral, vendor, model or revision")]
    UnsupportedInquiry,
    #[error("Pioneer firmware identity does not match the selected profile")]
    FirmwareMismatch,
    #[error("Pioneer type-5 selector does not match the selected profile")]
    SelectorMismatch,
}

fn exact_length(
    field: &'static str,
    bytes: &[u8],
    expected: usize,
) -> Result<(), PioneerIdentityError> {
    if bytes.len() != expected {
        return Err(PioneerIdentityError::Length {
            field,
            expected,
            actual: bytes.len(),
        });
    }
    Ok(())
}

pub(super) fn candidate_for_inquiry(
    inquiry: &[u8],
) -> Result<PioneerProfile, PioneerIdentityError> {
    exact_length("INQUIRY", inquiry, 96)?;
    if inquiry[0] != 0x05 || &inquiry[8..16] != b"PIONEER " {
        return Err(PioneerIdentityError::UnsupportedInquiry);
    }
    match (&inquiry[16..32], &inquiry[32..36]) {
        (b"BD-RW  BDR-XS08U", b"1.03") => Ok(PioneerProfile::Xs08u103),
        (b"BD-RW  BDR-XD08U", b"1.02") => Ok(PioneerProfile::Xd08u102),
        (b"BD-RW   BDR-X13U", b"1.01") => Ok(PioneerProfile::X13u101),
        (b"BD-RW  BDR-XD07U", b"1.04") => Ok(PioneerProfile::Xd07u104),
        (b"BD-RW   BDR-S12U", b"1.02") => Ok(PioneerProfile::S12u102),
        (b"BD-RW  BDR-XD06U", b"1.11") => Ok(PioneerProfile::Xd06u111),
        _ => Err(PioneerIdentityError::UnsupportedInquiry),
    }
}

/// Verify the firmware-bearing selector fields before requesting its mapped sample.
pub(super) fn verify_firmware_prefix(
    profile: PioneerProfile,
    inquiry: &[u8],
    f1: &[u8],
) -> Result<(), PioneerIdentityError> {
    let candidate = candidate_for_inquiry(inquiry)?;
    exact_length("F1", f1, 48)?;
    if candidate != profile {
        return Err(PioneerIdentityError::FirmwareMismatch);
    }
    let mut hash = Sha256::new();
    hash.update(&f1[16..24]);
    hash.update(&f1[32..40]);
    hash.update(&inquiry[36..48]);
    let expected = match profile {
        PioneerProfile::Xs08u103 => {
            "72d41766aa314f67272f3d8eb71725897fd7f818af2036b72e09d334d3aec20c"
        }
        PioneerProfile::Xd08u102 => {
            "07a2a22e10882542d7816fd97b55fc356473f3ff8ed1edddf13d4d7fbd14509b"
        }
        PioneerProfile::X13u101 => {
            "440424c4d10e397a440f51676a232e879949ab3b97b70ce5056a29f5528dff3e"
        }
        PioneerProfile::Xd07u104 => {
            "04bfecb668d8146c9355d4eb330b38a1d96f33a54becfa520937993a2e72056a"
        }
        PioneerProfile::S12u102 => {
            "4c25036818ccd08206aad5cab74d05a2f991599b8d8e65382b988c9847e840bc"
        }
        PioneerProfile::Xd06u111 => {
            "ef7727d69a9f5631286dec4fe61eb4a42e4c546a90b0e3cb7796c9eb57b738a5"
        }
    };
    if format!("{:x}", hash.finalize()) != expected {
        return Err(PioneerIdentityError::FirmwareMismatch);
    }
    Ok(())
}

/// Resolve the exact captured type-5 identity, without issuing any I/O.
pub fn identify_pioneer(
    inquiry96: &[u8],
    f1_48: &[u8],
    sample164: &[u8],
) -> Result<PioneerProfile, PioneerIdentityError> {
    Ok(PioneerIdentity::from_responses(inquiry96, f1_48, sample164)?.profile())
}

/// Exact, validated selector bytes for one catalog identity.
/// The fields are private so an unchecked selector cannot admit a runtime.
pub struct PioneerIdentity {
    profile: PioneerProfile,
    selector: [u8; 192],
}

impl PioneerIdentity {
    pub fn from_responses(
        inquiry96: &[u8],
        f1_48: &[u8],
        sample164: &[u8],
    ) -> Result<Self, PioneerIdentityError> {
        let profile = candidate_for_inquiry(inquiry96)?;
        verify_firmware_prefix(profile, inquiry96, f1_48)?;
        exact_length("firmware sample", sample164, 164)?;
        let mut selector = [0; 192];
        selector[..8].copy_from_slice(&f1_48[16..24]);
        selector[8..16].copy_from_slice(&f1_48[32..40]);
        selector[16..28].copy_from_slice(&inquiry96[36..48]);
        selector[28..].copy_from_slice(sample164);
        if format!("{:x}", Sha256::digest(selector)) != profile.selector_sha256() {
            return Err(PioneerIdentityError::SelectorMismatch);
        }
        Ok(Self { profile, selector })
    }

    #[must_use]
    pub const fn profile(&self) -> PioneerProfile {
        self.profile
    }

    #[must_use]
    pub const fn selector(&self) -> &[u8; 192] {
        &self.selector
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inquiry() -> [u8; 96] {
        let mut value = [0; 96];
        value[0] = 5;
        value[8..36].copy_from_slice(b"PIONEER BD-RW  BDR-XS08U1.03");
        value
    }

    #[test]
    fn rejects_truncated_or_overlong_inquiry_before_field_access() {
        for length in [0, 35, 95, 97] {
            assert!(matches!(
                candidate_for_inquiry(&vec![0; length]),
                Err(PioneerIdentityError::Length { .. })
            ));
        }
    }

    #[test]
    fn rejects_each_changed_peripheral_vendor_model_and_revision_field() {
        for offset in [0, 8, 16, 31, 32, 35] {
            let mut bytes = inquiry();
            bytes[offset] ^= 1;
            assert_eq!(
                candidate_for_inquiry(&bytes),
                Err(PioneerIdentityError::UnsupportedInquiry)
            );
        }
    }

    #[test]
    fn public_identity_text_alone_cannot_admit_unknown_firmware() {
        assert_eq!(
            identify_pioneer(&inquiry(), &[0; 48], &[0; 164]),
            Err(PioneerIdentityError::FirmwareMismatch)
        );
    }
}
