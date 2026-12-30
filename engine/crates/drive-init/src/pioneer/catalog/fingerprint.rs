//! Direct firmware hashes for reporting a Pioneer-family drive that the
//! catalog does not identify. Capture reads only; it never uploads.
use super::identity;
use crate::pioneer::{
    self as p, PioneerIdentityError, PioneerInitError, PioneerInitStep, ScsiTransport,
};
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicBool;

#[derive(Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub prefix_sha256: String,
    pub selector_sha256: String,
}

pub fn capture_fingerprint<T: ScsiTransport>(
    t: &mut T,
    cancel: &AtomicBool,
    label: &[u8; 28],
) -> Result<Fingerprint, PioneerInitError<T::Error>> {
    let inquiry = p::read(t, cancel, PioneerInitStep::Inquiry, p::INQUIRY, 96)?;
    if inquiry[0] != 5
        || inquiry[4] < 43
        || &inquiry[8..36] != label
        || crate::lg::supports_inquiry(&inquiry)
    {
        return Err(PioneerIdentityError::UnsupportedInquiry.into());
    }
    let f1 = p::read(t, cancel, PioneerInitStep::FirmwareIdentity, p::F1, 48)?;
    let prefix_sha256 = identity::firmware_prefix(&inquiry, &f1);
    let sample = p::read(t, cancel, PioneerInitStep::FirmwareSample, p::SAMPLE, 164)?;
    let selector = identity::make_selector(&inquiry, &f1, &sample);
    Ok(Fingerprint {
        prefix_sha256,
        selector_sha256: format!("{:x}", Sha256::digest(selector)),
    })
}
