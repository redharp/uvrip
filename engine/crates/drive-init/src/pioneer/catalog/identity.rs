use super::{CatalogEntry, CatalogIdentitySpec, CATALOG};
use crate::pioneer::{
    self as p, DataTransfer, PioneerIdentityError, PioneerInitError, PioneerInitStep, ScsiTransport,
};
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicBool;

type Candidate = (&'static CatalogEntry, &'static CatalogIdentitySpec);

pub struct CatalogIdentity {
    entry: &'static CatalogEntry,
    selector: [u8; 192],
}

impl CatalogIdentity {
    #[must_use]
    pub fn entry(&self) -> &'static CatalogEntry {
        self.entry
    }

    #[must_use]
    pub fn selector(&self) -> &[u8; 192] {
        &self.selector
    }

    pub fn from_responses(
        inquiry: &[u8],
        f1: &[u8],
        sample: &[u8],
    ) -> Result<Self, PioneerIdentityError> {
        let choices = match_firmware(inquiry_candidates(inquiry)?, inquiry, f1)?;
        Self::verify(inquiry, f1, sample, &choices)
    }

    fn verify(
        inquiry: &[u8],
        f1: &[u8],
        sample: &[u8],
        candidates: &[Candidate],
    ) -> Result<Self, PioneerIdentityError> {
        if sample.len() != 164 {
            return Err(PioneerIdentityError::Length {
                field: "firmware sample",
                actual: sample.len(),
                expected: 164,
            });
        }
        let selector = make_selector(inquiry, f1, sample);
        let digest = format!("{:x}", Sha256::digest(selector));
        let mut entries = candidates
            .iter()
            .filter(|(_, spec)| spec.selector_sha256 == digest)
            .map(|&(entry, _)| entry);
        let entry = entries
            .next()
            .ok_or(PioneerIdentityError::SelectorMismatch)?;
        if entries.any(|e| e.id != entry.id) {
            return Err(PioneerIdentityError::SelectorMismatch);
        }
        Ok(Self { entry, selector })
    }
}

#[must_use]
pub fn supports_inquiry(inquiry: &[u8]) -> bool {
    inquiry_candidates(inquiry).is_ok()
}

fn inquiry_candidates(
    inquiry: &[u8],
) -> Result<impl Iterator<Item = Candidate> + '_, PioneerIdentityError> {
    if inquiry.len() != 96 || inquiry[0] != 5 {
        return Err(PioneerIdentityError::UnsupportedInquiry);
    }
    let mut choices = CATALOG
        .iter()
        .flat_map(|entry| entry.identities.iter().map(move |spec| (entry, spec)))
        .filter(|(_, spec)| inquiry[8..36] == spec.inquiry)
        .peekable();
    if choices.peek().is_none() {
        return Err(PioneerIdentityError::UnsupportedInquiry);
    }
    Ok(choices)
}

fn match_firmware(
    choices: impl Iterator<Item = Candidate>,
    inquiry: &[u8],
    f1: &[u8],
) -> Result<Vec<Candidate>, PioneerIdentityError> {
    if f1.len() != 48 {
        return Err(PioneerIdentityError::Length {
            field: "F1",
            actual: f1.len(),
            expected: 48,
        });
    }
    let digest = firmware_prefix(inquiry, f1);
    let matches: Vec<_> = choices
        .filter(|(_, spec)| spec.prefix_sha256 == digest)
        .collect();
    if matches.is_empty() {
        return Err(PioneerIdentityError::FirmwareMismatch);
    }
    Ok(matches)
}

pub(super) fn make_selector(inquiry: &[u8], f1: &[u8], sample: &[u8]) -> [u8; 192] {
    let mut selector = [0; 192];
    selector[..8].copy_from_slice(&f1[16..24]);
    selector[8..16].copy_from_slice(&f1[32..40]);
    selector[16..28].copy_from_slice(&inquiry[36..48]);
    selector[28..].copy_from_slice(sample);
    selector
}

pub(super) fn firmware_prefix(inquiry: &[u8], f1: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(&f1[16..24]);
    hash.update(&f1[32..40]);
    hash.update(&inquiry[36..48]);
    format!("{:x}", hash.finalize())
}

pub fn identify_device<T: ScsiTransport>(
    t: &mut T,
    cancel: &AtomicBool,
) -> Result<CatalogIdentity, PioneerInitError<T::Error>> {
    let inquiry = p::read(t, cancel, PioneerInitStep::Inquiry, p::INQUIRY, 96)?;
    let choices = inquiry_candidates(&inquiry)?;
    let f1 = p::read(t, cancel, PioneerInitStep::FirmwareIdentity, p::F1, 48)?;
    let choices = match_firmware(choices, &inquiry, &f1)?;
    let sample = p::send(
        t,
        cancel,
        PioneerInitStep::FirmwareSample,
        p::SAMPLE,
        DataTransfer::Read(164),
    )?;
    let has_alternate = choices.iter().any(|(_, spec)| spec.mapped_sample);
    // A mismatched selector can only try the alternate read. Mapping requires
    // an expected read failure and explicit permission for the firmware prefix.
    if p::good(&sample, 164, 164) {
        match CatalogIdentity::verify(&inquiry, &f1, &sample.data, &choices) {
            Ok(identity) => return Ok(identity),
            Err(PioneerIdentityError::SelectorMismatch) if has_alternate => {}
            Err(error) => return Err(error.into()),
        }
    } else if !has_alternate || !p::expected_sample_failure(&sample) {
        return Err(PioneerInitError::CompletionRejected {
            step: PioneerInitStep::FirmwareSample,
            detail: p::ScsiCompletionDetail::from_response(&sample),
        });
    } else if choices.iter().any(|(_, spec)| spec.allow_mapping) {
        let mapped = p::send(
            t,
            cancel,
            PioneerInitStep::MapSample,
            p::MAP_SAMPLE,
            DataTransfer::Write(&[]),
        )?;
        p::require_good(&mapped, PioneerInitStep::MapSample, 0, 0)?;
    }
    let sample = p::read(
        t,
        cancel,
        PioneerInitStep::AlternateSample,
        p::ALTERNATE_SAMPLE,
        164,
    )?;
    Ok(CatalogIdentity::verify(&inquiry, &f1, &sample, &choices)?)
}
