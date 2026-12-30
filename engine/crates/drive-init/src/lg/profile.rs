use super::STATUS_LEN;
use crate::payload::lg as payloads;
use sha2::{Digest, Sha256};
use thiserror::Error;

const STATUS_OFFSETS: [usize; 3] = [0, 12, 16];

include!("catalog_table.rs");

// The exact firmware identity selects the protocol. These names never go on the wire.
pub(super) enum LgProtocol {
    PatchedFirmware { payload_sha256: &'static str },
    StockFirmware,
}

struct ProfileData {
    model: &'static str,
    revision: &'static str,
    id: &'static str,
    selector_sha256: &'static str,
    status_words: [u32; 3],
    selector: [u8; 54],
    protocol: LgProtocol,
}

impl LgProfile {
    pub(crate) fn selector(self) -> &'static [u8; 54] {
        &self.data().selector
    }

    pub(super) fn protocol(self) -> &'static LgProtocol {
        &self.data().protocol
    }

    pub(super) fn status_cdb(self) -> &'static [u8; 10] {
        match self.protocol() {
            LgProtocol::PatchedFirmware { .. } => super::PATCHED_STATUS,
            LgProtocol::StockFirmware => super::STOCK_STATUS,
        }
    }

    pub(super) fn read_selector(self, argument: u8) -> [u8; 10] {
        let mut cdb = *self.status_cdb();
        cdb[3] = 0x12;
        cdb[4] = argument;
        cdb[8] = 4;
        cdb
    }

    /// The model string from the drive's identity response.
    #[must_use]
    pub fn model(self) -> &'static str {
        self.data().model
    }

    /// The firmware revision string from the drive's identity response.
    #[must_use]
    pub fn revision(self) -> &'static str {
        self.data().revision
    }

    /// Model, firmware revision and build code, such as `wh16ns60-1.03-nm00600`.
    #[must_use]
    pub fn id(self) -> &'static str {
        self.data().id
    }

    /// Reference transfer hash for patched builds. Stock profiles have no upload.
    #[must_use]
    pub fn payload_sha256(self) -> Option<&'static str> {
        match self.protocol() {
            LgProtocol::PatchedFirmware { payload_sha256 } => Some(payload_sha256),
            LgProtocol::StockFirmware => None,
        }
    }

    /// Returns the runtime for a supported patched firmware build.
    /// Stock firmware profiles have no bundled runtime, even when the drive
    /// already reports an active one.
    pub fn bundled(self) -> Result<PreparedLgRuntime, LgProfileError> {
        let program = payloads::find(self.id())
            .ok_or(LgProfileError::RuntimeUnavailable { id: self.id() })?;
        self.prepare_runtime(program)
    }

    /// Whether UVRIP has a source-built runtime for this profile.
    #[must_use]
    pub fn has_runtime(self) -> bool {
        payloads::find(self.id()).is_some()
    }

    fn prepare_runtime(
        self,
        program: &payloads::LgProgram,
    ) -> Result<PreparedLgRuntime, LgProfileError> {
        let invalid = || LgProfileError::PayloadMismatch { id: self.id() };
        if program.id() != self.id()
            || Some(program.retained_payload_sha256()) != self.payload_sha256()
        {
            return Err(invalid());
        }
        let payload = program.expand().map_err(|_| invalid())?;
        Ok(PreparedLgRuntime {
            profile: self,
            payload,
        })
    }

    /// Checks the exact response length and the three firmware-specific status words.
    #[must_use]
    pub fn status_matches(&self, data: &[u8]) -> bool {
        data.len() == STATUS_LEN
            && STATUS_OFFSETS
                .into_iter()
                .zip(self.data().status_words)
                .all(|(offset, word)| data[offset..offset + 4] == word.to_le_bytes())
    }
}

/// Runtime bytes prepared for exactly one LG firmware profile.
pub struct PreparedLgRuntime {
    profile: LgProfile,
    payload: Vec<u8>,
}

impl PreparedLgRuntime {
    /// The firmware profile that owns these runtime bytes.
    #[must_use]
    pub fn profile(&self) -> LgProfile {
        self.profile
    }

    /// The verified runtime bytes for this profile.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

#[cfg(test)]
pub(super) fn synthetic_runtime(profile: LgProfile, payload: &[u8]) -> PreparedLgRuntime {
    PreparedLgRuntime {
        profile,
        payload: payload.to_vec(),
    }
}

/// Failures when selecting a profile or its runtime.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LgProfileError {
    #[error("incomplete or unrecognized extended INQUIRY response")]
    InvalidInquiry,
    #[error("incomplete or invalid MMC firmware-date feature 0x010c")]
    InvalidFirmwareDate,
    #[error("no LG profile matches the drive firmware identity")]
    UnsupportedFirmware,
    #[error("LG initialization requires a supported patched firmware build for this drive")]
    FirmwareUpgradeRequired,
    #[error("UVRIP recognizes this LG stock firmware ({id}) but has no runtime to upload")]
    RuntimeUnavailable { id: &'static str },
    #[error("runtime transfer check failed for LG profile {id}")]
    PayloadMismatch { id: &'static str },
}

/// Returns `true` when an extended INQUIRY response matches a supported LG/MT1959
/// drive vendor/model family (including ASUS `BW-16D1HT` and HP `BU40N` OEM
/// identities) and should be dispatched to `identify_lg_device`.
#[must_use]
pub fn supports_inquiry(inquiry: &[u8]) -> bool {
    if inquiry.len() != 96 || inquiry[0] != 5 {
        return false;
    }
    if LgProfile::ALL
        .iter()
        .any(|profile| inquiry[8..36] == profile.selector()[3..31])
    {
        return true;
    }
    matches!(&inquiry[8..16], b"HL-DT-ST" | b"hp HLDS ")
        || (&inquiry[8..16] == b"ASUS    " && inquiry[16..32].starts_with(b"BW-16D1HT"))
}

/// Selects a profile using extended INQUIRY and GET CONFIGURATION feature `0x010c`.
///
/// The type-1 selector uses a bounded part of the inquiry identity and the
/// feature's firmware-date bytes. Other response fields are outside the selector.
pub fn identify_lg(inquiry: &[u8], configuration: &[u8]) -> Result<LgProfile, LgProfileError> {
    let Some([0x05, _, _, _, additional]) = inquiry.get(..5) else {
        return Err(LgProfileError::InvalidInquiry);
    };
    let additional = *additional;
    let width = match additional {
        0x5b => 0x23,
        0x1f => 0x26,
        _ => return Err(LgProfileError::InvalidInquiry),
    };
    if inquiry.len() < usize::from(additional) + 5 {
        return Err(LgProfileError::InvalidInquiry);
    }
    let identity = inquiry
        .get(8..8 + width)
        .ok_or(LgProfileError::InvalidInquiry)?;

    let length = configuration
        .first_chunk::<4>()
        .ok_or(LgProfileError::InvalidFirmwareDate)?;
    let available = 4usize
        .saturating_add(u32::from_be_bytes(*length) as usize)
        .min(configuration.len());
    let configuration = &configuration[..available];
    let Some([0x01, 0x0c, _, size]) = configuration.get(8..12) else {
        return Err(LgProfileError::InvalidFirmwareDate);
    };
    if *size != 0 && !(8..=16).contains(size) {
        return Err(LgProfileError::InvalidFirmwareDate);
    }
    let date = configuration
        .get(12..12 + usize::from(*size))
        .ok_or(LgProfileError::InvalidFirmwareDate)?;

    let mut selector = Sha256::new();
    selector.update([additional + 5, width as u8 | 8, *size + 0x30]);
    selector.update(identity);
    selector.update(date);
    let selector = format!("{:x}", selector.finalize());
    if UPGRADE_REQUIRED_SELECTORS.contains(&selector.as_str()) {
        return Err(LgProfileError::FirmwareUpgradeRequired);
    }
    LgProfile::ALL
        .into_iter()
        .find(|profile| profile.data().selector_sha256 == selector)
        .ok_or(LgProfileError::UnsupportedFirmware)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(model: &[u8; 35], date: &[u8; 16]) -> ([u8; 96], [u8; 28]) {
        let mut inquiry = [0; 96];
        inquiry[0] = 0x05;
        inquiry[4] = 0x5b;
        inquiry[8..43].copy_from_slice(model);
        let mut configuration = [0; 28];
        configuration[..4].copy_from_slice(&24u32.to_be_bytes());
        configuration[8..12].copy_from_slice(&[0x01, 0x0c, 0, 16]);
        configuration[12..].copy_from_slice(date);
        (inquiry, configuration)
    }

    fn bp60_identity() -> ([u8; 96], [u8; 28]) {
        identity(
            b"HL-DT-STBD-RE BP60NB10  1.02NM00800",
            b"212005070935  \0\0",
        )
    }

    #[test]
    fn selects_exact_firmware_identity_for_each_profile() {
        let (bp60_inquiry, bp60_date) = bp60_identity();
        let (wh16_inquiry, wh16_date) = identity(
            b"HL-DT-STBD-RE  WH16NS60 1.02NM00100",
            b"211810291936  \0\0",
        );
        let (bu40n_inquiry, bu40n_date) = identity(
            b"HL-DT-STBD-RE BU40N     1.03NM00000",
            b"211810241934  \0\0",
        );
        for (profile, inquiry, date) in [
            (LgProfile::Bp60Nb10V102Nm00800, bp60_inquiry, bp60_date),
            (LgProfile::Wh16Ns60V102Nm00100, wh16_inquiry, wh16_date),
            (LgProfile::Bu40NV103Nm00000, bu40n_inquiry, bu40n_date),
        ] {
            assert_eq!(identify_lg(&inquiry, &date), Ok(profile));
        }
    }

    #[test]
    fn distinguishes_firmware_fields_from_other_response_bytes() {
        let (mut inquiry, mut configuration) = bp60_identity();
        inquiry[43..].fill(0xff);
        configuration[6..8].fill(0xff);
        assert_eq!(
            identify_lg(&inquiry, &configuration),
            Ok(LgProfile::Bp60Nb10V102Nm00800)
        );

        inquiry[39] ^= 1;
        assert_eq!(
            identify_lg(&inquiry, &configuration),
            Err(LgProfileError::UnsupportedFirmware)
        );
        inquiry[39] ^= 1;
        configuration[12] ^= 1;
        assert_eq!(
            identify_lg(&inquiry, &configuration),
            Err(LgProfileError::UnsupportedFirmware)
        );
    }

    #[test]
    fn rejects_incomplete_or_malformed_identity_responses() {
        let (mut inquiry, mut configuration) = bp60_identity();
        for len in [0, 4, 42, 95] {
            assert_eq!(
                identify_lg(&inquiry[..len], &configuration),
                Err(LgProfileError::InvalidInquiry)
            );
        }
        for len in [0, 11, 27] {
            assert_eq!(
                identify_lg(&inquiry, &configuration[..len]),
                Err(LgProfileError::InvalidFirmwareDate)
            );
        }
        configuration[3] = 23;
        assert_eq!(
            identify_lg(&inquiry, &configuration),
            Err(LgProfileError::InvalidFirmwareDate)
        );
        configuration[3] = 24;
        configuration[11] = 17;
        assert_eq!(
            identify_lg(&inquiry, &configuration),
            Err(LgProfileError::InvalidFirmwareDate)
        );
        inquiry[4] = 0x5a;
        assert_eq!(
            identify_lg(&inquiry, &configuration),
            Err(LgProfileError::InvalidInquiry)
        );
    }

    #[test]
    fn rejects_unrelated_or_unavailable_peripherals() {
        let (mut inquiry, configuration) = bp60_identity();
        for peripheral in [0x00, 0x25, 0x65] {
            inquiry[0] = peripheral;
            assert_eq!(
                identify_lg(&inquiry, &configuration),
                Err(LgProfileError::InvalidInquiry)
            );
        }
    }

    #[test]
    fn checks_all_three_status_words_and_exact_length() {
        let mut status = [0; STATUS_LEN + 1];
        status[..4].copy_from_slice(&[0xf1, 0x14, 0x70, 0x25]);
        status[12..20].copy_from_slice(&[0x4d, 0x4d, 0x6b, 0x76, 0x4c, 0x62, 0x44, 0x72]);
        let profile = LgProfile::Bp60Nb10V102Nm00800;
        assert!(profile.status_matches(&status[..STATUS_LEN]));
        assert!(!profile.status_matches(&status[..STATUS_LEN - 1]));
        assert!(!profile.status_matches(&status));
        assert!(!LgProfile::Wh16Ns60V102Nm00100.status_matches(&status[..STATUS_LEN]));
        assert!(!LgProfile::Bu40NV103Nm00000.status_matches(&status[..STATUS_LEN]));
        for offset in [0, 12, 16] {
            status[offset] ^= 1;
            assert!(!profile.status_matches(&status[..STATUS_LEN]));
            status[offset] ^= 1;
        }
    }

    #[test]
    fn supports_inquiry_accepts_all_catalog_lg_oem_profiles_and_rejects_non_lg() {
        for profile in LgProfile::ALL {
            let mut inquiry = [0u8; 96];
            inquiry[0] = 0x05;
            inquiry[4] = 0x5b;
            inquiry[8..43].copy_from_slice(&profile.selector()[3..38]);
            assert!(
                supports_inquiry(&inquiry),
                "expected supports_inquiry true for {} {}",
                profile.model(),
                profile.revision()
            );
            inquiry[0] = 0x00;
            assert!(!supports_inquiry(&inquiry));
        }
        let mut pioneer_asus = [0u8; 96];
        pioneer_asus[0] = 0x05;
        pioneer_asus[4] = 0x5b;
        pioneer_asus[8..36].copy_from_slice(b"ASUS    BW-16D1X-U      E102");
        assert!(!supports_inquiry(&pioneer_asus));

        let mut dvd_asus = [0u8; 96];
        dvd_asus[0] = 0x05;
        dvd_asus[4] = 0x5b;
        dvd_asus[8..36].copy_from_slice(b"ASUS    DRW-24B1ST      1.00");
        assert!(!supports_inquiry(&dvd_asus));
    }
}

#[cfg(test)]
mod bundled_tests {
    use super::*;

    #[test]
    fn only_patched_firmware_profiles_have_bundled_runtimes() {
        let mut patched_count = 0;
        let mut stock_count = 0;
        for profile in LgProfile::ALL {
            match profile.protocol() {
                LgProtocol::PatchedFirmware { .. } => {
                    assert!(profile.has_runtime());
                    let bundled = profile.bundled().unwrap();
                    let digest = format!("{:x}", Sha256::digest(bundled.payload()));
                    let source = payloads::find(profile.id()).expect(
                        "source-built container for every supported LG patched firmware profile",
                    );
                    assert_eq!(bundled.payload().len(), payloads::UPLOAD_LEN);
                    assert_eq!(digest, source.payload_sha256());
                    assert_eq!(
                        Some(source.retained_payload_sha256()),
                        profile.payload_sha256()
                    );
                    assert_ne!(Some(digest.as_str()), profile.payload_sha256());
                    patched_count += 1;
                }
                LgProtocol::StockFirmware => {
                    assert_eq!(profile.payload_sha256(), None);
                    assert!(!profile.has_runtime());
                    assert_eq!(
                        profile.bundled().err(),
                        Some(LgProfileError::RuntimeUnavailable { id: profile.id() })
                    );
                    stock_count += 1;
                }
            }
        }
        assert_eq!(patched_count, 30);
        assert_eq!(stock_count, 34);

        let wh16ns60 = payloads::find("wh16ns60-1.03-nm00600").unwrap();
        assert_eq!(
            LgProfile::Bp60Nb10V102Nm00800
                .prepare_runtime(wh16ns60)
                .err(),
            Some(LgProfileError::PayloadMismatch {
                id: "bp60nb10-1.02-nm00800"
            })
        );
    }
}
