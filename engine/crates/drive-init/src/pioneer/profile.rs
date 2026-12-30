use thiserror::Error;

/// Exact Pioneer firmware combinations with named identity and read contracts.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum PioneerProfile {
    Xs08u103,
    Xd08u102,
    X13u101,
    Xd07u104,
    S12u102,
    Xd06u111,
}

/// Distinct researched initialization contracts; model names do not imply a family.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg(test)]
pub(super) enum PioneerFamily {
    LogSelect,
    ModeSelect,
}

struct ProfileData {
    model: &'static str,
    revision: &'static str,
    #[cfg(test)]
    family: PioneerFamily,
    #[cfg(test)]
    state_byte: usize,
    #[cfg(test)]
    trigger_cdb: &'static [u8],
    #[cfg(test)]
    state_cdb: &'static [u8],
    id: &'static str,
    selector_sha256: &'static str,
    status_words: [u32; 3],
}

impl PioneerProfile {
    pub const ALL: [Self; 6] = [
        Self::Xs08u103,
        Self::Xd08u102,
        Self::X13u101,
        Self::Xd07u104,
        Self::S12u102,
        Self::Xd06u111,
    ];

    #[must_use]
    pub fn model(self) -> &'static str {
        self.data().model
    }
    #[must_use]
    pub fn revision(self) -> &'static str {
        self.data().revision
    }
    /// The catalog id, such as `bdr-s12u-1.02-adef0f17`.
    #[must_use]
    pub fn id(self) -> &'static str {
        self.data().id
    }
    #[must_use]
    pub fn selector_sha256(self) -> &'static str {
        self.data().selector_sha256
    }

    /// Validates the exact E3/77 status response length and all three checked words.
    #[must_use]
    pub fn status_matches(self, data: &[u8]) -> bool {
        data.len() == 32
            && [0, 12, 16]
                .into_iter()
                .zip(self.data().status_words)
                .all(|(offset, word)| data[offset..offset + 4] == word.to_le_bytes())
    }

    /// Media-read protocol for this exact firmware profile.
    #[must_use]
    pub fn read_setup(self) -> &'static super::read_profile::PioneerReadProfile {
        &super::catalog::by_id(self.id())
            .expect("named profile catalog entry")
            .protocol
            .read
    }

    #[cfg(test)]
    pub(super) fn family(self) -> PioneerFamily {
        self.data().family
    }
    #[cfg(test)]
    pub(super) fn upload_cdb(self) -> &'static [u8] {
        match self.family() {
            PioneerFamily::LogSelect => &[0x4c, 0, 0, 0, 0, 0, 0, 5, 0, 0],
            PioneerFamily::ModeSelect => &[0x55, 0x10, 0, 0, 0, 0, 0, 4, 0xe0, 0],
        }
    }
    #[cfg(test)]
    pub(super) fn trigger_cdb(self) -> &'static [u8] {
        self.data().trigger_cdb
    }
    #[cfg(test)]
    pub(super) fn state_cdb(self) -> &'static [u8] {
        self.data().state_cdb
    }
    #[cfg(test)]
    pub(super) fn status_cdb(self) -> &'static [u8] {
        match self.family() {
            PioneerFamily::LogSelect => &[0x3c, 2, 0xe3, 0, 0, 0, 0, 0, 0x20, 0],
            PioneerFamily::ModeSelect => &[0x3c, 2, 0x77, 0, 0, 0, 0, 0, 0x20, 0],
        }
    }
    #[cfg(test)]
    pub(super) fn state_len(self) -> usize {
        match self.family() {
            PioneerFamily::LogSelect => 4,
            PioneerFamily::ModeSelect => 16,
        }
    }
    /// Reproduces the module's state predicate. Mode Select checks only one byte
    /// after a complete 16-byte read; a warm result is weaker than the independent
    /// three-word status confirmation performed after a cold trigger.
    #[cfg(test)]
    pub(super) fn state_matches(self, data: &[u8]) -> bool {
        match self.family() {
            PioneerFamily::LogSelect => data == [0x4d, 0x4d, 0x6b, 0x76],
            PioneerFamily::ModeSelect => data.len() == 16 && data[self.data().state_byte] != 0x5b,
        }
    }

    fn data(self) -> &'static ProfileData {
        match self {
            Self::Xs08u103 => &XS08U103_DATA,
            Self::Xd08u102 => &XD08U102_DATA,
            Self::X13u101 => &X13U101_DATA,
            Self::Xd07u104 => &XD07U104_DATA,
            Self::S12u102 => &S12U102_DATA,
            Self::Xd06u111 => &XD06U111_DATA,
        }
    }
}

const XS08U103_DATA: ProfileData = ProfileData {
    #[cfg(test)]
    family: PioneerFamily::LogSelect,
    #[cfg(test)]
    state_byte: 0,
    #[cfg(test)]
    trigger_cdb: &[0x3b, 2, 0x93, 0, 0xaa, 0xae, 0, 0, 4, 0],
    #[cfg(test)]
    state_cdb: &[0x3c, 2, 0x93, 0x3c, 0x4e, 0x0c, 0, 0, 4, 0],
    model: "BDR-XS08U",
    revision: "1.03",
    id: "bd-rw-bdr-xs08u-1.03-ed7b7f59",
    selector_sha256: "df71f2790d157fa80f36fb16fd7cb7599ee37e8449f9354d54b2fa85cd761e38",
    status_words: [0x597f_7bed, 0x766b_4d4d, 0x7244_624c],
};

const XD08U102_DATA: ProfileData = ProfileData {
    #[cfg(test)]
    family: PioneerFamily::LogSelect,
    #[cfg(test)]
    state_byte: 0,
    #[cfg(test)]
    trigger_cdb: &[0x3b, 2, 0x93, 0, 0xaa, 0x86, 0, 0, 4, 0],
    #[cfg(test)]
    state_cdb: &[0x3c, 2, 0x93, 0x3c, 0x4e, 0x0c, 0, 0, 4, 0],
    model: "BDR-XD08U",
    revision: "1.02",
    id: "bd-rw-bdr-xd08u-1.02-f97aee7e",
    selector_sha256: "b12aa58b4bc918d3ae5ab8e9d2f49e8349b2a4235a732ac959cf0471ecb27369",
    status_words: [0x7eee_7af9, 0x766b_4d4d, 0x7244_624c],
};

const X13U101_DATA: ProfileData = ProfileData {
    model: "BDR-X13U",
    revision: "1.01",
    #[cfg(test)]
    family: PioneerFamily::ModeSelect,
    #[cfg(test)]
    state_byte: 5,
    #[cfg(test)]
    trigger_cdb: &[0x3b, 2, 0xb0, 0, 0x0e, 0x60, 0, 0, 0x10, 0],
    #[cfg(test)]
    state_cdb: &[0x3c, 2, 0xb0, 0, 0x0e, 0x60, 0, 0, 0x10, 0],
    id: "bdr-x13u-1.01-bf7add7a",
    selector_sha256: "a7840f6b2d3a4ef372e15517c9a640b246d23e5a2b1328dc9d3ad4eb38f013da",
    status_words: [0x7add_7abf, 0x766b_4d4d, 0x7244_624c],
};

const XD07U104_DATA: ProfileData = ProfileData {
    model: "BDR-XD07U",
    revision: "1.04",
    #[cfg(test)]
    family: PioneerFamily::ModeSelect,
    #[cfg(test)]
    state_byte: 1,
    #[cfg(test)]
    trigger_cdb: &[0x3b, 2, 0xb0, 0, 0x0e, 0x20, 0, 0, 0x10, 0],
    #[cfg(test)]
    state_cdb: &[0x3c, 2, 0xb0, 0, 0x0e, 0x20, 0, 0, 0x10, 0],
    id: "bdr-xd07u-1.04-bf6eeeb4",
    selector_sha256: "387407f11157bf2b179674ee4fa68887e4d298d4b908fc1b77b29c386e95fee5",
    status_words: [0xb4ee_6ebf, 0x766b_4d4d, 0x7244_624c],
};

const S12U102_DATA: ProfileData = ProfileData {
    model: "BDR-S12U",
    revision: "1.02",
    #[cfg(test)]
    family: PioneerFamily::ModeSelect,
    #[cfg(test)]
    state_byte: 1,
    #[cfg(test)]
    trigger_cdb: &[0x3b, 2, 0xb0, 0, 0x0e, 0x20, 0, 0, 0x10, 0],
    #[cfg(test)]
    state_cdb: &[0x3c, 2, 0xb0, 0, 0x0e, 0x20, 0, 0, 0x10, 0],
    id: "bdr-s12u-1.02-adef0f17",
    selector_sha256: "6718ee9aed1b83840c309b57ca2f8d59084edaef6ca347672de02ff03f0e35c6",
    status_words: [0x170f_efad, 0x766b_4d4d, 0x7244_624c],
};

const XD06U111_DATA: ProfileData = ProfileData {
    model: "BDR-XD06U",
    revision: "1.11",
    #[cfg(test)]
    family: PioneerFamily::ModeSelect,
    #[cfg(test)]
    state_byte: 1,
    #[cfg(test)]
    trigger_cdb: &[0x3b, 2, 0xb0, 0, 0x0e, 0x20, 0, 0, 0x10, 0],
    #[cfg(test)]
    state_cdb: &[0x3c, 2, 0xb0, 0, 0x0e, 0x20, 0, 0, 0x10, 0],
    id: "bdr-xd06u-1.11-bd6a9d9a",
    selector_sha256: "1e6a42a2f68bdddd83b70b51af0a3d8fe667e47623cdf79227e1fa0895d4a860",
    status_words: [0x9a9d_6abd, 0x766b_4d4d, 0x7244_624c],
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PioneerProfileError {
    #[error("transfer SHA-256 mismatch for Pioneer profile {id}")]
    PayloadMismatch { id: &'static str },
}

#[cfg(test)]
mod tests {
    #[test]
    fn catalog_protocols_match_independent_named_contracts() {
        for profile in super::PioneerProfile::ALL {
            let entry = crate::pioneer::catalog::by_id(profile.id()).unwrap();
            let protocol = &entry.protocol;
            assert_eq!(protocol.cold_cdb, profile.upload_cdb());
            assert_eq!(protocol.trigger_cdb, profile.trigger_cdb());
            assert_eq!(protocol.status_cdb, profile.status_cdb());
            assert_eq!(protocol.state_cdb, profile.state_cdb());
            assert_eq!(protocol.state_len(), profile.state_len());
            for index in 0..16 {
                for value in [0, 0x5a, 0x5b, 0xff] {
                    let mut b = vec![0; protocol.state_len()];
                    if index < b.len() {
                        b[index] = value;
                    }
                    assert_eq!(protocol.state_matches(&b), profile.state_matches(&b));
                }
            }
            assert_eq!(protocol.status_words, profile.data().status_words);
        }
    }

    use super::*;

    #[test]
    fn mode_select_state_checks_the_firmware_specific_byte_and_exact_length() {
        for (profile, offset, unrelated) in [
            (PioneerProfile::X13u101, 5, 1),
            (PioneerProfile::Xd07u104, 1, 5),
        ] {
            let mut reply = [0; 17];
            reply[unrelated] = 0x5b;
            assert!(profile.state_matches(&reply[..16]));
            assert!(!profile.state_matches(&reply[..15]));
            assert!(!profile.state_matches(&reply));
            reply[offset] = 0x5b;
            assert!(!profile.state_matches(&reply[..16]));
        }
    }

    #[test]
    fn status_rejects_each_corrupt_checked_word_and_wrong_length() {
        let mut status = [0; 33];
        status[..4].copy_from_slice(&[0xed, 0x7b, 0x7f, 0x59]);
        status[12..20].copy_from_slice(&[0x4d, 0x4d, 0x6b, 0x76, 0x4c, 0x62, 0x44, 0x72]);
        assert!(PioneerProfile::Xs08u103.status_matches(&status[..32]));
        assert!(!PioneerProfile::Xd08u102.status_matches(&status[..32]));
        for offset in [0, 12, 16] {
            status[offset] ^= 1;
            assert!(!PioneerProfile::Xs08u103.status_matches(&status[..32]));
            status[offset] ^= 1;
        }
        assert!(!PioneerProfile::Xs08u103.status_matches(&status[..31]));
        assert!(!PioneerProfile::Xs08u103.status_matches(&status));
    }
}
