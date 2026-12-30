//! Profile-owned media-read commands and completion policy.
use crate::scsi::ScsiResponse;
/// Read setup associated with one exact Pioneer firmware identity.
/// Catalog-only entries do not acquire a hardware protocol implicitly.
#[derive(Debug)]
pub struct PioneerReadProfile {
    upload: [u8; 10],
    upload_len: usize,
    check_condition: bool,
    speed_query: &'static [u8],
    media_query: &'static [u8],
    speed: [u8; 12],
    operation: [u8; 10],
    refresh: &'static [u32],
    media_arguments: [Option<u8>; 9],
}
impl PioneerReadProfile {
    pub(super) const fn new(upload: [u8; 10], upload_len: usize, check_condition: bool) -> Self {
        Self {
            upload,
            upload_len,
            check_condition,
            speed_query: &[0x3c, 2, 0xf4, 0, 0, 0, 0, 1, 0, 0],
            media_query: &[0xad, 1, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0],
            speed: [0xbb, 0, 255, 255, 255, 255, 0, 0, 0, 0, 0x80, 0],
            operation: [0x3c, 2, 0x77, 0x12, 0, 0, 0, 0, 4, 0],
            refresh: &[0, 512, 0, 0],
            media_arguments: [
                Some(1),
                Some(4),
                None,
                Some(5),
                None,
                None,
                None,
                None,
                Some(2),
            ],
        }
    }
    #[must_use]
    pub fn upload_cdb(&self) -> &[u8; 10] {
        &self.upload
    }
    #[must_use]
    pub const fn upload_len(&self) -> usize {
        self.upload_len
    }
    #[must_use]
    pub const fn expects_check_condition(&self) -> bool {
        self.check_condition
    }
    pub(super) fn upload_matches(&self, r: &ScsiResponse) -> bool {
        if self.check_condition {
            super::expected_mode_select_completion(r, self.upload_len)
        } else {
            super::good(r, self.upload_len, 0)
        }
    }
    pub(super) fn speed_query(&self) -> &'static [u8] {
        self.speed_query
    }
    pub(super) fn media_query(&self) -> &'static [u8] {
        self.media_query
    }
    pub(super) fn speed_command(&self, mode: u8) -> [u8; 12] {
        let mut cdb = self.speed;
        cdb[10] |= mode;
        cdb
    }
    pub(super) fn operation(&self, argument: u8) -> [u8; 10] {
        let mut cdb = self.operation;
        cdb[4] = argument;
        cdb
    }
    pub(super) fn refresh_sectors(&self) -> &'static [u32] {
        self.refresh
    }
    pub(super) fn media_argument(&self, media: &[u8]) -> Option<u8> {
        if media.len() != 32
            || usize::from(u16::from_be_bytes([media[0], media[1]])) + 2 < 32
            || &media[4..7] != b"DI\x01"
            || ![&b"BDO"[..], &b"BDW"[..], &b"BDR"[..], &b"BDU"[..]].contains(&&media[12..15])
        {
            return None;
        }
        let index = (media[16] & 15).checked_sub(1)? as usize;
        self.media_arguments.get(index).copied().flatten()
    }
}
