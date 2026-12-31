//! Transport contract shared by the checked runtime initializers.

use std::time::Duration;

/// Every drive-init command uses this timeout; adapters must not invent one.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Lowercase hex for a digest or byte string (the workspace `hex` crate is
/// not a drive-init dependency).
#[must_use]
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

/// READ(10) with FUA, one 2048-byte sector at `lba`.
#[must_use]
pub(crate) fn read_sector_cdb(lba: u32) -> [u8; 10] {
    let mut cdb = [0x28, 8, 0, 0, 0, 0, 0, 0, 1, 0];
    cdb[2..6].copy_from_slice(&lba.to_be_bytes());
    cdb
}

/// Requested data direction. No initialization request is bidirectional.
#[derive(Clone, Copy)]
pub enum DataTransfer<'a> {
    Read(usize),
    Write(&'a [u8]),
}

/// A bounded SCSI operation for a caller-owned transport adapter.
pub struct ScsiRequest<'a> {
    pub cdb: &'a [u8],
    pub transfer: DataTransfer<'a>,
    pub timeout: Duration,
}

/// Native completion information, with actual received bytes kept separately
/// from the bridge's residual. Some recorded USB bridges report zero residual
/// even when a data-in transfer is short.
pub struct ScsiResponse {
    pub data: Vec<u8>,
    pub sense: Vec<u8>,
    pub scsi_status: u8,
    pub host_status: u16,
    pub driver_status: u16,
    /// Completed transfer count supplied by the adapter, not the requested size.
    pub transferred: usize,
    pub residual: usize,
}

/// Linux `SG_IO` `DRIVER_SENSE` flag (`driver_status == 0x08`).
const LINUX_DRIVER_SENSE: u16 = 0x08;

fn sense_key(bytes: &[u8]) -> Option<u8> {
    match bytes.first()? & 0x7f {
        0x70 | 0x71 if bytes.len() >= 3 => Some(bytes[2] & 0x0f),
        0x72 | 0x73 if bytes.len() >= 4 => Some(bytes[1] & 0x0f),
        _ => None,
    }
}

/// True when `driver_status` indicates a clean completion: either `0`, or
/// Linux `DRIVER_SENSE` (`0x08`) paired with `scsi_status == 0` (`GOOD`) and
/// benign autosense (fixed/descriptor sense key `0x00` No Sense or `0x01`
/// Recovered Error). Rejects `DRIVER_SENSE` with empty/unparseable sense or
/// error sense keys (`>= 0x02`).
#[must_use]
pub fn has_benign_driver_status(response: &ScsiResponse) -> bool {
    if response.driver_status == 0 {
        return true;
    }
    response.scsi_status == 0
        && response.driver_status == LINUX_DRIVER_SENSE
        && matches!(sense_key(&response.sense), Some(0x00 | 0x01))
}

/// True when the completion is a clean, fully transferred reply of exactly
/// `received` bytes. `transferred` and `data.len()` are checked separately:
/// some recorded USB bridges report zero residual on a short data-in transfer.
#[must_use]
pub(crate) fn good(response: &ScsiResponse, transferred: usize, received: usize) -> bool {
    response.scsi_status == 0
        && response.host_status == 0
        && has_benign_driver_status(response)
        && response.residual == 0
        && response.transferred == transferred
        && response.data.len() == received
}

/// `(sense_key, asc, ascq)` from a *current* fixed (0x70) or descriptor (0x72)
/// sense buffer. Deferred-error formats (0x71/0x73) describe an earlier
/// command, so they cannot justify accepting the expected failure of the
/// command just issued. Returns `None` for truncated buffers.
#[must_use]
pub fn current_sense(bytes: &[u8]) -> Option<(u8, u8, u8)> {
    match bytes.first()? & 0x7f {
        0x70 if bytes.len() >= 14 && bytes[7] >= 6 && bytes.len() >= 8 + usize::from(bytes[7]) => {
            Some((bytes[2] & 0x0f, bytes[12], bytes[13]))
        }
        0x72 if bytes.len() >= 8 && bytes.len() >= 8 + usize::from(bytes[7]) => {
            Some((bytes[1] & 0x0f, bytes[2], bytes[3]))
        }
        _ => None,
    }
}

/// `(sense_key, asc, ascq)` from a *current* fixed (0x70) or descriptor (0x72)
/// sense buffer, tolerating host-truncated buffers whose advertised additional
/// sense length exceeds the returned slice (such as macOS's fixed 18-byte
/// non-exclusive `MMCDeviceInterface` sense buffer). Still rejects deferred
/// formats (`0x71`/`0x73`) and slices too short to carry sense key, ASC, and ASCQ.
#[must_use]
pub fn truncated_current_sense(bytes: &[u8]) -> Option<(u8, u8, u8)> {
    match bytes.first()? & 0x7f {
        0x70 if bytes.len() >= 14 && bytes[7] >= 6 => Some((bytes[2] & 0x0f, bytes[12], bytes[13])),
        0x72 if bytes.len() >= 4 => Some((bytes[1] & 0x0f, bytes[2], bytes[3])),
        _ => None,
    }
}

/// Executes commands on one continuously held device session. In particular,
/// adapters must not turn a USB BOT failure into SCSI CHECK CONDITION without
/// native status/sense evidence, or invent an outgoing transfer count.
pub trait ScsiTransport {
    type Error: std::error::Error + Send + Sync + 'static;

    fn execute(&mut self, request: ScsiRequest<'_>) -> Result<ScsiResponse, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_reply(driver_status: u16, sense: Vec<u8>) -> ScsiResponse {
        ScsiResponse {
            data: vec![0; 4],
            sense,
            scsi_status: 0,
            host_status: 0,
            driver_status,
            transferred: 4,
            residual: 0,
        }
    }

    fn fixed_sense(code: u8, key: u8, asc: u8, ascq: u8, add_len: u8, len: usize) -> Vec<u8> {
        let mut s = vec![0u8; len];
        s[0] = code;
        s[2] = key;
        s[7] = add_len;
        s[12] = asc;
        s[13] = ascq;
        s
    }

    #[test]
    fn benign_driver_sense_accepts_no_sense_and_recovered_error_and_rejects_errors() {
        // Regression: Linux SG_IO sets DRIVER_SENSE (0x08) on GOOD completions
        // carrying benign autosense (0x00/0x01), which must pass while empty sense
        // and real error sense keys (>= 0x02) remain rejected.
        assert!(has_benign_driver_status(&good_reply(0, vec![])));
        assert!(good(&good_reply(0, vec![]), 4, 4));

        for benign in [
            fixed_sense(0x70, 0x00, 0x00, 0x00, 10, 18),
            fixed_sense(0xf0, 0x01, 0x17, 0x01, 10, 18),
            vec![0x72, 0x00, 0x00, 0x00, 0, 0, 0, 0],
            vec![0x72, 0x01, 0x17, 0x01, 0, 0, 0, 0],
        ] {
            let reply = good_reply(0x08, benign);
            assert!(has_benign_driver_status(&reply));
            assert!(good(&reply, 4, 4));
        }

        for rejected in [
            vec![],
            vec![0; 18],
            fixed_sense(0x70, 0x02, 0x04, 0x01, 10, 18),
            fixed_sense(0x70, 0x05, 0x24, 0x00, 10, 18),
            vec![0x72, 0x05, 0x24, 0x00, 0, 0, 0, 0],
        ] {
            let reply = good_reply(0x08, rejected);
            assert!(!has_benign_driver_status(&reply));
            assert!(!good(&reply, 4, 4));
        }

        // Non-GOOD scsi_status or non-DRIVER_SENSE driver_status must not pass.
        let mut check_cond = good_reply(0x08, fixed_sense(0x70, 0x00, 0x00, 0x00, 10, 18));
        check_cond.scsi_status = 2;
        assert!(!has_benign_driver_status(&check_cond));
        assert!(!good(&check_cond, 4, 4));

        let other_driver = good_reply(0x04, fixed_sense(0x70, 0x00, 0x00, 0x00, 10, 18));
        assert!(!has_benign_driver_status(&other_driver));
        assert!(!good(&other_driver, 4, 4));
    }

    #[test]
    fn current_sense_requires_full_buffer_while_truncated_helper_accepts_18_byte_mmc_sense() {
        // Regression: exclusive sessions expect full sense via current_sense, while
        // macOS non-exclusive MMCDeviceInterface physically truncates 32-byte sense
        // (sense[7] = 24) to 18 bytes and needs truncated_current_sense.
        let full_32 = fixed_sense(0x70, 0x05, 0x26, 0x00, 24, 32);
        assert_eq!(current_sense(&full_32), Some((5, 0x26, 0)));
        assert_eq!(truncated_current_sense(&full_32), Some((5, 0x26, 0)));

        let trunc_18 = &full_32[..18];
        assert_eq!(current_sense(trunc_18), None);
        assert_eq!(truncated_current_sense(trunc_18), Some((5, 0x26, 0)));

        // Valid bit (0x80) set on truncated fixed sense still decodes.
        let mut valid_trunc_18 = trunc_18.to_vec();
        valid_trunc_18[0] = 0xf0;
        assert_eq!(current_sense(&valid_trunc_18), None);
        assert_eq!(truncated_current_sense(&valid_trunc_18), Some((5, 0x26, 0)));

        // Deferred sense (0x71/0x73) and under-populated headers remain rejected.
        let deferred = fixed_sense(0x71, 0x05, 0x26, 0x00, 10, 18);
        assert_eq!(current_sense(&deferred), None);
        assert_eq!(truncated_current_sense(&deferred), None);

        let short_add_len = fixed_sense(0x70, 0x05, 0x26, 0x00, 5, 18);
        assert_eq!(truncated_current_sense(&short_add_len), None);
        assert_eq!(truncated_current_sense(&full_32[..13]), None);

        let mut trunc_desc = vec![0u8; 18];
        trunc_desc[0] = 0x72;
        trunc_desc[1] = 0x05;
        trunc_desc[2] = 0x26;
        trunc_desc[3] = 0x00;
        trunc_desc[7] = 24;
        assert_eq!(current_sense(&trunc_desc), None);
        assert_eq!(truncated_current_sense(&trunc_desc), Some((5, 0x26, 0)));
    }
}
