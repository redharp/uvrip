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

/// True when the completion is a clean, fully transferred reply of exactly
/// `received` bytes. `transferred` and `data.len()` are checked separately:
/// some recorded USB bridges report zero residual on a short data-in transfer.
#[must_use]
pub(crate) fn good(response: &ScsiResponse, transferred: usize, received: usize) -> bool {
    response.scsi_status == 0
        && response.host_status == 0
        && response.driver_status == 0
        && response.residual == 0
        && response.transferred == transferred
        && response.data.len() == received
}

/// `(sense_key, asc, ascq)` from a *current* fixed (0x70) or descriptor (0x72)
/// sense buffer. Deferred-error formats (0x71/0x73) describe an earlier
/// command, so they cannot justify accepting the expected failure of the
/// command just issued. Returns `None` for truncated buffers.
#[must_use]
pub(crate) fn current_sense(bytes: &[u8]) -> Option<(u8, u8, u8)> {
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

/// Executes commands on one continuously held device session. In particular,
/// adapters must not turn a USB BOT failure into SCSI CHECK CONDITION without
/// native status/sense evidence, or invent an outgoing transfer count.
pub trait ScsiTransport {
    type Error: std::error::Error + Send + Sync + 'static;

    fn execute(&mut self, request: ScsiRequest<'_>) -> Result<ScsiResponse, Self::Error>;
}
