use std::{io, time::Duration};

use uvrip_drive_init::scsi::{DataTransfer, ScsiRequest};

use crate::AccessMode;

pub(crate) const MAX_TRANSFER: usize = 16 * 1024;
pub(crate) const MAX_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const CDB_CAPACITY: usize = 16;
pub(crate) const SENSE_CAPACITY: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransferDirection {
    None,
    DataIn,
    DataOut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedRequest {
    pub(crate) cdb_len: usize,
    pub(crate) transfer_len: usize,
    pub(crate) direction: TransferDirection,
}

pub(crate) fn validate_request(
    mode: AccessMode,
    request: &ScsiRequest<'_>,
) -> io::Result<ValidatedRequest> {
    let cdb_len = request.cdb.len();
    if !(1..=CDB_CAPACITY).contains(&cdb_len) {
        return Err(invalid_input("SCSI CDB must contain 1 to 16 bytes"));
    }
    let (transfer_len, direction) = match request.transfer {
        DataTransfer::Read(0) | DataTransfer::Write([]) => (0, TransferDirection::None),
        DataTransfer::Read(len) => (len, TransferDirection::DataIn),
        DataTransfer::Write(data) => (data.len(), TransferDirection::DataOut),
    };
    if transfer_len > MAX_TRANSFER {
        return Err(invalid_input(
            "SCSI transfer exceeds the 16 KiB buffer limit",
        ));
    }
    if request.timeout.is_zero() || request.timeout > MAX_TIMEOUT {
        return Err(invalid_input(
            "SCSI timeout must be positive and at most 120 seconds",
        ));
    }
    let permitted = match mode {
        AccessMode::ReadOnly => is_standard_discovery(request),
        AccessMode::Fingerprint => is_standard_discovery(request) || is_direct_fingerprint(request),
        AccessMode::Discovery => is_standard_discovery(request) || is_pioneer_identity(request),
        AccessMode::ReadWrite => true,
    };
    if !permitted {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SCSI command outside the session's permitted command set",
        ));
    }
    Ok(ValidatedRequest {
        cdb_len,
        transfer_len,
        direction,
    })
}

fn is_standard_discovery(request: &ScsiRequest<'_>) -> bool {
    let DataTransfer::Read(transfer_len) = request.transfer else {
        return false;
    };
    match request.cdb {
        [0x00, 0, 0, 0, 0, 0] => transfer_len == 0, // TEST UNIT READY
        [0x03, 0 | 1, 0, 0, len, 0] => transfer_len == usize::from(*len), // REQUEST SENSE
        [0x12, 0, 0, high, low, 0] // Standard INQUIRY
        | [0x46, 0..=2, 0..=0xfe, _, 0, 0, 0, high, low, 0] // GET CONFIGURATION
        | [0x51, 0, 0, 0, 0, 0, 0, high, low, 0] => { // READ DISC INFORMATION
            transfer_len == usize::from(u16::from_be_bytes([*high, *low]))
        }
        [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0] => transfer_len == 8, // READ CAPACITY (10)
        _ => false,
    }
}

fn is_direct_fingerprint(request: &ScsiRequest<'_>) -> bool {
    matches!(
        (request.cdb, request.transfer),
        (
            [0x3c, 2, 0xf1, 0, 0, 0, 0, 0, 0x30, 0],
            DataTransfer::Read(48)
        ) | (
            [0x3c, 2, 0xb0, 0, 0, 4, 0, 0, 0xa4, 0],
            DataTransfer::Read(164)
        )
    )
}

fn is_pioneer_identity(request: &ScsiRequest<'_>) -> bool {
    // Only the concrete commands used by identify_pioneer_device, including
    // its zero-data fallback map. Matching the full CDB prevents discovery
    // from opening arbitrary READ BUFFER or WRITE BUFFER operations.
    is_direct_fingerprint(request)
        || matches!(
            (request.cdb, request.transfer),
            (
                [0x3c, 2, 0xb0, 0x50, 0, 0, 0, 0, 0xa4, 0],
                DataTransfer::Read(164)
            ) | (
                [0x3b, 2, 0x41, 0xa5, 0xaa, 0xaa, 0, 0, 0, 0],
                DataTransfer::Write([])
            )
        )
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
