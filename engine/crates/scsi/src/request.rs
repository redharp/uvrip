use std::{io, time::Duration};

use uvrip_drive_init::scsi::{DataTransfer, ScsiRequest};
use uvrip_transport::{ReadProfile, OPTICAL_SECTOR_BYTES};

use crate::AccessMode;

pub(crate) const MAX_TRANSFER: usize = 16 * 1024;
pub(crate) const MAX_OPTICAL_READ_TRANSFER: usize =
    ReadProfile::MAX_CHUNK_SECTORS as usize * OPTICAL_SECTOR_BYTES;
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
    let is_optical_read_data = is_optical_read_data_command(request);
    let max_transfer = if is_optical_read_data {
        MAX_OPTICAL_READ_TRANSFER
    } else {
        MAX_TRANSFER
    };
    if transfer_len > max_transfer {
        return Err(invalid_input(if is_optical_read_data {
            "SCSI optical read exceeds the 512 KiB buffer limit"
        } else {
            "SCSI transfer exceeds the 16 KiB buffer limit"
        }));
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
        AccessMode::OpticalRead => {
            is_standard_discovery(request)
                || is_optical_read_data
                || is_optical_read_control_command(request)
        }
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

fn is_optical_read_data_command(request: &ScsiRequest<'_>) -> bool {
    let DataTransfer::Read(transfer_len) = request.transfer else {
        return false;
    };
    let blocks = match request.cdb {
        // READ(10): opcode 0x28, optional FUA bit (0x08), 32-bit LBA, group 0, 16-bit blocks, control 0.
        [0x28, 0 | 0x08, _, _, _, _, 0, hi, lo, 0] => u32::from(u16::from_be_bytes([*hi, *lo])),
        // READ(12): opcode 0xa8, optional FUA bit (0x08), 32-bit LBA, 32-bit blocks, group 0, control 0.
        [0xa8, 0 | 0x08, _, _, _, _, b6, b7, b8, b9, 0, 0] => {
            u32::from_be_bytes([*b6, *b7, *b8, *b9])
        }
        _ => return false,
    };
    if !(ReadProfile::MIN_CHUNK_SECTORS..=ReadProfile::MAX_CHUNK_SECTORS).contains(&blocks) {
        return false;
    }
    transfer_len == blocks as usize * OPTICAL_SECTOR_BYTES
}

fn is_optical_read_control_command(request: &ScsiRequest<'_>) -> bool {
    if !matches!(request.transfer, DataTransfer::Read(0)) {
        return false;
    }
    matches!(
        request.cdb,
        // SET CD SPEED (0xbb), 12-byte CDB, zero data transfer.
        [0xbb, 0 | 1, _, _, _, _, 0, 0, 0, 0, 0, 0]
            // SEEK(10) (0x2b), 10-byte CDB, zero data transfer.
            | [0x2b, 0, _, _, _, _, 0, 0, 0, 0]
    )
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
