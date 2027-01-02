use std::{io, time::Duration};

use uvrip_drive_init::scsi::{DataTransfer, ScsiRequest};
use uvrip_transport::{ReadProfile, OPTICAL_SECTOR_BYTES};

use crate::AccessMode;

pub(crate) const MAX_TRANSFER: usize = 16 * 1024;
/// Maximum transfer size for a single MMC `READ DISC STRUCTURE (0xAD)` format `0x07`
/// MKB pack (4-byte header + up to 32 KiB pack payload, rounded to 36 KiB).
pub(crate) const MAX_MKB_PACK_TRANSFER: usize = 36 * 1024;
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
    let is_optical_read_data =
        is_optical_read_data_command(request) || is_cdda_read_cd_command(request);
    let is_dvda_mkb_read = is_dvda_mkb_read_command(request);
    let max_transfer = if is_optical_read_data {
        MAX_OPTICAL_READ_TRANSFER
    } else if is_dvda_mkb_read {
        MAX_MKB_PACK_TRANSFER
    } else {
        MAX_TRANSFER
    };
    if transfer_len > max_transfer {
        return Err(invalid_input(if is_optical_read_data {
            "SCSI optical read exceeds the 512 KiB buffer limit"
        } else if is_dvda_mkb_read {
            "SCSI MKB structure read exceeds the 36 KiB buffer limit"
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
                || is_cdda_metadata_command(request)
                || is_optical_read_control_command(request)
                || is_dvda_mkb_read
                || is_dvda_auth_or_media_id_command(request)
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

fn is_cdda_read_cd_command(request: &ScsiRequest<'_>) -> bool {
    let DataTransfer::Read(transfer_len) = request.transfer else {
        return false;
    };
    let [0xbe, expected_type, _, _, _, _, b6, b7, b8, flags, subchannel, 0] = *request.cdb else {
        return false;
    };
    // Expected Sector Type bits 4..2: 0x00 (all sector types) or 0x04 (CD-DA).
    if !matches!(expected_type, 0x00 | 0x04) {
        return false;
    }
    let main_bytes = match flags & 0xf8 {
        0x10 => 2352usize,
        0x00 => 0usize,
        _ => return false,
    };
    let c2_bytes = match flags & 0x07 {
        0x00 => 0usize,
        0x02 => 294usize, // Error Flags = 01b (C2 error pointers)
        0x04 => 296usize, // Error Flags = 10b (C2 + Block Error)
        _ => return false,
    };
    let sub_bytes = match subchannel {
        0x00 => 0usize,
        0x02 => 16usize, // Formatted Q sub-channel
        _ => return false,
    };
    let sector_bytes = main_bytes + c2_bytes + sub_bytes;
    if sector_bytes == 0 {
        return false;
    }
    let blocks = u32::from_be_bytes([0, b6, b7, b8]);
    if blocks == 0 {
        return false;
    }
    let Some(expected_len) = (blocks as usize).checked_mul(sector_bytes) else {
        return false;
    };
    expected_len <= MAX_OPTICAL_READ_TRANSFER && transfer_len == expected_len
}

fn is_cdda_metadata_command(request: &ScsiRequest<'_>) -> bool {
    let DataTransfer::Read(transfer_len) = request.transfer else {
        return false;
    };
    match request.cdb {
        // READ TOC/PMA/ATIP (0x43): formats 0x00 (Formatted TOC), 0x02 (Full Raw TOC), 0x05 (CD-Text).
        [0x43, 0x00 | 0x02, 0x00 | 0x02 | 0x05, 0, 0, 0, _, hi, lo, 0]
        // READ SUB-CHANNEL (0x42): formats 0x02 (MCN/UPC), 0x03 (per-track ISRC).
        | [0x42, 0x00 | 0x02, 0x00 | 0x40, 0x02 | 0x03, 0, 0, _, hi, lo, 0] => {
            transfer_len == usize::from(u16::from_be_bytes([*hi, *lo]))
        }
        _ => false,
    }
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

/// Validates MMC `READ DISC STRUCTURE (0xAD)` format `0x07` (DVD-Audio / CPRM MKB).
fn is_dvda_mkb_read_command(request: &ScsiRequest<'_>) -> bool {
    let DataTransfer::Read(transfer_len) = request.transfer else {
        return false;
    };
    match request.cdb {
        // READ DISC STRUCTURE (0xAD), media_type=0 (DVD), pack address (bytes 2..6),
        // layer=0, format=0x07 (MKB), 16-bit allocation length, AGID in top 2 bits of byte 10.
        [0xad, 0x00, _, _, _, _, 0x00, 0x07, hi, lo, agid, 0x00] if agid.trailing_zeros() >= 6 => {
            transfer_len >= 4 && transfer_len == usize::from(u16::from_be_bytes([*hi, *lo]))
        }
        _ => false,
    }
}

/// Validates read-only DVD-Audio CPPM structure and AGID bus-authentication commands:
/// - `READ DISC STRUCTURE (0xAD)` format `0x06` (Media ID / Album Identifier)
/// - `REPORT KEY (0xA4)` (key class `0x00`, standard CSS/CPPM/CPRM key formats)
/// - `SEND KEY (0xA3)` (key class `0x00`, standard AGID challenge/key2/invalidate formats)
fn is_dvda_auth_or_media_id_command(request: &ScsiRequest<'_>) -> bool {
    match (request.cdb, request.transfer) {
        // READ DISC STRUCTURE (0xAD) format 0x06 (Media ID / Album Identifier).
        (
            [0xad, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, hi, lo, agid, 0x00],
            DataTransfer::Read(transfer_len),
        ) if agid.trailing_zeros() >= 6 => {
            transfer_len >= 4 && transfer_len == usize::from(u16::from_be_bytes([*hi, *lo]))
        }
        // REPORT KEY (0xA4), key class 0x00 (DVD CSS/CPPM/CPRM).
        (
            [0xa4, 0x00, _, _, _, _, 0x00, 0x00, hi, lo, agid_fmt, 0x00],
            DataTransfer::Read(transfer_len),
        ) => {
            let expected = match *agid_fmt & 0x3f {
                0x00 | 0x05 | 0x08 | 0x11 => 8,
                0x01 => 16,
                0x02 | 0x04 => 12,
                0x3f => 0,
                _ => return false,
            };
            transfer_len == expected && transfer_len == usize::from(u16::from_be_bytes([*hi, *lo]))
        }
        // SEND KEY (0xA3), key class 0x00 (DVD CSS/CPPM/CPRM bus-auth handshake / AGID release).
        (
            [0xa3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, hi, lo, agid_fmt, 0x00],
            DataTransfer::Write(data),
        ) => {
            let expected = match *agid_fmt & 0x3f {
                0x01 => 16,
                0x03 => 12,
                0x3f => 0,
                _ => return false,
            };
            data.len() == expected && data.len() == usize::from(u16::from_be_bytes([*hi, *lo]))
        }
        _ => false,
    }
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
