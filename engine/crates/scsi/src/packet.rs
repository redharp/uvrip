#[cfg(test)]
use std::time::Duration;
use std::{
    io,
    mem::{offset_of, size_of},
};

use uvrip_drive_init::scsi::{DataTransfer, ScsiRequest, ScsiResponse};

use crate::{
    request::{validate_request, TransferDirection, CDB_CAPACITY, SENSE_CAPACITY},
    AccessMode,
};

// Keep the transfer offset page-aligned on either Windows pointer width.
const DATA_OFFSET: usize = 4096;
const DATA_OUT: u8 = 0;
const DATA_IN: u8 = 1;
const DATA_UNSPECIFIED: u8 = 2;

// Mirrors the SCSI_PASS_THROUGH layout from ntddscsi.h. Encode the fields into
// a byte buffer so ABI padding is initialized and decoding needs no raw reads.
#[repr(C)]
struct Header {
    length: u16,
    scsi_status: u8,
    path_id: u8,
    target_id: u8,
    lun: u8,
    cdb_length: u8,
    sense_length: u8,
    data_in: u8,
    transfer_length: u32,
    timeout_seconds: u32,
    data_offset: usize,
    sense_offset: u32,
    cdb: [u8; CDB_CAPACITY],
}

const HEADER_SIZE: usize = size_of::<Header>();
const STATUS_OFFSET: usize = offset_of!(Header, scsi_status);
const CDB_LENGTH_OFFSET: usize = offset_of!(Header, cdb_length);
const SENSE_LENGTH_OFFSET: usize = offset_of!(Header, sense_length);
const DIRECTION_OFFSET: usize = offset_of!(Header, data_in);
const TRANSFER_LENGTH_OFFSET: usize = offset_of!(Header, transfer_length);
const TIMEOUT_OFFSET: usize = offset_of!(Header, timeout_seconds);
const DATA_FIELD_OFFSET: usize = offset_of!(Header, data_offset);
const SENSE_FIELD_OFFSET: usize = offset_of!(Header, sense_offset);
const CDB_OFFSET: usize = offset_of!(Header, cdb);

pub(super) struct PassThroughPacket {
    buffer: Vec<u8>,
    transfer_len: usize,
    direction: u8,
    cdb_len: u8,
}

impl PassThroughPacket {
    pub(super) fn new(mode: AccessMode, request: &ScsiRequest<'_>) -> io::Result<Self> {
        let validated = validate_request(mode, request)?;
        let cdb_len = validated.cdb_len;
        let transfer_len = validated.transfer_len;
        let direction = match validated.direction {
            TransferDirection::None => DATA_UNSPECIFIED,
            TransferDirection::DataIn => DATA_IN,
            TransferDirection::DataOut => DATA_OUT,
        };

        let data_offset = data_offset(transfer_len);
        let size = (HEADER_SIZE + SENSE_CAPACITY).max(data_offset + transfer_len);
        let mut buffer = vec![0; size];
        let timeout =
            request.timeout.as_secs() as u32 + u32::from(request.timeout.subsec_nanos() != 0);
        put(&mut buffer, 0, (HEADER_SIZE as u16).to_le_bytes());
        buffer[CDB_LENGTH_OFFSET] = cdb_len as u8;
        buffer[SENSE_LENGTH_OFFSET] = SENSE_CAPACITY as u8;
        buffer[DIRECTION_OFFSET] = direction;
        put(
            &mut buffer,
            TRANSFER_LENGTH_OFFSET,
            (transfer_len as u32).to_le_bytes(),
        );
        put(&mut buffer, TIMEOUT_OFFSET, timeout.to_le_bytes());
        put(&mut buffer, DATA_FIELD_OFFSET, data_offset.to_le_bytes());
        put(
            &mut buffer,
            SENSE_FIELD_OFFSET,
            (HEADER_SIZE as u32).to_le_bytes(),
        );
        buffer[CDB_OFFSET..CDB_OFFSET + cdb_len].copy_from_slice(request.cdb);
        if let DataTransfer::Write(data) = request.transfer {
            buffer[data_offset..data_offset + transfer_len].copy_from_slice(data);
        }
        Ok(Self {
            buffer,
            transfer_len,
            direction,
            cdb_len: cdb_len as u8,
        })
    }

    pub(super) fn buffer_mut(&mut self) -> &mut [u8] {
        &mut self.buffer
    }

    pub(super) fn decode(&self, returned: usize) -> io::Result<ScsiResponse> {
        if !(HEADER_SIZE..=self.buffer.len()).contains(&returned) {
            return Err(invalid_completion(
                "invalid SCSI pass-through response length",
            ));
        }
        let buffer = &self.buffer[..returned];
        let data_offset = data_offset(self.transfer_len);
        if u16::from_le_bytes(get(buffer, 0)) as usize != HEADER_SIZE
            || buffer[CDB_LENGTH_OFFSET] != self.cdb_len
            || buffer[DIRECTION_OFFSET] != self.direction
            || usize::from_le_bytes(get(buffer, DATA_FIELD_OFFSET)) != data_offset
            || u32::from_le_bytes(get(buffer, SENSE_FIELD_OFFSET)) as usize != HEADER_SIZE
        {
            return Err(invalid_completion(
                "invalid SCSI pass-through response layout",
            ));
        }
        let sense_len = usize::from(buffer[SENSE_LENGTH_OFFSET]);
        let transferred = u32::from_le_bytes(get(buffer, TRANSFER_LENGTH_OFFSET)) as usize;
        if sense_len > SENSE_CAPACITY || transferred > self.transfer_len {
            return Err(invalid_completion(
                "invalid SCSI pass-through transfer length",
            ));
        }
        let sense = buffer
            .get(HEADER_SIZE..HEADER_SIZE + sense_len)
            .ok_or_else(|| invalid_completion("truncated SCSI sense buffer"))?;
        let data = if self.direction == DATA_IN && transferred != 0 {
            buffer
                .get(data_offset..data_offset + transferred)
                .ok_or_else(|| invalid_completion("truncated SCSI data-in buffer"))?
                .to_vec()
        } else {
            // For a write the output need only cover the header and sense.
            // DataTransferLength reports the device's completed write count.
            Vec::new()
        };
        Ok(ScsiResponse {
            data,
            sense: sense.to_vec(),
            scsi_status: buffer[STATUS_OFFSET],
            // SPTI provides Win32 errors and a SCSI status, without separate
            // host and driver status fields.
            host_status: 0,
            driver_status: 0,
            transferred,
            residual: self.transfer_len - transferred,
        })
    }
}

fn data_offset(transfer_len: usize) -> usize {
    if transfer_len == 0 {
        0
    } else {
        DATA_OFFSET
    }
}

fn get<const N: usize>(buffer: &[u8], offset: usize) -> [u8; N] {
    buffer[offset..offset + N].try_into().unwrap()
}

fn put<const N: usize>(buffer: &mut [u8], offset: usize, field: [u8; N]) {
    buffer[offset..offset + N].copy_from_slice(&field);
}

fn invalid_completion(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests;
