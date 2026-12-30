//! Per-disc read setup for an LG drive whose runtime is active.
use super::{identify_lg_device, LgProfile, PreparedLgRuntime, STATUS_LEN};
use crate::scsi::{
    good, read_sector_cdb, DataTransfer, ScsiRequest, ScsiTransport, COMMAND_TIMEOUT,
};
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

#[derive(Debug, Error)]
#[error("LG read preparation failed: {0}")]
pub struct LgReadError(String);

/// Prepares the loaded Blu-ray after runtime activation, including when the
/// runtime was already active. Keep the same reserved transport throughout.
/// This establishes protocol completion, not successful content decryption.
pub fn prepare_lg_read<T: ScsiTransport>(
    transport: &mut T,
    runtime: &PreparedLgRuntime,
    cancel: &AtomicBool,
) -> Result<(), LgReadError> {
    prepare_active_lg_read(transport, runtime.profile(), cancel)
}

pub fn prepare_active_lg_read<T: ScsiTransport>(
    transport: &mut T,
    expected: LgProfile,
    cancel: &AtomicBool,
) -> Result<(), LgReadError> {
    let profile = identify_lg_device(transport, cancel).map_err(|e| LgReadError(e.to_string()))?;
    if profile != expected {
        return Err(LgReadError("identity mismatch".into()));
    }
    let status = read(transport, cancel, profile.status_cdb(), STATUS_LEN)?;
    if !profile.status_matches(&status) {
        return Err(LgReadError("runtime is not active".into()));
    }
    let media = read(
        transport,
        cancel,
        &[0xad, 1, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0],
        32,
    )?;
    let argument = media_argument(&media)
        .ok_or_else(|| LgReadError("unsupported Blu-ray disc information".into()))?;
    // The matched profile selects 0x44 for patched firmware or 0x77 for stock firmware.
    // Only completion and the transfer count are checked, not the four result bytes.
    read(transport, cancel, &profile.read_selector(argument), 4)?;
    for lba in [0u32, 512, 0, 0] {
        read(transport, cancel, &read_sector_cdb(lba), 2048)?;
    }
    Ok(())
}

fn media_argument(media: &[u8]) -> Option<u8> {
    if media.len() != 32
        || u16::from_be_bytes([media[0], media[1]]) < 30
        || &media[4..7] != b"DI\x01"
        || !matches!(&media[12..15], b"BDO" | b"BDU" | b"BDR" | b"BDW")
    {
        return None;
    }
    match media[16] & 15 {
        1 => Some(1),
        2 => Some(4),
        4 => Some(5),
        9 => Some(2),
        _ => None,
    }
}

fn read<T: ScsiTransport>(
    transport: &mut T,
    cancel: &AtomicBool,
    cdb: &[u8],
    bytes: usize,
) -> Result<Vec<u8>, LgReadError> {
    if cancel.load(Ordering::Acquire) {
        return Err(LgReadError("cancelled before dispatch".into()));
    }
    let response = transport
        .execute(ScsiRequest {
            cdb,
            transfer: DataTransfer::Read(bytes),
            timeout: COMMAND_TIMEOUT,
        })
        .map_err(|e| LgReadError(e.to_string()))?;
    if cancel.load(Ordering::Acquire) {
        return Err(LgReadError("cancelled after dispatch".into()));
    }
    if !good(&response, bytes, bytes) {
        return Err(LgReadError(
            "unexpected command completion; no automatic retry".into(),
        ));
    }
    Ok(response.data)
}
