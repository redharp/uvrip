//! Checked runtime initialization for exact Pioneer firmware identities.
//!
//! Requires one continuously held device session. Never retry an uncertain write,
//! switch handles, or reset during this sequence. Later-operation payloads
//! are prepared separately and are not sent by the initializer.

pub mod catalog;
mod identity;
mod read_profile;
mod read_setup;
pub use read_profile::PioneerReadProfile;
pub use read_setup::{wait_unit_ready, DiscOperation, PioneerReadError, PioneerReadOptions};
mod profile;

pub use crate::scsi::{DataTransfer, ScsiRequest, ScsiResponse, ScsiTransport};
pub use identity::{identify_pioneer, PioneerIdentity, PioneerIdentityError};
pub use profile::{PioneerProfile, PioneerProfileError};

use std::{
    fmt,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::scsi::{current_sense, good, COMMAND_TIMEOUT};
use thiserror::Error;

const INQUIRY: &[u8] = &[0x12, 0, 0, 0, 0x60, 0];
const F1: &[u8] = &[0x3c, 2, 0xf1, 0, 0, 0, 0, 0, 0x30, 0];
const SAMPLE: &[u8] = &[0x3c, 2, 0xb0, 0, 0, 4, 0, 0, 0xa4, 0];
const MAP_SAMPLE: &[u8] = &[0x3b, 2, 0x41, 0xa5, 0xaa, 0xaa, 0, 0, 0, 0];
const ALTERNATE_SAMPLE: &[u8] = &[0x3c, 2, 0xb0, 0x50, 0, 0, 0, 0, 0xa4, 0];
#[cfg(test)]
const STATE: &[u8] = &[0x3c, 2, 0x93, 0x3c, 0x4e, 0x0c, 0, 0, 4, 0];
#[cfg(test)]
const UPLOAD: &[u8] = &[0x4c, 0, 0, 0, 0, 0, 0, 5, 0, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PioneerInitStep {
    Inquiry,
    FirmwareIdentity,
    FirmwareSample,
    MapSample,
    AlternateSample,
    InitialState,
    Upload,
    Trigger,
    VerifyStatus,
    VerifyState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScsiCompletionDetail {
    pub scsi_status: u8,
    pub host_status: u16,
    pub driver_status: u16,
    pub transferred: usize,
    pub residual: usize,
    pub data_len: usize,
    pub sense: Option<(u8, u8, u8)>,
}

impl ScsiCompletionDetail {
    #[must_use]
    pub fn from_response(response: &ScsiResponse) -> Self {
        Self {
            scsi_status: response.scsi_status,
            host_status: response.host_status,
            driver_status: response.driver_status,
            transferred: response.transferred,
            residual: response.residual,
            data_len: response.data.len(),
            sense: diagnostic_sense(&response.sense),
        }
    }
}

impl fmt::Display for ScsiCompletionDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "scsi=0x{:02x} host=0x{:02x} driver=0x{:02x} xfer={} resid={} data={}",
            self.scsi_status,
            self.host_status,
            self.driver_status,
            self.transferred,
            self.residual,
            self.data_len,
        )?;
        if let Some((sk, asc, ascq)) = self.sense {
            write!(f, " sense={sk:02x}/{asc:02x}/{ascq:02x}")
        } else {
            f.write_str(" sense=none")
        }
    }
}

#[derive(Debug, Error)]
pub enum PioneerInitError<E: std::error::Error + 'static> {
    #[error("Pioneer initialization cancelled at {step:?}; a command may already have reached the drive")]
    Cancelled { step: PioneerInitStep },
    #[error("transport failed during {step:?}: {source}")]
    Transport {
        step: PioneerInitStep,
        #[source]
        source: E,
    },
    #[error(transparent)]
    Identity(#[from] PioneerIdentityError),
    #[error("connected Pioneer firmware does not match the supplied runtime")]
    ProfileMismatch,
    #[error("unexpected transport status or transfer length during {step:?} ({detail})")]
    CompletionRejected {
        step: PioneerInitStep,
        detail: ScsiCompletionDetail,
    },
    #[error("runtime response did not match during {step:?}")]
    RuntimeStatusMismatch { step: PioneerInitStep },
}

/// Reconstructs the exact selector on this device session. The observed fallback
/// includes a zero-data mapping command for XS08/XD08 only, after a current
/// 05/24/00 failure. Other profiles have no reviewed mapping fallback.
/// Inquiry and the F1 firmware prefix are validated before that command.
pub fn identify_pioneer_device<T: ScsiTransport>(
    transport: &mut T,
    cancel: &AtomicBool,
) -> Result<PioneerProfile, PioneerInitError<T::Error>> {
    Ok(read_pioneer_identity(transport, cancel)?.profile())
}

/// Performs the existing identity transaction and retains its validated firmware
/// selector. The fallback can map the volatile sample window, but never uploads
/// a runtime. The caller must hold the same reserved device session throughout.
pub fn read_pioneer_identity<T: ScsiTransport>(
    transport: &mut T,
    cancel: &AtomicBool,
) -> Result<PioneerIdentity, PioneerInitError<T::Error>> {
    let inquiry = read(transport, cancel, PioneerInitStep::Inquiry, INQUIRY, 96)?;
    let candidate = identity::candidate_for_inquiry(&inquiry)?;
    let f1 = read(transport, cancel, PioneerInitStep::FirmwareIdentity, F1, 48)?;
    identity::verify_firmware_prefix(candidate, &inquiry, &f1)?;
    let sample = send(
        transport,
        cancel,
        PioneerInitStep::FirmwareSample,
        SAMPLE,
        DataTransfer::Read(164),
    )?;
    let bytes = if good(&sample, 164, 164) {
        sample.data
    } else {
        if !matches!(
            candidate,
            PioneerProfile::Xs08u103 | PioneerProfile::Xd08u102
        ) || !expected_sample_failure(&sample)
        {
            return Err(PioneerInitError::CompletionRejected {
                step: PioneerInitStep::FirmwareSample,
                detail: ScsiCompletionDetail::from_response(&sample),
            });
        }
        // No data phase: adapters must not invent a nonzero transfer count.
        let mapped = send(
            transport,
            cancel,
            PioneerInitStep::MapSample,
            MAP_SAMPLE,
            DataTransfer::Write(&[]),
        )?;
        require_good(&mapped, PioneerInitStep::MapSample, 0, 0)?;
        read(
            transport,
            cancel,
            PioneerInitStep::AlternateSample,
            ALTERNATE_SAMPLE,
            164,
        )?
    };
    Ok(PioneerIdentity::from_responses(&inquiry, &f1, &bytes)?)
}

fn initialize_matched_runtime<T: ScsiTransport>(
    transport: &mut T,
    runtime: &catalog::PreparedCatalogPayloads,
    cancel: &AtomicBool,
) -> Result<bool, PioneerInitError<T::Error>> {
    let protocol = &runtime.entry().protocol;
    let state = read(
        transport,
        cancel,
        PioneerInitStep::InitialState,
        &protocol.state_cdb,
        protocol.state_len(),
    )?;
    let already_active = protocol.state_matches(&state);
    if !already_active {
        let uploaded = send(
            transport,
            cancel,
            PioneerInitStep::Upload,
            &protocol.cold_cdb,
            DataTransfer::Write(runtime.cold()),
        )?;
        if protocol.read.expects_check_condition() {
            if !expected_mode_select_completion(&uploaded, runtime.cold().len()) {
                return Err(PioneerInitError::CompletionRejected {
                    step: PioneerInitStep::Upload,
                    detail: ScsiCompletionDetail::from_response(&uploaded),
                });
            }
        } else {
            require_good(&uploaded, PioneerInitStep::Upload, runtime.cold().len(), 0)?;
        }
        let triggered = send(
            transport,
            cancel,
            PioneerInitStep::Trigger,
            &protocol.trigger_cdb,
            DataTransfer::Write(runtime.trigger()),
        )?;
        require_good(
            &triggered,
            PioneerInitStep::Trigger,
            runtime.trigger().len(),
            0,
        )?;
        let status = read(
            transport,
            cancel,
            PioneerInitStep::VerifyStatus,
            &protocol.status_cdb,
            32,
        )?;
        if !protocol.status_matches(&status) {
            return Err(PioneerInitError::RuntimeStatusMismatch {
                step: PioneerInitStep::VerifyStatus,
            });
        }
    }
    // Warm entry uses the separate state hook. Later E3 replies can be scratch
    // data; the persistence of selector 77 replies has not been established.
    let state = read(
        transport,
        cancel,
        PioneerInitStep::VerifyState,
        &protocol.state_cdb,
        protocol.state_len(),
    )?;
    if !protocol.state_matches(&state) {
        return Err(PioneerInitError::RuntimeStatusMismatch {
            step: PioneerInitStep::VerifyState,
        });
    }
    Ok(!already_active)
}

// Preserve native accounting for the deliberate MODE SELECT failure.

fn expected_mode_select_completion(response: &ScsiResponse, size: usize) -> bool {
    response.scsi_status == 2
        && response.host_status == 0
        && matches!(response.driver_status, 0 | 8)
        && ((response.transferred == size && response.residual == 0)
            || (response.transferred == 0 && response.residual == size))
        && response.data.is_empty()
        && current_sense(&response.sense) == Some((5, 0x26, 0))
}

fn send<T: ScsiTransport>(
    transport: &mut T,
    cancel: &AtomicBool,
    step: PioneerInitStep,
    cdb: &'static [u8],
    transfer: DataTransfer<'_>,
) -> Result<ScsiResponse, PioneerInitError<T::Error>> {
    if cancel.load(Ordering::Acquire) {
        return Err(PioneerInitError::Cancelled { step });
    }
    let response = transport
        .execute(ScsiRequest {
            cdb,
            transfer,
            timeout: COMMAND_TIMEOUT,
        })
        .map_err(|source| PioneerInitError::Transport { step, source })?;
    if cancel.load(Ordering::Acquire) {
        return Err(PioneerInitError::Cancelled { step });
    }
    Ok(response)
}

fn read<T: ScsiTransport>(
    transport: &mut T,
    cancel: &AtomicBool,
    step: PioneerInitStep,
    cdb: &'static [u8],
    size: usize,
) -> Result<Vec<u8>, PioneerInitError<T::Error>> {
    let response = send(transport, cancel, step, cdb, DataTransfer::Read(size))?;
    require_good(&response, step, size, size)?;
    Ok(response.data)
}

fn require_good<E: std::error::Error>(
    response: &ScsiResponse,
    step: PioneerInitStep,
    transferred: usize,
    received: usize,
) -> Result<(), PioneerInitError<E>> {
    if good(response, transferred, received) {
        Ok(())
    } else {
        Err(PioneerInitError::CompletionRejected {
            step,
            detail: ScsiCompletionDetail::from_response(response),
        })
    }
}

fn expected_sample_failure(response: &ScsiResponse) -> bool {
    response.scsi_status == 2
        && response.host_status == 0
        && matches!(response.driver_status, 0 | 8)
        && response.transferred == 0
        && response.residual == 164
        && response.data.is_empty()
        && current_sense(&response.sense) == Some((5, 0x24, 0))
}

/// Extracts `(sense_key, asc, ascq)` for diagnostics and read-only readiness checks,
/// tolerating host-truncated fixed/descriptor sense buffers where the core bytes are present.
pub(super) fn diagnostic_sense(bytes: &[u8]) -> Option<(u8, u8, u8)> {
    match bytes.first()? & 0x7f {
        0x70 | 0x71 if bytes.len() >= 14 => Some((bytes[2] & 15, bytes[12], bytes[13])),
        0x72 | 0x73 if bytes.len() >= 4 => Some((bytes[1] & 15, bytes[2], bytes[3])),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
