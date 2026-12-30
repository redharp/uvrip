//! Checked LG initialization for exact UHD-eligible firmware profiles.
//!
//! The transport must keep the same device session open through identity checks
//! and completion. A reset, disconnect, or uncertain transfer must be reported
//! as an error, not retried on another handle. An accepted runtime status does
//! not establish content decryption or identify the installed firmware bytes.

mod profile;
mod read_setup;

pub use profile::{identify_lg, supports_inquiry, LgProfile, LgProfileError, PreparedLgRuntime};
pub use read_setup::{prepare_active_lg_read, prepare_lg_read, LgReadError};

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use crate::scsi::{current_sense, good, COMMAND_TIMEOUT};

use profile::LgProtocol;
use thiserror::Error;

const INQUIRY: &[u8] = &[0x12, 0, 0, 0, 0x60, 0];
const FIRMWARE_DATE: &[u8] = &[0x46, 0, 1, 0x0c, 0, 0, 0, 0, 0x1c, 0];
const STATUS_LEN: usize = 64;
const STOCK_STATUS: &[u8; 10] = &[0x3c, 2, 0x77, 0, 0, 0, 0, 0, 0x40, 0];
const PATCHED_STATUS: &[u8; 10] = &[0x3c, 1, 0x44, 0, 0, 0, 0, 0, 0x40, 0];
const UPLOAD: &[u8; 10] = &{
    let [_, high, mid, low] = (crate::payload::lg::UPLOAD_LEN as u32).to_be_bytes();
    [0x3b, 6, 0, 0, 0, 0, high, mid, low, 0]
};
const PROBE: &[u8] = &[0x3c, 1, 0x45, 0, 0, 0, 0, 0, 4, 0];

pub use crate::scsi::{DataTransfer, ScsiRequest, ScsiResponse, ScsiTransport};

/// Delay between cold-activation status polls. `initialize_lg_with` takes
/// it as a parameter so tests can pass `Duration::ZERO`.
const VERIFY_POLL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LgInitStep {
    Inquiry,
    FirmwareDate,
    InitialStatus,
    Upload,
    Probe,
    VerifyFirst,
    VerifySecond,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LgInitOutcome {
    /// A matching runtime was already present; no upload was sent.
    AlreadyActive(LgProfile),
    /// The upload completed and two consecutive runtime status checks matched.
    Activated(LgProfile),
}

#[derive(Debug, Error)]
pub enum LgInitError<E: std::error::Error + 'static> {
    #[error(
        "LG initialization cancelled at {step:?}; the operation may already have reached the drive"
    )]
    Cancelled { step: LgInitStep },
    #[error("transport failed during {step:?}: {source}")]
    Transport {
        step: LgInitStep,
        #[source]
        source: E,
    },
    #[error(transparent)]
    Profile(#[from] LgProfileError),
    #[error("the connected LG firmware does not match the prepared runtime")]
    ProfileMismatch,
    #[error("unexpected status, sense, or transfer length during {step:?}")]
    CompletionRejected { step: LgInitStep },
    #[error("the firmware-specific runtime status did not match during {step:?}")]
    RuntimeStatusMismatch { step: LgInitStep },
}

/// Queries only standard identity descriptors, without a vendor status query or
/// upload. Initialization repeats these checks on its own continuous session.
pub fn identify_lg_device<T: ScsiTransport>(
    transport: &mut T,
    cancel: &AtomicBool,
) -> Result<LgProfile, LgInitError<T::Error>> {
    let inquiry = send(
        transport,
        cancel,
        LgInitStep::Inquiry,
        INQUIRY,
        DataTransfer::Read(96),
    )?;
    require_good(&inquiry, LgInitStep::Inquiry, 96, 96)?;
    let configuration = send(
        transport,
        cancel,
        LgInitStep::FirmwareDate,
        FIRMWARE_DATE,
        DataTransfer::Read(28),
    )?;
    require_good(&configuration, LgInitStep::FirmwareDate, 28, 28)?;
    Ok(identify_lg(&inquiry.data, &configuration.data)?)
}

/// Runs the reviewed LG sequence using a caller-supplied, integrity-checked
/// runtime. Only status polling repeats after a WRITE BUFFER upload. Cancellation
/// after an upload may leave volatile runtime state present; it is not rolled
/// back and is not reported as successfully initialized.
pub fn initialize_lg<T: ScsiTransport>(
    transport: &mut T,
    runtime: &PreparedLgRuntime,
    cancel: &AtomicBool,
) -> Result<LgInitOutcome, LgInitError<T::Error>> {
    initialize_lg_with(transport, runtime.profile(), cancel, VERIFY_POLL, || {
        Ok(runtime)
    })
}

/// An active resident can service the disc without constructing a replacement
/// image. Only resolve the bundled transfer when the drive reports inactive.
pub fn initialize_bundled_lg<T: ScsiTransport>(
    transport: &mut T,
    profile: LgProfile,
    cancel: &AtomicBool,
) -> Result<LgInitOutcome, LgInitError<T::Error>> {
    initialize_lg_with(transport, profile, cancel, VERIFY_POLL, || {
        profile.bundled()
    })
}

fn initialize_lg_with<T: ScsiTransport, R: std::borrow::Borrow<PreparedLgRuntime>>(
    transport: &mut T,
    profile: LgProfile,
    cancel: &AtomicBool,
    poll: Duration,
    resolve: impl FnOnce() -> Result<R, LgProfileError>,
) -> Result<LgInitOutcome, LgInitError<T::Error>> {
    if identify_lg_device(transport, cancel)? != profile {
        return Err(LgInitError::ProfileMismatch);
    }
    let step = LgInitStep::InitialStatus;
    let initial = send(
        transport,
        cancel,
        step,
        profile.status_cdb(),
        DataTransfer::Read(STATUS_LEN),
    )?;
    if good(&initial, STATUS_LEN, STATUS_LEN) {
        require_matching_status(profile, &initial.data, step)?;
        return Ok(LgInitOutcome::AlreadyActive(profile));
    }
    match profile.protocol() {
        LgProtocol::StockFirmware if is_check_condition(&initial) => {
            return Err(LgProfileError::RuntimeUnavailable { id: profile.id() }.into());
        }
        LgProtocol::StockFirmware => return Err(LgInitError::CompletionRejected { step }),
        LgProtocol::PatchedFirmware { .. } => require_expected_check(&initial, step, STATUS_LEN)?,
    }
    let runtime = resolve()?;
    let runtime = runtime.borrow();

    let uploaded = send(
        transport,
        cancel,
        LgInitStep::Upload,
        UPLOAD,
        DataTransfer::Write(runtime.payload()),
    )?;
    require_good(&uploaded, LgInitStep::Upload, runtime.payload().len(), 0)?;
    let probed = send(
        transport,
        cancel,
        LgInitStep::Probe,
        PROBE,
        DataTransfer::Read(4),
    )?;
    require_expected_check(&probed, LgInitStep::Probe, 4)?;
    verify_activation(transport, profile, cancel, poll)
}

// A controller reboot can cause CHECK CONDITION or a transient transport
// failure. Require two consecutive matching replies on the same session.
fn verify_activation<T: ScsiTransport>(
    transport: &mut T,
    profile: LgProfile,
    cancel: &AtomicBool,
    poll: Duration,
) -> Result<LgInitOutcome, LgInitError<T::Error>> {
    let mut step = LgInitStep::VerifyFirst;
    let mut last_error = None;
    for _ in 0..30 {
        match send(
            transport,
            cancel,
            step,
            PATCHED_STATUS,
            DataTransfer::Read(STATUS_LEN),
        ) {
            Ok(response) if response.scsi_status == 2 && response.host_status == 0 => {}
            Ok(response) => {
                require_good(&response, step, STATUS_LEN, STATUS_LEN)?;
                require_matching_status(profile, &response.data, step)?;
                if step == LgInitStep::VerifySecond {
                    return Ok(LgInitOutcome::Activated(profile));
                }
                step = LgInitStep::VerifySecond;
                continue;
            }
            Err(error @ LgInitError::Cancelled { .. }) => return Err(error),
            Err(error) => last_error = Some(error),
        }
        step = LgInitStep::VerifyFirst;
        std::thread::sleep(poll);
    }
    Err(last_error.unwrap_or(LgInitError::CompletionRejected { step }))
}

fn require_matching_status<E: std::error::Error>(
    profile: LgProfile,
    data: &[u8],
    step: LgInitStep,
) -> Result<(), LgInitError<E>> {
    if profile.status_matches(data) {
        Ok(())
    } else {
        Err(LgInitError::RuntimeStatusMismatch { step })
    }
}

fn send<T: ScsiTransport>(
    transport: &mut T,
    cancel: &AtomicBool,
    step: LgInitStep,
    cdb: &[u8],
    transfer: DataTransfer<'_>,
) -> Result<ScsiResponse, LgInitError<T::Error>> {
    if cancel.load(Ordering::Acquire) {
        return Err(LgInitError::Cancelled { step });
    }
    let response = transport
        .execute(ScsiRequest {
            cdb,
            transfer,
            timeout: COMMAND_TIMEOUT,
        })
        .map_err(|source| LgInitError::Transport { step, source })?;
    // A cancellation arriving during the last native call must not be reported
    // as a completed initialization.
    if cancel.load(Ordering::Acquire) {
        return Err(LgInitError::Cancelled { step });
    }
    Ok(response)
}

fn require_good<E: std::error::Error>(
    response: &ScsiResponse,
    step: LgInitStep,
    transferred: usize,
    received: usize,
) -> Result<(), LgInitError<E>> {
    if good(response, transferred, received) {
        Ok(())
    } else {
        Err(LgInitError::CompletionRejected { step })
    }
}

fn is_check_condition(response: &ScsiResponse) -> bool {
    response.scsi_status == 2
        && response.host_status == 0
        && matches!(response.driver_status, 0 | 8)
}

fn require_expected_check<E: std::error::Error>(
    response: &ScsiResponse,
    step: LgInitStep,
    requested: usize,
) -> Result<(), LgInitError<E>> {
    if is_check_condition(response)
        && response.data.is_empty()
        && response.transferred == 0
        && response.residual == requested
        && current_sense(&response.sense) == Some((5, 0x24, 0))
    {
        Ok(())
    } else {
        Err(LgInitError::CompletionRejected { step })
    }
}

#[cfg(test)]
mod tests;
