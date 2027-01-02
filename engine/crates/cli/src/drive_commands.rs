//! Explicit LG and Pioneer drive compatibility checks and runtime initialization.

use std::io::{self, Write};
use std::time::Duration;

use hex::encode as hex_encode;

use uvrip_drive_init::scsi::COMMAND_TIMEOUT;

use serde::Serialize;
use thiserror::Error;
use uvrip_diag::{event, Level};
use uvrip_drive_init::lg::{
    self, identify_lg_device, LgInitError, LgInitOutcome, LgInitStep, LgProfile, LgProfileError,
};
use uvrip_drive_init::pioneer::catalog::{self, CatalogPreparationError};
use uvrip_drive_init::pioneer::{
    DiscOperation, PioneerIdentityError, PioneerInitError, PioneerInitStep, PioneerReadOptions,
    ScsiCompletionDetail,
};
use uvrip_drive_init::scsi::{
    has_benign_driver_status, DataTransfer, ScsiRequest, ScsiResponse, ScsiTransport,
};
use uvrip_scsi::{AccessMode, NativeScsiDevice};

use crate::protocol::{CancelToken, EngineError, NdjsonWriter, ProtocolError, PROTOCOL_VERSION};

pub(crate) mod capture;

const DISCOVERY_INQUIRY: &[u8] = &[0x12, 0, 0, 0, 96, 0];

// Independent command-line switches.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub device: String,
    pub initialize: bool,
    pub prepare_read: bool,
    pub json: bool,
    pub cancel_on_stdin_eof: bool,
}

pub fn parse(args: &[String], initialize: bool) -> Result<Options, EngineError> {
    let mut device = None;
    let mut prepare_read = false;
    let mut json = false;
    let mut cancel_on_stdin_eof = false;
    let mut args = args.iter().map(String::as_str);
    while let Some(raw) = args.next() {
        let (flag, inline) = raw
            .split_once('=')
            .map_or((raw, None), |(flag, value)| (flag, Some(value)));
        let duplicate = match flag {
            "--device" => {
                let value = inline
                    .or_else(|| args.next())
                    .map(str::trim)
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or_else(|| arguments(format!("missing or invalid value for {flag}")))?;
                device.replace(value.to_owned()).is_some()
            }
            "--prepare-read" if inline.is_none() && initialize => {
                std::mem::replace(&mut prepare_read, true)
            }
            "--json" if inline.is_none() => std::mem::replace(&mut json, true),
            "--cancel-on-stdin-eof" if inline.is_none() => {
                std::mem::replace(&mut cancel_on_stdin_eof, true)
            }
            _ => return Err(arguments(format!("unexpected argument '{raw}'"))),
        };
        if duplicate {
            return Err(arguments(format!("duplicate argument {flag}")));
        }
    }
    let device = device.ok_or_else(|| arguments("--device is required"))?;
    Ok(Options {
        device,
        initialize,
        prepare_read,
        json,
        cancel_on_stdin_eof,
    })
}

pub(crate) fn resolve_scsi_device(device: &str) -> String {
    let trimmed = device.trim();
    #[cfg(target_os = "linux")]
    if !trimmed.starts_with("/dev/") && !crate::local_backend::is_optical_device_path(trimmed) {
        if let Some(optical) =
            crate::local_backend::linux_optical_device_for_mount_path(std::path::Path::new(trimmed))
        {
            return optical;
        }
    }
    trimmed.to_owned()
}

pub(crate) fn open_native_scsi_device(
    device: &str,
    mode: AccessMode,
) -> io::Result<NativeScsiDevice> {
    let resolved = resolve_scsi_device(device);
    NativeScsiDevice::open(&resolved, mode)
}

pub fn run(
    options: &Options,
    stdout: &mut impl Write,
    cancel: &CancelToken,
) -> Result<(), EngineError> {
    run_with(options, stdout, cancel, open_native_scsi_device).map_err(|mut error| {
        if let EngineError::DriveInit {
            code: "unsupported_drive_firmware" | "drive_identity_rejected",
            message,
        } = &mut error
        {
            message.push_str(
                " Use capture-drive --device <dev> --output drive.json for local review.",
            );
        }
        error
    })
}

/// Outcome of automatic optical drive preparation for a rip session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DrivePreparation {
    /// No matching drive profile or direct SCSI access was unavailable.
    NotPrepared,
    /// Drive prepared without Pioneer `F4[3]` speed-mode management (e.g. LG).
    Prepared,
    /// Pioneer drive prepared with its `F4[3]` Quiet/speed state managed by read setup.
    PreparedPioneer,
}

impl DrivePreparation {
    #[must_use]
    pub(crate) const fn is_prepared(self) -> bool {
        !matches!(self, Self::NotPrepared)
    }

    #[must_use]
    pub(crate) const fn manages_speed(self) -> bool {
        matches!(self, Self::PreparedPioneer)
    }
}

/// Runs checked drive initialization and LG/Pioneer disc-dependent read setup
/// on a single optical drive before reading protected Blu-ray content.
///
/// An active LG resident still needs per-disc setup. Unsupported identities,
/// drives this build has no runtime for and unavailable SCSI pass-through
/// return `Ok(DrivePreparation::NotPrepared)` before any write. Busy devices
/// and invalid device paths are errors. Only the LG activation status poll repeats.
pub(crate) fn prepare_optical_drive_for_rip(
    device: &str,
    cancel: &CancelToken,
) -> Result<DrivePreparation, EngineError> {
    prepare_optical_drive_for_rip_with(device, cancel, open_native_scsi_device)
}

fn prepare_optical_drive_for_rip_with<T: ScsiTransport<Error = io::Error>>(
    device: &str,
    cancel: &CancelToken,
    open: impl FnOnce(&str, AccessMode) -> io::Result<T>,
) -> Result<DrivePreparation, EngineError> {
    check_cancel(cancel)?;
    let mut scsi_device = match open(device, AccessMode::ReadWrite) {
        Ok(dev) => dev,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::InvalidInput
            ) =>
        {
            return Err(open_error(&error));
        }
        Err(_) => return Ok(DrivePreparation::NotPrepared),
    };
    prepare_connected_drive(&mut scsi_device, cancel)
}

pub(crate) fn prepare_connected_drive(
    scsi_device: &mut impl ScsiTransport<Error = io::Error>,
    cancel: &CancelToken,
) -> Result<DrivePreparation, EngineError> {
    prepare_connected_drive_inner(scsi_device, cancel, false)
}

/// Re-prepares an already-verified same-disc optical drive after a mid-rip
/// disconnect, USB reset (`06/29/00`), or recovery handle reopen.
///
/// Absorbs pending Unit Attention / spin-up via `TEST UNIT READY` before
/// vendor identity reads. For Pioneer drives whose bundled resident survived
/// the reset in SRAM (`already_active`), verifies the resident without
/// repeating warm `MODE SELECT` / `3C 02 77 12` (`BEFA10ED` on UD04/EB1).
/// After a real power-cycle where SRAM was cleared, runs full cold + warm setup.
pub(crate) fn reprepare_optical_drive_for_rip(
    device: &str,
    cancel: &CancelToken,
) -> Result<DrivePreparation, EngineError> {
    reprepare_optical_drive_for_rip_with(device, cancel, open_native_scsi_device)
}

fn reprepare_optical_drive_for_rip_with<T: ScsiTransport<Error = io::Error>>(
    device: &str,
    cancel: &CancelToken,
    open: impl FnOnce(&str, AccessMode) -> io::Result<T>,
) -> Result<DrivePreparation, EngineError> {
    check_cancel(cancel)?;
    let mut scsi_device = match open(device, AccessMode::ReadWrite) {
        Ok(dev) => dev,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::InvalidInput
            ) =>
        {
            return Err(open_error(&error));
        }
        Err(_) => return Ok(DrivePreparation::NotPrepared),
    };
    reprepare_connected_drive(&mut scsi_device, cancel)
}

pub(crate) fn reprepare_connected_drive(
    scsi_device: &mut impl ScsiTransport<Error = io::Error>,
    cancel: &CancelToken,
) -> Result<DrivePreparation, EngineError> {
    prepare_connected_drive_inner(scsi_device, cancel, true)
}

fn prepare_connected_drive_inner(
    scsi_device: &mut impl ScsiTransport<Error = io::Error>,
    cancel: &CancelToken,
    same_disc_reconnect: bool,
) -> Result<DrivePreparation, EngineError> {
    let mut transport = TracingTransport {
        device: scsi_device,
        log: None::<NdjsonWriter<&mut io::Sink>>,
        cancel,
    };
    if same_disc_reconnect {
        uvrip_drive_init::pioneer::wait_unit_ready(
            &mut transport,
            cancel.as_atomic(),
            Duration::from_secs(15),
            Duration::from_millis(250),
        )
        .map_err(|error| read_setup_failure(error, cancel))?;
    }
    let identity = match discover_identity(&mut transport, cancel) {
        Ok(id) => id,
        Err(EngineError::DriveInit {
            code: "unsupported_drive_firmware" | "drive_identity_rejected",
            ..
        }) => return Ok(DrivePreparation::NotPrepared),
        Err(error) => return Err(error),
    };
    let preparation = match &identity {
        DriveIdentity::Lg(_) => DrivePreparation::Prepared,
        DriveIdentity::Pioneer(_) => DrivePreparation::PreparedPioneer,
    };
    let init_result = if same_disc_reconnect {
        identity.reprepare_for_same_disc(&mut transport, cancel)
    } else {
        identity.initialize(&mut transport, cancel, true)
    };
    match init_result {
        Ok(_) => Ok(preparation),
        Err(EngineError::DriveInit {
            code: "unsupported_drive_firmware",
            ..
        }) => Ok(DrivePreparation::NotPrepared),
        Err(error) => Err(error),
    }
}

fn run_with<T: ScsiTransport<Error = io::Error>>(
    options: &Options,
    stdout: &mut impl Write,
    cancel: &CancelToken,
    open: impl FnOnce(&str, AccessMode) -> io::Result<T>,
) -> Result<(), EngineError> {
    check_cancel(cancel)?;
    let access = if options.initialize {
        AccessMode::ReadWrite
    } else {
        AccessMode::Discovery
    };
    let (profile, outcome) = {
        let mut device = open(&options.device, access).map_err(|error| open_error(&error))?;
        let mut transport = TracingTransport {
            device: &mut device,
            log: options.json.then(|| NdjsonWriter::new(&mut *stdout)),
            cancel,
        };
        let identity = discover_identity(&mut transport, cancel)?;
        let outcome = if options.initialize {
            identity.initialize(&mut transport, cancel, options.prepare_read)?
        } else {
            identity.check_runtime()?;
            Outcome::Compatible
        };
        (identity.profile(), outcome)
    };
    write_report(
        stdout,
        options.json,
        profile,
        outcome,
        cancel,
        options.prepare_read,
    )
}

#[derive(Debug, Clone, Copy)]
enum DriveProfile {
    Lg(LgProfile),
    Pioneer(&'static catalog::CatalogEntry),
}

impl DriveProfile {
    /// Model, firmware revision and profile id.
    fn details(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Lg(profile) => (profile.model(), profile.revision(), profile.id()),
            Self::Pioneer(entry) => (
                entry
                    .firmware_name
                    .strip_prefix("BD-RW  ")
                    .unwrap_or(entry.firmware_name),
                entry.firmware_version,
                entry.id,
            ),
        }
    }
}

fn finish_lg(
    transport: &mut impl ScsiTransport<Error = TraceError>,
    outcome: LgInitOutcome,
    cancel: &CancelToken,
    prepare_read: bool,
) -> Result<Outcome, EngineError> {
    let (profile, result) = match outcome {
        LgInitOutcome::AlreadyActive(p) => (p, Outcome::AlreadyActive),
        LgInitOutcome::Activated(p) => (p, Outcome::Activated),
    };
    if prepare_read {
        lg::prepare_active_lg_read(transport, profile, cancel.as_atomic()).map_err(|error| {
            if cancel.is_cancelled() {
                EngineError::DriveInitCancelled(error.to_string())
            } else {
                failure("lg_read_setup_failed", error.to_string())
            }
        })?;
    }
    Ok(result)
}

enum DriveIdentity {
    Lg(LgProfile),
    Pioneer(catalog::CatalogIdentity),
}

impl DriveIdentity {
    fn profile(&self) -> DriveProfile {
        match self {
            Self::Lg(profile) => DriveProfile::Lg(*profile),
            Self::Pioneer(identity) => DriveProfile::Pioneer(identity.entry()),
        }
    }

    fn initialize(
        &self,
        transport: &mut impl ScsiTransport<Error = TraceError>,
        cancel: &CancelToken,
        prepare_read: bool,
    ) -> Result<Outcome, EngineError> {
        match self {
            Self::Lg(profile) => {
                let outcome = lg::initialize_bundled_lg(transport, *profile, cancel.as_atomic())
                    .map_err(|error| init_error(&error))?;
                finish_lg(transport, outcome, cancel, prepare_read)
            }
            Self::Pioneer(identity) => {
                let runtime = catalog::bundled(identity.entry().id)
                    .map_err(|error| catalog_runtime_error(&error))?;
                let activated = catalog::initialize_identified(
                    transport,
                    identity,
                    &runtime,
                    cancel.as_atomic(),
                )
                .map_err(|e| pioneer_error(&e))?;
                if prepare_read {
                    let reply = catalog::prepare_read_identified(
                        transport,
                        identity,
                        &runtime,
                        PioneerReadOptions::hardened(),
                        cancel.as_atomic(),
                    )
                    .map_err(|error| read_setup_failure(error, cancel))?;
                    check_disc_operation(reply, activated)?;
                }
                Ok(if activated {
                    Outcome::Activated
                } else {
                    Outcome::AlreadyActive
                })
            }
        }
    }

    fn reprepare_for_same_disc(
        &self,
        transport: &mut impl ScsiTransport<Error = TraceError>,
        cancel: &CancelToken,
    ) -> Result<Outcome, EngineError> {
        match self {
            Self::Lg(profile) => {
                let outcome = lg::initialize_bundled_lg(transport, *profile, cancel.as_atomic())
                    .map_err(|error| init_error(&error))?;
                finish_lg(transport, outcome, cancel, true)
            }
            Self::Pioneer(identity) => {
                let runtime = catalog::bundled(identity.entry().id)
                    .map_err(|error| catalog_runtime_error(&error))?;
                let activated = catalog::initialize_identified(
                    transport,
                    identity,
                    &runtime,
                    cancel.as_atomic(),
                )
                .map_err(|e| pioneer_error(&e))?;
                if activated {
                    let reply = catalog::prepare_read_identified(
                        transport,
                        identity,
                        &runtime,
                        PioneerReadOptions::hardened(),
                        cancel.as_atomic(),
                    )
                    .map_err(|error| read_setup_failure(error, cancel))?;
                    check_disc_operation(reply, true)?;
                    Ok(Outcome::Activated)
                } else {
                    // The drive's volatile SRAM survived the reset or handle reopen for
                    // this same verified disc. Verify our bundled resident is intact
                    // without repeating warm upload / 3C 02 77 12 (which returns BEFA10ED
                    // on UD04/EB1 when already active).
                    catalog::verify_active_resident_identified(
                        transport,
                        identity,
                        &runtime,
                        cancel.as_atomic(),
                    )
                    .map_err(|error| read_setup_failure(error, cancel))?;
                    event!(
                        Level::Info,
                        "pioneer_reconnect_resident_active",
                        format!(
                            "Pioneer runtime {} remained active across reconnect; skipping repeated warm setup",
                            identity.entry().id
                        ),
                        profile = identity.entry().id,
                    );
                    Ok(Outcome::AlreadyActive)
                }
            }
        }
    }

    /// A compatibility check reports a drive that this build cannot initialize
    /// as unsupported instead of compatible.
    fn check_runtime(&self) -> Result<(), EngineError> {
        match self {
            Self::Lg(profile) if profile.has_runtime() => Ok(()),
            Self::Lg(profile) => Err(failure(
                "unsupported_drive_firmware",
                LgProfileError::RuntimeUnavailable { id: profile.id() }.to_string(),
            )),
            Self::Pioneer(identity) => catalog::bundled(identity.entry().id)
                .map(drop)
                .map_err(|error| catalog_runtime_error(&error)),
        }
    }
}

fn catalog_runtime_error(error: &CatalogPreparationError) -> EngineError {
    match error {
        CatalogPreparationError::RuntimeUnavailable { .. } => {
            failure("unsupported_drive_firmware", error.to_string())
        }
        _ => failure("bundled_payload_invalid", error.to_string()),
    }
}

/// Decides what a failed Pioneer disc operation (`BEFA10ED`) means.
///
/// Right after activation no earlier setup can have succeeded, so protected
/// reads would return encrypted data: stop here instead of partway into the rip.
/// On a drive that was already active, a repeated setup on UD04 hardware sent
/// this word while its setup reads still completed, so warn and continue.
fn check_disc_operation(reply: DiscOperation, activated: bool) -> Result<(), EngineError> {
    if reply != DiscOperation::Failed {
        return Ok(());
    }
    if activated {
        return Err(failure(
            "pioneer_disc_operation_failed",
            "The drive reported that disc setup failed (BEFA10ED) right after activation, \
             so protected reads would not decrypt. Power-cycle the drive and try again.",
        ));
    }
    event!(
        Level::Warn,
        "disc_operation_failed",
        "The drive reported that disc setup failed (BEFA10ED) on a drive that was already \
         active. Setup continues. If the rip rejects protected units, power-cycle the drive.",
        reply = "befa10ed",
    );
    Ok(())
}

fn read_setup_failure(error: impl std::fmt::Display, cancel: &CancelToken) -> EngineError {
    if cancel.is_cancelled() {
        EngineError::DriveInitCancelled(error.to_string())
    } else {
        failure("pioneer_read_setup_failed", error.to_string())
    }
}

fn discover_identity(
    transport: &mut impl ScsiTransport<Error = TraceError>,
    cancel: &CancelToken,
) -> Result<DriveIdentity, EngineError> {
    check_cancel(cancel)?;
    let inquiry = transport
        .execute(ScsiRequest {
            cdb: DISCOVERY_INQUIRY,
            transfer: DataTransfer::Read(96),
            timeout: COMMAND_TIMEOUT,
        })
        .map_err(|error| trace_failure("the INQUIRY", &error))?;
    if cancel.is_cancelled() {
        return Err(trace_failure("the INQUIRY", &TraceError::Cancelled));
    }
    let valid_completion = inquiry.scsi_status == 0
        && inquiry.host_status == 0
        && has_benign_driver_status(&inquiry)
        && inquiry.transferred == inquiry.data.len()
        && inquiry.transferred.checked_add(inquiry.residual) == Some(96);
    if !valid_completion {
        return Err(failure(
            "drive_completion_rejected",
            format!(
                "Unexpected status or length during the INQUIRY ({}).",
                ScsiCompletionDetail::from_response(&inquiry)
            ),
        ));
    }
    if inquiry.data.len() != 96 {
        // Generic non-LG/non-Pioneer optical drives commonly return a standard
        // 36-byte (or 56-byte) INQUIRY for an allocation length of 96. Treat
        // those as unsupported drives so automatic rip preparation skips them
        // cleanly instead of aborting the rip.
        if (36..96).contains(&inquiry.data.len()) && (inquiry.data[0] & 0x1f) == 5 {
            let mut padded = [0u8; 96];
            padded[..inquiry.data.len()].copy_from_slice(&inquiry.data);
            padded[0] = 5;
            if !catalog::supports_inquiry(&padded) && !lg::supports_inquiry(&padded) {
                return Err(failure(
                    "unsupported_drive_firmware",
                    "The device does not identify as a supported LG or Pioneer optical drive.",
                ));
            }
        }
        return Err(failure(
            "drive_completion_rejected",
            format!(
                "Unexpected status or length during the INQUIRY ({}).",
                ScsiCompletionDetail::from_response(&inquiry)
            ),
        ));
    }
    if catalog::supports_inquiry(&inquiry.data) {
        return catalog::identify_device(transport, cancel.as_atomic())
            .map(DriveIdentity::Pioneer)
            .map_err(|error| pioneer_error(&error));
    }
    match inquiry.data[0] {
        5 if lg::supports_inquiry(&inquiry.data) => {
            identify_lg_device(transport, cancel.as_atomic())
                .map(DriveIdentity::Lg)
                .map_err(|error| init_error(&error))
        }
        _ => Err(failure(
            "unsupported_drive_firmware",
            "The device does not identify as a supported LG or Pioneer optical drive.",
        )),
    }
}

fn arguments(message: impl Into<String>) -> EngineError {
    EngineError::InvalidArguments(message.into())
}

fn failure(code: &'static str, message: impl Into<String>) -> EngineError {
    EngineError::DriveInit {
        code,
        message: message.into(),
    }
}

fn check_cancel(cancel: &CancelToken) -> Result<(), EngineError> {
    if cancel.is_cancelled() {
        Err(EngineError::Cancelled)
    } else {
        Ok(())
    }
}

fn io_failure(code: &'static str, context: &str, error: &io::Error) -> EngineError {
    let message = format!("{context}: {error}");
    if error.kind() == io::ErrorKind::PermissionDenied {
        EngineError::DeviceAccessDenied(message)
    } else {
        failure(code, message)
    }
}

fn open_error(error: &io::Error) -> EngineError {
    if error.kind() == io::ErrorKind::WouldBlock {
        EngineError::DriveBusy(format!("The drive is busy ({error})."))
    } else {
        io_failure("drive_open_failed", "cannot open the drive", error)
    }
}

fn profile_mismatch() -> EngineError {
    failure(
        "drive_profile_mismatch",
        "The connected drive no longer matches the identified firmware profile.",
    )
}

fn init_error(error: &LgInitError<TraceError>) -> EngineError {
    match error {
        LgInitError::Cancelled { step } => cancel_at(*step, false),
        LgInitError::Transport {
            step,
            source: TraceError::Cancelled,
        } => cancel_at(*step, true),
        LgInitError::Profile(
            LgProfileError::UnsupportedFirmware
            | LgProfileError::FirmwareUpgradeRequired
            | LgProfileError::RuntimeUnavailable { .. },
        ) => failure("unsupported_drive_firmware", error.to_string()),
        LgInitError::Profile(LgProfileError::PayloadMismatch { .. }) => {
            failure("bundled_payload_invalid", error.to_string())
        }
        LgInitError::Profile(_) => failure("drive_identity_rejected", error.to_string()),
        LgInitError::ProfileMismatch => profile_mismatch(),
        LgInitError::CompletionRejected { .. } => {
            failure("drive_completion_rejected", error.to_string())
        }
        LgInitError::RuntimeStatusMismatch { .. } => {
            failure("drive_runtime_status_mismatch", error.to_string())
        }
        LgInitError::Transport { step, source } => trace_failure(&format!("{step:?}"), source),
    }
}

fn pioneer_error(error: &PioneerInitError<TraceError>) -> EngineError {
    match error {
        PioneerInitError::Cancelled { step } => cancel_pioneer_at(*step, false),
        PioneerInitError::Transport {
            step,
            source: TraceError::Cancelled,
        } => cancel_pioneer_at(*step, true),
        PioneerInitError::Identity(PioneerIdentityError::UnsupportedInquiry) => {
            failure("unsupported_drive_firmware", error.to_string())
        }
        PioneerInitError::Identity(_) => failure("drive_identity_rejected", error.to_string()),
        PioneerInitError::ProfileMismatch => profile_mismatch(),
        PioneerInitError::CompletionRejected { .. } => {
            failure("drive_completion_rejected", error.to_string())
        }
        PioneerInitError::RuntimeStatusMismatch { .. } => {
            failure("drive_runtime_status_mismatch", error.to_string())
        }
        PioneerInitError::Transport { step, source } => trace_failure(&format!("{step:?}"), source),
    }
}

fn trace_failure(stage: &str, error: &TraceError) -> EngineError {
    match error {
        TraceError::Cancelled => EngineError::DriveInitCancelled(format!(
            "Drive operation cancelled during {stage}. No runtime upload was attempted."
        )),
        TraceError::Io(source) => io_failure(
            "drive_transport_failed",
            &format!("transport failed during {stage}"),
            source,
        ),
        TraceError::Log { source, dispatched } => {
            let effect = if *dispatched {
                "The command may have reached the drive. No further SCSI commands were sent."
            } else {
                "The command was not sent."
            };
            failure(
                "drive_output_failed",
                format!("Cannot write the SCSI trace during {stage} ({source}). {effect}"),
            )
        }
    }
}

fn cancel_pioneer_at(step: PioneerInitStep, before_dispatch: bool) -> EngineError {
    let (phase, state) = match step {
        PioneerInitStep::Inquiry => ("the INQUIRY", "No runtime upload was attempted."),
        PioneerInitStep::FirmwareIdentity => ("the firmware identity read", "No runtime upload was attempted."),
        PioneerInitStep::FirmwareSample => ("the firmware sample read", "No runtime upload was attempted."),
        PioneerInitStep::MapSample if before_dispatch => (
            "the firmware sample mapping",
            "The mapping command for this identity check was not sent. No runtime upload was attempted.",
        ),
        PioneerInitStep::MapSample => (
            "the firmware sample mapping",
            "The firmware sample mapping may have changed. No runtime upload was attempted.",
        ),
        PioneerInitStep::AlternateSample => (
            "the mapped firmware sample read",
            "The firmware sample mapping command completed. No runtime upload was attempted.",
        ),
        PioneerInitStep::InitialState => ("the initial active-state check", "No runtime upload was attempted."),
        PioneerInitStep::Upload if before_dispatch => ("the runtime upload", "The upload was not sent."),
        PioneerInitStep::Upload => (
            "the runtime upload",
            "The upload may have reached the drive. The trigger has not been attempted.",
        ),
        PioneerInitStep::Trigger if before_dispatch => (
            "the runtime trigger",
            "The upload command completed. The trigger was not sent.",
        ),
        PioneerInitStep::Trigger => (
            "the runtime trigger",
            "The upload command completed. The trigger may have reached the drive. Runtime state remains unverified.",
        ),
        PioneerInitStep::VerifyStatus => (
            "the runtime status verification",
            "The upload and trigger commands completed. Runtime status remains unverified.",
        ),
        PioneerInitStep::VerifyState => (
            "the final active-state check",
            "Could not confirm whether the runtime is active. The drive state may have changed.",
        ),
    };
    EngineError::DriveInitCancelled(format!(
        "Pioneer drive operation cancelled during {phase}. {state}"
    ))
}

fn cancel_at(step: LgInitStep, before_dispatch: bool) -> EngineError {
    let phase = match step {
        LgInitStep::Inquiry => "the INQUIRY",
        LgInitStep::FirmwareDate => "the firmware-date query",
        LgInitStep::InitialStatus => "the initial runtime status check",
        LgInitStep::Upload => "the runtime upload",
        LgInitStep::Probe => "the post-upload probe",
        LgInitStep::VerifyFirst => "the first runtime status verification",
        LgInitStep::VerifySecond => "the second runtime status verification",
    };
    let state = match step {
        LgInitStep::Inquiry | LgInitStep::FirmwareDate | LgInitStep::InitialStatus => {
            "No runtime upload was attempted."
        }
        LgInitStep::Upload if before_dispatch => "The upload was not sent.",
        LgInitStep::Upload => {
            "The upload may have reached the drive. The runtime state remains unverified."
        }
        LgInitStep::Probe | LgInitStep::VerifyFirst | LgInitStep::VerifySecond => {
            "The upload completed. The runtime state remains unverified."
        }
    };
    EngineError::DriveInitCancelled(format!(
        "LG drive operation cancelled during {phase}. {state}"
    ))
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Compatible,
    AlreadyActive,
    Activated,
}

// Separate evidence claims; none implies successful protected reading.
#[allow(clippy::struct_excessive_bools)]
#[derive(Serialize)]
struct ResultReport<'a> {
    v: u8,
    #[serde(rename = "type")]
    kind: &'static str,
    model: &'a str,
    firmware: &'a str,
    profile: &'a str,
    outcome: Outcome,
    payload_submitted: bool,
    runtime_status_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    state_verified: Option<bool>,
    content_read_verified: bool,
    read_setup_completed: bool,
}

fn write_report(
    stdout: &mut impl Write,
    json: bool,
    profile: DriveProfile,
    outcome: Outcome,
    cancel: &CancelToken,
    read_setup_completed: bool,
) -> Result<(), EngineError> {
    let pioneer = matches!(profile, DriveProfile::Pioneer(_));
    let status_verified = match outcome {
        Outcome::Compatible => false,
        Outcome::AlreadyActive => !pioneer,
        Outcome::Activated => true,
    };
    if cancel.is_cancelled() {
        let state = match outcome {
            Outcome::Compatible => "The drive matched a supported firmware profile.",
            Outcome::AlreadyActive if pioneer => "The Pioneer drive reported an active runtime.",
            Outcome::AlreadyActive => {
                "The drive runtime was already active and its status was verified."
            }
            Outcome::Activated => "The drive runtime was activated and its status was verified.",
        };
        return Err(EngineError::DriveInitCancelled(format!(
            "Drive operation cancelled before writing the result. {state}"
        )));
    }
    let status = match outcome {
        Outcome::Compatible => "compatible firmware",
        Outcome::AlreadyActive if pioneer => "drive reports an active runtime",
        Outcome::AlreadyActive => "runtime already active",
        Outcome::Activated => "runtime activated",
    };
    let (model, firmware, id) = profile.details();
    let output_failure = |error: &dyn std::error::Error| {
        failure(
            "drive_output_failed",
            format!("Cannot write the drive result after observing {status} ({error})."),
        )
    };
    if json {
        NdjsonWriter::new(stdout)
            .write_frame(&ResultReport {
                v: PROTOCOL_VERSION,
                kind: "result",
                model,
                firmware,
                profile: id,
                outcome,
                payload_submitted: matches!(outcome, Outcome::Activated)
                    || (pioneer && read_setup_completed),
                runtime_status_verified: status_verified,
                state_verified: pioneer.then_some(!matches!(outcome, Outcome::Compatible)),
                content_read_verified: false,
                read_setup_completed,
            })
            .map_err(|error| output_failure(&error))?;
    } else {
        let setup = if read_setup_completed {
            "Complete"
        } else {
            "Not performed"
        };
        writeln!(
            stdout,
            "UVRIP  /  Drive status\n\n  Model       {model}\n  Firmware    {firmware}\n  Profile     {id}\n  Status      {status}\n  Read setup  {setup}"
        )
        .and_then(|()| stdout.flush())
        .map_err(|error| output_failure(&error))?;
    }
    Ok(())
}

#[derive(Debug, Error)]
enum TraceError {
    #[error("cancelled before sending the SCSI command")]
    Cancelled,
    #[error(transparent)]
    Io(io::Error),
    #[error("{source}")]
    Log {
        source: ProtocolError,
        dispatched: bool,
    },
}

struct TracingTransport<'a, T, W> {
    device: &'a mut T,
    log: Option<NdjsonWriter<&'a mut W>>,
    cancel: &'a CancelToken,
}

#[derive(Serialize)]
struct CommandTrace {
    v: u8,
    #[serde(rename = "type")]
    kind: &'static str,
    transport: &'static str,
    opcode: u8,
    cdb_hex: String,
    direction: &'static str,
    requested_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    completion: Option<CompletionTrace>,
    #[serde(skip_serializing_if = "Option::is_none")]
    io_error_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    os_error: Option<i32>,
}

#[derive(Serialize)]
struct CompletionTrace {
    scsi_status: u8,
    received_bytes: usize,
    transferred_bytes: usize,
    residual_bytes: usize,
    sense_hex: String,
}

impl<T: ScsiTransport<Error = io::Error>, W: Write> ScsiTransport for TracingTransport<'_, T, W> {
    type Error = TraceError;

    fn execute(&mut self, request: ScsiRequest<'_>) -> Result<ScsiResponse, Self::Error> {
        let Some(log) = &mut self.log else {
            return self.device.execute(request).map_err(TraceError::Io);
        };
        let cdb = request.cdb;
        let (direction, requested_bytes) = match request.transfer {
            DataTransfer::Read(bytes) => ("read", bytes),
            DataTransfer::Write(bytes) => ("write", bytes.len()),
        };
        let mut trace = CommandTrace {
            v: PROTOCOL_VERSION,
            kind: "scsi_intent",
            transport: uvrip_scsi::TRANSPORT_NAME,
            opcode: cdb[0],
            cdb_hex: hex_encode(cdb),
            direction,
            requested_bytes,
            completion: None,
            io_error_kind: None,
            os_error: None,
        };
        log.write_frame(&trace).map_err(|source| TraceError::Log {
            source,
            dispatched: false,
        })?;
        if self.cancel.is_cancelled() {
            return Err(TraceError::Cancelled);
        }

        let result = self.device.execute(request);
        trace.kind = "scsi_command";
        trace.completion = result.as_ref().ok().map(|response| CompletionTrace {
            scsi_status: response.scsi_status,
            received_bytes: response.data.len(),
            transferred_bytes: response.transferred,
            residual_bytes: response.residual,
            sense_hex: hex_encode(&response.sense),
        });
        let io_error = result.as_ref().err();
        trace.io_error_kind = io_error.map(|error| format!("{:?}", error.kind()));
        trace.os_error = io_error.and_then(io::Error::raw_os_error);
        let logged = log.write_frame(&trace);
        // A simultaneous logging failure must not hide the native I/O error.
        let response = result.map_err(TraceError::Io)?;
        logged.map_err(|source| TraceError::Log {
            source,
            dispatched: true,
        })?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
