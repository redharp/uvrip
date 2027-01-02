//! `IOKit` can withdraw the BSD disk while an exclusive SCSI task session is active.
//! Keep the grant across selection checks, setup and the handoff to the reader.
#[cfg(target_os = "macos")]
use super::{
    canonical_drive_key, dvda, is_bdmv_directory, rip_bdmv_source_detailed,
    rip_optical_dvda_source, DirBdmvCatalog, Path, RipCoordinator, RipOutput,
};
#[cfg(not(target_os = "macos"))]
use super::{canonical_drive_key, Path};
use super::{
    checked_disc_context, io, map_optical_open_error,
    open_optical_udf_medium_from_optical_transport, prepare_with_progress, verify_reconnected_disc,
    CancelToken, DriveKey, Duration, EngineError, Instant, OpticalUdfMedium, ProgressFrame,
    ProtocolError, ReadProfile, RipDrive, RipRequest, ScsiOpticalTransport, ScsiTransport,
};
use uvrip_diag::{event, Level};
use uvrip_drive_init::scsi::{
    current_sense, truncated_current_sense, DataTransfer, ScsiRequest, ScsiResponse,
};
use uvrip_scsi::AccessMode;
#[cfg(target_os = "macos")]
use uvrip_scsi::NativeScsiDevice;
use uvrip_transport::ReadCommand;

struct Probe<'a, T>(&'a mut T);

impl<T: ScsiTransport> ScsiTransport for Probe<'_, T> {
    type Error = T::Error;
    fn execute(&mut self, request: ScsiRequest<'_>) -> Result<ScsiResponse, Self::Error> {
        self.0.execute(request)
    }
}

pub(super) fn wait_ready(
    transport: &mut impl ScsiTransport<Error = io::Error>,
    cancel: &CancelToken,
    device: &str,
    initial: bool,
) -> Result<(), EngineError> {
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut first = initial;
    loop {
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(map_optical_open_error(
                device,
                &io::ErrorKind::TimedOut.into(),
            ));
        }
        let reply = transport
            .execute(ScsiRequest {
                cdb: &[0; 6],
                transfer: DataTransfer::Read(0),
                timeout: remaining.min(Duration::from_secs(10)),
            })
            .map_err(|error| map_optical_open_error(device, &error))?;
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        if reply.host_status != 0
            || reply.driver_status != 0
            || reply.transferred != 0
            || reply.residual != 0
            || !reply.data.is_empty()
        {
            return Err(EngineError::ReadError(
                "Invalid TEST UNIT READY completion".into(),
            ));
        }
        if reply.scsi_status == 0 {
            return Ok(());
        }
        let code = current_sense(&reply.sense).or_else(|| truncated_current_sense(&reply.sense));
        match (reply.scsi_status, code) {
            (2, Some((2, 0x3a, _))) => return Err(EngineError::NoDisc("No optical medium".into())),
            (2, Some((2, 4, 1))) if initial => std::thread::sleep(Duration::from_millis(100)),
            (2, Some((6, 0x29, 0..=4))) if first => {}
            _ => {
                return Err(map_optical_open_error(
                    device,
                    &io::Error::other(format!(
                        "TEST UNIT READY returned status {:#04x}, sense {code:02x?}",
                        reply.scsi_status
                    )),
                ))
            }
        }
        first = false;
    }
}

/// Keep a nonexclusive MMC handle pinned across the actual playlist open.
/// The native adapter checks both registry IDs around each MMC command.
fn checked_mounted_open<T, R>(
    device: &str,
    cancel: &CancelToken,
    open: impl FnOnce(&str, AccessMode) -> io::Result<T>,
    mut same_mount: impl FnMut() -> bool,
    open_source: impl FnOnce() -> Result<R, EngineError>,
) -> Result<R, EngineError>
where
    T: ScsiTransport<Error = io::Error>,
{
    let changed = || EngineError::DriveInit {
        code: "drive_target_changed",
        message: "The mounted disc no longer matches the selected drive.".into(),
    };
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    if !same_mount() {
        return Err(changed());
    }
    let mut drive =
        open(device, AccessMode::ReadOnly).map_err(|err| map_optical_open_error(device, &err))?;
    let mut observe = |initial| {
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        let reply = drive
            .execute(ScsiRequest {
                cdb: &[0x12, 0, 0, 0, 36, 0],
                transfer: DataTransfer::Read(36),
                timeout: Duration::from_secs(10),
            })
            .map_err(|err| map_optical_open_error(device, &err))?;
        if reply.scsi_status != 0
            || reply.host_status != 0
            || reply.driver_status != 0
            || reply.transferred != 36
            || reply.residual != 0
            || reply.data.len() != 36
            || reply.data[0] != 5
            || reply.data[4] < 31
        {
            return Err(EngineError::ReadError(
                "Invalid optical INQUIRY completion".into(),
            ));
        }
        wait_ready(&mut drive, cancel, device, initial)?;
        Ok(reply.data)
    };
    let before = observe(true)?;
    let source = open_source()?;
    let after = observe(false)?;
    if before[8..] != after[8..] || !same_mount() {
        return Err(changed());
    }
    Ok(source)
}

#[cfg(target_os = "macos")]
pub(super) fn open_mounted<R>(
    root: Option<&Path>,
    request: &RipRequest,
    cancel: &CancelToken,
    open_source: impl FnOnce() -> Result<R, EngineError>,
) -> Result<R, EngineError> {
    let Some(root) = root.filter(|_| request.read_profile.is_none()) else {
        return open_source();
    };
    let Some(device) = super::resolve_optical_device_for_rip(&request.device) else {
        return open_source();
    };
    let Some(registry) = uvrip_scsi::optical_registry_id(&device) else {
        // Disk images also have BSD disk names, but no optical service.
        return open_source();
    };
    checked_mounted_open(
        &device,
        cancel,
        NativeScsiDevice::open,
        || root.to_str().and_then(uvrip_scsi::optical_registry_id) == Some(registry),
        open_source,
    )
}

struct Session<'a> {
    device: &'a str,
    profile: ReadProfile,
    request: &'a RipRequest,
    cancel: &'a CancelToken,
}

impl Session<'_> {
    fn open<T: ScsiTransport<Error = io::Error>>(
        &self,
        mut transport: T,
        mounted_context: Option<bool>,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
        restrict: impl FnOnce(T) -> io::Result<T>,
    ) -> Result<(ScsiOpticalTransport<T>, Option<RipDrive>), EngineError> {
        let device = self.device;
        wait_ready(&mut transport, self.cancel, device, true)?;
        let needs_setup = if let Some(context) = mounted_context {
            context
        } else {
            // No mounted catalog was available. Borrow the same session to
            // inspect the UDF, then drop all cached metadata before setup.
            let probe =
                ScsiOpticalTransport::from_transport(Probe(&mut transport), self.profile.command)
                    .map_err(|err| map_optical_open_error(device, &err))?;
            match open_optical_udf_medium_from_optical_transport(
                probe,
                device,
                self.profile,
                Some(self.cancel),
                false,
            )? {
                OpticalUdfMedium::Bdmv(source) => {
                    checked_disc_context(source.as_ref(), self.request, self.cancel)?
                }
                OpticalUdfMedium::Dvda(_) => false,
            }
        };
        let drive = if needs_setup {
            Some(prepare_with_progress(device, 0.0, on_progress, || {
                crate::drive_commands::prepare_connected_drive(&mut transport, self.cancel)
            })?)
        } else {
            None
        };
        if self.cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        let reader = restrict(transport)
            .and_then(|t| ScsiOpticalTransport::from_transport(t, self.profile.command))
            .map_err(|err| map_optical_open_error(device, &err))?;
        Ok((reader, drive))
    }
}

fn should_fallback_macos_mounted_open(
    err: &io::Error,
    mounted: bool,
    key: &DriveKey,
    path: &Path,
) -> bool {
    if !mounted {
        return false;
    }
    match err.kind() {
        io::ErrorKind::InvalidInput => true,
        io::ErrorKind::Unsupported => {
            !matches!(key, DriveKey::MacOsRegistry { .. }) || canonical_drive_key(path) == *key
        }
        _ => false,
    }
}

struct ReconnectSpec<'a> {
    target: &'a str,
    command: ReadCommand,
    original: ([u8; 28], u32),
    needs_prepare: bool,
    request: &'a RipRequest,
}

fn reconnect_single_attempt<T: ScsiTransport<Error = io::Error>>(
    spec: &ReconnectSpec<'_>,
    mode: AccessMode,
    cancel: &CancelToken,
    open: &mut impl FnMut(&str, AccessMode) -> io::Result<T>,
    restrict: &mut impl FnMut(T) -> io::Result<T>,
) -> io::Result<T> {
    let target = spec.target;
    let mut transport = open(target, mode)?;
    wait_ready(&mut transport, cancel, target, true).map_err(|err| match err {
        EngineError::Cancelled => {
            io::Error::new(io::ErrorKind::Interrupted, "drive wait cancelled")
        }
        EngineError::DeviceAccessDenied(msg) => {
            io::Error::new(io::ErrorKind::PermissionDenied, msg)
        }
        EngineError::DriveBusy(msg) => io::Error::new(io::ErrorKind::WouldBlock, msg),
        other => io::Error::other(other),
    })?;
    let probe = ScsiOpticalTransport::from_transport(Probe(&mut transport), spec.command)?;
    let current = (probe.inquiry_identity(), probe.total_sectors());
    if current != spec.original {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Drive identity or disc capacity changed on {target}"),
        ));
    }
    if spec.request.playlist.is_some() {
        verify_reconnected_disc(probe, target, spec.request, cancel).map_err(|err| match err {
            EngineError::Cancelled => {
                io::Error::new(io::ErrorKind::Interrupted, "drive wait cancelled")
            }
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        })?;
    } else {
        drop(probe);
    }
    if spec.needs_prepare {
        let prep_started = Instant::now();
        match crate::drive_commands::reprepare_connected_drive(&mut transport, cancel) {
            Ok(prep) if prep.is_prepared() => {
                event!(
                    Level::Info,
                    "drive_reprepared",
                    format!("Prepared {target} again for protected reads"),
                    device = target,
                    elapsed_ms = prep_started.elapsed().as_millis() as u64,
                );
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{target} could not be prepared again"),
                ));
            }
            Err(EngineError::Cancelled | EngineError::DriveInitCancelled(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "drive wait cancelled",
                ));
            }
            // An unsuccessful setup may already have changed the drive. Never
            // replay it just because the polling interval elapsed.
            Err(error) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("preparing {target} again failed: {error}"),
                ));
            }
        }
    }
    restrict(transport)
}

/// Reconnects a dropped macOS optical session on one pinned `ioreg:` handle:
/// waits for readiness, verifies drive identity/capacity (and saved playlist),
/// re-runs drive setup if previously prepared, and drops back to `OpticalRead`
/// without releasing exclusive access between steps.
#[allow(clippy::too_many_arguments)]
fn reconnect_single_session<T: ScsiTransport<Error = io::Error>>(
    target: &str,
    command: ReadCommand,
    original: ([u8; 28], u32),
    needs_prepare: bool,
    request: &RipRequest,
    cancel: &CancelToken,
    mut open: impl FnMut(&str, AccessMode) -> io::Result<T>,
    mut restrict: impl FnMut(T) -> io::Result<T>,
    window: Duration,
    interval: Duration,
) -> io::Result<T> {
    let started = Instant::now();
    let mut waiting = false;
    let mode = if needs_prepare {
        AccessMode::ReadWrite
    } else {
        AccessMode::OpticalRead
    };
    let spec = ReconnectSpec {
        target,
        command,
        original,
        needs_prepare,
        request,
    };
    let check_wait = || {
        if cancel.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "drive wait cancelled",
            ));
        }
        if started.elapsed() >= window {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{target} did not return in time"),
            ));
        }
        Ok(())
    };
    loop {
        check_wait()?;
        let attempt = reconnect_single_attempt(&spec, mode, cancel, &mut open, &mut restrict);
        check_wait()?;
        match attempt {
            Ok(ready) => return Ok(ready),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::PermissionDenied
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::InvalidData
                        | io::ErrorKind::Interrupted
                ) =>
            {
                return Err(err);
            }
            Err(err) if !waiting => {
                waiting = true;
                event!(
                    Level::Warn,
                    "drive_lost",
                    format!(
                        "Waiting up to {} seconds for {target} to answer again ({err})",
                        window.as_secs()
                    ),
                    device = target,
                );
            }
            Err(_) => {}
        }
        let wake = Instant::now() + interval.min(window.saturating_sub(started.elapsed()));
        while Instant::now() < wake {
            check_wait()?;
            std::thread::sleep(
                wake.saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(25)),
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_lines)]
pub(super) fn rip(
    coordinator: &RipCoordinator,
    path: &Path,
    device: &str,
    profile: ReadProfile,
    request: &RipRequest,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    let key = canonical_drive_key(Path::new(device));
    let is_dvda_mount = uvrip_dvda::resolve_audio_ts_dir(path).is_some();
    let mounted = if is_dvda_mount {
        Some(false)
    } else if is_bdmv_directory(path) {
        Some(checked_disc_context(
            &DirBdmvCatalog::open(path)?,
            request,
            cancel,
        )?)
    } else {
        None
    };
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    let mode = if mounted == Some(false) {
        AccessMode::OpticalRead
    } else {
        AccessMode::ReadWrite
    };
    let mut native = match NativeScsiDevice::open(device, mode) {
        Ok(native) => native,
        // Preserve mounted reads on disk images (InvalidInput) and optical drives
        // without SCSI task support (Unsupported). For optical services, require
        // the original mount to still resolve to the same optical service.
        Err(err) if should_fallback_macos_mounted_open(&err, mounted.is_some(), &key, path) => {
            if is_dvda_mount {
                let source = uvrip_dvda::DirDvdaSource::open(path)
                    .map_err(|dvda_err| EngineError::ReadError(dvda_err.to_string()))?;
                return dvda::rip_dvda_source(&source, request, cancel, on_progress);
            }
            let source = DirBdmvCatalog::open(path)?;
            let fallback_key = if matches!(key, DriveKey::MacOsRegistry { .. }) {
                key
            } else {
                canonical_drive_key(source.bdmv_root())
            };
            return rip_bdmv_source_detailed(
                &source,
                fallback_key,
                request,
                coordinator,
                cancel,
                on_progress,
            );
        }
        Err(err) => return Err(map_optical_open_error(device, &err)),
    };
    let reconnect_target = native
        .registry_selector()
        .unwrap_or_else(|| device.to_owned());
    let adapter_limits = native.adapter_limits();
    if mounted.is_none() {
        wait_ready(&mut native, cancel, device, true)?;
        let optical_profile = uvrip_scsi::query_current_profile(&mut native)
            .ok()
            .flatten();
        if optical_profile.is_some_and(uvrip_scsi::cdda::is_cd_profile) {
            let has_audio_tracks =
                match uvrip_scsi::ScsiCddaTransport::from_transport(Probe(&mut native)) {
                    Ok(mut cdda_probe) => {
                        match uvrip_cdda::pregap::read_disc_toc(&mut cdda_probe) {
                            Ok(toc) => !toc.audio_tracks.is_empty(),
                            Err(uvrip_cdda::CddaError::NoAudioTracks) => false,
                            Err(err) => return Err(super::cdda::map_cdda_error(err)),
                        }
                    }
                    Err(err) => return Err(map_optical_open_error(device, &err)),
                };
            if has_audio_tracks {
                let reader = native
                    .into_optical_reader()
                    .and_then(uvrip_scsi::ScsiCddaTransport::from_transport)
                    .map_err(|err| map_optical_open_error(device, &err))?
                    .with_adapter_limits(adapter_limits);
                let mut source = super::cdda::CddaSource::Scsi(reader);
                return super::cdda::rip_cdda_source(&mut source, request, cancel, on_progress);
            }
        }
        let mut probe = ScsiOpticalTransport::from_transport(Probe(&mut native), profile.command)
            .map_err(|err| map_optical_open_error(device, &err))?
            .with_adapter_limits(adapter_limits);
        let total = u64::from(probe.total_sectors());
        if super::sacd::probe_optical_transport_for_sacd(&mut probe, optical_profile, total) {
            drop(probe);
            let reader = native
                .into_optical_reader()
                .and_then(|t| ScsiOpticalTransport::from_transport(t, profile.command))
                .map_err(|err| map_optical_open_error(device, &err))?
                .with_adapter_limits(adapter_limits);
            return super::sacd::rip_optical_sacd(
                reader,
                total,
                device,
                profile,
                request,
                cancel,
                on_progress,
            );
        }
    }
    let session = Session {
        device,
        profile,
        request,
        cancel,
    };
    let (reader, drive) = session.open(
        native,
        mounted,
        on_progress,
        NativeScsiDevice::into_optical_reader,
    )?;
    let reader = reader.with_adapter_limits(adapter_limits);
    let original = (reader.inquiry_identity(), reader.total_sectors());
    let command = reader.command();
    let needs_prepare = drive.as_ref().is_some_and(|d| d.prepared);
    let startup_speed_reset = !drive.as_ref().is_some_and(RipDrive::manages_speed);
    let reconnect_request = request.clone();
    let reconnect_cancel = cancel.clone();
    let reader = reader.with_reopen(move || {
        reconnect_single_session(
            &reconnect_target,
            command,
            original,
            needs_prepare,
            &reconnect_request,
            &reconnect_cancel,
            NativeScsiDevice::open,
            NativeScsiDevice::into_optical_reader,
            Duration::from_secs(120),
            Duration::from_secs(2),
        )
    });
    match open_optical_udf_medium_from_optical_transport(
        reader,
        device,
        profile,
        Some(cancel),
        startup_speed_reset,
    )? {
        OpticalUdfMedium::Dvda(dvda_src) => {
            rip_optical_dvda_source(*dvda_src, request, cancel, on_progress)
        }
        OpticalUdfMedium::Bdmv(source) => rip_bdmv_source_detailed(
            source.as_ref(),
            key,
            request,
            coordinator,
            cancel,
            on_progress,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uvrip_transport::{OpticalReadTransport, ReadFlags};

    struct MountedDrive<'a> {
        sequence: &'a std::cell::RefCell<Vec<&'static str>>,
        changed: bool,
    }

    impl ScsiTransport for MountedDrive<'_> {
        type Error = io::Error;

        fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
            let mut sequence = self.sequence.borrow_mut();
            let data = match (request.cdb, request.transfer) {
                ([0x12, 0, 0, 0, 36, 0], DataTransfer::Read(36)) => {
                    let mut data = vec![0; 36];
                    data[0] = 5;
                    data[4] = 31;
                    data[8] = if self.changed && !sequence.is_empty() {
                        b'B'
                    } else {
                        b'A'
                    };
                    sequence.push("inquiry");
                    data
                }
                ([0, 0, 0, 0, 0, 0], DataTransfer::Read(0)) => {
                    sequence.push("ready");
                    vec![]
                }
                _ => panic!("mounted reads must only use nonexclusive MMC queries"),
            };
            Ok(ScsiResponse {
                transferred: data.len(),
                data,
                sense: vec![],
                scsi_status: 0,
                host_status: 0,
                driver_status: 0,
                residual: 0,
            })
        }
    }

    #[test]
    fn mounted_playlist_is_read_between_two_checks_without_exclusive_setup() {
        use super::super::{tests::build_two_clip_mpls, BdmvSource, DirBdmvCatalog};
        let temp = super::super::tests::TempDir::new("mac-mounted");
        let dir = temp.path();
        let playlist = dir.join("BDMV/PLAYLIST/00100.mpls");
        std::fs::create_dir_all(playlist.parent().unwrap()).unwrap();
        let bytes = build_two_clip_mpls("00001", "00002");
        std::fs::write(&playlist, &bytes).unwrap();
        let catalog = DirBdmvCatalog::open(dir).unwrap();
        for (changed, remounted) in [(false, false), (true, false), (false, true)] {
            let sequence = std::cell::RefCell::new(Vec::new());
            let result = checked_mounted_open(
                "/dev/disk3",
                &CancelToken::new(),
                |device, mode| {
                    assert_eq!(device, "/dev/disk3");
                    assert_eq!(mode, AccessMode::ReadOnly);
                    Ok(MountedDrive {
                        sequence: &sequence,
                        changed,
                    })
                },
                || !remounted || sequence.borrow().is_empty(),
                || {
                    sequence.borrow_mut().push("playlist");
                    Ok(catalog.read_mpls("00100.mpls").unwrap())
                },
            );
            assert_eq!(
                sequence.into_inner(),
                ["inquiry", "ready", "playlist", "inquiry", "ready"]
            );
            if changed || remounted {
                assert_eq!(result.unwrap_err().error_code(), "drive_target_changed");
            } else {
                assert_eq!(result.unwrap(), bytes);
            }
        }
    }

    #[derive(Default)]
    struct Drive {
        sense: Vec<u8>,
        ready: bool,
        identified: bool,
        restricted: bool,
    }

    impl ScsiTransport for Drive {
        type Error = io::Error;
        fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
            let DataTransfer::Read(n) = request.transfer else {
                panic!("unexpected data out");
            };
            let mut sense = Vec::new();
            let data = match (request.cdb[0], n) {
                (0, 0) => {
                    sense = std::mem::take(&mut self.sense);
                    self.ready = sense.is_empty();
                    vec![]
                }
                (0x12, 96 | 36) => {
                    assert!(self.ready);
                    assert_eq!(self.restricted, n == 36);
                    self.identified = true;
                    let mut data = vec![0; n];
                    data[0] = 5;
                    data[8..16].copy_from_slice(b"GENERIC ");
                    data
                }
                (0x25, 8) if self.restricted => vec![0, 0, 1, 255, 0, 0, 8, 0],
                (0xa8, 2048) if self.restricted => vec![0x5a; n],
                other => panic!("unexpected command {other:?}"),
            };
            Ok(ScsiResponse {
                scsi_status: if sense.is_empty() { 0 } else { 2 },
                sense,
                data,
                transferred: n,
                residual: 0,
                host_status: 0,
                driver_status: 0,
            })
        }
    }

    fn request() -> RipRequest {
        RipRequest {
            device: "/dev/disk3".into(),
            read_profile: Some(ReadProfile::STANDARD),
            ..RipRequest::default()
        }
    }

    #[test]
    fn unmounted_disc_is_checked_before_handing_the_connection_to_the_reader() {
        use super::super::{
            selection_id,
            tests::{build_two_clip_mpls, ImageScsi},
        };
        let mut request = request();
        let name = "00100.mpls";
        request.playlist = Some(name.into());
        request.expected_selection = Some(selection_id(
            name,
            &build_two_clip_mpls("00001", "00002"),
            None,
        ));
        let session = Session {
            device: &request.device,
            profile: ReadProfile::STANDARD,
            request: &request,
            cancel: &CancelToken::new(),
        };
        for first in ["00002", "00001"] {
            let mut image = uvrip_testgen::udf250::Udf250Builder::new("DISC");
            image.add_file(
                "BDMV/PLAYLIST/00100.mpls",
                build_two_clip_mpls(first, "00002"),
            );
            image.add_file("BDMV/STREAM/00001.m2ts", vec![0; 192 * 4]);
            image.add_file("BDMV/STREAM/00002.m2ts", vec![0; 192 * 4]);
            let drive = ImageScsi(Some(image.build()));
            let result = session.open(
                drive,
                None,
                &mut |_| panic!("unexpected setup"),
                |transport| {
                    assert_eq!(first, "00001");
                    Ok(transport)
                },
            );
            if first == "00001" {
                let (reader, setup) = result.unwrap();
                assert!(setup.is_none());
                super::super::verify_reconnected_disc(
                    reader,
                    session.device,
                    &request,
                    session.cancel,
                )
                .unwrap();
            } else {
                assert_eq!(result.err().unwrap().error_code(), "stale_selection");
            }
        }
    }

    #[test]
    fn readiness_setup_and_read_use_one_connection() {
        let request = request();
        let session = Session {
            device: &request.device,
            profile: ReadProfile::STANDARD,
            request: &request,
            cancel: &CancelToken::new(),
        };
        let connected = Drive {
            sense: vec![0x72, 6, 0x29, 0, 0, 0, 0, 0],
            ..Drive::default()
        };
        let (mut reader, setup) = session
            .open(connected, Some(true), &mut |_| Ok(()), |mut drive| {
                assert!(drive.identified);
                drive.restricted = true;
                Ok(drive)
            })
            .unwrap();
        assert!(!setup.unwrap().prepared);
        assert_eq!(reader.total_sectors(), 512);
        assert_eq!(
            reader.read_sectors(2, 1, ReadFlags::NORMAL).unwrap().data,
            vec![0x5a; 2048]
        );
    }

    #[test]
    fn no_media_change_and_deferred_errors_stop_before_setup() {
        for (format, key, asc) in [(0x72, 2, 0x3a), (0x72, 6, 0x28), (0x73, 6, 0x29)] {
            let mut drive = Drive {
                sense: vec![format, key, asc, 0, 0, 0, 0, 0],
                ..Drive::default()
            };
            let error =
                wait_ready(&mut drive, &CancelToken::new(), "/dev/disk3", true).unwrap_err();
            assert_eq!(matches!(error, EngineError::NoDisc(_)), asc == 0x3a);
            assert!(!drive.ready);
        }
        let cancel = CancelToken::new();
        cancel.cancel();
        let mut drive = Drive::default();
        assert!(matches!(
            wait_ready(&mut drive, &cancel, "/dev/disk3", true),
            Err(EngineError::Cancelled)
        ));
        assert!(!drive.ready);
    }

    #[test]
    fn wait_ready_accepts_apple_18_byte_truncated_mmc_sense_with_additional_len_gt_10() {
        // Apple's non-exclusive MMCDeviceInterface truncates fixed sense to 18 bytes even when
        // sense[7] > 10 (e.g. 24). wait_ready must still recognize 2/3A/00 and 6/29/02.
        let mut no_medium = vec![0u8; 18];
        no_medium[0] = 0x70;
        no_medium[2] = 0x02;
        no_medium[7] = 24;
        no_medium[12] = 0x3a;
        no_medium[13] = 0x00;
        let mut drive = Drive {
            sense: no_medium,
            ..Drive::default()
        };
        let err = wait_ready(&mut drive, &CancelToken::new(), "/dev/disk3", true).unwrap_err();
        assert!(matches!(err, EngineError::NoDisc(_)));

        let mut ua_reset = vec![0u8; 18];
        ua_reset[0] = 0x70;
        ua_reset[2] = 0x06;
        ua_reset[7] = 24;
        ua_reset[12] = 0x29;
        ua_reset[13] = 0x02;
        let mut drive = Drive {
            sense: ua_reset,
            ..Drive::default()
        };
        wait_ready(&mut drive, &CancelToken::new(), "/dev/disk3", true)
            .expect("truncated 18-byte 6/29/02 Unit Attention should retry and succeed");
        assert!(drive.ready);
    }

    #[test]
    fn single_session_reconnect_uses_one_ioreg_handle_and_never_reopens_bsd_disk() {
        use super::super::{
            selection_id,
            tests::{build_two_clip_mpls, ImageScsi},
        };

        struct SingleHandleDrive {
            inner: ImageScsi,
            restricted: bool,
        }
        impl ScsiTransport for SingleHandleDrive {
            type Error = io::Error;
            fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
                self.inner.execute(request)
            }
        }

        let mut image = uvrip_testgen::udf250::Udf250Builder::new("DISC");
        let mpls = build_two_clip_mpls("00001", "00002");
        image.add_file("BDMV/PLAYLIST/00100.mpls", mpls.clone());
        image.add_file("BDMV/STREAM/00001.m2ts", vec![0; 192 * 4]);
        image.add_file("BDMV/STREAM/00002.m2ts", vec![0; 192 * 4]);
        let udf_bytes = image.build();

        let probe = ScsiOpticalTransport::from_transport(
            ImageScsi(Some(udf_bytes.clone())),
            ReadProfile::STANDARD.command,
        )
        .unwrap();
        let original = (probe.inquiry_identity(), probe.total_sectors());

        let mut req = request();
        req.playlist = Some("00100.mpls".into());
        req.expected_selection = Some(selection_id("00100.mpls", &mpls, None));

        let mut opens = 0usize;
        let mut restricts = 0usize;
        let ready = reconnect_single_session(
            "ioreg:0000000000000042",
            ReadProfile::STANDARD.command,
            original,
            false,
            &req,
            &CancelToken::new(),
            |target, mode| {
                assert_eq!(
                    target, "ioreg:0000000000000042",
                    "reconnect must stay anchored to the pinned ioreg: selector, never /dev/diskN"
                );
                assert_eq!(mode, AccessMode::OpticalRead);
                opens += 1;
                assert_eq!(opens, 1, "reconnect must open at most one handle");
                Ok(SingleHandleDrive {
                    inner: ImageScsi(Some(udf_bytes.clone())),
                    restricted: false,
                })
            },
            |mut drive| {
                restricts += 1;
                drive.restricted = true;
                Ok(drive)
            },
            Duration::from_secs(1),
            Duration::ZERO,
        )
        .expect("single-session reconnect should succeed on one handle");
        assert!(ready.restricted);
        assert_eq!(opens, 1);
        assert_eq!(restricts, 1);

        // Changed disc (different playlist) must fail fast with InvalidData without restricting.
        let mut swapped = uvrip_testgen::udf250::Udf250Builder::new("DISC");
        swapped.add_file(
            "BDMV/PLAYLIST/00100.mpls",
            build_two_clip_mpls("00002", "00001"),
        );
        swapped.add_file("BDMV/STREAM/00001.m2ts", vec![0; 192 * 4]);
        swapped.add_file("BDMV/STREAM/00002.m2ts", vec![0; 192 * 4]);
        let swapped_bytes = swapped.build();
        let mut swapped_opens = 0usize;
        let Err(err) = reconnect_single_session(
            "ioreg:0000000000000042",
            ReadProfile::STANDARD.command,
            original,
            true,
            &req,
            &CancelToken::new(),
            |_, mode| {
                assert_eq!(mode, AccessMode::ReadWrite);
                swapped_opens += 1;
                Ok(SingleHandleDrive {
                    inner: ImageScsi(Some(swapped_bytes.clone())),
                    restricted: false,
                })
            },
            |_| panic!("swapped disc must fail before restrict/prepare"),
            Duration::from_secs(1),
            Duration::ZERO,
        ) else {
            panic!("swapped disc must fail reconnect");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(swapped_opens, 1);
    }

    #[test]
    fn macos_mounted_open_error_fallback_allows_invalid_input_and_unsupported_only() {
        let dir = super::super::tests::TempDir::new("mac-iso-fallback");
        let non_optical_key = DriveKey::GenericPath("/dev/disk9".into());
        assert!(should_fallback_macos_mounted_open(
            &io::ErrorKind::InvalidInput.into(),
            true,
            &non_optical_key,
            dir.path(),
        ));
        assert!(should_fallback_macos_mounted_open(
            &io::ErrorKind::Unsupported.into(),
            true,
            &non_optical_key,
            dir.path(),
        ));
        // Unmounted sources must never fall back to DirBdmvCatalog.
        assert!(!should_fallback_macos_mounted_open(
            &io::ErrorKind::InvalidInput.into(),
            false,
            &non_optical_key,
            dir.path(),
        ));
        // Optical registry mismatch on Unsupported must not fall back.
        assert!(!should_fallback_macos_mounted_open(
            &io::ErrorKind::Unsupported.into(),
            true,
            &DriveKey::MacOsRegistry { registry_id: 99 },
            dir.path(),
        ));
        // Real drive/access errors must never fall back.
        for kind in [
            io::ErrorKind::WouldBlock,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NotFound,
            io::ErrorKind::Other,
        ] {
            assert!(
                !should_fallback_macos_mounted_open(
                    &io::Error::new(kind, "error"),
                    true,
                    &non_optical_key,
                    dir.path(),
                ),
                "unexpected fallback for {kind:?}"
            );
        }
    }
}
