//! Real OS filesystem capacity preflight, same-volume vs separate-volume
//! scratch accounting, and cross-process output reservation coordination.

use std::fs;
use std::path::{Path, PathBuf};

use uvrip_transport::{
    probe_filesystem_space, probe_publication_mode, CoordinatorError, DriveKey, FilesystemSpace,
    PublicationMode, RipCoordinator, RipJobGuard, SpaceLedger, StorageError,
    VolumeReservationRequest,
};

use crate::local_backend::map_output_io_error;
use crate::protocol::EngineError;

/// Controls how rip capacity preflight probes output and scratch volumes.
#[derive(Debug, Clone)]
pub(crate) struct RipStorageConfig<'a> {
    pub(crate) scratch_dir: Option<&'a Path>,
    pub(crate) ledger: SpaceLedger,
    pub(crate) output_override: Option<FilesystemSpace>,
    pub(crate) scratch_override: Option<FilesystemSpace>,
    pub(crate) publication_override: Option<PublicationMode>,
}

impl RipStorageConfig<'_> {
    pub(crate) fn production(output_dir: &Path) -> (Self, Option<PathBuf>) {
        let env_scratch = std::env::var_os("UVRIP_SCRATCH_DIR")
            .filter(|val| !val.is_empty())
            .map(PathBuf::from);
        let config = Self {
            scratch_dir: None,
            ledger: SpaceLedger::new(),
            output_override: None,
            scratch_override: None,
            publication_override: None,
        };
        if env_scratch.is_some() {
            (config, env_scratch)
        } else {
            (config, Some(output_dir.to_path_buf()))
        }
    }
}

pub(crate) fn output_bytes_needed(title_bytes: u64, pub_mode: PublicationMode) -> u64 {
    match pub_mode {
        PublicationMode::AtomicZeroCopy => title_bytes,
        PublicationMode::CreateNewCopyFallback => title_bytes.saturating_mul(2),
    }
}

/// Streaming `bdmv-mux` writes zero spool bytes for main-path SDR/HDR10/in-mux-DV
/// rips and stages only out-of-mux DV enhancement-layer clips (`SubPath` type 10).
pub(crate) fn scratch_bytes_needed(el_scratch_bytes: u64, has_scratch_dir: bool) -> u64 {
    if has_scratch_dir {
        el_scratch_bytes
    } else {
        0
    }
}

pub(crate) fn same_volume_peak_bytes(
    title_bytes: u64,
    el_scratch_bytes: u64,
    pub_mode: PublicationMode,
) -> u64 {
    let output_commit_peak = output_bytes_needed(title_bytes, pub_mode);
    if el_scratch_bytes == 0 {
        return output_commit_peak;
    }
    // During EL staging: el_store (el_scratch_bytes).
    // During streaming mux: el_store (el_scratch_bytes) + .mkv.partial (<= title_bytes).
    // During commit: el_store dropped (0), .mkv.partial + optional copy (1x or 2x).
    title_bytes
        .saturating_add(el_scratch_bytes)
        .max(output_commit_peak)
}

fn probe_volume(
    dir: &Path,
    override_space: Option<&FilesystemSpace>,
    label: &str,
) -> Result<FilesystemSpace, EngineError> {
    if let Some(space) = override_space {
        return Ok(space.clone());
    }
    probe_filesystem_space(dir).map_err(|err| {
        map_output_io_error(
            &format!("failed to inspect {label} {}", dir.display()),
            &err,
        )
    })
}

fn build_requests(
    title_bytes: u64,
    scratch_bytes: u64,
    pub_mode: PublicationMode,
    output_space: &FilesystemSpace,
    scratch_space: Option<&FilesystemSpace>,
    partial_path: &Path,
) -> Vec<VolumeReservationRequest> {
    match scratch_space {
        Some(scratch) if scratch.mount_key == output_space.mount_key => {
            vec![VolumeReservationRequest {
                mount_key: output_space.mount_key.clone(),
                required_bytes: same_volume_peak_bytes(title_bytes, scratch_bytes, pub_mode),
                available_bytes: output_space.available_bytes.min(scratch.available_bytes),
                partial_path: Some(partial_path.to_path_buf()),
            }]
        }
        Some(scratch) => vec![
            VolumeReservationRequest {
                mount_key: output_space.mount_key.clone(),
                required_bytes: output_bytes_needed(title_bytes, pub_mode),
                available_bytes: output_space.available_bytes,
                partial_path: Some(partial_path.to_path_buf()),
            },
            VolumeReservationRequest {
                mount_key: scratch.mount_key.clone(),
                required_bytes: scratch_bytes_needed(scratch_bytes, true),
                available_bytes: scratch.available_bytes,
                partial_path: None,
            },
        ],
        None => vec![VolumeReservationRequest {
            mount_key: output_space.mount_key.clone(),
            required_bytes: output_bytes_needed(title_bytes, pub_mode),
            available_bytes: output_space.available_bytes,
            partial_path: Some(partial_path.to_path_buf()),
        }],
    }
}

struct OutputDirCleanup<'a> {
    path: &'a Path,
    remove_on_drop: bool,
}

impl Drop for OutputDirCleanup<'_> {
    fn drop(&mut self) {
        if self.remove_on_drop {
            let _ = fs::remove_dir(self.path);
        }
    }
}

pub(crate) fn prepare_rip_storage(
    coordinator: &RipCoordinator,
    drive_key: DriveKey,
    title_bytes: u64,
    el_scratch_bytes: u64,
    output_dir: &Path,
    final_path: &Path,
    config: &RipStorageConfig<'_>,
) -> Result<RipJobGuard, EngineError> {
    let output_space = probe_volume(
        output_dir,
        config.output_override.as_ref(),
        "output directory",
    )?;
    let effective_scratch_dir = config.scratch_dir.filter(|_| el_scratch_bytes > 0);
    let scratch_bytes = scratch_bytes_needed(el_scratch_bytes, effective_scratch_dir.is_some());
    let scratch_space = effective_scratch_dir
        .map(|dir| probe_volume(dir, config.scratch_override.as_ref(), "scratch directory"))
        .transpose()?;

    let same_volume = scratch_space
        .as_ref()
        .is_some_and(|scratch| scratch.mount_key == output_space.mount_key);
    uvrip_diag::event!(
        uvrip_diag::Level::Info,
        "storage_checked",
        format!(
            "Output volume has {} bytes free for a {title_bytes} byte title",
            output_space.available_bytes
        ),
        output_dir = output_dir.display().to_string(),
        output_free_bytes = output_space.available_bytes,
        title_bytes = title_bytes,
        scratch_bytes = scratch_bytes,
        scratch_free_bytes = scratch_space
            .as_ref()
            .map_or(0, |space| space.available_bytes),
        scratch_on_output_volume = same_volume,
    );
    let known_pub_mode = resolve_known_publication_mode(output_dir, config)?;
    let partial_path = uvrip_transport::coordinator::partial_path_for(final_path);

    let initial_mode = known_pub_mode.unwrap_or(PublicationMode::AtomicZeroCopy);
    let mut job_guard = acquire_with_mode(
        coordinator,
        drive_key.clone(),
        title_bytes,
        scratch_bytes,
        initial_mode,
        output_dir,
        effective_scratch_dir,
        &config.ledger,
        &output_space,
        scratch_space.as_ref(),
        &partial_path,
        same_volume,
    )?;

    let mut dir_cleanup = create_output_dir_if_missing(output_dir)?;
    if known_pub_mode.is_none() {
        let probed_mode = probe_publication_mode(output_dir).map_err(|err| {
            map_output_io_error(
                &format!("output directory {} is not writable", output_dir.display()),
                &err,
            )
        })?;
        if needs_copy_fallback_reacquire(title_bytes, scratch_bytes, probed_mode, same_volume) {
            drop(job_guard);
            job_guard = acquire_with_mode(
                coordinator,
                drive_key,
                title_bytes,
                scratch_bytes,
                probed_mode,
                output_dir,
                effective_scratch_dir,
                &config.ledger,
                &output_space,
                scratch_space.as_ref(),
                &partial_path,
                same_volume,
            )?;
        }
    }
    dir_cleanup.remove_on_drop = false;

    if let Some(scratch_dir) = effective_scratch_dir {
        if scratch_dir != output_dir && !scratch_dir.exists() {
            fs::create_dir_all(scratch_dir).map_err(|err| {
                map_output_io_error(
                    &format!(
                        "failed to create scratch directory {}",
                        scratch_dir.display()
                    ),
                    &err,
                )
            })?;
        }
    }

    Ok(job_guard)
}

fn resolve_known_publication_mode(
    output_dir: &Path,
    config: &RipStorageConfig<'_>,
) -> Result<Option<PublicationMode>, EngineError> {
    if let Some(mode) = config.publication_override {
        return Ok(Some(mode));
    }
    if output_dir.is_dir() {
        let mode = probe_publication_mode(output_dir).map_err(|err| {
            map_output_io_error(
                &format!("output directory {} is not writable", output_dir.display()),
                &err,
            )
        })?;
        return Ok(Some(mode));
    }
    Ok(None)
}

fn create_output_dir_if_missing(output_dir: &Path) -> Result<OutputDirCleanup<'_>, EngineError> {
    let created = !output_dir.exists();
    if created {
        fs::create_dir_all(output_dir).map_err(|err| {
            map_output_io_error(
                &format!("failed to create output directory {}", output_dir.display()),
                &err,
            )
        })?;
    }
    Ok(OutputDirCleanup {
        path: output_dir,
        remove_on_drop: created,
    })
}

fn needs_copy_fallback_reacquire(
    title_bytes: u64,
    scratch_bytes: u64,
    probed_mode: PublicationMode,
    same_volume: bool,
) -> bool {
    if probed_mode != PublicationMode::CreateNewCopyFallback {
        return false;
    }
    !same_volume
        || same_volume_peak_bytes(
            title_bytes,
            scratch_bytes,
            PublicationMode::CreateNewCopyFallback,
        ) > same_volume_peak_bytes(title_bytes, scratch_bytes, PublicationMode::AtomicZeroCopy)
}

#[allow(clippy::too_many_arguments)]
fn acquire_with_mode(
    coordinator: &RipCoordinator,
    drive_key: DriveKey,
    title_bytes: u64,
    scratch_bytes: u64,
    pub_mode: PublicationMode,
    output_dir: &Path,
    scratch_dir: Option<&Path>,
    ledger: &SpaceLedger,
    output_space: &FilesystemSpace,
    scratch_space: Option<&FilesystemSpace>,
    partial_path: &Path,
    same_volume: bool,
) -> Result<RipJobGuard, EngineError> {
    let requests = build_requests(
        title_bytes,
        scratch_bytes,
        pub_mode,
        output_space,
        scratch_space,
        partial_path,
    );
    coordinator
        .acquire_rip_job_with_ledger(drive_key, ledger, &requests)
        .map_err(|err| {
            format_storage_error(
                err,
                output_dir,
                scratch_dir,
                &output_space.mount_key,
                scratch_space.map(|s| s.mount_key.as_str()),
                same_volume,
                pub_mode,
            )
        })
}

fn format_storage_error(
    err: CoordinatorError,
    output_dir: &Path,
    scratch_dir: Option<&Path>,
    output_mount_key: &str,
    scratch_mount_key: Option<&str>,
    same_volume: bool,
    pub_mode: PublicationMode,
) -> EngineError {
    match err {
        CoordinatorError::Storage(StorageError::InsufficientSpace {
            mount_key,
            available_bytes,
            already_reserved_bytes,
            requested_bytes,
            headroom_bytes,
        }) => {
            let needed = already_reserved_bytes
                .saturating_add(requested_bytes)
                .saturating_add(headroom_bytes);
            let target_desc = if same_volume {
                let scratch = scratch_dir.unwrap_or(output_dir);
                format!(
                    "output '{}' and scratch '{}' (shared volume)",
                    output_dir.display(),
                    scratch.display()
                )
            } else if scratch_mount_key == Some(mount_key.as_str()) {
                let scratch = scratch_dir.unwrap_or(output_dir);
                format!(
                    "scratch directory '{}' (separate volume from output '{}')",
                    scratch.display(),
                    output_dir.display()
                )
            } else {
                let _ = output_mount_key;
                format!("output directory '{}'", output_dir.display())
            };
            let copy_note = if pub_mode == PublicationMode::CreateNewCopyFallback {
                "; destination lacks atomic rename/hard-link so safe no-clobber copy needs extra space"
            } else {
                ""
            };
            EngineError::InsufficientSpace(format!(
                "insufficient free space for {target_desc}: need {} ({needed} B total: \
                 {} for this rip + {} headroom + {} active concurrent reservations{copy_note}), \
                 only {} ({available_bytes} B) available",
                format_bytes(needed),
                format_bytes(requested_bytes),
                format_bytes(headroom_bytes),
                format_bytes(already_reserved_bytes),
                format_bytes(available_bytes),
            ))
        }
        CoordinatorError::Lease(lease_err) => EngineError::DriveBusy(lease_err.to_string()),
        CoordinatorError::ConcurrencyLimitReached { .. } => EngineError::DriveBusy(err.to_string()),
        CoordinatorError::LedgerIo(msg) => EngineError::MuxError(msg),
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * KIB;
    const GIB: f64 = 1024.0 * MIB;
    let value = bytes as f64;
    if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}
