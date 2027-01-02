//! Local BDMV directory and UDF image backend and `HybridBackend` router for
//! `uvrip`.
//!
//! Wires `uvrip-bdmv-mux` (`mpls`, `pipeline::DirBdmvSource`),
//! `uvrip-playlist` (`resolve_playlists`), and `uvrip-transport`
//! (`RipCoordinator`, `DriveLeaseRegistry`, `PartialFileGuard`) behind the
//! `EngineBackend` contract while preserving `MockBackend` compatibility for
//! `--mock-titles` and mock/non-directory device paths.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use uvrip_bdmv_mux::mkv::MkvError;
use uvrip_bdmv_mux::mpls::{
    parse_mpls, ticks_45khz_to_ns, MplsPlaylist, StnStream, PID_DV_EL, SUB_PATH_TYPE_DV_EL,
};
use uvrip_bdmv_mux::pipeline::{
    mux_bdmv_playlist_with_scratch, BdmvSource, ClipChunkSink, DirBdmvSource, MuxPipelineOptions,
    PipelineError, CODING_HEVC, CODING_PGS,
};
use uvrip_diag::{event, Level};
use uvrip_disc_keys::content_file::DriveRecovery;
use uvrip_disc_keys::DiscKeyContext;
use uvrip_domain::disc_id::{matrix256, thediscdb_content_hash};
use uvrip_domain::{
    drive_id, AudioMode, CompatibilityInfo, DiscType, DriveInfo, RipMode, SubtitleMode, TitleInfo,
    TrackDescriptor, VideoMode,
};
use uvrip_drive_init::scsi::ScsiTransport;
use uvrip_playlist::{
    normalize_playlist_name, resolve_playlists, CrossValidationConfig, HdmvVmConfig,
    PlaylistResolutionInput, ResolutionOutcome,
};
#[cfg(any(windows, target_os = "linux"))]
use uvrip_scsi::list_optical_drives;
use uvrip_scsi::{extract_windows_drive_letter, volume_label_for_path, ScsiOpticalTransport};
#[cfg(any(not(target_os = "macos"), test))]
use uvrip_transport::ReadCommand;
use uvrip_transport::{
    CancelFlag, DriveKey, DriveLeaseRegistry, FilesystemSpace, NoopIntegrityVerifier,
    PartialFileGuard, PublicationMode, ReadProfile, RecoveringReader, RecoveryConfig,
    RipCoordinator, SpaceLedger,
};
use uvrip_udf::{
    ChunkRereadAction, FileSectorReader, SectorReader, TransportSectorReader, UdfBdmvSource,
    UdfDvdaSource, UdfError, UdfVolume,
};

use crate::drive_commands::DrivePreparation;
use crate::key_commands::key_error;
use crate::protocol::{
    AlbumInfo, CancelToken, EngineBackend, EngineError, MockBackend, ProgressFrame, ProtocolError,
    RipOutput, RipRequest, ScanOptions, ScanOutput, TitleTracks, TrackInfo,
};
use crate::rip_source::{selection_id, RipSource};

mod audio;
mod bdmt;
mod cdda;
mod dvda;
#[cfg(any(target_os = "macos", test))]
mod macos;
mod sacd;
mod storage;
#[cfg(test)]
mod tests;

use bdmt::{
    format_toc_title_name, map_bdmt_titles_to_playlists, read_bdmt_from_dir, read_bdmt_from_udf,
};
pub use bdmt::{parse_bdmt_xml, BdmtMetadata};
use storage::{prepare_rip_storage, RipStorageConfig};

const MAX_DISC_WALK_DEPTH: usize = 8;
const MAX_BDJ_WALK_DEPTH: usize = 4;
const MAX_BDJ_MANIFEST_FILES: usize = 256;
const MAX_BDJ_MANIFEST_BYTES: u64 = 1_048_576;
const MAX_CASE_INSENSITIVE_DIR_ENTRIES: usize = 16_384;

/// Reread decision callback invoked when a streamed UDF clip chunk is rejected.
pub type ChunkRereadCallback<'a> =
    dyn FnMut(&PipelineError, usize, u64, u64) -> Result<ChunkRereadAction, PipelineError> + 'a;

/// Extended read-only catalog over a [`BdmvSource`], allowing both local
/// `BDMV/` directories and future UDF 2.50 `.iso` sources to share the exact
/// same `scan_bdmv_source` and `rip_bdmv_source` pipelines.
pub trait BdmvCatalogSource: BdmvSource {
    /// The on-disk BDMV directory, when clips are exposed by a mounted filesystem.
    fn mounted_bdmv_root(&self) -> Option<&Path> {
        None
    }

    /// Returns `true` when this catalog can supply AACS disc-key metadata for
    /// automatic key discovery and protected-unit decryption.
    fn supports_disc_key_context(&self) -> bool {
        self.mounted_bdmv_root().is_some()
    }

    /// Opens bounded AACS disc-key metadata when the source is protected.
    /// Returns `Ok(None)` for unencrypted sources and surfaces unsupported
    /// protections such as BD+.
    fn open_disc_key_context(&self) -> Result<Option<DiscKeyContext>, EngineError> {
        Ok(None)
    }

    /// Human-readable disc or directory label.
    fn disc_label(&self) -> String;

    /// Returns deterministically sorted playlist filenames (e.g. `"00100.mpls"`).
    fn list_playlists(&self) -> Result<Vec<String>, EngineError>;

    /// Returns the byte length of `BDMV/STREAM/<clip_name>.m2ts` when present.
    fn m2ts_size(&self, clip_name: &str) -> Option<u64>;

    /// Lists `(relative_path, size_bytes)` across the disc tree for computing
    /// `thediscdb_content_hash` and `matrix256`.
    fn disc_files(&self) -> Vec<(String, u64)>;

    /// Optionally reads `BDMV/index.bdmv` for bounded HDMV VM resolution.
    fn read_index_bdmv(&self) -> Option<Vec<u8>> {
        None
    }

    /// Optionally reads `BDMV/MovieObject.bdmv` for bounded HDMV VM resolution.
    fn read_movie_object_bdmv(&self) -> Option<Vec<u8>> {
        None
    }

    /// Optionally collects static BD-J manifest `(relative_path, text)` pairs
    /// (`dcx.xml`, `playlists.xml`, `.xml`, `.properties`, `.txt`, `.mf`).
    fn read_bdj_manifests(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// Optionally returns parsed `BDMV/META/DL/bdmt_*.xml` disc and TOC title names.
    fn bdmt_metadata(&self) -> BdmtMetadata {
        BdmtMetadata::default()
    }

    /// Returns `true` when optical drive preparation has already been handled
    /// before opening this catalog (e.g. a live SCSI optical transport whose
    /// drive reservation would conflict with a nested open).
    fn optical_drive_prepared(&self) -> bool {
        false
    }

    /// A mounted fallback can reuse setup performed before trying direct reads.
    fn mounted_drive_recovery(&self, _cancel: &CancelToken) -> Option<DriveRecovery> {
        None
    }

    /// Returns `true` when this catalog implements [`Self::stream_m2ts_with_reread`]
    /// with cancellable retry waits and optional seek-away cache flushing.
    fn supports_reread_hook(&self) -> bool {
        false
    }

    /// Streams `BDMV/STREAM/<clip_name>.m2ts`, consulting `on_reread` when a chunk
    /// is rejected by `on_chunk`.
    fn stream_m2ts_with_reread(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
        _on_reread: &mut ChunkRereadCallback<'_>,
    ) -> Result<(), PipelineError> {
        self.stream_m2ts(clip_name, on_chunk)
    }
}

/// Parses a validated macOS `ioreg:<16-hex>` registry selector into its non-zero
/// `IOKit` registry entry ID.
#[must_use]
pub(crate) fn parse_macos_ioreg_selector(device: &str) -> Option<u64> {
    let hex = device.trim().strip_prefix("ioreg:")?;
    if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok().filter(|&id| id != 0)
}

/// Returns `true` when `device` is a valid macOS `ioreg:<16-hex>` drive selector.
#[must_use]
pub(crate) fn is_macos_ioreg_selector(device: &str) -> bool {
    parse_macos_ioreg_selector(device).is_some()
}

/// Resolves a single child directory or regular file inside `parent` case-insensitively.
/// Tries exact case first (zero extra syscall cost on normal discs), then falls back to
/// a bounded deterministic ASCII case-insensitive directory scan, rejecting symlinks.
#[must_use]
pub(crate) fn resolve_child_entry(
    parent: &Path,
    expected: &str,
    expect_dir: bool,
) -> Option<PathBuf> {
    if expected.is_empty()
        || expected == "."
        || expected == ".."
        || expected.contains('/')
        || expected.contains('\\')
    {
        return None;
    }
    let exact = parent.join(expected);
    if let Ok(meta) = fs::symlink_metadata(&exact) {
        if !meta.file_type().is_symlink()
            && if expect_dir {
                meta.is_dir()
            } else {
                meta.is_file()
            }
        {
            return Some(exact);
        }
    }
    let entries = fs::read_dir(parent).ok()?;
    let mut matches = Vec::new();
    for (idx, entry) in entries.flatten().enumerate() {
        if idx >= MAX_CASE_INSENSITIVE_DIR_ENTRIES {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let ok_kind = if expect_dir {
            ft.is_dir()
        } else {
            ft.is_file()
        };
        if !ok_kind {
            continue;
        }
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(expected))
        {
            matches.push(entry.path());
        }
    }
    matches.sort();
    matches.into_iter().next()
}

/// Returns `true` when `device` names an optical drive path (a bare Windows
/// drive letter such as `L:`, `L:\`, `\\.\L:`, a Unix optical device node, or a
/// macOS `ioreg:<16-hex>` drive selector) rather than a local BDMV directory,
/// UNC path, or `.iso` image file.
#[must_use]
pub(crate) fn is_optical_device_path(device: &str) -> bool {
    let trimmed = device.trim();
    if is_macos_ioreg_selector(trimmed) {
        return true;
    }
    if extract_windows_drive_letter(trimmed).is_some() {
        let bytes = trimmed.as_bytes();
        return matches!(
            bytes,
            [_, b':']
                | [_, b':', b'\\' | b'/']
                | [b'\\', b'\\', b'.', b'\\', _, b':']
                | [b'\\', b'\\', b'.', b'\\', _, b':', b'\\' | b'/']
        );
    }
    if let Some(rest) = trimmed.strip_prefix("/dev/") {
        return !rest.contains('/')
            && (rest.starts_with("sr")
                || rest.starts_with("sg")
                || rest.starts_with("cdrom")
                || rest.starts_with("dvd")
                || rest.starts_with("cdrw")
                || rest.starts_with("dvdrw")
                || rest.starts_with("bdrom")
                || rest.starts_with("disk")
                || rest.starts_with("rdisk"));
    }
    false
}

/// Normalizes OS drive specifiers (`E:`, `\\.\E:`, a mounted Linux `/dev/srN`,
/// or a macOS `/dev/diskN` / `ioreg:<16-hex>`) into the corresponding filesystem
/// root path when probing local BDMV trees.
#[must_use]
pub fn resolve_local_source_path(device: &str) -> PathBuf {
    let trimmed = device.trim();
    if let Some(letter) = extract_windows_drive_letter(trimmed) {
        let bytes = trimmed.as_bytes();
        let is_bare_drive = matches!(
            bytes,
            [_, b':']
                | [_, b':', b'\\' | b'/']
                | [b'\\', b'\\', b'.', b'\\', _, b':']
                | [b'\\', b'\\', b'.', b'\\', _, b':', b'\\' | b'/']
        );
        if is_bare_drive {
            return PathBuf::from(format!("{}:\\", char::from(letter)));
        }
    }
    #[cfg(target_os = "linux")]
    if trimmed.starts_with("/dev/") {
        if let Some(mount) = linux_mountpoint_for_device(trimmed) {
            return mount;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(registry_id) = parse_macos_ioreg_selector(trimmed) {
            if let Some((_, hw)) = uvrip_scsi::optical_services()
                .into_iter()
                .find(|(id, _)| *id == registry_id)
            {
                if hw.device.starts_with("/dev/") {
                    return uvrip_transport::resolve_macos_mountpoint(&hw.device)
                        .unwrap_or_else(|| PathBuf::from(hw.device));
                }
            }
            return PathBuf::from(trimmed);
        }
        if trimmed.starts_with("/dev/") {
            if let Some(mount) = uvrip_transport::resolve_macos_mountpoint(trimmed) {
                return mount;
            }
        }
    }
    PathBuf::from(trimmed)
}

/// Resolves the `BDMV` directory root when `path` is either `<disc_root>`
/// containing `BDMV/PLAYLIST` or `<disc_root>/BDMV` containing `PLAYLIST`
/// (case-insensitively on case-sensitive filesystems, rejecting symlinks).
#[must_use]
pub fn resolve_bdmv_root(path: &Path) -> Option<PathBuf> {
    if !path.is_dir() {
        return None;
    }
    if let Some(nested) = resolve_child_entry(path, "BDMV", true) {
        if resolve_child_entry(&nested, "PLAYLIST", true).is_some() {
            return Some(nested);
        }
    }
    if resolve_child_entry(path, "PLAYLIST", true).is_some() {
        return Some(path.to_path_buf());
    }
    None
}

/// Returns `true` when `path` points to an existing local BDMV directory
/// containing either `BDMV/PLAYLIST` or `PLAYLIST`.
#[must_use]
pub fn is_bdmv_directory(path: &Path) -> bool {
    resolve_bdmv_root(path).is_some()
}

/// Returns `true` when `path` points to an existing readable UDF optical image file.
#[must_use]
pub fn is_udf_image_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    FileSectorReader::open(path)
        .and_then(UdfVolume::open)
        .is_ok()
}

/// Returns `true` when `path` is either an unencrypted BDMV directory or a UDF image file.
#[must_use]
pub fn is_local_bdmv_source(path: &Path) -> bool {
    is_bdmv_directory(path) || is_udf_image_file(path)
}

/// Sector reader backed by [`ScsiOpticalTransport`] and [`RecoveringReader`].
pub type OpticalTransportSectorReader<T> =
    TransportSectorReader<ScsiOpticalTransport<T>, NoopIntegrityVerifier>;

/// [`UdfBdmvCatalog`] reading optical sectors directly over [`ScsiOpticalTransport`].
pub type OpticalUdfBdmvCatalog<T> = UdfBdmvCatalog<OpticalTransportSectorReader<T>>;

/// UDF 2.50/2.60 image or optical-transport [`BdmvCatalogSource`] backed by [`UdfBdmvSource`].
#[derive(Debug)]
pub struct UdfBdmvCatalog<R: SectorReader = FileSectorReader> {
    inner: UdfBdmvSource<R>,
    image_path: PathBuf,
    disc_label: String,
    bdmt: BdmtMetadata,
    stream_sizes: HashMap<String, u64>,
    disc_files: Vec<(String, u64)>,
    index_bdmv: Option<Vec<u8>>,
    movie_object_bdmv: Option<Vec<u8>>,
    bdj_manifests: Vec<(String, String)>,
    optical_drive_prepared: bool,
}

fn open_udf_reader(path: &Path) -> Result<FileSectorReader, UdfError> {
    #[cfg(target_os = "macos")]
    if path.starts_with("/dev") {
        let device = path.to_string_lossy();
        let (file, sectors) = uvrip_scsi::open_optical_disk(&device)
            .map_err(|source| UdfError::Io { lba: None, source })?;
        return Ok(FileSectorReader::with_sector_count(file, sectors));
    }
    FileSectorReader::open(path)
}

impl UdfBdmvCatalog<FileSectorReader> {
    /// Opens an unencrypted UDF optical image file containing a BDMV tree.
    pub fn open(path: &Path) -> Result<Self, EngineError> {
        Self::open_with_profile(path, None)
    }

    /// Opens a UDF optical image file containing a BDMV tree, optionally
    /// configuring `FileSectorReader` and `UdfBdmvSource` with `read_profile`.
    pub fn open_with_profile(
        path: &Path,
        read_profile: Option<ReadProfile>,
    ) -> Result<Self, EngineError> {
        if path.is_dir() {
            return Err(EngineError::NoDisc(format!(
                "no unencrypted BDMV directory found at {}",
                path.display()
            )));
        }
        let mut reader = open_udf_reader(path).map_err(|err| map_udf_open_error(path, &err))?;
        if let Some(profile) = read_profile {
            reader = reader.with_max_chunk_sectors(profile.chunk_sectors());
        }
        Self::open_with_reader(reader, path, read_profile)
    }
}

impl<R: SectorReader> UdfBdmvCatalog<R> {
    /// Opens a UDF BDMV catalog over an arbitrary [`SectorReader`] (such as
    /// [`FileSectorReader`] or [`TransportSectorReader`]).
    pub fn open_with_reader(
        reader: R,
        source_path: impl Into<PathBuf>,
        read_profile: Option<ReadProfile>,
    ) -> Result<Self, EngineError> {
        let image_path = source_path.into();
        let mut inner = UdfBdmvSource::open(reader).map_err(|err| {
            EngineError::ReadError(format!(
                "failed to parse UDF volume {}: {err}",
                image_path.display()
            ))
        })?;
        if let Some(profile) = read_profile {
            inner = inner.with_read_profile(profile);
        }
        Self::from_udf_source(inner, image_path)
    }

    /// Builds a catalog from an already-opened [`UdfBdmvSource`].
    pub fn from_udf_source(
        mut inner: UdfBdmvSource<R>,
        source_path: impl Into<PathBuf>,
    ) -> Result<Self, EngineError> {
        let image_path = source_path.into();
        let bdmt = read_bdmt_from_udf(&mut inner);
        let raw_label = inner.volume_label();
        let disc_label = bdmt
            .disc_name
            .clone()
            .or_else(|| {
                let trimmed = raw_label.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            })
            .or_else(|| {
                let path_str = image_path.to_string_lossy();
                if is_optical_device_path(&path_str) || path_str.starts_with("/dev/") {
                    return None;
                }
                image_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "UDF_DISC".to_owned());
        let (udf_bdmv_dir, disc_files) =
            collect_udf_bdmv_disc_files(inner.volume_mut()).map_err(|err| {
                EngineError::ReadError(format!(
                    "failed to read UDF BDMV file tree in {}: {err}",
                    image_path.display()
                ))
            })?;
        let mut stream_sizes = HashMap::new();
        for (rel_path, size) in &disc_files {
            let mut parts = rel_path.split('/');
            if let (Some(bdmv), Some(stream), Some(file_name), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            {
                if bdmv.eq_ignore_ascii_case("BDMV")
                    && stream.eq_ignore_ascii_case("STREAM")
                    && Path::new(file_name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("m2ts"))
                {
                    let stem = strip_ext_case_insensitive(file_name, ".m2ts").to_ascii_lowercase();
                    stream_sizes.insert(stem, *size);
                }
            }
        }
        let bdj_manifests = collect_udf_bdj_manifests(inner.volume_mut(), &udf_bdmv_dir);
        let index_bdmv = inner.read_optional_bdmv_file("index.bdmv").ok().flatten();
        let movie_object_bdmv = inner
            .read_optional_bdmv_file("MovieObject.bdmv")
            .ok()
            .flatten();

        Ok(Self {
            inner,
            image_path,
            disc_label,
            bdmt,
            stream_sizes,
            disc_files,
            index_bdmv,
            movie_object_bdmv,
            bdj_manifests,
            optical_drive_prepared: false,
        })
    }

    /// Marks whether optical drive preparation has already been completed before
    /// constructing this catalog.
    #[must_use]
    pub const fn with_optical_drive_prepared(mut self, prepared: bool) -> Self {
        self.optical_drive_prepared = prepared;
        self
    }

    /// Returns the UDF image or device path on disk.
    #[must_use]
    pub fn image_path(&self) -> &Path {
        &self.image_path
    }

    /// Returns a shared reference to the underlying [`UdfBdmvSource`].
    #[must_use]
    pub const fn inner(&self) -> &UdfBdmvSource<R> {
        &self.inner
    }

    /// Consumes this catalog and returns the underlying [`UdfBdmvSource`].
    #[must_use]
    pub fn into_inner(self) -> UdfBdmvSource<R> {
        self.inner
    }
}

/// Opens a [`UdfBdmvCatalog`] backed by a [`ScsiOpticalTransport`] and
/// [`RecoveringReader`] configured from `profile`.
///
/// The returned catalog marks `optical_drive_prepared = true` so
/// [`rip_bdmv_source`] does not re-open the same drive for preparation while
/// the optical transport holds its SCSI handle.
pub fn open_optical_udf_catalog_with_transport<T: ScsiTransport>(
    transport: T,
    device: &str,
    profile: ReadProfile,
) -> Result<OpticalUdfBdmvCatalog<T>, EngineError> {
    let optical = ScsiOpticalTransport::from_transport(transport, profile.command)
        .map_err(|err| map_optical_open_error(device, &err))?;
    open_optical_udf_catalog_from_optical_transport(optical, device, profile, None, true)
}

enum OpticalUdfMedium<T: ScsiTransport> {
    Dvda(Box<UdfDvdaSource<OpticalTransportSectorReader<T>>>),
    Bdmv(Box<OpticalUdfBdmvCatalog<T>>),
}

fn open_optical_udf_medium_from_optical_transport<T: ScsiTransport>(
    optical: ScsiOpticalTransport<T>,
    device: &str,
    profile: ReadProfile,
    cancel: Option<&CancelToken>,
    startup_speed_reset: bool,
) -> Result<OpticalUdfMedium<T>, EngineError> {
    let total_sectors = u64::from(optical.total_sectors());
    let mut reader =
        RecoveringReader::new(optical, NoopIntegrityVerifier, profile.recovery_config())
            .with_disc_sectors(total_sectors);
    if startup_speed_reset {
        reader = reader.with_startup_speed_reset();
    }
    if let Some(cancel) = cancel {
        reader = reader.with_cancel_flag(CancelFlag::from_arc(cancel.clone_atomic()));
    }
    let sector_reader = TransportSectorReader::new(reader, Some(total_sectors));
    let volume = UdfVolume::open(sector_reader).map_err(|err| {
        EngineError::ReadError(format!("failed to parse UDF volume {device}: {err}"))
    })?;
    let dvda = UdfDvdaSource::new(volume);
    if dvda.has_audio_ts() {
        return Ok(OpticalUdfMedium::Dvda(Box::new(dvda)));
    }
    let bdmv_source = UdfBdmvSource::new(dvda.into_volume()).with_read_profile(profile);
    let catalog = UdfBdmvCatalog::from_udf_source(bdmv_source, PathBuf::from(device))?
        .with_optical_drive_prepared(true);
    Ok(OpticalUdfMedium::Bdmv(Box::new(catalog)))
}

/// `cancel` lets a cancelled rip stop read retries, which can run for minutes.
fn open_optical_udf_catalog_from_optical_transport<T: ScsiTransport>(
    optical: ScsiOpticalTransport<T>,
    device: &str,
    profile: ReadProfile,
    cancel: Option<&CancelToken>,
    startup_speed_reset: bool,
) -> Result<OpticalUdfBdmvCatalog<T>, EngineError> {
    let total_sectors = u64::from(optical.total_sectors());
    let mut reader =
        RecoveringReader::new(optical, NoopIntegrityVerifier, profile.recovery_config())
            .with_disc_sectors(total_sectors);
    if startup_speed_reset {
        reader = reader.with_startup_speed_reset();
    }
    if let Some(cancel) = cancel {
        reader = reader.with_cancel_flag(CancelFlag::from_arc(cancel.clone_atomic()));
    }
    let sector_reader = TransportSectorReader::new(reader, Some(total_sectors));
    Ok(
        UdfBdmvCatalog::open_with_reader(sector_reader, PathBuf::from(device), Some(profile))?
            .with_optical_drive_prepared(true),
    )
}

impl<R: SectorReader> BdmvSource for UdfBdmvCatalog<R> {
    fn read_mpls(&self, playlist_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.inner.read_mpls(playlist_name)
    }

    fn read_clpi(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.inner.read_clpi(clip_name)
    }

    fn read_m2ts(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.inner.read_m2ts(clip_name)
    }

    fn stream_m2ts(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        self.inner.stream_m2ts(clip_name, on_chunk)
    }
}

impl<R: SectorReader> BdmvCatalogSource for UdfBdmvCatalog<R> {
    fn supports_disc_key_context(&self) -> bool {
        true
    }

    fn open_disc_key_context(&self) -> Result<Option<DiscKeyContext>, EngineError> {
        let meta = match self.inner.read_aacs_metadata() {
            Ok(Some(meta)) => meta,
            Ok(None) | Err(UdfError::FileNotFound(_)) => return Ok(None),
            Err(err) => {
                return Err(EngineError::ReadError(format!(
                    "failed to read UDF AACS metadata in {}: {err}",
                    self.image_path.display()
                )));
            }
        };
        match DiscKeyContext::from_media_bytes(
            meta.unit_key_ro,
            meta.mkb_header,
            meta.mkb_len,
            meta.has_bd_plus,
            None,
        ) {
            Ok(context) => Ok(Some(context)),
            Err(err) if err.code == "unsupported_protection" => Err(key_error(err)),
            Err(_) => Ok(None),
        }
    }

    fn disc_label(&self) -> String {
        self.disc_label.clone()
    }

    fn list_playlists(&self) -> Result<Vec<String>, EngineError> {
        self.inner.list_bdmv_playlists().map_err(|err| {
            EngineError::ReadError(format!(
                "failed to list UDF BDMV playlists in {}: {err}",
                self.image_path.display()
            ))
        })
    }

    fn m2ts_size(&self, clip_name: &str) -> Option<u64> {
        let stem = strip_ext_case_insensitive(clip_name, ".m2ts").to_ascii_lowercase();
        self.stream_sizes.get(&stem).copied()
    }

    fn disc_files(&self) -> Vec<(String, u64)> {
        self.disc_files.clone()
    }

    fn read_index_bdmv(&self) -> Option<Vec<u8>> {
        self.index_bdmv.clone()
    }

    fn read_movie_object_bdmv(&self) -> Option<Vec<u8>> {
        self.movie_object_bdmv.clone()
    }

    fn read_bdj_manifests(&self) -> Vec<(String, String)> {
        self.bdj_manifests.clone()
    }

    fn bdmt_metadata(&self) -> BdmtMetadata {
        self.bdmt.clone()
    }

    fn optical_drive_prepared(&self) -> bool {
        self.optical_drive_prepared
    }

    fn supports_reread_hook(&self) -> bool {
        true
    }

    fn stream_m2ts_with_reread(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
        on_reread: &mut ChunkRereadCallback<'_>,
    ) -> Result<(), PipelineError> {
        self.inner
            .stream_m2ts_with_reread(clip_name, on_chunk, on_reread)
    }
}

/// Filesystem [`BdmvCatalogSource`] backed by [`DirBdmvSource`].
#[derive(Debug, Clone)]
pub struct DirBdmvCatalog {
    bdmv_root: PathBuf,
    inner: DirBdmvSource,
    fallback_drive: Option<RipDrive>,
    disc_label: String,
    bdmt: BdmtMetadata,
}

impl DirBdmvCatalog {
    /// Opens an unencrypted BDMV directory (either `<disc_root>` or `<disc_root>/BDMV`).
    pub fn open(path: &Path) -> Result<Self, EngineError> {
        let bdmv_root = resolve_bdmv_root(path).ok_or_else(|| {
            EngineError::NoDisc(format!(
                "no unencrypted BDMV directory found at {}",
                path.display()
            ))
        })?;
        let bdmt = read_bdmt_from_dir(&bdmv_root);
        let disc_label = bdmt
            .disc_name
            .clone()
            .or_else(|| volume_label_for_path(&path.to_string_lossy()))
            .or_else(|| volume_label_for_path(&bdmv_root.to_string_lossy()))
            .unwrap_or_else(|| infer_disc_label(&bdmv_root));
        let inner = DirBdmvSource::new(path);
        Ok(Self {
            bdmv_root,
            inner,
            fallback_drive: None,
            disc_label,
            bdmt,
        })
    }

    /// Returns the resolved `BDMV` root path on disk.
    #[must_use]
    pub fn bdmv_root(&self) -> &Path {
        &self.bdmv_root
    }

    fn read_optional_file(&self, candidates: &[&str]) -> Option<Vec<u8>> {
        for name in candidates {
            let Some(candidate) = resolve_child_entry(&self.bdmv_root, name, false) else {
                continue;
            };
            if let Ok(bytes) = fs::read(&candidate) {
                return Some(bytes);
            }
        }
        None
    }
}

impl BdmvSource for DirBdmvCatalog {
    fn read_mpls(&self, playlist_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.inner.read_mpls(playlist_name)
    }

    fn read_clpi(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.inner.read_clpi(clip_name)
    }

    fn read_m2ts(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.inner.read_m2ts(clip_name)
    }

    fn stream_m2ts(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        self.inner.stream_m2ts(clip_name, on_chunk)
    }
}

impl BdmvCatalogSource for DirBdmvCatalog {
    fn mounted_drive_recovery(&self, cancel: &CancelToken) -> Option<DriveRecovery> {
        self.fallback_drive
            .clone()
            .map(|drive| drive_recovery(drive, cancel.clone()))
    }

    fn mounted_bdmv_root(&self) -> Option<&Path> {
        Some(self.bdmv_root())
    }

    fn open_disc_key_context(&self) -> Result<Option<DiscKeyContext>, EngineError> {
        match DiscKeyContext::open(&self.bdmv_root, None) {
            Ok(context) => Ok(Some(context)),
            Err(err) if err.code == "unsupported_protection" => Err(key_error(err)),
            Err(_) => Ok(None),
        }
    }

    fn disc_label(&self) -> String {
        self.disc_label.clone()
    }

    fn list_playlists(&self) -> Result<Vec<String>, EngineError> {
        let playlist_dir = resolve_child_entry(&self.bdmv_root, "PLAYLIST", true)
            .unwrap_or_else(|| self.bdmv_root.join("PLAYLIST"));
        let entries = fs::read_dir(&playlist_dir).map_err(|err| {
            map_read_io_error(
                &format!(
                    "failed to read playlist directory {}",
                    playlist_dir.display()
                ),
                &err,
            )
        })?;

        let mut playlists = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                map_read_io_error(
                    &format!(
                        "failed to inspect playlist entry in {}",
                        playlist_dir.display()
                    ),
                    &err,
                )
            })?;
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_file() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if Path::new(name_str)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("mpls"))
            {
                let canonical = normalize_playlist_name(name_str)
                    .unwrap_or_else(|| name_str.to_ascii_lowercase());
                playlists.push(canonical);
            }
        }

        playlists.sort();
        playlists.dedup();
        Ok(playlists)
    }

    fn m2ts_size(&self, clip_name: &str) -> Option<u64> {
        let stem = strip_ext_case_insensitive(clip_name, ".m2ts");
        let stream_dir = resolve_child_entry(&self.bdmv_root, "STREAM", true)?;
        let path = resolve_child_entry(&stream_dir, &format!("{stem}.m2ts"), false)?;
        let meta = fs::metadata(&path).ok()?;
        meta.is_file().then_some(meta.len())
    }

    fn disc_files(&self) -> Vec<(String, u64)> {
        let mut files = Vec::new();
        walk_disc_files(&self.bdmv_root, "BDMV", 0, &mut files);
        files.sort_by(|a, b| a.0.cmp(&b.0));
        files
    }

    fn read_index_bdmv(&self) -> Option<Vec<u8>> {
        self.read_optional_file(&["index.bdmv", "INDEX.BDMV", "index.bdm", "INDEX.BDM"])
    }

    fn read_movie_object_bdmv(&self) -> Option<Vec<u8>> {
        self.read_optional_file(&[
            "MovieObject.bdmv",
            "MOVIEOBJECT.BDMV",
            "MovieObject.bdm",
            "MOVIEOBJECT.BDM",
        ])
    }

    fn read_bdj_manifests(&self) -> Vec<(String, String)> {
        let mut manifests = Vec::new();
        for subdir in ["JAR", "BDJO", "META"] {
            if let Some(root) = resolve_child_entry(&self.bdmv_root, subdir, true) {
                let prefix = format!("BDMV/{subdir}");
                walk_bdj_manifests(&root, &prefix, 0, &mut manifests);
            }
        }
        manifests.sort_by(|a, b| a.0.cmp(&b.0));
        manifests
    }

    fn bdmt_metadata(&self) -> BdmtMetadata {
        self.bdmt.clone()
    }
}

/// Scans a BDMV source, resolving playlists via
/// `uvrip_playlist::resolve_playlists` and returning sorted `TitleInfo`
/// entries with recommended selection populated.
pub fn scan_bdmv_source<S: BdmvCatalogSource>(
    source: &S,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<Vec<TitleInfo>, EngineError> {
    scan_bdmv_source_with_observer(source, cancel, on_progress, &mut |_, _, _| {})
}

struct DetailedScan {
    titles: Vec<TitleInfo>,
    disc_type: Option<DiscType>,
    album: Option<AlbumInfo>,
}

fn scan_bdmv_source_with_observer<S: BdmvCatalogSource>(
    source: &S,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    observe_title: &mut dyn FnMut(&TitleInfo, &[u8], &MplsPlaylist),
) -> Result<Vec<TitleInfo>, EngineError> {
    scan_bdmv_source_detailed(source, cancel, on_progress, observe_title).map(|scan| scan.titles)
}

fn scan_bdmv_source_detailed<S: BdmvCatalogSource>(
    source: &S,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    observe_title: &mut dyn FnMut(&TitleInfo, &[u8], &MplsPlaylist),
) -> Result<DetailedScan, EngineError> {
    const EPISODE_FLOOR: u64 = 18 * 60;

    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    on_progress(ProgressFrame::new(0.0, "Scanning BDMV playlists"))?;

    let mut parsed_playlists: Vec<MplsPlaylist> = Vec::new();
    let mut titles = enumerate_bdmv_titles(source, cancel, &mut |title, bytes, playlist| {
        parsed_playlists.push(playlist.clone());
        observe_title(title, bytes, playlist);
    })?;
    if titles.is_empty() {
        return Err(EngineError::NoDisc(format!(
            "no usable BDMV playlists found in {}",
            source.disc_label()
        )));
    }
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    on_progress(ProgressFrame::new(0.5, "Resolving playlists"))?;

    let disc_files = source.disc_files();
    let file_refs: Vec<(&str, u64)> = disc_files
        .iter()
        .map(|(path, size)| (path.as_str(), *size))
        .collect();
    let content_hash = (!file_refs.is_empty()).then(|| thediscdb_content_hash(&file_refs));
    let matrix256_hash = (!file_refs.is_empty()).then(|| matrix256(&file_refs));

    let index_bdmv = source.read_index_bdmv();
    let movie_object_bdmv = source.read_movie_object_bdmv();
    let bdj_manifests = source.read_bdj_manifests();
    let bdmt = source.bdmt_metadata();
    let disc_label = source.disc_label();

    let summaries: Vec<audio::ScannedPlaylistSummary<'_>> = titles
        .iter()
        .zip(parsed_playlists.iter())
        .map(|(title, playlist)| audio::ScannedPlaylistSummary { title, playlist })
        .collect();
    let disc_type = audio::classify_bd_audio_disc(&summaries, &disc_label, &bdmt, &bdj_manifests);
    let album = if disc_type == Some(DiscType::BdAudio) {
        Some(audio::build_album_info(
            &summaries,
            &disc_label,
            &bdmt,
            &bdj_manifests,
        ))
    } else {
        None
    };

    // FirstPlayback may only lead to a studio logo. Apply the smart selector's
    // episode floor for ranking when longer material exists, keeping all titles visible.
    // On Pure Audio Blu-ray discs, relax the floor so short albums and mixes stay selectable.
    let min_seconds = if disc_type == Some(DiscType::BdAudio) {
        0
    } else if titles.iter().any(|t| t.duration_seconds >= EPISODE_FLOOR) {
        EPISODE_FLOOR
    } else {
        0
    };
    let report = resolve_playlists(&PlaylistResolutionInput {
        titles: titles.clone(),
        min_seconds,
        mode: RipMode::Smart,
        media_type: None,
        disc_files,
        content_hash,
        matrix256: matrix256_hash,
        disc_db: None,
        cross_validation: CrossValidationConfig::default(),
        index_bdmv: index_bdmv.as_deref(),
        movie_object_bdmv: movie_object_bdmv.as_deref(),
        hdmv_config: HdmvVmConfig::default(),
        bdj_manifests,
    });

    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    match &report.outcome {
        ResolutionOutcome::Resolved { selected, .. } => {
            let selected_indices: HashSet<u32> = selected.iter().map(|t| t.index).collect();
            for title in &mut titles {
                title.selected = selected_indices.contains(&title.index);
            }
        }
        ResolutionOutcome::Ambiguous { .. } => {
            // Fail closed on unresolved Screen Pass / RND-tainted decoys:
            // return all scanned titles without pre-selecting an unverified decoy.
            for title in &mut titles {
                title.selected = false;
            }
        }
    }

    apply_scan_title_labels(
        &mut titles,
        &report,
        &bdmt,
        &disc_label,
        index_bdmv.as_deref(),
        movie_object_bdmv.as_deref(),
    );

    on_progress(ProgressFrame::new(1.0, "Scan complete"))?;
    Ok(DetailedScan {
        titles,
        disc_type,
        album,
    })
}

fn apply_scan_title_labels(
    titles: &mut [TitleInfo],
    report: &uvrip_playlist::ResolutionReport,
    bdmt: &BdmtMetadata,
    disc_label: &str,
    index_bdmv: Option<&[u8]>,
    movie_object_bdmv: Option<&[u8]>,
) {
    let toc_playlist_names =
        map_bdmt_titles_to_playlists(&bdmt.title_names, index_bdmv, movie_object_bdmv);
    let selected_count = titles.iter().filter(|t| t.selected).count();
    let total_count = titles.len();

    for title in titles {
        if let Some(verified) = report.label_for_playlist(&title.playlist) {
            if !verified.name.trim().is_empty() {
                title.name.clone_from(&verified.name);
                continue;
            }
        }
        if let Some(toc_name) = toc_playlist_names.get(&title.playlist) {
            if !toc_name.trim().is_empty() {
                title.name = format_toc_title_name(disc_label, toc_name);
                continue;
            }
        }
        if selected_count == 1 && title.selected {
            title.name = if total_count == 1 {
                disc_label.to_owned()
            } else {
                format!("{disc_label} — Main Feature")
            };
        }
    }
}

/// Rips a single title from a BDMV source into
/// `<output_dir>/title_<idx:02>.mkv` (or audio outputs when audio-only flags are set),
/// staging atomically through [`PartialFileGuard`] under [`RipCoordinator`] lease,
/// real OS storage preflight, and slot accounting.
pub fn rip_bdmv_source<S: BdmvCatalogSource>(
    source: &S,
    drive_key: DriveKey,
    request: &RipRequest,
    coordinator: &RipCoordinator,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<PathBuf, EngineError> {
    rip_bdmv_source_detailed(source, drive_key, request, coordinator, cancel, on_progress)
        .map(|output| output.path)
}

/// Like [`rip_bdmv_source`], returning full per-track audio extraction metadata
/// (output paths, SHA-256 hashes, DR14/LUFS measurements, and `dr.txt` path) when applicable.
pub fn rip_bdmv_source_detailed<S: BdmvCatalogSource>(
    source: &S,
    drive_key: DriveKey,
    request: &RipRequest,
    coordinator: &RipCoordinator,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    let (mut config, resolved_scratch) = RipStorageConfig::production(&request.output_dir);
    config.scratch_dir = resolved_scratch.as_deref();
    rip_bdmv_source_with_storage_detailed(
        source,
        drive_key,
        request,
        coordinator,
        &config,
        cancel,
        on_progress,
    )
}

/// Same as [`rip_bdmv_source`] with an explicit destination-mount free-space
/// budget (`available_bytes`).
pub fn rip_bdmv_source_with_budget<S: BdmvCatalogSource>(
    source: &S,
    drive_key: DriveKey,
    request: &RipRequest,
    coordinator: &RipCoordinator,
    available_bytes: u64,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<PathBuf, EngineError> {
    let mount_key = uvrip_transport::probe_filesystem_space(&request.output_dir).map_or_else(
        |_| request.output_dir.to_string_lossy().into_owned(),
        |s| s.mount_key,
    );
    let pid = std::process::id();
    let temp_ledger_dir = std::env::temp_dir().join(format!("uvrip-budget-ledger-{pid}"));
    let config = RipStorageConfig {
        scratch_dir: Some(&request.output_dir),
        ledger: SpaceLedger::in_dir(temp_ledger_dir),
        output_override: Some(FilesystemSpace {
            mount_key: mount_key.clone(),
            available_bytes,
        }),
        scratch_override: Some(FilesystemSpace {
            mount_key,
            available_bytes,
        }),
        publication_override: Some(PublicationMode::AtomicZeroCopy),
    };
    rip_bdmv_source_with_storage(
        source,
        drive_key,
        request,
        coordinator,
        &config,
        cancel,
        on_progress,
    )
}

pub(crate) fn rip_bdmv_source_with_storage<S: BdmvCatalogSource>(
    source: &S,
    drive_key: DriveKey,
    request: &RipRequest,
    coordinator: &RipCoordinator,
    storage_config: &RipStorageConfig<'_>,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<PathBuf, EngineError> {
    rip_bdmv_source_with_storage_detailed(
        source,
        drive_key,
        request,
        coordinator,
        storage_config,
        cancel,
        on_progress,
    )
    .map(|output| output.path)
}

pub(crate) fn rip_bdmv_source_with_storage_detailed<S: BdmvCatalogSource>(
    source: &S,
    drive_key: DriveKey,
    request: &RipRequest,
    coordinator: &RipCoordinator,
    storage_config: &RipStorageConfig<'_>,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    let started = Instant::now();
    event!(
        Level::Info,
        "rip_started",
        format!(
            "Rip of title {} from {} ({})",
            request.title_index,
            request.device,
            source.disc_label()
        ),
        device = request.device.as_str(),
        disc = source.disc_label(),
        title_index = request.title_index,
        output_dir = request.output_dir.display().to_string(),
        mounted = source.mounted_bdmv_root().is_some(),
        video_mode = request.video_mode.as_str(),
        split_chapters = request.split_chapters,
        engine_version = env!("CARGO_PKG_VERSION"),
        os = std::env::consts::OS,
    );
    let result = rip_title(
        source,
        drive_key,
        request,
        coordinator,
        storage_config,
        cancel,
        on_progress,
    );
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match &result {
        Ok(output) => {
            let output_bytes = if output.outputs.is_empty() {
                fs::metadata(&output.path).map_or(0, |meta| meta.len())
            } else {
                let tracks_bytes: u64 = output
                    .outputs
                    .iter()
                    .map(|entry| fs::metadata(&entry.path).map_or(0, |meta| meta.len()))
                    .sum();
                let dr_bytes = output
                    .dr_report_path
                    .as_ref()
                    .map_or(0, |path| fs::metadata(path).map_or(0, |meta| meta.len()));
                tracks_bytes.saturating_add(dr_bytes)
            };
            event!(
                Level::Info,
                "rip_finished",
                format!("Saved {}", output.path.display()),
                path = output.path.display().to_string(),
                output_bytes = output_bytes,
                output_tracks = output.outputs.len(),
                elapsed_ms = elapsed_ms,
            );
        }
        Err(EngineError::Cancelled) => event!(
            Level::Info,
            "rip_cancelled",
            "The rip was cancelled",
            elapsed_ms = elapsed_ms,
        ),
        Err(error) => event!(
            Level::Error,
            "rip_failed",
            format!("Rip failed [{}]: {error}", error.error_code()),
            code = error.error_code(),
            exit_code = i64::from(error.exit_code()),
            elapsed_ms = elapsed_ms,
        ),
    }
    result
}

#[allow(clippy::too_many_lines)]
fn rip_title<S: BdmvCatalogSource>(
    source: &S,
    drive_key: DriveKey,
    request: &RipRequest,
    coordinator: &RipCoordinator,
    storage_config: &RipStorageConfig<'_>,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    on_progress(ProgressFrame::new(0.0, "Opening BDMV playlist"))?;

    let lookup_started = Instant::now();
    let (target, raw_el_scratch_bytes) = select_rip_title(source, request, cancel)?;
    let lookup_ms = lookup_started.elapsed().as_millis() as u64;
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let audio_only = request.video_mode == VideoMode::None;
    let use_audio_extractor = audio::should_use_audio_extractor(request);
    let el_scratch_bytes = if audio_only { 0 } else { raw_el_scratch_bytes };

    let final_path = if use_audio_extractor {
        let format = audio::extract_format_for_request(request)?;
        request.output_dir.join(format!(
            "title_{:02}.{}",
            request.title_index,
            format.extension()
        ))
    } else {
        let ext = if audio_only { "mka" } else { "mkv" };
        let path = request
            .output_dir
            .join(format!("title_{:02}.{ext}", request.title_index));
        ensure_output_absent(&path)?;
        path
    };

    event!(
        Level::Info,
        "title_selected",
        format!(
            "Title {} is playlist {} ({} bytes, {}s)",
            target.index, target.playlist, target.size_bytes, target.duration_seconds
        ),
        title_index = target.index,
        reused_scan = request.playlist.is_some(),
        lookup_ms = lookup_ms,
        playlist = target.playlist.as_str(),
        title_bytes = target.size_bytes,
        duration_seconds = target.duration_seconds,
        chapters = target.chapters,
        segments = target
            .segment_map
            .split(',')
            .filter(|part| !part.is_empty())
            .count(),
        scratch_bytes = el_scratch_bytes,
    );
    let job_guard = prepare_rip_storage(
        coordinator,
        drive_key,
        target.size_bytes,
        el_scratch_bytes,
        &request.output_dir,
        &final_path,
        storage_config,
    )?;

    if cancel.is_cancelled() || job_guard.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    let open_source = || RipSource::open(source, &target.playlist, request, cancel, &job_guard);
    #[cfg(target_os = "macos")]
    let mut rip_source =
        macos::open_mounted(source.mounted_bdmv_root(), request, cancel, open_source)?;
    #[cfg(not(target_os = "macos"))]
    let mut rip_source = open_source()?;
    if let Some(recovery) = mounted_rip_recovery(
        source,
        &request.device,
        rip_source.has_disc_context(),
        cancel,
        on_progress,
    )? {
        rip_source.set_drive_recovery(recovery);
    }

    let total_stream_bytes = estimate_playlist_stream_bytes(
        source,
        rip_source.playlist_bytes(),
        el_scratch_bytes,
        target.size_bytes,
    );

    if use_audio_extractor {
        let format = audio::extract_format_for_request(request)?;
        return audio::rip_with_audio_extractor(
            source,
            &rip_source,
            &target,
            request,
            format,
            total_stream_bytes,
            on_progress,
        );
    }

    // Resolved before the staging file exists so a bad track choice leaves nothing behind.
    let retained_pids = retained_stream_pids(rip_source.playlist_bytes(), request)?;

    let mut mux_options = MuxPipelineOptions {
        retained_pids,
        include_video: !audio_only,
        ..MuxPipelineOptions::default()
    };
    if audio_only || request.album_title.is_some() || request.artist.is_some() {
        let (track_tags, _) = audio::resolve_album_metadata(source, request, None, true);
        mux_options.title = track_tags
            .title
            .clone()
            .or_else(|| track_tags.album.clone());
        mux_options.tags = uvrip_bdmv_mux::ebml::tags_from_track_tags(&track_tags);
    }

    let mut partial = PartialFileGuard::create(&final_path).map_err(|err| {
        map_output_io_error(
            &format!(
                "failed to create staging file {}.partial",
                final_path.display()
            ),
            &err,
        )
    })?;

    event!(
        Level::Info,
        "mux_started",
        format!("Reading {total_stream_bytes} bytes of stream data"),
        stream_bytes = total_stream_bytes,
        staging_file = format!("{}.partial", final_path.display()),
        uses_scratch = el_scratch_bytes > 0,
        decrypting = rip_source.is_decrypting(),
        include_video = mux_options.include_video,
    );
    let started_at = Instant::now();
    let mut tracker = RipProgressTracker::new(total_stream_bytes);
    mux_rip_playlist(
        &rip_source,
        &target.playlist,
        partial.file_mut(),
        &mux_options,
        storage_config.scratch_dir.filter(|_| el_scratch_bytes > 0),
        started_at,
        &mut tracker,
        on_progress,
    )?;
    if !tracker.finalizing_emitted() {
        on_progress(tracker.finalizing_frame(rip_source.bytes_read(), started_at.elapsed()))?;
    }
    let mux_elapsed = started_at.elapsed();
    event!(
        Level::Info,
        "mux_finished",
        format!(
            "Read {} bytes in {:.1}s",
            rip_source.bytes_read(),
            mux_elapsed.as_secs_f64()
        ),
        bytes_read = rip_source.bytes_read(),
        expected_bytes = total_stream_bytes,
        elapsed_ms = mux_elapsed.as_millis() as u64,
        average_bytes_per_sec = round_positive_u64(
            rip_source.bytes_read() as f64 / mux_elapsed.as_secs_f64().max(0.001)
        )
        .unwrap_or(0),
    );
    rip_source.verify_current()?;
    if rip_source.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let committed = partial.commit_new().map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            existing_output(&final_path)
        } else {
            map_output_io_error(
                &format!("failed to finalize Matroska {}", final_path.display()),
                &err,
            )
        }
    })?;

    on_progress(tracker.complete_frame(rip_source.bytes_read(), started_at.elapsed()))?;
    Ok(RipOutput::from_path(committed))
}

fn ensure_output_absent(final_path: &Path) -> Result<(), EngineError> {
    match fs::symlink_metadata(final_path) {
        Ok(_) => Err(existing_output(final_path)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(map_output_io_error("failed to inspect output path", &error)),
    }
}

fn resolve_optical_device_for_rip(device: &str) -> Option<String> {
    let trimmed = device.trim();
    if is_optical_device_path(trimmed) {
        return Some(trimmed.to_owned());
    }
    #[cfg(target_os = "linux")]
    {
        if trimmed.starts_with("/dev/") {
            return fs::canonicalize(trimmed)
                .is_ok_and(|target| is_linux_optical_device_node(&target))
                .then(|| trimmed.to_owned());
        }
        linux_optical_device_for_mount_path(Path::new(trimmed))
    }
    #[cfg(target_os = "macos")]
    {
        // Resolve before exclusive access unmounts the volume. Reopens must
        // use the whole disk, and an image file must stay a file source.
        if is_bdmv_directory(Path::new(trimmed)) {
            return uvrip_scsi::optical_disk(trimmed).ok().flatten();
        }
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Selects the effective direct optical read profile for `LocalBdmvBackend::rip`.
///
/// Explicit `--read-profile` / `UVRIP_READ_PROFILE` always wins. Otherwise:
/// - On macOS, unmounted optical devices and mounted protected (AACS) optical
///   discs route automatically into `macos::rip` with `ReadProfile::STANDARD` so
///   drive preparation runs before reads (matching Windows); unencrypted mounted
///   BDMV directories stay on fast mounted reads without unmounting.
/// - On Linux, unmounted optical devices (`/dev/srN` or any `/dev/sgN`) route
///   automatically into `ReadProfile::STANDARD` so drive-init runs before reading
///   UDF/streams and `RecoveringReader` is attached.
fn default_optical_rip_profile(
    target_os: &str,
    path: &Path,
    optical_device: Option<&str>,
    explicit_profile: Option<ReadProfile>,
    is_protected_mounted: impl FnOnce() -> Result<bool, EngineError>,
) -> Result<Option<ReadProfile>, EngineError> {
    if explicit_profile.is_some() {
        return Ok(explicit_profile);
    }
    if optical_device.is_none() {
        return Ok(None);
    }
    match target_os {
        "macos" => {
            if !is_bdmv_directory(path) || is_protected_mounted()? {
                Ok(Some(ReadProfile::STANDARD))
            } else {
                Ok(None)
            }
        }
        "linux" => {
            if is_bdmv_directory(path) {
                Ok(None)
            } else {
                Ok(Some(ReadProfile::STANDARD))
            }
        }
        _ => Ok(None),
    }
}

/// The optical drive a rip reads from, and whether the rip prepared it
/// (including whether Pioneer read setup already managed its speed/Quiet mode).
#[derive(Debug, Clone)]
struct RipDrive {
    device: String,
    prepared: bool,
    manages_speed: bool,
}

impl RipDrive {
    const fn manages_speed(&self) -> bool {
        self.prepared && self.manages_speed
    }
}

fn mounted_rip_recovery(
    source: &impl BdmvCatalogSource,
    device: &str,
    has_disc_context: bool,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<Option<DriveRecovery>, EngineError> {
    if !has_disc_context || source.optical_drive_prepared() {
        return Ok(None);
    }
    if let Some(recovery) = source.mounted_drive_recovery(cancel) {
        return Ok(Some(recovery));
    }
    // An exclusive Mac session would unmount the filesystem being read.
    // Direct reads perform setup before opening the SCSI sector reader.
    if cfg!(target_os = "macos") {
        return Ok(None);
    }
    let drive = maybe_prepare_optical_drive_at(device, true, 0.005, cancel, on_progress)?;
    Ok(drive.map(|drive| drive_recovery(drive, cancel.clone())))
}

fn maybe_prepare_optical_drive_at(
    device: &str,
    has_disc_context: bool,
    progress_fraction: f64,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<Option<RipDrive>, EngineError> {
    if !has_disc_context {
        return Ok(None);
    }
    if let Some(optical_device) = resolve_optical_device_for_rip(device) {
        prepare_with_progress(&optical_device, progress_fraction, on_progress, || {
            crate::drive_commands::prepare_optical_drive_for_rip(&optical_device, cancel)
        })
        .map(Some)
    } else {
        event!(
            Level::Debug,
            "drive_prepare_not_applicable",
            "The source is not an optical device path, so no drive preparation ran",
            device = device,
        );
        Ok(None)
    }
}

fn prepare_with_progress(
    optical_device: &str,
    progress_fraction: f64,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    prepare: impl FnOnce() -> Result<DrivePreparation, EngineError>,
) -> Result<RipDrive, EngineError> {
    on_progress(ProgressFrame::new(
        progress_fraction,
        "Preparing optical drive",
    ))?;
    let started = Instant::now();
    let outcome = prepare();
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match &outcome {
        Ok(prep) if prep.is_prepared() => event!(
            Level::Info,
            "drive_prepared",
            format!("Prepared {optical_device} for protected reads"),
            device = optical_device,
            elapsed_ms = elapsed_ms,
        ),
        // Reads go ahead with the drive in whatever state it was already in.
        Ok(_) => event!(
            Level::Warn,
            "drive_prepare_skipped",
            format!(
                "{optical_device} was not prepared: no matching drive profile, or \
                     direct drive access is unavailable"
            ),
            device = optical_device,
            elapsed_ms = elapsed_ms,
        ),
        Err(EngineError::Cancelled) => {}
        Err(error) => event!(
            Level::Error,
            "drive_prepare_failed",
            format!("Preparing {optical_device} failed: {error}"),
            device = optical_device,
            code = error.error_code(),
            elapsed_ms = elapsed_ms,
        ),
    }
    let preparation = outcome?;
    Ok(RipDrive {
        device: optical_device.to_owned(),
        prepared: preparation.is_prepared(),
        manages_speed: preparation.manages_speed(),
    })
}

/// Verify a host's saved selection and report whether this disc needs setup.
fn checked_disc_context(
    source: &impl BdmvCatalogSource,
    request: &RipRequest,
    cancel: &CancelToken,
) -> Result<bool, EngineError> {
    let context = source.open_disc_key_context()?;
    if let Some(name) = request.playlist.as_deref() {
        let bytes = read_selected_playlist(source, request, name, cancel)?;
        let current = selection_id(name, &bytes, context.as_ref());
        if request.expected_selection.as_ref() != Some(&current) {
            return Err(key_error(crate::rip_source::STALE_SELECTION));
        }
    }
    Ok(context.is_some())
}

/// A drive can return with the same model and capacity but a different disc.
/// Use a fresh UDF view so no cached playlist survives the interruption.
fn verify_reconnected_disc<T: ScsiTransport>(
    probe: ScsiOpticalTransport<T>,
    device: &str,
    request: &RipRequest,
    cancel: &CancelToken,
) -> Result<(), EngineError> {
    let sectors = u64::from(probe.total_sectors());
    let config = RecoveryConfig {
        max_retries: 0,
        max_resets: 0,
        ..RecoveryConfig::default()
    };
    let reader = RecoveringReader::new(probe, NoopIntegrityVerifier, config)
        .with_cancel_flag(CancelFlag::from_arc(cancel.clone_atomic()));
    let catalog = UdfBdmvCatalog::open_with_reader(
        TransportSectorReader::new(reader, Some(sectors)),
        device,
        None,
    )?;
    checked_disc_context(&catalog, request, cancel).map(|_| ())
}

#[cfg(any(not(target_os = "macos"), test))]
fn with_optical_recovery<T: ScsiTransport + 'static>(
    optical: ScsiOpticalTransport<T>,
    device: &str,
    drive: Option<RipDrive>,
    request: &RipRequest,
    cancel: &CancelToken,
) -> ScsiOpticalTransport<T> {
    let original = (optical.inquiry_identity(), optical.total_sectors());
    let command = optical.command();
    let device = device.to_owned();
    let cancel = cancel.clone();
    let request = request.clone();
    let recovery = drive.map(|drive| drive_recovery(drive, cancel.clone()));
    optical.with_before_reopen(move || {
        recover_optical_session(
            &device,
            &cancel,
            original,
            || recovery.as_ref().map_or(Ok(()), |restore| restore()),
            || {
                let probe = ScsiOpticalTransport::open(&device, command)?;
                let current = (probe.inquiry_identity(), probe.total_sectors());
                if current == original && request.playlist.is_some() {
                    verify_reconnected_disc(probe, &device, &request, &cancel)
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                }
                Ok(current)
            },
            Duration::from_secs(120),
            Duration::from_secs(2),
        )
    })
}

/// Poll readiness with the old handle released. Drop the probe before setup
/// and never retry a setup operation that has already started.
#[cfg(any(not(target_os = "macos"), test))]
fn recover_optical_session(
    device: &str,
    cancel: &CancelToken,
    original: ([u8; 28], u32),
    recover: impl FnOnce() -> io::Result<()>,
    mut probe: impl FnMut() -> io::Result<([u8; 28], u32)>,
    window: Duration,
    interval: Duration,
) -> io::Result<()> {
    let started = Instant::now();
    let mut waiting = false;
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
                format!("{device} did not return in time"),
            ));
        }
        Ok(())
    };
    loop {
        check_wait()?;
        let result = probe();
        check_wait()?;
        match result {
            Ok(current) if current != original => {
                return Err(io::Error::other(format!(
                    "Drive identity or disc capacity changed on {device}"
                )));
            }
            Ok(_) => return recover(),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::PermissionDenied
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::InvalidData
                ) =>
            {
                return Err(err)
            }
            Err(err) if !waiting => {
                waiting = true;
                event!(
                    Level::Warn,
                    "drive_lost",
                    format!(
                        "Waiting up to {} seconds for {device} to answer again ({err})",
                        window.as_secs()
                    ),
                    device = device,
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

/// Lets clip reads wait for a drive that stopped answering mid-rip. A reset can
/// clear what preparing the drive set up, so a drive the rip prepared is checked
/// and re-prepared only as needed before reads go on.
fn drive_recovery(drive: RipDrive, cancel: CancelToken) -> DriveRecovery {
    drive_recovery_with(
        drive,
        cancel,
        crate::drive_commands::reprepare_optical_drive_for_rip,
    )
}

fn drive_recovery_with(
    drive: RipDrive,
    cancel: CancelToken,
    prepare: impl Fn(&str, &CancelToken) -> Result<DrivePreparation, EngineError>
        + Send
        + Sync
        + 'static,
) -> DriveRecovery {
    // The clip reader and a reread can both find the drive gone at once.
    let preparing = Mutex::new(());
    Arc::new(move || {
        if !drive.prepared {
            return Ok(());
        }
        let _one_at_a_time = preparing.lock().unwrap_or_else(PoisonError::into_inner);
        if cancel.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "drive wait cancelled",
            ));
        }
        let started = Instant::now();
        match prepare(&drive.device, &cancel) {
            Ok(prep) if prep.is_prepared() => {
                event!(
                    Level::Info,
                    "drive_reprepared",
                    format!("Prepared {} again for protected reads", drive.device),
                    device = drive.device.as_str(),
                    elapsed_ms = started.elapsed().as_millis() as u64,
                );
                Ok(())
            }
            Ok(_) => Err(io::Error::other(format!(
                "{} is not answering yet",
                drive.device
            ))),
            Err(EngineError::Cancelled | EngineError::DriveInitCancelled(_)) => Err(
                io::Error::new(io::ErrorKind::Interrupted, "drive wait cancelled"),
            ),
            // An unsuccessful setup may already have changed the drive. Never
            // replay it just because the polling interval elapsed.
            Err(error) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("preparing {} again failed: {error}", drive.device),
            )),
        }
    })
}

const PROGRESS_TIME_CADENCE: Duration = Duration::from_millis(500);
const THROUGHPUT_MIN_ELAPSED: Duration = Duration::from_millis(400);
const THROUGHPUT_SAMPLE_INTERVAL: Duration = Duration::from_millis(250);
const THROUGHPUT_EWMA_TAU_SECS: f64 = 3.0;
const STREAM_START_FRACTION: f64 = 0.01;
const STREAM_END_FRACTION: f64 = 0.985;
const FINALIZING_FRACTION: f64 = 0.99;

/// Tracks monotonic rip progress, time-cadence emissions, and EWMA transfer speed/ETA.
#[derive(Debug, Clone)]
pub(crate) struct RipProgressTracker {
    total_bytes: u64,
    last_emitted_percent: u64,
    last_emitted_at: Duration,
    last_emitted_bytes: u64,
    last_emitted_tick: u64,
    last_fraction: f64,
    sample_at: Duration,
    sample_bytes: u64,
    ewma_bytes_per_sec: Option<f64>,
    finalizing_emitted: bool,
}

impl RipProgressTracker {
    #[must_use]
    pub(crate) const fn new(total_bytes: u64) -> Self {
        Self {
            total_bytes,
            last_emitted_percent: 0,
            last_emitted_at: Duration::ZERO,
            last_emitted_bytes: 0,
            last_emitted_tick: 0,
            last_fraction: STREAM_START_FRACTION,
            sample_at: Duration::ZERO,
            sample_bytes: 0,
            ewma_bytes_per_sec: None,
            finalizing_emitted: false,
        }
    }

    #[must_use]
    pub(crate) const fn finalizing_emitted(&self) -> bool {
        self.finalizing_emitted
    }

    #[must_use]
    pub(crate) fn initial_frame(&self) -> ProgressFrame {
        let (bytes_done, total_bytes) = if self.total_bytes > 0 {
            (Some(0), Some(self.total_bytes))
        } else {
            (None, None)
        };
        ProgressFrame::new(STREAM_START_FRACTION, "Ripping title").with_transfer_stats(
            bytes_done,
            total_bytes,
            None,
            None,
        )
    }

    pub(crate) fn on_mux_progress(
        &mut self,
        done_tick: u64,
        total_tick: u64,
        bytes_read: u64,
        decrypting: bool,
        elapsed: Duration,
    ) -> Option<ProgressFrame> {
        self.update_throughput(elapsed, bytes_read);

        if done_tick == 0 && bytes_read == 0 {
            return None;
        }
        if total_tick > 0 && done_tick >= total_tick {
            return None;
        }

        let effective_total = if self.total_bytes > 0 {
            self.total_bytes.max(bytes_read)
        } else {
            0
        };
        let (ratio, percent) = if effective_total > 0 {
            let ratio = (bytes_read as f64 / effective_total as f64).clamp(0.0, 1.0);
            let percent = (bytes_read.saturating_mul(100) / effective_total).min(100);
            (ratio, percent)
        } else {
            let denom = total_tick.max(1);
            let ratio = (done_tick as f64 / denom as f64).clamp(0.0, 1.0);
            let percent = (done_tick.saturating_mul(100) / denom).min(100);
            (ratio, percent)
        };

        if !self.finalizing_emitted
            && percent == 100
            && self.last_emitted_percent == 100
            && bytes_read == self.last_emitted_bytes
            && done_tick > 0
            && done_tick == self.last_emitted_tick
        {
            return Some(self.finalizing_frame(bytes_read, elapsed));
        }

        let percent_advanced = percent > self.last_emitted_percent;
        let time_advanced = elapsed.saturating_sub(self.last_emitted_at) >= PROGRESS_TIME_CADENCE
            && (bytes_read > self.last_emitted_bytes || done_tick > self.last_emitted_tick);
        if !percent_advanced && !time_advanced {
            return None;
        }

        let raw_fraction =
            STREAM_START_FRACTION + ratio * (STREAM_END_FRACTION - STREAM_START_FRACTION);
        let fraction = raw_fraction.clamp(self.last_fraction, STREAM_END_FRACTION);
        self.last_fraction = fraction;
        self.last_emitted_percent = self.last_emitted_percent.max(percent);
        self.last_emitted_at = elapsed;
        self.last_emitted_bytes = bytes_read;
        self.last_emitted_tick = done_tick;

        let phase = if decrypting {
            "Reading, decrypting & muxing"
        } else {
            "Reading & muxing"
        };
        let (opt_done, opt_total, bytes_per_sec, eta_seconds) = if effective_total > 0 {
            let (rate, eta) = self.current_rate_and_eta(bytes_read, effective_total);
            (Some(bytes_read), Some(effective_total), rate, eta)
        } else {
            (None, None, None, None)
        };
        Some(ProgressFrame::new(fraction, phase).with_transfer_stats(
            opt_done,
            opt_total,
            bytes_per_sec,
            eta_seconds,
        ))
    }

    pub(crate) fn finalizing_frame(&mut self, bytes_read: u64, elapsed: Duration) -> ProgressFrame {
        self.update_throughput(elapsed, bytes_read);
        self.finalizing_emitted = true;
        self.last_fraction = self.last_fraction.max(FINALIZING_FRACTION);
        self.terminal_stats_frame(self.last_fraction, "Finalizing Matroska", bytes_read)
    }

    pub(crate) fn complete_frame(&mut self, bytes_read: u64, elapsed: Duration) -> ProgressFrame {
        self.update_throughput(elapsed, bytes_read);
        self.last_fraction = 1.0;
        self.terminal_stats_frame(1.0, "Rip complete", bytes_read)
    }

    fn terminal_stats_frame(&self, fraction: f64, phase: &str, bytes_read: u64) -> ProgressFrame {
        let effective_total = if self.total_bytes > 0 {
            self.total_bytes.max(bytes_read)
        } else {
            0
        };
        if effective_total > 0 {
            let final_done = bytes_read.max(self.last_emitted_bytes).min(effective_total);
            let (rate, eta) = self.current_rate_and_eta(final_done, effective_total);
            ProgressFrame::new(fraction, phase).with_transfer_stats(
                Some(final_done),
                Some(effective_total),
                rate,
                eta,
            )
        } else {
            ProgressFrame::new(fraction, phase)
        }
    }

    fn update_throughput(&mut self, elapsed: Duration, bytes_done: u64) {
        if elapsed < THROUGHPUT_MIN_ELAPSED || bytes_done == 0 {
            return;
        }
        match self.ewma_bytes_per_sec {
            None => {
                let secs = elapsed.as_secs_f64();
                if secs > 0.0 {
                    self.ewma_bytes_per_sec = Some(bytes_done as f64 / secs);
                    self.sample_at = elapsed;
                    self.sample_bytes = bytes_done;
                }
            }
            Some(prev) => {
                let dt = elapsed.saturating_sub(self.sample_at);
                if dt >= THROUGHPUT_SAMPLE_INTERVAL {
                    let delta_bytes = bytes_done.saturating_sub(self.sample_bytes);
                    let dt_secs = dt.as_secs_f64();
                    let instant_rate = delta_bytes as f64 / dt_secs;
                    let alpha =
                        (1.0 - (-dt_secs / THROUGHPUT_EWMA_TAU_SECS).exp()).clamp(0.05, 0.5);
                    self.ewma_bytes_per_sec = Some(prev + alpha * (instant_rate - prev));
                    self.sample_at = elapsed;
                    self.sample_bytes = bytes_done;
                }
            }
        }
    }

    fn current_rate_and_eta(
        &self,
        bytes_done: u64,
        effective_total: u64,
    ) -> (Option<u64>, Option<u64>) {
        let bytes_per_sec = self.ewma_bytes_per_sec.and_then(round_positive_u64);
        let eta_seconds = match bytes_per_sec {
            Some(rate) if rate > 0 && effective_total > 0 => {
                let remaining = effective_total.saturating_sub(bytes_done);
                let rounded = (u128::from(remaining) + u128::from(rate) / 2) / u128::from(rate);
                u64::try_from(rounded).ok()
            }
            _ => None,
        };
        (bytes_per_sec, eta_seconds)
    }
}

#[allow(clippy::cast_sign_loss)]
fn round_positive_u64(value: f64) -> Option<u64> {
    if !value.is_finite() || value < 1.0 {
        return None;
    }
    Some(value.round().min(u64::MAX as f64) as u64)
}

fn estimate_playlist_stream_bytes<S: BdmvCatalogSource>(
    source: &S,
    playlist_bytes: &[u8],
    el_scratch_bytes: u64,
    fallback_bytes: u64,
) -> u64 {
    let Ok(playlist) = parse_mpls(playlist_bytes) else {
        return fallback_bytes;
    };
    let mut total = 0u64;
    for item in &playlist.play_items {
        if let Some(size) = source.m2ts_size(item.clip_name.trim()) {
            total = total.saturating_add(size);
        }
    }
    total = total.saturating_add(el_scratch_bytes);
    if total > 0 {
        total
    } else {
        fallback_bytes
    }
}

#[allow(clippy::too_many_arguments)]
fn mux_rip_playlist<S: BdmvCatalogSource>(
    source: &RipSource<'_, S>,
    playlist_name: &str,
    file: &mut fs::File,
    options: &MuxPipelineOptions,
    scratch_dir: Option<&Path>,
    started_at: Instant,
    tracker: &mut RipProgressTracker,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<(), EngineError> {
    on_progress(tracker.initial_frame())?;
    let mut progress_error = None;
    let handle_progress = |done: u64, total: u64| {
        if source.is_cancelled() {
            return Err(PipelineError::Cancelled);
        }
        if let Some(frame) = tracker.on_mux_progress(
            done,
            total,
            source.bytes_read(),
            source.is_decrypting(),
            started_at.elapsed(),
        ) {
            on_progress(frame).map_err(|error| {
                progress_error = Some(error);
                PipelineError::Cancelled
            })?;
        }
        Ok(())
    };
    let result = if let Some(scratch) = scratch_dir {
        mux_bdmv_playlist_with_scratch(
            source,
            playlist_name,
            file,
            options,
            scratch,
            handle_progress,
        )
    } else {
        uvrip_bdmv_mux::pipeline::mux_bdmv_playlist_with_progress(
            source,
            playlist_name,
            file,
            options,
            handle_progress,
        )
    };
    if let Some(error) = progress_error {
        event!(
            Level::Error,
            "progress_output_failed",
            format!("Could not write a progress frame: {error}"),
        );
        return Err(error.into());
    }
    if let Err(error) = &result {
        // A cancelled optical retry reaches the pipeline through the UDF I/O path.
        if matches!(error, PipelineError::Io { .. }) && source.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        if !matches!(error, PipelineError::Cancelled) {
            // The mapped engine error keeps only a code and a short message.
            event!(
                Level::Error,
                "pipeline_failed",
                format!("Mux pipeline stopped: {error}"),
                bytes_read = source.bytes_read(),
                elapsed_ms = started_at.elapsed().as_millis() as u64,
            );
        }
    }
    result.map(|_| ()).map_err(map_pipeline_error)
}

fn existing_output(path: &Path) -> EngineError {
    EngineError::MuxError(format!(
        "output Matroska already exists at {}",
        path.display()
    ))
}

fn retained_stream_pids(
    playlist_bytes: &[u8],
    request: &RipRequest,
) -> Result<Option<BTreeSet<u16>>, EngineError> {
    let policy = &request.track_policy;
    if request.video_mode == VideoMode::All
        && request.audio_pids.is_none()
        && request.subtitle_pids.is_none()
        && policy.audio_mode == AudioMode::All
        && policy.subtitle_mode == SubtitleMode::All
    {
        return Ok(None);
    }
    let playlist = parse_mpls(playlist_bytes)
        .map_err(|error| map_pipeline_error(PipelineError::Mpls(error)))?;
    select_stream_pids(&playlist, request).map(Some)
}

fn select_stream_pids(
    playlist: &MplsPlaylist,
    request: &RipRequest,
) -> Result<BTreeSet<u16>, EngineError> {
    let policy = &request.track_policy;
    let tracks = title_tracks(playlist);
    let mut pids: BTreeSet<u16> = if request.video_mode == VideoMode::All {
        playlist
            .play_items
            .iter()
            .flat_map(|item| {
                item.stn
                    .primary_video
                    .iter()
                    .chain(&item.stn.secondary_video)
            })
            .map(|stream| stream.pid)
            .collect()
    } else {
        BTreeSet::new()
    };
    pids.extend(match &request.audio_pids {
        Some(picked) => picked_pids("audio", picked, &tracks.audio)?,
        None => policy_pids(&tracks.audio, |candidates| {
            policy.select_audio_tracks(candidates)
        }),
    });
    if request.video_mode == VideoMode::All || request.subtitle_pids.is_some() {
        pids.extend(match &request.subtitle_pids {
            Some(picked) => picked_pids("subtitle", picked, &tracks.subtitles)?,
            None => policy_pids(&tracks.subtitles, |candidates| {
                policy.select_subtitle_tracks(candidates)
            }),
        });
    }
    Ok(pids)
}

pub(crate) fn picked_pids(
    kind: &str,
    picked: &BTreeSet<u16>,
    available: &[TrackInfo],
) -> Result<BTreeSet<u16>, EngineError> {
    if let Some(missing) = picked
        .iter()
        .find(|pid| !available.iter().any(|track| track.pid == **pid))
    {
        return Err(EngineError::InvalidArguments(format!(
            "this title has no {kind} stream with PID {missing}; scan again and pick from its tracks"
        )));
    }
    Ok(picked.clone())
}

pub(crate) fn policy_pids(
    available: &[TrackInfo],
    select: impl FnOnce(&[TrackDescriptor]) -> Vec<u32>,
) -> BTreeSet<u16> {
    let candidates: Vec<TrackDescriptor> = available
        .iter()
        .enumerate()
        .map(|(position, track)| TrackDescriptor {
            index: u32::from(track.pid),
            language: track.language.clone(),
            is_default: position == 0,
            ..TrackDescriptor::default()
        })
        .collect();
    select(&candidates)
        .into_iter()
        .map(|index| u16::try_from(index).expect("track index is a u16 PID"))
        .collect()
}

/// Audio and PGS subtitle streams of a playlist, in first-seen order.
pub(crate) fn title_tracks(playlist: &MplsPlaylist) -> TitleTracks {
    let mut tracks = TitleTracks::default();
    for item in &playlist.play_items {
        for stream in &item.stn.primary_audio {
            add_track(&mut tracks.audio, stream, true);
        }
        for stream in &item.stn.pg_streams {
            if stream.coding_type == CODING_PGS {
                add_track(&mut tracks.subtitles, stream, false);
            }
        }
    }
    tracks
}

fn add_track(tracks: &mut Vec<TrackInfo>, stream: &StnStream, is_audio: bool) {
    let language = stream.language_str().unwrap_or_default();
    let (channels, sample_rate_hz) = if is_audio {
        audio::decode_audio_stn_format(stream.format_byte)
    } else {
        (None, None)
    };
    if let Some(track) = tracks.iter_mut().find(|track| track.pid == stream.pid) {
        if track.language.is_empty() {
            language.clone_into(&mut track.language);
        }
        if track.channels.is_none() {
            track.channels = channels;
        }
        if track.sample_rate_hz.is_none() {
            track.sample_rate_hz = sample_rate_hz;
        }
    } else {
        tracks.push(TrackInfo {
            pid: stream.pid,
            codec: codec_label(stream.coding_type),
            language: language.to_owned(),
            channels,
            sample_rate_hz,
        });
    }
}

fn codec_label(coding_type: u8) -> String {
    match coding_type {
        0x80 => "LPCM",
        0x81 => "AC-3",
        0x82 => "DTS",
        0x83 => "TrueHD",
        0x84 | 0xA1 => "E-AC-3",
        0x85 => "DTS-HD HR",
        0x86 => "DTS-HD MA",
        CODING_PGS => "PGS",
        other => return format!("0x{other:02x}"),
    }
    .to_owned()
}

fn scan_bound_source<S: BdmvCatalogSource>(
    catalog: &S,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<ScanOutput, EngineError> {
    let started = Instant::now();
    let context = catalog.open_disc_key_context().inspect_err(|error| {
        event!(
            Level::Error,
            "scan_failed",
            format!("Could not read the disc's key metadata: {error}"),
            code = error.error_code(),
        );
    })?;
    event!(
        Level::Info,
        "scan_started",
        format!("Scanning {}", catalog.disc_label()),
        disc = catalog.disc_label(),
        mounted = catalog.mounted_bdmv_root().is_some(),
        protected_disc = context.is_some(),
    );
    let mut selection_ids = BTreeMap::new();
    let mut tracks = BTreeMap::new();
    let scanned = scan_bdmv_source_detailed(
        catalog,
        cancel,
        on_progress,
        &mut |title, bytes, playlist| {
            tracks.insert(title.index, title_tracks(playlist));
            selection_ids.insert(
                title.index,
                selection_id(&title.playlist, bytes, context.as_ref()),
            );
        },
    );
    let detailed = scanned.inspect_err(|error| {
        if !matches!(error, EngineError::Cancelled) {
            event!(
                Level::Error,
                "scan_failed",
                format!("Scan failed [{}]: {error}", error.error_code()),
                code = error.error_code(),
                elapsed_ms = started.elapsed().as_millis() as u64,
            );
        }
    })?;
    if let Some(context) = &context {
        context.verify_current().map_err(|error| {
            event!(
                Level::Error,
                "media_changed",
                "The disc changed while it was being scanned",
                code = error.code,
            );
            key_error(error)
        })?;
    }
    event!(
        Level::Info,
        "scan_finished",
        format!("Found {} title(s)", detailed.titles.len()),
        titles = detailed.titles.len(),
        disc_type = detailed.disc_type.map_or("bdmv", DiscType::as_str),
        elapsed_ms = started.elapsed().as_millis() as u64,
    );
    Ok(ScanOutput {
        disc_name: Some(catalog.disc_label()),
        titles: detailed.titles,
        selection_ids,
        tracks,
        disc_type: detailed.disc_type,
        album: detailed.album,
    })
}

/// Real local BDMV directory backend implementing [`EngineBackend`].
#[derive(Debug, Clone)]
pub struct LocalBdmvBackend {
    coordinator: RipCoordinator,
}

impl Default for LocalBdmvBackend {
    fn default() -> Self {
        Self::new(DriveLeaseRegistry::new())
    }
}

impl LocalBdmvBackend {
    /// Creates a backend backed by `leases` for per-source mutual exclusion.
    #[must_use]
    pub fn new(leases: DriveLeaseRegistry) -> Self {
        Self {
            coordinator: RipCoordinator::new(leases),
        }
    }

    /// Creates a backend using an explicit [`RipCoordinator`].
    #[must_use]
    pub const fn with_coordinator(coordinator: RipCoordinator) -> Self {
        Self { coordinator }
    }

    /// Returns the underlying [`RipCoordinator`].
    #[must_use]
    pub const fn coordinator(&self) -> &RipCoordinator {
        &self.coordinator
    }

    fn rip_optical_with_profile(
        &self,
        resolved_path: &Path,
        optical_device: &str,
        profile: ReadProfile,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<RipOutput, EngineError> {
        #[cfg(target_os = "macos")]
        {
            macos::rip(
                &self.coordinator,
                resolved_path,
                optical_device,
                profile,
                request,
                cancel,
                on_progress,
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            let initial_preopened = if !is_bdmv_directory(resolved_path)
                && uvrip_dvda::resolve_audio_ts_dir(resolved_path).is_none()
            {
                let mut native = uvrip_scsi::NativeScsiDevice::open(
                    optical_device,
                    uvrip_scsi::AccessMode::OpticalRead,
                )
                .map_err(|err| map_optical_open_error(optical_device, &err))?;
                let limits = native.adapter_limits();
                let optical_profile = uvrip_scsi::query_current_profile(&mut native)
                    .ok()
                    .flatten();
                match cdda::try_open_scsi_cdda_on_transport(
                    native,
                    limits,
                    optical_device,
                    optical_profile,
                )? {
                    Ok(scsi_cdda) => {
                        let mut source = cdda::CddaSource::Scsi(scsi_cdda);
                        return cdda::rip_cdda_source(&mut source, request, cancel, on_progress);
                    }
                    Err(native) => {
                        let transport = ScsiOpticalTransport::from_native(
                            native,
                            optical_device,
                            profile.command,
                        )
                        .map_err(|err| map_optical_open_error(optical_device, &err))?;
                        Some((transport, optical_profile))
                    }
                }
            } else {
                None
            };
            self.rip_optical_with_profile_with_prepare(
                resolved_path,
                optical_device,
                profile,
                request,
                cancel,
                on_progress,
                initial_preopened,
                ScsiOpticalTransport::open,
                maybe_prepare_optical_drive_at,
            )
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn rip_optical_with_profile_using<T, F>(
        &self,
        resolved_path: &Path,
        optical_device: &str,
        profile: ReadProfile,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
        open_optical: F,
    ) -> Result<RipOutput, EngineError>
    where
        T: ScsiTransport + 'static,
        F: FnMut(&str, ReadCommand) -> io::Result<ScsiOpticalTransport<T>>,
    {
        self.rip_optical_with_profile_with_prepare(
            resolved_path,
            optical_device,
            profile,
            request,
            cancel,
            on_progress,
            None,
            open_optical,
            maybe_prepare_optical_drive_at,
        )
    }

    #[cfg(any(not(target_os = "macos"), test))]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn rip_optical_with_profile_with_prepare<T, F, P>(
        &self,
        resolved_path: &Path,
        optical_device: &str,
        profile: ReadProfile,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
        initial_preopened: Option<(ScsiOpticalTransport<T>, Option<u16>)>,
        mut open_optical: F,
        mut prepare_drive: P,
    ) -> Result<RipOutput, EngineError>
    where
        T: ScsiTransport + 'static,
        F: FnMut(&str, ReadCommand) -> io::Result<ScsiOpticalTransport<T>>,
        P: FnMut(
            &str,
            bool,
            f64,
            &CancelToken,
            &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
        ) -> Result<Option<RipDrive>, EngineError>,
    {
        let drive_key = canonical_drive_key(Path::new(optical_device));
        if is_bdmv_directory(resolved_path) {
            let mut dir_catalog = DirBdmvCatalog::open(resolved_path)?;
            // Reject stale selections before setup. RipSource checks the actual
            // source again under the lease.
            let has_disc_context = checked_disc_context(&dir_catalog, request, cancel)?;
            let drive = prepare_drive(optical_device, has_disc_context, 0.0, cancel, on_progress)?;
            if cancel.is_cancelled() {
                return Err(EngineError::Cancelled);
            }
            let optical = match open_optical(optical_device, profile.command) {
                Ok(optical) => optical,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                    ) =>
                {
                    dir_catalog.fallback_drive = drive;
                    let dir_drive_key = canonical_drive_key(dir_catalog.bdmv_root());
                    return rip_bdmv_source_detailed(
                        &dir_catalog,
                        dir_drive_key,
                        request,
                        &self.coordinator,
                        cancel,
                        on_progress,
                    );
                }
                Err(err) => return Err(map_optical_open_error(optical_device, &err)),
            };
            let startup_speed_reset = !drive.as_ref().is_some_and(RipDrive::manages_speed);
            let optical = with_optical_recovery(optical, optical_device, drive, request, cancel);
            let catalog = open_optical_udf_catalog_from_optical_transport(
                optical,
                optical_device,
                profile,
                Some(cancel),
                startup_speed_reset,
            )?;
            return rip_bdmv_source_detailed(
                &catalog,
                drive_key,
                request,
                &self.coordinator,
                cancel,
                on_progress,
            );
        }

        let (mut initial_optical, optical_profile) = match initial_preopened {
            Some(preopened) => preopened,
            None => match open_optical(optical_device, profile.command) {
                Ok(optical) => (optical, None),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                    ) && uvrip_dvda::resolve_audio_ts_dir(resolved_path).is_some() =>
                {
                    let source = uvrip_dvda::DirDvdaSource::open(resolved_path)
                        .map_err(|dvda_err| EngineError::ReadError(dvda_err.to_string()))?;
                    return dvda::rip_dvda_source(&source, request, cancel, on_progress);
                }
                Err(err) => return Err(map_optical_open_error(optical_device, &err)),
            },
        };
        let total_sectors = u64::from(initial_optical.total_sectors());
        if sacd::probe_optical_transport_for_sacd(
            &mut initial_optical,
            optical_profile,
            total_sectors,
        ) {
            return sacd::rip_optical_sacd(
                initial_optical,
                total_sectors,
                optical_device,
                profile,
                request,
                cancel,
                on_progress,
            );
        }
        // Never blast SET CD SPEED MAX during initial pre-prepare UDF inspection.
        let initial = match open_optical_udf_medium_from_optical_transport(
            with_optical_recovery(initial_optical, optical_device, None, request, cancel),
            optical_device,
            profile,
            Some(cancel),
            false,
        )? {
            OpticalUdfMedium::Dvda(dvda_src) => {
                return rip_optical_dvda_source(*dvda_src, request, cancel, on_progress);
            }
            OpticalUdfMedium::Bdmv(catalog) => *catalog,
        };
        let has_disc_context = checked_disc_context(&initial, request, cancel)?;
        let catalog = if has_disc_context {
            // Release the OpticalRead handle and session reservation before
            // prepare_optical_drive_for_rip opens the same drive in ReadWrite mode.
            drop(initial);
            let drive = prepare_drive(optical_device, true, 0.0, cancel, on_progress)?;
            if cancel.is_cancelled() {
                return Err(EngineError::Cancelled);
            }
            let reopened = open_optical(optical_device, profile.command)
                .map_err(|err| map_optical_open_error(optical_device, &err))?;
            let startup_speed_reset = !drive.as_ref().is_some_and(RipDrive::manages_speed);
            let reopened = with_optical_recovery(reopened, optical_device, drive, request, cancel);
            match open_optical_udf_medium_from_optical_transport(
                reopened,
                optical_device,
                profile,
                Some(cancel),
                startup_speed_reset,
            )? {
                OpticalUdfMedium::Bdmv(catalog) => *catalog,
                OpticalUdfMedium::Dvda(_) => {
                    return Err(EngineError::ReadError(
                        "disc changed from BDMV to DVD-Audio during drive preparation".to_owned(),
                    ));
                }
            }
        } else {
            initial
        };
        rip_bdmv_source_detailed(
            &catalog,
            drive_key,
            request,
            &self.coordinator,
            cancel,
            on_progress,
        )
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn should_fallback_macos_udf_scan_to_scsi(path: &Path, err: &UdfError) -> bool {
    is_optical_device_path(&path.to_string_lossy())
        && matches!(
            err,
            UdfError::Io { source, .. }
                if matches!(
                    source.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                )
        )
}

/// Probes optional optical SCSI CPPM metadata (`Media ID` and `MKB`) and rips a DVD-Audio group.
fn rip_optical_dvda_source<T: ScsiTransport>(
    mut dvda_src: UdfDvdaSource<OpticalTransportSectorReader<T>>,
    request: &RipRequest,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    let (album_id, opt_mkb) =
        uvrip_dvda::UdfDvdaAdapter::<OpticalTransportSectorReader<T>>::probe_optical_cppm_info(
            dvda_src
                .volume_mut()
                .reader_mut()
                .inner_mut()
                .transport_mut(),
        );
    let adapter =
        uvrip_dvda::UdfDvdaAdapter::new(dvda_src).with_optical_cppm_info(album_id, opt_mkb);
    dvda::rip_dvda_source(&adapter, request, cancel, on_progress)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
enum OpenedScanOptical {
    Cdda(Box<cdda::CddaSource>),
    Optical {
        transport: ScsiOpticalTransport<uvrip_scsi::NativeScsiDevice>,
        optical_profile: Option<u16>,
    },
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_scsi_optical_for_scan(
    device: &str,
    profile: ReadProfile,
    cancel: Option<&CancelToken>,
    known_profile: Option<u16>,
) -> Result<OpenedScanOptical, EngineError> {
    let mut native =
        uvrip_scsi::NativeScsiDevice::open(device, uvrip_scsi::AccessMode::OpticalRead)
            .map_err(|err| map_optical_open_error(device, &err))?;
    let limits = native.adapter_limits();
    #[cfg(target_os = "macos")]
    {
        let fallback_cancel = CancelToken::new();
        let cancel_ref = cancel.unwrap_or(&fallback_cancel);
        macos::wait_ready(&mut native, cancel_ref, device, true)?;
    }
    #[cfg(target_os = "linux")]
    let _ = cancel;
    let optical_profile = match known_profile {
        Some(profile) => Some(profile),
        None => uvrip_scsi::query_current_profile(&mut native)
            .ok()
            .flatten(),
    };
    if known_profile.is_none() {
        match cdda::try_open_scsi_cdda_on_transport(native, limits, device, optical_profile)? {
            Ok(scsi_cdda) => {
                return Ok(OpenedScanOptical::Cdda(Box::new(cdda::CddaSource::Scsi(
                    scsi_cdda,
                ))));
            }
            Err(returned) => {
                let transport =
                    ScsiOpticalTransport::from_native(returned, device, profile.command)
                        .map_err(|err| map_optical_open_error(device, &err))?;
                return Ok(OpenedScanOptical::Optical {
                    transport,
                    optical_profile,
                });
            }
        }
    }
    let transport = ScsiOpticalTransport::from_native(native, device, profile.command)
        .map_err(|err| map_optical_open_error(device, &err))?;
    Ok(OpenedScanOptical::Optical {
        transport,
        optical_profile,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(dead_code)]
pub(crate) fn open_scsi_udf_catalog_for_scan(
    device: &str,
    cancel: Option<&CancelToken>,
) -> Result<OpticalUdfBdmvCatalog<uvrip_scsi::NativeScsiDevice>, EngineError> {
    let profile = ReadProfile::STANDARD;
    let optical = match open_scsi_optical_for_scan(device, profile, cancel, None)? {
        OpenedScanOptical::Cdda(_) => {
            return Err(EngineError::NoDisc(format!(
                "{device} contains Red Book CD-DA audio rather than a BDMV disc"
            )));
        }
        OpenedScanOptical::Optical { transport, .. } => transport,
    };
    match open_optical_udf_medium_from_optical_transport(optical, device, profile, cancel, false)? {
        OpticalUdfMedium::Bdmv(catalog) => Ok(*catalog),
        OpticalUdfMedium::Dvda(_) => Err(EngineError::NoDisc(format!(
            "{device} contains DVD-Audio AUDIO_TS rather than a BDMV disc"
        ))),
    }
}

pub(crate) fn open_udf_reader_for_path(path: &Path) -> Result<FileSectorReader, UdfError> {
    open_udf_reader(path)
}

pub(crate) fn map_udf_open_error_for_path(path: &Path, err: &UdfError) -> EngineError {
    map_udf_open_error(path, err)
}

fn compatibility_for_udf_catalog<R: SectorReader>(
    catalog: &UdfBdmvCatalog<R>,
) -> Result<CompatibilityInfo, EngineError> {
    catalog.list_playlists()?;
    Ok(CompatibilityInfo {
        manufacturer: "LOCAL".to_string(),
        product: "Unencrypted UDF Optical Image".to_string(),
        revision: env!("CARGO_PKG_VERSION").to_string(),
        platform: std::env::consts::OS.to_string(),
        firmware_version: "N/A".to_string(),
        firmware_type: "UDF 2.50/2.60".to_string(),
        firmware_support: "Yes".to_string(),
        drive_init_status: "Not required".to_string(),
        drive_init_mode: "Direct UDF image reader".to_string(),
        bd_raw_data_read: true,
        status: "ready".to_string(),
        message: format!(
            "Ready to read unencrypted UDF volume '{}' at {}",
            catalog.disc_label(),
            catalog.image_path().display()
        ),
    })
}

impl EngineBackend for LocalBdmvBackend {
    fn drives(&self) -> Result<Vec<DriveInfo>, EngineError> {
        Ok(discover_local_optical_drives())
    }

    fn scan(
        &self,
        device: &str,
        options: &ScanOptions,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<Vec<TitleInfo>, EngineError> {
        self.scan_with_metadata(device, options, cancel, on_progress)
            .map(|output| output.titles)
    }

    #[allow(clippy::too_many_lines)]
    fn scan_with_metadata(
        &self,
        device: &str,
        options: &ScanOptions,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<ScanOutput, EngineError> {
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        if sacd::is_sacd_url(device) {
            return sacd::scan_sacd_url(device, options.allow_non_lan, cancel, on_progress);
        }
        let path = resolve_local_source_path(device);
        if let Some(mut cdda_source) = cdda::try_open_non_scsi_cdda_source(device, &path)? {
            return cdda::scan_cdda_source(&mut cdda_source, cancel, on_progress);
        }
        if is_bdmv_directory(&path) {
            let catalog = DirBdmvCatalog::open(&path)?;
            return scan_bound_source(&catalog, cancel, on_progress);
        }
        if uvrip_dvda::resolve_audio_ts_dir(&path).is_some() {
            let source = uvrip_dvda::DirDvdaSource::open(&path)
                .map_err(|err| EngineError::ReadError(err.to_string()))?;
            return dvda::scan_dvda_source(&source, cancel, on_progress);
        }
        #[cfg(target_os = "linux")]
        if is_linux_optical_device_path(&path) {
            let profile = ReadProfile::STANDARD;
            let (mut optical, optical_profile) =
                match open_scsi_optical_for_scan(device.trim(), profile, Some(cancel), None)? {
                    OpenedScanOptical::Cdda(mut cdda_source) => {
                        return cdda::scan_cdda_source(&mut cdda_source, cancel, on_progress);
                    }
                    OpenedScanOptical::Optical {
                        transport,
                        optical_profile,
                    } => (transport, optical_profile),
                };
            let total = u64::from(optical.total_sectors());
            if sacd::probe_optical_transport_for_sacd(&mut optical, optical_profile, total) {
                return sacd::scan_optical_sacd(
                    optical,
                    total,
                    device.trim(),
                    profile,
                    cancel,
                    on_progress,
                );
            }
            return match open_optical_udf_medium_from_optical_transport(
                optical,
                device.trim(),
                profile,
                Some(cancel),
                false,
            )? {
                OpticalUdfMedium::Dvda(dvda_src) => {
                    let adapter = uvrip_dvda::UdfDvdaAdapter::new(*dvda_src);
                    dvda::scan_dvda_source(&adapter, cancel, on_progress)
                }
                OpticalUdfMedium::Bdmv(catalog) => {
                    scan_bound_source(catalog.as_ref(), cancel, on_progress)
                }
            };
        }
        #[cfg(target_os = "macos")]
        if is_macos_ioreg_selector(&path.to_string_lossy()) {
            let scsi_target = path.to_string_lossy();
            let profile = ReadProfile::STANDARD;
            let (mut optical, optical_profile) =
                match open_scsi_optical_for_scan(&scsi_target, profile, Some(cancel), None)? {
                    OpenedScanOptical::Cdda(mut cdda_source) => {
                        return cdda::scan_cdda_source(&mut cdda_source, cancel, on_progress);
                    }
                    OpenedScanOptical::Optical {
                        transport,
                        optical_profile,
                    } => (transport, optical_profile),
                };
            let total = u64::from(optical.total_sectors());
            if sacd::probe_optical_transport_for_sacd(&mut optical, optical_profile, total) {
                return sacd::scan_optical_sacd(
                    optical,
                    total,
                    &scsi_target,
                    profile,
                    cancel,
                    on_progress,
                );
            }
            return match open_optical_udf_medium_from_optical_transport(
                optical,
                &scsi_target,
                profile,
                Some(cancel),
                false,
            )? {
                OpticalUdfMedium::Dvda(dvda_src) => {
                    let adapter = uvrip_dvda::UdfDvdaAdapter::new(*dvda_src);
                    dvda::scan_dvda_source(&adapter, cancel, on_progress)
                }
                OpticalUdfMedium::Bdmv(catalog) => {
                    scan_bound_source(catalog.as_ref(), cancel, on_progress)
                }
            };
        }
        let probed_profile = match cdda::probe_optical_cdda_or_profile(device)? {
            cdda::OpticalCddaProbe::Cdda(mut cdda_source) => {
                return cdda::scan_cdda_source(&mut cdda_source, cancel, on_progress);
            }
            cdda::OpticalCddaProbe::NotCdda(profile) => profile,
        };
        #[cfg(not(any(windows, target_os = "macos")))]
        let _ = probed_profile;
        #[cfg(windows)]
        if is_optical_device_path(device) && sacd::is_sacd_profile_eligible(probed_profile) {
            let profile = ReadProfile::STANDARD;
            if let Ok(mut optical) = ScsiOpticalTransport::open(device.trim(), profile.command) {
                let total = u64::from(optical.total_sectors());
                if sacd::probe_optical_transport_for_sacd(&mut optical, probed_profile, total) {
                    return sacd::scan_optical_sacd(
                        optical,
                        total,
                        device.trim(),
                        profile,
                        cancel,
                        on_progress,
                    );
                }
            }
        }
        if path.is_dir() {
            return Err(EngineError::NoDisc(format!(
                "no unencrypted BDMV or DVD-Audio AUDIO_TS directory found at {}",
                path.display()
            )));
        }
        if sacd::is_sacd_iso_file(&path) {
            return sacd::scan_sacd_iso(&path, cancel, on_progress);
        }
        match open_udf_reader(&path) {
            Ok(reader) => {
                let volume = UdfVolume::open(reader).map_err(|err| {
                    EngineError::ReadError(format!(
                        "failed to parse UDF volume {}: {err}",
                        path.display()
                    ))
                })?;
                let dvda_src = UdfDvdaSource::new(volume);
                if dvda_src.has_audio_ts() {
                    let adapter = uvrip_dvda::UdfDvdaAdapter::new(dvda_src);
                    return dvda::scan_dvda_source(&adapter, cancel, on_progress);
                }
                let catalog = UdfBdmvCatalog::from_udf_source(
                    UdfBdmvSource::new(dvda_src.into_volume()),
                    &path,
                )?;
                scan_bound_source(&catalog, cancel, on_progress)
            }
            #[cfg(target_os = "macos")]
            Err(err) if should_fallback_macos_udf_scan_to_scsi(&path, &err) => {
                let scsi_target = path.to_string_lossy();
                let profile = ReadProfile::STANDARD;
                let (mut optical, optical_profile) = match open_scsi_optical_for_scan(
                    &scsi_target,
                    profile,
                    Some(cancel),
                    probed_profile,
                )? {
                    OpenedScanOptical::Cdda(mut cdda_source) => {
                        return cdda::scan_cdda_source(&mut cdda_source, cancel, on_progress);
                    }
                    OpenedScanOptical::Optical {
                        transport,
                        optical_profile,
                    } => (transport, optical_profile),
                };
                let total = u64::from(optical.total_sectors());
                if sacd::probe_optical_transport_for_sacd(&mut optical, optical_profile, total) {
                    return sacd::scan_optical_sacd(
                        optical,
                        total,
                        &scsi_target,
                        profile,
                        cancel,
                        on_progress,
                    );
                }
                match open_optical_udf_medium_from_optical_transport(
                    optical,
                    &scsi_target,
                    profile,
                    Some(cancel),
                    false,
                )? {
                    OpticalUdfMedium::Dvda(dvda_src) => {
                        let adapter = uvrip_dvda::UdfDvdaAdapter::new(*dvda_src);
                        dvda::scan_dvda_source(&adapter, cancel, on_progress)
                    }
                    OpticalUdfMedium::Bdmv(catalog) => {
                        scan_bound_source(catalog.as_ref(), cancel, on_progress)
                    }
                }
            }
            Err(err) => Err(map_udf_open_error(&path, &err)),
        }
    }

    fn rip(
        &self,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<PathBuf, EngineError> {
        self.rip_detailed(request, cancel, on_progress)
            .map(|output| output.path)
    }

    #[allow(clippy::too_many_lines)]
    fn rip_detailed(
        &self,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<RipOutput, EngineError> {
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        if sacd::is_sacd_url(&request.device) {
            return sacd::rip_sacd_url(request, cancel, on_progress);
        }
        let path = resolve_local_source_path(&request.device);
        if let Some(mut cdda_source) = cdda::try_open_non_scsi_cdda_source(&request.device, &path)?
        {
            return cdda::rip_cdda_source(&mut cdda_source, request, cancel, on_progress);
        }
        let is_bdmv_dir = is_bdmv_directory(&path);
        let is_dvda_dir = uvrip_dvda::resolve_audio_ts_dir(&path).is_some();
        if cfg!(any(windows, target_os = "linux", target_os = "macos")) {
            let optical_device = resolve_optical_device_for_rip(&request.device);
            let effective_profile = if is_dvda_dir && optical_device.is_some() {
                Some(request.read_profile.unwrap_or(ReadProfile::STANDARD))
            } else {
                default_optical_rip_profile(
                    std::env::consts::OS,
                    &path,
                    optical_device.as_deref(),
                    request.read_profile,
                    || {
                        DirBdmvCatalog::open(&path)?
                            .open_disc_key_context()
                            .map(|ctx| ctx.is_some())
                    },
                )?
            };
            if let (Some(profile), Some(optical_device)) = (effective_profile, optical_device) {
                return self.rip_optical_with_profile(
                    &path,
                    &optical_device,
                    profile,
                    request,
                    cancel,
                    on_progress,
                );
            }
        }
        if is_dvda_dir {
            let source = uvrip_dvda::DirDvdaSource::open(&path)
                .map_err(|err| EngineError::ReadError(err.to_string()))?;
            return dvda::rip_dvda_source(&source, request, cancel, on_progress);
        }
        if is_bdmv_dir {
            let catalog = DirBdmvCatalog::open(&path)?;
            let drive_key = canonical_drive_key(catalog.bdmv_root());
            rip_bdmv_source_detailed(
                &catalog,
                drive_key,
                request,
                &self.coordinator,
                cancel,
                on_progress,
            )
        } else if sacd::is_sacd_iso_file(&path) {
            sacd::rip_sacd_iso(&path, request, cancel, on_progress)
        } else {
            let probed_profile = match cdda::probe_optical_cdda_or_profile(&request.device)? {
                cdda::OpticalCddaProbe::Cdda(mut cdda_source) => {
                    return cdda::rip_cdda_source(&mut cdda_source, request, cancel, on_progress);
                }
                cdda::OpticalCddaProbe::NotCdda(profile) => profile,
            };
            #[cfg(not(windows))]
            let _ = probed_profile;
            #[cfg(windows)]
            if is_optical_device_path(&request.device)
                && sacd::is_sacd_profile_eligible(probed_profile)
            {
                let profile = request.read_profile.unwrap_or(ReadProfile::STANDARD);
                if let Ok(mut optical) =
                    ScsiOpticalTransport::open(request.device.trim(), profile.command)
                {
                    let total = u64::from(optical.total_sectors());
                    if sacd::probe_optical_transport_for_sacd(&mut optical, probed_profile, total) {
                        return sacd::rip_optical_sacd(
                            optical,
                            total,
                            request.device.trim(),
                            profile,
                            request,
                            cancel,
                            on_progress,
                        );
                    }
                }
            }
            if path.is_dir() {
                return Err(EngineError::NoDisc(format!(
                    "no unencrypted BDMV or DVD-Audio AUDIO_TS directory found at {}",
                    path.display()
                )));
            }
            let mut reader =
                open_udf_reader(&path).map_err(|err| map_udf_open_error(&path, &err))?;
            if let Some(profile) = request.read_profile {
                reader = reader.with_max_chunk_sectors(profile.chunk_sectors());
            }
            let volume = UdfVolume::open(reader).map_err(|err| {
                EngineError::ReadError(format!(
                    "failed to parse UDF volume {}: {err}",
                    path.display()
                ))
            })?;
            let dvda_src = UdfDvdaSource::new(volume);
            if dvda_src.has_audio_ts() {
                let adapter = uvrip_dvda::UdfDvdaAdapter::new(dvda_src);
                return dvda::rip_dvda_source(&adapter, request, cancel, on_progress);
            }
            let mut bdmv_source = UdfBdmvSource::new(dvda_src.into_volume());
            if let Some(profile) = request.read_profile {
                bdmv_source = bdmv_source.with_read_profile(profile);
            }
            let catalog = UdfBdmvCatalog::from_udf_source(bdmv_source, &path)?;
            let drive_key = canonical_drive_key(catalog.image_path());
            rip_bdmv_source_detailed(
                &catalog,
                drive_key,
                request,
                &self.coordinator,
                cancel,
                on_progress,
            )
        }
    }

    fn compatibility(&self, device: &str) -> Result<CompatibilityInfo, EngineError> {
        self.compatibility_with_options(device, false)
    }

    #[allow(clippy::too_many_lines)]
    fn compatibility_with_options(
        &self,
        device: &str,
        allow_non_lan: bool,
    ) -> Result<CompatibilityInfo, EngineError> {
        if sacd::is_sacd_url(device) {
            return sacd::compatibility_sacd_url(device, allow_non_lan);
        }
        let path = resolve_local_source_path(device);
        if let Some(mut cdda_source) = cdda::try_open_non_scsi_cdda_source(device, &path)? {
            return cdda::compatibility_cdda_source(&mut cdda_source, device);
        }
        if is_bdmv_directory(&path) {
            let catalog = DirBdmvCatalog::open(&path)?;
            return Ok(CompatibilityInfo {
                manufacturer: "LOCAL".to_string(),
                product: "Unencrypted BDMV Directory".to_string(),
                revision: env!("CARGO_PKG_VERSION").to_string(),
                platform: std::env::consts::OS.to_string(),
                firmware_version: "N/A".to_string(),
                firmware_type: "Filesystem".to_string(),
                firmware_support: "Yes".to_string(),
                drive_init_status: "Not required".to_string(),
                drive_init_mode: "Local BDMV directory".to_string(),
                bd_raw_data_read: true,
                status: "ready".to_string(),
                message: format!(
                    "Ready to read unencrypted BDMV directory '{}' at {}",
                    catalog.disc_label(),
                    catalog.bdmv_root().display()
                ),
            });
        }
        if uvrip_dvda::resolve_audio_ts_dir(&path).is_some() {
            let source = uvrip_dvda::DirDvdaSource::open(&path)
                .map_err(|err| EngineError::ReadError(err.to_string()))?;
            return dvda::compatibility_for_dvda(&source, &path, true);
        }
        #[cfg(target_os = "linux")]
        if is_linux_optical_device_path(&path) {
            let profile = ReadProfile::STANDARD;
            let (mut optical, optical_profile) =
                match open_scsi_optical_for_scan(device.trim(), profile, None, None)? {
                    OpenedScanOptical::Cdda(mut cdda_source) => {
                        return cdda::compatibility_cdda_source(&mut cdda_source, device);
                    }
                    OpenedScanOptical::Optical {
                        transport,
                        optical_profile,
                    } => (transport, optical_profile),
                };
            let total = u64::from(optical.total_sectors());
            if sacd::probe_optical_transport_for_sacd(&mut optical, optical_profile, total) {
                return sacd::compatibility_optical_sacd(optical, total, device.trim(), profile);
            }
            return match open_optical_udf_medium_from_optical_transport(
                optical,
                device.trim(),
                profile,
                None,
                false,
            )? {
                OpticalUdfMedium::Dvda(dvda_src) => {
                    let adapter = uvrip_dvda::UdfDvdaAdapter::new(*dvda_src);
                    dvda::compatibility_for_dvda(&adapter, &path, false)
                }
                OpticalUdfMedium::Bdmv(catalog) => compatibility_for_udf_catalog(&catalog),
            };
        }
        #[cfg(target_os = "macos")]
        if is_macos_ioreg_selector(&path.to_string_lossy()) {
            let scsi_target = path.to_string_lossy();
            let profile = ReadProfile::STANDARD;
            let (mut optical, optical_profile) =
                match open_scsi_optical_for_scan(&scsi_target, profile, None, None)? {
                    OpenedScanOptical::Cdda(mut cdda_source) => {
                        return cdda::compatibility_cdda_source(&mut cdda_source, device);
                    }
                    OpenedScanOptical::Optical {
                        transport,
                        optical_profile,
                    } => (transport, optical_profile),
                };
            let total = u64::from(optical.total_sectors());
            if sacd::probe_optical_transport_for_sacd(&mut optical, optical_profile, total) {
                return sacd::compatibility_optical_sacd(optical, total, &scsi_target, profile);
            }
            return match open_optical_udf_medium_from_optical_transport(
                optical,
                &scsi_target,
                profile,
                None,
                false,
            )? {
                OpticalUdfMedium::Dvda(dvda_src) => {
                    let adapter = uvrip_dvda::UdfDvdaAdapter::new(*dvda_src);
                    dvda::compatibility_for_dvda(&adapter, &path, false)
                }
                OpticalUdfMedium::Bdmv(catalog) => compatibility_for_udf_catalog(&catalog),
            };
        }
        let probed_profile = match cdda::probe_optical_cdda_or_profile(device)? {
            cdda::OpticalCddaProbe::Cdda(mut cdda_source) => {
                return cdda::compatibility_cdda_source(&mut cdda_source, device);
            }
            cdda::OpticalCddaProbe::NotCdda(profile) => profile,
        };
        #[cfg(not(any(windows, target_os = "macos")))]
        let _ = probed_profile;
        #[cfg(windows)]
        if is_optical_device_path(device) && sacd::is_sacd_profile_eligible(probed_profile) {
            let profile = ReadProfile::STANDARD;
            if let Ok(mut optical) = ScsiOpticalTransport::open(device.trim(), profile.command) {
                let total = u64::from(optical.total_sectors());
                if sacd::probe_optical_transport_for_sacd(&mut optical, probed_profile, total) {
                    return sacd::compatibility_optical_sacd(
                        optical,
                        total,
                        device.trim(),
                        profile,
                    );
                }
            }
        }
        if path.is_dir() {
            return Err(EngineError::NoDisc(format!(
                "no unencrypted BDMV or DVD-Audio AUDIO_TS directory found at {}",
                path.display()
            )));
        }
        if sacd::is_sacd_iso_file(&path) {
            return sacd::compatibility_sacd_iso(&path);
        }
        match open_udf_reader(&path) {
            Ok(reader) => {
                let volume = UdfVolume::open(reader).map_err(|err| {
                    EngineError::ReadError(format!(
                        "failed to parse UDF volume {}: {err}",
                        path.display()
                    ))
                })?;
                let dvda_src = UdfDvdaSource::new(volume);
                if dvda_src.has_audio_ts() {
                    let adapter = uvrip_dvda::UdfDvdaAdapter::new(dvda_src);
                    return dvda::compatibility_for_dvda(&adapter, &path, false);
                }
                let catalog = UdfBdmvCatalog::from_udf_source(
                    UdfBdmvSource::new(dvda_src.into_volume()),
                    &path,
                )?;
                compatibility_for_udf_catalog(&catalog)
            }
            #[cfg(target_os = "macos")]
            Err(err) if should_fallback_macos_udf_scan_to_scsi(&path, &err) => {
                let scsi_target = path.to_string_lossy();
                let profile = ReadProfile::STANDARD;
                let (mut optical, optical_profile) = match open_scsi_optical_for_scan(
                    &scsi_target,
                    profile,
                    None,
                    probed_profile,
                )? {
                    OpenedScanOptical::Cdda(mut cdda_source) => {
                        return cdda::compatibility_cdda_source(&mut cdda_source, device);
                    }
                    OpenedScanOptical::Optical {
                        transport,
                        optical_profile,
                    } => (transport, optical_profile),
                };
                let total = u64::from(optical.total_sectors());
                if sacd::probe_optical_transport_for_sacd(&mut optical, optical_profile, total) {
                    return sacd::compatibility_optical_sacd(optical, total, &scsi_target, profile);
                }
                match open_optical_udf_medium_from_optical_transport(
                    optical,
                    &scsi_target,
                    profile,
                    None,
                    false,
                )? {
                    OpticalUdfMedium::Dvda(dvda_src) => {
                        let adapter = uvrip_dvda::UdfDvdaAdapter::new(*dvda_src);
                        dvda::compatibility_for_dvda(&adapter, &path, false)
                    }
                    OpticalUdfMedium::Bdmv(catalog) => compatibility_for_udf_catalog(&catalog),
                }
            }
            Err(err) => Err(map_udf_open_error(&path, &err)),
        }
    }
}

/// Hybrid CLI backend routing existing local unencrypted BDMV directories and
/// UDF optical images to [`LocalBdmvBackend`] and falling back to [`MockBackend`]
/// when `--mock-titles` or `UVRIP_ENGINE_MOCK=1` is requested.
#[derive(Debug, Clone, Default)]
pub struct HybridBackend {
    local: LocalBdmvBackend,
    mock: MockBackend,
}

impl HybridBackend {
    /// Creates a `HybridBackend` with custom local and mock delegates.
    #[must_use]
    pub const fn new(local: LocalBdmvBackend, mock: MockBackend) -> Self {
        Self { local, mock }
    }
}

pub(crate) fn mock_mode_enabled() -> bool {
    std::env::var("UVRIP_ENGINE_MOCK")
        .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
}

pub(crate) fn should_use_mock_for_device(device: &str, mock_titles: Option<u32>) -> bool {
    mock_titles.is_some() || mock_mode_enabled() || device.trim().starts_with("mock://")
}

impl EngineBackend for HybridBackend {
    fn drives(&self) -> Result<Vec<DriveInfo>, EngineError> {
        if mock_mode_enabled() {
            return self.mock.drives();
        }
        self.local.drives()
    }

    fn scan(
        &self,
        device: &str,
        options: &ScanOptions,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<Vec<TitleInfo>, EngineError> {
        self.scan_with_metadata(device, options, cancel, on_progress)
            .map(|output| output.titles)
    }

    #[allow(clippy::too_many_lines)]
    fn scan_with_metadata(
        &self,
        device: &str,
        options: &ScanOptions,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<ScanOutput, EngineError> {
        if should_use_mock_for_device(device, options.mock_titles) {
            return self
                .mock
                .scan_with_metadata(device, options, cancel, on_progress);
        }
        self.local
            .scan_with_metadata(device, options, cancel, on_progress)
    }

    fn rip(
        &self,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<PathBuf, EngineError> {
        self.rip_detailed(request, cancel, on_progress)
            .map(|output| output.path)
    }

    #[allow(clippy::too_many_lines)]
    fn rip_detailed(
        &self,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<RipOutput, EngineError> {
        if should_use_mock_for_device(&request.device, None) {
            return self.mock.rip_detailed(request, cancel, on_progress);
        }
        self.local.rip_detailed(request, cancel, on_progress)
    }

    fn compatibility(&self, device: &str) -> Result<CompatibilityInfo, EngineError> {
        self.compatibility_with_options(device, false)
    }

    fn compatibility_with_options(
        &self,
        device: &str,
        allow_non_lan: bool,
    ) -> Result<CompatibilityInfo, EngineError> {
        if should_use_mock_for_device(device, None) {
            return self.mock.compatibility(device);
        }
        self.local.compatibility_with_options(device, allow_non_lan)
    }
}

fn read_selected_playlist(
    source: &impl BdmvCatalogSource,
    request: &RipRequest,
    name: &str,
    cancel: &CancelToken,
) -> Result<Vec<u8>, EngineError> {
    if !crate::args::is_playlist_name(name) || request.expected_selection.is_none() {
        return Err(EngineError::InvalidArguments(
            "A scanned playlist requires a five-digit .mpls filename and selection ID".into(),
        ));
    }
    let stale = || key_error(crate::rip_source::STALE_SELECTION);
    // Directory scans exclude symlinks and special files. Apply the same
    // rule when opening a single file without a directory listing, while
    // resolving PLAYLIST and `.mpls` case-insensitively on Unix/case-sensitive FS.
    if let Some(root) = source.mounted_bdmv_root() {
        let Some(playlist_dir) = resolve_child_entry(root, "PLAYLIST", true) else {
            return match fs::symlink_metadata(root.join("PLAYLIST")) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => {
                    Err(map_read_io_error("failed to inspect playlist", &err))
                }
                _ => Err(stale()),
            };
        };
        let exact = playlist_dir.join(name);
        match fs::symlink_metadata(&exact) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Err(stale()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if resolve_child_entry(&playlist_dir, name, false).is_none() {
                    return Err(stale());
                }
            }
            Err(err) => return Err(map_read_io_error("failed to inspect playlist", &err)),
        }
    }
    let read = source.read_mpls(name);
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    read.map_err(|err| match err {
        PipelineError::MissingResource(_) => stale(),
        PipelineError::Io { ref source, .. } if source.kind() == io::ErrorKind::NotFound => stale(),
        other => map_pipeline_error(other),
    })
}

fn select_rip_title<S: BdmvCatalogSource>(
    source: &S,
    request: &RipRequest,
    cancel: &CancelToken,
) -> Result<(TitleInfo, u64), EngineError> {
    // The title number comes from the scan. Only the playlist name locates
    // the file. RipSource checks the selection ID again under the drive lease.
    if let Some(name) = request.playlist.as_deref() {
        let bytes = read_selected_playlist(source, request, name, cancel)?;
        let stale = || key_error(crate::rip_source::STALE_SELECTION);
        let parsed = parse_mpls(&bytes).map_err(|_| stale())?;
        if parsed.play_items.is_empty() {
            return Err(stale());
        }
        let title = playlist_title(
            source,
            &source.disc_label(),
            request.title_index,
            name,
            &parsed,
        );
        return Ok((title, estimate_playlist_scratch_bytes(source, &parsed)));
    }

    let mut scratch = 0;
    let titles = enumerate_bdmv_titles(source, cancel, &mut |title, _, parsed| {
        if title.index == request.title_index {
            scratch = estimate_playlist_scratch_bytes(source, parsed);
        }
    })?;
    if titles.is_empty() {
        return Err(EngineError::NoDisc(format!(
            "no usable BDMV playlists found in {}",
            source.disc_label()
        )));
    }
    let target = titles
        .into_iter()
        .find(|title| title.index == request.title_index)
        .ok_or_else(|| {
            if request.expected_selection.is_some() {
                return key_error(crate::rip_source::STALE_SELECTION);
            }
            EngineError::InvalidArguments(format!(
                "title index {} not found in {}",
                request.title_index, request.device
            ))
        })?;

    Ok((target, scratch))
}

fn playlist_title<S: BdmvCatalogSource>(
    source: &S,
    disc_label: &str,
    index: u32,
    playlist_file: &str,
    parsed: &MplsPlaylist,
) -> TitleInfo {
    let duration_ns = ticks_45khz_to_ns(parsed.total_duration_45khz());
    let duration_seconds = duration_ns.saturating_add(500_000_000) / 1_000_000_000;
    let chapters = u32::try_from(parsed.chapters().len()).unwrap_or(u32::MAX);
    let segment_map = format_segment_map(parsed);
    let size_bytes = sum_referenced_m2ts_sizes(source, parsed);
    let canonical_playlist = normalize_playlist_name(playlist_file)
        .unwrap_or_else(|| playlist_file.to_ascii_lowercase());

    TitleInfo {
        index,
        name: format!("{disc_label} - Title {:02}", u64::from(index) + 1),
        duration_seconds,
        size_bytes,
        chapters,
        playlist: canonical_playlist,
        source_filename: format!("{disc_label}_t{index:02}.mkv"),
        selected: false,
        segment_map,
    }
}

fn enumerate_bdmv_titles<S: BdmvCatalogSource>(
    source: &S,
    cancel: &CancelToken,
    observe_title: &mut dyn FnMut(&TitleInfo, &[u8], &MplsPlaylist),
) -> Result<Vec<TitleInfo>, EngineError> {
    let mut playlist_files = source.list_playlists()?;
    playlist_files.sort();
    playlist_files.dedup();

    let disc_label = source.disc_label();
    let mut titles = Vec::with_capacity(playlist_files.len());
    let mut last_playlist_error: Option<EngineError> = None;

    for playlist_file in playlist_files {
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        let mpls_bytes = match source.read_mpls(&playlist_file) {
            Ok(bytes) => bytes,
            Err(err) => {
                let mapped = map_pipeline_error(err);
                if matches!(
                    mapped,
                    EngineError::Cancelled
                        | EngineError::DeviceAccessDenied(_)
                        | EngineError::KeySource { .. }
                ) {
                    return Err(mapped);
                }
                last_playlist_error = Some(mapped);
                continue;
            }
        };
        let parsed = match parse_mpls(&mpls_bytes) {
            Ok(parsed) => parsed,
            Err(err) => {
                last_playlist_error = Some(EngineError::ReadError(format!(
                    "failed to parse MPLS {playlist_file}: {err}"
                )));
                continue;
            }
        };
        if parsed.play_items.is_empty() {
            continue;
        }

        let index = u32::try_from(titles.len()).unwrap_or(u32::MAX);
        let title = playlist_title(source, &disc_label, index, &playlist_file, &parsed);
        observe_title(&title, &mpls_bytes, &parsed);
        titles.push(title);
    }

    if titles.is_empty() {
        if let Some(err) = last_playlist_error {
            return Err(err);
        }
    }

    Ok(titles)
}

fn format_segment_map(playlist: &MplsPlaylist) -> String {
    let mut map = String::new();
    for (idx, item) in playlist.play_items.iter().enumerate() {
        if idx > 0 {
            map.push(',');
        }
        let trimmed = item.clip_name.trim();
        if let Ok(num) = trimmed.parse::<u32>() {
            let _ = write!(map, "{num}");
        } else {
            map.push_str(trimmed);
        }
    }
    map
}

fn sum_referenced_m2ts_sizes<S: BdmvCatalogSource>(source: &S, playlist: &MplsPlaylist) -> u64 {
    let mut clips = BTreeSet::new();
    for item in &playlist.play_items {
        clips.insert(item.clip_name.trim().to_owned());
    }
    for sub_path in &playlist.sub_paths {
        if sub_path.sub_path_type == SUB_PATH_TYPE_DV_EL {
            for sub_item in &sub_path.sub_play_items {
                clips.insert(sub_item.clip_name.trim().to_owned());
            }
        }
    }

    let mut total = 0u64;
    for clip in clips {
        if let Some(size) = source.m2ts_size(&clip) {
            total = total.saturating_add(size);
        }
    }
    total
}

fn estimate_playlist_scratch_bytes<S: BdmvCatalogSource>(
    source: &S,
    playlist: &MplsPlaylist,
) -> u64 {
    if !MuxPipelineOptions::default().interleave_dv_stdl {
        return 0;
    }
    let has_hevc_base = playlist.play_items.iter().any(|item| {
        item.stn
            .primary_video
            .iter()
            .any(|stream| stream.coding_type == CODING_HEVC && stream.pid != PID_DV_EL)
    });
    if !has_hevc_base {
        return 0;
    }
    let mut el_bytes = 0u64;
    for sub_path in &playlist.sub_paths {
        if sub_path.sub_path_type == SUB_PATH_TYPE_DV_EL {
            for sub_item in &sub_path.sub_play_items {
                if playlist.sub_item_arrives_with_play_item(sub_item) {
                    continue;
                }
                if let Some(size) = source.m2ts_size(sub_item.clip_name.trim()) {
                    el_bytes = el_bytes.saturating_add(size);
                }
            }
        }
    }
    el_bytes
}

fn canonical_drive_key(path: &Path) -> DriveKey {
    if let Some(registry_id) = path.to_str().and_then(parse_macos_ioreg_selector) {
        return DriveKey::MacOsRegistry { registry_id };
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(registry_id) = path.to_str().and_then(uvrip_scsi::optical_registry_id) {
            return DriveKey::MacOsRegistry { registry_id };
        }
        let canonical = fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .into_owned();
        if let Some(registry_id) = uvrip_scsi::optical_registry_id(&canonical) {
            return DriveKey::MacOsRegistry { registry_id };
        }
        if is_optical_device_path(&path.to_string_lossy()) || is_optical_device_path(&canonical) {
            if let Some(key) = uvrip_transport::resolve_platform_drive_key(path) {
                return key;
            }
        }
        DriveKey::GenericPath(canonical)
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(key) = uvrip_transport::resolve_platform_drive_key(path) {
            return key;
        }
        let canonical = fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .into_owned();
        DriveKey::GenericPath(canonical)
    }
}

fn infer_disc_label(bdmv_root: &Path) -> String {
    let candidate = if bdmv_root
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("BDMV"))
    {
        bdmv_root.parent().and_then(Path::file_name)
    } else {
        bdmv_root.file_name()
    };

    candidate
        .and_then(|name| name.to_str())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("BDMV_DISC")
        .to_string()
}

/// Enumerates locally attached optical drives on Windows, Linux, and macOS.
#[must_use]
pub fn discover_local_optical_drives() -> Vec<DriveInfo> {
    #[cfg(windows)]
    {
        discover_windows_optical_drives()
    }
    #[cfg(target_os = "linux")]
    {
        discover_linux_optical_drives()
    }
    #[cfg(target_os = "macos")]
    {
        discover_macos_optical_drives()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
fn discover_windows_optical_drives() -> Vec<DriveInfo> {
    let mut drives = Vec::new();
    for (idx, hw) in list_optical_drives().into_iter().enumerate() {
        let disc_index = u32::try_from(idx).unwrap_or(u32::MAX);
        if !hw.responsive {
            let name = format!("Optical Drive ({})", hw.device);
            drives.push(DriveInfo {
                id: drive_id(disc_index, &name, &hw.device),
                disc_index,
                name,
                device: hw.device,
                disc_name: String::new(),
                state: "unresponsive".to_string(),
                status_text:
                    "Drive is not responding. Unplug its USB and power, then reconnect it."
                        .to_string(),
            });
            continue;
        }
        let root_path = PathBuf::from(format!("{}:\\", hw.letter));
        let bdmt_name = resolve_bdmv_root(&root_path)
            .map(|root| read_bdmt_from_dir(&root))
            .and_then(|meta| meta.disc_name);
        let disc_name = bdmt_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| hw.volume_label.clone());
        let mut label_parts = Vec::new();
        if !hw.vendor.is_empty() {
            label_parts.push(hw.vendor.as_str());
        }
        if !hw.product.is_empty() {
            label_parts.push(hw.product.as_str());
        }
        let name = if label_parts.is_empty() {
            format!("Optical Drive ({})", hw.device)
        } else {
            label_parts.join(" ")
        };
        let has_media = hw.has_media || !disc_name.is_empty();
        let state = if has_media { "ready" } else { "empty" }.to_string();
        let status_text = if !disc_name.is_empty() {
            format!("Disc ready: {disc_name}")
        } else if has_media {
            "Disc inserted".to_string()
        } else {
            "No disc inserted".to_string()
        };
        let id = drive_id(disc_index, &name, &hw.device);
        drives.push(DriveInfo {
            id,
            disc_index,
            name,
            device: hw.device,
            disc_name,
            state,
            status_text,
        });
    }
    drives
}

#[cfg(target_os = "linux")]
fn discover_linux_optical_drives() -> Vec<DriveInfo> {
    linux_drive_list(list_optical_drives(), &linux_mount_map())
}

#[cfg(any(target_os = "linux", test))]
fn linux_drive_list(
    hardware: Vec<uvrip_scsi::OpticalDriveInfo>,
    mounts: &[(String, PathBuf)],
) -> Vec<DriveInfo> {
    let mut drives = Vec::new();
    for (idx, hw) in hardware.into_iter().enumerate() {
        let disc_index = u32::try_from(idx).unwrap_or(u32::MAX);
        if !hw.responsive {
            let name = format!("Optical Drive ({})", hw.device);
            drives.push(DriveInfo {
                id: drive_id(disc_index, &name, &hw.device),
                disc_index,
                name,
                device: hw.device,
                disc_name: String::new(),
                state: "unresponsive".to_string(),
                status_text:
                    "Drive is not responding. Unplug its USB and power, then reconnect it."
                        .to_string(),
            });
            continue;
        }
        let vendor = hw.vendor.trim();
        let product = hw.product.trim();
        let name = match (vendor.is_empty(), product.is_empty()) {
            (false, false) => format!("{vendor} {product}"),
            (false, true) => vendor.to_owned(),
            (true, false) => product.to_owned(),
            (true, true) => format!("Optical Drive ({})", hw.device),
        };
        let mount = linux_mountpoint_for_device_in_mounts(&hw.device, mounts);
        let disc_name = mount
            .as_deref()
            .and_then(|mp| {
                resolve_bdmv_root(mp).and_then(|root| read_bdmt_from_dir(&root).disc_name)
            })
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                let label = hw.volume_label.trim();
                (!label.is_empty()).then(|| label.to_owned())
            })
            .or_else(|| {
                mount.as_deref().and_then(|mp| {
                    mp.file_name()
                        .and_then(|n| n.to_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
            })
            .unwrap_or_default();
        let has_media = hw.has_media || mount.is_some() || !disc_name.is_empty();
        let state = if has_media { "ready" } else { "empty" }.to_string();
        let status_text = if !disc_name.is_empty() {
            format!("Disc ready: {disc_name}")
        } else if has_media {
            "Disc inserted".to_string()
        } else {
            "No disc inserted".to_string()
        };
        let id = drive_id(disc_index, &name, &hw.device);
        drives.push(DriveInfo {
            id,
            disc_index,
            name,
            device: hw.device,
            disc_name,
            state,
            status_text,
        });
    }
    drives
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_candidate_local_disk_mount(mount_path: &Path, mnt_from: &str) -> bool {
    mnt_from.starts_with("/dev/disk")
        && mount_path != Path::new("/")
        && !mount_path.starts_with("/System")
        && !mount_path.starts_with("/private/var/vm")
}

#[cfg(target_os = "macos")]
fn discover_macos_optical_drives() -> Vec<DriveInfo> {
    let mut mounts = Vec::new();
    for (path, mnt_from) in uvrip_transport::list_macos_mounts() {
        if !is_macos_candidate_local_disk_mount(&path, &mnt_from) {
            continue;
        }
        if is_bdmv_directory(&path) {
            let disk = path
                .to_str()
                .and_then(|p| uvrip_scsi::optical_disk(p).ok().flatten());
            mounts.push((path, disk));
        }
    }
    macos_drive_list(uvrip_scsi::optical_services(), mounts)
}

#[cfg(any(target_os = "macos", test))]
fn macos_drive_list(
    services: Vec<(u64, uvrip_scsi::OpticalDriveInfo)>,
    mut mounts: Vec<(PathBuf, Option<String>)>,
) -> Vec<DriveInfo> {
    mounts.sort_by(|a, b| a.0.cmp(&b.0));
    let mut drives = Vec::new();
    let mut listed = HashSet::new();
    for (registry, hw) in services {
        let mount = mounts
            .iter()
            .find(|(_, disk)| disk.as_ref() == Some(&hw.device))
            .map(|(path, _)| path);
        listed.insert(hw.device.clone());
        let disc_index = u32::try_from(drives.len()).unwrap_or(u32::MAX);
        if !hw.responsive {
            let name = format!("Optical Drive ({})", hw.device);
            drives.push(DriveInfo {
                id: drive_id(disc_index, &name, &format!("ioreg:{registry:016x}")),
                disc_index,
                name,
                device: hw.device,
                disc_name: String::new(),
                state: "unresponsive".into(),
                status_text:
                    "Drive is not responding. Unplug its USB and power, then reconnect it.".into(),
            });
            continue;
        }
        let name_parts: Vec<&str> = [hw.vendor.trim(), hw.product.trim(), hw.revision.trim()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect();
        let name = if name_parts.is_empty() {
            format!("Optical Drive ({})", hw.device)
        } else {
            name_parts.join(" ")
        };
        let disc_name = mount.map_or_else(String::new, |path| macos_volume_name(path));
        let (state, status_text) = if mount.is_some() {
            ("ready", format!("Disc ready: {disc_name}"))
        } else if hw.has_media {
            (
                "loaded",
                "Optical media present without a mounted BDMV directory".into(),
            )
        } else {
            ("empty", "No optical media detected".into())
        };
        drives.push(DriveInfo {
            id: drive_id(disc_index, &name, &format!("ioreg:{registry:016x}")),
            disc_index,
            name,
            device: hw.device,
            disc_name,
            state: state.into(),
            status_text,
        });
    }
    // Preserve mounted images and BDMV volumes when registry access is unavailable.
    for (path, disk) in mounts {
        if disk.is_some_and(|disk| !listed.insert(disk)) {
            continue;
        }
        let disc_index = u32::try_from(drives.len()).unwrap_or(u32::MAX);
        let device = path.to_string_lossy().into_owned();
        let disc_name = macos_volume_name(&path);
        let name = format!("Mounted Optical Volume ({disc_name})");
        drives.push(DriveInfo {
            id: drive_id(disc_index, &name, &device),
            disc_index,
            name,
            device,
            status_text: format!("Disc ready: {disc_name}"),
            disc_name,
            state: "ready".into(),
        });
    }
    drives
}

#[cfg(any(target_os = "macos", test))]
fn macos_volume_name(path: &Path) -> String {
    resolve_bdmv_root(path)
        .and_then(|root| read_bdmt_from_dir(&root).disc_name)
        .or_else(|| {
            path.file_name()?
                .to_str()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "Optical Volume".to_string())
}

#[cfg(any(target_os = "linux", test))]
fn unescape_proc_mounts_path(raw: &str) -> PathBuf {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let (d0, d1, d2) = (bytes[i + 1], bytes[i + 2], bytes[i + 3]);
            if (b'0'..=b'3').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let value = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(value);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(OsString::from_vec(out))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(&out).into_owned())
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_mount_map(contents: &str) -> Vec<(String, PathBuf)> {
    let mut entries = Vec::new();
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let (Some(raw_dev), Some(raw_mount)) = (parts.next(), parts.next()) else {
            continue;
        };
        if raw_dev.starts_with("/dev/") {
            let dev = unescape_proc_mounts_path(raw_dev)
                .to_string_lossy()
                .into_owned();
            entries.push((dev, unescape_proc_mounts_path(raw_mount)));
        }
    }
    entries
}

#[cfg(target_os = "linux")]
fn linux_mount_map() -> Vec<(String, PathBuf)> {
    let raw = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    parse_linux_mount_map(&raw)
        .into_iter()
        .map(|(dev, mount)| {
            let canonical = fs::canonicalize(&dev)
                .ok()
                .and_then(|p| p.into_os_string().into_string().ok())
                .unwrap_or(dev);
            (canonical, mount)
        })
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_sr_index(name: &str) -> Option<u32> {
    let suffix = name.strip_prefix("sr")?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    suffix.parse::<u32>().ok()
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_sg_index(name: &str) -> Option<u32> {
    let suffix = name.strip_prefix("sg")?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    suffix.parse::<u32>().ok()
}

#[cfg(test)]
fn sort_linux_sr_names(names: &mut [String]) {
    names.sort_by(|a, b| {
        parse_linux_sr_index(a)
            .cmp(&parse_linux_sr_index(b))
            .then_with(|| a.cmp(b))
    });
}

#[cfg(any(target_os = "linux", test))]
fn is_linux_sr_device_path(path: &Path) -> bool {
    path.to_str()
        .and_then(|text| text.strip_prefix("/dev/"))
        .is_some_and(|name| parse_linux_sr_index(name).is_some())
}

#[cfg(any(target_os = "linux", test))]
fn is_linux_sg_node(path: &Path) -> bool {
    path.to_str()
        .and_then(|text| text.strip_prefix("/dev/"))
        .is_some_and(|name| parse_linux_sg_index(name).is_some())
}

#[cfg(test)]
pub(crate) fn is_linux_sg_device_path(path: &Path) -> bool {
    is_linux_sg_node(path)
        || (path.starts_with("/dev/")
            && fs::canonicalize(path).is_ok_and(|target| is_linux_sg_node(&target)))
}

#[cfg(any(target_os = "linux", test))]
fn is_linux_optical_device_node(path: &Path) -> bool {
    is_linux_sr_device_path(path) || is_linux_sg_node(path)
}

/// Returns `true` when `path` is a direct Linux optical device node (`/dev/srN`
/// or `/dev/sgN`) or a `/dev/` symlink resolving to one.
///
/// Unmounted `/dev/srN` nodes must use SCSI optical transport rather than
/// `FileSectorReader` (`O_NONBLOCK`), because Linux `sr` skips spin-up waits
/// and reports a dummy `0x1fffff` (524,287-sector) capacity under `O_NONBLOCK`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_linux_optical_device_path(path: &Path) -> bool {
    is_linux_optical_device_node(path)
        || (path.starts_with("/dev/")
            && fs::canonicalize(path).is_ok_and(|target| is_linux_optical_device_node(&target)))
}

#[cfg(any(target_os = "linux", test))]
fn is_linux_optical_mount_source(dev: &str) -> bool {
    if is_optical_device_path(dev) {
        return true;
    }
    dev.starts_with("/dev/")
        && fs::canonicalize(dev).is_ok_and(|target| is_linux_sr_device_path(&target))
}

#[cfg(any(target_os = "linux", test))]
fn linux_optical_device_for_mount_path_in_map(
    path: &Path,
    mounts: &[(String, PathBuf)],
) -> Option<String> {
    let (best_dev, _) = mounts
        .iter()
        .filter(|(_, mountpoint)| path.starts_with(mountpoint))
        .max_by(|(dev_a, mp_a), (dev_b, mp_b)| {
            mp_a.components()
                .count()
                .cmp(&mp_b.components().count())
                .then_with(|| mp_a.as_os_str().len().cmp(&mp_b.as_os_str().len()))
                .then_with(|| dev_a.cmp(dev_b))
        })?;
    if !is_linux_optical_mount_source(best_dev) {
        return None;
    }
    Some(
        fs::canonicalize(best_dev)
            .ok()
            .filter(|target| is_linux_sr_device_path(target))
            .and_then(|target| target.into_os_string().into_string().ok())
            .unwrap_or_else(|| best_dev.clone()),
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_optical_device_for_mount_path(path: &Path) -> Option<String> {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mounts = linux_mount_map();
    linux_optical_device_for_mount_path_in_map(&canonical, &mounts)
}

#[cfg(any(target_os = "linux", test))]
fn linux_mountpoint_for_device_in_mounts(
    device: &str,
    mounts: &[(String, PathBuf)],
) -> Option<PathBuf> {
    if let Some((_, mp)) = mounts.iter().find(|(dev, _)| dev == device) {
        return Some(mp.clone());
    }
    let canonical = fs::canonicalize(device).ok()?;
    let canonical_str = canonical.to_string_lossy();
    mounts
        .iter()
        .find(|(dev, _)| {
            dev == canonical_str.as_ref()
                || fs::canonicalize(dev).is_ok_and(|dev_canon| dev_canon == canonical)
        })
        .map(|(_, mp)| mp.clone())
}

#[cfg(target_os = "linux")]
fn linux_mountpoint_for_device(device: &str) -> Option<PathBuf> {
    let mounts = linux_mount_map();
    linux_mountpoint_for_device_in_mounts(device, &mounts)
}

fn strip_ext_case_insensitive<'a>(name: &'a str, ext: &str) -> &'a str {
    let trimmed = name.trim();
    if trimmed.len() >= ext.len() && trimmed[trimmed.len() - ext.len()..].eq_ignore_ascii_case(ext)
    {
        &trimmed[..trimmed.len() - ext.len()]
    } else {
        trimmed
    }
}

fn collect_udf_bdmv_disc_files<R: SectorReader>(
    vol: &mut UdfVolume<R>,
) -> Result<(String, Vec<(String, u64)>), UdfError> {
    let udf_root = match vol.list_dir("BDMV") {
        Ok(_) => "BDMV".to_owned(),
        Err(UdfError::FileNotFound(_) | UdfError::NotADirectory(_)) => "/".to_owned(),
        Err(err) => return Err(err),
    };
    let mut files = Vec::new();
    walk_udf_disc_files(vol, &udf_root, "BDMV", 0, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((udf_root, files))
}

fn walk_udf_disc_files<R: SectorReader>(
    vol: &mut UdfVolume<R>,
    udf_dir: &str,
    out_prefix: &str,
    depth: usize,
    out: &mut Vec<(String, u64)>,
) -> Result<(), UdfError> {
    if depth > MAX_DISC_WALK_DEPTH {
        return Ok(());
    }
    let entries = match vol.list_dir(udf_dir) {
        Ok(entries) => entries,
        Err(UdfError::FileNotFound(_) | UdfError::NotADirectory(_)) => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        if udf_dir == "/" && entry.name.eq_ignore_ascii_case("AACS") {
            continue;
        }
        let udf_child = if udf_dir == "/" {
            entry.name.clone()
        } else {
            format!("{udf_dir}/{}", entry.name)
        };
        let rel = format!("{out_prefix}/{}", entry.name);
        if entry.is_dir {
            walk_udf_disc_files(vol, &udf_child, &rel, depth + 1, out)?;
        } else {
            match vol.stat_icb(entry.icb.location) {
                Ok(meta) if !meta.is_dir => out.push((rel, meta.size)),
                Ok(_) | Err(UdfError::FileNotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

fn collect_udf_bdj_manifests<R: SectorReader>(
    vol: &mut UdfVolume<R>,
    udf_bdmv_dir: &str,
) -> Vec<(String, String)> {
    let mut manifests = Vec::new();
    for subdir in ["JAR", "BDJO", "META"] {
        let udf_sub = if udf_bdmv_dir == "/" {
            subdir.to_owned()
        } else {
            format!("{udf_bdmv_dir}/{subdir}")
        };
        let out_prefix = format!("BDMV/{subdir}");
        walk_udf_bdj_manifests(vol, &udf_sub, &out_prefix, 0, &mut manifests);
    }
    manifests.sort_by(|a, b| a.0.cmp(&b.0));
    manifests
}

fn walk_udf_bdj_manifests<R: SectorReader>(
    vol: &mut UdfVolume<R>,
    udf_dir: &str,
    out_prefix: &str,
    depth: usize,
    out: &mut Vec<(String, String)>,
) {
    if depth > MAX_BDJ_WALK_DEPTH || out.len() >= MAX_BDJ_MANIFEST_FILES {
        return;
    }
    let Ok(entries) = vol.list_dir(udf_dir) else {
        return;
    };
    for entry in entries {
        if out.len() >= MAX_BDJ_MANIFEST_FILES {
            break;
        }
        let udf_child = if udf_dir == "/" {
            entry.name.clone()
        } else {
            format!("{udf_dir}/{}", entry.name)
        };
        let rel = format!("{out_prefix}/{}", entry.name);
        if entry.is_dir {
            walk_udf_bdj_manifests(vol, &udf_child, &rel, depth + 1, out);
        } else if is_static_bdj_manifest_name(&entry.name) {
            let Ok(meta) = vol.stat_icb(entry.icb.location) else {
                continue;
            };
            if meta.is_dir || meta.size > MAX_BDJ_MANIFEST_BYTES {
                continue;
            }
            if let Ok(bytes) = vol.read_file(&udf_child) {
                if let Ok(contents) = String::from_utf8(bytes) {
                    out.push((rel, contents));
                }
            }
        }
    }
}

fn walk_disc_files(dir: &Path, prefix: &str, depth: usize, out: &mut Vec<(String, u64)>) {
    if depth > MAX_DISC_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let rel = format!("{prefix}/{name_str}");
        if file_type.is_dir() {
            walk_disc_files(&entry.path(), &rel, depth + 1, out);
        } else if file_type.is_file() {
            if let Ok(meta) = entry.metadata() {
                out.push((rel, meta.len()));
            }
        }
    }
}

fn is_static_bdj_manifest_name(file_name: &str) -> bool {
    if file_name.eq_ignore_ascii_case("dcx.xml")
        || file_name.eq_ignore_ascii_case("playlists.xml")
        || file_name.eq_ignore_ascii_case("manifest.mf")
    {
        return true;
    }
    Path::new(file_name)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("xml")
                || ext.eq_ignore_ascii_case("properties")
                || ext.eq_ignore_ascii_case("txt")
                || ext.eq_ignore_ascii_case("mf")
        })
}

fn walk_bdj_manifests(dir: &Path, prefix: &str, depth: usize, out: &mut Vec<(String, String)>) {
    if depth > MAX_BDJ_WALK_DEPTH || out.len() >= MAX_BDJ_MANIFEST_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_BDJ_MANIFEST_FILES {
            break;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let rel = format!("{prefix}/{name_str}");
        if file_type.is_dir() {
            walk_bdj_manifests(&entry.path(), &rel, depth + 1, out);
        } else if file_type.is_file() && is_static_bdj_manifest_name(name_str) {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.len() > MAX_BDJ_MANIFEST_BYTES {
                continue;
            }
            if let Ok(contents) = fs::read_to_string(entry.path()) {
                out.push((rel, contents));
            }
        }
    }
}

fn map_optical_open_error(device: &str, err: &io::Error) -> EngineError {
    event!(
        Level::Error,
        "optical_open_failed",
        format!("Opening optical transport for {device} failed: {err}"),
        device = device,
    );
    match err.kind() {
        io::ErrorKind::WouldBlock => {
            EngineError::DriveBusy(format!("optical drive {device} is busy: {err}"))
        }
        io::ErrorKind::PermissionDenied => {
            EngineError::DeviceAccessDenied(format!("permission denied opening {device}: {err}"))
        }
        io::ErrorKind::NotFound => {
            EngineError::NoDisc(format!("no optical drive or disc found at {device}: {err}"))
        }
        io::ErrorKind::InvalidInput => {
            EngineError::InvalidArguments(format!("invalid optical device path {device}: {err}"))
        }
        _ if is_busy_os_error(err) => {
            EngineError::DriveBusy(format!("optical drive {device} is busy: {err}"))
        }
        _ if is_no_medium_os_error(err) => {
            EngineError::NoDisc(format!("no disc inserted at {device}"))
        }
        _ => EngineError::ReadError(format!(
            "failed to open optical SCSI transport for {device}: {err}"
        )),
    }
}

fn map_udf_open_error(path: &Path, err: &UdfError) -> EngineError {
    let optical = is_optical_device_path(&path.to_string_lossy());
    match err {
        UdfError::Io { source, .. } => match source.kind() {
            io::ErrorKind::WouldBlock => EngineError::DriveBusy(format!(
                "optical drive {} is busy: {source}",
                path.display()
            )),
            io::ErrorKind::PermissionDenied => EngineError::DeviceAccessDenied(format!(
                "permission denied opening {}: {source}",
                path.display()
            )),
            io::ErrorKind::NotFound => EngineError::NoDisc(format!(
                "no UDF optical image or disc found at {}",
                path.display()
            )),
            _ if is_busy_os_error(source) => EngineError::DriveBusy(format!(
                "optical drive {} is busy: {source}",
                path.display()
            )),
            _ if is_no_medium_os_error(source) => {
                EngineError::NoDisc(format!("no disc inserted at {}", path.display()))
            }
            _ if optical => EngineError::ReadError(format!(
                "failed to open optical drive {}: {source}",
                path.display()
            )),
            _ => EngineError::ReadError(format!(
                "failed to open UDF image {}: {err}",
                path.display()
            )),
        },
        _ if optical => EngineError::ReadError(format!(
            "failed to open optical drive {}: {err}",
            path.display()
        )),
        _ => EngineError::ReadError(format!(
            "failed to open UDF image {}: {err}",
            path.display()
        )),
    }
}

fn is_busy_os_error(err: &io::Error) -> bool {
    let Some(code) = err.raw_os_error() else {
        return false;
    };
    #[cfg(unix)]
    {
        code == 16 // EBUSY
    }
    #[cfg(windows)]
    {
        matches!(code, 32 | 33 | 170) // ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_BUSY
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = code;
        false
    }
}

fn is_no_medium_os_error(err: &io::Error) -> bool {
    let Some(code) = err.raw_os_error() else {
        return false;
    };
    #[cfg(target_os = "linux")]
    {
        matches!(code, 6 | 123) // ENXIO | ENOMEDIUM
    }
    #[cfg(target_os = "macos")]
    {
        code == 6 // ENXIO
    }
    #[cfg(windows)]
    {
        matches!(code, 21 | 1110 | 1112) // ERROR_NOT_READY | ERROR_MEDIA_CHANGED | ERROR_NO_MEDIA_IN_DRIVE
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = code;
        false
    }
}

fn is_storage_full_os_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    let Some(code) = err.raw_os_error() else {
        return false;
    };
    #[cfg(target_os = "linux")]
    {
        matches!(code, 28 | 122) // ENOSPC | EDQUOT
    }
    #[cfg(target_os = "macos")]
    {
        matches!(code, 28 | 69) // ENOSPC | EDQUOT
    }
    #[cfg(windows)]
    {
        matches!(code, 39 | 112) // ERROR_HANDLE_DISK_FULL | ERROR_DISK_FULL
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = code;
        false
    }
}

pub(crate) fn map_pipeline_error(err: PipelineError) -> EngineError {
    match err {
        PipelineError::MissingResource(msg) => {
            EngineError::ReadError(format!("missing BDMV resource: {msg}"))
        }
        PipelineError::Io { path, source } => {
            if let Some(error) = source
                .get_ref()
                .and_then(|error| error.downcast_ref::<uvrip_disc_keys::Error>())
            {
                key_error(*error)
            } else {
                map_read_io_error(&format!("I/O error reading {path}"), &source)
            }
        }
        PipelineError::Mpls(e) => EngineError::ReadError(format!("MPLS parse error: {e}")),
        PipelineError::Clpi(e) => EngineError::ReadError(format!("CLPI parse error: {e}")),
        PipelineError::Ts(e) => EngineError::ReadError(format!("BDAV demux error: {e}")),
        PipelineError::Spool { path, source } => map_output_io_error(
            &format!("temporary mux data at {}", path.display()),
            &source,
        ),
        PipelineError::Mkv(MkvError::Io(error)) => {
            map_output_io_error("failed to write Matroska", &error)
        }
        PipelineError::Cancelled => EngineError::Cancelled,
        other => EngineError::MuxError(other.to_string()),
    }
}

fn map_read_io_error(context: &str, err: &io::Error) -> EngineError {
    match err.kind() {
        io::ErrorKind::PermissionDenied => {
            EngineError::DeviceAccessDenied(format!("{context}: {err}"))
        }
        _ => EngineError::ReadError(format!("{context}: {err}")),
    }
}

pub(crate) fn map_output_io_error(context: &str, err: &io::Error) -> EngineError {
    if is_storage_full_os_error(err) {
        return EngineError::InsufficientSpace(format!("{context}: {err}"));
    }
    match err.kind() {
        io::ErrorKind::PermissionDenied => {
            EngineError::DeviceAccessDenied(format!("{context}: {err}"))
        }
        _ => EngineError::MuxError(format!("{context}: {err}")),
    }
}
