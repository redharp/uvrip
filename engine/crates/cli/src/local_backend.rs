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
use uvrip_disc_keys::DiscKeyContext;
use uvrip_domain::disc_id::{matrix256, thediscdb_content_hash};
use uvrip_domain::{
    drive_id, AudioMode, CompatibilityInfo, DriveInfo, RipMode, SubtitleMode, TitleInfo,
    TrackDescriptor,
};
use uvrip_playlist::{
    normalize_playlist_name, resolve_playlists, CrossValidationConfig, HdmvVmConfig,
    PlaylistResolutionInput, ResolutionOutcome,
};
use uvrip_scsi::{extract_windows_drive_letter, list_optical_drives, volume_label_for_path};
use uvrip_transport::{
    DriveKey, DriveLeaseRegistry, FilesystemSpace, PartialFileGuard, PublicationMode,
    RipCoordinator, SpaceLedger,
};
use uvrip_udf::{FileSectorReader, UdfBdmvSource, UdfError, UdfVolume};

use crate::key_commands::key_error;
use crate::protocol::{
    CancelToken, EngineBackend, EngineError, MockBackend, ProgressFrame, ProtocolError, RipRequest,
    ScanOptions, ScanOutput, TitleTracks, TrackInfo,
};
use crate::rip_source::{selection_id, RipSource};

mod bdmt;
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
}

/// Returns `true` when `device` names an optical drive path (a bare Windows
/// drive letter such as `L:`, `L:\`, `\\.\L:`, or a Unix optical device node)
/// rather than a local BDMV directory, UNC path, or `.iso` image file.
#[must_use]
pub(crate) fn is_optical_device_path(device: &str) -> bool {
    let trimmed = device.trim();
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

/// Normalizes OS drive specifiers (`E:`, `\\.\E:`, or a mounted Linux `/dev/srN`
/// or macOS `/dev/diskN`) into the corresponding filesystem root path when probing
/// local BDMV trees.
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
    if trimmed.starts_with("/dev/") {
        if let Some(mount) = uvrip_transport::resolve_macos_mountpoint(trimmed) {
            return mount;
        }
    }
    PathBuf::from(trimmed)
}

/// Resolves the `BDMV` directory root when `path` is either `<disc_root>`
/// containing `BDMV/PLAYLIST` or `<disc_root>/BDMV` containing `PLAYLIST`.
#[must_use]
pub fn resolve_bdmv_root(path: &Path) -> Option<PathBuf> {
    if !path.is_dir() {
        return None;
    }
    let nested = path.join("BDMV");
    if nested.join("PLAYLIST").is_dir() {
        return Some(nested);
    }
    if path.join("PLAYLIST").is_dir() {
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

/// UDF 2.50/2.60 image [`BdmvCatalogSource`] backed by [`UdfBdmvSource`].
#[derive(Debug)]
pub struct UdfBdmvCatalog {
    inner: UdfBdmvSource<FileSectorReader>,
    image_path: PathBuf,
    disc_label: String,
    bdmt: BdmtMetadata,
    stream_sizes: HashMap<String, u64>,
    disc_files: Vec<(String, u64)>,
    index_bdmv: Option<Vec<u8>>,
    movie_object_bdmv: Option<Vec<u8>>,
}

impl UdfBdmvCatalog {
    /// Opens an unencrypted UDF optical image file containing a BDMV tree.
    pub fn open(path: &Path) -> Result<Self, EngineError> {
        if path.is_dir() {
            return Err(EngineError::NoDisc(format!(
                "no unencrypted BDMV directory found at {}",
                path.display()
            )));
        }
        let reader = FileSectorReader::open(path).map_err(|err| map_udf_open_error(path, &err))?;
        let mut inner = UdfBdmvSource::open(reader).map_err(|err| {
            EngineError::ReadError(format!(
                "failed to parse UDF volume {}: {err}",
                path.display()
            ))
        })?;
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
                path.file_stem()
                    .and_then(|s| s.to_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "UDF_DISC".to_owned());
        let disc_files = match inner.collect_bdmv_stream_sizes() {
            Ok(files) => files,
            Err(UdfError::FileNotFound(_)) => Vec::new(),
            Err(err) => {
                return Err(EngineError::ReadError(format!(
                    "failed to read UDF BDMV stream sizes in {}: {err}",
                    path.display()
                )));
            }
        };
        let mut stream_sizes = HashMap::new();
        for (rel_path, size) in &disc_files {
            if let Some(file_name) = rel_path.rsplit('/').next() {
                let stem = strip_ext_case_insensitive(file_name, ".m2ts").to_ascii_lowercase();
                stream_sizes.insert(stem, *size);
            }
        }
        let index_bdmv = inner.read_optional_bdmv_file("index.bdmv").ok().flatten();
        let movie_object_bdmv = inner
            .read_optional_bdmv_file("MovieObject.bdmv")
            .ok()
            .flatten();

        Ok(Self {
            inner,
            image_path: path.to_path_buf(),
            disc_label,
            bdmt,
            stream_sizes,
            disc_files,
            index_bdmv,
            movie_object_bdmv,
        })
    }

    /// Returns the UDF image path on disk.
    #[must_use]
    pub fn image_path(&self) -> &Path {
        &self.image_path
    }
}

impl BdmvSource for UdfBdmvCatalog {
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

impl BdmvCatalogSource for UdfBdmvCatalog {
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

    fn bdmt_metadata(&self) -> BdmtMetadata {
        self.bdmt.clone()
    }
}

/// Filesystem [`BdmvCatalogSource`] backed by [`DirBdmvSource`].
#[derive(Debug, Clone)]
pub struct DirBdmvCatalog {
    bdmv_root: PathBuf,
    inner: DirBdmvSource,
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
            let candidate = self.bdmv_root.join(name);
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
        let playlist_dir = self.bdmv_root.join("PLAYLIST");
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
        let stream_dir = self.bdmv_root.join("STREAM");
        for ext in [".m2ts", ".M2TS"] {
            let path = stream_dir.join(format!("{stem}{ext}"));
            if let Ok(meta) = fs::metadata(&path) {
                if meta.is_file() {
                    return Some(meta.len());
                }
            }
        }
        None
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
            let root = self.bdmv_root.join(subdir);
            if root.is_dir() {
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

fn scan_bdmv_source_with_observer<S: BdmvCatalogSource>(
    source: &S,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    observe_title: &mut dyn FnMut(&TitleInfo, &[u8], &MplsPlaylist),
) -> Result<Vec<TitleInfo>, EngineError> {
    const EPISODE_FLOOR: u64 = 18 * 60;

    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    on_progress(ProgressFrame::new(0.0, "Scanning BDMV playlists"))?;

    let mut titles = enumerate_bdmv_titles(source, cancel, observe_title)?;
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

    // FirstPlayback may only lead to a studio logo. Apply the smart selector's
    // episode floor for ranking when longer material exists, keeping all titles visible.
    let min_seconds = if titles.iter().any(|t| t.duration_seconds >= EPISODE_FLOOR) {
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

    let bdmt = source.bdmt_metadata();
    let toc_playlist_names = map_bdmt_titles_to_playlists(
        &bdmt.title_names,
        index_bdmv.as_deref(),
        movie_object_bdmv.as_deref(),
    );
    let selected_count = titles.iter().filter(|t| t.selected).count();
    let total_count = titles.len();
    let disc_label = source.disc_label();

    for title in &mut titles {
        if let Some(verified) = report.label_for_playlist(&title.playlist) {
            if !verified.name.trim().is_empty() {
                title.name.clone_from(&verified.name);
                continue;
            }
        }
        if let Some(toc_name) = toc_playlist_names.get(&title.playlist) {
            if !toc_name.trim().is_empty() {
                title.name = format_toc_title_name(&disc_label, toc_name);
                continue;
            }
        }
        if selected_count == 1 && title.selected {
            title.name = if total_count == 1 {
                disc_label.clone()
            } else {
                format!("{disc_label} — Main Feature")
            };
        }
    }

    on_progress(ProgressFrame::new(1.0, "Scan complete"))?;
    Ok(titles)
}

/// Rips a single title from a BDMV source into
/// `<output_dir>/title_<idx:02>.mkv`, staging atomically through
/// [`PartialFileGuard`] under [`RipCoordinator`] lease, real OS storage
/// preflight (output + scratch volumes and concurrent reservations), and slot accounting.
pub fn rip_bdmv_source<S: BdmvCatalogSource>(
    source: &S,
    drive_key: DriveKey,
    request: &RipRequest,
    coordinator: &RipCoordinator,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<PathBuf, EngineError> {
    let (mut config, resolved_scratch) = RipStorageConfig::production(&request.output_dir);
    config.scratch_dir = resolved_scratch.as_deref();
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
        Ok(path) => event!(
            Level::Info,
            "rip_finished",
            format!("Saved {}", path.display()),
            path = path.display().to_string(),
            output_bytes = fs::metadata(path).map_or(0, |meta| meta.len()),
            elapsed_ms = elapsed_ms,
        ),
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
) -> Result<PathBuf, EngineError> {
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    on_progress(ProgressFrame::new(0.0, "Opening BDMV playlist"))?;

    let lookup_started = Instant::now();
    let (target, el_scratch_bytes) = select_rip_title(source, request, cancel)?;
    let lookup_ms = lookup_started.elapsed().as_millis() as u64;
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let final_path = request
        .output_dir
        .join(format!("title_{:02}.mkv", request.title_index));
    ensure_output_absent(&final_path)?;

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
    let rip_source = RipSource::open(source, &target.playlist, request, cancel, &job_guard)?;
    maybe_prepare_optical_drive(
        &request.device,
        rip_source.has_disc_context(),
        cancel,
        on_progress,
    )?;
    // Resolved before the staging file exists so a bad track choice leaves nothing behind.
    let retained_pids = retained_stream_pids(rip_source.playlist_bytes(), request)?;
    let total_stream_bytes = estimate_playlist_stream_bytes(
        source,
        rip_source.playlist_bytes(),
        el_scratch_bytes,
        target.size_bytes,
    );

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
    );
    let started_at = Instant::now();
    let mut tracker = RipProgressTracker::new(total_stream_bytes);
    mux_rip_playlist(
        &rip_source,
        &target.playlist,
        partial.file_mut(),
        retained_pids,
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
    Ok(committed)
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
                .is_ok_and(|target| is_linux_sr_device_path(&target))
                .then(|| trimmed.to_owned());
        }
        linux_optical_device_for_mount_path(Path::new(trimmed))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn maybe_prepare_optical_drive(
    device: &str,
    has_disc_context: bool,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<(), EngineError> {
    if !has_disc_context {
        return Ok(());
    }
    if let Some(optical_device) = resolve_optical_device_for_rip(device) {
        on_progress(ProgressFrame::new(0.005, "Preparing optical drive"))?;
        let started = Instant::now();
        let outcome = crate::drive_commands::prepare_optical_drive_for_rip(&optical_device, cancel);
        let elapsed_ms = started.elapsed().as_millis() as u64;
        match &outcome {
            Ok(true) => event!(
                Level::Info,
                "drive_prepared",
                format!("Prepared {optical_device} for protected reads"),
                device = optical_device.as_str(),
                elapsed_ms = elapsed_ms,
            ),
            // Reads go ahead with the drive in whatever state it was already in.
            Ok(false) => event!(
                Level::Warn,
                "drive_prepare_skipped",
                format!(
                    "{optical_device} was not prepared: no matching drive profile, or \
                     direct drive access is unavailable"
                ),
                device = optical_device.as_str(),
                elapsed_ms = elapsed_ms,
            ),
            Err(EngineError::Cancelled) => {}
            Err(error) => event!(
                Level::Error,
                "drive_prepare_failed",
                format!("Preparing {optical_device} failed: {error}"),
                device = optical_device.as_str(),
                code = error.error_code(),
                elapsed_ms = elapsed_ms,
            ),
        }
        outcome?;
    } else {
        event!(
            Level::Debug,
            "drive_prepare_not_applicable",
            "The source is not an optical device path, so no drive preparation ran",
            device = device,
        );
    }
    Ok(())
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
    retained_pids: Option<BTreeSet<u16>>,
    scratch_dir: Option<&Path>,
    started_at: Instant,
    tracker: &mut RipProgressTracker,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<(), EngineError> {
    let options = MuxPipelineOptions {
        retained_pids,
        ..MuxPipelineOptions::default()
    };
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
            &options,
            scratch,
            handle_progress,
        )
    } else {
        uvrip_bdmv_mux::pipeline::mux_bdmv_playlist_with_progress(
            source,
            playlist_name,
            file,
            &options,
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
    if request.audio_pids.is_none()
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
    let mut pids: BTreeSet<u16> = playlist
        .play_items
        .iter()
        .flat_map(|item| {
            item.stn
                .primary_video
                .iter()
                .chain(&item.stn.secondary_video)
        })
        .map(|stream| stream.pid)
        .collect();
    pids.extend(match &request.audio_pids {
        Some(picked) => picked_pids("audio", picked, &tracks.audio)?,
        None => policy_pids(&tracks.audio, |candidates| {
            policy.select_audio_tracks(candidates)
        }),
    });
    pids.extend(match &request.subtitle_pids {
        Some(picked) => picked_pids("subtitle", picked, &tracks.subtitles)?,
        None => policy_pids(&tracks.subtitles, |candidates| {
            policy.select_subtitle_tracks(candidates)
        }),
    });
    Ok(pids)
}

fn picked_pids(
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

fn policy_pids(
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
fn title_tracks(playlist: &MplsPlaylist) -> TitleTracks {
    let mut tracks = TitleTracks::default();
    for item in &playlist.play_items {
        for stream in &item.stn.primary_audio {
            add_track(&mut tracks.audio, stream);
        }
        for stream in &item.stn.pg_streams {
            if stream.coding_type == CODING_PGS {
                add_track(&mut tracks.subtitles, stream);
            }
        }
    }
    tracks
}

fn add_track(tracks: &mut Vec<TrackInfo>, stream: &StnStream) {
    let language = stream.language_str().unwrap_or_default();
    if let Some(track) = tracks.iter_mut().find(|track| track.pid == stream.pid) {
        if track.language.is_empty() {
            language.clone_into(&mut track.language);
        }
    } else {
        tracks.push(TrackInfo {
            pid: stream.pid,
            codec: codec_label(stream.coding_type),
            language: language.to_owned(),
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
    let scanned = scan_bdmv_source_with_observer(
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
    let titles = scanned.inspect_err(|error| {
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
        format!("Found {} title(s)", titles.len()),
        titles = titles.len(),
        elapsed_ms = started.elapsed().as_millis() as u64,
    );
    Ok(ScanOutput {
        disc_name: Some(catalog.disc_label()),
        titles,
        selection_ids,
        tracks,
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

    fn scan_with_metadata(
        &self,
        device: &str,
        _options: &ScanOptions,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<ScanOutput, EngineError> {
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        let path = resolve_local_source_path(device);
        if is_bdmv_directory(&path) {
            let catalog = DirBdmvCatalog::open(&path)?;
            scan_bound_source(&catalog, cancel, on_progress)
        } else {
            let catalog = UdfBdmvCatalog::open(&path)?;
            scan_bound_source(&catalog, cancel, on_progress)
        }
    }

    fn rip(
        &self,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<PathBuf, EngineError> {
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        let path = resolve_local_source_path(&request.device);
        if is_bdmv_directory(&path) {
            let catalog = DirBdmvCatalog::open(&path)?;
            let drive_key = canonical_drive_key(catalog.bdmv_root());
            rip_bdmv_source(
                &catalog,
                drive_key,
                request,
                &self.coordinator,
                cancel,
                on_progress,
            )
        } else {
            let catalog = UdfBdmvCatalog::open(&path)?;
            let drive_key = canonical_drive_key(catalog.image_path());
            rip_bdmv_source(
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
        let path = resolve_local_source_path(device);
        if is_bdmv_directory(&path) {
            let catalog = DirBdmvCatalog::open(&path)?;
            Ok(CompatibilityInfo {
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
            })
        } else {
            let catalog = UdfBdmvCatalog::open(&path)?;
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
        if should_use_mock_for_device(&request.device, None) {
            return self.mock.rip(request, cancel, on_progress);
        }
        self.local.rip(request, cancel, on_progress)
    }

    fn compatibility(&self, device: &str) -> Result<CompatibilityInfo, EngineError> {
        if should_use_mock_for_device(device, None) {
            return self.mock.compatibility(device);
        }
        self.local.compatibility(device)
    }
}

fn select_rip_title<S: BdmvCatalogSource>(
    source: &S,
    request: &RipRequest,
    cancel: &CancelToken,
) -> Result<(TitleInfo, u64), EngineError> {
    // The title number comes from the scan. Only the playlist name locates
    // the file. RipSource checks the selection ID again under the drive lease.
    if let Some(name) = request.playlist.as_deref() {
        if !crate::args::is_playlist_name(name) || request.expected_selection.is_none() {
            return Err(EngineError::InvalidArguments(
                "A scanned playlist requires a five-digit .mpls filename and selection ID".into(),
            ));
        }
        let stale = || key_error(crate::rip_source::STALE_SELECTION);
        // Directory scans exclude symlinks and special files. Apply the same
        // rule when opening a single file without a directory listing.
        if let Some(root) = source.mounted_bdmv_root() {
            let path = root.join("PLAYLIST").join(name);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_file() => {}
                Ok(_) => return Err(stale()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(stale()),
                Err(err) => return Err(map_read_io_error("failed to inspect playlist", &err)),
            }
        }
        let read = source.read_mpls(name);
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        let bytes = read.map_err(|err| match err {
            PipelineError::MissingResource(_) => stale(),
            PipelineError::Io { ref source, .. } if source.kind() == io::ErrorKind::NotFound => {
                stale()
            }
            other => map_pipeline_error(other),
        })?;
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
    let canonical = fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    DriveKey::GenericPath(canonical)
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
        let _ = list_optical_drives;
        discover_linux_optical_drives()
    }
    #[cfg(target_os = "macos")]
    {
        let _ = list_optical_drives;
        discover_macos_optical_drives()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = list_optical_drives;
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
    let mut drives = Vec::new();
    let mounts = linux_mount_map();
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return drives;
    };
    let mut sr_names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| parse_linux_sr_index(name).is_some())
        .filter(|name| Path::new("/dev").join(name).exists())
        .collect();
    sort_linux_sr_names(&mut sr_names);
    for (idx, sr) in sr_names.into_iter().enumerate() {
        let disc_index = u32::try_from(idx).unwrap_or(u32::MAX);
        let device = format!("/dev/{sr}");
        let sys_dev = Path::new("/sys/block").join(&sr).join("device");
        let vendor = fs::read_to_string(sys_dev.join("vendor"))
            .unwrap_or_default()
            .trim()
            .to_owned();
        let model = fs::read_to_string(sys_dev.join("model"))
            .unwrap_or_default()
            .trim()
            .to_owned();
        let name = match (vendor.is_empty(), model.is_empty()) {
            (false, false) => format!("{vendor} {model}"),
            (false, true) => vendor,
            (true, false) => model,
            (true, true) => format!("Optical Drive ({device})"),
        };
        let mount = mounts.get(&device);
        let disc_name = mount
            .and_then(|mp| {
                resolve_bdmv_root(mp)
                    .and_then(|root| read_bdmt_from_dir(&root).disc_name)
                    .or_else(|| {
                        mp.file_name()
                            .and_then(|n| n.to_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    })
            })
            .unwrap_or_default();
        let has_media = mount.is_some()
            || fs::read_to_string(Path::new("/sys/block").join(&sr).join("size"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .is_some_and(|sectors| sectors > 0);
        let state = if has_media { "ready" } else { "empty" }.to_string();
        let status_text = if !disc_name.is_empty() {
            format!("Disc ready: {disc_name}")
        } else if has_media {
            "Disc inserted".to_string()
        } else {
            "No disc inserted".to_string()
        };
        let id = drive_id(disc_index, &name, &device);
        drives.push(DriveInfo {
            id,
            disc_index,
            name,
            device,
            disc_name,
            state,
            status_text,
        });
    }
    drives
}

#[cfg(target_os = "macos")]
fn discover_macos_optical_drives() -> Vec<DriveInfo> {
    let mut drives = Vec::new();
    let Ok(entries) = fs::read_dir("/Volumes") else {
        return drives;
    };
    let mut vols: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_bdmv_directory(p))
        .collect();
    vols.sort();
    for (idx, vol) in vols.into_iter().enumerate() {
        let disc_index = u32::try_from(idx).unwrap_or(u32::MAX);
        let device = vol.to_string_lossy().into_owned();
        let disc_name = resolve_bdmv_root(&vol)
            .and_then(|root| read_bdmt_from_dir(&root).disc_name)
            .or_else(|| {
                vol.file_name()
                    .and_then(|n| n.to_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "Optical Volume".to_string());
        let name = format!("Mounted Optical Volume ({disc_name})");
        let id = drive_id(disc_index, &name, &device);
        drives.push(DriveInfo {
            id,
            disc_index,
            name,
            device,
            disc_name: disc_name.clone(),
            state: "ready".to_string(),
            status_text: format!("Disc ready: {disc_name}"),
        });
    }
    drives
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_mount_map(contents: &str) -> HashMap<String, PathBuf> {
    let mut map = HashMap::new();
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let (Some(dev), Some(raw_mount)) = (parts.next(), parts.next()) else {
            continue;
        };
        if dev.starts_with("/dev/") {
            let unescaped = raw_mount
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\");
            map.insert(dev.to_owned(), PathBuf::from(unescaped));
        }
    }
    map
}

#[cfg(target_os = "linux")]
fn linux_mount_map() -> HashMap<String, PathBuf> {
    fs::read_to_string("/proc/self/mounts")
        .map(|contents| parse_linux_mount_map(&contents))
        .unwrap_or_default()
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
    mounts: &HashMap<String, PathBuf>,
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
    is_linux_optical_mount_source(best_dev).then(|| best_dev.clone())
}

#[cfg(target_os = "linux")]
fn linux_optical_device_for_mount_path(path: &Path) -> Option<String> {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mounts = linux_mount_map();
    linux_optical_device_for_mount_path_in_map(&canonical, &mounts)
}

#[cfg(target_os = "linux")]
fn linux_mountpoint_for_device(device: &str) -> Option<PathBuf> {
    let mut map = linux_mount_map();
    if let Some(found) = map.remove(device) {
        return Some(found);
    }
    let canonical = fs::canonicalize(device).ok()?;
    let canonical_str = canonical.to_string_lossy();
    map.remove(canonical_str.as_ref())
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

fn map_udf_open_error(path: &Path, err: &UdfError) -> EngineError {
    let optical = is_optical_device_path(&path.to_string_lossy());
    match err {
        UdfError::Io { source, .. } => match source.kind() {
            io::ErrorKind::PermissionDenied => EngineError::DeviceAccessDenied(format!(
                "permission denied opening {}: {source}",
                path.display()
            )),
            io::ErrorKind::NotFound => EngineError::NoDisc(format!(
                "no UDF optical image or disc found at {}",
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
        PipelineError::DvStdl(_)
        | PipelineError::Video { .. }
        | PipelineError::Ac3 { .. }
        | PipelineError::Eac3(_)
        | PipelineError::UnsupportedStream { .. }
        | PipelineError::MissingStream { .. }
        | PipelineError::TrueHd(_)
        | PipelineError::Dts(_)
        | PipelineError::Lpcm(_)
        | PipelineError::Pgs(_)
        | PipelineError::Mkv(_)
        | PipelineError::EmptyPlaylist
        | PipelineError::NoTracks => EngineError::MuxError(err.to_string()),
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
