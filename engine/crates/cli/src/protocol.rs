//! Wire protocol (`v: 1` NDJSON frames, 1 MiB frame ceiling), structured exit codes,
//! `EngineBackend` trait, and deterministic `MockBackend`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uvrip_domain::{
    drive_id, CompatibilityInfo, DriveInfo, TitleInfo, TrackDescriptor, TrackSelectionPolicy,
};
use uvrip_transport::ReadProfile;

/// NDJSON wire protocol version emitted in framed responses.
pub const PROTOCOL_VERSION: u8 = 1;

/// Maximum serialized single-line JSON frame size in bytes (1 MiB).
///
/// Explicitly sized above 64 KiB so large multi-playlist disc scans (e.g. 164-200+
/// titles) serialize in a single result frame without truncation or line-buffer overflow.
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Framing and I/O errors from the NDJSON writer.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("NDJSON frame size {actual} bytes exceeds maximum {max} bytes")]
    FrameTooLarge { actual: usize, max: usize },
    #[error("failed to serialize JSON frame: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("failed to write JSON frame: {0}")]
    Io(#[from] std::io::Error),
}

/// Structured engine errors mapped to stable CLI exit codes and wire error codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EngineError {
    #[error("{0}")]
    InvalidArguments(String),
    #[error("{0}")]
    DriveBusy(String),
    #[error("{0}")]
    NoDisc(String),
    #[error("{0}")]
    DeviceAccessDenied(String),
    #[error("{0}")]
    ReadError(String),
    #[error("{message}")]
    KeySource {
        code: &'static str,
        message: &'static str,
    },
    #[error("{message}")]
    DriveInit { code: &'static str, message: String },
    #[error("{0}")]
    InsufficientSpace(String),
    #[error("{0}")]
    AmbiguousPlaylist(String),
    #[error("{0}")]
    MuxError(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("{0}")]
    DriveInitCancelled(String),
}

impl EngineError {
    /// Returns the documented process exit code for this failure category.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidArguments(_) => 2,
            Self::DriveBusy(_) => 10,
            Self::NoDisc(_) => 11,
            Self::DeviceAccessDenied(_) => 12,
            Self::ReadError(_) | Self::KeySource { .. } | Self::DriveInit { .. } => 20,
            Self::InsufficientSpace(_) => 40,
            Self::AmbiguousPlaylist(_) => 50,
            Self::MuxError(_) => 60,
            Self::Cancelled | Self::DriveInitCancelled(_) => 130,
        }
    }

    /// Returns the machine-readable `snake_case` wire error code.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidArguments(_) => "invalid_arguments",
            Self::DriveBusy(_) => "drive_busy",
            Self::NoDisc(_) => "no_disc",
            Self::DeviceAccessDenied(_) => "device_access_denied",
            Self::ReadError(_) => "read_error",
            Self::KeySource { code, .. } | Self::DriveInit { code, .. } => code,
            Self::InsufficientSpace(_) => "insufficient_space",
            Self::AmbiguousPlaylist(_) => "ambiguous_playlist",
            Self::MuxError(_) => "mux_error",
            Self::Cancelled | Self::DriveInitCancelled(_) => "cancelled",
        }
    }
}

impl From<ProtocolError> for EngineError {
    fn from(value: ProtocolError) -> Self {
        Self::MuxError(value.to_string())
    }
}

/// Progress NDJSON frame consumed by `UVRIP` `CommandRipperBackend`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProgressFrame {
    pub v: u8,
    #[serde(rename = "type")]
    pub kind: String,
    pub fraction: f64,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_done: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eta_seconds: Option<u64>,
}

impl ProgressFrame {
    #[must_use]
    pub fn new(fraction: f64, phase: impl Into<String>) -> Self {
        let clamped = if fraction.is_finite() {
            fraction.clamp(0.0, 1.0)
        } else {
            0.0
        };
        Self {
            v: PROTOCOL_VERSION,
            kind: "progress".to_string(),
            fraction: clamped,
            phase: phase.into(),
            bytes_done: None,
            total_bytes: None,
            bytes_per_sec: None,
            eta_seconds: None,
        }
    }

    /// Attaches optional live byte transfer and throughput telemetry to this progress frame.
    #[must_use]
    pub fn with_transfer_stats(
        mut self,
        bytes_done: Option<u64>,
        total_bytes: Option<u64>,
        bytes_per_sec: Option<u64>,
        eta_seconds: Option<u64>,
    ) -> Self {
        self.bytes_done = bytes_done;
        self.total_bytes = total_bytes;
        self.bytes_per_sec = bytes_per_sec;
        self.eta_seconds = eta_seconds;
        self
    }
}

/// One audio or subtitle stream of a scanned title.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrackInfo {
    /// Elementary stream PID, the value `rip --audio-pids/--subtitle-pids` accepts.
    pub pid: u16,
    pub codec: String,
    /// ISO 639-2 code from the playlist, empty when the disc gives none.
    #[serde(default)]
    pub language: String,
}

/// Audio and subtitle streams of one scanned title, in playlist order.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TitleTracks {
    #[serde(default)]
    pub audio: Vec<TrackInfo>,
    #[serde(default)]
    pub subtitles: Vec<TrackInfo>,
}

/// Terminal NDJSON result frame for `scan --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResultFrame {
    pub v: u8,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disc_name: Option<String>,
    pub titles: Vec<TitleInfo>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub selection_ids: BTreeMap<u32, String>,
    /// The engine accepts a scanned playlist together with its selection ID on rip.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supports_playlist: bool,
    /// Streams per title index. Absent from engines that predate track listing.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tracks: BTreeMap<u32, TitleTracks>,
}

impl ScanResultFrame {
    #[must_use]
    pub fn new(titles: Vec<TitleInfo>) -> Self {
        Self::with_disc_name(None, titles)
    }

    #[must_use]
    pub fn with_disc_name(disc_name: Option<String>, titles: Vec<TitleInfo>) -> Self {
        let disc_name = disc_name.and_then(|value| {
            let trimmed = value.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        });
        Self {
            v: PROTOCOL_VERSION,
            kind: "result".to_string(),
            disc_name,
            titles,
            selection_ids: BTreeMap::new(),
            supports_playlist: false,
            tracks: BTreeMap::new(),
        }
    }
}

/// Terminal NDJSON result frame for `rip --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RipResultFrame {
    pub v: u8,
    #[serde(rename = "type")]
    pub kind: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_profile: Option<ReadProfile>,
}

impl RipResultFrame {
    #[must_use]
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            kind: "result".to_string(),
            path: path.into(),
            read_profile: None,
        }
    }

    /// Attaches an optional SCSI read profile to this result frame.
    #[must_use]
    pub const fn with_read_profile(mut self, profile: Option<ReadProfile>) -> Self {
        self.read_profile = profile;
        self
    }
}

/// Terminal NDJSON error frame emitted on failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorFrame {
    pub v: u8,
    #[serde(rename = "type")]
    pub kind: String,
    pub code: String,
    pub message: String,
    /// What the engine saw before the failure: progress reached, a likely cause
    /// and recent events. Absent from engines that predate diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

impl ErrorFrame {
    #[must_use]
    pub fn from_engine_error(error: &EngineError) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            kind: "error".to_string(),
            code: error.error_code().to_string(),
            message: error.to_string(),
            detail: None,
        }
    }

    /// Attaches the failure report built by a diagnostics recorder.
    #[must_use]
    pub fn with_detail(mut self, detail: Option<serde_json::Value>) -> Self {
        self.detail = detail;
        self
    }
}

/// Single-object JSON response for `drives --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrivesResponse {
    pub drives: Vec<DriveInfo>,
}

/// Size-checked NDJSON writer enforcing `line.len() <= max_frame_bytes` before writing.
#[derive(Debug)]
pub struct NdjsonWriter<W> {
    inner: W,
    max_frame_bytes: usize,
}

impl<W: Write> NdjsonWriter<W> {
    #[must_use]
    pub const fn new(inner: W) -> Self {
        Self {
            inner,
            max_frame_bytes: MAX_FRAME_BYTES,
        }
    }

    #[must_use]
    pub const fn with_max_frame_bytes(inner: W, max_frame_bytes: usize) -> Self {
        Self {
            inner,
            max_frame_bytes,
        }
    }

    /// Serializes `frame` as a single compact JSON line, validates `line.len() <= max_frame_bytes`,
    /// writes the line followed by `\n`, flushes immediately, and returns the payload byte length.
    pub fn write_frame<T: Serialize>(&mut self, frame: &T) -> Result<usize, ProtocolError> {
        let line = serde_json::to_string(frame)?;
        if line.len() > self.max_frame_bytes {
            return Err(ProtocolError::FrameTooLarge {
                actual: line.len(),
                max: self.max_frame_bytes,
            });
        }
        self.inner.write_all(line.as_bytes())?;
        self.inner.write_all(b"\n")?;
        self.inner.flush()?;
        Ok(line.len())
    }

    #[must_use]
    pub fn into_inner(self) -> W {
        self.inner
    }
}

/// Cooperative cancellation signal shared between stdin-EOF watchers and backends.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    #[must_use]
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    pub(crate) fn as_atomic(&self) -> &AtomicBool {
        &self.flag
    }

    pub(crate) fn clone_atomic(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.flag)
    }
}

/// Optional parameters for `EngineBackend::scan`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanOptions {
    pub mock_titles: Option<u32>,
}

/// Output of `EngineBackend::scan_with_metadata`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOutput {
    pub disc_name: Option<String>,
    pub titles: Vec<TitleInfo>,
    pub selection_ids: BTreeMap<u32, String>,
    pub tracks: BTreeMap<u32, TitleTracks>,
}

/// Parameters for `EngineBackend::rip`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipRequest {
    pub device: String,
    pub title_index: u32,
    pub output_dir: PathBuf,
    pub keydb: Option<PathBuf>,
    /// Canonical playlist filename from scan. Requires the matching selection ID.
    pub playlist: Option<String>,
    pub expected_selection: Option<String>,
    pub track_policy: TrackSelectionPolicy,
    /// Exact audio streams to keep; replaces the policy's audio choice.
    pub audio_pids: Option<BTreeSet<u16>>,
    /// Exact subtitle streams to keep; replaces the policy's subtitle choice.
    pub subtitle_pids: Option<BTreeSet<u16>>,
    /// Optional explicit SCSI optical read profile (`None` preserves default behavior).
    pub read_profile: Option<ReadProfile>,
}

/// Backend interface implemented by mock fixtures now and native BDMV/transport engines later.
pub trait EngineBackend {
    fn drives(&self) -> Result<Vec<DriveInfo>, EngineError>;

    fn scan(
        &self,
        device: &str,
        options: &ScanOptions,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<Vec<TitleInfo>, EngineError>;

    fn scan_with_metadata(
        &self,
        device: &str,
        options: &ScanOptions,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<ScanOutput, EngineError> {
        let titles = self.scan(device, options, cancel, on_progress)?;
        Ok(ScanOutput {
            disc_name: None,
            titles,
            selection_ids: BTreeMap::new(),
            tracks: BTreeMap::new(),
        })
    }

    fn rip(
        &self,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<PathBuf, EngineError>;

    fn compatibility(&self, device: &str) -> Result<CompatibilityInfo, EngineError>;
}

/// Deterministic fixture backend for CLI wire-contract verification and offline integration.
#[derive(Debug, Clone)]
pub struct MockBackend {
    pub default_titles: u32,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self { default_titles: 3 }
    }
}

impl MockBackend {
    fn synthetic_segment_map(title_idx: u32) -> String {
        let base = 100 + (title_idx % 500);
        let mut map = String::with_capacity(210);
        for offset in 0..50_u32 {
            if offset > 0 {
                map.push(',');
            }
            let _ = write!(map, "{}", base + offset);
        }
        map
    }

    fn build_synthetic_titles(count: u32) -> Vec<TitleInfo> {
        (0..count)
            .map(|index| TitleInfo {
                index,
                name: format!("Synthetic Feature Title {:03}", index + 1),
                duration_seconds: if index == 0 {
                    5400
                } else {
                    1800 + u64::from(index % 60) * 30
                },
                size_bytes: if index == 0 {
                    32_000_000_000
                } else {
                    4_000_000_000 + u64::from(index) * 1_000_000
                },
                chapters: if index == 0 { 16 } else { 6 },
                playlist: format!("{index:05}.mpls"),
                source_filename: format!("SYNTH_DISC_t{index:03}.mkv"),
                selected: index == 0,
                segment_map: Self::synthetic_segment_map(index),
            })
            .collect()
    }
}

impl EngineBackend for MockBackend {
    fn drives(&self) -> Result<Vec<DriveInfo>, EngineError> {
        let name = "BD-RE MOCK OPTICAL DRIVE 1.00".to_string();
        let device = "/dev/sr0".to_string();
        Ok(vec![DriveInfo {
            id: drive_id(0, &name, &device),
            disc_index: 0,
            name,
            device,
            disc_name: "SYNTH_DISC".to_string(),
            state: "ready".to_string(),
            status_text: "Disc ready".to_string(),
        }])
    }

    fn scan(
        &self,
        device: &str,
        options: &ScanOptions,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<Vec<TitleInfo>, EngineError> {
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        let count = options.mock_titles.unwrap_or(self.default_titles);
        if count == 0 {
            return Err(EngineError::NoDisc(format!(
                "no disc or usable titles detected on {device}"
            )));
        }

        on_progress(ProgressFrame::new(0.0, "Opening optical disc"))?;
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        on_progress(ProgressFrame::new(0.5, "Scanning titles"))?;
        let titles = Self::build_synthetic_titles(count);
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        on_progress(ProgressFrame::new(1.0, "Scan complete"))?;
        Ok(titles)
    }

    fn rip(
        &self,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<PathBuf, EngineError> {
        if request.keydb.is_some()
            || request.playlist.is_some()
            || request.expected_selection.is_some()
        {
            return Err(EngineError::InvalidArguments(
                "disc keys and title selection digests require a real BDMV source".to_owned(),
            ));
        }
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        fs::create_dir_all(&request.output_dir).map_err(|err| {
            EngineError::MuxError(format!(
                "failed to create output directory {}: {err}",
                request.output_dir.display()
            ))
        })?;

        on_progress(ProgressFrame::new(0.0, "Opening optical disc"))?;
        if cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }

        let audio_tracks = [
            TrackDescriptor {
                index: 1,
                language: "eng".to_string(),
                is_default: true,
                is_forced: false,
                is_commentary: false,
            },
            TrackDescriptor {
                index: 2,
                language: "jpn".to_string(),
                is_default: false,
                is_forced: false,
                is_commentary: false,
            },
        ];
        let subtitle_tracks = [TrackDescriptor {
            index: 3,
            language: "eng".to_string(),
            is_default: false,
            is_forced: true,
            is_commentary: false,
        }];
        let kept_audio = request.track_policy.select_audio_tracks(&audio_tracks);
        let kept_subs = request
            .track_policy
            .select_subtitle_tracks(&subtitle_tracks);

        let filename = format!("title_{:02}.mkv", request.title_index);
        let partial_path = request.output_dir.join(format!("{filename}.partial"));
        let final_path = request.output_dir.join(&filename);

        let payload = format!(
            "UVRIP-MOCK-MKV device={} title={} audio={:?} subtitles={:?}\n",
            request.device, request.title_index, kept_audio, kept_subs
        );
        fs::write(&partial_path, payload.as_bytes()).map_err(|err| {
            EngineError::MuxError(format!(
                "failed to write staging file {}: {err}",
                partial_path.display()
            ))
        })?;

        on_progress(ProgressFrame::new(0.5, "Ripping title"))?;
        if cancel.is_cancelled() {
            let _ = fs::remove_file(&partial_path);
            return Err(EngineError::Cancelled);
        }

        fs::rename(&partial_path, &final_path).map_err(|err| {
            let _ = fs::remove_file(&partial_path);
            EngineError::MuxError(format!(
                "failed to finalize output {}: {err}",
                final_path.display()
            ))
        })?;

        on_progress(ProgressFrame::new(1.0, "Ripping title"))?;
        Ok(final_path)
    }

    fn compatibility(&self, _device: &str) -> Result<CompatibilityInfo, EngineError> {
        Ok(CompatibilityInfo {
            manufacturer: "MOCK".to_string(),
            product: "BD-RE MOCK OPTICAL DRIVE".to_string(),
            revision: "1.00".to_string(),
            platform: "MOCK".to_string(),
            firmware_version: "1.00".to_string(),
            firmware_type: "Original".to_string(),
            firmware_support: "Yes".to_string(),
            drive_init_status: "Enabled".to_string(),
            drive_init_mode: "Mock mode".to_string(),
            bd_raw_data_read: true,
            status: "ready".to_string(),
            message: "Rips 4K UHD, Blu-ray and DVD".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_scan_frames_with_selection_ids_do_not_advertise_playlist_reuse() {
        let legacy = serde_json::json!({
            "v": 1, "type": "result", "titles": [], "selection_ids": {"0": "abc"}
        });
        let frame: ScanResultFrame = serde_json::from_value(legacy.clone()).unwrap();
        assert!(!frame.supports_playlist);
        assert_eq!(serde_json::to_value(frame).unwrap(), legacy);
    }
}
