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
use uvrip_audio_dsp::dsd::{DsdCutoffKhz, DsdGainMode, DsdPcmRate};
use uvrip_domain::{
    drive_id, AudioOutputFormat, CompatibilityInfo, DiscType, DriveInfo, TitleInfo,
    TrackDescriptor, TrackSelectionPolicy, VideoMode,
};
use uvrip_sacd::SacdAreaSlot;
use uvrip_transport::ReadProfile;

/// Discrete CLI DSD -> PCM gain selection convertible to [`DsdGainMode`] while
/// preserving `Eq` on [`RipRequest`] and [`crate::args::Command`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DsdGainChoice {
    #[default]
    Auto,
    ZeroDb,
    PlusThreeDb,
    PlusSixDb,
}

impl DsdGainChoice {
    #[must_use]
    pub fn into_gain_mode(self) -> DsdGainMode {
        match self {
            Self::Auto => DsdGainMode::default(),
            Self::ZeroDb => DsdGainMode::ZeroDb,
            Self::PlusThreeDb => DsdGainMode::PlusThreeDb,
            Self::PlusSixDb => DsdGainMode::PlusSixDb,
        }
    }
}

impl std::str::FromStr for DsdGainChoice {
    type Err = EngineError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "0" | "0db" => Ok(Self::ZeroDb),
            "3" | "+3" | "3db" | "+3db" => Ok(Self::PlusThreeDb),
            "6" | "+6" | "6db" | "+6db" => Ok(Self::PlusSixDb),
            _ => Err(EngineError::InvalidArguments(format!(
                "invalid --dsd-gain value '{s}' (expected auto, 0, 3, or 6)"
            ))),
        }
    }
}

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
    /// Channel presentation layout decoded from MPLS STN `format_byte` (e.g. `"2.0"`, `"5.1/7.1"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<String>,
    /// Audio sampling rate in Hz decoded from MPLS STN `format_byte` (`48_000`, `96_000`, `192_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_rate_hz: Option<u32>,
}

/// Chapter or CD-DA track entry metadata for Pure Audio Blu-ray and CD-DA discs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AlbumChapterInfo {
    /// Zero-based chapter or track index.
    pub index: u32,
    pub start_ns: u64,
    pub duration_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isrc: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pre_emphasis: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pregap_sectors: Option<u32>,
}

/// Album-level metadata detected on Pure Audio Blu-ray, Red Book CD-DA, or SACD discs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AlbumInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artist: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_number: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub chapters: BTreeMap<u32, Vec<AlbumChapterInfo>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcn: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_cd_extra: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub htoa_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htoa_sectors: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pre_emphasis_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub musicbrainz_discid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctdb_tocid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cddb_discid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accuraterip_lookup_key: Option<String>,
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
    /// Classified media type when specialized disc detection triggers (e.g. `bd_audio`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disc_type: Option<DiscType>,
    /// Album metadata populated for Pure Audio Blu-ray discs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album: Option<AlbumInfo>,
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
            disc_type: None,
            album: None,
        }
    }
}

/// Per-track output entry included in `RipResultFrame` for extracted audio rips.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct AudioOutputEntry {
    pub path: String,
    pub track_number: u32,
    pub title: String,
    pub codec: String,
    pub duration_ns: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dr14: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loudness_lufs: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub true_peak_dbtp: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_crc32: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accuraterip_v1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accuraterip_v2: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pre_emphasis: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hdcd: bool,
}

/// Terminal NDJSON result frame for `rip --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RipResultFrame {
    pub v: u8,
    #[serde(rename = "type")]
    pub kind: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_profile: Option<ReadProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<AudioOutputEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dr_report_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_dr: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cue_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
}

impl RipResultFrame {
    #[must_use]
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            kind: "result".to_string(),
            path: path.into(),
            read_profile: None,
            outputs: Vec::new(),
            dr_report_path: None,
            album_dr: None,
            cue_path: None,
            log_path: None,
        }
    }

    /// Builds a terminal rip result frame from a detailed [`RipOutput`].
    #[must_use]
    pub fn from_rip_output(output: &RipOutput) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            kind: "result".to_string(),
            path: output.path.to_string_lossy().into_owned(),
            read_profile: None,
            outputs: output.outputs.clone(),
            dr_report_path: output
                .dr_report_path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned()),
            album_dr: output.album_dr,
            cue_path: output
                .cue_path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned()),
            log_path: output
                .log_path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned()),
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
    /// Allow `sacd://` TCP:2002 LAN scans to connect to non-LAN / public IP addresses.
    pub allow_non_lan: bool,
}

/// Output of `EngineBackend::scan_with_metadata`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOutput {
    pub disc_name: Option<String>,
    pub titles: Vec<TitleInfo>,
    pub selection_ids: BTreeMap<u32, String>,
    pub tracks: BTreeMap<u32, TitleTracks>,
    pub disc_type: Option<DiscType>,
    pub album: Option<AlbumInfo>,
}

/// Parameters for `EngineBackend::rip`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct RipRequest {
    pub device: String,
    pub title_index: u32,
    pub output_dir: PathBuf,
    pub keydb: Option<PathBuf>,
    /// Optional BYO CPPM key file for protected DVD-Audio discs (`--cppm-keys` / `UVRIP_CPPM_KEYS`).
    pub cppm_keys: Option<PathBuf>,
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
    /// Video track retention mode (`All` by default; `None` for audio-only rips).
    pub video_mode: VideoMode,
    /// Optional target audio output container/encoding format.
    pub audio_format: Option<AudioOutputFormat>,
    /// Split extracted audio into one file per MPLS chapter.
    pub split_chapters: bool,
    /// Optional album title tag override.
    pub album_title: Option<String>,
    /// Optional artist tag override.
    pub artist: Option<String>,
    /// Optional explicit SACD area override (`stereo` or `multichannel`).
    pub sacd_area: Option<SacdAreaSlot>,
    /// Target PCM sample rate for SACD DSD -> FLAC/WAV conversion.
    pub pcm_rate: DsdPcmRate,
    /// Ultrasonic low-pass cutoff (kHz) for SACD DSD -> PCM decimation.
    pub dsd_cutoff: DsdCutoffKhz,
    /// DSD -> PCM gain calibration mode (`auto`, `0`, `3`, `6`).
    pub dsd_gain: DsdGainChoice,
    /// Allow `sacd://` TCP:2002 connections to non-LAN / public IP addresses.
    pub allow_non_lan: bool,
    /// CD-DA drive read sample offset (signed stereo samples, default `0`).
    pub read_offset: i32,
    /// Enable CD-DA secure multi-pass verification mode with cache defeat.
    pub secure: bool,
    /// Enable opt-in CD-DA C2 error pointer inspection.
    pub use_c2: bool,
    /// Emit a companion 24-bit de-emphasized copy when CD-DA pre-emphasis is detected.
    pub deemphasize: bool,
    /// Emit a companion 24-bit HDCD-decoded copy when CD-DA HDCD packets are detected.
    pub decode_hdcd: bool,
    /// Explicit `.cue` sheet setting (`None` defaults to `true` for CD-DA).
    pub write_cue: Option<bool>,
}

/// Detailed output returned by `EngineBackend::rip_detailed`.
#[derive(Debug, Clone, PartialEq)]
pub struct RipOutput {
    /// Primary output file path (or output directory for multi-file chapter splits).
    pub path: PathBuf,
    /// Per-track output metadata populated by audio extraction rips.
    pub outputs: Vec<AudioOutputEntry>,
    /// Optional path to generated archival `dr.txt` report.
    pub dr_report_path: Option<PathBuf>,
    /// Optional official album average DR14 score.
    pub album_dr: Option<u8>,
    /// Optional path to generated CD-DA `.cue` sheet.
    pub cue_path: Option<PathBuf>,
    /// Optional path to generated archival CD-DA `.log` report.
    pub log_path: Option<PathBuf>,
}

impl RipOutput {
    /// Wraps a single output path with no auxiliary audio track metadata.
    #[must_use]
    pub const fn from_path(path: PathBuf) -> Self {
        Self {
            path,
            outputs: Vec::new(),
            dr_report_path: None,
            album_dr: None,
            cue_path: None,
            log_path: None,
        }
    }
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
            disc_type: None,
            album: None,
        })
    }

    fn rip(
        &self,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<PathBuf, EngineError>;

    fn rip_detailed(
        &self,
        request: &RipRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<RipOutput, EngineError> {
        self.rip(request, cancel, on_progress)
            .map(RipOutput::from_path)
    }

    fn compatibility(&self, device: &str) -> Result<CompatibilityInfo, EngineError>;

    fn compatibility_with_options(
        &self,
        device: &str,
        _allow_non_lan: bool,
    ) -> Result<CompatibilityInfo, EngineError> {
        self.compatibility(device)
    }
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

        let (filename, payload) = if request.video_mode == VideoMode::None {
            let ext = request
                .audio_format
                .map_or("mka", AudioOutputFormat::extension);
            (
                format!("title_{:02}.{ext}", request.title_index),
                format!(
                    "UVRIP-MOCK-AUDIO device={} title={} format={ext} audio={kept_audio:?}\n",
                    request.device, request.title_index
                ),
            )
        } else {
            (
                format!("title_{:02}.mkv", request.title_index),
                format!(
                    "UVRIP-MOCK-MKV device={} title={} audio={kept_audio:?} subtitles={kept_subs:?}\n",
                    request.device, request.title_index
                ),
            )
        };
        let partial_path = request.output_dir.join(format!("{filename}.partial"));
        let final_path = request.output_dir.join(&filename);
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
        assert_eq!(frame.disc_type, None);
        assert_eq!(frame.album, None);
        assert_eq!(serde_json::to_value(frame).unwrap(), legacy);
    }

    #[test]
    fn legacy_track_info_and_rip_result_frames_roundtrip_without_new_optional_fields() {
        let legacy_track = serde_json::json!({
            "pid": 4352,
            "codec": "TrueHD",
            "language": "eng"
        });
        let track: TrackInfo = serde_json::from_value(legacy_track.clone()).unwrap();
        assert_eq!(track.channels, None);
        assert_eq!(track.sample_rate_hz, None);
        assert_eq!(serde_json::to_value(&track).unwrap(), legacy_track);

        let legacy_rip = serde_json::json!({
            "v": 1,
            "type": "result",
            "path": "/tmp/rips/title_00.mkv"
        });
        let rip: RipResultFrame = serde_json::from_value(legacy_rip.clone()).unwrap();
        assert_eq!(rip.outputs, Vec::new());
        assert_eq!(rip.dr_report_path, None);
        assert_eq!(rip.album_dr, None);
        assert_eq!(serde_json::to_value(&rip).unwrap(), legacy_rip);
    }

    #[test]
    fn extended_bd_audio_scan_and_rip_frames_serialize_and_deserialize_losslessly() {
        let mut chapters = BTreeMap::new();
        chapters.insert(
            0,
            vec![
                AlbumChapterInfo {
                    index: 0,
                    start_ns: 0,
                    duration_ns: 180_000_000_000,
                    title: Some("Opening".to_owned()),
                    ..AlbumChapterInfo::default()
                },
                AlbumChapterInfo {
                    index: 1,
                    start_ns: 180_000_000_000,
                    duration_ns: 210_000_000_000,
                    title: None,
                    ..AlbumChapterInfo::default()
                },
            ],
        );
        let mut scan = ScanResultFrame::with_disc_name(Some("Pure Album".to_owned()), vec![]);
        scan.disc_type = Some(DiscType::BdAudio);
        scan.album = Some(AlbumInfo {
            title: Some("Pure Album".to_owned()),
            artist: Some("The Band".to_owned()),
            catalog_number: None,
            chapters,
            ..AlbumInfo::default()
        });
        scan.tracks.insert(
            0,
            TitleTracks {
                audio: vec![TrackInfo {
                    pid: 4352,
                    codec: "LPCM".to_owned(),
                    language: "eng".to_owned(),
                    channels: Some("2.0".to_owned()),
                    sample_rate_hz: Some(96_000),
                }],
                subtitles: Vec::new(),
            },
        );
        let scan_val = serde_json::to_value(&scan).unwrap();
        assert_eq!(scan_val["disc_type"], "bd_audio");
        assert_eq!(scan_val["album"]["artist"], "The Band");
        assert_eq!(scan_val["tracks"]["0"]["audio"][0]["channels"], "2.0");
        assert_eq!(
            scan_val["tracks"]["0"]["audio"][0]["sample_rate_hz"],
            96_000
        );
        assert!(scan_val["album"]["chapters"]["0"][1].get("title").is_none());
        let decoded_scan: ScanResultFrame = serde_json::from_value(scan_val).unwrap();
        assert_eq!(decoded_scan, scan);

        let rip_out = RipOutput {
            path: PathBuf::from("/tmp/album"),
            outputs: vec![AudioOutputEntry {
                path: "/tmp/album/01 - Opening.flac".to_owned(),
                track_number: 1,
                title: "Opening".to_owned(),
                codec: "FLAC".to_owned(),
                duration_ns: 180_000_000_000,
                sha256: "a".repeat(64),
                dr14: Some(12),
                loudness_lufs: Some(-14.2),
                true_peak_dbtp: Some(-0.8),
                ..AudioOutputEntry::default()
            }],
            dr_report_path: Some(PathBuf::from("/tmp/album/dr.txt")),
            album_dr: Some(12),
            cue_path: None,
            log_path: None,
        };
        let rip_frame = RipResultFrame::from_rip_output(&rip_out);
        let rip_val = serde_json::to_value(&rip_frame).unwrap();
        assert_eq!(rip_val["album_dr"], 12);
        assert_eq!(rip_val["dr_report_path"], "/tmp/album/dr.txt");
        assert_eq!(rip_val["outputs"][0]["dr14"], 12);
        let decoded_rip: RipResultFrame = serde_json::from_value(rip_val).unwrap();
        assert_eq!(decoded_rip, rip_frame);
    }
}
