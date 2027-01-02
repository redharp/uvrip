//! DVD-Audio disc inspection and lossless track extraction to `.flac`, `.wav`, and `.mka`.
//!
//! Supports local `AUDIO_TS` directories, UDF 1.02 `.iso` images, and optical drives
//! (with optional BYO-key CPPM decryption), producing atomic `.partial`-staged files with
//! SHA-256 verification, DR14 / EBU R128 loudness analysis, `dr.txt` reports, and
//! Vorbis Comments / LIST INFO / Matroska `Tags`.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use thiserror::Error;
use uvrip_audio_dsp::flac::FlacWriter;
use uvrip_audio_dsp::loudness::format_dr_report;
use uvrip_audio_dsp::wav::WavWriter;
use uvrip_audio_dsp::{AlbumDrEntry, AudioDspError, AudioTrackMetrics, PcmFormat, TrackTags};
use uvrip_bdmv_mux::ebml::{
    tags_from_track_tags, AudioSettings, ChapterAtom, EditionEntry, TrackEntryConfig, TrackType,
};
use uvrip_bdmv_mux::lpcm::MATROSKA_CODEC_ID_PCM_LIT;
use uvrip_bdmv_mux::mkv::{MatroskaMuxer, MkvError, MuxerConfig};
use uvrip_bdmv_mux::truehd::{default_duration_ns_for_sample_rate, sample_timestamp_ns};
use uvrip_scsi::DvdaKeyTransport;
use uvrip_udf::{SectorReader, UdfDvdaSource, UdfError, DEFAULT_AOB_CHUNK_SECTORS};

use crate::aob::{is_sector_cppm_encrypted, parse_aob_sector, AobError, AobSubstreamKind};
use crate::cppm::{CppmDecryptor, CppmError, CppmKeySet};
use crate::ifo::{
    parse_ats_ifo, parse_audio_ts_ifo, pts_to_ns, AtsTrack, AudioManagerIfo, AudioStreamAttributes,
    AudioTitleSetIfo, DvdaCoding, IfoError, DVD_SECTOR_BYTES,
};
use crate::lpcm::{parse_dvda_lpcm_header, DvdaLpcmError, DvdaLpcmUnpacker};
use crate::mlp::{MlpDecoder, MlpError, MlpFramer};

const OUTPUT_BUFFER_BYTES: usize = 256 * 1024;
const HASH_CHUNK_BYTES: usize = 64 * 1024;
/// Matroska codec identifier for raw Meridian Lossless Packing (`A_MLP`).
pub const MATROSKA_CODEC_ID_MLP: &str = "A_MLP";

/// Errors returned while scanning or extracting a DVD-Audio disc.
#[derive(Debug, Error)]
pub enum DvdaError {
    #[error("DVD-Audio I/O error at {path}: {source}")]
    Io { path: String, source: io::Error },
    #[error("UDF filesystem error: {0}")]
    Udf(#[from] UdfError),
    #[error("DVD-Audio IFO parse error: {0}")]
    Ifo(#[from] IfoError),
    #[error("DVD-Audio AOB demux error: {0}")]
    Aob(#[from] AobError),
    #[error("DVD-Audio LPCM decode error: {0}")]
    Lpcm(#[from] DvdaLpcmError),
    #[error("DVD-Audio MLP decode error: {0}")]
    Mlp(#[from] MlpError),
    #[error("DVD-Audio CPPM decryption error: {0}")]
    Cppm(#[from] CppmError),
    #[error("CPPM-encrypted DVD-Audio content requires --cppm-keys or UVRIP_CPPM_KEYS")]
    CppmKeysRequired,
    #[error("audio encoding error: {0}")]
    AudioDsp(#[from] AudioDspError),
    #[error("Matroska muxing error: {0}")]
    Mkv(#[from] MkvError),
    #[error("output file already exists: {0}")]
    OutputExists(PathBuf),
    #[error("Audio Title Group {0} not found on disc")]
    GroupNotFound(u8),
    #[error("no audio tracks found in Audio Title Group {0}")]
    EmptyGroup(u8),
    #[error("operation cancelled")]
    Cancelled,
}

/// Abstract DVD-Audio `AUDIO_TS/` backing store (directory, UDF 1.02 ISO, or optical drive).
pub trait DvdaSource {
    /// Human-readable disc/volume label if available.
    fn disc_label(&self) -> Option<String>;
    /// Reads `AUDIO_TS.IFO` (with `.BUP` fallback).
    fn read_audio_ts_ifo(&self) -> Result<Vec<u8>, DvdaError>;
    /// Reads optional `DVDAUDIO.MKB`.
    fn read_dvdaudio_mkb(&self) -> Result<Option<Vec<u8>>, DvdaError>;
    /// Reads `ATS_xx_0.IFO` (`1..=9`, with `.BUP` fallback).
    fn read_ats_ifo(&self, ats_num: u8) -> Result<Vec<u8>, DvdaError>;
    /// Lists `ATS_xx_1.AOB`..`ATS_xx_9.AOB` filenames and byte sizes in ascending part order.
    fn list_ats_aobs(&self, ats_num: u8) -> Result<Vec<(String, u64)>, DvdaError>;
    /// Reads contiguous bytes `[offset, offset + len)` from `ATS_xx_y.AOB`.
    fn read_aob_range(&self, filename: &str, offset: u64, len: usize)
        -> Result<Vec<u8>, DvdaError>;
    /// Optional 64-bit Album ID (Media ID) read from an optical drive via `READ DISC STRUCTURE (0x06)`.
    fn optical_album_id(&self) -> Option<[u8; 8]> {
        None
    }
}

/// Local filesystem `AUDIO_TS` directory [`DvdaSource`].
#[derive(Debug, Clone)]
pub struct DirDvdaSource {
    audio_ts_dir: PathBuf,
    disc_label: Option<String>,
}

impl DirDvdaSource {
    /// Resolves `path` (either a disc root containing `AUDIO_TS/` or `AUDIO_TS/` itself).
    pub fn open(path: &Path) -> Result<Self, DvdaError> {
        let Some(audio_ts_dir) = resolve_audio_ts_dir(path) else {
            return Err(DvdaError::Io {
                path: path.display().to_string(),
                source: io::Error::new(
                    io::ErrorKind::NotFound,
                    "no AUDIO_TS/AUDIO_TS.IFO directory found",
                ),
            });
        };
        let label_dir = if audio_ts_dir
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("AUDIO_TS"))
        {
            audio_ts_dir.parent().unwrap_or(&audio_ts_dir)
        } else {
            &audio_ts_dir
        };
        let disc_label = label_dir
            .file_name()
            .map(|n| n.to_string_lossy().trim().to_owned())
            .filter(|s| !s.is_empty());
        Ok(Self {
            audio_ts_dir,
            disc_label,
        })
    }

    /// Returns the resolved `AUDIO_TS` directory path.
    #[must_use]
    pub fn audio_ts_dir(&self) -> &Path {
        &self.audio_ts_dir
    }

    fn resolve_file(&self, name: &str) -> Option<PathBuf> {
        let exact = self.audio_ts_dir.join(name);
        if exact.is_file() {
            return Some(exact);
        }
        let entries = fs::read_dir(&self.audio_ts_dir).ok()?;
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(name)
            {
                let candidate = entry.path();
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    fn read_named(&self, name: &str) -> Result<Vec<u8>, DvdaError> {
        let Some(path) = self.resolve_file(name) else {
            return Err(DvdaError::Io {
                path: self.audio_ts_dir.join(name).display().to_string(),
                source: io::Error::new(io::ErrorKind::NotFound, format!("missing {name}")),
            });
        };
        fs::read(&path).map_err(|source| DvdaError::Io {
            path: path.display().to_string(),
            source,
        })
    }
}

/// Returns the resolved `AUDIO_TS` directory if `path` is a DVD-Audio root or `AUDIO_TS` directory.
#[must_use]
pub fn resolve_audio_ts_dir(path: &Path) -> Option<PathBuf> {
    if !path.is_dir() {
        return None;
    }
    // Check direct child `AUDIO_TS` (case-insensitive) first.
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("AUDIO_TS")
            {
                let sub = entry.path();
                if has_audio_ts_ifo(&sub) {
                    return Some(sub);
                }
            }
        }
    }
    if has_audio_ts_ifo(path) {
        return Some(path.to_path_buf());
    }
    None
}

fn has_audio_ts_ifo(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    if dir.join("AUDIO_TS.IFO").is_file() {
        return true;
    }
    fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("AUDIO_TS.IFO")
                && entry.path().is_file()
        })
    })
}

impl DvdaSource for DirDvdaSource {
    fn disc_label(&self) -> Option<String> {
        self.disc_label.clone()
    }

    fn read_audio_ts_ifo(&self) -> Result<Vec<u8>, DvdaError> {
        self.read_named("AUDIO_TS.IFO")
            .or_else(|_| self.read_named("AUDIO_TS.BUP"))
    }

    fn read_dvdaudio_mkb(&self) -> Result<Option<Vec<u8>>, DvdaError> {
        match self.resolve_file("DVDAUDIO.MKB") {
            Some(path) => fs::read(&path).map(Some).map_err(|source| DvdaError::Io {
                path: path.display().to_string(),
                source,
            }),
            None => Ok(None),
        }
    }

    fn read_ats_ifo(&self, ats_num: u8) -> Result<Vec<u8>, DvdaError> {
        if !(1..=9).contains(&ats_num) {
            return Err(IfoError::InvalidAtsNumber(ats_num).into());
        }
        let ifo = format!("ATS_{ats_num:02}_0.IFO");
        let bup = format!("ATS_{ats_num:02}_0.BUP");
        self.read_named(&ifo).or_else(|_| self.read_named(&bup))
    }

    fn list_ats_aobs(&self, ats_num: u8) -> Result<Vec<(String, u64)>, DvdaError> {
        if !(1..=9).contains(&ats_num) {
            return Ok(Vec::new());
        }
        let prefix = format!("ATS_{ats_num:02}_");
        let entries = fs::read_dir(&self.audio_ts_dir).map_err(|source| DvdaError::Io {
            path: self.audio_ts_dir.display().to_string(),
            source,
        })?;
        let mut parts: Vec<(u8, String, u64)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let upper = name.to_ascii_uppercase();
            if upper.len() == 12
                && upper.starts_with(&prefix)
                && Path::new(&upper)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("AOB"))
            {
                let digit = upper.as_bytes()[7];
                if (b'1'..=b'9').contains(&digit) {
                    let meta = entry.metadata().map_err(|source| DvdaError::Io {
                        path: entry.path().display().to_string(),
                        source,
                    })?;
                    if meta.is_file() {
                        parts.push((digit - b'0', name, meta.len()));
                    }
                }
            }
        }
        parts.sort_by_key(|(part, _, _)| *part);
        Ok(parts
            .into_iter()
            .map(|(_, name, len)| (name, len))
            .collect())
    }

    fn read_aob_range(
        &self,
        filename: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, DvdaError> {
        let Some(path) = self.resolve_file(filename) else {
            return Err(DvdaError::Io {
                path: self.audio_ts_dir.join(filename).display().to_string(),
                source: io::Error::new(io::ErrorKind::NotFound, format!("missing {filename}")),
            });
        };
        let mut file = File::open(&path).map_err(|source| DvdaError::Io {
            path: path.display().to_string(),
            source,
        })?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|source| DvdaError::Io {
                path: path.display().to_string(),
                source,
            })?;
        let mut buf = vec![0u8; len];
        let mut filled = 0usize;
        while filled < len {
            let n = file
                .read(&mut buf[filled..])
                .map_err(|source| DvdaError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        Ok(buf)
    }
}

/// [`DvdaSource`] backed by a read-only UDF 1.02 [`UdfDvdaSource`] (ISO image or optical drive).
#[derive(Debug)]
pub struct UdfDvdaAdapter<R: SectorReader> {
    inner: UdfDvdaSource<R>,
    album_id: Option<[u8; 8]>,
    fallback_mkb: Option<Vec<u8>>,
}

impl<R: SectorReader> UdfDvdaAdapter<R> {
    /// Wraps an already-opened [`UdfDvdaSource`].
    #[must_use]
    pub const fn new(inner: UdfDvdaSource<R>) -> Self {
        Self {
            inner,
            album_id: None,
            fallback_mkb: None,
        }
    }

    /// Attaches a 64-bit Album ID and/or MKB read from an optical drive via [`DvdaKeyTransport`].
    #[must_use]
    pub fn with_optical_cppm_info(
        mut self,
        album_id: Option<[u8; 8]>,
        mkb: Option<Vec<u8>>,
    ) -> Self {
        self.album_id = album_id;
        self.fallback_mkb = mkb;
        self
    }

    /// Probes `transport` for the disc's Media ID (`0x06`) and optional MKB (`0x07`) via MMC.
    pub fn probe_optical_cppm_info<T: DvdaKeyTransport>(
        transport: &mut T,
    ) -> (Option<[u8; 8]>, Option<Vec<u8>>) {
        let album_id = transport.read_dvda_media_id().ok();
        let mkb = transport.read_dvda_mkb().ok().filter(|v| !v.is_empty());
        (album_id, mkb)
    }

    /// Returns a shared reference to the underlying [`UdfDvdaSource`].
    #[must_use]
    pub const fn inner(&self) -> &UdfDvdaSource<R> {
        &self.inner
    }
}

impl<R: SectorReader> DvdaSource for UdfDvdaAdapter<R> {
    fn disc_label(&self) -> Option<String> {
        let label = self.inner.volume_label();
        (!label.trim().is_empty()).then_some(label)
    }

    fn read_audio_ts_ifo(&self) -> Result<Vec<u8>, DvdaError> {
        Ok(self.inner.read_audio_ts_ifo()?)
    }

    fn read_dvdaudio_mkb(&self) -> Result<Option<Vec<u8>>, DvdaError> {
        match self.inner.read_dvdaudio_mkb()? {
            Some(bytes) => Ok(Some(bytes)),
            None => Ok(self.fallback_mkb.clone()),
        }
    }

    fn read_ats_ifo(&self, ats_num: u8) -> Result<Vec<u8>, DvdaError> {
        Ok(self.inner.read_ats_ifo(ats_num)?)
    }

    fn list_ats_aobs(&self, ats_num: u8) -> Result<Vec<(String, u64)>, DvdaError> {
        Ok(self.inner.list_ats_aobs(ats_num)?)
    }

    fn read_aob_range(
        &self,
        filename: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, DvdaError> {
        Ok(self.inner.read_aob_range(filename, offset, len)?)
    }

    fn optical_album_id(&self) -> Option<[u8; 8]> {
        self.album_id
    }
}

// ---------------------------------------------------------------------------
// Scanned DVD-Audio Catalog (Groups & Tracks)
// ---------------------------------------------------------------------------

/// One Audio Title Group discovered on a DVD-Audio disc (`1..=9`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DvdaGroupInfo {
    /// 1-based Audio Title Group number (`1..=9`).
    pub group_number: u8,
    /// 1-based Audio Title Set number (`ATS_xx_0.IFO`).
    pub ats_number: u8,
    /// Primary audio stream attributes for this group.
    pub attributes: AudioStreamAttributes,
    /// Total group duration in nanoseconds.
    pub duration_ns: u64,
    /// Total byte size of the `.AOB` files belonging to this group.
    pub size_bytes: u64,
    /// Tracks within this Audio Title Group.
    pub tracks: Vec<AtsTrack>,
    /// Human-readable group title (e.g. `"Group 1 — 5.1 24-bit/96 kHz MLP"`).
    pub display_name: String,
}

/// Complete scanned metadata of a DVD-Audio `AUDIO_TS` disc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DvdaDiscInfo {
    pub disc_name: Option<String>,
    pub amg: AudioManagerIfo,
    pub groups: Vec<DvdaGroupInfo>,
    pub has_mkb: bool,
}

/// Scans `AUDIO_TS.IFO` and all referenced `ATS_xx_0.IFO` title sets from `source`.
pub fn scan_dvda_disc<S: DvdaSource>(source: &S) -> Result<DvdaDiscInfo, DvdaError> {
    let amg_bytes = source.read_audio_ts_ifo()?;
    let amg = parse_audio_ts_ifo(&amg_bytes)?;
    let has_mkb = source.read_dvdaudio_mkb()?.is_some();

    // Collect distinct (group_number, ats_number) pairs in ascending group order.
    let mut group_pairs: Vec<(u8, u8)> = Vec::new();
    for title in &amg.titles {
        if !group_pairs.iter().any(|&(g, _)| g == title.group_number) {
            group_pairs.push((title.group_number, title.ats_number));
        }
    }
    if group_pairs.is_empty() {
        for ats_num in 1..=amg.num_audio_title_sets.min(9) {
            group_pairs.push((ats_num, ats_num));
        }
    }
    group_pairs.sort_by_key(|&(g, _)| g);

    let mut groups = Vec::new();
    for (group_number, ats_number) in group_pairs {
        let Ok(ats_bytes) = source.read_ats_ifo(ats_number) else {
            continue;
        };
        let ats: AudioTitleSetIfo = parse_ats_ifo(&ats_bytes)?;
        let aobs = source.list_ats_aobs(ats_number)?;
        let size_bytes: u64 = aobs.iter().map(|(_, s)| *s).sum();

        let mut tracks: Vec<AtsTrack> = Vec::new();
        for pgc in &ats.program_chains {
            tracks.extend(pgc.tracks.iter().cloned());
        }
        if tracks.is_empty() {
            continue;
        }
        let attributes = ats
            .attributes_for_track(&tracks[0])
            .unwrap_or(AudioStreamAttributes {
                coding: DvdaCoding::Lpcm,
                group1_sample_rate_hz: 96_000,
                group1_bits_per_sample: 24,
                group2_sample_rate_hz: None,
                group2_bits_per_sample: None,
                channel_assignment: 1,
            });
        let total_pts: u64 = tracks.iter().map(|t| u64::from(t.pts_length)).sum();
        let duration_ns = pts_to_ns(total_pts);
        let display_name = format!("Group {group_number} — {}", attributes.summary_label());

        groups.push(DvdaGroupInfo {
            group_number,
            ats_number,
            attributes,
            duration_ns,
            size_bytes,
            tracks,
            display_name,
        });
    }

    Ok(DvdaDiscInfo {
        disc_name: source.disc_label(),
        amg,
        groups,
        has_mkb,
    })
}

// ---------------------------------------------------------------------------
// DVD-Audio Extractor (.flac, .wav, .mka + DR14/EBU R128 + dr.txt)
// ---------------------------------------------------------------------------

/// Target container format for DVD-Audio extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DvdaExtractFormat {
    Flac,
    Wav,
    Mka,
}

impl DvdaExtractFormat {
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Flac => "flac",
            Self::Wav => "wav",
            Self::Mka => "mka",
        }
    }
}

/// Configuration for [`extract_dvda_group`].
#[derive(Debug, Clone)]
pub struct DvdaExtractOptions {
    pub format: DvdaExtractFormat,
    /// When `true` (default), writes one file per track in the group. When `false`, writes one combined file.
    pub split_tracks: bool,
    /// Album-level tags written to Vorbis Comments, WAV LIST/INFO, or Matroska `Tags`.
    pub album_tags: TrackTags,
    /// Optional user-supplied BYO CPPM key set (`--cppm-keys` / `UVRIP_CPPM_KEYS`).
    pub cppm_keys: Option<CppmKeySet>,
    /// Write `dr.txt` dynamic range report into `output_dir` for `.flac` / `.wav` extractions.
    pub write_dr_report: bool,
}

impl Default for DvdaExtractOptions {
    fn default() -> Self {
        Self {
            format: DvdaExtractFormat::Flac,
            split_tracks: true,
            album_tags: TrackTags::default(),
            cppm_keys: None,
            write_dr_report: true,
        }
    }
}

/// Per-track output summary from [`extract_dvda_group`].
#[derive(Debug, Clone)]
pub struct DvdaExtractedTrack {
    pub track_number: u32,
    pub title: String,
    pub path: PathBuf,
    pub codec: String,
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub bits_per_sample: u8,
    pub metrics: AudioTrackMetrics,
}

/// Overall extraction summary returned by [`extract_dvda_group`].
#[derive(Debug, Clone)]
pub struct DvdaExtractSummary {
    pub group_number: u8,
    pub output_dir: PathBuf,
    pub tracks: Vec<DvdaExtractedTrack>,
    pub dr_report_path: Option<PathBuf>,
    pub album_dr_score: Option<u8>,
}

/// Extracts all tracks of Audio Title Group `group_number` (`1..=9`) into `output_dir`.
#[allow(clippy::too_many_lines)]
pub fn extract_dvda_group<S: DvdaSource>(
    source: &S,
    group_number: u8,
    output_dir: &Path,
    options: &DvdaExtractOptions,
    mut on_progress: impl FnMut(u64, u64) -> Result<(), DvdaError>,
) -> Result<DvdaExtractSummary, DvdaError> {
    let disc = scan_dvda_disc(source)?;
    let group = disc
        .groups
        .iter()
        .find(|g| g.group_number == group_number)
        .ok_or(DvdaError::GroupNotFound(group_number))?;
    if group.tracks.is_empty() {
        return Err(DvdaError::EmptyGroup(group_number));
    }

    let aob_parts = source.list_ats_aobs(group.ats_number)?;
    let mkb_bytes = source.read_dvdaudio_mkb()?;
    let cppm_session = match &options.cppm_keys {
        Some(key_set) => {
            match CppmDecryptor::resolve(key_set, mkb_bytes.as_deref(), source.optical_album_id()) {
                Ok(dec) => CppmSession::Ready(Box::new(dec)),
                // If keys were provided but disc is unencrypted (no MKB / no Album ID), defer failure
                // while preserving the exact `CppmError` in case a later sector IS CPPM-encrypted!
                Err(err) => {
                    if first_sector_encrypted(source, &aob_parts, group.tracks[0].first_sector)? {
                        return Err(err.into());
                    }
                    CppmSession::DeferredError(err)
                }
            }
        }
        None => CppmSession::Unconfigured,
    };

    fs::create_dir_all(output_dir).map_err(|source_err| DvdaError::Io {
        path: output_dir.display().to_string(),
        source: source_err,
    })?;

    let track_total = group.tracks.len() as u32;
    let total_sectors: u64 = group
        .tracks
        .iter()
        .map(|t| u64::from(t.sector_count()))
        .sum::<u64>()
        .max(1);
    on_progress(0, total_sectors)?;

    let mut extracted = Vec::new();
    let dr_report_dest = output_dir.join("dr.txt");
    if options.write_dr_report
        && matches!(
            options.format,
            DvdaExtractFormat::Flac | DvdaExtractFormat::Wav
        )
    {
        ensure_absent(&dr_report_dest)?;
    }

    if options.split_tracks {
        // Fail fast if any target file already exists.
        let planned: Vec<(u32, String, PathBuf)> = group
            .tracks
            .iter()
            .enumerate()
            .map(|(idx, trk)| {
                let num = u32::from(trk.track_number).max((idx + 1) as u32);
                let title = format!("Track {num:02}");
                let fname = format!("{num:02} - {title}.{}", options.format.extension());
                (num, title, output_dir.join(fname))
            })
            .collect();
        for (_, _, path) in &planned {
            ensure_absent(path)?;
        }

        let mut sectors_done = 0u64;
        for (trk, (track_num, title, dest_path)) in group.tracks.iter().zip(planned) {
            let mut tags = options.album_tags.clone();
            tags.title = Some(title.clone());
            tags.track_number = Some(track_num);
            tags.track_total = Some(track_total);
            if tags.album.is_none() {
                tags.album.clone_from(&disc.disc_name);
            }

            let entry = extract_single_span(
                source,
                &aob_parts,
                trk.first_sector,
                trk.last_sector,
                track_num,
                &title,
                &dest_path,
                &tags,
                options.format,
                &cppm_session,
                &mut |span_done| on_progress(sectors_done + span_done, total_sectors),
            )?;
            sectors_done += u64::from(trk.sector_count());
            extracted.push(entry);
        }
    } else {
        let first_sec = group
            .tracks
            .iter()
            .map(|t| t.first_sector)
            .min()
            .unwrap_or(0);
        let last_sec = group
            .tracks
            .iter()
            .map(|t| t.last_sector)
            .max()
            .unwrap_or(first_sec);
        let album_stem = options
            .album_tags
            .album
            .as_deref()
            .or(disc.disc_name.as_deref())
            .map(sanitize_filename)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Group_{group_number:02}"));
        let dest_path = output_dir.join(format!("{album_stem}.{}", options.format.extension()));
        ensure_absent(&dest_path)?;

        let mut tags = options.album_tags.clone();
        if tags.album.is_none() {
            tags.album.clone_from(&disc.disc_name);
        }
        tags.title = Some(group.display_name.clone());

        let chapters = build_group_chapters(&group.tracks);
        let entry = extract_combined_group(
            source,
            &aob_parts,
            first_sec,
            last_sec,
            &group.display_name,
            &dest_path,
            &tags,
            &chapters,
            options.format,
            &cppm_session,
            &mut |done| on_progress(done, total_sectors),
        )?;
        extracted.push(entry);
    }

    let (album_dr_score, dr_report_path) = finalize_dr_report(
        &extracted,
        dr_report_dest,
        options,
        disc.disc_name.as_deref(),
    )?;
    on_progress(total_sectors, total_sectors)?;

    Ok(DvdaExtractSummary {
        group_number,
        output_dir: output_dir.to_path_buf(),
        tracks: extracted,
        dr_report_path,
        album_dr_score,
    })
}

enum CppmSession {
    Unconfigured,
    Ready(Box<CppmDecryptor>),
    DeferredError(CppmError),
}

fn first_sector_encrypted<S: DvdaSource>(
    source: &S,
    aob_parts: &[(String, u64)],
    first_sector: u32,
) -> Result<bool, DvdaError> {
    let mut encrypted = false;
    read_concatenated_aob_sectors(source, aob_parts, first_sector, first_sector, &mut |sec| {
        encrypted = is_sector_cppm_encrypted(sec);
        Ok(())
    })?;
    Ok(encrypted)
}

#[allow(clippy::too_many_arguments)]
fn extract_single_span<S: DvdaSource>(
    source: &S,
    aob_parts: &[(String, u64)],
    first_sector: u32,
    last_sector: u32,
    track_number: u32,
    title: &str,
    dest_path: &Path,
    tags: &TrackTags,
    format: DvdaExtractFormat,
    cppm_session: &CppmSession,
    on_sector: &mut dyn FnMut(u64) -> Result<(), DvdaError>,
) -> Result<DvdaExtractedTrack, DvdaError> {
    extract_combined_group_inner(
        source,
        aob_parts,
        first_sector,
        last_sector,
        track_number,
        title,
        dest_path,
        tags,
        &[],
        format,
        cppm_session,
        on_sector,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_combined_group<S: DvdaSource>(
    source: &S,
    aob_parts: &[(String, u64)],
    first_sector: u32,
    last_sector: u32,
    title: &str,
    dest_path: &Path,
    tags: &TrackTags,
    chapters: &[ChapterAtom],
    format: DvdaExtractFormat,
    cppm_session: &CppmSession,
    on_sector: &mut dyn FnMut(u64) -> Result<(), DvdaError>,
) -> Result<DvdaExtractedTrack, DvdaError> {
    extract_combined_group_inner(
        source,
        aob_parts,
        first_sector,
        last_sector,
        1,
        title,
        dest_path,
        tags,
        chapters,
        format,
        cppm_session,
        on_sector,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn extract_combined_group_inner<S: DvdaSource>(
    source: &S,
    aob_parts: &[(String, u64)],
    first_sector: u32,
    last_sector: u32,
    track_number: u32,
    title: &str,
    dest_path: &Path,
    tags: &TrackTags,
    chapters: &[ChapterAtom],
    format: DvdaExtractFormat,
    cppm_session: &CppmSession,
    on_sector: &mut dyn FnMut(u64) -> Result<(), DvdaError>,
) -> Result<DvdaExtractedTrack, DvdaError> {
    let mut detected_kind: Option<AobSubstreamKind> = None;
    let mut lpcm_unpacker: Option<DvdaLpcmUnpacker> = None;
    let mut mlp_framer = MlpFramer::new();
    let mut mlp_decoder = MlpDecoder::new();

    let mut pcm_writer: Option<PcmOutputWriter> = None;
    let mut mka_writer: Option<MkaOutputWriter> = None;
    let mut pcm_scratch = Vec::new();
    let mut au_scratch = Vec::new();
    let mut sectors_seen = 0u64;

    read_concatenated_aob_sectors(
        source,
        aob_parts,
        first_sector,
        last_sector,
        &mut |raw_sector| {
            let mut sector_buf = [0u8; DVD_SECTOR_BYTES];
            sector_buf.copy_from_slice(raw_sector);
            if is_sector_cppm_encrypted(&sector_buf) {
                match cppm_session {
                    CppmSession::Ready(dec) => {
                        dec.decrypt_aob_sector(&mut sector_buf)?;
                    }
                    CppmSession::DeferredError(err) => {
                        return Err(DvdaError::Cppm(err.clone()));
                    }
                    CppmSession::Unconfigured => {
                        return Err(DvdaError::CppmKeysRequired);
                    }
                }
            }

            let parsed = parse_aob_sector(&sector_buf)?;
            for pkt in parsed.packets {
                if detected_kind.is_none() {
                    detected_kind = Some(pkt.kind);
                }
                match pkt.kind {
                    AobSubstreamKind::Lpcm => {
                        if lpcm_unpacker.is_none() {
                            let hdr = parse_dvda_lpcm_header(&pkt.private_header)?;
                            let unpacker = DvdaLpcmUnpacker::new(hdr)?;
                            let pcm_fmt = unpacker.output_format();
                            match format {
                                DvdaExtractFormat::Flac | DvdaExtractFormat::Wav => {
                                    pcm_writer = Some(PcmOutputWriter::create(
                                        dest_path,
                                        format,
                                        pcm_fmt,
                                        tags.clone(),
                                    )?);
                                }
                                DvdaExtractFormat::Mka => {
                                    mka_writer = Some(MkaOutputWriter::create_lpcm(
                                        dest_path, pcm_fmt, tags, chapters,
                                    )?);
                                }
                            }
                            lpcm_unpacker = Some(unpacker);
                        }
                        if let Some(unpacker) = lpcm_unpacker.as_mut() {
                            pcm_scratch.clear();
                            unpacker.push_bytes(&pkt.payload, &mut pcm_scratch);
                            if !pcm_scratch.is_empty() {
                                if let Some(w) = pcm_writer.as_mut() {
                                    w.write_pcm_le(&pcm_scratch)?;
                                } else if let Some(mka) = mka_writer.as_mut() {
                                    mka.write_lpcm_chunk(&pcm_scratch)?;
                                }
                            }
                        }
                    }
                    AobSubstreamKind::Mlp => {
                        au_scratch.clear();
                        mlp_framer.push(&pkt.payload, &mut au_scratch)?;
                        for au in &au_scratch {
                            match format {
                                DvdaExtractFormat::Mka => {
                                    if mka_writer.is_none() {
                                        if let Some(ms) = au.major_sync {
                                            mka_writer = Some(MkaOutputWriter::create_mlp(
                                                dest_path,
                                                ms.output_pcm_format()?,
                                                ms.samples_per_au,
                                                tags,
                                                chapters,
                                            )?);
                                        }
                                    }
                                    if let Some(mka) = mka_writer.as_mut() {
                                        mka.write_mlp_au(&au.bytes, au.major_sync.is_some())?;
                                    }
                                }
                                DvdaExtractFormat::Flac | DvdaExtractFormat::Wav => {
                                    pcm_scratch.clear();
                                    mlp_decoder.decode_access_unit(&au.bytes, &mut pcm_scratch)?;
                                    if pcm_writer.is_none() {
                                        let pcm_fmt = mlp_decoder.output_format()?;
                                        pcm_writer = Some(PcmOutputWriter::create(
                                            dest_path,
                                            format,
                                            pcm_fmt,
                                            tags.clone(),
                                        )?);
                                    }
                                    if let Some(w) = pcm_writer.as_mut() {
                                        w.write_pcm_le(&pcm_scratch)?;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            sectors_seen += 1;
            on_sector(sectors_seen)?;
            Ok(())
        },
    )?;

    if let Some(writer) = pcm_writer {
        let (path, fmt, metrics) = writer.finish()?;
        let codec = match format {
            DvdaExtractFormat::Flac => "FLAC",
            DvdaExtractFormat::Wav => "WAV",
            DvdaExtractFormat::Mka => "PCM",
        };
        return Ok(DvdaExtractedTrack {
            track_number,
            title: title.to_owned(),
            path,
            codec: codec.to_owned(),
            sample_rate_hz: fmt.sample_rate_hz,
            channels: fmt.channels,
            bits_per_sample: fmt.bits_per_sample,
            metrics,
        });
    }

    if let Some(mka) = mka_writer {
        let (path, fmt, codec, metrics) = mka.finish()?;
        return Ok(DvdaExtractedTrack {
            track_number,
            title: title.to_owned(),
            path,
            codec,
            sample_rate_hz: fmt.sample_rate_hz,
            channels: fmt.channels,
            bits_per_sample: fmt.bits_per_sample,
            metrics,
        });
    }

    Err(DvdaError::EmptyGroup(track_number as u8))
}

fn read_concatenated_aob_sectors<S: DvdaSource>(
    source: &S,
    aob_parts: &[(String, u64)],
    first_sector: u32,
    last_sector: u32,
    on_sector: &mut dyn FnMut(&[u8]) -> Result<(), DvdaError>,
) -> Result<(), DvdaError> {
    if first_sector > last_sector || aob_parts.is_empty() {
        return Ok(());
    }
    let chunk_sectors = u64::from(DEFAULT_AOB_CHUNK_SECTORS);
    let target_start = u64::from(first_sector);
    let target_end_excl = u64::from(last_sector).saturating_add(1);

    let mut part_base_sector = 0u64;
    for (name, byte_len) in aob_parts {
        let part_sectors = byte_len / (DVD_SECTOR_BYTES as u64);
        let part_end = part_base_sector.saturating_add(part_sectors);
        if part_end <= target_start {
            part_base_sector = part_end;
            continue;
        }
        if part_base_sector >= target_end_excl {
            break;
        }

        let local_start = target_start.saturating_sub(part_base_sector);
        let local_end = target_end_excl.min(part_end) - part_base_sector;
        let mut cursor = local_start;
        while cursor < local_end {
            let take = (local_end - cursor).min(chunk_sectors);
            let offset = cursor * (DVD_SECTOR_BYTES as u64);
            let read_len = (take as usize) * DVD_SECTOR_BYTES;
            let bytes = source.read_aob_range(name, offset, read_len)?;
            if bytes.len() < DVD_SECTOR_BYTES {
                break;
            }
            for sec in bytes.as_chunks::<DVD_SECTOR_BYTES>().0 {
                on_sector(sec)?;
            }
            cursor += (bytes.len() / DVD_SECTOR_BYTES) as u64;
        }
        part_base_sector = part_end;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Output writers (FLAC / WAV / MKA) with atomic `.partial` staging + SHA-256
// ---------------------------------------------------------------------------

enum PcmOutputWriter {
    Flac {
        staging: StagingFile,
        format: PcmFormat,
        writer: Box<FlacWriter<BufWriter<File>>>,
    },
    Wav {
        staging: StagingFile,
        format: PcmFormat,
        writer: Box<WavWriter<BufWriter<File>>>,
    },
}

impl PcmOutputWriter {
    fn create(
        dest_path: &Path,
        format_kind: DvdaExtractFormat,
        pcm_format: PcmFormat,
        tags: TrackTags,
    ) -> Result<Self, DvdaError> {
        let staging = StagingFile::create(dest_path.to_path_buf())?;
        let file = staging.try_clone_file()?;
        let buf = BufWriter::with_capacity(OUTPUT_BUFFER_BYTES, file);
        match format_kind {
            DvdaExtractFormat::Flac => {
                let writer = FlacWriter::new(buf, pcm_format, tags)?;
                Ok(Self::Flac {
                    staging,
                    format: pcm_format,
                    writer: Box::new(writer),
                })
            }
            DvdaExtractFormat::Wav => {
                let writer = WavWriter::new(buf, pcm_format, tags)?;
                Ok(Self::Wav {
                    staging,
                    format: pcm_format,
                    writer: Box::new(writer),
                })
            }
            DvdaExtractFormat::Mka => unreachable!("PcmOutputWriter handles FLAC/WAV only"),
        }
    }

    fn write_pcm_le(&mut self, pcm_le: &[u8]) -> Result<(), DvdaError> {
        match self {
            Self::Flac { writer, .. } => Ok(writer.write_pcm_le(pcm_le)?),
            Self::Wav { writer, .. } => Ok(writer.write_pcm_le(pcm_le)?),
        }
    }

    fn finish(self) -> Result<(PathBuf, PcmFormat, AudioTrackMetrics), DvdaError> {
        match self {
            Self::Flac {
                staging,
                format,
                writer,
            } => {
                let (mut buf, metrics) = writer.finish()?;
                buf.flush().map_err(|source| DvdaError::Io {
                    path: staging.partial_path.display().to_string(),
                    source,
                })?;
                drop(buf);
                let path = staging.commit_new()?;
                Ok((path, format, metrics))
            }
            Self::Wav {
                staging,
                format,
                writer,
            } => {
                let (mut buf, metrics) = writer.finish()?;
                buf.flush().map_err(|source| DvdaError::Io {
                    path: staging.partial_path.display().to_string(),
                    source,
                })?;
                drop(buf);
                let path = staging.commit_new()?;
                Ok((path, format, metrics))
            }
        }
    }
}

struct MkaOutputWriter {
    staging: StagingFile,
    format: PcmFormat,
    codec_label: String,
    samples_per_au: u16,
    sample_index: u64,
    muxer: MatroskaMuxer<BufWriter<File>>,
}

impl MkaOutputWriter {
    fn create_mlp(
        dest_path: &Path,
        pcm_format: PcmFormat,
        samples_per_au: u16,
        tags: &TrackTags,
        chapters: &[ChapterAtom],
    ) -> Result<Self, DvdaError> {
        let mut track = TrackEntryConfig::new(1, TrackType::Audio, MATROSKA_CODEC_ID_MLP);
        track.flag_lacing = Some(false);
        track.default_duration_ns = Some(default_duration_ns_for_sample_rate(
            pcm_format.sample_rate_hz,
        ));
        track.audio = Some(AudioSettings::new(
            f64::from(pcm_format.sample_rate_hz),
            u64::from(pcm_format.channels),
            Some(u64::from(pcm_format.bits_per_sample)),
        ));
        Self::open_muxer(
            dest_path,
            pcm_format,
            "MLP",
            samples_per_au,
            track,
            tags,
            chapters,
        )
    }

    fn create_lpcm(
        dest_path: &Path,
        pcm_format: PcmFormat,
        tags: &TrackTags,
        chapters: &[ChapterAtom],
    ) -> Result<Self, DvdaError> {
        let mut track = TrackEntryConfig::new(1, TrackType::Audio, MATROSKA_CODEC_ID_PCM_LIT);
        track.flag_lacing = Some(false);
        track.audio = Some(AudioSettings::new(
            f64::from(pcm_format.sample_rate_hz),
            u64::from(pcm_format.channels),
            Some((pcm_format.bytes_per_sample() * 8) as u64),
        ));
        Self::open_muxer(dest_path, pcm_format, "LPCM", 0, track, tags, chapters)
    }

    fn open_muxer(
        dest_path: &Path,
        pcm_format: PcmFormat,
        codec_label: &str,
        samples_per_au: u16,
        track: TrackEntryConfig,
        tags: &TrackTags,
        chapters: &[ChapterAtom],
    ) -> Result<Self, DvdaError> {
        let staging = StagingFile::create(dest_path.to_path_buf())?;
        let file = staging.try_clone_file()?;
        let buf = BufWriter::with_capacity(OUTPUT_BUFFER_BYTES, file);
        let mut config = MuxerConfig::new(vec![track]);
        config.info.title = tags.title.clone().or_else(|| tags.album.clone());
        let mut muxer = MatroskaMuxer::new(buf, config)?;
        let mkv_tags = tags_from_track_tags(tags);
        if !mkv_tags.is_empty() {
            muxer.set_tags(mkv_tags);
        }
        if !chapters.is_empty() {
            muxer.set_chapters(vec![EditionEntry {
                uid: 1,
                is_default: true,
                is_hidden: false,
                chapters: chapters.to_vec(),
            }]);
        }
        Ok(Self {
            staging,
            format: pcm_format,
            codec_label: codec_label.to_owned(),
            samples_per_au,
            sample_index: 0,
            muxer,
        })
    }

    fn write_mlp_au(&mut self, au_bytes: &[u8], is_major_sync: bool) -> Result<(), DvdaError> {
        let ts_ns = sample_timestamp_ns(self.sample_index, self.format.sample_rate_hz);
        self.muxer.write_packet(1, ts_ns, is_major_sync, au_bytes)?;
        self.sample_index = self
            .sample_index
            .saturating_add(u64::from(self.samples_per_au));
        Ok(())
    }

    fn write_lpcm_chunk(&mut self, pcm_le: &[u8]) -> Result<(), DvdaError> {
        let frame_bytes = self.format.frame_bytes();
        if frame_bytes == 0 || pcm_le.is_empty() {
            return Ok(());
        }
        let frames = (pcm_le.len() / frame_bytes) as u64;
        let ts_ns = sample_timestamp_ns(self.sample_index, self.format.sample_rate_hz);
        self.muxer.write_packet(1, ts_ns, true, pcm_le)?;
        self.sample_index = self.sample_index.saturating_add(frames);
        Ok(())
    }

    fn finish(self) -> Result<(PathBuf, PcmFormat, String, AudioTrackMetrics), DvdaError> {
        let report = self.muxer.finish()?;
        let mut buf = report.writer;
        buf.flush().map_err(|source| DvdaError::Io {
            path: self.staging.partial_path.display().to_string(),
            source,
        })?;
        drop(buf);
        let (bytes_written, sha256) = hash_file(&self.staging.partial_path)?;
        let path = self.staging.commit_new()?;
        let duration_ns = sample_timestamp_ns(self.sample_index, self.format.sample_rate_hz);
        Ok((
            path,
            self.format,
            self.codec_label,
            AudioTrackMetrics {
                duration_ns,
                sample_frames: self.sample_index,
                bytes_written,
                sha256,
                pcm_md5: None,
                dr14: None,
                loudness: None,
            },
        ))
    }
}

fn build_group_chapters(tracks: &[AtsTrack]) -> Vec<ChapterAtom> {
    let mut offset_pts = 0u64;
    tracks
        .iter()
        .enumerate()
        .map(|(idx, trk)| {
            let start_ns = pts_to_ns(offset_pts);
            let dur_pts = u64::from(trk.pts_length);
            offset_pts = offset_pts.saturating_add(dur_pts);
            let end_ns = pts_to_ns(offset_pts);
            let num = u32::from(trk.track_number).max((idx + 1) as u32);
            ChapterAtom {
                uid: u64::from(num),
                time_start_ns: start_ns,
                time_end_ns: Some(end_ns),
                title: format!("Track {num:02}"),
                language_bcp47: Some("und".to_owned()),
                hidden: false,
            }
        })
        .collect()
}

fn finalize_dr_report(
    tracks: &[DvdaExtractedTrack],
    dr_report_dest: PathBuf,
    options: &DvdaExtractOptions,
    disc_name: Option<&str>,
) -> Result<(Option<u8>, Option<PathBuf>), DvdaError> {
    let dr_entries: Vec<AlbumDrEntry> = tracks
        .iter()
        .filter_map(|t| {
            t.metrics.dr14.clone().map(|dr14| AlbumDrEntry {
                track_number: t.track_number,
                title: t.title.clone(),
                duration_ns: t.metrics.duration_ns,
                dr14,
                loudness: t.metrics.loudness.clone(),
            })
        })
        .collect();
    if dr_entries.is_empty() {
        return Ok((None, None));
    }

    let mean = dr_entries.iter().map(|e| e.dr14.dr_exact).sum::<f64>() / (dr_entries.len() as f64);
    #[allow(clippy::cast_sign_loss)]
    let album_dr_score = Some(mean.round().clamp(0.0, 255.0) as u8);

    let dr_report_path = if options.write_dr_report {
        let album_title = options
            .album_tags
            .album
            .as_deref()
            .or(disc_name)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DVD-Audio");
        let report_text = format_dr_report(album_title, &dr_entries);
        let mut staging = StagingFile::create(dr_report_dest)?;
        staging
            .file
            .write_all(report_text.as_bytes())
            .map_err(|source| DvdaError::Io {
                path: staging.partial_path.display().to_string(),
                source,
            })?;
        Some(staging.commit_new()?)
    } else {
        None
    };

    Ok((album_dr_score, dr_report_path))
}

fn ensure_absent(path: &Path) -> Result<(), DvdaError> {
    if path.exists() {
        return Err(DvdaError::OutputExists(path.to_path_buf()));
    }
    Ok(())
}

fn sanitize_filename(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out.trim_matches([' ', '.']).to_owned()
}

fn hash_file(path: &Path) -> Result<(u64, String), DvdaError> {
    let mut file = File::open(path).map_err(|source| DvdaError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|source| DvdaError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Atomic `.partial` staging helper matching `uvrip-bdmv-mux` cleanup guarantees.
struct StagingFile {
    dest_path: PathBuf,
    partial_path: PathBuf,
    file: File,
    committed: bool,
}

impl StagingFile {
    fn create(dest_path: PathBuf) -> Result<Self, DvdaError> {
        ensure_absent(&dest_path)?;
        let mut partial_os: OsString = dest_path.as_os_str().to_os_string();
        partial_os.push(".partial");
        let partial_path = PathBuf::from(partial_os);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial_path)
            .map_err(|source| DvdaError::Io {
                path: partial_path.display().to_string(),
                source,
            })?;
        Ok(Self {
            dest_path,
            partial_path,
            file,
            committed: false,
        })
    }

    fn try_clone_file(&self) -> Result<File, DvdaError> {
        self.file.try_clone().map_err(|source| DvdaError::Io {
            path: self.partial_path.display().to_string(),
            source,
        })
    }

    fn commit_new(mut self) -> Result<PathBuf, DvdaError> {
        self.file.sync_all().map_err(|source| DvdaError::Io {
            path: self.partial_path.display().to_string(),
            source,
        })?;
        if self.dest_path.exists() {
            return Err(DvdaError::OutputExists(self.dest_path.clone()));
        }
        fs::rename(&self.partial_path, &self.dest_path).map_err(|source| DvdaError::Io {
            path: self.dest_path.display().to_string(),
            source,
        })?;
        self.committed = true;
        Ok(self.dest_path.clone())
    }
}

impl Drop for StagingFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.partial_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aob::{pack_stream_into_aob_sectors, SUBSTREAM_DVDA_MLP};
    use crate::cppm::{build_synthetic_mkb, C2Cipher, DeviceKeyRecord};
    use crate::ifo::{
        build_ats_ifo, build_audio_ts_ifo, AmgTitleEntry, AtsProgramChain, AudioStreamAttributes,
    };
    use crate::lpcm::{pack_dvda_lpcm_samples, DvdaLpcmHeader};
    use crate::mlp::encode_uncompressed_mlp_stream;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("uvrip_dvda_extract_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn extracts_unencrypted_lpcm_and_encrypted_mlp_groups_to_flac_wav_and_mka() {
        // Regression: exercises end-to-end extraction on a 2-group DVD-Audio directory:
        // Group 1 = unencrypted 24-bit/96 kHz stereo LPCM -> FLAC + WAV (+ dr.txt)
        // Group 2 = CPPM-encrypted 16-bit/48 kHz stereo MLP -> FLAC + raw A_MLP MKA!
        let root = temp_dir("dual_group");
        let audio_ts = root.join("AUDIO_TS");
        fs::create_dir_all(&audio_ts).unwrap();

        // Build Group 1: 24-bit/96 kHz stereo LPCM (0.12s = 11520 frames)
        let lpcm_hdr = DvdaLpcmHeader {
            continuity_counter: 0,
            first_access_unit_pointer: 4,
            emphasis_flags: 0,
            group1_bits: 24,
            group2_bits: None,
            group1_sample_rate_hz: 96_000,
            group2_sample_rate_hz: None,
            channel_assignment: 1,
            dynamic_range_control: 0x80,
        };
        let frames1 = 11_520usize;
        let g1_samples: Vec<Vec<i32>> = (0..frames1)
            .map(|i| {
                let phase = (i as f64) * 2.0 * std::f64::consts::PI * 440.0 / 96_000.0;
                let left = (phase.sin() * 4_000_000.0) as i32;
                let right = ((phase * 1.5).cos() * 3_500_000.0) as i32;
                vec![left, right]
            })
            .collect();
        let packed_lpcm = pack_dvda_lpcm_samples(lpcm_hdr, &g1_samples, &[]).unwrap();
        let aob1 = pack_stream_into_aob_sectors(
            &lpcm_hdr.to_private_header_bytes().unwrap(),
            &packed_lpcm,
            585,
        )
        .unwrap();
        let aob1_sectors = (aob1.len() / DVD_SECTOR_BYTES) as u32;

        // Build Group 2: CPPM-encrypted 16-bit/48 kHz stereo MLP (4000 frames = 100 AUs)
        let frames2 = 4_000usize;
        let mut mlp_pcm = Vec::with_capacity(frames2 * 2);
        for i in 0..frames2 {
            let phase = (i as f64) * 2.0 * std::f64::consts::PI * 660.0 / 48_000.0;
            mlp_pcm.push((phase.sin() * 16_000.0) as i32);
            mlp_pcm.push(((phase * 0.5).cos() * 12_000.0) as i32);
        }
        let mlp_stream = encode_uncompressed_mlp_stream(48_000, 16, 1, &mlp_pcm).unwrap();
        let mlp_priv_hdr = [SUBSTREAM_DVDA_MLP, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
        let mut aob2 = pack_stream_into_aob_sectors(&mlp_priv_hdr, &mlp_stream, 585).unwrap();
        let aob2_sectors = (aob2.len() / DVD_SECTOR_BYTES) as u32;

        // Encrypt Group 2 sectors using a synthetic CPPM key + DVDAUDIO.MKB!
        let sbox = C2Cipher::test_evaluation_sbox();
        let cipher = C2Cipher::with_sbox(sbox);
        let dk = DeviceKeyRecord {
            col: 2,
            row: 7,
            key: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77],
        };
        let media_key = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33];
        let album_id = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18];
        let mkb = build_synthetic_mkb(&cipher, media_key, &[dk]);
        let enc_ctx = CppmDecryptor::from_media_key_and_album_id(cipher, media_key, album_id);
        for sec in aob2.as_chunks_mut::<DVD_SECTOR_BYTES>().0 {
            enc_ctx.encrypt_aob_sector(sec).unwrap();
        }

        // Write AUDIO_TS.IFO, DVDAUDIO.MKB, ATS_01_0.IFO, ATS_01_1.AOB, ATS_02_0.IFO, ATS_02_1.AOB.
        let amg = build_audio_ts_ifo(
            2,
            &[
                AmgTitleEntry {
                    title_type: 0x80,
                    track_count: 1,
                    visible_track_count: 1,
                    total_pts: 10_800,
                    group_number: 1,
                    title_in_group: 1,
                    ats_number: 1,
                    ats_sector_pointer: 10,
                },
                AmgTitleEntry {
                    title_type: 0x80,
                    track_count: 1,
                    visible_track_count: 1,
                    total_pts: 7_500,
                    group_number: 2,
                    title_in_group: 1,
                    ats_number: 2,
                    ats_sector_pointer: 100,
                },
            ],
        );
        let ats1 = build_ats_ifo(
            &[AudioStreamAttributes {
                coding: DvdaCoding::Lpcm,
                group1_sample_rate_hz: 96_000,
                group1_bits_per_sample: 24,
                group2_sample_rate_hz: None,
                group2_bits_per_sample: None,
                channel_assignment: 1,
            }],
            &[AtsProgramChain {
                title_id: 1,
                total_pts: 10_800,
                tracks: vec![AtsTrack {
                    track_number: 1,
                    stream_attr_index: 0,
                    first_pts: 585,
                    pts_length: 10_800,
                    first_sector: 0,
                    last_sector: aob1_sectors - 1,
                }],
            }],
        )
        .unwrap();
        let ats2 = build_ats_ifo(
            &[AudioStreamAttributes {
                coding: DvdaCoding::Mlp,
                group1_sample_rate_hz: 48_000,
                group1_bits_per_sample: 16,
                group2_sample_rate_hz: None,
                group2_bits_per_sample: None,
                channel_assignment: 1,
            }],
            &[AtsProgramChain {
                title_id: 1,
                total_pts: 7_500,
                tracks: vec![AtsTrack {
                    track_number: 1,
                    stream_attr_index: 0,
                    first_pts: 585,
                    pts_length: 7_500,
                    first_sector: 0,
                    last_sector: aob2_sectors - 1,
                }],
            }],
        )
        .unwrap();

        fs::write(audio_ts.join("AUDIO_TS.IFO"), &amg).unwrap();
        fs::write(audio_ts.join("DVDAUDIO.MKB"), &mkb).unwrap();
        fs::write(audio_ts.join("ATS_01_0.IFO"), &ats1).unwrap();
        fs::write(audio_ts.join("ATS_01_1.AOB"), &aob1).unwrap();
        fs::write(audio_ts.join("ATS_02_0.IFO"), &ats2).unwrap();
        fs::write(audio_ts.join("ATS_02_1.AOB"), &aob2).unwrap();

        let source = DirDvdaSource::open(&root).unwrap();
        let disc = scan_dvda_disc(&source).unwrap();
        assert_eq!(disc.groups.len(), 2);
        assert!(disc.has_mkb);
        assert_eq!(
            disc.groups[0].display_name,
            "Group 1 — 2.0 24-bit/96 kHz LPCM"
        );
        assert_eq!(
            disc.groups[1].display_name,
            "Group 2 — 2.0 16-bit/48 kHz MLP"
        );

        // 1. Group 1 (unencrypted LPCM) extracts to FLAC with ZERO keys required!
        let flac_out = root.join("out_flac");
        let summary1 = extract_dvda_group(
            &source,
            1,
            &flac_out,
            &DvdaExtractOptions {
                format: DvdaExtractFormat::Flac,
                ..DvdaExtractOptions::default()
            },
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(summary1.tracks.len(), 1);
        assert_eq!(summary1.tracks[0].sample_rate_hz, 96_000);
        assert_eq!(summary1.tracks[0].bits_per_sample, 24);
        assert_eq!(summary1.tracks[0].metrics.sample_frames, frames1 as u64);
        assert!(summary1.tracks[0].path.is_file());

        // 2. Group 2 (CPPM-encrypted MLP) MUST fail cleanly without keys!
        let no_keys_out = root.join("out_no_keys");
        let err = extract_dvda_group(
            &source,
            2,
            &no_keys_out,
            &DvdaExtractOptions::default(),
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err, DvdaError::CppmKeysRequired));

        // 3. Group 2 with BYO synthetic CPPM keys extracts to BOTH .wav AND zero-decode A_MLP .mka!
        let key_set = CppmKeySet {
            device_keys: vec![dk],
            album_id: Some(album_id),
            sbox: Some(sbox),
            ..CppmKeySet::default()
        };
        let wav_out = root.join("out_wav");
        let summary_wav = extract_dvda_group(
            &source,
            2,
            &wav_out,
            &DvdaExtractOptions {
                format: DvdaExtractFormat::Wav,
                cppm_keys: Some(key_set.clone()),
                ..DvdaExtractOptions::default()
            },
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(summary_wav.tracks[0].metrics.sample_frames, frames2 as u64);
        assert!(summary_wav.tracks[0].path.is_file());

        let mka_out = root.join("out_mka");
        let summary_mka = extract_dvda_group(
            &source,
            2,
            &mka_out,
            &DvdaExtractOptions {
                format: DvdaExtractFormat::Mka,
                split_tracks: false,
                cppm_keys: Some(key_set),
                ..DvdaExtractOptions::default()
            },
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(summary_mka.tracks[0].codec, "MLP");
        assert_eq!(summary_mka.tracks[0].metrics.sample_frames, frames2 as u64);
        assert!(summary_mka.tracks[0].path.is_file());

        // 4. Regression: if sector 0 is clear and a later sector is CPPM-encrypted while
        // --cppm-keys failed to resolve, preserve the underlying CppmError instead of
        // masking it as CppmKeysRequired!
        let mut mixed_aob = pack_stream_into_aob_sectors(&mlp_priv_hdr, &mlp_stream, 585).unwrap();
        assert!(mixed_aob.len() >= 2 * DVD_SECTOR_BYTES);
        enc_ctx
            .encrypt_aob_sector(&mut mixed_aob[DVD_SECTOR_BYTES..2 * DVD_SECTOR_BYTES])
            .unwrap();
        fs::write(audio_ts.join("ATS_02_1.AOB"), &mixed_aob).unwrap();

        let bad_keys = CppmKeySet {
            device_keys: vec![DeviceKeyRecord {
                col: 2,
                row: 7,
                key: [0x00; 7],
            }],
            album_id: Some(album_id),
            sbox: Some(sbox),
            ..CppmKeySet::default()
        };
        let late_err_out = root.join("out_late_err");
        let late_err = extract_dvda_group(
            &source,
            2,
            &late_err_out,
            &DvdaExtractOptions {
                format: DvdaExtractFormat::Wav,
                cppm_keys: Some(bad_keys),
                ..DvdaExtractOptions::default()
            },
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert!(
            matches!(late_err, DvdaError::Cppm(CppmError::MediaKeyNotDerived)),
            "expected preserved MediaKeyNotDerived, got {late_err:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
