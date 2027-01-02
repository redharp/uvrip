//! Chapter-aligned and whole-playlist Pure Audio Blu-ray extraction to
//! `.flac`, `.wav`, `.mka`, and `.m4a` with DR14 and EBU R128 reporting.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use uvrip_audio_dsp::flac::FlacWriter;
use uvrip_audio_dsp::loudness::format_dr_report;
use uvrip_audio_dsp::mp4_audio::{
    parse_dac3_from_ac3_frame, parse_dec3_from_eac3_frame, parse_dmlp_from_major_sync,
    Mp4AudioCodec, Mp4AudioWriter,
};
use uvrip_audio_dsp::wav::WavWriter;
use uvrip_audio_dsp::{AlbumDrEntry, AudioDspError, AudioTrackMetrics, PcmFormat, TrackTags};

use crate::dts::{DtsAccessUnit, DtsAssembler, DtsCoreClock, XllPbrState};
use crate::eac3::{eac3_track_config, parse_eac3_or_ac3_header, Eac3AccessUnit, Eac3Assembler};
use crate::ebml::{
    tags_from_track_tags, AudioSettings, ChapterAtom, EditionEntry, TrackEntryConfig, TrackType,
};
use crate::lpcm::{convert_bd_lpcm_packet, BdLpcmLayout, LpcmHeader, MATROSKA_CODEC_ID_PCM_LIT};
use crate::mkv::{MatroskaMuxer, MkvError, MuxerConfig};
use crate::mpls::{parse_mpls, MplsPlaylist, StnStream};
use crate::pipeline::{
    ac3_channels, bdmv_lang_to_bcp47, compute_packet_timestamp_ns, compute_play_item_offsets_ns,
    demux_clip, progress_between, strip_ext, BdmvSource, DemuxClip, PipelineError, CODING_AC3,
    CODING_DTS, CODING_DTS_HD_HR, CODING_DTS_HD_MA, CODING_EAC3, CODING_EAC3_SECONDARY,
    CODING_LPCM, CODING_TRUEHD,
};
use crate::truehd::{
    ac3_core_track_config, parse_ac3_header, sample_timestamp_ns, truehd_track_config,
    TrueHdBatchOutput, TrueHdSeamProcessor, AC3_SAMPLES_PER_FRAME,
};
use crate::ts::PesPacket;

const OUTPUT_BUFFER_BYTES: usize = 512 * 1024;
const HASH_CHUNK_BYTES: usize = 64 * 1024;
const MKA_INTERLEAVE_WINDOW_NS: u64 = 4_000_000_000;
const MKA_MAX_BUFFERED_BYTES: usize = 32 * 1024 * 1024;

/// Target audio container format for Pure Audio Blu-ray extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioExtractFormat {
    Mka,
    Flac,
    Wav,
    M4a,
}

impl AudioExtractFormat {
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Mka => "mka",
            Self::Flac => "flac",
            Self::Wav => "wav",
            Self::M4a => "m4a",
        }
    }
}

/// Configuration for [`extract_bdmv_audio_tracks`].
#[derive(Debug, Clone)]
pub struct AudioExtractOptions {
    pub format: AudioExtractFormat,
    /// When `true`, splits the playlist along MPLS chapter marks into one file per track.
    pub split_chapters: bool,
    /// Optional explicit audio PID filter (`None` selects the primary audio stream for single-stream formats, or all audio streams for `.mka`).
    pub audio_pids: Option<BTreeSet<u16>>,
    /// Include interleaved AC-3 core stream alongside `TrueHD` when writing `.mka`.
    pub split_truehd_ac3_core: bool,
    /// Optional album-level tags (`album`, `artist`, `date`, etc.).
    pub album_tags: TrackTags,
    /// Optional per-chapter track titles (indexed `0..chapters.len()`).
    pub chapter_titles: Vec<String>,
    /// Write `dr.txt` dynamic range report into the output directory when DR14 metrics are available.
    pub write_dr_report: bool,
}

impl Default for AudioExtractOptions {
    fn default() -> Self {
        Self {
            format: AudioExtractFormat::Mka,
            split_chapters: false,
            audio_pids: None,
            split_truehd_ac3_core: false,
            album_tags: TrackTags::default(),
            chapter_titles: Vec::new(),
            write_dr_report: true,
        }
    }
}

/// Per-output summary returned by [`extract_bdmv_audio_tracks`].
#[derive(Debug, Clone)]
pub struct ExtractedTrackInfo {
    pub track_number: u32,
    pub title: String,
    pub path: PathBuf,
    pub codec: String,
    pub sample_rate_hz: Option<u32>,
    pub channels: Option<u8>,
    pub bits_per_sample: Option<u8>,
    pub metrics: AudioTrackMetrics,
}

/// Summary returned when [`extract_bdmv_audio_tracks`] completes.
#[derive(Debug, Clone)]
pub struct AudioExtractSummary {
    pub output_dir: PathBuf,
    pub tracks: Vec<ExtractedTrackInfo>,
    pub dr_report_path: Option<PathBuf>,
    pub album_dr_score: Option<u8>,
}

/// Extracts audio from a BDMV playlist into `output_dir` as whole-title or chapter-split tracks.
pub fn extract_bdmv_audio_tracks<S: BdmvSource>(
    source: &S,
    playlist_name: &str,
    output_dir: &Path,
    options: &AudioExtractOptions,
    mut on_progress: impl FnMut(u64, u64) -> Result<(), PipelineError>,
) -> Result<AudioExtractSummary, PipelineError> {
    const TOTAL: u64 = 10_000;
    on_progress(0, TOTAL)?;

    let mpls_bytes = source.read_mpls(playlist_name)?;
    let playlist = parse_mpls(&mpls_bytes)?;
    if playlist.play_items.is_empty() {
        return Err(PipelineError::EmptyPlaylist);
    }

    let streams = select_audio_streams(&playlist, options)?;
    let spans = compute_chapter_spans(&playlist, options.split_chapters);

    fs::create_dir_all(output_dir).map_err(|source| PipelineError::Io {
        path: output_dir.display().to_string(),
        source,
    })?;

    // Fail fast before demuxing if any planned output file already exists.
    let planned_paths: Vec<(String, PathBuf)> = spans
        .iter()
        .map(|span| {
            let title = resolve_track_title(span.index, playlist_name, options);
            let filename = build_track_filename(
                (span.index + 1) as u32,
                spans.len(),
                &title,
                options.split_chapters,
                options.format.extension(),
            );
            (title, output_dir.join(filename))
        })
        .collect();
    for (_, path) in &planned_paths {
        ensure_output_absent(path)?;
    }
    let dr_report_dest = output_dir.join("dr.txt");
    if options.write_dr_report
        && matches!(
            options.format,
            AudioExtractFormat::Flac | AudioExtractFormat::Wav
        )
    {
        ensure_output_absent(&dr_report_dest)?;
    }

    let tracks = match options.format {
        AudioExtractFormat::Flac | AudioExtractFormat::Wav => extract_lpcm_tracks(
            source,
            &playlist,
            &streams[0],
            &spans,
            &planned_paths,
            options,
            &mut on_progress,
        )?,
        AudioExtractFormat::M4a => extract_m4a_tracks(
            source,
            &playlist,
            &streams[0],
            &spans,
            &planned_paths,
            options,
            &mut on_progress,
        )?,
        AudioExtractFormat::Mka => extract_mka_tracks(
            source,
            &playlist,
            &streams,
            &spans,
            &planned_paths,
            options,
            &mut on_progress,
        )?,
    };

    if tracks.is_empty() {
        return Err(PipelineError::NoTracks);
    }

    let (album_dr_score, dr_report_path) = finalize_dr_report(&tracks, dr_report_dest, options)?;

    on_progress(TOTAL, TOTAL)?;

    Ok(AudioExtractSummary {
        output_dir: output_dir.to_path_buf(),
        tracks,
        dr_report_path,
        album_dr_score,
    })
}

#[allow(clippy::cast_sign_loss)]
fn rounded_u8_clamped(value: f64) -> u8 {
    value.round().clamp(0.0, 255.0) as u8
}

#[allow(clippy::cast_sign_loss)]
fn rounded_u32_positive(value: f64) -> Option<u32> {
    (value.is_finite() && value > 0.0).then_some(value.round().min(f64::from(u32::MAX)) as u32)
}

fn finalize_dr_report(
    tracks: &[ExtractedTrackInfo],
    dr_report_dest: PathBuf,
    options: &AudioExtractOptions,
) -> Result<(Option<u8>, Option<PathBuf>), PipelineError> {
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

    let sum: f64 = dr_entries.iter().map(|e| e.dr14.dr_exact).sum();
    let mean = sum / (dr_entries.len() as f64);
    let album_dr_score = Some(rounded_u8_clamped(mean));

    let dr_report_path = if options.write_dr_report {
        let album_title = options
            .album_tags
            .album
            .as_deref()
            .or(options.album_tags.title.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Pure Audio Blu-ray");
        let report_text = format_dr_report(album_title, &dr_entries);
        let mut staging = StagingFile::create(dr_report_dest)?;
        staging
            .file_mut()
            .write_all(report_text.as_bytes())
            .map_err(|source| PipelineError::Io {
                path: staging.partial_path().display().to_string(),
                source,
            })?;
        Some(staging.commit_new()?)
    } else {
        None
    };

    Ok((album_dr_score, dr_report_path))
}

// ---------------------------------------------------------------------------
// Stream selection, chapter spans, filename sanitization & atomic staging
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChapterSpan {
    index: usize,
    start_ns: u64,
    end_ns: Option<u64>,
}

const fn is_supported_bd_audio_coding(coding_type: u8) -> bool {
    matches!(
        coding_type,
        CODING_LPCM
            | CODING_AC3
            | CODING_DTS
            | CODING_TRUEHD
            | CODING_EAC3
            | CODING_DTS_HD_HR
            | CODING_DTS_HD_MA
            | CODING_EAC3_SECONDARY
    )
}

const fn is_m4a_compatible_coding(coding_type: u8) -> bool {
    matches!(
        coding_type,
        CODING_TRUEHD | CODING_EAC3 | CODING_EAC3_SECONDARY | CODING_AC3
    )
}

const fn audio_codec_label(coding_type: u8) -> &'static str {
    match coding_type {
        CODING_LPCM => "LPCM",
        CODING_AC3 => "AC-3",
        CODING_DTS => "DTS",
        CODING_TRUEHD => "TrueHD",
        CODING_EAC3 | CODING_EAC3_SECONDARY => "E-AC-3",
        CODING_DTS_HD_HR => "DTS-HD HR",
        CODING_DTS_HD_MA => "DTS-HD MA",
        _ => "Unknown",
    }
}

fn collect_audio_streams(playlist: &MplsPlaylist, include_secondary: bool) -> Vec<StnStream> {
    let mut seen: HashMap<u16, usize> = HashMap::new();
    let mut out: Vec<StnStream> = Vec::new();
    for item in &playlist.play_items {
        let iter = item.stn.primary_audio.iter().chain(
            if include_secondary {
                item.stn.secondary_audio.as_slice()
            } else {
                &[]
            }
            .iter(),
        );
        for stream in iter {
            if let Some(&idx) = seen.get(&stream.pid) {
                if out[idx].language_str().is_none() && stream.language_str().is_some() {
                    out[idx].language = stream.language;
                }
            } else {
                seen.insert(stream.pid, out.len());
                out.push(stream.clone());
            }
        }
    }
    out
}

fn select_audio_streams(
    playlist: &MplsPlaylist,
    options: &AudioExtractOptions,
) -> Result<Vec<StnStream>, PipelineError> {
    let all_audio = collect_audio_streams(playlist, options.audio_pids.is_some());
    if all_audio.is_empty() {
        return Err(PipelineError::NoTracks);
    }
    if let Some(pids) = &options.audio_pids {
        select_explicit_audio_streams(all_audio, pids, options.format)
    } else {
        select_default_audio_streams(all_audio, options.format)
    }
}

fn select_explicit_audio_streams(
    all_audio: Vec<StnStream>,
    pids: &BTreeSet<u16>,
    format: AudioExtractFormat,
) -> Result<Vec<StnStream>, PipelineError> {
    if pids.is_empty() {
        return Err(PipelineError::NoTracks);
    }
    let selected: Vec<StnStream> = all_audio
        .into_iter()
        .filter(|s| pids.contains(&s.pid))
        .collect();
    if selected.is_empty() {
        return Err(PipelineError::NoTracks);
    }
    match format {
        AudioExtractFormat::Flac | AudioExtractFormat::Wav => {
            if !selected.iter().any(|s| s.coding_type == CODING_LPCM) {
                let found: Vec<String> = selected
                    .iter()
                    .map(|s| format!("{} ({:#06x})", audio_codec_label(s.coding_type), s.pid))
                    .collect();
                return Err(PipelineError::AudioExtract(format!(
                    "{} extraction requires LPCM audio, but selected stream(s) [{}] are not LPCM; use `mka` (all codecs) or `m4a` (TrueHD/E-AC-3/AC-3)",
                    format.extension().to_ascii_uppercase(),
                    found.join(", "),
                )));
            }
            if selected.len() > 1 {
                return Err(PipelineError::AudioExtract(format!(
                    "{} supports a single audio stream per file ({} PIDs selected); select one LPCM PID or use `mka`",
                    format.extension().to_ascii_uppercase(),
                    selected.len()
                )));
            }
            Ok(selected)
        }
        AudioExtractFormat::M4a => {
            if !selected
                .iter()
                .any(|s| is_m4a_compatible_coding(s.coding_type))
            {
                let found: Vec<String> = selected
                    .iter()
                    .map(|s| format!("{} ({:#06x})", audio_codec_label(s.coding_type), s.pid))
                    .collect();
                let recommendation = if selected.iter().any(|s| s.coding_type == CODING_LPCM) {
                    "use `flac`, `wav`, or `mka`"
                } else {
                    "use `mka`"
                };
                return Err(PipelineError::AudioExtract(format!(
                    "M4A extraction supports TrueHD, E-AC-3, and AC-3, but selected stream(s) [{}] are incompatible; {recommendation}",
                    found.join(", "),
                )));
            }
            if selected.len() > 1 {
                return Err(PipelineError::AudioExtract(format!(
                    "M4A supports a single audio stream per file ({} PIDs selected); select one TrueHD/E-AC-3/AC-3 PID or use `mka`",
                    selected.len()
                )));
            }
            Ok(selected)
        }
        AudioExtractFormat::Mka => {
            for s in &selected {
                if !is_supported_bd_audio_coding(s.coding_type) {
                    return Err(PipelineError::UnsupportedStream {
                        pid: s.pid,
                        coding_type: s.coding_type,
                    });
                }
            }
            Ok(selected)
        }
    }
}

fn select_default_audio_streams(
    all_audio: Vec<StnStream>,
    format: AudioExtractFormat,
) -> Result<Vec<StnStream>, PipelineError> {
    match format {
        AudioExtractFormat::Flac | AudioExtractFormat::Wav => {
            if let Some(lpcm) = all_audio.iter().find(|s| s.coding_type == CODING_LPCM) {
                Ok(vec![lpcm.clone()])
            } else {
                let found: Vec<&str> = all_audio
                    .iter()
                    .map(|s| audio_codec_label(s.coding_type))
                    .collect();
                Err(PipelineError::AudioExtract(format!(
                    "{} extraction requires an LPCM audio stream, but playlist only contains [{}]; use `mka` (all codecs) or `m4a` (TrueHD/E-AC-3/AC-3)",
                    format.extension().to_ascii_uppercase(),
                    found.join(", ")
                )))
            }
        }
        AudioExtractFormat::M4a => {
            if let Some(s) = all_audio
                .iter()
                .find(|s| is_m4a_compatible_coding(s.coding_type))
            {
                Ok(vec![s.clone()])
            } else {
                let found: Vec<&str> = all_audio
                    .iter()
                    .map(|s| audio_codec_label(s.coding_type))
                    .collect();
                let recommendation = if all_audio.iter().any(|s| s.coding_type == CODING_LPCM) {
                    "use `flac`/`wav` for LPCM or `mka` for all codecs"
                } else {
                    "use `mka` for DTS/DTS-HD streams"
                };
                Err(PipelineError::AudioExtract(format!(
                    "M4A extraction supports TrueHD, E-AC-3, and AC-3, but playlist only contains [{}]; {recommendation}",
                    found.join(", ")
                )))
            }
        }
        AudioExtractFormat::Mka => {
            let supported: Vec<StnStream> = all_audio
                .into_iter()
                .filter(|s| is_supported_bd_audio_coding(s.coding_type))
                .collect();
            if supported.is_empty() {
                return Err(PipelineError::NoTracks);
            }
            Ok(supported)
        }
    }
}

fn compute_chapter_spans(playlist: &MplsPlaylist, split_chapters: bool) -> Vec<ChapterSpan> {
    if !split_chapters {
        return vec![ChapterSpan {
            index: 0,
            start_ns: 0,
            end_ns: None,
        }];
    }
    let total_ns = playlist.total_duration_ns();
    compute_chapter_spans_from_marks(&playlist.chapter_timestamps_ns(), total_ns)
}

fn compute_chapter_spans_from_marks(raw_marks: &[u64], total_duration_ns: u64) -> Vec<ChapterSpan> {
    let mut marks = raw_marks.to_vec();
    marks.sort_unstable();
    marks.dedup();
    if total_duration_ns > 0 && marks.len() > 1 {
        marks.retain(|&ts| ts < total_duration_ns);
    }
    if marks.is_empty() {
        return vec![ChapterSpan {
            index: 0,
            start_ns: 0,
            end_ns: None,
        }];
    }
    // Anchor chapter 0 to timeline start 0 so any small pre-mark lead-in is
    // preserved without dropping samples or shifting chapter titles off by one.
    marks[0] = 0;
    marks.dedup();
    marks
        .iter()
        .enumerate()
        .map(|(index, &start_ns)| ChapterSpan {
            index,
            start_ns,
            end_ns: marks.get(index + 1).copied(),
        })
        .collect()
}

const fn ns_to_sample_idx(ns: u64, sample_rate_hz: u32) -> u64 {
    ((ns as u128 * sample_rate_hz as u128 + 500_000_000u128) / 1_000_000_000u128) as u64
}

fn sanitize_filename_component(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(
            ch,
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0'
        ) || ch.is_control()
        {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    // Collapse whitespace runs to a single space.
    let mut collapsed = String::with_capacity(cleaned.len());
    let mut last_space = false;
    for ch in cleaned.trim().chars() {
        if ch.is_whitespace() {
            if !last_space {
                collapsed.push(' ');
                last_space = true;
            }
        } else {
            collapsed.push(ch);
            last_space = false;
        }
    }
    let trimmed = collapsed.trim_matches(|c: char| c == '.' || c.is_whitespace());
    let mut truncated = String::new();
    for ch in trimmed.chars().take(120) {
        truncated.push(ch);
    }
    let mut final_name = truncated
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .to_owned();
    if final_name.is_empty()
        || final_name
            .chars()
            .all(|c| c == '_' || c == '.' || c.is_whitespace())
    {
        return "track".to_owned();
    }
    if is_windows_reserved_name(&final_name) {
        final_name.push('_');
    }
    final_name
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn resolve_track_title(
    span_idx: usize,
    playlist_name: &str,
    options: &AudioExtractOptions,
) -> String {
    if options.split_chapters {
        options
            .chapter_titles
            .get(span_idx)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("Track {:02}", span_idx + 1), str::to_owned)
    } else {
        options
            .album_tags
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                options
                    .album_tags
                    .album
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map_or_else(
                || format!("title_{}", strip_ext(playlist_name, ".mpls")),
                str::to_owned,
            )
    }
}

fn build_track_filename(
    track_number: u32,
    total_tracks: usize,
    title: &str,
    split_chapters: bool,
    ext: &str,
) -> String {
    let safe = sanitize_filename_component(title);
    if split_chapters {
        if total_tracks >= 100 {
            format!("{track_number:03} - {safe}.{ext}")
        } else {
            format!("{track_number:02} - {safe}.{ext}")
        }
    } else {
        format!("{safe}.{ext}")
    }
}

fn build_track_tags(
    span_idx: usize,
    total_tracks: usize,
    title: &str,
    options: &AudioExtractOptions,
) -> TrackTags {
    let mut tags = options.album_tags.clone();
    tags.title = Some(title.to_owned());
    if options.split_chapters {
        tags.track_number = Some((span_idx + 1) as u32);
        tags.track_total = Some(total_tracks as u32);
    }
    tags
}

fn partial_path_for(dest: &Path) -> PathBuf {
    let mut os = OsString::from(dest.as_os_str());
    os.push(".partial");
    PathBuf::from(os)
}

fn ensure_output_absent(path: &Path) -> Result<(), PipelineError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(PipelineError::Io {
            path: path.display().to_string(),
            source: io::Error::new(io::ErrorKind::AlreadyExists, "output file already exists"),
        }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(PipelineError::Io {
            path: path.display().to_string(),
            source,
        }),
    }
}

struct StagingFile {
    dest_path: PathBuf,
    partial_path: PathBuf,
    file: Option<File>,
    committed: bool,
}

impl StagingFile {
    fn create(dest_path: PathBuf) -> Result<Self, PipelineError> {
        ensure_output_absent(&dest_path)?;
        let partial_path = partial_path_for(&dest_path);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&partial_path)
            .map_err(|source| PipelineError::Io {
                path: partial_path.display().to_string(),
                source,
            })?;
        Ok(Self {
            dest_path,
            partial_path,
            file: Some(file),
            committed: false,
        })
    }

    fn partial_path(&self) -> &Path {
        &self.partial_path
    }

    fn file_mut(&mut self) -> &mut File {
        self.file
            .as_mut()
            .expect("staging file handle active until taken or committed")
    }

    fn take_file(&mut self) -> File {
        self.file
            .take()
            .expect("staging file handle active until taken")
    }

    fn put_file(&mut self, file: File) {
        self.file = Some(file);
    }

    fn commit_new(mut self) -> Result<PathBuf, PipelineError> {
        if let Some(file) = self.file.take() {
            file.sync_data().map_err(|source| PipelineError::Io {
                path: self.partial_path.display().to_string(),
                source,
            })?;
            drop(file);
        }
        publish_no_clobber(&self.partial_path, &self.dest_path).map_err(|source| {
            PipelineError::Io {
                path: self.dest_path.display().to_string(),
                source,
            }
        })?;
        self.committed = true;
        Ok(self.dest_path.clone())
    }
}

impl Drop for StagingFile {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.committed {
            let _ = fs::remove_file(&self.partial_path);
        }
    }
}

fn publish_no_clobber(partial: &Path, dest: &Path) -> io::Result<()> {
    match fs::hard_link(partial, dest) {
        Ok(()) => {
            let _ = fs::remove_file(partial);
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Err(err),
        Err(_) => {
            // Fallback for filesystems without hard links (FAT/exFAT/SMB):
            // `create_new(true)` guarantees existing files are never clobbered.
            let mut src = File::open(partial)?;
            let mut target_file = OpenOptions::new().write(true).create_new(true).open(dest)?;
            if let Err(err) =
                io::copy(&mut src, &mut target_file).and_then(|_| target_file.sync_data())
            {
                drop(target_file);
                let _ = fs::remove_file(dest);
                return Err(err);
            }
            drop(src);
            drop(target_file);
            let _ = fs::remove_file(partial);
            Ok(())
        }
    }
}

fn hash_file_sha256(file: &mut File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn map_dsp_error(path: &Path, err: AudioDspError) -> PipelineError {
    match err {
        AudioDspError::Io(source) => PipelineError::Io {
            path: path.display().to_string(),
            source,
        },
        other => PipelineError::AudioExtract(other.to_string()),
    }
}

fn pcm_format_from_lpcm_header(header: &LpcmHeader) -> PcmFormat {
    let mut fmt = PcmFormat::new(
        header.sampling_frequency_hz,
        header.channels,
        header.bits_per_sample,
    );
    fmt.channel_mask = match header.layout {
        BdLpcmLayout::Surround21 => Some(0x0103),  // FL | FR | BC
        BdLpcmLayout::Surround31 => Some(0x0107),  // FL | FR | FC | BC
        BdLpcmLayout::Surround7Ch => Some(0x0637), // FL | FR | FC | BL | BR | SL | SR
        _ => None,
    };
    fmt
}

// ---------------------------------------------------------------------------
// Engine 1: Sample-exact LPCM -> FLAC / WAV
// ---------------------------------------------------------------------------

enum ActivePcmWriter {
    Flac(Box<FlacWriter<BufWriter<File>>>),
    Wav(Box<WavWriter<BufWriter<File>>>),
}

struct OpenPcmTrack {
    span_idx: usize,
    title: String,
    staging: StagingFile,
    writer: ActivePcmWriter,
    frames_written: u64,
}

#[allow(clippy::too_many_lines)]
fn extract_lpcm_tracks<S: BdmvSource>(
    source: &S,
    playlist: &MplsPlaylist,
    stream: &StnStream,
    spans: &[ChapterSpan],
    planned_paths: &[(String, PathBuf)],
    options: &AudioExtractOptions,
    on_progress: &mut impl FnMut(u64, u64) -> Result<(), PipelineError>,
) -> Result<Vec<ExtractedTrackInfo>, PipelineError> {
    const TOTAL: u64 = 10_000;
    const DEMUX_END: u64 = TOTAL - 100;

    let clip_count = playlist.play_items.len() as u64;
    let mut next_clip = 0u64;
    let mut clip_progress = |done: u64, total: u64| {
        let start = DEMUX_END * next_clip / clip_count;
        let end = DEMUX_END * (next_clip + 1) / clip_count;
        on_progress(progress_between(start, end, done, total), TOTAL)?;
        if done == total {
            next_clip += 1;
        }
        Ok(())
    };

    let mut detected_fmt: Option<PcmFormat> = None;
    let mut global_sample_idx = 0u64;
    let mut current_span_idx = 0usize;
    let mut open_track: Option<OpenPcmTrack> = None;
    let mut finished_tracks: Vec<ExtractedTrackInfo> = Vec::new();
    let codec_label = match options.format {
        AudioExtractFormat::Flac => "FLAC",
        AudioExtractFormat::Wav => "PCM",
        _ => unreachable!("extract_lpcm_tracks only handles FLAC and WAV"),
    };

    let close_open_track = |open_opt: &mut Option<OpenPcmTrack>,
                            fmt: PcmFormat,
                            out: &mut Vec<ExtractedTrackInfo>|
     -> Result<(), PipelineError> {
        let Some(mut track) = open_opt.take() else {
            return Ok(());
        };
        if track.frames_written == 0 {
            return Ok(());
        }
        let partial_path = track.staging.partial_path().to_path_buf();
        let (buf_writer, metrics) = match track.writer {
            ActivePcmWriter::Flac(w) => w.finish().map_err(|e| map_dsp_error(&partial_path, e))?,
            ActivePcmWriter::Wav(w) => w.finish().map_err(|e| map_dsp_error(&partial_path, e))?,
        };
        let file = buf_writer.into_inner().map_err(|e| PipelineError::Io {
            path: partial_path.display().to_string(),
            source: e.into_error(),
        })?;
        track.staging.put_file(file);
        let path = track.staging.commit_new()?;
        out.push(ExtractedTrackInfo {
            track_number: (track.span_idx + 1) as u32,
            title: track.title,
            path,
            codec: codec_label.to_owned(),
            sample_rate_hz: Some(fmt.sample_rate_hz),
            channels: Some(fmt.channels),
            bits_per_sample: Some(fmt.bits_per_sample),
            metrics,
        });
        Ok(())
    };

    let open_span_track =
        |span_idx: usize, fmt: PcmFormat| -> Result<OpenPcmTrack, PipelineError> {
            let (title, dest_path) = &planned_paths[span_idx];
            let mut staging = StagingFile::create(dest_path.clone())?;
            let partial_path = staging.partial_path().to_path_buf();
            let tags = build_track_tags(span_idx, spans.len(), title, options);
            let buf = BufWriter::with_capacity(OUTPUT_BUFFER_BYTES, staging.take_file());
            let writer = match options.format {
                AudioExtractFormat::Flac => ActivePcmWriter::Flac(Box::new(
                    FlacWriter::new(buf, fmt, tags).map_err(|e| map_dsp_error(&partial_path, e))?,
                )),
                AudioExtractFormat::Wav => ActivePcmWriter::Wav(Box::new(
                    WavWriter::new(buf, fmt, tags).map_err(|e| map_dsp_error(&partial_path, e))?,
                )),
                _ => unreachable!(),
            };
            Ok(OpenPcmTrack {
                span_idx,
                title: title.clone(),
                staging,
                writer,
                frames_written: 0,
            })
        };

    for (clip_index, item) in playlist.play_items.iter().enumerate() {
        let clip = DemuxClip {
            name: &item.clip_name,
            index: clip_index,
            connection: item.connection_condition,
            in_time: item.in_time,
            out_time: item.out_time,
            seek_pid: item.stn.primary_video.first().map_or(stream.pid, |v| v.pid),
        };
        demux_clip(source, clip, &[stream.pid], &mut clip_progress, |pkt| {
            let conv = convert_bd_lpcm_packet(&pkt.payload)?;
            if conv.sample_frames == 0 {
                return Ok(());
            }
            let pkt_fmt = pcm_format_from_lpcm_header(&conv.header);
            let fmt = if let Some(prev) = detected_fmt {
                if prev.sample_rate_hz != pkt_fmt.sample_rate_hz
                    || prev.channels != pkt_fmt.channels
                    || prev.bits_per_sample != pkt_fmt.bits_per_sample
                {
                    return Err(PipelineError::AudioExtract(format!(
                        "LPCM stream format changed mid-playlist on PID {:#06x} ({}Hz/{}ch/{}bit -> {}Hz/{}ch/{}bit)",
                        stream.pid,
                        prev.sample_rate_hz,
                        prev.channels,
                        prev.bits_per_sample,
                        pkt_fmt.sample_rate_hz,
                        pkt_fmt.channels,
                        pkt_fmt.bits_per_sample,
                    )));
                }
                prev
            } else {
                detected_fmt = Some(pkt_fmt);
                pkt_fmt
            };

            let frame_bytes = fmt.frame_bytes();
            let mut offset_frames = 0usize;
            while offset_frames < conv.sample_frames {
                let end_sample = spans[current_span_idx]
                    .end_ns
                    .map(|ns| ns_to_sample_idx(ns, fmt.sample_rate_hz));

                if let Some(boundary) = end_sample {
                    if global_sample_idx >= boundary && current_span_idx + 1 < spans.len() {
                        close_open_track(&mut open_track, fmt, &mut finished_tracks)?;
                        current_span_idx += 1;
                        continue;
                    }
                }

                let avail = conv.sample_frames - offset_frames;
                let take = match end_sample {
                    Some(boundary) if current_span_idx + 1 < spans.len() => {
                        let until = boundary.saturating_sub(global_sample_idx);
                        (avail as u64).min(until) as usize
                    }
                    _ => avail,
                };

                if take > 0 {
                    if open_track.is_none() {
                        open_track = Some(open_span_track(current_span_idx, fmt)?);
                    }
                    let track = open_track.as_mut().expect("opened above");
                    let partial_path = track.staging.partial_path().to_path_buf();
                    let chunk = &conv.pcm_le
                        [offset_frames * frame_bytes..(offset_frames + take) * frame_bytes];
                    match &mut track.writer {
                        ActivePcmWriter::Flac(w) => w
                            .write_pcm_le(chunk)
                            .map_err(|e| map_dsp_error(&partial_path, e))?,
                        ActivePcmWriter::Wav(w) => w
                            .write_pcm_le(chunk)
                            .map_err(|e| map_dsp_error(&partial_path, e))?,
                    }
                    track.frames_written += take as u64;
                    offset_frames += take;
                    global_sample_idx += take as u64;
                }

                if let Some(boundary) = end_sample {
                    if global_sample_idx >= boundary && current_span_idx + 1 < spans.len() {
                        close_open_track(&mut open_track, fmt, &mut finished_tracks)?;
                        current_span_idx += 1;
                    }
                }
            }
            Ok(())
        })?;
    }

    if let Some(fmt) = detected_fmt {
        close_open_track(&mut open_track, fmt, &mut finished_tracks)?;
    } else {
        return Err(PipelineError::MissingStream { pid: stream.pid });
    }

    Ok(finished_tracks)
}

// ---------------------------------------------------------------------------
// Engine 2: TrueHD / E-AC-3 / AC-3 -> M4A
// ---------------------------------------------------------------------------

struct OpenM4aTrack {
    span_idx: usize,
    title: String,
    dest_path: PathBuf,
    writer: Mp4AudioWriter,
    codec_label: String,
    sample_rate_hz: u32,
    channels: u8,
    bits_per_sample: Option<u8>,
    sample_count: u64,
}

impl OpenM4aTrack {
    fn finish_and_commit(self) -> Result<ExtractedTrackInfo, PipelineError> {
        let mut staging = StagingFile::create(self.dest_path)?;
        let partial_path = staging.partial_path().to_path_buf();
        let buf = BufWriter::with_capacity(OUTPUT_BUFFER_BYTES, staging.take_file());
        let (mut buf, metrics) = self
            .writer
            .finish_to_writer(buf)
            .map_err(|e| map_dsp_error(&partial_path, e))?;
        buf.flush().map_err(|source| PipelineError::Io {
            path: partial_path.display().to_string(),
            source,
        })?;
        let file = buf.into_inner().map_err(|e| PipelineError::Io {
            path: partial_path.display().to_string(),
            source: e.into_error(),
        })?;
        staging.put_file(file);
        let path = staging.commit_new()?;
        Ok(ExtractedTrackInfo {
            track_number: (self.span_idx + 1) as u32,
            title: self.title,
            path,
            codec: self.codec_label,
            sample_rate_hz: Some(self.sample_rate_hz),
            channels: Some(self.channels),
            bits_per_sample: self.bits_per_sample,
            metrics,
        })
    }
}

#[allow(clippy::too_many_lines)]
fn extract_m4a_tracks<S: BdmvSource>(
    source: &S,
    playlist: &MplsPlaylist,
    stream: &StnStream,
    spans: &[ChapterSpan],
    planned_paths: &[(String, PathBuf)],
    options: &AudioExtractOptions,
    on_progress: &mut impl FnMut(u64, u64) -> Result<(), PipelineError>,
) -> Result<Vec<ExtractedTrackInfo>, PipelineError> {
    const TOTAL: u64 = 10_000;
    const DEMUX_END: u64 = TOTAL - 100;

    let offsets = compute_play_item_offsets_ns(playlist);
    let clip_count = playlist.play_items.len() as u64;
    let mut next_clip = 0u64;
    let mut clip_progress = |done: u64, total: u64| {
        let start = DEMUX_END * next_clip / clip_count;
        let end = DEMUX_END * (next_clip + 1) / clip_count;
        on_progress(progress_between(start, end, done, total), TOTAL)?;
        if done == total {
            next_clip += 1;
        }
        Ok(())
    };

    let mut current_span_idx = 0usize;
    let mut open_track: Option<OpenM4aTrack> = None;
    let mut finished_tracks: Vec<ExtractedTrackInfo> = Vec::new();
    let mut saw_any_sample = false;

    let mut thd_proc: Option<(TrueHdSeamProcessor, usize, u64)> = None;
    let mut eac3_asm: Option<(Eac3Assembler, usize)> = None;

    let advance_span_for_ts = |span_idx: &mut usize,
                               ts_ns: u64,
                               open: &mut Option<OpenM4aTrack>,
                               out: &mut Vec<ExtractedTrackInfo>|
     -> Result<(), PipelineError> {
        if open.as_ref().is_some_and(|t| t.sample_count > 0)
            && *span_idx + 1 < spans.len()
            && spans[*span_idx].end_ns.is_some_and(|end| ts_ns >= end)
        {
            if let Some(track) = open.take() {
                out.push(track.finish_and_commit()?);
            }
            while *span_idx + 1 < spans.len()
                && spans[*span_idx].end_ns.is_some_and(|end| ts_ns >= end)
            {
                *span_idx += 1;
            }
        }
        Ok(())
    };

    let handle_truehd_batch = |batch: TrueHdBatchOutput,
                               origin_ns: u64,
                               span_idx: &mut usize,
                               open: &mut Option<OpenM4aTrack>,
                               out: &mut Vec<ExtractedTrackInfo>,
                               saw: &mut bool|
     -> Result<(), PipelineError> {
        for au in batch.truehd_aus {
            let ts_ns = origin_ns.saturating_add(au.timestamp_ns);
            // TrueHD MUST split strictly on Major Sync AUs (`au.is_keyframe`).
            if au.is_keyframe {
                advance_span_for_ts(span_idx, ts_ns, open, out)?;
            }
            if open.is_none() {
                if !au.is_keyframe {
                    // Wait for the first Major Sync so `dmlp` and decoder sync are valid.
                    continue;
                }
                let (title, dest_path) = &planned_paths[*span_idx];
                let (format_info, peak_data_rate, sample_rate_hz, channels) =
                    parse_dmlp_from_major_sync(&au.data)
                        .map_err(|e| map_dsp_error(dest_path, e))?;
                let tags = build_track_tags(*span_idx, spans.len(), title, options);
                let writer = Mp4AudioWriter::new(
                    Mp4AudioCodec::TrueHd {
                        format_info,
                        peak_data_rate,
                        sample_rate_hz,
                        channels,
                    },
                    sample_rate_hz,
                    tags,
                )
                .map_err(|e| map_dsp_error(dest_path, e))?;
                *open = Some(OpenM4aTrack {
                    span_idx: *span_idx,
                    title: title.clone(),
                    dest_path: dest_path.clone(),
                    writer,
                    codec_label: "TrueHD".to_owned(),
                    sample_rate_hz,
                    channels,
                    bits_per_sample: Some(24),
                    sample_count: 0,
                });
            }
            let track = open.as_mut().expect("opened above");
            track
                .writer
                .push_sample(au.data, u32::from(au.samples_per_au), au.is_keyframe);
            track.sample_count += 1;
            *saw = true;
        }
        Ok(())
    };

    let handle_eac3_au = |au: Eac3AccessUnit,
                          span_idx: &mut usize,
                          open: &mut Option<OpenM4aTrack>,
                          out: &mut Vec<ExtractedTrackInfo>,
                          saw: &mut bool|
     -> Result<(), PipelineError> {
        advance_span_for_ts(span_idx, au.timestamp_ns, open, out)?;
        if open.is_none() {
            let (title, dest_path) = &planned_paths[*span_idx];
            let tags = build_track_tags(*span_idx, spans.len(), title, options);
            let (codec, codec_label, sample_rate_hz, channels) =
                match parse_dec3_from_eac3_frame(&au.data) {
                    Ok((dec3_payload, sr, ch)) => (
                        Mp4AudioCodec::Eac3 {
                            dec3_payload,
                            sample_rate_hz: sr,
                            channels: ch,
                        },
                        "E-AC-3",
                        sr,
                        ch,
                    ),
                    Err(eac3_err) => {
                        if let Ok((dac3_payload, sr, ch)) = parse_dac3_from_ac3_frame(&au.data) {
                            (
                                Mp4AudioCodec::Ac3 {
                                    dac3_payload,
                                    sample_rate_hz: sr,
                                    channels: ch,
                                },
                                "AC-3",
                                sr,
                                ch,
                            )
                        } else {
                            return Err(map_dsp_error(dest_path, eac3_err));
                        }
                    }
                };
            let writer = Mp4AudioWriter::new(codec, sample_rate_hz, tags)
                .map_err(|e| map_dsp_error(dest_path, e))?;
            *open = Some(OpenM4aTrack {
                span_idx: *span_idx,
                title: title.clone(),
                dest_path: dest_path.clone(),
                writer,
                codec_label: codec_label.to_owned(),
                sample_rate_hz,
                channels,
                bits_per_sample: None,
                sample_count: 0,
            });
        }
        let track = open.as_mut().expect("opened above");
        let dur_ticks = parse_eac3_or_ac3_header(&au.data).map_or_else(
            || ns_to_sample_idx(au.duration_ns, track.sample_rate_hz) as u32,
            |hdr| u32::from(hdr.num_blocks) * 256,
        );
        track.writer.push_sample(au.data, dur_ticks, true);
        track.sample_count += 1;
        *saw = true;
        Ok(())
    };

    for (clip_index, item) in playlist.play_items.iter().enumerate() {
        let clip = DemuxClip {
            name: &item.clip_name,
            index: clip_index,
            connection: item.connection_condition,
            in_time: item.in_time,
            out_time: item.out_time,
            seek_pid: item.stn.primary_video.first().map_or(stream.pid, |v| v.pid),
        };
        demux_clip(source, clip, &[stream.pid], &mut clip_progress, |pkt| {
            let ts_ns =
                compute_packet_timestamp_ns(playlist, &offsets, pkt.clip_index, pkt.pts_90khz);
            match stream.coding_type {
                CODING_TRUEHD => {
                    let (proc, last_clip, origin_ns) = thd_proc.get_or_insert_with(|| {
                        (
                            TrueHdSeamProcessor::with_seam_holdback(2),
                            pkt.clip_index,
                            ts_ns,
                        )
                    });
                    if pkt.clip_index != *last_clip {
                        *last_clip = pkt.clip_index;
                        let seam = proc.begin_next_play_item(2)?;
                        handle_truehd_batch(
                            seam,
                            *origin_ns,
                            &mut current_span_idx,
                            &mut open_track,
                            &mut finished_tracks,
                            &mut saw_any_sample,
                        )?;
                    }
                    let batch = proc.feed_pes_payload(&pkt.payload, pkt.stream_id_extension)?;
                    handle_truehd_batch(
                        batch,
                        *origin_ns,
                        &mut current_span_idx,
                        &mut open_track,
                        &mut finished_tracks,
                        &mut saw_any_sample,
                    )?;
                }
                CODING_EAC3 | CODING_EAC3_SECONDARY => {
                    let (asm, last_clip) =
                        eac3_asm.get_or_insert_with(|| (Eac3Assembler::new(), pkt.clip_index));
                    if pkt.clip_index != *last_clip {
                        if let Some(au) = asm.flush() {
                            handle_eac3_au(
                                au,
                                &mut current_span_idx,
                                &mut open_track,
                                &mut finished_tracks,
                                &mut saw_any_sample,
                            )?;
                        }
                        *last_clip = pkt.clip_index;
                    }
                    let opt_ts = pkt.pts_90khz.map(|pts| {
                        compute_packet_timestamp_ns(playlist, &offsets, *last_clip, Some(pts))
                    });
                    for au in asm.push_pes_payload(&pkt.payload, opt_ts)? {
                        handle_eac3_au(
                            au,
                            &mut current_span_idx,
                            &mut open_track,
                            &mut finished_tracks,
                            &mut saw_any_sample,
                        )?;
                    }
                }
                CODING_AC3 => {
                    let mut payload = &pkt.payload[..];
                    let mut frame_ts_ns = ts_ns;
                    while !payload.is_empty() {
                        let invalid = || PipelineError::Ac3 { pid: pkt.pid };
                        let header = parse_ac3_header(payload).ok_or_else(invalid)?;
                        let (frame, rest) = payload
                            .split_at_checked(header.frame_size_bytes)
                            .ok_or_else(invalid)?;
                        advance_span_for_ts(
                            &mut current_span_idx,
                            frame_ts_ns,
                            &mut open_track,
                            &mut finished_tracks,
                        )?;
                        if open_track.is_none() {
                            let (title, dest_path) = &planned_paths[current_span_idx];
                            let (dac3_payload, sample_rate_hz, channels) =
                                parse_dac3_from_ac3_frame(frame)
                                    .map_err(|e| map_dsp_error(dest_path, e))?;
                            let tags =
                                build_track_tags(current_span_idx, spans.len(), title, options);
                            let writer = Mp4AudioWriter::new(
                                Mp4AudioCodec::Ac3 {
                                    dac3_payload,
                                    sample_rate_hz,
                                    channels,
                                },
                                sample_rate_hz,
                                tags,
                            )
                            .map_err(|e| map_dsp_error(dest_path, e))?;
                            open_track = Some(OpenM4aTrack {
                                span_idx: current_span_idx,
                                title: title.clone(),
                                dest_path: dest_path.clone(),
                                writer,
                                codec_label: "AC-3".to_owned(),
                                sample_rate_hz,
                                channels,
                                bits_per_sample: None,
                                sample_count: 0,
                            });
                        }
                        let track = open_track.as_mut().expect("opened above");
                        track.writer.push_sample(
                            frame.to_vec(),
                            AC3_SAMPLES_PER_FRAME as u32,
                            true,
                        );
                        track.sample_count += 1;
                        saw_any_sample = true;
                        payload = rest;
                        frame_ts_ns = frame_ts_ns.saturating_add(header.duration_ns);
                    }
                }
                _ => unreachable!("stream coding validated in select_audio_streams"),
            }
            Ok(())
        })?;
    }

    // Flush stream assemblers at EOF.
    if let Some((mut proc, _, origin_ns)) = thd_proc.take() {
        let tail = proc.finish()?;
        handle_truehd_batch(
            tail,
            origin_ns,
            &mut current_span_idx,
            &mut open_track,
            &mut finished_tracks,
            &mut saw_any_sample,
        )?;
    }
    if let Some((mut asm, _)) = eac3_asm.take() {
        if let Some(au) = asm.flush() {
            handle_eac3_au(
                au,
                &mut current_span_idx,
                &mut open_track,
                &mut finished_tracks,
                &mut saw_any_sample,
            )?;
        }
    }

    if let Some(track) = open_track.take() {
        if track.sample_count > 0 {
            finished_tracks.push(track.finish_and_commit()?);
        }
    }

    if !saw_any_sample {
        return Err(PipelineError::MissingStream { pid: stream.pid });
    }
    Ok(finished_tracks)
}

// ---------------------------------------------------------------------------
// Engine 3: ALL BD Audio Codecs -> `.mka` (single-pass, codec-safe splitting)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct MkaQueuedPacket {
    timestamp_ns: u64,
    seq: u64,
    track_number: u64,
    keyframe: bool,
    data: Vec<u8>,
    sample_frames: u64,
}

impl PartialEq for MkaQueuedPacket {
    fn eq(&self, other: &Self) -> bool {
        (self.timestamp_ns, self.seq) == (other.timestamp_ns, other.seq)
    }
}

impl Eq for MkaQueuedPacket {}

impl PartialOrd for MkaQueuedPacket {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MkaQueuedPacket {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.timestamp_ns, self.seq).cmp(&(other.timestamp_ns, other.seq))
    }
}

struct MkaTrackMeta {
    pid: u16,
    coding_type: u8,
    track_number: u64,
    ac3_core_track: Option<u64>,
}

enum MkaStreamState {
    Lpcm {
        track_number: u64,
        global_sample_idx: u64,
        current_span: usize,
        span_sample_idx: u64,
        header: Option<LpcmHeader>,
    },
    TrueHd {
        track_number: u64,
        ac3_core_track: Option<u64>,
        proc: TrueHdSeamProcessor,
        last_clip: usize,
        origin_ns: Option<u64>,
        current_span: usize,
        wrote_in_span: bool,
        span_sample_idx: u64,
        ac3_seen_any: bool,
        ac3_span: usize,
        ac3_wrote_in_span: bool,
        ac3_span_sample_idx: u64,
    },
    Dts {
        track_number: u64,
        asm: DtsAssembler,
        pbr: XllPbrState,
        clock: Option<DtsCoreClock>,
        last_clip: usize,
        origin_ns: Option<u64>,
        current_span: usize,
        wrote_in_span: bool,
        span_start_ns: Option<u64>,
    },
    Eac3 {
        track_number: u64,
        asm: Eac3Assembler,
        last_clip: usize,
        current_span: usize,
        wrote_in_span: bool,
        span_start_ns: Option<u64>,
    },
    Ac3 {
        track_number: u64,
        current_span: usize,
        wrote_in_span: bool,
        span_start_ns: Option<u64>,
    },
}

impl MkaStreamState {
    const fn current_span(&self) -> usize {
        match self {
            Self::TrueHd {
                current_span,
                ac3_core_track,
                ac3_seen_any,
                ac3_span,
                ..
            } => {
                if ac3_core_track.is_some() && *ac3_seen_any && *ac3_span < *current_span {
                    *ac3_span
                } else {
                    *current_span
                }
            }
            Self::Lpcm { current_span, .. }
            | Self::Dts { current_span, .. }
            | Self::Eac3 { current_span, .. }
            | Self::Ac3 { current_span, .. } => *current_span,
        }
    }
}

struct OpenMkaChapter {
    span_idx: usize,
    title: String,
    staging: StagingFile,
    muxer: MatroskaMuxer<BufWriter<File>>,
    primary_sample_frames: u64,
}

struct MkaChapterDispatcher<'a> {
    playlist: &'a MplsPlaylist,
    spans: &'a [ChapterSpan],
    planned_paths: &'a [(String, PathBuf)],
    options: &'a AudioExtractOptions,
    primary_track_number: u64,
    primary_codec: String,
    track_configs: Vec<TrackEntryConfig>,
    awaiting_tracks: BTreeSet<u64>,
    continuous_tracks: BTreeSet<u64>,
    active_chapter: usize,
    active_muxer: Option<OpenMkaChapter>,
    buckets: BTreeMap<usize, BinaryHeap<Reverse<MkaQueuedPacket>>>,
    bucket_bytes: BTreeMap<usize, usize>,
    last_ts_in_active: BTreeMap<u64, u64>,
    newest_ts_in_active: u64,
    next_seq: u64,
    interleave_window_ns: u64,
    max_buffered_bytes: usize,
    finished: Vec<ExtractedTrackInfo>,
    tracks_seen_any: BTreeSet<u64>,
}

impl<'a> MkaChapterDispatcher<'a> {
    fn new(
        playlist: &'a MplsPlaylist,
        spans: &'a [ChapterSpan],
        planned_paths: &'a [(String, PathBuf)],
        options: &'a AudioExtractOptions,
        track_configs: Vec<TrackEntryConfig>,
        primary_track_number: u64,
        primary_codec: String,
    ) -> Self {
        let continuous_tracks: BTreeSet<u64> = track_configs
            .iter()
            .filter(|t| !t.provisional)
            .map(|t| t.track_number)
            .collect();
        // Await provisional tracks (e.g. split TrueHD AC-3 core) until their first
        // packet or the interleave budget so 2.0 AC-3 cores update channel metadata
        // before the Matroska Tracks header is written.
        let awaiting_tracks: BTreeSet<u64> = track_configs.iter().map(|t| t.track_number).collect();
        Self {
            playlist,
            spans,
            planned_paths,
            options,
            primary_track_number,
            primary_codec,
            track_configs,
            awaiting_tracks,
            continuous_tracks,
            active_chapter: 0,
            active_muxer: None,
            buckets: BTreeMap::new(),
            bucket_bytes: BTreeMap::new(),
            last_ts_in_active: BTreeMap::new(),
            newest_ts_in_active: 0,
            next_seq: 0,
            interleave_window_ns: MKA_INTERLEAVE_WINDOW_NS,
            max_buffered_bytes: MKA_MAX_BUFFERED_BYTES,
            finished: Vec::new(),
            tracks_seen_any: BTreeSet::new(),
        }
    }

    fn track_config_mut(&mut self, track_number: u64) -> Option<&mut TrackEntryConfig> {
        self.track_configs
            .iter_mut()
            .find(|t| t.track_number == track_number)
    }

    fn push_packet(
        &mut self,
        chapter_idx: usize,
        track_number: u64,
        timestamp_ns: u64,
        keyframe: bool,
        data: Vec<u8>,
        sample_frames: u64,
    ) {
        self.awaiting_tracks.remove(&track_number);
        self.tracks_seen_any.insert(track_number);
        let len = data.len();
        if chapter_idx == self.active_chapter {
            if self.continuous_tracks.contains(&track_number) {
                let entry = self
                    .last_ts_in_active
                    .entry(track_number)
                    .or_insert(timestamp_ns);
                *entry = (*entry).max(timestamp_ns);
            }
            self.newest_ts_in_active = self.newest_ts_in_active.max(timestamp_ns);
        }
        *self.bucket_bytes.entry(chapter_idx).or_insert(0) += len;
        self.buckets
            .entry(chapter_idx)
            .or_default()
            .push(Reverse(MkaQueuedPacket {
                timestamp_ns,
                seq: self.next_seq,
                track_number,
                keyframe,
                data,
                sample_frames,
            }));
        self.next_seq += 1;
    }

    fn ensure_active_muxer(&mut self) -> Result<(), PipelineError> {
        if self.active_muxer.is_some() {
            return Ok(());
        }
        let span_idx = self.active_chapter;
        let (title, dest_path) = &self.planned_paths[span_idx];
        let mut staging = StagingFile::create(dest_path.clone())?;
        let mut config = MuxerConfig::new(self.track_configs.clone());
        config.info.title = Some(title.clone());
        let track_tags = build_track_tags(span_idx, self.spans.len(), title, self.options);
        config.tags = tags_from_track_tags(&track_tags);

        if !self.options.split_chapters {
            let chapters = self.playlist.chapters();
            if !chapters.is_empty() {
                let atoms = chapters
                    .iter()
                    .enumerate()
                    .map(|(i, ch)| {
                        let ch_title = self
                            .options
                            .chapter_titles
                            .get(i)
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                            .map_or_else(|| format!("Chapter {:02}", i + 1), str::to_owned);
                        ChapterAtom {
                            uid: (i as u64) + 1,
                            time_start_ns: ch.timestamp_ns,
                            time_end_ns: None,
                            title: ch_title,
                            language_bcp47: Some("en".to_owned()),
                            hidden: false,
                        }
                    })
                    .collect();
                config.chapters = vec![EditionEntry {
                    uid: 1,
                    is_default: true,
                    is_hidden: false,
                    chapters: atoms,
                }];
            }
        }

        let buf = BufWriter::with_capacity(OUTPUT_BUFFER_BYTES, staging.take_file());
        let muxer = MatroskaMuxer::new(buf, config)?;
        // Once the first chapter's Tracks header is committed, any still-silent
        // provisional track must not stall later chapters.
        self.awaiting_tracks.clear();
        self.active_muxer = Some(OpenMkaChapter {
            span_idx,
            title: title.clone(),
            staging,
            muxer,
            primary_sample_frames: 0,
        });
        Ok(())
    }

    fn pump_active(&mut self, finishing_chapter: bool) -> Result<(), PipelineError> {
        let active_bytes = self
            .bucket_bytes
            .get(&self.active_chapter)
            .copied()
            .unwrap_or(0);
        let oldest_ts = self
            .buckets
            .get(&self.active_chapter)
            .and_then(BinaryHeap::peek)
            .map(|Reverse(p)| p.timestamp_ns);
        let initial_over_budget = active_bytes > self.max_buffered_bytes
            || oldest_ts.is_some_and(|old| {
                self.newest_ts_in_active.saturating_sub(old) > self.interleave_window_ns
            });

        if self.active_muxer.is_none() {
            if oldest_ts.is_none() {
                return Ok(());
            }
            if !(finishing_chapter || self.awaiting_tracks.is_empty() || initial_over_budget) {
                return Ok(());
            }
            self.ensure_active_muxer()?;
        }

        let watermark = if self.last_ts_in_active.len() == self.continuous_tracks.len() {
            self.last_ts_in_active.values().min().copied()
        } else {
            None
        };

        let open = self.active_muxer.as_mut().expect("muxer opened above");
        let Some(heap) = self.buckets.get_mut(&self.active_chapter) else {
            return Ok(());
        };
        let bytes_entry = self.bucket_bytes.entry(self.active_chapter).or_insert(0);

        while let Some(Reverse(peek)) = heap.peek() {
            let over_budget = *bytes_entry > self.max_buffered_bytes
                || self.newest_ts_in_active.saturating_sub(peek.timestamp_ns)
                    > self.interleave_window_ns;
            let ready = finishing_chapter
                || over_budget
                || watermark.is_some_and(|mark| peek.timestamp_ns <= mark);
            if !ready {
                break;
            }
            let Reverse(pkt) = heap.pop().expect("peek succeeded");
            *bytes_entry = bytes_entry.saturating_sub(pkt.data.len());
            open.muxer
                .write_packet(pkt.track_number, pkt.timestamp_ns, pkt.keyframe, &pkt.data)?;
            if pkt.track_number == self.primary_track_number {
                open.primary_sample_frames += pkt.sample_frames;
            }
        }
        Ok(())
    }

    fn close_active_chapter(&mut self) -> Result<(), PipelineError> {
        self.pump_active(true)?;
        self.buckets.remove(&self.active_chapter);
        self.bucket_bytes.remove(&self.active_chapter);
        self.last_ts_in_active.clear();
        self.newest_ts_in_active = 0;

        if let Some(mut open) = self.active_muxer.take() {
            let partial_path = open.staging.partial_path().to_path_buf();
            let report = open.muxer.finish()?;
            let mut file = report
                .writer
                .into_inner()
                .map_err(|err| PipelineError::Mkv(MkvError::Io(err.into_error())))?;
            let sha256 = hash_file_sha256(&mut file).map_err(|source| PipelineError::Io {
                path: partial_path.display().to_string(),
                source,
            })?;
            open.staging.put_file(file);
            let path = open.staging.commit_new()?;

            let primary_cfg = self
                .track_configs
                .iter()
                .find(|t| t.track_number == self.primary_track_number);
            let (sample_rate_hz, channels, bits_per_sample, has_default_dur) =
                primary_cfg.map_or((None, None, None, false), |t| {
                    let (sr, ch, bd) = t.audio.map_or((None, None, None), |a| {
                        (
                            rounded_u32_positive(a.sampling_frequency),
                            u8::try_from(a.channels).ok(),
                            a.bit_depth.and_then(|b| u8::try_from(b).ok()),
                        )
                    });
                    (sr, ch, bd, t.default_duration_ns.is_some())
                });
            let duration_ns = if has_default_dur {
                report.duration_ns
            } else {
                sample_rate_hz.map_or(report.duration_ns, |rate| {
                    report
                        .duration_ns
                        .max(sample_timestamp_ns(open.primary_sample_frames, rate))
                })
            };

            self.finished.push(ExtractedTrackInfo {
                track_number: (open.span_idx + 1) as u32,
                title: open.title,
                path,
                codec: self.primary_codec.clone(),
                sample_rate_hz,
                channels,
                bits_per_sample,
                metrics: AudioTrackMetrics {
                    duration_ns,
                    sample_frames: open.primary_sample_frames,
                    bytes_written: report.total_bytes,
                    sha256,
                    pcm_md5: None,
                    dr14: None,
                    loudness: None,
                },
            });
        }
        Ok(())
    }

    fn advance_completed_chapters(&mut self, min_stream_span: usize) -> Result<(), PipelineError> {
        while self.active_chapter < min_stream_span && self.active_chapter < self.spans.len() {
            self.close_active_chapter()?;
            self.active_chapter += 1;
            self.rebuild_active_watermarks();
        }
        Ok(())
    }

    fn rebuild_active_watermarks(&mut self) {
        self.last_ts_in_active.clear();
        self.newest_ts_in_active = 0;
        if let Some(heap) = self.buckets.get(&self.active_chapter) {
            for Reverse(pkt) in heap {
                if self.continuous_tracks.contains(&pkt.track_number) {
                    let entry = self
                        .last_ts_in_active
                        .entry(pkt.track_number)
                        .or_insert(pkt.timestamp_ns);
                    *entry = (*entry).max(pkt.timestamp_ns);
                }
                self.newest_ts_in_active = self.newest_ts_in_active.max(pkt.timestamp_ns);
            }
        }
    }

    fn finish_all(mut self) -> Result<Vec<ExtractedTrackInfo>, PipelineError> {
        let max_chapter = self
            .buckets
            .keys()
            .next_back()
            .copied()
            .unwrap_or(self.active_chapter);
        while self.active_chapter <= max_chapter && self.active_chapter < self.spans.len() {
            self.close_active_chapter()?;
            self.active_chapter += 1;
            self.rebuild_active_watermarks();
        }
        Ok(self.finished)
    }
}

#[allow(clippy::too_many_lines)]
fn extract_mka_tracks<S: BdmvSource>(
    source: &S,
    playlist: &MplsPlaylist,
    streams: &[StnStream],
    spans: &[ChapterSpan],
    planned_paths: &[(String, PathBuf)],
    options: &AudioExtractOptions,
    on_progress: &mut impl FnMut(u64, u64) -> Result<(), PipelineError>,
) -> Result<Vec<ExtractedTrackInfo>, PipelineError> {
    const TOTAL: u64 = 10_000;
    const DEMUX_END: u64 = TOTAL - 100;

    let offsets = compute_play_item_offsets_ns(playlist);
    let clip_count = playlist.play_items.len() as u64;
    let mut next_clip = 0u64;
    let mut clip_progress = |done: u64, total: u64| {
        let start = DEMUX_END * next_clip / clip_count;
        let end = DEMUX_END * (next_clip + 1) / clip_count;
        on_progress(progress_between(start, end, done, total), TOTAL)?;
        if done == total {
            next_clip += 1;
        }
        Ok(())
    };

    let mut regular_tracks = Vec::new();
    let mut provisional_tracks = Vec::new();
    let mut metas = Vec::new();
    let mut next_track_num = 1u64;
    let mut pending_ac3_cores: Vec<(usize, String)> = Vec::new();

    for stream in streams {
        let lang = bdmv_lang_to_bcp47(stream.language_str());
        let tn = next_track_num;
        next_track_num += 1;
        match stream.coding_type {
            CODING_LPCM => {
                let mut cfg =
                    TrackEntryConfig::new(tn, TrackType::Audio, MATROSKA_CODEC_ID_PCM_LIT);
                cfg.language_bcp47 = Some(lang);
                cfg.flag_lacing = Some(false);
                cfg.audio = Some(AudioSettings::new(48_000.0, 2, Some(16)));
                regular_tracks.push(cfg);
            }
            CODING_TRUEHD => {
                let mut cfg = truehd_track_config(tn, 48_000, 8);
                cfg.language_bcp47 = Some(lang.clone());
                regular_tracks.push(cfg);
                if options.split_truehd_ac3_core {
                    pending_ac3_cores.push((metas.len(), lang));
                }
            }
            CODING_DTS | CODING_DTS_HD_HR | CODING_DTS_HD_MA => {
                let mut cfg = TrackEntryConfig::new(tn, TrackType::Audio, "A_DTS");
                cfg.language_bcp47 = Some(lang);
                cfg.audio = Some(AudioSettings::new(48_000.0, 6, None));
                regular_tracks.push(cfg);
            }
            CODING_EAC3 | CODING_EAC3_SECONDARY => {
                let mut cfg = eac3_track_config(tn, 48_000, 6);
                cfg.language_bcp47 = Some(lang);
                regular_tracks.push(cfg);
            }
            CODING_AC3 => {
                let mut cfg = ac3_core_track_config(tn, 48_000, 6);
                cfg.language_bcp47 = Some(lang);
                regular_tracks.push(cfg);
            }
            _ => {
                return Err(PipelineError::UnsupportedStream {
                    pid: stream.pid,
                    coding_type: stream.coding_type,
                });
            }
        }
        metas.push(MkaTrackMeta {
            pid: stream.pid,
            coding_type: stream.coding_type,
            track_number: tn,
            ac3_core_track: None,
        });
    }

    for (meta_idx, lang) in pending_ac3_cores {
        let ac3_tn = next_track_num;
        next_track_num += 1;
        let mut ac3_cfg = ac3_core_track_config(ac3_tn, 48_000, 6);
        ac3_cfg.language_bcp47 = Some(lang);
        ac3_cfg.provisional = true;
        provisional_tracks.push(ac3_cfg);
        metas[meta_idx].ac3_core_track = Some(ac3_tn);
    }

    let mut all_track_configs = regular_tracks;
    all_track_configs.extend(provisional_tracks);

    let primary_track_number = metas[0].track_number;
    let primary_codec = audio_codec_label(metas[0].coding_type).to_owned();
    let selected_pids: Vec<u16> = metas.iter().map(|m| m.pid).collect();

    let mut states: HashMap<u16, MkaStreamState> = HashMap::with_capacity(metas.len());
    for meta in &metas {
        let st = match meta.coding_type {
            CODING_LPCM => MkaStreamState::Lpcm {
                track_number: meta.track_number,
                global_sample_idx: 0,
                current_span: 0,
                span_sample_idx: 0,
                header: None,
            },
            CODING_TRUEHD => MkaStreamState::TrueHd {
                track_number: meta.track_number,
                ac3_core_track: meta.ac3_core_track,
                proc: TrueHdSeamProcessor::with_seam_holdback(2),
                last_clip: 0,
                origin_ns: None,
                current_span: 0,
                wrote_in_span: false,
                span_sample_idx: 0,
                ac3_seen_any: false,
                ac3_span: 0,
                ac3_wrote_in_span: false,
                ac3_span_sample_idx: 0,
            },
            CODING_DTS | CODING_DTS_HD_HR | CODING_DTS_HD_MA => MkaStreamState::Dts {
                track_number: meta.track_number,
                asm: DtsAssembler::new(),
                pbr: XllPbrState::default(),
                clock: None,
                last_clip: 0,
                origin_ns: None,
                current_span: 0,
                wrote_in_span: false,
                span_start_ns: None,
            },
            CODING_EAC3 | CODING_EAC3_SECONDARY => MkaStreamState::Eac3 {
                track_number: meta.track_number,
                asm: Eac3Assembler::new(),
                last_clip: 0,
                current_span: 0,
                wrote_in_span: false,
                span_start_ns: None,
            },
            CODING_AC3 => MkaStreamState::Ac3 {
                track_number: meta.track_number,
                current_span: 0,
                wrote_in_span: false,
                span_start_ns: None,
            },
            _ => unreachable!(),
        };
        states.insert(meta.pid, st);
    }

    let mut dispatcher = MkaChapterDispatcher::new(
        playlist,
        spans,
        planned_paths,
        options,
        all_track_configs,
        primary_track_number,
        primary_codec,
    );

    for (clip_index, item) in playlist.play_items.iter().enumerate() {
        let clip = DemuxClip {
            name: &item.clip_name,
            index: clip_index,
            connection: item.connection_condition,
            in_time: item.in_time,
            out_time: item.out_time,
            seek_pid: item
                .stn
                .primary_video
                .first()
                .map_or(selected_pids[0], |v| v.pid),
        };
        demux_clip(source, clip, &selected_pids, &mut clip_progress, |pkt| {
            let ts_ns =
                compute_packet_timestamp_ns(playlist, &offsets, pkt.clip_index, pkt.pts_90khz);
            if let Some(state) = states.get_mut(&pkt.pid) {
                feed_mka_stream_pes(
                    state,
                    &pkt,
                    ts_ns,
                    playlist,
                    &offsets,
                    spans,
                    &mut dispatcher,
                )?;
            }
            let min_span = states
                .values()
                .map(MkaStreamState::current_span)
                .min()
                .unwrap_or(0);
            dispatcher.advance_completed_chapters(min_span)?;
            dispatcher.pump_active(false)?;
            Ok(())
        })?;

        // Flush clip-scoped E-AC-3 assemblers at PlayItem boundary (matching pipeline.rs).
        for state in states.values_mut() {
            if let MkaStreamState::Eac3 {
                track_number,
                asm,
                current_span,
                wrote_in_span,
                span_start_ns,
                ..
            } = state
            {
                if let Some(au) = asm.flush() {
                    emit_mka_eac3_au(
                        au,
                        *track_number,
                        current_span,
                        wrote_in_span,
                        span_start_ns,
                        spans,
                        &mut dispatcher,
                    );
                }
            }
        }
    }

    // Flush all stream assemblers at EOF.
    for state in states.values_mut() {
        match state {
            MkaStreamState::TrueHd {
                track_number,
                ac3_core_track,
                proc,
                origin_ns,
                current_span,
                wrote_in_span,
                span_sample_idx,
                ac3_seen_any,
                ac3_span,
                ac3_wrote_in_span,
                ac3_span_sample_idx,
                ..
            } => {
                if let Some(origin) = *origin_ns {
                    let tail = proc.finish()?;
                    emit_mka_truehd_batch(
                        tail,
                        origin,
                        *track_number,
                        *ac3_core_track,
                        current_span,
                        wrote_in_span,
                        span_sample_idx,
                        ac3_seen_any,
                        ac3_span,
                        ac3_wrote_in_span,
                        ac3_span_sample_idx,
                        spans,
                        &mut dispatcher,
                    );
                }
            }
            MkaStreamState::Dts {
                track_number,
                asm,
                pbr,
                clock,
                last_clip,
                origin_ns,
                current_span,
                wrote_in_span,
                span_start_ns,
            } => {
                if let Some(au) = asm.flush()? {
                    let ts =
                        dts_au_timestamp_ns(playlist, &offsets, *last_clip, &au, clock, origin_ns);
                    emit_mka_dts_au(
                        au,
                        ts,
                        *track_number,
                        pbr,
                        current_span,
                        wrote_in_span,
                        span_start_ns,
                        spans,
                        &mut dispatcher,
                    );
                }
            }
            MkaStreamState::Eac3 {
                track_number,
                asm,
                current_span,
                wrote_in_span,
                span_start_ns,
                ..
            } => {
                if let Some(au) = asm.flush() {
                    emit_mka_eac3_au(
                        au,
                        *track_number,
                        current_span,
                        wrote_in_span,
                        span_start_ns,
                        spans,
                        &mut dispatcher,
                    );
                }
            }
            MkaStreamState::Lpcm { .. } | MkaStreamState::Ac3 { .. } => {}
        }
    }

    for meta in &metas {
        if !dispatcher.tracks_seen_any.contains(&meta.track_number) {
            return Err(PipelineError::MissingStream { pid: meta.pid });
        }
    }

    dispatcher.finish_all()
}

#[allow(clippy::too_many_lines)]
fn feed_mka_stream_pes(
    state: &mut MkaStreamState,
    pkt: &PesPacket,
    ts_ns: u64,
    playlist: &MplsPlaylist,
    offsets: &[u64],
    spans: &[ChapterSpan],
    dispatcher: &mut MkaChapterDispatcher<'_>,
) -> Result<(), PipelineError> {
    match state {
        MkaStreamState::Lpcm {
            track_number,
            global_sample_idx,
            current_span,
            span_sample_idx,
            header,
        } => {
            let conv = convert_bd_lpcm_packet(&pkt.payload)?;
            if conv.sample_frames == 0 {
                return Ok(());
            }
            if header.is_none() {
                *header = Some(conv.header);
                if let Some(audio) = dispatcher
                    .track_config_mut(*track_number)
                    .and_then(|t| t.audio.as_mut())
                {
                    audio.sampling_frequency = f64::from(conv.header.sampling_frequency_hz);
                    audio.channels = u64::from(conv.header.channels);
                    // Matroska `A_PCM/INT/LIT` BitDepth is wire sample storage width
                    // (16 for 16-bit, 24 for 20/24-bit left-aligned 3-byte samples).
                    audio.bit_depth = Some((conv.header.bytes_per_sample * 8) as u64);
                }
            }
            let rate = conv.header.sampling_frequency_hz;
            let frame_bytes = conv.header.output_frame_bytes();
            let mut offset_frames = 0usize;
            while offset_frames < conv.sample_frames {
                let end_sample = spans[*current_span]
                    .end_ns
                    .map(|ns| ns_to_sample_idx(ns, rate));
                if let Some(boundary) = end_sample {
                    if *global_sample_idx >= boundary && *current_span + 1 < spans.len() {
                        *current_span += 1;
                        *span_sample_idx = 0;
                        continue;
                    }
                }
                let avail = conv.sample_frames - offset_frames;
                let take = match end_sample {
                    Some(boundary) if *current_span + 1 < spans.len() => {
                        let until = boundary.saturating_sub(*global_sample_idx);
                        (avail as u64).min(until) as usize
                    }
                    _ => avail,
                };
                if take > 0 {
                    let slice = conv.pcm_le
                        [offset_frames * frame_bytes..(offset_frames + take) * frame_bytes]
                        .to_vec();
                    let rel_ts = sample_timestamp_ns(*span_sample_idx, rate);
                    dispatcher.push_packet(
                        *current_span,
                        *track_number,
                        rel_ts,
                        true,
                        slice,
                        take as u64,
                    );
                    *span_sample_idx += take as u64;
                    *global_sample_idx += take as u64;
                    offset_frames += take;
                }
                if let Some(boundary) = end_sample {
                    if *global_sample_idx >= boundary && *current_span + 1 < spans.len() {
                        *current_span += 1;
                        *span_sample_idx = 0;
                    }
                }
            }
        }
        MkaStreamState::TrueHd {
            track_number,
            ac3_core_track,
            proc,
            last_clip,
            origin_ns,
            current_span,
            wrote_in_span,
            span_sample_idx,
            ac3_seen_any,
            ac3_span,
            ac3_wrote_in_span,
            ac3_span_sample_idx,
        } => {
            let origin = if let Some(origin) = *origin_ns {
                if pkt.clip_index != *last_clip {
                    *last_clip = pkt.clip_index;
                    let seam = proc.begin_next_play_item(2)?;
                    emit_mka_truehd_batch(
                        seam,
                        origin,
                        *track_number,
                        *ac3_core_track,
                        current_span,
                        wrote_in_span,
                        span_sample_idx,
                        ac3_seen_any,
                        ac3_span,
                        ac3_wrote_in_span,
                        ac3_span_sample_idx,
                        spans,
                        dispatcher,
                    );
                }
                origin
            } else {
                *last_clip = pkt.clip_index;
                *origin_ns = Some(ts_ns);
                ts_ns
            };
            let batch = proc.feed_pes_payload(&pkt.payload, pkt.stream_id_extension)?;
            emit_mka_truehd_batch(
                batch,
                origin,
                *track_number,
                *ac3_core_track,
                current_span,
                wrote_in_span,
                span_sample_idx,
                ac3_seen_any,
                ac3_span,
                ac3_wrote_in_span,
                ac3_span_sample_idx,
                spans,
                dispatcher,
            );
        }
        MkaStreamState::Dts {
            track_number,
            asm,
            pbr,
            clock,
            last_clip,
            origin_ns,
            current_span,
            wrote_in_span,
            span_start_ns,
        } => {
            if origin_ns.is_some() && *last_clip != pkt.clip_index {
                if let Some(au) = asm.flush()? {
                    let ts =
                        dts_au_timestamp_ns(playlist, offsets, *last_clip, &au, clock, origin_ns);
                    emit_mka_dts_au(
                        au,
                        ts,
                        *track_number,
                        pbr,
                        current_span,
                        wrote_in_span,
                        span_start_ns,
                        spans,
                        dispatcher,
                    );
                }
            }
            *last_clip = pkt.clip_index;
            for au in asm.push_pes_payload(&pkt.payload, pkt.pts_90khz)? {
                let ts = dts_au_timestamp_ns(playlist, offsets, *last_clip, &au, clock, origin_ns);
                emit_mka_dts_au(
                    au,
                    ts,
                    *track_number,
                    pbr,
                    current_span,
                    wrote_in_span,
                    span_start_ns,
                    spans,
                    dispatcher,
                );
            }
        }
        MkaStreamState::Eac3 {
            track_number,
            asm,
            last_clip,
            current_span,
            wrote_in_span,
            span_start_ns,
        } => {
            if *last_clip != pkt.clip_index {
                if let Some(au) = asm.flush() {
                    emit_mka_eac3_au(
                        au,
                        *track_number,
                        current_span,
                        wrote_in_span,
                        span_start_ns,
                        spans,
                        dispatcher,
                    );
                }
                *last_clip = pkt.clip_index;
            }
            let opt_ts = pkt
                .pts_90khz
                .map(|pts| compute_packet_timestamp_ns(playlist, offsets, *last_clip, Some(pts)));
            for au in asm.push_pes_payload(&pkt.payload, opt_ts)? {
                emit_mka_eac3_au(
                    au,
                    *track_number,
                    current_span,
                    wrote_in_span,
                    span_start_ns,
                    spans,
                    dispatcher,
                );
            }
        }
        MkaStreamState::Ac3 {
            track_number,
            current_span,
            wrote_in_span,
            span_start_ns,
        } => {
            let mut payload = &pkt.payload[..];
            let mut frame_ts_ns = ts_ns;
            while !payload.is_empty() {
                let invalid = || PipelineError::Ac3 { pid: pkt.pid };
                let header = parse_ac3_header(payload).ok_or_else(invalid)?;
                let (frame, rest) = payload
                    .split_at_checked(header.frame_size_bytes)
                    .ok_or_else(invalid)?;
                if let Some(track) = dispatcher.track_config_mut(*track_number) {
                    track.default_duration_ns = Some(header.duration_ns);
                    if let Some(audio) = track.audio.as_mut() {
                        audio.sampling_frequency = f64::from(header.sample_rate_hz);
                        if let Some(&flags) = frame.get(6) {
                            audio.channels = ac3_channels(flags);
                        }
                    }
                }
                if *wrote_in_span
                    && *current_span + 1 < spans.len()
                    && spans[*current_span]
                        .end_ns
                        .is_some_and(|end| frame_ts_ns >= end)
                {
                    while *current_span + 1 < spans.len()
                        && spans[*current_span]
                            .end_ns
                            .is_some_and(|end| frame_ts_ns >= end)
                    {
                        *current_span += 1;
                    }
                    *wrote_in_span = false;
                    *span_start_ns = None;
                }
                let base = *span_start_ns.get_or_insert(frame_ts_ns);
                let rel_ts = frame_ts_ns.saturating_sub(base);
                dispatcher.push_packet(
                    *current_span,
                    *track_number,
                    rel_ts,
                    true,
                    frame.to_vec(),
                    AC3_SAMPLES_PER_FRAME,
                );
                *wrote_in_span = true;
                payload = rest;
                frame_ts_ns = frame_ts_ns.saturating_add(header.duration_ns);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_mka_truehd_batch(
    batch: TrueHdBatchOutput,
    origin_ns: u64,
    truehd_track: u64,
    ac3_track: Option<u64>,
    current_span: &mut usize,
    wrote_in_span: &mut bool,
    span_sample_idx: &mut u64,
    ac3_seen_any: &mut bool,
    ac3_span: &mut usize,
    ac3_wrote_in_span: &mut bool,
    ac3_span_sample_idx: &mut u64,
    spans: &[ChapterSpan],
    dispatcher: &mut MkaChapterDispatcher<'_>,
) {
    for au in batch.truehd_aus {
        if let Some(track) = dispatcher.track_config_mut(truehd_track) {
            track.default_duration_ns = Some(au.default_duration_ns);
            if let Some(audio) = track.audio.as_mut() {
                audio.sampling_frequency = f64::from(au.sample_rate_hz);
                if au.is_keyframe {
                    if let Ok((_, _, _, channels)) = parse_dmlp_from_major_sync(&au.data) {
                        audio.channels = u64::from(channels);
                    }
                }
            }
        }
        let abs_ts = origin_ns.saturating_add(au.timestamp_ns);
        // Split strictly on Major Sync AUs so each track starts on a valid sync
        // with continuous MAT output_timing and zero CRC/timing gaps.
        if au.is_keyframe
            && *wrote_in_span
            && *current_span + 1 < spans.len()
            && spans[*current_span].end_ns.is_some_and(|end| abs_ts >= end)
        {
            while *current_span + 1 < spans.len()
                && spans[*current_span].end_ns.is_some_and(|end| abs_ts >= end)
            {
                *current_span += 1;
            }
            *wrote_in_span = false;
            *span_sample_idx = 0;
        }
        // Never open a fresh chapter track on a minor AU before its first Major Sync.
        if !*wrote_in_span && !au.is_keyframe {
            continue;
        }
        let rel_ts = sample_timestamp_ns(*span_sample_idx, au.sample_rate_hz);
        *span_sample_idx += u64::from(au.samples_per_au);
        *wrote_in_span = true;
        dispatcher.push_packet(
            *current_span,
            truehd_track,
            rel_ts,
            au.is_keyframe,
            au.data,
            u64::from(au.samples_per_au),
        );
    }

    let Some(ac3_tn) = ac3_track else {
        return;
    };
    for frame in batch.ac3_frames {
        *ac3_seen_any = true;
        if let Some(track) = dispatcher.track_config_mut(ac3_tn) {
            track.default_duration_ns = Some(frame.duration_ns);
            if let Some(audio) = track.audio.as_mut() {
                audio.sampling_frequency = f64::from(frame.sample_rate_hz);
                if let Some(&flags) = frame.data.get(6) {
                    audio.channels = ac3_channels(flags);
                }
            }
        }
        let abs_ts = origin_ns.saturating_add(frame.timestamp_ns);
        if *ac3_wrote_in_span
            && *ac3_span + 1 < spans.len()
            && spans[*ac3_span].end_ns.is_some_and(|end| abs_ts >= end)
        {
            while *ac3_span + 1 < spans.len()
                && spans[*ac3_span].end_ns.is_some_and(|end| abs_ts >= end)
            {
                *ac3_span += 1;
            }
            *ac3_wrote_in_span = false;
            *ac3_span_sample_idx = 0;
        }
        let rel_ts = sample_timestamp_ns(*ac3_span_sample_idx, frame.sample_rate_hz);
        *ac3_span_sample_idx += AC3_SAMPLES_PER_FRAME;
        *ac3_wrote_in_span = true;
        dispatcher.push_packet(
            *ac3_span,
            ac3_tn,
            rel_ts,
            true,
            frame.data,
            AC3_SAMPLES_PER_FRAME,
        );
    }
}

fn dts_au_timestamp_ns(
    playlist: &MplsPlaylist,
    offsets: &[u64],
    clip_index: usize,
    au: &DtsAccessUnit,
    clock: &mut Option<DtsCoreClock>,
    origin_ns: &mut Option<u64>,
) -> u64 {
    let core_clock = clock.get_or_insert_with(|| DtsCoreClock::new(au.core_sample_rate_hz));
    let clock_rel = core_clock.next_timestamp_ns(au);
    if let Some(pts) = au.pts_90khz {
        let ts = compute_packet_timestamp_ns(playlist, offsets, clip_index, Some(pts));
        origin_ns.get_or_insert(ts);
        ts
    } else {
        let base = *origin_ns.get_or_insert(0);
        base.saturating_add(clock_rel)
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_mka_dts_au(
    au: DtsAccessUnit,
    abs_ts_ns: u64,
    track_number: u64,
    pbr: &mut XllPbrState,
    current_span: &mut usize,
    wrote_in_span: &mut bool,
    span_start_ns: &mut Option<u64>,
    spans: &[ChapterSpan],
    dispatcher: &mut MkaChapterDispatcher<'_>,
) {
    if let Some(track) = dispatcher.track_config_mut(track_number) {
        track.default_duration_ns = Some(au.default_duration_ns);
        if let Some(audio) = track.audio.as_mut() {
            audio.sampling_frequency = f64::from(au.sampling_frequency_hz);
            audio.channels = u64::from(au.channels);
            if let Some(bd) = au.bit_depth {
                audio.bit_depth = Some(u64::from(bd));
            }
        }
    }
    // Split DTS-HD MA strictly when XLL PBR smoothing buffer is closed AND
    // this AU starts a fresh XLL sync at offset 0 (zero orphaned XLL bytes).
    if *wrote_in_span
        && *current_span + 1 < spans.len()
        && spans[*current_span]
            .end_ns
            .is_some_and(|end| abs_ts_ns >= end)
        && pbr.can_split_before(&au)
    {
        while *current_span + 1 < spans.len()
            && spans[*current_span]
                .end_ns
                .is_some_and(|end| abs_ts_ns >= end)
        {
            *current_span += 1;
        }
        *wrote_in_span = false;
        *span_start_ns = None;
    }

    let base = *span_start_ns.get_or_insert(abs_ts_ns);
    let rel_ts = abs_ts_ns.saturating_sub(base);
    let samples = if au.core_sample_rate_hz > 0 && au.sampling_frequency_hz > au.core_sample_rate_hz
    {
        (u64::from(au.core_samples_per_frame) * u64::from(au.sampling_frequency_hz))
            / u64::from(au.core_sample_rate_hz)
    } else {
        u64::from(au.core_samples_per_frame)
    };
    pbr.advance(&au);
    *wrote_in_span = true;
    dispatcher.push_packet(*current_span, track_number, rel_ts, true, au.data, samples);
}

fn emit_mka_eac3_au(
    au: Eac3AccessUnit,
    track_number: u64,
    current_span: &mut usize,
    wrote_in_span: &mut bool,
    span_start_ns: &mut Option<u64>,
    spans: &[ChapterSpan],
    dispatcher: &mut MkaChapterDispatcher<'_>,
) {
    if let Some(track) = dispatcher.track_config_mut(track_number) {
        track.default_duration_ns = Some(au.duration_ns);
        if let Some(audio) = track.audio.as_mut() {
            audio.sampling_frequency = f64::from(au.sample_rate_hz);
            audio.channels = u64::from(au.channels);
        }
    }
    if *wrote_in_span
        && *current_span + 1 < spans.len()
        && spans[*current_span]
            .end_ns
            .is_some_and(|end| au.timestamp_ns >= end)
    {
        while *current_span + 1 < spans.len()
            && spans[*current_span]
                .end_ns
                .is_some_and(|end| au.timestamp_ns >= end)
        {
            *current_span += 1;
        }
        *wrote_in_span = false;
        *span_start_ns = None;
    }
    let samples = parse_eac3_or_ac3_header(&au.data).map_or_else(
        || ns_to_sample_idx(au.duration_ns, au.sample_rate_hz),
        |hdr| u64::from(hdr.num_blocks) * 256,
    );
    let base = *span_start_ns.get_or_insert(au.timestamp_ns);
    let rel_ts = au.timestamp_ns.saturating_sub(base);
    *wrote_in_span = true;
    dispatcher.push_packet(*current_span, track_number, rel_ts, true, au.data, samples);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chapter_spans_dedup_degenerate_and_anchor_nonzero_first_mark() {
        // Regression: duplicate zero-length chapter marks, trailing end-of-playlist
        // marks, and a chapter 0 mark starting > 0 must not drop samples or create
        // empty zero-length tracks.
        let spans = compute_chapter_spans_from_marks(
            &[
                100_000_000,
                100_000_000,
                500_000_000,
                500_000_000,
                1_000_000_000,
                1_500_000_000,
            ],
            1_500_000_000,
        );
        assert_eq!(
            spans,
            vec![
                ChapterSpan {
                    index: 0,
                    start_ns: 0,
                    end_ns: Some(500_000_000),
                },
                ChapterSpan {
                    index: 1,
                    start_ns: 500_000_000,
                    end_ns: Some(1_000_000_000),
                },
                ChapterSpan {
                    index: 2,
                    start_ns: 1_000_000_000,
                    end_ns: None,
                },
            ]
        );
    }

    #[test]
    fn filename_sanitization_blocks_traversal_forbidden_chars_and_reserved_names() {
        // Regression: untrusted BDMT/chapter titles must never escape output_dir
        // or write illegal Windows/POSIX filename characters.
        let sanitized = sanitize_filename_component("../../etc/passwd");
        assert!(!sanitized.contains(".."));
        assert!(!sanitized.contains('/'));
        assert!(!sanitized.contains('\\'));
        assert_eq!(sanitized, "____etc_passwd");
        assert_eq!(
            sanitize_filename_component("Track: <1> \"A/B\" *? |\\"),
            "Track_ _1_ _A_B_ __ __"
        );
        assert_eq!(sanitize_filename_component("CON"), "CON_");
        assert_eq!(sanitize_filename_component("...   ..."), "track");
        assert_eq!(
            build_track_filename(1, 3, "Overture / Prelude", true, "mka"),
            "01 - Overture _ Prelude.mka"
        );
        assert_eq!(
            build_track_filename(1, 1, "My Album: Deluxe", false, "mka"),
            "My Album_ Deluxe.mka"
        );
    }

    #[test]
    fn pump_active_stops_draining_once_heap_returns_under_budget() {
        // Regression: previously `over_budget` was computed once before the while
        // loop in `MkaChapterDispatcher::pump_active`, so exceeding the byte or
        // span budget drained the entire heap up to `newest_ts_in_active` past a
        // lagging track. Recomputing `over_budget` per pop must stop as soon as
        // both bytes and span drop back under budget.
        let playlist = MplsPlaylist {
            version: crate::mpls::MplsVersion::V0200,
            play_items: Vec::new(),
            sub_paths: Vec::new(),
            marks: Vec::new(),
        };
        let spans = [ChapterSpan {
            index: 0,
            start_ns: 0,
            end_ns: None,
        }];
        let tmp =
            std::env::temp_dir().join(format!("uvrip-pump-budget-test-{}.mka", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let planned = vec![("Track 01".to_owned(), tmp.clone())];
        let opts = AudioExtractOptions::default();

        let mut t1 = TrackEntryConfig::new(1, TrackType::Audio, MATROSKA_CODEC_ID_PCM_LIT);
        t1.flag_lacing = Some(false);
        t1.audio = Some(AudioSettings::new(48_000.0, 2, Some(24)));
        let mut t2 = TrackEntryConfig::new(2, TrackType::Audio, MATROSKA_CODEC_ID_PCM_LIT);
        t2.flag_lacing = Some(false);
        t2.audio = Some(AudioSettings::new(48_000.0, 2, Some(24)));

        let mut disp = MkaChapterDispatcher::new(
            &playlist,
            &spans,
            &planned,
            &opts,
            vec![t1, t2],
            1,
            "LPCM".to_owned(),
        );
        disp.interleave_window_ns = 1_000_000_000;
        disp.max_buffered_bytes = 256;

        // Track 2 reports at t=0 and lags; Track 1 pushes past both byte and time limits.
        disp.push_packet(0, 2, 0, true, vec![0x22; 100], 10);
        for (step, ts_ns) in [
            0u64,
            500_000_000,
            1_000_000_000,
            1_500_000_000,
            2_000_000_000,
        ]
        .into_iter()
        .enumerate()
        {
            disp.push_packet(0, 1, ts_ns, true, vec![step as u8; 100], 10);
        }

        disp.pump_active(false).expect("pump under budget");

        // Remaining packets in the heap must be Track 1's 1.5s and 2.0s packets
        // (200 bytes <= 256 and span 0.5s <= 1.0s), NOT drained to 0.
        let remaining: Vec<(u64, u64)> = disp
            .buckets
            .get(&0)
            .expect("active bucket")
            .iter()
            .map(|Reverse(p)| (p.track_number, p.timestamp_ns))
            .collect();
        assert_eq!(remaining.len(), 2, "must retain packets back under budget");
        assert!(remaining.contains(&(1, 1_500_000_000)));
        assert!(remaining.contains(&(1, 2_000_000_000)));

        // When lagging Track 2 now delivers t=1.2s, it pops BEFORE Track 1's 1.5s packet.
        disp.push_packet(0, 2, 1_200_000_000, true, vec![0x22; 50], 10);
        disp.pump_active(false)
            .expect("pump after track 2 catches up");
        let after: Vec<(u64, u64)> = disp
            .buckets
            .get(&0)
            .expect("active bucket")
            .iter()
            .map(|Reverse(p)| (p.track_number, p.timestamp_ns))
            .collect();
        assert!(
            !after.contains(&(2, 1_200_000_000)),
            "Track 2 packet at 1.2s must be emitted once watermark advances to 1.2s"
        );
        assert!(
            after.contains(&(1, 1_500_000_000)) && after.contains(&(1, 2_000_000_000)),
            "Track 1 packets at 1.5s and 2.0s must remain buffered after 1.2s"
        );

        let finished = disp.finish_all().expect("finish dispatcher");
        assert_eq!(finished.len(), 1);
        let _ = fs::remove_file(&tmp);
    }
}
