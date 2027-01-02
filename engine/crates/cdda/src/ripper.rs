//! Red Book CD-DA burst & secure multi-pass ripper engine with drive read-offset
//! correction, Lead-In/Lead-Out overread probe, displacement-seek cache defeat,
//! C2 error pointer inspection, `SET CD SPEED` error stepdown, majority-vote recovery,
//! archival 16/44.1 `.flac`/`.wav` output, optional 24-bit de-emphasized & HDCD-decoded
//! copies, `.cue` sheet, `.log` report, and `dr.txt` dynamic range report.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use uvrip_audio_dsp::flac::FlacWriter;
use uvrip_audio_dsp::hdcd::{
    decode_hdcd_pcm16_le_to_pcm24_le, detect_hdcd_pcm16_le, HdcdDetection,
};
use uvrip_audio_dsp::loudness::{album_dr_score, format_dr_report};
use uvrip_audio_dsp::pre_emphasis::deemphasize_pcm16_le_to_pcm24_le;
use uvrip_audio_dsp::wav::WavWriter;
use uvrip_audio_dsp::{AlbumDrEntry, AudioTrackMetrics, PcmFormat, TrackTags};
use uvrip_scsi::{
    CddaC2Mode, CddaReadOptions, CddaSubchannelMode, CddaTransport, CDDA_SECTOR_BYTES,
};

use crate::cue::{format_cue_sheet, CueTrackFile};
use crate::log::format_rip_log;
use crate::pregap::{scan_cdda_disc, CddaDiscScan, ScannedTrack};
use crate::toc::{
    eac_crc32, AccurateRipTrackCrcs, AccurateRipTrackHasher, CtdbParityAccumulator,
    CtdbParityMetadata, BYTES_PER_SECTOR, SAMPLES_PER_SECTOR,
};
use crate::CddaError;

/// Minimum LBA displacement used to flush a drive's audio read-ahead cache.
pub const CACHE_DEFEAT_DISPLACEMENT_LBAS: u32 = 10_000;
/// CD-DA speed presets for `SET CD SPEED (0xBB)` stepdown on errors (1x = 176 KB/s).
const CD_SPEED_8X_KBPS: u16 = 1411;
const CD_SPEED_4X_KBPS: u16 = 706;
const CD_SPEED_1X_KBPS: u16 = 176;
const CD_SPEED_MAX_KBPS: u16 = 0xFFFF;

/// Target lossless output container for CD-DA extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CddaOutputFormat {
    #[default]
    Flac,
    Wav,
}

impl CddaOutputFormat {
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Flac => "flac",
            Self::Wav => "wav",
        }
    }

    #[must_use]
    pub const fn codec_label(self) -> &'static str {
        match self {
            Self::Flac => "FLAC",
            Self::Wav => "PCM",
        }
    }
}

/// Configuration for [`rip_cdda_disc`].
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct CddaRipOptions {
    pub output_format: CddaOutputFormat,
    /// Drive read sample offset (signed stereo samples; e.g. `+6`, `+667`, `-472`).
    pub read_offset_samples: i32,
    /// Enable secure multi-pass extraction with cache defeat and per-sector retry recovery.
    pub secure: bool,
    /// Enable opt-in MMC C2 error pointer inspection (`READ CD` `+294` bytes/sector).
    pub use_c2: bool,
    /// Maximum additional retry reads per mismatched/C2-flagged sector in secure mode.
    pub max_retries: u32,
    /// Emit an additional 24-bit de-emphasized copy when pre-emphasis is detected.
    pub deemphasize: bool,
    /// Emit an additional 24-bit HDCD-decoded copy when HDCD packets are detected.
    pub decode_hdcd: bool,
    /// Write a standard archival `.cue` sheet (defaults to `true` for CD-DA).
    pub write_cue: bool,
    /// Write a structured archival `.log` extraction report (defaults to `true`).
    pub write_log: bool,
    /// Write an archival `dr.txt` dynamic range report (defaults to `true`).
    pub write_dr_report: bool,
    /// Extract non-silent HTOA to `00 - HTOA.<ext>` when ripping the full disc.
    pub extract_htoa: bool,
    /// Optional 1-based single track number (`None` extracts all audio tracks on the disc).
    pub selected_track: Option<u8>,
    /// Optional album title override (takes precedence over CD-Text).
    pub album_title: Option<String>,
    /// Optional artist override (takes precedence over CD-Text).
    pub artist: Option<String>,
    /// Engine version recorded in `.cue` and `.log` metadata.
    pub uvrip_version: String,
}

impl Default for CddaRipOptions {
    fn default() -> Self {
        Self {
            output_format: CddaOutputFormat::Flac,
            read_offset_samples: 0,
            secure: false,
            use_c2: false,
            max_retries: 8,
            deemphasize: false,
            decode_hdcd: false,
            write_cue: true,
            write_log: true,
            write_dr_report: true,
            extract_htoa: true,
            selected_track: None,
            album_title: None,
            artist: None,
            uvrip_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Progress update emitted during CD-DA extraction.
#[derive(Debug, Clone)]
pub struct CddaRipProgress {
    pub phase: String,
    pub sectors_done: u64,
    pub total_sectors: u64,
    pub bytes_done: u64,
    pub total_bytes: u64,
}

/// Per-track archival extraction result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RippedCddaTrack {
    pub track_number: u8,
    pub title: String,
    /// Untouched bit-exact 16-bit / 44.1 kHz archival output file.
    pub archival_path: PathBuf,
    /// Optional 24-bit / 44.1 kHz de-emphasized companion file (when `--deemphasize` + pre-emphasis).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deemphasized_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deemphasized_metrics: Option<AudioTrackMetrics>,
    /// Optional 24-bit / 44.1 kHz HDCD-decoded companion file (when `--decode-hdcd` + HDCD).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hdcd_decoded_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hdcd_decoded_metrics: Option<AudioTrackMetrics>,
    pub metrics: AudioTrackMetrics,
    pub copy_crc32: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_crc32: Option<u32>,
    pub accuraterip: AccurateRipTrackCrcs,
    pub pre_emphasis: bool,
    pub hdcd: HdcdDetection,
    pub retries_performed: u32,
    pub c2_error_sectors: u32,
    pub suspicious_sectors: u32,
}

/// Complete summary returned by [`rip_cdda_disc`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct CddaRipSummary {
    pub output_dir: PathBuf,
    pub output_format: CddaOutputFormat,
    pub scan: CddaDiscScan,
    pub album_title: Option<String>,
    pub artist: Option<String>,
    pub secure_mode: bool,
    pub c2_enabled: bool,
    pub read_offset_samples: i32,
    pub cache_defeated: bool,
    pub overread_leadin_supported: Option<bool>,
    pub overread_leadout_supported: Option<bool>,
    pub tracks: Vec<RippedCddaTrack>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htoa_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htoa_metrics: Option<AudioTrackMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cue_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dr_report_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album_dr_score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctdb_parity: Option<CtdbParityMetadata>,
}

struct ReadSessionState {
    audio_leadout_lba: u32,
    secure: bool,
    use_c2: bool,
    max_retries: u32,
    overread_leadin: Option<bool>,
    overread_leadout: Option<bool>,
    speed_step_level: u8,
    cache_defeated: bool,
}

impl ReadSessionState {
    const fn new(audio_leadout_lba: u32, options: &CddaRipOptions) -> Self {
        let max_retries = if options.max_retries == 0 {
            1
        } else {
            options.max_retries
        };
        Self {
            audio_leadout_lba,
            secure: options.secure,
            use_c2: options.use_c2,
            max_retries,
            overread_leadin: None,
            overread_leadout: None,
            speed_step_level: 0,
            cache_defeated: false,
        }
    }

    const fn read_options(&self) -> CddaReadOptions {
        CddaReadOptions {
            expected_sector_type: uvrip_scsi::cdda::READ_CD_EXPECTED_CDDA,
            include_main_channel: true,
            c2: if self.use_c2 {
                CddaC2Mode::ErrorFlags
            } else {
                CddaC2Mode::None
            },
            subchannel: CddaSubchannelMode::None,
        }
    }

    fn displacement_lba(&self, current_lba: i32) -> u32 {
        let max_valid = self.audio_leadout_lba.saturating_sub(1);
        let cur = u32::try_from(current_lba.max(0))
            .unwrap_or(0)
            .min(max_valid);
        if cur.saturating_add(CACHE_DEFEAT_DISPLACEMENT_LBAS) <= max_valid {
            cur + CACHE_DEFEAT_DISPLACEMENT_LBAS
        } else if cur >= CACHE_DEFEAT_DISPLACEMENT_LBAS {
            cur - CACHE_DEFEAT_DISPLACEMENT_LBAS
        } else if max_valid.saturating_sub(cur) >= cur {
            max_valid
        } else {
            0
        }
    }

    fn step_down_speed<T: CddaTransport>(&mut self, transport: &mut T) {
        let next_kbps = match self.speed_step_level {
            0 => CD_SPEED_8X_KBPS,
            1 => CD_SPEED_4X_KBPS,
            2 => CD_SPEED_1X_KBPS,
            _ => return,
        };
        self.speed_step_level += 1;
        let _ = transport.set_cd_speed_kbps(next_kbps);
    }

    fn restore_speed<T: CddaTransport>(&mut self, transport: &mut T) {
        if self.speed_step_level > 0 {
            let _ = transport.set_cd_speed_kbps(CD_SPEED_MAX_KBPS);
            self.speed_step_level = 0;
        }
    }
}

struct RangeReadOutcome {
    pcm16_le: Vec<u8>,
    test_crc32: Option<u32>,
    retries_performed: u32,
    c2_error_sectors: u32,
    suspicious_sectors: u32,
}

fn c2_slice_is_clean(c2_sector: Option<&[u8]>) -> bool {
    c2_sector.is_none_or(|bits| bits.iter().all(|&b| b == 0))
}

/// Reads one physical sector, probing Lead-In (`lba < 0`) or Lead-Out (`lba >= audio_leadout_lba`)
/// overread cleanly and falling back to zero-padding if the drive rejects out-of-program LBAs.
fn read_single_raw_sector<T: CddaTransport>(
    transport: &mut T,
    state: &mut ReadSessionState,
    lba: i32,
) -> Result<(Vec<u8>, bool), CddaError> {
    let leadout_i32 = i32::try_from(state.audio_leadout_lba).unwrap_or(i32::MAX);
    if lba < 0 && state.overread_leadin == Some(false) {
        return Ok((vec![0u8; CDDA_SECTOR_BYTES], true));
    }
    if lba >= leadout_i32 && state.overread_leadout == Some(false) {
        return Ok((vec![0u8; CDDA_SECTOR_BYTES], true));
    }

    match transport.read_cd(lba, 1, state.read_options()) {
        Ok(res) if res.sectors_read >= 1 && res.audio.len() >= CDDA_SECTOR_BYTES => {
            if lba < 0 {
                state.overread_leadin = Some(true);
            } else if lba >= leadout_i32 {
                state.overread_leadout = Some(true);
            }
            let c2_clean = c2_slice_is_clean(res.c2.as_deref());
            Ok((res.audio[..CDDA_SECTOR_BYTES].to_vec(), c2_clean))
        }
        Ok(_) | Err(_) if lba < 0 => {
            state.overread_leadin = Some(false);
            Ok((vec![0u8; CDDA_SECTOR_BYTES], true))
        }
        Ok(_) | Err(_) if lba >= leadout_i32 => {
            state.overread_leadout = Some(false);
            Ok((vec![0u8; CDDA_SECTOR_BYTES], true))
        }
        Ok(res) => Err(CddaError::Transport(uvrip_transport::TransportError::Io(
            format!(
                "short READ CD at LBA {lba}: got {} sector(s), {} bytes",
                res.sectors_read,
                res.audio.len()
            ),
        ))),
        Err(err) => Err(CddaError::Transport(err)),
    }
}

fn is_fatal_transport_error(err: &uvrip_transport::TransportError) -> bool {
    err.is_session_reset()
        || err.is_no_medium()
        || matches!(
            err,
            uvrip_transport::TransportError::Cancelled
                | uvrip_transport::TransportError::IdentityChanged
                | uvrip_transport::TransportError::ResetLimitExceeded
        )
}

enum ChunkSector {
    Ok { audio: Vec<u8>, c2_clean: bool },
    ReadError(uvrip_transport::TransportError),
}

enum ChunkReadResult {
    Fast { audio: Vec<u8>, c2_flags: Vec<bool> },
    PerSector(Vec<ChunkSector>),
}

impl ChunkReadResult {
    fn sector(&self, idx: usize) -> Result<(&[u8], bool), &uvrip_transport::TransportError> {
        match self {
            Self::Fast { audio, c2_flags } => {
                let off = idx * BYTES_PER_SECTOR;
                Ok((&audio[off..off + BYTES_PER_SECTOR], c2_flags[idx]))
            }
            Self::PerSector(sectors) => match &sectors[idx] {
                ChunkSector::Ok { audio, c2_clean } => Ok((audio.as_slice(), *c2_clean)),
                ChunkSector::ReadError(err) => Err(err),
            },
        }
    }
}

/// Reads a contiguous raw sector chunk (handling Lead-In/Lead-Out boundary sectors individually
/// so in-range sectors never fail due to an overread boundary).
///
/// In secure mode (`state.secure == true`), a non-fatal SCSI read error (e.g. Medium Error
/// `03/11/00` on one scratched sector inside a multi-sector burst) falls back to sector-by-sector
/// reads and records per-sector errors so only the failing sector(s) enter `recover_sector_secure`.
fn read_raw_chunk<T: CddaTransport>(
    transport: &mut T,
    state: &mut ReadSessionState,
    start_lba: i32,
    count: u32,
) -> Result<ChunkReadResult, CddaError> {
    let leadout_i32 = i32::try_from(state.audio_leadout_lba).unwrap_or(i32::MAX);
    let end_lba = start_lba.saturating_add(i32::try_from(count).unwrap_or(i32::MAX));
    let touches_boundary = start_lba < 0 || end_lba > leadout_i32;

    if !touches_boundary {
        match transport.read_cd(start_lba, count, state.read_options()) {
            Ok(res)
                if res.sectors_read == count
                    && res.audio.len() == count as usize * CDDA_SECTOR_BYTES =>
            {
                let c2_stride = state.read_options().c2.bytes_per_sector();
                let c2_flags = if let (Some(c2_buf), true) = (&res.c2, c2_stride > 0) {
                    c2_buf
                        .chunks_exact(c2_stride)
                        .map(|slice| slice.iter().all(|&b| b == 0))
                        .collect()
                } else {
                    vec![true; count as usize]
                };
                return Ok(ChunkReadResult::Fast {
                    audio: res.audio,
                    c2_flags,
                });
            }
            Err(err) if !state.secure || is_fatal_transport_error(&err) => {
                return Err(CddaError::Transport(err));
            }
            Ok(_) | Err(_) => {
                // Short transfer or non-fatal SCSI read error in secure mode: isolate per sector below.
            }
        }
    }

    let mut sectors = Vec::with_capacity(count as usize);
    for idx in 0..count {
        let lba = start_lba.saturating_add(i32::try_from(idx).unwrap_or(i32::MAX));
        match read_single_raw_sector(transport, state, lba) {
            Ok((audio, c2_clean)) => sectors.push(ChunkSector::Ok { audio, c2_clean }),
            Err(CddaError::Transport(err)) if state.secure && !is_fatal_transport_error(&err) => {
                sectors.push(ChunkSector::ReadError(err));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(ChunkReadResult::PerSector(sectors))
}

fn majority_vote_sector(candidates: &[(Vec<u8>, bool)]) -> Vec<u8> {
    // First prefer the most frequent identical full sector (breaking ties toward C2-clean reads).
    let mut counts: Vec<(&[u8], usize, bool)> = Vec::new();
    for (buf, clean) in candidates {
        if let Some(entry) = counts
            .iter_mut()
            .find(|(slice, _, _)| *slice == buf.as_slice())
        {
            entry.1 += 1;
            entry.2 |= *clean;
        } else {
            counts.push((buf.as_slice(), 1, *clean));
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
    if let Some(&(best, freq, _)) = counts.first() {
        if freq >= 2 {
            return best.to_vec();
        }
    }

    // No two complete sectors agreed: perform per-byte majority vote across C2-clean reads
    // (or all reads if every read flagged C2).
    let clean_only: Vec<&[u8]> = candidates
        .iter()
        .filter(|(_, clean)| *clean)
        .map(|(b, _)| b.as_slice())
        .collect();
    let pool: Vec<&[u8]> = if clean_only.len() >= 2 {
        clean_only
    } else {
        candidates.iter().map(|(b, _)| b.as_slice()).collect()
    };

    let mut out = vec![0u8; CDDA_SECTOR_BYTES];
    for byte_idx in 0..CDDA_SECTOR_BYTES {
        let mut best_val = pool[0][byte_idx];
        let mut best_count = 0usize;
        for &cand in &pool {
            let v = cand[byte_idx];
            let c = pool.iter().filter(|other| other[byte_idx] == v).count();
            if c > best_count {
                best_count = c;
                best_val = v;
            }
        }
        out[byte_idx] = best_val;
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn recover_sector_secure<T: CddaTransport>(
    transport: &mut T,
    state: &mut ReadSessionState,
    lba: i32,
    pass1: Option<(&[u8], bool)>,
    pass2: Option<(&[u8], bool)>,
    mut last_err: Option<uvrip_transport::TransportError>,
    cancel: &AtomicBool,
) -> Result<(Vec<u8>, u32, u32, u32), CddaError> {
    let mut candidates = Vec::with_capacity(2 + state.max_retries as usize);
    if let Some((s1, c1)) = pass1 {
        candidates.push((s1.to_vec(), c1));
    }
    if let Some((s2, c2)) = pass2 {
        candidates.push((s2.to_vec(), c2));
    }
    let mut retries = 0u32;
    let initial_err = pass1.is_none_or(|(_, c)| !c) || pass2.is_none_or(|(_, c)| !c);
    let mut c2_errors = u32::from(initial_err);

    for _ in 0..state.max_retries {
        if cancel.load(Ordering::SeqCst) {
            return Err(CddaError::Cancelled);
        }
        // Step drive speed down progressively across failed retries: 8x -> 4x -> 1x.
        state.step_down_speed(transport);

        let seek_target = state.displacement_lba(lba);
        let _ = transport.seek_lba(seek_target);
        state.cache_defeated = true;

        retries = retries.saturating_add(1);
        match read_single_raw_sector(transport, state, lba) {
            Ok((attempt, clean)) => {
                if !clean {
                    c2_errors = c2_errors.saturating_add(1);
                }
                // Stop early as soon as we obtain two C2-clean byte-identical reads.
                if clean
                    && candidates.iter().any(|(prev, prev_clean)| {
                        *prev_clean && prev.as_slice() == attempt.as_slice()
                    })
                {
                    return Ok((attempt, retries, c2_errors, 0));
                }
                candidates.push((attempt, clean));
            }
            Err(CddaError::Transport(err)) if !is_fatal_transport_error(&err) => {
                last_err = Some(err);
                c2_errors = c2_errors.saturating_add(1);
            }
            Err(err) => return Err(err),
        }
    }

    if candidates.is_empty() {
        return Err(CddaError::Transport(last_err.unwrap_or_else(|| {
            uvrip_transport::TransportError::Io(format!(
                "unrecoverable CD-DA read error at LBA {lba} after {retries} retry attempts"
            ))
        })));
    }

    let voted = majority_vote_sector(&candidates);
    Ok((voted, retries, c2_errors, 1))
}

fn append_burst_chunk(
    pass1: ChunkReadResult,
    raw_verified: &mut Vec<u8>,
    c2_errors_total: &mut u32,
) -> Result<(), CddaError> {
    match pass1 {
        ChunkReadResult::Fast { audio, c2_flags } => {
            for clean in c2_flags {
                if !clean {
                    *c2_errors_total = c2_errors_total.saturating_add(1);
                }
            }
            raw_verified.extend_from_slice(&audio);
        }
        ChunkReadResult::PerSector(sectors) => {
            for sec in sectors {
                match sec {
                    ChunkSector::Ok { audio, c2_clean } => {
                        if !c2_clean {
                            *c2_errors_total = c2_errors_total.saturating_add(1);
                        }
                        raw_verified.extend_from_slice(&audio);
                    }
                    ChunkSector::ReadError(err) => return Err(CddaError::Transport(err)),
                }
            }
        }
    }
    Ok(())
}

/// Reads an offset-corrected logical sector span `[start_lba .. end_lba)` into exact
/// 16-bit LE stereo PCM bytes (`(end_lba - start_lba) * 2352` bytes).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn read_offset_corrected_span<T: CddaTransport>(
    transport: &mut T,
    state: &mut ReadSessionState,
    start_lba: u32,
    end_lba: u32,
    read_offset_samples: i32,
    cancel: &AtomicBool,
    sectors_done_acc: &mut u64,
    total_disc_sectors: u64,
    phase_label: &str,
    on_progress: &mut dyn FnMut(CddaRipProgress) -> Result<(), CddaError>,
) -> Result<RangeReadOutcome, CddaError> {
    let logical_sectors = end_lba.saturating_sub(start_lba);
    if logical_sectors == 0 {
        return Ok(RangeReadOutcome {
            pcm16_le: Vec::new(),
            test_crc32: None,
            retries_performed: 0,
            c2_error_sectors: 0,
            suspicious_sectors: 0,
        });
    }

    let start_sample = i64::from(start_lba) * i64::from(SAMPLES_PER_SECTOR);
    let end_sample = i64::from(end_lba) * i64::from(SAMPLES_PER_SECTOR);
    let raw_start_sample = start_sample + i64::from(read_offset_samples);
    let raw_end_sample = end_sample + i64::from(read_offset_samples);

    let raw_first_lba =
        i32::try_from(raw_start_sample.div_euclid(i64::from(SAMPLES_PER_SECTOR))).unwrap_or(0);
    let raw_last_lba_incl =
        i32::try_from((raw_end_sample - 1).div_euclid(i64::from(SAMPLES_PER_SECTOR))).unwrap_or(0);
    let raw_sector_count = u32::try_from(
        i64::from(raw_last_lba_incl)
            .saturating_sub(i64::from(raw_first_lba))
            .saturating_add(1),
    )
    .unwrap_or(0);
    let lead_skip_bytes = (raw_start_sample.rem_euclid(i64::from(SAMPLES_PER_SECTOR)) as usize) * 4;
    let target_bytes = logical_sectors as usize * BYTES_PER_SECTOR;

    let mut raw_verified = Vec::with_capacity(raw_sector_count as usize * BYTES_PER_SECTOR);
    let mut raw_pass2 = state
        .secure
        .then(|| Vec::with_capacity(raw_sector_count as usize * BYTES_PER_SECTOR));
    let mut retries_total = 0u32;
    let mut c2_errors_total = 0u32;
    let mut suspicious_total = 0u32;

    let max_chunk = transport.max_read_sectors().max(1);
    let mut offset_sec = 0u32;
    while offset_sec < raw_sector_count {
        if cancel.load(Ordering::SeqCst) {
            return Err(CddaError::Cancelled);
        }
        let chunk_len = (raw_sector_count - offset_sec).min(max_chunk);
        let chunk_lba = raw_first_lba.saturating_add(i32::try_from(offset_sec).unwrap_or(0));

        let pass1 = read_raw_chunk(transport, state, chunk_lba, chunk_len)?;

        if state.secure {
            // Defeat drive audio cache before Pass 2 with >= 10,000 LBA displacement seek.
            let seek_target = state.displacement_lba(chunk_lba);
            let _ = transport.seek_lba(seek_target);
            state.cache_defeated = true;

            let pass2 = read_raw_chunk(transport, state, chunk_lba, chunk_len)?;

            for s in 0..chunk_len as usize {
                let r1 = pass1.sector(s);
                let r2 = pass2.sector(s);

                if let (Ok((s1, true)), Ok((s2, true))) = (r1, r2) {
                    if s1 == s2 {
                        raw_verified.extend_from_slice(s1);
                        if let Some(p2) = &mut raw_pass2 {
                            p2.extend_from_slice(s2);
                        }
                        continue;
                    }
                }

                let p1 = r1.ok();
                let p2 = r2.ok();
                let last_err = r2.err().or_else(|| r1.err()).cloned();
                let sec_lba = chunk_lba.saturating_add(i32::try_from(s).unwrap_or(0));
                let (recovered, r, c2e, susp) =
                    recover_sector_secure(transport, state, sec_lba, p1, p2, last_err, cancel)?;
                retries_total = retries_total.saturating_add(r);
                c2_errors_total = c2_errors_total.saturating_add(c2e);
                suspicious_total = suspicious_total.saturating_add(susp);
                raw_verified.extend_from_slice(&recovered);
                if let Some(p2_buf) = &mut raw_pass2 {
                    if let Some((s2, _)) = p2 {
                        p2_buf.extend_from_slice(s2);
                    } else {
                        p2_buf.extend_from_slice(&recovered);
                    }
                }
            }
        } else {
            append_burst_chunk(pass1, &mut raw_verified, &mut c2_errors_total)?;
        }

        offset_sec += chunk_len;
        let logical_progress_delta = u64::from(chunk_len);
        *sectors_done_acc = (*sectors_done_acc + logical_progress_delta).min(total_disc_sectors);
        on_progress(CddaRipProgress {
            phase: phase_label.to_owned(),
            sectors_done: *sectors_done_acc,
            total_sectors: total_disc_sectors,
            bytes_done: *sectors_done_acc * BYTES_PER_SECTOR as u64,
            total_bytes: total_disc_sectors * BYTES_PER_SECTOR as u64,
        })?;
    }

    let pcm16_le = raw_verified[lead_skip_bytes..lead_skip_bytes + target_bytes].to_vec();
    let test_crc32 =
        raw_pass2.map(|p2| eac_crc32(&p2[lead_skip_bytes..lead_skip_bytes + target_bytes]));

    Ok(RangeReadOutcome {
        pcm16_le,
        test_crc32,
        retries_performed: retries_total,
        c2_error_sectors: c2_errors_total,
        suspicious_sectors: suspicious_total,
    })
}

fn partial_path_for(dest: &Path) -> PathBuf {
    let mut os = OsString::from(dest.as_os_str());
    os.push(".partial");
    PathBuf::from(os)
}

fn write_text_atomic(dest: &Path, contents: &str) -> Result<(), CddaError> {
    let partial = partial_path_for(dest);
    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&partial)?;
        f.write_all(contents.as_bytes())?;
        f.flush()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&partial);
        return Err(CddaError::Io(err));
    }
    if let Err(err) = fs::rename(&partial, dest) {
        let _ = fs::remove_file(&partial);
        return Err(CddaError::Io(err));
    }
    Ok(())
}

fn write_pcm_file_atomic(
    dest: &Path,
    format: CddaOutputFormat,
    pcm_format: PcmFormat,
    pcm_le: &[u8],
    tags: TrackTags,
) -> Result<AudioTrackMetrics, CddaError> {
    let partial = partial_path_for(dest);
    let result = (|| -> Result<AudioTrackMetrics, CddaError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&partial)?;
        let writer = BufWriter::with_capacity(256 * 1024, file);
        let metrics = match format {
            CddaOutputFormat::Flac => {
                let mut enc = FlacWriter::new(writer, pcm_format, tags)?;
                enc.write_pcm_le(pcm_le)?;
                let (mut w, metrics) = enc.finish()?;
                w.flush()?;
                metrics
            }
            CddaOutputFormat::Wav => {
                let mut enc = WavWriter::new(writer, pcm_format, tags)?;
                enc.write_pcm_le(pcm_le)?;
                let (mut w, metrics) = enc.finish()?;
                w.flush()?;
                metrics
            }
        };
        Ok(metrics)
    })();

    match result {
        Ok(metrics) => {
            if let Err(err) = fs::rename(&partial, dest) {
                let _ = fs::remove_file(&partial);
                return Err(CddaError::Io(err));
            }
            Ok(metrics)
        }
        Err(err) => {
            let _ = fs::remove_file(&partial);
            Err(err)
        }
    }
}

fn sanitize_filename_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if matches!(
            ch,
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0'
        ) || ch.is_control()
        {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim().trim_matches('.');
    if trimmed.is_empty() {
        "Track".to_owned()
    } else {
        trimmed.chars().take(96).collect()
    }
}

fn build_track_filename(track_number: u8, title: &str, suffix: Option<&str>, ext: &str) -> String {
    let safe = sanitize_filename_component(title);
    match suffix {
        Some(tag) => format!("{track_number:02} - {safe} [{tag}].{ext}"),
        None => format!("{track_number:02} - {safe}.{ext}"),
    }
}

fn track_title_or_default(track: &ScannedTrack) -> String {
    track
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("Track {:02}", track.number), str::to_owned)
}

/// Scans and rips a Red Book CD-DA disc from `transport` into `output_dir`.
///
/// Always preserves untouched bit-exact 16-bit / 44.1 kHz archival files (with `PRE_EMPHASIS=1`
/// and `HDCD=1` Vorbis Comments, DR14, EBU R128, and offline AccurateRip/CTDB/MusicBrainz tags),
/// optionally emitting companion 24-bit de-emphasized (`--deemphasize`) and/or 24-bit HDCD-decoded
/// (`--decode-hdcd`) copies alongside standard `.cue`, archival `.log`, and `dr.txt` reports.
#[allow(clippy::too_many_lines)]
pub fn rip_cdda_disc<T: CddaTransport>(
    transport: &mut T,
    output_dir: &Path,
    options: &CddaRipOptions,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(CddaRipProgress) -> Result<(), CddaError>,
) -> Result<CddaRipSummary, CddaError> {
    if cancel.load(Ordering::SeqCst) {
        return Err(CddaError::Cancelled);
    }

    let scan = scan_cdda_disc(transport)?;
    if scan.tracks.is_empty() {
        return Err(CddaError::NoAudioTracks);
    }

    let target_tracks: Vec<&ScannedTrack> = if let Some(track_no) = options.selected_track {
        let found = scan
            .tracks
            .iter()
            .find(|t| t.number == track_no)
            .ok_or(CddaError::TrackNotFound(track_no))?;
        vec![found]
    } else {
        scan.tracks.iter().collect()
    };

    let full_disc_rip = options.selected_track.is_none();
    let extract_htoa = full_disc_rip && options.extract_htoa && scan.has_htoa_audio();
    let htoa_sectors = if extract_htoa {
        scan.htoa.as_ref().map_or(0, |h| h.sectors)
    } else {
        0
    };

    let total_sectors: u64 = u64::from(htoa_sectors)
        + target_tracks
            .iter()
            .map(|t| u64::from(t.length_sectors))
            .sum::<u64>();

    fs::create_dir_all(output_dir)?;

    let album_title = options
        .album_title
        .clone()
        .or_else(|| scan.cd_text.album_title.clone());
    let artist = options
        .artist
        .clone()
        .or_else(|| scan.cd_text.album_performer.clone());

    let mut state = ReadSessionState::new(scan.toc.audio_leadout_lba, options);
    let mut sectors_done = 0u64;

    on_progress(CddaRipProgress {
        phase: "Reading Red Book CD-DA".to_owned(),
        sectors_done: 0,
        total_sectors,
        bytes_done: 0,
        total_bytes: total_sectors * BYTES_PER_SECTOR as u64,
    })?;

    let pcm16_format = PcmFormat::new(44_100, 2, 16);
    let pcm24_format = PcmFormat::new(44_100, 2, 24);
    let ext = options.output_format.extension();

    // Run HTOA + all audio track reads inside a closure so `state.restore_speed(transport)`
    // is ALWAYS executed on normal completion, mid-track cancellation, or I/O error.
    let mut htoa_path = None;
    let mut htoa_metrics = None;
    let mut htoa_filename = None;
    let total_disc_audio_samples: u64 = scan
        .tracks
        .iter()
        .map(|t| u64::from(t.length_sectors) * u64::from(SAMPLES_PER_SECTOR))
        .sum();
    let mut ctdb_acc = full_disc_rip.then(|| CtdbParityAccumulator::new(total_disc_audio_samples));

    let first_audio_no = scan.toc.first_audio_track;
    let last_audio_no = scan.toc.last_audio_track;
    let total_track_count = u32::try_from(scan.tracks.len()).unwrap_or(0);

    let mut ripped_tracks = Vec::with_capacity(target_tracks.len());
    let mut cue_track_files = Vec::with_capacity(target_tracks.len());
    let mut dr_entries = Vec::with_capacity(target_tracks.len());

    let extract_result = (|| -> Result<(), CddaError> {
        if extract_htoa {
            if let Some(htoa) = &scan.htoa {
                let outcome = read_offset_corrected_span(
                    transport,
                    &mut state,
                    htoa.start_lba,
                    htoa.end_lba,
                    options.read_offset_samples,
                    cancel,
                    &mut sectors_done,
                    total_sectors,
                    "Extracting Hidden Track One Audio (HTOA)",
                    &mut on_progress,
                )?;
                let name = format!("00 - HTOA.{ext}");
                let dest = output_dir.join(&name);
                let tags = TrackTags {
                    title: Some("Hidden Track One Audio (HTOA)".to_owned()),
                    album: album_title.clone(),
                    artist: artist.clone(),
                    album_artist: artist.clone(),
                    track_number: Some(0),
                    track_total: Some(total_track_count),
                    ..TrackTags::default()
                };
                let metrics = write_pcm_file_atomic(
                    &dest,
                    options.output_format,
                    pcm16_format,
                    &outcome.pcm16_le,
                    tags,
                )?;
                htoa_filename = Some(name);
                htoa_path = Some(dest);
                htoa_metrics = Some(metrics);
            }
        }

        for track in target_tracks {
            if cancel.load(Ordering::SeqCst) {
                return Err(CddaError::Cancelled);
            }
            let title = track_title_or_default(track);
            let phase = format!("Ripping CD-DA Track {:02}: {title}", track.number);

            let outcome = read_offset_corrected_span(
                transport,
                &mut state,
                track.index01_lba,
                track.end_lba,
                options.read_offset_samples,
                cancel,
                &mut sectors_done,
                total_sectors,
                &phase,
                &mut on_progress,
            )?;

            let copy_crc32 = eac_crc32(&outcome.pcm16_le);
            let track_samples = (outcome.pcm16_le.len() / 4) as u64;
            let mut ar_hasher = AccurateRipTrackHasher::new(
                track.number == first_audio_no,
                track.number == last_audio_no,
                track_samples,
            );
            ar_hasher.update_pcm16_le(&outcome.pcm16_le);
            let accuraterip = ar_hasher.finish();

            if let Some(acc) = &mut ctdb_acc {
                acc.update_pcm16_le(&outcome.pcm16_le);
            }

            let hdcd = detect_hdcd_pcm16_le(&outcome.pcm16_le)?;

            let mut extra = BTreeMap::new();
            extra.insert(
                "MUSICBRAINZ_DISCID".to_owned(),
                scan.disc_ids.musicbrainz_discid.clone(),
            );
            extra.insert("CTDB_TOCID".to_owned(), scan.disc_ids.ctdb_tocid.clone());
            extra.insert(
                "ACCURATERIP_V1".to_owned(),
                format!("{:08X}", accuraterip.v1),
            );
            extra.insert(
                "ACCURATERIP_V2".to_owned(),
                format!("{:08X}", accuraterip.v2),
            );
            if let Some(mcn) = &scan.mcn {
                extra.insert("CATALOGNUMBER".to_owned(), mcn.clone());
            }

            let track_artist = track.performer.clone().or_else(|| artist.clone());
            let archival_tags = TrackTags {
                title: Some(title.clone()),
                album: album_title.clone(),
                artist: track_artist.clone(),
                album_artist: artist.clone(),
                track_number: Some(u32::from(track.number)),
                track_total: Some(total_track_count),
                isrc: track.isrc.clone(),
                pre_emphasis: track.pre_emphasis,
                hdcd: hdcd.detected,
                extra: extra.clone(),
                ..TrackTags::default()
            };

            let archival_filename = build_track_filename(track.number, &title, None, ext);
            let archival_path = output_dir.join(&archival_filename);
            let archival_metrics = write_pcm_file_atomic(
                &archival_path,
                options.output_format,
                pcm16_format,
                &outcome.pcm16_le,
                archival_tags,
            )?;

            if let Some(dr14) = &archival_metrics.dr14 {
                dr_entries.push(AlbumDrEntry {
                    track_number: u32::from(track.number),
                    title: title.clone(),
                    duration_ns: archival_metrics.duration_ns,
                    dr14: dr14.clone(),
                    loudness: archival_metrics.loudness.clone(),
                });
            }

            // Optional 24-bit de-emphasized copy (never replaces untouched archival 16-bit file).
            let mut deemphasized_path = None;
            let mut deemphasized_metrics = None;
            if options.deemphasize && track.pre_emphasis {
                let pcm24 = deemphasize_pcm16_le_to_pcm24_le(&outcome.pcm16_le)?;
                let deemph_name =
                    build_track_filename(track.number, &title, Some("De-emphasized 24-bit"), ext);
                let deemph_dest = output_dir.join(deemph_name);
                let mut deemph_extra = extra.clone();
                deemph_extra.insert("DEEMPHASIZED".to_owned(), "1".to_owned());
                let deemph_tags = TrackTags {
                    title: Some(title.clone()),
                    album: album_title.clone(),
                    artist: track_artist.clone(),
                    album_artist: artist.clone(),
                    track_number: Some(u32::from(track.number)),
                    track_total: Some(total_track_count),
                    isrc: track.isrc.clone(),
                    pre_emphasis: false,
                    hdcd: hdcd.detected,
                    extra: deemph_extra,
                    ..TrackTags::default()
                };
                let metrics24 = write_pcm_file_atomic(
                    &deemph_dest,
                    options.output_format,
                    pcm24_format,
                    &pcm24,
                    deemph_tags,
                )?;
                deemphasized_path = Some(deemph_dest);
                deemphasized_metrics = Some(metrics24);
            }

            // Optional 24-bit HDCD-decoded copy (never replaces untouched archival 16-bit file).
            let mut hdcd_decoded_path = None;
            let mut hdcd_decoded_metrics = None;
            if options.decode_hdcd && hdcd.detected {
                let (pcm24, _) = decode_hdcd_pcm16_le_to_pcm24_le(&outcome.pcm16_le)?;
                let hdcd_name =
                    build_track_filename(track.number, &title, Some("HDCD 24-bit"), ext);
                let hdcd_dest = output_dir.join(hdcd_name);
                let mut hdcd_extra = extra;
                hdcd_extra.insert("HDCD_DECODED".to_owned(), "1".to_owned());
                let hdcd_tags = TrackTags {
                    title: Some(title.clone()),
                    album: album_title.clone(),
                    artist: track_artist,
                    album_artist: artist.clone(),
                    track_number: Some(u32::from(track.number)),
                    track_total: Some(total_track_count),
                    isrc: track.isrc.clone(),
                    pre_emphasis: track.pre_emphasis,
                    hdcd: true,
                    extra: hdcd_extra,
                    ..TrackTags::default()
                };
                let metrics24 = write_pcm_file_atomic(
                    &hdcd_dest,
                    options.output_format,
                    pcm24_format,
                    &pcm24,
                    hdcd_tags,
                )?;
                hdcd_decoded_path = Some(hdcd_dest);
                hdcd_decoded_metrics = Some(metrics24);
            }

            cue_track_files.push(CueTrackFile {
                track_number: track.number,
                filename: archival_filename,
                htoa_filename: (track.number == first_audio_no)
                    .then(|| htoa_filename.clone())
                    .flatten(),
            });

            ripped_tracks.push(RippedCddaTrack {
                track_number: track.number,
                title,
                archival_path,
                deemphasized_path,
                deemphasized_metrics,
                hdcd_decoded_path,
                hdcd_decoded_metrics,
                metrics: archival_metrics,
                copy_crc32,
                test_crc32: outcome.test_crc32,
                accuraterip,
                pre_emphasis: track.pre_emphasis,
                hdcd,
                retries_performed: outcome.retries_performed,
                c2_error_sectors: outcome.c2_error_sectors,
                suspicious_sectors: outcome.suspicious_sectors,
            });
        }
        Ok(())
    })();

    state.restore_speed(transport);
    extract_result?;

    let ctdb_parity = ctdb_acc.map(|acc| acc.finish(scan.disc_ids.ctdb_tocid.clone()));
    let album_dr = album_dr_score(&dr_entries);

    let base_stem = album_title
        .as_deref()
        .map(sanitize_filename_component)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "album".to_owned());

    let dr_report_path = if options.write_dr_report && !dr_entries.is_empty() {
        let dr_dest = output_dir.join("dr.txt");
        let report_text = format_dr_report(
            album_title.as_deref().unwrap_or("Untitled Album"),
            &dr_entries,
        );
        write_text_atomic(&dr_dest, &report_text)?;
        Some(dr_dest)
    } else {
        None
    };

    let cue_path = if options.write_cue {
        let cue_dest = output_dir.join(format!("{base_stem}.cue"));
        let cue_text = format_cue_sheet(
            &scan,
            &cue_track_files,
            album_title.as_deref(),
            artist.as_deref(),
            &options.uvrip_version,
        );
        write_text_atomic(&cue_dest, &cue_text)?;
        Some(cue_dest)
    } else {
        None
    };

    let mut summary = CddaRipSummary {
        output_dir: output_dir.to_path_buf(),
        output_format: options.output_format,
        scan,
        album_title,
        artist,
        secure_mode: options.secure,
        c2_enabled: options.use_c2,
        read_offset_samples: options.read_offset_samples,
        cache_defeated: state.cache_defeated,
        overread_leadin_supported: state.overread_leadin,
        overread_leadout_supported: state.overread_leadout,
        tracks: ripped_tracks,
        htoa_path,
        htoa_metrics,
        cue_path,
        log_path: None,
        dr_report_path,
        album_dr_score: album_dr,
        ctdb_parity,
    };

    if options.write_log {
        let log_dest = output_dir.join(format!("{base_stem}.log"));
        let log_text = format_rip_log(&summary, &options.uvrip_version);
        write_text_atomic(&log_dest, &log_text)?;
        summary.log_path = Some(log_dest);
    }

    on_progress(CddaRipProgress {
        phase: "CD-DA rip complete".to_owned(),
        sectors_done: total_sectors,
        total_sectors,
        bytes_done: total_sectors * BYTES_PER_SECTOR as u64,
        total_bytes: total_sectors * BYTES_PER_SECTOR as u64,
    })?;

    Ok(summary)
}
