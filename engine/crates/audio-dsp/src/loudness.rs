//! TT-DR (DR14) dynamic range meter and EBU R128 / `ReplayGain` 2.0 loudness analysis.

use std::fmt::Write as _;

use ebur128::{Channel, EbuR128, Mode};

use crate::{AlbumDrEntry, AudioDspError, Dr14Result, LoudnessResult, PcmFormat};

/// Finite dBFS / dBTP floor used for pure digital silence so serialized JSON never emits `null`.
const SILENCE_DBFS: f64 = -144.0;
/// EBU R128 absolute gate floor used when no gating blocks exceed `-70.0` LUFS.
const SILENCE_LUFS: f64 = -70.0;
/// `ReplayGain` 2.0 reference loudness target (`-18.0` LUFS).
const REPLAYGAIN_TARGET_LUFS: f64 = -18.0;
/// Full-scale divisor for 16-bit signed PCM (`2^15`).
const FULL_SCALE_16: f64 = 32_768.0;
/// Full-scale divisor for 20-bit (left-aligned in 24-bit) and 24-bit signed PCM (`2^23`).
const FULL_SCALE_24: f64 = 8_388_608.0;

/// Converts a linear magnitude to decibels relative to full scale, returning
/// `SILENCE_DBFS` for zero or non-positive magnitudes.
#[inline]
fn linear_to_dbfs(magnitude: f64) -> f64 {
    if magnitude > 0.0 && magnitude.is_finite() {
        20.0 * magnitude.log10()
    } else {
        SILENCE_DBFS
    }
}

/// Validates PCM sample format parameters and returns `(bytes_per_sample, frame_bytes)`.
fn validate_pcm_chunk(
    channels: u8,
    bits_per_sample: u8,
    pcm_le: &[u8],
) -> Result<(usize, usize), AudioDspError> {
    if channels == 0 || channels > 8 {
        return Err(AudioDspError::InvalidFormat(format!(
            "unsupported channel count {channels}"
        )));
    }
    let bytes_per_sample = match bits_per_sample {
        16 => 2usize,
        20 | 24 => 3usize,
        _ => {
            return Err(AudioDspError::InvalidFormat(format!(
                "unsupported bit depth {bits_per_sample} (expected 16, 20, or 24)"
            )));
        }
    };
    let frame_bytes = usize::from(channels) * bytes_per_sample;
    if !pcm_le.len().is_multiple_of(frame_bytes) {
        return Err(AudioDspError::InvalidFormat(format!(
            "PCM byte length {} is not aligned to {frame_bytes}-byte sample frame",
            pcm_le.len()
        )));
    }
    Ok((bytes_per_sample, frame_bytes))
}

/// Decodes one 16-bit or 3-byte (20/24-bit) little-endian signed PCM sample normalized to `[-1.0, 1.0]`.
///
/// Blu-ray 20-bit LPCM is stored left-aligned in 24-bit signed little-endian words (matching
/// `WAVEFORMATEXTENSIBLE`), so both 20-bit and 24-bit 3-byte samples normalize against `2^23`.
#[inline]
fn decode_sample_f64(sample_bytes: &[u8]) -> f64 {
    match sample_bytes {
        [b0, b1] => f64::from(i16::from_le_bytes([*b0, *b1])) / FULL_SCALE_16,
        [b0, b1, b2] => {
            let signed = i32::from_le_bytes([0, *b0, *b1, *b2]) >> 8;
            f64::from(signed) / FULL_SCALE_24
        }
        _ => 0.0,
    }
}

/// TT-DR (DR14) dynamic range meter accumulating non-overlapping 3-second blocks.
pub struct Dr14Meter {
    sample_rate_hz: u32,
    channels: usize,
    block_frames: usize,
    cur_frames: usize,
    cur_sum_sq: Vec<f64>,
    cur_peak: Vec<f64>,
    /// Completed block mean-square (`mean(x^2)`, without the `+3 dB` factor) per channel.
    block_mean_sq: Vec<Vec<f64>>,
    /// Completed block peak (`max |x|`) per channel.
    block_peaks: Vec<Vec<f64>>,
    blocks_analyzed: usize,
}

impl Dr14Meter {
    #[must_use]
    pub fn new(sample_rate_hz: u32, channels: u8) -> Self {
        let ch = usize::from(channels);
        let block_frames = (sample_rate_hz as usize).saturating_mul(3);
        Self {
            sample_rate_hz,
            channels: ch,
            block_frames,
            cur_frames: 0,
            cur_sum_sq: vec![0.0; ch],
            cur_peak: vec![0.0; ch],
            block_mean_sq: vec![Vec::new(); ch],
            block_peaks: vec![Vec::new(); ch],
            blocks_analyzed: 0,
        }
    }

    pub fn feed_pcm_le(&mut self, bits_per_sample: u8, pcm_le: &[u8]) -> Result<(), AudioDspError> {
        if self.sample_rate_hz == 0 || self.block_frames == 0 {
            return Err(AudioDspError::InvalidFormat(
                "DR14 meter requires non-zero sample rate".to_owned(),
            ));
        }
        let channels_u8 = u8::try_from(self.channels)
            .map_err(|_| AudioDspError::InvalidFormat("invalid channel count".to_owned()))?;
        let (bytes_per_sample, frame_bytes) =
            validate_pcm_chunk(channels_u8, bits_per_sample, pcm_le)?;
        if pcm_le.is_empty() {
            return Ok(());
        }

        for frame in pcm_le.chunks_exact(frame_bytes) {
            for (ch, sample_bytes) in frame.chunks_exact(bytes_per_sample).enumerate() {
                let x = decode_sample_f64(sample_bytes);
                let abs_x = x.abs();
                self.cur_sum_sq[ch] += x * x;
                if abs_x > self.cur_peak[ch] {
                    self.cur_peak[ch] = abs_x;
                }
            }
            self.cur_frames += 1;
            if self.cur_frames == self.block_frames {
                self.flush_current_block();
            }
        }

        Ok(())
    }

    fn flush_current_block(&mut self) {
        if self.cur_frames == 0 {
            return;
        }
        let inv_frames = 1.0 / (self.cur_frames as f64);
        for ch in 0..self.channels {
            self.block_mean_sq[ch].push(self.cur_sum_sq[ch] * inv_frames);
            self.block_peaks[ch].push(self.cur_peak[ch]);
            self.cur_sum_sq[ch] = 0.0;
            self.cur_peak[ch] = 0.0;
        }
        self.cur_frames = 0;
        self.blocks_analyzed += 1;
    }

    #[must_use]
    pub fn finish(mut self) -> Option<Dr14Result> {
        if self.channels == 0 {
            return None;
        }
        // Standard TT-DR discards a trailing partial block (< 3s) once at least
        // one full 3s block exists; for tracks shorter than 3s, analyze the full track.
        if self.blocks_analyzed == 0 {
            if self.cur_frames == 0 {
                return None;
            }
            self.flush_current_block();
        }

        let n = self.blocks_analyzed;
        let top_count = (n.saturating_mul(2).saturating_add(5) / 10).clamp(1, n);

        let mut channel_dr = Vec::with_capacity(self.channels);
        let mut overall_max_peak = 0.0f64;
        let mut total_mean_sq = 0.0f64;
        let mut active_dr_sum = 0.0f64;
        let mut active_channels = 0usize;

        for ch in 0..self.channels {
            // Standard TT-DR per-block RMS applies +3 dB sine calibration: sqrt(2 * mean(x^2)),
            // so a full-scale sine wave measures DR0.
            let mut rms_blocks: Vec<f64> = self.block_mean_sq[ch]
                .iter()
                .map(|&msq| (2.0 * msq).sqrt())
                .collect();
            rms_blocks.sort_by(|a, b| b.total_cmp(a));

            let rms_top20 = (rms_blocks[..top_count].iter().map(|&r| r * r).sum::<f64>()
                / (top_count as f64))
                .sqrt();

            let mut peak_blocks = self.block_peaks[ch].clone();
            peak_blocks.sort_by(|a, b| b.total_cmp(a));

            if let Some(&max_p) = peak_blocks.first() {
                if max_p > overall_max_peak {
                    overall_max_peak = max_p;
                }
            }
            // Compare top-20% RMS against the 2nd-highest block peak (or the sole peak if N == 1).
            let peak2 = if peak_blocks.len() >= 2 {
                peak_blocks[1]
            } else {
                peak_blocks[0]
            };

            let ch_mean_sq = self.block_mean_sq[ch].iter().sum::<f64>() / (n as f64);
            total_mean_sq += ch_mean_sq;

            if rms_top20 > 0.0 && peak2 > 0.0 {
                let dr = (20.0 * (peak2 / rms_top20).log10()).max(0.0);
                channel_dr.push(dr);
                active_dr_sum += dr;
                active_channels += 1;
            } else {
                channel_dr.push(0.0);
            }
        }

        let dr_exact = if active_channels > 0 {
            active_dr_sum / (active_channels as f64)
        } else {
            0.0
        };
        let dr_score = round_clamped_u8(dr_exact);
        let peak_dbfs = linear_to_dbfs(overall_max_peak);
        let overall_rms = (total_mean_sq / (self.channels as f64)).sqrt();
        let rms_dbfs = linear_to_dbfs(overall_rms);

        Some(Dr14Result {
            dr_score,
            dr_exact,
            peak_dbfs,
            rms_dbfs,
            channel_dr,
            blocks_analyzed: n,
        })
    }
}

/// EBU R128 loudness, LRA, True Peak, and `ReplayGain` 2.0 analyzer.
pub struct LoudnessMeter {
    ebu: EbuR128,
    sample_rate_hz: u32,
    channels: u8,
    total_frames: u64,
    scratch_f64: Vec<f64>,
}

impl LoudnessMeter {
    pub fn new(sample_rate_hz: u32, channels: u8) -> Result<Self, AudioDspError> {
        Self::with_channel_mask(sample_rate_hz, channels, None)
    }

    /// Creates a loudness meter using an explicit Microsoft `WAVEFORMATEXTENSIBLE` speaker
    /// mask (`None` derives the default mask from [`PcmFormat::resolved_channel_mask`]).
    pub fn with_channel_mask(
        sample_rate_hz: u32,
        channels: u8,
        channel_mask: Option<u32>,
    ) -> Result<Self, AudioDspError> {
        if sample_rate_hz == 0 || sample_rate_hz > 384_000 {
            return Err(AudioDspError::InvalidFormat(format!(
                "unsupported sample rate {sample_rate_hz} Hz"
            )));
        }
        if channels == 0 || channels > 8 {
            return Err(AudioDspError::InvalidFormat(format!(
                "unsupported channel count {channels}"
            )));
        }

        let mut ebu = EbuR128::new(
            u32::from(channels),
            sample_rate_hz,
            Mode::I | Mode::LRA | Mode::SAMPLE_PEAK | Mode::TRUE_PEAK,
        )
        .map_err(|err| AudioDspError::Loudness(format!("failed to initialize EBU R128: {err}")))?;

        let resolved_mask = channel_mask.unwrap_or_else(|| {
            PcmFormat::new(sample_rate_hz, channels, 24).resolved_channel_mask()
        });
        if let Some(map) = ebur128_channel_map_from_wav_mask(channels, resolved_mask) {
            ebu.set_channel_map(&map)
                .map_err(|err| AudioDspError::Loudness(err.to_string()))?;
        }

        Ok(Self {
            ebu,
            sample_rate_hz,
            channels,
            total_frames: 0,
            scratch_f64: Vec::new(),
        })
    }

    pub fn feed_pcm_le(&mut self, bits_per_sample: u8, pcm_le: &[u8]) -> Result<(), AudioDspError> {
        let (bytes_per_sample, frame_bytes) =
            validate_pcm_chunk(self.channels, bits_per_sample, pcm_le)?;
        if pcm_le.is_empty() {
            return Ok(());
        }

        let frames = pcm_le.len() / frame_bytes;
        let sample_count = frames * usize::from(self.channels);
        self.scratch_f64.clear();
        self.scratch_f64.reserve(sample_count);

        for sample_bytes in pcm_le.chunks_exact(bytes_per_sample) {
            self.scratch_f64.push(decode_sample_f64(sample_bytes));
        }

        self.ebu
            .add_frames_f64(&self.scratch_f64)
            .map_err(|err| AudioDspError::Loudness(format!("EBU R128 feed failed: {err}")))?;
        self.total_frames += frames as u64;
        Ok(())
    }

    /// Computes the current loudness measurement without consuming the meter.
    pub fn current_result(&self) -> Result<LoudnessResult, AudioDspError> {
        if self.total_frames == 0 {
            return Err(AudioDspError::EmptyStream);
        }

        let (sample_peak, max_true_peak) = self.max_peaks()?;
        let mut integrated = self
            .ebu
            .loudness_global()
            .map_err(|err| AudioDspError::Loudness(err.to_string()))?;

        // For short audible clips (< 400 ms) that do not complete a gating block,
        // fall back to the exact clip window duration so synthetic fixtures get a finite LUFS.
        if !integrated.is_finite() && sample_peak > 0.0 {
            let clip_ms = ((self.total_frames.saturating_mul(1000))
                / u64::from(self.sample_rate_hz))
            .clamp(1, 3000) as u32;
            if let Ok(windowed) = self.ebu.loudness_window(clip_ms) {
                if windowed.is_finite() {
                    integrated = windowed;
                }
            }
        }

        let lra = self
            .ebu
            .loudness_range()
            .map_err(|err| AudioDspError::Loudness(err.to_string()))?;
        Ok(build_loudness_result(
            integrated,
            lra,
            sample_peak,
            max_true_peak,
        ))
    }

    pub fn finish(self) -> Result<LoudnessResult, AudioDspError> {
        self.current_result()
    }

    pub fn album_loudness(meters: &[&Self]) -> Result<LoudnessResult, AudioDspError> {
        if meters.is_empty() {
            return Err(AudioDspError::EmptyStream);
        }

        let integrated = EbuR128::loudness_global_multiple(meters.iter().map(|m| &m.ebu))
            .map_err(|err| AudioDspError::Loudness(err.to_string()))?;
        let lra = EbuR128::loudness_range_multiple(meters.iter().map(|m| &m.ebu))
            .map_err(|err| AudioDspError::Loudness(err.to_string()))?;

        let mut max_sample_peak = 0.0f64;
        let mut max_true_peak = 0.0f64;
        let mut any_frames = false;
        for meter in meters {
            if meter.total_frames > 0 {
                any_frames = true;
            }
            let (sp, tp) = meter.max_peaks()?;
            if sp > max_sample_peak {
                max_sample_peak = sp;
            }
            if tp > max_true_peak {
                max_true_peak = tp;
            }
        }

        if !any_frames {
            return Err(AudioDspError::EmptyStream);
        }

        Ok(build_loudness_result(
            integrated,
            lra,
            max_sample_peak,
            max_true_peak,
        ))
    }

    fn max_peaks(&self) -> Result<(f64, f64), AudioDspError> {
        let mut max_sample_peak = 0.0f64;
        let mut max_true_peak = 0.0f64;
        for ch in 0..u32::from(self.channels) {
            let sp = self
                .ebu
                .sample_peak(ch)
                .map_err(|err| AudioDspError::Loudness(err.to_string()))?;
            let tp = self
                .ebu
                .true_peak(ch)
                .map_err(|err| AudioDspError::Loudness(err.to_string()))?;
            if sp > max_sample_peak {
                max_sample_peak = sp;
            }
            if tp > max_true_peak {
                max_true_peak = tp;
            }
        }
        Ok((max_sample_peak, max_true_peak))
    }
}

/// Maps a Microsoft `WAVEFORMATEXTENSIBLE` speaker bitmask (LSB-to-MSB channel order)
/// to ITU-R BS.1770-4 / EBU R128 channel weights.
fn ebur128_channel_map_from_wav_mask(channels: u8, mask: u32) -> Option<Vec<Channel>> {
    if mask == 0 || mask.count_ones() != u32::from(channels) {
        return None;
    }
    // When side surrounds (SL/SR) are present alongside back surrounds (BL/BR) as in 7.0/7.1,
    // ITU-R BS.1770-4 assigns +1.5 dB surround gain to SL/SR (90°) and 0 dB to BL/BR (135°).
    // In 4.0/5.0/5.1/6.1 layouts without SL/SR, WAV BL/BR carry the surround channels (+1.5 dB).
    let has_side_surrounds = (mask & 0x0600) != 0;
    let mut map = Vec::with_capacity(usize::from(channels));
    for bit in 0..32u32 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let ch = match bit {
            0 => Channel::Left,                        // FL
            1 => Channel::Right,                       // FR
            3 => Channel::Unused,                      // LFE (excluded by BS.1770-4)
            4 if has_side_surrounds => Channel::Mp135, // BL in 7.0/7.1
            5 if has_side_surrounds => Channel::Mm135, // BR in 7.0/7.1
            4 | 9 => Channel::LeftSurround,            // BL (no side) or SL (+1.5 dB)
            5 | 10 => Channel::RightSurround,          // BR (no side) or SR (+1.5 dB)
            8 => Channel::Mp180,                       // BC (rear center)
            _ => Channel::Center, // FC (bit 2) and other 0 dB full-range speakers
        };
        map.push(ch);
    }
    Some(map)
}

fn build_loudness_result(
    integrated: f64,
    lra: f64,
    sample_peak: f64,
    max_true_peak: f64,
) -> LoudnessResult {
    let loudness_range_lu = if lra.is_finite() && lra >= 0.0 {
        lra
    } else {
        0.0
    };
    let true_peak_dbtp = linear_to_dbfs(max_true_peak);

    if integrated.is_finite() {
        LoudnessResult {
            integrated_lufs: integrated,
            loudness_range_lu,
            true_peak_dbtp,
            sample_peak,
            replaygain_db: REPLAYGAIN_TARGET_LUFS - integrated,
        }
    } else {
        LoudnessResult {
            integrated_lufs: SILENCE_LUFS,
            loudness_range_lu: 0.0,
            true_peak_dbtp,
            sample_peak,
            replaygain_db: 0.0,
        }
    }
}

#[inline]
fn round_clamped_u8(value: f64) -> u8 {
    let clamped = value.round().clamp(0.0, 255.0);
    #[allow(clippy::cast_sign_loss)]
    {
        clamped as u8
    }
}

/// Computes the official rounded album DR score across tracks (`None` if `entries` is empty).
#[must_use]
pub fn album_dr_score(entries: &[AlbumDrEntry]) -> Option<u8> {
    if entries.is_empty() {
        return None;
    }
    let mean = entries.iter().map(|e| e.dr14.dr_exact).sum::<f64>() / (entries.len() as f64);
    Some(round_clamped_u8(mean))
}

fn format_duration(duration_ns: u64) -> String {
    let total_secs = duration_ns / 1_000_000_000;
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours:02}:{mins:02}:{secs:02}")
    } else {
        format!("{mins:02}:{secs:02}")
    }
}

/// Formats an archival `dr.txt` TT-DR + EBU R128 dynamic range report for an album.
#[must_use]
pub fn format_dr_report(album_title: &str, entries: &[AlbumDrEntry]) -> String {
    let title = if album_title.trim().is_empty() {
        "Untitled Album"
    } else {
        album_title.trim()
    };

    let mut out = String::new();
    let _ = writeln!(
        out,
        "UVRIP Dynamic Range & Loudness Report (TT-DR / EBU R128)"
    );
    let _ = writeln!(out, "Album: {title}");
    let _ = writeln!(
        out,
        "------------------------------------------------------------------------------------------"
    );
    let _ = writeln!(
        out,
        "{:<5}  {:<5}  {:>10}  {:>10}  {:>11}  {:>11}  {:>8}  Title",
        "Track", "DR", "Peak", "RMS", "LUFS", "True Peak", "Duration"
    );
    let _ = writeln!(
        out,
        "------------------------------------------------------------------------------------------"
    );

    for entry in entries {
        let dr_label = format!("DR{}", entry.dr14.dr_score);
        let peak_str = format!("{:+.2} dB", entry.dr14.peak_dbfs);
        let rms_str = format!("{:+.2} dB", entry.dr14.rms_dbfs);
        let (lufs_str, tp_str) = if let Some(l) = &entry.loudness {
            (
                format!("{:+.2} LUFS", l.integrated_lufs),
                format!("{:+.2} dBTP", l.true_peak_dbtp),
            )
        } else {
            ("N/A".to_owned(), "N/A".to_owned())
        };
        let dur_str = format_duration(entry.duration_ns);
        let _ = writeln!(
            out,
            "{:02}     {:<5}  {:>10}  {:>10}  {:>11}  {:>11}  {:>8}  {}",
            entry.track_number, dr_label, peak_str, rms_str, lufs_str, tp_str, dur_str, entry.title
        );
    }

    let _ = writeln!(
        out,
        "------------------------------------------------------------------------------------------"
    );
    let _ = writeln!(out, "Number of tracks: {}", entries.len());
    if let Some(official_dr) = album_dr_score(entries) {
        let _ = writeln!(out, "Official DR value: DR{official_dr}");
    } else {
        let _ = writeln!(out, "Official DR value: N/A");
    }
    out
}
