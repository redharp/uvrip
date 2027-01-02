//! Clean-room pure-Rust polyphase FIR byte-LUT DSD64-to-PCM decimator with
//! Scarlet Book `+6 dB` / `AutoSafe` peak-clipping guard and TPDF dither, plus
//! Sony DSF trailing ID3v2.3 / ID3v2.4 tag builder.

use std::fmt;
use std::io::{Read, Seek, SeekFrom, Write};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::spool::ByteSpool;
use crate::{AudioDspError, TrackTags};

/// Native DSD64 1-bit sample rate (`64 * 44.1 kHz`).
pub const DSD64_SAMPLE_RATE_HZ: u32 = 2_822_400;

/// Standard Scarlet Book balanced DSD silence byte (`0110_1001`, zero DC).
pub const DSD_SILENCE_BYTE: u8 = 0x69;

/// Default `AutoSafe` peak ceiling (`-1.0 dBFS`, linear `~0.89125`).
pub const DEFAULT_AUTOSAFE_CEILING_DBTP: f64 = -1.0;

/// Maximum Scarlet Book PCM gain applied by `AutoSafe` (`+6.0 dB`).
const MAX_SCARLETBOOK_GAIN_DB: f64 = 6.0;

/// Stage-1 symmetric Type-II Kaiser-windowed sinc FIR length in DSD bits.
///
/// 1536 taps = 192 DSD bytes = 96 symmetric byte LUTs (192 KiB in `f64`).
/// With `A = 115 dB` Kaiser attenuation, transition bandwidth is `~13.7 kHz`,
/// delivering `>= 110 dB` stopband attenuation above 60 kHz for all cutoffs.
const STAGE1_TAPS: usize = 1536;
const STAGE1_BYTES: usize = STAGE1_TAPS / 8;
const STAGE1_HALF_BYTES: usize = STAGE1_BYTES / 2;
const KAISER_ATTEN_DB: f64 = 115.0;

/// Stage-2 symmetric Type-II Kaiser-windowed sinc FIR (88.2 kHz -> 44.1 kHz).
///
/// 192 taps (even length, pre/post pad 95 samples) gives exact symmetric midpoint
/// alignment, exact `N / 2` output length, `-117.2 dB` rejection at `23 kHz`, and
/// `-123.7 dB` rejection for `>= 24.1 kHz` (keeping `<= 20 kHz` aliasing below `-123.7 dB`).
const STAGE2_TAPS: usize = 192;
const STAGE2_HALF: usize = STAGE2_TAPS / 2;

/// 24-bit signed full-scale positive maximum (`2^23 - 1`).
const PCM24_MAX_F64: f64 = 8_388_607.0;
/// 24-bit signed full-scale negative minimum (`-2^23`).
const PCM24_MIN_F64: f64 = -8_388_608.0;

/// Input DSD bit ordering within each byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DsdBitOrder {
    /// Earliest time sample in bit 7 (Scarlet Book / DSDIFF).
    #[default]
    MsbFirst,
    /// Earliest time sample in bit 0 (Sony DSF `bits_per_sample == 1`).
    LsbFirst,
}

/// Target PCM sample rate produced by [`DsdToPcmDecimator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DsdPcmRate {
    Rate44100,
    #[default]
    Rate88200,
    Rate176400,
}

impl DsdPcmRate {
    /// Output PCM sample rate in Hz.
    #[must_use]
    pub const fn sample_rate_hz(self) -> u32 {
        match self {
            Self::Rate44100 => 44_100,
            Self::Rate88200 => 88_200,
            Self::Rate176400 => 176_400,
        }
    }

    /// Total decimation factor from DSD64 (`2.8224 MHz`).
    #[must_use]
    pub const fn decimation_factor(self) -> usize {
        match self {
            Self::Rate44100 => 64,
            Self::Rate88200 => 32,
            Self::Rate176400 => 16,
        }
    }

    /// DSD input bytes per channel consumed per output PCM sample.
    #[must_use]
    pub const fn dsd_bytes_per_sample(self) -> usize {
        self.decimation_factor() / 8
    }

    /// Constructs a [`DsdPcmRate`] from a numeric Hz value.
    #[must_use]
    pub const fn from_hz(hz: u32) -> Option<Self> {
        match hz {
            44_100 => Some(Self::Rate44100),
            88_200 => Some(Self::Rate88200),
            176_400 => Some(Self::Rate176400),
            _ => None,
        }
    }
}

impl fmt::Display for DsdPcmRate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.sample_rate_hz())
    }
}

impl FromStr for DsdPcmRate {
    type Err = AudioDspError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        trimmed
            .parse::<u32>()
            .ok()
            .and_then(Self::from_hz)
            .ok_or_else(|| {
                AudioDspError::InvalidFormat(format!(
                    "invalid PCM sample rate '{trimmed}' (expected 44100, 88200, or 176400)"
                ))
            })
    }
}

/// Selectable ultrasonic low-pass cutoff frequency for DSD64 decimation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DsdCutoffKhz {
    Khz24,
    #[default]
    Khz30,
    Khz40,
    Khz50,
}

impl DsdCutoffKhz {
    /// Cutoff frequency in kHz.
    #[must_use]
    pub const fn khz(self) -> u8 {
        match self {
            Self::Khz24 => 24,
            Self::Khz30 => 30,
            Self::Khz40 => 40,
            Self::Khz50 => 50,
        }
    }

    /// Cutoff frequency in Hz.
    #[must_use]
    pub const fn hz(self) -> f64 {
        match self {
            Self::Khz24 => 24_000.0,
            Self::Khz30 => 30_000.0,
            Self::Khz40 => 40_000.0,
            Self::Khz50 => 50_000.0,
        }
    }
}

impl fmt::Display for DsdCutoffKhz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.khz())
    }
}

impl FromStr for DsdCutoffKhz {
    type Err = AudioDspError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim().trim_end_matches("kHz").trim_end_matches("khz");
        match trimmed {
            "24" => Ok(Self::Khz24),
            "30" => Ok(Self::Khz30),
            "40" => Ok(Self::Khz40),
            "50" => Ok(Self::Khz50),
            _ => Err(AudioDspError::InvalidFormat(format!(
                "invalid DSD cutoff '{s}' (expected 24, 30, 40, or 50)"
            ))),
        }
    }
}

/// Gain policy for mapping Scarlet Book 0 dB SACD (50% modulation = `-6.02 dBFS`)
/// into 24-bit linear PCM without unintended clipping.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DsdGainMode {
    /// Unity gain (`0 dB`; 0 dB SACD maps to `-6.02 dBFS`).
    ZeroDb,
    /// Fixed `+3 dB` boost.
    PlusThreeDb,
    /// Fixed `+6 dB` Scarlet Book reference calibration.
    PlusSixDb,
    /// Applies the highest safe gain up to `+6.0 dB` whose peak stays at or below
    /// `ceiling_dbtp` (default `-1.0 dBFS` / linear `~0.891`).
    AutoSafe { ceiling_dbtp: f64 },
}

impl Default for DsdGainMode {
    fn default() -> Self {
        Self::AutoSafe {
            ceiling_dbtp: DEFAULT_AUTOSAFE_CEILING_DBTP,
        }
    }
}

impl DsdGainMode {
    /// Converts `dB` to a linear amplitude multiplier.
    #[must_use]
    pub fn db_to_linear(db: f64) -> f64 {
        10.0f64.powf(db / 20.0)
    }

    /// Resolves the linear gain factor to apply given the unscaled track peak magnitude
    /// `peak_abs` (measured on normalized `[-1.0, 1.0]` decimated samples).
    #[must_use]
    pub fn resolve_linear_gain(self, peak_abs: f64) -> f64 {
        match self {
            Self::ZeroDb => 1.0,
            Self::PlusThreeDb => Self::db_to_linear(3.0),
            Self::PlusSixDb => Self::db_to_linear(MAX_SCARLETBOOK_GAIN_DB),
            Self::AutoSafe { ceiling_dbtp } => {
                let max_gain = Self::db_to_linear(MAX_SCARLETBOOK_GAIN_DB);
                let ceiling_linear = Self::db_to_linear(ceiling_dbtp.min(0.0));
                if !peak_abs.is_finite() || peak_abs <= 0.0 {
                    return max_gain;
                }
                (ceiling_linear / peak_abs).min(max_gain)
            }
        }
    }

    /// Returns `true` when this mode requires scanning the full track peak before quantizing.
    #[must_use]
    pub const fn requires_peak_scan(self) -> bool {
        matches!(self, Self::AutoSafe { .. })
    }
}

impl fmt::Display for DsdGainMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroDb => f.write_str("0"),
            Self::PlusThreeDb => f.write_str("3"),
            Self::PlusSixDb => f.write_str("6"),
            Self::AutoSafe { .. } => f.write_str("auto"),
        }
    }
}

impl FromStr for DsdGainMode {
    type Err = AudioDspError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::default()),
            "0" | "0db" => Ok(Self::ZeroDb),
            "3" | "+3" | "3db" | "+3db" => Ok(Self::PlusThreeDb),
            "6" | "+6" | "6db" | "+6db" => Ok(Self::PlusSixDb),
            _ => Err(AudioDspError::InvalidFormat(format!(
                "invalid DSD gain mode '{s}' (expected auto, 0, 3, or 6)"
            ))),
        }
    }
}

/// Configuration for [`DsdToPcmDecimator`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DsdDecimatorConfig {
    pub output_rate: DsdPcmRate,
    pub cutoff: DsdCutoffKhz,
    pub bit_order: DsdBitOrder,
    pub gain_mode: DsdGainMode,
}

impl Default for DsdDecimatorConfig {
    fn default() -> Self {
        Self {
            output_rate: DsdPcmRate::Rate88200,
            cutoff: DsdCutoffKhz::Khz30,
            bit_order: DsdBitOrder::MsbFirst,
            gain_mode: DsdGainMode::default(),
        }
    }
}

/// Deterministic triangular probability density function (TPDF) dither generator
/// for unbiased 24-bit PCM quantization.
#[derive(Debug, Clone)]
pub struct TpdfDither {
    state: u64,
}

impl Default for TpdfDither {
    fn default() -> Self {
        Self::new(0x5556_5249_505F_4453)
    }
}

impl TpdfDither {
    /// Creates a new deterministic TPDF dither generator with a non-zero seed.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    #[inline]
    fn next_uniform_centered(&mut self) -> f64 {
        // xorshift64*
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        let bits = x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11;
        // Scale 53-bit integer to [-0.5, +0.5).
        (bits as f64) * (1.0 / ((1u64 << 53) as f64)) - 0.5
    }

    /// Returns one TPDF noise sample in `[-1.0, +1.0)` LSB with zero mean.
    #[inline]
    pub fn next_lsb(&mut self) -> f64 {
        self.next_uniform_centered() + self.next_uniform_centered()
    }
}

/// Quantizes interleaved normalized `f64` PCM samples with linear `gain` and TPDF dither
/// into signed 24-bit little-endian PCM bytes (`3` bytes per sample).
pub fn quantize_f64_to_pcm24_le(
    samples: &[f64],
    gain_linear: f64,
    dither: &mut TpdfDither,
    out: &mut Vec<u8>,
) {
    out.reserve(samples.len() * 3);
    for &x in samples {
        let scaled = x * gain_linear * PCM24_MAX_F64 + dither.next_lsb();
        let clamped = scaled.round().clamp(PCM24_MIN_F64, PCM24_MAX_F64) as i32;
        let le = clamped.to_le_bytes();
        out.extend_from_slice(&le[0..3]);
    }
}

/// Zeroth-order modified Bessel function of the first kind `I_0(x)` via power series.
fn bessel_i0(x: f64) -> f64 {
    let half_x = 0.5 * x;
    let mut sum = 1.0f64;
    let mut term = 1.0f64;
    for k in 1..64u32 {
        let ratio = half_x / f64::from(k);
        term *= ratio * ratio;
        sum += term;
        if term <= sum * 1e-16 {
            break;
        }
    }
    sum
}

/// Kaiser shape parameter `beta` for stopband attenuation `atten_db` (`> 50 dB`).
fn kaiser_beta(atten_db: f64) -> f64 {
    if atten_db > 50.0 {
        0.1102 * (atten_db - 8.7)
    } else if atten_db >= 21.0 {
        0.5842 * (atten_db - 21.0).powf(0.4) + 0.07886 * (atten_db - 21.0)
    } else {
        0.0
    }
}

/// Designs a normalized symmetric linear-phase Kaiser-windowed sinc low-pass FIR filter.
fn design_kaiser_lowpass(
    taps: usize,
    cutoff_hz: f64,
    sample_rate_hz: f64,
    atten_db: f64,
) -> Vec<f64> {
    let beta = kaiser_beta(atten_db);
    let inv_i0_beta = 1.0 / bessel_i0(beta);
    let center = (taps - 1) as f64 * 0.5;
    let fc = cutoff_hz / sample_rate_hz;
    let two_pi_fc = 2.0 * std::f64::consts::PI * fc;

    let mut coeffs = Vec::with_capacity(taps);
    let mut sum = 0.0f64;
    for i in 0..taps {
        let n = i as f64 - center;
        let sinc = if n.abs() < 1e-12 {
            2.0 * fc
        } else {
            (two_pi_fc * n).sin() / (std::f64::consts::PI * n)
        };
        let norm = n / center;
        let arg = (1.0 - norm * norm).max(0.0).sqrt();
        let window = bessel_i0(beta * arg) * inv_i0_beta;
        let h = sinc * window;
        coeffs.push(h);
        sum += h;
    }
    let inv_sum = 1.0 / sum;
    for h in &mut coeffs {
        *h *= inv_sum;
    }
    coeffs
}

/// Builds 96 symmetric 256-entry byte lookup tables from the first half of the 1536-tap FIR.
fn build_stage1_lut(coeffs: &[f64], bit_order: DsdBitOrder) -> Vec<[f64; 256]> {
    debug_assert_eq!(coeffs.len(), STAGE1_TAPS);
    let mut tables = Vec::with_capacity(STAGE1_HALF_BYTES);
    for byte_idx in 0..STAGE1_HALF_BYTES {
        let tap_base = byte_idx * 8;
        let mut table = [0.0f64; 256];
        for (byte_val, entry) in table.iter_mut().enumerate() {
            let mut acc = 0.0f64;
            for bit_idx in 0..8usize {
                let shift = match bit_order {
                    DsdBitOrder::MsbFirst => 7 - bit_idx,
                    DsdBitOrder::LsbFirst => bit_idx,
                };
                let bit = (byte_val >> shift) & 1;
                let sign = if bit == 1 { 1.0 } else { -1.0 };
                acc += sign * coeffs[tap_base + bit_idx];
            }
            *entry = acc;
        }
        tables.push(table);
    }
    tables
}

/// Optional Stage-2 `88.2 kHz -> 44.1 kHz` symmetric FIR decimator for 44.1 kHz output.
#[derive(Debug, Clone)]
struct Stage2Decimator {
    coeffs: Vec<f64>,
    buffers: Vec<Vec<f64>>,
}

impl Stage2Decimator {
    fn new(channels: usize, cutoff_hz: f64) -> Self {
        let effective_fc = cutoff_hz.min(20_500.0);
        let coeffs = design_kaiser_lowpass(STAGE2_TAPS, effective_fc, 88_200.0, KAISER_ATTEN_DB);
        // Pre-pad with STAGE2_HALF - 1 zeros so output sample 0 aligns symmetrically
        // with the midpoint of input samples (0, 1), matching total length N/2 exactly.
        let buffers = vec![vec![0.0; STAGE2_HALF - 1]; channels];
        Self { coeffs, buffers }
    }

    fn process_interleaved(&mut self, in_88k: &[f64], out_44k: &mut Vec<f64>) {
        let ch_count = self.buffers.len();
        if in_88k.is_empty() || ch_count == 0 {
            return;
        }
        let frames_in = in_88k.len() / ch_count;
        for buf in &mut self.buffers {
            buf.reserve(frames_in);
        }
        for frame in in_88k.chunks_exact(ch_count) {
            for (ch, &sample) in frame.iter().enumerate() {
                self.buffers[ch].push(sample);
            }
        }
        self.drain_ready(out_44k);
    }

    fn flush(&mut self, out_44k: &mut Vec<f64>) {
        for buf in &mut self.buffers {
            buf.resize(buf.len() + (STAGE2_HALF - 1), 0.0);
        }
        self.drain_ready(out_44k);
    }

    fn drain_ready(&mut self, out_44k: &mut Vec<f64>) {
        let ch_count = self.buffers.len();
        let min_len = self.buffers.iter().map(Vec::len).min().unwrap_or(0);
        if min_len < STAGE2_TAPS {
            return;
        }
        let steps = (min_len - STAGE2_TAPS) / 2 + 1;
        out_44k.reserve(steps * ch_count);
        for step in 0..steps {
            let base = step * 2;
            for buf in &self.buffers {
                let win = &buf[base..base + STAGE2_TAPS];
                let mut acc = 0.0f64;
                for k in 0..STAGE2_HALF {
                    acc += self.coeffs[k] * (win[k] + win[STAGE2_TAPS - 1 - k]);
                }
                out_44k.push(acc);
            }
        }
        let consumed = steps * 2;
        for buf in &mut self.buffers {
            buf.drain(..consumed);
        }
    }
}

/// Clean-room pure-Rust polyphase FIR byte-LUT DSD64 -> PCM decimator.
///
/// Decimates 1-bit DSD64 (`2.8224 MHz`, MSB-first or LSB-first) into 44.1 kHz,
/// 88.2 kHz, or 176.4 kHz linear-phase PCM with selectable ultrasonic cutoff
/// (`24`/`30`/`40`/`50 kHz`), `>= 110 dB` stopband rejection above 60 kHz,
/// Scarlet Book `+6 dB` / `AutoSafe` peak protection, and TPDF 24-bit dither.
#[derive(Debug, Clone)]
pub struct DsdToPcmDecimator {
    channels: usize,
    config: DsdDecimatorConfig,
    stage1_step_bytes: usize,
    silence_byte: u8,
    lut: Vec<[f64; 256]>,
    ch_buffers: Vec<Vec<u8>>,
    stage2: Option<Stage2Decimator>,
    scratch_stage1: Vec<f64>,
    dither: TpdfDither,
}

impl DsdToPcmDecimator {
    /// Creates a new DSD64 -> PCM decimator for `1..=8` channels.
    pub fn new(channels: usize, config: DsdDecimatorConfig) -> Result<Self, AudioDspError> {
        if channels == 0 || channels > 8 {
            return Err(AudioDspError::InvalidFormat(format!(
                "unsupported DSD channel count {channels}"
            )));
        }

        let (stage1_step_bytes, stage1_fc_hz, stage2) = match config.output_rate {
            DsdPcmRate::Rate176400 => (2usize, config.cutoff.hz(), None),
            DsdPcmRate::Rate88200 => (4usize, config.cutoff.hz().min(40_000.0), None),
            DsdPcmRate::Rate44100 => (
                4usize,
                config.cutoff.hz().min(26_000.0),
                Some(Stage2Decimator::new(channels, config.cutoff.hz())),
            ),
        };

        let coeffs = design_kaiser_lowpass(
            STAGE1_TAPS,
            stage1_fc_hz,
            f64::from(DSD64_SAMPLE_RATE_HZ),
            KAISER_ATTEN_DB,
        );
        let lut = build_stage1_lut(&coeffs, config.bit_order);

        let silence_byte = match config.bit_order {
            DsdBitOrder::MsbFirst => DSD_SILENCE_BYTE,
            DsdBitOrder::LsbFirst => DSD_SILENCE_BYTE.reverse_bits(),
        };
        let pre_pad = STAGE1_HALF_BYTES - (stage1_step_bytes / 2);
        let ch_buffers = vec![vec![silence_byte; pre_pad]; channels];

        Ok(Self {
            channels,
            config,
            stage1_step_bytes,
            silence_byte,
            lut,
            ch_buffers,
            stage2,
            scratch_stage1: Vec::new(),
            dither: TpdfDither::default(),
        })
    }

    /// Returns the decimator configuration.
    #[must_use]
    pub const fn config(&self) -> DsdDecimatorConfig {
        self.config
    }

    /// Returns the number of audio channels.
    #[must_use]
    pub const fn channels(&self) -> usize {
        self.channels
    }

    /// Decimates byte-interleaved DSD64 (`[ch0_b0, ch1_b0, ..., ch0_b1, ch1_b1, ...]`)
    /// into interleaved normalized `f64` PCM samples (at `0 dB` unity DSD scale).
    pub fn process_interleaved_to_f64(
        &mut self,
        interleaved_dsd: &[u8],
        out: &mut Vec<f64>,
    ) -> Result<(), AudioDspError> {
        if !interleaved_dsd.len().is_multiple_of(self.channels) {
            return Err(AudioDspError::InvalidFormat(format!(
                "interleaved DSD length {} is not divisible by {} channels",
                interleaved_dsd.len(),
                self.channels
            )));
        }
        if interleaved_dsd.is_empty() {
            return Ok(());
        }
        let bytes_per_ch = interleaved_dsd.len() / self.channels;
        for buf in &mut self.ch_buffers {
            buf.reserve(bytes_per_ch);
        }
        for frame in interleaved_dsd.chunks_exact(self.channels) {
            for (ch, &b) in frame.iter().enumerate() {
                self.ch_buffers[ch].push(b);
            }
        }
        self.drain_stage1(out);
        Ok(())
    }

    /// Decimates planar per-channel DSD64 slices into interleaved normalized `f64` PCM samples.
    pub fn process_planar_to_f64(
        &mut self,
        planar_dsd: &[&[u8]],
        out: &mut Vec<f64>,
    ) -> Result<(), AudioDspError> {
        if planar_dsd.len() != self.channels {
            return Err(AudioDspError::InvalidFormat(format!(
                "expected {} planar DSD channels, got {}",
                self.channels,
                planar_dsd.len()
            )));
        }
        let len = planar_dsd[0].len();
        if planar_dsd.iter().any(|ch| ch.len() != len) {
            return Err(AudioDspError::InvalidFormat(
                "all planar DSD channel slices must have identical lengths".to_owned(),
            ));
        }
        if len == 0 {
            return Ok(());
        }
        for (buf, &src) in self.ch_buffers.iter_mut().zip(planar_dsd.iter()) {
            buf.extend_from_slice(src);
        }
        self.drain_stage1(out);
        Ok(())
    }

    /// Flushes the symmetric FIR delay tails, emitting the remaining interleaved `f64` PCM samples.
    pub fn flush_to_f64(&mut self, out: &mut Vec<f64>) {
        let post_pad = STAGE1_HALF_BYTES - (self.stage1_step_bytes / 2);
        for buf in &mut self.ch_buffers {
            buf.resize(buf.len() + post_pad, self.silence_byte);
        }
        self.drain_stage1(out);
        if let Some(stage2) = &mut self.stage2 {
            stage2.flush(out);
        }
    }

    /// Decimates byte-interleaved DSD64 directly into 24-bit signed LE PCM using fixed gain
    /// (`ZeroDb`, `PlusThreeDb`, `PlusSixDb`; for `AutoSafe` prefer [`DsdToPcm24Pipeline`]).
    pub fn process_interleaved_to_pcm24_le(
        &mut self,
        interleaved_dsd: &[u8],
        out_pcm24_le: &mut Vec<u8>,
    ) -> Result<(), AudioDspError> {
        let mut samples = Vec::new();
        self.process_interleaved_to_f64(interleaved_dsd, &mut samples)?;
        let gain = self.config.gain_mode.resolve_linear_gain(0.0);
        quantize_f64_to_pcm24_le(&samples, gain, &mut self.dither, out_pcm24_le);
        Ok(())
    }

    /// Flushes the filter tails and appends quantized 24-bit signed LE PCM bytes.
    pub fn flush_to_pcm24_le(&mut self, out_pcm24_le: &mut Vec<u8>) {
        let mut samples = Vec::new();
        self.flush_to_f64(&mut samples);
        let gain = self.config.gain_mode.resolve_linear_gain(0.0);
        quantize_f64_to_pcm24_le(&samples, gain, &mut self.dither, out_pcm24_le);
    }

    fn drain_stage1(&mut self, out: &mut Vec<f64>) {
        let min_len = self.ch_buffers.iter().map(Vec::len).min().unwrap_or(0);
        if min_len < STAGE1_BYTES {
            return;
        }
        let step = self.stage1_step_bytes;
        let steps = (min_len - STAGE1_BYTES) / step + 1;

        if self.stage2.is_some() {
            self.scratch_stage1.clear();
            self.scratch_stage1.reserve(steps * self.channels);
            Self::convolve_stage1_into(
                &self.lut,
                &self.ch_buffers,
                step,
                steps,
                &mut self.scratch_stage1,
            );
            if let Some(stage2) = &mut self.stage2 {
                stage2.process_interleaved(&self.scratch_stage1, out);
            }
        } else {
            out.reserve(steps * self.channels);
            Self::convolve_stage1_into(&self.lut, &self.ch_buffers, step, steps, out);
        }

        let consumed = steps * step;
        for buf in &mut self.ch_buffers {
            buf.drain(..consumed);
        }
    }

    fn convolve_stage1_into(
        lut: &[[f64; 256]],
        ch_buffers: &[Vec<u8>],
        step: usize,
        steps: usize,
        out: &mut Vec<f64>,
    ) {
        for s in 0..steps {
            let base = s * step;
            for buf in ch_buffers {
                let win = &buf[base..base + STAGE1_BYTES];
                let mut acc = 0.0f64;
                for (j, tbl) in lut.iter().enumerate() {
                    let b_fwd = win[j];
                    let b_rev = win[STAGE1_BYTES - 1 - j].reverse_bits();
                    acc += tbl[usize::from(b_fwd)] + tbl[usize::from(b_rev)];
                }
                out.push(acc);
            }
        }
    }
}

/// Result summary from finalizing a [`DsdToPcm24Pipeline`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DsdDecimationSummary {
    /// Raw unscaled decimated peak magnitude (`0.0..=1.0`).
    pub raw_peak: f64,
    /// Applied linear gain multiplier.
    pub applied_gain_linear: f64,
    /// Applied gain in dB.
    pub applied_gain_db: f64,
}

/// Bounded-memory DSD64 -> 24-bit PCM pipeline supporting single-pass streaming
/// (`0`/`+3`/`+6 dB`) and spill-backed `AutoSafe` peak-protected gain calibration.
pub struct DsdToPcm24Pipeline {
    decimator: DsdToPcmDecimator,
    spool: Option<ByteSpool>,
    raw_peak: f64,
    scratch_f64: Vec<f64>,
    scratch_bytes: Vec<u8>,
    dither: TpdfDither,
}

impl DsdToPcm24Pipeline {
    /// Creates a new streaming 24-bit PCM pipeline for `channels` channels.
    pub fn new(channels: usize, config: DsdDecimatorConfig) -> Result<Self, AudioDspError> {
        let decimator = DsdToPcmDecimator::new(channels, config)?;
        let spool = config.gain_mode.requires_peak_scan().then(ByteSpool::new);
        Ok(Self {
            decimator,
            spool,
            raw_peak: 0.0,
            scratch_f64: Vec::new(),
            scratch_bytes: Vec::new(),
            dither: TpdfDither::default(),
        })
    }

    /// Feeds byte-interleaved DSD64 data. For fixed gain modes, emits 24-bit PCM
    /// immediately to `sink`; for `AutoSafe`, tracks peak and spools `f32` samples
    /// (spilling to a temporary file above 16 MiB) until [`Self::finish`].
    pub fn push_interleaved<F>(
        &mut self,
        interleaved_dsd: &[u8],
        mut sink: F,
    ) -> Result<(), AudioDspError>
    where
        F: FnMut(&[u8]) -> Result<(), AudioDspError>,
    {
        self.scratch_f64.clear();
        self.decimator
            .process_interleaved_to_f64(interleaved_dsd, &mut self.scratch_f64)?;
        self.consume_decimated(&mut sink)
    }

    /// Flushes filter delay tails, resolves `AutoSafe` gain (if active), quantizes
    /// any spooled samples with TPDF dither into `sink`, and returns peak/gain telemetry.
    pub fn finish<F>(mut self, mut sink: F) -> Result<DsdDecimationSummary, AudioDspError>
    where
        F: FnMut(&[u8]) -> Result<(), AudioDspError>,
    {
        self.scratch_f64.clear();
        self.decimator.flush_to_f64(&mut self.scratch_f64);
        self.consume_decimated(&mut sink)?;

        let gain = self
            .decimator
            .config
            .gain_mode
            .resolve_linear_gain(self.raw_peak);

        if let Some(spool) = self.spool.take() {
            let mut adapter = F32SpoolQuantizer {
                gain,
                dither: &mut self.dither,
                remainder: [0u8; 4],
                rem_len: 0,
                pcm_buf: Vec::with_capacity(64 * 1024),
                sink: &mut sink,
                sink_err: None,
            };
            spool.stream_raw_to(&mut adapter)?;
            if let Some(err) = adapter.sink_err {
                return Err(err);
            }
        }

        let applied_gain_db = if gain > 0.0 {
            20.0 * gain.log10()
        } else {
            -144.0
        };
        Ok(DsdDecimationSummary {
            raw_peak: self.raw_peak,
            applied_gain_linear: gain,
            applied_gain_db,
        })
    }

    fn consume_decimated<F>(&mut self, sink: &mut F) -> Result<(), AudioDspError>
    where
        F: FnMut(&[u8]) -> Result<(), AudioDspError>,
    {
        if self.scratch_f64.is_empty() {
            return Ok(());
        }
        for &x in &self.scratch_f64 {
            let a = x.abs();
            if a > self.raw_peak {
                self.raw_peak = a;
            }
        }

        if let Some(spool) = &mut self.spool {
            self.scratch_bytes.clear();
            self.scratch_bytes.reserve(self.scratch_f64.len() * 4);
            for &x in &self.scratch_f64 {
                self.scratch_bytes
                    .extend_from_slice(&(x as f32).to_le_bytes());
            }
            spool.append(&self.scratch_bytes)?;
        } else {
            let gain = self.decimator.config.gain_mode.resolve_linear_gain(0.0);
            self.scratch_bytes.clear();
            quantize_f64_to_pcm24_le(
                &self.scratch_f64,
                gain,
                &mut self.dither,
                &mut self.scratch_bytes,
            );
            sink(&self.scratch_bytes)?;
        }
        Ok(())
    }
}

struct F32SpoolQuantizer<'a, F> {
    gain: f64,
    dither: &'a mut TpdfDither,
    remainder: [u8; 4],
    rem_len: usize,
    pcm_buf: Vec<u8>,
    sink: &'a mut F,
    sink_err: Option<AudioDspError>,
}

impl<F: FnMut(&[u8]) -> Result<(), AudioDspError>> Write for F32SpoolQuantizer<'_, F> {
    fn write(&mut self, mut buf: &[u8]) -> std::io::Result<usize> {
        let total = buf.len();
        if self.sink_err.is_some() {
            return Ok(total);
        }
        self.pcm_buf.clear();

        if self.rem_len > 0 {
            let need = 4 - self.rem_len;
            let take = need.min(buf.len());
            self.remainder[self.rem_len..self.rem_len + take].copy_from_slice(&buf[..take]);
            self.rem_len += take;
            buf = &buf[take..];
            if self.rem_len == 4 {
                let sample = f64::from(f32::from_le_bytes(self.remainder));
                self.rem_len = 0;
                quantize_f64_to_pcm24_le(&[sample], self.gain, self.dither, &mut self.pcm_buf);
            }
        }

        let (chunks, rem) = buf.as_chunks::<4>();
        for &chunk in chunks {
            let sample = f64::from(f32::from_le_bytes(chunk));
            let scaled = sample * self.gain * PCM24_MAX_F64 + self.dither.next_lsb();
            let clamped = scaled.round().clamp(PCM24_MIN_F64, PCM24_MAX_F64) as i32;
            let le = clamped.to_le_bytes();
            self.pcm_buf.extend_from_slice(&le[0..3]);
        }
        if !rem.is_empty() {
            self.remainder[..rem.len()].copy_from_slice(rem);
            self.rem_len = rem.len();
        }

        if !self.pcm_buf.is_empty() {
            if let Err(err) = (self.sink)(&self.pcm_buf) {
                self.sink_err = Some(err);
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `ID3v2` specification version for Sony DSF trailing metadata blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Id3v2Version {
    /// ID3v2.3.0 (plain big-endian 32-bit frame sizes, Latin-1 / UTF-16 BOM encoding, `TYER`).
    V23,
    /// ID3v2.4.0 (synchsafe 28-bit frame sizes, UTF-8 encoding, `TDRC`).
    #[default]
    V24,
}

/// Encodes a 28-bit unsigned integer into 4 synchsafe bytes (7 bits per byte).
fn encode_synchsafe(value: u32) -> Result<[u8; 4], AudioDspError> {
    if value > 0x0FFF_FFFF {
        return Err(AudioDspError::InvalidFormat(
            "ID3v2 tag or frame size exceeds 28-bit synchsafe limit".to_owned(),
        ));
    }
    Ok([
        ((value >> 21) & 0x7F) as u8,
        ((value >> 14) & 0x7F) as u8,
        ((value >> 7) & 0x7F) as u8,
        (value & 0x7F) as u8,
    ])
}

fn is_latin1_printable(text: &str) -> bool {
    text.chars().all(|c| {
        let u = c as u32;
        (0x20..=0x7E).contains(&u) || (0xA0..=0xFF).contains(&u)
    })
}

fn push_utf16le_with_bom(dst: &mut Vec<u8>, text: &str) {
    dst.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        dst.extend_from_slice(&unit.to_le_bytes());
    }
}

fn append_id3_frame(
    body: &mut Vec<u8>,
    version: Id3v2Version,
    frame_id: [u8; 4],
    payload: &[u8],
) -> Result<(), AudioDspError> {
    let len = u32::try_from(payload.len()).map_err(|_| {
        AudioDspError::InvalidFormat("ID3v2 frame payload exceeds 32-bit size".to_owned())
    })?;
    let size_bytes = match version {
        Id3v2Version::V23 => len.to_be_bytes(),
        Id3v2Version::V24 => encode_synchsafe(len)?,
    };
    body.extend_from_slice(&frame_id);
    body.extend_from_slice(&size_bytes);
    body.extend_from_slice(&[0x00, 0x00]); // frame flags
    body.extend_from_slice(payload);
    Ok(())
}

fn append_text_frame(
    body: &mut Vec<u8>,
    version: Id3v2Version,
    frame_id: [u8; 4],
    value: &str,
) -> Result<(), AudioDspError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let mut payload = Vec::with_capacity(trimmed.len() + 4);
    match version {
        Id3v2Version::V24 => {
            payload.push(0x03); // UTF-8
            payload.extend_from_slice(trimmed.as_bytes());
        }
        Id3v2Version::V23 => {
            if is_latin1_printable(trimmed) {
                payload.push(0x00); // ISO-8859-1
                for c in trimmed.chars() {
                    payload.push(c as u8);
                }
            } else {
                payload.push(0x01); // UTF-16 with BOM
                push_utf16le_with_bom(&mut payload, trimmed);
            }
        }
    }
    append_id3_frame(body, version, frame_id, &payload)
}

fn append_txxx_frame(
    body: &mut Vec<u8>,
    version: Id3v2Version,
    description: &str,
    value: &str,
) -> Result<(), AudioDspError> {
    let desc = description.trim();
    let val = value.trim();
    if desc.is_empty() || val.is_empty() {
        return Ok(());
    }
    let mut payload = Vec::with_capacity(desc.len() + val.len() + 8);
    match version {
        Id3v2Version::V24 => {
            payload.push(0x03); // UTF-8
            payload.extend_from_slice(desc.as_bytes());
            payload.push(0x00);
            payload.extend_from_slice(val.as_bytes());
        }
        Id3v2Version::V23 => {
            if is_latin1_printable(desc) && is_latin1_printable(val) {
                payload.push(0x00); // ISO-8859-1
                for c in desc.chars() {
                    payload.push(c as u8);
                }
                payload.push(0x00);
                for c in val.chars() {
                    payload.push(c as u8);
                }
            } else {
                payload.push(0x01); // UTF-16 with BOM
                push_utf16le_with_bom(&mut payload, desc);
                payload.extend_from_slice(&[0x00, 0x00]);
                push_utf16le_with_bom(&mut payload, val);
            }
        }
    }
    append_id3_frame(body, version, *b"TXXX", &payload)
}

fn append_replaygain_and_extra_frames(
    body: &mut Vec<u8>,
    tags: &TrackTags,
    version: Id3v2Version,
) -> Result<(), AudioDspError> {
    if let Some(comment) = tags.comment.as_deref() {
        append_txxx_frame(body, version, "COMMENT", comment)?;
    }
    if let Some(g) = tags.replaygain_track_gain_db {
        append_txxx_frame(
            body,
            version,
            "REPLAYGAIN_TRACK_GAIN",
            &format!("{g:+.2} dB"),
        )?;
    }
    if let Some(p) = tags.replaygain_track_peak {
        append_txxx_frame(body, version, "REPLAYGAIN_TRACK_PEAK", &format!("{p:.6}"))?;
    }
    if let Some(g) = tags.replaygain_album_gain_db {
        append_txxx_frame(
            body,
            version,
            "REPLAYGAIN_ALBUM_GAIN",
            &format!("{g:+.2} dB"),
        )?;
    }
    if let Some(p) = tags.replaygain_album_peak {
        append_txxx_frame(body, version, "REPLAYGAIN_ALBUM_PEAK", &format!("{p:.6}"))?;
    }
    if let Some(dr) = tags.dynamic_range_dr {
        append_txxx_frame(body, version, "DYNAMIC RANGE", &dr.to_string())?;
    }
    for (k, v) in &tags.extra {
        if k.eq_ignore_ascii_case("DISCTOTAL") {
            continue;
        }
        append_txxx_frame(body, version, &k.trim().to_ascii_uppercase(), v)?;
    }
    Ok(())
}

/// Builds a complete ID3v2.3 or ID3v2.4 tag block from [`TrackTags`].
///
/// Writes `TIT2`, `TALB`, `TPE1`, `TPE2`, `TRCK`, `TPOS`, `TDRC`/`TYER`, `TSRC`,
/// and `TXXX` frames for `REPLAYGAIN_*`, `DYNAMIC RANGE`, and any `tags.extra` fields.
/// Returns an empty `Vec` if `tags` carries no non-empty metadata fields.
pub fn build_id3v2_tag(tags: &TrackTags, version: Id3v2Version) -> Result<Vec<u8>, AudioDspError> {
    let mut body = Vec::new();
    if let Some(title) = tags.title.as_deref() {
        append_text_frame(&mut body, version, *b"TIT2", title)?;
    }
    if let Some(album) = tags.album.as_deref() {
        append_text_frame(&mut body, version, *b"TALB", album)?;
    }
    if let Some(artist) = tags.artist.as_deref() {
        append_text_frame(&mut body, version, *b"TPE1", artist)?;
    }
    if let Some(album_artist) = tags.album_artist.as_deref() {
        append_text_frame(&mut body, version, *b"TPE2", album_artist)?;
    }
    if let Some(track) = tags.track_number {
        let trck = match tags.track_total {
            Some(total) if total > 0 => format!("{track}/{total}"),
            _ => track.to_string(),
        };
        append_text_frame(&mut body, version, *b"TRCK", &trck)?;
    }
    if let Some(disc) = tags.disc_number {
        let tpos = tags
            .extra
            .get("DISCTOTAL")
            .or_else(|| tags.extra.get("disctotal"))
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| disc.to_string(), |tot| format!("{disc}/{}", tot.trim()));
        append_text_frame(&mut body, version, *b"TPOS", &tpos)?;
    }
    if let Some(date) = tags
        .date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match version {
            Id3v2Version::V24 => append_text_frame(&mut body, version, *b"TDRC", date)?,
            Id3v2Version::V23 => {
                let year: String = date
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .take(4)
                    .collect();
                let year_val = if year.len() == 4 { year.as_str() } else { date };
                append_text_frame(&mut body, version, *b"TYER", year_val)?;
            }
        }
    }
    if let Some(isrc) = tags.isrc.as_deref() {
        append_text_frame(&mut body, version, *b"TSRC", isrc)?;
    }
    append_replaygain_and_extra_frames(&mut body, tags, version)?;

    if body.is_empty() {
        return Ok(Vec::new());
    }

    let body_len = u32::try_from(body.len()).map_err(|_| {
        AudioDspError::InvalidFormat("ID3v2 tag body exceeds 32-bit size".to_owned())
    })?;
    let synchsafe = encode_synchsafe(body_len)?;
    let major = match version {
        Id3v2Version::V23 => 3u8,
        Id3v2Version::V24 => 4u8,
    };

    let mut tag = Vec::with_capacity(10 + body.len());
    tag.extend_from_slice(b"ID3");
    tag.push(major);
    tag.push(0); // revision 0
    tag.push(0); // flags 0
    tag.extend_from_slice(&synchsafe);
    tag.extend_from_slice(&body);
    Ok(tag)
}

/// Validates a Sony DSF stream header and returns the byte offset right after the `data` chunk.
fn parse_dsf_data_end<R: Read + Seek>(stream: &mut R) -> Result<u64, AudioDspError> {
    const DSF_HEADER_LEN: usize = 92;
    stream.seek(SeekFrom::Start(0))?;
    let mut header = [0u8; DSF_HEADER_LEN];
    stream.read_exact(&mut header).map_err(|_| {
        AudioDspError::InvalidFormat("DSF stream is truncated before 92-byte header".to_owned())
    })?;

    if &header[0..4] != b"DSD " {
        return Err(AudioDspError::InvalidFormat(
            "missing DSF 'DSD ' magic header".to_owned(),
        ));
    }
    let dsd_chunk_size = u64::from_le_bytes(header[4..12].try_into().unwrap_or([0; 8]));
    if dsd_chunk_size != 28 {
        return Err(AudioDspError::InvalidFormat(format!(
            "unexpected DSF 'DSD ' chunk size {dsd_chunk_size} (expected 28)"
        )));
    }
    if &header[28..32] != b"fmt " {
        return Err(AudioDspError::InvalidFormat(
            "missing DSF 'fmt ' chunk".to_owned(),
        ));
    }
    let fmt_chunk_size = u64::from_le_bytes(header[32..40].try_into().unwrap_or([0; 8]));
    if fmt_chunk_size != 52 {
        return Err(AudioDspError::InvalidFormat(format!(
            "unexpected DSF 'fmt ' chunk size {fmt_chunk_size} (expected 52)"
        )));
    }
    if &header[80..84] != b"data" {
        return Err(AudioDspError::InvalidFormat(
            "missing DSF 'data' chunk".to_owned(),
        ));
    }
    let data_chunk_size = u64::from_le_bytes(header[84..92].try_into().unwrap_or([0; 8]));
    if data_chunk_size < 12 {
        return Err(AudioDspError::InvalidFormat(format!(
            "invalid DSF 'data' chunk size {data_chunk_size}"
        )));
    }
    let data_end = 80u64.checked_add(data_chunk_size).ok_or_else(|| {
        AudioDspError::InvalidFormat("DSF 'data' chunk offset overflow".to_owned())
    })?;
    let actual_len = stream.seek(SeekFrom::End(0))?;
    if actual_len < data_end {
        return Err(AudioDspError::InvalidFormat(format!(
            "DSF file truncated: expected at least {data_end} bytes, found {actual_len}"
        )));
    }
    Ok(data_end)
}

/// Appends a trailing ID3v2.3 or ID3v2.4 metadata tag to a Sony DSF stream and updates
/// the `DSD ` header's `total_file_size` (`offset 12..20`) and `metadata_offset`
/// (`offset 20..28`) fields cleanly.
///
/// Returns the new total DSF file size in bytes.
pub fn append_dsf_id3v2<W: Read + Write + Seek>(
    dsf: &mut W,
    tags: &TrackTags,
    version: Id3v2Version,
) -> Result<u64, AudioDspError> {
    let data_end = parse_dsf_data_end(dsf)?;
    let tag_bytes = build_id3v2_tag(tags, version)?;

    let (total_size, metadata_offset) = if tag_bytes.is_empty() {
        (data_end, 0u64)
    } else {
        dsf.seek(SeekFrom::Start(data_end))?;
        dsf.write_all(&tag_bytes)?;
        let total = data_end
            .checked_add(tag_bytes.len() as u64)
            .ok_or_else(|| {
                AudioDspError::InvalidFormat("DSF total file size overflow".to_owned())
            })?;
        (total, data_end)
    };

    dsf.seek(SeekFrom::Start(12))?;
    dsf.write_all(&total_size.to_le_bytes())?;
    dsf.write_all(&metadata_offset.to_le_bytes())?;
    dsf.flush()?;
    Ok(total_size)
}

/// Appends or replaces the trailing `ID3v2` metadata tag in an in-memory DSF byte buffer.
pub fn append_dsf_id3v2_to_bytes(
    dsf: &mut Vec<u8>,
    tags: &TrackTags,
    version: Id3v2Version,
) -> Result<u64, AudioDspError> {
    let mut cursor = std::io::Cursor::new(&mut *dsf);
    let data_end = parse_dsf_data_end(&mut cursor)?;
    let data_end_usize = usize::try_from(data_end).map_err(|_| {
        AudioDspError::InvalidFormat("DSF buffer size exceeds addressable memory".to_owned())
    })?;
    dsf.truncate(data_end_usize);
    let mut cursor = std::io::Cursor::new(dsf);
    append_dsf_id3v2(&mut cursor, tags, version)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// Generates a 2nd-order error-feedback sigma-delta modulated DSD64 bitstream for a
    /// pure sine wave of frequency `freq_hz` and amplitude `amp` (where `0.5` == `0 dB` SACD).
    fn synthesize_dsd64_sine(
        freq_hz: f64,
        amp: f64,
        dsd_bytes: usize,
        bit_order: DsdBitOrder,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(dsd_bytes);
        let mut err1 = 0.0f64;
        let mut err2 = 0.0f64;
        let omega = 2.0 * std::f64::consts::PI * freq_hz / f64::from(DSD64_SAMPLE_RATE_HZ);
        let mut sample_idx = 0usize;

        for _ in 0..dsd_bytes {
            let mut byte = 0u8;
            for bit_idx in 0..8usize {
                let x = amp * (omega * (sample_idx as f64)).sin();
                sample_idx += 1;
                // Standard undamped 2nd-order error-feedback SDM: NTF(z) = (1 - z^-1)^2
                let v = x + 2.0 * err1 - err2;
                let (bit, y) = if v >= 0.0 {
                    (1u8, 1.0f64)
                } else {
                    (0u8, -1.0f64)
                };
                let e = (v - y).clamp(-4.0, 4.0);
                err2 = err1;
                err1 = e;

                let shift = match bit_order {
                    DsdBitOrder::MsbFirst => 7 - bit_idx,
                    DsdBitOrder::LsbFirst => bit_idx,
                };
                byte |= bit << shift;
            }
            out.push(byte);
        }
        out
    }

    /// Computes discrete Fourier magnitude at `freq_hz` for a real signal `samples` sampled at `fs_hz`.
    fn goertzel_power(samples: &[f64], fs_hz: f64, freq_hz: f64) -> f64 {
        let n = samples.len() as f64;
        let omega = 2.0 * std::f64::consts::PI * freq_hz / fs_hz;
        let mut re = 0.0f64;
        let mut im = 0.0f64;
        for (i, &x) in samples.iter().enumerate() {
            // Hann window to avoid spectral leakage on non-integer cycles
            let w = 0.5 * (1.0 - (2.0 * std::f64::consts::PI * (i as f64) / n).cos());
            let angle = omega * (i as f64);
            re += x * w * angle.cos();
            im -= x * w * angle.sin();
        }
        (re * re + im * im) / (n * n)
    }

    #[test]
    fn kaiser_stage1_filter_exceeds_100db_stopband_attenuation_above_60khz() {
        // Regression: DSD64 sigma-delta quantization noise rises sharply above 50 kHz;
        // every selectable cutoff must achieve >= 100 dB stopband attenuation at >= 60 kHz.
        for cutoff in [
            DsdCutoffKhz::Khz24,
            DsdCutoffKhz::Khz30,
            DsdCutoffKhz::Khz40,
            DsdCutoffKhz::Khz50,
        ] {
            let coeffs = design_kaiser_lowpass(
                STAGE1_TAPS,
                cutoff.hz(),
                f64::from(DSD64_SAMPLE_RATE_HZ),
                KAISER_ATTEN_DB,
            );
            // Passband gain at 1 kHz must be flat within 0.01 dB.
            let eval_mag_db = |freq_hz: f64| -> f64 {
                let omega = 2.0 * std::f64::consts::PI * freq_hz / f64::from(DSD64_SAMPLE_RATE_HZ);
                let mut re = 0.0;
                let mut im = 0.0;
                for (i, &h) in coeffs.iter().enumerate() {
                    let a = omega * (i as f64);
                    re += h * a.cos();
                    im -= h * a.sin();
                }
                20.0 * (re * re + im * im).sqrt().max(1e-15).log10()
            };

            let pass_1k = eval_mag_db(1_000.0);
            assert!(
                pass_1k.abs() < 0.01,
                "cutoff {cutoff} kHz should be flat at 1 kHz, got {pass_1k:.4} dB"
            );

            for stop_hz in [60_000.0, 80_000.0, 120_000.0, 250_000.0, 700_000.0] {
                let stop_db = eval_mag_db(stop_hz);
                assert!(
                    stop_db <= -100.0,
                    "cutoff {cutoff} kHz had insufficient stopband attenuation at {stop_hz} Hz: {stop_db:.2} dB"
                );
            }
        }
    }

    #[test]
    fn decimator_recovers_1khz_dsd64_sine_at_88_2khz_with_high_snr_and_ultrasonic_rejection() {
        // Regression: DSD64 -> 88.2 kHz polyphase LUT decimation must cleanly reconstruct a
        // 1 kHz sine wave for both MSB-first and LSB-first bit orders with high SNR and
        // attenuated ultrasonic noise.
        let dsd_bytes = 4704 * 8; // 8 Scarlet Book frames = 8/75 s (~106.7 ms)
        for bit_order in [DsdBitOrder::MsbFirst, DsdBitOrder::LsbFirst] {
            let dsd = synthesize_dsd64_sine(1_000.0, 0.5, dsd_bytes, bit_order);
            let mut dec = DsdToPcmDecimator::new(
                1,
                DsdDecimatorConfig {
                    output_rate: DsdPcmRate::Rate88200,
                    cutoff: DsdCutoffKhz::Khz30,
                    bit_order,
                    gain_mode: DsdGainMode::ZeroDb,
                },
            )
            .expect("decimator");
            let mut pcm = Vec::new();
            dec.process_interleaved_to_f64(&dsd, &mut pcm)
                .expect("process");
            dec.flush_to_f64(&mut pcm);

            // Exact frame-aligned output sample count: 4704*8 / 4 = 9408 samples.
            assert_eq!(pcm.len(), dsd_bytes / 4);

            // Trim edge transients (first/last 64 samples).
            let steady = &pcm[64..pcm.len() - 64];
            let peak = steady.iter().copied().map(f64::abs).fold(0.0f64, f64::max);
            assert!(
                (peak - 0.5).abs() < 0.03,
                "{bit_order:?}: expected ~0.5 peak for 0 dB SACD sine, got {peak:.4}"
            );

            // Measure 1 kHz tone vs in-band noise/harmonics and ultrasonic 40 kHz energy.
            let tone_1khz = goertzel_power(steady, 88_200.0, 1_000.0);
            let harmonic_3khz = goertzel_power(steady, 88_200.0, 3_000.0);
            let floor_10khz = goertzel_power(steady, 88_200.0, 10_000.0);
            let ultra_40khz = goertzel_power(steady, 88_200.0, 40_000.0);

            let snr_3k_db = 10.0 * (tone_1khz / harmonic_3khz.max(1e-20)).log10();
            let snr_10k_db = 10.0 * (tone_1khz / floor_10khz.max(1e-20)).log10();
            let ultra_40k_db = 10.0 * (tone_1khz / ultra_40khz.max(1e-20)).log10();

            assert!(
                snr_3k_db > 65.0,
                "{bit_order:?}: 1kHz/3kHz separation too low: {snr_3k_db:.1} dB"
            );
            assert!(
                snr_10k_db > 65.0,
                "{bit_order:?}: 1kHz/10kHz SNR too low: {snr_10k_db:.1} dB"
            );
            assert!(
                ultra_40k_db > 75.0,
                "{bit_order:?}: ultrasonic 40 kHz rejection too low: {ultra_40k_db:.1} dB"
            );
        }
    }

    #[test]
    fn decimator_supports_44_1khz_and_176_4khz_exact_sample_counts() {
        // Regression: 1 Scarlet Book frame (4704 DSD bytes/ch) must yield exactly
        // 588 samples at 44.1 kHz, 1176 at 88.2 kHz, and 2352 at 176.4 kHz.
        let ch0 = synthesize_dsd64_sine(1_000.0, 0.4, 4704 * 2, DsdBitOrder::MsbFirst);
        let ch1 = synthesize_dsd64_sine(2_000.0, 0.3, 4704 * 2, DsdBitOrder::MsbFirst);
        let mut interleaved = Vec::with_capacity(ch0.len() * 2);
        for (&a, &b) in ch0.iter().zip(&ch1) {
            interleaved.push(a);
            interleaved.push(b);
        }

        for (rate, expected_frames) in [
            (DsdPcmRate::Rate44100, 588 * 2),
            (DsdPcmRate::Rate88200, 1176 * 2),
            (DsdPcmRate::Rate176400, 2352 * 2),
        ] {
            let mut dec = DsdToPcmDecimator::new(
                2,
                DsdDecimatorConfig {
                    output_rate: rate,
                    ..DsdDecimatorConfig::default()
                },
            )
            .expect("decimator");
            let mut out = Vec::new();
            dec.process_interleaved_to_f64(&interleaved, &mut out)
                .expect("process");
            dec.flush_to_f64(&mut out);
            assert_eq!(
                out.len(),
                expected_frames * 2,
                "unexpected sample count for {rate}"
            );
        }
    }

    #[test]
    fn autosafe_gain_prevents_clipping_on_plus_3db_sacd_signal() {
        // Regression: a +3 dB SACD signal (0.707 raw DSD peak) would clip under +6 dB gain,
        // so AutoSafe (-1.0 dBFS ceiling) must reduce gain cleanly so no 24-bit sample clips.
        let amp_plus3db_sacd = 0.5 * DsdGainMode::db_to_linear(3.0); // ~0.7063
        let dsd = synthesize_dsd64_sine(1_000.0, amp_plus3db_sacd, 4704 * 4, DsdBitOrder::MsbFirst);

        let mut pipeline = DsdToPcm24Pipeline::new(
            1,
            DsdDecimatorConfig {
                output_rate: DsdPcmRate::Rate88200,
                cutoff: DsdCutoffKhz::Khz30,
                bit_order: DsdBitOrder::MsbFirst,
                gain_mode: DsdGainMode::AutoSafe {
                    ceiling_dbtp: DEFAULT_AUTOSAFE_CEILING_DBTP,
                },
            },
        )
        .expect("pipeline");

        let mut pcm_bytes = Vec::new();
        pipeline
            .push_interleaved(&dsd, |chunk| {
                pcm_bytes.extend_from_slice(chunk);
                Ok(())
            })
            .expect("push");
        let summary = pipeline
            .finish(|chunk| {
                pcm_bytes.extend_from_slice(chunk);
                Ok(())
            })
            .expect("finish");

        // Applied gain must be strictly below +6 dB to protect the -1 dBFS ceiling.
        assert!(
            summary.applied_gain_db > 1.0 && summary.applied_gain_db < 3.0,
            "expected AutoSafe gain around +2 dB for +3 dB SACD peak, got {:.2} dB",
            summary.applied_gain_db
        );

        let mut max_norm = 0.0f64;
        for &sample in pcm_bytes.as_chunks::<3>().0 {
            let v = i32::from_le_bytes([0, sample[0], sample[1], sample[2]]) >> 8;
            let norm = (f64::from(v) / 8_388_608.0).abs();
            if norm > max_norm {
                max_norm = norm;
            }
        }
        let ceiling_linear = DsdGainMode::db_to_linear(DEFAULT_AUTOSAFE_CEILING_DBTP);
        assert!(
            max_norm <= ceiling_linear + 0.002,
            "AutoSafe output exceeded -1.0 dBFS ceiling: peak {max_norm:.6} vs {ceiling_linear:.6}"
        );
        assert!(
            max_norm > ceiling_linear - 0.05,
            "AutoSafe over-attenuated signal: peak {max_norm:.6}"
        );
    }

    #[test]
    fn append_dsf_id3v2_updates_header_and_writes_v23_and_v24_frames() {
        // Regression: append_dsf_id3v2 must write valid ID3v2.3 and ID3v2.4 frames
        // and update total_file_size and metadata_offset in the DSF DSD chunk header.
        let make_minimal_dsf = || -> Vec<u8> {
            let block_bytes = 4096u64 * 2;
            let total = 92 + block_bytes;
            let mut h = Vec::with_capacity(total as usize);
            h.extend_from_slice(b"DSD ");
            h.extend_from_slice(&28u64.to_le_bytes());
            h.extend_from_slice(&total.to_le_bytes());
            h.extend_from_slice(&0u64.to_le_bytes());
            h.extend_from_slice(b"fmt ");
            h.extend_from_slice(&52u64.to_le_bytes());
            h.extend_from_slice(&1u32.to_le_bytes());
            h.extend_from_slice(&0u32.to_le_bytes());
            h.extend_from_slice(&2u32.to_le_bytes());
            h.extend_from_slice(&2u32.to_le_bytes());
            h.extend_from_slice(&DSD64_SAMPLE_RATE_HZ.to_le_bytes());
            h.extend_from_slice(&1u32.to_le_bytes());
            h.extend_from_slice(&(4096u64 * 8).to_le_bytes());
            h.extend_from_slice(&4096u32.to_le_bytes());
            h.extend_from_slice(&0u32.to_le_bytes());
            h.extend_from_slice(b"data");
            h.extend_from_slice(&(12 + block_bytes).to_le_bytes());
            h.resize(total as usize, 0x96);
            h
        };

        let mut tags = TrackTags {
            title: Some("So What".to_owned()),
            album: Some("Kind of Blue".to_owned()),
            artist: Some("Miles Davis".to_owned()),
            album_artist: Some("Miles Davis".to_owned()),
            track_number: Some(1),
            track_total: Some(5),
            disc_number: Some(1),
            date: Some("1959-08-17".to_owned()),
            isrc: Some("USSM15900101".to_owned()),
            replaygain_track_gain_db: Some(-4.25),
            replaygain_track_peak: Some(0.812_345),
            dynamic_range_dr: Some(14),
            ..TrackTags::default()
        };
        tags.extra
            .insert("CATALOGNUMBER".to_owned(), "CS 64935".to_owned());

        for version in [Id3v2Version::V23, Id3v2Version::V24] {
            let mut dsf = make_minimal_dsf();
            let orig_len = dsf.len() as u64;
            let mut cursor = Cursor::new(&mut dsf);
            let new_len = append_dsf_id3v2(&mut cursor, &tags, version).expect("append id3");

            assert_eq!(new_len, dsf.len() as u64);
            assert!(new_len > orig_len);
            assert_eq!(u64::from_le_bytes(dsf[12..20].try_into().unwrap()), new_len);
            assert_eq!(
                u64::from_le_bytes(dsf[20..28].try_into().unwrap()),
                orig_len
            );

            let tag = &dsf[orig_len as usize..];
            assert_eq!(&tag[0..3], b"ID3");
            assert_eq!(
                tag[3],
                match version {
                    Id3v2Version::V23 => 3,
                    Id3v2Version::V24 => 4,
                }
            );
            for expected_id in [
                b"TIT2", b"TALB", b"TPE1", b"TPE2", b"TRCK", b"TPOS", b"TSRC", b"TXXX",
            ] {
                assert!(
                    tag.windows(4).any(|w| w == expected_id),
                    "missing frame {:?} in {version:?}",
                    std::str::from_utf8(expected_id)
                );
            }
            let date_id = match version {
                Id3v2Version::V23 => b"TYER",
                Id3v2Version::V24 => b"TDRC",
            };
            assert!(tag.windows(4).any(|w| w == date_id));
            assert!(tag.windows(13).any(|w| w == b"DYNAMIC RANGE"));
            assert!(tag.windows(21).any(|w| w == b"REPLAYGAIN_TRACK_GAIN"));
        }
    }
}
