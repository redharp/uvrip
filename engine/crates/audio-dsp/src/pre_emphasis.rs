//! Red Book IEC 60908 50 µs / 15 µs de-emphasis filter for 44.1 kHz stereo CD-DA.
//!
//! Converts 16-bit little-endian stereo PCM to 24-bit little-endian stereo PCM
//! with triangular probability density function (TPDF) dither using a minimum-phase
//! second-order IIR shelf matching the analog IEC 60908 transfer function
//! `H(s) = (1 + s * 15 µs) / (1 + s * 50 µs)` to within `0.007 dB` across 20 Hz..20 kHz.

use std::f64::consts::TAU;

use crate::AudioDspError;

/// Red Book CD-DA sample rate in Hz.
pub const RED_BOOK_SAMPLE_RATE_HZ: f64 = 44_100.0;
/// IEC 60908 pre-emphasis lower corner time constant (`50 µs`, ~3183.1 Hz).
pub const IEC_60908_TAU1_SECONDS: f64 = 50.0e-6;
/// IEC 60908 pre-emphasis upper corner time constant (`15 µs`, ~10610.3 Hz).
pub const IEC_60908_TAU2_SECONDS: f64 = 15.0e-6;

/// Minimum-phase 2-pole / 2-zero de-emphasis biquad coefficients at 44.1 kHz.
///
/// Exact DC gain = 1.0 (`(B0 + B1 + B2) / (1 + A1 + A2) == 1.0`), real poles at
/// `0.63574858` and `-0.37655918` (strictly inside unit circle), and max magnitude
/// error `<= 0.0061 dB` against analog IEC 60908 across 20 Hz..20 kHz.
const B0: f64 = 0.460_313_657_463_406_9;
const B1: f64 = 0.080_978_869_626_030_3;
const B2: f64 = -0.039_878_892_225_878_1;
const A1: f64 = -0.259_189_398_808_412_5;
const A2: f64 = -0.239_396_966_328_028_5;

const MIN_I24: f64 = -8_388_608.0;
const MAX_I24: f64 = 8_388_607.0;
/// Exact scale factor from 16-bit signed PCM (`2^15`) to 24-bit signed PCM (`2^23`).
const PCM16_TO_PCM24_SCALE: f64 = 256.0;

/// Evaluates the exact analog IEC 60908 50 µs / 15 µs de-emphasis magnitude response in dB.
#[must_use]
pub fn iec60908_target_db(freq_hz: f64) -> f64 {
    let omega = TAU * freq_hz;
    let w_t1 = omega * IEC_60908_TAU1_SECONDS;
    let w_t2 = omega * IEC_60908_TAU2_SECONDS;
    let mag_sq = (1.0 + w_t2 * w_t2) / (1.0 + w_t1 * w_t1);
    10.0 * mag_sq.log10()
}

/// Evaluates the digital biquad's exact magnitude response in dB at `freq_hz` (at 44.1 kHz).
#[must_use]
pub fn frequency_response_db(freq_hz: f64) -> f64 {
    let w = TAU * freq_hz / RED_BOOK_SAMPLE_RATE_HZ;
    let c1 = w.cos();
    let s1 = -w.sin();
    let c2 = (2.0 * w).cos();
    let s2 = -(2.0 * w).sin();

    let num_re = B0 + B1 * c1 + B2 * c2;
    let num_im = B1 * s1 + B2 * s2;
    let den_re = 1.0 + A1 * c1 + A2 * c2;
    let den_im = A1 * s1 + A2 * s2;

    let mag_sq = (num_re * num_re + num_im * num_im) / (den_re * den_re + den_im * den_im);
    10.0 * mag_sq.log10()
}

/// Deterministic `SplitMix64` generator for reproducible 24-bit TPDF dither.
#[derive(Debug, Clone)]
struct TpdfDither {
    state: u64,
}

impl TpdfDither {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Returns one triangularly distributed dither value in `[-1.0, 1.0)` LSB.
    #[inline]
    fn next_lsb(&mut self) -> f64 {
        // Use two independent 24-bit uniform draws in [0, 1) and subtract them.
        const INV_2_24: f64 = 1.0 / 16_777_216.0;
        let bits = self.next_u64();
        let u1 = ((bits & 0x00FF_FFFF) as f64) * INV_2_24;
        let u2 = (((bits >> 24) & 0x00FF_FFFF) as f64) * INV_2_24;
        u1 - u2
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct BiquadState {
    z1: f64,
    z2: f64,
}

impl BiquadState {
    #[inline]
    fn process(&mut self, x: f64) -> f64 {
        // Direct Form II Transposed for optimal numerical stability in f64.
        let y = B0 * x + self.z1;
        self.z1 = B1 * x - A1 * y + self.z2;
        self.z2 = B2 * x - A2 * y;
        y
    }
}

/// Streaming Red Book 50 µs / 15 µs stereo de-emphasis filter outputting 24-bit signed LE PCM.
#[derive(Debug, Clone)]
pub struct DeemphasisFilter {
    left: BiquadState,
    right: BiquadState,
    dither: TpdfDither,
    dither_enabled: bool,
}

impl Default for DeemphasisFilter {
    fn default() -> Self {
        Self::new_red_book()
    }
}

impl DeemphasisFilter {
    /// Creates a 44.1 kHz Red Book stereo de-emphasis filter with 24-bit TPDF dither enabled.
    #[must_use]
    pub const fn new_red_book() -> Self {
        Self {
            left: BiquadState { z1: 0.0, z2: 0.0 },
            right: BiquadState { z1: 0.0, z2: 0.0 },
            dither: TpdfDither::new(0x5556_5249_505F_4445), // "UVRIP_DE"
            dither_enabled: true,
        }
    }

    /// Enables or disables 24-bit TPDF dither before quantization.
    #[must_use]
    pub const fn with_dither(mut self, enabled: bool) -> Self {
        self.dither_enabled = enabled;
        self
    }

    /// Clears the internal filter delay lines between independent tracks.
    pub fn reset(&mut self) {
        self.left = BiquadState::default();
        self.right = BiquadState::default();
    }

    /// Filters one stereo 16-bit PCM frame into signed 24-bit integers in `[-2^23, 2^23 - 1]`.
    #[inline]
    pub fn process_frame_stereo(&mut self, left: i16, right: i16) -> (i32, i32) {
        let mut yl = self.left.process(f64::from(left) * PCM16_TO_PCM24_SCALE);
        let mut yr = self.right.process(f64::from(right) * PCM16_TO_PCM24_SCALE);
        if self.dither_enabled {
            yl += self.dither.next_lsb();
            yr += self.dither.next_lsb();
        }
        let ql = yl.round().clamp(MIN_I24, MAX_I24) as i32;
        let qr = yr.round().clamp(MIN_I24, MAX_I24) as i32;
        (ql, qr)
    }

    /// Filters a chunk of interleaved 16-bit signed LE stereo PCM into 24-bit signed LE stereo PCM,
    /// appending the output bytes to `out_pcm24_le`.
    pub fn process_pcm16_le_to_pcm24_le(
        &mut self,
        pcm16_le: &[u8],
        out_pcm24_le: &mut Vec<u8>,
    ) -> Result<(), AudioDspError> {
        if !pcm16_le.len().is_multiple_of(4) {
            return Err(AudioDspError::InvalidFormat(format!(
                "16-bit stereo PCM byte length {} is not aligned to 4-byte frames",
                pcm16_le.len()
            )));
        }
        let frames = pcm16_le.len() / 4;
        out_pcm24_le.reserve(frames * 6);
        for frame in pcm16_le.as_chunks::<4>().0 {
            let l = i16::from_le_bytes([frame[0], frame[1]]);
            let r = i16::from_le_bytes([frame[2], frame[3]]);
            let (ql, qr) = self.process_frame_stereo(l, r);
            let lb = ql.to_le_bytes();
            let rb = qr.to_le_bytes();
            out_pcm24_le.extend_from_slice(&lb[..3]);
            out_pcm24_le.extend_from_slice(&rb[..3]);
        }
        Ok(())
    }
}

/// One-shot helper applying Red Book 50 µs / 15 µs de-emphasis to a complete 16-bit stereo PCM buffer.
pub fn deemphasize_pcm16_le_to_pcm24_le(pcm16_le: &[u8]) -> Result<Vec<u8>, AudioDspError> {
    let mut filter = DeemphasisFilter::new_red_book();
    let mut out = Vec::with_capacity((pcm16_le.len() / 4) * 6);
    filter.process_pcm16_le_to_pcm24_le(pcm16_le, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measure_steady_state_gain_db(freq_hz: f64) -> f64 {
        let total_frames = 22_050usize; // 0.5 s at 44.1 kHz
        let settle_frames = 4_410usize; // skip 100 ms initial transient
        let amp = 20_000.0;

        let mut pcm16 = Vec::with_capacity(total_frames * 4);
        let mut in_sq = 0.0f64;
        for i in 0..total_frames {
            let sample =
                (amp * (TAU * freq_hz * (i as f64) / RED_BOOK_SAMPLE_RATE_HZ).sin()).round() as i16;
            pcm16.extend_from_slice(&sample.to_le_bytes());
            pcm16.extend_from_slice(&sample.to_le_bytes());
            if i >= settle_frames {
                let x = f64::from(sample) / 32_768.0;
                in_sq += x * x;
            }
        }

        let pcm24 = deemphasize_pcm16_le_to_pcm24_le(&pcm16).expect("deemphasize sine");
        assert_eq!(pcm24.len(), total_frames * 6);

        let mut out_sq = 0.0f64;
        for (i, frame) in pcm24.as_chunks::<6>().0.iter().enumerate() {
            if i >= settle_frames {
                let l = i32::from_le_bytes([0, frame[0], frame[1], frame[2]]) >> 8;
                let y = f64::from(l) / 8_388_608.0;
                out_sq += y * y;
            }
        }

        10.0 * (out_sq / in_sq).log10()
    }

    #[test]
    fn red_book_deemphasis_matches_iec60908_curve_in_pcm_output_across_audio_band() {
        // Regression: catches coefficient drift, bilinear frequency-warping error (>0.9 dB at 16-20 kHz),
        // or 16->24 bit scaling bugs in the actual streaming PCM filter path.
        let cases = [
            (100.0, -0.004, 0.05),
            (1_000.0, -0.370, 0.05),
            (3_183.1, -2.636, 0.05),
            (5_200.0, -4.710, 0.05),
            (10_610.3, -7.822, 0.05),
            (16_000.0, -9.043, 0.05),
            (20_000.0, -9.489, 0.05),
        ];

        for (freq_hz, expected_db, tol_db) in cases {
            let target = iec60908_target_db(freq_hz);
            let analytical = frequency_response_db(freq_hz);
            let measured = measure_steady_state_gain_db(freq_hz);

            assert!(
                (target - expected_db).abs() < 0.01,
                "IEC 60908 formula mismatch at {freq_hz} Hz: got {target:.4} dB"
            );
            assert!(
                (analytical - target).abs() < 0.01,
                "analytical response drift at {freq_hz} Hz: digital={analytical:.4} vs analog={target:.4}"
            );
            assert!(
                (measured - target).abs() < tol_db,
                "measured 24-bit PCM response at {freq_hz} Hz: got {measured:.4} dB, expected {target:.4} +/- {tol_db} dB"
            );
        }
    }

    #[test]
    fn tpdf_dither_stays_within_one_lsb_and_rejects_unaligned_input() {
        // Regression: ensures TPDF dither never injects excessive noise on digital silence
        // and rejects non-4-byte-aligned stereo 16-bit buffers cleanly.
        let silence = vec![0u8; 4 * 4096];
        let dithered = deemphasize_pcm16_le_to_pcm24_le(&silence).unwrap();
        let mut nonzero = 0usize;
        for frame in dithered.as_chunks::<6>().0 {
            let l = i32::from_le_bytes([0, frame[0], frame[1], frame[2]]) >> 8;
            let r = i32::from_le_bytes([0, frame[3], frame[4], frame[5]]) >> 8;
            assert!((-1..=1).contains(&l), "dither out of [-1, 1] LSB: {l}");
            assert!((-1..=1).contains(&r), "dither out of [-1, 1] LSB: {r}");
            if l != 0 || r != 0 {
                nonzero += 1;
            }
        }
        assert!(nonzero > 0, "expected active TPDF dither samples");

        let mut no_dither = DeemphasisFilter::new_red_book().with_dither(false);
        let mut clean = Vec::new();
        no_dither
            .process_pcm16_le_to_pcm24_le(&silence, &mut clean)
            .unwrap();
        assert!(clean.iter().all(|&b| b == 0));

        assert!(matches!(
            deemphasize_pcm16_le_to_pcm24_le(&[0u8; 6]),
            Err(AudioDspError::InvalidFormat(_))
        ));
    }
}
