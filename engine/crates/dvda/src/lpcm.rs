//! DVD-Audio Linear PCM (`0xA0`) header parser and 2-sample packed big-endian unpacker.
//!
//! Supports 44.1/48/88.2/96/176.4/192 kHz, 16/20/24-bit depths, all 21 DVD-Audio
//! channel assignments (`0..=20`), and dual channel-group streams where Group 2 runs
//! at half sample rate or lower bit depth than Group 1.

use thiserror::Error;
use uvrip_audio_dsp::PcmFormat;

use crate::aob::SUBSTREAM_DVDA_LPCM;
use crate::ifo::{
    channel_assignment_info, decode_bit_depth_nibble, decode_sample_rate_nibble,
    encode_bit_depth_nibble, encode_sample_rate_nibble, ChannelAssignmentInfo, IfoError,
};

/// Errors returned while parsing or unpacking DVD-Audio LPCM streams.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DvdaLpcmError {
    #[error("DVD-Audio LPCM private header too short ({actual} bytes, expected >= 12)")]
    HeaderTooShort { actual: usize },
    #[error("invalid DVD-Audio LPCM sub-stream ID {0:#04x} (expected 0xA0)")]
    InvalidSubstreamId(u8),
    #[error("invalid LPCM attribute: {0}")]
    Ifo(#[from] IfoError),
    #[error("unsupported Group 1 / Group 2 sample rate ratio ({g1} Hz vs {g2} Hz)")]
    UnsupportedRateRatio { g1: u32, g2: u32 },
    #[error("LPCM payload length {len} is not aligned to {unit_bytes}-byte packing unit")]
    UnalignedPayload { len: usize, unit_bytes: usize },
}

/// Parsed DVD-Audio `0xA0` LPCM private stream header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DvdaLpcmHeader {
    pub continuity_counter: u8,
    pub first_access_unit_pointer: u16,
    pub emphasis_flags: u8,
    pub group1_bits: u8,
    pub group2_bits: Option<u8>,
    pub group1_sample_rate_hz: u32,
    pub group2_sample_rate_hz: Option<u32>,
    pub channel_assignment: u8,
    pub dynamic_range_control: u8,
}

impl DvdaLpcmHeader {
    /// Resolves speaker layout for `channel_assignment` (`0..=20`).
    pub fn channel_info(self) -> Result<ChannelAssignmentInfo, DvdaLpcmError> {
        Ok(channel_assignment_info(self.channel_assignment)?)
    }

    /// Integer rate ratio `group1_rate / group2_rate` (`1`, `2`, or `4`; always `1` when single-group).
    pub fn rate_ratio(self) -> Result<usize, DvdaLpcmError> {
        let Some(g2_rate) = self.group2_sample_rate_hz else {
            return Ok(1);
        };
        if g2_rate == 0
            || self.group1_sample_rate_hz < g2_rate
            || !self.group1_sample_rate_hz.is_multiple_of(g2_rate)
        {
            return Err(DvdaLpcmError::UnsupportedRateRatio {
                g1: self.group1_sample_rate_hz,
                g2: g2_rate,
            });
        }
        let ratio = (self.group1_sample_rate_hz / g2_rate) as usize;
        if !matches!(ratio, 1 | 2 | 4) {
            return Err(DvdaLpcmError::UnsupportedRateRatio {
                g1: self.group1_sample_rate_hz,
                g2: g2_rate,
            });
        }
        Ok(ratio)
    }

    /// Unified output [`PcmFormat`] at Group 1's sample rate and `max(g1_bits, g2_bits)` in WAV channel order.
    pub fn output_pcm_format(self) -> Result<PcmFormat, DvdaLpcmError> {
        let ch = self.channel_info()?;
        let out_bits = self.group1_bits.max(self.group2_bits.unwrap_or(0));
        Ok(PcmFormat {
            sample_rate_hz: self.group1_sample_rate_hz,
            channels: ch.total_channels(),
            bits_per_sample: out_bits,
            channel_mask: Some(ch.wav_channel_mask()),
        })
    }

    /// Number of Group 1 sample frames represented by one atomic DVD-Audio LPCM packing unit.
    ///
    /// One unit covers 2 sample frames of Group 2 (and `2 * rate_ratio` frames of Group 1),
    /// ensuring an even sample count in both groups so 20-bit nibbles always byte-align.
    pub fn frames_per_unit(self) -> Result<usize, DvdaLpcmError> {
        Ok(2 * self.rate_ratio()?)
    }

    /// Byte size of one atomic DVD-Audio LPCM packing unit in the `.AOB` elementary stream.
    pub fn unit_bytes(self) -> Result<usize, DvdaLpcmError> {
        let ch = self.channel_info()?;
        let n1 = ch.group1.len();
        let n2 = ch.group2.len();
        let ratio = self.rate_ratio()?;
        let g1_samples = 2 * ratio * n1;
        let g2_samples = 2 * n2;
        let g1_bits_total = g1_samples * usize::from(self.group1_bits);
        let g2_bits_total = g2_samples * usize::from(self.group2_bits.unwrap_or(self.group1_bits));
        Ok((g1_bits_total + g2_bits_total) / 8)
    }

    /// Encodes this header as a standard 12-byte DVD-Audio `0xA0` private header.
    pub fn to_private_header_bytes(self) -> Result<[u8; 12], DvdaLpcmError> {
        let q1 = encode_bit_depth_nibble(Some(self.group1_bits))?;
        let q2 = encode_bit_depth_nibble(self.group2_bits)?;
        let r1 = encode_sample_rate_nibble(Some(self.group1_sample_rate_hz))?;
        let r2 = encode_sample_rate_nibble(self.group2_sample_rate_hz)?;
        let fau = self.first_access_unit_pointer.to_be_bytes();
        Ok([
            SUBSTREAM_DVDA_LPCM,
            self.continuity_counter & 0x1F,
            0x00,
            0x08, // 8 extra header bytes follow
            fau[0],
            fau[1],
            self.emphasis_flags,
            (q1 << 4) | q2,
            (r1 << 4) | r2,
            0x00,
            self.channel_assignment,
            self.dynamic_range_control,
        ])
    }
}

/// Parses a DVD-Audio `0xA0` LPCM private header (`private_header` starting at `0xA0`).
pub fn parse_dvda_lpcm_header(private_header: &[u8]) -> Result<DvdaLpcmHeader, DvdaLpcmError> {
    if private_header.len() < 12 {
        return Err(DvdaLpcmError::HeaderTooShort {
            actual: private_header.len(),
        });
    }
    if private_header[0] != SUBSTREAM_DVDA_LPCM {
        return Err(DvdaLpcmError::InvalidSubstreamId(private_header[0]));
    }
    let continuity_counter = private_header[1] & 0x1F;
    let first_access_unit_pointer = u16::from_be_bytes([private_header[4], private_header[5]]);
    let emphasis_flags = private_header[6];
    let quant_byte = private_header[7];
    let rate_byte = private_header[8];
    let channel_assignment = private_header[10];
    let dynamic_range_control = private_header[11];

    let ch_info = channel_assignment_info(channel_assignment)?;
    let group1_bits =
        decode_bit_depth_nibble(quant_byte >> 4)?.ok_or(IfoError::UnsupportedBitDepthCode(0x0F))?;
    let group1_sample_rate_hz = decode_sample_rate_nibble(rate_byte >> 4)?
        .ok_or(IfoError::UnsupportedSampleRateCode(0x0F))?;

    let (group2_bits, group2_sample_rate_hz) = if ch_info.group2.is_empty() {
        (None, None)
    } else {
        let g2_b = decode_bit_depth_nibble(quant_byte & 0x0F)?.unwrap_or(group1_bits);
        let g2_r = decode_sample_rate_nibble(rate_byte & 0x0F)?.unwrap_or(group1_sample_rate_hz);
        (Some(g2_b), Some(g2_r))
    };

    let header = DvdaLpcmHeader {
        continuity_counter,
        first_access_unit_pointer,
        emphasis_flags,
        group1_bits,
        group2_bits,
        group1_sample_rate_hz,
        group2_sample_rate_hz,
        channel_assignment,
        dynamic_range_control,
    };
    let _ = header.rate_ratio()?;
    Ok(header)
}

/// Stateful streaming DVD-Audio LPCM unpacker handling packet-boundary carry-over
/// and dual channel-group upsampling/alignment into standard WAV-ordered LE PCM.
#[derive(Debug, Clone)]
pub struct DvdaLpcmUnpacker {
    header: DvdaLpcmHeader,
    ch_info: ChannelAssignmentInfo,
    wav_sources: Vec<(bool, usize)>,
    out_format: PcmFormat,
    ratio: usize,
    unit_bytes: usize,
    carry: Vec<u8>,
}

impl DvdaLpcmUnpacker {
    /// Initializes an unpacker from a parsed [`DvdaLpcmHeader`].
    pub fn new(header: DvdaLpcmHeader) -> Result<Self, DvdaLpcmError> {
        let ch_info = header.channel_info()?;
        let wav_sources = ch_info.wav_channel_sources();
        let out_format = header.output_pcm_format()?;
        let ratio = header.rate_ratio()?;
        let unit_bytes = header.unit_bytes()?;
        Ok(Self {
            header,
            ch_info,
            wav_sources,
            out_format,
            ratio,
            unit_bytes,
            carry: Vec::new(),
        })
    }

    /// Returns the unified output [`PcmFormat`] emitted by [`Self::push_bytes`].
    #[must_use]
    pub const fn output_format(&self) -> PcmFormat {
        self.out_format
    }

    /// Feeds raw DVD-Audio packed LPCM payload bytes (from one or more `0xA0` packets)
    /// and appends unpacked WAV-ordered little-endian PCM bytes to `out_pcm_le`.
    pub fn push_bytes(&mut self, packed: &[u8], out_pcm_le: &mut Vec<u8>) {
        if packed.is_empty() {
            return;
        }
        let mut combined = Vec::new();
        let slice: &[u8] = if self.carry.is_empty() {
            packed
        } else {
            combined.reserve(self.carry.len() + packed.len());
            combined.extend_from_slice(&self.carry);
            combined.extend_from_slice(packed);
            self.carry.clear();
            &combined
        };

        let full_units = slice.len() / self.unit_bytes;
        let consumed = full_units * self.unit_bytes;
        if consumed < slice.len() {
            self.carry.extend_from_slice(&slice[consumed..]);
        }

        let frames_per_unit = 2 * self.ratio;
        out_pcm_le.reserve(full_units * frames_per_unit * self.out_format.frame_bytes());
        let units: Vec<&[u8]> = slice[..consumed].chunks_exact(self.unit_bytes).collect();
        for (idx, unit) in units.iter().enumerate() {
            let next_unit = units.get(idx + 1).copied();
            self.unpack_unit(unit, next_unit, out_pcm_le);
        }
    }

    /// Returns the number of trailing carry-over bytes buffered at stream end.
    #[must_use]
    pub fn buffered_remainder_bytes(&self) -> usize {
        self.carry.len()
    }

    fn decode_unit_groups(&self, unit: &[u8]) -> (Vec<i32>, Vec<i32>) {
        let n1 = self.ch_info.group1.len();
        let n2 = self.ch_info.group2.len();
        let g1_bits = self.header.group1_bits;
        let g2_bits = self.header.group2_bits.unwrap_or(g1_bits);
        let ratio = self.ratio;

        let g1_frames = 2 * ratio;
        let g2_frames = if n2 > 0 { 2usize } else { 0usize };

        let mut g1_msbs = vec![0u16; g1_frames * n1];
        let mut g2_msbs = vec![0u16; g2_frames * n2];

        // 1. Unpack big-endian 16-bit MSBs for both periods (t2 = 0, 1).
        // Standard DVD-Audio dual-group wire order: Group 1 MSBs precede Group 2 MSBs.
        let mut pos = 0usize;
        for t2 in 0..2 {
            for sub in 0..ratio {
                let t1 = t2 * ratio + sub;
                for ch in 0..n1 {
                    g1_msbs[t1 * n1 + ch] = u16::from_be_bytes([unit[pos], unit[pos + 1]]);
                    pos += 2;
                }
            }
            if n2 > 0 {
                for ch in 0..n2 {
                    g2_msbs[t2 * n2 + ch] = u16::from_be_bytes([unit[pos], unit[pos + 1]]);
                    pos += 2;
                }
            }
        }

        // 2. Unpack trailing LSBs: Group 1 LSBs precede Group 2 LSBs.
        let g1_samples = unpack_group_samples(&g1_msbs, g1_bits, unit, &mut pos);
        let g2_samples = unpack_group_samples(&g2_msbs, g2_bits, unit, &mut pos);
        debug_assert_eq!(pos, unit.len());
        (g1_samples, g2_samples)
    }

    fn unpack_unit(&self, unit: &[u8], next_unit: Option<&[u8]>, out: &mut Vec<u8>) {
        let n1 = self.ch_info.group1.len();
        let n2 = self.ch_info.group2.len();
        let g1_bits = self.header.group1_bits;
        let g2_bits = self.header.group2_bits.unwrap_or(g1_bits);
        let out_bits = self.out_format.bits_per_sample;
        let ratio = self.ratio;

        let (g1_samples, g2_samples) = self.decode_unit_groups(unit);
        let next_g2_first = if n2 > 0 && ratio > 1 {
            next_unit.map(|nu| {
                let (_, ng2) = self.decode_unit_groups(nu);
                ng2[..n2].to_vec()
            })
        } else {
            None
        };

        // Scale samples to unified `out_bits` signed space.
        let g1_shift = out_bits.saturating_sub(g1_bits);
        let g2_shift = out_bits.saturating_sub(g2_bits);

        let g2_frame_vals = |t2: usize| -> Vec<i32> {
            (0..n2)
                .map(|c| g2_samples[t2 * n2 + c] << g2_shift)
                .collect()
        };
        let g2_0 = if n2 > 0 { Some(g2_frame_vals(0)) } else { None };
        let g2_1 = if n2 > 0 { Some(g2_frame_vals(1)) } else { None };
        let g2_next =
            next_g2_first.map(|v| v.into_iter().map(|s| s << g2_shift).collect::<Vec<_>>());

        // 3. Emit `2 * ratio` frames in canonical WAV channel order, anchoring Group 2
        // at `sub = 0` (zero frame-0 lag) and interpolating across `sub = 1..ratio`.
        for t2 in 0..2 {
            let cur_g2 = if t2 == 0 {
                g2_0.as_ref()
            } else {
                g2_1.as_ref()
            };
            let target_g2 = if t2 == 0 {
                g2_1.as_ref()
            } else {
                g2_next.as_ref().or(g2_1.as_ref())
            };

            for sub in 0..ratio {
                let t1 = t2 * ratio + sub;
                for &(is_g2, ch_idx) in &self.wav_sources {
                    let sample_i32 = if is_g2 {
                        let cur = cur_g2.map_or(0, |v| v[ch_idx]);
                        if ratio == 1 || sub == 0 {
                            cur
                        } else {
                            let next = target_g2.map_or(cur, |v| v[ch_idx]);
                            let w_cur = i64::from((ratio - sub) as u32);
                            let w_next = i64::from(sub as u32);
                            let denom = i64::from(ratio as u32);
                            let num = i64::from(cur) * w_cur + i64::from(next) * w_next;
                            (num / denom) as i32
                        }
                    } else {
                        g1_samples[t1 * n1 + ch_idx] << g1_shift
                    };
                    write_pcm_le_sample(out_bits, sample_i32, out);
                }
            }
        }
    }
}

/// Packs Group 1 (and optional Group 2) signed samples into DVD-Audio's 2-sample big-endian
/// packed LPCM wire format. Used for round-trip verification and synthetic disc fixtures.
///
/// `g1_frames` must be a multiple of `2 * rate_ratio`; `g2_frames` (when Group 2 is present)
/// must have length `g1_frames.len() / rate_ratio`.
pub fn pack_dvda_lpcm_samples(
    header: DvdaLpcmHeader,
    g1_frames: &[Vec<i32>],
    g2_frames: &[Vec<i32>],
) -> Result<Vec<u8>, DvdaLpcmError> {
    let ch = header.channel_info()?;
    let n1 = ch.group1.len();
    let n2 = ch.group2.len();
    let ratio = header.rate_ratio()?;
    let g1_bits = header.group1_bits;
    let g2_bits = header.group2_bits.unwrap_or(g1_bits);

    let step1 = 2 * ratio;
    if !g1_frames.len().is_multiple_of(step1) {
        return Err(DvdaLpcmError::UnalignedPayload {
            len: g1_frames.len(),
            unit_bytes: step1,
        });
    }
    let units = g1_frames.len() / step1;
    if n2 > 0 && g2_frames.len() != units * 2 {
        return Err(DvdaLpcmError::UnalignedPayload {
            len: g2_frames.len(),
            unit_bytes: units * 2,
        });
    }

    let mut out = Vec::with_capacity(units * header.unit_bytes()?);
    for u in 0..units {
        let mut g1_unit_samples = Vec::with_capacity(step1 * n1);
        let mut g2_unit_samples = Vec::with_capacity(2 * n2);

        // 1. Interleaved 16-bit big-endian MSBs across periods t2 = 0, 1:
        // Group 1 MSBs precede Group 2 MSBs per standard DVD-Audio wire order.
        for t2 in 0..2 {
            for sub in 0..ratio {
                let t1 = u * step1 + t2 * ratio + sub;
                for &s in g1_frames[t1].iter().take(n1) {
                    g1_unit_samples.push(s);
                    let msb = extract_top16(s, g1_bits);
                    out.extend_from_slice(&msb.to_be_bytes());
                }
            }
            if n2 > 0 {
                for &s in g2_frames[u * 2 + t2].iter().take(n2) {
                    g2_unit_samples.push(s);
                    let msb = extract_top16(s, g2_bits);
                    out.extend_from_slice(&msb.to_be_bytes());
                }
            }
        }

        // 2. Trailing LSBs: Group 1 then Group 2.
        pack_group_lsbs(&g1_unit_samples, g1_bits, &mut out);
        pack_group_lsbs(&g2_unit_samples, g2_bits, &mut out);
    }

    Ok(out)
}

fn extract_top16(sample: i32, bits: u8) -> u16 {
    match bits {
        16 => (sample as i16).cast_unsigned(),
        20 => ((sample >> 4) as i16).cast_unsigned(),
        24 => ((sample >> 8) as i16).cast_unsigned(),
        _ => 0,
    }
}

fn pack_group_lsbs(samples: &[i32], bits: u8, out: &mut Vec<u8>) {
    match bits {
        20 => {
            for pair in samples.as_chunks::<2>().0 {
                let hi = (pair[0].cast_unsigned() & 0x0F) as u8;
                let lo = (pair[1].cast_unsigned() & 0x0F) as u8;
                out.push((hi << 4) | lo);
            }
        }
        24 => {
            for &s in samples {
                out.push((s.cast_unsigned() & 0xFF) as u8);
            }
        }
        _ => {}
    }
}

fn unpack_group_samples(msbs: &[u16], bits: u8, unit: &[u8], pos: &mut usize) -> Vec<i32> {
    let mut out = Vec::with_capacity(msbs.len());
    match bits {
        16 => {
            for &m in msbs {
                out.push(i32::from(m.cast_signed()));
            }
        }
        20 => {
            for pair in msbs.as_chunks::<2>().0 {
                let nibbles = unit[*pos];
                *pos += 1;
                let s0 = (i32::from(pair[0].cast_signed()) << 4) | i32::from((nibbles >> 4) & 0x0F);
                let s1 = (i32::from(pair[1].cast_signed()) << 4) | i32::from(nibbles & 0x0F);
                out.push(s0);
                out.push(s1);
            }
        }
        24 => {
            for &m in msbs {
                let lsb = unit[*pos];
                *pos += 1;
                let s = (i32::from(m.cast_signed()) << 8) | i32::from(lsb);
                out.push(s);
            }
        }
        _ => {}
    }
    out
}

/// Writes one signed sample in `uvrip-audio-dsp` LE PCM format:
/// - 16-bit: 2-byte signed LE (`i16`)
/// - 20-bit: 3-byte signed LE left-aligned in 24-bit container (`sample << 4`, matching `WAVEFORMATEXTENSIBLE` & `FlacWriter`)
/// - 24-bit: 3-byte signed LE
#[inline]
pub fn write_pcm_le_sample(bits: u8, sample: i32, out: &mut Vec<u8>) {
    match bits {
        16 => {
            let clamped = sample.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
            out.extend_from_slice(&clamped.to_le_bytes());
        }
        20 => {
            let clamped = sample.clamp(-(1 << 19), (1 << 19) - 1);
            let shifted = clamped << 4;
            let bytes = shifted.to_le_bytes();
            out.extend_from_slice(&bytes[0..3]);
        }
        24 => {
            let clamped = sample.clamp(-(1 << 23), (1 << 23) - 1);
            let bytes = clamped.to_le_bytes();
            out.extend_from_slice(&bytes[0..3]);
        }
        _ => {}
    }
}

/// Decodes one sample from `uvrip-audio-dsp` LE PCM bytes back to signed `i32` in its native bit width.
#[inline]
#[must_use]
pub fn read_pcm_le_sample(bits: u8, bytes: &[u8]) -> i32 {
    match (bits, bytes) {
        (16, [b0, b1]) => i32::from(i16::from_le_bytes([*b0, *b1])),
        (20, [b0, b1, b2]) => (i32::from_le_bytes([0, *b0, *b1, *b2]) >> 8) >> 4,
        (24, [b0, b1, b2]) => i32::from_le_bytes([0, *b0, *b1, *b2]) >> 8,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_16_20_and_24_bit_mono_stereo_and_51_lpcm_bit_exact() {
        // Regression: verifies DVD-Audio 2-sample packed big-endian interleaving for
        // 16-bit, 20-bit (nibble-packed), and 24-bit across mono (0), stereo (1), and 5.1 (20),
        // including WAV channel reordering for assignment 20 ([L, R, Ls, Rs] + [C, LFE] -> [L, R, C, LFE, Ls, Rs]).
        for (bits, assignment, rate) in [
            (16u8, 0u8, 48_000u32),
            (20, 0, 96_000),
            (24, 0, 192_000),
            (16, 1, 44_100),
            (20, 1, 88_200),
            (24, 1, 192_000),
            (16, 20, 48_000),
            (20, 20, 96_000),
            (24, 20, 96_000),
        ] {
            let ch = channel_assignment_info(assignment).unwrap();
            let header = DvdaLpcmHeader {
                continuity_counter: 0,
                first_access_unit_pointer: 4,
                emphasis_flags: 0,
                group1_bits: bits,
                group2_bits: (!ch.group2.is_empty()).then_some(bits),
                group1_sample_rate_hz: rate,
                group2_sample_rate_hz: (!ch.group2.is_empty()).then_some(rate),
                channel_assignment: assignment,
                dynamic_range_control: 0x80,
            };

            let hdr_bytes = header.to_private_header_bytes().unwrap();
            assert_eq!(parse_dvda_lpcm_header(&hdr_bytes).unwrap(), header);

            let max_mag = (1i32 << (bits - 1)) - 1;
            let n1 = ch.group1.len();
            let n2 = ch.group2.len();
            let frame_count = 8usize;
            let mut g1_frames = Vec::new();
            let mut g2_frames = Vec::new();
            for f in 0..frame_count {
                let fi = i32::from(f as u16);
                let g1: Vec<i32> = (0..n1)
                    .map(|c| {
                        let ci = i32::from(c as u16);
                        let raw = ((fi * 37_001 + ci * 13_337) % max_mag)
                            * if (f + c).is_multiple_of(2) { 1 } else { -1 };
                        raw.clamp(-max_mag - 1, max_mag)
                    })
                    .collect();
                g1_frames.push(g1);
                if n2 > 0 {
                    let g2: Vec<i32> = (0..n2)
                        .map(|c| {
                            let ci = i32::from(c as u16);
                            let raw = ((fi * 19_123 + ci * 7_919 + 55) % max_mag)
                                * if (f + c) % 2 == 1 { 1 } else { -1 };
                            raw.clamp(-max_mag - 1, max_mag)
                        })
                        .collect();
                    g2_frames.push(g2);
                }
            }

            let packed = pack_dvda_lpcm_samples(header, &g1_frames, &g2_frames).unwrap();
            // Feed in odd-sized chunks to also exercise packet-boundary carry-over!
            let mut unpacker = DvdaLpcmUnpacker::new(header).unwrap();
            let mut pcm_le = Vec::new();
            for chunk in packed.chunks(7) {
                unpacker.push_bytes(chunk, &mut pcm_le);
            }
            assert_eq!(unpacker.buffered_remainder_bytes(), 0);

            let bps = unpacker.output_format().bytes_per_sample();
            let total_ch = usize::from(ch.total_channels());
            assert_eq!(pcm_le.len(), frame_count * total_ch * bps);

            let wav_sources = ch.wav_channel_sources();
            for f in 0..frame_count {
                for (out_ch, &(is_g2, src_idx)) in wav_sources.iter().enumerate() {
                    let off = (f * total_ch + out_ch) * bps;
                    let decoded = read_pcm_le_sample(bits, &pcm_le[off..off + bps]);
                    let expected = if is_g2 {
                        g2_frames[f][src_idx]
                    } else {
                        g1_frames[f][src_idx]
                    };
                    assert_eq!(
                        decoded, expected,
                        "mismatch at bits={bits} assign={assignment} frame={f} ch={out_ch}"
                    );
                }
            }
        }
    }

    #[test]
    fn unpacks_mixed_rate_dual_group_lpcm_g1_24_96_and_g2_16_48() {
        // Regression: verifies mixed-rate dual channel-group unpacking (Group 1 24-bit/96 kHz
        // + Group 2 16-bit/48 kHz on 5.1 assignment 20) preserves exact Group 1 24-bit samples
        // and cleanly upsamples + bit-aligns Group 2 to 24-bit/96 kHz in WAV order.
        let header = DvdaLpcmHeader {
            continuity_counter: 0,
            first_access_unit_pointer: 4,
            emphasis_flags: 0,
            group1_bits: 24,
            group2_bits: Some(16),
            group1_sample_rate_hz: 96_000,
            group2_sample_rate_hz: Some(48_000),
            channel_assignment: 20, // G1=[L,R,Ls,Rs], G2=[C,LFE]
            dynamic_range_control: 0x80,
        };
        assert_eq!(header.rate_ratio().unwrap(), 2);
        assert_eq!(header.frames_per_unit().unwrap(), 4);
        // 1 unit = 4 frames * 4 ch * 3 bytes (48 B) + 2 frames * 2 ch * 2 bytes (8 B) = 56 bytes.
        assert_eq!(header.unit_bytes().unwrap(), 56);

        let g1_frames = vec![
            vec![100_000, -200_000, 300_000, -400_000],
            vec![110_000, -210_000, 310_000, -410_000],
            vec![120_000, -220_000, 320_000, -420_000],
            vec![130_000, -230_000, 330_000, -430_000],
        ];
        let g2_frames = vec![vec![1000, -2000], vec![2000, -4000]];
        let packed = pack_dvda_lpcm_samples(header, &g1_frames, &g2_frames).unwrap();
        assert_eq!(packed.len(), 56);

        // Verify wire order places Group 1 MSBs BEFORE Group 2 MSBs and Group 1 LSBs BEFORE Group 2 LSBs.
        let g1_0_ch0_msb = u16::from_be_bytes([packed[0], packed[1]]);
        assert_eq!(g1_0_ch0_msb, ((100_000i32 >> 8) as i16).cast_unsigned());
        // After 2 Group-1 frames (2 * 4 * 2 = 16 bytes), Group 2 frame 0 MSBs appear at bytes 16..20.
        assert_eq!(
            u16::from_be_bytes([packed[16], packed[17]]),
            (1000i16).cast_unsigned()
        );
        assert_eq!(
            u16::from_be_bytes([packed[18], packed[19]]),
            (-2000i16).cast_unsigned()
        );
        // Trailing LSBs start at byte 40 (32 B G1 MSBs + 8 B G2 MSBs) with Group 1 LSBs (16 bytes)
        // and zero Group 2 LSBs (16-bit).
        assert_eq!(packed[40], 100_000i32.to_le_bytes()[0]);

        let mut unpacker = DvdaLpcmUnpacker::new(header).unwrap();
        let mut pcm_le = Vec::new();
        unpacker.push_bytes(&packed, &mut pcm_le);
        assert_eq!(unpacker.output_format().sample_rate_hz, 96_000);
        assert_eq!(unpacker.output_format().bits_per_sample, 24);
        assert_eq!(unpacker.output_format().channels, 6);
        assert_eq!(pcm_le.len(), 4 * 6 * 3);

        // Verify all 4 frames of Group 1 (FL, FR, BL, BR) are bit-exact in WAV slots 0,1,4,5
        // and Group 2 (FC, LFE in slots 2,3) anchors at frame 0 (zero lag!) with linear midpoint at frame 1.
        let sample = |frame: usize, ch: usize| {
            let off = (frame * 6 + ch) * 3;
            read_pcm_le_sample(24, &pcm_le[off..off + 3])
        };
        for (f, g1) in g1_frames.iter().enumerate().take(4) {
            assert_eq!(sample(f, 0), g1[0]);
            assert_eq!(sample(f, 1), g1[1]);
            assert_eq!(sample(f, 4), g1[2]);
            assert_eq!(sample(f, 5), g1[3]);
        }
        // Frame 0 aligns with g2[0] (zero lag), frame 1 interpolates midpoint (1500<<8),
        // frame 2 aligns with g2[1], frame 3 holds g2[1] at stream end.
        assert_eq!(sample(0, 2), 1000 << 8);
        assert_eq!(sample(0, 3), -2000 << 8);
        assert_eq!(sample(1, 2), 1500 << 8);
        assert_eq!(sample(1, 3), -3000 << 8);
        assert_eq!(sample(2, 2), 2000 << 8);
        assert_eq!(sample(2, 3), -4000 << 8);
        assert_eq!(sample(3, 2), 2000 << 8);
        assert_eq!(sample(3, 3), -4000 << 8);
    }

    #[test]
    fn stereo_24bit_packing_matches_canonical_12_byte_msb_then_lsb_layout() {
        // Regression: verifies the canonical 12-byte 2-sample stereo 24-bit wire layout:
        // [L0_hi, L0_mid, R0_hi, R0_mid, L1_hi, L1_mid, R1_hi, R1_mid, L0_lo, R0_lo, L1_lo, R1_lo].
        let header = DvdaLpcmHeader {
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
        let wire = [
            0x12, 0x34, // L0 top 16
            0x56, 0x78, // R0 top 16
            0x7A, 0xBC, // L1 top 16
            0x80, 0x01, // R1 top 16 (negative!)
            0xAA, 0xBB, 0xCC, 0xDD, // LSBs: L0, R0, L1, R1
        ];
        let mut unpacker = DvdaLpcmUnpacker::new(header).unwrap();
        let mut pcm_le = Vec::new();
        unpacker.push_bytes(&wire, &mut pcm_le);
        assert_eq!(pcm_le.len(), 12);
        // WAV LE order: [L0_lo, L0_mid, L0_hi, R0_lo, R0_mid, R0_hi, ...]
        assert_eq!(
            pcm_le,
            vec![0xAA, 0x34, 0x12, 0xBB, 0x78, 0x56, 0xCC, 0xBC, 0x7A, 0xDD, 0x01, 0x80]
        );
    }
}
