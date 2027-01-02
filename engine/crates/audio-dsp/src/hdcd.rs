//! Clean-room pure-Rust 20-bit Pacific Microsonics HDCD packet detector and decoder.
//!
//! Scans the LSBs of 44.1 kHz 16-bit stereo PCM for LFSR-scrambled HDCD control
//! packets (`1 + x^5 + x^23` syndrome `0x7E0FA005` for 8-bit Type A and `0x7E0FA006`
//! for 16-bit Type B), tracking Peak Extend (PE), Low-Level Range Extend (LLE) gain,
//! and Transient Filter (TF) flags, and expands detected streams to 24-bit signed LE PCM
//! with `-6 dB` headroom shift, smooth PE curve above `-9 dBFS` decoded (`-3 dBFS` encoded),
//! and click-free LLE gain ramping.

use serde::{Deserialize, Serialize};

use crate::AudioDspError;

/// LFSR syndrome triggering a Type A (8-bit control byte) HDCD packet.
pub const HDCD_SYNC_TYPE_A: u32 = 0x7E0F_A005;
/// LFSR syndrome triggering a Type B (8-bit control byte + 8-bit inverted check byte) HDCD packet.
pub const HDCD_SYNC_TYPE_B: u32 = 0x7E0F_A006;

/// Default Code Detect Timer duration: 2.0 seconds at 44.1 kHz (`88,200` samples).
pub const DEFAULT_CDT_SAMPLES: u32 = 88_200;

/// Peak Extend knee in normalized 16-bit magnitude (`1 / sqrt(2)` = `-3.01 dBFS` encoded,
/// corresponding to `-9.03 dBFS` after the `-6.02 dB` HDCD headroom shift).
const PE_THRESHOLD_NORM: f64 = std::f64::consts::FRAC_1_SQRT_2;
/// Analytical $C^1$-continuous rational PE expansion constant: `0.5 / (1 - 0.5 / sqrt(2))`.
const PE_CURVE_C: f64 = 0.773_460_652_765_426_3;

/// Smooth LLE gain slew rate in dB per sample (~120 samples / 2.7 ms per 7.5 dB swing).
const LLE_SLEW_DB_PER_SAMPLE: f64 = 0.0625;

const MIN_I24: f64 = -8_388_608.0;
const MAX_I24: f64 = 8_388_607.0;

/// Detected HDCD control packet format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HdcdPacketType {
    /// Early 8-bit control format (`0x7E0FA005`, 1.0 dB LLE steps `0.0..-7.0 dB`).
    TypeA,
    /// Standard 16-bit control + XOR check format (`0x7E0FA006`, 0.5 dB LLE steps `0.0..-7.5 dB`).
    TypeB,
}

/// Decoded fields from one verified HDCD control packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdcdControlPacket {
    pub packet_type: HdcdPacketType,
    pub peak_extend: bool,
    pub transient_filter: bool,
    /// Target Low-Level Range Extend attenuation in `-0.5 dB` units (`0..=15` -> `0.0..-7.5 dB`).
    pub target_gain_half_db: u8,
}

impl HdcdControlPacket {
    /// Target LLE attenuation in decibels (`<= 0.0`, e.g. `-4.0` dB).
    #[must_use]
    pub fn target_gain_db(self) -> f64 {
        -0.5 * f64::from(self.target_gain_half_db)
    }

    /// Encodes the raw unscrambled control byte for Type A or Type B packets.
    #[must_use]
    pub const fn to_control_byte(self) -> u8 {
        let pe = if self.peak_extend { 0x10 } else { 0x00 };
        let tf = if self.transient_filter { 0x20 } else { 0x00 };
        let tg = match self.packet_type {
            HdcdPacketType::TypeA => (self.target_gain_half_db / 2) & 0x07,
            HdcdPacketType::TypeB => self.target_gain_half_db & 0x0F,
        };
        pe | tf | tg
    }
}

/// Summary of HDCD packet detection across a scanned or decoded stereo PCM stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct HdcdDetection {
    pub detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_type: Option<HdcdPacketType>,
    pub packets_left: u32,
    pub packets_right: u32,
    pub peak_extend_ever: bool,
    pub peak_extend_always: bool,
    pub transient_filter_detected: bool,
    /// Deepest LLE gain attenuation seen (e.g. `-4.0` dB; `0.0` when LLE unused).
    pub max_gain_adj_db: f64,
    pub check_failures: u32,
}

impl Default for HdcdDetection {
    fn default() -> Self {
        Self {
            detected: false,
            packet_type: None,
            packets_left: 0,
            packets_right: 0,
            peak_extend_ever: false,
            peak_extend_always: false,
            transient_filter_detected: false,
            max_gain_adj_db: 0.0,
            check_failures: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacketCollectState {
    Scanning,
    CollectingA { bits_remaining: u8, acc: u8 },
    CollectingB { bits_remaining: u8, acc: u16 },
}

#[derive(Debug, Clone)]
struct ChannelState {
    window: u64,
    collect: PacketCollectState,
    cdt: u32,
    peak_extend: bool,
    transient_filter: bool,
    target_gain_db: f64,
    running_gain_db: f64,
    packets_a: u32,
    packets_b: u32,
    pe_packets: u32,
    tf_packets: u32,
    check_failures: u32,
    max_gain_adj_db: f64,
}

impl ChannelState {
    const fn new() -> Self {
        Self {
            window: 0,
            collect: PacketCollectState::Scanning,
            cdt: 0,
            peak_extend: false,
            transient_filter: false,
            target_gain_db: 0.0,
            running_gain_db: 0.0,
            packets_a: 0,
            packets_b: 0,
            pe_packets: 0,
            tf_packets: 0,
            check_failures: 0,
            max_gain_adj_db: 0.0,
        }
    }

    fn total_packets(&self) -> u32 {
        self.packets_a.saturating_add(self.packets_b)
    }

    /// Feeds one 16-bit sample LSB into the 64-bit shift register and updates packet/CDT state.
    fn feed_sample_lsb(&mut self, sample: i16, cdt_samples: u32) -> Option<HdcdControlPacket> {
        let lsb = u64::from(sample.cast_unsigned() & 1);
        self.window = (self.window << 1) | lsb;
        let descrambled = self.window ^ (self.window >> 5) ^ (self.window >> 23);
        let bit = (descrambled & 1) as u8;

        if self.cdt > 0 {
            self.cdt -= 1;
            if self.cdt == 0 {
                self.peak_extend = false;
                self.transient_filter = false;
                self.target_gain_db = 0.0;
            }
        }

        let mut decoded = None;
        match self.collect {
            PacketCollectState::Scanning => {
                let syndrome = (descrambled & 0xFFFF_FFFF) as u32;
                if syndrome == HDCD_SYNC_TYPE_A {
                    self.collect = PacketCollectState::CollectingA {
                        bits_remaining: 8,
                        acc: 0,
                    };
                } else if syndrome == HDCD_SYNC_TYPE_B {
                    self.collect = PacketCollectState::CollectingB {
                        bits_remaining: 16,
                        acc: 0,
                    };
                }
            }
            PacketCollectState::CollectingA {
                bits_remaining,
                acc,
            } => {
                let next_acc = (acc << 1) | bit;
                if bits_remaining <= 1 {
                    self.collect = PacketCollectState::Scanning;
                    // Type A requires bits 7, 6, and 3 to be 0 (`0, 0, tf, pe, 0, tg[2:0]`).
                    if (next_acc & 0xC8) == 0 {
                        let pkt = HdcdControlPacket {
                            packet_type: HdcdPacketType::TypeA,
                            peak_extend: (next_acc & 0x10) != 0,
                            transient_filter: (next_acc & 0x20) != 0,
                            target_gain_half_db: (next_acc & 0x07) * 2,
                        };
                        self.apply_packet(pkt, cdt_samples);
                        decoded = Some(pkt);
                    } else {
                        self.check_failures = self.check_failures.saturating_add(1);
                    }
                } else {
                    self.collect = PacketCollectState::CollectingA {
                        bits_remaining: bits_remaining - 1,
                        acc: next_acc,
                    };
                }
            }
            PacketCollectState::CollectingB {
                bits_remaining,
                acc,
            } => {
                let next_acc = (acc << 1) | u16::from(bit);
                if bits_remaining <= 1 {
                    self.collect = PacketCollectState::Scanning;
                    let ctrl = (next_acc >> 8) as u8;
                    let check = (next_acc & 0xFF) as u8;
                    // Type B verifies exact bitwise complement checksum `ctrl ^ check == 0xFF`.
                    if (ctrl ^ check) == 0xFF {
                        let pkt = HdcdControlPacket {
                            packet_type: HdcdPacketType::TypeB,
                            peak_extend: (ctrl & 0x10) != 0,
                            transient_filter: (ctrl & 0x20) != 0,
                            target_gain_half_db: ctrl & 0x0F,
                        };
                        self.apply_packet(pkt, cdt_samples);
                        decoded = Some(pkt);
                    } else {
                        self.check_failures = self.check_failures.saturating_add(1);
                    }
                } else {
                    self.collect = PacketCollectState::CollectingB {
                        bits_remaining: bits_remaining - 1,
                        acc: next_acc,
                    };
                }
            }
        }
        decoded
    }

    fn apply_packet(&mut self, pkt: HdcdControlPacket, cdt_samples: u32) {
        match pkt.packet_type {
            HdcdPacketType::TypeA => self.packets_a = self.packets_a.saturating_add(1),
            HdcdPacketType::TypeB => self.packets_b = self.packets_b.saturating_add(1),
        }
        self.cdt = cdt_samples;
        self.peak_extend = pkt.peak_extend;
        self.transient_filter = pkt.transient_filter;
        let gain_db = pkt.target_gain_db();
        self.target_gain_db = gain_db;
        if pkt.peak_extend {
            self.pe_packets = self.pe_packets.saturating_add(1);
        }
        if pkt.transient_filter {
            self.tf_packets = self.tf_packets.saturating_add(1);
        }
        if gain_db < self.max_gain_adj_db {
            self.max_gain_adj_db = gain_db;
        }
    }

    /// Slews `running_gain_db` smoothly toward `desired_gain_db` and expands one 16-bit sample
    /// into a 24-bit signed integer.
    #[inline]
    fn expand_sample(&mut self, sample: i16, desired_gain_db: f64, hdcd_headroom: bool) -> i32 {
        let diff = desired_gain_db - self.running_gain_db;
        if diff.abs() <= LLE_SLEW_DB_PER_SAMPLE {
            self.running_gain_db = desired_gain_db;
        } else {
            self.running_gain_db += diff.signum() * LLE_SLEW_DB_PER_SAMPLE;
        }

        if !hdcd_headroom {
            // Passthrough without HDCD headroom shift: 16-bit left-aligned in 24-bit.
            return i32::from(sample) << 8;
        }

        let norm = f64::from(sample) / 32_768.0;
        let abs_norm = norm.abs();
        let expanded_mag = if self.peak_extend && self.cdt > 0 && abs_norm > PE_THRESHOLD_NORM {
            let u = ((abs_norm - PE_THRESHOLD_NORM) / (1.0 - PE_THRESHOLD_NORM)).clamp(0.0, 1.0);
            let denom = (1.0 - PE_CURVE_C * u * u).max(1.0e-6);
            0.5 * PE_THRESHOLD_NORM + 0.5 * (abs_norm - PE_THRESHOLD_NORM) / denom
        } else {
            0.5 * abs_norm
        };
        let signed = if norm < 0.0 {
            -expanded_mag
        } else {
            expanded_mag
        };
        let gain_linear = if self.running_gain_db == 0.0 {
            1.0
        } else {
            10.0_f64.powf(self.running_gain_db / 20.0)
        };
        (signed * gain_linear * 8_388_608.0)
            .round()
            .clamp(MIN_I24, MAX_I24) as i32
    }
}

/// Streaming clean-room stereo 20-bit HDCD detector and 24-bit PCM decoder.
#[derive(Debug, Clone)]
pub struct HdcdDecoder {
    left: ChannelState,
    right: ChannelState,
    cdt_samples: u32,
    /// When `true`, applies the `-6 dB` HDCD headroom shift from sample 0 (recommended
    /// when a pre-scan confirmed HDCD packets so there is no mid-track volume jump).
    always_apply_headroom: bool,
    /// When `true`, requires matching stereo `target_gain_db` before applying LLE gain.
    stereo_paired_gain: bool,
}

impl Default for HdcdDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl HdcdDecoder {
    /// Creates an HDCD decoder with standard 2.0 s CDT (`88,200` samples) and stereo gain pairing.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            left: ChannelState::new(),
            right: ChannelState::new(),
            cdt_samples: DEFAULT_CDT_SAMPLES,
            always_apply_headroom: false,
            stereo_paired_gain: true,
        }
    }

    /// Forces consistent `-6 dB` HDCD headroom from sample 0 (used after track pre-detection).
    #[must_use]
    pub const fn with_prelocked_headroom(mut self, prelocked: bool) -> Self {
        self.always_apply_headroom = prelocked;
        self
    }

    /// Scans 16-bit signed LE stereo PCM for HDCD packets without allocating output samples.
    pub fn scan_pcm16_le(&mut self, pcm16_le: &[u8]) -> Result<(), AudioDspError> {
        if !pcm16_le.len().is_multiple_of(4) {
            return Err(AudioDspError::InvalidFormat(format!(
                "16-bit stereo PCM byte length {} is not aligned to 4-byte frames",
                pcm16_le.len()
            )));
        }
        for frame in pcm16_le.as_chunks::<4>().0 {
            let l = i16::from_le_bytes([frame[0], frame[1]]);
            let r = i16::from_le_bytes([frame[2], frame[3]]);
            let _ = self.left.feed_sample_lsb(l, self.cdt_samples);
            let _ = self.right.feed_sample_lsb(r, self.cdt_samples);
        }
        Ok(())
    }

    /// Decodes 16-bit signed LE stereo PCM into 24-bit signed LE stereo PCM, appending to `out_pcm24_le`.
    pub fn decode_pcm16_le_to_pcm24_le(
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
        out_pcm24_le.reserve((pcm16_le.len() / 4) * 6);
        for frame in pcm16_le.as_chunks::<4>().0 {
            let l = i16::from_le_bytes([frame[0], frame[1]]);
            let r = i16::from_le_bytes([frame[2], frame[3]]);
            let _ = self.left.feed_sample_lsb(l, self.cdt_samples);
            let _ = self.right.feed_sample_lsb(r, self.cdt_samples);

            let active = self.always_apply_headroom || self.left.cdt > 0 || self.right.cdt > 0;
            let (desired_l, desired_r) = if self.stereo_paired_gain {
                if self.left.cdt > 0
                    && self.right.cdt > 0
                    && (self.left.target_gain_db - self.right.target_gain_db).abs() < 1e-9
                {
                    (self.left.target_gain_db, self.right.target_gain_db)
                } else if self.left.cdt == 0 && self.right.cdt == 0 {
                    (0.0, 0.0)
                } else {
                    (self.left.running_gain_db, self.right.running_gain_db)
                }
            } else {
                (self.left.target_gain_db, self.right.target_gain_db)
            };

            let out_l = self.left.expand_sample(l, desired_l, active);
            let out_r = self.right.expand_sample(r, desired_r, active);
            out_pcm24_le.extend_from_slice(&out_l.to_le_bytes()[..3]);
            out_pcm24_le.extend_from_slice(&out_r.to_le_bytes()[..3]);
        }
        Ok(())
    }

    /// Returns the accumulated HDCD detection report across all scanned/decoded frames.
    #[must_use]
    pub fn detection(&self) -> HdcdDetection {
        let packets_left = self.left.total_packets();
        let packets_right = self.right.total_packets();
        let total_packets = packets_left.saturating_add(packets_right);
        let detected = packets_left >= 1 && packets_right >= 1;
        let total_a = self.left.packets_a.saturating_add(self.right.packets_a);
        let total_b = self.left.packets_b.saturating_add(self.right.packets_b);
        let packet_type = if !detected {
            None
        } else if total_b >= total_a {
            Some(HdcdPacketType::TypeB)
        } else {
            Some(HdcdPacketType::TypeA)
        };
        let pe_total = self.left.pe_packets.saturating_add(self.right.pe_packets);
        let tf_total = self.left.tf_packets.saturating_add(self.right.tf_packets);

        HdcdDetection {
            detected,
            packet_type,
            packets_left,
            packets_right,
            peak_extend_ever: detected && pe_total > 0,
            peak_extend_always: detected && total_packets > 0 && pe_total == total_packets,
            transient_filter_detected: detected && tf_total > 0,
            max_gain_adj_db: self.left.max_gain_adj_db.min(self.right.max_gain_adj_db),
            check_failures: self
                .left
                .check_failures
                .saturating_add(self.right.check_failures),
        }
    }
}

/// Scans a complete 16-bit signed LE stereo PCM buffer for HDCD packets.
pub fn detect_hdcd_pcm16_le(pcm16_le: &[u8]) -> Result<HdcdDetection, AudioDspError> {
    let mut decoder = HdcdDecoder::new();
    decoder.scan_pcm16_le(pcm16_le)?;
    Ok(decoder.detection())
}

/// Two-pass convenience helper: detects HDCD in `pcm16_le`, then decodes the full track
/// into 24-bit signed LE stereo PCM with consistent `-6 dB` headroom from sample 0 when
/// HDCD is present.
pub fn decode_hdcd_pcm16_le_to_pcm24_le(
    pcm16_le: &[u8],
) -> Result<(Vec<u8>, HdcdDetection), AudioDspError> {
    let pre = detect_hdcd_pcm16_le(pcm16_le)?;
    let mut decoder = HdcdDecoder::new().with_prelocked_headroom(pre.detected);
    let mut out = Vec::with_capacity((pcm16_le.len() / 4) * 6);
    decoder.decode_pcm16_le_to_pcm24_le(pcm16_le, &mut out)?;
    Ok((out, decoder.detection()))
}

/// Embeds one LFSR-scrambled HDCD packet into the LSBs of BOTH stereo channels of `pcm16_le`
/// starting at sample frame `start_frame` (requires `start_frame >= 23` and enough trailing frames).
///
/// Used by deterministic test fixtures and synthetic HDCD CD-DA discs to verify detection and decoding.
pub fn embed_hdcd_packet_pcm16_le(
    pcm16_le: &mut [u8],
    start_frame: usize,
    packet: HdcdControlPacket,
) -> Result<usize, AudioDspError> {
    if !pcm16_le.len().is_multiple_of(4) {
        return Err(AudioDspError::InvalidFormat(
            "16-bit stereo PCM buffer must be 4-byte aligned".to_owned(),
        ));
    }
    let total_frames = pcm16_le.len() / 4;
    let ctrl = packet.to_control_byte();
    let (sync, payload_bits): (u32, Vec<u8>) = match packet.packet_type {
        HdcdPacketType::TypeA => (
            HDCD_SYNC_TYPE_A,
            (0..8).map(|i| (ctrl >> (7 - i)) & 1).collect(),
        ),
        HdcdPacketType::TypeB => {
            let check = ctrl ^ 0xFF;
            let mut bits = Vec::with_capacity(16);
            for i in 0..8 {
                bits.push((ctrl >> (7 - i)) & 1);
            }
            for i in 0..8 {
                bits.push((check >> (7 - i)) & 1);
            }
            (HDCD_SYNC_TYPE_B, bits)
        }
    };
    let mut unscrambled = Vec::with_capacity(32 + payload_bits.len());
    for i in 0..32 {
        unscrambled.push(((sync >> (31 - i)) & 1) as u8);
    }
    unscrambled.extend_from_slice(&payload_bits);

    if start_frame < 23 || start_frame + unscrambled.len() > total_frames {
        return Err(AudioDspError::InvalidFormat(
            "HDCD packet does not fit inside PCM buffer (requires start_frame >= 23)".to_owned(),
        ));
    }

    // Invert unscrambled[k] = raw[k] ^ raw[k - 5] ^ raw[k - 23] independently per channel.
    for ch in 0..2usize {
        for (offset, &u) in unscrambled.iter().enumerate() {
            let idx = start_frame + offset;
            let raw_m5 = pcm16_le[(idx - 5) * 4 + ch * 2] & 1;
            let raw_m23 = pcm16_le[(idx - 23) * 4 + ch * 2] & 1;
            let raw_bit = u ^ raw_m5 ^ raw_m23;
            let byte_off = idx * 4 + ch * 2;
            pcm16_le[byte_off] = (pcm16_le[byte_off] & !1) | raw_bit;
        }
    }
    Ok(unscrambled.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_noisy_pcm16(frames: usize, amplitude: i16) -> Vec<u8> {
        // Deterministic pseudo-random LSB noise on a constant amplitude carrier to prove
        // detection works on real non-zero preceding audio LSBs.
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        let mut buf = Vec::with_capacity(frames * 4);
        for _ in 0..frames {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let lsb_l = ((state >> 32) & 1) as i16;
            let lsb_r = ((state >> 33) & 1) as i16;
            let l = (amplitude & !1) | lsb_l;
            let r = (amplitude & !1) | lsb_r;
            buf.extend_from_slice(&l.to_le_bytes());
            buf.extend_from_slice(&r.to_le_bytes());
        }
        buf
    }

    fn read_s24_stereo(pcm24: &[u8], frame: usize) -> (i32, i32) {
        let off = frame * 6;
        let l = i32::from_le_bytes([0, pcm24[off], pcm24[off + 1], pcm24[off + 2]]) >> 8;
        let r = i32::from_le_bytes([0, pcm24[off + 3], pcm24[off + 4], pcm24[off + 5]]) >> 8;
        (l, r)
    }

    #[test]
    fn non_hdcd_pcm_reports_no_hdcd_and_passes_through_without_headroom_shift() {
        // Regression: plain 16-bit audio with random LSBs must never false-trigger HDCD
        // or suffer an unrequested -6 dB attenuation.
        let pcm16 = make_noisy_pcm16(20_000, 16_000);
        let (pcm24, det) = decode_hdcd_pcm16_le_to_pcm24_le(&pcm16).unwrap();
        assert!(!det.detected);
        assert_eq!(det.packets_left, 0);
        assert_eq!(det.packets_right, 0);
        assert_eq!(det.packet_type, None);

        // Unity 16->24 shift (sample << 8): 16_000 << 8 = 4_096_000 (+/- 256 for random LSB).
        let (l, _) = read_s24_stereo(&pcm24, 10_000);
        assert!((l - (16_000 << 8)).abs() <= 256, "got {l}");
    }

    #[test]
    fn detects_and_decodes_type_b_peak_extend_and_lle_gain_with_headroom_shift() {
        // Regression: verifies Type B packet detection over random preceding audio LSBs,
        // exact -6.02 dB linear headroom below -3 dBFS encoded, smooth PE recovery up to
        // 0 dBFS for full-scale peaks, and smooth LLE -4.5 dB gain attenuation.
        let frames = 16_000usize;
        let mut pcm16 = make_noisy_pcm16(frames, 16_384); // -6.02 dBFS encoded

        // Embed Type B PE=true, TF=true, LLE=0 dB packets at frame 100 and 3000.
        let pkt_pe = HdcdControlPacket {
            packet_type: HdcdPacketType::TypeB,
            peak_extend: true,
            transient_filter: true,
            target_gain_half_db: 0,
        };
        embed_hdcd_packet_pcm16_le(&mut pcm16, 100, pkt_pe).unwrap();
        embed_hdcd_packet_pcm16_le(&mut pcm16, 3_000, pkt_pe).unwrap();

        // Place a full-scale positive peak at frame 4000 and a linear mid-level sample at frame 4010.
        pcm16[4_000 * 4..4_000 * 4 + 2].copy_from_slice(&32_766i16.to_le_bytes());
        pcm16[4_000 * 4 + 2..4_000 * 4 + 4].copy_from_slice(&32_766i16.to_le_bytes());
        pcm16[4_010 * 4..4_010 * 4 + 2].copy_from_slice(&16_384i16.to_le_bytes());
        pcm16[4_010 * 4 + 2..4_010 * 4 + 4].copy_from_slice(&16_384i16.to_le_bytes());

        // Embed Type B PE=false, LLE=-4.5 dB (9 half-dB steps) at frame 8000.
        let pkt_lle = HdcdControlPacket {
            packet_type: HdcdPacketType::TypeB,
            peak_extend: false,
            transient_filter: false,
            target_gain_half_db: 9,
        };
        embed_hdcd_packet_pcm16_le(&mut pcm16, 8_000, pkt_lle).unwrap();
        pcm16[10_000 * 4..10_000 * 4 + 2].copy_from_slice(&16_384i16.to_le_bytes());
        pcm16[10_000 * 4 + 2..10_000 * 4 + 4].copy_from_slice(&16_384i16.to_le_bytes());

        let (pcm24, det) = decode_hdcd_pcm16_le_to_pcm24_le(&pcm16).unwrap();
        assert!(det.detected);
        assert_eq!(det.packet_type, Some(HdcdPacketType::TypeB));
        assert_eq!(det.packets_left, 3);
        assert_eq!(det.packets_right, 3);
        assert!(det.peak_extend_ever);
        assert!(!det.peak_extend_always);
        assert!(det.transient_filter_detected);
        assert!((det.max_gain_adj_db - (-4.5)).abs() < 1e-6);
        assert_eq!(det.check_failures, 0);

        // Full-scale peak (32766) with PE enabled recovers to ~0 dBFS (> 8,300,000 in 24-bit).
        let (peak_l, peak_r) = read_s24_stereo(&pcm24, 4_000);
        assert_eq!(peak_l, peak_r);
        assert!(
            peak_l > 8_350_000,
            "PE peak should recover near 2^23, got {peak_l}"
        );

        // Mid-level sample (16384 = -6.02 dBFS encoded) sits strictly at -12.04 dBFS decoded (16384 << 7 = 2_097_152).
        let (mid_l, _) = read_s24_stereo(&pcm24, 4_010);
        assert_eq!(mid_l, 16_384 << 7);

        // After LLE=-4.5 dB settles by frame 10_000, 16384 << 7 is attenuated by 10^(-4.5/20).
        let (lle_l, _) = read_s24_stereo(&pcm24, 10_000);
        let expected_lle = ((16_384 << 7) as f64 * 10.0_f64.powf(-4.5 / 20.0)).round() as i32;
        assert!(
            (lle_l - expected_lle).abs() <= 2,
            "LLE expected ~{expected_lle}, got {lle_l}"
        );
    }

    #[test]
    fn detects_type_a_packets_and_rejects_corrupt_type_b_checksums() {
        // Regression: verifies Type A 8-bit control packets decode properly and corrupted
        // Type B checksum bits are rejected with check_failures incremented rather than falsely locking.
        let mut pcm_a = make_noisy_pcm16(6_000, 8_000);
        let pkt_a = HdcdControlPacket {
            packet_type: HdcdPacketType::TypeA,
            peak_extend: true,
            transient_filter: false,
            target_gain_half_db: 6, // -3.0 dB
        };
        embed_hdcd_packet_pcm16_le(&mut pcm_a, 100, pkt_a).unwrap();
        let det_a = detect_hdcd_pcm16_le(&pcm_a).unwrap();
        assert!(det_a.detected);
        assert_eq!(det_a.packet_type, Some(HdcdPacketType::TypeA));
        assert!(det_a.peak_extend_always);
        assert!((det_a.max_gain_adj_db - (-3.0)).abs() < 1e-6);

        // Embed a valid Type B packet, then flip the final check bit so ctrl ^ check != 0xFF.
        let mut pcm_bad = make_noisy_pcm16(6_000, 8_000);
        let pkt_b = HdcdControlPacket {
            packet_type: HdcdPacketType::TypeB,
            peak_extend: true,
            transient_filter: false,
            target_gain_half_db: 0,
        };
        let len = embed_hdcd_packet_pcm16_le(&mut pcm_bad, 100, pkt_b).unwrap();
        let corrupt_frame = 100 + len - 1;
        pcm_bad[corrupt_frame * 4] ^= 1;
        pcm_bad[corrupt_frame * 4 + 2] ^= 1;
        let det_bad = detect_hdcd_pcm16_le(&pcm_bad).unwrap();
        assert!(!det_bad.detected);
        assert_eq!(det_bad.check_failures, 2);
    }
}
