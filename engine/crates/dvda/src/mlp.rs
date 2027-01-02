//! Clean-room MIT pure-Rust Meridian Lossless Packing (MLP, `0xF8726FBB`) decoder
//! and Access Unit framer for DVD-Audio (`0xA1`) streams.
//!
//! Decodes DVD-Audio MLP up to 6 channels @ 24-bit/96 kHz or 2 channels @ 24-bit/192 kHz
//! into bit-exact WAV-ordered signed little-endian PCM, verifying:
//! - AU header 4-bit `check_nibble`
//! - 28-byte Major Sync (`0xF8726FBB`) CRC-16 (`poly 0x002D`)
//! - Substream Restart Header (`0x31EA`) CRC-8 (`poly 0x1D`)
//! - Substream trailing XOR parity (`^ 0xA9`) and CRC-8 (`poly 0x63`, `init 0xA2`)
//! - Interval `lossless_check` byte

use thiserror::Error;
use uvrip_audio_dsp::PcmFormat;

use crate::ifo::{
    channel_assignment_info, decode_bit_depth_nibble, decode_sample_rate_nibble,
    ChannelAssignmentInfo, IfoError,
};
use crate::lpcm::write_pcm_le_sample;

/// 4-byte DVD-Audio MLP Major Sync word (`AU[4..8]`).
pub const MLP_MAJOR_SYNC: [u8; 4] = [0xF8, 0x72, 0x6F, 0xBB];
/// 16-bit MLP Major Sync signature (`MS[8..10]`).
pub const MLP_MAJOR_SYNC_SIGNATURE: u16 = 0xB752;
/// 14-bit Restart Header sync word (`noise_type == 0`).
pub const RESTART_SYNC_WORD: u16 = 0x31EA;
/// Maximum MLP Access Unit size in bytes (2048 16-bit words = 4096 bytes).
pub const MAX_AU_BYTES: usize = 4096;
/// Maximum channels in a DVD-Audio MLP substream (6 audio + 2 PRNG noise channels).
pub const MAX_MLP_CHANNELS: usize = 8;
/// Maximum primitive matrices in a DVD-Audio MLP substream.
pub const MAX_MATRICES: usize = 6;
/// Maximum FIR filter order in MLP.
pub const MAX_FIR_ORDER: usize = 8;
/// Maximum IIR filter order in MLP.
pub const MAX_IIR_ORDER: usize = 4;
/// Maximum block size in samples per block (at 192 kHz, AU has 160 samples).
pub const MAX_BLOCKSIZE: usize = 160;

const RESTART_CRC8_POLY: u8 = 0x1D;
const SUBSTREAM_CRC8_POLY: u8 = 0x63;
const SUBSTREAM_CRC8_INIT: u8 = 0xA2;
const SUBSTREAM_PARITY_XOR: u8 = 0xA9;
const MAJOR_SYNC_CRC16_POLY: u16 = 0x002D;

const PARAM_PRESENCE_FLAGS: u8 = 0x80;
const PARAM_BLOCKSIZE: u8 = 0x40;
const PARAM_MATRIX: u8 = 0x20;
const PARAM_OUTSHIFT: u8 = 0x10;
const PARAM_QUANTSTEP: u8 = 0x08;
const PARAM_FIR: u8 = 0x04;
const PARAM_IIR: u8 = 0x02;
const PARAM_HUFFOFFSET: u8 = 0x01;

/// Errors returned while framing or decoding DVD-Audio MLP bitstreams.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MlpError {
    #[error("MLP access unit truncated: need {needed} bytes, have {available}")]
    Truncated { needed: usize, available: usize },
    #[error("invalid MLP access unit size {words} words")]
    InvalidAuSize { words: usize },
    #[error("MLP AU check nibble mismatch (folded={folded:#03x}, expected 0x0f)")]
    CheckNibbleMismatch { folded: u8 },
    #[error("invalid MLP major sync header: {0}")]
    InvalidMajorSync(String),
    #[error("MLP major sync CRC-16 mismatch (expected {expected:#06x}, got {actual:#06x})")]
    MajorSyncCrcMismatch { expected: u16, actual: u16 },
    #[error(
        "MLP substream {substream} parity mismatch (expected {expected:#04x}, got {actual:#04x})"
    )]
    SubstreamParityMismatch {
        substream: usize,
        expected: u8,
        actual: u8,
    },
    #[error(
        "MLP substream {substream} CRC-8 mismatch (expected {expected:#04x}, got {actual:#04x})"
    )]
    SubstreamCrcMismatch {
        substream: usize,
        expected: u8,
        actual: u8,
    },
    #[error("MLP restart header sync mismatch ({0:#06x}, expected 0x31EA)")]
    InvalidRestartSync(u16),
    #[error("MLP restart header CRC-8 mismatch (expected {expected:#04x}, got {actual:#04x})")]
    RestartCrcMismatch { expected: u8, actual: u8 },
    #[error("MLP lossless check mismatch (expected {expected:#04x}, computed {actual:#04x})")]
    LosslessCheckMismatch { expected: u8, actual: u8 },
    #[error("MLP decoder has not received a major sync header yet")]
    MissingMajorSync,
    #[error("MLP substream has not received a restart header yet")]
    MissingRestartHeader,
    #[error("invalid MLP bitstream syntax: {0}")]
    InvalidBitstream(String),
    #[error("invalid MLP audio attribute: {0}")]
    Ifo(#[from] IfoError),
}

/// Parsed 28-byte DVD-Audio MLP Major Sync header (`0xF8726FBB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlpMajorSync {
    pub group1_bits: u8,
    pub group2_bits: Option<u8>,
    pub group1_sample_rate_hz: u32,
    pub group2_sample_rate_hz: Option<u32>,
    pub samples_per_au: u16,
    pub channel_assignment: u8,
    pub channels: u8,
    pub is_vbr: bool,
    pub peak_bitrate: u16,
    pub num_substreams: u8,
}

impl MlpMajorSync {
    /// Output [`PcmFormat`] in canonical WAV channel order for this MLP stream.
    pub fn output_pcm_format(self) -> Result<PcmFormat, MlpError> {
        let info = channel_assignment_info(self.channel_assignment)?;
        let bits = self.group1_bits.max(self.group2_bits.unwrap_or(0));
        Ok(PcmFormat {
            sample_rate_hz: self.group1_sample_rate_hz,
            channels: info.total_channels(),
            bits_per_sample: bits,
            channel_mask: Some(info.wav_channel_mask()),
        })
    }

    /// Resolves speaker layout information for `channel_assignment`.
    pub fn channel_info(self) -> Result<ChannelAssignmentInfo, MlpError> {
        Ok(channel_assignment_info(self.channel_assignment)?)
    }
}

/// Parsed MLP Access Unit frame boundary (suitable for both decoding and raw `.mka` remuxing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlpAccessUnit {
    /// Complete raw Access Unit bytes (`AU[0..size]`).
    pub bytes: Vec<u8>,
    /// 16-bit big-endian MAT `input_timing` (`AU[2..4]`).
    pub input_timing: u16,
    /// Present when this AU begins with a 28-byte `0xF8726FBB` Major Sync header.
    pub major_sync: Option<MlpMajorSync>,
}

/// Computes the folded 4-bit AU `check_nibble` (`0x0F` when valid).
#[must_use]
pub fn check_nibble_fold(au_header: [u8; 4], substream_dir: &[u8]) -> u8 {
    let mut xor_byte = au_header[0] ^ au_header[1] ^ au_header[2] ^ au_header[3];
    for &b in substream_dir {
        xor_byte ^= b;
    }
    ((xor_byte >> 4) ^ xor_byte) & 0x0F
}

/// Computes the top-4-bit AU `check_nibble` value to place into `au_header[0]`.
#[must_use]
pub fn compute_check_nibble(au_header: [u8; 4], substream_dir: &[u8]) -> u8 {
    let mut xor_byte = (au_header[0] & 0x0F) ^ au_header[1] ^ au_header[2] ^ au_header[3];
    for &b in substream_dir {
        xor_byte ^= b;
    }
    (((xor_byte >> 4) ^ xor_byte) ^ 0x0F) & 0x0F
}

/// Computes the MLP Major Sync 16-bit CRC (`poly = 0x002D`, `init = 0x0000`, unaugmented)
/// over the first 26 bytes of the 28-byte major sync header (`AU[4..30]`).
#[must_use]
pub fn major_sync_crc16(prefix_26: &[u8; 26]) -> u16 {
    let mut crc = 0u16;
    for &byte in prefix_26 {
        for bit_idx in (0..8).rev() {
            let bit = u16::from((byte >> bit_idx) & 1);
            let carry = (crc & 0x8000) != 0;
            crc = (crc << 1) | bit;
            if carry {
                crc ^= MAJOR_SYNC_CRC16_POLY;
            }
        }
    }
    crc
}

/// Computes the unaugmented MSB-first Restart Header CRC-8 (`poly = 0x1D`, `init = 0x00`)
/// over `bit_count` bits starting at `start_bit` in `buf`.
#[must_use]
pub fn restart_header_crc8(buf: &[u8], start_bit: usize, bit_count: usize) -> u8 {
    let mut crc = 0u8;
    for offset in 0..bit_count {
        let bit_pos = start_bit + offset;
        let bit = (buf[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1;
        let carry = (crc & 0x80) != 0;
        crc = (crc << 1) | bit;
        if carry {
            crc ^= RESTART_CRC8_POLY;
        }
    }
    crc
}

/// Computes the MLP substream trailing parity byte (`XOR(payload) ^ 0xA9`).
#[must_use]
pub fn substream_parity(payload: &[u8]) -> u8 {
    let mut acc = 0u8;
    for &b in payload {
        acc ^= b;
    }
    acc ^ SUBSTREAM_PARITY_XOR
}

/// Computes the MLP substream trailing CRC-8 (`poly = 0x63`, `init = 0xA2`, unaugmented).
#[must_use]
pub fn substream_crc8(payload: &[u8]) -> u8 {
    let mut crc = SUBSTREAM_CRC8_INIT;
    for &byte in payload {
        for bit_idx in (0..8).rev() {
            let bit = (byte >> bit_idx) & 1;
            let carry = (crc & 0x80) != 0;
            crc = (crc << 1) | bit;
            if carry {
                crc ^= SUBSTREAM_CRC8_POLY;
            }
        }
    }
    crc
}

/// Parses and validates a 28-byte DVD-Audio MLP Major Sync header (`AU[4..32]`).
pub fn parse_major_sync(ms: &[u8]) -> Result<MlpMajorSync, MlpError> {
    if ms.len() < 28 {
        return Err(MlpError::Truncated {
            needed: 28,
            available: ms.len(),
        });
    }
    if ms[0..4] != MLP_MAJOR_SYNC {
        return Err(MlpError::InvalidMajorSync(format!(
            "unexpected sync {:02X?}",
            &ms[0..4]
        )));
    }
    let sig = u16::from_be_bytes([ms[8], ms[9]]);
    if sig != MLP_MAJOR_SYNC_SIGNATURE {
        return Err(MlpError::InvalidMajorSync(format!(
            "unexpected signature {sig:#06x} (expected 0xB752)"
        )));
    }

    let mut prefix = [0u8; 26];
    prefix.copy_from_slice(&ms[0..26]);
    let expected_crc = major_sync_crc16(&prefix);
    let actual_crc = u16::from_be_bytes([ms[26], ms[27]]);
    if expected_crc != actual_crc {
        return Err(MlpError::MajorSyncCrcMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }

    let group1_bits =
        decode_bit_depth_nibble(ms[4] >> 4)?.ok_or(IfoError::UnsupportedBitDepthCode(0x0F))?;
    let group2_bits = decode_bit_depth_nibble(ms[4] & 0x0F)?;
    let rate1_code = ms[5] >> 4;
    let group1_sample_rate_hz =
        decode_sample_rate_nibble(rate1_code)?.ok_or(IfoError::UnsupportedSampleRateCode(0x0F))?;
    let group2_sample_rate_hz = decode_sample_rate_nibble(ms[5] & 0x0F)?;
    let samples_per_au = match rate1_code {
        0 | 8 => 40,
        1 | 9 => 80,
        2 | 10 => 160,
        other => return Err(IfoError::UnsupportedSampleRateCode(other).into()),
    };

    let channel_assignment = ms[7] & 0x1F;
    let ch_info = channel_assignment_info(channel_assignment)?;
    let is_vbr = (ms[14] & 0x80) != 0;
    let peak_bitrate = u16::from_be_bytes([ms[14] & 0x7F, ms[15]]);
    let num_substreams = (ms[16] >> 4) & 0x0F;
    if num_substreams == 0 || num_substreams > 4 {
        return Err(MlpError::InvalidMajorSync(format!(
            "unsupported substream count {num_substreams}"
        )));
    }

    Ok(MlpMajorSync {
        group1_bits,
        group2_bits,
        group1_sample_rate_hz,
        group2_sample_rate_hz,
        samples_per_au,
        channel_assignment,
        channels: ch_info.total_channels(),
        is_vbr,
        peak_bitrate,
        num_substreams,
    })
}

/// Streaming Access Unit framer extracting complete MLP Access Units from chunked `.AOB` `0xA1` payloads.
#[derive(Debug, Default)]
pub struct MlpFramer {
    buf: Vec<u8>,
    synced: bool,
    last_major_sync: Option<MlpMajorSync>,
}

impl MlpFramer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the most recently parsed [`MlpMajorSync`], if synced.
    #[must_use]
    pub const fn major_sync(&self) -> Option<MlpMajorSync> {
        self.last_major_sync
    }

    /// Feeds elementary `0xA1` MLP bytes and extracts all complete Access Units into `out`.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<MlpAccessUnit>) -> Result<(), MlpError> {
        self.buf.extend_from_slice(data);

        loop {
            if !self.synced {
                // Scan for the first valid 0xF8726FBB major sync word at offset >= 4.
                let Some(sync_pos) = find_major_sync(&self.buf) else {
                    if self.buf.len() > 36 {
                        let keep = 36;
                        let drop_len = self.buf.len() - keep;
                        self.buf.drain(..drop_len);
                    }
                    return Ok(());
                };
                if sync_pos > 4 {
                    self.buf.drain(..sync_pos - 4);
                }
                if self.buf.len() < 32 {
                    return Ok(());
                }
                if parse_major_sync(&self.buf[4..32]).is_ok() {
                    self.synced = true;
                } else {
                    self.buf.drain(..1);
                    continue;
                }
            }

            if self.buf.len() < 8 {
                return Ok(());
            }
            let size_words = ((usize::from(self.buf[0] & 0x0F)) << 8) | usize::from(self.buf[1]);
            let au_bytes = size_words * 2;
            if size_words < 4 || au_bytes > MAX_AU_BYTES {
                return Err(MlpError::InvalidAuSize { words: size_words });
            }
            if self.buf.len() < au_bytes {
                return Ok(());
            }

            let raw: Vec<u8> = self.buf.drain(..au_bytes).collect();
            let input_timing = u16::from_be_bytes([raw[2], raw[3]]);
            let major_sync = if raw.len() >= 32 && raw[4..8] == MLP_MAJOR_SYNC {
                let ms = parse_major_sync(&raw[4..32])?;
                self.last_major_sync = Some(ms);
                Some(ms)
            } else {
                None
            };

            out.push(MlpAccessUnit {
                bytes: raw,
                input_timing,
                major_sync,
            });
        }
    }
}

fn find_major_sync(buf: &[u8]) -> Option<usize> {
    if buf.len() < 8 {
        return None;
    }
    (4..=buf.len() - 4).find(|&pos| buf[pos..pos + 4] == MLP_MAJOR_SYNC)
}

// ---------------------------------------------------------------------------
// Bitstream reader & decoder state
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    buf: &'a [u8],
    bit_pos: usize,
    bit_end: usize,
}

impl<'a> BitReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            bit_pos: 0,
            bit_end: buf.len() * 8,
        }
    }

    const fn position(&self) -> usize {
        self.bit_pos
    }

    const fn remaining(&self) -> usize {
        self.bit_end.saturating_sub(self.bit_pos)
    }

    fn read_bit(&mut self) -> Result<u32, MlpError> {
        if self.bit_pos >= self.bit_end {
            return Err(MlpError::InvalidBitstream(
                "unexpected end of MLP substream bitstream".to_owned(),
            ));
        }
        let byte = self.buf[self.bit_pos / 8];
        let shift = 7 - (self.bit_pos % 8);
        self.bit_pos += 1;
        Ok(u32::from((byte >> shift) & 1))
    }

    fn read_bits(&mut self, count: usize) -> Result<u32, MlpError> {
        if count == 0 {
            return Ok(0);
        }
        if count > 32 || self.bit_pos + count > self.bit_end {
            return Err(MlpError::InvalidBitstream(format!(
                "requested {count} bits with {} remaining",
                self.remaining()
            )));
        }
        let mut val = 0u32;
        for _ in 0..count {
            val = (val << 1) | self.read_bit()?;
        }
        Ok(val)
    }

    fn read_sbits(&mut self, count: usize) -> Result<i32, MlpError> {
        if count == 0 {
            return Ok(0);
        }
        let raw = self.read_bits(count)?;
        if count == 32 {
            return Ok(raw.cast_signed());
        }
        let sign_bit = 1u32 << (count - 1);
        if (raw & sign_bit) != 0 {
            let extended = raw | (!0u32 << count);
            Ok(extended.cast_signed())
        } else {
            Ok(raw.cast_signed())
        }
    }

    fn skip_bits(&mut self, count: usize) -> Result<(), MlpError> {
        if self.bit_pos + count > self.bit_end {
            return Err(MlpError::InvalidBitstream(format!(
                "skip {count} bits exceeds substream length"
            )));
        }
        self.bit_pos += count;
        Ok(())
    }

    /// Decodes one symbol (`0..18`, `0..16`, or `0..15`) from MLP static Huffman codebook `1`, `2`, or `3`.
    fn read_huff_symbol(&mut self, codebook: u8) -> Result<i32, MlpError> {
        if self.read_bit()? == 1 {
            return match codebook {
                1 => Ok(7 + self.read_bits(2)?.cast_signed()),
                2 => Ok(7 + self.read_bits(1)?.cast_signed()),
                3 => Ok(7),
                _ => Err(MlpError::InvalidBitstream(format!(
                    "invalid MLP Huffman codebook {codebook}"
                ))),
            };
        }
        let sign_branch = self.read_bit()?;
        let mut zeros = 0i32;
        while self.read_bit()? == 0 {
            zeros += 1;
            if zeros > 6 {
                return Err(MlpError::InvalidBitstream(
                    "MLP Huffman prefix code exceeded 9 bits".to_owned(),
                ));
            }
        }
        if sign_branch == 0 {
            Ok(6 - zeros)
        } else {
            let base = match codebook {
                1 => 11,
                2 => 9,
                3 => 8,
                _ => {
                    return Err(MlpError::InvalidBitstream(format!(
                        "invalid MLP Huffman codebook {codebook}"
                    )))
                }
            };
            Ok(base + zeros)
        }
    }
}

#[derive(Debug, Clone, Default)]
struct FilterState {
    order: usize,
    shift: u8,
    coeff: [i32; MAX_FIR_ORDER],
    state: [i32; MAX_FIR_ORDER],
}

#[derive(Debug, Clone)]
struct ChannelState {
    fir: FilterState,
    iir: FilterState,
    huff_offset: i32,
    codebook: u8,
    huff_lsbs: u8,
}

impl Default for ChannelState {
    fn default() -> Self {
        Self {
            fir: FilterState::default(),
            iir: FilterState::default(),
            huff_offset: 0,
            codebook: 0,
            huff_lsbs: 24,
        }
    }
}

#[derive(Debug, Clone)]
struct SubstreamState {
    restart_seen: bool,
    min_chan: usize,
    max_chan: usize,
    max_matrix_chan: usize,
    noise_shift: u8,
    noisegen_seed: u32,
    data_check_present: bool,
    lossless_check_data: u32,
    samples_decoded_since_restart: bool,
    ch_assign: [usize; MAX_MLP_CHANNELS],
    param_presence_flags: u8,
    blocksize: usize,
    num_primitive_matrices: usize,
    matrix_out_ch: [usize; MAX_MATRICES],
    lsb_bypass: [bool; MAX_MATRICES],
    matrix_coeff: [[i32; MAX_MLP_CHANNELS]; MAX_MATRICES],
    output_shift: [i8; MAX_MLP_CHANNELS],
    quant_step_size: [u8; MAX_MLP_CHANNELS],
    channels: [ChannelState; MAX_MLP_CHANNELS],
    #[cfg(test)]
    max_huff_lsbs_seen: u8,
}

impl Default for SubstreamState {
    fn default() -> Self {
        Self {
            restart_seen: false,
            min_chan: 0,
            max_chan: 0,
            max_matrix_chan: 0,
            noise_shift: 0,
            noisegen_seed: 0,
            data_check_present: false,
            lossless_check_data: 0,
            samples_decoded_since_restart: false,
            ch_assign: [0, 1, 2, 3, 4, 5, 6, 7],
            param_presence_flags: 0xFF,
            blocksize: 8,
            num_primitive_matrices: 0,
            matrix_out_ch: [0; MAX_MATRICES],
            lsb_bypass: [false; MAX_MATRICES],
            matrix_coeff: [[0; MAX_MLP_CHANNELS]; MAX_MATRICES],
            output_shift: [0; MAX_MLP_CHANNELS],
            quant_step_size: [0; MAX_MLP_CHANNELS],
            channels: std::array::from_fn(|_| ChannelState::default()),
            #[cfg(test)]
            max_huff_lsbs_seen: 0,
        }
    }
}

impl SubstreamState {
    fn reset_for_restart(&mut self) {
        self.param_presence_flags = 0xFF;
        self.num_primitive_matrices = 0;
        self.blocksize = 8;
        self.quant_step_size = [0; MAX_MLP_CHANNELS];
        self.output_shift = [0; MAX_MLP_CHANNELS];
        self.matrix_out_ch = [0; MAX_MATRICES];
        self.lsb_bypass = [false; MAX_MATRICES];
        self.matrix_coeff = [[0; MAX_MLP_CHANNELS]; MAX_MATRICES];
        for ch in &mut self.channels {
            *ch = ChannelState::default();
        }
    }
}

/// Clean-room MIT pure-Rust DVD-Audio MLP (`0xF8726FBB`) decoder.
#[derive(Debug, Clone)]
pub struct MlpDecoder {
    major_sync: Option<MlpMajorSync>,
    /// Target substream index (`None` automatically picks the highest-channel substream).
    selected_substream: Option<usize>,
    substreams: Vec<SubstreamState>,
    verify_lossless_check: bool,
}

impl Default for MlpDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl MlpDecoder {
    /// Creates a new MLP decoder with strict CRC, parity, check-nibble, and lossless-check verification.
    #[must_use]
    pub fn new() -> Self {
        Self {
            major_sync: None,
            selected_substream: None,
            substreams: Vec::new(),
            verify_lossless_check: true,
        }
    }

    /// Selects a specific substream index (e.g. `0` for stereo downmix on 2-substream discs).
    #[must_use]
    pub const fn with_substream(mut self, substream: usize) -> Self {
        self.selected_substream = Some(substream);
        self
    }

    /// Returns the most recently parsed [`MlpMajorSync`], if available.
    #[must_use]
    pub const fn major_sync(&self) -> Option<MlpMajorSync> {
        self.major_sync
    }

    /// Returns the output [`PcmFormat`] (in WAV channel order) once a Major Sync has been seen.
    pub fn output_format(&self) -> Result<PcmFormat, MlpError> {
        let ms = self.major_sync.ok_or(MlpError::MissingMajorSync)?;
        ms.output_pcm_format()
    }

    /// Decodes a single complete MLP Access Unit and appends WAV-ordered signed LE PCM bytes to `out_pcm_le`.
    ///
    /// Returns the number of decoded multi-channel sample frames emitted for this AU.
    #[allow(clippy::too_many_lines)]
    pub fn decode_access_unit(
        &mut self,
        au: &[u8],
        out_pcm_le: &mut Vec<u8>,
    ) -> Result<usize, MlpError> {
        if au.len() < 8 {
            return Err(MlpError::Truncated {
                needed: 8,
                available: au.len(),
            });
        }
        let size_words = ((usize::from(au[0] & 0x0F)) << 8) | usize::from(au[1]);
        let expected_len = size_words * 2;
        if size_words < 4 || expected_len > au.len() {
            return Err(MlpError::InvalidAuSize { words: size_words });
        }
        let au = &au[..expected_len];

        let dir_start = if au.len() >= 32 && au[4..8] == MLP_MAJOR_SYNC {
            let ms = parse_major_sync(&au[4..32])?;
            let changed = self
                .major_sync
                .is_none_or(|prev| prev.num_substreams != ms.num_substreams);
            self.major_sync = Some(ms);
            if changed {
                self.substreams = vec![SubstreamState::default(); usize::from(ms.num_substreams)];
            }
            32usize
        } else {
            4usize
        };

        let ms = self.major_sync.ok_or(MlpError::MissingMajorSync)?;
        let num_substreams = usize::from(ms.num_substreams);

        // Parse Substream Directory (2 bytes per substream, or 4 if bit 15 extra_substream_word is set).
        let mut dir_pos = dir_start;
        let mut entries: Vec<(bool, bool, usize)> = Vec::with_capacity(num_substreams);
        for _ in 0..num_substreams {
            if dir_pos + 2 > au.len() {
                return Err(MlpError::Truncated {
                    needed: dir_pos + 2,
                    available: au.len(),
                });
            }
            let word = u16::from_be_bytes([au[dir_pos], au[dir_pos + 1]]);
            let extra_word = (word & 0x8000) != 0;
            let restart_nonexistent = (word & 0x4000) != 0;
            let crc_present = (word & 0x2000) != 0;
            let end_ptr_bytes = usize::from(word & 0x0FFF) * 2;
            dir_pos += if extra_word { 4 } else { 2 };
            if dir_pos > au.len() {
                return Err(MlpError::Truncated {
                    needed: dir_pos,
                    available: au.len(),
                });
            }
            entries.push((restart_nonexistent, crc_present, end_ptr_bytes));
        }

        // Verify AU header check_nibble across AU[0..4] + substream directory.
        let au_hdr = [au[0], au[1], au[2], au[3]];
        let folded = check_nibble_fold(au_hdr, &au[dir_start..dir_pos]);
        if folded != 0x0F {
            return Err(MlpError::CheckNibbleMismatch { folded });
        }

        let payload_base = dir_pos;
        let target_sub = self
            .selected_substream
            .unwrap_or(num_substreams - 1)
            .min(num_substreams - 1);

        let mut seg_start = 0usize;
        let mut decoded_frames = 0usize;
        let mut shared_samples = [[0i32; MAX_MLP_CHANNELS]; MAX_BLOCKSIZE];
        for (sub_idx, &(restart_nonexistent, crc_present, end_ptr_bytes)) in
            entries.iter().enumerate()
        {
            if end_ptr_bytes < seg_start || payload_base + end_ptr_bytes > au.len() {
                return Err(MlpError::InvalidBitstream(format!(
                    "substream {sub_idx} end pointer {end_ptr_bytes} out of bounds"
                )));
            }
            let seg = &au[payload_base + seg_start..payload_base + end_ptr_bytes];
            seg_start = end_ptr_bytes;

            // Decode substreams up to and including `target_sub` so hierarchical substreams
            // (`min_chan > 0`) inherit lower channels seamlessly from earlier substreams.
            if sub_idx > target_sub {
                continue;
            }

            let bit_payload = if crc_present {
                if seg.len() < 2 {
                    return Err(MlpError::Truncated {
                        needed: 2,
                        available: seg.len(),
                    });
                }
                let body = &seg[..seg.len() - 2];
                let expected_parity = substream_parity(body);
                let actual_parity = seg[seg.len() - 2];
                if expected_parity != actual_parity {
                    return Err(MlpError::SubstreamParityMismatch {
                        substream: sub_idx,
                        expected: expected_parity,
                        actual: actual_parity,
                    });
                }
                let expected_crc = substream_crc8(body);
                let actual_crc = seg[seg.len() - 1];
                if expected_crc != actual_crc {
                    return Err(MlpError::SubstreamCrcMismatch {
                        substream: sub_idx,
                        expected: expected_crc,
                        actual: actual_crc,
                    });
                }
                body
            } else {
                seg
            };

            let emit_pcm = sub_idx == target_sub;
            let frames = decode_substream(
                &mut self.substreams[sub_idx],
                bit_payload,
                ms,
                restart_nonexistent,
                self.verify_lossless_check,
                &mut shared_samples,
                if emit_pcm { Some(out_pcm_le) } else { None },
            )?;
            if emit_pcm {
                decoded_frames = frames;
            }
        }

        Ok(decoded_frames)
    }

    /// Convenience helper: frames and decodes a complete in-memory MLP bitstream into
    /// `(PcmFormat, wav_ordered_pcm_le)`.
    pub fn decode_stream(&mut self, stream: &[u8]) -> Result<(PcmFormat, Vec<u8>), MlpError> {
        let mut framer = MlpFramer::new();
        let mut aus = Vec::new();
        framer.push(stream, &mut aus)?;
        let mut pcm = Vec::new();
        for au in &aus {
            self.decode_access_unit(&au.bytes, &mut pcm)?;
        }
        let format = self.output_format()?;
        Ok((format, pcm))
    }
}

fn decode_substream(
    sub: &mut SubstreamState,
    payload: &[u8],
    ms: MlpMajorSync,
    restart_nonexistent: bool,
    verify_lossless_check: bool,
    shared_samples: &mut [[i32; MAX_MLP_CHANNELS]; MAX_BLOCKSIZE],
    mut out_pcm_le: Option<&mut Vec<u8>>,
) -> Result<usize, MlpError> {
    let mut br = BitReader::new(payload);
    let mut total_samples = 0usize;

    let ch_info = ms.channel_info()?;
    let wav_sources = ch_info.wav_channel_sources();
    let n1 = ch_info.group1.len();
    let out_bits = ms.group1_bits.max(ms.group2_bits.unwrap_or(0));
    // MLP internal sample values are 24-bit MSB-aligned (16-bit sits in bits 23..8 via
    // `quant_step_size` / `output_shift`, 20-bit in bits 23..4, 24-bit in bits 23..0).
    let pcm_right_shift: u8 = match out_bits {
        16 => 8,
        20 => 4,
        _ => 0,
    };

    loop {
        let params_present = br.read_bit()? != 0;
        if params_present {
            let restart_present = br.read_bit()? != 0;
            if restart_present {
                if restart_nonexistent {
                    return Err(MlpError::InvalidBitstream(
                        "restart header present when directory marked restart_nonexistent"
                            .to_owned(),
                    ));
                }
                read_restart_header(sub, &mut br, verify_lossless_check)?;
            }
            if !sub.restart_seen {
                return Err(MlpError::MissingRestartHeader);
            }
            read_decoding_params(sub, &mut br)?;
        }

        if !sub.restart_seen {
            return Err(MlpError::MissingRestartHeader);
        }

        let blocksize = sub.blocksize;
        if blocksize == 0 || total_samples + blocksize > usize::from(ms.samples_per_au) {
            return Err(MlpError::InvalidBitstream(format!(
                "blocksize {blocksize} exceeds AU sample count {}",
                ms.samples_per_au
            )));
        }

        let block_slice = &mut shared_samples[total_samples..total_samples + blocksize];
        let mut bypassed = [[0i32; MAX_MATRICES]; MAX_BLOCKSIZE];
        read_block_data(sub, &mut br, block_slice, &mut bypassed[..blocksize])?;
        rematrix_block(sub, block_slice, &bypassed[..blocksize]);

        // Apply output_shift, accumulate lossless_check, and emit WAV-ordered LE PCM.
        let num_out_ch = sub.max_matrix_chan + 1;
        sub.samples_decoded_since_restart = true;
        for row in block_slice.iter() {
            let mut shifted = [0i32; MAX_MLP_CHANNELS];
            for ch in 0..num_out_ch {
                let s = sub.output_shift[ch];
                let v = if s >= 0 {
                    row[ch].wrapping_shl(u32::from(s.cast_unsigned()))
                } else {
                    row[ch] >> u32::from((-s).cast_unsigned())
                };
                shifted[ch] = sign_extend_24(v);
                let masked = shifted[ch].cast_unsigned() & 0x00FF_FFFF;
                sub.lossless_check_data ^= masked.wrapping_shl(ch as u32);
            }

            if let Some(ref mut pcm_out) = out_pcm_le {
                // Remap through `ch_assign` (MLP stream channel order: Group 1 then Group 2) -> WAV order.
                for &(is_g2, idx_in_group) in &wav_sources {
                    let mlp_logical_ch = if is_g2 {
                        n1 + idx_in_group
                    } else {
                        idx_in_group
                    };
                    let val_24 = if mlp_logical_ch < num_out_ch {
                        let matrix_ch = sub.ch_assign[mlp_logical_ch];
                        shifted.get(matrix_ch).copied().unwrap_or(0)
                    } else {
                        0
                    };
                    let sample_native = val_24 >> pcm_right_shift;
                    write_pcm_le_sample(out_bits, sample_native, pcm_out);
                }
            }
        }

        total_samples += blocksize;
        let is_last_block = br.read_bit()? != 0;
        if is_last_block {
            break;
        }
    }

    if sub.data_check_present && br.remaining() >= 16 {
        let _ = br.read_bits(16)?;
    }

    Ok(total_samples)
}

#[inline]
const fn sign_extend_24(v: i32) -> i32 {
    (v << 8) >> 8
}

fn read_restart_header(
    sub: &mut SubstreamState,
    br: &mut BitReader<'_>,
    verify_lossless_check: bool,
) -> Result<(), MlpError> {
    let start_bit = br.position();
    let sync = br.read_bits(14)? as u16;
    if sync != RESTART_SYNC_WORD {
        return Err(MlpError::InvalidRestartSync(sync));
    }
    let _output_timing = br.read_bits(16)? as u16;
    let min_chan = br.read_bits(4)? as usize;
    let max_chan = br.read_bits(4)? as usize;
    let max_matrix_chan = br.read_bits(4)? as usize;
    let noise_shift = br.read_bits(4)? as u8;
    let noisegen_seed = br.read_bits(23)?;
    br.skip_bits(19)?;
    let data_check_present = br.read_bit()? != 0;
    let lossless_check = br.read_bits(8)? as u8;
    br.skip_bits(16)?;

    if min_chan > max_chan
        || max_matrix_chan >= MAX_MLP_CHANNELS - 2
        || max_chan >= MAX_MLP_CHANNELS - 2
    {
        return Err(MlpError::InvalidBitstream(format!(
            "invalid MLP channel bounds min={min_chan} max={max_chan} max_matrix={max_matrix_chan}"
        )));
    }

    let mut ch_assign = [0usize; MAX_MLP_CHANNELS];
    for slot in ch_assign.iter_mut().take(max_matrix_chan + 1) {
        let assigned = br.read_bits(6)? as usize;
        if assigned > max_matrix_chan {
            return Err(MlpError::InvalidBitstream(format!(
                "ch_assign {assigned} exceeds max_matrix_chan {max_matrix_chan}"
            )));
        }
        *slot = assigned;
    }

    let bit_count = br.position() - start_bit;
    let expected_crc = restart_header_crc8(br.buf, start_bit, bit_count);
    let actual_crc = br.read_bits(8)? as u8;
    if expected_crc != actual_crc {
        return Err(MlpError::RestartCrcMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }

    // Verify accumulated lossless check across the previous restart interval if we have one.
    if verify_lossless_check && sub.samples_decoded_since_restart {
        let mut tmp = sub.lossless_check_data;
        tmp ^= tmp >> 16;
        tmp ^= tmp >> 8;
        let computed = (tmp & 0xFF) as u8;
        if computed != lossless_check {
            return Err(MlpError::LosslessCheckMismatch {
                expected: lossless_check,
                actual: computed,
            });
        }
    }

    sub.restart_seen = true;
    sub.min_chan = min_chan;
    sub.max_chan = max_chan;
    sub.max_matrix_chan = max_matrix_chan;
    sub.noise_shift = noise_shift;
    sub.noisegen_seed = noisegen_seed;
    sub.data_check_present = data_check_present;
    sub.lossless_check_data = 0;
    sub.samples_decoded_since_restart = false;
    sub.ch_assign = ch_assign;
    sub.reset_for_restart();
    Ok(())
}

fn read_decoding_params(sub: &mut SubstreamState, br: &mut BitReader<'_>) -> Result<(), MlpError> {
    if (sub.param_presence_flags & PARAM_PRESENCE_FLAGS) != 0 && br.read_bit()? != 0 {
        sub.param_presence_flags = br.read_bits(8)? as u8;
    }

    if (sub.param_presence_flags & PARAM_BLOCKSIZE) != 0 && br.read_bit()? != 0 {
        let bs = br.read_bits(9)? as usize;
        if bs == 0 || bs > MAX_BLOCKSIZE {
            return Err(MlpError::InvalidBitstream(format!(
                "invalid MLP blocksize {bs}"
            )));
        }
        sub.blocksize = bs;
    }

    if (sub.param_presence_flags & PARAM_MATRIX) != 0 && br.read_bit()? != 0 {
        read_matrix_params(sub, br)?;
    }

    if (sub.param_presence_flags & PARAM_OUTSHIFT) != 0 && br.read_bit()? != 0 {
        for ch in 0..=sub.max_matrix_chan {
            sub.output_shift[ch] = br.read_sbits(4)? as i8;
        }
    }

    if (sub.param_presence_flags & PARAM_QUANTSTEP) != 0 && br.read_bit()? != 0 {
        for ch in 0..=sub.max_chan {
            let qs = br.read_bits(4)? as u8;
            if qs > 15 {
                return Err(MlpError::InvalidBitstream(format!(
                    "invalid quant_step_size {qs}"
                )));
            }
            sub.quant_step_size[ch] = qs;
        }
    }

    for ch in sub.min_chan..=sub.max_chan {
        if br.read_bit()? != 0 {
            read_channel_params(sub, ch, br)?;
        }
    }
    Ok(())
}

fn read_matrix_params(sub: &mut SubstreamState, br: &mut BitReader<'_>) -> Result<(), MlpError> {
    let count = br.read_bits(4)? as usize;
    if count > MAX_MATRICES {
        return Err(MlpError::InvalidBitstream(format!(
            "matrix count {count} exceeds {MAX_MATRICES}"
        )));
    }
    sub.num_primitive_matrices = count;
    for mat in 0..count {
        let out_ch = br.read_bits(4)? as usize;
        let frac_bits = br.read_bits(4)? as usize;
        let lsb_bypass = br.read_bit()? != 0;
        if out_ch > sub.max_matrix_chan {
            return Err(MlpError::InvalidBitstream(format!(
                "matrix output channel {out_ch} exceeds max_matrix_chan {}",
                sub.max_matrix_chan
            )));
        }
        if frac_bits > 14 {
            return Err(MlpError::InvalidBitstream(format!(
                "matrix frac_bits {frac_bits} exceeds 14"
            )));
        }
        sub.matrix_out_ch[mat] = out_ch;
        sub.lsb_bypass[mat] = lsb_bypass;
        sub.matrix_coeff[mat] = [0; MAX_MLP_CHANNELS];

        // Coefficients cover audio channels 0..=max_matrix_chan plus 2 PRNG noise channels.
        for ch in 0..=(sub.max_matrix_chan + 2) {
            if br.read_bit()? != 0 {
                let raw = br.read_sbits(frac_bits + 2)?;
                sub.matrix_coeff[mat][ch] = raw << (14 - frac_bits);
            }
        }
    }
    Ok(())
}

fn read_channel_params(
    sub: &mut SubstreamState,
    ch: usize,
    br: &mut BitReader<'_>,
) -> Result<(), MlpError> {
    if (sub.param_presence_flags & PARAM_FIR) != 0 && br.read_bit()? != 0 {
        read_filter_params(&mut sub.channels[ch].fir, MAX_FIR_ORDER, br)?;
    }
    if (sub.param_presence_flags & PARAM_IIR) != 0 && br.read_bit()? != 0 {
        read_filter_params(&mut sub.channels[ch].iir, MAX_IIR_ORDER, br)?;
    }
    if sub.channels[ch].fir.order > 0
        && sub.channels[ch].iir.order > 0
        && sub.channels[ch].fir.shift != sub.channels[ch].iir.shift
    {
        return Err(MlpError::InvalidBitstream(
            "FIR and IIR filter shifts must match when both are active".to_owned(),
        ));
    }
    if (sub.param_presence_flags & PARAM_HUFFOFFSET) != 0 && br.read_bit()? != 0 {
        sub.channels[ch].huff_offset = br.read_sbits(15)?;
    }
    let codebook = br.read_bits(2)? as u8;
    sub.channels[ch].codebook = codebook;
    let huff_lsbs = br.read_bits(5)? as u8;
    if huff_lsbs > 24 && codebook > 0 {
        return Err(MlpError::InvalidBitstream(format!(
            "huff_lsbs {huff_lsbs} exceeds 24 for codebook {codebook}"
        )));
    }
    if huff_lsbs > 28 {
        return Err(MlpError::InvalidBitstream(format!(
            "huff_lsbs {huff_lsbs} exceeds 28"
        )));
    }
    sub.channels[ch].huff_lsbs = huff_lsbs;
    #[cfg(test)]
    if huff_lsbs > sub.max_huff_lsbs_seen {
        sub.max_huff_lsbs_seen = huff_lsbs;
    }
    Ok(())
}

fn read_filter_params(
    filter: &mut FilterState,
    max_order: usize,
    br: &mut BitReader<'_>,
) -> Result<(), MlpError> {
    let order = br.read_bits(4)? as usize;
    if order > max_order {
        return Err(MlpError::InvalidBitstream(format!(
            "filter order {order} exceeds max {max_order}"
        )));
    }
    filter.order = order;
    if order == 0 {
        filter.shift = 0;
        filter.coeff = [0; MAX_FIR_ORDER];
        return Ok(());
    }
    filter.shift = br.read_bits(4)? as u8;
    let coeff_bits = br.read_bits(5)? as usize;
    let coeff_shift = br.read_bits(3)? as usize;
    if coeff_bits == 0 || coeff_bits + coeff_shift > 16 {
        return Err(MlpError::InvalidBitstream(format!(
            "invalid filter coeff_bits={coeff_bits} coeff_shift={coeff_shift}"
        )));
    }
    filter.coeff = [0; MAX_FIR_ORDER];
    for coeff in filter.coeff.iter_mut().take(order) {
        *coeff = br.read_sbits(coeff_bits)? << coeff_shift;
    }
    if br.read_bit()? != 0 {
        let state_bits = br.read_bits(4)? as usize;
        let state_shift = br.read_bits(4)? as usize;
        filter.state = [0; MAX_FIR_ORDER];
        for state in filter.state.iter_mut().take(order) {
            *state = br.read_sbits(state_bits)? << state_shift;
        }
    }
    Ok(())
}

fn read_block_data(
    sub: &mut SubstreamState,
    br: &mut BitReader<'_>,
    sample_buf: &mut [[i32; MAX_MLP_CHANNELS]],
    bypassed: &mut [[i32; MAX_MATRICES]],
) -> Result<(), MlpError> {
    // Precompute per-channel sign_huff_offset and lsb_bits.
    let mut lsb_bits_arr = [0usize; MAX_MLP_CHANNELS];
    let mut sign_offset_arr = [0i32; MAX_MLP_CHANNELS];
    for ch in sub.min_chan..=sub.max_chan {
        let qs = sub.quant_step_size[ch];
        let huff_lsbs = sub.channels[ch].huff_lsbs;
        if huff_lsbs < qs {
            return Err(MlpError::InvalidBitstream(format!(
                "huff_lsbs {huff_lsbs} < quant_step_size {qs} on channel {ch}"
            )));
        }
        let lsb_bits = usize::from(huff_lsbs - qs);
        let cb = sub.channels[ch].codebook;
        let sign_shift = i32::from(huff_lsbs - qs) + if cb > 0 { 2 - i32::from(cb) } else { -1 };
        let mut sign_offset = sub.channels[ch].huff_offset;
        if cb > 0 {
            sign_offset = sign_offset.wrapping_sub(7i32.wrapping_shl(lsb_bits as u32));
        }
        if sign_shift >= 0 {
            sign_offset = sign_offset.wrapping_sub(1i32.wrapping_shl(sign_shift.cast_unsigned()));
        }
        lsb_bits_arr[ch] = lsb_bits;
        sign_offset_arr[ch] = sign_offset;
    }

    for (s_idx, row) in sample_buf.iter_mut().enumerate() {
        for mat in 0..sub.num_primitive_matrices {
            if sub.lsb_bypass[mat] {
                bypassed[s_idx][mat] = br.read_bit()?.cast_signed();
            }
        }
        for ch in sub.min_chan..=sub.max_chan {
            let cb = sub.channels[ch].codebook;
            let lsb_bits = lsb_bits_arr[ch];
            let mut val = sign_offset_arr[ch];
            if cb > 0 {
                let sym = br.read_huff_symbol(cb)?;
                val = val.wrapping_add(sym.wrapping_shl(lsb_bits as u32));
            }
            if lsb_bits > 0 {
                val = val.wrapping_add(br.read_bits(lsb_bits)?.cast_signed());
            }
            let qs = sub.quant_step_size[ch];
            let residual = val.wrapping_shl(u32::from(qs));

            let sample = apply_channel_filter(&mut sub.channels[ch], residual, qs);
            row[ch] = sample;
        }
    }

    Ok(())
}

fn apply_channel_filter(ch: &mut ChannelState, residual: i32, quant_step_size: u8) -> i32 {
    let fir_order = ch.fir.order;
    let iir_order = ch.iir.order;

    let (pred, result) = if fir_order == 0 && iir_order == 0 {
        (0, sign_extend_24(residual))
    } else {
        let filter_shift = if fir_order > 0 {
            ch.fir.shift
        } else {
            ch.iir.shift
        };
        let mut accum = 0i64;
        for i in 0..fir_order {
            accum += i64::from(ch.fir.state[i]) * i64::from(ch.fir.coeff[i]);
        }
        for i in 0..iir_order {
            accum += i64::from(ch.iir.state[i]) * i64::from(ch.iir.coeff[i]);
        }
        let mask = !((1i32 << quant_step_size) - 1);
        let pred = ((accum >> filter_shift) as i32) & mask;
        (pred, sign_extend_24(pred.wrapping_add(residual)))
    };

    // Always maintain the 8-sample FIR and 4-sample IIR delay lines across blocks so a
    // subsequent block enabling FIR/IIR without `state_present` sees the exact prior samples.
    for i in (1..MAX_FIR_ORDER).rev() {
        ch.fir.state[i] = ch.fir.state[i - 1];
    }
    ch.fir.state[0] = result;
    for i in (1..MAX_IIR_ORDER).rev() {
        ch.iir.state[i] = ch.iir.state[i - 1];
    }
    ch.iir.state[0] = result.wrapping_sub(pred);

    result
}

fn rematrix_block(
    sub: &mut SubstreamState,
    sample_buf: &mut [[i32; MAX_MLP_CHANNELS]],
    bypassed: &[[i32; MAX_MATRICES]],
) {
    // Generate 2 PRNG noise channels using MLP's 23-bit LFSR (`noise_type == 0`).
    let mut seed = sub.noisegen_seed;
    let noise_c0 = sub.max_matrix_chan + 1;
    let noise_c1 = sub.max_matrix_chan + 2;
    for row in sample_buf.iter_mut() {
        let seed_shr7 = (seed >> 7) as u16;
        let n0 = i32::from(((seed >> 15) as u8).cast_signed()) << sub.noise_shift;
        let n1 = i32::from((seed_shr7 as u8).cast_signed()) << sub.noise_shift;
        row[noise_c0] = n0;
        row[noise_c1] = n1;
        seed = ((seed << 16) ^ u32::from(seed_shr7) ^ (u32::from(seed_shr7) << 5)) & 0x007F_FFFF;
    }
    sub.noisegen_seed = seed;

    for mat in 0..sub.num_primitive_matrices {
        let dest = sub.matrix_out_ch[mat];
        let mask = !((1i32 << sub.quant_step_size[dest]) - 1);
        for (s_idx, row) in sample_buf.iter_mut().enumerate() {
            let mut accum = 0i64;
            for ch in 0..=(sub.max_matrix_chan + 2) {
                let coeff = sub.matrix_coeff[mat][ch];
                if coeff != 0 {
                    accum += i64::from(row[ch]) * i64::from(coeff);
                }
            }
            let base = ((accum >> 14) as i32) & mask;
            row[dest] = sign_extend_24(base.wrapping_add(bypassed[s_idx][mat]));
        }
    }
}

/// Minimal MSB-first bit writer for building valid synthetic MLP Access Units.
#[derive(Debug, Default)]
struct BitWriter {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl BitWriter {
    fn push_bits(&mut self, value: u32, count: usize) {
        for shift in (0..count).rev() {
            let bit = ((value >> shift) & 1) as u8;
            let byte_idx = self.bit_len / 8;
            let bit_idx = 7 - (self.bit_len % 8);
            if byte_idx == self.bytes.len() {
                self.bytes.push(0);
            }
            self.bytes[byte_idx] |= bit << bit_idx;
            self.bit_len += 1;
        }
    }

    fn finish_even_bytes(mut self) -> Vec<u8> {
        if !self.bytes.len().is_multiple_of(2) {
            self.bytes.push(0);
        }
        self.bytes
    }
}

/// Encodes interleaved WAV-ordered signed PCM samples into a valid spec-compliant
/// DVD-Audio MLP (`0xF8726FBB`) elementary stream (using raw codebook 0 / `huff_lsbs`
/// with full Major Sync CRC-16, Restart Header CRC-8, substream parity + CRC-8, and
/// exact `lossless_check` verification bytes).
///
/// Primarily intended for synthetic DVD-Audio fixtures and round-trip decoder verification.
#[allow(clippy::too_many_lines)]
pub fn encode_uncompressed_mlp_stream(
    sample_rate_hz: u32,
    bits_per_sample: u8,
    channel_assignment: u8,
    wav_interleaved_samples: &[i32],
) -> Result<Vec<u8>, MlpError> {
    use crate::ifo::{encode_bit_depth_nibble, encode_sample_rate_nibble};

    let ch_info = channel_assignment_info(channel_assignment)?;
    let channels = usize::from(ch_info.total_channels());
    if channels == 0 || !wav_interleaved_samples.len().is_multiple_of(channels) {
        return Err(MlpError::InvalidBitstream(
            "input samples are not aligned to channel count".to_owned(),
        ));
    }
    let total_frames = wav_interleaved_samples.len() / channels;
    let rate_code = encode_sample_rate_nibble(Some(sample_rate_hz))?;
    let bits_code = encode_bit_depth_nibble(Some(bits_per_sample))?;
    let samples_per_au: usize = match rate_code {
        0 | 8 => 40,
        1 | 9 => 80,
        2 | 10 => 160,
        other => return Err(IfoError::UnsupportedSampleRateCode(other).into()),
    };
    if total_frames == 0 || !total_frames.is_multiple_of(samples_per_au) {
        return Err(MlpError::InvalidBitstream(format!(
            "total_frames {total_frames} must be a non-zero multiple of samples_per_au {samples_per_au}"
        )));
    }

    let wav_sources = ch_info.wav_channel_sources();
    let n1 = ch_info.group1.len();
    // Map logical MLP channel index -> WAV interleaved column index.
    let mut mlp_to_wav = vec![0usize; channels];
    for (wav_col, &(is_g2, idx_in_group)) in wav_sources.iter().enumerate() {
        let mlp_ch = if is_g2 {
            n1 + idx_in_group
        } else {
            idx_in_group
        };
        mlp_to_wav[mlp_ch] = wav_col;
    }

    // Build 28-byte Major Sync header.
    let mut ms = [0u8; 28];
    ms[0..4].copy_from_slice(&MLP_MAJOR_SYNC);
    let g2_bits = if ch_info.group2.is_empty() {
        0x0F
    } else {
        bits_code
    };
    let g2_rate = if ch_info.group2.is_empty() {
        0x0F
    } else {
        rate_code
    };
    ms[4] = (bits_code << 4) | g2_bits;
    ms[5] = (rate_code << 4) | g2_rate;
    ms[7] = channel_assignment & 0x1F;
    ms[8..10].copy_from_slice(&MLP_MAJOR_SYNC_SIGNATURE.to_be_bytes());
    ms[14] = 0x80; // VBR
    ms[15] = 0x80;
    ms[16] = 0x10; // 1 substream
    let mut prefix = [0u8; 26];
    prefix.copy_from_slice(&ms[0..26]);
    ms[26..28].copy_from_slice(&major_sync_crc16(&prefix).to_be_bytes());

    let quant_step: u8 = match bits_per_sample {
        16 => 8,
        20 => 4,
        _ => 0,
    };
    let lsb_bits = usize::from(bits_per_sample);
    let huff_lsbs = bits_per_sample + quant_step;
    let sign_bias: i32 = 1i32 << (lsb_bits - 1);

    let mut out = Vec::new();
    let num_aus = total_frames / samples_per_au;
    let mut prev_lossless_check_acc = 0u32;

    for au_idx in 0..num_aus {
        let is_major = au_idx.is_multiple_of(8);
        let input_timing = ((au_idx * samples_per_au) & 0xFFFF) as u16;
        let output_timing = input_timing.wrapping_add(samples_per_au as u16);

        let mut bw = BitWriter::default();
        // params_present = 1
        bw.push_bits(1, 1);
        // restart_header_present = is_major
        bw.push_bits(u32::from(is_major), 1);
        if is_major {
            let rh_start = bw.bit_len;
            bw.push_bits(u32::from(RESTART_SYNC_WORD), 14);
            bw.push_bits(u32::from(output_timing), 16);
            bw.push_bits(0, 4); // min_chan
            bw.push_bits((channels - 1) as u32, 4); // max_chan
            bw.push_bits((channels - 1) as u32, 4); // max_matrix_chan
            bw.push_bits(0, 4); // noise_shift
            bw.push_bits(0x0012_3456, 23); // noisegen_seed
            bw.push_bits(0, 19); // reserved
            bw.push_bits(0, 1); // data_check_present
            let mut tmp = prev_lossless_check_acc;
            tmp ^= tmp >> 16;
            tmp ^= tmp >> 8;
            let lc = (tmp & 0xFF) as u8;
            bw.push_bits(u32::from(lc), 8);
            bw.push_bits(0, 16); // reserved
            for ch in 0..channels {
                bw.push_bits(ch as u32, 6);
            }
            let crc = restart_header_crc8(&bw.bytes, rh_start, bw.bit_len - rh_start);
            bw.push_bits(u32::from(crc), 8);
            prev_lossless_check_acc = 0;

            // Decoding params on restart:
            bw.push_bits(0, 1); // keep param_presence_flags = 0xFF
            bw.push_bits(1, 1); // blocksize present
            bw.push_bits(samples_per_au as u32, 9);
            bw.push_bits(0, 1); // no matrix
            bw.push_bits(0, 1); // output_shift = 0
            bw.push_bits(u32::from(quant_step != 0), 1); // quant_step_size
            if quant_step != 0 {
                for _ in 0..channels {
                    bw.push_bits(u32::from(quant_step), 4);
                }
            }
            for _ in 0..channels {
                bw.push_bits(1, 1); // channel params present
                bw.push_bits(0, 1); // no FIR
                bw.push_bits(0, 1); // no IIR
                bw.push_bits(0, 1); // no huff_offset
                bw.push_bits(0, 2); // codebook = 0 (uncompressed offset-binary)
                bw.push_bits(u32::from(huff_lsbs), 5); // huff_lsbs
            }
        } else {
            // Minor AU: no param updates needed (all flags 0).
            bw.push_bits(0, 1); // param_presence_flags
            bw.push_bits(0, 1); // blocksize
            bw.push_bits(0, 1); // matrix
            bw.push_bits(0, 1); // outshift
            bw.push_bits(0, 1); // quantstep
            for _ in 0..channels {
                bw.push_bits(0, 1); // channel params unchanged
            }
        }

        // Write `samples_per_au` sample frames.
        for s in 0..samples_per_au {
            let frame_idx = au_idx * samples_per_au + s;
            for (mlp_ch, &wav_col) in mlp_to_wav.iter().enumerate() {
                let native = wav_interleaved_samples[frame_idx * channels + wav_col];
                let shifted_24 = sign_extend_24(native << quant_step);
                let masked = shifted_24.cast_unsigned() & 0x00FF_FFFF;
                prev_lossless_check_acc ^= masked.wrapping_shl(mlp_ch as u32);

                let encoded = native.wrapping_add(sign_bias).cast_unsigned();
                bw.push_bits(encoded, lsb_bits);
            }
        }

        bw.push_bits(1, 1); // is_last_block = 1
        let mut sub_seg = bw.finish_even_bytes();
        let parity = substream_parity(&sub_seg);
        let crc = substream_crc8(&sub_seg);
        sub_seg.push(parity);
        sub_seg.push(crc);

        let end_ptr_words = (sub_seg.len() / 2) as u16;
        let mut sub_dir_word = (end_ptr_words & 0x0FFF) | 0x2000; // crc_present = 1
        if !is_major {
            sub_dir_word |= 0x4000; // restart_nonexistent = 1
        }
        let sub_dir = sub_dir_word.to_be_bytes();

        let total_bytes = 4 + if is_major { 28 } else { 0 } + 2 + sub_seg.len();
        let total_words = (total_bytes / 2) as u16;
        let mut au_hdr = [
            ((total_words >> 8) & 0x0F) as u8,
            (total_words & 0xFF) as u8,
            (input_timing >> 8) as u8,
            (input_timing & 0xFF) as u8,
        ];
        let nibble = compute_check_nibble(au_hdr, &sub_dir);
        au_hdr[0] |= nibble << 4;

        out.extend_from_slice(&au_hdr);
        if is_major {
            out.extend_from_slice(&ms);
        }
        out.extend_from_slice(&sub_dir);
        out.extend_from_slice(&sub_seg);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lpcm::read_pcm_le_sample;

    #[test]
    fn round_trips_synthetic_mlp_16bit_stereo_and_24bit_51_with_crc_and_lossless_check() {
        // Regression: verifies full AU framing, check_nibble, Major Sync CRC-16, Restart Header
        // CRC-8, substream parity+CRC-8, lossless_check across restart boundaries, and channel remapping.
        for (rate, bits, assign) in [
            (48_000u32, 16u8, 1u8),
            (96_000, 24, 20),
            (192_000, 24, 1),
            (44_100, 20, 0),
        ] {
            let ch = usize::from(channel_assignment_info(assign).unwrap().total_channels());
            let samples_per_au: usize = match rate {
                44_100 | 48_000 => 40,
                88_200 | 96_000 => 80,
                _ => 160,
            };
            // 10 AUs spans across a second Major Sync + Restart Header at AU 8 (checking lossless_check!).
            let frames = samples_per_au * 10;
            let max_mag = (1i32 << (bits - 1)) - 1;
            let mut input = Vec::with_capacity(frames * ch);
            for f in 0..frames {
                for c in 0..ch {
                    let fi = i32::from(f as u16);
                    let ci = i32::from(c as u16);
                    let s = ((fi * 9_137 + ci * 4_513) % max_mag)
                        * if (f + c).is_multiple_of(2) { 1 } else { -1 };
                    input.push(s);
                }
            }

            let encoded = encode_uncompressed_mlp_stream(rate, bits, assign, &input).unwrap();
            let mut decoder = MlpDecoder::new();
            let (fmt, pcm_le) = decoder.decode_stream(&encoded).unwrap();
            assert_eq!(fmt.sample_rate_hz, rate);
            assert_eq!(fmt.bits_per_sample, bits);
            assert_eq!(fmt.channels as usize, ch);

            let bps = fmt.bytes_per_sample();
            assert_eq!(pcm_le.len(), frames * ch * bps);
            for (idx, &expected) in input.iter().enumerate() {
                let actual = read_pcm_le_sample(bits, &pcm_le[idx * bps..(idx + 1) * bps]);
                assert_eq!(
                    actual, expected,
                    "sample mismatch at rate={rate} bits={bits} assign={assign} idx={idx}"
                );
            }
        }
    }

    #[test]
    fn rejects_corrupted_check_nibble_major_sync_crc_and_substream_crc() {
        let input = vec![1234i32; 80]; // 40 stereo frames @ 48 kHz
        let valid = encode_uncompressed_mlp_stream(48_000, 16, 1, &input).unwrap();

        let mut bad_nibble = valid.clone();
        bad_nibble[0] ^= 0x10;
        let mut dec = MlpDecoder::new();
        assert!(matches!(
            dec.decode_access_unit(&bad_nibble, &mut Vec::new()),
            Err(MlpError::CheckNibbleMismatch { .. })
        ));

        let mut bad_ms_crc = valid.clone();
        bad_ms_crc[30] ^= 0x01;
        let mut dec = MlpDecoder::new();
        assert!(matches!(
            dec.decode_access_unit(&bad_ms_crc, &mut Vec::new()),
            Err(MlpError::MajorSyncCrcMismatch { .. })
        ));

        let mut bad_sub_crc = valid;
        let last = bad_sub_crc.len() - 1;
        bad_sub_crc[last] ^= 0x80;
        let mut dec = MlpDecoder::new();
        assert!(matches!(
            dec.decode_access_unit(&bad_sub_crc, &mut Vec::new()),
            Err(MlpError::SubstreamCrcMismatch { .. })
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cross_verifies_bit_exact_decoding_against_ffmpeg_encoded_mlp_streams() {
        // Black-box validation against real MLP streams encoded by system `ffmpeg` (when installed),
        // exercising FIR/IIR filters, primitive matrices, Huffman codebooks 1..3, output shifts,
        // and lossless checks across 16-bit stereo, 24-bit stereo, and 24-bit 5.1!
        let Ok(probe) = std::process::Command::new("ffmpeg")
            .arg("-version")
            .output()
        else {
            return;
        };
        if !probe.status.success() {
            return;
        }

        let tmp = std::env::temp_dir().join(format!("uvrip_dvda_mlp_cross_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);

        for (tag, rate, channels, sample_fmt, bits, expected_layout) in [
            ("s16_stereo_48k", 48_000u32, 2u8, "s16p", 16u8, "stereo"),
            ("s24_stereo_96k", 96_000, 2, "s32p", 24, "stereo"),
            ("s24_stereo_192k", 192_000, 2, "s32p", 24, "stereo"),
            ("s24_51_48k", 48_000, 6, "s32p", 24, "5.1"),
            ("s24_51_96k", 96_000, 6, "s32p", 24, "5.1"),
            ("s16_mono_44k", 44_100, 1, "s16p", 16, "mono"),
        ] {
            let mlp_path = tmp.join(format!("{tag}.mlp"));
            let ref_wav_path = tmp.join(format!("{tag}_ref.wav"));

            // Generate a rich multi-frequency test signal and encode with ffmpeg's MLP encoder.
            let filter = match channels {
                1 => format!("sine=frequency=440:sample_rate={rate}:duration=0.08"),
                2 => format!(
                    "aevalsrc=0.4*sin(2*PI*440*t)+0.25*sin(2*PI*1320*t)|0.35*sin(2*PI*660*t)-0.2*cos(2*PI*990*t):s={rate}:d=0.08"
                ),
                6 => format!(
                    "aevalsrc=0.3*sin(2*PI*220*t)|0.3*sin(2*PI*330*t)|0.3*sin(2*PI*440*t)|0.2*sin(2*PI*80*t)|0.25*sin(2*PI*550*t)|0.25*sin(2*PI*660*t):c=5.1:s={rate}:d=0.06"
                ),
                _ => unreachable!(),
            };
            let enc = std::process::Command::new("ffmpeg")
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-y",
                    "-f",
                    "lavfi",
                    "-i",
                    &filter,
                    "-channel_layout",
                    expected_layout,
                    "-sample_fmt",
                    sample_fmt,
                    "-strict",
                    "-2",
                    "-c:a",
                    "mlp",
                    "-f",
                    "mlp",
                ])
                .arg(&mlp_path)
                .output()
                .expect("spawn ffmpeg encode");
            assert!(
                enc.status.success(),
                "ffmpeg mlp encode failed for {tag}: {}",
                String::from_utf8_lossy(&enc.stderr)
            );

            // Decode the exact same .mlp file using ffmpeg to raw PCM for bit-exact reference!
            let pcm_codec = if bits == 16 { "pcm_s16le" } else { "pcm_s24le" };
            let dec_out = std::process::Command::new("ffmpeg")
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-y",
                    "-f",
                    "mlp",
                    "-i",
                ])
                .arg(&mlp_path)
                .args([
                    "-c:a",
                    pcm_codec,
                    "-f",
                    if bits == 16 { "s16le" } else { "s24le" },
                ])
                .arg(&ref_wav_path)
                .output()
                .expect("spawn ffmpeg decode");
            assert!(
                dec_out.status.success(),
                "ffmpeg mlp decode failed for {tag}: {}",
                String::from_utf8_lossy(&dec_out.stderr)
            );

            let mlp_bytes = std::fs::read(&mlp_path).unwrap();
            let ref_pcm = std::fs::read(&ref_wav_path).unwrap();

            let mut decoder = MlpDecoder::new();
            let (fmt, our_pcm) = decoder
                .decode_stream(&mlp_bytes)
                .unwrap_or_else(|e| panic!("MlpDecoder failed on {tag}: {e}"));

            assert_eq!(fmt.sample_rate_hz, rate, "rate mismatch on {tag}");
            assert_eq!(fmt.channels, channels, "channels mismatch on {tag}");
            assert_eq!(fmt.bits_per_sample, bits, "bits mismatch on {tag}");
            assert_eq!(
                our_pcm.len(),
                ref_pcm.len(),
                "PCM byte length mismatch on {tag}"
            );
            if our_pcm != ref_pcm {
                let bps = fmt.bytes_per_sample();
                let mut diffs = 0;
                for i in 0..(our_pcm.len() / bps) {
                    let a = read_pcm_le_sample(bits, &our_pcm[i * bps..(i + 1) * bps]);
                    let b = read_pcm_le_sample(bits, &ref_pcm[i * bps..(i + 1) * bps]);
                    if a != b {
                        if diffs < 12 {
                            eprintln!(
                                "{tag} diff at sample {i}: ours={a} ({a:#x}) ref={b} ({b:#x})"
                            );
                        }
                        diffs += 1;
                    }
                }
                panic!("BIT-EXACT PCM mismatch against ffmpeg on {tag}: {diffs} diffs");
            }
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cross_verifies_adversarial_24bit_ffmpeg_mlp_streams_with_25bit_residuals() {
        // Regression: adversarial 24-bit signals (sharp impulses, chirps, extremes, noise) cause
        // FIR prediction overshoot that ffmpeg encodes with `(codebook=0, huff_lsbs=25, qs=0)`.
        // Verifies MlpDecoder decodes all 7 adversarial layouts bit-exact against ffmpeg.
        let Ok(probe) = std::process::Command::new("ffmpeg")
            .arg("-version")
            .output()
        else {
            return;
        };
        if !probe.status.success() {
            return;
        }

        let tmp = std::env::temp_dir().join(format!("uvrip_dvda_mlp_adv24_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);

        // Deterministic PRNG + sharp transients + full-scale extremes across 7 layouts.
        let cases: &[(&str, u32, usize, &str)] = &[
            ("stereo_24_192_transients_noise", 192_000, 2, "stereo"),
            ("s51_24_96_correlated_transients", 96_000, 6, "5.1"),
            ("stereo_24_176k4_chirp", 176_400, 2, "stereo"),
            ("stereo_24_88k2_extremes", 88_200, 2, "stereo"),
            ("quad_24_48_40", 48_000, 4, "quad"),
            ("ch50_24_48", 48_000, 5, "5.0"),
            ("ch31_24_48", 48_000, 4, "3.1"),
        ];

        let mut saw_huff_lsbs_25 = false;
        for &(tag, rate, channels, layout) in cases {
            let frames = (rate as usize / 15).max(3200); // ~67 ms
            let mut raw_pcm = Vec::with_capacity(frames * channels * 3);
            let mut rng = 0x1234_5678_9ABC_DEF0u64 ^ (rate as u64) ^ ((channels as u64) << 40);
            for f in 0..frames {
                let t = (f as f64) / f64::from(rate);
                // Smooth correlated base wave makes ffmpeg pick strong FIR predictors,
                // while abrupt full-scale opposite-sign transients force 25-bit residuals!
                let base = (2.0 * std::f64::consts::PI * 330.0 * t).sin();
                for ch in 0..channels {
                    rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    let small_noise = (((rng >> 48) as i32) - 32_768) * 16;
                    let val: i32 = if tag.contains("extremes") {
                        if (f + ch).is_multiple_of(2) {
                            0x007F_FFFF
                        } else {
                            -0x0080_0000
                        }
                    } else if tag.contains("chirp") {
                        let freq = 200.0 + 35_000.0 * t;
                        let s = (2.0 * std::f64::consts::PI * freq * t * (ch as f64 + 1.0)).sin();
                        let v = (s * 8_300_000.0) as i32;
                        if f % 23 == 0 {
                            -v
                        } else {
                            v
                        }
                    } else if f % 7 == 0 {
                        if base >= 0.0 {
                            -0x0080_0000
                        } else {
                            0x007F_FFFF
                        }
                    } else {
                        ((base * 8_000_000.0) as i32).saturating_add(small_noise)
                    };
                    let clamped = val.clamp(-0x0080_0000, 0x007F_FFFF);
                    write_pcm_le_sample(24, clamped, &mut raw_pcm);
                }
            }

            let in_raw = tmp.join(format!("{tag}.s24"));
            let mlp_path = tmp.join(format!("{tag}.mlp"));
            let ref_pcm_path = tmp.join(format!("{tag}_ref.s24"));
            std::fs::write(&in_raw, &raw_pcm).unwrap();

            let enc = std::process::Command::new("ffmpeg")
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-y",
                    "-f",
                    "s24le",
                    "-ar",
                    &rate.to_string(),
                    "-ac",
                    &channels.to_string(),
                    "-channel_layout",
                    layout,
                    "-i",
                ])
                .arg(&in_raw)
                .args([
                    "-sample_fmt",
                    "s32p",
                    "-strict",
                    "-2",
                    "-c:a",
                    "mlp",
                    "-f",
                    "mlp",
                ])
                .arg(&mlp_path)
                .output()
                .expect("spawn ffmpeg encode");
            assert!(
                enc.status.success(),
                "ffmpeg encode failed for {tag}: {}",
                String::from_utf8_lossy(&enc.stderr)
            );

            let dec = std::process::Command::new("ffmpeg")
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-y",
                    "-f",
                    "mlp",
                    "-i",
                ])
                .arg(&mlp_path)
                .args(["-c:a", "pcm_s24le", "-f", "s24le"])
                .arg(&ref_pcm_path)
                .output()
                .expect("spawn ffmpeg decode");
            assert!(
                dec.status.success(),
                "ffmpeg decode failed for {tag}: {}",
                String::from_utf8_lossy(&dec.stderr)
            );

            let mlp_bytes = std::fs::read(&mlp_path).unwrap();
            let ref_pcm = std::fs::read(&ref_pcm_path).unwrap();

            let mut au_framer = MlpFramer::new();
            let mut aus = Vec::new();
            au_framer.push(&mlp_bytes, &mut aus).unwrap();
            let mut decoder = MlpDecoder::new();
            let mut our_pcm = Vec::new();
            for au in &aus {
                decoder
                    .decode_access_unit(&au.bytes, &mut our_pcm)
                    .unwrap_or_else(|e| panic!("MlpDecoder failed on adversarial {tag}: {e}"));
                if decoder
                    .substreams
                    .iter()
                    .any(|s| s.max_huff_lsbs_seen >= 25)
                {
                    saw_huff_lsbs_25 = true;
                }
            }
            assert_eq!(our_pcm, ref_pcm, "bit-exact mismatch on {tag}");
        }

        assert!(
            saw_huff_lsbs_25,
            "adversarial test signals should exercise codebook=0, huff_lsbs>=25"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
