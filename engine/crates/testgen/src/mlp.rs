//! Pure-Rust Dolby `TrueHD` / MLP checksum, check-nibble, and bitstream helpers.
//!
//! Exposed cleanly so downstream muxers (such as Milestone 2 `bdmv-mux`) and
//! synthetic fixture generators share identical specification math without
//! duplicating bit-level CRC definitions.

/// `TrueHD` (`FBA`) 4-byte major sync word.
pub const TRUEHD_MAJOR_SYNC: [u8; 4] = [0xF8, 0x72, 0x6F, 0xBA];

/// Legacy MLP (`FBB`) 4-byte major sync word.
pub const MLP_MAJOR_SYNC: [u8; 4] = [0xF8, 0x72, 0x6F, 0xBB];

/// Standard 14-bit Restart Header sync word (`noise_type == 0`).
pub const RESTART_HEADER_SYNC_EA: u16 = 0x31EA;

/// Extended 14-bit Restart Header sync word (`noise_type == 1`).
pub const RESTART_HEADER_SYNC_EB: u16 = 0x31EB;

/// `TrueHD` Restart Header CRC-8 generator polynomial (`x^8 + x^4 + x^3 + x^2 + 1`).
pub const RESTART_CRC8_POLY: u8 = 0x1D;

/// `TrueHD` Restart Header CRC-8 initial value.
pub const RESTART_CRC8_INIT: u8 = 0x00;

/// `TrueHD` Substream segment CRC-8 generator polynomial.
pub const SUBSTREAM_CRC8_POLY: u8 = 0x63;

/// `TrueHD` Substream segment CRC-8 initial value.
pub const SUBSTREAM_CRC8_INIT: u8 = 0xA2;

/// `TrueHD` Substream segment XOR parity final mask.
pub const SUBSTREAM_PARITY_XOR: u8 = 0xA9;

/// `TrueHD` Major Sync CRC-16 generator polynomial.
pub const MAJOR_SYNC_CRC16_POLY: u16 = 0x002D;

/// Computes the 4-bit `TrueHD`/MLP access-unit check nibble for the 4-byte AU
/// header (`au_header[0]` top 4 bits ignored) plus the substream directory bytes.
///
/// The returned nibble `n` (`0..=0xF`) ensures that once placed in the top 4
/// bits of `au_header[0]`, combining `au_header[0..4]` and `substream_dir` via
/// XOR yields `xor_byte` satisfying `((xor_byte >> 4) ^ xor_byte) & 0x0F == 0x0F`.
#[must_use]
pub fn compute_check_nibble(au_header: [u8; 4], substream_dir: &[u8]) -> u8 {
    let mut xor_byte = (au_header[0] & 0x0F) ^ au_header[1] ^ au_header[2] ^ au_header[3];
    for &b in substream_dir {
        xor_byte ^= b;
    }
    (((xor_byte >> 4) ^ xor_byte) ^ 0x0F) & 0x0F
}

/// Verifies the top-4-bit AU `check_nibble` across `au_header[0..4]` and
/// `substream_dir`, returning the folded nibble (`0x0F` when valid).
#[must_use]
pub fn check_nibble_fold(au_header: [u8; 4], substream_dir: &[u8]) -> u8 {
    let mut xor_byte = au_header[0] ^ au_header[1] ^ au_header[2] ^ au_header[3];
    for &b in substream_dir {
        xor_byte ^= b;
    }
    ((xor_byte >> 4) ^ xor_byte) & 0x0F
}

/// Computes the unaugmented MSB-first CRC-8 (`poly = 0x1D`, `init = 0x00`) over
/// `bit_count` bits starting at `start_bit` inside `buf`.
///
/// In a `TrueHD` substream whose Restart Header begins right after the 2-bit
/// `(params_present=1, restart_header_present=1)` prefix, `start_bit` is `2`
/// (masking off the top 2 bits of `buf[0]`, matching the MLP Restart Header
/// checksum specification).
#[must_use]
pub fn restart_header_crc8(buf: &[u8], start_bit: usize, bit_count: usize) -> u8 {
    let mut crc = RESTART_CRC8_INIT;
    for offset in 0..bit_count {
        let bit_pos = start_bit + offset;
        let byte_idx = bit_pos / 8;
        let bit_idx = 7 - (bit_pos % 8);
        let bit = (buf[byte_idx] >> bit_idx) & 1;
        let carry = (crc & 0x80) != 0;
        crc = (crc << 1) | bit;
        if carry {
            crc ^= RESTART_CRC8_POLY;
        }
    }
    crc
}

/// Computes the `TrueHD` substream segment trailing parity byte:
/// `(XOR of all payload bytes) ^ 0xA9`.
#[must_use]
pub fn substream_parity(payload: &[u8]) -> u8 {
    let mut acc = 0u8;
    for &b in payload {
        acc ^= b;
    }
    acc ^ SUBSTREAM_PARITY_XOR
}

/// Computes the `TrueHD` substream segment trailing CRC-8 (`poly = 0x63`,
/// `init = 0xA2`, unaugmented MSB-first shift register).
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

/// Computes the `TrueHD` Major Sync 16-bit CRC (`poly = 0x002D`, `init = 0x0000`,
/// unaugmented MSB-first) over the first 26 bytes of the 28-byte major sync
/// header (`AU[4..30]`, excluding `AU[0..4]`).
#[must_use]
pub fn major_sync_crc16(major_sync_prefix_26: &[u8; 26]) -> u16 {
    let mut crc = 0u16;
    for &byte in major_sync_prefix_26 {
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

/// Computes the MAT FIFO advance invariant:
/// `advance = (output_timing - samples_per_au - input_timing) & 0xFFFF`.
#[must_use]
pub const fn mat_advance(output_timing: u16, samples_per_au: u16, input_timing: u16) -> u16 {
    output_timing
        .wrapping_sub(samples_per_au)
        .wrapping_sub(input_timing)
}

/// Returns the number of audio samples per Access Unit for a `TrueHD`
/// `group1_samplerate` 4-bit code (`major_sync[4] >> 4`).
#[must_use]
pub const fn samples_per_au_from_rate_code(rate_code: u8) -> Option<u16> {
    match rate_code {
        0 | 8 => Some(40),   // 48 kHz / 44.1 kHz
        1 | 9 => Some(80),   // 96 kHz / 88.2 kHz
        2 | 10 => Some(160), // 192 kHz / 176.4 kHz
        _ => None,
    }
}

/// Bit-level writer for constructing valid `TrueHD` substream segments.
#[derive(Debug, Default)]
pub struct BitWriter {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl BitWriter {
    /// Creates an empty bit writer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes the low `count` bits of `value` in MSB-first order.
    pub fn push_bits(&mut self, value: u32, count: usize) {
        debug_assert!(count <= 32);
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

    /// Returns the total number of written bits so far.
    #[must_use]
    pub const fn bit_len(&self) -> usize {
        self.bit_len
    }

    /// Borrows the currently written backing bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Pads with zero bits to an even byte boundary and returns the byte vector.
    #[must_use]
    pub fn finish_even_bytes(mut self) -> Vec<u8> {
        if self.bytes.len() % 2 == 1 {
            self.bytes.push(0);
        }
        self.bytes
    }
}

/// Builds a spec-compliant 28-byte `TrueHD` Major Sync header (`0xF8726FBA`).
#[must_use]
pub fn build_major_sync_header(rate_code: u8, num_substreams: u8) -> [u8; 28] {
    let mut ms = [0u8; 28];
    ms[0..4].copy_from_slice(&TRUEHD_MAJOR_SYNC);
    ms[4] = (rate_code & 0x0F) << 4;
    ms[5] = 0x00;
    ms[6] = 0x00;
    ms[7] = 0x0F; // 5.1/7.1 channel assignment placeholder
    ms[8] = 0xB7; // MLP/TrueHD major sync signature
    ms[9] = 0x52;
    ms[14] = 0x80; // VBR flag
    ms[15] = 0x80;
    ms[16] = (num_substreams & 0x0F) << 4;

    let mut prefix = [0u8; 26];
    prefix.copy_from_slice(&ms[0..26]);
    let crc = major_sync_crc16(&prefix);
    ms[26..28].copy_from_slice(&crc.to_le_bytes());
    ms
}

/// Options for building a synthetic `TrueHD` substream segment.
#[derive(Debug, Clone, Copy)]
pub struct SubstreamBuildConfig {
    /// Whether a Restart Header (`0x31EA`) is present in block 0.
    pub has_restart_header: bool,
    /// 16-bit `output_timing` written into the Restart Header when present.
    pub output_timing: u16,
    /// `max_matrix_chan` (e.g. `1` for 2-channel substream).
    pub max_matrix_chan: u8,
    /// Whether the substream carries trailing `[parity, crc8]`.
    pub crc_present: bool,
    /// Optional XOR mask applied to the Restart Header CRC byte (for negative tests).
    pub corrupt_restart_crc_xor: u8,
    /// Optional XOR mask applied to the trailing parity byte (for negative tests).
    pub corrupt_parity_xor: u8,
    /// Optional XOR mask applied to the trailing CRC-8 byte (for negative tests).
    pub corrupt_substream_crc_xor: u8,
}

/// Builds a valid (or deliberately mutated) `TrueHD` substream segment whose byte
/// length is guaranteed to be even (16-bit word aligned).
#[must_use]
pub fn build_substream_segment(cfg: SubstreamBuildConfig) -> Vec<u8> {
    let mut bw = BitWriter::new();
    if cfg.has_restart_header {
        // Block 0: params_present=1, restart_header_present=1
        bw.push_bits(1, 1);
        bw.push_bits(1, 1);
        let restart_start_bit = bw.bit_len(); // 2

        // 14-bit sync word 0x31EA (13-bit 0x18F5 + 1-bit noise_type=0)
        bw.push_bits(u32::from(RESTART_HEADER_SYNC_EA), 14);
        // 16-bit output_timing
        bw.push_bits(u32::from(cfg.output_timing), 16);
        // min_chan(4)=0, max_chan(4)=max_matrix_chan, max_matrix_chan(4), noise_shift(4)=0
        bw.push_bits(0, 4);
        bw.push_bits(u32::from(cfg.max_matrix_chan & 0x0F), 4);
        bw.push_bits(u32::from(cfg.max_matrix_chan & 0x0F), 4);
        bw.push_bits(0, 4);
        // noise_gen_seed (23 bits)
        bw.push_bits(0x0012_3456, 23);
        // reserved (19 bits)
        bw.push_bits(0, 19);
        // data_check_present (1 bit)
        bw.push_bits(0, 1);
        // lossless_check (8 bits)
        bw.push_bits(0x5A, 8);
        // reserved (16 bits)
        bw.push_bits(0, 16);
        // ch_assign: 6 bits per channel 0..=max_matrix_chan
        for ch in 0..=u32::from(cfg.max_matrix_chan & 0x0F) {
            bw.push_bits(ch, 6);
        }

        let restart_bit_len = bw.bit_len() - restart_start_bit;
        let restart_crc = restart_header_crc8(bw.as_bytes(), restart_start_bit, restart_bit_len)
            ^ cfg.corrupt_restart_crc_xor;
        bw.push_bits(u32::from(restart_crc), 8);

        // Minimal block termination flags (is_last_block = 1).
        bw.push_bits(1, 1);
    } else {
        // Minor block without restart header: params_present=0, is_last_block=1.
        bw.push_bits(0, 1);
        bw.push_bits(1, 1);
        // Keep a small deterministic non-empty payload (4 bytes before CRC).
        bw.push_bits(0xA55A, 16);
    }

    let mut payload = bw.finish_even_bytes();
    if cfg.crc_present {
        let parity = substream_parity(&payload) ^ cfg.corrupt_parity_xor;
        let crc = substream_crc8(&payload) ^ cfg.corrupt_substream_crc_xor;
        payload.push(parity);
        payload.push(crc);
    }
    payload
}

/// Rewrites a single-substream major-sync AU from [`build_truehd_access_unit`]
/// so its major sync carries a one-word extension block, as object-audio
/// (Atmos) streams do. The substream directory moves from byte 32 to byte 36.
#[must_use]
pub fn with_major_sync_extension(au: &[u8]) -> Vec<u8> {
    let mut out = au.to_vec();
    out[29] |= 1;
    out[30] = 0x10 | (out[30] & 0x0F);
    out.splice(32..32, [0u8; 4]);
    let size_words = (out.len() / 2) as u16;
    let header = [
        ((size_words >> 8) & 0x0F) as u8,
        (size_words & 0xFF) as u8,
        out[2],
        out[3],
    ];
    let nibble = compute_check_nibble(header, &out[36..38]);
    out[0] = (nibble << 4) | header[0];
    out[1] = header[1];
    out
}

/// Builds a complete `TrueHD` Access Unit (AU header + optional Major Sync +
/// Substream Directory + Substream Segment).
#[must_use]
pub fn build_truehd_access_unit(
    is_major_sync: bool,
    rate_code: u8,
    input_timing: u16,
    substream_cfg: SubstreamBuildConfig,
    corrupt_check_nibble_xor: u8,
) -> Vec<u8> {
    let substream = build_substream_segment(substream_cfg);
    debug_assert_eq!(substream.len() % 2, 0);
    let end_ptr_words = (substream.len() / 2) as u16;
    let mut sub_dir_word = end_ptr_words & 0x0FFF;
    if !substream_cfg.has_restart_header {
        sub_dir_word |= 0x4000; // restart_nonexistent
    }
    if substream_cfg.crc_present {
        sub_dir_word |= 0x2000; // crc_present
    }
    let sub_dir_bytes = sub_dir_word.to_be_bytes();

    let major_sync = is_major_sync.then(|| build_major_sync_header(rate_code, 1));
    let total_bytes =
        4 + major_sync.map_or(0, |ms| ms.len()) + sub_dir_bytes.len() + substream.len();
    debug_assert_eq!(total_bytes % 2, 0);
    let size_words = (total_bytes / 2) as u16;

    let mut au_header = [0u8; 4];
    au_header[0] = ((size_words >> 8) & 0x0F) as u8;
    au_header[1] = (size_words & 0xFF) as u8;
    au_header[2..4].copy_from_slice(&input_timing.to_be_bytes());
    let nibble =
        (compute_check_nibble(au_header, &sub_dir_bytes) ^ corrupt_check_nibble_xor) & 0x0F;
    au_header[0] |= nibble << 4;

    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(&au_header);
    if let Some(ms) = major_sync {
        out.extend_from_slice(&ms);
    }
    out.extend_from_slice(&sub_dir_bytes);
    out.extend_from_slice(&substream);
    out
}
