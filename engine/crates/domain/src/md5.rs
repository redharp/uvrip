//! Clean-room pure-Rust RFC 1321 MD5 implementation used exclusively for
//! non-cryptographic disc content hashing (`thediscdb_content_hash`).

/// Per-round left-rotation amounts specified in RFC 1321 section 3.4.
const SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// Sine-derived table constants `floor(2^32 * abs(sin(i + 1)))` from RFC 1321 section 3.4.
const K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// Streaming RFC 1321 MD5 hasher.
#[derive(Debug, Clone)]
pub struct Md5 {
    state: [u32; 4],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            buffer: [0u8; 64],
            buffer_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(input.len() as u64);

        if self.buffer_len > 0 {
            let need = 64 - self.buffer_len;
            let take = need.min(input.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&input[..take]);
            self.buffer_len += take;
            input = &input[take..];

            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }

        let (chunks, remainder) = input.as_chunks::<64>();
        for block in chunks {
            self.compress(block);
        }

        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
    }

    #[must_use]
    pub fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        let pad_len = if self.buffer_len < 56 {
            56 - self.buffer_len
        } else {
            120 - self.buffer_len
        };

        let mut padding = [0u8; 64];
        padding[0] = 0x80;
        self.update(&padding[..pad_len]);
        self.update(&bit_len.to_le_bytes());

        let mut out = [0u8; 16];
        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut words = [0u32; 16];
        for (idx, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            words[idx] = u32::from_le_bytes(*chunk);
        }

        let [mut aa, mut bb, mut cc, mut dd] = self.state;

        for round in 0..64 {
            let (func, word_idx) = match round {
                0..=15 => ((bb & cc) | (!bb & dd), round),
                16..=31 => ((dd & bb) | (!dd & cc), (5 * round + 1) % 16),
                32..=47 => (bb ^ cc ^ dd, (3 * round + 5) % 16),
                _ => (cc ^ (bb | !dd), (7 * round) % 16),
            };
            let temp = dd;
            dd = cc;
            cc = bb;
            let sum = aa
                .wrapping_add(func)
                .wrapping_add(K[round])
                .wrapping_add(words[word_idx]);
            bb = bb.wrapping_add(sum.rotate_left(SHIFTS[round]));
            aa = temp;
        }

        self.state[0] = self.state[0].wrapping_add(aa);
        self.state[1] = self.state[1].wrapping_add(bb);
        self.state[2] = self.state[2].wrapping_add(cc);
        self.state[3] = self.state[3].wrapping_add(dd);
    }
}

/// Computes the 16-byte RFC 1321 MD5 digest of `data`.
#[must_use]
pub fn digest(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes the lowercase 32-character hexadecimal RFC 1321 MD5 digest of `data`.
#[must_use]
pub fn digest_hex(data: &[u8]) -> String {
    hex::encode(digest(data))
}

#[cfg(test)]
mod tests {
    use super::{digest_hex, Md5};

    #[test]
    fn rfc1321_official_test_vectors() {
        // Catches round-constant, rotation-shift, or padding regressions against RFC 1321 A.5.
        let vectors = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, expected) in vectors {
            assert_eq!(digest_hex(input.as_bytes()), expected, "input={input:?}");
        }
    }

    #[test]
    fn streaming_updates_match_single_shot_across_block_boundaries() {
        // Catches partial-buffer carryover and 56/64-byte padding boundary bugs.
        for len in [55_usize, 56, 57, 63, 64, 65, 119, 120, 128, 193] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
            let oneshot = digest_hex(&payload);

            let mut by_one = Md5::new();
            for byte in &payload {
                by_one.update(std::slice::from_ref(byte));
            }
            assert_eq!(
                hex::encode(by_one.finalize()),
                oneshot,
                "1B chunks len={len}"
            );

            let mut by_seven = Md5::new();
            for chunk in payload.chunks(7) {
                by_seven.update(chunk);
            }
            assert_eq!(
                hex::encode(by_seven.finalize()),
                oneshot,
                "7B chunks len={len}"
            );
        }
    }
}
