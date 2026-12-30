//! Standalone HKD type-0 / single-block / 0x80 volume-key transform.
//!
//! Independently reduced to word addition, ordinary AES-128, and a fixed byte
//! permutation/XOR. These format constants are not disc keys. No vendor code,
//! VM tables, process snapshots, device state, or external runtime is used.

use crate::Key;
use uvrip_crypto::Aes128;

const WORD_ADDEND: u32 = 0xfa6d_578e;
const WRAPPING_KEY: Key = [
    0x5d, 0xb5, 0xbb, 0x8f, 0x7f, 0xa5, 0xfe, 0xaa, 0x3d, 0x62, 0xa5, 0xf7, 0x9e, 0x16, 0x53, 0x8f,
];
const OUTPUT_ORDER: [usize; 16] = [10, 7, 5, 9, 12, 14, 3, 1, 13, 0, 6, 15, 11, 4, 2, 8];
const OUTPUT_XOR: Key = [
    0xf5, 0x2f, 0xb2, 0x4b, 0x5b, 0x75, 0xd7, 0xdd, 0x68, 0x16, 0x91, 0x69, 0xb2, 0xeb, 0x9e, 0x69,
];

pub(crate) fn unwrap_volume(wrapped: &Key) -> Key {
    let mut block = *wrapped;
    for word in block.as_chunks_mut::<4>().0 {
        *word = u32::from_le_bytes(*word)
            .wrapping_add(WORD_ADDEND)
            .to_le_bytes();
    }
    let plain = Aes128::new(&WRAPPING_KEY).decrypt(&block);
    std::array::from_fn(|i| plain[OUTPUT_ORDER[i]] ^ OUTPUT_XOR[i])
}

// Synthetic input and its independently replayed output; neither is a disc key.
#[cfg(test)]
pub(crate) const TEST_WRAPPED: Key = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
#[cfg(test)]
pub(crate) const TEST_VOLUME: Key = [
    0xfb, 0x57, 0xd6, 0xc0, 0x27, 0x8b, 0x10, 0xeb, 0x24, 0xe0, 0x59, 0x20, 0x17, 0xb7, 0x57, 0xac,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_independent_synthetic_replay() {
        assert_eq!(unwrap_volume(&TEST_WRAPPED), TEST_VOLUME);
    }
}
