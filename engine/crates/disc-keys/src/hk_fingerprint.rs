//! Disc-bound HKD selector derived from validated `Unit_Key_RO.inf` metadata.

use uvrip_crypto::sha1;

use crate::Key;

/// The native HKD type-0 selector hashes the BDMV application byte, the
/// big-endian CPS unit count, and each encrypted unit-key slot in order.
/// `metadata::encrypted_unit_keys` already validates those inputs and extracts
/// the exact 16-byte slot windows from the mounted disc.
pub(crate) fn selector(wrapped: &[Key]) -> u32 {
    let count = u16::try_from(wrapped.len()).expect("validated CPS unit count fits u16");
    let mut input = Vec::with_capacity(3 + wrapped.len() * 16);
    input.push(1); // validated single BDMV application at Unit_Key_RO.inf[16]
    input.extend_from_slice(&count.to_be_bytes());
    for key in wrapped {
        input.extend_from_slice(key);
    }
    let digest = sha1::digest(&input);
    u32::from_le_bytes(digest[..4].try_into().expect("SHA-1 digest has four bytes")) & 0x00ff_ffff
}

#[cfg(test)]
mod tests {
    use super::selector;

    #[test]
    fn matches_independent_sha1_vectors_and_preserves_slot_order() {
        let first: [u8; 16] = std::array::from_fn(|index| index as u8);
        let second: [u8; 16] = std::array::from_fn(|index| index as u8 + 16);
        // Independently computed from SHA-1([01, count_BE16, encrypted slots]).
        assert_eq!(selector(&[first]), 0x00a1_eebb);
        assert_eq!(selector(&[first, second]), 0x0086_9b4f);
        assert_ne!(selector(&[second, first]), 0x0086_9b4f);
    }
}
