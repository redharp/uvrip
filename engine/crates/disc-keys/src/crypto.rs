// Adapted from the first-party UVRIP native worker crypto.rs.
// Source SHA-256: 5ee470f6540796c76cb08f96afd63997a1a2e3067ecdd769be9845fd418d089b

use uvrip_crypto::Aes128;

const CBC_IV: [u8; 16] = [
    0x0b, 0xa0, 0xf8, 0xdd, 0xfe, 0xa6, 0x1f, 0xb3, 0xd8, 0xdf, 0x9f, 0x56, 0x6a, 0x05, 0x0f, 0x78,
];
pub(crate) const AACS_UNIT: usize = 6144;

fn xor(left: &mut [u8; 16], right: &[u8; 16]) {
    for (left, right) in left.iter_mut().zip(right) {
        *left ^= right;
    }
}

fn decrypt_cbc_blocks(cipher: &Aes128, blocks: &mut [[u8; 16]], mut previous: [u8; 16]) {
    // Each plaintext block depends only on two ciphertext blocks, so the AES
    // work is batched and the chaining XOR applied afterwards.
    const BATCH: usize = 64;
    let mut encrypted = [[0; 16]; BATCH];
    for group in blocks.chunks_mut(BATCH) {
        let encrypted = &mut encrypted[..group.len()];
        encrypted.copy_from_slice(group);
        cipher.decrypt_blocks(group);
        for (plain, encrypted) in group.iter_mut().zip(encrypted.iter()) {
            xor(plain, &previous);
            previous = *encrypted;
        }
    }
}

/// Derives the CBC cipher for one aligned unit using its stored seed.
pub(crate) fn aacs_cipher(unit: &[u8; AACS_UNIT], key: &[u8; 16]) -> Aes128 {
    let seed: [u8; 16] = unit[..16].try_into().expect("AACS seed");
    let mut block_key = Aes128::new(key).encrypt(&seed);
    xor(&mut block_key, &seed);
    Aes128::new(&block_key)
}

/// Decodes one packet header without processing the rest of the unit.
pub(crate) fn aacs_header_at(unit: &[u8; AACS_UNIT], cipher: &Aes128, offset: usize) -> [u8; 16] {
    let block = unit[offset..offset + 16]
        .try_into()
        .expect("aligned packet header");
    let previous = unit[offset - 16..offset]
        .try_into()
        .expect("preceding CBC block");
    let mut header = cipher.decrypt(block);
    xor(&mut header, previous);
    header
}

/// AACS Blu-ray Pre-recorded Book section 3.10 and Common Elements section 2.1.2.
pub(crate) fn decrypt_aacs_unit(unit: &mut [u8; AACS_UNIT], cipher: &Aes128) {
    decrypt_cbc_blocks(cipher, unit[16..].as_chunks_mut::<16>().0, CBC_IV);
}

#[cfg(test)]
pub(crate) fn encrypt_aacs_fixture(unit: &mut [u8; AACS_UNIT], key: &[u8; 16]) {
    let seed = unit[..16].try_into().expect("AACS seed");
    let mut block_key = Aes128::new(key).encrypt(&seed);
    xor(&mut block_key, &seed);
    let cipher = Aes128::new(&block_key);
    let mut previous = CBC_IV;
    for block in unit[16..].as_chunks_mut::<16>().0 {
        xor(block, &previous);
        previous = cipher.encrypt(block);
        *block = previous;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sp800_38a_aes128_ecb_and_cbc() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let first = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let ecb = [
            0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66,
            0xef, 0x97,
        ];
        let second = [
            0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
            0x8e, 0x51,
        ];
        let mut cbc = [
            0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9,
            0x19, 0x7d, 0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a,
            0x91, 0x76, 0x78, 0xb2,
        ];
        let aes = Aes128::new(&key);
        assert_eq!(aes.encrypt(&first), ecb);
        assert_eq!(aes.decrypt(&ecb), first);
        decrypt_cbc_blocks(
            &aes,
            cbc.as_chunks_mut::<16>().0,
            std::array::from_fn(|index| index as u8),
        );
        assert_eq!(&cbc[..16], &first);
        assert_eq!(&cbc[16..], &second);
    }
}
