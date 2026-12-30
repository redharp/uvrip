use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};

/// FIPS 197 AES-128. Uses the CPU's AES instructions when they are present.
pub struct Aes128 {
    cipher: aes::Aes128,
}

impl Aes128 {
    /// Expands a 16-byte key for block encryption and decryption.
    #[must_use]
    pub fn new(key: &[u8; 16]) -> Self {
        Self {
            cipher: aes::Aes128::new(GenericArray::from_slice(key)),
        }
    }

    /// Encrypts one 16-byte block.
    #[must_use]
    pub fn encrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut state = *block;
        self.cipher
            .encrypt_block(GenericArray::from_mut_slice(&mut state));
        state
    }

    /// Decrypts one 16-byte block.
    #[must_use]
    pub fn decrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut state = *block;
        self.cipher
            .decrypt_block(GenericArray::from_mut_slice(&mut state));
        state
    }

    /// Decrypts independent blocks in place, several at a time where the CPU allows.
    pub fn decrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        const BATCH: usize = 64;
        let mut batch = [GenericArray::default(); BATCH];
        for group in blocks.chunks_mut(BATCH) {
            let batch = &mut batch[..group.len()];
            for (state, block) in batch.iter_mut().zip(group.iter()) {
                *state = GenericArray::from(*block);
            }
            self.cipher.decrypt_blocks(batch);
            for (block, state) in group.iter_mut().zip(batch.iter()) {
                *block = (*state).into();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Aes128;

    #[test]
    fn fips_197_aes128_known_answer() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let plaintext = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let ciphertext = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let cipher = Aes128::new(&key);
        assert_eq!(cipher.encrypt(&plaintext), ciphertext);
        assert_eq!(cipher.decrypt(&ciphertext), plaintext);
    }
}
