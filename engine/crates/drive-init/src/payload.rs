//! Bundled drive programs. Each payload stores byte ranges and their offsets.
//! Gaps expand to zeroes before the program's hash is checked.

pub mod lg;
pub mod pioneer;

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("runtime payload integrity check failed for {id} ({part})")]
pub struct IntegrityError {
    pub id: &'static str,
    pub part: &'static str,
}

pub(crate) fn sha256_matches(bytes: &[u8], expected: &str) -> bool {
    expected.len() == 64 && format!("{:x}", Sha256::digest(bytes)) == expected
}

struct Payload {
    len: usize,
    chunks: &'static [(usize, &'static [u8])],
}

impl Payload {
    fn checked_bytes(
        &self,
        id: &'static str,
        part: &'static str,
        expected_sha256: &str,
    ) -> Result<Vec<u8>, IntegrityError> {
        self.expand()
            .filter(|bytes| sha256_matches(bytes, expected_sha256))
            .ok_or(IntegrityError { id, part })
    }

    fn expand(&self) -> Option<Vec<u8>> {
        let mut out = vec![0u8; self.len];
        let mut cursor = 0usize;
        for &(offset, data) in self.chunks {
            if offset < cursor {
                return None;
            }
            let end = offset.checked_add(data.len())?;
            out.get_mut(offset..end)?.copy_from_slice(data);
            cursor = end;
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::Payload;

    #[test]
    fn expand_places_sorted_chunks_in_zero_buffer() {
        let payload = Payload {
            len: 10,
            chunks: &[(1, b"\xaa\xbb"), (6, b"\xcc\xdd")],
        };
        assert_eq!(
            payload.expand().as_deref(),
            Some(&[0, 0xaa, 0xbb, 0, 0, 0, 0xcc, 0xdd, 0, 0][..])
        );
    }

    #[test]
    fn expand_rejects_overlap_unsorted_and_overflow() {
        let overlapping = Payload {
            len: 8,
            chunks: &[(1, b"\xaa\xbb\xcc"), (3, b"\xdd")],
        };
        assert!(overlapping.expand().is_none());

        let unsorted = Payload {
            len: 8,
            chunks: &[(4, b"\xaa"), (1, b"\xbb")],
        };
        assert!(unsorted.expand().is_none());

        let out_of_bounds = Payload {
            len: 4,
            chunks: &[(3, b"\xaa\xbb")],
        };
        assert!(out_of_bounds.expand().is_none());

        let overflow = Payload {
            len: 4,
            chunks: &[(usize::MAX, b"x")],
        };
        assert!(overflow.expand().is_none());
    }
}
