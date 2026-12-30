use crate::content_file::ContentFile;
use crate::{
    AACS_UNIT_BYTES, DiscKeyContext, Error, Key, Result, UnitKeyCandidates,
    crypto::{aacs_cipher, aacs_header_at, decrypt_aacs_unit},
};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const PACKET: usize = 192;
const SAMPLE_BYTES: usize = AACS_UNIT_BYTES * 2;

/// Results for sampled regions. A zero protected count does not confirm the keys.
#[derive(Debug, PartialEq, Eq)]
pub struct SampleValidation {
    pub sample_offsets: Vec<u64>,
    pub sampled_bytes: u64,
    pub validated_packets: u64,
    pub protected_units_validated: u64,
}

/// Validates packet framing and decryption in at most three aligned regions without writing.
pub fn validate_m2ts_sample(
    context: &DiscKeyContext,
    clip: &Path,
    keys: &UnitKeyCandidates,
    cancel: &AtomicBool,
) -> Result<SampleValidation> {
    check_cancel(cancel)?;
    let mut decryptor = context.decryptor(keys)?;
    let path = context.resolve_clip_path(clip)?;
    let mut source = ContentFile::open(path)
        .map_err(|_| Error::new("source_io", "cannot open the selected M2TS clip"))?;
    let initial = source
        .metadata()
        .map_err(|_| Error::new("source_io", "cannot inspect the selected M2TS clip"))?;
    let total = initial.len();
    let alignment = AACS_UNIT_BYTES as u64;
    if !initial.is_file() || total == 0 || !total.is_multiple_of(alignment) {
        return Err(Error::new(
            "invalid_stream",
            "the clip does not contain whole aligned AACS transport units",
        ));
    }
    let modified = initial
        .modified()
        .map_err(|_| Error::new("source_io", "cannot inspect the clip modification time"))?;
    let sample_size = SAMPLE_BYTES as u64;
    let sample_offsets = if total <= 3 * sample_size {
        (0..total).step_by(SAMPLE_BYTES).collect::<Vec<_>>()
    } else {
        let last = total - sample_size;
        vec![0, ((last / 2) / alignment) * alignment, last]
    };
    let mut sampled_bytes = 0;
    let mut protected_units_validated = 0;
    let mut buffer = [0; SAMPLE_BYTES];
    for &offset in &sample_offsets {
        check_cancel(cancel)?;
        let len = (total - offset).min(sample_size) as usize;
        source
            .seek(SeekFrom::Start(offset))
            .and_then(|_| source.read_exact(&mut buffer[..len]))
            .map_err(|_| Error::new("source_io", "cannot read the M2TS sample"))?;
        for unit in buffer[..len].as_chunks_mut::<AACS_UNIT_BYTES>().0 {
            protected_units_validated += u64::from(decryptor.clear_unit(unit, cancel)?);
        }
        sampled_bytes += len as u64;
    }
    let final_metadata = source
        .metadata()
        .map_err(|_| Error::new("stale_media", "cannot recheck the selected M2TS clip"))?;
    if final_metadata.len() != total || final_metadata.modified().ok() != Some(modified) {
        return Err(Error::new(
            "stale_media",
            "the selected clip changed during sampling",
        ));
    }
    context.verify_current()?;
    check_cancel(cancel)?;
    Ok(SampleValidation {
        sample_offsets,
        sampled_bytes,
        validated_packets: sampled_bytes / PACKET as u64,
        protected_units_validated,
    })
}

/// What one aligned unit looks like on the wire, for failure reports.
///
/// Counts only. The summary holds no payload bytes and no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitSummary {
    /// The unit's first packet marks it as protected.
    pub protected: bool,
    /// The first packet's header is readable. It stays in the clear in a
    /// protected unit, so this holds for any unit that came off the disc intact.
    pub first_header_valid: bool,
    /// Packets with the transport sync byte in place, out of [`UnitSummary::PACKETS`].
    /// Only meaningful in a clear unit: encryption hides every packet after the first.
    pub sync_packets: u8,
    pub zero_bytes: u16,
    /// Every byte in the unit has the same value.
    pub uniform: bool,
}

impl UnitSummary {
    pub const PACKETS: u8 = (AACS_UNIT_BYTES / PACKET) as u8;

    #[must_use]
    pub fn of(unit: &[u8; AACS_UNIT_BYTES]) -> Self {
        Self {
            protected: unit[0] & 0xc0 != 0,
            first_header_valid: valid_transport_header(unit),
            sync_packets: unit
                .as_chunks::<PACKET>()
                .0
                .iter()
                .fold(0, |count, packet| count + u8::from(packet[4] == 0x47)),
            zero_bytes: unit
                .iter()
                .fold(0, |count, byte| count + u16::from(*byte == 0)),
            uniform: unit.iter().all(|byte| *byte == unit[0]),
        }
    }

    /// Names the shape of the data in a unit.
    ///
    /// - `zero_filled`, `uniform_fill`: padding, not disc content.
    /// - `encrypted`: a protected unit with a readable first header. Its payload
    ///   cannot be judged without the key, so a damaged one looks the same.
    /// - `protected_bad_header`: marked protected, but the clear header is unreadable.
    /// - `framed`: a clear unit with every packet in sync.
    /// - `partial_sync`: a clear unit with some packets out of sync, as with a
    ///   damaged sector inside it.
    /// - `no_transport_sync`: a clear-marked unit with no packet framing at all.
    #[must_use]
    pub const fn shape(&self) -> &'static str {
        if self.zero_bytes as usize == AACS_UNIT_BYTES {
            "zero_filled"
        } else if self.uniform {
            "uniform_fill"
        } else if self.protected {
            if self.first_header_valid {
                "encrypted"
            } else {
                "protected_bad_header"
            }
        } else if self.sync_packets == Self::PACKETS {
            "framed"
        } else if self.sync_packets == 0 {
            "no_transport_sync"
        } else {
            "partial_sync"
        }
    }

    /// Whether the unit has the shape of real disc content.
    #[must_use]
    pub const fn plausible(&self) -> bool {
        matches!(self.shape().as_bytes(), b"encrypted" | b"framed")
    }
}

/// Owns its key set and retains an index for the last valid candidate.
pub struct UnitDecryptor {
    candidates: Vec<Key>,
    preferred: Option<usize>,
}

impl UnitDecryptor {
    pub(crate) const fn new(candidates: Vec<Key>) -> Self {
        Self {
            candidates,
            preferred: None,
        }
    }

    /// Number of unit keys this decryptor can try.
    #[must_use]
    pub const fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    /// Position of the key that cleared the most recent protected unit.
    #[must_use]
    pub const fn preferred_candidate(&self) -> Option<usize> {
        self.preferred
    }

    /// Checks every packet. A protected unit is committed only after full validation.
    /// Returns true if the input unit was protected.
    pub fn clear_unit(
        &mut self,
        unit: &mut [u8; AACS_UNIT_BYTES],
        cancel: &AtomicBool,
    ) -> Result<bool> {
        check_cancel(cancel)?;
        if unit[0] & 0xc0 == 0 {
            if all_packets_valid(unit, true) {
                return Ok(false);
            }
            return Err(Error::new(
                "invalid_stream",
                "clear unit contains invalid or protected transport packets",
            ));
        }
        if !valid_transport_header(unit) {
            return Err(Error::new(
                "protected_media",
                "protected unit has no valid clear seed header",
            ));
        }
        let indices = self
            .preferred
            .into_iter()
            .chain((0..self.candidates.len()).filter(|index| self.preferred != Some(*index)));
        for index in indices {
            check_cancel(cancel)?;
            let cipher = aacs_cipher(unit, &self.candidates[index]);
            if !valid_transport_header(&aacs_header_at(unit, &cipher, PACKET))
                || !valid_transport_header(&aacs_header_at(unit, &cipher, PACKET * 2))
            {
                continue;
            }
            let mut trial = *unit;
            decrypt_aacs_unit(&mut trial, &cipher);
            if all_packets_valid(&trial, false) {
                check_cancel(cancel)?;
                for packet in trial.as_chunks_mut::<PACKET>().0 {
                    packet[0] &= 0x3f;
                }
                self.preferred = Some(index);
                *unit = trial;
                return Ok(true);
            }
        }
        Err(Error::new(
            "key_verification_failed",
            "no supplied unit key validated the protected transport unit",
        ))
    }
}

fn valid_transport_header(packet: &[u8]) -> bool {
    let header = packet[7];
    let adaptation = (header >> 4) & 3;
    packet[4] == 0x47
        && packet[5] & 0x80 == 0
        && header & 0xc0 == 0
        && match adaptation {
            1 => true,
            2 => packet[8] == 183,
            3 => packet[8] <= 182,
            _ => false,
        }
}

fn all_packets_valid(unit: &[u8; AACS_UNIT_BYTES], require_clear: bool) -> bool {
    unit.as_chunks::<PACKET>()
        .0
        .iter()
        .all(|packet| valid_transport_header(packet) && (!require_clear || packet[0] & 0xc0 == 0))
}

fn check_cancel(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Acquire) {
        return Err(Error::new("cancelled", "disc-key validation was cancelled"));
    }
    Ok(())
}
