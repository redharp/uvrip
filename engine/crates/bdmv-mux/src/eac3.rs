//! Dolby Digital Plus (E-AC-3, ETSI TS 102 366) and Blu-ray hybrid AC-3 core +
//! dependent E-AC-3 (`0x84` / secondary `0xA1`) access-unit assembler.
//!
//! Blu-ray E-AC-3 streams frequently interleave an ATSC A/52 AC-3 5.1 core
//! syncframe (`bsid <= 10`, PES `stream_id_extension = 0x71`) with one or more
//! dependent E-AC-3 extension syncframes (`11 <= bsid <= 16`, `strmtyp == 1`,
//! PES `stream_id_extension = 0x72`) that carry additional channels (e.g. 7.1
//! rear surrounds `Lrs/Rrs`). Matroska `A_EAC3` packages each independent
//! syncframe concatenated with all immediately following dependent substream
//! syncframes into a single unlaced `SimpleBlock`.

use std::collections::VecDeque;

use thiserror::Error;

use crate::ebml::{AudioSettings, TrackEntryConfig, TrackType};
use crate::truehd::{
    sample_timestamp_ns, AC3_FRAME_SIZE_WORDS, AC3_SAMPLES_PER_FRAME, AC3_SYNC_WORD,
};

/// Upper bound on unparsed bytes buffered inside [`Eac3Assembler`] before
/// failing with [`Eac3Error::BufferLimitExceeded`]. The largest legal E-AC-3
/// syncframe is `(2047 + 1) * 2 = 4096` bytes and the largest AC-3 frame is
/// `1920 * 2 = 3840` bytes.
pub const MAX_EAC3_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum channel count reported when combining independent and dependent
/// Blu-ray E-AC-3 substreams into a single Matroska `A_EAC3` track.
const MAX_COMBINED_CHANNELS: u8 = 8;

/// Base full-bandwidth channel count for ATSC A/52 / ETSI TS 102 366 `acmod`.
const ACMOD_CHANNELS: [u8; 8] = [2, 1, 2, 3, 3, 4, 4, 5];

/// Channel count contributed by each bit of the 16-bit E-AC-3 `chanmap`
/// (ETSI TS 102 366 Table E.5), indexed from LSB (`0` = LFE) to MSB (`15` = L).
const CHANMAP_BIT_CHANNELS: [u8; 16] = [
    1, // bit 0:  LFE
    1, // bit 1:  LFE2
    2, // bit 2:  Lts/Rts
    1, // bit 3:  Cvh
    2, // bit 4:  Lvh/Rvh
    2, // bit 5:  Lw/Rw
    2, // bit 6:  Lsd/Rsd
    1, // bit 7:  Ts
    1, // bit 8:  Cs
    2, // bit 9:  Lrs/Rrs
    2, // bit 10: Lc/Rc
    1, // bit 11: Rs
    1, // bit 12: Ls
    1, // bit 13: R
    1, // bit 14: C
    1, // bit 15: L
];

/// Errors returned while parsing or assembling AC-3 / E-AC-3 streams.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Eac3Error {
    /// Stream bytes do not begin with the `0x0B77` sync word.
    #[error("missing 0x0B77 AC-3/E-AC-3 sync word (found {found:#06x})")]
    MissingSync { found: u16 },
    /// Sync word `0x0B77` was followed by an invalid or unsupported header.
    #[error("invalid AC-3/E-AC-3 syncframe header (bsid={bsid})")]
    InvalidHeader { bsid: u8 },
    /// Buffered bytes exceeded the safety cap without completing a syncframe.
    #[error("E-AC-3 assembler buffer exceeded {limit} bytes without a valid syncframe")]
    BufferLimitExceeded { limit: usize },
}

/// Parsed AC-3 (`bsid <= 10`) or E-AC-3 (`11 <= bsid <= 16`) syncframe header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eac3FrameInfo {
    /// `true` for E-AC-3 (`11 <= bsid <= 16`), `false` for AC-3 core (`bsid <= 10`).
    pub is_eac3: bool,
    /// `true` for E-AC-3 dependent substreams (`strmtyp == 1`).
    pub is_dependent: bool,
    /// E-AC-3 `substreamid` (`0..=7`), or `0` for AC-3 core frames.
    pub substream_id: u8,
    /// Bitstream identification (`bsid`).
    pub bsid: u8,
    /// Sampling rate in Hz (`16_000`..=`48_000`).
    pub sample_rate_hz: u32,
    /// Audio blocks per syncframe (`6` for AC-3; `1`, `2`, `3`, or `6` for E-AC-3).
    pub num_blocks: u8,
    /// Total syncframe size in bytes.
    pub frame_size_bytes: usize,
    /// Syncframe duration in nanoseconds (`num_blocks * 256 / sample_rate_hz`).
    pub duration_ns: u64,
    /// Channel count carried by this syncframe (`chanmap` if present on a
    /// dependent substream, otherwise `acmod + lfeon`).
    pub channels: u8,
    /// Optional 16-bit custom channel map (`chanmap`) on dependent substreams
    /// when `chanmape == 1` and `chanmap != 0`.
    pub chanmap: Option<u16>,
    /// Default speaker mask corresponding to `acmod` + `lfeon` in `chanmap` bit positions.
    channel_mask: u16,
}

/// Assembled Matroska `A_EAC3` access unit (independent syncframe plus any
/// concatenated dependent E-AC-3 extension syncframes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eac3AccessUnit {
    /// Concatenated syncframe bytes ready for a single unlaced `SimpleBlock`.
    pub data: Vec<u8>,
    /// Presentation timestamp in nanoseconds anchored to the independent syncframe.
    pub timestamp_ns: u64,
    /// Access unit duration in nanoseconds.
    pub duration_ns: u64,
    /// Sampling rate in Hz.
    pub sample_rate_hz: u32,
    /// Total output channel count (independent core + dependent extensions, capped at 8).
    pub channels: u8,
}

/// Builds a Matroska `A_EAC3` [`TrackEntryConfig`] (`FlagLacing = false`).
#[must_use]
pub fn eac3_track_config(
    track_number: u64,
    sample_rate_hz: u32,
    channels: u64,
) -> TrackEntryConfig {
    let mut track = TrackEntryConfig::new(track_number, TrackType::Audio, "A_EAC3");
    track.flag_lacing = Some(false);
    track.default_duration_ns = Some(sample_timestamp_ns(AC3_SAMPLES_PER_FRAME, sample_rate_hz));
    track.audio = Some(AudioSettings::new(
        f64::from(sample_rate_hz),
        channels,
        None,
    ));
    track
}

/// Parses either an ATSC A/52 AC-3 (`bsid <= 10`) or an ETSI TS 102 366 E-AC-3
/// (`11 <= bsid <= 16`) syncframe header starting with `0x0B77`.
#[must_use]
pub fn parse_eac3_or_ac3_header(data: &[u8]) -> Option<Eac3FrameInfo> {
    if data.len() < 6 || data[0] != AC3_SYNC_WORD[0] || data[1] != AC3_SYNC_WORD[1] {
        return None;
    }

    let bsid = data[5] >> 3;
    if bsid <= 10 {
        parse_ac3_bsi(data, bsid)
    } else if bsid <= 16 {
        parse_eac3_bsi(data, bsid)
    } else {
        None
    }
}

fn parse_ac3_bsi(data: &[u8], bsid: u8) -> Option<Eac3FrameInfo> {
    if data.len() < 7 {
        return None;
    }
    let fscod = usize::from((data[4] >> 6) & 0x03);
    let frmsizecod = usize::from(data[4] & 0x3F);
    if fscod >= 3 || frmsizecod >= 38 {
        return None;
    }
    let sample_rate_hz = match fscod {
        0 => 48_000,
        1 => 44_100,
        _ => 32_000,
    };
    let frame_size_bytes = usize::from(AC3_FRAME_SIZE_WORDS[fscod][frmsizecod]) * 2;

    // Parse acmod(3), optional cmixlev(2), optional surmixlev(2), optional dsurmod(2), lfeon(1).
    let mut br = BitReader::new(&data[6..]);
    let acmod = br.read_bits(3)? as u8;
    if (acmod & 1) != 0 && acmod != 1 {
        br.skip_bits(2)?; // cmixlev
    }
    if (acmod & 4) != 0 {
        br.skip_bits(2)?; // surmixlev
    }
    if acmod == 2 {
        br.skip_bits(2)?; // dsurmod
    }
    let lfeon = br.read_bits(1)? != 0;
    let channels = ACMOD_CHANNELS[usize::from(acmod)] + u8::from(lfeon);
    let duration_ns = sample_timestamp_ns(AC3_SAMPLES_PER_FRAME, sample_rate_hz);

    Some(Eac3FrameInfo {
        is_eac3: false,
        is_dependent: false,
        substream_id: 0,
        bsid,
        sample_rate_hz,
        num_blocks: 6,
        frame_size_bytes,
        duration_ns,
        channels,
        chanmap: None,
        channel_mask: acmod_channel_mask(acmod, lfeon),
    })
}

fn parse_eac3_bsi(data: &[u8], bsid: u8) -> Option<Eac3FrameInfo> {
    let strmtyp = (data[2] >> 6) & 0x03;
    if strmtyp == 3 {
        return None;
    }
    let is_dependent = strmtyp == 1;
    let substream_id = (data[2] >> 3) & 0x07;
    let frmsiz = (usize::from(data[2] & 0x07) << 8) | usize::from(data[3]);
    let frame_size_bytes = (frmsiz + 1) * 2;
    if frame_size_bytes < 6 {
        return None;
    }

    let fscod = (data[4] >> 6) & 0x03;
    let (sample_rate_hz, num_blocks) = if fscod == 3 {
        let fscod2 = (data[4] >> 4) & 0x03;
        let rate = match fscod2 {
            0 => 24_000,
            1 => 22_050,
            2 => 16_000,
            _ => return None,
        };
        (rate, 6u8)
    } else {
        let rate = match fscod {
            0 => 48_000,
            1 => 44_100,
            _ => 32_000,
        };
        let blocks = [1u8, 2, 3, 6][usize::from((data[4] >> 4) & 0x03)];
        (rate, blocks)
    };

    let acmod = (data[4] >> 1) & 0x07;
    let lfeon = (data[4] & 0x01) != 0;
    let base_channels = ACMOD_CHANNELS[usize::from(acmod)] + u8::from(lfeon);
    let duration_ns = sample_timestamp_ns(u64::from(num_blocks) * 256, sample_rate_hz);

    // ETSI TS 102 366 Section E.1.2.2: after bsid(5) (bit 45), parse dialnorm(5),
    // compre(1) [+ compr(8)], optional acmod==0 dialnorm2(5) + compr2e(1) [+ compr2(8)],
    // and for strmtyp==1: chanmape(1) [+ chanmap(16)].
    let chanmap = if is_dependent {
        parse_dependent_chanmap(data, acmod)
    } else {
        None
    };

    let channels = match chanmap {
        Some(mask) => chanmap_channels(mask),
        None => base_channels,
    };

    Some(Eac3FrameInfo {
        is_eac3: true,
        is_dependent,
        substream_id,
        bsid,
        sample_rate_hz,
        num_blocks,
        frame_size_bytes,
        duration_ns,
        channels,
        chanmap,
        channel_mask: acmod_channel_mask(acmod, lfeon),
    })
}

fn parse_dependent_chanmap(data: &[u8], acmod: u8) -> Option<u16> {
    let mut br = BitReader::new(data);
    // Skip syncword(16) + strmtyp(2) + substreamid(3) + frmsiz(11) + fscod(2)
    // + numblkscod/fscod2(2) + acmod(3) + lfeon(1) + bsid(5) = 45 bits.
    br.skip_bits(45)?;
    br.skip_bits(5)?; // dialnorm
    if br.read_bits(1)? != 0 {
        br.skip_bits(8)?; // compr
    }
    if acmod == 0 {
        br.skip_bits(5)?; // dialnorm2
        if br.read_bits(1)? != 0 {
            br.skip_bits(8)?; // compr2
        }
    }
    if br.read_bits(1)? == 0 {
        return None;
    }
    let mask = br.read_bits(16)? as u16;
    (mask != 0).then_some(mask)
}

const fn acmod_channel_mask(acmod: u8, lfeon: bool) -> u16 {
    let base = match acmod {
        0 | 2 => 0xA000, // L | R
        1 => 0x4000,     // C
        3 => 0xE000,     // L | C | R
        4 => 0xA100,     // L | R | Cs
        5 => 0xE100,     // L | C | R | Cs
        6 => 0xB800,     // L | R | Ls | Rs
        7 => 0xF800,     // L | C | R | Ls | Rs
        _ => 0,
    };
    if lfeon {
        base | 0x0001
    } else {
        base
    }
}

fn chanmap_channels(mask: u16) -> u8 {
    let mut total = 0u8;
    for (bit, &count) in CHANMAP_BIT_CHANNELS.iter().enumerate() {
        if ((mask >> bit) & 1) != 0 {
            total = total.saturating_add(count);
        }
    }
    total
}

#[derive(Debug, Clone)]
struct PendingAccessUnit {
    data: Vec<u8>,
    timestamp_ns: u64,
    duration_ns: u64,
    sample_rate_hz: u32,
    channels: u8,
    channel_mask: u16,
}

impl PendingAccessUnit {
    fn into_access_unit(self) -> Eac3AccessUnit {
        Eac3AccessUnit {
            data: self.data,
            timestamp_ns: self.timestamp_ns,
            duration_ns: self.duration_ns,
            sample_rate_hz: self.sample_rate_hz,
            channels: self.channels,
        }
    }
}

/// Stateful AC-3 / E-AC-3 elementary stream assembler.
///
/// Handles syncframes split across PES boundaries, multiple syncframes per PES
/// packet, and Blu-ray hybrid streams where an AC-3 core (`0x71`) is followed
/// by one or more dependent E-AC-3 extension frames (`0x72`, `strmtyp == 1`).
#[derive(Debug, Default)]
pub struct Eac3Assembler {
    buf: Vec<u8>,
    pts_marks: VecDeque<(usize, u64)>,
    next_timestamp_ns: u64,
    pending: Option<PendingAccessUnit>,
}

impl Eac3Assembler {
    /// Creates a new empty E-AC-3 assembler.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            pts_marks: VecDeque::new(),
            next_timestamp_ns: 0,
            pending: None,
        }
    }

    /// Feeds one PES payload chunk (with its optional playlist-relative
    /// presentation timestamp in nanoseconds) and returns any completed
    /// [`Eac3AccessUnit`]s.
    pub fn push_pes_payload(
        &mut self,
        payload: &[u8],
        timestamp_ns: Option<u64>,
    ) -> Result<Vec<Eac3AccessUnit>, Eac3Error> {
        if payload.is_empty() {
            return Ok(Vec::new());
        }

        let pes_start = self.buf.len();
        if let Some(ts) = timestamp_ns {
            self.pts_marks.push_back((pes_start, ts));
        }
        self.buf.extend_from_slice(payload);

        let mut emitted = Vec::new();
        let mut consumed = 0usize;

        while consumed < self.buf.len() {
            let slice = &self.buf[consumed..];
            if slice.len() == 1 {
                if slice[0] != AC3_SYNC_WORD[0] {
                    let found = u16::from(slice[0]) << 8;
                    self.clear_byte_buffer();
                    return Err(Eac3Error::MissingSync { found });
                }
                break;
            }
            if slice[0] != AC3_SYNC_WORD[0] || slice[1] != AC3_SYNC_WORD[1] {
                let found = u16::from_be_bytes([slice[0], slice[1]]);
                self.clear_byte_buffer();
                return Err(Eac3Error::MissingSync { found });
            }
            if slice.len() < 6 {
                break;
            }
            let bsid = slice[5] >> 3;
            if bsid <= 10 && slice.len() < 7 {
                // AC-3 core needs byte 6 for acmod/lfeon and is always >= 128 bytes.
                break;
            }

            let Some(header) = parse_eac3_or_ac3_header(slice) else {
                self.clear_byte_buffer();
                return Err(Eac3Error::InvalidHeader { bsid });
            };

            if slice.len() < header.frame_size_bytes {
                break;
            }

            let frame_bytes = &slice[..header.frame_size_bytes];
            // Re-parse on the complete syncframe slice so dependent chanmap is
            // always decoded from the full frame even if header bytes arrived incrementally.
            let info = parse_eac3_or_ac3_header(frame_bytes).unwrap_or(header);

            if !info.is_dependent {
                if let Some(prev) = self.pending.take() {
                    emitted.push(prev.into_access_unit());
                }
                let frame_ts = take_timestamp_for_offset(&mut self.pts_marks, consumed)
                    .unwrap_or(self.next_timestamp_ns);
                self.next_timestamp_ns = frame_ts.saturating_add(info.duration_ns);
                self.pending = Some(PendingAccessUnit {
                    data: frame_bytes.to_vec(),
                    timestamp_ns: frame_ts,
                    duration_ns: info.duration_ns,
                    sample_rate_hz: info.sample_rate_hz,
                    channels: info.channels,
                    channel_mask: info.channel_mask,
                });
            } else if let Some(pending) = self.pending.as_mut() {
                pending.data.extend_from_slice(frame_bytes);
                let combined_channels = match info.chanmap {
                    Some(dep_mask) => {
                        pending.channel_mask |= dep_mask;
                        chanmap_channels(pending.channel_mask).min(MAX_COMBINED_CHANNELS)
                    }
                    None => pending
                        .channels
                        .saturating_add(info.channels)
                        .min(MAX_COMBINED_CHANNELS),
                };
                pending.channels = pending.channels.max(combined_channels);
            }

            consumed += info.frame_size_bytes;
        }

        if consumed == self.buf.len() {
            self.clear_byte_buffer();
        } else if consumed > 0 {
            self.buf.drain(..consumed);
            for (offset, _) in &mut self.pts_marks {
                *offset = offset.saturating_sub(consumed);
            }
            while self.pts_marks.len() >= 2 && self.pts_marks[0].0 == 0 && self.pts_marks[1].0 == 0
            {
                self.pts_marks.pop_front();
            }
        }

        if self.buf.len() > MAX_EAC3_BUFFER_BYTES {
            self.clear_byte_buffer();
            return Err(Eac3Error::BufferLimitExceeded {
                limit: MAX_EAC3_BUFFER_BYTES,
            });
        }

        Ok(emitted)
    }

    /// Flushes the final buffered [`Eac3AccessUnit`] (e.g. on a `PlayItem` clip
    /// seam or at end-of-stream) and resets partial byte state for the next clip.
    pub fn flush(&mut self) -> Option<Eac3AccessUnit> {
        self.clear_byte_buffer();
        self.next_timestamp_ns = 0;
        self.pending.take().map(PendingAccessUnit::into_access_unit)
    }

    fn clear_byte_buffer(&mut self) {
        self.buf.clear();
        self.pts_marks.clear();
    }
}

fn take_timestamp_for_offset(
    pts_marks: &mut VecDeque<(usize, u64)>,
    frame_offset: usize,
) -> Option<u64> {
    let mut selected = None;
    while let Some(&(offset, ts)) = pts_marks.front() {
        if offset <= frame_offset {
            pts_marks.pop_front();
            selected = Some(ts);
        } else {
            break;
        }
    }
    selected
}

struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn read_bits(&mut self, count: usize) -> Option<u32> {
        if count > 32 || self.bit_pos.checked_add(count)? > self.bytes.len() * 8 {
            return None;
        }
        let mut value = 0u32;
        for _ in 0..count {
            let byte = self.bytes[self.bit_pos / 8];
            let shift = 7 - (self.bit_pos % 8);
            value = (value << 1) | u32::from((byte >> shift) & 1);
            self.bit_pos += 1;
        }
        Some(value)
    }

    fn skip_bits(&mut self, count: usize) -> Option<()> {
        let next = self.bit_pos.checked_add(count)?;
        if next > self.bytes.len() * 8 {
            return None;
        }
        self.bit_pos = next;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_bits_msb(buf: &mut [u8], bit_pos: &mut usize, value: u32, count: usize) {
        for i in 0..count {
            let bit = ((value >> (count - 1 - i)) & 1) as u8;
            if bit != 0 {
                buf[*bit_pos / 8] |= 1 << (7 - (*bit_pos % 8));
            }
            *bit_pos += 1;
        }
    }

    /// Builds a valid ATSC A/52 AC-3 5.1 (6ch) core frame at 48 kHz (128 bytes).
    fn build_ac3_5_1_core_48khz(tag: u8) -> Vec<u8> {
        let mut frame = vec![0u8; 128];
        frame[0] = 0x0B;
        frame[1] = 0x77;
        frame[4] = 0x00; // fscod=0 (48 kHz), frmsizecod=0 (64 words = 128 bytes)
        frame[5] = 8 << 3; // bsid=8 (standard AC-3)
                           // acmod=7 (3/2, bits 7..5 = 111), cmixlev=00 (bits 4..3), surmixlev=00 (bits 2..1), lfeon=1 (bit 0)
        frame[6] = 0b1110_0001;
        frame[7] = tag;
        frame
    }

    /// Builds a valid ETSI TS 102 366 E-AC-3 syncframe with exact BSI fields.
    #[allow(clippy::too_many_arguments)]
    fn build_eac3_frame(
        strmtyp: u8,
        substream_id: u8,
        frame_size_bytes: usize,
        fscod: u8,
        numblkscod: u8,
        acmod: u8,
        lfeon: bool,
        chanmap: Option<u16>,
        tag: u8,
    ) -> Vec<u8> {
        assert!(frame_size_bytes >= 12 && frame_size_bytes.is_multiple_of(2));
        let frmsiz = ((frame_size_bytes / 2) - 1) as u32;
        let mut frame = vec![0u8; frame_size_bytes];
        let mut bp = 0usize;
        write_bits_msb(&mut frame, &mut bp, 0x0B77, 16);
        write_bits_msb(&mut frame, &mut bp, u32::from(strmtyp), 2);
        write_bits_msb(&mut frame, &mut bp, u32::from(substream_id), 3);
        write_bits_msb(&mut frame, &mut bp, frmsiz, 11);
        write_bits_msb(&mut frame, &mut bp, u32::from(fscod), 2);
        write_bits_msb(&mut frame, &mut bp, u32::from(numblkscod), 2);
        write_bits_msb(&mut frame, &mut bp, u32::from(acmod), 3);
        write_bits_msb(&mut frame, &mut bp, u32::from(lfeon), 1);
        write_bits_msb(&mut frame, &mut bp, 16, 5); // bsid = 16 (E-AC-3)
        write_bits_msb(&mut frame, &mut bp, 0x10, 5); // dialnorm
        write_bits_msb(&mut frame, &mut bp, 0, 1); // compre = 0
        if acmod == 0 {
            write_bits_msb(&mut frame, &mut bp, 0x10, 5); // dialnorm2
            write_bits_msb(&mut frame, &mut bp, 0, 1); // compr2e = 0
        }
        if strmtyp == 1 {
            if let Some(mask) = chanmap {
                write_bits_msb(&mut frame, &mut bp, 1, 1); // chanmape = 1
                write_bits_msb(&mut frame, &mut bp, u32::from(mask), 16);
            } else {
                write_bits_msb(&mut frame, &mut bp, 0, 1); // chanmape = 0
            }
        }
        frame[frame_size_bytes - 1] = tag;
        frame
    }

    #[test]
    fn hybrid_bluray_ac3_core_plus_dependent_eac3_assembles_into_8ch_au() {
        // Regression: Blu-ray 0x84 DD+ 7.1 sends an AC-3 5.1 core (PES 0x71)
        // followed by a dependent E-AC-3 frame (PES 0x72, strmtyp=1) carrying
        // Lrs/Rrs back surrounds. Both must concatenate into one 8-channel AU.
        let core0 = build_ac3_5_1_core_48khz(0x11);
        // Dependent substream with chanmap = 0x0200 (Lrs/Rrs pair = +2ch -> 7.1 = 8ch).
        let dep0 = build_eac3_frame(1, 0, 64, 0, 3, 2, false, Some(0x0200), 0x22);
        // Second AU uses Ls/Rs replacement + Lrs/Rrs (0x1A00) to verify overlapping
        // speaker positions do not overcount past 8 channels.
        let core1 = build_ac3_5_1_core_48khz(0x33);
        let dep1 = build_eac3_frame(1, 0, 64, 0, 3, 6, false, Some(0x1A00), 0x44);
        // Third AU uses chanmape=0 (acmod=2, lfeon=0 -> +2ch fallback).
        let core2 = build_ac3_5_1_core_48khz(0x55);
        let dep2 = build_eac3_frame(1, 0, 48, 0, 3, 2, false, None, 0x66);

        let core_info = parse_eac3_or_ac3_header(&core0).expect("valid AC-3 core");
        assert!(!core_info.is_eac3);
        assert!(!core_info.is_dependent);
        assert_eq!(core_info.sample_rate_hz, 48_000);
        assert_eq!(core_info.channels, 6);
        assert_eq!(core_info.duration_ns, 32_000_000);

        let dep_info = parse_eac3_or_ac3_header(&dep0).expect("valid dependent E-AC-3");
        assert!(dep_info.is_eac3);
        assert!(dep_info.is_dependent);
        assert_eq!(dep_info.chanmap, Some(0x0200));
        assert_eq!(dep_info.channels, 2);

        let mut asm = Eac3Assembler::new();
        // Leading orphan dependent frame at stream start must be skipped cleanly.
        assert_eq!(
            asm.push_pes_payload(&dep0, Some(0))
                .expect("orphan dependent skipped"),
            Vec::new()
        );

        // AU 0: core (0x71) then dependent (0x72) in consecutive PES packets.
        assert_eq!(
            asm.push_pes_payload(&core0, Some(0)).expect("core 0"),
            Vec::new()
        );
        assert_eq!(
            asm.push_pes_payload(&dep0, Some(0)).expect("dep 0"),
            Vec::new()
        );

        // AU 1 core flushes AU 0.
        let out0 = asm
            .push_pes_payload(&core1, Some(32_000_000))
            .expect("core 1");
        assert_eq!(out0.len(), 1);
        assert_eq!(out0[0].timestamp_ns, 0);
        assert_eq!(out0[0].duration_ns, 32_000_000);
        assert_eq!(out0[0].sample_rate_hz, 48_000);
        assert_eq!(out0[0].channels, 8);
        assert_eq!(out0[0].data.len(), core0.len() + dep0.len());
        assert_eq!(&out0[0].data[..core0.len()], &core0[..]);
        assert_eq!(&out0[0].data[core0.len()..], &dep0[..]);

        assert_eq!(
            asm.push_pes_payload(&dep1, Some(32_000_000))
                .expect("dep 1"),
            Vec::new()
        );

        // AU 2 core flushes AU 1.
        let out1 = asm
            .push_pes_payload(&core2, Some(64_000_000))
            .expect("core 2");
        assert_eq!(out1.len(), 1);
        assert_eq!(out1[0].timestamp_ns, 32_000_000);
        assert_eq!(out1[0].channels, 8);
        assert_eq!(out1[0].data.len(), core1.len() + dep1.len());

        assert_eq!(
            asm.push_pes_payload(&dep2, Some(64_000_000))
                .expect("dep 2"),
            Vec::new()
        );

        // Flush emits AU 2.
        let out2 = asm.flush().expect("flush emits final hybrid AU");
        assert_eq!(out2.timestamp_ns, 64_000_000);
        assert_eq!(out2.channels, 8);
        assert_eq!(out2.data.len(), core2.len() + dep2.len());
        assert!(asm.flush().is_none());
    }

    #[test]
    fn standalone_eac3_6block_and_2block_split_and_multi_frame_pes() {
        // Regression: standalone E-AC-3 (bsid=16, strmtyp=0) must compute exact
        // 6-block (32 ms) and 2-block (10.666 ms) durations, reassemble frames
        // split across PES boundaries, and advance timestamps across multiple
        // frames carried in one PES packet.
        let f6_a = build_eac3_frame(0, 0, 96, 0, 3, 7, true, None, 0xA1); // 48 kHz, 6 blocks, 5.1
        let f6_b = build_eac3_frame(0, 0, 96, 0, 3, 7, true, None, 0xA2);
        let f2_a = build_eac3_frame(0, 0, 40, 0, 1, 2, false, None, 0xB1); // 48 kHz, 2 blocks, 2.0
        let f2_b = build_eac3_frame(0, 0, 40, 0, 1, 2, false, None, 0xB2);

        let info6 = parse_eac3_or_ac3_header(&f6_a).expect("6-block E-AC-3");
        assert!(info6.is_eac3);
        assert!(!info6.is_dependent);
        assert_eq!(info6.num_blocks, 6);
        assert_eq!(info6.duration_ns, 32_000_000);
        assert_eq!(info6.channels, 6);

        let info2 = parse_eac3_or_ac3_header(&f2_a).expect("2-block E-AC-3");
        assert_eq!(info2.num_blocks, 2);
        assert_eq!(info2.duration_ns, sample_timestamp_ns(512, 48_000));
        assert_eq!(info2.channels, 2);

        // 1) Split f6_a across two PES packets (40 + 56 bytes), with f6_b appended to PES 2.
        let mut asm = Eac3Assembler::new();
        assert_eq!(
            asm.push_pes_payload(&f6_a[..40], Some(100_000_000))
                .expect("part 1"),
            Vec::new()
        );

        let mut pes2 = Vec::with_capacity(56 + f6_b.len());
        pes2.extend_from_slice(&f6_a[40..]);
        pes2.extend_from_slice(&f6_b);
        let out = asm
            .push_pes_payload(&pes2, Some(132_000_000))
            .expect("part 2 + f6_b");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].data, f6_a);
        assert_eq!(out[0].timestamp_ns, 100_000_000);
        assert_eq!(out[0].duration_ns, 32_000_000);

        let tail = asm.flush().expect("flush f6_b");
        assert_eq!(tail.data, f6_b);
        assert_eq!(tail.timestamp_ns, 132_000_000);

        // 2) Multiple 2-block frames in a single PES packet advance timestamp by 2-block duration.
        let mut multi_pes = Vec::with_capacity(f2_a.len() + f2_b.len());
        multi_pes.extend_from_slice(&f2_a);
        multi_pes.extend_from_slice(&f2_b);

        let mut asm2 = Eac3Assembler::new();
        let emitted = asm2
            .push_pes_payload(&multi_pes, Some(50_000_000))
            .expect("multi-frame PES");
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].data, f2_a);
        assert_eq!(emitted[0].timestamp_ns, 50_000_000);
        assert_eq!(emitted[0].duration_ns, 10_666_666);

        let second = asm2.flush().expect("flush second 2-block frame");
        assert_eq!(second.data, f2_b);
        assert_eq!(second.timestamp_ns, 60_666_666);
        assert_eq!(second.duration_ns, 10_666_666);
    }

    #[test]
    fn corrupt_and_nonsync_inputs_return_clear_errors() {
        // Regression: non-sync leading bytes, invalid bsid, and reserved fscod2
        // must fail fast with Eac3Error instead of spinning or mis-framing.
        let mut asm = Eac3Assembler::new();
        assert_eq!(
            asm.push_pes_payload(&[0xDE, 0xAD, 0xBE, 0xEF], Some(0)),
            Err(Eac3Error::MissingSync { found: 0xDEAD })
        );

        // Sync word present, but bsid = 25 (> 16) is invalid.
        let bad_bsid = [0x0B, 0x77, 0x00, 0x10, 0x00, 25 << 3, 0x00, 0x00];
        assert!(parse_eac3_or_ac3_header(&bad_bsid).is_none());
        assert_eq!(
            asm.push_pes_payload(&bad_bsid, Some(0)),
            Err(Eac3Error::InvalidHeader { bsid: 25 })
        );

        // E-AC-3 with reserved fscod=3, fscod2=3 must be rejected.
        let bad_fscod2 = [0x0B, 0x77, 0x00, 0x10, 0xF0, 16 << 3, 0x00, 0x00];
        assert!(parse_eac3_or_ac3_header(&bad_fscod2).is_none());
        assert_eq!(
            asm.push_pes_payload(&bad_fscod2, Some(0)),
            Err(Eac3Error::InvalidHeader { bsid: 16 })
        );

        // E-AC-3 with reserved strmtyp=3 must be rejected.
        let bad_strmtyp = [0x0B, 0x77, 0xC0, 0x10, 0x00, 16 << 3, 0x00, 0x00];
        assert!(parse_eac3_or_ac3_header(&bad_strmtyp).is_none());

        // Half-rate E-AC-3 (fscod=3, fscod2=0 -> 24 kHz, 6 blocks = 64 ms) and
        // dependent frame with compre=1 (8-bit compr preceding chanmape/chanmap).
        let half_rate = build_eac3_frame(0, 0, 48, 3, 0, 2, false, None, 0x77);
        let half_info = parse_eac3_or_ac3_header(&half_rate).expect("24 kHz E-AC-3");
        assert_eq!(half_info.sample_rate_hz, 24_000);
        assert_eq!(half_info.num_blocks, 6);
        assert_eq!(half_info.duration_ns, 64_000_000);

        let mut dep_with_compr = vec![0u8; 32];
        let mut bp = 0usize;
        write_bits_msb(&mut dep_with_compr, &mut bp, 0x0B77, 16);
        write_bits_msb(&mut dep_with_compr, &mut bp, 1, 2); // strmtyp = 1 (dependent)
        write_bits_msb(&mut dep_with_compr, &mut bp, 0, 3); // substreamid = 0
        write_bits_msb(&mut dep_with_compr, &mut bp, 15, 11); // frmsiz = 15 -> 32 bytes
        write_bits_msb(&mut dep_with_compr, &mut bp, 0, 2); // fscod = 0 (48 kHz)
        write_bits_msb(&mut dep_with_compr, &mut bp, 3, 2); // numblkscod = 3 (6 blocks)
        write_bits_msb(&mut dep_with_compr, &mut bp, 2, 3); // acmod = 2
        write_bits_msb(&mut dep_with_compr, &mut bp, 0, 1); // lfeon = 0
        write_bits_msb(&mut dep_with_compr, &mut bp, 16, 5); // bsid = 16
        write_bits_msb(&mut dep_with_compr, &mut bp, 0x10, 5); // dialnorm
        write_bits_msb(&mut dep_with_compr, &mut bp, 1, 1); // compre = 1
        write_bits_msb(&mut dep_with_compr, &mut bp, 0x5A, 8); // compr
        write_bits_msb(&mut dep_with_compr, &mut bp, 1, 1); // chanmape = 1
        write_bits_msb(&mut dep_with_compr, &mut bp, 0x0200, 16); // chanmap = Lrs/Rrs (2ch)
        let dep_compr_info =
            parse_eac3_or_ac3_header(&dep_with_compr).expect("dependent E-AC-3 with compr");
        assert!(dep_compr_info.is_dependent);
        assert_eq!(dep_compr_info.chanmap, Some(0x0200));
        assert_eq!(dep_compr_info.channels, 2);
    }
}
