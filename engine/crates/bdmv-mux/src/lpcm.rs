//! Blu-ray HDMV LPCM (`0x80`) parser and converter to Matroska `A_PCM/INT/LIT`.
//!
//! Parses the 4-byte BD LPCM packet header, remaps Blu-ray channel layouts to
//! standard WAV/Matroska channel ordering, strips odd-channel trailing zero-pad
//! slots, and byte-swaps big-endian PCM samples to little-endian.

use thiserror::Error;

/// Matroska codec identifier for little-endian signed integer PCM.
pub const MATROSKA_CODEC_ID_PCM_LIT: &str = "A_PCM/INT/LIT";

/// Blu-ray LPCM header size in bytes.
pub const BD_LPCM_HEADER_BYTES: usize = 4;

/// Errors produced while parsing or converting Blu-ray LPCM packets.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LpcmError {
    /// Input buffer is shorter than the 4-byte BD LPCM packet header.
    #[error("BD LPCM packet shorter than 4-byte header")]
    HeaderTooShort,
    /// Unsupported `channel_assignment` nibble in the BD LPCM header.
    #[error("unsupported BD LPCM channel_assignment code {0}")]
    UnsupportedChannelAssignment(u8),
    /// Unsupported `sampling_frequency` nibble in the BD LPCM header.
    #[error("unsupported BD LPCM sampling_frequency code {0}")]
    UnsupportedSamplingFrequency(u8),
    /// Unsupported `bits_per_sample` code in the BD LPCM header.
    #[error("unsupported BD LPCM bits_per_sample code {0}")]
    UnsupportedBitDepth(u8),
    /// Declared payload size exceeds the available packet bytes.
    #[error("BD LPCM payload truncated: declared {declared} bytes, available {available}")]
    PayloadTruncated {
        /// Byte count declared by the header.
        declared: usize,
        /// Byte count actually present after the 4-byte header.
        available: usize,
    },
    /// PCM payload byte count is not a whole multiple of one wire sample frame.
    #[error("BD LPCM payload length {len} is not a multiple of wire frame size {frame_bytes}")]
    UnalignedPayload {
        /// Raw PCM payload byte count.
        len: usize,
        /// Bytes per wire sample frame (`wire_channels * bytes_per_sample`).
        frame_bytes: usize,
    },
}

/// Blu-ray LPCM channel layout defined by `channel_assignment` (`1, 3..=11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BdLpcmLayout {
    /// Code `1`: 1.0 mono (`[M, pad]` -> `[M]`).
    Mono,
    /// Code `3`: 2.0 stereo (`[L, R]` -> `[L, R]`).
    Stereo,
    /// Code `4`: 3/0 (`[L, R, C, pad]` -> `[L, R, C]`).
    Surround30,
    /// Code `5`: 2/1 (`[L, R, S, pad]` -> `[L, R, S]`).
    Surround21,
    /// Code `6`: 3/1 (`[L, R, C, S]` -> `[L, R, C, S]`).
    Surround31,
    /// Code `7`: 2/2 quad (`[L, R, LS, RS]` -> `[L, R, LS, RS]`).
    Quad22,
    /// Code `8`: 3/2 5.0 (`[L, R, C, LS, RS, pad]` -> `[L, R, C, LS, RS]`).
    Surround50,
    /// Code `9`: 3/2+LFE 5.1 (`[L, R, C, LS, RS, LFE]` -> WAV `[L, R, C, LFE, LS, RS]`).
    Surround51,
    /// Code `10`: 7ch odd-padded (`[L, R, C, LS, BL, BR, RS, pad]` -> WAV `[L, R, C, BL, BR, LS, RS]`).
    Surround7Ch,
    /// Code `11`: 3/4+LFE 7.1 (`[L, R, C, LS, BL, BR, RS, LFE]` -> WAV `[L, R, C, LFE, BL, BR, LS, RS]`).
    Surround71,
}

impl BdLpcmLayout {
    /// Decodes a 4-bit BD LPCM `channel_assignment` value.
    pub fn from_code(code: u8) -> Result<Self, LpcmError> {
        match code {
            1 => Ok(Self::Mono),
            3 => Ok(Self::Stereo),
            4 => Ok(Self::Surround30),
            5 => Ok(Self::Surround21),
            6 => Ok(Self::Surround31),
            7 => Ok(Self::Quad22),
            8 => Ok(Self::Surround50),
            9 => Ok(Self::Surround51),
            10 => Ok(Self::Surround7Ch),
            11 => Ok(Self::Surround71),
            _ => Err(LpcmError::UnsupportedChannelAssignment(code)),
        }
    }

    /// Logical channel count emitted to Matroska / WAV (`1..=8`).
    #[must_use]
    pub const fn logical_channels(self) -> usize {
        match self {
            Self::Mono => 1,
            Self::Stereo => 2,
            Self::Surround30 | Self::Surround21 => 3,
            Self::Surround31 | Self::Quad22 => 4,
            Self::Surround50 => 5,
            Self::Surround51 => 6,
            Self::Surround7Ch => 7,
            Self::Surround71 => 8,
        }
    }

    /// Even-rounded channel count carried per sample frame on the BDAV wire (`2, 4, 6, 8`).
    #[must_use]
    pub const fn wire_channels(self) -> usize {
        (self.logical_channels() + 1) & !1
    }

    /// Returns `true` when the BD wire frame carries a trailing zero-pad channel.
    #[must_use]
    pub const fn has_odd_channel_pad(self) -> bool {
        self.wire_channels() > self.logical_channels()
    }

    /// Source BD wire channel index for each destination WAV/Matroska channel slot.
    ///
    /// For every output channel `dst_idx`, the sample is taken from `src[map[dst_idx]]`.
    #[must_use]
    pub const fn bd_to_wav_map(self) -> &'static [usize] {
        match self {
            Self::Mono => &[0],
            Self::Stereo => &[0, 1],
            Self::Surround30 | Self::Surround21 => &[0, 1, 2],
            Self::Surround31 | Self::Quad22 => &[0, 1, 2, 3],
            Self::Surround50 => &[0, 1, 2, 3, 4],
            // BD 5.1:  [0:L, 1:R, 2:C, 3:LS, 4:RS, 5:LFE]
            // WAV 5.1: [L, R, C, LFE, LS, RS]
            Self::Surround51 => &[0, 1, 2, 5, 3, 4],
            // BD 7ch:  [0:L, 1:R, 2:C, 3:LS, 4:BL, 5:BR, 6:RS, 7:pad]
            // WAV 7ch: [L, R, C, BL, BR, LS, RS] (trailing slot 7 stripped)
            Self::Surround7Ch => &[0, 1, 2, 4, 5, 3, 6],
            // BD 7.1:  [0:L, 1:R, 2:C, 3:LS, 4:BL, 5:BR, 6:RS, 7:LFE]
            // WAV 7.1: [L, R, C, LFE, BL, BR, LS, RS]
            Self::Surround71 => &[0, 1, 2, 7, 4, 5, 3, 6],
        }
    }
}

/// Parsed 4-byte Blu-ray LPCM header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpcmHeader {
    /// Declared PCM payload size in bytes following the 4-byte header.
    pub payload_size: u16,
    /// Raw 4-bit `channel_assignment` code.
    pub channel_assignment: u8,
    /// Decoded Blu-ray channel layout.
    pub layout: BdLpcmLayout,
    /// Logical output channels (`1..=8`).
    pub channels: u8,
    /// Wire channels including odd-channel pad slot (`2, 4, 6, 8`).
    pub wire_channels: u8,
    /// Sample rate in Hz (`48_000`, `96_000`, or `192_000`).
    pub sampling_frequency_hz: u32,
    /// Bit depth (`16`, `20`, or `24`).
    pub bits_per_sample: u8,
    /// Storage bytes per sample (`2` for 16-bit, `3` for 20/24-bit).
    pub bytes_per_sample: usize,
    /// Header `start_flag` bit.
    pub start_flag: bool,
}

impl LpcmHeader {
    /// Bytes per wire sample frame before odd-channel pad stripping.
    #[must_use]
    pub const fn wire_frame_bytes(&self) -> usize {
        self.layout.wire_channels() * self.bytes_per_sample
    }

    /// Bytes per output WAV / Matroska sample frame after odd-channel pad stripping.
    #[must_use]
    pub const fn output_frame_bytes(&self) -> usize {
        self.layout.logical_channels() * self.bytes_per_sample
    }
}

/// Result of converting a Blu-ray LPCM packet to little-endian WAV-ordered PCM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvertedLpcmPacket {
    /// Parsed 4-byte BD LPCM header.
    pub header: LpcmHeader,
    /// Little-endian PCM bytes in WAV channel order for Matroska `A_PCM/INT/LIT`.
    pub pcm_le: Vec<u8>,
    /// Number of decoded audio sample frames in `pcm_le`.
    pub sample_frames: usize,
    /// Packet duration in nanoseconds (`sample_frames * 1e9 / sampling_frequency_hz`).
    pub duration_ns: u64,
}

/// Parses a 4-byte Blu-ray LPCM (`0x80`) packet header.
pub fn parse_lpcm_header(bytes: &[u8]) -> Result<LpcmHeader, LpcmError> {
    if bytes.len() < BD_LPCM_HEADER_BYTES {
        return Err(LpcmError::HeaderTooShort);
    }
    let payload_size = u16::from_be_bytes([bytes[0], bytes[1]]);
    let channel_assignment = (bytes[2] >> 4) & 0x0F;
    let freq_code = bytes[2] & 0x0F;
    let depth_code = (bytes[3] >> 6) & 0x03;
    let start_flag = ((bytes[3] >> 5) & 0x01) != 0;

    let layout = BdLpcmLayout::from_code(channel_assignment)?;
    let sampling_frequency_hz = match freq_code {
        1 => 48_000,
        4 => 96_000,
        5 => 192_000,
        _ => return Err(LpcmError::UnsupportedSamplingFrequency(freq_code)),
    };
    let (bits_per_sample, bytes_per_sample) = match depth_code {
        1 => (16, 2),
        2 => (20, 3),
        3 => (24, 3),
        _ => return Err(LpcmError::UnsupportedBitDepth(depth_code)),
    };

    Ok(LpcmHeader {
        payload_size,
        channel_assignment,
        layout,
        channels: layout.logical_channels() as u8,
        wire_channels: layout.wire_channels() as u8,
        sampling_frequency_hz,
        bits_per_sample,
        bytes_per_sample,
        start_flag,
    })
}

/// Parses a complete Blu-ray LPCM PES payload (4-byte header + big-endian PCM)
/// and converts it to WAV-ordered little-endian PCM for Matroska `A_PCM/INT/LIT`.
pub fn convert_bd_lpcm_packet(pes_payload: &[u8]) -> Result<ConvertedLpcmPacket, LpcmError> {
    let header = parse_lpcm_header(pes_payload)?;
    let available = pes_payload.len() - BD_LPCM_HEADER_BYTES;
    let declared = usize::from(header.payload_size);
    let raw_slice = if declared == 0 {
        &pes_payload[BD_LPCM_HEADER_BYTES..]
    } else if declared <= available {
        &pes_payload[BD_LPCM_HEADER_BYTES..BD_LPCM_HEADER_BYTES + declared]
    } else {
        return Err(LpcmError::PayloadTruncated {
            declared,
            available,
        });
    };

    let pcm_le = convert_bd_lpcm_samples(&header, raw_slice)?;
    let sample_frames = raw_slice.len() / header.wire_frame_bytes();
    let duration_ns = ((sample_frames as u128 * 1_000_000_000u128)
        / u128::from(header.sampling_frequency_hz)) as u64;

    Ok(ConvertedLpcmPacket {
        header,
        pcm_le,
        sample_frames,
        duration_ns,
    })
}

/// Converts raw big-endian Blu-ray LPCM sample bytes according to `header` into
/// WAV-ordered little-endian PCM bytes with odd-channel zero-pad stripped.
pub fn convert_bd_lpcm_samples(
    header: &LpcmHeader,
    raw_pcm_be: &[u8],
) -> Result<Vec<u8>, LpcmError> {
    let wire_frame_bytes = header.wire_frame_bytes();
    if !raw_pcm_be.len().is_multiple_of(wire_frame_bytes) {
        return Err(LpcmError::UnalignedPayload {
            len: raw_pcm_be.len(),
            frame_bytes: wire_frame_bytes,
        });
    }

    // Specialize the fixed-width frames once per packet. This keeps bounds
    // checks, channel routing and endian selection out of the inner loop.
    match header.bytes_per_sample {
        2 => Ok(convert_frames::<2>(header.layout, raw_pcm_be)),
        3 => Ok(convert_frames::<3>(header.layout, raw_pcm_be)),
        _ => unreachable!("validated by parse_lpcm_header"),
    }
}

fn convert_frames<const WIDTH: usize>(layout: BdLpcmLayout, raw: &[u8]) -> Vec<u8> {
    use BdLpcmLayout::{
        Mono, Quad22, Stereo, Surround21, Surround30, Surround31, Surround50, Surround51,
        Surround71, Surround7Ch,
    };

    let samples = raw.as_chunks::<WIDTH>().0;
    let mut pcm = Vec::with_capacity(samples.len());
    macro_rules! remap {
        ($layout:ident) => {{
            for frame in samples.as_chunks::<{ $layout.wire_channels() }>().0 {
                for &src in $layout.bd_to_wav_map() {
                    let mut sample = frame[src];
                    sample.reverse();
                    pcm.push(sample);
                }
            }
        }};
    }
    match layout {
        Mono => remap!(Mono),
        Stereo => remap!(Stereo),
        Surround30 | Surround21 => remap!(Surround30),
        Surround31 | Quad22 => remap!(Surround31),
        Surround50 => remap!(Surround50),
        Surround51 => remap!(Surround51),
        Surround7Ch => remap!(Surround7Ch),
        Surround71 => remap!(Surround71),
    }
    pcm.into_flattened()
}
