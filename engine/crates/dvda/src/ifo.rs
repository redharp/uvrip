//! DVD-Audio `AUDIO_TS.IFO` (`DVDAUDIO-AMG`) and `ATS_xx_0.IFO` (`DVDAUDIO-ATS`) parsers.
//!
//! Decodes Audio Manager title groups, Audio Title Set stream attributes (including
//! dual channel-group sample rates and quantization depths), and per-track 90 kHz PTS
//! and AOB sector ranges.

use thiserror::Error;

/// DVD logical sector size in bytes.
pub const DVD_SECTOR_BYTES: usize = 2048;
/// DVD Presentation Time Stamp clock frequency (90 kHz).
pub const PTS_CLOCK_HZ: u64 = 90_000;
/// 12-byte magic signature at offset `0x0000` of `AUDIO_TS.IFO`.
pub const AMG_MAGIC: &[u8; 12] = b"DVDAUDIO-AMG";
/// 12-byte magic signature at offset `0x0000` of `ATS_xx_0.IFO`.
pub const ATS_MAGIC: &[u8; 12] = b"DVDAUDIO-ATS";

/// Errors produced while parsing DVD-Audio IFO files.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IfoError {
    #[error("IFO buffer too short ({actual} bytes, expected at least {expected})")]
    TooShort { actual: usize, expected: usize },
    #[error("invalid {kind} magic signature")]
    InvalidMagic { kind: &'static str },
    #[error("IFO table offset {offset} out of bounds for {len}-byte file")]
    OffsetOutOfBounds { offset: usize, len: usize },
    #[error("unsupported audio stream coding mode {0:#04x}")]
    UnsupportedCodingMode(u8),
    #[error("unsupported sample rate code {0:#04x}")]
    UnsupportedSampleRateCode(u8),
    #[error("unsupported bit depth code {0:#04x}")]
    UnsupportedBitDepthCode(u8),
    #[error("unsupported DVD-Audio channel assignment {0} (expected 0..=20)")]
    UnsupportedChannelAssignment(u8),
    #[error("invalid ATS number {0} (expected 1..=9)")]
    InvalidAtsNumber(u8),
    #[error("malformed IFO table: {0}")]
    Malformed(String),
}

/// DVD-Audio audio stream coding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DvdaCoding {
    Lpcm,
    Mlp,
}

impl DvdaCoding {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Lpcm => "LPCM",
            Self::Mlp => "MLP",
        }
    }
}

/// Speaker positions used by DVD-Audio channel assignments `0..=20`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speaker {
    FrontLeft,
    FrontRight,
    FrontCenter,
    Lfe,
    BackLeft,
    BackRight,
    BackCenter,
}

impl Speaker {
    /// Microsoft `WAVEFORMATEXTENSIBLE` speaker bitmask flag.
    #[must_use]
    pub const fn wav_mask_bit(self) -> u32 {
        match self {
            Self::FrontLeft => 0x0001,
            Self::FrontRight => 0x0002,
            Self::FrontCenter => 0x0004,
            Self::Lfe => 0x0008,
            Self::BackLeft => 0x0010,
            Self::BackRight => 0x0020,
            Self::BackCenter => 0x0100,
        }
    }

    /// Standard WAV canonical channel order rank.
    #[must_use]
    pub const fn wav_order_rank(self) -> u8 {
        match self {
            Self::FrontLeft => 0,
            Self::FrontRight => 1,
            Self::FrontCenter => 2,
            Self::Lfe => 3,
            Self::BackLeft => 4,
            Self::BackRight => 5,
            Self::BackCenter => 6,
        }
    }
}

/// DVD-Audio channel assignment descriptor (`0..=20`) separating Group 1 and Group 2 speakers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelAssignmentInfo {
    pub code: u8,
    pub group1: &'static [Speaker],
    pub group2: &'static [Speaker],
    pub label: &'static str,
}

impl ChannelAssignmentInfo {
    /// Total active channel count (`1..=6`).
    #[must_use]
    pub const fn total_channels(self) -> u8 {
        (self.group1.len() + self.group2.len()) as u8
    }

    /// Microsoft `WAVEFORMATEXTENSIBLE` `dwChannelMask` for this channel assignment.
    #[must_use]
    pub const fn wav_channel_mask(self) -> u32 {
        let mut mask = 0u32;
        let mut idx = 0;
        while idx < self.group1.len() {
            mask |= self.group1[idx].wav_mask_bit();
            idx += 1;
        }
        let mut idx2 = 0;
        while idx2 < self.group2.len() {
            mask |= self.group2[idx2].wav_mask_bit();
            idx2 += 1;
        }
        mask
    }

    /// Returns `(is_group2, index_within_group)` for each output channel in canonical WAV order.
    #[must_use]
    pub fn wav_channel_sources(self) -> Vec<(bool, usize)> {
        let mut items: Vec<(u8, bool, usize)> =
            Vec::with_capacity(usize::from(self.total_channels()));
        for (idx, spk) in self.group1.iter().enumerate() {
            items.push((spk.wav_order_rank(), false, idx));
        }
        for (idx, spk) in self.group2.iter().enumerate() {
            items.push((spk.wav_order_rank(), true, idx));
        }
        items.sort_by_key(|(rank, _, _)| *rank);
        items
            .into_iter()
            .map(|(_, is_g2, idx)| (is_g2, idx))
            .collect()
    }
}

use Speaker::{BackCenter, BackLeft, BackRight, FrontCenter, FrontLeft, FrontRight, Lfe};

/// Lookup table for all 21 DVD-Audio channel assignments (`0..=20`).
pub const CHANNEL_ASSIGNMENTS: [ChannelAssignmentInfo; 21] = [
    ChannelAssignmentInfo {
        code: 0,
        group1: &[FrontCenter],
        group2: &[],
        label: "1.0",
    },
    ChannelAssignmentInfo {
        code: 1,
        group1: &[FrontLeft, FrontRight],
        group2: &[],
        label: "2.0",
    },
    ChannelAssignmentInfo {
        code: 2,
        group1: &[FrontLeft, FrontRight],
        group2: &[BackCenter],
        label: "3.0",
    },
    ChannelAssignmentInfo {
        code: 3,
        group1: &[FrontLeft, FrontRight],
        group2: &[BackLeft, BackRight],
        label: "4.0",
    },
    ChannelAssignmentInfo {
        code: 4,
        group1: &[FrontLeft, FrontRight],
        group2: &[Lfe],
        label: "2.1",
    },
    ChannelAssignmentInfo {
        code: 5,
        group1: &[FrontLeft, FrontRight],
        group2: &[Lfe, BackCenter],
        label: "3.1",
    },
    ChannelAssignmentInfo {
        code: 6,
        group1: &[FrontLeft, FrontRight],
        group2: &[Lfe, BackLeft, BackRight],
        label: "4.1",
    },
    ChannelAssignmentInfo {
        code: 7,
        group1: &[FrontLeft, FrontRight],
        group2: &[FrontCenter],
        label: "3.0",
    },
    ChannelAssignmentInfo {
        code: 8,
        group1: &[FrontLeft, FrontRight],
        group2: &[FrontCenter, BackCenter],
        label: "4.0",
    },
    ChannelAssignmentInfo {
        code: 9,
        group1: &[FrontLeft, FrontRight],
        group2: &[FrontCenter, BackLeft, BackRight],
        label: "5.0",
    },
    ChannelAssignmentInfo {
        code: 10,
        group1: &[FrontLeft, FrontRight],
        group2: &[FrontCenter, Lfe],
        label: "3.1",
    },
    ChannelAssignmentInfo {
        code: 11,
        group1: &[FrontLeft, FrontRight],
        group2: &[FrontCenter, Lfe, BackCenter],
        label: "4.1",
    },
    ChannelAssignmentInfo {
        code: 12,
        group1: &[FrontLeft, FrontRight],
        group2: &[FrontCenter, Lfe, BackLeft, BackRight],
        label: "5.1",
    },
    ChannelAssignmentInfo {
        code: 13,
        group1: &[FrontLeft, FrontRight, FrontCenter],
        group2: &[BackCenter],
        label: "4.0",
    },
    ChannelAssignmentInfo {
        code: 14,
        group1: &[FrontLeft, FrontRight, FrontCenter],
        group2: &[BackLeft, BackRight],
        label: "5.0",
    },
    ChannelAssignmentInfo {
        code: 15,
        group1: &[FrontLeft, FrontRight, FrontCenter],
        group2: &[Lfe],
        label: "3.1",
    },
    ChannelAssignmentInfo {
        code: 16,
        group1: &[FrontLeft, FrontRight, FrontCenter],
        group2: &[Lfe, BackCenter],
        label: "4.1",
    },
    ChannelAssignmentInfo {
        code: 17,
        group1: &[FrontLeft, FrontRight, FrontCenter],
        group2: &[Lfe, BackLeft, BackRight],
        label: "5.1",
    },
    ChannelAssignmentInfo {
        code: 18,
        group1: &[FrontLeft, FrontRight, BackLeft, BackRight],
        group2: &[Lfe],
        label: "4.1",
    },
    ChannelAssignmentInfo {
        code: 19,
        group1: &[FrontLeft, FrontRight, BackLeft, BackRight],
        group2: &[FrontCenter],
        label: "5.0",
    },
    ChannelAssignmentInfo {
        code: 20,
        group1: &[FrontLeft, FrontRight, BackLeft, BackRight],
        group2: &[FrontCenter, Lfe],
        label: "5.1",
    },
];

/// Resolves a DVD-Audio `channel_assignment` code (`0..=20`).
pub fn channel_assignment_info(code: u8) -> Result<ChannelAssignmentInfo, IfoError> {
    CHANNEL_ASSIGNMENTS
        .get(usize::from(code))
        .copied()
        .ok_or(IfoError::UnsupportedChannelAssignment(code))
}

/// Decodes a 4-bit DVD-Audio sample rate code (`0,1,2,8,9,10`) into Hz, returning `None` for `0xF` (unused).
pub fn decode_sample_rate_nibble(nibble: u8) -> Result<Option<u32>, IfoError> {
    match nibble & 0x0F {
        0x00 => Ok(Some(48_000)),
        0x01 => Ok(Some(96_000)),
        0x02 => Ok(Some(192_000)),
        0x08 => Ok(Some(44_100)),
        0x09 => Ok(Some(88_200)),
        0x0A => Ok(Some(176_400)),
        0x0F => Ok(None),
        other => Err(IfoError::UnsupportedSampleRateCode(other)),
    }
}

/// Encodes a sample rate in Hz into its 4-bit DVD-Audio nibble (`None` -> `0xF`).
pub fn encode_sample_rate_nibble(rate_hz: Option<u32>) -> Result<u8, IfoError> {
    match rate_hz {
        Some(48_000) => Ok(0x00),
        Some(96_000) => Ok(0x01),
        Some(192_000) => Ok(0x02),
        Some(44_100) => Ok(0x08),
        Some(88_200) => Ok(0x09),
        Some(176_400) => Ok(0x0A),
        None => Ok(0x0F),
        Some(_) => Err(IfoError::UnsupportedSampleRateCode(0xFF)),
    }
}

/// Decodes a 4-bit DVD-Audio quantization word length nibble (`0`=16, `1`=20, `2`=24, `0xF`=unused).
pub fn decode_bit_depth_nibble(nibble: u8) -> Result<Option<u8>, IfoError> {
    match nibble & 0x0F {
        0x00 => Ok(Some(16)),
        0x01 => Ok(Some(20)),
        0x02 => Ok(Some(24)),
        0x0F => Ok(None),
        other => Err(IfoError::UnsupportedBitDepthCode(other)),
    }
}

/// Encodes a bit depth (`16`/`20`/`24`) into its 4-bit DVD-Audio nibble (`None` -> `0xF`).
pub fn encode_bit_depth_nibble(bits: Option<u8>) -> Result<u8, IfoError> {
    match bits {
        Some(16) => Ok(0x00),
        Some(20) => Ok(0x01),
        Some(24) => Ok(0x02),
        None => Ok(0x0F),
        Some(other) => Err(IfoError::UnsupportedBitDepthCode(other)),
    }
}

/// Converts a 90 kHz PTS duration into nanoseconds.
#[must_use]
pub const fn pts_to_ns(pts_ticks: u64) -> u64 {
    ((pts_ticks as u128 * 1_000_000_000u128) / PTS_CLOCK_HZ as u128) as u64
}

/// Per-stream audio attributes from `ATSI_MAT` (`0x0100..0x0180`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioStreamAttributes {
    pub coding: DvdaCoding,
    pub group1_sample_rate_hz: u32,
    pub group1_bits_per_sample: u8,
    pub group2_sample_rate_hz: Option<u32>,
    pub group2_bits_per_sample: Option<u8>,
    pub channel_assignment: u8,
}

impl AudioStreamAttributes {
    /// Resolves channel assignment metadata (`0..=20`).
    pub fn channel_info(self) -> Result<ChannelAssignmentInfo, IfoError> {
        channel_assignment_info(self.channel_assignment)
    }

    /// Total number of output channels (`1..=6`).
    #[must_use]
    pub fn channels(self) -> u8 {
        CHANNEL_ASSIGNMENTS
            .get(usize::from(self.channel_assignment))
            .map_or(2, |info| info.total_channels())
    }

    /// Human-readable channel layout label (e.g. `"2.0"`, `"5.1"`).
    #[must_use]
    pub fn channel_label(self) -> &'static str {
        CHANNEL_ASSIGNMENTS
            .get(usize::from(self.channel_assignment))
            .map_or("2.0", |info| info.label)
    }

    /// Formats a compact human description like `"5.1 24-bit/96 kHz MLP"`.
    #[must_use]
    pub fn summary_label(self) -> String {
        let rate_label = if self.group1_sample_rate_hz.is_multiple_of(1000) {
            format!("{} kHz", self.group1_sample_rate_hz / 1000)
        } else {
            format!("{:.1} kHz", f64::from(self.group1_sample_rate_hz) / 1000.0)
        };
        format!(
            "{} {}-bit/{} {}",
            self.channel_label(),
            self.group1_bits_per_sample,
            rate_label,
            self.coding.label()
        )
    }
}

/// One Audio Title entry parsed from `AUDIO_TS.IFO` (`AMG_AOTT_SRPT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmgTitleEntry {
    pub title_type: u8,
    pub track_count: u8,
    pub visible_track_count: u8,
    pub total_pts: u32,
    /// 1-based Audio Title Group (`1..=9`).
    pub group_number: u8,
    /// 1-based title number within the group.
    pub title_in_group: u8,
    /// 1-based Audio Title Set number (`ATS_xx_0.IFO`, `1..=9`).
    pub ats_number: u8,
    /// Relative sector pointer to `ATS_xx_0.IFO` from start of `AUDIO_TS.IFO`.
    pub ats_sector_pointer: u32,
}

/// Parsed `AUDIO_TS.IFO` (`DVDAUDIO-AMG`) summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioManagerIfo {
    pub spec_version: u16,
    pub num_volumes: u16,
    pub volume_number: u16,
    pub disc_side: u8,
    pub num_video_title_sets: u8,
    pub num_audio_title_sets: u8,
    pub titles: Vec<AmgTitleEntry>,
}

/// One track entry inside an Audio Title Set Program Chain (`ATS_PGC`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtsTrack {
    pub track_number: u8,
    pub stream_attr_index: u8,
    pub first_pts: u32,
    pub pts_length: u32,
    pub first_sector: u32,
    pub last_sector: u32,
}

impl AtsTrack {
    /// Duration of this track in nanoseconds derived from 90 kHz PTS ticks.
    #[must_use]
    pub const fn duration_ns(&self) -> u64 {
        pts_to_ns(self.pts_length as u64)
    }

    /// Inclusive sector count (`last_sector - first_sector + 1`).
    #[must_use]
    pub const fn sector_count(&self) -> u32 {
        self.last_sector
            .saturating_sub(self.first_sector)
            .saturating_add(1)
    }
}

/// One Program Chain (title) inside `ATS_xx_0.IFO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtsProgramChain {
    pub title_id: u8,
    pub total_pts: u32,
    pub tracks: Vec<AtsTrack>,
}

/// Parsed `ATS_xx_0.IFO` (`DVDAUDIO-ATS`) Audio Title Set metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioTitleSetIfo {
    pub spec_version: u16,
    pub ats_last_sector: u32,
    pub atsi_last_sector: u32,
    pub stream_attributes: Vec<AudioStreamAttributes>,
    pub program_chains: Vec<AtsProgramChain>,
}

impl AudioTitleSetIfo {
    /// Returns the primary [`AudioStreamAttributes`] for a track (falling back to slot 0).
    #[must_use]
    pub fn attributes_for_track(&self, track: &AtsTrack) -> Option<AudioStreamAttributes> {
        self.stream_attributes
            .get(usize::from(track.stream_attr_index))
            .or_else(|| self.stream_attributes.first())
            .copied()
    }
}

/// Parses `AUDIO_TS.IFO` (`DVDAUDIO-AMG`).
pub fn parse_audio_ts_ifo(bytes: &[u8]) -> Result<AudioManagerIfo, IfoError> {
    if bytes.len() < DVD_SECTOR_BYTES {
        return Err(IfoError::TooShort {
            actual: bytes.len(),
            expected: DVD_SECTOR_BYTES,
        });
    }
    if &bytes[0..12] != AMG_MAGIC {
        return Err(IfoError::InvalidMagic {
            kind: "AUDIO_TS.IFO (DVDAUDIO-AMG)",
        });
    }

    let spec_version = read_be_u16(bytes, 0x0020);
    let num_volumes = read_be_u16(bytes, 0x0026);
    let volume_number = read_be_u16(bytes, 0x0028);
    let disc_side = bytes[0x002A];
    let num_video_title_sets = bytes[0x003E];
    let num_audio_title_sets = bytes[0x003F];

    // Prefer Audio-Only Title Search Pointer Table (0x00C4), falling back to 0x00C8.
    let audio_table_sector = read_be_u32(bytes, 0x00C4);
    let video_table_sector = read_be_u32(bytes, 0x00C8);
    let table_sector = if audio_table_sector != 0 {
        audio_table_sector
    } else {
        video_table_sector
    };

    let mut titles = Vec::new();
    if table_sector != 0 {
        let offset = (table_sector as usize).saturating_mul(DVD_SECTOR_BYTES);
        if offset.saturating_add(4) > bytes.len() {
            return Err(IfoError::OffsetOutOfBounds {
                offset,
                len: bytes.len(),
            });
        }
        // Standard DVD-Audio AMG_AOTT_SRPT uses a 4-byte header:
        // `+0..+2`: u16 BE nr_of_titles, `+2..+4`: u16 BE last_byte_addr,
        // followed immediately at `+4` by 14-byte title entries.
        let nr_of_titles = usize::from(read_be_u16(bytes, offset));
        let end_addr = usize::from(read_be_u16(bytes, offset + 2));
        let table_end = offset
            .saturating_add(end_addr)
            .saturating_add(1)
            .min(bytes.len());
        let mut cursor = offset + 4;
        for _ in 0..nr_of_titles {
            if cursor + 14 > table_end {
                break;
            }
            let title_type = bytes[cursor];
            let track_count = bytes[cursor + 1];
            let visible_track_count = bytes[cursor + 2];
            let total_pts = read_be_u32(bytes, cursor + 4);
            let raw_group = bytes[cursor + 8];
            let title_in_group = bytes[cursor + 9];
            let ats_sector_pointer = read_be_u32(bytes, cursor + 10);
            cursor += 14;

            // Only include audio-zone titles (group 1..=9).
            let group_number = raw_group & 0x0F;
            if !(1..=9).contains(&group_number) || track_count == 0 {
                continue;
            }
            // Standard 1:1 mapping: group_number matches ATS number unless higher bits specify it.
            let ats_number = group_number;
            titles.push(AmgTitleEntry {
                title_type,
                track_count,
                visible_track_count,
                total_pts,
                group_number,
                title_in_group: title_in_group.max(1),
                ats_number,
                ats_sector_pointer,
            });
        }
    }

    Ok(AudioManagerIfo {
        spec_version,
        num_volumes,
        volume_number,
        disc_side,
        num_video_title_sets,
        num_audio_title_sets,
        titles,
    })
}

/// Parses `ATS_xx_0.IFO` (`DVDAUDIO-ATS`).
pub fn parse_ats_ifo(bytes: &[u8]) -> Result<AudioTitleSetIfo, IfoError> {
    if bytes.len() < DVD_SECTOR_BYTES {
        return Err(IfoError::TooShort {
            actual: bytes.len(),
            expected: DVD_SECTOR_BYTES,
        });
    }
    if &bytes[0..12] != ATS_MAGIC {
        return Err(IfoError::InvalidMagic {
            kind: "ATS_xx_0.IFO (DVDAUDIO-ATS)",
        });
    }

    let ats_last_sector = read_be_u32(bytes, 0x000C);
    let header_last_sector = read_be_u32(bytes, 0x001C);
    let spec_version = read_be_u16(bytes, 0x0020);

    // Parse up to 8 Audio Stream Attribute records at 0x0100..0x0180 (16 bytes each).
    let mut stream_attributes = Vec::new();
    for slot in 0..8usize {
        let base = 0x0100 + slot * 16;
        let rec = &bytes[base..base + 16];
        if rec.iter().all(|&b| b == 0) {
            continue;
        }
        let attr = parse_stream_attribute_record(rec)?;
        stream_attributes.push(attr);
    }

    let raw_pgcit_sector = read_be_u32(bytes, 0x00CC);
    let pgcit_sector = if raw_pgcit_sector != 0 {
        raw_pgcit_sector
    } else {
        u32::from(bytes.len() >= 2 * DVD_SECTOR_BYTES)
    };

    let mut program_chains = Vec::new();
    if pgcit_sector != 0 {
        let pgcit_base = (pgcit_sector as usize).saturating_mul(DVD_SECTOR_BYTES);
        if pgcit_base.saturating_add(8) > bytes.len() {
            return Err(IfoError::OffsetOutOfBounds {
                offset: pgcit_base,
                len: bytes.len(),
            });
        }
        let nr_of_pgcs = usize::from(read_be_u16(bytes, pgcit_base));
        let end_addr = read_be_u32(bytes, pgcit_base + 4) as usize;
        let pgcit_end = pgcit_base
            .saturating_add(end_addr)
            .saturating_add(1)
            .min(bytes.len());

        for idx in 0..nr_of_pgcs {
            let srp_off = pgcit_base + 8 + idx * 8;
            if srp_off + 8 > pgcit_end {
                break;
            }
            let title_id = bytes[srp_off] & 0x7F;
            let pgc_rel = read_be_u32(bytes, srp_off + 4) as usize;
            let pgc_start = pgcit_base.saturating_add(pgc_rel);
            if pgc_start + 16 > pgcit_end {
                return Err(IfoError::OffsetOutOfBounds {
                    offset: pgc_start,
                    len: pgcit_end,
                });
            }
            let pgc = parse_ats_pgc(&bytes[pgc_start..pgcit_end], title_id)?;
            program_chains.push(pgc);
        }
    }

    Ok(AudioTitleSetIfo {
        spec_version,
        ats_last_sector,
        atsi_last_sector: header_last_sector,
        stream_attributes,
        program_chains,
    })
}

fn parse_stream_attribute_record(rec: &[u8]) -> Result<AudioStreamAttributes, IfoError> {
    let coding_word = read_be_u16(rec, 0);
    let coding = match (coding_word >> 12) as u8 {
        0 => DvdaCoding::Lpcm,
        1 => DvdaCoding::Mlp,
        other => return Err(IfoError::UnsupportedCodingMode(other)),
    };
    let quant_byte = rec[2];
    let rate_byte = rec[3];
    let channel_assignment = rec[4];
    let ch_info = channel_assignment_info(channel_assignment)?;

    let group1_bits =
        decode_bit_depth_nibble(quant_byte >> 4)?.ok_or(IfoError::UnsupportedBitDepthCode(0x0F))?;
    let group1_rate = decode_sample_rate_nibble(rate_byte >> 4)?
        .ok_or(IfoError::UnsupportedSampleRateCode(0x0F))?;

    let (group2_bits, group2_rate) = if ch_info.group2.is_empty() {
        (None, None)
    } else {
        let g2_b = decode_bit_depth_nibble(quant_byte & 0x0F)?.unwrap_or(group1_bits);
        let g2_r = decode_sample_rate_nibble(rate_byte & 0x0F)?.unwrap_or(group1_rate);
        (Some(g2_b), Some(g2_r))
    };

    Ok(AudioStreamAttributes {
        coding,
        group1_sample_rate_hz: group1_rate,
        group1_bits_per_sample: group1_bits,
        group2_sample_rate_hz: group2_rate,
        group2_bits_per_sample: group2_bits,
        channel_assignment,
    })
}

fn parse_ats_pgc(slice: &[u8], title_id: u8) -> Result<AtsProgramChain, IfoError> {
    if slice.len() < 16 {
        return Err(IfoError::Malformed(
            "ATS_PGC header shorter than 16 bytes".to_owned(),
        ));
    }
    let nr_of_tracks = usize::from(slice[2]);
    let nr_of_sector_ptrs = usize::from(slice[3]);
    let total_pts = read_be_u32(slice, 4);
    let track_table_off = usize::from(read_be_u16(slice, 12));
    let sector_table_off = usize::from(read_be_u16(slice, 14));

    let track_table_end = track_table_off.saturating_add(nr_of_tracks * 20);
    if track_table_end > slice.len() {
        return Err(IfoError::Malformed(
            "ATS_PGC track index table exceeds PGC bounds".to_owned(),
        ));
    }
    let sector_table_end = sector_table_off.saturating_add(nr_of_sector_ptrs * 12);
    if sector_table_end > slice.len() {
        return Err(IfoError::Malformed(
            "ATS_PGC sector pointer table exceeds PGC bounds".to_owned(),
        ));
    }

    let mut sector_ranges: Vec<(u32, u32)> = Vec::with_capacity(nr_of_sector_ptrs);
    for idx in 0..nr_of_sector_ptrs {
        let off = sector_table_off + idx * 12;
        let first_sector = read_be_u32(slice, off + 4);
        let last_sector = read_be_u32(slice, off + 8);
        sector_ranges.push((first_sector, last_sector));
    }

    // Parse raw track rows first so multi-cell tracks can compute their span cleanly.
    let mut raw_tracks = Vec::with_capacity(nr_of_tracks);
    for idx in 0..nr_of_tracks {
        let off = track_table_off + idx * 20;
        let flags_and_stream = read_be_u16(slice, off);
        let stream_attr_index = (flags_and_stream & 0x0007) as u8;
        let track_number = slice[off + 2];
        let first_cell_1based = usize::from(slice[off + 4]);
        let first_pts = read_be_u32(slice, off + 6);
        let pts_length = read_be_u32(slice, off + 10);
        raw_tracks.push((
            track_number,
            stream_attr_index,
            first_cell_1based,
            first_pts,
            pts_length,
        ));
    }

    let mut tracks = Vec::with_capacity(raw_tracks.len());
    for (idx, &(track_number, stream_attr_index, first_cell_1based, first_pts, pts_length)) in
        raw_tracks.iter().enumerate()
    {
        let start_cell = first_cell_1based.saturating_sub(1);
        let end_cell = raw_tracks
            .get(idx + 1)
            .map_or(sector_ranges.len(), |next| next.2.saturating_sub(1))
            .max(start_cell + 1)
            .min(sector_ranges.len());

        let (first_sector, last_sector) = if let Some(&(first, _)) = sector_ranges.get(start_cell) {
            let last = sector_ranges
                .get(end_cell.saturating_sub(1))
                .map_or(first, |&(_, l)| l);
            (first, last)
        } else {
            (0, 0)
        };

        tracks.push(AtsTrack {
            track_number: if track_number == 0 {
                (idx + 1) as u8
            } else {
                track_number
            },
            stream_attr_index,
            first_pts,
            pts_length,
            first_sector,
            last_sector,
        });
    }

    Ok(AtsProgramChain {
        title_id: title_id.max(1),
        total_pts,
        tracks,
    })
}

/// Builds a compliant `AUDIO_TS.IFO` (`DVDAUDIO-AMG`) binary for synthetic discs and tests.
#[must_use]
pub fn build_audio_ts_ifo(num_ats: u8, titles: &[AmgTitleEntry]) -> Vec<u8> {
    let table_bytes = 4 + titles.len() * 14;
    let table_sectors = table_bytes.div_ceil(DVD_SECTOR_BYTES).max(1);
    let total_sectors = 1 + table_sectors;
    let mut buf = vec![0u8; total_sectors * DVD_SECTOR_BYTES];

    buf[0..12].copy_from_slice(AMG_MAGIC);
    write_be_u32(&mut buf, 0x000C, (total_sectors * 2 - 1) as u32);
    write_be_u32(&mut buf, 0x001C, (total_sectors - 1) as u32);
    write_be_u16(&mut buf, 0x0020, 0x0012);
    write_be_u16(&mut buf, 0x0026, 1);
    write_be_u16(&mut buf, 0x0028, 1);
    buf[0x002A] = 1;
    buf[0x003F] = num_ats;
    write_be_u32(&mut buf, 0x0080, 0x07FF);
    write_be_u32(&mut buf, 0x00C4, 1); // AMG_AOTT_SRPT at sector 1

    let base = DVD_SECTOR_BYTES;
    write_be_u16(&mut buf, base, titles.len() as u16);
    write_be_u16(&mut buf, base + 2, (table_bytes - 1) as u16);
    for (idx, entry) in titles.iter().enumerate() {
        let off = base + 4 + idx * 14;
        buf[off] = entry.title_type;
        buf[off + 1] = entry.track_count;
        buf[off + 2] = entry.visible_track_count;
        write_be_u32(&mut buf, off + 4, entry.total_pts);
        buf[off + 8] = entry.group_number;
        buf[off + 9] = entry.title_in_group;
        write_be_u32(&mut buf, off + 10, entry.ats_sector_pointer);
    }
    buf
}

/// Builds a compliant `ATS_xx_0.IFO` (`DVDAUDIO-ATS`) binary for synthetic discs and tests.
pub fn build_ats_ifo(
    stream_attributes: &[AudioStreamAttributes],
    program_chains: &[AtsProgramChain],
) -> Result<Vec<u8>, IfoError> {
    // Serialize ATS_PGCIT first so we know exact total sector count.
    let mut pgc_blobs: Vec<(u8, Vec<u8>)> = Vec::with_capacity(program_chains.len());
    for pgc in program_chains {
        let nr_tracks = pgc.tracks.len();
        let nr_cells = pgc.tracks.len();
        let track_off: u16 = 16;
        let sector_off: u16 = 16 + (nr_tracks * 20) as u16;
        let mut blob = vec![0u8; usize::from(sector_off) + nr_cells * 12];
        blob[2] = nr_tracks as u8;
        blob[3] = nr_cells as u8;
        write_be_u32(&mut blob, 4, pgc.total_pts);
        write_be_u16(&mut blob, 12, track_off);
        write_be_u16(&mut blob, 14, sector_off);
        for (idx, trk) in pgc.tracks.iter().enumerate() {
            let toff = usize::from(track_off) + idx * 20;
            write_be_u16(&mut blob, toff, u16::from(trk.stream_attr_index & 0x07));
            blob[toff + 2] = trk.track_number;
            blob[toff + 4] = (idx + 1) as u8;
            write_be_u32(&mut blob, toff + 6, trk.first_pts);
            write_be_u32(&mut blob, toff + 10, trk.pts_length);

            let soff = usize::from(sector_off) + idx * 12;
            write_be_u32(&mut blob, soff, 0x0100_0000);
            write_be_u32(&mut blob, soff + 4, trk.first_sector);
            write_be_u32(&mut blob, soff + 8, trk.last_sector);
        }
        pgc_blobs.push((pgc.title_id, blob));
    }

    let srp_bytes = 8 + pgc_blobs.len() * 8;
    let total_pgc_bytes: usize = pgc_blobs.iter().map(|(_, b)| b.len()).sum();
    let pgcit_len = srp_bytes + total_pgc_bytes;
    let pgcit_sectors = pgcit_len.div_ceil(DVD_SECTOR_BYTES).max(1);
    let total_sectors = 1 + pgcit_sectors;
    let mut buf = vec![0u8; total_sectors * DVD_SECTOR_BYTES];

    buf[0..12].copy_from_slice(ATS_MAGIC);
    write_be_u32(&mut buf, 0x000C, (total_sectors - 1) as u32);
    write_be_u32(&mut buf, 0x001C, (total_sectors - 1) as u32);
    write_be_u16(&mut buf, 0x0020, 0x0012);
    write_be_u32(&mut buf, 0x0080, 0x07FF);
    write_be_u32(&mut buf, 0x00CC, 1); // ATS_PGCIT at sector 1

    for (slot, attr) in stream_attributes.iter().take(8).enumerate() {
        let base = 0x0100 + slot * 16;
        let coding_nibble: u16 = match attr.coding {
            DvdaCoding::Lpcm => 0x0000,
            DvdaCoding::Mlp => 0x1000,
        };
        write_be_u16(&mut buf, base, coding_nibble);
        let q1 = encode_bit_depth_nibble(Some(attr.group1_bits_per_sample))?;
        let q2 = encode_bit_depth_nibble(attr.group2_bits_per_sample)?;
        let r1 = encode_sample_rate_nibble(Some(attr.group1_sample_rate_hz))?;
        let r2 = encode_sample_rate_nibble(attr.group2_sample_rate_hz)?;
        buf[base + 2] = (q1 << 4) | q2;
        buf[base + 3] = (r1 << 4) | r2;
        buf[base + 4] = attr.channel_assignment;
    }

    let pgcit_base = DVD_SECTOR_BYTES;
    write_be_u16(&mut buf, pgcit_base, pgc_blobs.len() as u16);
    write_be_u32(&mut buf, pgcit_base + 4, (pgcit_len - 1) as u32);
    let mut cur_rel = srp_bytes;
    for (idx, (title_id, blob)) in pgc_blobs.iter().enumerate() {
        let srp_off = pgcit_base + 8 + idx * 8;
        buf[srp_off] = 0x80 | (*title_id & 0x7F);
        write_be_u32(&mut buf, srp_off + 4, cur_rel as u32);
        buf[pgcit_base + cur_rel..pgcit_base + cur_rel + blob.len()].copy_from_slice(blob);
        cur_rel += blob.len();
    }

    Ok(buf)
}

fn read_be_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

fn read_be_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn write_be_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_be_bytes());
}

fn write_be_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_amg_and_ats_ifo_with_dual_channel_group_attributes() {
        // Regression: verifies AMG groups/tracks and ATS dual channel-group attributes
        // (e.g. Group 1 24/96 + Group 2 16/48 on assignment 20) round-trip accurately.
        let amg_bytes = build_audio_ts_ifo(
            2,
            &[
                AmgTitleEntry {
                    title_type: 0x80,
                    track_count: 2,
                    visible_track_count: 2,
                    total_pts: 90_000 * 180,
                    group_number: 1,
                    title_in_group: 1,
                    ats_number: 1,
                    ats_sector_pointer: 10,
                },
                AmgTitleEntry {
                    title_type: 0x80,
                    track_count: 1,
                    visible_track_count: 1,
                    total_pts: 90_000 * 90,
                    group_number: 2,
                    title_in_group: 1,
                    ats_number: 2,
                    ats_sector_pointer: 200,
                },
            ],
        );
        let amg = parse_audio_ts_ifo(&amg_bytes).unwrap();
        assert_eq!(amg.num_audio_title_sets, 2);
        assert_eq!(amg.titles.len(), 2);
        assert_eq!(amg.titles[0].group_number, 1);
        assert_eq!(amg.titles[0].track_count, 2);
        assert_eq!(amg.titles[1].group_number, 2);

        let attr = AudioStreamAttributes {
            coding: DvdaCoding::Lpcm,
            group1_sample_rate_hz: 96_000,
            group1_bits_per_sample: 24,
            group2_sample_rate_hz: Some(48_000),
            group2_bits_per_sample: Some(16),
            channel_assignment: 20,
        };
        let ats_bytes = build_ats_ifo(
            &[attr],
            &[AtsProgramChain {
                title_id: 1,
                total_pts: 90_000 * 180,
                tracks: vec![
                    AtsTrack {
                        track_number: 1,
                        stream_attr_index: 0,
                        first_pts: 585,
                        pts_length: 90_000 * 90,
                        first_sector: 0,
                        last_sector: 199,
                    },
                    AtsTrack {
                        track_number: 2,
                        stream_attr_index: 0,
                        first_pts: 585 + 90_000 * 90,
                        pts_length: 90_000 * 90,
                        first_sector: 200,
                        last_sector: 410,
                    },
                ],
            }],
        )
        .unwrap();

        let ats = parse_ats_ifo(&ats_bytes).unwrap();
        assert_eq!(ats.stream_attributes, vec![attr]);
        assert_eq!(ats.program_chains.len(), 1);
        assert_eq!(ats.program_chains[0].tracks.len(), 2);
        assert_eq!(ats.program_chains[0].tracks[0].sector_count(), 200);
        assert_eq!(ats.program_chains[0].tracks[1].first_sector, 200);
        assert_eq!(ats.program_chains[0].tracks[1].last_sector, 410);
        assert_eq!(attr.summary_label(), "5.1 24-bit/96 kHz LPCM");
        assert_eq!(attr.channel_info().unwrap().wav_channel_mask(), 0x003F);
    }

    #[test]
    fn rejects_invalid_magic_and_out_of_range_channel_assignment() {
        let bad = vec![0u8; DVD_SECTOR_BYTES];
        assert!(matches!(
            parse_audio_ts_ifo(&bad),
            Err(IfoError::InvalidMagic { .. })
        ));
        assert!(matches!(
            parse_ats_ifo(&bad),
            Err(IfoError::InvalidMagic { .. })
        ));
        assert!(matches!(
            channel_assignment_info(21),
            Err(IfoError::UnsupportedChannelAssignment(21))
        ));
    }

    #[test]
    fn amg_aott_srpt_uses_exact_4_byte_header_and_14_byte_entries_at_offset_4() {
        // Regression: verifies standard DVD-Audio AMG_AOTT_SRPT layout:
        // +0..+2 = u16 BE nr_of_titles, +2..+4 = u16 BE last_byte_addr,
        // +4.. = 14-byte title records (NOT an 8-byte header).
        let mut raw = vec![0u8; 2 * DVD_SECTOR_BYTES];
        raw[0..12].copy_from_slice(AMG_MAGIC);
        raw[0x003F] = 1;
        write_be_u32(&mut raw, 0x00C4, 1); // sector 1
        let base = DVD_SECTOR_BYTES;
        write_be_u16(&mut raw, base, 1); // nr_of_titles = 1
        write_be_u16(&mut raw, base + 2, 4 + 14 - 1); // last_byte_addr = 17
        let entry = base + 4;
        raw[entry] = 0x80; // title_type
        raw[entry + 1] = 7; // track_count
        raw[entry + 2] = 7; // visible_track_count
        write_be_u32(&mut raw, entry + 4, 90_000 * 45); // total_pts
        raw[entry + 8] = 0x11; // group 1
        raw[entry + 9] = 1; // title_in_group
        write_be_u32(&mut raw, entry + 10, 0x0000_002A); // ats_sector_pointer

        let parsed = parse_audio_ts_ifo(&raw).unwrap();
        assert_eq!(parsed.titles.len(), 1);
        assert_eq!(parsed.titles[0].group_number, 1);
        assert_eq!(parsed.titles[0].track_count, 7);
        assert_eq!(parsed.titles[0].total_pts, 90_000 * 45);
        assert_eq!(parsed.titles[0].ats_sector_pointer, 0x2A);

        // Also assert build_audio_ts_ifo emits the exact 4-byte header at sector 1.
        let built = build_audio_ts_ifo(1, &parsed.titles);
        assert_eq!(read_be_u16(&built, base), 1);
        assert_eq!(read_be_u16(&built, base + 2), 17);
        assert_eq!(built[base + 4], 0x80);
        assert_eq!(built[base + 4 + 1], 7);
    }
}
