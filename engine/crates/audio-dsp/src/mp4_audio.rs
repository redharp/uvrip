//! Pure-Rust ISO-BMFF `.m4a` writer for Dolby `TrueHD`/Atmos (`mlpa`), E-AC-3 JOC (`ec-3`), and AC-3 (`ac-3`).

use std::io::{self, Write};
use std::sync::Mutex;

use crate::spool::{ByteSpool, HashingWriter};
use crate::{AudioDspError, AudioTrackMetrics, TrackTags};

/// `TrueHD` (`FBA`) 4-byte major sync word.
const TRUEHD_MAJOR_SYNC: [u8; 4] = [0xF8, 0x72, 0x6F, 0xBA];
/// Legacy MLP (`FBB`) 4-byte major sync word.
const MLP_MAJOR_SYNC: [u8; 4] = [0xF8, 0x72, 0x6F, 0xBB];
/// ATSC A/52 AC-3 / E-AC-3 2-byte sync word (`0x0B77`).
const AC3_SYNC_WORD: [u8; 2] = [0x0B, 0x77];

/// Full-bandwidth channel counts indexed by ATSC A/52 `acmod` (`0..=7`).
const ACMOD_CHANNELS: [u8; 8] = [2, 1, 2, 3, 3, 4, 4, 5];

/// Per-bit channel counts for the 13-bit `TrueHD` channel map (`format_info & 0x1FFF`).
const TRUEHD_CHANMAP_COUNTS: [u8; 13] = [
    2, // bit 0:  L, R
    1, // bit 1:  C
    1, // bit 2:  LFE
    2, // bit 3:  Ls, Rs
    2, // bit 4:  Lrs, Rrs / Lvh, Rvh
    2, // bit 5:  Lc, Rc / Ltf, Rtf
    2, // bit 6:  Lsr, Rsr
    1, // bit 7:  Cs
    1, // bit 8:  Ts
    2, // bit 9:  Lsd, Rsd
    2, // bit 10: Lw, Rw
    1, // bit 11: Cvh
    1, // bit 12: LFE2
];

/// DVD-Audio legacy MLP channel counts for `channel_assignment` (`0..=20`).
const MLP_CHANNEL_COUNTS: [u8; 21] = [
    1, 2, 3, 4, 3, 4, 5, 4, 5, 6, 4, 5, 6, 4, 5, 4, 5, 6, 5, 5, 6,
];

/// ATSC A/52 Table 5.18 AC-3 frame sizes in 16-bit words (`[fscod][frmsizecod]`).
const AC3_FRAME_SIZE_WORDS: [[u16; 38]; 3] = [
    // 48 kHz
    [
        64, 64, 80, 80, 96, 96, 112, 112, 128, 128, 160, 160, 192, 192, 224, 224, 256, 256, 320,
        320, 384, 384, 448, 448, 512, 512, 640, 640, 768, 768, 896, 896, 1024, 1024, 1152, 1152,
        1280, 1280,
    ],
    // 44.1 kHz
    [
        69, 70, 87, 88, 104, 105, 121, 122, 139, 140, 174, 175, 208, 209, 243, 244, 278, 279, 348,
        349, 417, 418, 487, 488, 557, 558, 696, 697, 835, 836, 975, 976, 1114, 1115, 1253, 1254,
        1393, 1394,
    ],
    // 32 kHz
    [
        96, 96, 120, 120, 144, 144, 168, 168, 192, 192, 240, 240, 288, 288, 336, 336, 384, 384,
        480, 480, 576, 576, 672, 672, 768, 768, 960, 960, 1152, 1152, 1344, 1344, 1536, 1536, 1728,
        1728, 1920, 1920,
    ],
];

/// Channel count contributed by each bit of the 16-bit E-AC-3 `chanmap` (ETSI TS 102 366 Table E.5).
const EAC3_CHANMAP_BIT_CHANNELS: [u8; 16] = [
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

/// ISO/IEC 14496-12 unity 3x3 transformation matrix.
const UNITY_MATRIX: [u32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];

/// Packed ISO-639-2/T language code for `"und"`.
const LANG_UND: u16 = 0x55C4;

/// Maximum samples grouped into a single ISO-BMFF chunk when consecutive frames are all sync frames.
const MAX_ALL_SYNC_CHUNK_SAMPLES: usize = 32;

/// Dolby audio codec description embedded in the ISO-BMFF `stsd` sample entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mp4AudioCodec {
    TrueHd {
        format_info: u32,
        peak_data_rate: u16,
        sample_rate_hz: u32,
        channels: u8,
    },
    Eac3 {
        dec3_payload: Vec<u8>,
        sample_rate_hz: u32,
        channels: u8,
    },
    Ac3 {
        dac3_payload: Vec<u8>,
        sample_rate_hz: u32,
        channels: u8,
    },
}

impl Mp4AudioCodec {
    const fn sample_rate_hz(&self) -> u32 {
        match *self {
            Self::TrueHd { sample_rate_hz, .. }
            | Self::Eac3 { sample_rate_hz, .. }
            | Self::Ac3 { sample_rate_hz, .. } => sample_rate_hz,
        }
    }

    const fn channels(&self) -> u8 {
        match *self {
            Self::TrueHd { channels, .. }
            | Self::Eac3 { channels, .. }
            | Self::Ac3 { channels, .. } => channels,
        }
    }

    const fn is_truehd(&self) -> bool {
        matches!(self, Self::TrueHd { .. })
    }

    fn validate(&self) -> Result<(), AudioDspError> {
        if self.sample_rate_hz() == 0 {
            return Err(AudioDspError::InvalidFormat(
                "MP4 audio sample rate must be non-zero".to_owned(),
            ));
        }
        if self.channels() == 0 {
            return Err(AudioDspError::InvalidFormat(
                "MP4 audio channel count must be non-zero".to_owned(),
            ));
        }
        match self {
            Self::Eac3 { dec3_payload, .. } if dec3_payload.is_empty() => Err(AudioDspError::Mp4(
                "E-AC-3 dec3 payload must not be empty".to_owned(),
            )),
            Self::Ac3 { dac3_payload, .. } if dac3_payload.is_empty() => Err(AudioDspError::Mp4(
                "AC-3 dac3 payload must not be empty".to_owned(),
            )),
            Self::TrueHd { .. } | Self::Eac3 { .. } | Self::Ac3 { .. } => Ok(()),
        }
    }
}

struct Mp4SampleMeta {
    byte_len: u32,
    duration_ticks: u32,
    is_sync: bool,
}

struct ChunkPlan {
    relative_offset: u64,
    sample_count: u32,
}

/// Pure-Rust ISO-BMFF `.m4a` container builder writing fast-start `ftyp` + `moov` + `mdat`
/// with bounded-memory sample spooling.
pub struct Mp4AudioWriter {
    codec: Mp4AudioCodec,
    timescale: u32,
    tags: TrackTags,
    samples: Vec<Mp4SampleMeta>,
    payload_spool: Mutex<ByteSpool>,
    spool_error: Option<(io::ErrorKind, String)>,
}

impl Mp4AudioWriter {
    pub fn new(
        codec: Mp4AudioCodec,
        timescale: u32,
        tags: TrackTags,
    ) -> Result<Self, AudioDspError> {
        Self::with_spool_threshold(codec, timescale, tags, None)
    }

    fn with_spool_threshold(
        codec: Mp4AudioCodec,
        timescale: u32,
        tags: TrackTags,
        memory_threshold: Option<usize>,
    ) -> Result<Self, AudioDspError> {
        if timescale == 0 {
            return Err(AudioDspError::InvalidFormat(
                "MP4 timescale must be non-zero".to_owned(),
            ));
        }
        codec.validate()?;
        let spool = memory_threshold.map_or_else(ByteSpool::new, ByteSpool::with_memory_threshold);
        Ok(Self {
            codec,
            timescale,
            tags,
            samples: Vec::new(),
            payload_spool: Mutex::new(spool),
            spool_error: None,
        })
    }

    #[allow(clippy::needless_pass_by_value)]
    pub fn push_sample(&mut self, data: Vec<u8>, duration_ticks: u32, is_sync: bool) {
        self.push_sample_bytes(&data, duration_ticks, is_sync);
    }

    /// Appends one encoded Dolby access unit slice into the bounded-memory sample spool.
    pub fn push_sample_bytes(&mut self, data: &[u8], duration_ticks: u32, is_sync: bool) {
        if self.spool_error.is_some() {
            return;
        }
        let Ok(byte_len) = u32::try_from(data.len()) else {
            self.spool_error = Some((
                io::ErrorKind::InvalidData,
                "MP4 audio sample exceeds 32-bit stsz entry limit".to_owned(),
            ));
            return;
        };
        let spool = self
            .payload_spool
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(err) = spool.append(data) {
            self.spool_error = Some((err.kind(), err.to_string()));
            return;
        }
        self.samples.push(Mp4SampleMeta {
            byte_len,
            duration_ticks,
            is_sync,
        });
    }

    pub fn finish_to_writer<W: Write>(
        &self,
        writer: W,
    ) -> Result<(W, AudioTrackMetrics), AudioDspError> {
        if let Some((kind, ref msg)) = self.spool_error {
            return Err(AudioDspError::Io(io::Error::new(kind, msg.clone())));
        }
        if self.samples.is_empty() {
            return Err(AudioDspError::EmptyStream);
        }

        let mut spool = self
            .payload_spool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let total_duration_ticks: u64 = self
            .samples
            .iter()
            .map(|s| u64::from(s.duration_ticks))
            .sum();
        let mdat_payload_len = spool.len();
        let mdat_use_largesize = mdat_payload_len.saturating_add(8) > u64::from(u32::MAX);
        let mdat_header_len: u64 = if mdat_use_largesize { 16 } else { 8 };

        let chunks = self.plan_chunks();
        let ftyp = build_ftyp();

        // First pass assumes 32-bit `stco`; promote transparently to 64-bit `co64`
        // if any chunk offset exceeds `u32::MAX`.
        let moov_probe = self.build_moov(total_duration_ticks, &chunks, 0, false);
        let mdat_data_start_32 = (ftyp.len() as u64)
            .saturating_add(moov_probe.len() as u64)
            .saturating_add(mdat_header_len);
        let max_offset_32 = chunks.last().map_or(mdat_data_start_32, |c| {
            mdat_data_start_32 + c.relative_offset
        });
        let use_co64 = max_offset_32 > u64::from(u32::MAX);

        let moov = if use_co64 {
            let moov_probe_64 = self.build_moov(total_duration_ticks, &chunks, 0, true);
            let mdat_data_start_64 = (ftyp.len() as u64)
                .saturating_add(moov_probe_64.len() as u64)
                .saturating_add(mdat_header_len);
            self.build_moov(total_duration_ticks, &chunks, mdat_data_start_64, true)
        } else {
            self.build_moov(total_duration_ticks, &chunks, mdat_data_start_32, false)
        };

        let mut hw = HashingWriter::new(writer);
        hw.write_bytes(&ftyp)?;
        hw.write_bytes(&moov)?;

        if mdat_use_largesize {
            let mut mdat_hdr = [0u8; 16];
            mdat_hdr[0..4].copy_from_slice(&1u32.to_be_bytes());
            mdat_hdr[4..8].copy_from_slice(b"mdat");
            mdat_hdr[8..16].copy_from_slice(&(mdat_payload_len + 16).to_be_bytes());
            hw.write_bytes(&mdat_hdr)?;
        } else {
            let mut mdat_hdr = [0u8; 8];
            mdat_hdr[0..4].copy_from_slice(&((mdat_payload_len + 8) as u32).to_be_bytes());
            mdat_hdr[4..8].copy_from_slice(b"mdat");
            hw.write_bytes(&mdat_hdr)?;
        }

        spool.copy_to(&mut hw)?;

        let (writer, bytes_written, sha256) = hw.finish()?;
        let duration_ns = ((u128::from(total_duration_ticks) * 1_000_000_000u128)
            / u128::from(self.timescale)) as u64;
        let sample_frames = ((u128::from(total_duration_ticks)
            * u128::from(self.codec.sample_rate_hz()))
            / u128::from(self.timescale)) as u64;

        Ok((
            writer,
            AudioTrackMetrics {
                duration_ns,
                sample_frames,
                bytes_written,
                sha256,
                pcm_md5: None,
                dr14: None,
                loudness: None,
            },
        ))
    }

    /// Groups samples into chunks aligned to sync boundaries so every `stco`/`co64`
    /// entry points directly at a sync sample (`0xF8726FBA` Major Sync or `0x0B77`).
    fn plan_chunks(&self) -> Vec<ChunkPlan> {
        let mut chunks = Vec::new();
        let has_non_sync = self.samples.iter().any(|s| !s.is_sync);
        let mut rel_offset = 0u64;
        let mut cur_start = 0u64;
        let mut cur_count = 0usize;

        for (idx, sample) in self.samples.iter().enumerate() {
            let start_new = if idx == 0 {
                false
            } else if has_non_sync {
                sample.is_sync
            } else {
                cur_count >= MAX_ALL_SYNC_CHUNK_SAMPLES
            };

            if start_new && cur_count > 0 {
                chunks.push(ChunkPlan {
                    relative_offset: cur_start,
                    sample_count: cur_count as u32,
                });
                cur_start = rel_offset;
                cur_count = 0;
            }

            cur_count += 1;
            rel_offset += u64::from(sample.byte_len);
        }

        if cur_count > 0 {
            chunks.push(ChunkPlan {
                relative_offset: cur_start,
                sample_count: cur_count as u32,
            });
        }
        chunks
    }

    fn build_moov(
        &self,
        total_duration_ticks: u64,
        chunks: &[ChunkPlan],
        mdat_data_start: u64,
        use_co64: bool,
    ) -> Vec<u8> {
        let mvhd = build_mvhd(self.timescale, total_duration_ticks);
        let trak = self.build_trak(total_duration_ticks, chunks, mdat_data_start, use_co64);
        let udta = build_udta(&self.tags);

        let mut payload = Vec::with_capacity(mvhd.len() + trak.len() + udta.len());
        payload.extend_from_slice(&mvhd);
        payload.extend_from_slice(&trak);
        payload.extend_from_slice(&udta);
        wrap_box(*b"moov", &payload)
    }

    fn build_trak(
        &self,
        total_duration_ticks: u64,
        chunks: &[ChunkPlan],
        mdat_data_start: u64,
        use_co64: bool,
    ) -> Vec<u8> {
        let tkhd = build_tkhd(total_duration_ticks);
        let mdia = self.build_mdia(total_duration_ticks, chunks, mdat_data_start, use_co64);
        let mut payload = Vec::with_capacity(tkhd.len() + mdia.len());
        payload.extend_from_slice(&tkhd);
        payload.extend_from_slice(&mdia);
        wrap_box(*b"trak", &payload)
    }

    fn build_mdia(
        &self,
        total_duration_ticks: u64,
        chunks: &[ChunkPlan],
        mdat_data_start: u64,
        use_co64: bool,
    ) -> Vec<u8> {
        let mdhd = build_mdhd(self.timescale, total_duration_ticks);
        let hdlr = build_hdlr(*b"soun", 0, b"SoundHandler\0");
        let minf = self.build_minf(chunks, mdat_data_start, use_co64);

        let mut payload = Vec::with_capacity(mdhd.len() + hdlr.len() + minf.len());
        payload.extend_from_slice(&mdhd);
        payload.extend_from_slice(&hdlr);
        payload.extend_from_slice(&minf);
        wrap_box(*b"mdia", &payload)
    }

    fn build_minf(&self, chunks: &[ChunkPlan], mdat_data_start: u64, use_co64: bool) -> Vec<u8> {
        let smhd = build_smhd();
        let dinf = build_dinf();
        let stbl = self.build_stbl(chunks, mdat_data_start, use_co64);

        let mut payload = Vec::with_capacity(smhd.len() + dinf.len() + stbl.len());
        payload.extend_from_slice(&smhd);
        payload.extend_from_slice(&dinf);
        payload.extend_from_slice(&stbl);
        wrap_box(*b"minf", &payload)
    }

    fn build_stbl(&self, chunks: &[ChunkPlan], mdat_data_start: u64, use_co64: bool) -> Vec<u8> {
        let sample_desc_box = build_stsd(&self.codec);
        let time_to_sample_box = build_stts(&self.samples);
        let sample_to_chunk_box = build_stsc(chunks);
        let sample_size_box = build_stsz(&self.samples);
        let chunk_offset_box = build_chunk_offsets(chunks, mdat_data_start, use_co64);

        let sync_indices: Vec<u32> = self
            .samples
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.is_sync.then_some((i + 1) as u32))
            .collect();
        let emit_stss = !sync_indices.is_empty()
            && (self.codec.is_truehd() || sync_indices.len() < self.samples.len());
        let sync_sample_box = if emit_stss {
            build_stss(&sync_indices)
        } else {
            Vec::new()
        };

        let mut payload = Vec::with_capacity(
            sample_desc_box.len()
                + time_to_sample_box.len()
                + sample_to_chunk_box.len()
                + sample_size_box.len()
                + chunk_offset_box.len()
                + sync_sample_box.len(),
        );
        payload.extend_from_slice(&sample_desc_box);
        payload.extend_from_slice(&time_to_sample_box);
        payload.extend_from_slice(&sample_to_chunk_box);
        payload.extend_from_slice(&sample_size_box);
        payload.extend_from_slice(&chunk_offset_box);
        payload.extend_from_slice(&sync_sample_box);
        wrap_box(*b"stbl", &payload)
    }
}

/// Parses Dolby `TrueHD` / MLP `dmlp` box fields from a Major Sync Access Unit (`0xF8726FBA` / `0xF8726FBB`).
///
/// Returns `(format_info, peak_data_rate, sample_rate_hz, channels)`.
pub fn parse_dmlp_from_major_sync(au: &[u8]) -> Result<(u32, u16, u32, u8), AudioDspError> {
    let ms = if au.len() >= 32 && (au[4..8] == TRUEHD_MAJOR_SYNC || au[4..8] == MLP_MAJOR_SYNC) {
        &au[4..32]
    } else if au.len() >= 28 && (au[0..4] == TRUEHD_MAJOR_SYNC || au[0..4] == MLP_MAJOR_SYNC) {
        &au[0..28]
    } else {
        return Err(AudioDspError::Mp4(
            "TrueHD access unit does not contain a valid 0xF8726FBA/0xF8726FBB major sync"
                .to_owned(),
        ));
    };

    let format_info = u32::from_be_bytes([ms[4], ms[5], ms[6], ms[7]]);
    let peak_data_rate = u16::from_be_bytes([ms[14], ms[15]]) & 0x7FFF;

    let rate_code = (ms[4] >> 4) & 0x0F;
    let sample_rate_hz = match rate_code {
        0 => 48_000,
        1 => 96_000,
        2 => 192_000,
        8 => 44_100,
        9 => 88_200,
        10 => 176_400,
        _ => {
            return Err(AudioDspError::Mp4(format!(
                "unsupported TrueHD sample rate code {rate_code:#x}"
            )));
        }
    };

    let channels = if ms[3] == 0xBA {
        let chanmap_8ch = (format_info & 0x1FFF) as u16;
        let chanmap_6ch = ((format_info >> 15) & 0x1F) as u16;
        let mask = if chanmap_8ch != 0 {
            chanmap_8ch
        } else {
            chanmap_6ch
        };
        let mut count = 0u8;
        for (bit, &ch) in TRUEHD_CHANMAP_COUNTS.iter().enumerate() {
            if ((mask >> bit) & 1) != 0 {
                count = count.saturating_add(ch);
            }
        }
        if count == 0 {
            return Err(AudioDspError::Mp4(
                "TrueHD major sync specifies zero channels".to_owned(),
            ));
        }
        count
    } else {
        let assign = usize::from(ms[7] & 0x1F);
        *MLP_CHANNEL_COUNTS.get(assign).ok_or_else(|| {
            AudioDspError::Mp4(format!("unsupported MLP channel assignment {assign}"))
        })?
    };

    Ok((format_info, peak_data_rate, sample_rate_hz, channels))
}

/// Parses an ETSI TS 102 366 E-AC-3 syncframe (or Blu-ray hybrid AC-3 core + dependent E-AC-3
/// access unit) and returns `(dec3_payload, sample_rate_hz, channels)`.
pub fn parse_dec3_from_eac3_frame(frame: &[u8]) -> Result<(Vec<u8>, u32, u8), AudioDspError> {
    if frame.len() < 6 || frame[0..2] != AC3_SYNC_WORD {
        return Err(AudioDspError::Mp4(
            "E-AC-3 frame missing 0x0B77 sync word".to_owned(),
        ));
    }

    let first_bsid = (frame[5] >> 3) & 0x1F;
    let (fscod, bsid, bsmod, acmod, lfeon, sample_rate_hz, num_blocks, first_size, base_channels) =
        if first_bsid <= 10 {
            let ac3 = parse_ac3_fields(frame)?;
            (
                ac3.fscod,
                ac3.bsid,
                ac3.bsmod,
                ac3.acmod,
                ac3.lfeon,
                ac3.sample_rate_hz,
                6u8,
                ac3.frame_size_bytes,
                ac3.channels,
            )
        } else if first_bsid <= 16 {
            let eac3 = parse_eac3_fields(frame)?;
            if eac3.is_dependent {
                return Err(AudioDspError::Mp4(
                    "E-AC-3 dec3 must start with an independent syncframe".to_owned(),
                ));
            }
            (
                eac3.fscod,
                eac3.bsid,
                0u8,
                eac3.acmod,
                eac3.lfeon,
                eac3.sample_rate_hz,
                eac3.num_blocks,
                eac3.frame_size_bytes,
                eac3.channels,
            )
        } else {
            return Err(AudioDspError::Mp4(format!(
                "unsupported AC-3/E-AC-3 bsid {first_bsid}"
            )));
        };

    let dep = scan_dependent_eac3_substreams(frame, first_size, acmod, lfeon);
    if first_bsid <= 10 && dep.num_dep_sub == 0 {
        return Err(AudioDspError::Mp4(
            "frame is plain AC-3 without dependent E-AC-3 substreams; use parse_dac3_from_ac3_frame"
                .to_owned(),
        ));
    }

    let total_bytes = first_size.saturating_add(dep.extra_bytes);
    let channels = if dep.num_dep_sub > 0 {
        chanmap_channels(dep.combined_mask)
            .min(8)
            .max(base_channels)
    } else {
        base_channels
    };

    let samples_per_frame = u64::from(num_blocks) * 256;
    let data_rate_kbps = ((total_bytes as u64 * 8 * u64::from(sample_rate_hz))
        / (samples_per_frame * 1000))
        .min(0x1FFF) as u16;
    let num_ind_sub: u16 = 0; // 1 independent substream minus 1

    let mut dec3 = Vec::with_capacity(if dep.num_dep_sub > 0 { 6 } else { 5 });
    let header_u16 = (data_rate_kbps << 3) | (num_ind_sub & 0x07);
    dec3.extend_from_slice(&header_u16.to_be_bytes());

    let entry_top = (u16::from(fscod & 0x03) << 14)
        | (u16::from(bsid & 0x1F) << 9)
        | (u16::from(bsmod & 0x07) << 4)
        | (u16::from(acmod & 0x07) << 1)
        | u16::from(u8::from(lfeon));
    dec3.extend_from_slice(&entry_top.to_be_bytes());

    if dep.num_dep_sub > 0 {
        let dep_word = (u16::from(dep.num_dep_sub & 0x0F) << 9) | (dep.chan_loc & 0x01FF);
        dec3.extend_from_slice(&dep_word.to_be_bytes());
    } else {
        dec3.push(0x00);
    }

    Ok((dec3, sample_rate_hz, channels))
}

struct DependentSubstreamScan {
    extra_bytes: usize,
    num_dep_sub: u8,
    chan_loc: u16,
    combined_mask: u16,
}

fn scan_dependent_eac3_substreams(
    frame: &[u8],
    first_size: usize,
    acmod: u8,
    lfeon: bool,
) -> DependentSubstreamScan {
    let mut scan = DependentSubstreamScan {
        extra_bytes: 0,
        num_dep_sub: 0,
        chan_loc: 0,
        combined_mask: acmod_to_chanmap_mask(acmod, lfeon),
    };
    let mut offset = first_size;

    while offset + 6 <= frame.len() && frame[offset..offset + 2] == AC3_SYNC_WORD {
        let sub_bsid = (frame[offset + 5] >> 3) & 0x1F;
        if !(11..=16).contains(&sub_bsid) {
            break;
        }
        let Ok(dep) = parse_eac3_fields(&frame[offset..]) else {
            break;
        };
        if !dep.is_dependent {
            break;
        }
        scan.num_dep_sub = scan.num_dep_sub.saturating_add(1).min(15);
        scan.extra_bytes = scan.extra_bytes.saturating_add(dep.frame_size_bytes);
        if let Some(cm) = dep.chanmap {
            scan.chan_loc |= chanmap_to_dec3_chan_loc(cm);
            scan.combined_mask |= cm;
        } else {
            scan.combined_mask |= acmod_to_chanmap_mask(dep.acmod, dep.lfeon);
        }
        offset = offset.saturating_add(dep.frame_size_bytes);
    }
    scan
}

/// Parses an ATSC A/52 AC-3 (`0x0B77`, `bsid <= 10`) syncframe into its 3-byte `dac3` payload.
///
/// Returns `(dac3_payload, sample_rate_hz, channels)`.
pub fn parse_dac3_from_ac3_frame(frame: &[u8]) -> Result<(Vec<u8>, u32, u8), AudioDspError> {
    let ac3 = parse_ac3_fields(frame)?;
    let bit_rate_code = ac3.frmsizecod >> 1;
    let packed: u32 = (u32::from(ac3.fscod & 0x03) << 22)
        | (u32::from(ac3.bsid & 0x1F) << 17)
        | (u32::from(ac3.bsmod & 0x07) << 14)
        | (u32::from(ac3.acmod & 0x07) << 11)
        | (u32::from(u8::from(ac3.lfeon)) << 10)
        | (u32::from(bit_rate_code & 0x1F) << 5);

    let dac3 = vec![
        ((packed >> 16) & 0xFF) as u8,
        ((packed >> 8) & 0xFF) as u8,
        (packed & 0xFF) as u8,
    ];
    Ok((dac3, ac3.sample_rate_hz, ac3.channels))
}

struct Ac3Fields {
    fscod: u8,
    frmsizecod: u8,
    bsid: u8,
    bsmod: u8,
    acmod: u8,
    lfeon: bool,
    sample_rate_hz: u32,
    frame_size_bytes: usize,
    channels: u8,
}

fn parse_ac3_fields(frame: &[u8]) -> Result<Ac3Fields, AudioDspError> {
    if frame.len() < 7 || frame[0..2] != AC3_SYNC_WORD {
        return Err(AudioDspError::Mp4(
            "AC-3 frame too short or missing 0x0B77 sync word".to_owned(),
        ));
    }
    let fscod = (frame[4] >> 6) & 0x03;
    let frmsizecod = frame[4] & 0x3F;
    if fscod >= 3 || frmsizecod >= 38 {
        return Err(AudioDspError::Mp4(format!(
            "invalid AC-3 fscod={fscod} frmsizecod={frmsizecod}"
        )));
    }
    let bsid = (frame[5] >> 3) & 0x1F;
    if bsid > 10 {
        return Err(AudioDspError::Mp4(format!(
            "AC-3 bsid {bsid} out of range (expected <= 10)"
        )));
    }
    let bsmod = frame[5] & 0x07;

    let mut br = BitReader::new(&frame[6..]);
    let acmod =
        br.read_bits(3)
            .ok_or_else(|| AudioDspError::Mp4("truncated AC-3 acmod".to_owned()))? as u8;
    if (acmod & 1) != 0 && acmod != 1 {
        br.skip_bits(2)
            .ok_or_else(|| AudioDspError::Mp4("truncated AC-3 cmixlev".to_owned()))?;
    }
    if (acmod & 4) != 0 {
        br.skip_bits(2)
            .ok_or_else(|| AudioDspError::Mp4("truncated AC-3 surmixlev".to_owned()))?;
    }
    if acmod == 2 {
        br.skip_bits(2)
            .ok_or_else(|| AudioDspError::Mp4("truncated AC-3 dsurmod".to_owned()))?;
    }
    let lfeon = br
        .read_bits(1)
        .ok_or_else(|| AudioDspError::Mp4("truncated AC-3 lfeon".to_owned()))?
        != 0;

    let sample_rate_hz = match fscod {
        0 => 48_000,
        1 => 44_100,
        _ => 32_000,
    };
    let frame_size_bytes =
        usize::from(AC3_FRAME_SIZE_WORDS[usize::from(fscod)][usize::from(frmsizecod)]) * 2;
    let channels = ACMOD_CHANNELS[usize::from(acmod)] + u8::from(lfeon);

    Ok(Ac3Fields {
        fscod,
        frmsizecod,
        bsid,
        bsmod,
        acmod,
        lfeon,
        sample_rate_hz,
        frame_size_bytes,
        channels,
    })
}

struct Eac3Fields {
    is_dependent: bool,
    fscod: u8,
    bsid: u8,
    acmod: u8,
    lfeon: bool,
    sample_rate_hz: u32,
    num_blocks: u8,
    frame_size_bytes: usize,
    channels: u8,
    chanmap: Option<u16>,
}

fn parse_eac3_fields(frame: &[u8]) -> Result<Eac3Fields, AudioDspError> {
    if frame.len() < 6 || frame[0..2] != AC3_SYNC_WORD {
        return Err(AudioDspError::Mp4(
            "E-AC-3 frame too short or missing 0x0B77 sync word".to_owned(),
        ));
    }
    let strmtyp = (frame[2] >> 6) & 0x03;
    if strmtyp == 3 {
        return Err(AudioDspError::Mp4("invalid E-AC-3 strmtyp 3".to_owned()));
    }
    let is_dependent = strmtyp == 1;
    let frmsiz = (usize::from(frame[2] & 0x07) << 8) | usize::from(frame[3]);
    let frame_size_bytes = (frmsiz + 1) * 2;

    let fscod = (frame[4] >> 6) & 0x03;
    let (sample_rate_hz, num_blocks) = if fscod == 3 {
        let fscod2 = (frame[4] >> 4) & 0x03;
        let rate = match fscod2 {
            0 => 24_000,
            1 => 22_050,
            2 => 16_000,
            _ => {
                return Err(AudioDspError::Mp4(format!(
                    "invalid E-AC-3 fscod2 {fscod2}"
                )));
            }
        };
        (rate, 6u8)
    } else {
        let rate = match fscod {
            0 => 48_000,
            1 => 44_100,
            _ => 32_000,
        };
        let blocks = [1u8, 2, 3, 6][usize::from((frame[4] >> 4) & 0x03)];
        (rate, blocks)
    };

    let acmod = (frame[4] >> 1) & 0x07;
    let lfeon = (frame[4] & 0x01) != 0;
    let bsid = (frame[5] >> 3) & 0x1F;
    if !(11..=16).contains(&bsid) {
        return Err(AudioDspError::Mp4(format!(
            "invalid E-AC-3 bsid {bsid} (expected 11..=16)"
        )));
    }

    let chanmap = if is_dependent {
        parse_dependent_chanmap(frame, acmod)
    } else {
        None
    };
    let channels = match chanmap {
        Some(mask) => chanmap_channels(mask),
        None => ACMOD_CHANNELS[usize::from(acmod)] + u8::from(lfeon),
    };

    Ok(Eac3Fields {
        is_dependent,
        fscod,
        bsid,
        acmod,
        lfeon,
        sample_rate_hz,
        num_blocks,
        frame_size_bytes,
        channels,
        chanmap,
    })
}

fn parse_dependent_chanmap(frame: &[u8], acmod: u8) -> Option<u16> {
    let mut br = BitReader::new(frame);
    br.skip_bits(45)?; // through bsid(5)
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

const fn acmod_to_chanmap_mask(acmod: u8, lfeon: bool) -> u16 {
    let base = match acmod {
        0 | 2 => 0xA000,
        1 => 0x4000,
        3 => 0xE000,
        4 => 0xA100,
        5 => 0xE100,
        6 => 0xB800,
        7 => 0xF800,
        _ => 0,
    };
    if lfeon {
        base | 0x0001
    } else {
        base
    }
}

/// Maps 16-bit E-AC-3 `chanmap` bits to the 9-bit `dec3` `chan_loc` mask (ETSI TS 102 366 Table F.6.2).
const fn chanmap_to_dec3_chan_loc(chanmap: u16) -> u16 {
    let mut loc = 0u16;
    if (chanmap & (1 << 10)) != 0 {
        loc |= 1 << 8; // Lc/Rc
    }
    if (chanmap & (1 << 9)) != 0 {
        loc |= 1 << 7; // Lrs/Rrs
    }
    if (chanmap & (1 << 8)) != 0 {
        loc |= 1 << 6; // Cs
    }
    if (chanmap & (1 << 7)) != 0 {
        loc |= 1 << 5; // Ts
    }
    if (chanmap & (1 << 6)) != 0 {
        loc |= 1 << 4; // Lsd/Rsd
    }
    if (chanmap & (1 << 5)) != 0 {
        loc |= 1 << 3; // Lw/Rw
    }
    if (chanmap & (1 << 4)) != 0 {
        loc |= 1 << 2; // Lvh/Rvh
    }
    if (chanmap & (1 << 3)) != 0 {
        loc |= 1 << 1; // Cvh
    }
    if (chanmap & (1 << 1)) != 0 {
        loc |= 1 << 0; // LFE2
    }
    loc
}

fn chanmap_channels(mask: u16) -> u8 {
    let mut total = 0u8;
    for (bit, &count) in EAC3_CHANMAP_BIT_CHANNELS.iter().enumerate() {
        if ((mask >> bit) & 1) != 0 {
            total = total.saturating_add(count);
        }
    }
    total
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bits(&mut self, count: usize) -> Option<u32> {
        if count > 32 || self.bit_pos.checked_add(count)? > self.data.len() * 8 {
            return None;
        }
        let mut val = 0u32;
        for _ in 0..count {
            let byte = self.data[self.bit_pos / 8];
            let shift = 7 - (self.bit_pos % 8);
            val = (val << 1) | u32::from((byte >> shift) & 1);
            self.bit_pos += 1;
        }
        Some(val)
    }

    fn skip_bits(&mut self, count: usize) -> Option<()> {
        let next = self.bit_pos.checked_add(count)?;
        if next > self.data.len() * 8 {
            return None;
        }
        self.bit_pos = next;
        Some(())
    }
}

fn wrap_box(fourcc: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&fourcc);
    out.extend_from_slice(payload);
    out
}

fn wrap_full_box(fourcc: [u8; 4], version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
    let size = (12 + payload.len()) as u32;
    let vf = (u32::from(version) << 24) | (flags & 0x00FF_FFFF);
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&fourcc);
    out.extend_from_slice(&vf.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_ftyp() -> Vec<u8> {
    let mut payload = Vec::with_capacity(20);
    payload.extend_from_slice(b"M4A ");
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(b"M4A ");
    payload.extend_from_slice(b"mp42");
    payload.extend_from_slice(b"isom");
    wrap_box(*b"ftyp", &payload)
}

fn build_mvhd(timescale: u32, duration: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(108);
    payload.extend_from_slice(&0u64.to_be_bytes()); // creation_time
    payload.extend_from_slice(&0u64.to_be_bytes()); // modification_time
    payload.extend_from_slice(&timescale.to_be_bytes());
    payload.extend_from_slice(&duration.to_be_bytes());
    payload.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // rate 1.0
    payload.extend_from_slice(&0x0100u16.to_be_bytes()); // volume 1.0
    payload.extend_from_slice(&[0u8; 10]); // reserved
    for entry in UNITY_MATRIX {
        payload.extend_from_slice(&entry.to_be_bytes());
    }
    payload.extend_from_slice(&[0u8; 24]); // pre_defined
    payload.extend_from_slice(&2u32.to_be_bytes()); // next_track_id
    wrap_full_box(*b"mvhd", 1, 0, &payload)
}

fn build_tkhd(duration: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(92);
    payload.extend_from_slice(&0u64.to_be_bytes()); // creation_time
    payload.extend_from_slice(&0u64.to_be_bytes()); // modification_time
    payload.extend_from_slice(&1u32.to_be_bytes()); // track_id
    payload.extend_from_slice(&0u32.to_be_bytes()); // reserved
    payload.extend_from_slice(&duration.to_be_bytes());
    payload.extend_from_slice(&[0u8; 8]); // reserved
    payload.extend_from_slice(&0i16.to_be_bytes()); // layer
    payload.extend_from_slice(&0i16.to_be_bytes()); // alternate_group
    payload.extend_from_slice(&0x0100u16.to_be_bytes()); // audio volume 1.0
    payload.extend_from_slice(&0u16.to_be_bytes()); // reserved
    for entry in UNITY_MATRIX {
        payload.extend_from_slice(&entry.to_be_bytes());
    }
    payload.extend_from_slice(&0u32.to_be_bytes()); // width
    payload.extend_from_slice(&0u32.to_be_bytes()); // height
    wrap_full_box(*b"tkhd", 1, 0x0000_0003, &payload)
}

fn build_mdhd(timescale: u32, duration: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(32);
    payload.extend_from_slice(&0u64.to_be_bytes()); // creation_time
    payload.extend_from_slice(&0u64.to_be_bytes()); // modification_time
    payload.extend_from_slice(&timescale.to_be_bytes());
    payload.extend_from_slice(&duration.to_be_bytes());
    payload.extend_from_slice(&LANG_UND.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    wrap_full_box(*b"mdhd", 1, 0, &payload)
}

fn build_hdlr(handler_type: [u8; 4], manufacturer: u32, name: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(20 + name.len());
    payload.extend_from_slice(&0u32.to_be_bytes()); // pre_defined
    payload.extend_from_slice(&handler_type);
    payload.extend_from_slice(&manufacturer.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(name);
    wrap_full_box(*b"hdlr", 0, 0, &payload)
}

fn build_smhd() -> Vec<u8> {
    wrap_full_box(*b"smhd", 0, 0, &[0u8; 4])
}

fn build_dinf() -> Vec<u8> {
    let url = wrap_full_box(*b"url ", 0, 0x0000_0001, &[]);
    let mut dref_payload = Vec::with_capacity(4 + url.len());
    dref_payload.extend_from_slice(&1u32.to_be_bytes());
    dref_payload.extend_from_slice(&url);
    let dref = wrap_full_box(*b"dref", 0, 0, &dref_payload);
    wrap_box(*b"dinf", &dref)
}

fn build_stsd(codec: &Mp4AudioCodec) -> Vec<u8> {
    let (entry_fourcc, codec_box) = match codec {
        Mp4AudioCodec::TrueHd {
            format_info,
            peak_data_rate,
            ..
        } => {
            let mut dmlp = [0u8; 10];
            dmlp[0..4].copy_from_slice(&format_info.to_be_bytes());
            dmlp[4..6].copy_from_slice(&((peak_data_rate & 0x7FFF) << 1).to_be_bytes());
            // bytes 6..10 remain reserved zero
            (*b"mlpa", wrap_box(*b"dmlp", &dmlp))
        }
        Mp4AudioCodec::Eac3 { dec3_payload, .. } => (*b"ec-3", wrap_box(*b"dec3", dec3_payload)),
        Mp4AudioCodec::Ac3 { dac3_payload, .. } => (*b"ac-3", wrap_box(*b"dac3", dac3_payload)),
    };

    let sample_rate_hz = codec.sample_rate_hz();
    let channels = codec.channels();
    let srat_box = if sample_rate_hz > u32::from(u16::MAX) {
        wrap_full_box(*b"srat", 0, 0, &sample_rate_hz.to_be_bytes())
    } else {
        Vec::new()
    };

    let mut entry_payload = Vec::with_capacity(28 + codec_box.len() + srat_box.len());
    entry_payload.extend_from_slice(&[0u8; 6]); // reserved
    entry_payload.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    entry_payload.extend_from_slice(&[0u8; 8]); // reserved
    entry_payload.extend_from_slice(&u16::from(channels).to_be_bytes()); // channelcount
    entry_payload.extend_from_slice(&16u16.to_be_bytes()); // samplesize
    entry_payload.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    entry_payload.extend_from_slice(&0u16.to_be_bytes()); // reserved
    let sr_fixed_16_16 = (sample_rate_hz & 0xFFFF) << 16;
    entry_payload.extend_from_slice(&sr_fixed_16_16.to_be_bytes());
    entry_payload.extend_from_slice(&codec_box);
    entry_payload.extend_from_slice(&srat_box);

    let entry = wrap_box(entry_fourcc, &entry_payload);
    let mut stsd_payload = Vec::with_capacity(4 + entry.len());
    stsd_payload.extend_from_slice(&1u32.to_be_bytes()); // entry_count
    stsd_payload.extend_from_slice(&entry);
    wrap_full_box(*b"stsd", 0, 0, &stsd_payload)
}

fn build_stts(samples: &[Mp4SampleMeta]) -> Vec<u8> {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for sample in samples {
        if let Some((count, delta)) = runs.last_mut() {
            if *delta == sample.duration_ticks {
                *count += 1;
                continue;
            }
        }
        runs.push((1, sample.duration_ticks));
    }

    let mut payload = Vec::with_capacity(4 + runs.len() * 8);
    payload.extend_from_slice(&(runs.len() as u32).to_be_bytes());
    for (count, delta) in runs {
        payload.extend_from_slice(&count.to_be_bytes());
        payload.extend_from_slice(&delta.to_be_bytes());
    }
    wrap_full_box(*b"stts", 0, 0, &payload)
}

fn build_stsc(chunks: &[ChunkPlan]) -> Vec<u8> {
    let mut entries: Vec<(u32, u32)> = Vec::new();
    for (idx, chunk) in chunks.iter().enumerate() {
        let chunk_num = (idx + 1) as u32;
        if let Some(&(_, prev_count)) = entries.last() {
            if prev_count == chunk.sample_count {
                continue;
            }
        }
        entries.push((chunk_num, chunk.sample_count));
    }

    let mut payload = Vec::with_capacity(4 + entries.len() * 12);
    payload.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (first_chunk, samples_per_chunk) in entries {
        payload.extend_from_slice(&first_chunk.to_be_bytes());
        payload.extend_from_slice(&samples_per_chunk.to_be_bytes());
        payload.extend_from_slice(&1u32.to_be_bytes()); // sample_description_index
    }
    wrap_full_box(*b"stsc", 0, 0, &payload)
}

fn build_stsz(samples: &[Mp4SampleMeta]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8 + samples.len() * 4);
    payload.extend_from_slice(&0u32.to_be_bytes()); // sample_size = 0 (table follows)
    payload.extend_from_slice(&(samples.len() as u32).to_be_bytes());
    for sample in samples {
        payload.extend_from_slice(&sample.byte_len.to_be_bytes());
    }
    wrap_full_box(*b"stsz", 0, 0, &payload)
}

fn build_chunk_offsets(chunks: &[ChunkPlan], mdat_data_start: u64, use_co64: bool) -> Vec<u8> {
    if use_co64 {
        let mut payload = Vec::with_capacity(4 + chunks.len() * 8);
        payload.extend_from_slice(&(chunks.len() as u32).to_be_bytes());
        for chunk in chunks {
            let abs_offset = mdat_data_start + chunk.relative_offset;
            payload.extend_from_slice(&abs_offset.to_be_bytes());
        }
        wrap_full_box(*b"co64", 0, 0, &payload)
    } else {
        let mut payload = Vec::with_capacity(4 + chunks.len() * 4);
        payload.extend_from_slice(&(chunks.len() as u32).to_be_bytes());
        for chunk in chunks {
            let abs_offset = (mdat_data_start + chunk.relative_offset) as u32;
            payload.extend_from_slice(&abs_offset.to_be_bytes());
        }
        wrap_full_box(*b"stco", 0, 0, &payload)
    }
}

fn build_stss(sync_indices: &[u32]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + sync_indices.len() * 4);
    payload.extend_from_slice(&(sync_indices.len() as u32).to_be_bytes());
    for &idx in sync_indices {
        payload.extend_from_slice(&idx.to_be_bytes());
    }
    wrap_full_box(*b"stss", 0, 0, &payload)
}

fn build_ilst_text_atom(atom_type: [u8; 4], value: &str) -> Vec<u8> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut data_payload = Vec::with_capacity(8 + trimmed.len());
    data_payload.extend_from_slice(&1u32.to_be_bytes()); // UTF-8 text type indicator
    data_payload.extend_from_slice(&0u32.to_be_bytes()); // locale
    data_payload.extend_from_slice(trimmed.as_bytes());
    let data_box = wrap_box(*b"data", &data_payload);
    wrap_box(atom_type, &data_box)
}

fn build_ilst_binary_atom(atom_type: [u8; 4], bytes: &[u8]) -> Vec<u8> {
    let mut data_payload = Vec::with_capacity(8 + bytes.len());
    data_payload.extend_from_slice(&0u32.to_be_bytes()); // implicit/binary type indicator
    data_payload.extend_from_slice(&0u32.to_be_bytes()); // locale
    data_payload.extend_from_slice(bytes);
    let data_box = wrap_box(*b"data", &data_payload);
    wrap_box(atom_type, &data_box)
}

fn build_udta(tags: &TrackTags) -> Vec<u8> {
    let mut ilst_payload = Vec::new();
    if let Some(title) = tags.title.as_deref() {
        ilst_payload.extend_from_slice(&build_ilst_text_atom([0xA9, b'n', b'a', b'm'], title));
    }
    if let Some(album) = tags.album.as_deref() {
        ilst_payload.extend_from_slice(&build_ilst_text_atom([0xA9, b'a', b'l', b'b'], album));
    }
    if let Some(artist) = tags.artist.as_deref() {
        ilst_payload.extend_from_slice(&build_ilst_text_atom([0xA9, b'A', b'R', b'T'], artist));
    }
    if let Some(album_artist) = tags.album_artist.as_deref() {
        ilst_payload.extend_from_slice(&build_ilst_text_atom(*b"aART", album_artist));
    }
    if let Some(track) = tags.track_number {
        let num = u16::try_from(track).unwrap_or(u16::MAX);
        let total = u16::try_from(tags.track_total.unwrap_or(0)).unwrap_or(u16::MAX);
        let trkn = [
            0,
            0,
            (num >> 8) as u8,
            num as u8,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
        ];
        ilst_payload.extend_from_slice(&build_ilst_binary_atom(*b"trkn", &trkn));
    }
    if let Some(disc) = tags.disc_number {
        let num = u16::try_from(disc).unwrap_or(u16::MAX);
        let disk = [0, 0, (num >> 8) as u8, num as u8, 0, 0];
        ilst_payload.extend_from_slice(&build_ilst_binary_atom(*b"disk", &disk));
    }
    if let Some(date) = tags.date.as_deref() {
        ilst_payload.extend_from_slice(&build_ilst_text_atom([0xA9, b'd', b'a', b'y'], date));
    }
    if let Some(comment) = tags.comment.as_deref() {
        ilst_payload.extend_from_slice(&build_ilst_text_atom([0xA9, b'c', b'm', b't'], comment));
    }
    ilst_payload.extend_from_slice(&build_ilst_text_atom([0xA9, b't', b'o', b'o'], "UVRIP"));

    let hdlr = build_hdlr(*b"mdir", u32::from_be_bytes(*b"appl"), b"\0");
    let ilst = wrap_box(*b"ilst", &ilst_payload);
    let mut meta_payload = Vec::with_capacity(hdlr.len() + ilst.len());
    meta_payload.extend_from_slice(&hdlr);
    meta_payload.extend_from_slice(&ilst);
    let meta = wrap_full_box(*b"meta", 0, 0, &meta_payload);
    wrap_box(*b"udta", &meta)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    fn find_box_payload(buf: &[u8], target: [u8; 4]) -> Option<(usize, &[u8])> {
        let mut pos = 0usize;
        while pos + 8 <= buf.len() {
            let size = u32::from_be_bytes(buf[pos..pos + 4].try_into().ok()?) as usize;
            let fourcc: [u8; 4] = buf[pos + 4..pos + 8].try_into().ok()?;
            let payload = &buf[pos + 8..pos + size];
            if fourcc == target {
                return Some((pos, payload));
            }
            if matches!(
                &fourcc,
                b"moov" | b"trak" | b"mdia" | b"minf" | b"dinf" | b"stbl" | b"udta"
            ) {
                if let Some((rel, inner)) = find_box_payload(payload, target) {
                    return Some((pos + 8 + rel, inner));
                }
            }
            pos += size;
        }
        None
    }

    #[test]
    fn mp4_writer_spills_samples_to_disk_and_streams_exact_mdat_offsets() {
        // Regression: Mp4AudioWriter previously retained every pushed sample Vec<u8> in RAM,
        // risking OOM on multi-hour TrueHD Atmos rips. Force a 64-byte spool spill threshold
        // and confirm `stco`/`stsz` offsets land on exact pushed bytes with matching SHA-256.
        let mut writer = Mp4AudioWriter::with_spool_threshold(
            Mp4AudioCodec::TrueHd {
                format_info: 0x1000_001F,
                peak_data_rate: 0x1234,
                sample_rate_hz: 96_000,
                channels: 8,
            },
            96_000,
            TrackTags::default(),
            Some(64),
        )
        .expect("new writer");

        let mut samples = Vec::new();
        for group in 0..4u8 {
            let mut sync_au = vec![0xAAu8.wrapping_add(group); 48];
            sync_au[4..8].copy_from_slice(&TRUEHD_MAJOR_SYNC);
            writer.push_sample(sync_au.clone(), 80, true);
            samples.push((sync_au, true));

            let minor_au = vec![0x30u8.wrapping_add(group); 36];
            writer.push_sample(minor_au.clone(), 80, false);
            samples.push((minor_au, false));
        }

        assert!(
            writer.payload_spool.get_mut().unwrap().is_file_backed(),
            "sample spool must spill to disk once pushed payload exceeds threshold"
        );

        let (m4a_first, metrics_first) = writer.finish_to_writer(Vec::new()).expect("finish 1");
        let (m4a_second, metrics_second) = writer.finish_to_writer(Vec::new()).expect("finish 2");
        assert_eq!(m4a_first, m4a_second);
        assert_eq!(metrics_first.sha256, metrics_second.sha256);
        assert_eq!(
            metrics_first.sha256,
            hex::encode(Sha256::digest(&m4a_first))
        );
        assert_eq!(metrics_first.bytes_written, m4a_first.len() as u64);

        let (_, stco) = find_box_payload(&m4a_first, *b"stco").expect("stco");
        let (_, stsz) = find_box_payload(&m4a_first, *b"stsz").expect("stsz");
        assert_eq!(u32::from_be_bytes(stco[4..8].try_into().unwrap()), 4);
        assert_eq!(u32::from_be_bytes(stsz[8..12].try_into().unwrap()), 8);

        for chunk_idx in 0..4usize {
            let mut off = u32::from_be_bytes(
                stco[8 + chunk_idx * 4..12 + chunk_idx * 4]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let s0 = chunk_idx * 2;
            let sz0 =
                u32::from_be_bytes(stsz[12 + s0 * 4..16 + s0 * 4].try_into().unwrap()) as usize;
            assert_eq!(&m4a_first[off + 4..off + 8], &TRUEHD_MAJOR_SYNC);
            assert_eq!(&m4a_first[off..off + sz0], samples[s0].0.as_slice());
            off += sz0;

            let s1 = s0 + 1;
            let sz1 =
                u32::from_be_bytes(stsz[12 + s1 * 4..16 + s1 * 4].try_into().unwrap()) as usize;
            assert_eq!(&m4a_first[off..off + sz1], samples[s1].0.as_slice());
        }
    }
}
