//! Synthetic in-memory `MockCddaDrive` and filesystem BIN+CUE `BinCueCddaDrive`
//! implementing [`uvrip_scsi::CddaTransport`] for deterministic testing and offline
//! CD-DA CLI contract verification.

use std::collections::BTreeMap;
use std::f64::consts::TAU;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use uvrip_audio_dsp::hdcd::{embed_hdcd_packet_pcm16_le, HdcdControlPacket, HdcdPacketType};
use uvrip_scsi::{
    CddaC2Mode, CddaReadOptions, CddaReadResult, CddaSubchannelMode, CddaTransport,
    SubChannelFormat, TocFormat, CDDA_SECTOR_BYTES, CD_PROFILE_CDROM,
};
use uvrip_transport::{SenseCode, TransportError};

use crate::cdtext::{encode_cdtext, encode_subchannel_isrc, encode_subchannel_mcn, CdTextMetadata};
use crate::pregap::FormattedQSubchannel;
use crate::toc::{Msf, CD_EXTRA_INTERSESSION_GAP_SECTORS, SAMPLES_PER_SECTOR};
use crate::CddaError;

/// Specification of one synthetic audio track inside [`MockCddaDrive`].
#[derive(Debug, Clone)]
pub struct MockTrackSpec {
    pub number: u8,
    /// Optional `INDEX 00` pre-gap start LBA (for Track 1 this is 0 when `index01_lba > 0`).
    pub index00_lba: Option<u32>,
    pub index01_lba: u32,
    pub end_lba: u32,
    /// Pre-emphasis flag in TOC control nibble (`control & 0x01`).
    pub pre_emphasis_toc: bool,
    /// Pre-emphasis flag in Q sub-channel control nibble (`control & 0x01`).
    pub pre_emphasis_subchannel: bool,
    pub digital_copy_permitted: bool,
    pub title: Option<String>,
    pub performer: Option<String>,
    pub songwriter: Option<String>,
    pub composer: Option<String>,
    pub isrc: Option<String>,
}

/// Simulated transient read fault injected at one physical LBA.
#[derive(Debug, Clone, Default)]
pub struct InjectedSectorFault {
    /// Number of initial reads of this LBA that fail outright with SCSI Medium Error (`03/11/00`).
    pub read_error_reads_remaining: u32,
    /// Number of subsequent reads of this LBA that return corrupted audio + optional C2 bit set.
    pub corrupt_reads_remaining: u32,
    /// Byte XOR mask applied during corrupted reads.
    pub xor_mask: u8,
    /// Whether the simulated drive also sets a C2 error pointer bit on corrupted reads.
    pub report_c2: bool,
}

/// Configurable in-memory mock CD-DA optical drive implementing [`CddaTransport`].
#[derive(Debug, Clone)]
pub struct MockCddaDrive {
    pub drive_identity: String,
    /// Continuous Session 1 audio buffer spanning `0..audio_leadout_lba` (2352 B/sector).
    pub disc_audio: Vec<u8>,
    pub tracks: Vec<MockTrackSpec>,
    pub audio_leadout_lba: u32,
    /// Optional Session 2 CD-Extra data track length in sectors (placed after 11,400-sector gap).
    pub cd_extra_data_sectors: Option<u32>,
    pub cd_text: CdTextMetadata,
    pub mcn: Option<String>,
    /// Simulated drive read offset in stereo samples (a drive with offset `+K` returns true sample `i` at raw index `i + K`).
    pub simulated_offset_samples: i32,
    pub allow_leadin_overread: bool,
    pub allow_leadout_overread: bool,
    /// Optional Lead-In sectors (`lba = -1, -2, ...` indexed by `(-lba - 1)`).
    pub leadin_audio: Vec<u8>,
    /// Optional Lead-Out sectors (`lba = audio_leadout_lba + k`).
    pub leadout_audio: Vec<u8>,
    /// When `true`, re-reading the same LBA without an intervening `seek_lba` >= 10,000 away
    /// returns the cached (possibly corrupted!) sector instead of re-reading from media.
    pub simulate_audio_cache: bool,
    /// Per-LBA transient read faults for testing secure multi-pass recovery & speed stepdown.
    pub faults: BTreeMap<i32, InjectedSectorFault>,
    /// Optional per-LBA raw 16-byte Q sub-channel overrides (e.g., interleaved Mode-2 MCN frames).
    pub q_overrides: BTreeMap<i32, [u8; 16]>,
    /// Recorded `SET CD SPEED` KB/s calls.
    pub speed_history_kbps: Vec<u16>,
    /// Recorded `SEEK(10)` LBA targets.
    pub seek_history_lba: Vec<u32>,
    /// Number of `READ CD` calls issued.
    pub read_cd_calls: u32,
    cached_sectors: BTreeMap<i32, (Vec<u8>, bool)>,
    last_head_lba: Option<i32>,
}

impl MockCddaDrive {
    /// Builds a realistic deterministic 3-track CD-DA showcase disc exercising:
    /// - Blue Book **CD-Extra** Session 2 data track (after 11,400-sector gap)
    /// - Track 1 **HTOA** (non-silent hidden audio in `0..150`) + **Q-subchannel-only Pre-emphasis** (1980s pressing)
    /// - Track 2 **`INDEX 00` pre-gap** (75 sectors) + valid **Type B HDCD** packets (Peak Extend + LLE)
    /// - Track 3 clean Red Book audio
    /// - Full **CD-Text** (album, artist, titles, songwriter, composer), **MCN**, and per-track **ISRCs**
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn showcase_disc() -> Self {
        // Total audio: 750 sectors (~10 seconds of audio: fast in tests, full DR14 blocks, real tones!).
        // HTOA: 0..75 (1.0 s), Track 1: 75..300 (3.0 s), Track 2 gap: 270..300 (30 sectors),
        // Track 2: 300..525 (3.0 s), Track 3: 525..750 (3.0 s).
        let audio_leadout_lba = 750u32;
        let total_samples = audio_leadout_lba as usize * SAMPLES_PER_SECTOR as usize;
        let mut disc_audio = vec![0u8; total_samples * 4];

        let fill_tone = |buf: &mut [u8], start_lba: u32, end_lba: u32, freq_hz: f64, amp: f64| {
            let s0 = start_lba as usize * SAMPLES_PER_SECTOR as usize;
            let s1 = end_lba as usize * SAMPLES_PER_SECTOR as usize;
            for i in s0..s1 {
                let sample =
                    (amp * 32_767.0 * (TAU * freq_hz * (i as f64) / 44_100.0).sin()).round() as i16;
                let off = i * 4;
                buf[off..off + 2].copy_from_slice(&sample.to_le_bytes());
                buf[off + 2..off + 4].copy_from_slice(&sample.to_le_bytes());
            }
        };

        // HTOA (non-silent hidden 440 Hz intro in Track 1 INDEX 00: 0..75).
        fill_tone(&mut disc_audio, 0, 75, 440.0, 0.35);
        // Track 1 (1980s pre-emphasized high-frequency test tone: 10,610 Hz + 1 kHz).
        fill_tone(&mut disc_audio, 75, 270, 10_610.3, 0.45);
        // Track 2 pre-gap (270..300): digital silence.
        // Track 2 (HDCD-encoded 1 kHz tone with Type B PE + LLE packets).
        fill_tone(&mut disc_audio, 300, 525, 1_000.0, 0.55);
        let t2_start_byte = 300usize * CDDA_SECTOR_BYTES;
        let t2_end_byte = 525usize * CDDA_SECTOR_BYTES;
        let pkt = HdcdControlPacket {
            packet_type: HdcdPacketType::TypeB,
            peak_extend: true,
            transient_filter: true,
            target_gain_half_db: 6, // -3.0 dB LLE
        };
        for frame in [100usize, 10_000, 40_000, 80_000] {
            let _ =
                embed_hdcd_packet_pcm16_le(&mut disc_audio[t2_start_byte..t2_end_byte], frame, pkt);
        }
        // Track 3 (clean 523.25 Hz stereo tone).
        fill_tone(&mut disc_audio, 525, 750, 523.25, 0.5);

        let tracks = vec![
            MockTrackSpec {
                number: 1,
                index00_lba: Some(0),
                index01_lba: 75,
                end_lba: 300,
                pre_emphasis_toc: false, // Omitted in TOC like 1980s Sony/CBS CDs!
                pre_emphasis_subchannel: true, // Flagged ONLY in Q sub-channel!
                digital_copy_permitted: false,
                title: Some("Neon Overture (1984 Master)".to_owned()),
                performer: Some("The Red Book Quartet".to_owned()),
                songwriter: Some("A. Synthesizer".to_owned()),
                composer: Some("A. Synthesizer".to_owned()),
                isrc: Some("USUVR8400001".to_owned()),
            },
            MockTrackSpec {
                number: 2,
                index00_lba: Some(270),
                index01_lba: 300,
                end_lba: 525,
                pre_emphasis_toc: false,
                pre_emphasis_subchannel: false,
                digital_copy_permitted: true,
                title: Some("Pacific Horizon (HDCD)".to_owned()),
                performer: Some("The Red Book Quartet".to_owned()),
                songwriter: Some("K. Microsonics".to_owned()),
                composer: None,
                isrc: Some("USUVR9600002".to_owned()),
            },
            MockTrackSpec {
                number: 3,
                index00_lba: None,
                index01_lba: 525,
                end_lba: 750,
                pre_emphasis_toc: false,
                pre_emphasis_subchannel: false,
                digital_copy_permitted: false,
                title: Some("Archival Finale".to_owned()),
                performer: Some("The Red Book Quartet".to_owned()),
                songwriter: None,
                composer: None,
                isrc: Some("USUVR9600003".to_owned()),
            },
        ];

        let mut cd_text = CdTextMetadata {
            album_title: Some("Red Book Sessions".to_owned()),
            album_performer: Some("The Red Book Quartet".to_owned()),
            album_songwriter: Some("A. Synthesizer".to_owned()),
            album_composer: Some("A. Synthesizer".to_owned()),
            upc_ean: Some("0724355678904".to_owned()),
            ..CdTextMetadata::default()
        };
        for t in &tracks {
            if let Some(title) = &t.title {
                cd_text.track_titles.insert(t.number, title.clone());
            }
            if let Some(perf) = &t.performer {
                cd_text.track_performers.insert(t.number, perf.clone());
            }
            if let Some(sw) = &t.songwriter {
                cd_text.track_songwriters.insert(t.number, sw.clone());
            }
            if let Some(comp) = &t.composer {
                cd_text.track_composers.insert(t.number, comp.clone());
            }
            if let Some(isrc) = &t.isrc {
                cd_text.track_isrcs.insert(t.number, isrc.clone());
            }
        }

        Self {
            drive_identity: "UVRIP MOCK CD-DA DRIVE 1.00".to_owned(),
            disc_audio,
            tracks,
            audio_leadout_lba,
            cd_extra_data_sectors: Some(450),
            cd_text,
            mcn: Some("0724355678904".to_owned()),
            simulated_offset_samples: 0,
            allow_leadin_overread: false,
            allow_leadout_overread: false,
            leadin_audio: Vec::new(),
            leadout_audio: Vec::new(),
            simulate_audio_cache: false,
            faults: BTreeMap::new(),
            q_overrides: BTreeMap::new(),
            speed_history_kbps: Vec::new(),
            seek_history_lba: Vec::new(),
            read_cd_calls: 0,
            cached_sectors: BTreeMap::new(),
            last_head_lba: None,
        }
    }

    fn track_control_toc(t: &MockTrackSpec) -> u8 {
        let mut ctrl = 0u8;
        if t.pre_emphasis_toc {
            ctrl |= 0x01;
        }
        if t.digital_copy_permitted {
            ctrl |= 0x02;
        }
        ctrl
    }

    fn track_control_subq(t: &MockTrackSpec) -> u8 {
        let mut ctrl = 0u8;
        if t.pre_emphasis_toc || t.pre_emphasis_subchannel {
            ctrl |= 0x01;
        }
        if t.digital_copy_permitted {
            ctrl |= 0x02;
        }
        ctrl
    }

    fn build_full_toc(&self) -> Vec<u8> {
        let mut entries: Vec<(u8, u8, u8, Msf)> = Vec::new();
        let first_no = self.tracks.first().map_or(1, |t| t.number);
        let last_audio_no = self.tracks.last().map_or(1, |t| t.number);
        entries.push((
            1,
            0x10,
            0xA0,
            Msf {
                minutes: first_no,
                seconds: 0,
                frames: 0,
            },
        ));
        entries.push((
            1,
            0x10,
            0xA1,
            Msf {
                minutes: last_audio_no,
                seconds: 0,
                frames: 0,
            },
        ));
        entries.push((1, 0x10, 0xA2, Msf::from_lba(self.audio_leadout_lba)));
        for t in &self.tracks {
            entries.push((
                1,
                0x10 | Self::track_control_toc(t),
                t.number,
                Msf::from_lba(t.index01_lba),
            ));
        }

        let sessions = if let Some(data_len) = self.cd_extra_data_sectors {
            let data_no = last_audio_no.saturating_add(1);
            let data_start = self
                .audio_leadout_lba
                .saturating_add(CD_EXTRA_INTERSESSION_GAP_SECTORS);
            let disc_leadout = data_start.saturating_add(data_len);
            entries.push((
                2,
                0x14,
                0xA0,
                Msf {
                    minutes: data_no,
                    seconds: 0x20,
                    frames: 0,
                },
            ));
            entries.push((
                2,
                0x14,
                0xA1,
                Msf {
                    minutes: data_no,
                    seconds: 0,
                    frames: 0,
                },
            ));
            entries.push((2, 0x14, 0xA2, Msf::from_lba(disc_leadout)));
            entries.push((2, 0x14, data_no, Msf::from_lba(data_start)));
            2u8
        } else {
            1u8
        };

        let data_len = u16::try_from(2 + entries.len() * 11).unwrap_or(u16::MAX);
        let mut out = Vec::with_capacity(usize::from(data_len) + 2);
        out.extend_from_slice(&data_len.to_be_bytes());
        out.push(1);
        out.push(sessions);
        for (session, adr_ctrl, point, msf) in entries {
            out.push(session);
            out.push(adr_ctrl);
            out.push(0);
            out.push(point);
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.push(msf.minutes);
            out.push(msf.seconds);
            out.push(msf.frames);
        }
        out
    }

    fn build_formatted_toc(&self, msf: bool) -> Vec<u8> {
        let mut descriptors: Vec<(u8, u8, u32)> = Vec::new();
        for t in &self.tracks {
            descriptors.push((0x10 | Self::track_control_toc(t), t.number, t.index01_lba));
        }
        let disc_leadout = if let Some(data_len) = self.cd_extra_data_sectors {
            let data_no = self.tracks.last().map_or(1, |t| t.number).saturating_add(1);
            let data_start = self
                .audio_leadout_lba
                .saturating_add(CD_EXTRA_INTERSESSION_GAP_SECTORS);
            descriptors.push((0x14, data_no, data_start));
            data_start.saturating_add(data_len)
        } else {
            self.audio_leadout_lba
        };
        descriptors.push((0x10, 0xAA, disc_leadout));

        let first_no = self.tracks.first().map_or(1, |t| t.number);
        let last_no = descriptors
            .iter()
            .rev()
            .find(|&&(_, n, _)| n != 0xAA)
            .map_or(first_no, |&(_, n, _)| n);

        let data_len = u16::try_from(2 + descriptors.len() * 8).unwrap_or(u16::MAX);
        let mut out = Vec::with_capacity(usize::from(data_len) + 2);
        out.extend_from_slice(&data_len.to_be_bytes());
        out.push(first_no);
        out.push(last_no);
        for (adr_ctrl, num, lba) in descriptors {
            out.push(0);
            out.push(adr_ctrl);
            out.push(num);
            out.push(0);
            if msf {
                let m = Msf::from_lba(lba);
                out.extend_from_slice(&[0, m.minutes, m.seconds, m.frames]);
            } else {
                out.extend_from_slice(&lba.to_be_bytes());
            }
        }
        out
    }

    fn q_subchannel_for_lba(&self, lba: i32) -> [u8; 16] {
        if let Some(custom) = self.q_overrides.get(&lba) {
            return *custom;
        }
        let lba_u32 = u32::try_from(lba.max(0)).unwrap_or(0);
        // Check if LBA falls inside any track's INDEX 00 pre-gap first.
        for t in &self.tracks {
            if let Some(i00) = t.index00_lba {
                if lba_u32 >= i00 && lba_u32 < t.index01_lba {
                    let rem = t.index01_lba - lba_u32;
                    return FormattedQSubchannel {
                        control: Self::track_control_subq(t),
                        adr: 1,
                        track: t.number,
                        index: 0,
                        rel_msf: Msf::from_relative_sectors(rem),
                        abs_msf: Msf::from_lba(lba_u32),
                    }
                    .encode();
                }
            }
        }
        // Otherwise locate the owning track's INDEX 01 body.
        for t in &self.tracks {
            if lba_u32 >= t.index01_lba && lba_u32 < t.end_lba {
                return FormattedQSubchannel {
                    control: Self::track_control_subq(t),
                    adr: 1,
                    track: t.number,
                    index: 1,
                    rel_msf: Msf::from_relative_sectors(lba_u32 - t.index01_lba),
                    abs_msf: Msf::from_lba(lba_u32),
                }
                .encode();
            }
        }
        FormattedQSubchannel {
            control: 0,
            adr: 1,
            track: 0xAA,
            index: 1,
            rel_msf: Msf::default(),
            abs_msf: Msf::from_lba(lba_u32),
        }
        .encode()
    }

    /// Reads one physical sector shifted by `simulated_offset_samples` (so requesting raw sample
    /// `raw_idx` returns true disc sample `raw_idx - simulated_offset_samples`).
    fn read_media_sector(&self, lba: i32) -> Result<Vec<u8>, TransportError> {
        let leadout_i32 = i32::try_from(self.audio_leadout_lba).unwrap_or(i32::MAX);
        if lba < 0 && !self.allow_leadin_overread {
            return Err(TransportError::Sense(SenseCode::new(0x05, 0x21, 0x00)));
        }
        if lba >= leadout_i32 && !self.allow_leadout_overread {
            return Err(TransportError::Sense(SenseCode::new(0x05, 0x21, 0x00)));
        }

        let total_disc_samples = i64::try_from(self.disc_audio.len() / 4).unwrap_or(i64::MAX);
        let mut out = vec![0u8; CDDA_SECTOR_BYTES];
        let base_raw_sample = i64::from(lba) * i64::from(SAMPLES_PER_SECTOR);
        for s in 0..SAMPLES_PER_SECTOR as usize {
            let true_sample_idx = base_raw_sample + i64::try_from(s).unwrap_or(0)
                - i64::from(self.simulated_offset_samples);
            let dst = &mut out[s * 4..s * 4 + 4];
            if true_sample_idx >= 0 && true_sample_idx < total_disc_samples {
                if let Ok(sample_pos) = usize::try_from(true_sample_idx) {
                    let src_off = sample_pos * 4;
                    dst.copy_from_slice(&self.disc_audio[src_off..src_off + 4]);
                }
            } else if true_sample_idx < 0 && !self.leadin_audio.is_empty() {
                if let Ok(neg_idx) = usize::try_from(-true_sample_idx - 1) {
                    let src_off = neg_idx * 4;
                    if src_off + 4 <= self.leadin_audio.len() {
                        dst.copy_from_slice(&self.leadin_audio[src_off..src_off + 4]);
                    }
                }
            } else if true_sample_idx >= total_disc_samples && !self.leadout_audio.is_empty() {
                if let Ok(over_idx) = usize::try_from(true_sample_idx - total_disc_samples) {
                    let src_off = over_idx * 4;
                    if src_off + 4 <= self.leadout_audio.len() {
                        dst.copy_from_slice(&self.leadout_audio[src_off..src_off + 4]);
                    }
                }
            }
        }
        Ok(out)
    }
}

impl CddaTransport for MockCddaDrive {
    fn drive_identity(&self) -> String {
        self.drive_identity.clone()
    }

    fn current_profile(&mut self) -> Result<Option<u16>, TransportError> {
        Ok(Some(CD_PROFILE_CDROM))
    }

    fn read_toc(
        &mut self,
        format: TocFormat,
        msf: bool,
        _track_or_session: u8,
    ) -> Result<Vec<u8>, TransportError> {
        match format {
            TocFormat::Formatted => Ok(self.build_formatted_toc(msf)),
            TocFormat::FullRaw => Ok(self.build_full_toc()),
            TocFormat::CdText => {
                if self.cd_text.is_empty() {
                    Ok(vec![0x00, 0x02, 0x00, 0x00])
                } else {
                    let count = u8::try_from(self.tracks.len()).unwrap_or(0);
                    Ok(encode_cdtext(&self.cd_text, count))
                }
            }
        }
    }

    fn read_subchannel(
        &mut self,
        format: SubChannelFormat,
        track: u8,
    ) -> Result<Vec<u8>, TransportError> {
        match format {
            SubChannelFormat::Mcn => Ok(encode_subchannel_mcn(self.mcn.as_deref())),
            SubChannelFormat::Isrc => {
                let isrc = self
                    .tracks
                    .iter()
                    .find(|t| t.number == track)
                    .and_then(|t| t.isrc.as_deref());
                Ok(encode_subchannel_isrc(track, isrc))
            }
        }
    }

    fn read_cd(
        &mut self,
        lba: i32,
        sector_count: u32,
        options: CddaReadOptions,
    ) -> Result<CddaReadResult, TransportError> {
        self.read_cd_calls = self.read_cd_calls.saturating_add(1);
        let c2_stride = options.c2.bytes_per_sector();
        let mut audio = if options.include_main_channel {
            Vec::with_capacity(sector_count as usize * CDDA_SECTOR_BYTES)
        } else {
            Vec::new()
        };
        let mut c2 = (c2_stride > 0).then(|| Vec::with_capacity(sector_count as usize * c2_stride));
        let mut sub_q = (options.subchannel == CddaSubchannelMode::FormattedQ)
            .then(|| Vec::with_capacity(sector_count as usize));

        for i in 0..sector_count {
            let cur_lba = lba.saturating_add(i32::try_from(i).unwrap_or(0));
            let (sec_audio, has_c2_err) = if self.simulate_audio_cache {
                if let Some((cached, cached_err)) = self.cached_sectors.get(&cur_lba) {
                    (cached.clone(), *cached_err)
                } else {
                    if let Some(fault) = self.faults.get_mut(&cur_lba) {
                        if fault.read_error_reads_remaining > 0 {
                            fault.read_error_reads_remaining -= 1;
                            self.last_head_lba = Some(cur_lba);
                            return Err(TransportError::Sense(SenseCode::UNRECOVERED_READ_ERROR));
                        }
                    }
                    let mut raw = self.read_media_sector(cur_lba)?;
                    let mut c2_err = false;
                    if let Some(fault) = self.faults.get_mut(&cur_lba) {
                        if fault.corrupt_reads_remaining > 0 {
                            fault.corrupt_reads_remaining -= 1;
                            raw[0] ^= fault.xor_mask;
                            c2_err = fault.report_c2;
                        }
                    }
                    self.cached_sectors.insert(cur_lba, (raw.clone(), c2_err));
                    (raw, c2_err)
                }
            } else {
                if let Some(fault) = self.faults.get_mut(&cur_lba) {
                    if fault.read_error_reads_remaining > 0 {
                        fault.read_error_reads_remaining -= 1;
                        self.last_head_lba = Some(cur_lba);
                        return Err(TransportError::Sense(SenseCode::UNRECOVERED_READ_ERROR));
                    }
                }
                let mut raw = self.read_media_sector(cur_lba)?;
                let mut c2_err = false;
                if let Some(fault) = self.faults.get_mut(&cur_lba) {
                    if fault.corrupt_reads_remaining > 0 {
                        fault.corrupt_reads_remaining -= 1;
                        raw[0] ^= fault.xor_mask;
                        c2_err = fault.report_c2;
                    }
                }
                (raw, c2_err)
            };
            self.last_head_lba = Some(cur_lba);

            if options.include_main_channel {
                audio.extend_from_slice(&sec_audio);
            }
            if let Some(c2_buf) = &mut c2 {
                let mut c2_sec = vec![0u8; c2_stride];
                if has_c2_err && options.c2 != CddaC2Mode::None {
                    c2_sec[0] = 0x80; // Flag C2 bit for byte 0
                }
                c2_buf.extend_from_slice(&c2_sec);
            }
            if let Some(q_buf) = &mut sub_q {
                q_buf.push(self.q_subchannel_for_lba(cur_lba));
            }
        }

        Ok(CddaReadResult {
            audio,
            c2,
            subchannel_q: sub_q,
            sectors_read: sector_count,
        })
    }

    fn set_cd_speed_kbps(&mut self, read_kbps: u16) -> Result<(), TransportError> {
        self.speed_history_kbps.push(read_kbps);
        Ok(())
    }

    fn seek_lba(&mut self, lba: u32) -> Result<(), TransportError> {
        self.seek_history_lba.push(lba);
        if self.simulate_audio_cache {
            let lba_i32 = i32::try_from(lba).unwrap_or(i32::MAX);
            // Flush cache when seek moves away from the last read position.
            let flush = self
                .last_head_lba
                .is_none_or(|prev| prev.abs_diff(lba_i32) >= 100);
            if flush {
                self.cached_sectors.clear();
            }
        }
        Ok(())
    }
}

/// Filesystem BIN+CUE CD-DA source implementing [`CddaTransport`] for deterministic CLI &
/// integration testing on real `.cue` + raw 16-bit/44.1 kHz `.bin` images.
pub struct BinCueCddaDrive {
    inner: MockCddaDrive,
}

impl BinCueCddaDrive {
    /// Opens either a `.cue` file directly or a directory containing a single `.cue` + `.bin` pair.
    pub fn open(path: &Path) -> Result<Self, CddaError> {
        let cue_path = resolve_cue_file(path).ok_or_else(|| {
            CddaError::InvalidFixture(format!("no .cue sheet found at {}", path.display()))
        })?;
        let cue_text = fs::read_to_string(&cue_path)?;
        let parent_dir = cue_path.parent().unwrap_or_else(|| Path::new("."));
        let parsed = parse_bincue(&cue_text, parent_dir)?;
        Ok(Self { inner: parsed })
    }
}

impl CddaTransport for BinCueCddaDrive {
    fn drive_identity(&self) -> String {
        self.inner.drive_identity()
    }

    fn current_profile(&mut self) -> Result<Option<u16>, TransportError> {
        self.inner.current_profile()
    }

    fn read_toc(
        &mut self,
        format: TocFormat,
        msf: bool,
        track_or_session: u8,
    ) -> Result<Vec<u8>, TransportError> {
        self.inner.read_toc(format, msf, track_or_session)
    }

    fn read_subchannel(
        &mut self,
        format: SubChannelFormat,
        track: u8,
    ) -> Result<Vec<u8>, TransportError> {
        self.inner.read_subchannel(format, track)
    }

    fn read_cd(
        &mut self,
        lba: i32,
        sector_count: u32,
        options: CddaReadOptions,
    ) -> Result<CddaReadResult, TransportError> {
        self.inner.read_cd(lba, sector_count, options)
    }

    fn set_cd_speed_kbps(&mut self, read_kbps: u16) -> Result<(), TransportError> {
        self.inner.set_cd_speed_kbps(read_kbps)
    }

    fn seek_lba(&mut self, lba: u32) -> Result<(), TransportError> {
        self.inner.seek_lba(lba)
    }
}

/// Resolves a `.cue` path from either a direct `.cue` file or a directory containing a `.cue` file.
#[must_use]
pub fn resolve_cue_file(path: &Path) -> Option<PathBuf> {
    if path.is_file()
        && path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("cue"))
    {
        return Some(path.to_path_buf());
    }
    if path.is_dir() {
        let mut candidates: Vec<PathBuf> = fs::read_dir(path)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("cue")))
            .collect();
        candidates.sort();
        return candidates.into_iter().next();
    }
    None
}

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(stripped) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        stripped.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_cue_msf_to_sectors(text: &str) -> Result<u32, CddaError> {
    let parts: Vec<&str> = text.trim().split(':').collect();
    if parts.len() != 3 {
        return Err(CddaError::InvalidFixture(format!(
            "invalid CUE MM:SS:FF timestamp '{text}'"
        )));
    }
    let m: u32 = parts[0]
        .parse()
        .map_err(|_| CddaError::InvalidFixture(format!("invalid minutes in '{text}'")))?;
    let s: u32 = parts[1]
        .parse()
        .map_err(|_| CddaError::InvalidFixture(format!("invalid seconds in '{text}'")))?;
    let f: u32 = parts[2]
        .parse()
        .map_err(|_| CddaError::InvalidFixture(format!("invalid frames in '{text}'")))?;
    Ok((m * 60 + s) * 75 + f)
}

#[allow(clippy::too_many_lines)]
fn parse_bincue(cue_text: &str, base_dir: &Path) -> Result<MockCddaDrive, CddaError> {
    let mut bin_filename: Option<String> = None;
    let mut album_title: Option<String> = None;
    let mut album_performer: Option<String> = None;
    let mut mcn: Option<String> = None;
    let mut raw_tracks: Vec<MockTrackSpec> = Vec::new();

    for raw_line in cue_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("REM ") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("CATALOG ") {
            let trimmed = rest.trim();
            if trimmed.len() == 13 {
                mcn = Some(trimmed.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("FILE ") {
            // FILE "image.bin" BINARY
            if let Some(start_q) = rest.find('"') {
                if let Some(end_q) = rest[start_q + 1..].find('"') {
                    bin_filename = Some(rest[start_q + 1..start_q + 1 + end_q].to_owned());
                }
            } else if let Some(first_tok) = rest.split_whitespace().next() {
                bin_filename = Some(first_tok.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("TRACK ") {
            let mut parts = rest.split_whitespace();
            let num: u8 = parts
                .next()
                .ok_or_else(|| CddaError::InvalidFixture("missing TRACK number".to_owned()))?
                .parse()
                .map_err(|_| CddaError::InvalidFixture(format!("invalid TRACK line '{line}'")))?;
            let kind = parts.next().unwrap_or("");
            if !kind.eq_ignore_ascii_case("AUDIO") {
                continue;
            }
            raw_tracks.push(MockTrackSpec {
                number: num,
                index00_lba: None,
                index01_lba: 0,
                end_lba: 0,
                pre_emphasis_toc: false,
                pre_emphasis_subchannel: false,
                digital_copy_permitted: false,
                title: None,
                performer: None,
                songwriter: None,
                composer: None,
                isrc: None,
            });
        } else if let Some(rest) = line.strip_prefix("TITLE ") {
            let val = unquote(rest);
            if let Some(t) = raw_tracks.last_mut() {
                t.title = Some(val);
            } else {
                album_title = Some(val);
            }
        } else if let Some(rest) = line.strip_prefix("PERFORMER ") {
            let val = unquote(rest);
            if let Some(t) = raw_tracks.last_mut() {
                t.performer = Some(val);
            } else {
                album_performer = Some(val);
            }
        } else if let Some(rest) = line.strip_prefix("ISRC ") {
            if let Some(t) = raw_tracks.last_mut() {
                t.isrc = Some(rest.trim().to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("FLAGS ") {
            if let Some(t) = raw_tracks.last_mut() {
                for flag in rest.split_whitespace() {
                    if flag.eq_ignore_ascii_case("PRE") {
                        t.pre_emphasis_toc = true;
                        t.pre_emphasis_subchannel = true;
                    } else if flag.eq_ignore_ascii_case("DCP") {
                        t.digital_copy_permitted = true;
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("INDEX ") {
            if let Some(t) = raw_tracks.last_mut() {
                let mut parts = rest.split_whitespace();
                let idx_no: u8 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| CddaError::InvalidFixture(format!("invalid INDEX '{line}'")))?;
                let msf_str = parts.next().ok_or_else(|| {
                    CddaError::InvalidFixture(format!("missing INDEX time '{line}'"))
                })?;
                let lba = parse_cue_msf_to_sectors(msf_str)?;
                if idx_no == 0 {
                    t.index00_lba = Some(lba);
                } else if idx_no == 1 {
                    t.index01_lba = lba;
                }
            }
        }
    }

    let bin_name = bin_filename.ok_or_else(|| {
        CddaError::InvalidFixture("CUE sheet is missing a FILE directive".to_owned())
    })?;
    if raw_tracks.is_empty() {
        return Err(CddaError::NoAudioTracks);
    }

    let bin_path = base_dir.join(&bin_name);
    let mut bin_file = File::open(&bin_path).map_err(|err| {
        CddaError::InvalidFixture(format!(
            "could not open BIN image {}: {err}",
            bin_path.display()
        ))
    })?;
    let bin_len = bin_file.seek(SeekFrom::End(0))?;
    bin_file.seek(SeekFrom::Start(0))?;
    let mut disc_audio = Vec::with_capacity(usize::try_from(bin_len).unwrap_or(0));
    bin_file.read_to_end(&mut disc_audio)?;
    // Pad partial final sector to exact 2352-byte boundary if needed.
    let rem = disc_audio.len() % CDDA_SECTOR_BYTES;
    if rem != 0 {
        disc_audio.resize(disc_audio.len() + (CDDA_SECTOR_BYTES - rem), 0);
    }
    let audio_leadout_lba = u32::try_from(disc_audio.len() / CDDA_SECTOR_BYTES).unwrap_or(0);
    if audio_leadout_lba == 0 {
        return Err(CddaError::InvalidFixture(
            "BIN image contains zero CD-DA sectors".to_owned(),
        ));
    }

    for i in 0..raw_tracks.len() {
        let next_start = raw_tracks
            .get(i + 1)
            .map_or(audio_leadout_lba, |next| next.index01_lba);
        raw_tracks[i].end_lba = next_start;
    }

    let mut cd_text = CdTextMetadata {
        album_title,
        album_performer,
        upc_ean: mcn.clone(),
        ..CdTextMetadata::default()
    };
    for t in &raw_tracks {
        if let Some(title) = &t.title {
            cd_text.track_titles.insert(t.number, title.clone());
        }
        if let Some(perf) = &t.performer {
            cd_text.track_performers.insert(t.number, perf.clone());
        }
        if let Some(isrc) = &t.isrc {
            cd_text.track_isrcs.insert(t.number, isrc.clone());
        }
    }

    Ok(MockCddaDrive {
        drive_identity: format!("BIN+CUE Fixture ({bin_name})"),
        disc_audio,
        tracks: raw_tracks,
        audio_leadout_lba,
        cd_extra_data_sectors: None,
        cd_text,
        mcn,
        simulated_offset_samples: 0,
        allow_leadin_overread: false,
        allow_leadout_overread: false,
        leadin_audio: Vec::new(),
        leadout_audio: Vec::new(),
        simulate_audio_cache: false,
        faults: BTreeMap::new(),
        q_overrides: BTreeMap::new(),
        speed_history_kbps: Vec::new(),
        seek_history_lba: Vec::new(),
        read_cd_calls: 0,
        cached_sectors: BTreeMap::new(),
        last_head_lba: None,
    })
}
