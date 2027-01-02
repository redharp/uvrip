//! Scarlet Book TOC inspection, multi-threaded DST frame decompression
//! (`std::thread::scope`), and atomic `.dsf`/`.dff`/`.flac`/`.wav`/`.iso`
//! archival SACD extraction with DR14 + EBU R128 loudness reporting.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use scarletbook::audio::{
    FrameContent, TrackFrame, FRAME_BYTES_PER_CHANNEL, INVALID_FILL, MISSING_FILL,
};
use scarletbook::toc::{Area, LoudspeakerLayout, Toc};
use scarletbook::{Disc, DstDecoder, SectorFormat, Slot};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uvrip_audio_dsp::dsd::{
    append_dsf_id3v2, DsdBitOrder, DsdCutoffKhz, DsdDecimatorConfig, DsdGainMode, DsdPcmRate,
    DsdToPcm24Pipeline, DsdToPcmDecimator, Id3v2Version, DSD64_SAMPLE_RATE_HZ,
};
use uvrip_audio_dsp::flac::FlacWriter;
use uvrip_audio_dsp::loudness::{album_dr_score, format_dr_report, Dr14Meter, LoudnessMeter};
use uvrip_audio_dsp::wav::WavWriter;
use uvrip_audio_dsp::{AlbumDrEntry, Dr14Result, LoudnessResult, PcmFormat, TrackTags};

use crate::error::SacdError;
use crate::network::{MAX_NETWORK_READ_SECTORS, SACD_SECTOR_SIZE};
use crate::reader::{SacdReadSeek, SacdSectorFormat, SacdSectorSource};

/// Sony DSF planar block size per channel in bytes.
const DSF_BLOCK_BYTES: usize = 4096;

/// Size of the Sony DSF header (`DSD ` 28 B + `fmt ` 52 B + `data` 12 B).
const DSF_HEADER_BYTES: u64 = 92;

/// Worker thread stack size (4 MiB) for parallel DST decompression, ensuring safe
/// headroom even in unoptimized debug builds on AVX2 CPUs.
const DST_WORKER_STACK_BYTES: usize = 4 * 1024 * 1024;

/// Maximum worker threads spawned for parallel DST frame batches.
const MAX_DST_WORKERS: usize = 16;

/// Buffering size for staged file I/O and SHA-256 hashing.
const IO_BUF_BYTES: usize = 256 * 1024;

/// Selected Scarlet Book audio area (`stereo` or `multichannel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SacdAreaSlot {
    #[default]
    Stereo,
    Multichannel,
}

impl SacdAreaSlot {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stereo => "stereo",
            Self::Multichannel => "multichannel",
        }
    }

    #[must_use]
    const fn to_scarletbook_slot(self) -> Slot {
        match self {
            Self::Stereo => Slot::TwoChannel,
            Self::Multichannel => Slot::Multichannel,
        }
    }

    #[must_use]
    const fn from_scarletbook_slot(slot: Slot) -> Self {
        match slot {
            Slot::TwoChannel => Self::Stereo,
            Slot::Multichannel => Self::Multichannel,
        }
    }
}

impl fmt::Display for SacdAreaSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SacdAreaSlot {
    type Err = SacdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stereo" | "2ch" | "twoch" => Ok(Self::Stereo),
            "multichannel" | "mch" | "mulch" | "surround" => Ok(Self::Multichannel),
            _ => Err(SacdError::InvalidArgument(format!(
                "invalid --sacd-area value '{s}' (expected stereo or multichannel)"
            ))),
        }
    }
}

/// Output format for SACD extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SacdOutputFormat {
    /// Sony DSF (4096-byte planar LSB-first blocks + trailing `ID3v2` with DR14/`ReplayGain`).
    #[default]
    Dsf,
    /// Philips DSDIFF (`FRM8`/`DSD ` or DST passthrough `DST `).
    Dff,
    /// Lossless 24-bit PCM FLAC via clean-room DSD64 FIR decimator + Vorbis Comments.
    Flac,
    /// Uncompressed 24-bit PCM WAV (`WAVEFORMATEXTENSIBLE`) + LIST/INFO.
    Wav,
    /// Verbatim 1:1 2048-byte decrypted Scarlet Book archival `.iso` dump.
    Iso,
}

impl SacdOutputFormat {
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Dsf => "dsf",
            Self::Dff => "dff",
            Self::Flac => "flac",
            Self::Wav => "wav",
            Self::Iso => "iso",
        }
    }
}

/// Scarlet Book area frame coding declared in the Area TOC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SacdFrameFormat {
    Dsd3In14,
    Dsd3In16,
    Dst,
    Unknown(u8),
}

impl SacdFrameFormat {
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code & 0x0F {
            0 => Self::Dsd3In14,
            2 => Self::Dsd3In16,
            3 => Self::Dst,
            other => Self::Unknown(other),
        }
    }

    #[must_use]
    pub const fn codec_label(self) -> &'static str {
        match self {
            Self::Dst => "DST64",
            Self::Dsd3In14 | Self::Dsd3In16 | Self::Unknown(_) => "DSD64",
        }
    }
}

/// One language channel parsed from Master Text sectors (`LSN 511..=518`, up to 8 channels).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasterTextChannel {
    pub language: String,
    pub album_title: Option<String>,
    pub album_artist: Option<String>,
    pub disc_title: Option<String>,
    pub disc_artist: Option<String>,
    pub publisher: Option<String>,
    pub copyright: Option<String>,
}

/// Parsed metadata for one track inside a Scarlet Book audio area.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SacdTrackInfo {
    pub number: u8,
    pub start_lsn: u32,
    pub length_sectors: u32,
    pub start_frame: u32,
    pub duration_frames: u32,
    pub start_ns: u64,
    pub duration_ns: u64,
    pub title: Option<String>,
    pub performer: Option<String>,
    pub composer: Option<String>,
    pub isrc: Option<String>,
}

/// Parsed metadata for one Scarlet Book audio area (`TWOCHTOC` or `MULCHTOC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SacdAreaInfo {
    pub slot: SacdAreaSlot,
    pub signature: String,
    pub channels: u8,
    pub channel_layout: String,
    pub wav_channel_mask: Option<u32>,
    pub frame_format: SacdFrameFormat,
    pub playtime_frames: u32,
    pub duration_ns: u64,
    pub audio_start_lsn: u32,
    pub audio_end_lsn: u32,
    pub language: String,
    pub description: Option<String>,
    pub tracks: Vec<SacdTrackInfo>,
}

/// Complete Scarlet Book disc metadata returned by [`inspect_sacd_source`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SacdDiscInfo {
    pub source_label: String,
    pub sector_format: String,
    pub total_sectors: u64,
    pub master_toc_lsn: u32,
    pub hybrid: bool,
    pub album_set_size: u16,
    pub album_sequence_number: u16,
    pub album_catalog_number: Option<String>,
    pub disc_catalog_number: Option<String>,
    pub release_date: Option<String>,
    pub album_title: Option<String>,
    pub album_artist: Option<String>,
    pub text_channels: Vec<MasterTextChannel>,
    pub areas: Vec<SacdAreaInfo>,
}

impl SacdDiscInfo {
    /// Returns the preferred catalog number (album catalog number falling back to disc catalog).
    #[must_use]
    pub fn catalog_number(&self) -> Option<&str> {
        self.album_catalog_number
            .as_deref()
            .or(self.disc_catalog_number.as_deref())
    }

    /// Returns the parsed area matching `slot`, if present on this disc.
    #[must_use]
    pub fn area(&self, slot: SacdAreaSlot) -> Option<&SacdAreaInfo> {
        self.areas.iter().find(|a| a.slot == slot)
    }
}

/// Options controlling [`extract_sacd`].
#[derive(Debug, Clone)]
pub struct SacdExtractOptions {
    pub area: SacdAreaSlot,
    pub format: SacdOutputFormat,
    pub pcm_rate: DsdPcmRate,
    pub dsd_cutoff: DsdCutoffKhz,
    pub dsd_gain: DsdGainMode,
    pub id3_version: Id3v2Version,
    pub album_override: Option<String>,
    pub artist_override: Option<String>,
    pub write_dr_report: bool,
}

impl Default for SacdExtractOptions {
    fn default() -> Self {
        Self {
            area: SacdAreaSlot::Stereo,
            format: SacdOutputFormat::Dsf,
            pcm_rate: DsdPcmRate::Rate88200,
            dsd_cutoff: DsdCutoffKhz::Khz30,
            dsd_gain: DsdGainMode::default(),
            id3_version: Id3v2Version::V24,
            album_override: None,
            artist_override: None,
            write_dr_report: true,
        }
    }
}

/// One extracted SACD track file or archival `.iso` image.
#[derive(Debug, Clone)]
pub struct SacdExtractedFile {
    pub track_number: u32,
    pub title: String,
    pub path: PathBuf,
    pub codec: String,
    pub bytes_written: u64,
    pub duration_ns: u64,
    pub sha256: String,
    pub dr14: Option<Dr14Result>,
    pub loudness: Option<LoudnessResult>,
}

/// Summary returned when [`extract_sacd`] completes.
#[derive(Debug, Clone)]
pub struct SacdExtractSummary {
    pub disc: SacdDiscInfo,
    pub output_dir: PathBuf,
    pub files: Vec<SacdExtractedFile>,
    pub dr_report_path: Option<PathBuf>,
    pub album_dr_score: Option<u8>,
    pub invalid_dst_frames: usize,
    pub missing_frames: usize,
}

/// Removes C0/DEL/C1 control characters from Scarlet Book TOC text fields and trims whitespace.
fn sanitize_sacd_text(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Converts Scarlet Book 75-fps frames to nanoseconds.
#[must_use]
pub const fn sacd_frames_to_ns(frames: u32) -> u64 {
    ((frames as u128) * 1_000_000_000u128 / 75u128) as u64
}

fn channel_layout_and_mask(area: &Area) -> (String, Option<u32>) {
    match area.loudspeaker_layout() {
        LoudspeakerLayout::Stereo => ("2.0".to_owned(), Some(0x0003)),
        LoudspeakerLayout::ThreeTwo => ("5.0".to_owned(), Some(0x0037)),
        LoudspeakerLayout::FivePointOne => ("5.1".to_owned(), Some(0x003F)),
        _ => {
            let mask = match area.channel_count {
                1 => Some(0x0004),
                2 => Some(0x0003),
                3 => Some(0x0007),
                4 => Some(0x0033),
                5 => Some(0x0037),
                6 => Some(0x003F),
                _ => None,
            };
            let label = match area.channel_count {
                1 => "1.0".to_owned(),
                2 => "2.0".to_owned(),
                6 => "5.1".to_owned(),
                n => format!("{n}ch"),
            };
            (label, mask)
        }
    }
}

fn dsf_channel_type(area: &Area) -> Result<u32, SacdError> {
    match area.loudspeaker_layout() {
        LoudspeakerLayout::Stereo => Ok(2),
        LoudspeakerLayout::ThreeTwo => Ok(6),
        LoudspeakerLayout::FivePointOne => Ok(7),
        _ => match area.channel_count {
            1 => Ok(1),
            2 => Ok(2),
            3 => Ok(3),
            4 => Ok(4),
            5 => Ok(6),
            6 => Ok(7),
            n => Err(SacdError::Scarletbook(format!(
                "unsupported DSF channel count {n}"
            ))),
        },
    }
}

fn dsdiff_channel_ids_and_lsco(area: &Area) -> (Vec<[u8; 4]>, u16) {
    match area.loudspeaker_layout() {
        LoudspeakerLayout::Stereo => (vec![*b"SLFT", *b"SRGT"], 0),
        LoudspeakerLayout::ThreeTwo => (vec![*b"MLFT", *b"MRGT", *b"C   ", *b"LS  ", *b"RS  "], 3),
        LoudspeakerLayout::FivePointOne => (
            vec![*b"MLFT", *b"MRGT", *b"C   ", *b"LFE ", *b"LS  ", *b"RS  "],
            4,
        ),
        _ => {
            let ids = (0..u16::from(area.channel_count))
                .map(|n| [b'C', b'0', b'0', b'0' + (n % 10) as u8])
                .collect();
            (ids, 65_535)
        }
    }
}

fn decode_sacd_text_zstr(sector: &[u8], offset: usize, charset_code: u8) -> Option<String> {
    if offset == 0 || offset >= sector.len() {
        return None;
    }
    let slice = &sector[offset..];

    // Support UTF-16 / UCS-2 BOM-prefixed strings (double-NUL terminated) if present.
    if slice.starts_with(&[0xFE, 0xFF]) || slice.starts_with(&[0xFF, 0xFE]) {
        let be = slice[0] == 0xFE;
        let units: Vec<u16> = slice[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| {
                if be {
                    u16::from_be_bytes(pair)
                } else {
                    u16::from_le_bytes(pair)
                }
            })
            .take_while(|&u| u != 0)
            .collect();
        let raw: String = char::decode_utf16(units)
            .map(|res| res.unwrap_or('\u{FFFD}'))
            .collect();
        return sanitize_sacd_text(&raw);
    }

    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let bytes = &slice[..end];
    if bytes.is_empty() {
        return None;
    }

    let cs = scarletbook::text::Charset::from_code(charset_code);
    let raw = match cs {
        scarletbook::text::Charset::Latin1 => match std::str::from_utf8(bytes) {
            Ok(utf8) => utf8.to_owned(),
            Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
        },
        _ => scarletbook::text::decode(bytes, cs),
    };
    sanitize_sacd_text(&raw)
}

/// Parses all up-to-8 Master Text language channels from `master_toc_lsn + 1..=8`.
fn parse_master_text_channels<S: SacdSectorSource>(
    source: &mut S,
    master_toc_lsn: u32,
    master: &scarletbook::MasterToc,
) -> Vec<MasterTextChannel> {
    let mut channels = Vec::new();
    let count = usize::from(master.text_channel_count.min(8));

    let lang0 = master
        .locales
        .first()
        .and_then(|l| sanitize_sacd_text(&l.language))
        .unwrap_or_else(|| "und".to_owned());
    let ch0 = MasterTextChannel {
        language: lang0,
        album_title: master
            .text
            .album_title
            .as_deref()
            .and_then(sanitize_sacd_text),
        album_artist: master
            .text
            .album_artist
            .as_deref()
            .and_then(sanitize_sacd_text),
        disc_title: master
            .text
            .disc_title
            .as_deref()
            .and_then(sanitize_sacd_text),
        disc_artist: master
            .text
            .disc_artist
            .as_deref()
            .and_then(sanitize_sacd_text),
        publisher: master
            .text
            .album_publisher
            .as_deref()
            .or(master.text.disc_publisher.as_deref())
            .and_then(sanitize_sacd_text),
        copyright: master
            .text
            .album_copyright
            .as_deref()
            .or(master.text.disc_copyright.as_deref())
            .and_then(sanitize_sacd_text),
    };
    if count > 0 || ch0.album_title.is_some() || ch0.disc_title.is_some() {
        channels.push(ch0);
    }

    for idx in 1..count {
        let sector_lsn = master_toc_lsn.saturating_add(1).saturating_add(idx as u32);
        let Ok(sector) = source.read_sector(sector_lsn) else {
            continue;
        };
        if sector.get(0..8) != Some(b"SACDText".as_slice()) {
            continue;
        }
        let locale = master.locales.get(idx);
        let language = locale
            .and_then(|l| sanitize_sacd_text(&l.language))
            .unwrap_or_else(|| format!("ch{idx}"));
        let charset = locale.map_or(2, |l| l.charset);
        let off = |field_idx: usize| -> usize {
            let at = 16 + field_idx * 2;
            usize::from(u16::from_be_bytes([sector[at], sector[at + 1]]))
        };
        channels.push(MasterTextChannel {
            language,
            album_title: decode_sacd_text_zstr(&sector, off(0), charset),
            album_artist: decode_sacd_text_zstr(&sector, off(1), charset),
            publisher: decode_sacd_text_zstr(&sector, off(2), charset)
                .or_else(|| decode_sacd_text_zstr(&sector, off(10), charset)),
            copyright: decode_sacd_text_zstr(&sector, off(3), charset)
                .or_else(|| decode_sacd_text_zstr(&sector, off(11), charset)),
            disc_title: decode_sacd_text_zstr(&sector, off(8), charset),
            disc_artist: decode_sacd_text_zstr(&sector, off(9), charset),
        });
    }

    channels
}

fn format_sacd_date(date: scarletbook::toc::Date) -> Option<String> {
    if date.year == 0 {
        return None;
    }
    if (1..=12).contains(&date.month) && (1..=31).contains(&date.day) {
        Some(format!(
            "{:04}-{:02}-{:02}",
            date.year, date.month, date.day
        ))
    } else if (1..=12).contains(&date.month) {
        Some(format!("{:04}-{:02}", date.year, date.month))
    } else {
        Some(format!("{:04}", date.year))
    }
}

fn build_disc_info_from_toc<S: SacdSectorSource>(source: &mut S, toc: &Toc) -> SacdDiscInfo {
    let master = &toc.master;

    let areas: Vec<SacdAreaInfo> = toc
        .areas
        .iter()
        .map(|area| {
            let (channel_layout, wav_channel_mask) = channel_layout_and_mask(area);
            let language = area
                .locales
                .first()
                .and_then(|l| sanitize_sacd_text(&l.language))
                .unwrap_or_default();
            let tracks = area
                .tracks
                .iter()
                .map(|tr| SacdTrackInfo {
                    number: tr.number,
                    start_lsn: tr.start_lsn,
                    length_sectors: tr.length_sectors,
                    start_frame: tr.start_frame,
                    duration_frames: tr.duration_frames,
                    start_ns: sacd_frames_to_ns(tr.start_frame),
                    duration_ns: sacd_frames_to_ns(tr.duration_frames),
                    title: tr.text.title.as_deref().and_then(sanitize_sacd_text),
                    performer: tr.text.performer.as_deref().and_then(sanitize_sacd_text),
                    composer: tr.text.composer.as_deref().and_then(sanitize_sacd_text),
                    isrc: tr.isrc.as_deref().and_then(sanitize_sacd_text),
                })
                .collect();
            let playtime_frames = area.playtime_frames();
            SacdAreaInfo {
                slot: SacdAreaSlot::from_scarletbook_slot(area.slot),
                signature: area.kind.signature().to_owned(),
                channels: area.channel_count,
                channel_layout,
                wav_channel_mask,
                frame_format: SacdFrameFormat::from_code(area.frame_format),
                playtime_frames,
                duration_ns: sacd_frames_to_ns(playtime_frames),
                audio_start_lsn: area.audio_start_lsn,
                audio_end_lsn: area.audio_end_lsn,
                language,
                description: area
                    .text
                    .description
                    .as_deref()
                    .and_then(sanitize_sacd_text),
                tracks,
            }
        })
        .collect();

    let text_channels = parse_master_text_channels(source, toc.master_toc_lsn, master);
    let album_title = text_channels
        .iter()
        .find_map(|c| c.album_title.clone().or_else(|| c.disc_title.clone()));
    let album_artist = text_channels
        .iter()
        .find_map(|c| c.album_artist.clone().or_else(|| c.disc_artist.clone()));

    SacdDiscInfo {
        source_label: source.source_label(),
        sector_format: match source.sector_format() {
            SacdSectorFormat::Plain2048 => "2048-byte logical".to_owned(),
            SacdSectorFormat::Raw2064 => "2064-byte raw".to_owned(),
        },
        total_sectors: source.total_sectors(),
        master_toc_lsn: toc.master_toc_lsn,
        hybrid: master.hybrid(),
        album_set_size: master.album_set_size,
        album_sequence_number: master.album_sequence_number,
        album_catalog_number: sanitize_sacd_text(&master.album_catalog_number),
        disc_catalog_number: sanitize_sacd_text(&master.disc_catalog_number),
        release_date: format_sacd_date(master.date),
        album_title,
        album_artist,
        text_channels,
        areas,
    }
}

/// Inspects an SACD source's Master TOC, Master Text (up to 8 language channels),
/// and Stereo / Multichannel Area TOCs without reading audio sectors.
pub fn inspect_sacd_source<S: SacdSectorSource>(source: &mut S) -> Result<SacdDiscInfo, SacdError> {
    let disc = Disc::options()
        .with_format(SectorFormat::Plain)
        .open(SacdReadSeek::new(&mut *source))?;
    let toc = disc.toc().clone();
    drop(disc);
    Ok(build_disc_info_from_toc(source, &toc))
}

/// Drop guard removing an uncommitted `.partial` staging file on error or cancellation.
struct PartialFileGuard {
    path: PathBuf,
    armed: bool,
}

impl PartialFileGuard {
    fn new(dest: &Path) -> Self {
        let mut raw = OsString::from(dest.as_os_str());
        raw.push(".partial");
        Self {
            path: PathBuf::from(raw),
            armed: true,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn commit(mut self, dest: &Path) -> Result<(), SacdError> {
        ensure_output_absent(dest)?;
        match fs::hard_link(&self.path, dest) {
            Ok(()) => {
                let _ = fs::remove_file(&self.path);
                self.armed = false;
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                Err(SacdError::OutputExists(dest.to_path_buf()))
            }
            Err(_) => {
                ensure_output_absent(dest)?;
                fs::rename(&self.path, dest)?;
                self.armed = false;
                Ok(())
            }
        }
    }
}

impl Drop for PartialFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn ensure_output_absent(path: &Path) -> Result<(), SacdError> {
    if path.exists() {
        return Err(SacdError::OutputExists(path.to_path_buf()));
    }
    Ok(())
}

fn sanitize_filename_component(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch.is_control()
            || ch.is_whitespace()
            || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    let trimmed = out.trim().trim_matches('.');
    let truncated: String = trimmed.chars().take(80).collect();
    let final_str = truncated.trim();
    if final_str.is_empty() {
        fallback.to_owned()
    } else {
        final_str.to_owned()
    }
}

fn build_track_filename(track_num: u8, title: &str, ext: &str) -> String {
    let safe = sanitize_filename_component(title, &format!("Track {track_num:02}"));
    format!("{track_num:02} - {safe}.{ext}")
}

fn hash_file_sha256(path: &Path) -> Result<(u64, String), SacdError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Fast DSD64 -> 88.2 kHz PCM analysis tap computing TT-DR (DR14) and EBU R128 / `ReplayGain`
/// during native `.dsf` and `.dff` extraction.
struct DsdAnalysisTap {
    decimator: DsdToPcmDecimator,
    dr14: Dr14Meter,
    loudness: LoudnessMeter,
    scratch_f64: Vec<f64>,
    scratch_pcm24: Vec<u8>,
    dither: uvrip_audio_dsp::dsd::TpdfDither,
}

impl DsdAnalysisTap {
    fn new(channels: u8, channel_mask: Option<u32>) -> Result<Self, SacdError> {
        let decimator = DsdToPcmDecimator::new(
            usize::from(channels),
            DsdDecimatorConfig {
                output_rate: DsdPcmRate::Rate88200,
                cutoff: DsdCutoffKhz::Khz30,
                bit_order: DsdBitOrder::MsbFirst,
                gain_mode: DsdGainMode::PlusSixDb,
            },
        )?;
        let dr14 = Dr14Meter::new(88_200, channels);
        let loudness = LoudnessMeter::with_channel_mask(88_200, channels, channel_mask)?;
        Ok(Self {
            decimator,
            dr14,
            loudness,
            scratch_f64: Vec::new(),
            scratch_pcm24: Vec::new(),
            dither: uvrip_audio_dsp::dsd::TpdfDither::default(),
        })
    }

    fn feed_msb_interleaved(&mut self, interleaved_dsd: &[u8]) -> Result<(), SacdError> {
        self.scratch_f64.clear();
        self.decimator
            .process_interleaved_to_f64(interleaved_dsd, &mut self.scratch_f64)?;
        self.feed_meters()
    }

    fn finish(mut self) -> Result<(Option<Dr14Result>, Option<LoudnessResult>), SacdError> {
        self.scratch_f64.clear();
        self.decimator.flush_to_f64(&mut self.scratch_f64);
        self.feed_meters()?;
        let dr14 = self.dr14.finish();
        let loudness = self.loudness.finish().ok();
        Ok((dr14, loudness))
    }

    fn feed_meters(&mut self) -> Result<(), SacdError> {
        if self.scratch_f64.is_empty() {
            return Ok(());
        }
        let gain = DsdGainMode::PlusSixDb.resolve_linear_gain(0.0);
        self.scratch_pcm24.clear();
        uvrip_audio_dsp::dsd::quantize_f64_to_pcm24_le(
            &self.scratch_f64,
            gain,
            &mut self.dither,
            &mut self.scratch_pcm24,
        );
        self.dr14.feed_pcm_le(24, &self.scratch_pcm24)?;
        self.loudness.feed_pcm_le(24, &self.scratch_pcm24)?;
        Ok(())
    }
}

/// Decoded batch result preserving timeline order.
struct DecodedBatch {
    frames: Vec<Vec<u8>>,
    invalid_dst: usize,
    missing: usize,
}

/// Decodes a batch of Scarlet Book `TrackFrame`s into plain interleaved MSB-first DSD,
/// parallelizing independent DST frames across CPU cores using `std::thread::scope`
/// with 4 MiB worker stacks and persistent `DstDecoder` tables (zero extra crates).
fn decode_frame_batch(
    raw_frames: &[TrackFrame],
    channels: u8,
    decoders: &mut [DstDecoder],
) -> Result<DecodedBatch, SacdError> {
    let frame_bytes = usize::from(channels) * FRAME_BYTES_PER_CHANNEL;
    let dst_indices: Vec<usize> = raw_frames
        .iter()
        .enumerate()
        .filter_map(|(idx, f)| matches!(f.content, FrameContent::Dst(_)).then_some(idx))
        .collect();

    let mut out_frames: Vec<Vec<u8>> = Vec::with_capacity(raw_frames.len());
    let mut missing = 0usize;
    for frame in raw_frames {
        match &frame.content {
            FrameContent::Dsd(bytes) => out_frames.push(bytes.clone()),
            FrameContent::Missing => {
                missing += 1;
                out_frames.push(vec![MISSING_FILL; frame_bytes]);
            }
            FrameContent::Dst(_) => out_frames.push(Vec::new()),
        }
    }

    if dst_indices.is_empty() {
        return Ok(DecodedBatch {
            frames: out_frames,
            invalid_dst: 0,
            missing,
        });
    }

    let worker_count = decoders.len().min(dst_indices.len()).max(1);
    let chunk_size = dst_indices.len().div_ceil(worker_count);
    let mut invalid_dst = 0usize;

    let decoded_parts: Vec<Vec<(usize, Vec<u8>, bool)>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for (decoder, idx_chunk) in decoders
            .iter_mut()
            .take(worker_count)
            .zip(dst_indices.chunks(chunk_size))
        {
            let handle = thread::Builder::new()
                .name("uvrip-dst-worker".to_owned())
                .stack_size(DST_WORKER_STACK_BYTES)
                .spawn_scoped(scope, move || {
                    let mut local = Vec::with_capacity(idx_chunk.len());
                    for &idx in idx_chunk {
                        if let FrameContent::Dst(dst_bytes) = &raw_frames[idx].content {
                            let mut buf = vec![0u8; frame_bytes];
                            let is_invalid =
                                if decoder.decode(dst_bytes, channels, &mut buf).is_ok() {
                                    false
                                } else {
                                    buf.fill(INVALID_FILL);
                                    true
                                };
                            local.push((idx, buf, is_invalid));
                        }
                    }
                    local
                })
                .map_err(|err| {
                    SacdError::Io(io::Error::other(format!(
                        "failed to spawn DST decoder worker thread: {err}"
                    )))
                })?;
            handles.push(handle);
        }

        let mut parts = Vec::with_capacity(handles.len());
        for handle in handles {
            let part = handle.join().map_err(|_| {
                SacdError::Scarletbook("DST decoder worker thread panicked".to_owned())
            })?;
            parts.push(part);
        }
        Ok::<_, SacdError>(parts)
    })?;

    for part in decoded_parts {
        for (idx, buf, is_invalid) in part {
            out_frames[idx] = buf;
            if is_invalid {
                invalid_dst += 1;
            }
        }
    }

    Ok(DecodedBatch {
        frames: out_frames,
        invalid_dst,
        missing,
    })
}

fn build_track_tags(
    disc: &SacdDiscInfo,
    track: &SacdTrackInfo,
    track_total: u32,
    options: &SacdExtractOptions,
) -> TrackTags {
    let album = options
        .album_override
        .clone()
        .or_else(|| disc.album_title.clone());
    let album_artist = options
        .artist_override
        .clone()
        .or_else(|| disc.album_artist.clone());
    let artist = options
        .artist_override
        .clone()
        .or_else(|| track.performer.clone())
        .or_else(|| album_artist.clone());
    let title = track
        .title
        .clone()
        .unwrap_or_else(|| format!("Track {:02}", track.number));

    let mut tags = TrackTags {
        title: Some(title),
        album,
        artist,
        album_artist,
        track_number: Some(u32::from(track.number)),
        track_total: Some(track_total),
        disc_number: (disc.album_sequence_number > 0)
            .then_some(u32::from(disc.album_sequence_number)),
        date: disc.release_date.clone(),
        isrc: track.isrc.clone(),
        ..TrackTags::default()
    };
    if disc.album_set_size > 1 {
        tags.extra
            .insert("DISCTOTAL".to_owned(), disc.album_set_size.to_string());
    }
    if let Some(cat) = disc.catalog_number() {
        tags.extra
            .insert("CATALOGNUMBER".to_owned(), cat.to_owned());
    }
    tags
}

/// Extracts an SACD source into `output_dir` in the requested format (`.dsf`, `.dff`,
/// `.flac`, `.wav`, or verbatim 2048-byte `.iso`), writing `dr.txt` when applicable.
#[allow(clippy::too_many_lines)]
pub fn extract_sacd<S, F>(
    source: &mut S,
    output_dir: &Path,
    options: &SacdExtractOptions,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<SacdExtractSummary, SacdError>
where
    S: SacdSectorSource,
    F: FnMut(u64, u64, &str) -> Result<(), SacdError>,
{
    if cancel.load(Ordering::SeqCst) {
        return Err(SacdError::Cancelled);
    }

    let disc_info = inspect_sacd_source(source)?;
    fs::create_dir_all(output_dir)?;

    if options.format == SacdOutputFormat::Iso {
        return extract_verbatim_iso(source, disc_info, output_dir, options, cancel, on_progress);
    }

    let area_info = disc_info
        .area(options.area)
        .ok_or_else(|| {
            SacdError::InvalidArgument(format!(
                "SACD source has no {} area (available: {})",
                options.area,
                disc_info
                    .areas
                    .iter()
                    .map(|a| a.slot.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?
        .clone();

    if area_info.tracks.is_empty() {
        return Err(SacdError::Scarletbook(format!(
            "SACD {} area contains no tracks",
            options.area
        )));
    }

    // Fail fast before any audio decoding if any planned output file already exists.
    let planned_tracks: Vec<(String, PathBuf)> = area_info
        .tracks
        .iter()
        .map(|tr| {
            let title = tr
                .title
                .clone()
                .unwrap_or_else(|| format!("Track {:02}", tr.number));
            let filename = build_track_filename(tr.number, &title, options.format.extension());
            (title, output_dir.join(filename))
        })
        .collect();
    for (_, dest) in &planned_tracks {
        ensure_output_absent(dest)?;
    }
    let dr_report_dest = output_dir.join("dr.txt");
    if options.write_dr_report {
        ensure_output_absent(&dr_report_dest)?;
    }

    let total_frames: u64 = area_info
        .tracks
        .iter()
        .map(|t| u64::from(t.duration_frames))
        .sum::<u64>()
        .max(1);
    on_progress(0, total_frames, "Opening Scarlet Book audio area")?;

    let mut sb_disc = Disc::options()
        .with_format(SectorFormat::Plain)
        .open(SacdReadSeek::new(&mut *source))?;
    let sb_slot = options.area.to_scarletbook_slot();
    let sb_area = sb_disc
        .toc()
        .area(sb_slot)
        .ok_or_else(|| SacdError::Scarletbook("selected area missing from TOC".to_owned()))?
        .clone();

    let worker_count = thread::available_parallelism()
        .map_or(1, usize::from)
        .clamp(1, MAX_DST_WORKERS);
    let batch_size = (worker_count * 4).clamp(8, 64);
    let mut decoders: Vec<DstDecoder> = (0..worker_count).map(|_| DstDecoder::new()).collect();

    let mut cursor: Option<scarletbook::TrackCursor> = None;
    let mut extracted_files = Vec::with_capacity(area_info.tracks.len());
    let mut frames_done = 0u64;
    let mut total_invalid_dst = 0usize;
    let mut total_missing = 0usize;
    let track_total = area_info.tracks.len() as u32;

    for (idx, tr) in area_info.tracks.iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            return Err(SacdError::Cancelled);
        }
        let (ref title, ref dest_path) = planned_tracks[idx];
        let start = tr.start_frame;
        let end = tr.start_frame.saturating_add(tr.duration_frames);
        if end <= start {
            continue;
        }

        let phase = format!(
            "Extracting track {}/{}: {title}",
            tr.number,
            area_info.tracks.len()
        );
        on_progress(frames_done, total_frames, &phase)?;

        let track_cursor = match cursor.take() {
            Some(prev) => sb_disc.continue_range_frames(prev, sb_slot, start, end)?,
            None => sb_disc.frames_cursor(
                sb_slot,
                scarletbook::FrameSpan::Range(start, end),
                scarletbook::CursorOptions::new(),
            )?,
        };

        let tags = build_track_tags(&disc_info, tr, track_total, options);
        let mut ctx = TrackExtractContext {
            sb_disc: &mut sb_disc,
            sb_area: &sb_area,
            area_info: &area_info,
            track: tr,
            title,
            dest_path,
            tags,
            options,
            decoders: &mut decoders,
            batch_size,
            cancel,
            frames_done: &mut frames_done,
            total_frames,
            phase: &phase,
            on_progress: &mut on_progress,
        };

        let (next_cursor, file_info, inv, miss) = match options.format {
            SacdOutputFormat::Dsf => extract_track_dsf(track_cursor, &mut ctx)?,
            SacdOutputFormat::Dff => extract_track_dff(track_cursor, &mut ctx)?,
            SacdOutputFormat::Flac | SacdOutputFormat::Wav => {
                extract_track_pcm(track_cursor, &mut ctx)?
            }
            SacdOutputFormat::Iso => unreachable!("handled above"),
        };
        cursor = Some(next_cursor);
        total_invalid_dst += inv;
        total_missing += miss;
        extracted_files.push(file_info);
    }

    let (album_dr, dr_report_path) = if options.write_dr_report {
        write_sacd_dr_report(&disc_info, &extracted_files, &dr_report_dest, options)?
    } else {
        (None, None)
    };

    on_progress(total_frames, total_frames, "SACD extraction complete")?;

    Ok(SacdExtractSummary {
        disc: disc_info,
        output_dir: output_dir.to_path_buf(),
        files: extracted_files,
        dr_report_path,
        album_dr_score: album_dr,
        invalid_dst_frames: total_invalid_dst,
        missing_frames: total_missing,
    })
}

struct TrackExtractContext<'a, 'src, S: SacdSectorSource, F> {
    sb_disc: &'a mut Disc<SacdReadSeek<&'src mut S>>,
    sb_area: &'a Area,
    area_info: &'a SacdAreaInfo,
    track: &'a SacdTrackInfo,
    title: &'a str,
    dest_path: &'a Path,
    tags: TrackTags,
    options: &'a SacdExtractOptions,
    decoders: &'a mut [DstDecoder],
    batch_size: usize,
    cancel: &'a AtomicBool,
    frames_done: &'a mut u64,
    total_frames: u64,
    phase: &'a str,
    on_progress: &'a mut F,
}

fn read_next_raw_batch<S: SacdSectorSource>(
    iter: &mut scarletbook::TrackFrames<'_, SacdReadSeek<&mut S>>,
    batch_size: usize,
    cancel: &AtomicBool,
) -> Result<Vec<TrackFrame>, SacdError> {
    let mut batch = Vec::with_capacity(batch_size);
    while batch.len() < batch_size {
        if cancel.load(Ordering::SeqCst) {
            return Err(SacdError::Cancelled);
        }
        match iter.next() {
            Some(Ok(frame)) => batch.push(frame),
            Some(Err(err)) => return Err(err.into()),
            None => break,
        }
    }
    Ok(batch)
}

#[allow(clippy::too_many_lines)]
fn extract_track_dsf<S, F>(
    cursor: scarletbook::TrackCursor,
    ctx: &mut TrackExtractContext<'_, '_, S, F>,
) -> Result<(scarletbook::TrackCursor, SacdExtractedFile, usize, usize), SacdError>
where
    S: SacdSectorSource,
    F: FnMut(u64, u64, &str) -> Result<(), SacdError>,
{
    let channels = usize::from(ctx.sb_area.channel_count);
    let channel_type = dsf_channel_type(ctx.sb_area)?;
    let guard = PartialFileGuard::new(ctx.dest_path);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(guard.path())?;
    let mut writer = BufWriter::with_capacity(IO_BUF_BYTES, file);
    // Reserve 92-byte DSF header; finalized once exact frame count is known.
    writer.write_all(&[0u8; DSF_HEADER_BYTES as usize])?;

    let mut tap = DsdAnalysisTap::new(ctx.sb_area.channel_count, ctx.area_info.wav_channel_mask)?;
    let mut blocks: Vec<[u8; DSF_BLOCK_BYTES]> = vec![[0u8; DSF_BLOCK_BYTES]; channels];
    let mut block_pos = 0usize;
    let mut written_blocks = 0u64;
    let mut total_bytes_per_ch = 0u64;
    let mut total_frames_written = 0u32;
    let mut invalid_dst = 0usize;
    let mut missing = 0usize;

    let mut iter = ctx.sb_disc.read_frames(cursor);
    loop {
        let raw_batch = read_next_raw_batch(&mut iter, ctx.batch_size, ctx.cancel)?;
        if raw_batch.is_empty() {
            break;
        }
        let decoded = decode_frame_batch(&raw_batch, ctx.sb_area.channel_count, ctx.decoders)?;
        invalid_dst += decoded.invalid_dst;
        missing += decoded.missing;

        for frame_dsd in &decoded.frames {
            tap.feed_msb_interleaved(frame_dsd)?;
            for sample_slice in frame_dsd.chunks_exact(channels) {
                for (ch, &msb_byte) in sample_slice.iter().enumerate() {
                    blocks[ch][block_pos] = msb_byte.reverse_bits();
                }
                block_pos += 1;
                if block_pos == DSF_BLOCK_BYTES {
                    for ch_block in &blocks {
                        writer.write_all(ch_block)?;
                    }
                    block_pos = 0;
                    written_blocks += 1;
                }
            }
            total_bytes_per_ch += FRAME_BYTES_PER_CHANNEL as u64;
            total_frames_written += 1;
        }

        *ctx.frames_done = ctx.frames_done.saturating_add(raw_batch.len() as u64);
        (ctx.on_progress)(*ctx.frames_done, ctx.total_frames, ctx.phase)?;
    }
    let next_cursor = iter.into_cursor();

    if block_pos > 0 {
        for ch_block in &mut blocks {
            ch_block[block_pos..].fill(0x00);
            writer.write_all(ch_block)?;
        }
        written_blocks += 1;
    }

    let data_payload_bytes = written_blocks * (DSF_BLOCK_BYTES as u64) * (channels as u64);
    let data_end = DSF_HEADER_BYTES + data_payload_bytes;
    let sample_count = total_bytes_per_ch * 8;

    let mut header = Vec::with_capacity(DSF_HEADER_BYTES as usize);
    header.extend_from_slice(b"DSD ");
    header.extend_from_slice(&28u64.to_le_bytes());
    header.extend_from_slice(&data_end.to_le_bytes());
    header.extend_from_slice(&0u64.to_le_bytes()); // metadata_offset updated by append_dsf_id3v2
    header.extend_from_slice(b"fmt ");
    header.extend_from_slice(&52u64.to_le_bytes());
    header.extend_from_slice(&1u32.to_le_bytes()); // format version 1
    header.extend_from_slice(&0u32.to_le_bytes()); // format ID 0 (DSD raw)
    header.extend_from_slice(&channel_type.to_le_bytes());
    header.extend_from_slice(&(channels as u32).to_le_bytes());
    header.extend_from_slice(&DSD64_SAMPLE_RATE_HZ.to_le_bytes());
    header.extend_from_slice(&1u32.to_le_bytes()); // 1 bit/sample LSB-first
    header.extend_from_slice(&sample_count.to_le_bytes());
    header.extend_from_slice(&(DSF_BLOCK_BYTES as u32).to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes()); // reserved
    header.extend_from_slice(b"data");
    header.extend_from_slice(&(data_payload_bytes + 12).to_le_bytes());

    let mut raw_file = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    raw_file.seek(SeekFrom::Start(0))?;
    raw_file.write_all(&header)?;
    raw_file.flush()?;

    let (dr14, loudness) = tap.finish()?;
    let mut tags = ctx.tags.clone();
    if let Some(d) = &dr14 {
        tags.dynamic_range_dr = Some(d.dr_score);
    }
    if let Some(l) = &loudness {
        tags.replaygain_track_gain_db = Some(l.replaygain_db);
        tags.replaygain_track_peak = Some(l.sample_peak);
    }
    let _ = append_dsf_id3v2(&mut raw_file, &tags, ctx.options.id3_version)?;
    raw_file.sync_data().ok();
    drop(raw_file);

    let (bytes_written, sha256) = hash_file_sha256(guard.path())?;
    guard.commit(ctx.dest_path)?;

    Ok((
        next_cursor,
        SacdExtractedFile {
            track_number: u32::from(ctx.track.number),
            title: ctx.title.to_owned(),
            path: ctx.dest_path.to_path_buf(),
            codec: "DSD64".to_owned(),
            bytes_written,
            duration_ns: sacd_frames_to_ns(total_frames_written),
            sha256,
            dr14,
            loudness,
        },
        invalid_dst,
        missing,
    ))
}

fn push_dsdiff_chunk(dst: &mut Vec<u8>, id: [u8; 4], payload: &[u8]) {
    dst.extend_from_slice(&id);
    dst.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    dst.extend_from_slice(payload);
    if !payload.len().is_multiple_of(2) {
        dst.push(0);
    }
}

fn build_dsdiff_prefix(area: &Area, is_dst: bool, tags: &TrackTags) -> Vec<u8> {
    let (chan_ids, lsco) = dsdiff_channel_ids_and_lsco(area);
    let mut out = Vec::new();
    // FVER chunk: DSDIFF version 1.5.0.0
    push_dsdiff_chunk(&mut out, *b"FVER", &0x0105_0000u32.to_be_bytes());

    // PROP chunk
    let mut prop = b"SND ".to_vec();
    push_dsdiff_chunk(&mut prop, *b"FS  ", &DSD64_SAMPLE_RATE_HZ.to_be_bytes());
    let mut chnl = Vec::with_capacity(2 + chan_ids.len() * 4);
    chnl.extend_from_slice(&(chan_ids.len() as u16).to_be_bytes());
    for id in &chan_ids {
        chnl.extend_from_slice(id);
    }
    push_dsdiff_chunk(&mut prop, *b"CHNL", &chnl);
    let mut cmpr = Vec::new();
    if is_dst {
        cmpr.extend_from_slice(b"DST ");
        let name = b"DST Encoded";
        cmpr.push(name.len() as u8);
        cmpr.extend_from_slice(name);
    } else {
        cmpr.extend_from_slice(b"DSD ");
        let name = b"not compressed";
        cmpr.push(name.len() as u8);
        cmpr.extend_from_slice(name);
    }
    push_dsdiff_chunk(&mut prop, *b"CMPR", &cmpr);
    push_dsdiff_chunk(&mut prop, *b"LSCO", &lsco.to_be_bytes());
    push_dsdiff_chunk(&mut out, *b"PROP", &prop);

    // Optional DIIN (DIAR artist + DITI title)
    let mut diin = Vec::new();
    if let Some(artist) = tags.artist.as_deref().filter(|s| !s.trim().is_empty()) {
        let ascii: Vec<u8> = artist
            .bytes()
            .filter(|b| (0x20..=0x7E).contains(b))
            .collect();
        if !ascii.is_empty() {
            let mut payload = Vec::with_capacity(4 + ascii.len());
            payload.extend_from_slice(&(ascii.len() as u32).to_be_bytes());
            payload.extend_from_slice(&ascii);
            push_dsdiff_chunk(&mut diin, *b"DIAR", &payload);
        }
    }
    if let Some(title) = tags.title.as_deref().filter(|s| !s.trim().is_empty()) {
        let ascii: Vec<u8> = title
            .bytes()
            .filter(|b| (0x20..=0x7E).contains(b))
            .collect();
        if !ascii.is_empty() {
            let mut payload = Vec::with_capacity(4 + ascii.len());
            payload.extend_from_slice(&(ascii.len() as u32).to_be_bytes());
            payload.extend_from_slice(&ascii);
            push_dsdiff_chunk(&mut diin, *b"DITI", &payload);
        }
    }
    if !diin.is_empty() {
        push_dsdiff_chunk(&mut out, *b"DIIN", &diin);
    }
    out
}

#[allow(clippy::too_many_lines)]
fn extract_track_dff<S, F>(
    cursor: scarletbook::TrackCursor,
    ctx: &mut TrackExtractContext<'_, '_, S, F>,
) -> Result<(scarletbook::TrackCursor, SacdExtractedFile, usize, usize), SacdError>
where
    S: SacdSectorSource,
    F: FnMut(u64, u64, &str) -> Result<(), SacdError>,
{
    let guard = PartialFileGuard::new(ctx.dest_path);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(guard.path())?;
    let mut writer = BufWriter::with_capacity(IO_BUF_BYTES, file);

    let mut iter = ctx.sb_disc.read_frames(cursor);
    let first_batch = read_next_raw_batch(&mut iter, ctx.batch_size, ctx.cancel)?;
    if first_batch.is_empty() {
        return Err(SacdError::Scarletbook(format!(
            "track {} produced zero audio frames",
            ctx.track.number
        )));
    }
    let use_dst_passthrough = first_batch
        .iter()
        .any(|f| matches!(f.content, FrameContent::Dst(_)));

    let prefix = build_dsdiff_prefix(ctx.sb_area, use_dst_passthrough, &ctx.tags);
    // Write placeholder FRM8 header (16 bytes: "FRM8" + u64 size + "DSD "), then prefix,
    // then placeholder sound chunk header ("DSD " 12 B or "DST " 12 B + "FRTE" 18 B).
    writer.write_all(b"FRM8")?;
    writer.write_all(&0u64.to_be_bytes())?;
    writer.write_all(b"DSD ")?;
    writer.write_all(&prefix)?;

    let sound_chunk_pos = 16u64 + prefix.len() as u64;
    if use_dst_passthrough {
        writer.write_all(b"DST ")?;
        writer.write_all(&0u64.to_be_bytes())?;
        writer.write_all(b"FRTE")?;
        writer.write_all(&6u64.to_be_bytes())?;
        writer.write_all(&0u32.to_be_bytes())?; // frame count placeholder
        writer.write_all(&75u16.to_be_bytes())?; // 75 fps
    } else {
        writer.write_all(b"DSD ")?;
        writer.write_all(&0u64.to_be_bytes())?;
    }

    let mut tap = DsdAnalysisTap::new(ctx.sb_area.channel_count, ctx.area_info.wav_channel_mask)?;
    let mut sound_bytes = 0u64;
    let mut dst_index: Vec<(u64, u32)> = Vec::new();
    let mut total_frames_written = 0u32;
    let mut invalid_dst = 0usize;
    let mut missing = 0usize;

    let mut cur_batch = first_batch;
    loop {
        let decoded = decode_frame_batch(&cur_batch, ctx.sb_area.channel_count, ctx.decoders)?;
        invalid_dst += decoded.invalid_dst;
        missing += decoded.missing;

        for (raw, frame_dsd) in cur_batch.iter().zip(&decoded.frames) {
            tap.feed_msb_interleaved(frame_dsd)?;
            if use_dst_passthrough {
                let dst_equiv = raw.content.dst_equivalent(ctx.sb_area.channel_count)?;
                let chunk_start = sound_chunk_pos + 12 + 18 + sound_bytes;
                let frame_len = dst_equiv.len() as u32;
                dst_index.push((chunk_start + 12, frame_len));
                writer.write_all(b"DSTF")?;
                writer.write_all(&(dst_equiv.len() as u64).to_be_bytes())?;
                writer.write_all(&dst_equiv)?;
                sound_bytes += 12 + dst_equiv.len() as u64;
                if !dst_equiv.len().is_multiple_of(2) {
                    writer.write_all(&[0u8])?;
                    sound_bytes += 1;
                }
            } else {
                writer.write_all(frame_dsd)?;
                sound_bytes += frame_dsd.len() as u64;
            }
            total_frames_written += 1;
        }

        *ctx.frames_done = ctx.frames_done.saturating_add(cur_batch.len() as u64);
        (ctx.on_progress)(*ctx.frames_done, ctx.total_frames, ctx.phase)?;

        cur_batch = read_next_raw_batch(&mut iter, ctx.batch_size, ctx.cancel)?;
        if cur_batch.is_empty() {
            break;
        }
    }
    let next_cursor = iter.into_cursor();

    // Pad odd plain DSD sound payload if ever needed, or write DSTI index for DST passthrough.
    let mut trailer_bytes = 0u64;
    if use_dst_passthrough {
        let mut dsti_payload = Vec::with_capacity(dst_index.len() * 12);
        for &(offset, len) in &dst_index {
            dsti_payload.extend_from_slice(&offset.to_be_bytes());
            dsti_payload.extend_from_slice(&len.to_be_bytes());
        }
        writer.write_all(b"DSTI")?;
        writer.write_all(&(dsti_payload.len() as u64).to_be_bytes())?;
        writer.write_all(&dsti_payload)?;
        trailer_bytes = 12 + dsti_payload.len() as u64;
    } else if !sound_bytes.is_multiple_of(2) {
        writer.write_all(&[0u8])?;
        trailer_bytes = 1;
    }

    let mut raw_file = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;

    // Backpatch FRM8 size and DSD / DST+FRTE headers.
    let sound_chunk_data_size = if use_dst_passthrough {
        18 + sound_bytes
    } else {
        sound_bytes
    };
    let frm8_data_size = 4u64 + prefix.len() as u64 + 12 + sound_chunk_data_size + trailer_bytes;

    raw_file.seek(SeekFrom::Start(4))?;
    raw_file.write_all(&frm8_data_size.to_be_bytes())?;
    raw_file.seek(SeekFrom::Start(sound_chunk_pos + 4))?;
    raw_file.write_all(&sound_chunk_data_size.to_be_bytes())?;
    if use_dst_passthrough {
        raw_file.seek(SeekFrom::Start(sound_chunk_pos + 12 + 12))?;
        raw_file.write_all(&total_frames_written.to_be_bytes())?;
    }
    raw_file.flush()?;
    raw_file.sync_data().ok();
    drop(raw_file);

    let (dr14, loudness) = tap.finish()?;
    let (bytes_written, sha256) = hash_file_sha256(guard.path())?;
    guard.commit(ctx.dest_path)?;

    Ok((
        next_cursor,
        SacdExtractedFile {
            track_number: u32::from(ctx.track.number),
            title: ctx.title.to_owned(),
            path: ctx.dest_path.to_path_buf(),
            codec: if use_dst_passthrough {
                "DST64".to_owned()
            } else {
                "DSD64".to_owned()
            },
            bytes_written,
            duration_ns: sacd_frames_to_ns(total_frames_written),
            sha256,
            dr14,
            loudness,
        },
        invalid_dst,
        missing,
    ))
}

enum PcmTarget {
    Flac(Box<FlacWriter<File>>),
    Wav(Box<WavWriter<File>>),
}

fn extract_track_pcm<S, F>(
    cursor: scarletbook::TrackCursor,
    ctx: &mut TrackExtractContext<'_, '_, S, F>,
) -> Result<(scarletbook::TrackCursor, SacdExtractedFile, usize, usize), SacdError>
where
    S: SacdSectorSource,
    F: FnMut(u64, u64, &str) -> Result<(), SacdError>,
{
    let pcm_format = PcmFormat {
        sample_rate_hz: ctx.options.pcm_rate.sample_rate_hz(),
        channels: ctx.sb_area.channel_count,
        bits_per_sample: 24,
        channel_mask: ctx.area_info.wav_channel_mask,
    };
    let dec_config = DsdDecimatorConfig {
        output_rate: ctx.options.pcm_rate,
        cutoff: ctx.options.dsd_cutoff,
        bit_order: DsdBitOrder::MsbFirst,
        gain_mode: ctx.options.dsd_gain,
    };

    let guard = PartialFileGuard::new(ctx.dest_path);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(guard.path())?;

    let mut target = match ctx.options.format {
        SacdOutputFormat::Flac => PcmTarget::Flac(Box::new(FlacWriter::new(
            file,
            pcm_format,
            ctx.tags.clone(),
        )?)),
        SacdOutputFormat::Wav => PcmTarget::Wav(Box::new(WavWriter::new(
            file,
            pcm_format,
            ctx.tags.clone(),
        )?)),
        _ => unreachable!(),
    };

    let mut pipeline = DsdToPcm24Pipeline::new(usize::from(ctx.sb_area.channel_count), dec_config)?;
    let mut invalid_dst = 0usize;
    let mut missing = 0usize;

    let mut iter = ctx.sb_disc.read_frames(cursor);
    loop {
        let raw_batch = read_next_raw_batch(&mut iter, ctx.batch_size, ctx.cancel)?;
        if raw_batch.is_empty() {
            break;
        }
        let decoded = decode_frame_batch(&raw_batch, ctx.sb_area.channel_count, ctx.decoders)?;
        invalid_dst += decoded.invalid_dst;
        missing += decoded.missing;

        for frame_dsd in &decoded.frames {
            pipeline.push_interleaved(frame_dsd, |pcm_chunk| match &mut target {
                PcmTarget::Flac(w) => w.write_pcm_le(pcm_chunk),
                PcmTarget::Wav(w) => w.write_pcm_le(pcm_chunk),
            })?;
        }

        *ctx.frames_done = ctx.frames_done.saturating_add(raw_batch.len() as u64);
        (ctx.on_progress)(*ctx.frames_done, ctx.total_frames, ctx.phase)?;
    }
    let next_cursor = iter.into_cursor();

    let _summary = pipeline.finish(|pcm_chunk| match &mut target {
        PcmTarget::Flac(w) => w.write_pcm_le(pcm_chunk),
        PcmTarget::Wav(w) => w.write_pcm_le(pcm_chunk),
    })?;

    let (file_handle, metrics, codec) = match target {
        PcmTarget::Flac(w) => {
            let (f, m) = w.finish()?;
            (f, m, "FLAC")
        }
        PcmTarget::Wav(w) => {
            let (f, m) = w.finish()?;
            (f, m, "PCM")
        }
    };
    file_handle.sync_data().ok();
    drop(file_handle);

    guard.commit(ctx.dest_path)?;

    Ok((
        next_cursor,
        SacdExtractedFile {
            track_number: u32::from(ctx.track.number),
            title: ctx.title.to_owned(),
            path: ctx.dest_path.to_path_buf(),
            codec: codec.to_owned(),
            bytes_written: metrics.bytes_written,
            duration_ns: metrics.duration_ns,
            sha256: metrics.sha256,
            dr14: metrics.dr14,
            loudness: metrics.loudness,
        },
        invalid_dst,
        missing,
    ))
}

fn extract_verbatim_iso<S, F>(
    source: &mut S,
    disc: SacdDiscInfo,
    output_dir: &Path,
    options: &SacdExtractOptions,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<SacdExtractSummary, SacdError>
where
    S: SacdSectorSource,
    F: FnMut(u64, u64, &str) -> Result<(), SacdError>,
{
    let base_name = options
        .album_override
        .as_deref()
        .or(disc.album_title.as_deref())
        .or_else(|| disc.catalog_number())
        .unwrap_or("sacd_disc");
    let safe = sanitize_filename_component(base_name, "sacd_disc");
    let dest_path = output_dir.join(format!("{safe}.iso"));
    ensure_output_absent(&dest_path)?;

    let total_sectors = source.total_sectors();
    if total_sectors == 0 {
        return Err(SacdError::NotSacd(
            "SACD source reports zero sectors".to_owned(),
        ));
    }

    let guard = PartialFileGuard::new(&dest_path);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(guard.path())?;
    let mut writer = BufWriter::with_capacity(IO_BUF_BYTES, file);
    let mut hasher = Sha256::new();
    let mut chunk_buf = Vec::with_capacity((MAX_NETWORK_READ_SECTORS as usize) * SACD_SECTOR_SIZE);
    let mut bytes_written = 0u64;
    let mut lsn = 0u64;

    on_progress(0, total_sectors, "Dumping verbatim Scarlet Book ISO")?;
    while lsn < total_sectors {
        if cancel.load(Ordering::SeqCst) {
            return Err(SacdError::Cancelled);
        }
        let count = (total_sectors - lsn).min(u64::from(MAX_NETWORK_READ_SECTORS)) as u32;
        let lsn_u32 = u32::try_from(lsn)
            .map_err(|_| SacdError::Protocol("SACD ISO sector count exceeds u32".to_owned()))?;
        chunk_buf.clear();
        source.read_sectors(lsn_u32, count, &mut chunk_buf)?;
        writer.write_all(&chunk_buf)?;
        hasher.update(&chunk_buf);
        bytes_written += chunk_buf.len() as u64;
        lsn += u64::from(count);
        on_progress(lsn, total_sectors, "Dumping verbatim Scarlet Book ISO")?;
    }

    let raw_file = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    raw_file.sync_data().ok();
    drop(raw_file);
    guard.commit(&dest_path)?;

    let sha256 = hex::encode(hasher.finalize());
    let duration_ns = disc
        .area(options.area)
        .or_else(|| disc.areas.first())
        .map_or(0, |a| a.duration_ns);

    Ok(SacdExtractSummary {
        disc,
        output_dir: output_dir.to_path_buf(),
        files: vec![SacdExtractedFile {
            track_number: 0,
            title: safe,
            path: dest_path,
            codec: "SACD-ISO".to_owned(),
            bytes_written,
            duration_ns,
            sha256,
            dr14: None,
            loudness: None,
        }],
        dr_report_path: None,
        album_dr_score: None,
        invalid_dst_frames: 0,
        missing_frames: 0,
    })
}

fn write_sacd_dr_report(
    disc: &SacdDiscInfo,
    files: &[SacdExtractedFile],
    dest: &Path,
    options: &SacdExtractOptions,
) -> Result<(Option<u8>, Option<PathBuf>), SacdError> {
    let entries: Vec<AlbumDrEntry> = files
        .iter()
        .filter_map(|f| {
            f.dr14.clone().map(|dr14| AlbumDrEntry {
                track_number: f.track_number,
                title: f.title.clone(),
                duration_ns: f.duration_ns,
                dr14,
                loudness: f.loudness.clone(),
            })
        })
        .collect();
    if entries.is_empty() {
        return Ok((None, None));
    }

    let album_title = options
        .album_override
        .as_deref()
        .or(disc.album_title.as_deref())
        .unwrap_or("SACD Album");
    let report = format_dr_report(album_title, &entries);
    let score = album_dr_score(&entries);

    let guard = PartialFileGuard::new(dest);
    fs::write(guard.path(), report.as_bytes())?;
    guard.commit(dest)?;
    Ok((score, Some(dest.to_path_buf())))
}

#[cfg(test)]
mod tests {
    use std::process::Command as ProcessCommand;

    use super::*;
    use crate::fixture::{
        build_synthetic_sacd_iso, wrap_iso_as_raw2064, FixtureCoding, SyntheticSacdSpec,
    };
    use crate::network::{MockSacdServer, MockSacdServerConfig};
    use crate::reader::{IsoFileSectorSource, NetworkSacdSectorSource};

    fn verify_with_ffmpeg(path: &Path) {
        let Ok(status) = ProcessCommand::new("ffmpeg")
            .args(["-v", "error", "-i"])
            .arg(path)
            .args(["-f", "null", "-"])
            .status()
        else {
            return;
        };
        assert!(
            status.success(),
            "ffmpeg reported decode errors on {}",
            path.display()
        );
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn inspect_and_extract_all_formats_from_local_iso_and_mock_tcp2002_server() {
        let spec = SyntheticSacdSpec::default();
        let plain_iso = build_synthetic_sacd_iso(&spec);
        let raw_2064 = wrap_iso_as_raw2064(&plain_iso);

        let root =
            std::env::temp_dir().join(format!("uvrip-sacd-extract-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let iso_path = root.join("synthetic.iso");
        let raw_path = root.join("synthetic_2064.iso");
        fs::write(&iso_path, &plain_iso).unwrap();
        fs::write(&raw_path, &raw_2064).unwrap();

        // 1. Inspect local 2064-byte raw SACD ISO: verifies Master Text (2 language channels),
        //    catalog number, Stereo TWOCHTOC, and 5.1 Multichannel MULCHTOC (DST arithmetic coded!).
        let mut raw_src = IsoFileSectorSource::open(&raw_path).expect("open 2064 B ISO");
        let info = inspect_sacd_source(&mut raw_src).expect("inspect SACD");
        assert_eq!(
            info.album_title.as_deref(),
            Some("Synthetic Audiophile Sessions")
        );
        assert_eq!(info.album_artist.as_deref(), Some("The Test Quartet"));
        assert_eq!(info.catalog_number(), Some("UVR-SACD-001"));
        assert_eq!(info.release_date.as_deref(), Some("2026-05-14"));
        assert_eq!(info.text_channels.len(), 2);
        assert_eq!(info.text_channels[1].language, "fr");
        assert_eq!(
            info.text_channels[1].album_title.as_deref(),
            Some("Sessions Audiophiles")
        );
        assert_eq!(info.areas.len(), 2);
        assert_eq!(info.areas[0].slot, SacdAreaSlot::Stereo);
        assert_eq!(info.areas[0].tracks.len(), 2);
        assert_eq!(info.areas[1].slot, SacdAreaSlot::Multichannel);
        assert_eq!(info.areas[1].channels, 6);
        assert_eq!(info.areas[1].frame_format, SacdFrameFormat::Dst);

        let cancel = AtomicBool::new(false);

        // 2. Extract Stereo Plain DSD -> .dsf, .dff, .flac, .wav from local ISO.
        for (subdir, format) in [
            ("out_dsf", SacdOutputFormat::Dsf),
            ("out_dff", SacdOutputFormat::Dff),
            ("out_flac", SacdOutputFormat::Flac),
            ("out_wav", SacdOutputFormat::Wav),
        ] {
            let out_dir = root.join(subdir);
            let mut src = IsoFileSectorSource::open(&iso_path).unwrap();
            let opts = SacdExtractOptions {
                area: SacdAreaSlot::Stereo,
                format,
                ..SacdExtractOptions::default()
            };
            let summary =
                extract_sacd(&mut src, &out_dir, &opts, &cancel, |_, _, _| Ok(())).unwrap();
            assert_eq!(summary.files.len(), 2);
            assert!(summary.dr_report_path.as_ref().is_some_and(|p| p.exists()));
            assert!(summary.album_dr_score.is_some());
            for f in &summary.files {
                assert!(f.path.exists());
                assert_ne!(f.sha256, "");
                verify_with_ffmpeg(&f.path);
            }
            // No-clobber guard must reject re-extracting into the same directory.
            let mut src2 = IsoFileSectorSource::open(&iso_path).unwrap();
            let err =
                extract_sacd(&mut src2, &out_dir, &opts, &cancel, |_, _, _| Ok(())).unwrap_err();
            assert!(matches!(err, SacdError::OutputExists(_)));
        }

        // 3. Extract 5.1 Multichannel DST-arithmetic-coded area over loopback TCP:2002 mock server
        //    to BOTH .dff (DST passthrough!), .dsf (parallel DST decode!), .flac (5.1 24/88.2!), and .iso!
        let server = MockSacdServer::start(
            plain_iso.clone(),
            MockSacdServerConfig {
                split_boundary_lsn: Some(550),
                ..MockSacdServerConfig::default()
            },
        )
        .expect("start mock TCP:2002 server");

        for (subdir, area, format) in [
            (
                "net_mc_dff",
                SacdAreaSlot::Multichannel,
                SacdOutputFormat::Dff,
            ),
            (
                "net_mc_dsf",
                SacdAreaSlot::Multichannel,
                SacdOutputFormat::Dsf,
            ),
            (
                "net_mc_flac",
                SacdAreaSlot::Multichannel,
                SacdOutputFormat::Flac,
            ),
            ("net_iso", SacdAreaSlot::Stereo, SacdOutputFormat::Iso),
        ] {
            let out_dir = root.join(subdir);
            let mut net_src =
                NetworkSacdSectorSource::connect(&server.url(), false).expect("connect mock");
            let opts = SacdExtractOptions {
                area,
                format,
                ..SacdExtractOptions::default()
            };
            let summary =
                extract_sacd(&mut net_src, &out_dir, &opts, &cancel, |_, _, _| Ok(())).unwrap();
            net_src.close_session().expect("clean TCP:2002 close");

            assert_eq!(summary.invalid_dst_frames, 0);
            assert_eq!(summary.missing_frames, 0);
            assert_eq!(summary.files.len(), 1);
            if format == SacdOutputFormat::Iso {
                let dumped = fs::read(&summary.files[0].path).unwrap();
                assert_eq!(
                    dumped, plain_iso,
                    "verbatim ISO dump must match source byte-for-byte"
                );
            } else {
                verify_with_ffmpeg(&summary.files[0].path);
            }
        }
        assert!(server.closed_cleanly());

        // 4. Also verify DST uncompressed payload variant decodes identically.
        let dst_spec = SyntheticSacdSpec {
            stereo_coding: FixtureCoding::DstUncompressedPayload,
            multichannel_tracks: None,
            ..SyntheticSacdSpec::default()
        };
        let dst_iso = build_synthetic_sacd_iso(&dst_spec);
        let dst_iso_path = root.join("dst_uncomp.iso");
        fs::write(&dst_iso_path, &dst_iso).unwrap();
        let mut src = IsoFileSectorSource::open(&dst_iso_path).unwrap();
        let out_dir = root.join("out_dst_uncomp");
        let summary = extract_sacd(
            &mut src,
            &out_dir,
            &SacdExtractOptions {
                format: SacdOutputFormat::Dsf,
                ..SacdExtractOptions::default()
            },
            &cancel,
            |_, _, _| Ok(()),
        )
        .unwrap();
        assert_eq!(summary.invalid_dst_frames, 0);
        verify_with_ffmpeg(&summary.files[0].path);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn secondary_master_text_respects_locale_charset_and_unicode() {
        // Regression: secondary Master Text channels 1..count must honor master.locales[idx].charset
        // (Shift-JIS, Latin-1, UTF-8, UTF-16 BOM) instead of assuming Latin-1 blindly.
        let mut sector = [0u8; SACD_SECTOR_SIZE];

        // Shift-JIS (charset=3): "東京" = 0x93 0x8C 0x8B 0x9E
        sector[64..69].copy_from_slice(&[0x93, 0x8C, 0x8B, 0x9E, 0x00]);
        assert_eq!(
            decode_sacd_text_zstr(&sector, 64, 3).as_deref(),
            Some("東京")
        );

        // ISO 8859-1 Latin-1 (charset=2): "Été" = 0xC9 0x74 0xE9
        sector[80..84].copy_from_slice(&[0xC9, 0x74, 0xE9, 0x00]);
        assert_eq!(
            decode_sacd_text_zstr(&sector, 80, 2).as_deref(),
            Some("Été")
        );

        // UTF-8 bytes in a Latin-1/unspecified slot: "Café — 東京"
        let utf8 = "Café — 東京";
        sector[96..96 + utf8.len()].copy_from_slice(utf8.as_bytes());
        sector[96 + utf8.len()] = 0;
        assert_eq!(decode_sacd_text_zstr(&sector, 96, 2).as_deref(), Some(utf8));

        // UTF-16 BE BOM: "音楽" = U+97F3, U+697D
        sector[128..136].copy_from_slice(&[0xFE, 0xFF, 0x97, 0xF3, 0x69, 0x7D, 0x00, 0x00]);
        assert_eq!(
            decode_sacd_text_zstr(&sector, 128, 2).as_deref(),
            Some("音楽")
        );
    }
}
