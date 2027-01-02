//! Pure-Rust audio containers, lossless FLAC/WAV/ISO-BMFF `.m4a` writers,
//! TT-DR (DR14) dynamic range metering, and EBU R128 / `ReplayGain` 2.0 analysis.

#![forbid(unsafe_code)]

pub mod dsd;
pub mod flac;
pub mod hdcd;
pub mod loudness;
pub mod mp4_audio;
pub mod pre_emphasis;
mod spool;
pub mod wav;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors produced by `uvrip-audio-dsp` writers and meters.
#[derive(Debug, Error)]
pub enum AudioDspError {
    #[error("I/O error writing audio stream: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid audio format: {0}")]
    InvalidFormat(String),
    #[error("FLAC encoding error: {0}")]
    FlacEncode(String),
    #[error("loudness metering error: {0}")]
    Loudness(String),
    #[error("ISO-BMFF M4A error: {0}")]
    Mp4(String),
    #[error("audio stream contains no samples")]
    EmptyStream,
}

/// Interleaved signed little-endian PCM stream parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcmFormat {
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub bits_per_sample: u8,
    /// Optional Microsoft WAV `dwChannelMask` (auto-derived when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_mask: Option<u32>,
}

impl PcmFormat {
    #[must_use]
    pub const fn new(sample_rate_hz: u32, channels: u8, bits_per_sample: u8) -> Self {
        Self {
            sample_rate_hz,
            channels,
            bits_per_sample,
            channel_mask: None,
        }
    }

    /// Storage bytes per sample (`2` for 16-bit, `3` for 20/24-bit).
    #[must_use]
    pub const fn bytes_per_sample(self) -> usize {
        if self.bits_per_sample <= 16 {
            2
        } else {
            3
        }
    }

    /// Storage bytes per interleaved multi-channel sample frame.
    #[must_use]
    pub const fn frame_bytes(self) -> usize {
        self.channels as usize * self.bytes_per_sample()
    }

    /// Standard Microsoft `WAVEFORMATEXTENSIBLE` speaker mask for `1..=8` channels.
    #[must_use]
    pub const fn resolved_channel_mask(self) -> u32 {
        if let Some(mask) = self.channel_mask {
            return mask;
        }
        match self.channels {
            1 => 0x0004, // FC
            2 => 0x0003, // FL | FR
            3 => 0x0007, // FL | FR | FC
            4 => 0x0033, // FL | FR | BL | BR
            5 => 0x0037, // FL | FR | FC | BL | BR
            6 => 0x003F, // FL | FR | FC | LFE | BL | BR (5.1)
            7 => 0x013F, // FL | FR | FC | LFE | BC | BL | BR
            8 => 0x063F, // FL | FR | FC | LFE | BL | BR | SL | SR (7.1)
            _ => 0,
        }
    }

    pub fn validate(self) -> Result<(), AudioDspError> {
        if self.sample_rate_hz == 0 || self.sample_rate_hz > 384_000 {
            return Err(AudioDspError::InvalidFormat(format!(
                "unsupported sample rate {} Hz",
                self.sample_rate_hz
            )));
        }
        if self.channels == 0 || self.channels > 8 {
            return Err(AudioDspError::InvalidFormat(format!(
                "unsupported channel count {}",
                self.channels
            )));
        }
        if !matches!(self.bits_per_sample, 16 | 20 | 24) {
            return Err(AudioDspError::InvalidFormat(format!(
                "unsupported bit depth {} (expected 16, 20, or 24)",
                self.bits_per_sample
            )));
        }
        Ok(())
    }
}

/// Tag metadata written into FLAC Vorbis Comments, WAV LIST/INFO, M4A `ilst`, or Matroska `Tags`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TrackTags {
    pub title: Option<String>,
    pub album: Option<String>,
    pub artist: Option<String>,
    pub album_artist: Option<String>,
    pub track_number: Option<u32>,
    pub track_total: Option<u32>,
    pub disc_number: Option<u32>,
    pub date: Option<String>,
    pub comment: Option<String>,
    pub isrc: Option<String>,
    pub replaygain_track_gain_db: Option<f64>,
    pub replaygain_track_peak: Option<f64>,
    pub replaygain_album_gain_db: Option<f64>,
    pub replaygain_album_peak: Option<f64>,
    pub dynamic_range_dr: Option<u8>,
    pub pre_emphasis: bool,
    #[serde(default)]
    pub hdcd: bool,
    pub extra: BTreeMap<String, String>,
}

impl TrackTags {
    /// Formats tags as canonical uppercase `(KEY, VALUE)` pairs suitable for Vorbis Comments or Matroska `SimpleTags`.
    #[must_use]
    pub fn to_vorbis_fields(&self) -> Vec<(String, String)> {
        let mut fields = Vec::new();
        if let Some(v) = self.title.as_deref().filter(|s| !s.trim().is_empty()) {
            fields.push(("TITLE".to_owned(), v.trim().to_owned()));
        }
        if let Some(v) = self.album.as_deref().filter(|s| !s.trim().is_empty()) {
            fields.push(("ALBUM".to_owned(), v.trim().to_owned()));
        }
        if let Some(v) = self.artist.as_deref().filter(|s| !s.trim().is_empty()) {
            fields.push(("ARTIST".to_owned(), v.trim().to_owned()));
        }
        if let Some(v) = self
            .album_artist
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            fields.push(("ALBUMARTIST".to_owned(), v.trim().to_owned()));
        }
        if let Some(n) = self.track_number {
            fields.push(("TRACKNUMBER".to_owned(), n.to_string()));
        }
        if let Some(t) = self.track_total {
            fields.push(("TRACKTOTAL".to_owned(), t.to_string()));
        }
        if let Some(d) = self.disc_number {
            fields.push(("DISCNUMBER".to_owned(), d.to_string()));
        }
        if let Some(v) = self.date.as_deref().filter(|s| !s.trim().is_empty()) {
            fields.push(("DATE".to_owned(), v.trim().to_owned()));
        }
        if let Some(v) = self.comment.as_deref().filter(|s| !s.trim().is_empty()) {
            fields.push(("COMMENT".to_owned(), v.trim().to_owned()));
        }
        if let Some(v) = self.isrc.as_deref().filter(|s| !s.trim().is_empty()) {
            fields.push(("ISRC".to_owned(), v.trim().to_owned()));
        }
        if let Some(g) = self.replaygain_track_gain_db {
            fields.push(("REPLAYGAIN_TRACK_GAIN".to_owned(), format!("{g:+.2} dB")));
        }
        if let Some(p) = self.replaygain_track_peak {
            fields.push(("REPLAYGAIN_TRACK_PEAK".to_owned(), format!("{p:.6}")));
        }
        if let Some(g) = self.replaygain_album_gain_db {
            fields.push(("REPLAYGAIN_ALBUM_GAIN".to_owned(), format!("{g:+.2} dB")));
        }
        if let Some(p) = self.replaygain_album_peak {
            fields.push(("REPLAYGAIN_ALBUM_PEAK".to_owned(), format!("{p:.6}")));
        }
        if let Some(dr) = self.dynamic_range_dr {
            fields.push(("DYNAMIC RANGE".to_owned(), dr.to_string()));
        }
        if self.pre_emphasis {
            fields.push(("PRE_EMPHASIS".to_owned(), "1".to_owned()));
        }
        if self.hdcd {
            fields.push(("HDCD".to_owned(), "1".to_owned()));
        }
        for (k, v) in &self.extra {
            if !k.trim().is_empty() && !v.trim().is_empty() {
                fields.push((k.trim().to_ascii_uppercase(), v.trim().to_owned()));
            }
        }
        fields
    }
}

/// TT-DR (DR14) dynamic range measurement for one audio track.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Dr14Result {
    pub dr_score: u8,
    pub dr_exact: f64,
    pub peak_dbfs: f64,
    pub rms_dbfs: f64,
    pub channel_dr: Vec<f64>,
    pub blocks_analyzed: usize,
}

/// EBU R128 / `ReplayGain` 2.0 loudness measurement for one track or album.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoudnessResult {
    pub integrated_lufs: f64,
    pub loudness_range_lu: f64,
    pub true_peak_dbtp: f64,
    pub sample_peak: f64,
    pub replaygain_db: f64,
}

/// Verification and loudness metrics produced when writing an audio track file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioTrackMetrics {
    pub duration_ns: u64,
    pub sample_frames: u64,
    pub bytes_written: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcm_md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dr14: Option<Dr14Result>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loudness: Option<LoudnessResult>,
}

/// Per-track entry used to format an album `dr.txt` archival dynamic range report.
#[derive(Debug, Clone, PartialEq)]
pub struct AlbumDrEntry {
    pub track_number: u32,
    pub title: String,
    pub duration_ns: u64,
    pub dr14: Dr14Result,
    pub loudness: Option<LoudnessResult>,
}
