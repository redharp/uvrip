//! Pure-Rust Red Book CD-DA TOC/CD-Text/subchannel parsers, offline verification
//! digests (`MusicBrainz` `DiscID`, CTDB TOCID & Reed-Solomon parity, `AccurateRip` v1/v2),
//! CUE/log generators, and secure offset-corrected ripper engine.
//!
//! Zero network calls: all verification IDs, CRCs, and parity syndromes are computed
//! strictly offline.

#![forbid(unsafe_code)]

pub mod cdtext;
pub mod cue;
pub mod log;
pub mod mock_source;
pub mod pregap;
pub mod ripper;
pub mod toc;

use thiserror::Error;
use uvrip_audio_dsp::AudioDspError;
use uvrip_transport::TransportError;

/// Errors produced by CD-DA TOC parsing, metadata probing, and secure ripping.
#[derive(Debug, Error)]
pub enum CddaError {
    #[error("SCSI transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("audio DSP error: {0}")]
    AudioDsp(#[from] AudioDspError),
    #[error("invalid CD-DA TOC: {0}")]
    InvalidToc(String),
    #[error("invalid CD-Text payload: {0}")]
    InvalidCdText(String),
    #[error("invalid CUE/BIN fixture: {0}")]
    InvalidFixture(String),
    #[error("no audio tracks found on disc")]
    NoAudioTracks,
    #[error("track {0} not found on disc")]
    TrackNotFound(u8),
    #[error("CD-DA operation cancelled")]
    Cancelled,
}
