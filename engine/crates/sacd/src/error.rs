//! Error types for SACD image/disc reading, TCP:2002 LAN sessions, and extraction.

use std::path::PathBuf;

use thiserror::Error;
use uvrip_audio_dsp::AudioDspError;
use uvrip_transport::{RecoveryError, TransportError};

/// Errors returned by `uvrip-sacd` readers, network sessions, and extractors.
#[derive(Debug, Error)]
pub enum SacdError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SACD LAN protocol error: {0}")]
    Protocol(String),
    #[error("SACD LAN network policy error: {0}")]
    NetworkPolicy(String),
    #[error("source is not a valid Scarlet Book SACD image: {0}")]
    NotSacd(String),
    #[error("Scarlet Book parse or decode error: {0}")]
    Scarletbook(String),
    #[error("audio DSP error: {0}")]
    AudioDsp(#[from] AudioDspError),
    #[error("optical transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("invalid SACD option: {0}")]
    InvalidArgument(String),
    #[error("output file already exists: {}", .0.display())]
    OutputExists(PathBuf),
    #[error("operation cancelled")]
    Cancelled,
}

impl From<scarletbook::Error> for SacdError {
    fn from(err: scarletbook::Error) -> Self {
        match err {
            scarletbook::Error::Io(io) => Self::Io(io),
            scarletbook::Error::Cancelled => Self::Cancelled,
            scarletbook::Error::NotScarletbook => {
                Self::NotSacd("missing SACDMTOC master TOC signature".to_owned())
            }
            other => Self::Scarletbook(other.to_string()),
        }
    }
}

impl From<RecoveryError> for SacdError {
    fn from(err: RecoveryError) -> Self {
        match err {
            RecoveryError::Transport {
                error: TransportError::Cancelled,
                ..
            } => Self::Cancelled,
            RecoveryError::Transport { error, .. } => Self::Transport(error),
            other => Self::Io(std::io::Error::other(other.to_string())),
        }
    }
}
