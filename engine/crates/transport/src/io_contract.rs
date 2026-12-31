//! Standard unprivileged optical transport trait, SCSI sense classification,
//! and strict transfer-length validation.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Per-read flags passed to [`OpticalReadTransport::read_sectors`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReadFlags {
    /// Force Unit Access (`READ(12)` CDB byte 1 bit 3) to bypass drive cache.
    pub fua: bool,
}

impl ReadFlags {
    /// Standard cached streaming read (`FUA = 0`).
    pub const NORMAL: Self = Self { fua: false };

    /// Cache-bypassing recovery read (`FUA = 1`).
    pub const FUA: Self = Self { fua: true };
}

/// Optical spindle speed presets used during normal reads and scratched-disc recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SpeedPreset {
    /// Full drive streaming speed.
    Max,
    /// Intermediate recovery speed (~2x CLV).
    Medium2x,
    /// Slowest recovery speed (~1x CLV) for marginal sectors.
    Slow1x,
}

/// SCSI fixed sense triplet `(Sense Key, ASC, ASCQ)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SenseCode {
    pub key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl SenseCode {
    /// `03/11/00` — Medium Error / Unrecovered Read Error.
    pub const UNRECOVERED_READ_ERROR: Self = Self::new(0x03, 0x11, 0x00);

    /// `03/11/05` — Medium Error / L-EC Uncorrectable Error.
    pub const LEC_UNCORRECTABLE_ERROR: Self = Self::new(0x03, 0x11, 0x05);

    /// `05/24/00` — Illegal Request / Invalid Field in CDB (e.g. `FUA = 1` rejected).
    pub const INVALID_CDB_FIELD: Self = Self::new(0x05, 0x24, 0x00);

    /// `06/29/00` — Unit Attention / Power On, Reset, or Bus Device Reset Occurred.
    pub const UNIT_ATTENTION_RESET: Self = Self::new(0x06, 0x29, 0x00);

    /// `06/28/00` — Unit Attention / Not Ready to Ready Change, Medium May Have Changed.
    pub const MEDIA_MAY_HAVE_CHANGED: Self = Self::new(0x06, 0x28, 0x00);

    /// `02/3A/00` — Not Ready / Medium Not Present.
    pub const MEDIUM_NOT_PRESENT: Self = Self::new(0x02, 0x3A, 0x00);

    /// Creates a new [`SenseCode`].
    #[must_use]
    pub const fn new(key: u8, asc: u8, ascq: u8) -> Self {
        Self { key, asc, ascq }
    }

    /// Returns `true` when the sense key indicates a Medium Error (`0x03`).
    #[must_use]
    pub const fn is_medium_error(self) -> bool {
        self.key == 0x03
    }

    /// Returns `true` for `05/24/00` (Illegal Request / Invalid Field in CDB).
    #[must_use]
    pub const fn is_invalid_cdb_field(self) -> bool {
        self.key == 0x05 && self.asc == 0x24 && self.ascq == 0x00
    }

    /// Returns `true` for `06/29/00..=04` (Unit Attention / Power On, Bus, or Device Reset)
    /// and `06/28/00` (Not Ready to Ready Change / Medium May Have Changed).
    #[must_use]
    pub const fn is_unit_attention_reset(self) -> bool {
        (self.key == 0x06 && self.asc == 0x29 && self.ascq <= 0x04) || self.is_media_changed()
    }

    /// Returns `true` for `06/28/00` (Unit Attention / Medium May Have Changed).
    #[must_use]
    pub const fn is_media_changed(self) -> bool {
        self.key == 0x06 && self.asc == 0x28 && self.ascq == 0x00
    }

    /// Returns `true` for `02/3A/*` (Not Ready / Medium Not Present).
    #[must_use]
    pub const fn is_no_medium(self) -> bool {
        self.key == 0x02 && self.asc == 0x3A
    }
}

impl fmt::Display for SenseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02X}/{:02X}/{:02X}", self.key, self.asc, self.ascq)
    }
}

/// Raw sector transfer result returned by an [`OpticalReadTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawReadOutcome {
    /// Bytes delivered into the host receive buffer.
    pub data: Vec<u8>,
    /// Byte count reported as actually transferred by the host OS / USB stack.
    pub bytes_transferred: usize,
    /// USB BOT CSW `dCSWDataResidue` reported by the bridge (0 does not guarantee full transfer).
    pub csw_residual: u32,
}

/// Errors produced by optical sector transports and transfer validation.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportError {
    /// Host received a different byte count than requested, or bridge reported non-zero residual.
    #[error(
        "short optical transfer: requested {requested} B, actual {actual} B (csw_residual={csw_residual})"
    )]
    ShortTransfer {
        requested: usize,
        actual: usize,
        csw_residual: u32,
    },
    /// SCSI Check Condition sense code.
    #[error("SCSI check condition {0}")]
    Sense(SenseCode),
    /// Block payload failed pre-consumption integrity verification despite `GOOD` status.
    #[error("integrity verification mismatch at LBA {lba}")]
    IntegrityMismatch { lba: u64 },
    /// Physical drive or disc identity changed after a transport/handle reset.
    #[error("drive or disc identity changed after transport reset")]
    IdentityChanged,
    /// Recovery exhausted the maximum permitted transport resets in this session.
    #[error("transport reset safety limit exceeded")]
    ResetLimitExceeded,
    /// Operation was cancelled via the active cancellation flag.
    #[error("optical transport operation cancelled")]
    Cancelled,
    /// The OS reported a lost drive or invalidated media handle.
    #[error("optical drive session lost (OS error {0})")]
    DriveLost(i32),
    /// Transient busy/contention error (e.g. `WouldBlock`, `EBUSY`, or macOS
    /// `DiskArbitration` settling) eligible for bounded retry during handle reopen.
    #[error("optical transport temporarily busy: {0}")]
    TransientBusy(String),
    /// Unclassified OS/bridge I/O failure.
    #[error("optical transport I/O error: {0}")]
    Io(String),
}

impl TransportError {
    /// Classifies an [`std::io::Error`] into [`Self::TransientBusy`] when it
    /// indicates `WouldBlock`, or [`Self::Io`] otherwise.
    #[must_use]
    pub fn from_io_error(err: &std::io::Error) -> Self {
        if err.kind() == std::io::ErrorKind::WouldBlock {
            Self::TransientBusy(err.to_string())
        } else {
            Self::Io(err.to_string())
        }
    }

    /// The current handle can no longer be trusted, even for speed changes.
    #[must_use]
    pub const fn is_session_reset(&self) -> bool {
        matches!(self, Self::DriveLost(_))
            || matches!(
                self,
                Self::Sense(sense) if sense.is_unit_attention_reset() || sense.is_media_changed()
            )
    }

    /// Returns `true` when the drive reported `02/3A/*` (Medium Not Present).
    #[must_use]
    pub const fn is_no_medium(&self) -> bool {
        matches!(self, Self::Sense(sense) if sense.is_no_medium())
    }

    /// Returns `true` when this error represents a transient busy/contention
    /// condition eligible for bounded retry during handle reopen.
    #[must_use]
    pub fn is_transient_busy(&self) -> bool {
        match self {
            Self::TransientBusy(_) => true,
            Self::Io(msg) => is_transient_busy_io_message(msg),
            _ => false,
        }
    }
}

fn is_transient_busy_io_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("would block")
        || lower.contains("temporarily unavailable")
        || lower.contains("device or resource busy")
        || lower.contains("0xe00002d5")
        || lower.contains("0xf8da0002")
        || lower.contains("0xf8da0004")
        || lower.contains("obtainexclusiveaccess remained busy")
}

/// Platform-neutral optical block read and recovery control transport.
pub trait OpticalReadTransport {
    /// Reads `sector_count` contiguous 2048-byte sectors starting at `lba`.
    fn read_sectors(
        &mut self,
        lba: u64,
        sector_count: u32,
        flags: ReadFlags,
    ) -> Result<RawReadOutcome, TransportError>;

    /// Adjusts optical spindle speed (e.g. via MMC `SET STREAMING` or OS CD-ROM speed IOCTL).
    fn set_speed(&mut self, preset: SpeedPreset) -> Result<(), TransportError>;

    /// Performs a displacement seek to `target_lba` to bust drive read-ahead cache
    /// when `FUA = 1` is rejected by the bridge or firmware.
    fn displacement_seek(&mut self, target_lba: u64) -> Result<(), TransportError>;

    /// Resets the transport handle after a `06/29/00` unit attention or bus stall.
    fn reset_handle(&mut self) -> Result<(), TransportError>;

    /// Re-verifies that the physical drive and inserted disc match the session's
    /// original identity after a reset.
    fn verify_identity(&mut self) -> Result<bool, TransportError>;
}

/// Strictly validates that an optical read delivered the exact requested byte count.
///
/// Rejects any outcome where `outcome.bytes_transferred != requested_bytes`,
/// `outcome.data.len() != requested_bytes`, or `outcome.csw_residual != 0` —
/// neutralizing USB bridges (such as BP60-class enclosures) that truncate
/// incoming transfers while falsely reporting `csw_residual == 0`.
pub fn validate_transfer_length(
    requested_bytes: usize,
    outcome: &RawReadOutcome,
) -> Result<(), TransportError> {
    if outcome.bytes_transferred != requested_bytes {
        return Err(TransportError::ShortTransfer {
            requested: requested_bytes,
            actual: outcome.bytes_transferred,
            csw_residual: outcome.csw_residual,
        });
    }
    if outcome.data.len() != requested_bytes {
        return Err(TransportError::ShortTransfer {
            requested: requested_bytes,
            actual: outcome.data.len(),
            csw_residual: outcome.csw_residual,
        });
    }
    if outcome.csw_residual != 0 {
        return Err(TransportError::ShortTransfer {
            requested: requested_bytes,
            actual: requested_bytes.saturating_sub(outcome.csw_residual as usize),
            csw_residual: outcome.csw_residual,
        });
    }
    Ok(())
}
