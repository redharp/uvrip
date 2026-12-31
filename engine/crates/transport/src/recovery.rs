//! 6-stage scratched-disc and optical transport error-recovery state machine.
//!
//! Stages:
//! - Stage 0: Bulk read + strict transfer-length validation + block integrity verification.
//! - Stage 1: Skip unreferenced LBAs. Route `06/29/00` and OS-reported drive loss to Stage 4.
//! - Stage 2: On a multi-sector L-EC error within one block's length, persistent
//!   recovery tries the original span after moving away before probing singles.
//!   Larger reads split on ECC boundaries (32 sectors for BD, 16 for DVD).
//! - Stage 3: Cache-busted (`FUA=1` or `>= 32 MiB` displacement seek fallback on `05/24/00`) +
//!   speed-stepped (`Medium2x -> Slow1x`, restoring `Max` on exit) + alternating forward/reverse retries.
//!   With [`PersistentRetry`], passes after the first two read far away first, vary speed and
//!   read size, rest between passes, reopen the drive once, and stop on time limits; reads after
//!   a failed read stay at reduced speed for a stretch.
//! - Stage 4: Bounded transport reset gate (`max_resets`, default 2) with mandatory `verify_identity()`.
//! - Stage 5: Honest outcome (`VerifiedFailClosed` fails closed; `Salvage` emits explicit `DamageMap`).

use std::collections::BTreeMap;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::coordinator::CancelFlag;
use crate::io_contract::{
    validate_transfer_length, OpticalReadTransport, ReadFlags, SenseCode, SpeedPreset,
    TransportError,
};
use crate::limits::OPTICAL_SECTOR_BYTES;

/// Default Stage 0 bulk read chunk size (128 sectors = 256 KiB).
pub const DEFAULT_CHUNK_SECTORS: u32 = 128;

/// Default Blu-ray ECC RUB block size (32 sectors = 64 KiB).
pub const BD_ECC_BLOCK_SECTORS: u32 = 32;

/// DVD ECC block size (16 sectors = 32 KiB).
pub const DVD_ECC_BLOCK_SECTORS: u32 = 16;

/// Default Stage 3 retry passes per bad sector.
pub const DEFAULT_MAX_RETRIES: u32 = 5;

/// Default Stage 4 maximum transport resets per read session.
pub const DEFAULT_MAX_RESETS: u32 = 2;

/// Minimum displacement seek distance for cache busting when `FUA = 1` is rejected (32 MiB = 16,384 sectors).
pub const MIN_DISPLACEMENT_SEEK_SECTORS: u64 = 16_384;

/// Short retry passes before rests and drive reopens begin.
const BASIC_RETRY_PASSES: u32 = 2;

/// Speed for reads in the stretch after a failed read.
const SLOW_STRETCH_SPEED: SpeedPreset = SpeedPreset::Medium2x;

/// Longest single sleep while resting, so a cancelled rip stops promptly.
const REST_SLICE: Duration = Duration::from_millis(100);

/// Maximum retries when `reset_handle()` reports a transient busy error
/// (such as macOS post-unmount arbitration settling or Linux `WouldBlock`/`EBUSY`).
const REOPEN_BUSY_MAX_RETRIES: u32 = 5;

/// Delay between transient-busy `reset_handle()` retries.
const REOPEN_BUSY_BACKOFF: Duration = Duration::from_millis(150);

/// Harder Stage 3 retries for sectors the first two passes could not read.
///
/// On USB Pioneer slim drives, the bad spots that file reads could not get past
/// came back after a 16 MiB read 256 MiB away. Retrying with only `FUA` leaves the
/// drive near the spot, and the spots that stayed bad after five such passes
/// failed whole rips. Passes after the first two therefore read far away first,
/// cycle full speed, 2x and 1x, alternate whole-ECC-block and single-sector
/// reads, rest between passes, and reopen the drive once, until the spot or the
/// session runs out of time. The rip still fails closed when sectors stay bad.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentRetry {
    /// Most retry passes for one bad spot, whatever time is left.
    pub max_passes: u32,
    /// Time one bad spot may take before it is given up.
    pub spot_budget: Duration,
    /// Time every bad spot in one reader session may take together.
    pub session_budget: Duration,
    /// Sectors to read away from the spot for the early reread and later passes (16 MiB).
    pub far_read_sectors: u32,
    /// How far from the spot that read starts (256 MiB).
    pub far_read_distance_sectors: u64,
    /// Wait before each pass after the first two.
    pub rest: Duration,
    /// Passes before the drive is reopened, once per spot, through its reopen hook.
    pub reopen_after_passes: u32,
    /// Reopens allowed per reader session, apart from the resets the drive reports.
    pub max_reopens: u32,
    /// Sectors read at reduced speed after a failed read before full speed returns (1 GiB).
    pub slow_stretch_sectors: u64,
}

impl Default for PersistentRetry {
    fn default() -> Self {
        Self {
            max_passes: 24,
            spot_budget: Duration::from_secs(5 * 60),
            session_budget: Duration::from_secs(15 * 60),
            far_read_sectors: 8_192,
            far_read_distance_sectors: 131_072,
            rest: Duration::from_secs(2),
            reopen_after_passes: 6,
            max_reopens: 2,
            slow_stretch_sectors: 524_288,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FarRead {
    start: u64,
    sectors: u64,
}

/// How one Stage 3 pass reads its pending sectors.
#[derive(Debug, Clone, Copy)]
struct PassPlan {
    speed: SpeedPreset,
    reverse: bool,
    /// `Some(true)` reads far toward the disc's start first, `Some(false)` toward its end.
    far_read_inward: Option<bool>,
    /// Reread each whole ECC block holding a pending sector instead of single sectors.
    whole_blocks: bool,
}

impl PassPlan {
    const fn basic(pass: u32) -> Self {
        Self {
            speed: if pass == 0 {
                SpeedPreset::Medium2x
            } else {
                SpeedPreset::Slow1x
            },
            reverse: pass % 2 == 1,
            far_read_inward: None,
            whole_blocks: false,
        }
    }

    /// Pass `pass` (counting from 0, at least [`BASIC_RETRY_PASSES`]) of a
    /// [`PersistentRetry`] spot. Speed, read size and far-read side change at
    /// different rates so the combinations vary.
    const fn persistent(pass: u32) -> Self {
        let n = pass - BASIC_RETRY_PASSES;
        Self {
            speed: match n % 3 {
                0 => SpeedPreset::Max,
                1 => SpeedPreset::Medium2x,
                _ => SpeedPreset::Slow1x,
            },
            // Only every other pass reads singles. Alternate those sweeps.
            reverse: (n / 2).is_multiple_of(2),
            far_read_inward: Some((n / 2).is_multiple_of(2)),
            whole_blocks: n.is_multiple_of(2),
        }
    }
}

const fn speed_label(preset: SpeedPreset) -> &'static str {
    match preset {
        SpeedPreset::Max => "full speed",
        SpeedPreset::Medium2x => "2x (about 9 MB/s)",
        SpeedPreset::Slow1x => "1x (about 4.5 MB/s)",
    }
}

const fn speed_index(preset: SpeedPreset) -> usize {
    match preset {
        SpeedPreset::Max => 0,
        SpeedPreset::Medium2x => 1,
        SpeedPreset::Slow1x => 2,
    }
}

const fn sectors_mib(sectors: u64) -> u64 {
    sectors.saturating_mul(OPTICAL_SECTOR_BYTES as u64) >> 20
}

/// Behavior when one or more referenced sectors remain unreadable after Stage 3.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryMode {
    /// Fail closed with [`RecoveryError::UnrecoverableSector`] — never silently zero-fill.
    #[default]
    VerifiedFailClosed,
    /// Record exact damaged LBA spans into [`DamageMap`] and return salvaged clean sectors.
    Salvage,
}

/// Contiguous optical LBA extent `[start_lba, start_lba + sector_count)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ExtentRange {
    pub start_lba: u64,
    pub sector_count: u64,
}

impl ExtentRange {
    /// Creates a new [`ExtentRange`].
    #[must_use]
    pub const fn new(start_lba: u64, sector_count: u64) -> Self {
        Self {
            start_lba,
            sector_count,
        }
    }

    /// Exclusive end LBA of this extent.
    #[must_use]
    pub const fn end_lba(self) -> u64 {
        self.start_lba.saturating_add(self.sector_count)
    }
}

/// Configuration for [`RecoveringReader`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryConfig {
    /// Stage 0 bulk read chunk size in sectors (default 128 = 256 KiB).
    pub chunk_sectors: u32,
    /// Stage 2 ECC-aligned bisection block size in sectors (32 for BD, 16 for DVD).
    pub ecc_block_sectors: u32,
    /// Stage 3 maximum retry passes per isolated bad sector (default 5).
    pub max_retries: u32,
    /// Stage 4 maximum `reset_handle()` calls per read session (default 2).
    pub max_resets: u32,
    /// Stage 3 displacement seek distance in sectors when `FUA = 1` is rejected (clamped `>= 16_384`).
    pub displacement_seek_sectors: u64,
    /// Stage 5 failure policy (`VerifiedFailClosed` by default).
    pub mode: RecoveryMode,
    /// Optional list of referenced disc extents; LBAs outside these extents are
    /// skipped in Stage 1 with 0 transport reads and 0 retries.
    pub referenced_extents: Option<Vec<ExtentRange>>,
    /// Harder Stage 3 retries; `None` keeps `max_retries` identical passes.
    #[serde(default)]
    pub persistent: Option<PersistentRetry>,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            chunk_sectors: DEFAULT_CHUNK_SECTORS,
            ecc_block_sectors: BD_ECC_BLOCK_SECTORS,
            max_retries: DEFAULT_MAX_RETRIES,
            max_resets: DEFAULT_MAX_RESETS,
            displacement_seek_sectors: MIN_DISPLACEMENT_SEEK_SECTORS,
            mode: RecoveryMode::VerifiedFailClosed,
            referenced_extents: None,
            persistent: None,
        }
    }
}

impl RecoveryConfig {
    fn validate(&self) -> Result<(), RecoveryError> {
        if self.chunk_sectors == 0 {
            return Err(RecoveryError::InvalidConfig(
                "chunk_sectors must be >= 1".to_owned(),
            ));
        }
        if self.ecc_block_sectors == 0 {
            return Err(RecoveryError::InvalidConfig(
                "ecc_block_sectors must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Pre-consumption integrity verifier run on every length-validated read block.
///
/// Catches silent `GOOD` USB-bridge bit flips (e.g. via block CRC-32 or
/// external hash tables) and triggers Stage 2 bisection to isolate the bad LBA.
pub trait BlockIntegrityVerifier {
    /// Returns `true` if `data` starting at `lba` passes integrity verification.
    fn verify_block(&self, lba: u64, data: &[u8]) -> bool;
}

/// Pass-through integrity verifier when no external block hashes are available.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopIntegrityVerifier;

impl BlockIntegrityVerifier for NoopIntegrityVerifier {
    fn verify_block(&self, _lba: u64, _data: &[u8]) -> bool {
        true
    }
}

/// Per-sector CRC-32 integrity verifier backed by `crc32fast`.
#[derive(Debug, Clone, Default)]
pub struct Crc32SectorVerifier {
    expected_crcs: BTreeMap<u64, u32>,
}

impl Crc32SectorVerifier {
    /// Creates an empty [`Crc32SectorVerifier`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an expected CRC-32 value for a single sector at `lba`.
    pub fn insert_crc(&mut self, lba: u64, crc32: u32) {
        self.expected_crcs.insert(lba, crc32);
    }

    /// Computes and registers the expected CRC-32 for `sector_bytes` at `lba`.
    pub fn insert_sector(&mut self, lba: u64, sector_bytes: &[u8]) {
        self.expected_crcs
            .insert(lba, crc32fast::hash(sector_bytes));
    }
}

impl BlockIntegrityVerifier for Crc32SectorVerifier {
    fn verify_block(&self, lba: u64, data: &[u8]) -> bool {
        if !data.len().is_multiple_of(OPTICAL_SECTOR_BYTES) {
            return false;
        }
        let (sectors, remainder) = data.as_chunks::<OPTICAL_SECTOR_BYTES>();
        if !remainder.is_empty() {
            return false;
        }
        for (idx, sector) in sectors.iter().enumerate() {
            let sector_lba = lba.saturating_add(idx as u64);
            if let Some(&expected) = self.expected_crcs.get(&sector_lba) {
                if crc32fast::hash(sector) != expected {
                    return false;
                }
            }
        }
        true
    }
}

/// Root cause recorded for an unrecoverable sector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DamageCause {
    /// SCSI check condition sense code (e.g. `03/11/00`).
    Sense(SenseCode),
    /// Persistent short transfer (including zero-residual USB bridge truncation).
    ShortTransfer {
        requested: usize,
        actual: usize,
        csw_residual: u32,
    },
    /// Persistent payload corruption caught by [`BlockIntegrityVerifier`].
    IntegrityMismatch,
    /// Unclassified transport I/O error.
    Io(String),
}

impl DamageCause {
    fn from_transport_error(err: &TransportError) -> Self {
        match err {
            TransportError::Sense(sense) => Self::Sense(*sense),
            TransportError::ShortTransfer {
                requested,
                actual,
                csw_residual,
            } => Self::ShortTransfer {
                requested: *requested,
                actual: *actual,
                csw_residual: *csw_residual,
            },
            TransportError::IntegrityMismatch { .. } => Self::IntegrityMismatch,
            TransportError::Io(msg) => Self::Io(msg.clone()),
            other => Self::Io(other.to_string()),
        }
    }

    #[must_use]
    const fn sense_code(&self) -> Option<SenseCode> {
        match self {
            Self::Sense(sense) => Some(*sense),
            _ => None,
        }
    }
}

/// Contiguous span of unrecoverable optical sectors recorded in [`DamageMap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DamageRange {
    pub start_lba: u64,
    pub sector_count: u64,
    pub cause: DamageCause,
    pub attempts: u32,
}

impl DamageRange {
    /// Exclusive end LBA of this damaged range.
    #[must_use]
    pub const fn end_lba(&self) -> u64 {
        self.start_lba.saturating_add(self.sector_count)
    }
}

/// Explicit damage manifest produced in [`RecoveryMode::Salvage`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DamageMap {
    pub ranges: Vec<DamageRange>,
}

impl DamageMap {
    /// Records a single unrecoverable `lba`, coalescing adjacent entries with the same cause.
    pub fn record(&mut self, lba: u64, cause: DamageCause, attempts: u32) {
        if let Some(last) = self.ranges.last_mut() {
            if last.end_lba() == lba && last.cause == cause {
                last.sector_count = last.sector_count.saturating_add(1);
                last.attempts = last.attempts.max(attempts);
                return;
            }
        }
        self.ranges.push(DamageRange {
            start_lba: lba,
            sector_count: 1,
            cause,
            attempts,
        });
    }

    /// Returns `true` when zero sectors were unrecoverable.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Returns total damaged sector count across all recorded ranges.
    #[must_use]
    pub fn total_damaged_sectors(&self) -> u64 {
        self.ranges
            .iter()
            .map(|r| r.sector_count)
            .fold(0u64, u64::saturating_add)
    }

    /// Returns `true` if `lba` falls inside any recorded damaged range.
    #[must_use]
    pub fn contains_lba(&self, lba: u64) -> bool {
        self.ranges
            .iter()
            .any(|r| lba >= r.start_lba && lba < r.end_lba())
    }
}

/// Operational counters collected during a [`RecoveringReader::read_range`] call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStats {
    pub bulk_reads: u64,
    pub ecc_bisection_reads: u64,
    pub single_sector_reads: u64,
    pub retry_attempts: u64,
    pub fua_reads: u64,
    pub fua_disabled_fallback: bool,
    pub displacement_seeks: u64,
    pub speed_changes: u64,
    pub reverse_passes: u64,
    pub resets_performed: u32,
    pub identity_verifications: u32,
    pub unreferenced_sectors_skipped: u64,
    pub salvaged_clean_sectors: u64,
    pub recovered_sectors: u64,
    pub unrecoverable_sectors: u64,
    pub retry_passes: u64,
    pub far_reads: u64,
    pub block_retry_reads: u64,
    pub reopens: u32,
    pub speed_refusals: u64,
}

/// Successful output from [`RecoveringReader::read_range`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredRead {
    pub start_lba: u64,
    pub sector_count: u32,
    pub data: Vec<u8>,
    pub damage_map: DamageMap,
    pub stats: RecoveryStats,
}

/// Terminal error returned by [`RecoveringReader::read_range`].
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryError {
    /// One or more referenced sectors remained unreadable in [`RecoveryMode::VerifiedFailClosed`].
    #[error("unrecoverable sector at LBA {lba} (sense={sense:?})")]
    UnrecoverableSector {
        lba: u64,
        sense: Option<SenseCode>,
        cause: DamageCause,
        stats: Box<RecoveryStats>,
    },
    /// Fatal transport safety gate error (identity change, reset limit exceeded, cancellation).
    #[error("fatal transport failure during recovery: {error}")]
    Transport {
        #[source]
        error: TransportError,
        stats: Box<RecoveryStats>,
    },
    /// Invalid [`RecoveryConfig`] parameters.
    #[error("invalid recovery configuration: {0}")]
    InvalidConfig(String),
}

enum InnerError {
    Unrecoverable {
        lba: u64,
        sense: Option<SenseCode>,
        cause: DamageCause,
    },
    Transport(TransportError),
}

/// Stateful 6-stage optical sector reader wrapping an [`OpticalReadTransport`]
/// and [`BlockIntegrityVerifier`].
#[derive(Debug)]
pub struct RecoveringReader<T, V> {
    transport: T,
    verifier: V,
    config: RecoveryConfig,
    cancel_flag: Option<CancelFlag>,
    fua_supported: bool,
    session_resets: u32,
    session_failure: Option<TransportError>,
    normal_read_succeeded: bool,
    retry_lba: Option<u64>,
    failed_displacements: Vec<ExtentRange>,
    current_speed: SpeedPreset,
    startup_speed_reset: bool,
    disc_sectors: Option<u64>,
    /// Reads before this LBA stay at reduced speed after a failed read.
    slow_until: Option<u64>,
    /// Stage 3 time spent so far, for [`PersistentRetry::session_budget`].
    retry_time: Duration,
    reopens: u32,
    /// Refusals by [`speed_index`]. An accepted slowdown warrants another Max request.
    refused_speeds: [bool; 3],
}

impl<T, V> RecoveringReader<T, V>
where
    T: OpticalReadTransport,
    V: BlockIntegrityVerifier,
{
    /// Creates a new [`RecoveringReader`] starting at [`SpeedPreset::Max`] with `FUA = 1` enabled.
    #[must_use]
    pub const fn new(transport: T, verifier: V, config: RecoveryConfig) -> Self {
        Self {
            transport,
            verifier,
            config,
            cancel_flag: None,
            fua_supported: true,
            session_resets: 0,
            session_failure: None,
            normal_read_succeeded: false,
            retry_lba: None,
            failed_displacements: Vec::new(),
            current_speed: SpeedPreset::Max,
            startup_speed_reset: false,
            disc_sectors: None,
            slow_until: None,
            retry_time: Duration::ZERO,
            reopens: 0,
            refused_speeds: [false; 3],
        }
    }

    /// Clear a speed limit left by a previous optical session before the first read.
    #[must_use]
    pub const fn with_startup_speed_reset(mut self) -> Self {
        self.startup_speed_reset = true;
        self
    }

    fn is_fatal_transport_error(&self, err: &TransportError) -> bool {
        self.session_failure.is_some()
            || err.is_no_medium()
            || matches!(
                err,
                TransportError::IdentityChanged
                    | TransportError::ResetLimitExceeded
                    | TransportError::Cancelled
            )
    }

    fn is_cancelled(&self) -> bool {
        self.cancel_flag
            .as_ref()
            .is_some_and(CancelFlag::is_cancelled)
    }

    /// Attaches a cooperative [`CancelFlag`] checked between recovery steps.
    #[must_use]
    pub fn with_cancel_flag(mut self, cancel_flag: CancelFlag) -> Self {
        self.cancel_flag = Some(cancel_flag);
        self
    }

    /// Sets the disc's size, so far reads stay on the disc.
    #[must_use]
    pub const fn with_disc_sectors(mut self, sectors: u64) -> Self {
        self.disc_sectors = Some(sectors);
        self
    }

    /// Returns a shared reference to the underlying transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns a mutable reference to the underlying transport.
    #[must_use]
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Consumes the reader and returns the underlying transport.
    #[must_use]
    pub fn into_transport(self) -> T {
        self.transport
    }

    /// Returns `true` if `FUA = 1` has not yet been rejected with `05/24/00` in this session.
    #[must_use]
    pub const fn is_fua_supported(&self) -> bool {
        self.fua_supported
    }

    /// Returns total transport resets executed across this reader session.
    #[must_use]
    pub const fn session_resets(&self) -> u32 {
        self.session_resets
    }

    /// Returns the reader's current [`SpeedPreset`].
    #[must_use]
    pub const fn current_speed(&self) -> SpeedPreset {
        self.current_speed
    }

    /// Reads `sector_count` contiguous optical sectors starting at `start_lba`
    /// through the 6-stage recovery state machine.
    ///
    /// Restores [`SpeedPreset::Max`] before returning, regardless of success or
    /// error, unless a [`PersistentRetry`] slow stretch is still running, when
    /// it leaves the drive at reduced speed.
    pub fn read_range(
        &mut self,
        start_lba: u64,
        sector_count: u32,
    ) -> Result<RecoveredRead, RecoveryError> {
        self.config.validate()?;

        let mut stats = RecoveryStats {
            fua_disabled_fallback: !self.fua_supported,
            ..RecoveryStats::default()
        };

        // UDF may try an alternate descriptor after a failed read. A failed
        // reopen leaves no verified handle for that or any subsequent range.
        if let Some(error) = &self.session_failure {
            return Err(RecoveryError::Transport {
                error: error.clone(),
                stats: Box::new(stats),
            });
        }
        let result = self
            .read_range_inner(start_lba, sector_count, &mut stats)
            .and_then(|read| {
                if self.slow_until.is_some() {
                    self.apply_speed(SLOW_STRETCH_SPEED, &mut stats)?;
                } else {
                    self.apply_speed(SpeedPreset::Max, &mut stats)?;
                }
                Ok(read)
            });
        if result.is_err() {
            self.slow_until = None;
        }
        // Cleanup must not reopen a cancelled job or touch an unverified handle.
        if matches!(
            &result,
            Err(InnerError::Unrecoverable { .. } | InnerError::Transport(TransportError::Cancelled))
        ) {
            self.restore_after_error(&mut stats);
        }

        match result {
            Ok((data, damage_map)) => Ok(RecoveredRead {
                start_lba,
                sector_count,
                data,
                damage_map,
                stats,
            }),
            Err(InnerError::Unrecoverable { lba, sense, cause }) => {
                Err(RecoveryError::UnrecoverableSector {
                    lba,
                    sense,
                    cause,
                    stats: Box::new(stats),
                })
            }
            Err(InnerError::Transport(error)) => Err(RecoveryError::Transport {
                error,
                stats: Box::new(stats),
            }),
        }
    }

    fn check_cancelled(&self) -> Result<(), InnerError> {
        if self
            .cancel_flag
            .as_ref()
            .is_some_and(CancelFlag::is_cancelled)
        {
            return Err(InnerError::Transport(TransportError::Cancelled));
        }
        Ok(())
    }

    fn read_range_inner(
        &mut self,
        start_lba: u64,
        sector_count: u32,
        stats: &mut RecoveryStats,
    ) -> Result<(Vec<u8>, DamageMap), InnerError> {
        let total_bytes = (sector_count as usize) * OPTICAL_SECTOR_BYTES;
        let mut out_buf = vec![0u8; total_bytes];
        let mut damage_map = DamageMap::default();

        if sector_count == 0 {
            return Ok((out_buf, damage_map));
        }

        // Stage 1 (pre-triage): skip unreferenced LBAs with 0 transport reads/retries.
        let (subranges, skipped) = referenced_subranges(
            start_lba,
            sector_count,
            self.config.referenced_extents.as_deref(),
        );
        stats.unreferenced_sectors_skipped =
            stats.unreferenced_sectors_skipped.saturating_add(skipped);

        for (sub_start, sub_count) in subranges {
            let sub_end = sub_start.saturating_add(u64::from(sub_count));
            let mut cursor = sub_start;
            while cursor < sub_end {
                self.check_cancelled()?;
                if std::mem::take(&mut self.startup_speed_reset) {
                    self.request_speed(SpeedPreset::Max, stats)
                        .map_err(InnerError::Transport)?;
                }
                if self.slow_until.is_some_and(|until| start_lba >= until) {
                    self.slow_until = None;
                    uvrip_diag::event!(
                        uvrip_diag::Level::Info,
                        "sector_slow_stretch_ended",
                        format!(
                            "Ending reduced-speed requests at {start_lba} after {} MiB without a failed read",
                            sectors_mib(self.slow_stretch_sectors()),
                        ),
                        lba = start_lba,
                    );
                    self.apply_speed(SpeedPreset::Max, stats)?;
                }
                let chunk_len = (sub_end - cursor).min(u64::from(self.config.chunk_sectors)) as u32;
                stats.bulk_reads = stats.bulk_reads.saturating_add(1);

                match self.read_checked_with_reset(cursor, chunk_len, ReadFlags::NORMAL, stats) {
                    Ok(data) => {
                        write_sectors_into(&mut out_buf, start_lba, cursor, &data);
                    }
                    Err(err) if self.is_fatal_transport_error(&err) => {
                        return Err(InnerError::Transport(err));
                    }
                    Err(err) => {
                        let started = Instant::now();
                        self.retry_lba = Some(cursor);
                        let result = self.recover_failed_chunk(
                            start_lba,
                            cursor,
                            chunk_len,
                            &err,
                            &mut out_buf,
                            &mut damage_map,
                            stats,
                            started,
                        );
                        self.retry_lba = None;
                        if result.is_ok() {
                            if let Some(sink) = uvrip_diag::current() {
                                sink.optical_retry_ended();
                            }
                        }
                        self.retry_time = self.retry_time.saturating_add(started.elapsed());
                        result?;
                    }
                }
                cursor = cursor.saturating_add(u64::from(chunk_len));
            }
        }

        Ok((out_buf, damage_map))
    }

    /// Stage 2 (ECC-aligned bisection) -> Stage 3 (cache-busted speed-stepped retries)
    /// -> Stage 5 (honest outcome).
    #[allow(clippy::too_many_arguments)]
    fn recover_failed_chunk(
        &mut self,
        range_start_lba: u64,
        chunk_lba: u64,
        chunk_len: u32,
        initial_err: &TransportError,
        out_buf: &mut [u8],
        damage_map: &mut DamageMap,
        stats: &mut RecoveryStats,
        started: Instant,
    ) -> Result<(), InnerError> {
        self.failed_displacements.clear();
        uvrip_diag::event!(
            uvrip_diag::Level::Warn,
            "sector_read_failed",
            format!(
                "The drive failed to read {chunk_len} sector(s) at {chunk_lba}: \
                 {initial_err}; narrowing down the bad sectors"
            ),
            lba = chunk_lba,
            sectors = chunk_len,
        );
        self.extend_slow_stretch(chunk_lba, chunk_lba.saturating_add(u64::from(chunk_len)));
        let mut pending_bad: Vec<(u64, DamageCause)> = Vec::new();
        let ecc = u64::from(self.config.ecc_block_sectors);
        let chunk_end = chunk_lba.saturating_add(u64::from(chunk_len));

        if chunk_len == 1 {
            pending_bad.push((chunk_lba, DamageCause::from_transport_error(initial_err)));
        } else if u64::from(chunk_len) <= ecc {
            // One failed BD block can cost minutes to probe sector by sector.
            // Retry the original transfer first, including unaligned requests
            // spanning two ECC blocks. A single FUA read can miss a good reread.
            if *initial_err == TransportError::Sense(SenseCode::LEC_UNCORRECTABLE_ERROR) {
                if let Some(data) =
                    self.retry_chunk_after_displacement(chunk_lba, chunk_len, started, stats)?
                {
                    write_sectors_into(out_buf, range_start_lba, chunk_lba, &data);
                    return Ok(());
                }
            }
            self.bisect_single_sectors(
                range_start_lba,
                chunk_lba,
                chunk_end,
                out_buf,
                &mut pending_bad,
                stats,
            )?;
        } else {
            let mut cursor = chunk_lba;
            while cursor < chunk_end {
                self.check_cancelled()?;
                let next_ecc_boundary = ((cursor / ecc).saturating_add(1)).saturating_mul(ecc);
                let block_end = next_ecc_boundary.min(chunk_end);
                let block_len = (block_end - cursor) as u32;

                if block_len == 1 {
                    self.bisect_single_sectors(
                        range_start_lba,
                        cursor,
                        block_end,
                        out_buf,
                        &mut pending_bad,
                        stats,
                    )?;
                } else {
                    stats.ecc_bisection_reads = stats.ecc_bisection_reads.saturating_add(1);
                    match self.read_checked_with_reset(cursor, block_len, ReadFlags::NORMAL, stats)
                    {
                        Ok(data) => {
                            write_sectors_into(out_buf, range_start_lba, cursor, &data);
                            stats.salvaged_clean_sectors = stats
                                .salvaged_clean_sectors
                                .saturating_add(u64::from(block_len));
                        }
                        Err(err) if self.is_fatal_transport_error(&err) => {
                            return Err(InnerError::Transport(err));
                        }
                        Err(_) => {
                            self.bisect_single_sectors(
                                range_start_lba,
                                cursor,
                                block_end,
                                out_buf,
                                &mut pending_bad,
                                stats,
                            )?;
                        }
                    }
                }
                cursor = block_end;
            }
        }

        if pending_bad.is_empty() {
            return Ok(());
        }

        self.retry_isolated_sectors(
            range_start_lba,
            pending_bad,
            out_buf,
            damage_map,
            stats,
            started,
        )
    }

    fn retry_chunk_after_displacement(
        &mut self,
        lba: u64,
        count: u32,
        started: Instant,
        stats: &mut RecoveryStats,
    ) -> Result<Option<Vec<u8>>, InnerError> {
        let Some(policy) = self.config.persistent.clone() else {
            return Ok(None);
        };
        if policy.max_passes <= BASIC_RETRY_PASSES
            || self.out_of_retry_time(&policy, started)
            || self.config.referenced_extents.is_some()
        {
            return Ok(None);
        }
        self.check_cancelled()?;
        self.apply_speed(SpeedPreset::Medium2x, stats)?;
        let away = self.far_read(lba, true, &policy, started, stats)?;
        if self.out_of_retry_time(&policy, started) {
            return Ok(None);
        }
        stats.block_retry_reads += 1;
        uvrip_diag::event!(
            uvrip_diag::Level::Info,
            "sector_chunk_retry",
            format!(
                "Retrying the original {count} sectors at {lba} after reading {} sectors at {}",
                away.sectors, away.start
            ),
            lba = lba,
            sectors = count,
            far_read_lba = away.start,
            far_read_sectors = away.sectors,
        );
        match self.read_checked_with_reset(lba, count, ReadFlags::NORMAL, stats) {
            Ok(data) => {
                stats.recovered_sectors += u64::from(count);
                uvrip_diag::event!(
                    uvrip_diag::Level::Info,
                    "sectors_recovered",
                    format!("Recovered all {count} sectors at {lba} in one read"),
                    lba = lba,
                    recovered_total = stats.recovered_sectors,
                );
                Ok(Some(data))
            }
            Err(err) if self.is_fatal_transport_error(&err) => Err(InnerError::Transport(err)),
            Err(_) => Ok(None),
        }
    }

    fn bisect_single_sectors(
        &mut self,
        range_start_lba: u64,
        span_start: u64,
        span_end: u64,
        out_buf: &mut [u8],
        pending_bad: &mut Vec<(u64, DamageCause)>,
        stats: &mut RecoveryStats,
    ) -> Result<(), InnerError> {
        for lba in span_start..span_end {
            self.check_cancelled()?;
            stats.single_sector_reads = stats.single_sector_reads.saturating_add(1);
            match self.read_checked_with_reset(lba, 1, ReadFlags::NORMAL, stats) {
                Ok(data) => {
                    write_sectors_into(out_buf, range_start_lba, lba, &data);
                    stats.salvaged_clean_sectors = stats.salvaged_clean_sectors.saturating_add(1);
                }
                Err(err) if self.is_fatal_transport_error(&err) => {
                    return Err(InnerError::Transport(err));
                }
                Err(err) => {
                    pending_bad.push((lba, DamageCause::from_transport_error(&err)));
                }
            }
        }
        Ok(())
    }

    /// Stage 3 (cache-busted + speed-stepped multi-pass retry) followed by Stage 5.
    fn retry_isolated_sectors(
        &mut self,
        range_start_lba: u64,
        mut pending_bad: Vec<(u64, DamageCause)>,
        out_buf: &mut [u8],
        damage_map: &mut DamageMap,
        stats: &mut RecoveryStats,
        started: Instant,
    ) -> Result<(), InnerError> {
        pending_bad.sort_by_key(|(lba, _)| *lba);
        let mut attempts_per_lba: BTreeMap<u64, u32> =
            pending_bad.iter().map(|(lba, _)| (*lba, 1)).collect();

        let persistent = self.config.persistent.clone();
        let max_passes = persistent
            .as_ref()
            .map_or(self.config.max_retries, |p| p.max_passes);
        let passes_run = self.run_retry_passes(
            range_start_lba,
            &mut pending_bad,
            persistent.as_ref(),
            max_passes,
            started,
            out_buf,
            &mut attempts_per_lba,
            stats,
        )?;

        if pending_bad.is_empty() {
            uvrip_diag::event!(
                uvrip_diag::Level::Warn,
                "sectors_recovered",
                format!(
                    "Every bad sector in the read at {range_start_lba} was recovered by retrying"
                ),
                lba = range_start_lba,
                recovered_total = stats.recovered_sectors,
            );
            return Ok(());
        }

        // Stage 5: Honest outcome.
        pending_bad.sort_by_key(|(lba, _)| *lba);
        uvrip_diag::event!(
            uvrip_diag::Level::Error,
            "sectors_unrecoverable",
            format!(
                "{} sector(s) starting at {} could not be read after {passes_run} retry pass(es) \
                 in {} s",
                pending_bad.len(),
                pending_bad[0].0,
                started.elapsed().as_secs(),
            ),
            first_lba = pending_bad[0].0,
            bad_sectors = pending_bad.len(),
            passes = passes_run,
            elapsed_ms = started.elapsed().as_millis() as u64,
        );
        for (bad_lba, cause) in &pending_bad {
            stats.unrecoverable_sectors = stats.unrecoverable_sectors.saturating_add(1);
            let attempts = attempts_per_lba.get(bad_lba).copied().unwrap_or(1);
            damage_map.record(*bad_lba, cause.clone(), attempts);
        }

        if self.config.mode == RecoveryMode::VerifiedFailClosed {
            let (first_lba, first_cause) = pending_bad.remove(0);
            let sense = first_cause.sense_code();
            return Err(InnerError::Unrecoverable {
                lba: first_lba,
                sense,
                cause: first_cause,
            });
        }

        Ok(())
    }

    /// Runs Stage 3 passes until `pending_bad` is empty or the passes or time run
    /// out, and returns how many passes ran.
    #[allow(clippy::too_many_arguments)]
    fn run_retry_passes(
        &mut self,
        range_start_lba: u64,
        pending_bad: &mut Vec<(u64, DamageCause)>,
        persistent: Option<&PersistentRetry>,
        max_passes: u32,
        started: Instant,
        out_buf: &mut [u8],
        attempts_per_lba: &mut BTreeMap<u64, u32>,
        stats: &mut RecoveryStats,
    ) -> Result<u32, InnerError> {
        let mut passes_run = 0;
        let mut reopened = false;
        for pass in 0..max_passes {
            if pending_bad.is_empty() {
                break;
            }
            self.retry_lba = Some(pending_bad[0].0);
            self.check_cancelled()?;
            let plan = match persistent {
                Some(p) if pass >= BASIC_RETRY_PASSES => {
                    if self.out_of_retry_time(p, started) {
                        break;
                    }
                    if !reopened && pass >= p.reopen_after_passes && self.reopens < p.max_reopens {
                        reopened = true;
                        self.reopen_for_spot(pending_bad[0].0, p.max_reopens, stats)
                            .map_err(InnerError::Transport)?;
                    }
                    self.rest(p.rest.min(self.retry_time_left(p, started)))?;
                    if self.out_of_retry_time(p, started) {
                        break;
                    }
                    PassPlan::persistent(pass)
                }
                // Do not spend both short passes issuing 32 commands each
                // for one failed cluster. Single-sector retries still follow.
                Some(_)
                    if pending_bad.len() > 1
                        && pending_bad.iter().all(|(_, cause)| {
                            cause.sense_code() == Some(SenseCode::LEC_UNCORRECTABLE_ERROR)
                        }) =>
                {
                    PassPlan {
                        whole_blocks: true,
                        ..PassPlan::basic(pass)
                    }
                }
                _ => PassPlan::basic(pass),
            };

            self.apply_speed(plan.speed, stats)?;
            let far_read = match (plan.far_read_inward, persistent) {
                (Some(inward), Some(p)) => {
                    let read = self.far_read(pending_bad[0].0, inward, p, started, stats)?;
                    if self.out_of_retry_time(p, started) {
                        break;
                    }
                    Some(read)
                }
                _ => None,
            };
            passes_run += 1;
            stats.retry_passes = stats.retry_passes.saturating_add(1);
            log_retry_pass(
                pass + 1,
                max_passes,
                pending_bad,
                plan,
                far_read,
                !self.refused_speeds[speed_index(plan.speed)] && self.current_speed == plan.speed,
            );

            if plan.reverse && !plan.whole_blocks {
                stats.reverse_passes = stats.reverse_passes.saturating_add(1);
                pending_bad.reverse();
            }
            let pending = std::mem::take(pending_bad);
            let deadline = persistent
                .filter(|_| pass >= BASIC_RETRY_PASSES)
                .and_then(|p| started.checked_add(self.retry_budget(p)));
            let mut still_bad = if plan.whole_blocks {
                self.retry_whole_blocks(
                    range_start_lba,
                    pending,
                    out_buf,
                    attempts_per_lba,
                    stats,
                    deadline,
                )?
            } else {
                self.retry_single_sectors(
                    range_start_lba,
                    pending,
                    plan.reverse,
                    out_buf,
                    attempts_per_lba,
                    stats,
                    deadline,
                )?
            };
            still_bad.sort_by_key(|(lba, _)| *lba);
            *pending_bad = still_bad;
        }
        Ok(passes_run)
    }

    fn out_of_retry_time(&self, persistent: &PersistentRetry, started: Instant) -> bool {
        self.retry_time_left(persistent, started).is_zero()
    }

    fn retry_time_left(&self, persistent: &PersistentRetry, started: Instant) -> Duration {
        self.retry_budget(persistent)
            .saturating_sub(started.elapsed())
    }

    fn retry_budget(&self, persistent: &PersistentRetry) -> Duration {
        persistent
            .spot_budget
            .min(persistent.session_budget.saturating_sub(self.retry_time))
    }

    #[allow(clippy::too_many_arguments)]
    fn retry_single_sectors(
        &mut self,
        range_start_lba: u64,
        pending: Vec<(u64, DamageCause)>,
        reverse: bool,
        out_buf: &mut [u8],
        attempts_per_lba: &mut BTreeMap<u64, u32>,
        stats: &mut RecoveryStats,
        deadline: Option<Instant>,
    ) -> Result<Vec<(u64, DamageCause)>, InnerError> {
        // Isolation already tried every sector. Repeating 32 identical L-EC
        // failures can spend the remaining minutes before the next speed or
        // seek. Keep any recovered sectors and switch tactics at the first
        // repeat failure. Salvage mode must still try the whole sweep.
        let ecc = u64::from(self.config.ecc_block_sectors);
        let initially_unreadable_block = deadline.is_some()
            && self.config.mode == RecoveryMode::VerifiedFailClosed
            && attempts_per_lba.len() as u64 == ecc
            && attempts_per_lba
                .keys()
                .all(|&lba| lba / ecc == pending[0].0 / ecc)
            && pending
                .iter()
                .all(|(_, cause)| cause.sense_code() == Some(SenseCode::LEC_UNCORRECTABLE_ERROR));
        let mut still_bad = Vec::new();
        let mut remaining = pending.into_iter();
        while let Some((lba, prev_cause)) = remaining.next() {
            self.check_cancelled()?;
            if deadline.is_some_and(|end| Instant::now() >= end) {
                still_bad.push((lba, prev_cause));
                still_bad.extend(remaining);
                break;
            }
            stats.retry_attempts = stats.retry_attempts.saturating_add(1);
            *attempts_per_lba.entry(lba).or_insert(1) += 1;

            self.retry_lba = Some(lba);
            match self.cache_busted_single_read(lba, reverse, stats) {
                Ok(data) => {
                    write_sectors_into(out_buf, range_start_lba, lba, &data);
                    stats.recovered_sectors = stats.recovered_sectors.saturating_add(1);
                }
                Err(err) if self.is_fatal_transport_error(&err) => {
                    return Err(InnerError::Transport(err));
                }
                Err(err) => {
                    still_bad.push((lba, DamageCause::from_transport_error(&err)));
                    if initially_unreadable_block
                        && err == TransportError::Sense(SenseCode::LEC_UNCORRECTABLE_ERROR)
                    {
                        still_bad.extend(remaining);
                        break;
                    }
                }
            }
        }
        Ok(still_bad)
    }

    /// A full ECC read may return different bytes for a previously good sector.
    /// Only the outstanding sectors can replace bytes in the result.
    fn retry_whole_blocks(
        &mut self,
        range_start_lba: u64,
        pending: Vec<(u64, DamageCause)>,
        out_buf: &mut [u8],
        attempts_per_lba: &mut BTreeMap<u64, u32>,
        stats: &mut RecoveryStats,
        deadline: Option<Instant>,
    ) -> Result<Vec<(u64, DamageCause)>, InnerError> {
        let ecc = u64::from(self.config.ecc_block_sectors);
        let mut blocks: BTreeMap<u64, Vec<(u64, DamageCause)>> = BTreeMap::new();
        for (lba, cause) in pending {
            blocks
                .entry(lba / ecc * ecc)
                .or_default()
                .push((lba, cause));
        }

        let mut still_bad = Vec::new();
        for (block_start, members) in blocks {
            self.check_cancelled()?;
            if deadline.is_some_and(|end| Instant::now() >= end) {
                still_bad.extend(members);
                continue;
            }
            let block_end = self
                .disc_sectors
                .map_or(block_start.saturating_add(ecc), |total| {
                    block_start.saturating_add(ecc).min(total)
                });
            for (lba, _) in &members {
                *attempts_per_lba.entry(*lba).or_insert(1) += 1;
            }
            stats.retry_attempts = stats.retry_attempts.saturating_add(members.len() as u64);
            stats.block_retry_reads = stats.block_retry_reads.saturating_add(1);

            let flags = if self.fua_supported {
                ReadFlags::FUA
            } else {
                ReadFlags::NORMAL
            };
            let count = (block_end - block_start) as u32;
            self.retry_lba = Some(members[0].0);
            match self.read_checked_with_reset(block_start, count, flags, stats) {
                Ok(data) => {
                    for &(lba, _) in &members {
                        let skip = (lba - block_start) as usize * OPTICAL_SECTOR_BYTES;
                        write_sectors_into(
                            out_buf,
                            range_start_lba,
                            lba,
                            &data[skip..skip + OPTICAL_SECTOR_BYTES],
                        );
                    }
                    stats.recovered_sectors =
                        stats.recovered_sectors.saturating_add(members.len() as u64);
                }
                Err(err) if self.is_fatal_transport_error(&err) => {
                    return Err(InnerError::Transport(err));
                }
                Err(err) => {
                    if flags.fua
                        && matches!(err, TransportError::Sense(sense) if sense.is_invalid_cdb_field())
                    {
                        self.fua_supported = false;
                        stats.fua_disabled_fallback = true;
                    }
                    let cause = DamageCause::from_transport_error(&err);
                    still_bad.extend(members.into_iter().map(|(lba, _)| (lba, cause.clone())));
                }
            }
        }
        Ok(still_bad)
    }

    // A second damaged area can stop the displacement read itself. For this
    // spot, try the other side or a greater distance on the next scheduled
    // attempt, without adding commands to the current pass.
    fn far_read_start(&self, lba: u64, inward: bool, policy: &PersistentRetry) -> u64 {
        let len = u64::from(policy.far_read_sectors);
        let mut fallback = None;
        for step in 1..=self.failed_displacements.len() as u64 + 1 {
            let Some(distance) = policy.far_read_distance_sectors.checked_mul(step) else {
                break;
            };
            let before = lba.checked_sub(distance);
            let after = lba
                .checked_add(distance)
                .filter(|_| step == 1 || self.disc_sectors.is_some());
            let sides = if inward {
                [before, after]
            } else {
                [after, before]
            };
            for start in sides.into_iter().flatten() {
                let Some(end) = start.checked_add(len) else {
                    continue;
                };
                if self.disc_sectors.is_some_and(|capacity| end > capacity) {
                    continue;
                }
                fallback.get_or_insert(start);
                if !self
                    .failed_displacements
                    .iter()
                    .any(|bad| start < bad.end_lba() && bad.start_lba < end)
                {
                    return start;
                }
            }
        }
        fallback.unwrap_or(0)
    }

    /// Only completed reads count toward displacement.
    fn far_read(
        &mut self,
        lba: u64,
        inward: bool,
        persistent: &PersistentRetry,
        started: Instant,
        stats: &mut RecoveryStats,
    ) -> Result<FarRead, InnerError> {
        let len = u64::from(persistent.far_read_sectors);
        let start = self.far_read_start(lba, inward, persistent);

        stats.far_reads = stats.far_reads.saturating_add(1);
        let end = start
            .saturating_add(len)
            .min(self.disc_sectors.unwrap_or(u64::MAX));
        let piece = u64::from(self.config.chunk_sectors);
        let mut cursor = start;
        while cursor < end && !self.out_of_retry_time(persistent, started) {
            self.check_cancelled()?;
            let count = (end - cursor).min(piece) as u32;
            match self.read_checked_with_reset(cursor, count, ReadFlags::NORMAL, stats) {
                Ok(_) => cursor = cursor.saturating_add(u64::from(count)),
                Err(err) if self.is_fatal_transport_error(&err) => {
                    return Err(InnerError::Transport(err));
                }
                Err(_) => {
                    self.failed_displacements
                        .push(ExtentRange::new(cursor, u64::from(count)));
                    break;
                }
            }
        }
        Ok(FarRead {
            start,
            sectors: cursor - start,
        })
    }

    /// Reopens the drive through the transport's reopen hook, which can prepare
    /// it again, and checks it is the same drive. This is not a reset the drive
    /// reported, so it does not count against [`RecoveryConfig::max_resets`].
    fn reopen_for_spot(
        &mut self,
        lba: u64,
        max_reopens: u32,
        stats: &mut RecoveryStats,
    ) -> Result<(), TransportError> {
        self.reopens = self.reopens.saturating_add(1);
        stats.reopens = stats.reopens.saturating_add(1);
        uvrip_diag::event!(
            uvrip_diag::Level::Warn,
            "drive_reopen",
            format!(
                "Reopening the drive before more retries at {lba} (reopen {} of {max_reopens})",
                self.reopens,
            ),
            lba = lba,
            reopen = self.reopens,
        );
        self.reopen_verified(stats)?;
        self.resume_speed(stats)
    }

    /// Waits `duration` between passes, stopping early if the rip is cancelled.
    fn rest(&self, duration: Duration) -> Result<(), InnerError> {
        let until = Instant::now() + duration;
        loop {
            self.check_cancelled()?;
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            thread::sleep(left.min(REST_SLICE));
        }
    }

    /// Keeps reads up to [`PersistentRetry::slow_stretch_sectors`] past `after_lba`
    /// at reduced speed. On USB Pioneer slim drives, failed reads came in
    /// clusters a few GB long, and going straight back to full speed after
    /// recovering one ran into the next.
    fn extend_slow_stretch(&mut self, failed_lba: u64, after_lba: u64) {
        let stretch = self.slow_stretch_sectors();
        if stretch == 0 {
            return;
        }
        let until = after_lba.saturating_add(stretch);
        if self.slow_until.is_none() {
            uvrip_diag::event!(
                uvrip_diag::Level::Info,
                "sector_slow_stretch",
                format!(
                    "Requesting reduced speed for the next {} MiB after a failed read at {failed_lba}",
                    sectors_mib(stretch),
                ),
                lba = failed_lba,
                until_lba = until,
            );
        }
        self.slow_until = Some(self.slow_until.map_or(until, |current| current.max(until)));
    }

    fn slow_stretch_sectors(&self) -> u64 {
        self.config
            .persistent
            .as_ref()
            .map_or(0, |persistent| persistent.slow_stretch_sectors)
    }

    fn cache_busted_single_read(
        &mut self,
        lba: u64,
        reverse: bool,
        stats: &mut RecoveryStats,
    ) -> Result<Vec<u8>, TransportError> {
        if self.fua_supported {
            stats.fua_reads = stats.fua_reads.saturating_add(1);
            match self.read_checked_with_reset(lba, 1, ReadFlags::FUA, stats) {
                Ok(data) => return Ok(data),
                Err(TransportError::Sense(sense))
                    if self.session_failure.is_none() && sense.is_invalid_cdb_field() =>
                {
                    // Permanently disable FUA for this session and fall back to >= 32 MiB seek.
                    self.fua_supported = false;
                    stats.fua_disabled_fallback = true;
                }
                Err(err) => return Err(err),
            }
        }

        let target = self.displacement_target(lba, reverse);
        self.displacement_seek_with_reset(target, stats)?;
        self.read_checked_with_reset(lba, 1, ReadFlags::NORMAL, stats)
    }

    #[must_use]
    fn displacement_target(&self, lba: u64, reverse: bool) -> u64 {
        let distance = self
            .config
            .displacement_seek_sectors
            .max(MIN_DISPLACEMENT_SEEK_SECTORS);
        if reverse {
            lba.saturating_add(distance)
        } else {
            lba.checked_sub(distance)
                .unwrap_or_else(|| lba.saturating_add(distance))
        }
    }

    fn displacement_seek_with_reset(
        &mut self,
        target_lba: u64,
        stats: &mut RecoveryStats,
    ) -> Result<(), TransportError> {
        loop {
            stats.displacement_seeks = stats.displacement_seeks.saturating_add(1);
            match self.transport.displacement_seek(target_lba) {
                Ok(()) => return Ok(()),
                Err(error) if error.is_session_reset() => {
                    self.handle_stage4_reset(&error, stats)?;
                }
                Err(err) if err.is_no_medium() => {
                    self.session_failure = Some(err.clone());
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Executes a transport read with bounded session reset handling, strict
    /// transfer-length validation, and [`BlockIntegrityVerifier`] checking.
    fn read_checked_with_reset(
        &mut self,
        lba: u64,
        sector_count: u32,
        flags: ReadFlags,
        stats: &mut RecoveryStats,
    ) -> Result<Vec<u8>, TransportError> {
        let requested_bytes = (sector_count as usize) * OPTICAL_SECTOR_BYTES;
        loop {
            if self
                .cancel_flag
                .as_ref()
                .is_some_and(CancelFlag::is_cancelled)
            {
                return Err(TransportError::Cancelled);
            }

            if let (Some(total), Some(sink)) = (self.disc_sectors, uvrip_diag::current()) {
                sink.optical_read(lba, sector_count, total, self.retry_lba);
            }
            match self.transport.read_sectors(lba, sector_count, flags) {
                Ok(outcome) => {
                    validate_transfer_length(requested_bytes, &outcome)?;
                    if !self.verifier.verify_block(lba, &outcome.data) {
                        return Err(TransportError::IntegrityMismatch { lba });
                    }
                    self.normal_read_succeeded |= !flags.fua;
                    return Ok(outcome.data);
                }
                // 05/24/00 on FUA can mean the flag is unsupported. On a normal
                // READ it rejects the command, not every sector in the buffer.
                Err(TransportError::Sense(sense)) if !flags.fua && sense.is_invalid_cdb_field() => {
                    let limit = self.config.persistent.as_ref().map_or(0, |p| p.max_reopens);
                    uvrip_diag::event!(
                        uvrip_diag::Level::Warn,
                        "drive_read_rejected",
                        format!("The drive rejected a normal read at {lba} ({sense})"),
                        lba = lba,
                        sectors = sector_count,
                    );
                    if !self.normal_read_succeeded || self.reopens >= limit {
                        let error = TransportError::Sense(sense);
                        self.session_failure = Some(error.clone());
                        return Err(error);
                    }
                    self.reopen_for_spot(lba, limit, stats)?;
                }
                Err(error) if error.is_session_reset() => {
                    self.handle_stage4_reset(&error, stats)?;
                }
                Err(err) if err.is_no_medium() => {
                    self.session_failure = Some(err.clone());
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Stage 4: Bounded reset safety gate with mandatory post-reset identity verification.
    fn handle_stage4_reset(
        &mut self,
        error: &TransportError,
        stats: &mut RecoveryStats,
    ) -> Result<(), TransportError> {
        self.reset_and_verify(error, stats)?;
        self.resume_speed(stats)
    }

    fn reset_and_verify(
        &mut self,
        error: &TransportError,
        stats: &mut RecoveryStats,
    ) -> Result<(), TransportError> {
        if self.session_resets >= self.config.max_resets {
            self.session_failure = Some(TransportError::ResetLimitExceeded);
            return Err(TransportError::ResetLimitExceeded);
        }

        self.session_resets = self.session_resets.saturating_add(1);
        stats.resets_performed = stats.resets_performed.saturating_add(1);
        uvrip_diag::event!(
            uvrip_diag::Level::Warn,
            "drive_reset",
            format!(
                "Reopening and verifying the drive after {error} \
                 (reset {} of {})",
                self.session_resets, self.config.max_resets,
            ),
            reset = self.session_resets,
        );

        self.reopen_verified(stats)
    }

    fn reopen_verified(&mut self, stats: &mut RecoveryStats) -> Result<(), TransportError> {
        self.normal_read_succeeded = false;
        let mut reset_result = Ok(());
        for attempt in 0..=REOPEN_BUSY_MAX_RETRIES {
            if self.is_cancelled() {
                self.session_failure = Some(TransportError::Cancelled);
                return Err(TransportError::Cancelled);
            }
            match self.transport.reset_handle() {
                Ok(()) => {
                    reset_result = Ok(());
                    break;
                }
                Err(err) if err.is_transient_busy() && attempt < REOPEN_BUSY_MAX_RETRIES => {
                    if self.rest(REOPEN_BUSY_BACKOFF).is_err() {
                        self.session_failure = Some(TransportError::Cancelled);
                        return Err(TransportError::Cancelled);
                    }
                }
                Err(err) => {
                    reset_result = Err(err);
                    break;
                }
            }
        }
        let result = reset_result.and_then(|()| {
            stats.identity_verifications = stats.identity_verifications.saturating_add(1);
            if self.transport.verify_identity()? {
                Ok(())
            } else {
                Err(TransportError::IdentityChanged)
            }
        });
        if let Err(err) = result {
            if self.is_cancelled() {
                self.session_failure = Some(TransportError::Cancelled);
                return Err(TransportError::Cancelled);
            }
            uvrip_diag::event!(
                uvrip_diag::Level::Error,
                "drive_reopen_failed",
                format!("Could not reopen and verify the drive ({err})"),
            );
            self.session_failure = Some(err.clone());
            return Err(err);
        }
        Ok(())
    }

    fn resume_speed(&mut self, stats: &mut RecoveryStats) -> Result<(), TransportError> {
        if self.current_speed != SpeedPreset::Max {
            self.request_speed(self.current_speed, stats)?;
        }
        Ok(())
    }

    fn apply_speed(
        &mut self,
        preset: SpeedPreset,
        stats: &mut RecoveryStats,
    ) -> Result<(), InnerError> {
        if self.current_speed == preset || self.refused_speeds[speed_index(preset)] {
            return Ok(());
        }
        self.request_speed(preset, stats)
            .map_err(InnerError::Transport)
    }

    fn request_speed(
        &mut self,
        preset: SpeedPreset,
        stats: &mut RecoveryStats,
    ) -> Result<(), TransportError> {
        loop {
            match self.transport.set_speed(preset) {
                Err(error) if error.is_session_reset() => {
                    self.reset_and_verify(&error, stats)?;
                }
                Err(err) if self.is_fatal_transport_error(&err) => return Err(err),
                result => {
                    self.record_speed(preset, &result, stats);
                    return Ok(());
                }
            }
        }
    }

    fn record_speed(
        &mut self,
        preset: SpeedPreset,
        result: &Result<(), TransportError>,
        stats: &mut RecoveryStats,
    ) {
        log_speed_set(preset, result.as_ref().err());
        self.refused_speeds[speed_index(preset)] = result.is_err();
        if result.is_ok() {
            self.current_speed = preset;
            // A transient startup refusal must not strand a later accepted limit.
            self.refused_speeds[speed_index(SpeedPreset::Max)] = false;
            stats.speed_changes = stats.speed_changes.saturating_add(1);
        } else {
            stats.speed_refusals = stats.speed_refusals.saturating_add(1);
        }
    }

    fn restore_after_error(&mut self, stats: &mut RecoveryStats) {
        if self.session_failure.is_none()
            && self.current_speed != SpeedPreset::Max
            && !self.refused_speeds[speed_index(SpeedPreset::Max)]
        {
            let result = self.transport.set_speed(SpeedPreset::Max);
            if result.as_ref().is_err_and(TransportError::is_session_reset) {
                self.session_failure = result.err();
                return;
            }
            self.record_speed(SpeedPreset::Max, &result, stats);
        }
    }
}

/// Logs whether the drive accepted a read speed. Accepting the command does not
/// prove the drive slowed down, but a refusal shows it did not.
fn log_speed_set(preset: SpeedPreset, refused: Option<&TransportError>) {
    match refused {
        None => uvrip_diag::event!(
            uvrip_diag::Level::Info,
            "drive_speed",
            format!("The drive accepted a read speed of {}", speed_label(preset)),
            speed = speed_label(preset),
        ),
        Some(err) => uvrip_diag::event!(
            uvrip_diag::Level::Warn,
            "drive_speed_refused",
            format!(
                "The drive refused a read speed of {} ({err}), so reads go on at its \
                 current speed",
                speed_label(preset),
            ),
            speed = speed_label(preset),
        ),
    }
}

fn log_retry_pass(
    pass: u32,
    max_passes: u32,
    pending_bad: &[(u64, DamageCause)],
    plan: PassPlan,
    far_read: Option<FarRead>,
    speed_accepted: bool,
) {
    let first_lba = pending_bad[0].0;
    let read = if plan.whole_blocks {
        "whole ECC blocks"
    } else {
        "single sectors"
    };
    let after = far_read
        .filter(|away| away.sectors > 0)
        .map_or_else(String::new, |away| {
            format!(", after reading {} sectors at {}", away.sectors, away.start)
        });
    let speed = if speed_accepted {
        speed_label(plan.speed)
    } else {
        "drive declined speed request"
    };
    uvrip_diag::event!(
        uvrip_diag::Level::Warn,
        "sector_retry_pass",
        format!(
            "Retry pass {pass} of up to {max_passes} for {} bad sector(s) starting at \
             {first_lba}: {speed}, {read}{after}",
            pending_bad.len(),
        ),
        pass = pass,
        bad_sectors = pending_bad.len(),
        first_lba = first_lba,
        speed = speed_label(plan.speed),
        speed_accepted = speed_accepted,
        whole_blocks = plan.whole_blocks,
        far_read = far_read.is_some(),
        far_read_lba = far_read.map_or(0, |away| away.start),
        far_read_sectors = far_read.map_or(0, |away| away.sectors),
    );
}

fn write_sectors_into(out_buf: &mut [u8], range_start_lba: u64, sector_lba: u64, data: &[u8]) {
    let offset_sectors = (sector_lba - range_start_lba) as usize;
    let byte_offset = offset_sectors * OPTICAL_SECTOR_BYTES;
    out_buf[byte_offset..byte_offset + data.len()].copy_from_slice(data);
}

fn referenced_subranges(
    start_lba: u64,
    sector_count: u32,
    extents: Option<&[ExtentRange]>,
) -> (Vec<(u64, u32)>, u64) {
    let Some(extents) = extents else {
        return (vec![(start_lba, sector_count)], 0);
    };

    let range_end = start_lba.saturating_add(u64::from(sector_count));
    let mut clipped: Vec<(u64, u64)> = extents
        .iter()
        .filter_map(|ext| {
            let s = ext.start_lba.max(start_lba);
            let e = ext.end_lba().min(range_end);
            (s < e).then_some((s, e))
        })
        .collect();

    clipped.sort_unstable();

    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in clipped {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }

    let covered: u64 = merged
        .iter()
        .map(|(s, e)| e - s)
        .fold(0u64, u64::saturating_add);
    let skipped = u64::from(sector_count).saturating_sub(covered);

    let subranges = merged
        .into_iter()
        .map(|(s, e)| (s, (e - s) as u32))
        .collect();
    (subranges, skipped)
}
