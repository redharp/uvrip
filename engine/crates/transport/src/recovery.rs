//! 6-stage scratched-disc and optical transport error-recovery state machine.
//!
//! Stages:
//! - Stage 0: Bulk read + strict transfer-length validation + block integrity verification.
//! - Stage 1: Sense & extent triage (skip unreferenced LBAs with 0 retries; route `06/29/00` to Stage 4).
//! - Stage 2: ECC-aligned bisection (`chunk -> 32 [BD] / 16 [DVD] -> 1` sector) to salvage clean sectors.
//! - Stage 3: Cache-busted (`FUA=1` or `>= 32 MiB` displacement seek fallback on `05/24/00`) +
//!   speed-stepped (`Medium2x -> Slow1x`, restoring `Max` on exit) + alternating forward/reverse retries.
//! - Stage 4: Bounded transport reset gate (`max_resets`, default 2) with mandatory `verify_identity()`.
//! - Stage 5: Honest outcome (`VerifiedFailClosed` fails closed; `Salvage` emits explicit `DamageMap`).

use std::collections::BTreeMap;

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

const fn is_fatal_transport_error(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::IdentityChanged
            | TransportError::ResetLimitExceeded
            | TransportError::Cancelled
    )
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
    current_speed: SpeedPreset,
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
            current_speed: SpeedPreset::Max,
        }
    }

    /// Attaches a cooperative [`CancelFlag`] checked between recovery steps.
    #[must_use]
    pub fn with_cancel_flag(mut self, cancel_flag: CancelFlag) -> Self {
        self.cancel_flag = Some(cancel_flag);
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
    /// Always restores [`SpeedPreset::Max`] before returning, regardless of
    /// success or error.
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

        let result = self.read_range_inner(start_lba, sector_count, &mut stats);
        self.restore_max_speed(&mut stats);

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
                let chunk_len = (sub_end - cursor).min(u64::from(self.config.chunk_sectors)) as u32;
                stats.bulk_reads = stats.bulk_reads.saturating_add(1);

                match self.read_checked_with_reset(cursor, chunk_len, ReadFlags::NORMAL, stats) {
                    Ok(data) => {
                        write_sectors_into(&mut out_buf, start_lba, cursor, &data);
                    }
                    Err(err) if is_fatal_transport_error(&err) => {
                        return Err(InnerError::Transport(err));
                    }
                    Err(err) => {
                        self.recover_failed_chunk(
                            start_lba,
                            cursor,
                            chunk_len,
                            &err,
                            &mut out_buf,
                            &mut damage_map,
                            stats,
                        )?;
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
    ) -> Result<(), InnerError> {
        let mut pending_bad: Vec<(u64, DamageCause)> = Vec::new();
        let ecc = u64::from(self.config.ecc_block_sectors);
        let chunk_end = chunk_lba.saturating_add(u64::from(chunk_len));

        if chunk_len == 1 {
            pending_bad.push((chunk_lba, DamageCause::from_transport_error(initial_err)));
        } else if u64::from(chunk_len) <= ecc {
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
                        Err(err) if is_fatal_transport_error(&err) => {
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

        self.retry_isolated_sectors(range_start_lba, pending_bad, out_buf, damage_map, stats)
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
                Err(err) if is_fatal_transport_error(&err) => {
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
    ) -> Result<(), InnerError> {
        pending_bad.sort_by_key(|(lba, _)| *lba);
        let mut attempts_per_lba: BTreeMap<u64, u32> =
            pending_bad.iter().map(|(lba, _)| (*lba, 1)).collect();

        for pass in 0..self.config.max_retries {
            if pending_bad.is_empty() {
                break;
            }
            self.check_cancelled()?;

            let desired_speed = if pass == 0 {
                SpeedPreset::Medium2x
            } else {
                SpeedPreset::Slow1x
            };
            self.apply_speed(desired_speed, stats)?;

            let reverse = pass % 2 == 1;
            if reverse {
                stats.reverse_passes = stats.reverse_passes.saturating_add(1);
                pending_bad.reverse();
            }

            let mut still_bad = Vec::new();
            for (lba, _prev_cause) in pending_bad {
                self.check_cancelled()?;
                stats.retry_attempts = stats.retry_attempts.saturating_add(1);
                *attempts_per_lba.entry(lba).or_insert(1) += 1;

                match self.cache_busted_single_read(lba, reverse, stats) {
                    Ok(data) => {
                        write_sectors_into(out_buf, range_start_lba, lba, &data);
                        stats.recovered_sectors = stats.recovered_sectors.saturating_add(1);
                    }
                    Err(err) if is_fatal_transport_error(&err) => {
                        return Err(InnerError::Transport(err));
                    }
                    Err(err) => {
                        still_bad.push((lba, DamageCause::from_transport_error(&err)));
                    }
                }
            }

            still_bad.sort_by_key(|(lba, _)| *lba);
            pending_bad = still_bad;
        }

        if pending_bad.is_empty() {
            return Ok(());
        }

        // Stage 5: Honest outcome.
        pending_bad.sort_by_key(|(lba, _)| *lba);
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
                Err(TransportError::Sense(sense)) if sense.is_invalid_cdb_field() => {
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
                Err(TransportError::Sense(sense)) if sense.is_unit_attention_reset() => {
                    self.handle_stage4_reset(stats)?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Executes a transport read with Stage 4 `06/29/00` reset handling, strict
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

            match self.transport.read_sectors(lba, sector_count, flags) {
                Ok(outcome) => {
                    validate_transfer_length(requested_bytes, &outcome)?;
                    if !self.verifier.verify_block(lba, &outcome.data) {
                        return Err(TransportError::IntegrityMismatch { lba });
                    }
                    return Ok(outcome.data);
                }
                Err(TransportError::Sense(sense)) if sense.is_unit_attention_reset() => {
                    self.handle_stage4_reset(stats)?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Stage 4: Bounded reset safety gate with mandatory post-reset identity verification.
    fn handle_stage4_reset(&mut self, stats: &mut RecoveryStats) -> Result<(), TransportError> {
        if self.session_resets >= self.config.max_resets {
            return Err(TransportError::ResetLimitExceeded);
        }

        self.session_resets = self.session_resets.saturating_add(1);
        stats.resets_performed = stats.resets_performed.saturating_add(1);

        self.transport.reset_handle()?;

        stats.identity_verifications = stats.identity_verifications.saturating_add(1);
        let identity_ok = self.transport.verify_identity()?;
        if !identity_ok {
            return Err(TransportError::IdentityChanged);
        }

        // Re-apply reduced speed after bus reset if we were already stepped down.
        if self.current_speed != SpeedPreset::Max {
            let _ = self.transport.set_speed(self.current_speed);
        }

        Ok(())
    }

    fn apply_speed(
        &mut self,
        preset: SpeedPreset,
        stats: &mut RecoveryStats,
    ) -> Result<(), InnerError> {
        if self.current_speed == preset {
            return Ok(());
        }
        match self.transport.set_speed(preset) {
            Ok(()) => {
                self.current_speed = preset;
                stats.speed_changes = stats.speed_changes.saturating_add(1);
                Ok(())
            }
            Err(err) if is_fatal_transport_error(&err) => Err(InnerError::Transport(err)),
            Err(TransportError::Sense(sense)) if sense.is_unit_attention_reset() => {
                self.handle_stage4_reset(stats)
                    .map_err(InnerError::Transport)?;
                if self.transport.set_speed(preset).is_ok() {
                    self.current_speed = preset;
                    stats.speed_changes = stats.speed_changes.saturating_add(1);
                }
                Ok(())
            }
            // Speed control is best-effort if a bridge does not support SET STREAMING.
            Err(_) => Ok(()),
        }
    }

    fn restore_max_speed(&mut self, stats: &mut RecoveryStats) {
        if self.current_speed != SpeedPreset::Max {
            let _ = self.transport.set_speed(SpeedPreset::Max);
            self.current_speed = SpeedPreset::Max;
            stats.speed_changes = stats.speed_changes.saturating_add(1);
        }
    }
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
