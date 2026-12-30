//! Stateful mock optical block transport with deterministic fault injection
//! covering USB-bridge short transfers, SCSI medium errors, FUA rejections,
//! silent `GOOD` bit flips, and mid-rip `06/29/00` unit attention resets.

use std::collections::BTreeMap;

use serde::Serialize;
use thiserror::Error;

use crate::udf250::{Udf250Volume, SECTOR_SIZE};

/// SCSI fixed sense triplet `(Sense Key, ASC, ASCQ)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScsiSense {
    pub sense_key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl ScsiSense {
    /// Creates a `ScsiSense` from a `(SK, ASC, ASCQ)` tuple.
    #[must_use]
    pub const fn from_tuple(sense: (u8, u8, u8)) -> Self {
        Self {
            sense_key: sense.0,
            asc: sense.1,
            ascq: sense.2,
        }
    }

    /// Returns `(sense_key, asc, ascq)`.
    #[must_use]
    pub const fn as_tuple(self) -> (u8, u8, u8) {
        (self.sense_key, self.asc, self.ascq)
    }

    /// `03/11/00` — Medium Error / Unrecovered Read Error.
    pub const UNRECOVERED_READ_ERROR: Self = Self::from_tuple((0x03, 0x11, 0x00));
    /// `03/11/05` — Medium Error / L-EC Uncorrectable Error.
    pub const LEC_UNCORRECTABLE_ERROR: Self = Self::from_tuple((0x03, 0x11, 0x05));
    /// `05/24/00` — Illegal Request / Invalid Field in CDB (FUA rejected).
    pub const INVALID_FIELD_IN_CDB: Self = Self::from_tuple((0x05, 0x24, 0x00));
    /// `06/29/00` — Unit Attention / Power On, Reset, or Bus Device Reset Occurred.
    pub const POWER_ON_OR_RESET: Self = Self::from_tuple((0x06, 0x29, 0x00));
}

/// Injectable optical transport fault modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum TransportFault {
    /// Reproduces USB-bridge short incoming transfers that falsely report
    /// `residual == 0` with `GOOD` status (e.g. BP60 bridge discrepancies).
    ShortTransferZeroResidual { lba: u32, returned_bytes: usize },
    /// Returns SCSI Check Condition with `(SK, ASC, ASCQ)` (e.g. `03/11/00`,
    /// `03/11/05`) whenever the requested range touches `lba`.
    MediumError { lba: u32, sense: (u8, u8, u8) },
    /// Rejects any `READ(12)` with `FUA = 1` using `05/24/00` (Invalid Field in CDB).
    RejectFua,
    /// Returns `GOOD` with `residual == 0` while silently flipping a bit at
    /// `byte_offset` within `lba`.
    SilentBitFlip { lba: u32, byte_offset: usize },
    /// Triggers a one-shot `06/29/00` Unit Attention reset once `after_reads`
    /// prior reads have been issued, marking volatile drive session state lost.
    UnitAttentionReset { after_reads: usize },
}

/// Sector read request issued to [`MockOpticalTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ReadRequest {
    pub lba: u32,
    pub sector_count: u32,
    pub fua: bool,
}

impl ReadRequest {
    /// Creates a standard non-FUA read request.
    #[must_use]
    pub const fn new(lba: u32, sector_count: u32) -> Self {
        Self {
            lba,
            sector_count,
            fua: false,
        }
    }

    /// Creates a `FUA = 1` cache-bypassing read request.
    #[must_use]
    pub const fn with_fua(lba: u32, sector_count: u32) -> Self {
        Self {
            lba,
            sector_count,
            fua: true,
        }
    }
}

/// Successful transport response payload and reported residual metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadResponse {
    pub data: Vec<u8>,
    pub expected_bytes: usize,
    pub reported_residual: usize,
}

impl ReadResponse {
    /// Returns `true` when fewer bytes arrived than requested while the bridge
    /// erroneously reported zero residual.
    #[must_use]
    pub fn is_short_transfer_zero_residual(&self) -> bool {
        self.data.len() < self.expected_bytes && self.reported_residual == 0
    }
}

/// Transport error raised by [`MockOpticalTransport::read_sectors`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TransportError {
    #[error(
        "SCSI check condition: SK={:#04x} ASC={:#04x} ASCQ={:#04x}",
        .0.sense_key,
        .0.asc,
        .0.ascq
    )]
    ScsiCheckCondition(ScsiSense),
    #[error("LBA range {lba}..+{sector_count} exceeds disc capacity {total_sectors}")]
    OutOfRange {
        lba: u32,
        sector_count: u32,
        total_sectors: u32,
    },
}

#[derive(Debug, Clone)]
struct ResetFaultState {
    after_reads: usize,
    fired: bool,
}

/// Stateful in-memory optical transport supporting sparse sector storage and
/// deterministic fault injection.
#[derive(Debug, Clone)]
pub struct MockOpticalTransport {
    sectors: BTreeMap<u32, [u8; SECTOR_SIZE]>,
    total_sectors: u32,
    faults: Vec<TransportFault>,
    reset_states: Vec<ResetFaultState>,
    total_reads: usize,
    fua_reads: usize,
    reset_events: usize,
    volatile_state_intact: bool,
    history: Vec<ReadRequest>,
}

impl MockOpticalTransport {
    /// Creates an empty sparse mock transport of `total_sectors` 2048-byte sectors.
    #[must_use]
    pub fn new(total_sectors: u32) -> Self {
        Self {
            sectors: BTreeMap::new(),
            total_sectors,
            faults: Vec::new(),
            reset_states: Vec::new(),
            total_reads: 0,
            fua_reads: 0,
            reset_events: 0,
            volatile_state_intact: true,
            history: Vec::new(),
        }
    }

    /// Creates a mock transport preloaded with all sectors of a [`Udf250Volume`].
    #[must_use]
    pub fn from_udf_volume(volume: &Udf250Volume) -> Self {
        Self {
            sectors: volume.sectors.clone(),
            total_sectors: volume.total_sectors,
            faults: Vec::new(),
            reset_states: Vec::new(),
            total_reads: 0,
            fua_reads: 0,
            reset_events: 0,
            volatile_state_intact: true,
            history: Vec::new(),
        }
    }

    /// Writes a 2048-byte sector at `lba`.
    pub fn write_sector(&mut self, lba: u32, data: [u8; SECTOR_SIZE]) {
        if lba >= self.total_sectors {
            self.total_sectors = lba + 1;
        }
        self.sectors.insert(lba, data);
    }

    /// Registers an injectable fault rule on this transport.
    pub fn inject_fault(&mut self, fault: TransportFault) {
        if let TransportFault::UnitAttentionReset { after_reads } = fault {
            self.reset_states.push(ResetFaultState {
                after_reads,
                fired: false,
            });
        }
        self.faults.push(fault);
    }

    /// Returns total read calls processed so far (including failed calls).
    #[must_use]
    pub const fn total_reads(&self) -> usize {
        self.total_reads
    }

    /// Returns how many read requests had `fua == true`.
    #[must_use]
    pub const fn fua_reads(&self) -> usize {
        self.fua_reads
    }

    /// Returns how many `06/29/00` unit attention resets have fired.
    #[must_use]
    pub const fn reset_events(&self) -> usize {
        self.reset_events
    }

    /// Returns `false` after a `06/29/00` reset until [`Self::reconfirm_volatile_state`]
    /// is called by recovery logic.
    #[must_use]
    pub const fn volatile_state_intact(&self) -> bool {
        self.volatile_state_intact
    }

    /// Marks volatile session state re-verified after a Stage 4 reset recovery.
    pub fn reconfirm_volatile_state(&mut self) {
        self.volatile_state_intact = true;
    }

    /// Returns the chronological log of all issued [`ReadRequest`]s.
    #[must_use]
    pub fn history(&self) -> &[ReadRequest] {
        &self.history
    }

    /// Executes a sector read request, applying any matching injected faults.
    pub fn read_sectors(&mut self, req: ReadRequest) -> Result<ReadResponse, TransportError> {
        let prior_reads = self.total_reads;
        self.total_reads += 1;
        if req.fua {
            self.fua_reads += 1;
        }
        self.history.push(req);

        // 1. Stateful Unit Attention reset check (fires once when prior_reads == after_reads).
        for state in &mut self.reset_states {
            if !state.fired && prior_reads == state.after_reads {
                state.fired = true;
                self.reset_events += 1;
                self.volatile_state_intact = false;
                return Err(TransportError::ScsiCheckCondition(
                    ScsiSense::POWER_ON_OR_RESET,
                ));
            }
        }

        // 2. Reject FUA if configured.
        if req.fua && self.faults.contains(&TransportFault::RejectFua) {
            return Err(TransportError::ScsiCheckCondition(
                ScsiSense::INVALID_FIELD_IN_CDB,
            ));
        }

        // 3. Bounds check.
        let end_lba = req.lba.saturating_add(req.sector_count);
        if end_lba > self.total_sectors {
            return Err(TransportError::OutOfRange {
                lba: req.lba,
                sector_count: req.sector_count,
                total_sectors: self.total_sectors,
            });
        }

        // 4. MediumError check for any touched LBA.
        for fault in &self.faults {
            if let TransportFault::MediumError { lba, sense } = *fault {
                if lba >= req.lba && lba < end_lba {
                    return Err(TransportError::ScsiCheckCondition(ScsiSense::from_tuple(
                        sense,
                    )));
                }
            }
        }

        // 5. Assemble sector bytes and apply any SilentBitFlip faults.
        let expected_bytes = (req.sector_count as usize) * SECTOR_SIZE;
        let mut data = Vec::with_capacity(expected_bytes);
        for lba in req.lba..end_lba {
            let mut sector = self
                .sectors
                .get(&lba)
                .copied()
                .unwrap_or([0u8; SECTOR_SIZE]);
            for fault in &self.faults {
                if let TransportFault::SilentBitFlip {
                    lba: flip_lba,
                    byte_offset,
                } = *fault
                {
                    if flip_lba == lba && byte_offset < SECTOR_SIZE {
                        sector[byte_offset] ^= 0x01;
                    }
                }
            }
            data.extend_from_slice(&sector);
        }

        // 6. Apply ShortTransferZeroResidual if any touched LBA matches.
        for fault in &self.faults {
            if let TransportFault::ShortTransferZeroResidual {
                lba,
                returned_bytes,
            } = *fault
            {
                if lba >= req.lba && lba < end_lba {
                    let truncated = returned_bytes.min(data.len());
                    data.truncate(truncated);
                    return Ok(ReadResponse {
                        data,
                        expected_bytes,
                        reported_residual: 0,
                    });
                }
            }
        }

        Ok(ReadResponse {
            data,
            expected_bytes,
            reported_residual: 0,
        })
    }

    /// Convenience helper to read a single 2048-byte sector (for plugging directly
    /// into [`crate::udf250::read_udf250_file`]).
    pub fn read_single_sector(&mut self, lba: u32) -> Result<[u8; SECTOR_SIZE], String> {
        let resp = self
            .read_sectors(ReadRequest::new(lba, 1))
            .map_err(|e| e.to_string())?;
        if resp.is_short_transfer_zero_residual() || resp.data.len() != SECTOR_SIZE {
            return Err(format!(
                "short transfer at LBA {lba}: got {} of {SECTOR_SIZE} bytes (reported_residual={})",
                resp.data.len(),
                resp.reported_residual
            ));
        }
        let mut out = [0u8; SECTOR_SIZE];
        out.copy_from_slice(&resp.data);
        Ok(out)
    }
}
