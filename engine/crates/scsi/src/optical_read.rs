//! Real SCSI optical sector transport implementing [`uvrip_transport::OpticalReadTransport`].

use std::fmt;
use std::io;
use std::time::{Duration, Instant};

use uvrip_drive_init::scsi::{
    has_benign_driver_status, DataTransfer, ScsiRequest, ScsiResponse, ScsiTransport,
};
use uvrip_transport::limits::AdapterLimits;
use uvrip_transport::{
    OpticalReadTransport, RawReadOutcome, ReadCommand, ReadFlags, ReadProfile, SenseCode,
    SpeedPreset, TransportError, OPTICAL_SECTOR_BYTES,
};

use crate::{AccessMode, NativeScsiDevice};

const TEST_UNIT_READY_CDB: [u8; 6] = [0x00, 0, 0, 0, 0, 0];
const INQUIRY_36_CDB: [u8; 6] = [0x12, 0, 0, 0, 36, 0];
const READ_CAPACITY_10_CDB: [u8; 10] = [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0];

const INQUIRY_TIMEOUT: Duration = Duration::from_secs(10);
const CAPACITY_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(15);
const READY_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(100);

const SCSI_STATUS_GOOD: u8 = 0x00;
const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;

const FUA_FLAG: u8 = 0x08;
const SENSE_ILLEGAL_OPCODE: SenseCode = SenseCode::new(0x05, 0x20, 0x00);

const READ_DISC_STRUCTURE_OPCODE: u8 = 0xAD;
const REPORT_KEY_OPCODE: u8 = 0xA4;
const SEND_KEY_OPCODE: u8 = 0xA3;
const DISC_STRUCTURE_MEDIA_ID: u8 = 0x06;
const DISC_STRUCTURE_MKB: u8 = 0x07;
const KEY_FORMAT_AGID_CPPM: u8 = 0x00;
const KEY_FORMAT_AGID_CPRM: u8 = 0x11;
const KEY_FORMAT_INVALIDATE_AGID: u8 = 0x3F;
const MAX_MKB_PACKS: u8 = 64;
const MAX_MKB_PACK_BYTES: usize = crate::request::MAX_MKB_PACK_TRANSFER;

const fn is_copy_protection_sense(sense: SenseCode) -> bool {
    sense.key == 0x05 && sense.asc == 0x6F
}

/// Mockable MMC DVD-Audio CPPM structure and key reader.
///
/// Decouples CPPM Album Identifier (`READ DISC STRUCTURE` format `0x06`) and
/// Media Key Block (`READ DISC STRUCTURE` format `0x07`) reads from concrete
/// hardware transports without modifying existing Blu-ray/UHD sector paths.
pub trait DvdaKeyTransport {
    /// Reads the 64-bit (8-byte) DVD-Audio Media Identifier / Album Identifier
    /// from `READ DISC STRUCTURE (0xAD)` format `0x06` (bytes `4..12`), acquiring
    /// and releasing an MMC AGID when required by the drive.
    fn read_dvda_media_id(&mut self) -> Result<[u8; 8], TransportError>;

    /// Reads the 56-bit (7-byte) Media Identifier slice (`media_id[1..8]`) for
    /// callers operating on 56-bit key-schedule inputs.
    fn read_dvda_media_id_56(&mut self) -> Result<[u8; 7], TransportError> {
        let id = self.read_dvda_media_id()?;
        Ok([id[1], id[2], id[3], id[4], id[5], id[6], id[7]])
    }

    /// Reads the complete Media Key Block (MKB) via `READ DISC STRUCTURE (0xAD)`
    /// format `0x07` across all available packs.
    fn read_dvda_mkb(&mut self) -> Result<Vec<u8>, TransportError>;
}

const fn is_transient_not_ready(sense: SenseCode) -> bool {
    sense.key == 0x02 && sense.asc == 0x04 && matches!(sense.ascq, 0x00 | 0x01 | 0x07 | 0x08)
}

type ReopenCallback<T> = Box<dyn FnMut() -> io::Result<T> + Send>;

/// Optical sector transport issuing SCSI `READ(10)` or `READ(12)`, `SET CD SPEED`,
/// `SEEK(10)`, and `INQUIRY` commands over a [`ScsiTransport`].
pub struct ScsiOpticalTransport<T: ScsiTransport> {
    transport: Option<T>,
    command: ReadCommand,
    identity: [u8; 28],
    total_sectors: u32,
    max_sectors: u32,
    reopen: Option<ReopenCallback<T>>,
    restore_speed_on_close: bool,
}

impl<T: ScsiTransport> fmt::Debug for ScsiOpticalTransport<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScsiOpticalTransport")
            .field("open", &self.transport.is_some())
            .field("command", &self.command)
            .field("total_sectors", &self.total_sectors)
            .field("max_sectors", &self.max_sectors)
            .field("has_reopen", &self.reopen.is_some())
            .finish_non_exhaustive()
    }
}

impl ScsiOpticalTransport<NativeScsiDevice> {
    /// Opens a native optical drive handle in [`AccessMode::OpticalRead`],
    /// captures its 28-byte INQUIRY identity and `READ CAPACITY(10)` sector count,
    /// applies OS host-adapter transfer limits, and configures handle reopening
    /// for recovery resets (anchored to `ioreg:<service_id>` on macOS).
    pub fn open(device: &str, command: ReadCommand) -> io::Result<Self> {
        let native = NativeScsiDevice::open(device, AccessMode::OpticalRead)?;
        Self::from_native(native, device, command)
    }

    /// Wraps an already-open [`NativeScsiDevice`] (in [`AccessMode::OpticalRead`]),
    /// captures its 28-byte INQUIRY identity and `READ CAPACITY(10)` sector count,
    /// applies OS host-adapter transfer limits, and configures handle reopening.
    pub fn from_native(
        native: NativeScsiDevice,
        device: &str,
        command: ReadCommand,
    ) -> io::Result<Self> {
        let limits = native.adapter_limits();
        let reopen_target = native
            .registry_selector()
            .unwrap_or_else(|| device.to_owned());
        let transport = Self::from_transport(native, command)?.with_adapter_limits(limits);
        Ok(transport
            .with_reopen(move || NativeScsiDevice::open(&reopen_target, AccessMode::OpticalRead)))
    }
}

impl<T: ScsiTransport> ScsiOpticalTransport<T> {
    /// Wraps an already-open [`ScsiTransport`], querying `INQUIRY` (36 bytes) for
    /// the 28-byte vendor/product/revision identity and `READ CAPACITY(10)` for
    /// `total_sectors`.
    pub fn from_transport(mut transport: T, command: ReadCommand) -> io::Result<Self> {
        let identity = query_inquiry(&mut transport)?;
        let total_sectors = query_capacity(&mut transport)?;
        Ok(Self {
            transport: Some(transport),
            command,
            identity,
            total_sectors,
            max_sectors: ReadProfile::MAX_CHUNK_SECTORS,
            reopen: None,
            restore_speed_on_close: false,
        })
    }

    /// Clamps the maximum sectors issued per individual SCSI read command using
    /// OS host-adapter limits. Requests larger than `max_sectors` are split into
    /// sequential SCSI reads without overrunning the host adapter.
    #[must_use]
    pub fn with_adapter_limits(mut self, limits: Option<AdapterLimits>) -> Self {
        if let Some(limits) = limits {
            self.max_sectors = limits.max_sectors.clamp(
                ReadProfile::MIN_CHUNK_SECTORS,
                ReadProfile::MAX_CHUNK_SECTORS,
            );
        }
        self
    }

    /// Returns the maximum sectors issued per individual SCSI read command.
    #[must_use]
    pub const fn max_sectors(&self) -> u32 {
        self.max_sectors
    }

    /// Attaches a reopen callback invoked by [`OpticalReadTransport::reset_handle`].
    #[must_use]
    pub fn with_reopen<F>(mut self, reopen: F) -> Self
    where
        F: FnMut() -> io::Result<T> + Send + 'static,
    {
        self.reopen = Some(Box::new(reopen));
        self
    }

    /// Runs `before` ahead of each reopen after a reset, so a drive whose setup the
    /// reset cleared can be set up again before reads go on. An error from `before`
    /// fails the reopen. Without a reopen callback there is nothing to run it before.
    #[must_use]
    pub fn with_before_reopen<F>(mut self, mut before: F) -> Self
    where
        F: FnMut() -> io::Result<()> + Send + 'static,
        T: 'static,
    {
        if let Some(mut reopen) = self.reopen.take() {
            self.reopen = Some(Box::new(move || {
                before()?;
                reopen()
            }));
        }
        self
    }

    /// Returns the disc's total 2048-byte sector count reported by `READ CAPACITY(10)`.
    #[must_use]
    pub const fn total_sectors(&self) -> u32 {
        self.total_sectors
    }

    /// Vendor, product and revision from the initial INQUIRY for reconnect checks.
    #[must_use]
    pub const fn inquiry_identity(&self) -> [u8; 28] {
        self.identity
    }

    /// Returns the configured SCSI read command (`READ(10)` or `READ(12)`).
    #[must_use]
    pub const fn command(&self) -> ReadCommand {
        self.command
    }

    fn execute(&mut self, request: ScsiRequest<'_>) -> Result<ScsiResponse, TransportError> {
        let transport = self.transport.as_mut().ok_or_else(|| {
            TransportError::Io("optical transport handle is closed after reset failure".to_owned())
        })?;
        let result = transport
            .execute(request)
            .map_err(|error| command_error(&error))
            .and_then(|response| {
                check_response(&response)?;
                Ok(response)
            });
        // A reset can exhaust the reader's reset budget before it tries to reopen.
        if result.as_ref().is_err_and(TransportError::is_session_reset) {
            self.restore_speed_on_close = false;
        }
        result
    }
}

// Match the mounted reader's reset errors without treating a bad sector as a disconnect.
pub(crate) fn command_error(error: &(dyn std::error::Error + 'static)) -> TransportError {
    if let Some(io_err) = error.downcast_ref::<io::Error>() {
        if let Some(code) = io_err.raw_os_error() {
            if cfg!(windows) && matches!(code, 21 | 55 | 433 | 1006 | 1110 | 1167) {
                return TransportError::DriveLost(code);
            }
            if cfg!(target_os = "linux") && matches!(code, 6 | 19 | 108 | 123) {
                return TransportError::DriveLost(code);
            }
            if cfg!(unix) && matches!(code, 6 | 19) {
                return TransportError::DriveLost(code);
            }
        }
        return TransportError::from_io_error(io_err);
    }
    TransportError::Io(error.to_string())
}

impl<T: ScsiTransport> Drop for ScsiOpticalTransport<T> {
    fn drop(&mut self) {
        // A rip can finish or be cancelled between ranges during a slow stretch.
        if self.restore_speed_on_close {
            let _ = self.set_speed(SpeedPreset::Max);
        }
    }
}

impl<T: ScsiTransport> ScsiOpticalTransport<T> {
    fn read_sectors_single(
        &mut self,
        lba32: u32,
        sector_count: u32,
        flags: ReadFlags,
    ) -> Result<RawReadOutcome, TransportError> {
        let flags_byte = if flags.fua { FUA_FLAG } else { 0 };
        let lba_bytes = lba32.to_be_bytes();
        let mut cdb = [0u8; 12];
        let cdb_len = match self.command {
            ReadCommand::Read10 => {
                let blocks16 = u16::try_from(sector_count).map_err(|_| {
                    TransportError::Io(format!(
                        "sector_count {sector_count} exceeds READ(10) range"
                    ))
                })?;
                cdb[0] = ReadCommand::Read10.opcode();
                cdb[1] = flags_byte;
                cdb[2..6].copy_from_slice(&lba_bytes);
                cdb[7..9].copy_from_slice(&blocks16.to_be_bytes());
                10
            }
            ReadCommand::Read12 => {
                cdb[0] = ReadCommand::Read12.opcode();
                cdb[1] = flags_byte;
                cdb[2..6].copy_from_slice(&lba_bytes);
                cdb[6..10].copy_from_slice(&sector_count.to_be_bytes());
                12
            }
        };
        let transfer_bytes = sector_count as usize * OPTICAL_SECTOR_BYTES;
        let resp = self.execute(ScsiRequest {
            cdb: &cdb[..cdb_len],
            transfer: DataTransfer::Read(transfer_bytes),
            timeout: READ_TIMEOUT,
        })?;
        Ok(RawReadOutcome {
            data: resp.data,
            bytes_transferred: resp.transferred,
            csw_residual: u32::try_from(resp.residual).unwrap_or(u32::MAX),
        })
    }
}

impl<T: ScsiTransport> OpticalReadTransport for ScsiOpticalTransport<T> {
    fn read_sectors(
        &mut self,
        lba: u64,
        sector_count: u32,
        flags: ReadFlags,
    ) -> Result<RawReadOutcome, TransportError> {
        if !(ReadProfile::MIN_CHUNK_SECTORS..=ReadProfile::MAX_CHUNK_SECTORS)
            .contains(&sector_count)
        {
            return Err(TransportError::Io(format!(
                "sector_count {sector_count} out of valid SCSI read range {}..={}",
                ReadProfile::MIN_CHUNK_SECTORS,
                ReadProfile::MAX_CHUNK_SECTORS
            )));
        }
        let lba32 = u32::try_from(lba).map_err(|_| {
            TransportError::Io(format!("LBA {lba} exceeds 32-bit SCSI CDB address range"))
        })?;
        let chunk_limit = self.max_sectors.max(ReadProfile::MIN_CHUNK_SECTORS);
        if sector_count <= chunk_limit {
            return self.read_sectors_single(lba32, sector_count, flags);
        }
        let mut combined_data = Vec::with_capacity(sector_count as usize * OPTICAL_SECTOR_BYTES);
        let mut total_transferred = 0usize;
        let mut total_residual = 0u32;
        let mut remaining = sector_count;
        let mut cur_lba = lba;
        while remaining > 0 {
            let chunk = remaining.min(chunk_limit);
            let cur_lba32 = u32::try_from(cur_lba).map_err(|_| {
                TransportError::Io(format!(
                    "LBA {cur_lba} exceeds 32-bit SCSI CDB address range"
                ))
            })?;
            let expected_bytes = chunk as usize * OPTICAL_SECTOR_BYTES;
            let outcome = self.read_sectors_single(cur_lba32, chunk, flags)?;
            let short = outcome.bytes_transferred != expected_bytes
                || outcome.data.len() != expected_bytes
                || outcome.csw_residual != 0;
            combined_data.extend_from_slice(&outcome.data);
            total_transferred = total_transferred.saturating_add(outcome.bytes_transferred);
            total_residual = total_residual.saturating_add(outcome.csw_residual);
            if short {
                break;
            }
            cur_lba = cur_lba.saturating_add(u64::from(chunk));
            remaining -= chunk;
        }
        Ok(RawReadOutcome {
            data: combined_data,
            bytes_transferred: total_transferred,
            csw_residual: total_residual,
        })
    }

    fn set_speed(&mut self, preset: SpeedPreset) -> Result<(), TransportError> {
        let speed_kbps: u16 = match preset {
            SpeedPreset::Max => 0xffff,
            SpeedPreset::Medium2x => 8991,
            SpeedPreset::Slow1x => 4496,
        };
        let speed_bytes = speed_kbps.to_be_bytes();
        let cdb = [
            0xbb,
            0,
            speed_bytes[0],
            speed_bytes[1],
            0xff,
            0xff,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        self.execute(ScsiRequest {
            cdb: &cdb,
            transfer: DataTransfer::Read(0),
            timeout: CONTROL_TIMEOUT,
        })?;
        self.restore_speed_on_close = preset != SpeedPreset::Max;
        Ok(())
    }

    fn displacement_seek(&mut self, target_lba: u64) -> Result<(), TransportError> {
        let max_lba = self.total_sectors.saturating_sub(1);
        let clamped = u32::try_from(target_lba).unwrap_or(max_lba).min(max_lba);
        let lba_bytes = clamped.to_be_bytes();
        let cdb = [
            0x2b,
            0,
            lba_bytes[0],
            lba_bytes[1],
            lba_bytes[2],
            lba_bytes[3],
            0,
            0,
            0,
            0,
        ];
        match self.execute(ScsiRequest {
            cdb: &cdb,
            transfer: DataTransfer::Read(0),
            timeout: CONTROL_TIMEOUT,
        }) {
            Ok(_) => Ok(()),
            Err(TransportError::Sense(sense)) if sense == SENSE_ILLEGAL_OPCODE => {
                match self.read_sectors(u64::from(clamped), 1, ReadFlags::FUA) {
                    Ok(_) => Ok(()),
                    Err(TransportError::Sense(fua_sense)) if fua_sense.is_invalid_cdb_field() => {
                        self.read_sectors(u64::from(clamped), 1, ReadFlags::NORMAL)
                            .map(|_| ())
                    }
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }

    fn reset_handle(&mut self) -> Result<(), TransportError> {
        self.restore_speed_on_close = false;
        if self.reopen.is_none() {
            return Err(TransportError::Io(
                "optical transport has no reopen callback configured".to_owned(),
            ));
        }
        // Release the active OS handle and session reservation before reopening.
        self.transport = None;
        let reopen = self
            .reopen
            .as_mut()
            .expect("reopen callback verified present");
        let fresh = reopen().map_err(|error| command_error(&error))?;
        self.transport = Some(fresh);
        Ok(())
    }

    fn verify_identity(&mut self) -> Result<bool, TransportError> {
        let restore = std::mem::take(&mut self.restore_speed_on_close);
        let resp = self.execute(ScsiRequest {
            cdb: &INQUIRY_36_CDB,
            transfer: DataTransfer::Read(36),
            timeout: INQUIRY_TIMEOUT,
        })?;
        if resp.data.len() < 36 {
            return Err(TransportError::Io(format!(
                "short INQUIRY response: {} bytes (expected >= 36)",
                resp.data.len()
            )));
        }
        let same_drive = resp.data[8..36] == self.identity;
        self.restore_speed_on_close = same_drive && restore;
        Ok(same_drive)
    }
}

impl<T: ScsiTransport> ScsiOpticalTransport<T> {
    /// Issues MMC `REPORT KEY (0xA4)` (key class `0x00`, DVD CSS/CPPM/CPRM).
    pub fn report_key(
        &mut self,
        key_format: u8,
        agid: u8,
        lba: u32,
        alloc_len: u16,
    ) -> Result<Vec<u8>, TransportError> {
        let lba_bytes = lba.to_be_bytes();
        let len_bytes = alloc_len.to_be_bytes();
        let cdb = [
            REPORT_KEY_OPCODE,
            0x00,
            lba_bytes[0],
            lba_bytes[1],
            lba_bytes[2],
            lba_bytes[3],
            0x00,
            0x00,
            len_bytes[0],
            len_bytes[1],
            ((agid & 0x03) << 6) | (key_format & 0x3F),
            0x00,
        ];
        let resp = self.execute(ScsiRequest {
            cdb: &cdb,
            transfer: DataTransfer::Read(usize::from(alloc_len)),
            timeout: CONTROL_TIMEOUT,
        })?;
        Ok(resp.data)
    }

    /// Issues MMC `SEND KEY (0xA3)` (key class `0x00`, DVD CSS/CPPM/CPRM).
    pub fn send_key(
        &mut self,
        key_format: u8,
        agid: u8,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        let param_len = u16::try_from(payload.len()).map_err(|_| {
            TransportError::Io(format!(
                "SEND KEY payload length {} exceeds 16-bit CDB limit",
                payload.len()
            ))
        })?;
        let len_bytes = param_len.to_be_bytes();
        let cdb = [
            SEND_KEY_OPCODE,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            len_bytes[0],
            len_bytes[1],
            ((agid & 0x03) << 6) | (key_format & 0x3F),
            0x00,
        ];
        self.execute(ScsiRequest {
            cdb: &cdb,
            transfer: DataTransfer::Write(payload),
            timeout: CONTROL_TIMEOUT,
        })?;
        Ok(())
    }

    /// Releases an MMC Authentication Grant ID (AGID) via `REPORT KEY` format `0x3F`
    /// (falling back to `SEND KEY` format `0x3F` if required by drive firmware).
    pub fn invalidate_agid(&mut self, agid: u8) -> Result<(), TransportError> {
        match self.report_key(KEY_FORMAT_INVALIDATE_AGID, agid, 0, 0) {
            Ok(_) => Ok(()),
            Err(TransportError::Sense(sense)) if sense.is_invalid_cdb_field() => {
                self.send_key(KEY_FORMAT_INVALIDATE_AGID, agid, &[])
            }
            Err(err) => Err(err),
        }
    }

    /// Acquires an MMC AGID for DVD-Audio CPPM/CPRM (`REPORT KEY` format `0x00`,
    /// falling back to `0x11`), invalidating stale AGIDs once if all slots are busy.
    pub fn acquire_agid(&mut self) -> Result<u8, TransportError> {
        for attempt in 0..2 {
            let result = match self.report_key(KEY_FORMAT_AGID_CPPM, 0, 0, 8) {
                Ok(data) => Ok(data),
                Err(TransportError::Sense(sense)) if sense.is_invalid_cdb_field() => {
                    self.report_key(KEY_FORMAT_AGID_CPRM, 0, 0, 8)
                }
                Err(err) => Err(err),
            };
            match result {
                Ok(data) => {
                    if data.len() < 8 {
                        return Err(TransportError::Io(format!(
                            "short REPORT KEY AGID response: {} bytes (expected 8)",
                            data.len()
                        )));
                    }
                    return Ok((data[7] >> 6) & 0x03);
                }
                Err(TransportError::Sense(sense))
                    if attempt == 0 && is_copy_protection_sense(sense) =>
                {
                    for stale in 0..4u8 {
                        let _ = self.invalidate_agid(stale);
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(TransportError::Io(
            "failed to acquire MMC AGID for DVD-Audio authentication".to_owned(),
        ))
    }

    /// Reads the 8-byte DVD-Audio Media ID / Album Identifier using
    /// `READ DISC STRUCTURE (0xAD)` format `0x06` with the supplied `agid`.
    pub fn read_disc_structure_media_id(&mut self, agid: u8) -> Result<[u8; 8], TransportError> {
        // MMC-5 format 0x06 returns 4-byte header + 8-byte Media ID + optional 8-byte MAC (20 B).
        // Fall back to 12 B if a drive only supports header + 8-byte Media ID.
        let resp = match self.read_disc_structure(DISC_STRUCTURE_MEDIA_ID, 0, agid, 20) {
            Ok(data) => data,
            Err(TransportError::Sense(sense)) if sense.is_invalid_cdb_field() => {
                self.read_disc_structure(DISC_STRUCTURE_MEDIA_ID, 0, agid, 12)?
            }
            Err(err) => return Err(err),
        };
        if resp.len() < 12 {
            return Err(TransportError::Io(format!(
                "short READ DISC STRUCTURE (0x06) response: {} bytes (expected >= 12)",
                resp.len()
            )));
        }
        let mut media_id = [0u8; 8];
        media_id.copy_from_slice(&resp[4..12]);
        Ok(media_id)
    }

    /// Reads one pack (`0..total_packs`) of the DVD-Audio Media Key Block via
    /// `READ DISC STRUCTURE (0xAD)` format `0x07`, returning `(total_packs, pack_payload)`.
    pub fn read_disc_structure_mkb_pack(
        &mut self,
        pack: u8,
        agid: u8,
    ) -> Result<(u8, Vec<u8>), TransportError> {
        let header = self.read_disc_structure(DISC_STRUCTURE_MKB, u32::from(pack), agid, 4)?;
        if header.len() < 4 {
            return Err(TransportError::Io(format!(
                "short READ DISC STRUCTURE (0x07) header: {} bytes (expected 4)",
                header.len()
            )));
        }
        let data_len = usize::from(u16::from_be_bytes([header[0], header[1]]));
        let total_packs = header[3];
        if data_len < 2 {
            return Err(TransportError::Io(format!(
                "invalid MKB structure data length {data_len} in pack {pack}"
            )));
        }
        let total_bytes = data_len.saturating_add(2);
        if total_bytes > MAX_MKB_PACK_BYTES {
            return Err(TransportError::Io(format!(
                "MKB pack {pack} size {total_bytes} bytes exceeds {MAX_MKB_PACK_BYTES}-byte limit"
            )));
        }
        let alloc_len = u16::try_from(total_bytes).map_err(|_| {
            TransportError::Io(format!(
                "MKB pack {pack} allocation length {total_bytes} exceeds u16"
            ))
        })?;
        let full =
            self.read_disc_structure(DISC_STRUCTURE_MKB, u32::from(pack), agid, alloc_len)?;
        if full.len() < 4 {
            return Err(TransportError::Io(format!(
                "short READ DISC STRUCTURE (0x07) pack {pack} response: {} bytes",
                full.len()
            )));
        }
        let payload_len = (data_len - 2).min(full.len() - 4);
        Ok((total_packs, full[4..4 + payload_len].to_vec()))
    }

    fn read_disc_structure(
        &mut self,
        format: u8,
        address: u32,
        agid: u8,
        alloc_len: u16,
    ) -> Result<Vec<u8>, TransportError> {
        let addr_bytes = address.to_be_bytes();
        let len_bytes = alloc_len.to_be_bytes();
        let cdb = [
            READ_DISC_STRUCTURE_OPCODE,
            0x00, // DVD / HD DVD media type
            addr_bytes[0],
            addr_bytes[1],
            addr_bytes[2],
            addr_bytes[3],
            0x00, // layer 0
            format,
            len_bytes[0],
            len_bytes[1],
            (agid & 0x03) << 6,
            0x00,
        ];
        let resp = self.execute(ScsiRequest {
            cdb: &cdb,
            transfer: DataTransfer::Read(usize::from(alloc_len)),
            timeout: CONTROL_TIMEOUT,
        })?;
        Ok(resp.data)
    }
}

impl<T: ScsiTransport> DvdaKeyTransport for ScsiOpticalTransport<T> {
    fn read_dvda_media_id(&mut self) -> Result<[u8; 8], TransportError> {
        match self.read_disc_structure_media_id(0) {
            Ok(id) => Ok(id),
            Err(TransportError::Sense(sense)) if is_copy_protection_sense(sense) => {
                let agid = self.acquire_agid()?;
                let result = self.read_disc_structure_media_id(agid);
                let _ = self.invalidate_agid(agid);
                result
            }
            Err(err) => Err(err),
        }
    }

    fn read_dvda_mkb(&mut self) -> Result<Vec<u8>, TransportError> {
        let mut acquired_agid: Option<u8> = None;
        let (total_packs, first_pack) = match self.read_disc_structure_mkb_pack(0, 0) {
            Ok(pack) => pack,
            Err(TransportError::Sense(sense)) if is_copy_protection_sense(sense) => {
                let agid = self.acquire_agid()?;
                acquired_agid = Some(agid);
                match self.read_disc_structure_mkb_pack(0, agid) {
                    Ok(pack) => pack,
                    Err(err) => {
                        let _ = self.invalidate_agid(agid);
                        return Err(err);
                    }
                }
            }
            Err(err) => return Err(err),
        };

        let pack_count = total_packs.clamp(1, MAX_MKB_PACKS);
        let agid = acquired_agid.unwrap_or(0);
        let mut mkb = first_pack;
        for pack in 1..pack_count {
            match self.read_disc_structure_mkb_pack(pack, agid) {
                Ok((_, data)) => mkb.extend_from_slice(&data),
                Err(err) => {
                    if let Some(id) = acquired_agid {
                        let _ = self.invalidate_agid(id);
                    }
                    return Err(err);
                }
            }
        }
        if let Some(id) = acquired_agid {
            let _ = self.invalidate_agid(id);
        }
        Ok(mkb)
    }
}

fn io_error_with_context(context: &str, err: &(dyn std::error::Error + 'static)) -> io::Error {
    if let Some(io_err) = err.downcast_ref::<io::Error>() {
        return io::Error::new(io_err.kind(), format!("{context}: {io_err}"));
    }
    io::Error::other(format!("{context}: {err}"))
}

pub(crate) fn query_inquiry<T: ScsiTransport>(transport: &mut T) -> io::Result<[u8; 28]> {
    let resp = transport
        .execute(ScsiRequest {
            cdb: &INQUIRY_36_CDB,
            transfer: DataTransfer::Read(36),
            timeout: INQUIRY_TIMEOUT,
        })
        .map_err(|err| io_error_with_context("INQUIRY failed", &err))?;
    check_response(&resp).map_err(|err| io::Error::other(format!("INQUIRY failed: {err}")))?;
    if resp.data.len() < 36 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "short INQUIRY response: {} bytes (expected >= 36)",
                resp.data.len()
            ),
        ));
    }
    let mut identity = [0u8; 28];
    identity.copy_from_slice(&resp.data[8..36]);
    Ok(identity)
}

pub(crate) fn wait_ready<T: ScsiTransport>(
    transport: &mut T,
    timeout: Duration,
    poll_interval: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    let mut unit_attentions = 0u8;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "optical drive did not become ready in time",
            ));
        }
        let resp = transport
            .execute(ScsiRequest {
                cdb: &TEST_UNIT_READY_CDB,
                transfer: DataTransfer::Read(0),
                timeout: remaining.min(INQUIRY_TIMEOUT),
            })
            .map_err(|err| io_error_with_context("TEST UNIT READY failed", &err))?;
        match check_response(&resp) {
            Ok(()) => return Ok(()),
            Err(TransportError::Sense(sense)) if sense.is_no_medium() => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no optical medium present ({sense})"),
                ));
            }
            Err(TransportError::Sense(sense)) if is_transient_not_ready(sense) => {
                let left = deadline.saturating_duration_since(Instant::now());
                let sleep_for = poll_interval.min(left);
                if sleep_for.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "optical drive did not become ready in time",
                    ));
                }
                std::thread::sleep(sleep_for);
            }
            Err(TransportError::Sense(sense)) if sense.key == 0x06 && unit_attentions < 3 => {
                unit_attentions += 1;
            }
            Err(err) => {
                return Err(io::Error::other(format!("TEST UNIT READY failed: {err}")));
            }
        }
    }
}

fn query_capacity<T: ScsiTransport>(transport: &mut T) -> io::Result<u32> {
    query_capacity_with_timing(transport, READY_WAIT_TIMEOUT, READY_POLL_INTERVAL)
}

fn query_capacity_with_timing<T: ScsiTransport>(
    transport: &mut T,
    ready_timeout: Duration,
    poll_interval: Duration,
) -> io::Result<u32> {
    let mut waited_ready = false;
    let mut unit_attentions = 0u8;
    loop {
        let resp = transport
            .execute(ScsiRequest {
                cdb: &READ_CAPACITY_10_CDB,
                transfer: DataTransfer::Read(8),
                timeout: CAPACITY_TIMEOUT,
            })
            .map_err(|err| io_error_with_context("READ CAPACITY(10) failed", &err))?;
        match check_response(&resp) {
            Ok(()) => {
                if resp.data.len() != 8 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "READ CAPACITY(10) returned {} bytes (expected 8)",
                            resp.data.len()
                        ),
                    ));
                }
                let last_lba = u32::from_be_bytes(resp.data[0..4].try_into().unwrap());
                let block_size = u32::from_be_bytes(resp.data[4..8].try_into().unwrap());
                if block_size as usize != OPTICAL_SECTOR_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "unsupported optical sector size {block_size} (expected {OPTICAL_SECTOR_BYTES})"
                        ),
                    ));
                }
                return last_lba.checked_add(1).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "READ CAPACITY(10) sector count overflowed u32",
                    )
                });
            }
            Err(TransportError::Sense(sense)) if sense.is_no_medium() => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no optical medium present ({sense})"),
                ));
            }
            Err(TransportError::Sense(sense)) if is_transient_not_ready(sense) && !waited_ready => {
                waited_ready = true;
                wait_ready(transport, ready_timeout, poll_interval)?;
            }
            Err(TransportError::Sense(sense)) if sense.key == 0x06 && unit_attentions < 3 => {
                unit_attentions += 1;
            }
            Err(err) => {
                return Err(io::Error::other(format!("READ CAPACITY(10) failed: {err}")));
            }
        }
    }
}

fn decode_sense(sense: &[u8]) -> Option<SenseCode> {
    let response_code = sense.first().copied()? & 0x7f;
    match response_code {
        // Fixed format sense (current 0x70, deferred 0x71).
        0x70 | 0x71 if sense.len() >= 3 => {
            let key = sense[2] & 0x0f;
            let asc = sense.get(12).copied().unwrap_or(0);
            let ascq = sense.get(13).copied().unwrap_or(0);
            Some(SenseCode::new(key, asc, ascq))
        }
        // Descriptor format sense (current 0x72, deferred 0x73).
        0x72 | 0x73 if sense.len() >= 4 => {
            let key = sense[1] & 0x0f;
            let asc = sense[2];
            let ascq = sense[3];
            Some(SenseCode::new(key, asc, ascq))
        }
        _ => None,
    }
}

pub(crate) fn check_response(resp: &ScsiResponse) -> Result<(), TransportError> {
    if resp.host_status != 0 {
        if matches!(resp.host_status, 0x01 | 0x05 | 0x08 | 0x0e | 0x0f) {
            return Err(TransportError::DriveLost(i32::from(resp.host_status)));
        }
        return Err(TransportError::Io(format!(
            "SCSI host error (host_status={:#06x}, driver_status={:#06x})",
            resp.host_status, resp.driver_status
        )));
    }
    if resp.scsi_status == SCSI_STATUS_CHECK_CONDITION {
        return match decode_sense(&resp.sense) {
            Some(sense) => Err(TransportError::Sense(sense)),
            None => Err(TransportError::Io(
                "SCSI check condition without valid sense data".to_owned(),
            )),
        };
    }
    if resp.scsi_status != SCSI_STATUS_GOOD {
        return Err(TransportError::Io(format!(
            "SCSI command failed with status {:#04x}",
            resp.scsi_status
        )));
    }
    if !has_benign_driver_status(resp) {
        return Err(TransportError::Io(format!(
            "SCSI driver error (driver_status={:#06x})",
            resp.driver_status
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    use super::*;
    use crate::packet::PassThroughPacket;
    use crate::request::validate_request;

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        cdb: Vec<u8>,
        read_len: Option<usize>,
    }

    struct MockScsi {
        responses: VecDeque<io::Result<ScsiResponse>>,
        recorded: Vec<RecordedRequest>,
        alive: Option<Arc<AtomicBool>>,
    }

    impl MockScsi {
        fn new(responses: impl IntoIterator<Item = ScsiResponse>) -> Self {
            Self {
                responses: responses.into_iter().map(Ok).collect(),
                recorded: Vec::new(),
                alive: None,
            }
        }

        fn with_alive_flag(mut self, alive: Arc<AtomicBool>) -> Self {
            alive.store(true, Ordering::SeqCst);
            self.alive = Some(alive);
            self
        }
    }

    impl Drop for MockScsi {
        fn drop(&mut self) {
            if let Some(flag) = &self.alive {
                flag.store(false, Ordering::SeqCst);
            }
        }
    }

    impl ScsiTransport for MockScsi {
        type Error = io::Error;

        fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
            // Every command emitted by ScsiOpticalTransport must pass AccessMode::OpticalRead validation.
            validate_request(AccessMode::OpticalRead, &request)?;
            let read_len = match request.transfer {
                DataTransfer::Read(n) => Some(n),
                DataTransfer::Write(_) => None,
            };
            self.recorded.push(RecordedRequest {
                cdb: request.cdb.to_vec(),
                read_len,
            });
            self.responses
                .pop_front()
                .expect("mock SCSI transport ran out of responses")
        }
    }

    const LINUX_DRIVER_SENSE: u16 = 0x08;

    fn good_response(data: Vec<u8>) -> ScsiResponse {
        let len = data.len();
        ScsiResponse {
            data,
            sense: Vec::new(),
            scsi_status: SCSI_STATUS_GOOD,
            host_status: 0,
            driver_status: 0,
            transferred: len,
            residual: 0,
        }
    }

    fn inquiry_payload(vendor: [u8; 8], product: &[u8; 16], rev: [u8; 4]) -> Vec<u8> {
        let mut buf = vec![0u8; 36];
        buf[0] = 0x05; // CD/DVD/BD
        buf[8..16].copy_from_slice(&vendor);
        buf[16..32].copy_from_slice(product);
        buf[32..36].copy_from_slice(&rev);
        buf
    }

    fn capacity_payload(total_sectors: u32) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8);
        buf.extend_from_slice(&(total_sectors - 1).to_be_bytes());
        buf.extend_from_slice(&(OPTICAL_SECTOR_BYTES as u32).to_be_bytes());
        buf
    }

    fn fixed_sense(code: u8, key: u8, asc: u8, ascq: u8) -> ScsiResponse {
        let mut sense = vec![0u8; 18];
        sense[0] = code;
        sense[2] = key;
        sense[7] = 10;
        sense[12] = asc;
        sense[13] = ascq;
        ScsiResponse {
            data: Vec::new(),
            sense,
            scsi_status: SCSI_STATUS_CHECK_CONDITION,
            host_status: 0,
            driver_status: LINUX_DRIVER_SENSE,
            transferred: 0,
            residual: OPTICAL_SECTOR_BYTES,
        }
    }

    fn descriptor_sense(code: u8, key: u8, asc: u8, ascq: u8) -> ScsiResponse {
        ScsiResponse {
            data: Vec::new(),
            sense: vec![code, key, asc, ascq, 0, 0, 0, 0],
            scsi_status: SCSI_STATUS_CHECK_CONDITION,
            host_status: 0,
            driver_status: LINUX_DRIVER_SENSE,
            transferred: 0,
            residual: OPTICAL_SECTOR_BYTES,
        }
    }

    #[test]
    fn encodes_read10_and_read12_cdb_bytes_with_fua_and_propagates_residual() {
        // Regression: verifies exact READ(10) vs READ(12) CDB layouts, FUA flag placement,
        // and non-zero residual propagation without silently truncating or fabricating counts.
        let inq = inquiry_payload(*b"PIONEER ", b"BD-RW   BDR-S13U", *b"1.02");
        let cap = capacity_payload(100_000);

        // READ(10) normal + FUA with partial transfer and residual.
        let mock10 = MockScsi::new([
            good_response(inq.clone()),
            good_response(cap.clone()),
            good_response(vec![0xaa; 16 * OPTICAL_SECTOR_BYTES]),
            ScsiResponse {
                data: vec![0xbb; 2 * OPTICAL_SECTOR_BYTES],
                sense: Vec::new(),
                scsi_status: SCSI_STATUS_GOOD,
                host_status: 0,
                driver_status: 0,
                transferred: 2 * OPTICAL_SECTOR_BYTES,
                residual: 2 * OPTICAL_SECTOR_BYTES,
            },
        ]);
        let mut transport10 =
            ScsiOpticalTransport::from_transport(mock10, ReadCommand::Read10).unwrap();
        assert_eq!(transport10.total_sectors(), 100_000);
        assert_eq!(transport10.command(), ReadCommand::Read10);

        let r1 = transport10
            .read_sectors(0x0102_0304, 16, ReadFlags::NORMAL)
            .unwrap();
        assert_eq!(r1.bytes_transferred, 16 * OPTICAL_SECTOR_BYTES);
        assert_eq!(r1.csw_residual, 0);

        let r2 = transport10
            .read_sectors(0x0000_00ff, 4, ReadFlags::FUA)
            .unwrap();
        assert_eq!(r2.bytes_transferred, 2 * OPTICAL_SECTOR_BYTES);
        assert_eq!(r2.csw_residual, (2 * OPTICAL_SECTOR_BYTES) as u32);

        let recorded10 = &transport10.transport.as_ref().unwrap().recorded;
        assert_eq!(
            recorded10[2].cdb,
            vec![0x28, 0x00, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x10, 0x00]
        );
        assert_eq!(recorded10[2].read_len, Some(16 * OPTICAL_SECTOR_BYTES));
        assert_eq!(
            recorded10[3].cdb,
            vec![0x28, 0x08, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x04, 0x00]
        );

        // READ(12) normal + FUA at max 256 sectors (512 KiB).
        let mock12 = MockScsi::new([
            good_response(inq),
            good_response(cap),
            good_response(vec![0x11; 32 * OPTICAL_SECTOR_BYTES]),
            good_response(vec![0x22; 256 * OPTICAL_SECTOR_BYTES]),
        ]);
        let mut transport12 =
            ScsiOpticalTransport::from_transport(mock12, ReadCommand::Read12).unwrap();
        assert_eq!(transport12.command(), ReadCommand::Read12);
        transport12
            .read_sectors(0x0001_0000, 32, ReadFlags::NORMAL)
            .unwrap();
        let max_read = transport12.read_sectors(64, 256, ReadFlags::FUA).unwrap();
        assert_eq!(max_read.bytes_transferred, 256 * OPTICAL_SECTOR_BYTES);

        let recorded12 = &transport12.transport.as_ref().unwrap().recorded;
        assert_eq!(
            recorded12[2].cdb,
            vec![0xa8, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00]
        );
        assert_eq!(
            recorded12[3].cdb,
            vec![0xa8, 0x08, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
        );

        // Out-of-range sector_count or LBA rejected before hitting the SCSI bus.
        assert!(matches!(
            transport12.read_sectors(0, 0, ReadFlags::NORMAL),
            Err(TransportError::Io(_))
        ));
        assert!(matches!(
            transport12.read_sectors(0, 257, ReadFlags::NORMAL),
            Err(TransportError::Io(_))
        ));
        assert!(matches!(
            transport12.read_sectors(u64::from(u32::MAX) + 1, 1, ReadFlags::NORMAL),
            Err(TransportError::Io(_))
        ));
    }

    #[test]
    fn decodes_fixed_and_descriptor_sense_codes_and_detects_identity_mismatch() {
        // Regression: ensures both fixed (0x70/0x71) and descriptor (0x72/0x73) sense frames map
        // to exact SenseCode triplets, and verifies verify_identity detects a swapped drive.
        let inq_orig = inquiry_payload(*b"HL-DT-ST", b"BD-RE  BU40N    ", *b"1.03");
        let inq_other = inquiry_payload(*b"PIONEER ", b"BD-RW   BDR-X13U", *b"1.01");
        let cap = capacity_payload(500);
        let mock = MockScsi::new([
            good_response(inq_orig.clone()),
            good_response(cap),
            fixed_sense(0x70, 0x03, 0x11, 0x05),
            fixed_sense(0xf1, 0x06, 0x29, 0x00), // valid bit 0x80 set on deferred fixed sense
            descriptor_sense(0x72, 0x05, 0x24, 0x00),
            descriptor_sense(0x73, 0x02, 0x3a, 0x00),
            good_response(Vec::new()),
            good_response(inq_orig),
            good_response(inq_other),
        ]);
        let mut transport =
            ScsiOpticalTransport::from_transport(mock, ReadCommand::Read12).unwrap();

        assert_eq!(
            transport.read_sectors(10, 1, ReadFlags::NORMAL),
            Err(TransportError::Sense(SenseCode::LEC_UNCORRECTABLE_ERROR))
        );
        assert_eq!(
            transport.read_sectors(10, 1, ReadFlags::NORMAL),
            Err(TransportError::Sense(SenseCode::UNIT_ATTENTION_RESET))
        );
        assert_eq!(
            transport.read_sectors(10, 1, ReadFlags::FUA),
            Err(TransportError::Sense(SenseCode::INVALID_CDB_FIELD))
        );
        assert_eq!(
            transport.read_sectors(10, 1, ReadFlags::NORMAL),
            Err(TransportError::Sense(SenseCode::new(0x02, 0x3a, 0x00)))
        );
        transport.set_speed(SpeedPreset::Medium2x).unwrap();
        assert!(transport.verify_identity().unwrap());
        assert!(!transport.verify_identity().unwrap());
        // No command is allowed on drop after a swap. The mock has no responses left.
        drop(transport);
    }

    #[cfg(any(unix, windows))]
    mod disconnect {
        use super::*;
        use uvrip_transport::{
            NoopIntegrityVerifier, RecoveringReader, RecoveryConfig, RecoveryError,
        };

        const LOST: i32 = if cfg!(windows) { 55 } else { 19 };

        fn inquiry() -> ScsiResponse {
            good_response(inquiry_payload(*b"PIONEER ", b"BD-RW   BDR-S13U", *b"1.02"))
        }

        fn disconnect_after(responses: impl IntoIterator<Item = ScsiResponse>) -> MockScsi {
            let mut mock = MockScsi::new(responses);
            mock.responses
                .push_back(Err(io::Error::from_raw_os_error(LOST)));
            mock
        }

        #[test]
        fn a_lost_handle_is_distinct_from_an_unreadable_sector() {
            let codes: &[i32] = if cfg!(windows) {
                &[21, 55, 433, 1006, 1110, 1167]
            } else if cfg!(target_os = "linux") {
                &[6, 19, 108, 123]
            } else {
                &[6, 19]
            };
            for &code in codes {
                assert_eq!(
                    command_error(&io::Error::from_raw_os_error(code)),
                    TransportError::DriveLost(code)
                );
            }
            let busy = io::Error::new(io::ErrorKind::WouldBlock, "drive busy");
            assert!(matches!(
                command_error(&busy),
                TransportError::TransientBusy(_)
            ));
            let bad_sector = io::Error::from_raw_os_error(if cfg!(windows) { 23 } else { 5 });
            assert!(matches!(command_error(&bad_sector), TransportError::Io(_)));
        }

        #[test]
        fn a_disconnect_retries_the_whole_read_after_verifying_the_reopened_drive() {
            let initial = disconnect_after([inquiry(), good_response(capacity_payload(500))]);
            let transport = ScsiOpticalTransport::from_transport(initial, ReadCommand::Read12)
                .unwrap()
                .with_reopen(|| {
                    Ok(MockScsi::new([
                        inquiry(),
                        good_response(vec![42; 3 * OPTICAL_SECTOR_BYTES]),
                    ]))
                });
            let mut reader =
                RecoveringReader::new(transport, NoopIntegrityVerifier, RecoveryConfig::default());
            let read = reader.read_range(12, 3).unwrap();
            assert_eq!(read.data, vec![42; 3 * OPTICAL_SECTOR_BYTES]);
            assert_eq!(read.stats.resets_performed, 1);
            assert_eq!(read.stats.single_sector_reads, 0);
            let requests = &reader.transport().transport.as_ref().unwrap().recorded;
            assert_eq!(requests[0].cdb, INQUIRY_36_CDB);
            assert_eq!(requests[1].cdb, [0xa8, 0, 0, 0, 0, 12, 0, 0, 0, 3, 0, 0]);
        }

        #[test]
        fn repeated_disconnects_stop_at_the_session_limit_and_disarm_cleanup() {
            let initial = disconnect_after([inquiry(), good_response(capacity_payload(500))]);
            let mut reopened = Some(disconnect_after([
                inquiry(),
                good_response(vec![]),
                good_response(vec![1; OPTICAL_SECTOR_BYTES]),
                good_response(vec![]),
            ]));
            let transport = ScsiOpticalTransport::from_transport(initial, ReadCommand::Read12)
                .unwrap()
                .with_reopen(move || Ok(reopened.take().expect("only one reopen is allowed")));
            let config = RecoveryConfig {
                max_resets: 1,
                ..RecoveryConfig::default()
            };
            // The first disconnect interrupts the startup speed request.
            let mut reader = RecoveringReader::new(transport, NoopIntegrityVerifier, config)
                .with_startup_speed_reset();
            reader.read_range(12, 1).unwrap();
            let requests = &reader.transport().transport.as_ref().unwrap().recorded;
            assert_eq!(requests[0].cdb, INQUIRY_36_CDB);
            assert_eq!(requests[1].cdb[0], 0xbb);
            reader
                .transport_mut()
                .set_speed(SpeedPreset::Slow1x)
                .unwrap();
            // The second disconnect invalidates the slowed handle. Neither a
            // fallback read nor cleanup may send another command to it.
            for lba in [13, 14] {
                assert!(matches!(
                    reader.read_range(lba, 1),
                    Err(RecoveryError::Transport {
                        error: TransportError::ResetLimitExceeded,
                        ..
                    })
                ));
            }
            assert_eq!(reader.session_resets(), 1);
            drop(reader);
        }
    }

    #[test]
    fn reset_while_slowed_disarms_close_before_any_reopen() {
        let mock = MockScsi::new([
            good_response(inquiry_payload(*b"PIONEER ", b"BD-RW   BDR-S13U", *b"1.02")),
            good_response(capacity_payload(500)),
            good_response(Vec::new()),
            fixed_sense(0x70, 0x06, 0x29, 0x00),
        ]);
        let mut transport =
            ScsiOpticalTransport::from_transport(mock, ReadCommand::Read12).unwrap();
        transport.set_speed(SpeedPreset::Medium2x).unwrap();
        assert_eq!(
            transport.read_sectors(10, 1, ReadFlags::NORMAL),
            Err(TransportError::Sense(SenseCode::UNIT_ATTENTION_RESET))
        );
        // A cleanup speed command would exhaust the mock's responses.
        drop(transport);
    }

    #[test]
    fn set_speed_displacement_seek_fallback_and_reset_handle_drop_before_reopen() {
        // Regression: verifies SET CD SPEED KB/s encodings, SEEK(10) clamping + 05/20/00 fallback
        // to 1-sector FUA read, and that reset_handle drops the old handle before calling reopen
        // (so the OS drive reservation does not self-deadlock with WouldBlock).
        let inq = inquiry_payload(*b"PIONEER ", b"BD-RW   BDR-S13U", *b"1.02");
        let cap = capacity_payload(1000);
        let old_alive = Arc::new(AtomicBool::new(false));
        let mock = MockScsi::new([
            good_response(inq.clone()),
            good_response(cap),
            good_response(Vec::new()),           // SET CD SPEED Max
            good_response(Vec::new()),           // SET CD SPEED Medium2x
            good_response(Vec::new()),           // SET CD SPEED Slow1x
            good_response(Vec::new()),           // SEEK(10) clamped
            fixed_sense(0x70, 0x05, 0x20, 0x00), // SEEK(10) illegal opcode -> fallback
            good_response(vec![0; OPTICAL_SECTOR_BYTES]), // 1-sector FUA fallback read
        ])
        .with_alive_flag(Arc::clone(&old_alive));

        let old_alive_check = Arc::clone(&old_alive);
        let inq_after_reset = inq.clone();
        let mut transport = ScsiOpticalTransport::from_transport(mock, ReadCommand::Read10)
            .unwrap()
            .with_reopen(move || {
                assert!(
                    !old_alive_check.load(Ordering::SeqCst),
                    "previous SCSI handle must be dropped before reopening"
                );
                Ok(MockScsi::new([good_response(inq_after_reset.clone())]))
            });

        transport.set_speed(SpeedPreset::Max).unwrap();
        transport.set_speed(SpeedPreset::Medium2x).unwrap();
        transport.set_speed(SpeedPreset::Slow1x).unwrap();
        transport.displacement_seek(50_000).unwrap(); // clamped to 999
        transport.displacement_seek(123).unwrap(); // 05/20/00 -> 1-sector FUA read at 123

        let recorded = &transport.transport.as_ref().unwrap().recorded;
        assert_eq!(
            recorded[2].cdb,
            vec![0xbb, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            recorded[3].cdb,
            vec![0xbb, 0, 0x23, 0x1f, 0xff, 0xff, 0, 0, 0, 0, 0, 0] // 8991 = 0x231f
        );
        assert_eq!(
            recorded[4].cdb,
            vec![0xbb, 0, 0x11, 0x90, 0xff, 0xff, 0, 0, 0, 0, 0, 0] // 4496 = 0x1190
        );
        assert_eq!(
            recorded[5].cdb,
            vec![0x2b, 0, 0x00, 0x00, 0x03, 0xe7, 0, 0, 0, 0] // 999 = 0x03e7
        );
        assert_eq!(
            recorded[6].cdb,
            vec![0x2b, 0, 0x00, 0x00, 0x00, 0x7b, 0, 0, 0, 0] // 123 = 0x7b
        );
        assert_eq!(
            recorded[7].cdb,
            vec![0x28, 0x08, 0x00, 0x00, 0x00, 0x7b, 0x00, 0x00, 0x01, 0x00]
        );

        assert!(old_alive.load(Ordering::SeqCst));
        transport.reset_handle().unwrap();
        assert!(!old_alive.load(Ordering::SeqCst));
        assert!(transport.verify_identity().unwrap());
    }

    #[test]
    fn a_reset_runs_the_hook_before_reopening_and_a_failed_hook_fails_the_reopen() {
        let inq = inquiry_payload(*b"PIONEER ", b"BD-RW   BDR-S13U", *b"1.02");
        let cap = capacity_payload(1000);
        let steps = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hook_fails = Arc::new(AtomicBool::new(false));
        let (reopen_steps, hook_steps) = (Arc::clone(&steps), Arc::clone(&steps));
        let fail = Arc::clone(&hook_fails);
        let inq_after_reset = inq.clone();
        let mut transport = ScsiOpticalTransport::from_transport(
            MockScsi::new([good_response(inq), good_response(cap)]),
            ReadCommand::Read10,
        )
        .unwrap()
        .with_reopen(move || {
            reopen_steps.lock().unwrap().push("reopen");
            Ok(MockScsi::new([good_response(inq_after_reset.clone())]))
        })
        .with_before_reopen(move || {
            hook_steps.lock().unwrap().push("hook");
            if fail.load(Ordering::SeqCst) {
                return Err(io::Error::other("drive not answering yet"));
            }
            Ok(())
        });

        transport.reset_handle().unwrap();
        assert_eq!(*steps.lock().unwrap(), ["hook", "reopen"]);

        hook_fails.store(true, Ordering::SeqCst);
        let error = transport.reset_handle().unwrap_err();
        assert!(
            error.to_string().contains("drive not answering yet"),
            "{error}"
        );
        assert_eq!(*steps.lock().unwrap(), ["hook", "reopen", "hook"]);
    }

    #[test]
    fn optical_read_mode_enforces_command_allowlist() {
        // Regression: OpticalRead allows discovery, READ(10)/READ(12), SET CD SPEED, and SEEK(10)
        // while blocking writes, vendor/Pioneer buffer CDBs, bad flags, and length mismatches.
        let req = |cdb: &'static [u8], transfer| ScsiRequest {
            cdb,
            transfer,
            timeout: Duration::from_secs(30),
        };
        let read10_256 = req(
            &[0x28, 0x08, 0, 0, 0, 0, 0, 0x01, 0x00, 0],
            DataTransfer::Read(256 * OPTICAL_SECTOR_BYTES),
        );
        let read12_256 = req(
            &[0xa8, 0x00, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0],
            DataTransfer::Read(256 * OPTICAL_SECTOR_BYTES),
        );
        let set_speed = req(
            &[0xbb, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0],
            DataTransfer::Read(0),
        );
        let seek10 = req(&[0x2b, 0, 0, 0, 0, 10, 0, 0, 0, 0], DataTransfer::Read(0));
        let capacity = req(&[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], DataTransfer::Read(8));

        for allowed in [&read10_256, &read12_256, &set_speed, &seek10, &capacity] {
            validate_request(AccessMode::OpticalRead, allowed).unwrap();
            PassThroughPacket::new(AccessMode::OpticalRead, allowed).unwrap();
        }
        for disallowed_readonly in [&read10_256, &read12_256, &set_speed, &seek10] {
            assert_eq!(
                validate_request(AccessMode::ReadOnly, disallowed_readonly)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }

        let write_buf = [0u8; OPTICAL_SECTOR_BYTES];
        for denied in [
            req(
                &[0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0],
                DataTransfer::Write(&write_buf),
            ),
            req(
                &[0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0],
                DataTransfer::Write(&write_buf),
            ),
            req(
                &[0x28, 0x10, 0, 0, 0, 0, 0, 0, 1, 0],
                DataTransfer::Read(2048),
            ),
            req(&[0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0], DataTransfer::Read(0)),
            req(&[0x28, 0, 0, 0, 0, 0, 0, 0, 2, 0], DataTransfer::Read(2048)),
            req(
                &[0xa8, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0],
                DataTransfer::Read(2048),
            ),
            req(
                &[0xbb, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0],
                DataTransfer::Read(4),
            ),
            req(&[0x2b, 0, 0, 0, 0, 10, 0, 0, 0, 0], DataTransfer::Read(4)),
            req(
                &[0x3c, 2, 0xf1, 0, 0, 0, 0, 0, 48, 0],
                DataTransfer::Read(48),
            ),
            req(
                &[0x3b, 2, 0x41, 0xa5, 0xaa, 0xaa, 0, 0, 0, 0],
                DataTransfer::Write(&[]),
            ),
        ] {
            assert_eq!(
                validate_request(AccessMode::OpticalRead, &denied)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "expected PermissionDenied for CDB {:02x?}",
                denied.cdb
            );
        }
    }

    #[test]
    fn optical_read_mode_enforces_512k_read_cap_and_16k_non_read_cap() {
        // Regression: Windows SPTI buffer sizing and request validation permit up to 512 KiB
        // only on validated READ(10)/READ(12) data-in commands, keeping 16 KiB on all others.
        let req = |cdb: &'static [u8], transfer| ScsiRequest {
            cdb,
            transfer,
            timeout: Duration::from_secs(30),
        };
        let read12_256 = req(
            &[0xa8, 0x00, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0],
            DataTransfer::Read(256 * OPTICAL_SECTOR_BYTES),
        );
        let mut spti = PassThroughPacket::new(AccessMode::OpticalRead, &read12_256).unwrap();
        assert_eq!(spti.buffer_mut().len(), 4096 + 256 * OPTICAL_SECTOR_BYTES);

        for oversize in [
            req(
                &[0x28, 0, 0, 0, 0, 0, 0, 0x01, 0x01, 0],
                DataTransfer::Read(257 * OPTICAL_SECTOR_BYTES),
            ),
            req(
                &[0xa8, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01, 0, 0],
                DataTransfer::Read(257 * OPTICAL_SECTOR_BYTES),
            ),
            req(
                &[0x12, 0, 0, 0x40, 0x01, 0],
                DataTransfer::Read(16 * 1024 + 1),
            ),
            req(
                &[0x46, 0, 0, 0, 0, 0, 0, 0x40, 0x01, 0],
                DataTransfer::Read(16 * 1024 + 1),
            ),
        ] {
            assert_eq!(
                validate_request(AccessMode::OpticalRead, &oversize)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput for oversized CDB {:02x?}",
                oversize.cdb
            );
        }
    }

    #[test]
    fn linux_host_disconnect_status_maps_to_drive_lost() {
        // Regression: Linux SG_IO host_status disconnect/reset codes must surface as DriveLost
        // so RecoveringReader triggers Stage 4 handle reset instead of treating them as bad sectors.
        for host_status in [0x01u16, 0x05, 0x08, 0x0e, 0x0f] {
            let resp = ScsiResponse {
                data: Vec::new(),
                sense: Vec::new(),
                scsi_status: SCSI_STATUS_GOOD,
                host_status,
                driver_status: 0,
                transferred: 0,
                residual: 0,
            };
            assert_eq!(
                check_response(&resp),
                Err(TransportError::DriveLost(i32::from(host_status)))
            );
        }

        // Non-disconnect host status (e.g. DID_TIME_OUT = 0x03) stays TransportError::Io.
        let other = ScsiResponse {
            data: Vec::new(),
            sense: Vec::new(),
            scsi_status: SCSI_STATUS_GOOD,
            host_status: 0x03,
            driver_status: 0,
            transferred: 0,
            residual: 0,
        };
        assert!(matches!(check_response(&other), Err(TransportError::Io(_))));
    }

    #[test]
    fn query_capacity_waits_for_spinup_and_reports_no_medium_as_not_found() {
        // Regression: 02/04/01 (becoming ready) must poll TEST UNIT READY until ready instead
        // of failing immediately, and 02/3A/xx (no medium) must return ErrorKind::NotFound.
        let mut spinup_mock = MockScsi::new([
            fixed_sense(0x70, 0x02, 0x04, 0x01), // READ CAPACITY -> becoming ready
            fixed_sense(0x70, 0x02, 0x04, 0x01), // TUR -> still becoming ready
            fixed_sense(0x70, 0x06, 0x28, 0x00), // TUR -> UA cleared
            good_response(Vec::new()),           // TUR -> ready
            good_response(capacity_payload(2048)),
        ]);
        let sectors = query_capacity_with_timing(
            &mut spinup_mock,
            Duration::from_millis(500),
            Duration::from_millis(1),
        )
        .unwrap();
        assert_eq!(sectors, 2048);
        assert_eq!(spinup_mock.recorded.len(), 5);
        assert_eq!(spinup_mock.recorded[0].cdb[0], 0x25);
        assert_eq!(spinup_mock.recorded[1].cdb[0], 0x00);
        assert_eq!(spinup_mock.recorded[4].cdb[0], 0x25);

        // Immediate 02/3A/00 and 02/3A/02 return NotFound.
        for ascq in [0x00u8, 0x01, 0x02] {
            let mut empty_mock = MockScsi::new([fixed_sense(0x70, 0x02, 0x3a, ascq)]);
            let err = query_capacity_with_timing(
                &mut empty_mock,
                Duration::from_millis(200),
                Duration::from_millis(1),
            )
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
        }

        // Becoming ready -> transitions to 02/3A/02 during TUR -> NotFound.
        let mut ejected_mock = MockScsi::new([
            fixed_sense(0x70, 0x02, 0x04, 0x01),
            fixed_sense(0x70, 0x02, 0x3a, 0x02),
        ]);
        let err = query_capacity_with_timing(
            &mut ejected_mock,
            Duration::from_millis(200),
            Duration::from_millis(1),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        // Persistent 02/04/01 hits bounded deadline -> TimedOut.
        let mut hung_mock =
            MockScsi::new(std::iter::repeat_with(|| fixed_sense(0x70, 0x02, 0x04, 0x01)).take(200));
        let err = query_capacity_with_timing(
            &mut hung_mock,
            Duration::from_millis(15),
            Duration::from_millis(2),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // Regression: drives reporting 02/04/00 (cause not reportable) or 02/04/07
        // (operation in progress) right after tray close must wait for readiness rather
        // than failing immediately.
        for ascq in [0x00u8, 0x07, 0x08] {
            let mut tray_mock = MockScsi::new([
                fixed_sense(0x70, 0x02, 0x04, ascq),
                fixed_sense(0x70, 0x02, 0x04, ascq),
                good_response(Vec::new()),
                good_response(capacity_payload(4096)),
            ]);
            let sectors = query_capacity_with_timing(
                &mut tray_mock,
                Duration::from_millis(200),
                Duration::from_millis(1),
            )
            .unwrap();
            assert_eq!(sectors, 4096);
        }
    }

    #[test]
    fn adapter_limits_clamp_and_split_oversized_scsi_reads() {
        // Regression: host adapters with a 32 KiB (16-sector) transfer cap must split a
        // 32-sector ReadProfile::STANDARD read into two 16-sector SCSI commands instead of
        // exceeding hardware transfer limits.
        let inq = inquiry_payload(*b"PIONEER ", b"BD-RW   BDR-S13U", *b"1.02");
        let cap = capacity_payload(1000);
        let first_half = vec![0x11; 16 * OPTICAL_SECTOR_BYTES];
        let second_half = vec![0x22; 16 * OPTICAL_SECTOR_BYTES];
        let mock = MockScsi::new([
            good_response(inq),
            good_response(cap),
            good_response(first_half.clone()),
            good_response(second_half.clone()),
        ]);
        let limits = AdapterLimits::for_linux(32, 256 * 1024).unwrap();
        assert_eq!(limits.max_sectors, 16);

        let mut transport = ScsiOpticalTransport::from_transport(mock, ReadCommand::Read12)
            .unwrap()
            .with_adapter_limits(Some(limits));
        assert_eq!(transport.max_sectors(), 16);

        let outcome = transport.read_sectors(100, 32, ReadFlags::FUA).unwrap();
        assert_eq!(outcome.bytes_transferred, 32 * OPTICAL_SECTOR_BYTES);
        assert_eq!(outcome.csw_residual, 0);
        assert_eq!(&outcome.data[..16 * OPTICAL_SECTOR_BYTES], &first_half);
        assert_eq!(&outcome.data[16 * OPTICAL_SECTOR_BYTES..], &second_half);

        let recorded = &transport.transport.as_ref().unwrap().recorded;
        assert_eq!(recorded.len(), 4);
        assert_eq!(
            recorded[2].cdb,
            vec![0xa8, 0x08, 0, 0, 0, 100, 0, 0, 0, 16, 0, 0]
        );
        assert_eq!(
            recorded[3].cdb,
            vec![0xa8, 0x08, 0, 0, 0, 116, 0, 0, 0, 16, 0, 0]
        );
    }

    #[test]
    fn optical_read_mode_allows_dvda_structure_and_auth_commands_only() {
        // Regression: AccessMode::OpticalRead must allow READ DISC STRUCTURE (0xAD)
        // formats 0x06/0x07, REPORT KEY (0xA4), and SEND KEY (0xA3) with exact lengths,
        // while keeping AccessMode::ReadOnly restricted and rejecting unrelated formats.
        let req = |cdb: &'static [u8], transfer| ScsiRequest {
            cdb,
            transfer,
            timeout: Duration::from_secs(15),
        };
        let send_challenge = [0u8; 16];
        let send_key2 = [0u8; 12];

        let media_id = req(
            &[0xad, 0x00, 0, 0, 0, 0, 0, 0x06, 0x00, 0x14, 0x40, 0],
            DataTransfer::Read(20),
        );
        let mkb_pack = req(
            &[0xad, 0x00, 0, 0, 0, 1, 0, 0x07, 0x80, 0x04, 0x00, 0],
            DataTransfer::Read(32_772),
        );
        let report_agid = req(
            &[0xa4, 0x00, 0, 0, 0, 0, 0, 0, 0x00, 0x08, 0x00, 0],
            DataTransfer::Read(8),
        );
        let send_chal = req(
            &[0xa3, 0x00, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x41, 0],
            DataTransfer::Write(&send_challenge),
        );
        let send_k2 = req(
            &[0xa3, 0x00, 0, 0, 0, 0, 0, 0, 0x00, 0x0c, 0x43, 0],
            DataTransfer::Write(&send_key2),
        );
        let inv_agid = req(
            &[0xa4, 0x00, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x7f, 0],
            DataTransfer::Read(0),
        );

        for allowed in [
            &media_id,
            &mkb_pack,
            &report_agid,
            &send_chal,
            &send_k2,
            &inv_agid,
        ] {
            validate_request(AccessMode::OpticalRead, allowed).unwrap();
            PassThroughPacket::new(AccessMode::OpticalRead, allowed).unwrap();
            assert_eq!(
                validate_request(AccessMode::ReadOnly, allowed)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }

        // Disallowed formats, mismatched lengths, or non-zero media type must fail.
        for denied in [
            // Format 0x05 (non-CPPM)
            req(
                &[0xad, 0x00, 0, 0, 0, 0, 0, 0x05, 0x00, 0x0c, 0x00, 0],
                DataTransfer::Read(12),
            ),
            // Media type 0x01 (BD, not DVD)
            req(
                &[0xad, 0x01, 0, 0, 0, 0, 0, 0x06, 0x00, 0x0c, 0x00, 0],
                DataTransfer::Read(12),
            ),
            // REPORT KEY wrong length for format 0x00
            req(
                &[0xa4, 0x00, 0, 0, 0, 0, 0, 0, 0x00, 0x0c, 0x00, 0],
                DataTransfer::Read(12),
            ),
            // SEND KEY unsupported format 0x04
            req(
                &[0xa3, 0x00, 0, 0, 0, 0, 0, 0, 0x00, 0x0c, 0x04, 0],
                DataTransfer::Write(&send_key2),
            ),
        ] {
            assert_eq!(
                validate_request(AccessMode::OpticalRead, &denied)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }

        // Oversized MKB pack above 36 KiB must fail with InvalidInput.
        let oversized_mkb = req(
            &[0xad, 0x00, 0, 0, 0, 0, 0, 0x07, 0x90, 0x01, 0x00, 0],
            DataTransfer::Read(36 * 1024 + 1),
        );
        assert_eq!(
            validate_request(AccessMode::OpticalRead, &oversized_mkb)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn dvda_media_id_acquires_and_invalidates_agid_on_copy_protection_sense() {
        // Regression: drives refusing unauthenticated format 0x06 with sense 0x05/0x6F
        // must trigger AGID acquisition, retry with the AGID bits set, and release the AGID.
        let inq = inquiry_payload(*b"PIONEER ", b"BD-RW   BDR-S13U", *b"1.02");
        let cap = capacity_payload(2048);
        let agid_resp = vec![0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80]; // AGID = 2
        let mut media_id_resp = vec![0x00, 0x12, 0x00, 0x00];
        media_id_resp.extend_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
        media_id_resp.extend_from_slice(&[0u8; 8]); // optional MAC

        let mock = MockScsi::new([
            good_response(inq),
            good_response(cap),
            // Initial format 0x06 (agid=0) rejected with copy protection failure (05/6F/03).
            fixed_sense(0x70, 0x05, 0x6F, 0x03),
            // REPORT KEY format 0x00 returns AGID 2.
            good_response(agid_resp),
            // Retried format 0x06 with AGID 2 succeeds.
            good_response(media_id_resp),
            // REPORT KEY format 0x3F invalidates AGID 2.
            good_response(Vec::new()),
        ]);

        let mut transport =
            ScsiOpticalTransport::from_transport(mock, ReadCommand::Read12).unwrap();
        let media_id = transport.read_dvda_media_id().unwrap();
        assert_eq!(media_id, [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);

        let recorded = &transport.transport.as_ref().unwrap().recorded;
        assert_eq!(recorded.len(), 6);
        assert_eq!(
            recorded[2].cdb,
            vec![0xad, 0x00, 0, 0, 0, 0, 0, 0x06, 0x00, 0x14, 0x00, 0]
        );
        assert_eq!(
            recorded[3].cdb,
            vec![0xa4, 0x00, 0, 0, 0, 0, 0, 0, 0x00, 0x08, 0x00, 0]
        );
        assert_eq!(
            recorded[4].cdb,
            vec![0xad, 0x00, 0, 0, 0, 0, 0, 0x06, 0x00, 0x14, 0x80, 0]
        );
        assert_eq!(
            recorded[5].cdb,
            vec![0xa4, 0x00, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0xbf, 0]
        );
    }

    #[test]
    fn dvda_mkb_concatenates_multiple_packs_from_format_07() {
        // Regression: multi-pack format 0x07 MKBs must probe each pack length and concatenate
        // all packs 0..total_packs in exact order.
        let inq = inquiry_payload(*b"PIONEER ", b"BD-RW   BDR-S13U", *b"1.02");
        let cap = capacity_payload(2048);
        let pack0_payload = vec![0xAA; 16];
        let pack1_payload = vec![0xBB; 12];
        let hdr0 = vec![0x00, 18, 0x00, 0x02]; // data_len=18 (2+16), total_packs=2
        let mut full0 = hdr0.clone();
        full0.extend_from_slice(&pack0_payload);
        let hdr1 = vec![0x00, 14, 0x00, 0x02]; // data_len=14 (2+12), total_packs=2
        let mut full1 = hdr1.clone();
        full1.extend_from_slice(&pack1_payload);

        let mock = MockScsi::new([
            good_response(inq),
            good_response(cap),
            good_response(hdr0),
            good_response(full0),
            good_response(hdr1),
            good_response(full1),
        ]);

        let mut transport =
            ScsiOpticalTransport::from_transport(mock, ReadCommand::Read12).unwrap();
        let mkb = transport.read_dvda_mkb().unwrap();
        let mut expected = pack0_payload;
        expected.extend_from_slice(&pack1_payload);
        assert_eq!(mkb, expected);
    }
}
