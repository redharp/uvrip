//! SCSI MMC CD-DA transport implementing `READ TOC/PMA/ATIP (0x43)`,
//! `READ SUB-CHANNEL (0x42)`, `READ CD (0xBE)`, `GET CONFIGURATION (0x46)`,
//! `SET CD SPEED (0xBB)`, and `SEEK(10) (0x2B)` without requiring 2048-byte
//! `READ CAPACITY(10)` checks.

use std::fmt;
use std::io;
use std::time::Duration;

use uvrip_drive_init::scsi::{DataTransfer, ScsiRequest, ScsiResponse, ScsiTransport};
use uvrip_transport::limits::AdapterLimits;
use uvrip_transport::{SenseCode, TransportError};

use crate::optical_read::{check_response, command_error, query_inquiry, wait_ready};
use crate::{AccessMode, NativeScsiDevice};

/// Red Book CD-DA audio sector payload size in bytes (588 stereo 16-bit samples).
pub const CDDA_SECTOR_BYTES: usize = 2352;
/// C2 error pointer bitfield size per sector (`2352 / 8` bytes).
pub const CDDA_C2_BYTES: usize = 294;
/// C2 error pointers plus 2-byte block error summary per sector.
pub const CDDA_C2_BLOCK_BYTES: usize = 296;
/// Formatted Q sub-channel payload size per sector (`READ CD` sub-channel mode `0x02`).
pub const CDDA_SUBCHANNEL_Q_BYTES: usize = 16;

/// MMC Current Profile for pressed CD-ROM / Red Book CD-DA discs.
pub const CD_PROFILE_CDROM: u16 = 0x0008;
/// MMC Current Profile for CD-R discs (including audio CD-R).
pub const CD_PROFILE_CDR: u16 = 0x0009;
/// MMC Current Profile for CD-RW discs (including audio CD-RW).
pub const CD_PROFILE_CDRW: u16 = 0x000A;

/// `READ CD (0xBE)` Expected Sector Type byte for CD-DA (`001b << 2`).
pub const READ_CD_EXPECTED_CDDA: u8 = 0x04;
/// `READ CD (0xBE)` Expected Sector Type byte for any sector type (`000b << 2`).
pub const READ_CD_EXPECTED_ANY: u8 = 0x00;
/// `READ CD (0xBE)` Main Channel User Data bit (`2352` bytes for CD-DA).
pub const READ_CD_MAIN_USER_DATA: u8 = 0x10;

/// Conservative default burst size in sectors (~61 KiB at 2352 B/sector).
pub const DEFAULT_CDDA_MAX_SECTORS: u32 = 26;

const MAX_TOC_TRANSFER_BYTES: usize = 16 * 1024;
const MAX_READ_CD_TRANSFER_BYTES: usize = 512 * 1024;
const METADATA_TIMEOUT: Duration = Duration::from_secs(15);
const READ_CD_TIMEOUT: Duration = Duration::from_secs(30);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(15);
const READY_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(100);
const SENSE_ILLEGAL_OPCODE: SenseCode = SenseCode::new(0x05, 0x20, 0x00);

/// MMC `READ TOC/PMA/ATIP (0x43)` response format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TocFormat {
    /// Format `0x00`: Formatted TOC (track descriptors + Lead-Out).
    Formatted = 0x00,
    /// Format `0x02`: Full raw TOC (all sessions & Q-subchannel point descriptors).
    FullRaw = 0x02,
    /// Format `0x05`: CD-Text R-W 18-byte packs.
    CdText = 0x05,
}

/// MMC `READ SUB-CHANNEL (0x42)` data format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SubChannelFormat {
    /// Format `0x02`: Media Catalog Number (MCN / UPC-EAN).
    Mcn = 0x02,
    /// Format `0x03`: Per-track International Standard Recording Code (ISRC).
    Isrc = 0x03,
}

/// MMC `READ CD (0xBE)` C2 error information selection (Byte 9 bits 2..1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CddaC2Mode {
    /// No C2 error data (`00b`, +0 bytes/sector).
    #[default]
    None,
    /// C2 error pointer bitfield (`01b`, +294 bytes/sector).
    ErrorFlags,
    /// C2 error pointers plus 2-byte block error summary (`10b`, +296 bytes/sector).
    BlockError,
}

impl CddaC2Mode {
    /// Byte 9 error-flag bits (`0x00`, `0x02`, `0x04`).
    #[must_use]
    pub const fn cdb_bits(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::ErrorFlags => 0x02,
            Self::BlockError => 0x04,
        }
    }

    /// Additional bytes appended per sector for this C2 mode.
    #[must_use]
    pub const fn bytes_per_sector(self) -> usize {
        match self {
            Self::None => 0,
            Self::ErrorFlags => CDDA_C2_BYTES,
            Self::BlockError => CDDA_C2_BLOCK_BYTES,
        }
    }
}

/// MMC `READ CD (0xBE)` sub-channel selection (Byte 10 bits 2..0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CddaSubchannelMode {
    /// No sub-channel data (`0x00`, +0 bytes/sector).
    #[default]
    None,
    /// Formatted Q sub-channel (`0x02`, +16 bytes/sector).
    FormattedQ,
}

impl CddaSubchannelMode {
    /// Byte 10 sub-channel selection value (`0x00` or `0x02`).
    #[must_use]
    pub const fn cdb_byte(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::FormattedQ => 0x02,
        }
    }

    /// Additional bytes appended per sector for this sub-channel mode.
    #[must_use]
    pub const fn bytes_per_sector(self) -> usize {
        match self {
            Self::None => 0,
            Self::FormattedQ => CDDA_SUBCHANNEL_Q_BYTES,
        }
    }
}

/// Per-command options for MMC `READ CD (0xBE)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CddaReadOptions {
    /// Expected Sector Type byte (`READ_CD_EXPECTED_CDDA = 0x04` or `READ_CD_EXPECTED_ANY = 0x00`).
    pub expected_sector_type: u8,
    /// Request the 2352-byte main audio channel (`0x10`).
    pub include_main_channel: bool,
    /// Optional C2 error pointer data (`+294` or `+296` B/sector).
    pub c2: CddaC2Mode,
    /// Optional formatted Q sub-channel (`+16` B/sector).
    pub subchannel: CddaSubchannelMode,
}

impl Default for CddaReadOptions {
    fn default() -> Self {
        Self::audio_only()
    }
}

impl CddaReadOptions {
    /// Standard 2352-byte Red Book CD-DA audio read (`Expected Sector Type = 0x04`, `Main = 0x10`).
    #[must_use]
    pub const fn audio_only() -> Self {
        Self {
            expected_sector_type: READ_CD_EXPECTED_CDDA,
            include_main_channel: true,
            c2: CddaC2Mode::None,
            subchannel: CddaSubchannelMode::None,
        }
    }

    /// 2352-byte CD-DA audio plus formatted 16-byte Q sub-channel (`2368` B/sector).
    #[must_use]
    pub const fn audio_with_q() -> Self {
        Self {
            expected_sector_type: READ_CD_EXPECTED_CDDA,
            include_main_channel: true,
            c2: CddaC2Mode::None,
            subchannel: CddaSubchannelMode::FormattedQ,
        }
    }

    /// 2352-byte CD-DA audio plus 294-byte C2 error pointers (`2646` B/sector).
    #[must_use]
    pub const fn audio_with_c2(c2: CddaC2Mode) -> Self {
        Self {
            expected_sector_type: READ_CD_EXPECTED_CDDA,
            include_main_channel: true,
            c2,
            subchannel: CddaSubchannelMode::None,
        }
    }

    /// Total byte stride returned per sector.
    #[must_use]
    pub const fn sector_stride(self) -> usize {
        let main = if self.include_main_channel {
            CDDA_SECTOR_BYTES
        } else {
            0
        };
        main + self.c2.bytes_per_sector() + self.subchannel.bytes_per_sector()
    }

    /// Encodes the 12-byte `READ CD (0xBE)` CDB for `lba` and `sector_count`.
    #[must_use]
    pub const fn encode_cdb(self, lba: i32, sector_count: u32) -> [u8; 12] {
        let lba_bytes = lba.to_be_bytes();
        let count_bytes = sector_count.to_be_bytes();
        let flags = (if self.include_main_channel {
            READ_CD_MAIN_USER_DATA
        } else {
            0
        }) | self.c2.cdb_bits();
        [
            0xbe,
            self.expected_sector_type,
            lba_bytes[0],
            lba_bytes[1],
            lba_bytes[2],
            lba_bytes[3],
            count_bytes[1],
            count_bytes[2],
            count_bytes[3],
            flags,
            self.subchannel.cdb_byte(),
            0x00,
        ]
    }
}

/// De-interleaved result of one `READ CD (0xBE)` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CddaReadResult {
    /// Concatenated 2352-byte audio sectors (empty when `include_main_channel` is `false`).
    pub audio: Vec<u8>,
    /// Per-sector C2 bitfields (294 or 296 bytes per sector) when C2 was requested.
    pub c2: Option<Vec<u8>>,
    /// Per-sector 16-byte formatted Q sub-channel blocks when Q was requested.
    pub subchannel_q: Option<Vec<[u8; CDDA_SUBCHANNEL_Q_BYTES]>>,
    /// Number of complete sectors returned.
    pub sectors_read: u32,
}

/// Trait abstracting read-only MMC CD-DA commands so `uvrip-cdda` runs identically over
/// real hardware SCSI (`Windows SPTI`, `Linux SG_IO`, `macOS IOKit`) and synthetic
/// in-memory or BIN+CUE test drives.
pub trait CddaTransport {
    /// Human-readable drive vendor/product/revision string.
    fn drive_identity(&self) -> String;

    /// Queries MMC `GET CONFIGURATION` Current Profile (`0x0008` CD-ROM, `0x0009` CD-R, `0x000A` CD-RW).
    fn current_profile(&mut self) -> Result<Option<u16>, TransportError>;

    /// Issues `READ TOC/PMA/ATIP (0x43)` and returns the raw MMC response buffer
    /// (including its 4-byte TOC header).
    fn read_toc(
        &mut self,
        format: TocFormat,
        msf: bool,
        track_or_session: u8,
    ) -> Result<Vec<u8>, TransportError>;

    /// Issues `READ SUB-CHANNEL (0x42)` for MCN (`0x02`) or per-track ISRC (`0x03`),
    /// returning the raw 24-byte MMC response buffer.
    fn read_subchannel(
        &mut self,
        format: SubChannelFormat,
        track: u8,
    ) -> Result<Vec<u8>, TransportError>;

    /// Issues `READ CD (0xBE)` for `sector_count` sectors starting at signed `lba`
    /// (negative LBAs are permitted for Lead-In overread probes).
    fn read_cd(
        &mut self,
        lba: i32,
        sector_count: u32,
        options: CddaReadOptions,
    ) -> Result<CddaReadResult, TransportError>;

    /// Issues `SET CD SPEED (0xBB)` with read speed in KB/s (`176` = 1x CD-DA, `0xFFFF` = max).
    fn set_cd_speed_kbps(&mut self, read_kbps: u16) -> Result<(), TransportError>;

    /// Issues a displacement `SEEK(10) (0x2B)` (or single-sector fallback) to flush drive audio cache.
    fn seek_lba(&mut self, lba: u32) -> Result<(), TransportError>;

    /// Maximum sectors safely requested in a single `READ CD` command.
    fn max_read_sectors(&self) -> u32 {
        DEFAULT_CDDA_MAX_SECTORS
    }
}

/// Returns `true` when an MMC Current Profile represents a CD medium that may carry CD-DA audio.
#[must_use]
pub const fn is_cd_profile(profile: u16) -> bool {
    matches!(profile, CD_PROFILE_CDROM | CD_PROFILE_CDR | CD_PROFILE_CDRW)
}

/// Non-intrusively probes an optical drive's MMC Current Profile via `GET CONFIGURATION (0x46)`
/// in [`AccessMode::ReadOnly`].
pub fn probe_optical_profile(device: &str) -> io::Result<Option<u16>> {
    let mut native = NativeScsiDevice::open(device, AccessMode::ReadOnly)?;
    query_current_profile(&mut native)
        .map_err(|err| io::Error::other(format!("GET CONFIGURATION failed: {err}")))
}

/// Real SCSI MMC CD-DA transport backed by any [`ScsiTransport`] (including [`NativeScsiDevice`]).
///
/// Unlike [`crate::ScsiOpticalTransport`], opening a `ScsiCddaTransport` does **not** issue
/// a 2048-byte `READ CAPACITY(10)` check, which commonly fails or reports 2352-byte blocks on
/// pressed Red Book Audio CDs.
pub struct ScsiCddaTransport<T: ScsiTransport> {
    transport: Option<T>,
    identity: [u8; 28],
    max_read_sectors: u32,
    restore_speed_on_close: bool,
}

impl<T: ScsiTransport> fmt::Debug for ScsiCddaTransport<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScsiCddaTransport")
            .field("identity", &format_inquiry_identity(&self.identity))
            .field("max_read_sectors", &self.max_read_sectors)
            .finish_non_exhaustive()
    }
}

impl ScsiCddaTransport<NativeScsiDevice> {
    /// Opens a native optical drive in [`AccessMode::OpticalRead`] for CD-DA extraction.
    pub fn open(device: &str) -> io::Result<Self> {
        let native = NativeScsiDevice::open(device, AccessMode::OpticalRead)?;
        Self::from_native(native)
    }

    /// Wraps an already-opened [`NativeScsiDevice`] in [`AccessMode::OpticalRead`] for CD-DA
    /// extraction, applying its OS host-adapter transfer limits.
    pub fn from_native(native: NativeScsiDevice) -> io::Result<Self> {
        let limits = native.adapter_limits();
        let transport = Self::from_transport(native)?.with_adapter_limits(limits);
        Ok(transport)
    }
}

impl<T: ScsiTransport> ScsiCddaTransport<T> {
    /// Wraps an already-open [`ScsiTransport`], querying `INQUIRY` and waiting for
    /// `TEST UNIT READY` without calling 2048-byte `READ CAPACITY(10)`.
    pub fn from_transport(mut transport: T) -> io::Result<Self> {
        let identity = query_inquiry(&mut transport)?;
        wait_ready(&mut transport, READY_WAIT_TIMEOUT, READY_POLL_INTERVAL)?;
        Ok(Self {
            transport: Some(transport),
            identity,
            max_read_sectors: DEFAULT_CDDA_MAX_SECTORS,
            restore_speed_on_close: false,
        })
    }

    /// Releases the wrapper and returns the underlying [`ScsiTransport`] without
    /// closing the OS handle or sending a speed-restore command.
    #[must_use]
    pub fn into_transport(mut self) -> T {
        self.restore_speed_on_close = false;
        self.transport
            .take()
            .expect("ScsiCddaTransport transport is always present until into_transport")
    }

    /// Clamps `max_read_sectors` from OS host-adapter transfer limits.
    #[must_use]
    pub fn with_adapter_limits(mut self, limits: Option<AdapterLimits>) -> Self {
        if let Some(limits) = limits {
            let max_stride = CDDA_SECTOR_BYTES + CDDA_C2_BLOCK_BYTES + CDDA_SUBCHANNEL_Q_BYTES;
            let by_bytes = (limits.max_transfer_bytes / max_stride).max(1);
            let clamped = u32::try_from(by_bytes)
                .unwrap_or(DEFAULT_CDDA_MAX_SECTORS)
                .clamp(1, DEFAULT_CDDA_MAX_SECTORS);
            self.max_read_sectors = clamped;
        }
        self
    }

    /// Overrides the maximum sectors requested per `READ CD` command (clamped to `1..=196`).
    #[must_use]
    pub fn with_max_read_sectors(mut self, sectors: u32) -> Self {
        self.max_read_sectors = sectors.clamp(1, 196);
        self
    }

    /// Returns the raw 28-byte INQUIRY vendor/product/revision slice.
    #[must_use]
    pub const fn inquiry_identity(&self) -> [u8; 28] {
        self.identity
    }

    fn execute(&mut self, request: ScsiRequest<'_>) -> Result<ScsiResponse, TransportError> {
        let transport = self.transport.as_mut().ok_or_else(|| {
            TransportError::Io("CD-DA transport handle has already been released".to_owned())
        })?;
        let result = transport
            .execute(request)
            .map_err(|error| command_error(&error))
            .and_then(|response| {
                check_response(&response)?;
                Ok(response)
            });
        if result.as_ref().is_err_and(TransportError::is_session_reset) {
            self.restore_speed_on_close = false;
        }
        result
    }

    fn read_cd_single(
        &mut self,
        lba: i32,
        sector_count: u32,
        options: CddaReadOptions,
    ) -> Result<CddaReadResult, TransportError> {
        let stride = options.sector_stride();
        if stride == 0 || sector_count == 0 {
            return Err(TransportError::Io(
                "READ CD requires non-zero sector count and non-empty channel selection".to_owned(),
            ));
        }
        let transfer_len = (sector_count as usize)
            .checked_mul(stride)
            .filter(|&len| len <= MAX_READ_CD_TRANSFER_BYTES)
            .ok_or_else(|| {
                TransportError::Io(format!(
                    "READ CD transfer ({sector_count} * {stride} bytes) exceeds 512 KiB limit"
                ))
            })?;

        let cdb = options.encode_cdb(lba, sector_count);
        let resp = match self.execute(ScsiRequest {
            cdb: &cdb,
            transfer: DataTransfer::Read(transfer_len),
            timeout: READ_CD_TIMEOUT,
        }) {
            Ok(resp) => resp,
            Err(TransportError::Sense(sense))
                if options.expected_sector_type == READ_CD_EXPECTED_CDDA
                    && sense.is_invalid_cdb_field() =>
            {
                let mut fallback = options;
                fallback.expected_sector_type = READ_CD_EXPECTED_ANY;
                let fallback_cdb = fallback.encode_cdb(lba, sector_count);
                self.execute(ScsiRequest {
                    cdb: &fallback_cdb,
                    transfer: DataTransfer::Read(transfer_len),
                    timeout: READ_CD_TIMEOUT,
                })?
            }
            Err(err) => return Err(err),
        };

        deinterleave_read_cd_response(&resp.data, sector_count, options)
    }
}

impl<T: ScsiTransport> Drop for ScsiCddaTransport<T> {
    fn drop(&mut self) {
        if self.restore_speed_on_close {
            let _ = self.set_cd_speed_kbps(0xffff);
        }
    }
}

impl<T: ScsiTransport> CddaTransport for ScsiCddaTransport<T> {
    fn drive_identity(&self) -> String {
        format_inquiry_identity(&self.identity)
    }

    fn current_profile(&mut self) -> Result<Option<u16>, TransportError> {
        let transport = self.transport.as_mut().ok_or_else(|| {
            TransportError::Io("CD-DA transport handle has already been released".to_owned())
        })?;
        query_current_profile(transport)
    }

    fn read_toc(
        &mut self,
        format: TocFormat,
        msf: bool,
        track_or_session: u8,
    ) -> Result<Vec<u8>, TransportError> {
        let msf_byte = if msf { 0x02 } else { 0x00 };
        let probe_cdb = [
            0x43,
            msf_byte,
            format as u8,
            0,
            0,
            0,
            track_or_session,
            0x00,
            0x04,
            0,
        ];
        let header_resp = self.execute(ScsiRequest {
            cdb: &probe_cdb,
            transfer: DataTransfer::Read(4),
            timeout: METADATA_TIMEOUT,
        })?;
        if header_resp.data.len() < 4 {
            return Err(TransportError::Io(format!(
                "short READ TOC header response: {} bytes",
                header_resp.data.len()
            )));
        }
        let toc_data_len = usize::from(u16::from_be_bytes([
            header_resp.data[0],
            header_resp.data[1],
        ]));
        if toc_data_len <= 2 {
            return Ok(header_resp.data);
        }
        let total_len = toc_data_len
            .saturating_add(2)
            .clamp(4, MAX_TOC_TRANSFER_BYTES);
        let alloc = u16::try_from(total_len).unwrap_or(MAX_TOC_TRANSFER_BYTES as u16);
        let alloc_bytes = alloc.to_be_bytes();
        let full_cdb = [
            0x43,
            msf_byte,
            format as u8,
            0,
            0,
            0,
            track_or_session,
            alloc_bytes[0],
            alloc_bytes[1],
            0,
        ];
        let full_resp = self.execute(ScsiRequest {
            cdb: &full_cdb,
            transfer: DataTransfer::Read(usize::from(alloc)),
            timeout: METADATA_TIMEOUT,
        })?;
        Ok(full_resp.data)
    }

    fn read_subchannel(
        &mut self,
        format: SubChannelFormat,
        track: u8,
    ) -> Result<Vec<u8>, TransportError> {
        let alloc: u16 = 24;
        let alloc_bytes = alloc.to_be_bytes();
        let cdb = [
            0x42,
            0x00,
            0x40, // SubQ = 1
            format as u8,
            0x00,
            0x00,
            track,
            alloc_bytes[0],
            alloc_bytes[1],
            0x00,
        ];
        let resp = self.execute(ScsiRequest {
            cdb: &cdb,
            transfer: DataTransfer::Read(usize::from(alloc)),
            timeout: METADATA_TIMEOUT,
        })?;
        Ok(resp.data)
    }

    fn read_cd(
        &mut self,
        lba: i32,
        sector_count: u32,
        options: CddaReadOptions,
    ) -> Result<CddaReadResult, TransportError> {
        let stride = options.sector_stride();
        if stride == 0 || sector_count == 0 {
            return Err(TransportError::Io(
                "READ CD requires non-zero sector count and non-empty channel selection".to_owned(),
            ));
        }
        let max_by_cap = u32::try_from(MAX_READ_CD_TRANSFER_BYTES / stride).unwrap_or(1);
        let chunk_limit = self.max_read_sectors.min(max_by_cap).max(1);
        if sector_count <= chunk_limit {
            return self.read_cd_single(lba, sector_count, options);
        }

        let mut audio = if options.include_main_channel {
            Vec::with_capacity(sector_count as usize * CDDA_SECTOR_BYTES)
        } else {
            Vec::new()
        };
        let mut c2 = if options.c2 == CddaC2Mode::None {
            None
        } else {
            Some(Vec::with_capacity(
                sector_count as usize * options.c2.bytes_per_sector(),
            ))
        };
        let mut subchannel_q = if options.subchannel == CddaSubchannelMode::FormattedQ {
            Some(Vec::with_capacity(sector_count as usize))
        } else {
            None
        };

        let mut remaining = sector_count;
        let mut cur_lba = lba;
        let mut total_sectors = 0u32;
        while remaining > 0 {
            let chunk = remaining.min(chunk_limit);
            let part = self.read_cd_single(cur_lba, chunk, options)?;
            audio.extend_from_slice(&part.audio);
            if let (Some(dst), Some(src)) = (&mut c2, part.c2) {
                dst.extend_from_slice(&src);
            }
            if let (Some(dst), Some(src)) = (&mut subchannel_q, part.subchannel_q) {
                dst.extend(src);
            }
            total_sectors = total_sectors.saturating_add(part.sectors_read);
            if part.sectors_read < chunk {
                break;
            }
            cur_lba = cur_lba.saturating_add(i32::try_from(chunk).unwrap_or(i32::MAX));
            remaining -= chunk;
        }
        Ok(CddaReadResult {
            audio,
            c2,
            subchannel_q,
            sectors_read: total_sectors,
        })
    }

    fn set_cd_speed_kbps(&mut self, read_kbps: u16) -> Result<(), TransportError> {
        let speed_bytes = read_kbps.to_be_bytes();
        let cdb = [
            0xbb,
            0x00,
            speed_bytes[0],
            speed_bytes[1],
            0xff,
            0xff,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        self.execute(ScsiRequest {
            cdb: &cdb,
            transfer: DataTransfer::Read(0),
            timeout: CONTROL_TIMEOUT,
        })?;
        self.restore_speed_on_close = read_kbps != 0xffff;
        Ok(())
    }

    fn seek_lba(&mut self, lba: u32) -> Result<(), TransportError> {
        let lba_bytes = lba.to_be_bytes();
        let cdb = [
            0x2b,
            0x00,
            lba_bytes[0],
            lba_bytes[1],
            lba_bytes[2],
            lba_bytes[3],
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        match self.execute(ScsiRequest {
            cdb: &cdb,
            transfer: DataTransfer::Read(0),
            timeout: CONTROL_TIMEOUT,
        }) {
            Ok(_) => Ok(()),
            Err(TransportError::Sense(sense)) if sense == SENSE_ILLEGAL_OPCODE => {
                // Drives that reject SEEK(10) on audio media still flush the audio
                // read-ahead cache when reading a displaced CD-DA sector.
                let lba_i32 = i32::try_from(lba).unwrap_or(i32::MAX);
                self.read_cd(lba_i32, 1, CddaReadOptions::audio_only())
                    .map(|_| ())
            }
            Err(err) => Err(err),
        }
    }

    fn max_read_sectors(&self) -> u32 {
        self.max_read_sectors
    }
}

/// Queries the active MMC Current Profile via `GET CONFIGURATION (0x46)` (8-byte header)
/// on an already-open [`ScsiTransport`].
pub fn query_current_profile<T: ScsiTransport>(
    transport: &mut T,
) -> Result<Option<u16>, TransportError> {
    let cdb = [0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00];
    let resp = transport
        .execute(ScsiRequest {
            cdb: &cdb,
            transfer: DataTransfer::Read(8),
            timeout: METADATA_TIMEOUT,
        })
        .map_err(|err| command_error(&err))?;
    check_response(&resp)?;
    if resp.data.len() < 8 {
        return Ok(None);
    }
    let profile = u16::from_be_bytes([resp.data[6], resp.data[7]]);
    Ok((profile != 0).then_some(profile))
}

fn format_inquiry_identity(identity: &[u8; 28]) -> String {
    let vendor = String::from_utf8_lossy(&identity[0..8]);
    let product = String::from_utf8_lossy(&identity[8..24]);
    let rev = String::from_utf8_lossy(&identity[24..28]);
    [vendor.trim(), product.trim(), rev.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Splits interleaved per-sector `[Main][C2][Q]` bytes returned by `READ CD` into
/// contiguous `audio`, optional `c2`, and optional `subchannel_q` arrays.
pub fn deinterleave_read_cd_response(
    raw: &[u8],
    requested_sectors: u32,
    options: CddaReadOptions,
) -> Result<CddaReadResult, TransportError> {
    let stride = options.sector_stride();
    if stride == 0 {
        return Err(TransportError::Io(
            "READ CD sector stride must be positive".to_owned(),
        ));
    }
    let complete = (raw.len() / stride).min(requested_sectors as usize);
    let main_len = if options.include_main_channel {
        CDDA_SECTOR_BYTES
    } else {
        0
    };
    let c2_len = options.c2.bytes_per_sector();
    let q_len = options.subchannel.bytes_per_sector();

    let mut audio = Vec::with_capacity(complete * main_len);
    let mut c2 = (c2_len > 0).then(|| Vec::with_capacity(complete * c2_len));
    let mut subchannel_q = (q_len > 0).then(|| Vec::with_capacity(complete));

    for sector in raw[..complete * stride].chunks_exact(stride) {
        let mut off = 0usize;
        if main_len > 0 {
            audio.extend_from_slice(&sector[off..off + main_len]);
            off += main_len;
        }
        if let Some(c2_buf) = &mut c2 {
            c2_buf.extend_from_slice(&sector[off..off + c2_len]);
            off += c2_len;
        }
        if let Some(q_buf) = &mut subchannel_q {
            let mut q = [0u8; CDDA_SUBCHANNEL_Q_BYTES];
            q.copy_from_slice(&sector[off..off + CDDA_SUBCHANNEL_Q_BYTES]);
            q_buf.push(q);
        }
    }

    Ok(CddaReadResult {
        audio,
        c2,
        subchannel_q,
        sectors_read: u32::try_from(complete).unwrap_or(u32::MAX),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use crate::packet::PassThroughPacket;
    use crate::request::validate_request;

    struct MockCddaScsi {
        responses: VecDeque<ScsiResponse>,
        recorded_cdbs: Vec<(Vec<u8>, usize)>,
    }

    impl MockCddaScsi {
        fn new(responses: impl IntoIterator<Item = ScsiResponse>) -> Self {
            Self {
                responses: responses.into_iter().collect(),
                recorded_cdbs: Vec::new(),
            }
        }
    }

    impl ScsiTransport for MockCddaScsi {
        type Error = io::Error;

        fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
            validate_request(AccessMode::OpticalRead, &request)?;
            let len = match request.transfer {
                DataTransfer::Read(n) => n,
                DataTransfer::Write(b) => b.len(),
            };
            self.recorded_cdbs.push((request.cdb.to_vec(), len));
            Ok(self
                .responses
                .pop_front()
                .expect("MockCddaScsi ran out of queued responses"))
        }
    }

    fn good(data: Vec<u8>) -> ScsiResponse {
        let len = data.len();
        ScsiResponse {
            data,
            sense: Vec::new(),
            scsi_status: 0,
            host_status: 0,
            driver_status: 0,
            transferred: len,
            residual: 0,
        }
    }

    fn inquiry_bytes() -> Vec<u8> {
        let mut buf = vec![0u8; 36];
        buf[0] = 0x05;
        buf[8..16].copy_from_slice(b"PLEXTOR ");
        buf[16..32].copy_from_slice(b"CD-R   PREMIUM2 ");
        buf[32..36].copy_from_slice(b"1.03");
        buf
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn optical_read_allowlist_accepts_cdda_commands_and_rejects_malformed_variants() {
        // Regression: verifies AccessMode::OpticalRead permits valid READ TOC (0x43),
        // READ SUB-CHANNEL (0x42), and READ CD (0xBE) commands while rejecting invalid
        // formats, write directions, mismatched transfer lengths, and ReadOnly access.
        let req = |cdb: &'static [u8], transfer| ScsiRequest {
            cdb,
            transfer,
            timeout: Duration::from_secs(30),
        };

        let toc_fmt = req(
            &[0x43, 0x00, 0x00, 0, 0, 0, 0, 0x00, 0x14, 0],
            DataTransfer::Read(20),
        );
        let toc_full = req(
            &[0x43, 0x02, 0x02, 0, 0, 0, 1, 0x01, 0x00, 0],
            DataTransfer::Read(256),
        );
        let toc_cdtext = req(
            &[0x43, 0x00, 0x05, 0, 0, 0, 0, 0x04, 0x00, 0],
            DataTransfer::Read(1024),
        );
        let sub_mcn = req(
            &[0x42, 0x00, 0x40, 0x02, 0, 0, 0, 0x00, 24, 0],
            DataTransfer::Read(24),
        );
        let sub_isrc = req(
            &[0x42, 0x00, 0x40, 0x03, 0, 0, 1, 0x00, 24, 0],
            DataTransfer::Read(24),
        );
        let read_cd_audio = req(
            &[0xbe, 0x04, 0, 0, 0, 10, 0, 0, 26, 0x10, 0x00, 0],
            DataTransfer::Read(26 * 2352),
        );
        let read_cd_c2_294 = req(
            &[0xbe, 0x04, 0xff, 0xff, 0xff, 0xf0, 0, 0, 4, 0x12, 0x00, 0],
            DataTransfer::Read(4 * (2352 + 294)),
        );
        let read_cd_c2_296_q = req(
            &[0xbe, 0x00, 0, 0, 0, 0, 0, 0, 2, 0x14, 0x02, 0],
            DataTransfer::Read(2 * (2352 + 296 + 16)),
        );

        for allowed in [
            &toc_fmt,
            &toc_full,
            &toc_cdtext,
            &sub_mcn,
            &sub_isrc,
            &read_cd_audio,
            &read_cd_c2_294,
            &read_cd_c2_296_q,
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

        let dummy_write = [0u8; 24];
        for denied in [
            // Disallowed TOC format 0x03 (PMA)
            req(
                &[0x43, 0x00, 0x03, 0, 0, 0, 0, 0, 24, 0],
                DataTransfer::Read(24),
            ),
            // Disallowed Sub-Channel format 0x01
            req(
                &[0x42, 0x00, 0x40, 0x01, 0, 0, 0, 0, 24, 0],
                DataTransfer::Read(24),
            ),
            // Write direction on READ TOC
            req(
                &[0x43, 0x00, 0x00, 0, 0, 0, 0, 0, 24, 0],
                DataTransfer::Write(&dummy_write),
            ),
            // Invalid READ CD Expected Sector Type (0x08 = Mode 1)
            req(
                &[0xbe, 0x08, 0, 0, 0, 0, 0, 0, 1, 0x10, 0, 0],
                DataTransfer::Read(2352),
            ),
            // Invalid READ CD C2 bits (0x06 reserved)
            req(
                &[0xbe, 0x04, 0, 0, 0, 0, 0, 0, 1, 0x16, 0, 0],
                DataTransfer::Read(2352),
            ),
            // Mismatched transfer length on READ CD (2 sectors requested, 1 sector buffer)
            req(
                &[0xbe, 0x04, 0, 0, 0, 0, 0, 0, 2, 0x10, 0, 0],
                DataTransfer::Read(2352),
            ),
            // Zero sectors on READ CD
            req(
                &[0xbe, 0x04, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0],
                DataTransfer::Read(0),
            ),
            // Disallowed subchannel mode 0x01 (raw P-W)
            req(
                &[0xbe, 0x04, 0, 0, 0, 0, 0, 0, 1, 0x10, 0x01, 0],
                DataTransfer::Read(2352 + 96),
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

        // Oversized READ CD (> 512 KiB) must fail with InvalidInput.
        let oversize = req(
            &[0xbe, 0x04, 0, 0, 0, 0, 0, 0x01, 0x00, 0x10, 0, 0],
            DataTransfer::Read(256 * 2352),
        );
        assert_eq!(
            validate_request(AccessMode::OpticalRead, &oversize)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn scsi_cdda_transport_encodes_toc_subchannel_and_deinterleaves_read_cd_c2_q() {
        // Regression: verifies two-step READ TOC sizing, negative-LBA Lead-In overread
        // two's-complement CDB encoding, and exact [Main][C2][Q] de-interleaving without
        // calling 2048-byte READ CAPACITY(10).
        let mut full_toc = vec![0x00, 0x12, 0x01, 0x01]; // data_len=18 => total=20
        full_toc.extend_from_slice(&[0xaa; 16]);

        let mut profile_resp = vec![0u8; 8];
        profile_resp[6..8].copy_from_slice(&CD_PROFILE_CDROM.to_be_bytes());

        let mcn_resp = vec![
            0x00, 0x15, 0x00, 0x14, 0x02, 0, 0, 0, 0x80, b'0', b'1', b'2', b'3', b'4', b'5', b'6',
            b'7', b'8', b'9', b'0', b'1', b'2', 0, 0,
        ];

        // Two sectors with 2352 B audio + 294 B C2 + 16 B Q.
        let mut raw_cd = Vec::new();
        for s in 0u8..2 {
            raw_cd.extend_from_slice(&vec![0x10 + s; CDDA_SECTOR_BYTES]);
            raw_cd.extend_from_slice(&vec![0x20 + s; CDDA_C2_BYTES]);
            raw_cd.extend_from_slice(&[0x30 + s; CDDA_SUBCHANNEL_Q_BYTES]);
        }

        let mock = MockCddaScsi::new([
            good(inquiry_bytes()),
            good(Vec::new()), // TEST UNIT READY
            good(profile_resp),
            good(full_toc[..4].to_vec()),
            good(full_toc.clone()),
            good(mcn_resp.clone()),
            good(raw_cd),
            good(Vec::new()), // SET CD SPEED (176 KB/s)
            good(Vec::new()), // SEEK(10)
            good(Vec::new()), // Drop restores SET CD SPEED 0xFFFF
        ]);

        let mut cdda = ScsiCddaTransport::from_transport(mock).unwrap();
        assert_eq!(cdda.drive_identity(), "PLEXTOR CD-R   PREMIUM2 1.03");
        assert_eq!(cdda.current_profile().unwrap(), Some(CD_PROFILE_CDROM));
        assert_eq!(
            cdda.read_toc(TocFormat::FullRaw, true, 1).unwrap(),
            full_toc
        );
        assert_eq!(
            cdda.read_subchannel(SubChannelFormat::Mcn, 0).unwrap(),
            mcn_resp
        );

        let opts = CddaReadOptions {
            expected_sector_type: READ_CD_EXPECTED_CDDA,
            include_main_channel: true,
            c2: CddaC2Mode::ErrorFlags,
            subchannel: CddaSubchannelMode::FormattedQ,
        };
        let res = cdda.read_cd(-12, 2, opts).unwrap();
        assert_eq!(res.sectors_read, 2);
        assert_eq!(res.audio.len(), 2 * CDDA_SECTOR_BYTES);
        assert!(res.audio[..CDDA_SECTOR_BYTES].iter().all(|&b| b == 0x10));
        assert!(res.audio[CDDA_SECTOR_BYTES..].iter().all(|&b| b == 0x11));
        let c2 = res.c2.unwrap();
        assert_eq!(c2.len(), 2 * CDDA_C2_BYTES);
        assert!(c2[..CDDA_C2_BYTES].iter().all(|&b| b == 0x20));
        assert!(c2[CDDA_C2_BYTES..].iter().all(|&b| b == 0x21));
        let q = res.subchannel_q.unwrap();
        assert_eq!(q.len(), 2);
        assert_eq!(q[0], [0x30; 16]);
        assert_eq!(q[1], [0x31; 16]);

        cdda.set_cd_speed_kbps(176).unwrap();
        cdda.seek_lba(15_000).unwrap();

        // Check exact CDBs emitted (never READ CAPACITY 0x25).
        let cdbs = &cdda.transport.as_ref().unwrap().recorded_cdbs;
        assert!(cdbs.iter().all(|(cdb, _)| cdb[0] != 0x25));
        // Negative LBA -12 == 0xFFFFFFF4 in big-endian two's complement.
        assert_eq!(
            cdbs[6].0,
            vec![0xbe, 0x04, 0xff, 0xff, 0xff, 0xf4, 0, 0, 2, 0x12, 0x02, 0]
        );
        assert_eq!(
            cdbs[7].0,
            vec![0xbb, 0, 0x00, 0xb0, 0xff, 0xff, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(cdbs[8].0, vec![0x2b, 0, 0x00, 0x00, 0x3a, 0x98, 0, 0, 0, 0]);
    }
}
