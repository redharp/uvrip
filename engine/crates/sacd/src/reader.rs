//! Unified Scarlet Book sector reader abstraction covering:
//! 1. Local SACD `.iso` files (auto-detecting 2048-byte logical sectors and 2064-byte raw frames),
//! 2. Direct PC-drive SACD-R discs over `uvrip-scsi` / `uvrip-transport` with 6-stage recovery,
//! 3. Native TCP:2002 LAN SACD daemons via [`SacdNetworkClient`].

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use uvrip_scsi::{NativeScsiDevice, ScsiOpticalTransport};
use uvrip_transport::{
    CancelFlag, NoopIntegrityVerifier, OpticalReadTransport, ReadProfile, RecoveringReader,
};

use crate::error::SacdError;
use crate::network::{SacdNetworkClient, SacdUrl, MAX_NETWORK_READ_SECTORS, SACD_SECTOR_SIZE};

/// LSN of the primary Scarlet Book Master TOC sector.
pub const MASTER_TOC_LSN: u32 = 510;

/// LSNs of Master TOC primary and backup copies per Scarlet Book specification.
pub const MASTER_TOC_COPY_LSNS: [u32; 3] = [510, 520, 530];

/// 8-byte ASCII signature at offset 0 of the Master TOC logical sector.
pub const MASTER_TOC_MAGIC: &[u8; 8] = b"SACDMTOC";

/// Stored byte length of a raw 2064-byte DVD/SACD frame (12-byte header + 2048 B data + 4 B EDC).
pub const RAW2064_SECTOR_SIZE: usize = 2064;

/// Offset of the 2048-byte user data payload within a 2064-byte raw frame.
pub const RAW2064_DATA_OFFSET: usize = 12;

/// Number of sectors cached per read-ahead miss in [`SacdReadSeek`].
const READ_SEEK_CACHE_SECTORS: u32 = 32;

/// Physical sector framing of a backing SACD image or disc source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SacdSectorFormat {
    /// Standard 2048-byte logical sectors (data at offset 0).
    Plain2048,
    /// Raw 2064-byte frames (2048-byte logical payload at offset 12).
    Raw2064,
}

impl SacdSectorFormat {
    /// Stored bytes per sector on disk.
    #[must_use]
    pub const fn stored_size(self) -> u64 {
        match self {
            Self::Plain2048 => SACD_SECTOR_SIZE as u64,
            Self::Raw2064 => RAW2064_SECTOR_SIZE as u64,
        }
    }

    /// Byte offset of the 2048-byte logical payload within each stored sector.
    #[must_use]
    pub const fn data_offset(self) -> u64 {
        match self {
            Self::Plain2048 => 0,
            Self::Raw2064 => RAW2064_DATA_OFFSET as u64,
        }
    }
}

/// Abstract random-access Scarlet Book sector reader yielding clean 2048-byte logical sectors.
pub trait SacdSectorSource {
    /// Total number of 2048-byte logical sectors available from this source.
    fn total_sectors(&self) -> u64;

    /// Appends `count` contiguous 2048-byte logical sectors starting at `lsn` into `out`.
    fn read_sectors(&mut self, lsn: u32, count: u32, out: &mut Vec<u8>) -> Result<(), SacdError>;

    /// Human-readable description of the backing source (path, device, or `sacd://` endpoint).
    fn source_label(&self) -> String;

    /// Backing stored sector framing (informative; [`Self::read_sectors`] always yields 2048 B).
    fn sector_format(&self) -> SacdSectorFormat {
        SacdSectorFormat::Plain2048
    }

    /// Reads a single 2048-byte logical sector at `lsn`.
    fn read_sector(&mut self, lsn: u32) -> Result<[u8; SACD_SECTOR_SIZE], SacdError> {
        let mut buf = Vec::with_capacity(SACD_SECTOR_SIZE);
        self.read_sectors(lsn, 1, &mut buf)?;
        if buf.len() != SACD_SECTOR_SIZE {
            return Err(SacdError::Protocol(format!(
                "short sector read at LSN {lsn}: got {} bytes",
                buf.len()
            )));
        }
        let mut sector = [0u8; SACD_SECTOR_SIZE];
        sector.copy_from_slice(&buf);
        Ok(sector)
    }

    /// Gracefully closes any underlying network session (`DISC_CLOSE` + FIN wait).
    fn close_session(&mut self) -> Result<(), SacdError> {
        Ok(())
    }
}

impl<S: SacdSectorSource + ?Sized> SacdSectorSource for &mut S {
    fn total_sectors(&self) -> u64 {
        (**self).total_sectors()
    }

    fn read_sectors(&mut self, lsn: u32, count: u32, out: &mut Vec<u8>) -> Result<(), SacdError> {
        (**self).read_sectors(lsn, count, out)
    }

    fn source_label(&self) -> String {
        (**self).source_label()
    }

    fn sector_format(&self) -> SacdSectorFormat {
        (**self).sector_format()
    }

    fn close_session(&mut self) -> Result<(), SacdError> {
        (**self).close_session()
    }
}

fn probe_magic_in_file(
    file: &mut File,
    file_len: u64,
) -> Result<Option<SacdSectorFormat>, SacdError> {
    let mut magic = [0u8; 8];
    for format in [SacdSectorFormat::Plain2048, SacdSectorFormat::Raw2064] {
        for lsn in MASTER_TOC_COPY_LSNS {
            let offset = u64::from(lsn) * format.stored_size() + format.data_offset();
            if offset.saturating_add(8) > file_len {
                continue;
            }
            file.seek(SeekFrom::Start(offset))?;
            if file.read_exact(&mut magic).is_ok() && &magic == MASTER_TOC_MAGIC {
                return Ok(Some(format));
            }
        }
    }
    Ok(None)
}

/// Local SACD `.iso` file reader auto-detecting both 2048-byte logical sectors and
/// 2064-byte raw frames.
#[derive(Debug)]
pub struct IsoFileSectorSource {
    file: File,
    path: PathBuf,
    format: SacdSectorFormat,
    total_sectors: u64,
    raw_scratch: Vec<u8>,
}

impl IsoFileSectorSource {
    /// Lightweight probe checking whether `path` is a regular file carrying a
    /// Scarlet Book `SACDMTOC` signature at LSN 510 (or backup copies 520/530) in
    /// either 2048-byte or 2064-byte sector layout.
    pub fn probe_file(path: &Path) -> Result<Option<SacdSectorFormat>, SacdError> {
        let Ok(meta) = std::fs::metadata(path) else {
            return Ok(None);
        };
        if !meta.is_file() {
            return Ok(None);
        }
        let mut file = File::open(path)?;
        probe_magic_in_file(&mut file, meta.len())
    }

    /// Opens a local SACD `.iso` file, auto-detecting 2048-byte vs 2064-byte framing.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SacdError> {
        let path = path.as_ref().to_path_buf();
        let mut file = File::open(&path)?;
        let file_len = file.seek(SeekFrom::End(0))?;
        let Some(format) = probe_magic_in_file(&mut file, file_len)? else {
            return Err(SacdError::NotSacd(format!(
                "no SACDMTOC header found at LSN 510/520/530 (2048 B or 2064 B) in {}",
                path.display()
            )));
        };
        let total_sectors = file_len / format.stored_size();
        Ok(Self {
            file,
            path,
            format,
            total_sectors,
            raw_scratch: Vec::new(),
        })
    }
}

impl SacdSectorSource for IsoFileSectorSource {
    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    fn read_sectors(&mut self, lsn: u32, count: u32, out: &mut Vec<u8>) -> Result<(), SacdError> {
        if count == 0 {
            return Ok(());
        }
        let end = u64::from(lsn)
            .checked_add(u64::from(count))
            .ok_or_else(|| SacdError::Protocol("ISO sector read LSN overflow".to_owned()))?;
        if end > self.total_sectors {
            return Err(SacdError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "ISO sector range {lsn}..{end} exceeds {} sectors",
                    self.total_sectors
                ),
            )));
        }

        let start_offset = u64::from(lsn) * self.format.stored_size();
        self.file.seek(SeekFrom::Start(start_offset))?;

        match self.format {
            SacdSectorFormat::Plain2048 => {
                let bytes = (count as usize) * SACD_SECTOR_SIZE;
                let base = out.len();
                out.resize(base + bytes, 0);
                self.file.read_exact(&mut out[base..base + bytes])?;
            }
            SacdSectorFormat::Raw2064 => {
                let raw_bytes = (count as usize) * RAW2064_SECTOR_SIZE;
                self.raw_scratch.resize(raw_bytes, 0);
                self.file.read_exact(&mut self.raw_scratch)?;
                out.reserve((count as usize) * SACD_SECTOR_SIZE);
                for frame in self.raw_scratch.as_chunks::<RAW2064_SECTOR_SIZE>().0 {
                    out.extend_from_slice(
                        &frame[RAW2064_DATA_OFFSET..RAW2064_DATA_OFFSET + SACD_SECTOR_SIZE],
                    );
                }
            }
        }
        Ok(())
    }

    fn source_label(&self) -> String {
        self.path.display().to_string()
    }

    fn sector_format(&self) -> SacdSectorFormat {
        self.format
    }
}

/// Direct optical PC-drive SACD-R (DVD5/DVD9) sector source powered by `uvrip-transport`'s
/// 6-stage scratched-disc [`RecoveringReader`].
pub struct OpticalSacdSectorSource<T: OpticalReadTransport> {
    reader: RecoveringReader<T, NoopIntegrityVerifier>,
    total_sectors: u64,
    max_chunk_sectors: u32,
    label: String,
}

impl<T: OpticalReadTransport> OpticalSacdSectorSource<T> {
    /// Wraps an [`OpticalReadTransport`] in a 6-stage [`RecoveringReader`] and probes
    /// LSN 510 (and backup copies 520/530) for the `SACDMTOC` Master TOC signature,
    /// resetting any prior optical speed cap before extraction.
    pub fn open_with_transport(
        transport: T,
        total_sectors: u64,
        profile: ReadProfile,
        cancel: Option<CancelFlag>,
        label: impl Into<String>,
    ) -> Result<Self, SacdError> {
        Self::open_with_transport_inner(transport, total_sectors, profile, cancel, label, true)
    }

    /// Like [`Self::open_with_transport`], but skips the startup `SET CD SPEED` MAX
    /// request for read-only `scan` and `compatibility` metadata inspection.
    pub fn open_with_transport_for_scan(
        transport: T,
        total_sectors: u64,
        profile: ReadProfile,
        cancel: Option<CancelFlag>,
        label: impl Into<String>,
    ) -> Result<Self, SacdError> {
        Self::open_with_transport_inner(transport, total_sectors, profile, cancel, label, false)
    }

    fn open_with_transport_inner(
        transport: T,
        total_sectors: u64,
        profile: ReadProfile,
        cancel: Option<CancelFlag>,
        label: impl Into<String>,
        startup_speed_reset: bool,
    ) -> Result<Self, SacdError> {
        let label = label.into();
        let mut reader =
            RecoveringReader::new(transport, NoopIntegrityVerifier, profile.recovery_config())
                .with_disc_sectors(total_sectors);
        if startup_speed_reset {
            reader = reader.with_startup_speed_reset();
        }
        if let Some(flag) = cancel {
            reader = reader.with_cancel_flag(flag);
        }

        let mut found = false;
        for lsn in MASTER_TOC_COPY_LSNS {
            if u64::from(lsn) >= total_sectors {
                continue;
            }
            if let Ok(outcome) = reader.read_range(u64::from(lsn), 1) {
                if outcome.data.get(0..8) == Some(MASTER_TOC_MAGIC.as_slice()) {
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return Err(SacdError::NotSacd(format!(
                "optical media on {label} does not carry an SACDMTOC header at LSN 510/520/530"
            )));
        }

        Ok(Self {
            reader,
            total_sectors,
            max_chunk_sectors: profile.chunk_sectors().max(1),
            label,
        })
    }

    /// Consumes this reader and returns the underlying [`RecoveringReader`].
    #[must_use]
    pub fn into_recovering_reader(self) -> RecoveringReader<T, NoopIntegrityVerifier> {
        self.reader
    }
}

impl OpticalSacdSectorSource<ScsiOpticalTransport<NativeScsiDevice>> {
    /// Opens an optical drive path directly via SCSI MMC `OpticalRead` and verifies
    /// that an SACD-R disc (`SACDMTOC` at LSN 510) is inserted.
    pub fn open_scsi_device(
        device: &str,
        profile: ReadProfile,
        cancel: Option<CancelFlag>,
    ) -> Result<Self, SacdError> {
        let optical = ScsiOpticalTransport::open(device, profile.command)?;
        let total_sectors = u64::from(optical.total_sectors());
        Self::open_with_transport(optical, total_sectors, profile, cancel, device)
    }
}

impl<T: OpticalReadTransport> SacdSectorSource for OpticalSacdSectorSource<T> {
    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    fn read_sectors(&mut self, lsn: u32, count: u32, out: &mut Vec<u8>) -> Result<(), SacdError> {
        if count == 0 {
            return Ok(());
        }
        let end = u64::from(lsn)
            .checked_add(u64::from(count))
            .ok_or_else(|| SacdError::Protocol("optical sector read LSN overflow".to_owned()))?;
        if end > self.total_sectors {
            return Err(SacdError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "optical sector range {lsn}..{end} exceeds {} sectors",
                    self.total_sectors
                ),
            )));
        }

        out.reserve((count as usize) * SACD_SECTOR_SIZE);
        let mut cur_lsn = lsn;
        let mut remaining = count;
        while remaining > 0 {
            let chunk = remaining.min(self.max_chunk_sectors);
            let outcome = self.reader.read_range(u64::from(cur_lsn), chunk)?;
            let expected = (chunk as usize) * SACD_SECTOR_SIZE;
            if outcome.data.len() != expected {
                return Err(SacdError::Protocol(format!(
                    "optical short read at LSN {cur_lsn}: expected {expected} B, got {} B",
                    outcome.data.len()
                )));
            }
            out.extend_from_slice(&outcome.data);
            cur_lsn += chunk;
            remaining -= chunk;
        }
        Ok(())
    }

    fn source_label(&self) -> String {
        self.label.clone()
    }
}

/// Native TCP:2002 LAN SACD source backed by [`SacdNetworkClient`].
#[derive(Debug)]
pub struct NetworkSacdSectorSource {
    client: Option<SacdNetworkClient>,
    total_sectors: u64,
    endpoint: String,
}

impl NetworkSacdSectorSource {
    /// Connects to a `sacd://<host>[:<port>]` LAN daemon and verifies `SACDMTOC` at LSN 510.
    pub fn connect(url: &SacdUrl, allow_non_lan: bool) -> Result<Self, SacdError> {
        let mut client = SacdNetworkClient::connect(url, allow_non_lan)?;
        let total_sectors = client.total_sectors();
        let endpoint = client.endpoint().to_owned();

        let mut found = false;
        let mut probe_buf = Vec::with_capacity(SACD_SECTOR_SIZE);
        for lsn in MASTER_TOC_COPY_LSNS {
            if u64::from(lsn) >= total_sectors {
                continue;
            }
            probe_buf.clear();
            if client.read_sectors(lsn, 1, &mut probe_buf).is_ok()
                && probe_buf.get(0..8) == Some(MASTER_TOC_MAGIC.as_slice())
            {
                found = true;
                break;
            }
        }
        if !found {
            let _ = client.close();
            return Err(SacdError::NotSacd(format!(
                "remote SACD daemon {endpoint} did not return an SACDMTOC header at LSN 510/520/530"
            )));
        }

        Ok(Self {
            client: Some(client),
            total_sectors,
            endpoint,
        })
    }
}

impl SacdSectorSource for NetworkSacdSectorSource {
    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    fn read_sectors(&mut self, lsn: u32, count: u32, out: &mut Vec<u8>) -> Result<(), SacdError> {
        let client = self.client.as_mut().ok_or_else(|| {
            SacdError::Protocol("SACD network session is already closed".to_owned())
        })?;
        client.read_sectors(lsn, count, out)
    }

    fn source_label(&self) -> String {
        self.endpoint.clone()
    }

    fn close_session(&mut self) -> Result<(), SacdError> {
        if let Some(client) = self.client.take() {
            client.close()?;
        }
        Ok(())
    }
}

/// In-memory byte buffer [`SacdSectorSource`] supporting both 2048-byte and 2064-byte framing.
#[derive(Debug, Clone)]
pub struct MemorySacdSectorSource {
    data: Vec<u8>,
    format: SacdSectorFormat,
    label: String,
}

impl MemorySacdSectorSource {
    /// Creates an in-memory SACD source, auto-detecting 2048-byte vs 2064-byte framing.
    pub fn new(data: Vec<u8>, label: impl Into<String>) -> Result<Self, SacdError> {
        let label = label.into();
        let mut detected = None;
        for format in [SacdSectorFormat::Plain2048, SacdSectorFormat::Raw2064] {
            for lsn in MASTER_TOC_COPY_LSNS {
                let offset =
                    (u64::from(lsn) * format.stored_size() + format.data_offset()) as usize;
                if data.get(offset..offset + 8) == Some(MASTER_TOC_MAGIC.as_slice()) {
                    detected = Some(format);
                    break;
                }
            }
            if detected.is_some() {
                break;
            }
        }
        let Some(format) = detected else {
            return Err(SacdError::NotSacd(format!(
                "in-memory image '{label}' missing SACDMTOC header"
            )));
        };
        Ok(Self {
            data,
            format,
            label,
        })
    }
}

impl SacdSectorSource for MemorySacdSectorSource {
    fn total_sectors(&self) -> u64 {
        (self.data.len() as u64) / self.format.stored_size()
    }

    fn read_sectors(&mut self, lsn: u32, count: u32, out: &mut Vec<u8>) -> Result<(), SacdError> {
        let total = self.total_sectors();
        let end = u64::from(lsn) + u64::from(count);
        if end > total {
            return Err(SacdError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("memory sector range {lsn}..{end} exceeds {total} sectors"),
            )));
        }
        let stored = self.format.stored_size() as usize;
        let data_off = self.format.data_offset() as usize;
        out.reserve((count as usize) * SACD_SECTOR_SIZE);
        for idx in 0..count {
            let base = ((lsn + idx) as usize) * stored + data_off;
            out.extend_from_slice(&self.data[base..base + SACD_SECTOR_SIZE]);
        }
        Ok(())
    }

    fn source_label(&self) -> String {
        self.label.clone()
    }

    fn sector_format(&self) -> SacdSectorFormat {
        self.format
    }
}

/// `Read + Seek` byte-stream adapter with bounded sector read-ahead cache bridging any
/// [`SacdSectorSource`] into [`scarletbook::Disc`].
pub struct SacdReadSeek<S: SacdSectorSource> {
    source: S,
    pos: u64,
    total_bytes: u64,
    cache_start_lsn: u32,
    cache_sectors: u32,
    cache: Vec<u8>,
}

impl<S: SacdSectorSource> SacdReadSeek<S> {
    /// Creates a new `Read + Seek` adapter positioned at byte offset 0.
    pub fn new(source: S) -> Self {
        let total_bytes = source
            .total_sectors()
            .saturating_mul(SACD_SECTOR_SIZE as u64);
        Self {
            source,
            pos: 0,
            total_bytes,
            cache_start_lsn: 0,
            cache_sectors: 0,
            cache: Vec::new(),
        }
    }

    /// Returns a shared reference to the underlying sector source.
    pub const fn get_ref(&self) -> &S {
        &self.source
    }

    /// Consumes the adapter and returns the underlying sector source.
    pub fn into_inner(self) -> S {
        self.source
    }

    fn fill_cache(&mut self, start_lsn: u32, desired_sectors: u32) -> io::Result<()> {
        let total_sectors = self.source.total_sectors();
        let avail = total_sectors.saturating_sub(u64::from(start_lsn));
        if avail == 0 {
            self.cache_sectors = 0;
            self.cache.clear();
            return Ok(());
        }
        let count = u64::from(desired_sectors.clamp(1, MAX_NETWORK_READ_SECTORS)).min(avail) as u32;
        self.cache.clear();
        self.source
            .read_sectors(start_lsn, count, &mut self.cache)
            .map_err(|err| io::Error::other(err.to_string()))?;
        self.cache_start_lsn = start_lsn;
        self.cache_sectors = count;
        Ok(())
    }
}

impl<S: SacdSectorSource> Read for SacdReadSeek<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total_bytes {
            return Ok(0);
        }
        let to_read = buf.len().min((self.total_bytes - self.pos) as usize);
        let cur_lsn = u32::try_from(self.pos / SACD_SECTOR_SIZE as u64)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "LSN exceeds u32"))?;
        let offset_in_sector = (self.pos % SACD_SECTOR_SIZE as u64) as usize;

        let cache_end_lsn = self.cache_start_lsn.saturating_add(self.cache_sectors);
        if self.cache_sectors == 0 || cur_lsn < self.cache_start_lsn || cur_lsn >= cache_end_lsn {
            let needed_sectors = (offset_in_sector + to_read).div_ceil(SACD_SECTOR_SIZE) as u32;
            let fetch = needed_sectors.clamp(READ_SEEK_CACHE_SECTORS, MAX_NETWORK_READ_SECTORS);
            self.fill_cache(cur_lsn, fetch)?;
            if self.cache_sectors == 0 {
                return Ok(0);
            }
        }

        let rel_sector = (cur_lsn - self.cache_start_lsn) as usize;
        let cache_offset = rel_sector * SACD_SECTOR_SIZE + offset_in_sector;
        let avail_in_cache = self.cache.len().saturating_sub(cache_offset);
        let n = to_read.min(avail_in_cache);
        buf[..n].copy_from_slice(&self.cache[cache_offset..cache_offset + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<S: SacdSectorSource> Seek for SacdReadSeek<S> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = match style {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::End(delta) => i128::from(self.total_bytes) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before start of SACD image",
            ));
        }
        self.pos = u64::try_from(next)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek offset overflow"))?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uvrip_transport::{RawReadOutcome, ReadFlags, SenseCode, SpeedPreset, TransportError};

    struct FlakyOpticalTransport {
        image: Vec<u8>,
        fail_first_lsn: u64,
        failed_once: bool,
    }

    impl OpticalReadTransport for FlakyOpticalTransport {
        fn read_sectors(
            &mut self,
            lba: u64,
            sector_count: u32,
            _flags: ReadFlags,
        ) -> Result<RawReadOutcome, TransportError> {
            if lba <= self.fail_first_lsn
                && self.fail_first_lsn < lba + u64::from(sector_count)
                && !self.failed_once
            {
                self.failed_once = true;
                return Err(TransportError::Sense(SenseCode::UNRECOVERED_READ_ERROR));
            }
            let start = (lba as usize) * SACD_SECTOR_SIZE;
            let len = (sector_count as usize) * SACD_SECTOR_SIZE;
            let data = self.image[start..start + len].to_vec();
            Ok(RawReadOutcome {
                bytes_transferred: len,
                data,
                csw_residual: 0,
            })
        }

        fn set_speed(&mut self, _preset: SpeedPreset) -> Result<(), TransportError> {
            Ok(())
        }

        fn displacement_seek(&mut self, _target_lba: u64) -> Result<(), TransportError> {
            Ok(())
        }

        fn reset_handle(&mut self) -> Result<(), TransportError> {
            Ok(())
        }

        fn verify_identity(&mut self) -> Result<bool, TransportError> {
            Ok(true)
        }
    }

    #[test]
    fn iso_reader_auto_detects_plain_2048_and_raw_2064_frames() {
        let dir = std::env::temp_dir().join(format!("uvrip-sacd-reader-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        // Plain 2048-byte ISO
        let mut plain = vec![0u8; 520 * SACD_SECTOR_SIZE];
        plain[510 * SACD_SECTOR_SIZE..510 * SACD_SECTOR_SIZE + 8].copy_from_slice(MASTER_TOC_MAGIC);
        plain[515 * SACD_SECTOR_SIZE] = 0xAB;
        let plain_path = dir.join("plain2048.iso");
        std::fs::write(&plain_path, &plain).unwrap();

        assert_eq!(
            IsoFileSectorSource::probe_file(&plain_path).unwrap(),
            Some(SacdSectorFormat::Plain2048)
        );
        let mut src = IsoFileSectorSource::open(&plain_path).unwrap();
        assert_eq!(src.sector_format(), SacdSectorFormat::Plain2048);
        assert_eq!(src.read_sector(515).unwrap()[0], 0xAB);

        // Raw 2064-byte ISO (12-byte header + 2048-byte payload + 4-byte EDC)
        let mut raw = vec![0u8; 520 * RAW2064_SECTOR_SIZE];
        for s in 0..520usize {
            let base = s * RAW2064_SECTOR_SIZE;
            raw[base..base + 4].copy_from_slice(&(s as u32).to_be_bytes()); // raw header prefix
            raw[base + RAW2064_DATA_OFFSET + SACD_SECTOR_SIZE..base + RAW2064_SECTOR_SIZE]
                .copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // EDC suffix
        }
        let m_off = 510 * RAW2064_SECTOR_SIZE + RAW2064_DATA_OFFSET;
        raw[m_off..m_off + 8].copy_from_slice(MASTER_TOC_MAGIC);
        raw[515 * RAW2064_SECTOR_SIZE + RAW2064_DATA_OFFSET] = 0xCD;
        let raw_path = dir.join("raw2064.iso");
        std::fs::write(&raw_path, &raw).unwrap();

        assert_eq!(
            IsoFileSectorSource::probe_file(&raw_path).unwrap(),
            Some(SacdSectorFormat::Raw2064)
        );
        let mut raw_src = IsoFileSectorSource::open(&raw_path).unwrap();
        assert_eq!(raw_src.sector_format(), SacdSectorFormat::Raw2064);
        assert_eq!(raw_src.total_sectors(), 520);
        assert_eq!(raw_src.read_sector(515).unwrap()[0], 0xCD);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn optical_sacdr_source_recovers_medium_error_through_6_stage_recovery() {
        // Regression: OpticalSacdSectorSource must detect SACDMTOC at LSN 510 and
        // transparently recover transient SCSI 03/11/00 unrecovered read errors.
        let mut img = vec![0u8; 560 * SACD_SECTOR_SIZE];
        img[510 * SACD_SECTOR_SIZE..510 * SACD_SECTOR_SIZE + 8].copy_from_slice(MASTER_TOC_MAGIC);
        img[540 * SACD_SECTOR_SIZE..540 * SACD_SECTOR_SIZE + 8].copy_from_slice(b"TWOCHTOC");

        let transport = FlakyOpticalTransport {
            image: img,
            fail_first_lsn: 540,
            failed_once: false,
        };
        let mut opt = OpticalSacdSectorSource::open_with_transport(
            transport,
            560,
            ReadProfile::STANDARD,
            None,
            "/dev/mock-sacdr",
        )
        .expect("open SACD-R optical source");

        let sector = opt.read_sector(540).expect("recovered read at LSN 540");
        assert_eq!(&sector[0..8], b"TWOCHTOC");
    }
}
