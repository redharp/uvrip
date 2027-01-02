//! Synchronous native SCSI pass-through for an optical drive on Windows (SPTI),
//! Linux (`SG_IO`) and macOS (`IOKit` MMC).

#![deny(unsafe_code)]

use std::io;

use uvrip_drive_init::scsi::{ScsiRequest, ScsiResponse, ScsiTransport};

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos;
#[cfg(any(target_os = "macos", test))]
mod macos_task;
#[cfg(target_os = "macos")]
pub use macos::{
    open_optical_disk, optical_disk, optical_registry_id, optical_services, start_empty_drive,
};
pub mod cdda;
pub mod optical_read;
#[cfg(any(windows, test))]
mod packet;
#[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
mod request;
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;

pub use cdda::{
    probe_optical_profile, query_current_profile, CddaC2Mode, CddaReadOptions, CddaReadResult,
    CddaSubchannelMode, CddaTransport, ScsiCddaTransport, SubChannelFormat, TocFormat,
    CDDA_C2_BLOCK_BYTES, CDDA_C2_BYTES, CDDA_SECTOR_BYTES, CDDA_SUBCHANNEL_Q_BYTES, CD_PROFILE_CDR,
    CD_PROFILE_CDROM, CD_PROFILE_CDRW,
};
pub use optical_read::{DvdaKeyTransport, ScsiOpticalTransport};

/// Name of the native SCSI pass-through transport compiled for this target.
#[cfg(windows)]
pub const TRANSPORT_NAME: &str = "windows_spti";
/// Name of the native SCSI pass-through transport compiled for this target.
#[cfg(target_os = "linux")]
pub const TRANSPORT_NAME: &str = "linux_sgio";
/// Name of the native optical transport compiled for this target.
#[cfg(target_os = "macos")]
pub const TRANSPORT_NAME: &str = "macos_mmc";
/// Name of the native SCSI pass-through transport compiled for this target.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub const TRANSPORT_NAME: &str = "unsupported";

/// Controls the commands allowed on an optical device session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessMode {
    /// Allows only standard discovery commands. Windows still requires native
    /// read/write handle permissions for the pass-through IOCTL; Linux opens
    /// the device read-only without taking a session reservation.
    ReadOnly,
    /// Allows standard discovery and the fixed Pioneer firmware identity
    /// commands. Reserves the optical drive because the identity fallback
    /// can change a volatile mapping on the device.
    Discovery,
    /// Reserves a drive but permits only standard discovery and the two
    /// direct Pioneer fingerprint reads. No mapping or data-out commands.
    Fingerprint,
    /// Reserves the optical drive for an optical read session and permits only
    /// standard discovery commands, `READ(10)`, `READ(12)`, `READ CD`,
    /// `READ TOC/PMA/ATIP`, `READ SUB-CHANNEL`, `SET CD SPEED`, and `SEEK(10)`.
    /// Opens the device read-only on platforms that allow it.
    OpticalRead,
    /// Reserves the optical device for one read-write session at a time.
    ReadWrite,
}

/// Read-only snapshot of a locally attached optical drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpticalDriveInfo {
    pub letter: char,
    pub device: String,
    pub vendor: String,
    pub product: String,
    pub revision: String,
    pub volume_label: String,
    pub has_media: bool,
    /// `false` when the drive did not answer the listing probes in time.
    pub responsive: bool,
}

/// Enumerates locally attached optical drives.
///
/// On Windows (`A:`..`Z:`), collects non-destructive `GetVolumeInformationW`
/// media labels and read-only INQUIRY. On Linux (`/sys/block/sr*`), reads
/// sysfs attributes and mount state with a read-only INQUIRY fallback.
/// On macOS, takes a nonexclusive registry snapshot without opening the drives.
#[must_use]
pub fn list_optical_drives() -> Vec<OpticalDriveInfo> {
    #[cfg(windows)]
    {
        windows::list_optical_drives()
    }
    #[cfg(target_os = "linux")]
    {
        linux::list_optical_drives()
    }
    #[cfg(target_os = "macos")]
    {
        optical_services()
            .into_iter()
            .map(|(_, drive)| drive)
            .collect()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Returns the OS volume label for a Windows optical drive path such as
/// `E:`, `E:\`, `E:\BDMV`, or `\\.\E:`.
#[must_use]
pub fn volume_label_for_path(path: &str) -> Option<String> {
    let letter = extract_windows_drive_letter(path)?;
    #[cfg(windows)]
    {
        windows::volume_label_for_letter(letter)
    }
    #[cfg(not(windows))]
    {
        let _ = letter;
        None
    }
}

/// Opens the tray of an optical drive, or releases its disc.
///
/// Returns [`io::ErrorKind::WouldBlock`] while another `UVRIP` session
/// holds the drive, so a read in progress is never interrupted.
pub fn eject_media(device: &str) -> io::Result<()> {
    #[cfg(windows)]
    {
        let letter = extract_windows_drive_letter(device).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a Windows optical drive letter such as D:",
            )
        })?;
        windows::eject(letter)
    }
    #[cfg(target_os = "linux")]
    {
        linux::eject(device)
    }
    #[cfg(target_os = "macos")]
    {
        macos::eject(device)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        eject_with_system_tool(device.trim())
    }
}

#[cfg(not(windows))]
fn eject_with_system_tool(device: &str) -> io::Result<()> {
    // An absolute device node can never be read as an option by the tool.
    if !device.starts_with("/dev/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an optical device node such as /dev/sr0",
        ));
    }
    let (tool, args): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("diskutil", &["eject"])
    } else {
        ("eject", &[])
    };
    let output = std::process::Command::new(tool)
        .args(args)
        .arg(device)
        .stdin(std::process::Stdio::null())
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::other(format!(
        "{tool} could not eject {device}: {}",
        detail.trim()
    )))
}

/// Extracts an ASCII uppercase drive letter from Windows drive or nested paths
/// (`E:`, `E:\`, `E:\BDMV`, `E:/BDMV`, `\\.\E:`).
#[must_use]
pub fn extract_windows_drive_letter(path: &str) -> Option<u8> {
    let trimmed = path.trim();
    let bytes = trimmed.as_bytes();
    match bytes {
        [letter, b':']
        | [letter, b':', b'\\' | b'/', ..]
        | [b'\\', b'\\', b'.', b'\\', letter, b':']
        | [b'\\', b'\\', b'.', b'\\', letter, b':', b'\\', ..]
            if letter.is_ascii_alphabetic() =>
        {
            Some(letter.to_ascii_uppercase())
        }
        _ => None,
    }
}

/// Parses vendor, product, and revision strings from a Windows
/// `STORAGE_DEVICE_DESCRIPTOR` buffer returned by `IOCTL_STORAGE_QUERY_PROPERTY`.
#[must_use]
pub fn parse_storage_device_descriptor(buf: &[u8]) -> Option<(String, String, String)> {
    if buf.len() < 28 {
        return None;
    }
    let read_cstr = |offset_field: usize| -> String {
        let off = u32::from_le_bytes(
            buf[offset_field..offset_field + 4]
                .try_into()
                .unwrap_or([0; 4]),
        ) as usize;
        if off == 0 || off >= buf.len() {
            return String::new();
        }
        let slice = &buf[off..];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end]).trim().to_owned()
    };
    let vendor = read_cstr(12);
    let product = read_cstr(16);
    let revision = read_cstr(20);
    if vendor.is_empty() && product.is_empty() {
        return None;
    }
    Some((vendor, product, revision))
}

/// Parses `(MaximumTransferLength, MaximumPhysicalPages)` from a Windows
/// `STORAGE_ADAPTER_DESCRIPTOR` buffer returned by `IOCTL_STORAGE_QUERY_PROPERTY`.
#[must_use]
pub fn parse_storage_adapter_descriptor(buf: &[u8]) -> Option<(usize, usize)> {
    if buf.len() < 16 {
        return None;
    }
    let max_transfer_bytes = u32::from_le_bytes(buf[8..12].try_into().ok()?) as usize;
    let max_physical_pages = u32::from_le_bytes(buf[12..16].try_into().ok()?) as usize;
    if max_transfer_bytes == 0 || max_physical_pages == 0 {
        return None;
    }
    Some((max_transfer_bytes, max_physical_pages))
}

/// A single, continuously held optical handle for the lifetime of the session.
pub struct NativeScsiDevice {
    #[cfg(windows)]
    device: windows::OpticalHandle,
    #[cfg(target_os = "linux")]
    device: linux::OpticalHandle,
    #[cfg(target_os = "macos")]
    device: macos::OpticalHandle,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    mode: AccessMode,
}

impl NativeScsiDevice {
    /// Returns the stable `ioreg:<16-hex>` selector for this drive session on
    /// macOS, or `None` on Windows and Linux.
    #[must_use]
    pub fn registry_selector(&self) -> Option<String> {
        #[cfg(target_os = "macos")]
        {
            self.device.registry_selector()
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }

    /// Queries OS host-adapter transfer limits for this optical handle so SCSI
    /// reads stay within the controller's hardware byte and scatter-gather caps.
    #[must_use]
    pub fn adapter_limits(&self) -> Option<uvrip_transport::limits::AdapterLimits> {
        #[cfg(windows)]
        {
            self.device.adapter_limits()
        }
        #[cfg(target_os = "linux")]
        {
            self.device.adapter_limits()
        }
        #[cfg(target_os = "macos")]
        {
            self.device.adapter_limits()
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            None
        }
    }

    /// Retain the exclusive Mac connection while permanently dropping setup
    /// permissions. Closing it would return the disc to the kernel and race
    /// republication of the BSD disk before the sector reader can open it.
    #[cfg(target_os = "macos")]
    pub fn into_optical_reader(mut self) -> io::Result<Self> {
        if !matches!(self.mode, AccessMode::ReadWrite | AccessMode::OpticalRead) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.mode = AccessMode::OpticalRead;
        Ok(self)
    }

    /// Opens an optical drive by Windows drive letter (such as `D:`) or Linux
    /// optical device path (such as `/dev/sr0`, `/dev/sg0`, or a `/dev/`
    /// symlink resolving to one). On macOS, pass an optical disk, mount or
    /// registry selector from the drive list. Exclusive modes can unmount the disc.
    ///
    /// Opening in discovery or read-write mode returns
    /// [`io::ErrorKind::WouldBlock`] if another `UVRIP` session holds the
    /// device reservation.
    pub fn open(device: &str, mode: AccessMode) -> io::Result<Self> {
        #[cfg(windows)]
        {
            let device = windows::OpticalHandle::open(normalize_drive_letter(device)?, mode)?;
            Ok(Self { device, mode })
        }
        #[cfg(target_os = "linux")]
        {
            let device = linux::OpticalHandle::open(device, mode)?;
            Ok(Self { device, mode })
        }
        #[cfg(target_os = "macos")]
        {
            let device = macos::OpticalHandle::open(device, mode)?;
            Ok(Self { device, mode })
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = (device, mode);
            Err(unsupported())
        }
    }
}

impl ScsiTransport for NativeScsiDevice {
    type Error = io::Error;

    fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
        #[cfg(windows)]
        {
            let mut packet = packet::PassThroughPacket::new(self.mode, &request)?;
            let returned = self.device.submit(packet.buffer_mut())?;
            packet.decode(returned)
        }
        #[cfg(target_os = "linux")]
        {
            self.device.execute(self.mode, &request)
        }
        #[cfg(target_os = "macos")]
        {
            self.device.execute(&request, self.mode)
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = request;
            Err(unsupported())
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "native optical SCSI pass-through is available only on Windows, Linux and macOS",
    )
}

#[cfg(any(windows, test))]
pub(crate) const WIN32_ERROR_ACCESS_DENIED: u32 = 5;
#[cfg(any(windows, test))]
pub(crate) const WIN32_ERROR_SHARING_VIOLATION: u32 = 32;
#[cfg(any(windows, test))]
pub(crate) const WIN32_ERROR_LOCK_VIOLATION: u32 = 33;
#[cfg(any(windows, test))]
pub(crate) const WIN32_ERROR_BUSY: u32 = 170;

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StoragePropertyOutcome {
    Found((String, String, String)),
    /// Another process holds the drive exclusively or access is denied; never
    /// fall back to `CreateFileW(GENERIC_READ | GENERIC_WRITE)` + `INQUIRY 96B`.
    BusyOrDenied(u32),
    /// Zero-access descriptor query was unavailable or lacked strings for a
    /// non-busy reason; caller may try the SCSI `INQUIRY` fallback.
    Unavailable,
}

#[cfg(any(windows, test))]
#[must_use]
pub(crate) const fn classify_windows_storage_property_error(
    win32_error: u32,
) -> StoragePropertyOutcome {
    if matches!(
        win32_error,
        WIN32_ERROR_ACCESS_DENIED
            | WIN32_ERROR_SHARING_VIOLATION
            | WIN32_ERROR_LOCK_VIOLATION
            | WIN32_ERROR_BUSY
    ) {
        StoragePropertyOutcome::BusyOrDenied(win32_error)
    } else {
        StoragePropertyOutcome::Unavailable
    }
}

#[cfg(any(windows, test))]
#[must_use]
pub(crate) fn resolve_windows_drive_identity(
    property: StoragePropertyOutcome,
    inquiry_fallback: impl FnOnce() -> Option<(String, String, String)>,
) -> (String, String, String) {
    match property {
        StoragePropertyOutcome::Found(identity) => identity,
        StoragePropertyOutcome::BusyOrDenied(_) => (String::new(), String::new(), String::new()),
        StoragePropertyOutcome::Unavailable => inquiry_fallback().unwrap_or_default(),
    }
}

#[cfg(any(windows, test))]
fn normalize_drive_letter(device: &str) -> io::Result<u8> {
    match device.as_bytes() {
        [letter, b':']
        | [letter, b':', b'\\' | b'/']
        | [b'\\', b'\\', b'.', b'\\', letter, b':']
            if letter.is_ascii_alphabetic() =>
        {
            Ok(letter.to_ascii_uppercase())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a Windows optical drive letter such as D:",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_drive_letter_without_accepting_arbitrary_device_paths() {
        for path in ["d:", "D:\\", "d:/", r"\\.\d:"] {
            assert_eq!(normalize_drive_letter(path).unwrap(), b'D');
        }
        for path in [
            "D",
            " D:",
            "D:\0",
            "1:",
            "Ｄ:",
            r"D:\some-folder",
            "D:/some-folder",
            r"\\.\D:\",
            r"\\.\PhysicalDrive0",
            r"\\.\CdRom0",
            r"\\?\GLOBALROOT\Device\CdRom0",
            r"\\server\D:",
        ] {
            assert_eq!(
                normalize_drive_letter(path).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn extracts_drive_letter_from_root_and_nested_bdmv_paths() {
        assert_eq!(extract_windows_drive_letter("e:"), Some(b'E'));
        assert_eq!(extract_windows_drive_letter(r"E:\"), Some(b'E'));
        assert_eq!(extract_windows_drive_letter(r"e:\BDMV"), Some(b'E'));
        assert_eq!(extract_windows_drive_letter("E:/BDMV/PLAYLIST"), Some(b'E'));
        assert_eq!(extract_windows_drive_letter(r"\\.\d:"), Some(b'D'));
        assert_eq!(extract_windows_drive_letter("/dev/sr0"), None);
        assert_eq!(extract_windows_drive_letter("windows-abcdef"), None);
    }

    #[test]
    fn parses_windows_storage_device_descriptor_strings() {
        let mut buf = vec![0u8; 96];
        buf[0..4].copy_from_slice(&36u32.to_le_bytes());
        buf[4..8].copy_from_slice(&96u32.to_le_bytes());
        buf[12..16].copy_from_slice(&40u32.to_le_bytes());
        buf[16..20].copy_from_slice(&56u32.to_le_bytes());
        buf[20..24].copy_from_slice(&80u32.to_le_bytes());
        buf[40..48].copy_from_slice(b"PIONEER\0");
        buf[56..71].copy_from_slice(b"BD-RW BDR-X13U\0");
        buf[80..85].copy_from_slice(b"1.01\0");

        let parsed = parse_storage_device_descriptor(&buf).expect("parse descriptor");
        assert_eq!(
            parsed,
            (
                "PIONEER".to_string(),
                "BD-RW BDR-X13U".to_string(),
                "1.01".to_string()
            )
        );
    }

    #[test]
    fn parses_windows_storage_adapter_descriptor_limits() {
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&32u32.to_le_bytes());
        buf[4..8].copy_from_slice(&32u32.to_le_bytes());
        buf[8..12].copy_from_slice(&(128 * 1024u32).to_le_bytes());
        buf[12..16].copy_from_slice(&33u32.to_le_bytes());
        assert_eq!(
            parse_storage_adapter_descriptor(&buf),
            Some((128 * 1024, 33))
        );
        assert_eq!(parse_storage_adapter_descriptor(&buf[..15]), None);
        buf[12..16].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_storage_adapter_descriptor(&buf), None);
    }

    #[test]
    fn windows_drive_identity_skips_rw_inquiry_fallback_when_drive_is_exclusively_busy() {
        // Regression: when another process holds an exclusive handle (share=0)
        // causes CreateFileW(access=0) or IOCTL_STORAGE_QUERY_PROPERTY to fail with
        // ERROR_SHARING_VIOLATION / ERROR_ACCESS_DENIED / ERROR_LOCK_VIOLATION / ERROR_BUSY,
        // `drives --json` must not fall back to CreateFileW(RW) + INQUIRY 96B.
        for code in [
            WIN32_ERROR_ACCESS_DENIED,
            WIN32_ERROR_SHARING_VIOLATION,
            WIN32_ERROR_LOCK_VIOLATION,
            WIN32_ERROR_BUSY,
        ] {
            let outcome = classify_windows_storage_property_error(code);
            assert_eq!(outcome, StoragePropertyOutcome::BusyOrDenied(code));
            let resolved = resolve_windows_drive_identity(outcome, || {
                panic!("RW INQUIRY fallback must not run for Win32 busy/denied error {code}");
            });
            assert_eq!(resolved, (String::new(), String::new(), String::new()));
        }

        // Non-busy IOCTL failures (e.g. ERROR_INVALID_FUNCTION=1, ERROR_NOT_SUPPORTED=50)
        // still allow the SCSI INQUIRY fallback.
        for code in [1u32, 50u32] {
            let outcome = classify_windows_storage_property_error(code);
            assert_eq!(outcome, StoragePropertyOutcome::Unavailable);
            let mut called = false;
            let resolved = resolve_windows_drive_identity(outcome, || {
                called = true;
                Some(("Slimtype".to_owned(), "EB1".to_owned(), "HLE2".to_owned()))
            });
            assert!(called);
            assert_eq!(
                resolved,
                ("Slimtype".to_owned(), "EB1".to_owned(), "HLE2".to_owned())
            );
        }

        // Successful zero-access property query returns directly without SCSI INQUIRY.
        let found = resolve_windows_drive_identity(
            StoragePropertyOutcome::Found((
                "PIONEER".to_owned(),
                "BD-RW BDR-UD04".to_owned(),
                "1.14".to_owned(),
            )),
            || panic!("INQUIRY fallback must not run when StorageDeviceProperty succeeded"),
        );
        assert_eq!(
            found,
            (
                "PIONEER".to_owned(),
                "BD-RW BDR-UD04".to_owned(),
                "1.14".to_owned()
            )
        );
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    #[test]
    fn native_open_reports_an_unsupported_platform() {
        assert!(matches!(
            NativeScsiDevice::open("D:", AccessMode::ReadOnly),
            Err(error) if error.kind() == io::ErrorKind::Unsupported
        ));
    }
}
