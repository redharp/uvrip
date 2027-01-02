use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    ptr,
    time::Duration,
};

use uvrip_drive_init::scsi::{DataTransfer, ScsiRequest, ScsiTransport};

use crate::{AccessMode, NativeScsiDevice, OpticalDriveInfo};

const DRIVE_CDROM: u32 = 5;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const FILE_SHARE_DELETE: u32 = 4;
const OPEN_EXISTING: u32 = 3;
const IOCTL_SCSI_PASS_THROUGH: u32 = 0x0004_d004;
const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002d_1080;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002d_1400;
const IOCTL_STORAGE_MEDIA_REMOVAL: u32 = 0x002d_4804;
const IOCTL_STORAGE_EJECT_MEDIA: u32 = 0x002d_4808;
const FILE_DEVICE_CD_ROM: u32 = 2;
const FILE_DEVICE_DVD: u32 = 0x33;
const INVALID_HANDLE_VALUE: RawHandle = -1_isize as RawHandle;
const SYNCHRONIZE: u32 = 0x0010_0000;
const ERROR_ALREADY_EXISTS: u32 = 183;

pub(super) struct OpticalHandle {
    handle: OwnedHandle,
    _reservation: Option<OwnedHandle>,
}

impl OpticalHandle {
    pub(super) fn open(letter: u8, mode: AccessMode) -> io::Result<Self> {
        let root = [u16::from(letter), 0x3a, 0x5c, 0];
        // SAFETY: `root` is a live, NUL-terminated UTF-16 drive root.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_CDROM {
            return Err(not_optical());
        }

        let path = [0x5c, 0x5c, 0x2e, 0x5c, u16::from(letter), 0x3a, 0];
        // SAFETY: `path` is a live, NUL-terminated UTF-16 device name. The
        // security and template pointers are optional and deliberately null.
        let raw = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW just returned a valid, uniquely owned handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };

        // Check the device class on the opened handle in case the drive-letter
        // mapping changed after GetDriveTypeW.
        let mut device_info = [0; 12];
        let returned = device_io(
            &handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            &mut device_info,
            false,
        )?;
        if returned != device_info.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Windows storage device number response",
            ));
        }
        let device_type = u32::from_le_bytes(device_info[..4].try_into().unwrap());
        if !matches!(device_type, FILE_DEVICE_CD_ROM | FILE_DEVICE_DVD) {
            return Err(not_optical());
        }
        let device_number = u32::from_le_bytes(device_info[4..8].try_into().unwrap());
        let name = format!(r"Global\UVRIP-OpticalWrite-{device_type}-{device_number}");
        let reservation = reserve_if_required(mode, &name)?;
        Ok(Self {
            handle,
            _reservation: reservation,
        })
    }

    pub(super) fn submit(&mut self, packet: &mut [u8]) -> io::Result<usize> {
        device_io(&self.handle, IOCTL_SCSI_PASS_THROUGH, packet, true)
    }

    pub(super) fn adapter_limits(&self) -> Option<uvrip_transport::limits::AdapterLimits> {
        // STORAGE_PROPERTY_QUERY { PropertyId: 1 (StorageAdapterProperty),
        // QueryType: 0 (PropertyStandardQuery), AdditionalParameters: [0; 4] }
        let query = [1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut output = [0u8; 64];
        let mut returned = 0u32;
        // SAFETY: `self.handle` is live and both stack buffers match their byte lengths.
        let ok = unsafe {
            DeviceIoControl(
                self.handle.as_raw_handle(),
                IOCTL_STORAGE_QUERY_PROPERTY,
                query.as_ptr().cast::<c_void>(),
                12,
                output.as_mut_ptr().cast::<c_void>(),
                output.len() as u32,
                &raw mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        let len = (returned as usize).min(output.len());
        let (max_transfer_bytes, max_physical_pages) =
            crate::parse_storage_adapter_descriptor(&output[..len])?;
        uvrip_transport::limits::AdapterLimits::for_windows(
            max_transfer_bytes,
            max_physical_pages,
            uvrip_transport::limits::DEFAULT_TRANSFER_CAP_BYTES,
        )
        .ok()
    }
}

/// Ejects the disc while holding the session reservation, so it fails with
/// `WouldBlock` instead of pulling a disc out from under a running session.
pub(super) fn eject(letter: u8) -> io::Result<()> {
    let device = OpticalHandle::open(letter, AccessMode::ReadWrite)?;
    // A player may have left the tray locked. Unlocking is best effort: the
    // eject below reports the failure that matters.
    let _ = device_io(&device.handle, IOCTL_STORAGE_MEDIA_REMOVAL, &mut [0], true);
    device_io(&device.handle, IOCTL_STORAGE_EJECT_MEDIA, &mut [], false).map(|_| ())
}

fn reserve_if_required(mode: AccessMode, name: &str) -> io::Result<Option<OwnedHandle>> {
    match mode {
        AccessMode::ReadOnly => Ok(None),
        AccessMode::Fingerprint
        | AccessMode::Discovery
        | AccessMode::OpticalRead
        | AccessMode::ReadWrite => reserve_write_session(name).map(Some),
    }
}

fn reserve_write_session(name: &str) -> io::Result<OwnedHandle> {
    let wide_name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // Use the named object's lifetime as the reservation. Kernel creation is
    // atomic across Windows sessions. No thread owns the event and we never
    // wait on it. The OS closes the handle if the process exits.
    // SAFETY: The name is live and NUL-terminated. Null security attributes
    // select defaults and create a non-inheritable handle. Last error is
    // thread-local and read immediately after creation.
    let (raw, error) = unsafe {
        SetLastError(0);
        let raw = CreateEventExW(ptr::null(), wide_name.as_ptr(), 0, SYNCHRONIZE);
        (raw, GetLastError())
    };
    if raw.is_null() {
        let source = io::Error::from_raw_os_error(i32::from_ne_bytes(error.to_ne_bytes()));
        return Err(io::Error::other(format!(
            "optical device reservation failed: {source}"
        )));
    }
    // SAFETY: CreateEventExW returned a valid handle owned by this caller,
    // even when a different caller created the original event.
    let event = unsafe { OwnedHandle::from_raw_handle(raw) };
    if error == ERROR_ALREADY_EXISTS {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "optical drive already has a UVRIP session reservation",
        ));
    }
    Ok(event)
}

fn device_io(
    handle: &OwnedHandle,
    code: u32,
    buffer: &mut [u8],
    has_input: bool,
) -> io::Result<usize> {
    let output = buffer.as_mut_ptr().cast::<c_void>();
    let buffer_len = buffer.len() as u32;
    let (input, input_len) = if has_input {
        (output.cast_const(), buffer_len)
    } else {
        (ptr::null(), 0)
    };
    let mut returned = 0;
    // SAFETY: `handle` is owned and live. Both IOCTLs use METHOD_BUFFERED,
    // so one buffer may serve as input and output. The lengths cover only
    // this live allocation. The handle is synchronous and no pointer
    // escapes the call.
    let ok = unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            code,
            input,
            input_len,
            output,
            buffer_len,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(returned as usize)
}

fn not_optical() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "device is not an optical drive",
    )
}

pub(super) fn volume_label_for_letter(letter: u8) -> Option<String> {
    let root = [u16::from(letter.to_ascii_uppercase()), 0x3a, 0x5c, 0];
    // SAFETY: `root` is a live, NUL-terminated UTF-16 drive root.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_CDROM {
        return None;
    }
    let mut name_buf = [0u16; 261];
    let mut fs_buf = [0u16; 64];
    let mut serial = 0u32;
    let mut max_comp = 0u32;
    let mut flags = 0u32;
    // SAFETY: All pointers are live stack buffers with matching lengths.
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            name_buf.as_mut_ptr(),
            261,
            &raw mut serial,
            &raw mut max_comp,
            &raw mut flags,
            fs_buf.as_mut_ptr(),
            64,
        )
    };
    if ok == 0 {
        return None;
    }
    let len = name_buf
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(name_buf.len());
    let decoded = String::from_utf16_lossy(&name_buf[..len]);
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn has_mounted_media(letter: u8) -> bool {
    let root = [u16::from(letter.to_ascii_uppercase()), 0x3a, 0x5c, 0];
    let mut name_buf = [0u16; 261];
    let mut fs_buf = [0u16; 64];
    let mut serial = 0u32;
    let mut max_comp = 0u32;
    let mut flags = 0u32;
    // SAFETY: All pointers are live stack buffers with matching lengths.
    unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            name_buf.as_mut_ptr(),
            261,
            &raw mut serial,
            &raw mut max_comp,
            &raw mut flags,
            fs_buf.as_mut_ptr(),
            64,
        ) != 0
    }
}

fn query_storage_device_property(letter: u8) -> crate::StoragePropertyOutcome {
    let path = [
        0x5c,
        0x5c,
        0x2e,
        0x5c,
        u16::from(letter.to_ascii_uppercase()),
        0x3a,
        0,
    ];
    // Open with access = 0 (metadata query only): works without admin rights and avoids
    // SCSI passthrough, but still fails with ERROR_SHARING_VIOLATION / ERROR_ACCESS_DENIED
    // when another process holds the drive exclusively (share=0).
    // SAFETY: `path` is a live, NUL-terminated UTF-16 device path.
    let raw = unsafe {
        CreateFileW(
            path.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
        let err = unsafe { GetLastError() };
        return crate::classify_windows_storage_property_error(err);
    }
    // SAFETY: CreateFileW just returned a valid, uniquely owned handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    // STORAGE_PROPERTY_QUERY { PropertyId: 0 (StorageDeviceProperty), QueryType: 0 (PropertyStandardQuery), AdditionalParameters: [0; 4] }
    let query = [0u8; 12];
    let mut output = [0u8; 1024];
    let mut returned = 0u32;
    // SAFETY: `handle` is live and both buffers are valid stack allocations matching their lengths.
    let ok = unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            query.as_ptr().cast::<c_void>(),
            12,
            output.as_mut_ptr().cast::<c_void>(),
            1024,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
        let err = unsafe { GetLastError() };
        return crate::classify_windows_storage_property_error(err);
    }
    if (returned as usize) < 28 {
        return crate::StoragePropertyOutcome::Unavailable;
    }
    let len = (returned as usize).min(output.len());
    match crate::parse_storage_device_descriptor(&output[..len]) {
        Some(identity) => crate::StoragePropertyOutcome::Found(identity),
        None => crate::StoragePropertyOutcome::Unavailable,
    }
}

fn query_inquiry(device: &str) -> Option<(String, String, String)> {
    const INQUIRY_CDB: [u8; 6] = [0x12, 0, 0, 0, 96, 0];
    let mut scsi = NativeScsiDevice::open(device, AccessMode::ReadOnly).ok()?;
    let response = scsi
        .execute(ScsiRequest {
            cdb: &INQUIRY_CDB,
            transfer: DataTransfer::Read(96),
            timeout: Duration::from_secs(3),
        })
        .ok()?;
    if response.scsi_status != 0 || response.data.len() < 36 {
        return None;
    }
    let vendor = String::from_utf8_lossy(&response.data[8..16])
        .trim()
        .to_owned();
    let product = String::from_utf8_lossy(&response.data[16..32])
        .trim()
        .to_owned();
    let revision = String::from_utf8_lossy(&response.data[32..36])
        .trim()
        .to_owned();
    Some((vendor, product, revision))
}

/// How long one drive may take to answer the listing probes. A drive that was
/// just flashed and not yet power-cycled can leave every Win32 call on its
/// letter blocked indefinitely.
const DRIVE_PROBE_DEADLINE: Duration = Duration::from_secs(4);

fn probe_optical_drive(letter: u8) -> OpticalDriveInfo {
    let ch = char::from(letter);
    let device = format!("{ch}:");
    let volume_label = volume_label_for_letter(letter).unwrap_or_default();
    let has_media = !volume_label.is_empty() || has_mounted_media(letter);
    let (vendor, product, revision) =
        crate::resolve_windows_drive_identity(query_storage_device_property(letter), || {
            query_inquiry(&device)
        });
    OpticalDriveInfo {
        letter: ch,
        device,
        vendor,
        product,
        revision,
        volume_label,
        has_media,
        responsive: true,
    }
}

/// Runs `probe` for every letter at once and gives each `deadline` to answer.
/// A probe that misses it is reported as an unresponsive drive; its thread is
/// left blocked and ends with the process.
fn probe_drives_bounded(
    letters: &[u8],
    deadline: Duration,
    probe: fn(u8) -> OpticalDriveInfo,
) -> Vec<OpticalDriveInfo> {
    let pending: Vec<_> = letters
        .iter()
        .map(|&letter| {
            let (sender, receiver) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = sender.send(probe(letter));
            });
            (letter, receiver)
        })
        .collect();
    let give_up_at = std::time::Instant::now() + deadline;
    pending
        .into_iter()
        .map(|(letter, receiver)| {
            let remaining = give_up_at.saturating_duration_since(std::time::Instant::now());
            receiver.recv_timeout(remaining).unwrap_or_else(|_| {
                let ch = char::from(letter);
                OpticalDriveInfo {
                    letter: ch,
                    device: format!("{ch}:"),
                    vendor: String::new(),
                    product: String::new(),
                    revision: String::new(),
                    volume_label: String::new(),
                    has_media: false,
                    responsive: false,
                }
            })
        })
        .collect()
}

pub(super) fn list_optical_drives() -> Vec<OpticalDriveInfo> {
    let letters: Vec<u8> = (b'A'..=b'Z')
        .filter(|&letter| {
            let root = [u16::from(letter), 0x3a, 0x5c, 0];
            // SAFETY: `root` is a live, NUL-terminated UTF-16 drive root.
            unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_CDROM }
        })
        .collect();
    probe_drives_bounded(&letters, DRIVE_PROBE_DEADLINE, probe_optical_drive)
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateEventExW(
        attributes: *const c_void,
        name: *const u16,
        flags: u32,
        access: u32,
    ) -> RawHandle;

    fn GetLastError() -> u32;

    fn SetLastError(error: u32);

    fn GetDriveTypeW(root: *const u16) -> u32;

    fn GetVolumeInformationW(
        root_path_name: *const u16,
        volume_name_buffer: *mut u16,
        volume_name_size: u32,
        volume_serial_number: *mut u32,
        maximum_component_length: *mut u32,
        file_system_flags: *mut u32,
        file_system_name_buffer: *mut u16,
        file_system_name_size: u32,
    ) -> i32;

    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        creation: u32,
        flags: u32,
        template: RawHandle,
    ) -> RawHandle;

    fn DeviceIoControl(
        device: RawHandle,
        code: u32,
        input: *const c_void,
        input_len: u32,
        output: *mut c_void,
        output_len: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
}

#[cfg(test)]
mod tests {
    use std::{env, process, thread};

    use super::*;

    #[test]
    fn a_hung_drive_is_reported_unresponsive_without_delaying_the_others() {
        fn probe(letter: u8) -> OpticalDriveInfo {
            if letter == b'F' {
                thread::sleep(Duration::from_secs(30));
            }
            OpticalDriveInfo {
                letter: char::from(letter),
                device: format!("{}:", char::from(letter)),
                vendor: String::new(),
                product: "BD".to_owned(),
                revision: String::new(),
                volume_label: String::new(),
                has_media: true,
                responsive: true,
            }
        }
        let started = std::time::Instant::now();
        let drives = probe_drives_bounded(b"FL", Duration::from_millis(300), probe);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(drives.len(), 2);
        assert_eq!(
            (drives[0].device.as_str(), drives[0].responsive),
            ("F:", false)
        );
        assert!(!drives[0].has_media);
        assert_eq!(
            (drives[1].device.as_str(), drives[1].responsive),
            ("L:", true)
        );
        assert_eq!(drives[1].product, "BD");
    }

    #[test]
    fn discovery_and_read_write_share_a_reservation_without_blocking_read_only() {
        let name = format!(r"Global\UVRIP-TestReservation-thread-{}", process::id());
        let held = reserve_if_required(AccessMode::Discovery, &name)
            .unwrap()
            .unwrap();
        assert_eq!(
            reserve_if_required(AccessMode::ReadWrite, &name)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            reserve_if_required(AccessMode::Discovery, &name)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            reserve_if_required(AccessMode::OpticalRead, &name)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(reserve_if_required(AccessMode::ReadOnly, &name)
            .unwrap()
            .is_none());
        let other_name = format!("{name}-other");
        let _other_device = reserve_write_session(&other_name).unwrap();

        thread::spawn(move || drop(held)).join().unwrap();
        let _reacquired = reserve_if_required(AccessMode::ReadWrite, &name)
            .unwrap()
            .unwrap();
        assert_eq!(
            reserve_if_required(AccessMode::Discovery, &name)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            reserve_if_required(AccessMode::OpticalRead, &name)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn reservation_spans_processes_and_is_released_on_process_exit() {
        const TEST_NAME: &str =
            "windows::tests::reservation_spans_processes_and_is_released_on_process_exit";
        const CHILD_RESERVATION: &str = "UVRIP_TEST_CHILD_RESERVATION";
        const EXPECT_BUSY: &str = "UVRIP_TEST_CHILD_EXPECT_BUSY";
        const BUSY: i32 = 18;
        const ACQUIRED: i32 = 17;

        if let Ok(name) = env::var(CHILD_RESERVATION) {
            if env::var(EXPECT_BUSY).as_deref() == Ok("yes") {
                assert_eq!(
                    reserve_write_session(&name).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
                process::exit(BUSY);
            }
            let _held = reserve_write_session(&name).unwrap();
            // Exit without dropping the Rust guard to test kernel cleanup.
            process::exit(ACQUIRED);
        }

        let name = format!(r"Global\UVRIP-TestReservation-process-{}", process::id());
        let held = reserve_write_session(&name).unwrap();
        let run_child = |expect_busy: bool| {
            let child = process::Command::new(env::current_exe().unwrap())
                .args(["--exact", TEST_NAME])
                .env(CHILD_RESERVATION, &name)
                .env(EXPECT_BUSY, if expect_busy { "yes" } else { "no" })
                .output()
                .unwrap();
            assert_eq!(
                child.status.code(),
                Some(if expect_busy { BUSY } else { ACQUIRED }),
                "{}",
                String::from_utf8_lossy(&child.stdout)
            );
        };
        run_child(true);
        drop(held);
        run_child(false);
        let _reacquired = reserve_write_session(&name).unwrap();
    }
}
