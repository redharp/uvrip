//! Nonexclusive reads use Apple's MMC interface with OS-controlled timeouts.
//! Direct sessions use bounded synchronous SCSI tasks on the pinned service.

use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    ptr::{self, NonNull},
    time::Duration,
};

use uvrip_drive_init::scsi::{
    has_benign_driver_status, DataTransfer, ScsiRequest, ScsiResponse, ScsiTransport,
};
use uvrip_transport::limits::AdapterLimits;

use crate::{
    macos_task::{self, Reply, Task},
    AccessMode, NativeScsiDevice, OpticalDriveInfo,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct RegistryDrive {
    vendor: [u8; 64],
    product: [u8; 64],
    revision: [u8; 64],
    disk: [u8; 32],
    volume_label: [u8; 256],
    registry_id: u64,
}

impl Default for RegistryDrive {
    fn default() -> Self {
        Self {
            vendor: [0; 64],
            product: [0; 64],
            revision: [0; 64],
            disk: [0; 32],
            volume_label: [0; 256],
            registry_id: 0,
        }
    }
}

unsafe extern "C" {
    fn uvrip_mmc_list(
        context: *mut c_void,
        add: unsafe extern "C" fn(*mut c_void, *const RegistryDrive),
    ) -> bool;
    fn uvrip_mmc_open(
        target: *const c_char,
        kind: c_int,
        allow_start: bool,
        out: *mut *mut c_void,
        has_media: *mut bool,
        err_out: *mut c_int,
    ) -> *const c_char;
    fn uvrip_mmc_arbitrate(handle: *mut c_void, claim: bool, timeout_ms: u64) -> u32;
    fn uvrip_mmc_exclusive(handle: *mut c_void) -> u32;
    fn uvrip_mmc_execute(handle: *mut c_void, task: *mut Task, out: *mut Reply) -> *const c_char;
    fn uvrip_mmc_registry_id(
        target: *const c_char,
        kind: c_int,
        media_id: *mut u64,
        err_out: *mut c_int,
    ) -> u64;
    fn uvrip_mmc_service_id(handle: *const c_void) -> u64;
    fn uvrip_mmc_adapter_limits(
        handle: *const c_void,
        max_bytes: *mut u64,
        max_segs: *mut u64,
        max_seg_bytes: *mut u64,
        page_size: *mut u64,
    ) -> bool;
    fn uvrip_lock_file(path: *const c_char, err_out: *mut c_int) -> c_int;
    fn uvrip_media_geometry(fd: c_int, blocks: *mut u64, size: *mut u32) -> c_int;
    fn uvrip_mmc_close(handle: *mut c_void);
    fn uvrip_optical_disk(path: *const c_char, disk: *mut u8) -> c_int;
}

/// Return physical drives keyed by their `IOKit` service, even with the tray empty.
#[must_use]
pub fn optical_services() -> Vec<(u64, OpticalDriveInfo)> {
    unsafe extern "C" fn add(context: *mut c_void, row: *const RegistryDrive) {
        // SAFETY: The synchronous callback receives our exclusive vector and
        // a complete, initialized registry row, copied before returning to C.
        unsafe { (*context.cast::<Vec<RegistryDrive>>()).push(*row) };
    }
    let mut rows = Vec::<RegistryDrive>::new();
    // SAFETY: The adapter never retains the callback or its context.
    if !unsafe { uvrip_mmc_list((&raw mut rows).cast(), add) } {
        return Vec::new();
    }
    registry_drives(&rows)
}

fn registry_drives(rows: &[RegistryDrive]) -> Vec<(u64, OpticalDriveInfo)> {
    fn field(bytes: &[u8]) -> &str {
        CStr::from_bytes_until_nul(bytes)
            .ok()
            .and_then(|s| s.to_str().ok())
            .unwrap_or_default()
    }
    let mut drives = Vec::new();
    for row in rows.iter().filter(|row| row.registry_id != 0) {
        let disk = field(&row.disk);
        let device = if whole_disk(disk) {
            format!("/dev/{disk}")
        } else if disk.is_empty() {
            format!("ioreg:{:016x}", row.registry_id)
        } else {
            continue;
        };
        drives.push((
            row.registry_id,
            OpticalDriveInfo {
                letter: '\0',
                device,
                vendor: field(&row.vendor).to_owned(),
                product: field(&row.product).to_owned(),
                revision: field(&row.revision).to_owned(),
                volume_label: field(&row.volume_label).to_owned(),
                has_media: !disk.is_empty(),
                responsive: true,
            },
        ));
    }
    drives.sort_by_key(|(id, _)| *id);
    drives.dedup_by_key(|(id, _)| *id);
    drives
}

#[derive(Debug, PartialEq, Eq)]
#[repr(i32)]
enum Target {
    Registry = 0,
    Disk = 1,
    Mount = 2,
}

fn whole_disk(name: &str) -> bool {
    name.strip_prefix("disk")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

fn selector(device: &str) -> io::Result<(&str, Target)> {
    if let Some(name) = device.strip_prefix("/dev/") {
        let disk = name.strip_prefix('r').unwrap_or(name);
        if whole_disk(disk) && disk.len() < 32 {
            return Ok((disk, Target::Disk));
        }
    } else if device.starts_with('/') {
        return Ok((device, Target::Mount));
    } else if let Some(id) = device.strip_prefix("ioreg:") {
        if id.len() == 16
            && id.bytes().all(|b| b.is_ascii_hexdigit())
            && u64::from_str_radix(id, 16).is_ok_and(|n| n != 0)
        {
            return Ok((id, Target::Registry));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected an ioreg: drive ID, /dev/[r]diskN, or an absolute optical mount path",
    ))
}

/// Resolve a mounted file or directory to its whole optical disk. No MMC
/// interface is opened. Other filesystems return `None`.
pub fn optical_disk(path: &str) -> io::Result<Option<String>> {
    let path = CString::new(path)?;
    let mut disk = [0; 32];
    // SAFETY: C reads a live NUL-terminated path and writes at most 32 bytes.
    let error = unsafe { uvrip_optical_disk(path.as_ptr(), disk.as_mut_ptr()) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    let name = CStr::from_bytes_until_nul(&disk)
        .map_err(|_| io::Error::other("unterminated BSD name"))?
        .to_str()
        .map_err(|_| io::Error::other("invalid BSD name"))?;
    if name.is_empty() {
        return Ok(None);
    }
    if !whole_disk(name) {
        return Err(io::Error::other("expected a whole optical disk"));
    }
    Ok(Some(format!("/dev/{name}")))
}

fn identity_checked(device: &str) -> io::Result<(u64, u64)> {
    let (target, kind) = selector(device)?;
    let target = CString::new(target)?;
    let mut media_id = 0;
    let mut err_out: c_int = 0;
    // SAFETY: The synchronous lookup copies the registry IDs and errno without retaining arguments.
    let id = unsafe {
        uvrip_mmc_registry_id(
            target.as_ptr(),
            kind as c_int,
            &raw mut media_id,
            &raw mut err_out,
        )
    };
    if id != 0 {
        return Ok((id, media_id));
    }
    let kind = if err_out != 0 {
        macos_task::open_error_kind(err_out)
    } else {
        io::ErrorKind::InvalidInput
    };
    Err(io::Error::new(kind, "expected a whole optical device"))
}

fn identity(device: &str) -> Option<(u64, u64)> {
    identity_checked(device).ok()
}

/// The same physical identity for a mount, a disk, its raw alias or an empty drive.
#[must_use]
pub fn optical_registry_id(device: &str) -> Option<u64> {
    identity(device).map(|(id, _)| id)
}

/// Open a whole optical disk read-only and obtain its length in 2048-byte sectors.
/// Check both identities around the open so a reused disk number cannot switch discs.
pub fn open_optical_disk(device: &str) -> io::Result<(std::fs::File, u64)> {
    let (name, Target::Disk) = selector(device)? else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a whole optical disk",
        ));
    };
    let before = identity(device)
        .filter(|(_, media)| *media != 0)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "no optical media at this device")
        })?;
    let file = std::fs::File::open(format!("/dev/r{name}"))?;
    let mut blocks = 0;
    let mut size = 0;
    // SAFETY: Both outputs are exclusive and the file is live throughout both ioctls.
    let error = unsafe { uvrip_media_geometry(file.as_raw_fd(), &raw mut blocks, &raw mut size) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    if identity(device) != Some(before) {
        return Err(io::Error::other("optical media changed during open"));
    }
    Ok((file, sector_count(blocks, size)?))
}

fn sector_count(blocks: u64, size: u32) -> io::Result<u64> {
    if size == 0
        || !2048_u32.is_multiple_of(size)
        || blocks == 0
        || !blocks.is_multiple_of(u64::from(2048 / size))
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "incompatible optical block geometry",
        ));
    }
    Ok(blocks / u64::from(2048 / size))
}

fn reserve_service(service_id: u64) -> io::Result<OwnedFd> {
    let lock_path =
        std::env::temp_dir().join(format!("uvrip-scsi-reservation-{service_id:016x}.lock"));
    let c_path = CString::new(lock_path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("invalid macOS reservation path"))?;
    let mut err_out: c_int = 0;
    // SAFETY: `c_path` is NUL-terminated and `err_out` is a live writable stack slot.
    let raw = unsafe { uvrip_lock_file(c_path.as_ptr(), &raw mut err_out) };
    if raw >= 0 {
        // SAFETY: `uvrip_lock_file` returned a fresh, uniquely owned fd holding `LOCK_EX`.
        return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    let kind = macos_task::open_error_kind(err_out);
    if kind == io::ErrorKind::WouldBlock {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "optical drive already has a UVRIP session reservation",
        ));
    }
    Err(io::Error::new(
        kind,
        format!("optical device reservation failed (errno {err_out})"),
    ))
}

pub(super) struct OpticalHandle {
    raw: NonNull<c_void>,
    service_id: u64,
    exclusive: bool,
    /// Held for its `Drop` implementation, which releases the per-service `flock`.
    #[allow(dead_code)]
    reservation: Option<OwnedFd>,
}

fn native_error(error: *const c_char) -> io::Result<()> {
    native_open_error(error, 0)
}

fn native_open_error(error: *const c_char, errno: c_int) -> io::Result<()> {
    if error.is_null() {
        return Ok(());
    }
    // SAFETY: All non-null adapter errors are static NUL-terminated literals.
    let message = unsafe { CStr::from_ptr(error) }
        .to_string_lossy()
        .into_owned();
    Err(io::Error::new(macos_task::open_error_kind(errno), message))
}

impl OpticalHandle {
    pub(super) fn open(device: &str, mode: AccessMode) -> io::Result<Self> {
        let (mut handle, has_media) = Self::connect(device, false)?;
        if mode != AccessMode::ReadOnly {
            handle.reservation = Some(reserve_service(handle.service_id)?);
            handle.acquire(has_media)?;
        }
        Ok(handle)
    }

    fn connect(device: &str, allow_start: bool) -> io::Result<(Self, bool)> {
        let (target, kind) = selector(device)?;
        let target = CString::new(target)?;
        let mut raw = ptr::null_mut();
        let mut has_media = false;
        let mut err_out: c_int = 0;
        // SAFETY: Arguments live through the call. On success C transfers one
        // owned handle. On failure it releases all partially opened resources.
        native_open_error(
            unsafe {
                uvrip_mmc_open(
                    target.as_ptr(),
                    kind as c_int,
                    allow_start,
                    &raw mut raw,
                    &raw mut has_media,
                    &raw mut err_out,
                )
            },
            err_out,
        )?;
        let raw = NonNull::new(raw).ok_or_else(|| io::Error::other("missing MMC handle"))?;
        // SAFETY: `raw` is a live handle just returned by `uvrip_mmc_open`.
        let service_id = unsafe { uvrip_mmc_service_id(raw.as_ptr()) };
        Ok((
            Self {
                raw,
                service_id,
                exclusive: false,
                reservation: None,
            },
            has_media,
        ))
    }

    pub(super) fn registry_selector(&self) -> Option<String> {
        (self.service_id != 0).then(|| format!("ioreg:{:016x}", self.service_id))
    }

    pub(super) fn adapter_limits(&self) -> Option<AdapterLimits> {
        let mut max_bytes = 0u64;
        let mut max_segs = 0u64;
        let mut max_seg_bytes = 0u64;
        let mut page_size = 0u64;
        // SAFETY: `self.raw` is a live handle and all output pointers are valid writable locals.
        let ok = unsafe {
            uvrip_mmc_adapter_limits(
                self.raw.as_ptr(),
                &raw mut max_bytes,
                &raw mut max_segs,
                &raw mut max_seg_bytes,
                &raw mut page_size,
            )
        };
        if !ok {
            return None;
        }
        AdapterLimits::for_macos(
            usize::try_from(max_bytes).unwrap_or(usize::MAX),
            usize::try_from(max_segs).unwrap_or(usize::MAX),
            usize::try_from(max_seg_bytes).unwrap_or(usize::MAX),
            usize::try_from(page_size).unwrap_or(usize::MAX),
        )
        .ok()
    }

    fn acquire(&mut self, arbitrate: bool) -> io::Result<()> {
        let raw = self.raw.as_ptr();
        // SAFETY: Both callbacks synchronously borrow this live, exclusive handle.
        macos_task::acquire(
            arbitrate,
            |claim, timeout| unsafe { uvrip_mmc_arbitrate(raw, claim, timeout) },
            || unsafe { uvrip_mmc_exclusive(raw) },
        )?;
        self.exclusive = true;
        Ok(())
    }

    pub(super) fn execute(
        &mut self,
        request: &ScsiRequest<'_>,
        mode: AccessMode,
    ) -> io::Result<ScsiResponse> {
        macos_task::execute(mode, request, |task, reply| {
            // Never escalate a non-exclusive session to ObtainExclusiveAccess.
            if !self.exclusive && !task.supports_mmc() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "nonexclusive macOS MMC interface does not support this SCSI command",
                ));
            }
            // SAFETY: The validated task and its buffer are live and exclusive
            // until C releases the synchronous task and returns.
            native_error(unsafe { uvrip_mmc_execute(self.raw.as_ptr(), task, reply) })
        })
    }
}

/// Ejects an optical disc or opens an empty/withdrawn tray via `ioreg:`.
///
/// Acquires the per-service UVRIP reservation before invoking `diskutil eject`
/// or SCSI eject so an active read/write session returns `WouldBlock`.
pub(super) fn eject(device: &str) -> io::Result<()> {
    let trimmed = device.trim();
    let (target, kind) = selector(trimmed)?;
    match kind {
        Target::Registry => {
            const ALLOW_REMOVAL: [u8; 6] = [0x1e, 0, 0, 0, 0, 0];
            const START_STOP_EJECT: [u8; 6] = [0x1b, 0, 0, 0, 0x02, 0];
            let mut scsi = NativeScsiDevice::open(trimmed, AccessMode::ReadWrite)?;
            let _ = scsi.execute(ScsiRequest {
                cdb: &ALLOW_REMOVAL,
                transfer: DataTransfer::Read(0),
                timeout: Duration::from_secs(10),
            });
            let response = scsi.execute(ScsiRequest {
                cdb: &START_STOP_EJECT,
                transfer: DataTransfer::Read(0),
                timeout: Duration::from_secs(30),
            })?;
            if response.scsi_status == 0
                && response.host_status == 0
                && has_benign_driver_status(&response)
            {
                return Ok(());
            }
            Err(io::Error::other(format!(
                "SCSI eject failed (status={:#04x}, host={:#06x}, driver={:#06x})",
                response.scsi_status, response.host_status, response.driver_status
            )))
        }
        Target::Disk => {
            // `selector` normalizes `/dev/rdiskN` -> `"diskN"`.
            let disk = format!("/dev/{target}");
            let (service_id, _) = identity_checked(&disk)?;
            let _reservation = reserve_service(service_id)?;
            crate::eject_with_system_tool(&disk)
        }
        Target::Mount => {
            let disk = optical_disk(target)?.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "expected an optical mount")
            })?;
            let (service_id, _) = identity_checked(&disk)?;
            let _reservation = reserve_service(service_id)?;
            crate::eject_with_system_tool(&disk)
        }
    }
}

/// Explicit START for an empty optical service. Never called during enumeration.
/// The C adapter checks the service and absence of media again under exclusive access.
pub fn start_empty_drive(device: &str) -> io::Result<ScsiResponse> {
    if selector(device)?.1 != Target::Registry {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "START requires an empty ioreg: drive",
        ));
    }
    let (mut handle, has_media) = OpticalHandle::connect(device, true)?;
    if has_media {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "START requires an empty drive",
        ));
    }
    handle.reservation = Some(reserve_service(handle.service_id)?);
    handle.acquire(false)?;
    handle.execute(
        &ScsiRequest {
            cdb: &[0x1b, 0, 0, 0, 1, 0],
            transfer: DataTransfer::Read(0),
            timeout: Duration::from_secs(10),
        },
        AccessMode::ReadWrite,
    )
}

impl Drop for OpticalHandle {
    fn drop(&mut self) {
        // SAFETY: open transferred unique ownership, released exactly once.
        unsafe { uvrip_mmc_close(self.raw.as_ptr()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_exclusive_grant_can_withdraw_the_pinned_media() {
        unsafe extern "C" {
            fn uvrip_mmc_check_media(
                pinned: &mut u64,
                current: u64,
                allow_first: bool,
                exclusive: bool,
                quiesced: &mut bool,
            ) -> bool;
        }
        // Immediate grant teardown: 42 -> 0 while exclusive == true.
        let mut pinned = 42;
        let mut quiesced = false;
        // SAFETY: The native state transition only borrows the two local values.
        let mut check = |current, exclusive| unsafe {
            uvrip_mmc_check_media(&mut pinned, current, false, exclusive, &mut quiesced)
        };
        assert!(check(42, false));
        assert!(!check(0, false));
        assert!(!check(43, true));
        assert!(check(0, true));
        assert!(check(0, false));
        assert!(!check(43, false));
        assert!(!check(43, true));
        assert!(quiesced);
        assert_eq!(pinned, 42);

        // Delayed async IOMedia teardown on a post-grant command while exclusive == true.
        let mut delayed_pinned = 42;
        let mut delayed_quiesced = false;
        // SAFETY: The native state transition only borrows the two local values.
        let mut delayed = |current, exclusive| unsafe {
            uvrip_mmc_check_media(
                &mut delayed_pinned,
                current,
                false,
                exclusive,
                &mut delayed_quiesced,
            )
        };
        // Non-exclusive withdrawal is still rejected; grant may keep 42 before async teardown.
        assert!(!delayed(0, false));
        assert!(delayed(42, true));
        // Subsequent post-grant command observes delayed 42 -> 0 while exclusive == true.
        assert!(delayed(0, true));
        assert!(delayed(0, true));
        // Post-quiesce 0 -> 43 must be rejected whether exclusive or not.
        assert!(!delayed(43, true));
        assert!(!delayed(43, false));
        assert!(delayed_quiesced);
        assert_eq!(delayed_pinned, 42);
    }

    #[test]
    fn registry_reopen_tolerates_republished_media_before_locking_and_quiescing() {
        unsafe extern "C" {
            fn uvrip_mmc_check_media(
                pinned: &mut u64,
                current: u64,
                allow_first: bool,
                exclusive: bool,
                quiesced: &mut bool,
            ) -> bool;
        }
        let mut pinned = 0;
        let mut quiesced = false;
        // SAFETY: The native state transition only borrows the two local values.
        unsafe {
            assert!(uvrip_mmc_check_media(
                &mut pinned,
                55,
                true,
                false,
                &mut quiesced
            ));
            assert_eq!(pinned, 55);
            assert!(!quiesced);
            assert!(uvrip_mmc_check_media(
                &mut pinned,
                0,
                false,
                true,
                &mut quiesced
            ));
            assert!(quiesced);
            assert!(!uvrip_mmc_check_media(
                &mut pinned,
                56,
                false,
                true,
                &mut quiesced
            ));
        }
    }

    #[test]
    fn only_startup_can_pin_the_first_media_and_cannot_repin() {
        unsafe extern "C" {
            fn uvrip_mmc_pin_media(pinned: &mut u64, current: u64, allow_first: bool) -> bool;
        }
        for allow_first in [false, true] {
            let mut pinned = 0;
            // SAFETY: This is the native session's pure media-ID comparison.
            // The only pointer is an exclusive reference to our local ID.
            unsafe {
                assert!(uvrip_mmc_pin_media(&mut pinned, 0, allow_first));
                assert_eq!(
                    uvrip_mmc_pin_media(&mut pinned, 42, allow_first),
                    allow_first
                );
                assert_eq!(pinned, if allow_first { 42 } else { 0 });

                pinned = 42;
                assert!(uvrip_mmc_pin_media(&mut pinned, 42, allow_first));
                assert!(!uvrip_mmc_pin_media(&mut pinned, 0, allow_first));
                assert!(!uvrip_mmc_pin_media(&mut pinned, 43, allow_first));
                assert_eq!(pinned, 42);
            }
        }
    }

    #[test]
    fn identical_models_have_distinct_registry_selectors_even_when_empty() {
        let mut empty = RegistryDrive {
            registry_id: 42,
            ..RegistryDrive::default()
        };
        empty.product[..5].copy_from_slice(b"BU40N");
        let second = RegistryDrive {
            registry_id: 43,
            ..empty
        };
        let mut loaded = RegistryDrive {
            registry_id: 44,
            ..empty
        };
        loaded.disk[..6].copy_from_slice(b"disk20");
        loaded.volume_label[..7].copy_from_slice(b"MY_DISC");
        let drives = registry_drives(&[loaded, second, empty, empty]);
        assert_eq!(drives.len(), 3);
        assert_eq!(drives[0].1.device, "ioreg:000000000000002a");
        assert!(!drives[1].1.has_media);
        assert_eq!(drives[2].1.device, "/dev/disk20");
        assert_eq!(drives[2].1.volume_label, "MY_DISC");
        assert!(drives[2].1.has_media);
        loaded.disk[6..8].copy_from_slice(b"s1");
        assert_eq!(registry_drives(&[loaded]), Vec::new());
    }

    #[test]
    fn geometry_must_cover_whole_logical_sectors() {
        assert_eq!(sector_count(400, 512).unwrap(), 100);
        assert_eq!(sector_count(7, 2048).unwrap(), 7);
        for (blocks, size) in [(0, 2048), (2, 0), (5, 512), (4, 2352), (3, 4096)] {
            assert!(sector_count(blocks, size).is_err());
        }
    }

    #[test]
    fn strict_targets() {
        assert_eq!(
            selector("ioreg:000000000000002a").unwrap(),
            ("000000000000002a", Target::Registry)
        );
        for path in ["/dev/disk20", "/dev/rdisk20"] {
            assert_eq!(selector(path).unwrap(), ("disk20", Target::Disk));
        }
        assert_eq!(selector("/Volumes/Example/BDMV").unwrap().1, Target::Mount);
        for bad in [
            "",
            "/dev/disk",
            "/dev/disk1s2",
            "/dev/rdisk0/",
            "ioreg:0000000000000000",
            "ioreg:abc",
            "ioreg:00000000000000+1",
            "BU40N",
            "foo bar",
            "*",
            "../disk1",
        ] {
            assert!(selector(bad).is_err(), "{bad}");
        }
    }
}
