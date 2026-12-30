use std::{
    collections::HashMap,
    ffi::{c_void, CString},
    fs, io,
    mem::{offset_of, MaybeUninit},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Path, PathBuf},
    ptr,
    time::Duration,
};

use uvrip_drive_init::scsi::{DataTransfer, ScsiRequest, ScsiResponse, ScsiTransport};

use crate::{
    request::{validate_request, TransferDirection, CDB_CAPACITY, SENSE_CAPACITY},
    AccessMode, NativeScsiDevice, OpticalDriveInfo,
};

const SG_IO: libc::Ioctl = 0x2285;
const SG_DXFER_NONE: libc::c_int = -1;
const SG_DXFER_TO_DEV: libc::c_int = -2;
const SG_DXFER_FROM_DEV: libc::c_int = -3;
const CDROMEJECT: libc::Ioctl = 0x5309;
const CDROM_LOCKDOOR: libc::Ioctl = 0x5329;
const MAX_TIMEOUT_MS: u32 = 120_000;

/// Mirrors `sg_io_hdr_t` from `/usr/include/scsi/sg.h`.
#[repr(C)]
struct SgIoHeader {
    interface_id: libc::c_int,
    dxfer_direction: libc::c_int,
    cmd_len: u8,
    mx_sb_len: u8,
    iovec_count: u16,
    dxfer_len: u32,
    dxferp: *mut c_void,
    cmdp: *mut u8,
    sbp: *mut u8,
    timeout: u32,
    flags: u32,
    pack_id: libc::c_int,
    usr_ptr: *mut c_void,
    status: u8,
    masked_status: u8,
    msg_status: u8,
    sb_len_wr: u8,
    host_status: u16,
    driver_status: u16,
    resid: libc::c_int,
    duration: u32,
    info: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceKind {
    Block,
    Char,
}

impl DeviceKind {
    const fn sysfs_dir(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Char => "char",
        }
    }
}

pub(super) struct OpticalHandle {
    fd: OwnedFd,
    kind: DeviceKind,
    _reservation: Option<OwnedFd>,
}

impl OpticalHandle {
    pub(super) fn open(device: &str, mode: AccessMode) -> io::Result<Self> {
        let normalized = normalize_linux_device_path(device)?;
        let c_path =
            CString::new(normalized.as_os_str().as_bytes()).map_err(|_| invalid_device_path())?;
        let access_flag = match mode {
            AccessMode::ReadOnly => libc::O_RDONLY,
            // Pioneer discovery sends 0x3c/0x3b, which Linux sr/sg rejects with
            // EPERM on O_RDONLY descriptors.
            AccessMode::Fingerprint | AccessMode::Discovery | AccessMode::ReadWrite => libc::O_RDWR,
        };
        let flags = access_flag | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let fd = loop {
            // SAFETY: `c_path` is live and NUL-terminated.
            let raw = unsafe { libc::open(c_path.as_ptr(), flags) };
            if raw >= 0 {
                // SAFETY: `open(2)` returned a fresh, uniquely owned descriptor.
                break unsafe { OwnedFd::from_raw_fd(raw) };
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        };

        let (kind, reservation_key) = verify_optical_fd(&fd)?;
        let reservation = reserve_if_required(mode, &reservation_key)?;
        Ok(Self {
            fd,
            kind,
            _reservation: reservation,
        })
    }

    pub(super) fn execute(
        &mut self,
        mode: AccessMode,
        request: &ScsiRequest<'_>,
    ) -> io::Result<ScsiResponse> {
        let validated = validate_request(mode, request)?;
        let mut cdb = [0u8; CDB_CAPACITY];
        cdb[..validated.cdb_len].copy_from_slice(request.cdb);
        let mut sense_buf = [0u8; SENSE_CAPACITY];
        let mut data_buf = match request.transfer {
            DataTransfer::Read(0) | DataTransfer::Write([]) => Vec::new(),
            DataTransfer::Read(len) => vec![0u8; len],
            DataTransfer::Write(data) => data.to_vec(),
        };

        let mut hdr = build_sg_io_header(
            validated.direction,
            &mut cdb[..validated.cdb_len],
            &mut data_buf,
            &mut sense_buf,
            timeout_millis(request.timeout),
        );

        // Do not auto-retry SG_IO on EINTR: vendor/write CDBs are not idempotent.
        // SAFETY: `self.fd` is an open, owned optical device descriptor, and all
        // pointers inside `hdr` reference stack/heap buffers live for this call.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), SG_IO, &raw mut hdr) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        decode_sg_io_completion(
            &hdr,
            validated.direction,
            validated.transfer_len,
            &data_buf,
            &sense_buf,
        )
    }
}

/// Ejects the disc while holding the session reservation, so it fails with
/// `WouldBlock` instead of pulling a disc out from under a running session.
pub(super) fn eject(device: &str) -> io::Result<()> {
    let trimmed = device.trim();
    let mut handle = OpticalHandle::open(trimmed, AccessMode::ReadWrite)?;
    match handle.kind {
        DeviceKind::Block => {
            let OpticalHandle {
                fd, _reservation, ..
            } = handle;
            // A player may have left the tray locked. Unlocking is best effort:
            // the eject below reports the failure that matters.
            // SAFETY: `fd` is an owned, live optical block device descriptor.
            let _ = unsafe { libc::ioctl(fd.as_raw_fd(), CDROM_LOCKDOOR, 0 as libc::c_ulong) };
            // SAFETY: `fd` is an owned, live optical block device descriptor.
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), CDROMEJECT, 0 as libc::c_ulong) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EBUSY) {
                // Drop the block fd so `eject` can unmount the disc while the
                // session reservation stays held until eject completes.
                drop(fd);
                return crate::eject_with_system_tool(trimmed);
            }
            Err(err)
        }
        DeviceKind::Char => {
            const ALLOW_REMOVAL: [u8; 6] = [0x1e, 0, 0, 0, 0, 0];
            const START_STOP_EJECT: [u8; 6] = [0x1b, 0, 0, 0, 0x02, 0];
            let _ = handle.execute(
                AccessMode::ReadWrite,
                &ScsiRequest {
                    cdb: &ALLOW_REMOVAL,
                    transfer: DataTransfer::Read(0),
                    timeout: Duration::from_secs(10),
                },
            );
            let response = handle.execute(
                AccessMode::ReadWrite,
                &ScsiRequest {
                    cdb: &START_STOP_EJECT,
                    transfer: DataTransfer::Read(0),
                    timeout: Duration::from_secs(30),
                },
            )?;
            if response.scsi_status == 0 && response.host_status == 0 && response.driver_status == 0
            {
                return Ok(());
            }
            Err(io::Error::other(format!(
                "SCSI eject failed (status={:#04x}, host={:#06x}, driver={:#06x})",
                response.scsi_status, response.host_status, response.driver_status
            )))
        }
    }
}

pub(super) fn list_optical_drives() -> Vec<OpticalDriveInfo> {
    let mounts = linux_mount_map();
    list_optical_drives_from(
        Path::new("/sys/block"),
        Path::new("/dev"),
        &mounts,
        query_inquiry,
    )
}

fn build_sg_io_header(
    direction: TransferDirection,
    cdb: &mut [u8],
    data_buf: &mut [u8],
    sense_buf: &mut [u8],
    timeout_ms: u32,
) -> SgIoHeader {
    let (dxfer_direction, dxfer_len, dxferp) = match direction {
        TransferDirection::None => (SG_DXFER_NONE, 0, ptr::null_mut()),
        TransferDirection::DataIn => (
            SG_DXFER_FROM_DEV,
            data_buf.len() as u32,
            data_buf.as_mut_ptr().cast::<c_void>(),
        ),
        TransferDirection::DataOut => (
            SG_DXFER_TO_DEV,
            data_buf.len() as u32,
            data_buf.as_mut_ptr().cast::<c_void>(),
        ),
    };
    SgIoHeader {
        interface_id: libc::c_int::from(b'S'),
        dxfer_direction,
        cmd_len: cdb.len() as u8,
        mx_sb_len: sense_buf.len() as u8,
        iovec_count: 0,
        dxfer_len,
        dxferp,
        cmdp: cdb.as_mut_ptr(),
        sbp: sense_buf.as_mut_ptr(),
        timeout: timeout_ms,
        flags: 0,
        pack_id: 0,
        usr_ptr: ptr::null_mut(),
        status: 0,
        masked_status: 0,
        msg_status: 0,
        sb_len_wr: 0,
        host_status: 0,
        driver_status: 0,
        resid: 0,
        duration: 0,
        info: 0,
    }
}

fn decode_sg_io_completion(
    hdr: &SgIoHeader,
    direction: TransferDirection,
    transfer_len: usize,
    data_buf: &[u8],
    sense_buf: &[u8],
) -> io::Result<ScsiResponse> {
    let sense_len = usize::from(hdr.sb_len_wr);
    if sense_len > SENSE_CAPACITY || sense_len > sense_buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SG_IO sense length",
        ));
    }
    let Ok(residual) = usize::try_from(hdr.resid) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "negative SG_IO residual transfer length",
        ));
    };
    if residual > transfer_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SG_IO residual exceeds transfer length",
        ));
    }
    let transferred = transfer_len - residual;
    let data = if direction == TransferDirection::DataIn {
        data_buf
            .get(..transferred)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "truncated SG_IO data-in buffer")
            })?
            .to_vec()
    } else {
        Vec::new()
    };
    Ok(ScsiResponse {
        data,
        sense: sense_buf[..sense_len].to_vec(),
        scsi_status: hdr.status,
        host_status: hdr.host_status,
        driver_status: hdr.driver_status,
        transferred,
        residual,
    })
}

fn timeout_millis(timeout: Duration) -> u32 {
    let millis =
        timeout.as_millis() + u128::from(!timeout.subsec_nanos().is_multiple_of(1_000_000));
    u32::try_from(millis)
        .unwrap_or(MAX_TIMEOUT_MS)
        .clamp(1, MAX_TIMEOUT_MS)
}

fn normalize_linux_device_path(device: &str) -> io::Result<PathBuf> {
    normalize_linux_device_path_with(device, |path| fs::canonicalize(path))
}

fn normalize_linux_device_path_with<F>(device: &str, canonicalize: F) -> io::Result<PathBuf>
where
    F: FnOnce(&Path) -> io::Result<PathBuf>,
{
    if device.is_empty()
        || device.trim() != device
        || device.contains('\0')
        || !device.starts_with("/dev/")
        || device.ends_with('/')
        || device.contains("//")
    {
        return Err(invalid_device_path());
    }
    if device
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(invalid_device_path());
    }
    if is_direct_linux_optical_node(device) {
        return Ok(PathBuf::from(device));
    }
    let resolved = canonicalize(Path::new(device))?;
    if resolved.to_str().is_some_and(is_direct_linux_optical_node) {
        Ok(resolved)
    } else {
        Err(invalid_device_path())
    }
}

fn is_direct_linux_optical_node(path: &str) -> bool {
    let Some(name) = path.strip_prefix("/dev/") else {
        return false;
    };
    let Some(digits) = name.strip_prefix("sr").or_else(|| name.strip_prefix("sg")) else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn verify_optical_fd(fd: &OwnedFd) -> io::Result<(DeviceKind, Vec<u8>)> {
    let mut stat_buf = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is open and `stat_buf` is valid writable storage for `libc::stat`.
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), stat_buf.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded and initialized `stat_buf`.
    let stat = unsafe { stat_buf.assume_init() };
    let kind = match stat.st_mode & libc::S_IFMT {
        libc::S_IFBLK => DeviceKind::Block,
        libc::S_IFCHR => DeviceKind::Char,
        _ => return Err(not_optical()),
    };
    let major = libc::major(stat.st_rdev);
    let minor = libc::minor(stat.st_rdev);
    let kind_str = kind.sysfs_dir();
    let sys_device = PathBuf::from(format!("/sys/dev/{kind_str}/{major}:{minor}/device"));
    let Ok(device_type) = fs::read_to_string(sys_device.join("type")) else {
        return Err(not_optical());
    };
    if device_type.trim() != "5" {
        return Err(not_optical());
    }
    // Canonicalizing `/sys/dev/{kind}/{major}:{minor}/device` resolves both
    // `/dev/srN` and its paired `/dev/sgM` to the same SCSI target path so
    // they share one session reservation.
    let key = fs::canonicalize(&sys_device).map_or_else(
        |_| format!("{kind_str}:{major}:{minor}").into_bytes(),
        |path| path.into_os_string().into_vec(),
    );
    Ok((kind, key))
}

fn reserve_if_required(mode: AccessMode, key: &[u8]) -> io::Result<Option<OwnedFd>> {
    match mode {
        AccessMode::ReadOnly => Ok(None),
        AccessMode::Fingerprint | AccessMode::Discovery | AccessMode::ReadWrite => {
            reserve_write_session(key).map(Some)
        }
    }
}

fn reserve_write_session(key: &[u8]) -> io::Result<OwnedFd> {
    // Bind a Linux abstract-namespace Unix domain socket (`\0...`). The kernel
    // enforces uniqueness across all UIDs with no filesystem state and reclaims
    // the name atomically when the fd closes or the process exits.
    // SAFETY: Standard Linux socket creation with valid constants.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::other(format!(
            "optical device reservation failed: {err}"
        )));
    }
    // SAFETY: `socket(2)` just returned a fresh, uniquely owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let name = format!("uvrip-scsi-reservation-{}", fnv1a_64_hex(key));
    let name_bytes = name.as_bytes();
    // SAFETY: `sockaddr_un` is a plain C struct; zeroing initializes `sun_path[0] = 0`
    // for the Linux abstract namespace.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).unwrap_or(1);
    debug_assert!(name_bytes.len() < addr.sun_path.len());
    // SAFETY: `addr.sun_path` has 108 bytes and `1 + name_bytes.len()` is 45 bytes,
    // leaving `sun_path[0] == 0` for the abstract namespace prefix.
    unsafe {
        ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            addr.sun_path.as_mut_ptr().cast::<u8>().add(1),
            name_bytes.len(),
        );
    }
    let addr_len =
        libc::socklen_t::try_from(offset_of!(libc::sockaddr_un, sun_path) + 1 + name_bytes.len())
            .expect("abstract socket address length fits in socklen_t");

    // SAFETY: `fd` is open and `addr` is valid for `addr_len` bytes.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    if rc == 0 {
        return Ok(fd);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EADDRINUSE) {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "optical drive already has a UVRIP session reservation",
        ));
    }
    Err(io::Error::other(format!(
        "optical device reservation failed: {err}"
    )))
}

fn fnv1a_64_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn parse_sr_index(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("sr")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn parse_linux_mount_map(contents: &str) -> HashMap<String, PathBuf> {
    let mut map = HashMap::new();
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let (Some(dev), Some(raw_mount)) = (parts.next(), parts.next()) else {
            continue;
        };
        if dev.starts_with("/dev/") {
            let unescaped = raw_mount
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\");
            map.insert(dev.to_owned(), PathBuf::from(unescaped));
        }
    }
    map
}

fn linux_mount_map() -> HashMap<String, PathBuf> {
    fs::read_to_string("/proc/self/mounts")
        .map(|contents| parse_linux_mount_map(&contents))
        .unwrap_or_default()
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
    if response.scsi_status != 0
        || response.host_status != 0
        || response.driver_status != 0
        || response.data.len() < 36
    {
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

fn list_optical_drives_from<F>(
    sys_block: &Path,
    dev_dir: &Path,
    mounts: &HashMap<String, PathBuf>,
    mut inquiry: F,
) -> Vec<OpticalDriveInfo>
where
    F: FnMut(&str) -> Option<(String, String, String)>,
{
    let Ok(entries) = fs::read_dir(sys_block) else {
        return Vec::new();
    };
    let mut sr_entries: Vec<(u32, String)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let index = parse_sr_index(&name)?;
            Some((index, name))
        })
        .collect();
    sr_entries.sort_by_key(|(index, _)| *index);

    let mut drives = Vec::new();
    for (_, sr) in sr_entries {
        if !dev_dir.join(&sr).exists() {
            continue;
        }
        let block_dir = sys_block.join(&sr);
        let sys_dev = block_dir.join("device");
        let Ok(device_type) = fs::read_to_string(sys_dev.join("type")) else {
            continue;
        };
        if device_type.trim() != "5" {
            continue;
        }
        let device = format!("/dev/{sr}");
        let mut vendor = read_sysfs_trimmed(&sys_dev.join("vendor"));
        let mut product = read_sysfs_trimmed(&sys_dev.join("model"));
        let mut revision = read_sysfs_trimmed(&sys_dev.join("rev"));
        if vendor.is_empty() && product.is_empty() {
            if let Some((inq_vendor, inq_product, inq_rev)) = inquiry(&device) {
                vendor = inq_vendor;
                product = inq_product;
                revision = inq_rev;
            }
        }
        let mount = mounts.get(&device);
        let volume_label = mount
            .and_then(|mp| mp.file_name())
            .and_then(|name| name.to_str())
            .map(str::trim)
            .filter(|label| !label.is_empty())
            .map(str::to_owned)
            .unwrap_or_default();
        let has_media = mount.is_some()
            || read_sysfs_trimmed(&block_dir.join("size"))
                .parse::<u64>()
                .is_ok_and(|sectors| sectors > 0);
        drives.push(OpticalDriveInfo {
            letter: '\0',
            device,
            vendor,
            product,
            revision,
            volume_label,
            has_media,
            responsive: true,
        });
    }
    drives
}

fn read_sysfs_trimmed(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn invalid_device_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected a Linux optical device path such as /dev/sr0 or /dev/sg0",
    )
}

fn not_optical() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "device is not an optical drive",
    )
}

#[cfg(test)]
mod tests {
    use std::{
        env,
        mem::size_of,
        process,
        sync::{Mutex, PoisonError},
        thread,
    };

    use super::*;

    // Serialize reservation tests that drop/reacquire sockets against the test
    // that spawns child processes: between `fork` and `execve`, a child briefly
    // holds every parent fd (even `SOCK_CLOEXEC`), delaying socket release.
    static RESERVATION_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn test_temp_dir(label: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "uvrip-scsi-test-{label}-{}-{:?}",
            process::id(),
            thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn normalizes_linux_device_paths_and_rejects_invalid_or_non_optical_targets() {
        for valid in ["/dev/sr0", "/dev/sr12", "/dev/sg0", "/dev/sg3"] {
            assert_eq!(
                normalize_linux_device_path(valid).unwrap(),
                PathBuf::from(valid)
            );
        }

        for invalid in [
            "",
            "not-a-drive",
            " /dev/sr0",
            "/dev/sr0 ",
            "/dev/sr0\0",
            "/dev/",
            "/dev/sr0/",
            "/dev//sr0",
            "/dev/./sr0",
            "/dev/../etc/passwd",
            "/dev/disk/../../etc/passwd",
            "/tmp/sr0",
            "/dev/null",
        ] {
            assert_eq!(
                normalize_linux_device_path(invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput for {invalid:?}"
            );
        }

        // Symlinks under /dev/ are accepted only when they resolve to /dev/srN or /dev/sgN.
        assert_eq!(
            normalize_linux_device_path_with("/dev/cdrom", |_| Ok(PathBuf::from("/dev/sr0")))
                .unwrap(),
            PathBuf::from("/dev/sr0")
        );
        assert_eq!(
            normalize_linux_device_path_with("/dev/disk/by-id/usb-PIONEER_BD-RW", |_| Ok(
                PathBuf::from("/dev/sg1")
            ))
            .unwrap(),
            PathBuf::from("/dev/sg1")
        );
        for non_optical_target in [
            "/dev/sda",
            "/dev/nvme0n1",
            "/dev/sr",
            "/dev/sg",
            "/dev/sr0a",
            "/tmp/sr0",
        ] {
            assert_eq!(
                normalize_linux_device_path_with("/dev/dvd", |_| Ok(PathBuf::from(
                    non_optical_target
                )))
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput for resolved target {non_optical_target:?}"
            );
        }
        assert_eq!(
            normalize_linux_device_path_with("/dev/bdrom", |_| Err(io::Error::from(
                io::ErrorKind::NotFound
            )))
            .unwrap_err()
            .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn sg_io_header_matches_linux_abi_layout() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<SgIoHeader>(), 88);
            assert_eq!(offset_of!(SgIoHeader, interface_id), 0);
            assert_eq!(offset_of!(SgIoHeader, dxfer_direction), 4);
            assert_eq!(offset_of!(SgIoHeader, cmd_len), 8);
            assert_eq!(offset_of!(SgIoHeader, mx_sb_len), 9);
            assert_eq!(offset_of!(SgIoHeader, iovec_count), 10);
            assert_eq!(offset_of!(SgIoHeader, dxfer_len), 12);
            assert_eq!(offset_of!(SgIoHeader, dxferp), 16);
            assert_eq!(offset_of!(SgIoHeader, cmdp), 24);
            assert_eq!(offset_of!(SgIoHeader, sbp), 32);
            assert_eq!(offset_of!(SgIoHeader, timeout), 40);
            assert_eq!(offset_of!(SgIoHeader, flags), 44);
            assert_eq!(offset_of!(SgIoHeader, pack_id), 48);
            assert_eq!(offset_of!(SgIoHeader, usr_ptr), 56);
            assert_eq!(offset_of!(SgIoHeader, status), 64);
            assert_eq!(offset_of!(SgIoHeader, sb_len_wr), 67);
            assert_eq!(offset_of!(SgIoHeader, host_status), 68);
            assert_eq!(offset_of!(SgIoHeader, driver_status), 70);
            assert_eq!(offset_of!(SgIoHeader, resid), 72);
            assert_eq!(offset_of!(SgIoHeader, duration), 76);
            assert_eq!(offset_of!(SgIoHeader, info), 80);
        }
    }

    #[test]
    fn timeout_millis_rounds_up_submillisecond_durations_without_passing_zero() {
        assert_eq!(timeout_millis(Duration::from_nanos(1)), 1);
        assert_eq!(timeout_millis(Duration::from_micros(999)), 1);
        assert_eq!(timeout_millis(Duration::from_millis(1)), 1);
        assert_eq!(timeout_millis(Duration::from_nanos(1_000_001)), 2);
        assert_eq!(timeout_millis(Duration::from_secs(120)), 120_000);
    }

    #[test]
    fn shared_validation_enforces_direction_bounds_and_access_mode_allowlists() {
        const INQUIRY: &[u8] = &[0x12, 0, 0, 0, 96, 0];
        const PIONEER_MAP: &[u8] = &[0x3b, 2, 0x41, 0xa5, 0xaa, 0xaa, 0, 0, 0, 0];
        const PIONEER_SAMPLE: &[u8] = &[0x3c, 2, 0xf1, 0, 0, 0, 0, 0, 48, 0];
        const READ_BUFFER: &[u8] = &[0x3c, 1, 0x44, 0, 0, 0, 0, 0, 64, 0];

        let inq = ScsiRequest {
            cdb: INQUIRY,
            transfer: DataTransfer::Read(96),
            timeout: Duration::from_secs(3),
        };
        let validated = validate_request(AccessMode::ReadOnly, &inq).unwrap();
        assert_eq!(validated.direction, TransferDirection::DataIn);
        assert_eq!(validated.transfer_len, 96);

        let map = ScsiRequest {
            cdb: PIONEER_MAP,
            transfer: DataTransfer::Write(&[]),
            timeout: Duration::from_secs(30),
        };
        assert_eq!(
            validate_request(AccessMode::ReadOnly, &map)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            validate_request(AccessMode::Fingerprint, &map)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let validated_map = validate_request(AccessMode::Discovery, &map).unwrap();
        assert_eq!(validated_map.direction, TransferDirection::None);
        assert_eq!(validated_map.transfer_len, 0);

        let mut cdb = [0u8; 10];
        cdb.copy_from_slice(PIONEER_MAP);
        let mut sense = [0u8; SENSE_CAPACITY];
        let hdr = build_sg_io_header(
            validated_map.direction,
            &mut cdb,
            &mut [],
            &mut sense,
            30_000,
        );
        assert_eq!(hdr.dxfer_direction, SG_DXFER_NONE);
        assert_eq!(hdr.dxfer_len, 0);
        assert!(hdr.dxferp.is_null());

        let sample = ScsiRequest {
            cdb: PIONEER_SAMPLE,
            transfer: DataTransfer::Read(48),
            timeout: Duration::from_secs(30),
        };
        assert_eq!(
            validate_request(AccessMode::Fingerprint, &sample)
                .unwrap()
                .direction,
            TransferDirection::DataIn
        );
        assert_eq!(
            validate_request(AccessMode::ReadOnly, &sample)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            validate_request(AccessMode::Discovery, &sample)
                .unwrap()
                .direction,
            TransferDirection::DataIn
        );

        let arbitrary = ScsiRequest {
            cdb: READ_BUFFER,
            transfer: DataTransfer::Read(64),
            timeout: Duration::from_secs(30),
        };
        assert_eq!(
            validate_request(AccessMode::Discovery, &arbitrary)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            validate_request(AccessMode::ReadWrite, &arbitrary)
                .unwrap()
                .direction,
            TransferDirection::DataIn
        );
    }

    #[test]
    fn decodes_sg_io_completions_for_reads_writes_and_check_condition() {
        let mut cdb = [0x12, 0, 0, 0, 8, 0];
        let mut data = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let mut sense = [0u8; SENSE_CAPACITY];
        sense[..8].copy_from_slice(&[0x72, 0x05, 0x24, 0, 0, 0, 0, 0]);

        // 1. GOOD data-in full transfer
        let hdr = build_sg_io_header(
            TransferDirection::DataIn,
            &mut cdb,
            &mut data,
            &mut sense,
            3000,
        );
        let ok =
            decode_sg_io_completion(&hdr, TransferDirection::DataIn, 8, &data, &sense).unwrap();
        assert_eq!(ok.data, data);
        assert_eq!(ok.sense, [] as [u8; 0]);
        assert_eq!(ok.scsi_status, 0);
        assert_eq!(ok.host_status, 0);
        assert_eq!(ok.driver_status, 0);
        assert_eq!(ok.transferred, 8);
        assert_eq!(ok.residual, 0);

        // 2. Partial residual trims returned data
        let mut partial_hdr = build_sg_io_header(
            TransferDirection::DataIn,
            &mut cdb,
            &mut data,
            &mut sense,
            3000,
        );
        partial_hdr.resid = 5;
        let partial =
            decode_sg_io_completion(&partial_hdr, TransferDirection::DataIn, 8, &data, &sense)
                .unwrap();
        assert_eq!(partial.data, &[0x10, 0x20, 0x30]);
        assert_eq!(partial.transferred, 3);
        assert_eq!(partial.residual, 5);

        // 3. CHECK CONDITION with Linux DRIVER_SENSE (0x08) preserved verbatim
        let mut check_hdr = build_sg_io_header(
            TransferDirection::DataIn,
            &mut cdb,
            &mut data,
            &mut sense,
            3000,
        );
        check_hdr.status = 0x02;
        check_hdr.driver_status = 0x08;
        check_hdr.sb_len_wr = 8;
        check_hdr.resid = 8;
        let check =
            decode_sg_io_completion(&check_hdr, TransferDirection::DataIn, 8, &data, &sense)
                .unwrap();
        assert_eq!(check.scsi_status, 0x02);
        assert_eq!(check.host_status, 0);
        assert_eq!(check.driver_status, 0x08);
        assert_eq!(check.sense, &[0x72, 0x05, 0x24, 0, 0, 0, 0, 0]);
        assert_eq!(check.data, [] as [u8; 0]);
        assert_eq!(check.transferred, 0);
        assert_eq!(check.residual, 8);

        // 4. Write completion reports counts without echoing write payload
        let mut write_hdr = build_sg_io_header(
            TransferDirection::DataOut,
            &mut cdb,
            &mut data,
            &mut sense,
            3000,
        );
        write_hdr.resid = 2;
        let write_done =
            decode_sg_io_completion(&write_hdr, TransferDirection::DataOut, 8, &data, &sense)
                .unwrap();
        assert_eq!(write_done.data, [] as [u8; 0]);
        assert_eq!(write_done.transferred, 6);
        assert_eq!(write_done.residual, 2);
    }

    #[test]
    fn rejects_invalid_sg_io_residual_and_sense_lengths() {
        let mut cdb = [0x12, 0, 0, 0, 8, 0];
        let mut data = [0u8; 8];
        let mut sense = [0u8; SENSE_CAPACITY];

        let mut neg_resid = build_sg_io_header(
            TransferDirection::DataIn,
            &mut cdb,
            &mut data,
            &mut sense,
            3000,
        );
        neg_resid.resid = -1;
        assert!(matches!(
            decode_sg_io_completion(&neg_resid, TransferDirection::DataIn, 8, &data, &sense),
            Err(err) if err.kind() == io::ErrorKind::InvalidData
        ));

        let mut oversize_resid = build_sg_io_header(
            TransferDirection::DataIn,
            &mut cdb,
            &mut data,
            &mut sense,
            3000,
        );
        oversize_resid.resid = 9;
        assert!(matches!(
            decode_sg_io_completion(&oversize_resid, TransferDirection::DataIn, 8, &data, &sense),
            Err(err) if err.kind() == io::ErrorKind::InvalidData
        ));

        let mut oversize_sense = build_sg_io_header(
            TransferDirection::DataIn,
            &mut cdb,
            &mut data,
            &mut sense,
            3000,
        );
        oversize_sense.sb_len_wr = (SENSE_CAPACITY + 1) as u8;
        assert!(matches!(
            decode_sg_io_completion(&oversize_sense, TransferDirection::DataIn, 8, &data, &sense),
            Err(err) if err.kind() == io::ErrorKind::InvalidData
        ));
    }

    #[test]
    fn discovery_and_read_write_share_a_reservation_without_blocking_read_only() {
        let _serial = RESERVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = format!("test-reservation-thread-{}", process::id()).into_bytes();
        let other_key = format!("test-reservation-thread-{}-other", process::id()).into_bytes();

        let held = reserve_if_required(AccessMode::Discovery, &key)
            .unwrap()
            .unwrap();
        assert_eq!(
            reserve_if_required(AccessMode::ReadWrite, &key)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            reserve_if_required(AccessMode::Discovery, &key)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(reserve_if_required(AccessMode::ReadOnly, &key)
            .unwrap()
            .is_none());
        let _other_device = reserve_write_session(&other_key).unwrap();

        thread::spawn(move || drop(held)).join().unwrap();
        let _reacquired = reserve_if_required(AccessMode::ReadWrite, &key)
            .unwrap()
            .unwrap();
        assert_eq!(
            reserve_if_required(AccessMode::Discovery, &key)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn reservation_spans_processes_and_is_released_on_process_exit() {
        const TEST_NAME: &str =
            "linux::tests::reservation_spans_processes_and_is_released_on_process_exit";
        const CHILD_RESERVATION: &str = "UVRIP_TEST_CHILD_RESERVATION";
        const EXPECT_BUSY: &str = "UVRIP_TEST_CHILD_EXPECT_BUSY";
        const BUSY: i32 = 18;
        const ACQUIRED: i32 = 17;

        if let Ok(key) = env::var(CHILD_RESERVATION) {
            let key_bytes = key.into_bytes();
            if env::var(EXPECT_BUSY).as_deref() == Ok("yes") {
                assert_eq!(
                    reserve_write_session(&key_bytes).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
                process::exit(BUSY);
            }
            let _held = reserve_write_session(&key_bytes).unwrap();
            // Exit without dropping the Rust guard to test kernel socket cleanup.
            process::exit(ACQUIRED);
        }

        let _serial = RESERVATION_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = format!("test-reservation-process-{}", process::id());
        let key_bytes = key.as_bytes();
        let held = reserve_write_session(key_bytes).unwrap();
        let run_child = |expect_busy: bool| {
            let child = process::Command::new(env::current_exe().unwrap())
                .args(["--exact", TEST_NAME])
                .env(CHILD_RESERVATION, &key)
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
        let _reacquired = reserve_write_session(key_bytes).unwrap();
    }

    #[test]
    fn lists_linux_optical_drives_in_numeric_order_with_sysfs_and_mount_metadata() {
        let root = test_temp_dir("sysfs-list");
        let sys_block = root.join("sys_block");
        let dev_dir = root.join("dev");
        fs::create_dir_all(&sys_block).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();

        let make_block = |name: &str,
                          dev_exists: bool,
                          dev_type: &str,
                          size: &str,
                          v: &str,
                          m: &str,
                          r: &str| {
            let bdir = sys_block.join(name);
            let ddir = bdir.join("device");
            fs::create_dir_all(&ddir).unwrap();
            fs::write(ddir.join("type"), format!("{dev_type}\n")).unwrap();
            fs::write(ddir.join("vendor"), format!("{v}\n")).unwrap();
            fs::write(ddir.join("model"), format!("{m}\n")).unwrap();
            fs::write(ddir.join("rev"), format!("{r}\n")).unwrap();
            fs::write(bdir.join("size"), format!("{size}\n")).unwrap();
            if dev_exists {
                fs::write(dev_dir.join(name), b"").unwrap();
            }
        };

        // sr10 must sort after sr2, not between sr1 and sr2.
        make_block(
            "sr10",
            true,
            "5",
            "4096",
            "PIONEER ",
            "BD-RW BDR-X13U ",
            "1.01",
        );
        make_block("sr2", true, "5", "0", "", "", "");
        make_block("sr0", true, "5", "0", "HL-DT-ST", "BD-RE WH16NS60", "1.02");
        // Non-optical type (disk = 0) and missing /dev/sr3 must be filtered out.
        make_block("sr1", true, "0", "4096", "FAKE", "DISK", "1.0");
        make_block("sr3", false, "5", "4096", "HIDDEN", "CONTAINER", "1.0");
        make_block("sda", true, "0", "100000", "ATA", "SSD", "1.0");

        let mounts = parse_linux_mount_map(
            "/dev/sr0 /media/user/MY\\040DISC udf ro 0 0\n\
             /dev/sda1 / ext4 rw 0 0\n",
        );

        let drives = list_optical_drives_from(&sys_block, &dev_dir, &mounts, |dev| {
            assert_eq!(dev, "/dev/sr2");
            Some(("ASUS".to_owned(), "BW-16D1HT".to_owned(), "3.10".to_owned()))
        });

        assert_eq!(
            drives,
            vec![
                OpticalDriveInfo {
                    letter: '\0',
                    device: "/dev/sr0".to_owned(),
                    vendor: "HL-DT-ST".to_owned(),
                    product: "BD-RE WH16NS60".to_owned(),
                    revision: "1.02".to_owned(),
                    volume_label: "MY DISC".to_owned(),
                    has_media: true,
                    responsive: true,
                },
                OpticalDriveInfo {
                    letter: '\0',
                    device: "/dev/sr2".to_owned(),
                    vendor: "ASUS".to_owned(),
                    product: "BW-16D1HT".to_owned(),
                    revision: "3.10".to_owned(),
                    volume_label: String::new(),
                    has_media: false,
                    responsive: true,
                },
                OpticalDriveInfo {
                    letter: '\0',
                    device: "/dev/sr10".to_owned(),
                    vendor: "PIONEER".to_owned(),
                    product: "BD-RW BDR-X13U".to_owned(),
                    revision: "1.01".to_owned(),
                    volume_label: String::new(),
                    has_media: true,
                    responsive: true,
                },
            ]
        );

        let _ = fs::remove_dir_all(&root);
    }
}
