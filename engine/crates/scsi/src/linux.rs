use std::{
    collections::HashMap,
    ffi::{c_void, CString, OsString},
    fs, io,
    mem::{offset_of, MaybeUninit},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Path, PathBuf},
    ptr,
    sync::{mpsc, Arc},
    thread,
    time::{Duration, Instant},
};

use uvrip_drive_init::scsi::{
    has_benign_driver_status, DataTransfer, ScsiRequest, ScsiResponse, ScsiTransport,
};
use uvrip_transport::limits::{parse_max_hw_sectors_kb, AdapterLimits, DEFAULT_TRANSFER_CAP_BYTES};

use crate::{
    request::{validate_request, TransferDirection, CDB_CAPACITY, SENSE_CAPACITY},
    AccessMode, NativeScsiDevice, OpticalDriveInfo,
};

const SG_IO: libc::Ioctl = 0x2285;
const SG_DXFER_NONE: libc::c_int = -1;
const SG_DXFER_TO_DEV: libc::c_int = -2;
const SG_DXFER_FROM_DEV: libc::c_int = -3;
const CDROMEJECT: libc::Ioctl = 0x5309;
const CDROM_DRIVE_STATUS: libc::Ioctl = 0x5326;
const CDROM_LOCKDOOR: libc::Ioctl = 0x5329;
const CDSL_CURRENT: libc::c_ulong = libc::c_int::MAX as libc::c_ulong;
const CDS_DISC_OK: libc::c_int = 4;
const MAX_TIMEOUT_MS: u32 = 120_000;
const DRIVE_PROBE_DEADLINE: Duration = Duration::from_secs(4);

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

#[derive(Debug)]
struct VerifiedOpticalFd {
    kind: DeviceKind,
    major: u32,
    minor: u32,
    sys_device: PathBuf,
    reservation_key: Vec<u8>,
}

pub(super) struct OpticalHandle {
    fd: OwnedFd,
    kind: DeviceKind,
    major: u32,
    minor: u32,
    sys_device: PathBuf,
    _reservation: Option<OwnedFd>,
}

impl OpticalHandle {
    pub(super) fn open(device: &str, mode: AccessMode) -> io::Result<Self> {
        let normalized = normalize_linux_device_path(device)?;
        let (fd, verified) = open_optical_fd_for_mode(
            &normalized,
            mode,
            open_raw_fd,
            verify_optical_fd,
            find_paired_scsi_generic,
        )?;
        let reservation = reserve_if_required(mode, &verified.reservation_key)?;
        Ok(Self {
            fd,
            kind: verified.kind,
            major: verified.major,
            minor: verified.minor,
            sys_device: verified.sys_device,
            _reservation: reservation,
        })
    }

    pub(super) fn adapter_limits(&self) -> Option<AdapterLimits> {
        let queue_dir = match self.kind {
            DeviceKind::Block => PathBuf::from(format!(
                "/sys/dev/block/{}:{}/queue",
                self.major, self.minor
            )),
            DeviceKind::Char => {
                let sr = find_paired_block_device(&self.sys_device)?;
                PathBuf::from(format!("/sys/block/{sr}/queue"))
            }
        };
        // SAFETY: `sysconf(_SC_PAGESIZE)` has no pointer arguments and is thread-safe.
        let page_size = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
            .ok()
            .filter(|&size| size > 0);
        linux_adapter_limits_from_queue_dir(&queue_dir, page_size)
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

fn open_raw_fd(path: &Path, access_flag: libc::c_int) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid_device_path())?;
    let flags = access_flag | libc::O_NONBLOCK | libc::O_CLOEXEC;
    loop {
        // SAFETY: `c_path` is live and NUL-terminated.
        let raw = unsafe { libc::open(c_path.as_ptr(), flags) };
        if raw >= 0 {
            // SAFETY: `open(2)` returned a fresh, uniquely owned descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

fn open_optical_fd_for_mode<Fd, FOpen, FVerify, FPaired>(
    normalized: &Path,
    mode: AccessMode,
    mut open_fd: FOpen,
    mut verify_fd: FVerify,
    mut find_paired_sg: FPaired,
) -> io::Result<(Fd, VerifiedOpticalFd)>
where
    FOpen: FnMut(&Path, libc::c_int) -> io::Result<Fd>,
    FVerify: FnMut(&Fd) -> io::Result<VerifiedOpticalFd>,
    FPaired: FnMut(&Path) -> Option<PathBuf>,
{
    match mode {
        AccessMode::ReadOnly => {
            let fd = open_fd(normalized, libc::O_RDONLY)?;
            let verified = verify_fd(&fd)?;
            Ok((fd, verified))
        }
        // Linux block-layer `blk_verify_command()` rejects `0x3b` WRITE BUFFER
        // (used by LG Upload and Pioneer Trigger/discovery) and vendor opcodes
        // on `/dev/sr*` with EPERM without CAP_SYS_RAWIO even when `/dev/sr*`
        // opens O_RDWR (and `O_NONBLOCK` suppresses EROFS on pressed media).
        // Prefer the paired `/dev/sgM` char node first, falling back to `/dev/srN`
        // only when no usable paired `sg` node exists (e.g. root without `sg`).
        AccessMode::Fingerprint | AccessMode::Discovery | AccessMode::ReadWrite => {
            if is_direct_linux_sr_node(normalized) {
                let ro_fd = open_fd(normalized, libc::O_RDONLY)?;
                let block_info = verify_fd(&ro_fd)?;
                if block_info.kind != DeviceKind::Block {
                    return Err(not_optical());
                }
                let mut sg_open_err = None;
                if let Some(sg_path) = find_paired_sg(&block_info.sys_device) {
                    match open_fd(&sg_path, libc::O_RDWR) {
                        Ok(sg_fd) => {
                            let generic_info = verify_fd(&sg_fd)?;
                            if generic_info.kind != DeviceKind::Char
                                || generic_info.reservation_key != block_info.reservation_key
                            {
                                return Err(not_optical());
                            }
                            return Ok((sg_fd, generic_info));
                        }
                        Err(err) => sg_open_err = Some(err),
                    }
                }
                match open_fd(normalized, libc::O_RDWR) {
                    Ok(fd) => {
                        let verified = verify_fd(&fd)?;
                        Ok((fd, verified))
                    }
                    Err(sr_err) => {
                        if sr_err.raw_os_error() == Some(libc::EROFS) {
                            if let Some(sg_err) = sg_open_err {
                                return Err(sg_err);
                            }
                        }
                        Err(sr_err)
                    }
                }
            } else {
                let fd = open_fd(normalized, libc::O_RDWR)?;
                let verified = verify_fd(&fd)?;
                Ok((fd, verified))
            }
        }
        // OpticalRead prefers the paired `/dev/sgM` node `O_RDWR` on `/dev/sr*`
        // so `SET CD SPEED` (0xbb) and direct SCSI reads bypass block-layer
        // command filtering under standard `uaccess`/`cdrom` permissions,
        // falling back to `/dev/sr*` `O_RDWR` then `O_RDONLY`.
        AccessMode::OpticalRead => {
            if is_direct_linux_sr_node(normalized) {
                let ro_fd = open_fd(normalized, libc::O_RDONLY)?;
                let block_info = verify_fd(&ro_fd)?;
                if block_info.kind == DeviceKind::Block {
                    if let Some(sg_path) = find_paired_sg(&block_info.sys_device) {
                        if let Ok(sg_fd) = open_fd(&sg_path, libc::O_RDWR) {
                            if let Ok(generic_info) = verify_fd(&sg_fd) {
                                if generic_info.kind == DeviceKind::Char
                                    && generic_info.reservation_key == block_info.reservation_key
                                {
                                    return Ok((sg_fd, generic_info));
                                }
                            }
                        }
                    }
                    match open_fd(normalized, libc::O_RDWR) {
                        Ok(fd) => {
                            let verified = verify_fd(&fd)?;
                            return Ok((fd, verified));
                        }
                        Err(err)
                            if matches!(err.raw_os_error(), Some(libc::EROFS | libc::EACCES)) => {}
                        Err(err) => return Err(err),
                    }
                }
                Ok((ro_fd, block_info))
            } else {
                match open_fd(normalized, libc::O_RDWR) {
                    Ok(fd) => {
                        let verified = verify_fd(&fd)?;
                        Ok((fd, verified))
                    }
                    Err(err) if matches!(err.raw_os_error(), Some(libc::EROFS | libc::EACCES)) => {
                        let ro_fd = open_fd(normalized, libc::O_RDONLY)?;
                        let verified = verify_fd(&ro_fd)?;
                        Ok((ro_fd, verified))
                    }
                    Err(err) => Err(err),
                }
            }
        }
    }
}

/// Ejects the disc while holding the session reservation, so it fails with
/// `WouldBlock` instead of pulling a disc out from under a running session.
pub(super) fn eject(device: &str) -> io::Result<()> {
    const ALLOW_REMOVAL: [u8; 6] = [0x1e, 0, 0, 0, 0, 0];
    const START_STOP_EJECT: [u8; 6] = [0x1b, 0, 0, 0, 0x02, 0];

    let resolved = resolve_eject_device_path(device)?;
    if is_direct_linux_sr_node(&resolved) {
        // Open /dev/sr* O_RDONLY | O_NONBLOCK so ROM drives and pressed discs
        // do not fail with EROFS, while still taking the ReadWrite reservation.
        let fd = open_raw_fd(&resolved, libc::O_RDONLY)?;
        let verified = verify_optical_fd(&fd)?;
        if verified.kind != DeviceKind::Block {
            return Err(not_optical());
        }
        let _reservation = reserve_if_required(AccessMode::ReadWrite, &verified.reservation_key)?;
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
            let sr_path = resolved.to_string_lossy();
            return crate::eject_with_system_tool(&sr_path);
        }
        return Err(err);
    }

    // /dev/sg* path: take the ReadWrite reservation, then check whether the
    // paired /dev/sr* is mounted before issuing raw SCSI eject commands.
    let fd = open_raw_fd(&resolved, libc::O_RDWR)?;
    let verified = verify_optical_fd(&fd)?;
    if verified.kind != DeviceKind::Char {
        return Err(not_optical());
    }
    let reservation = reserve_if_required(AccessMode::ReadWrite, &verified.reservation_key)?;
    if let Some(sr_name) = find_paired_block_device(&verified.sys_device) {
        let paired_sr = format!("/dev/{sr_name}");
        let mounts = linux_mount_map();
        if mounts.get(&paired_sr).is_some_and(|list| !list.is_empty()) {
            drop(fd);
            return crate::eject_with_system_tool(&paired_sr).map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    io::Error::other(format!(
                        "optical drive {paired_sr} is mounted; unmount it before ejecting via {}",
                        resolved.display()
                    ))
                } else {
                    err
                }
            });
        }
    }

    let mut handle = OpticalHandle {
        fd,
        kind: verified.kind,
        major: verified.major,
        minor: verified.minor,
        sys_device: verified.sys_device,
        _reservation: reservation,
    };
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
    if response.scsi_status == 0 && response.host_status == 0 && has_benign_driver_status(&response)
    {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "SCSI eject failed (status={:#04x}, host={:#06x}, driver={:#06x})",
        response.scsi_status, response.host_status, response.driver_status
    )))
}

fn resolve_eject_device_path(device: &str) -> io::Result<PathBuf> {
    let trimmed = device.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(invalid_device_path());
    }
    if trimmed.starts_with("/dev/") {
        return normalize_linux_device_path(trimmed);
    }
    if trimmed.starts_with('/') {
        let mounts_text = fs::read_to_string("/proc/self/mounts")?;
        return resolve_mount_path_to_sr_with(
            Path::new(trimmed),
            &mounts_text,
            |path| fs::canonicalize(path),
            |path| fs::canonicalize(path),
        );
    }
    Err(invalid_device_path())
}

fn resolve_mount_path_to_sr_with<FPath, FDev>(
    path: &Path,
    mounts_contents: &str,
    canonicalize_path: FPath,
    canonicalize_dev: FDev,
) -> io::Result<PathBuf>
where
    FPath: FnOnce(&Path) -> io::Result<PathBuf>,
    FDev: FnMut(&Path) -> io::Result<PathBuf>,
{
    let canonical = canonicalize_path(path)?;
    let mounts = parse_linux_mount_map_with(mounts_contents, canonicalize_dev);
    let mut best: Option<(&str, usize)> = None;
    for (dev, mount_points) in &mounts {
        for mp in mount_points {
            if canonical.starts_with(mp) {
                let len = mp.as_os_str().len();
                if best.is_none_or(|(_, best_len)| len > best_len) {
                    best = Some((dev.as_str(), len));
                }
            }
        }
    }
    let Some((dev, _)) = best else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not on an optical mount",
        ));
    };
    let candidate = PathBuf::from(dev);
    if is_direct_linux_sr_node(&candidate) {
        Ok(candidate)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not on an optical mount",
        ))
    }
}

pub(super) fn list_optical_drives() -> Vec<OpticalDriveInfo> {
    let mounts = linux_mount_map();
    let media_probe: MediaProbeFn = Arc::new(probe_linux_has_media);
    let inquiry_probe: InquiryProbeFn = Arc::new(query_inquiry);
    list_optical_drives_from(
        Path::new("/sys/block"),
        Path::new("/dev"),
        &mounts,
        DRIVE_PROBE_DEADLINE,
        &media_probe,
        &inquiry_probe,
    )
}

fn probe_linux_has_media(device: &str) -> Option<bool> {
    let fd = open_raw_fd(Path::new(device), libc::O_RDONLY).ok()?;
    // SAFETY: `fd` is an owned, live optical block device descriptor.
    let status = unsafe { libc::ioctl(fd.as_raw_fd(), CDROM_DRIVE_STATUS, CDSL_CURRENT) };
    if status < 0 {
        return None;
    }
    Some(status == CDS_DISC_OK)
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

fn is_direct_linux_sr_node(path: &Path) -> bool {
    path.to_str()
        .and_then(|text| text.strip_prefix("/dev/"))
        .and_then(parse_sr_index)
        .is_some()
}

fn verify_optical_fd(fd: &OwnedFd) -> io::Result<VerifiedOpticalFd> {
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
    let reservation_key = fs::canonicalize(&sys_device).map_or_else(
        |_| format!("{kind_str}:{major}:{minor}").into_bytes(),
        |path| path.into_os_string().into_vec(),
    );
    Ok(VerifiedOpticalFd {
        kind,
        major,
        minor,
        sys_device,
        reservation_key,
    })
}

fn find_paired_scsi_generic(sys_device: &Path) -> Option<PathBuf> {
    if read_sysfs_trimmed(&sys_device.join("type")) != "5" {
        return None;
    }
    let entries = fs::read_dir(sys_device.join("scsi_generic")).ok()?;
    let mut candidates: Vec<(u32, String)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let index = parse_sg_index(&name)?;
            Some((index, name))
        })
        .collect();
    candidates.sort_by_key(|(index, _)| *index);
    let (_, sg) = candidates.into_iter().next()?;
    Some(PathBuf::from(format!("/dev/{sg}")))
}

fn find_paired_block_device(sys_device: &Path) -> Option<String> {
    if read_sysfs_trimmed(&sys_device.join("type")) != "5" {
        return None;
    }
    let entries = fs::read_dir(sys_device.join("block")).ok()?;
    let mut candidates: Vec<(u32, String)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let index = parse_sr_index(&name)?;
            Some((index, name))
        })
        .collect();
    candidates.sort_by_key(|(index, _)| *index);
    let (_, sr) = candidates.into_iter().next()?;
    Some(sr)
}

fn linux_adapter_limits_from_queue_dir(
    queue_dir: &Path,
    page_size: Option<usize>,
) -> Option<AdapterLimits> {
    let raw_kb = fs::read_to_string(queue_dir.join("max_hw_sectors_kb")).ok()?;
    let max_hw_sectors_kb = parse_max_hw_sectors_kb(&raw_kb).ok()?;
    let max_segments = fs::read_to_string(queue_dir.join("max_segments"))
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|&count| count > 0);
    if let (Some(segments), Some(page_bytes)) = (max_segments, page_size.filter(|&n| n > 0)) {
        AdapterLimits::for_linux_with_segments(
            max_hw_sectors_kb,
            segments,
            page_bytes,
            DEFAULT_TRANSFER_CAP_BYTES,
        )
        .ok()
    } else {
        AdapterLimits::for_linux(max_hw_sectors_kb, DEFAULT_TRANSFER_CAP_BYTES).ok()
    }
}

fn reserve_if_required(mode: AccessMode, key: &[u8]) -> io::Result<Option<OwnedFd>> {
    match mode {
        AccessMode::ReadOnly => Ok(None),
        AccessMode::Fingerprint
        | AccessMode::Discovery
        | AccessMode::OpticalRead
        | AccessMode::ReadWrite => reserve_write_session(key).map(Some),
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

fn parse_sg_index(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("sg")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn unescape_proc_mount_field(raw: &str) -> PathBuf {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let (b1, b2, b3) = (bytes[i + 1], bytes[i + 2], bytes[i + 3]);
            if (b'0'..=b'3').contains(&b1)
                && (b'0'..=b'7').contains(&b2)
                && (b'0'..=b'7').contains(&b3)
            {
                let value = ((b1 - b'0') << 6) | ((b2 - b'0') << 3) | (b3 - b'0');
                out.push(value);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    PathBuf::from(OsString::from_vec(out))
}

fn parse_linux_mount_map_with<F>(
    contents: &str,
    mut canonicalize: F,
) -> HashMap<String, Vec<PathBuf>>
where
    F: FnMut(&Path) -> io::Result<PathBuf>,
{
    let mut map: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let (Some(raw_dev), Some(raw_mount)) = (parts.next(), parts.next()) else {
            continue;
        };
        let dev_path = unescape_proc_mount_field(raw_dev);
        let Some(dev_str) = dev_path.to_str() else {
            continue;
        };
        if !dev_str.starts_with("/dev/") {
            continue;
        }
        let key = if is_direct_linux_optical_node(dev_str) {
            dev_str.to_owned()
        } else {
            canonicalize(&dev_path)
                .ok()
                .and_then(|canon| canon.into_os_string().into_string().ok())
                .unwrap_or_else(|| dev_str.to_owned())
        };
        let mount_path = unescape_proc_mount_field(raw_mount);
        map.entry(key).or_default().push(mount_path);
    }
    map
}

fn linux_mount_map() -> HashMap<String, Vec<PathBuf>> {
    fs::read_to_string("/proc/self/mounts")
        .map(|contents| parse_linux_mount_map_with(&contents, |path| fs::canonicalize(path)))
        .unwrap_or_default()
}

fn parse_inquiry_response(response: &ScsiResponse) -> Option<(String, String, String)> {
    if response.scsi_status != 0
        || response.host_status != 0
        || !has_benign_driver_status(response)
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
    parse_inquiry_response(&response)
}

type MediaProbeFn = Arc<dyn Fn(&str) -> Option<bool> + Send + Sync>;
type InquiryProbeFn = Arc<dyn Fn(&str) -> Option<(String, String, String)> + Send + Sync>;

struct CandidateDrive {
    device: String,
    vendor: String,
    product: String,
    revision: String,
    volume_label: String,
    mounted: bool,
}

fn list_optical_drives_from(
    sys_block: &Path,
    dev_dir: &Path,
    mounts: &HashMap<String, Vec<PathBuf>>,
    deadline: Duration,
    probe_media: &MediaProbeFn,
    probe_inquiry: &InquiryProbeFn,
) -> Vec<OpticalDriveInfo> {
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

    let mut candidates = Vec::new();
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
        let vendor = read_sysfs_trimmed(&sys_dev.join("vendor"));
        let product = read_sysfs_trimmed(&sys_dev.join("model"));
        let revision = read_sysfs_trimmed(&sys_dev.join("rev"));
        let mount_list = mounts.get(&device);
        let mounted = mount_list.is_some_and(|list| !list.is_empty());
        let volume_label = mount_list
            .and_then(|list| {
                list.iter().find_map(|mp| {
                    mp.file_name()
                        .and_then(|name| name.to_str())
                        .map(str::trim)
                        .filter(|label| !label.is_empty())
                        .map(str::to_owned)
                })
            })
            .unwrap_or_default();
        candidates.push(CandidateDrive {
            device,
            vendor,
            product,
            revision,
            volume_label,
            mounted,
        });
    }

    probe_drives_bounded(candidates, deadline, probe_media, probe_inquiry)
}

/// Runs hardware probes for every Linux optical drive in parallel and gives each
/// `deadline` to answer. A hung drive is reported `responsive: false` without
/// stalling healthy drives; its thread ends with the process.
fn probe_drives_bounded(
    candidates: Vec<CandidateDrive>,
    deadline: Duration,
    probe_media: &MediaProbeFn,
    probe_inquiry: &InquiryProbeFn,
) -> Vec<OpticalDriveInfo> {
    let pending: Vec<_> = candidates
        .into_iter()
        .map(|candidate| {
            let fallback = OpticalDriveInfo {
                letter: '\0',
                device: candidate.device.clone(),
                vendor: candidate.vendor.clone(),
                product: candidate.product.clone(),
                revision: candidate.revision.clone(),
                volume_label: candidate.volume_label.clone(),
                has_media: false,
                responsive: false,
            };
            let media_fn = Arc::clone(probe_media);
            let inquiry_fn = Arc::clone(probe_inquiry);
            let (sender, receiver) = mpsc::channel();
            thread::spawn(move || {
                let media_present = media_fn(&candidate.device);
                let has_media = candidate.mounted || media_present.unwrap_or(false);
                let mut vendor = candidate.vendor;
                let mut product = candidate.product;
                let mut revision = candidate.revision;
                if vendor.is_empty() && product.is_empty() {
                    if let Some((inq_vendor, inq_product, inq_rev)) = inquiry_fn(&candidate.device)
                    {
                        vendor = inq_vendor;
                        product = inq_product;
                        revision = inq_rev;
                    }
                }
                let _ = sender.send(OpticalDriveInfo {
                    letter: '\0',
                    device: candidate.device,
                    vendor,
                    product,
                    revision,
                    volume_label: candidate.volume_label,
                    has_media,
                    responsive: true,
                });
            });
            (fallback, receiver)
        })
        .collect();

    let give_up_at = Instant::now() + deadline;
    pending
        .into_iter()
        .map(|(fallback, receiver)| {
            let remaining = give_up_at.saturating_duration_since(Instant::now());
            receiver.recv_timeout(remaining).unwrap_or(fallback)
        })
        .collect()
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
    fn read_write_prefers_paired_sg_over_sr_even_when_sr_rdwr_would_succeed() {
        // Regression: Linux `open("/dev/sr0", O_RDWR | O_NONBLOCK)` succeeds even on
        // pressed Blu-ray discs, but `blk_verify_command()` then rejects `0x3b` WRITE BUFFER
        // (LG Upload and Pioneer Trigger) with EPERM. ReadWrite/Discovery/Fingerprint on
        // `/dev/sr*` must prefer paired `/dev/sgM` O_RDWR first and never downgrade on EACCES.
        let shared_key = b"/sys/devices/pci0/usb1/host0/target0:0:0/0:0:0:0".to_vec();
        let make_verified = |kind: DeviceKind| VerifiedOpticalFd {
            kind,
            major: if kind == DeviceKind::Block { 11 } else { 21 },
            minor: if kind == DeviceKind::Block { 0 } else { 2 },
            sys_device: PathBuf::from("/sys/devices/fake/0:0:0:0"),
            reservation_key: shared_key.clone(),
        };

        for mode in [
            AccessMode::Fingerprint,
            AccessMode::Discovery,
            AccessMode::ReadWrite,
        ] {
            let mut attempts = Vec::new();
            let ((opened_path, opened_flags), verified) = open_optical_fd_for_mode(
                Path::new("/dev/sr0"),
                mode,
                |path, flags| {
                    attempts.push((path.to_path_buf(), flags));
                    Ok((path.to_path_buf(), flags))
                },
                |(path, _)| {
                    Ok(make_verified(if path == Path::new("/dev/sg2") {
                        DeviceKind::Char
                    } else {
                        DeviceKind::Block
                    }))
                },
                |_| Some(PathBuf::from("/dev/sg2")),
            )
            .unwrap();
            assert_eq!(opened_path, PathBuf::from("/dev/sg2"));
            assert_eq!(opened_flags, libc::O_RDWR);
            assert_eq!(verified.kind, DeviceKind::Char);
            assert_eq!(verified.reservation_key, shared_key);
            assert_eq!(
                attempts,
                vec![
                    (PathBuf::from("/dev/sr0"), libc::O_RDONLY),
                    (PathBuf::from("/dev/sg2"), libc::O_RDWR),
                ]
            );
        }

        // When no paired sg node exists, fall back to `/dev/sr0` O_RDWR (root/CAP_SYS_RAWIO).
        let ((fallback_path, fallback_flags), fallback_verified) = open_optical_fd_for_mode(
            Path::new("/dev/sr0"),
            AccessMode::ReadWrite,
            |path, flags| Ok((path.to_path_buf(), flags)),
            |_| Ok(make_verified(DeviceKind::Block)),
            |_| None,
        )
        .unwrap();
        assert_eq!(fallback_path, PathBuf::from("/dev/sr0"));
        assert_eq!(fallback_flags, libc::O_RDWR);
        assert_eq!(fallback_verified.kind, DeviceKind::Block);

        // When paired sg returns EACCES and sr0 returns EROFS, surface EACCES from sg.
        let err = open_optical_fd_for_mode(
            Path::new("/dev/sr0"),
            AccessMode::ReadWrite,
            |path, flags| {
                if path == Path::new("/dev/sg2") {
                    Err(io::Error::from_raw_os_error(libc::EACCES))
                } else if path == Path::new("/dev/sr0") && flags == libc::O_RDWR {
                    Err(io::Error::from_raw_os_error(libc::EROFS))
                } else {
                    Ok((path.to_path_buf(), flags))
                }
            },
            |_| Ok(make_verified(DeviceKind::Block)),
            |_| Some(PathBuf::from("/dev/sg2")),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let err = open_optical_fd_for_mode(
            Path::new("/dev/sr0"),
            AccessMode::ReadWrite,
            |_, _| Err(io::Error::from_raw_os_error(libc::EACCES)),
            |()| unreachable!(),
            |_| unreachable!(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn optical_read_prefers_paired_sg_then_sr_rdwr_then_readonly() {
        // Regression: OpticalRead prefers paired /dev/sg2 O_RDWR so SET CD SPEED and
        // direct SCSI reads bypass block-layer command filters, falling back to /dev/sr0
        // O_RDWR then O_RDONLY when sg is absent or inaccessible.
        let shared_key = b"/sys/devices/pci0/usb1/host0/target0:0:0/0:0:0:0".to_vec();
        let make_verified = |kind: DeviceKind| VerifiedOpticalFd {
            kind,
            major: if kind == DeviceKind::Block { 11 } else { 21 },
            minor: if kind == DeviceKind::Block { 0 } else { 2 },
            sys_device: PathBuf::from("/sys/devices/fake/0:0:0:0"),
            reservation_key: shared_key.clone(),
        };

        let ((path, flags), verified) = open_optical_fd_for_mode(
            Path::new("/dev/sr0"),
            AccessMode::OpticalRead,
            |p, f| Ok((p.to_path_buf(), f)),
            |(p, _)| {
                Ok(make_verified(if p == Path::new("/dev/sg2") {
                    DeviceKind::Char
                } else {
                    DeviceKind::Block
                }))
            },
            |_| Some(PathBuf::from("/dev/sg2")),
        )
        .unwrap();
        assert_eq!((path, flags), (PathBuf::from("/dev/sg2"), libc::O_RDWR));
        assert_eq!(verified.kind, DeviceKind::Char);

        let ((path, flags), _) = open_optical_fd_for_mode(
            Path::new("/dev/sr0"),
            AccessMode::OpticalRead,
            |p, f| Ok((p.to_path_buf(), f)),
            |_| Ok(make_verified(DeviceKind::Block)),
            |_| None,
        )
        .unwrap();
        assert_eq!((path, flags), (PathBuf::from("/dev/sr0"), libc::O_RDWR));

        let ((path, flags), _) = open_optical_fd_for_mode(
            Path::new("/dev/sr0"),
            AccessMode::OpticalRead,
            |p, f| {
                if p == Path::new("/dev/sr0") && f == libc::O_RDWR {
                    Err(io::Error::from_raw_os_error(libc::EROFS))
                } else if p == Path::new("/dev/sg2") {
                    Err(io::Error::from_raw_os_error(libc::EACCES))
                } else {
                    Ok((p.to_path_buf(), f))
                }
            },
            |_| Ok(make_verified(DeviceKind::Block)),
            |_| Some(PathBuf::from("/dev/sg2")),
        )
        .unwrap();
        assert_eq!((path, flags), (PathBuf::from("/dev/sr0"), libc::O_RDONLY));

        let ((path, flags), _) = open_optical_fd_for_mode(
            Path::new("/dev/sr0"),
            AccessMode::OpticalRead,
            |p, f| {
                if f == libc::O_RDWR {
                    Err(io::Error::from_raw_os_error(libc::EACCES))
                } else {
                    Ok((p.to_path_buf(), f))
                }
            },
            |_| Ok(make_verified(DeviceKind::Block)),
            |_| None,
        )
        .unwrap();
        assert_eq!((path, flags), (PathBuf::from("/dev/sr0"), libc::O_RDONLY));

        let err = open_optical_fd_for_mode(
            Path::new("/dev/sr9"),
            AccessMode::OpticalRead,
            |_, _| Err(io::Error::from_raw_os_error(libc::ENOENT)),
            |()| unreachable!(),
            |_| None,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn sysfs_paired_device_and_adapter_limits_helpers_respect_type_and_segments() {
        let root = test_temp_dir("paired-and-limits");
        let optical = root.join("optical");
        fs::create_dir_all(optical.join("scsi_generic/sg3")).unwrap();
        fs::create_dir_all(optical.join("block/sr0")).unwrap();
        fs::write(optical.join("type"), "5\n").unwrap();
        assert_eq!(
            find_paired_scsi_generic(&optical),
            Some(PathBuf::from("/dev/sg3"))
        );
        assert_eq!(find_paired_block_device(&optical), Some("sr0".to_owned()));

        // Non-optical SCSI target (type != 5) must be ignored.
        let disk = root.join("disk");
        fs::create_dir_all(disk.join("scsi_generic/sg0")).unwrap();
        fs::create_dir_all(disk.join("block/sr9")).unwrap();
        fs::write(disk.join("type"), "0\n").unwrap();
        assert_eq!(find_paired_scsi_generic(&disk), None);
        assert_eq!(find_paired_block_device(&disk), None);

        // Queue limits with max_segments constraining below max_hw_sectors_kb.
        let queue = root.join("queue");
        fs::create_dir_all(&queue).unwrap();
        fs::write(queue.join("max_hw_sectors_kb"), "512\n").unwrap();
        fs::write(queue.join("max_segments"), "17\n").unwrap();
        let seg_limited = linux_adapter_limits_from_queue_dir(&queue, Some(4096)).unwrap();
        assert_eq!(seg_limited.max_transfer_bytes, 16 * 4096);
        assert_eq!(seg_limited.max_sectors, 32);

        // Queue limits without max_segments fall back to max_hw_sectors_kb + default cap.
        fs::remove_file(queue.join("max_segments")).unwrap();
        fs::write(queue.join("max_hw_sectors_kb"), "32\n").unwrap();
        let kb_limited = linux_adapter_limits_from_queue_dir(&queue, Some(4096)).unwrap();
        assert_eq!(kb_limited.max_transfer_bytes, 32 * 1024);
        assert_eq!(kb_limited.max_sectors, 16);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn inquiry_parser_accepts_benign_driver_sense_and_rejects_error_sense() {
        let mut payload = vec![0u8; 36];
        payload[0] = 0x05;
        payload[8..16].copy_from_slice(b"PIONEER ");
        payload[16..32].copy_from_slice(b"BD-RW BDR-S13U  ");
        payload[32..36].copy_from_slice(b"1.02");

        let mut recovered = vec![0u8; 18];
        recovered[0] = 0x70;
        recovered[2] = 0x01; // Recovered Error
        recovered[7] = 10;
        let benign = ScsiResponse {
            data: payload.clone(),
            sense: recovered,
            scsi_status: 0,
            host_status: 0,
            driver_status: 0x08,
            transferred: 36,
            residual: 0,
        };
        assert_eq!(
            parse_inquiry_response(&benign),
            Some((
                "PIONEER".to_owned(),
                "BD-RW BDR-S13U".to_owned(),
                "1.02".to_owned()
            ))
        );

        let mut illegal = vec![0u8; 18];
        illegal[0] = 0x70;
        illegal[2] = 0x05;
        illegal[7] = 10;
        let error_sense = ScsiResponse {
            data: payload,
            sense: illegal,
            scsi_status: 0,
            host_status: 0,
            driver_status: 0x08,
            transferred: 36,
            residual: 0,
        };
        assert_eq!(parse_inquiry_response(&error_sense), None);
    }

    #[test]
    fn mount_map_unescapes_octal_canonicalizes_sources_and_resolves_eject_mounts() {
        // Regression: /proc/self/mounts may use symlinked /dev/cdrom sources, arbitrary
        // 3-digit octal escapes (including literal \134040), and multiple mounts per device.
        let contents = "\
/dev/cdrom /media/user/MY\\040DISC\\0431 udf ro 0 0\n\
/dev/disk/by-id/usb-BD /mnt/second\\134040copy udf ro 0 0\n\
/dev/sda1 / ext4 rw 0 0\n";
        let canonicalize_dev = |p: &Path| match p.to_str() {
            Some("/dev/cdrom" | "/dev/disk/by-id/usb-BD") => Ok(PathBuf::from("/dev/sr0")),
            _ => Ok(p.to_path_buf()),
        };

        let mounts = parse_linux_mount_map_with(contents, canonicalize_dev);
        assert_eq!(
            mounts.get("/dev/sr0").unwrap(),
            &vec![
                PathBuf::from("/media/user/MY DISC#1"),
                PathBuf::from("/mnt/second\\040copy"),
            ]
        );

        // Nested path under the optical mount resolves to /dev/sr0 for eject.
        assert_eq!(
            resolve_mount_path_to_sr_with(
                Path::new("/media/user/MY DISC#1/BDMV"),
                contents,
                |p| Ok(p.to_path_buf()),
                canonicalize_dev,
            )
            .unwrap(),
            PathBuf::from("/dev/sr0")
        );

        // Path on the non-optical root filesystem is rejected with InvalidInput.
        assert_eq!(
            resolve_mount_path_to_sr_with(
                Path::new("/tmp/not-optical"),
                contents,
                |p| Ok(p.to_path_buf()),
                canonicalize_dev,
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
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
        assert_eq!(
            reserve_if_required(AccessMode::OpticalRead, &key)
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
        assert_eq!(
            reserve_if_required(AccessMode::OpticalRead, &key)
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
            // Exit without dropping the Rust guard to test kernel cleanup.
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
    fn lists_linux_optical_drives_using_drive_status_and_ignores_stale_sysfs_size() {
        // Regression: empty optical trays often report non-zero /sys/block/sr*/size on Linux;
        // disc presence must come from CDROM_DRIVE_STATUS / mount state, never sysfs size.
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
            "2097151",
            "PIONEER ",
            "BD-RW BDR-X13U ",
            "1.01",
        );
        // sr2 has a stale non-zero sysfs size (2097151) despite an empty tray!
        make_block("sr2", true, "5", "2097151", "", "", "");
        make_block("sr0", true, "5", "0", "HL-DT-ST", "BD-RE WH16NS60", "1.02");
        // Non-optical type (disk = 0) and missing /dev/sr3 must be filtered out.
        make_block("sr1", true, "0", "4096", "FAKE", "DISK", "1.0");
        make_block("sr3", false, "5", "4096", "HIDDEN", "CONTAINER", "1.0");
        make_block("sda", true, "0", "100000", "ATA", "SSD", "1.0");

        let mounts = parse_linux_mount_map_with(
            "/dev/sr0 /media/user/MY\\040DISC udf ro 0 0\n\
             /dev/sda1 / ext4 rw 0 0\n",
            |p| Ok(p.to_path_buf()),
        );

        let media_probe: MediaProbeFn = Arc::new(|dev| Some(dev == "/dev/sr10"));
        let inquiry_probe: InquiryProbeFn = Arc::new(|dev| {
            assert_eq!(dev, "/dev/sr2");
            Some(("ASUS".to_owned(), "BW-16D1HT".to_owned(), "3.10".to_owned()))
        });
        let drives = list_optical_drives_from(
            &sys_block,
            &dev_dir,
            &mounts,
            Duration::from_secs(2),
            &media_probe,
            &inquiry_probe,
        );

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

    #[test]
    fn a_hung_linux_drive_is_reported_unresponsive_without_delaying_the_others() {
        // Regression: a wedged drive blocking CDROM_DRIVE_STATUS or INQUIRY must time out
        // cleanly as responsive=false without hanging enumeration of healthy drives.
        let root = test_temp_dir("hung-probe");
        let sys_block = root.join("sys_block");
        let dev_dir = root.join("dev");
        fs::create_dir_all(&sys_block).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();

        for (sr, model) in [("sr0", "HUNG"), ("sr1", "HEALTHY")] {
            let ddir = sys_block.join(sr).join("device");
            fs::create_dir_all(&ddir).unwrap();
            fs::write(ddir.join("type"), "5\n").unwrap();
            fs::write(ddir.join("vendor"), "TEST\n").unwrap();
            fs::write(ddir.join("model"), format!("{model}\n")).unwrap();
            fs::write(ddir.join("rev"), "1.0\n").unwrap();
            fs::write(dev_dir.join(sr), b"").unwrap();
        }

        let media_probe: MediaProbeFn = Arc::new(|dev| {
            if dev == "/dev/sr0" {
                thread::sleep(Duration::from_secs(30));
            }
            Some(true)
        });
        let inquiry_probe: InquiryProbeFn = Arc::new(|_| None);
        let started = Instant::now();
        let drives = list_optical_drives_from(
            &sys_block,
            &dev_dir,
            &HashMap::new(),
            Duration::from_millis(250),
            &media_probe,
            &inquiry_probe,
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(drives.len(), 2);
        assert_eq!(drives[0].device, "/dev/sr0");
        assert!(!drives[0].responsive);
        assert!(!drives[0].has_media);
        assert_eq!(drives[1].device, "/dev/sr1");
        assert!(drives[1].responsive);
        assert!(drives[1].has_media);

        let _ = fs::remove_dir_all(&root);
    }
}
