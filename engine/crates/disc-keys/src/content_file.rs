//! Content reads bypass OS filesystem caching after a drive runtime transition.
use std::{
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Called while a drive that stopped answering mid-read is coming back. It
/// prepares the drive again if the rip prepared it, and fails while the drive is
/// not back yet.
pub type DriveRecovery = Arc<dyn Fn() -> io::Result<()> + Send + Sync>;
// 64 KiB matches a Blu-ray ECC cluster's size (32 × 2048 B), stays page-aligned
// for Windows FILE_FLAG_NO_BUFFERING, and divides rip_source's 768 KiB reads
// (file offsets align with physical clusters only when the clip is cluster-aligned).
const BLOCK: usize = 65536;
// A drive that reports a read error has usually retried on its own already, but a
// marginal spot can still read after a pause. Keep trying for about 20 s before
// failing a rip that may be hours in.
const READ_RETRY_DELAYS: [Duration; 8] = [
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(3),
    Duration::from_secs(5),
    Duration::from_secs(8),
];
// A drive that resets mid-rip, after a knock or a power dip on a bus-powered
// drive, is not ready while it spins the disc back up. A USB drive that drops off
// the bus is gone until it reconnects. Wait up to 2 minutes for either.
const DRIVE_RECOVERY_POLL: Duration = Duration::from_secs(2);
const DRIVE_RECOVERY_POLLS: u32 = 60;
// A drive that resets again and again at one spot fails the read.
const DRIVE_RECOVERIES_PER_READ: u32 = 2;
const CANCEL_POLL_STEP: Duration = Duration::from_millis(25);
const ALIGN: usize = 4096;
struct Aligned {
    raw: Box<[u8]>,
    offset: usize,
}
impl Aligned {
    fn new() -> Self {
        let raw = vec![0u8; BLOCK + ALIGN].into_boxed_slice();
        let offset = raw.as_ptr().align_offset(ALIGN);
        assert!(offset < ALIGN, "failed to align content read buffer");
        Self { raw, offset }
    }
    fn as_slice(&self) -> &[u8] {
        &self.raw[self.offset..self.offset + BLOCK]
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.raw[self.offset..self.offset + BLOCK]
    }
}
/// Read-only file with a 4096-byte-aligned private buffer. Opens unbuffered
/// where supported (Windows `FILE_FLAG_NO_BUFFERING`, Linux `O_DIRECT`, macOS
/// `F_NOCACHE`) and drops page-cache ranges before refills when falling back
/// to buffered I/O. Seeks may be byte-granular.
pub struct ContentFile {
    file: File,
    direct_io: bool,
    path: PathBuf,
    position: u64,
    buffer: Aligned,
    start: u64,
    valid: usize,
    cancel: Option<Arc<AtomicBool>>,
    recovery: Option<DriveRecovery>,
}

fn open_unbuffered(path: &Path) -> io::Result<(File, bool)> {
    uvrip_transport::open_unbuffered_read(path)
}

impl ContentFile {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let (file, direct_io) = open_unbuffered(path)?;
        Ok(Self {
            file,
            direct_io,
            path: path.to_owned(),
            position: 0,
            buffer: Aligned::new(),
            start: 0,
            valid: 0,
            cancel: None,
            recovery: None,
        })
    }

    /// Lets a read wait for a drive that stopped answering, then reopen the file and
    /// read again. Without it, the read fails at once.
    #[must_use]
    pub fn with_drive_recovery(mut self, recovery: Option<DriveRecovery>) -> Self {
        self.recovery = recovery;
        self
    }

    /// Attaches a cancellation flag checked before refills and while waiting to retry a read error.
    #[must_use]
    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }
    pub fn metadata(&self) -> io::Result<Metadata> {
        self.file.metadata()
    }

    fn refill(&mut self) -> io::Result<()> {
        // A failed seek or read must leave no cached bytes at the new position.
        self.valid = 0;
        self.start = self.position / BLOCK as u64 * BLOCK as u64;
        if !self.direct_io {
            uvrip_transport::drop_page_cache_range(&self.file, self.start, BLOCK as u64);
        }
        self.file.seek(SeekFrom::Start(self.start))?;
        self.valid = self.file.read(self.buffer.as_mut_slice())?;
        Ok(())
    }

    /// Waits for the drive to answer again after `lost`, then reopens the file,
    /// since its handle may not survive the drive going away.
    fn recover_drive(
        &mut self,
        block_offset: u64,
        lost: io::Error,
        cancelled: &impl Fn() -> bool,
    ) -> io::Result<()> {
        let Some(recovery) = self.recovery.clone() else {
            return Err(lost);
        };
        let window = DRIVE_RECOVERY_POLL * DRIVE_RECOVERY_POLLS;
        uvrip_diag::event!(
            uvrip_diag::Level::Warn,
            "drive_lost",
            format!(
                "The drive stopped answering at byte {block_offset} ({lost}); waiting up to {}s for it",
                window.as_secs()
            ),
            file_offset = block_offset,
            os_error = i64::from(lost.raw_os_error().unwrap_or(0)),
        );
        let waiting = Instant::now();
        let outcome = wait_for_drive(
            DRIVE_RECOVERY_POLLS,
            || sleep_cancellable(DRIVE_RECOVERY_POLL, cancelled),
            || {
                if waiting.elapsed() > window {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "drive wait expired",
                    ));
                }
                recovery()?;
                if cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "drive wait cancelled",
                    ));
                }
                let (file, direct_io) = open_unbuffered(&self.path)?;
                self.file = file;
                self.direct_io = direct_io;
                match self.refill() {
                    // The drive answers. A spot it cannot read is for the read's own retries.
                    Err(error) if is_drive_reset_error(&error) => Err(error),
                    _ => Ok(()),
                }
            },
        );
        let waited_ms = waiting.elapsed().as_millis() as u64;
        match outcome {
            Ok(()) => {
                uvrip_diag::event!(
                    uvrip_diag::Level::Info,
                    "drive_recovered",
                    format!(
                        "The drive answered again after {:.1}s; reading from byte {block_offset} again",
                        waiting.elapsed().as_secs_f64()
                    ),
                    file_offset = block_offset,
                    waited_ms = waited_ms,
                );
                Ok(())
            }
            Err(Some(latest)) => {
                uvrip_diag::event!(
                    uvrip_diag::Level::Error,
                    "drive_not_recovered",
                    format!(
                        "Could not resume the read after {:.1}s ({latest})",
                        waiting.elapsed().as_secs_f64()
                    ),
                    file_offset = block_offset,
                    waited_ms = waited_ms,
                );
                if latest.kind() == io::ErrorKind::InvalidData {
                    return Err(latest);
                }
                Err(lost)
            }
            Err(None) => Err(lost),
        }
    }
}

/// Errors that mean the drive stopped answering, not that one spot could not be
/// read: Windows `ERROR_NOT_READY` (21), `ERROR_DEV_NOT_EXIST` (55, what a
/// pulled USB cable reports), `ERROR_NO_SUCH_DEVICE` (433), `ERROR_FILE_INVALID`
/// (1006), `ERROR_MEDIA_CHANGED` (1110) and `ERROR_DEVICE_NOT_CONNECTED` (1167);
/// Linux `ENXIO` (6), `ENODEV` (19), `ESTALE` (116) and `ENOMEDIUM` (123);
/// macOS `ENXIO` (6), `ENODEV` (19) and `ESTALE` (70); and `ENXIO`/`ENODEV`
/// on other Unix platforms.
fn is_drive_reset_error(error: &io::Error) -> bool {
    #[cfg(windows)]
    {
        matches!(
            error.raw_os_error(),
            Some(21 | 55 | 433 | 1006 | 1110 | 1167)
        )
    }
    #[cfg(target_os = "linux")]
    {
        matches!(error.raw_os_error(), Some(6 | 19 | 116 | 123))
    }
    #[cfg(target_os = "macos")]
    {
        matches!(error.raw_os_error(), Some(6 | 19 | 70))
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    {
        matches!(error.raw_os_error(), Some(6 | 19))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = error;
        false
    }
}

/// Tries `restore` after each `sleep` until it works, at most `polls` times.
/// Fails with the last error if the drive never answers, or with `None` if
/// `sleep` reports a cancel.
fn wait_for_drive(
    polls: u32,
    mut sleep: impl FnMut() -> bool,
    mut restore: impl FnMut() -> io::Result<()>,
) -> Result<(), Option<io::Error>> {
    let mut last = None;
    for _ in 0..polls {
        if !sleep() {
            return Err(None);
        }
        match restore() {
            Ok(()) => return Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(Some(error));
            }
            Err(error) => last = Some(error),
        }
    }
    Err(last)
}

/// Runs `read`, and when it fails because the drive stopped answering, runs
/// `recover` and reads again, at most `max_recoveries` times.
fn read_recovering_drive<T>(
    state: &mut T,
    is_reset: impl Fn(&io::Error) -> bool,
    max_recoveries: u32,
    mut read: impl FnMut(&mut T) -> io::Result<()>,
    mut recover: impl FnMut(&mut T, io::Error) -> io::Result<()>,
) -> io::Result<()> {
    let mut recoveries = 0;
    loop {
        match read(state) {
            Err(error) if is_reset(&error) && recoveries < max_recoveries => {
                recoveries += 1;
                recover(state, error)?;
            }
            result => return result,
        }
    }
}

/// Errors a drive reports for a spot it could not read this time: Windows
/// `ERROR_CRC` (23), `ERROR_SEM_TIMEOUT` (121) and `ERROR_IO_DEVICE` (1117),
/// Unix `EIO` (5), and `io::ErrorKind::TimedOut` (`ETIMEDOUT` on Linux/macOS).
/// Errors that mean the disc or drive is gone are not retried.
fn is_retryable_read_error(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::TimedOut {
        return true;
    }
    match error.raw_os_error() {
        Some(23 | 121 | 1117) => cfg!(windows),
        Some(5) => cfg!(unix),
        _ => false,
    }
}

fn sleep_cancellable(mut remaining: Duration, cancelled: &impl Fn() -> bool) -> bool {
    while !remaining.is_zero() {
        if cancelled() {
            return false;
        }
        let step = remaining.min(CANCEL_POLL_STEP);
        std::thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
    !cancelled()
}

fn retry_read(
    mut attempt: impl FnMut() -> io::Result<()>,
    is_retryable: impl Fn(&io::Error) -> bool,
    delays: &[Duration],
    mut sleep: impl FnMut(Duration, &io::Error) -> bool,
) -> io::Result<()> {
    let mut delays = delays.iter().copied();
    loop {
        match attempt() {
            Ok(()) => return Ok(()),
            Err(error) if is_retryable(&error) => match delays.next() {
                Some(delay) if sleep(delay, &error) => {}
                _ => return Err(error),
            },
            Err(error) => return Err(error),
        }
    }
}

impl Read for ContentFile {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.valid == 0
            || self.position < self.start
            || self.position >= self.start + self.valid as u64
        {
            if self.is_cancelled() {
                // Avoid ErrorKind::Interrupted because Read::read_exact retries it.
                return Err(io::Error::other("cancelled"));
            }
            let cancel = self.cancel.clone();
            let cancelled = || {
                cancel
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::Acquire))
            };
            let block_offset = self.position / BLOCK as u64 * BLOCK as u64;
            let mut retries = 0_u32;
            let max_recoveries = if self.recovery.is_some() {
                DRIVE_RECOVERIES_PER_READ
            } else {
                0
            };
            let result = read_recovering_drive(
                self,
                is_drive_reset_error,
                max_recoveries,
                |file| {
                    // A read after the drive came back gets the full set of retries.
                    retries = 0;
                    retry_read(
                        || file.refill(),
                        is_retryable_read_error,
                        &READ_RETRY_DELAYS,
                        |delay, error| {
                            retries += 1;
                            uvrip_diag::event!(
                                uvrip_diag::Level::Warn,
                                "read_retry",
                                format!(
                                    "The drive reported a read error at byte {block_offset} ({error}); retry {retries} of {}",
                                    READ_RETRY_DELAYS.len()
                                ),
                                file_offset = block_offset,
                                sector = block_offset / 2048,
                                attempt = retries,
                                delay_ms = delay.as_millis() as u64,
                                os_error = i64::from(error.raw_os_error().unwrap_or(0)),
                            );
                            sleep_cancellable(delay, &cancelled)
                        },
                    )
                },
                |file, lost| file.recover_drive(block_offset, lost, &cancelled),
            );
            if let Err(error) = &result {
                if !cancelled() {
                    uvrip_diag::event!(
                        uvrip_diag::Level::Error,
                        "read_failed",
                        format!(
                            "Read failed at byte {block_offset} after {retries} retry(ies): {error}"
                        ),
                        file_offset = block_offset,
                        sector = block_offset / 2048,
                        retries = retries,
                        os_error = i64::from(error.raw_os_error().unwrap_or(0)),
                    );
                }
            } else if retries > 0 {
                uvrip_diag::event!(
                    uvrip_diag::Level::Info,
                    "read_recovered",
                    format!("Read at byte {block_offset} succeeded after {retries} retry(ies)"),
                    file_offset = block_offset,
                    retries = retries,
                );
            }
            result?;
        }
        let offset = (self.position - self.start) as usize;
        if offset >= self.valid {
            return Ok(0);
        }
        let n = out.len().min(self.valid - offset);
        out[..n].copy_from_slice(&self.buffer.as_slice()[offset..offset + n]);
        self.position += n as u64;
        Ok(n)
    }
}
impl Seek for ContentFile {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::Current(n) => i128::from(self.position) + i128::from(n),
            SeekFrom::End(n) => i128::from(self.file.metadata()?.len()) + i128::from(n),
        };
        self.position = u64::try_from(next)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid seek"))?;
        Ok(self.position)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_refill_cannot_relabel_the_previous_block() {
        let path = std::env::temp_dir().join(format!("uvrip-refill-{}.tmp", std::process::id()));
        let mut data = vec![0x35; 2 * BLOCK];
        data[BLOCK..].fill(0x81);
        std::fs::write(&path, data).unwrap();
        let mut source = ContentFile::open(&path).unwrap();
        let mut buf = [0; 8];
        source.read_exact(&mut buf).unwrap();
        assert_eq!(buf, [0x35; 8]);
        source.seek(SeekFrom::Start(BLOCK as u64)).unwrap();
        // Fail the refill after a successful seek, then retry at the same position.
        let write_only = File::options().write(true).open(&path).unwrap();
        let original = std::mem::replace(&mut source.file, write_only);
        assert!(source.read_exact(&mut buf).is_err());
        source.file = original;
        source.read_exact(&mut buf).unwrap();
        drop(source);
        std::fs::remove_file(path).unwrap();
        assert_eq!(buf, [0x81; 8]);
    }

    #[test]
    fn unaligned_reads_and_eof() {
        let path = std::env::temp_dir().join(format!("uvrip-content-{}.tmp", std::process::id()));
        let expected: Vec<u8> = (0u32..100_003).map(|n| (n % 251) as u8).collect();
        std::fs::write(&path, &expected).unwrap();
        let mut f = ContentFile::open(&path).unwrap();
        // O_DIRECT / FILE_FLAG_NO_BUFFERING require a 4096-byte-aligned buffer of 4096-aligned size.
        for _ in 0..16 {
            let aligned = Aligned::new();
            assert_eq!((aligned.as_slice().as_ptr() as usize) % ALIGN, 0);
            assert_eq!(aligned.as_slice().len(), BLOCK);
        }
        assert_eq!((f.buffer.as_slice().as_ptr() as usize) % ALIGN, 0);
        assert_eq!(f.buffer.as_slice().len(), BLOCK);
        for offset in [0, 6144, 65530, 99990, 100_003, 120_000] {
            f.seek(SeekFrom::Start(offset)).unwrap();
            let mut b = [0u8; 37];
            let n = f.read(&mut b).unwrap();
            let want = if offset < 100_003 {
                &expected[offset as usize..(offset as usize + n)]
            } else {
                &[]
            };
            assert_eq!(&b[..n], want);
        }
        f.seek(SeekFrom::Start(0)).unwrap();
        let mut actual = vec![];
        f.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, expected);

        // Also exercise the page-cache-drop fallback path (`direct_io = false`).
        f.direct_io = false;
        f.valid = 0;
        f.seek(SeekFrom::Start(65_530)).unwrap();
        let mut fallback_tail = Vec::new();
        f.read_to_end(&mut fallback_tail).unwrap();
        assert_eq!(fallback_tail, expected[65_530..]);

        drop(f);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn retry_read_retries_with_delays_and_stops_on_other_errors() {
        let mut attempts = 0;
        let mut slept = vec![];
        let result = retry_read(
            || {
                attempts += 1;
                // Good on the last allowed attempt.
                if attempts <= READ_RETRY_DELAYS.len() {
                    Err(io::Error::from_raw_os_error(23))
                } else {
                    Ok(())
                }
            },
            |e| e.raw_os_error() == Some(23),
            &READ_RETRY_DELAYS,
            |d, _| {
                slept.push(d);
                true
            },
        );
        assert!(result.is_ok());
        assert_eq!(attempts, READ_RETRY_DELAYS.len() + 1);
        assert_eq!(slept, READ_RETRY_DELAYS);

        let mut other_attempts = 0;
        let mut other_slept = 0;
        let err = retry_read(
            || {
                other_attempts += 1;
                Err(io::Error::from_raw_os_error(121))
            },
            |e| e.raw_os_error() == Some(23),
            &READ_RETRY_DELAYS,
            |_, _| {
                other_slept += 1;
                true
            },
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(121));
        assert_eq!(other_attempts, 1);
        assert_eq!(other_slept, 0);

        let mut cancelled_attempts = 0;
        let err = retry_read(
            || {
                cancelled_attempts += 1;
                Err(io::Error::from_raw_os_error(23))
            },
            |e| e.raw_os_error() == Some(23),
            &READ_RETRY_DELAYS,
            |_, _| false,
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(23));
        assert_eq!(cancelled_attempts, 1);

        let mut exhausted = 0;
        let err = retry_read(
            || {
                exhausted += 1;
                Err(io::Error::from_raw_os_error(23))
            },
            |e| e.raw_os_error() == Some(23),
            &READ_RETRY_DELAYS,
            |_, _| true,
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(23));
        assert_eq!(exhausted, READ_RETRY_DELAYS.len() + 1);
    }

    #[test]
    fn retries_only_errors_a_drive_reports_for_a_spot_it_could_not_read() {
        let retried = |code| is_retryable_read_error(&io::Error::from_raw_os_error(code));
        if cfg!(windows) {
            assert!(retried(23) && retried(121) && retried(1117));
            // Access denied, not ready, device not connected.
            assert!(!retried(5) && !retried(21) && !retried(1167));
        } else if cfg!(unix) {
            assert!(retried(5));
            assert!(!retried(23) && !retried(121));
        }
        assert!(is_retryable_read_error(&io::Error::from(
            io::ErrorKind::TimedOut
        )));
        #[cfg(target_os = "linux")]
        assert!(retried(110)); // ETIMEDOUT
        #[cfg(target_os = "macos")]
        assert!(retried(60)); // ETIMEDOUT
    }

    #[test]
    fn a_read_error_is_retried_for_about_twenty_seconds() {
        let total: Duration = READ_RETRY_DELAYS.iter().sum();
        assert!(total >= Duration::from_secs(15) && total <= Duration::from_secs(25));
    }

    fn reset_error() -> io::Error {
        io::Error::from_raw_os_error(if cfg!(windows) { 21 } else { 6 })
    }

    #[test]
    fn a_drive_that_stopped_answering_is_waited_for_not_retried_as_a_bad_spot() {
        let gone: &[i32] = if cfg!(windows) {
            &[21, 55, 433, 1006, 1110, 1167]
        } else if cfg!(target_os = "linux") {
            // ENXIO, ENODEV, ESTALE, ENOMEDIUM.
            &[6, 19, 116, 123]
        } else if cfg!(target_os = "macos") {
            // ENXIO, ENODEV, ESTALE.
            &[6, 19, 70]
        } else {
            &[6, 19]
        };
        for &code in gone {
            let error = io::Error::from_raw_os_error(code);
            assert!(is_drive_reset_error(&error), "{code}");
            assert!(!is_retryable_read_error(&error), "{code}");
        }
        let bad_spot = io::Error::from_raw_os_error(if cfg!(windows) { 23 } else { 5 });
        assert!(is_retryable_read_error(&bad_spot) && !is_drive_reset_error(&bad_spot));
        let timed_out = io::Error::from(io::ErrorKind::TimedOut);
        assert!(is_retryable_read_error(&timed_out) && !is_drive_reset_error(&timed_out));
    }

    #[test]
    fn a_read_runs_again_once_the_drive_is_back() {
        let mut counts = (0, 0);
        let result = read_recovering_drive(
            &mut counts,
            is_drive_reset_error,
            DRIVE_RECOVERIES_PER_READ,
            |(reads, _)| {
                *reads += 1;
                if *reads == 1 {
                    Err(reset_error())
                } else {
                    Ok(())
                }
            },
            |(_, recoveries), _| {
                *recoveries += 1;
                Ok(())
            },
        );
        result.unwrap();
        assert_eq!(counts, (2, 1));
    }

    #[test]
    fn a_drive_that_keeps_resetting_fails_the_read() {
        let mut counts = (0, 0);
        let error = read_recovering_drive(
            &mut counts,
            is_drive_reset_error,
            DRIVE_RECOVERIES_PER_READ,
            |(reads, _)| {
                *reads += 1;
                Err(reset_error())
            },
            |(_, recoveries), _| {
                *recoveries += 1;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(is_drive_reset_error(&error));
        assert_eq!(
            counts,
            (DRIVE_RECOVERIES_PER_READ + 1, DRIVE_RECOVERIES_PER_READ)
        );
    }

    #[test]
    fn a_read_fails_at_once_when_it_cannot_wait_for_the_drive() {
        let mut counts = (0, 0);
        let no_recovery = read_recovering_drive(
            &mut counts,
            is_drive_reset_error,
            0,
            |(reads, _)| {
                *reads += 1;
                Err(reset_error())
            },
            |(_, recoveries), _| {
                *recoveries += 1;
                Ok(())
            },
        );
        assert!(no_recovery.is_err());
        assert_eq!(counts, (1, 0));

        let mut counts = (0, 0);
        let never_back = read_recovering_drive(
            &mut counts,
            is_drive_reset_error,
            DRIVE_RECOVERIES_PER_READ,
            |(reads, _)| {
                *reads += 1;
                Err(reset_error())
            },
            |(_, recoveries), lost| {
                *recoveries += 1;
                Err(lost)
            },
        );
        assert!(never_back.is_err());
        assert_eq!(counts, (1, 1));
    }

    #[test]
    fn a_spot_the_drive_cannot_read_does_not_wait_for_the_drive() {
        let mut counts = (0, 0);
        let error = read_recovering_drive(
            &mut counts,
            is_drive_reset_error,
            DRIVE_RECOVERIES_PER_READ,
            |(reads, _)| {
                *reads += 1;
                Err(io::Error::from_raw_os_error(23))
            },
            |(_, recoveries), _| {
                *recoveries += 1;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(23));
        assert_eq!(counts, (1, 0));
    }

    #[test]
    fn waiting_for_the_drive_stops_once_it_answers() {
        let (mut sleeps, mut tries) = (0, 0);
        let result = wait_for_drive(
            DRIVE_RECOVERY_POLLS,
            || {
                sleeps += 1;
                true
            },
            || {
                tries += 1;
                if tries < 3 {
                    Err(reset_error())
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.is_ok());
        assert_eq!((sleeps, tries), (3, 3));
    }

    #[test]
    fn waiting_for_the_drive_gives_up_with_its_last_error() {
        let mut tries = 0;
        let result = wait_for_drive(
            5,
            || true,
            || {
                tries += 1;
                Err(io::Error::other(format!("try {tries}")))
            },
        );
        assert_eq!(result.unwrap_err().unwrap().to_string(), "try 5");
        assert_eq!(tries, 5);
    }

    #[test]
    fn changed_media_stops_recovery_without_repeating_setup() {
        let mut calls = 0;
        let failure = wait_for_drive(
            5,
            || true,
            || {
                calls += 1;
                Err(io::Error::new(io::ErrorKind::InvalidData, "disc changed"))
            },
        )
        .unwrap_err()
        .unwrap();
        assert_eq!(failure.kind(), io::ErrorKind::InvalidData);
        assert_eq!(calls, 1);
    }

    #[test]
    fn a_cancel_stops_the_wait_before_the_drive_is_touched() {
        let mut tries = 0;
        let result = wait_for_drive(
            DRIVE_RECOVERY_POLLS,
            || false,
            || {
                tries += 1;
                Ok(())
            },
        );
        assert!(matches!(result, Err(None)));
        assert_eq!(tries, 0);
    }

    #[test]
    fn a_drive_that_comes_back_is_recovered_and_its_file_reopened() {
        let path = std::env::temp_dir().join(format!("uvrip-recover-{}.tmp", std::process::id()));
        std::fs::write(&path, vec![0x5a; BLOCK]).unwrap();
        let recovered = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let calls = Arc::clone(&recovered);
        let mut source = ContentFile::open(&path)
            .unwrap()
            .with_drive_recovery(Some(Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })));
        // The old handle no longer reads, as after the drive went away.
        source.file = File::options().write(true).open(&path).unwrap();
        source.recover_drive(0, reset_error(), &|| false).unwrap();
        let mut buf = [0; 8];
        source.read_exact(&mut buf).unwrap();
        drop(source);
        std::fs::remove_file(path).unwrap();
        assert_eq!(recovered.load(Ordering::SeqCst), 1);
        assert_eq!(buf, [0x5a; 8]);
    }
}
