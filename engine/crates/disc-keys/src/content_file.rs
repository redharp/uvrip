//! Content reads bypass Windows filesystem caching after a drive runtime transition.
use std::{
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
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
/// Read-only file with an aligned private buffer. Windows opens it unbuffered;
/// other platforms use ordinary file reads. Seeks may be byte-granular.
pub struct ContentFile {
    file: File,
    position: u64,
    buffer: Aligned,
    start: u64,
    valid: usize,
    cancel: Option<Arc<AtomicBool>>,
}
impl ContentFile {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let mut options = File::options();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x2000_0000);
        }
        Ok(Self {
            file: options.open(path)?,
            position: 0,
            buffer: Aligned::new(),
            start: 0,
            valid: 0,
            cancel: None,
        })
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
        self.file.seek(SeekFrom::Start(self.start))?;
        self.valid = self.file.read(self.buffer.as_mut_slice())?;
        Ok(())
    }
}

/// Errors a drive reports for a spot it could not read this time: Windows
/// `ERROR_CRC` (23), `ERROR_SEM_TIMEOUT` (121) and `ERROR_IO_DEVICE` (1117), and
/// `EIO` elsewhere. Errors that mean the disc or drive is gone are not retried.
fn is_retryable_read_error(error: &io::Error) -> bool {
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
            let result = retry_read(
                || self.refill(),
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
    }

    #[test]
    fn a_read_error_is_retried_for_about_twenty_seconds() {
        let total: Duration = READ_RETRY_DELAYS.iter().sum();
        assert!(total >= Duration::from_secs(15) && total <= Duration::from_secs(25));
    }
}
