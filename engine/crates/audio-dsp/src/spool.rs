//! Bounded-memory byte spool and hashing writer helpers for streaming audio containers.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

const DEFAULT_MEMORY_THRESHOLD_BYTES: usize = 16 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

static NEXT_SPOOL_ID: AtomicU64 = AtomicU64::new(0);

/// Wraps any [`Write`] destination to track exact bytes written and SHA-256 digest.
pub(crate) struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    bytes_written: u64,
}

impl<W: Write> HashingWriter<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_written: 0,
        }
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.inner.write_all(bytes)?;
        self.hasher.update(bytes);
        self.bytes_written += bytes.len() as u64;
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<(W, u64, String)> {
        self.inner.flush()?;
        let digest = hex::encode(self.hasher.finalize());
        Ok((self.inner, self.bytes_written, digest))
    }
}

/// Automatically deletes a temporary spool file on drop.
struct TempSpoolPath(PathBuf);

impl Drop for TempSpoolPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

enum SpoolStorage {
    Memory(Vec<u8>),
    File {
        writer: BufWriter<File>,
        temp_path: TempSpoolPath,
    },
}

/// Bounded-memory append-only byte spool that stays in RAM for small payloads
/// and spills transparently to an owner-only temporary file on disk for large tracks.
pub(crate) struct ByteSpool {
    storage: SpoolStorage,
    memory_threshold: usize,
    len: u64,
}

impl ByteSpool {
    pub(crate) fn new() -> Self {
        Self::with_memory_threshold(DEFAULT_MEMORY_THRESHOLD_BYTES)
    }

    pub(crate) fn with_memory_threshold(memory_threshold: usize) -> Self {
        Self {
            storage: SpoolStorage::Memory(Vec::new()),
            memory_threshold,
            len: 0,
        }
    }

    pub(crate) const fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }

        let needs_spill = match &self.storage {
            SpoolStorage::Memory(buf) => {
                buf.len().saturating_add(bytes.len()) > self.memory_threshold
            }
            SpoolStorage::File { .. } => false,
        };

        if needs_spill {
            self.spill_to_temp_file()?;
        }

        match &mut self.storage {
            SpoolStorage::Memory(buf) => buf.extend_from_slice(bytes),
            SpoolStorage::File { writer, .. } => writer.write_all(bytes)?,
        }
        self.len += bytes.len() as u64;
        Ok(())
    }

    pub(crate) fn copy_to<W: Write>(&mut self, dst: &mut HashingWriter<W>) -> io::Result<()> {
        match &mut self.storage {
            SpoolStorage::Memory(buf) => dst.write_bytes(buf),
            SpoolStorage::File { writer, .. } => {
                writer.flush()?;
                let file = writer.get_mut();
                file.seek(SeekFrom::Start(0))?;
                let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
                loop {
                    let read = file.read(&mut chunk)?;
                    if read == 0 {
                        break;
                    }
                    dst.write_bytes(&chunk[..read])?;
                }
                file.seek(SeekFrom::End(0))?;
                Ok(())
            }
        }
    }

    #[cfg(test)]
    pub(crate) const fn is_file_backed(&self) -> bool {
        matches!(self.storage, SpoolStorage::File { .. })
    }

    pub(crate) fn stream_raw_to<W: Write>(self, dst: &mut W) -> io::Result<()> {
        match self.storage {
            SpoolStorage::Memory(buf) => dst.write_all(&buf),
            SpoolStorage::File { writer, temp_path } => {
                let mut file = writer
                    .into_inner()
                    .map_err(io::IntoInnerError::into_error)?;
                file.seek(SeekFrom::Start(0))?;
                let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, file);
                let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
                loop {
                    let read = reader.read(&mut chunk)?;
                    if read == 0 {
                        break;
                    }
                    dst.write_all(&chunk[..read])?;
                }
                drop(temp_path);
                Ok(())
            }
        }
    }

    pub(crate) fn stream_to<W: Write>(self, dst: &mut HashingWriter<W>) -> io::Result<()> {
        match self.storage {
            SpoolStorage::Memory(buf) => dst.write_bytes(&buf),
            SpoolStorage::File { writer, temp_path } => {
                let mut file = writer
                    .into_inner()
                    .map_err(io::IntoInnerError::into_error)?;
                file.seek(SeekFrom::Start(0))?;
                let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, file);
                let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
                loop {
                    let read = reader.read(&mut chunk)?;
                    if read == 0 {
                        break;
                    }
                    dst.write_bytes(&chunk[..read])?;
                }
                drop(temp_path);
                Ok(())
            }
        }
    }

    fn spill_to_temp_file(&mut self) -> io::Result<()> {
        let dir = std::env::temp_dir();
        let (file, path) = loop {
            let id = NEXT_SPOOL_ID.fetch_add(1, Ordering::Relaxed);
            let candidate = dir.join(format!(".uvrip-audio-{}-{id}.spool", std::process::id()));
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600);
            match opts.open(&candidate) {
                Ok(file) => break (file, TempSpoolPath(candidate)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        };

        let mut writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, file);
        if let SpoolStorage::Memory(existing) = &self.storage {
            writer.write_all(existing)?;
        }
        self.storage = SpoolStorage::File {
            writer,
            temp_path: path,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_spool_spills_to_disk_and_matches_exact_sha256() {
        // Regression: spilling across the memory threshold must preserve exact byte
        // order and compute the identical SHA-256 as the unspooled concatenated payload.
        let mut spool = ByteSpool::with_memory_threshold(64);
        let part1: Vec<u8> = (0u8..50).collect();
        let part2: Vec<u8> = (50u8..180).collect();
        spool.append(&part1).expect("append part1");
        spool.append(&part2).expect("append part2");
        assert_eq!(spool.len(), 180);

        let mut out = Vec::new();
        let mut hw = HashingWriter::new(&mut out);
        spool.stream_to(&mut hw).expect("stream spooled data");
        let (_, written, sha) = hw.finish().expect("finish hash");

        let mut expected = Vec::new();
        expected.extend_from_slice(&part1);
        expected.extend_from_slice(&part2);
        let expected_sha = hex::encode(Sha256::digest(&expected));

        assert_eq!(written, 180);
        assert_eq!(out, expected);
        assert_eq!(sha, expected_sha);
    }
}
