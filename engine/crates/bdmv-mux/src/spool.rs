//! Rewindable packet payload storage for the prepare and write passes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::pipeline::PipelineError;

const BUFFER_BYTES: usize = 1024 * 1024;
static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub(crate) enum Payload {
    Memory(Vec<u8>),
    File { offset: u64, length: usize },
}

pub(crate) struct PayloadStore {
    writer: Option<BufWriter<File>>,
    reader: Option<BufReader<File>>,
    scratch_path: Option<ScratchPath>,
    position: u64,
}

impl PayloadStore {
    pub(crate) fn new(dir: Option<&Path>) -> Result<Self, PipelineError> {
        let mut store = Self {
            writer: None,
            reader: None,
            scratch_path: None,
            position: 0,
        };
        if let Some(dir) = dir {
            loop {
                let id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
                let path = dir.join(format!(".uvrip-{}-{id}.spool", std::process::id()));
                let mut options = OpenOptions::new();
                options.read(true).write(true).create_new(true);
                #[cfg(unix)]
                options.mode(0o600);
                match options.open(&path) {
                    Ok(file) => {
                        store.writer = Some(BufWriter::with_capacity(BUFFER_BYTES, file));
                        store.scratch_path = Some(ScratchPath(path));
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(source) => return Err(PipelineError::Spool { path, source }),
                }
            }
        }
        Ok(store)
    }

    pub(crate) fn append(&mut self, data: Vec<u8>) -> Result<Payload, PipelineError> {
        if let Some(writer) = &mut self.writer {
            writer
                .write_all(&data)
                .map_err(|source| spool_error(self.scratch_path.as_ref(), source))?;
            let offset = self.position;
            self.position += data.len() as u64;
            Ok(Payload::File {
                offset,
                length: data.len(),
            })
        } else {
            debug_assert!(self.reader.is_none(), "append after finishing packet spool");
            Ok(Payload::Memory(data))
        }
    }

    pub(crate) fn finish_writing(&mut self) -> Result<(), PipelineError> {
        if let Some(writer) = self.writer.take() {
            let fail = |source| spool_error(self.scratch_path.as_ref(), source);
            let mut file = writer
                .into_inner()
                .map_err(|error| fail(error.into_error()))?;
            file.rewind().map_err(fail)?;
            self.reader = Some(BufReader::with_capacity(BUFFER_BYTES, file));
            self.position = 0;
        }
        Ok(())
    }

    pub(crate) fn read<'a>(
        &mut self,
        payload: &'a Payload,
        buffer: &'a mut Vec<u8>,
    ) -> Result<&'a [u8], PipelineError> {
        match payload {
            Payload::Memory(bytes) => Ok(bytes),
            Payload::File { offset, length } => {
                let reader = self
                    .reader
                    .as_mut()
                    .expect("finished writing the packet spool");
                let fail = |source| spool_error(self.scratch_path.as_ref(), source);
                let distance = i128::from(*offset) - i128::from(self.position);
                if distance != 0 {
                    if let Ok(relative) = i64::try_from(distance) {
                        reader.seek_relative(relative).map_err(fail)?;
                    } else {
                        reader.seek(SeekFrom::Start(*offset)).map_err(fail)?;
                    }
                }
                buffer.resize(*length, 0);
                reader.read_exact(buffer).map_err(fail)?;
                self.position = offset + *length as u64;
                Ok(buffer)
            }
        }
    }
}

fn spool_error(path: Option<&ScratchPath>, source: io::Error) -> PipelineError {
    let path = path.expect("file-backed packet spool").0.clone();
    PipelineError::Spool { path, source }
}

struct ScratchPath(PathBuf);

impl Drop for ScratchPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn spool_file_is_created_with_owner_only_0600_mode() {
        // Regression: Unix Dolby Vision EL spool files previously inherited the
        // default 0o666 & !umask permissions instead of restricting to owner-only 0o600.
        let id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("uvrip-spool-mode-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp spool dir");

        let store = PayloadStore::new(Some(&dir)).expect("create file-backed spool");
        let spool_path = store
            .scratch_path
            .as_ref()
            .expect("spool path recorded")
            .0
            .clone();
        let mode = fs::metadata(&spool_path)
            .expect("stat spool file")
            .permissions()
            .mode();

        drop(store);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(mode & 0o777, 0o600);
        assert!(!spool_path.exists(), "spool file must be removed on drop");
    }
}
