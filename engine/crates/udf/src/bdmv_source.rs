//! Direct UDF-backed [`uvrip_bdmv_mux::pipeline::BdmvSource`] adapter for
//! unencrypted Blu-ray BDMV volumes without OS mounting.

use std::sync::{Mutex, MutexGuard, PoisonError};

use uvrip_bdmv_mux::pipeline::{BdmvSource, ClipChunkSink, PipelineError};
use uvrip_bdmv_mux::ts::BDAV_PACKET_SIZE;
use uvrip_transport::{ReadProfile, RecoveryError, TransportError};

use crate::descriptors::SECTOR_SIZE;
use crate::error::UdfError;
pub use crate::volume::ChunkRereadAction;
use crate::volume::{SectorReader, UdfDirEntry, UdfFileMeta, UdfVolume};

const MAX_AACS_UNIT_KEY_BYTES: u64 = 1024 * 1024;
/// Blu-ray AACS aligned unit size (6144 bytes = 3 optical sectors = 32 BDAV packets).
const AACS_UNIT_BYTES: usize = 3 * SECTOR_SIZE;

const _: () = assert!(AACS_UNIT_BYTES == 6144 && AACS_UNIT_BYTES.is_multiple_of(BDAV_PACKET_SIZE));

/// Policy callback invoked when a streaming clip consumer rejects a chunk.
pub type ChunkRereadPolicy<'a> =
    dyn FnMut(&PipelineError, usize, u64, u64) -> Result<ChunkRereadAction, PipelineError> + 'a;

/// Bounded AACS metadata extracted directly from a raw UDF volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdfAacsMetadata {
    pub unit_key_ro: Vec<u8>,
    pub mkb_header: [u8; 12],
    pub mkb_len: u64,
    pub has_bd_plus: bool,
}

/// Thread-safe [`BdmvSource`] backed by a read-only [`UdfVolume`].
///
/// Allows [`uvrip_bdmv_mux::pipeline::mux_bdmv_playlist`] to read
/// `BDMV/PLAYLIST/*.mpls`, `BDMV/CLIPINF/*.clpi`, and `BDMV/STREAM/*.m2ts`
/// straight out of an ISO image or optical transport without OS mounting.
#[derive(Debug)]
pub struct UdfBdmvSource<R: SectorReader> {
    volume: Mutex<UdfVolume<R>>,
    stream_chunk_sectors: Option<u32>,
}

impl<R: SectorReader> UdfBdmvSource<R> {
    /// Wraps an already-opened [`UdfVolume`].
    #[must_use]
    pub const fn new(volume: UdfVolume<R>) -> Self {
        Self {
            volume: Mutex::new(volume),
            stream_chunk_sectors: None,
        }
    }

    /// Opens a UDF volume from `reader` and wraps it as a [`UdfBdmvSource`].
    pub fn open(reader: R) -> Result<Self, UdfError> {
        Ok(Self::new(UdfVolume::open(reader)?))
    }

    /// Applies `profile`'s sector chunk size to [`BdmvSource::stream_m2ts`] reads
    /// while preserving `AACS_UNIT_BYTES` (6144 B) chunk alignment for downstream
    /// decryption and demuxing.
    #[must_use]
    pub const fn with_read_profile(mut self, profile: ReadProfile) -> Self {
        self.stream_chunk_sectors = Some(profile.chunk_sectors());
        self
    }

    /// Returns the configured sector chunk size for `.m2ts` streaming, if set.
    #[must_use]
    pub const fn stream_chunk_sectors(&self) -> Option<u32> {
        self.stream_chunk_sectors
    }

    /// Returns a mutable reference to the underlying [`UdfVolume`].
    pub fn volume_mut(&mut self) -> &mut UdfVolume<R> {
        self.volume
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Consumes this source and returns the underlying [`UdfVolume`].
    #[must_use]
    pub fn into_volume(self) -> UdfVolume<R> {
        self.volume
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the volume label of the underlying UDF volume.
    #[must_use]
    pub fn volume_label(&self) -> String {
        self.lock_volume().volume_label().to_owned()
    }

    /// Returns `true` if the underlying volume used Reserve VDS failover.
    #[must_use]
    pub fn vds_failover_used(&self) -> bool {
        self.lock_volume().vds_failover_used()
    }

    /// Returns `true` if any metadata read failed over from `FT=250` to `FT=251`.
    #[must_use]
    pub fn metadata_failover_used(&self) -> bool {
        self.lock_volume().metadata_failover_used()
    }

    /// Lists all `*.mpls` playlist filenames under `BDMV/PLAYLIST` (or `PLAYLIST`
    /// for root-level BDMV images), sorted deterministically.
    pub fn list_bdmv_playlists(&self) -> Result<Vec<String>, UdfError> {
        let (_, entries) = list_bdmv_subdir(&mut self.lock_volume(), "PLAYLIST")?;
        let mut playlists: Vec<String> = entries
            .into_iter()
            .filter(|e| !e.is_dir && has_ascii_ext(&e.name, ".mpls"))
            .map(|e| e.name)
            .collect();
        playlists.sort_by(|a, b| {
            a.to_ascii_lowercase()
                .cmp(&b.to_ascii_lowercase())
                .then_with(|| a.cmp(b))
        });
        Ok(playlists)
    }

    /// Collects `(path, byte_size)` pairs for every `*.m2ts` clip under `BDMV/STREAM`
    /// purely from UDF ICB metadata (zero media-payload reads), formatted for
    /// `thediscdb_content_hash` and `matrix256`.
    pub fn collect_bdmv_stream_sizes(&mut self) -> Result<Vec<(String, u64)>, UdfError> {
        let vol = self.volume_mut();
        let (prefix, entries) = list_bdmv_subdir(vol, "STREAM")?;
        let mut sizes = Vec::new();
        for entry in entries {
            if entry.is_dir || !has_ascii_ext(&entry.name, ".m2ts") {
                continue;
            }
            let meta = vol.stat_icb(entry.icb.location)?;
            sizes.push((format!("{prefix}/{}", entry.name), meta.size));
        }
        sizes.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(sizes)
    }

    /// Reads an optional file relative to the `BDMV/` directory (e.g. `"index.bdmv"`
    /// or `"MovieObject.bdmv"`), returning `Ok(None)` when absent.
    pub fn read_optional_bdmv_file(&mut self, rel_path: &str) -> Result<Option<Vec<u8>>, UdfError> {
        let trimmed = rel_path.trim_start_matches(['/', '\\']);
        let vol = self.volume_mut();
        let primary = format!("BDMV/{trimmed}");
        match vol.read_file(&primary) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(UdfError::FileNotFound(_)) => match vol.read_file(trimmed) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(UdfError::FileNotFound(_)) => Ok(None),
                Err(err) => Err(err),
            },
            Err(err) => Err(err),
        }
    }

    /// Reads bounded AACS metadata (`Unit_Key_RO.inf`, the 12-byte `MKB_RO.inf`
    /// header + file size, and BD+ markers under `/` and `/BDMV`) without reading
    /// the full MKB payload.
    ///
    /// Returns `Ok(None)` when the volume has neither BD+ markers nor AACS
    /// unit-key metadata (unencrypted UDF/ISO).
    pub fn read_aacs_metadata(&self) -> Result<Option<UdfAacsMetadata>, UdfError> {
        let mut vol = self.lock_volume();
        let mut has_bd_plus = has_bd_plus_entry(&vol.list_dir("/")?);
        if !has_bd_plus {
            match vol.list_dir("BDMV") {
                Ok(entries) => has_bd_plus = has_bd_plus_entry(&entries),
                Err(UdfError::FileNotFound(_) | UdfError::NotADirectory(_)) => {}
                Err(err) => return Err(err),
            }
        }

        match vol.list_dir("AACS") {
            Ok(_) => {}
            Err(UdfError::FileNotFound(_)) if !has_bd_plus => return Ok(None),
            Err(UdfError::FileNotFound(_)) => {
                return Ok(Some(UdfAacsMetadata {
                    unit_key_ro: Vec::new(),
                    mkb_header: [0u8; 12],
                    mkb_len: 0,
                    has_bd_plus: true,
                }));
            }
            Err(err) => return Err(err),
        }

        let Some((unit_path, unit_meta)) = stat_aacs_file(&mut vol, "Unit_Key_RO.inf")? else {
            if has_bd_plus {
                return Ok(Some(UdfAacsMetadata {
                    unit_key_ro: Vec::new(),
                    mkb_header: [0u8; 12],
                    mkb_len: 0,
                    has_bd_plus: true,
                }));
            }
            return Ok(None);
        };
        if unit_meta.size > MAX_AACS_UNIT_KEY_BYTES {
            if has_bd_plus {
                return Ok(Some(UdfAacsMetadata {
                    unit_key_ro: Vec::new(),
                    mkb_header: [0u8; 12],
                    mkb_len: 0,
                    has_bd_plus: true,
                }));
            }
            return Err(UdfError::InvalidExtent(
                "AACS Unit_Key_RO.inf exceeds 1 MiB limit",
            ));
        }
        let unit_key_ro = vol.read_file(&unit_path)?;

        let Some((mkb_path, mkb_meta)) = stat_aacs_file(&mut vol, "MKB_RO.inf")? else {
            if has_bd_plus {
                return Ok(Some(UdfAacsMetadata {
                    unit_key_ro,
                    mkb_header: [0u8; 12],
                    mkb_len: 0,
                    has_bd_plus: true,
                }));
            }
            return Err(UdfError::FileNotFound("AACS/MKB_RO.inf".to_owned()));
        };
        let header_bytes = vol.read_file_range(&mkb_path, 0, 12)?;
        let mut mkb_header = [0u8; 12];
        let copy_len = header_bytes.len().min(12);
        mkb_header[..copy_len].copy_from_slice(&header_bytes[..copy_len]);

        Ok(Some(UdfAacsMetadata {
            unit_key_ro,
            mkb_header,
            mkb_len: mkb_meta.size,
            has_bd_plus,
        }))
    }

    /// Streams `BDMV/STREAM/<clip_name>.m2ts` in `AACS_UNIT_BYTES`-aligned chunks,
    /// consulting `on_reread(&error, attempt, chunk_start, clip_total)` whenever
    /// `on_chunk` rejects a chunk.
    pub fn stream_m2ts_with_reread(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
        on_reread: &mut ChunkRereadPolicy<'_>,
    ) -> Result<(), PipelineError> {
        // Default chunk size (384 sectors = 768 KiB) aligns to both BDAV packets and AACS units.
        const DEFAULT_CHUNK_BYTES: usize = 4096 * BDAV_PACKET_SIZE;
        let read_chunk_bytes = self
            .stream_chunk_sectors
            .map_or(DEFAULT_CHUNK_BYTES, |sectors| {
                (sectors.max(1) as usize) * SECTOR_SIZE
            });
        let stem = strip_ext(clip_name, ".m2ts");
        let relative = format!("STREAM/{stem}.m2ts");
        let primary = format!("BDMV/{relative}");
        let mut volume = self.lock_volume();
        for path in [&primary, &relative] {
            let mut received_chunk = false;
            let result = volume.visit_file_chunks(
                path,
                read_chunk_bytes,
                AACS_UNIT_BYTES,
                |error| map_udf_error(path.clone(), error),
                &mut *on_reread,
                |bytes, done, total| {
                    received_chunk = true;
                    on_chunk(bytes, done, total)
                },
            );
            if received_chunk || !matches!(result, Err(PipelineError::MissingResource(_))) {
                return result;
            }
        }
        Err(PipelineError::MissingResource(relative))
    }

    fn lock_volume(&self) -> MutexGuard<'_, UdfVolume<R>> {
        self.volume.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn read_bdmv_resource(
        &self,
        folder: &str,
        name: &str,
        ext: &str,
    ) -> Result<Vec<u8>, PipelineError> {
        let stem = strip_ext(name, ext);
        let rel_path = format!("{folder}/{stem}{ext}");
        let bdmv_path = format!("BDMV/{rel_path}");

        let mut vol = self.lock_volume();
        match vol.read_file(&bdmv_path) {
            Ok(bytes) => Ok(bytes),
            Err(UdfError::FileNotFound(_)) => vol
                .read_file(&rel_path)
                .map_err(|err| map_udf_error(rel_path, err)),
            Err(err) => Err(map_udf_error(bdmv_path, err)),
        }
    }
}

impl<R: SectorReader> BdmvSource for UdfBdmvSource<R> {
    fn read_mpls(&self, playlist_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.read_bdmv_resource("PLAYLIST", playlist_name, ".mpls")
    }

    fn read_clpi(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.read_bdmv_resource("CLIPINF", clip_name, ".clpi")
    }

    fn read_m2ts(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.read_bdmv_resource("STREAM", clip_name, ".m2ts")
    }

    fn stream_m2ts(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        self.stream_m2ts_with_reread(
            clip_name,
            on_chunk,
            &mut |error, attempt, _, _| match error {
                PipelineError::Io { source, .. }
                    if source.kind() == std::io::ErrorKind::InvalidData =>
                {
                    let Some(delay) = BAD_DATA_REREAD_DELAYS.get(attempt).copied() else {
                        return Ok(ChunkRereadAction::Stop);
                    };
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    Ok(ChunkRereadAction::Retry { seek_away: None })
                }
                _ => Ok(ChunkRereadAction::Stop),
            },
        )
    }
}

/// Waits before each fresh read of a clip chunk whose bytes the consumer rejected.
///
/// A consumer asks for a fresh read by failing the chunk with an I/O error of kind
/// [`std::io::ErrorKind::InvalidData`].
pub const BAD_DATA_REREAD_DELAYS: [std::time::Duration; 4] = [
    std::time::Duration::ZERO,
    std::time::Duration::from_millis(250),
    std::time::Duration::from_secs(1),
    std::time::Duration::from_secs(3),
];

fn map_udf_error(path: String, error: UdfError) -> PipelineError {
    match error {
        UdfError::FileNotFound(_) => PipelineError::MissingResource(path),
        UdfError::Transport {
            source:
                RecoveryError::Transport {
                    error: TransportError::Cancelled,
                    ..
                },
            ..
        } => PipelineError::Cancelled,
        other => PipelineError::Io {
            path,
            source: std::io::Error::other(other),
        },
    }
}

fn has_bd_plus_entry(entries: &[UdfDirEntry]) -> bool {
    entries.iter().any(|entry| {
        entry.name.eq_ignore_ascii_case("BDSVM") || entry.name.eq_ignore_ascii_case("BDPLUS")
    })
}

fn stat_aacs_file<R: SectorReader>(
    vol: &mut UdfVolume<R>,
    name: &str,
) -> Result<Option<(String, UdfFileMeta)>, UdfError> {
    for path in [format!("AACS/{name}"), format!("AACS/DUPLICATE/{name}")] {
        match vol.stat(&path) {
            Ok(meta) if !meta.is_dir => return Ok(Some((path, meta))),
            Ok(_) => return Err(UdfError::IsADirectory(path)),
            Err(UdfError::FileNotFound(_) | UdfError::NotADirectory(_)) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(None)
}

fn list_bdmv_subdir<R: SectorReader>(
    vol: &mut UdfVolume<R>,
    subdir: &str,
) -> Result<(String, Vec<UdfDirEntry>), UdfError> {
    let bdmv_dir = format!("BDMV/{subdir}");
    match vol.list_dir(&bdmv_dir) {
        Ok(entries) => Ok((bdmv_dir, entries)),
        Err(UdfError::FileNotFound(_)) => {
            let entries = vol.list_dir(subdir)?;
            Ok((subdir.to_owned(), entries))
        }
        Err(err) => Err(err),
    }
}

fn has_ascii_ext(name: &str, ext: &str) -> bool {
    name.len() > ext.len() && name[name.len() - ext.len()..].eq_ignore_ascii_case(ext)
}

fn strip_ext(name: &str, ext: &str) -> String {
    let trimmed = name.trim();
    if trimmed.len() >= ext.len() && trimmed[trimmed.len() - ext.len()..].eq_ignore_ascii_case(ext)
    {
        trimmed[..trimmed.len() - ext.len()].to_owned()
    } else {
        trimmed.to_owned()
    }
}
