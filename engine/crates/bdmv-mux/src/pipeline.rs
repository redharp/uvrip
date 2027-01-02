//! End-to-end unencrypted multi-`PlayItem` BDMV-to-Matroska pipeline tying
//! together `mpls`, `clpi` (`EP_map` seek), `ts`, `dv_stdl`, `truehd`, `dts`,
//! `lpcm`, `pgs`, and `mkv`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

use crate::clpi::{parse_clpi, ClpiError};
use crate::dts::{DtsAccessUnit, DtsAssembler, DtsError};
use crate::dv_stdl::{DvP7Config, DvStdlError, DvStdlInterleaver, NalFraming};
use crate::eac3::{eac3_track_config, Eac3AccessUnit, Eac3Assembler, Eac3Error};
use crate::ebml::{
    AudioSettings, ChapterAtom, EditionEntry, MatroskaTag, TrackEntryConfig, TrackType,
    VideoSettings,
};
use crate::lpcm::{convert_bd_lpcm_packet, LpcmError, MATROSKA_CODEC_ID_PCM_LIT};
use crate::mkv::{MatroskaMuxer, MkvError, MuxFinishReport, MuxerConfig};
use crate::mpls::{
    parse_mpls, ticks_45khz_to_ns, MplsError, MplsPlaylist, StnStream, PID_DV_EL,
    SUB_PATH_TYPE_DV_EL,
};
use crate::pgs::{pgs_track_config, ForcedPgsSplitter, PgsError};
use crate::spool::{Payload, PayloadStore};
use crate::truehd::{
    ac3_core_track_config, parse_ac3_header, truehd_track_config, TrueHdError, TrueHdSeamProcessor,
};
use crate::ts::{
    pts_45khz_to_90khz, pts_90khz_to_ns, pts_diff_90khz, BdavDemuxer, PesPacket, TsError,
    BDAV_PACKET_SIZE, MAX_PES_BYTES,
};
use crate::video::{
    find_first_annex_b_start_code, length_prefixed_sample, split_boundary_start_code_zeros,
    ParameterSets, VideoCodec,
};

/// BDMV coding type: MPEG-2 video.
pub const CODING_MPEG2: u8 = 0x02;
/// BDMV coding type: HEVC / H.265 video.
pub const CODING_HEVC: u8 = 0x24;
/// BDMV coding type: AVC / H.264 video.
pub const CODING_AVC: u8 = 0x1B;
/// BDMV coding type: Blu-ray LPCM audio.
pub const CODING_LPCM: u8 = 0x80;
/// BDMV coding type: Dolby Digital (AC-3) audio.
pub const CODING_AC3: u8 = 0x81;
/// BDMV coding type: DTS core audio.
pub const CODING_DTS: u8 = 0x82;
/// BDMV coding type: Dolby `TrueHD` / Atmos audio (with interleaved AC-3 core).
pub const CODING_TRUEHD: u8 = 0x83;
/// BDMV coding type: Dolby Digital Plus (E-AC-3) primary audio.
pub const CODING_EAC3: u8 = 0x84;
/// BDMV coding type: DTS-HD High Resolution Audio.
pub const CODING_DTS_HD_HR: u8 = 0x85;
/// BDMV coding type: DTS-HD Master Audio / DTS:X.
pub const CODING_DTS_HD_MA: u8 = 0x86;
/// BDMV coding type: Presentation Graphics Stream (PGS) subtitles.
pub const CODING_PGS: u8 = 0x90;
/// BDMV coding type: Dolby Digital Plus (E-AC-3) secondary audio.
pub const CODING_EAC3_SECONDARY: u8 = 0xA1;

/// Errors returned by [`mux_bdmv_playlist`].
#[derive(Debug, Error)]
pub enum PipelineError {
    #[error("missing BDMV resource: {0}")]
    MissingResource(String),
    #[error("I/O error reading {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("MPLS parse error: {0}")]
    Mpls(#[from] MplsError),
    #[error("CLPI parse error: {0}")]
    Clpi(#[from] ClpiError),
    #[error("BDAV demux error: {0}")]
    Ts(#[from] TsError),
    #[error("Dolby Vision STDL error: {0}")]
    DvStdl(#[from] DvStdlError),
    #[error("TrueHD seam error: {0}")]
    TrueHd(#[from] TrueHdError),
    #[error("E-AC-3 error: {0}")]
    Eac3(#[from] Eac3Error),
    #[error("DTS-HD error: {0}")]
    Dts(#[from] DtsError),
    #[error("LPCM error: {0}")]
    Lpcm(#[from] LpcmError),
    #[error("PGS error: {0}")]
    Pgs(#[from] PgsError),
    #[error("Matroska muxer error: {0}")]
    Mkv(#[from] MkvError),
    #[error("playlist has no play items")]
    EmptyPlaylist,
    #[error("no supported elementary tracks found in playlist")]
    NoTracks,
    #[error("invalid video on PID {pid:#06x}: {reason}")]
    Video { pid: u16, reason: String },
    #[error("invalid AC-3 syncframe on PID {pid:#06x}")]
    Ac3 { pid: u16 },
    #[error(
        "selected stream on PID {pid:#06x} uses unsupported Blu-ray coding type {coding_type:#04x}"
    )]
    UnsupportedStream { pid: u16, coding_type: u8 },
    #[error("no elementary samples found for selected stream on PID {pid:#06x}")]
    MissingStream { pid: u16 },
    #[error("mux cancelled")]
    Cancelled,
    #[error("temporary mux data I/O error for {path}: {source}")]
    Spool {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("audio extraction error: {0}")]
    AudioExtract(String),
}

/// Receives whole BDAV packets and clip byte progress.
pub type ClipChunkSink<'a> = dyn FnMut(&[u8], u64, u64) -> Result<(), PipelineError> + 'a;

/// Abstract read-only source of unencrypted BDMV playlists, clip infos, and `.m2ts` clips.
pub trait BdmvSource {
    /// Reads `BDMV/PLAYLIST/<playlist_name>.mpls` (accepting names with or without `.mpls`).
    fn read_mpls(&self, playlist_name: &str) -> Result<Vec<u8>, PipelineError>;
    /// Reads `BDMV/CLIPINF/<clip_name>.clpi` (accepting names with or without `.clpi`).
    fn read_clpi(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError>;
    /// Reads `BDMV/STREAM/<clip_name>.m2ts` (accepting names with or without `.m2ts`).
    fn read_m2ts(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError>;
    /// Reads a clip and reports bytes transferred when the source supports it.
    fn read_m2ts_with_progress(
        &self,
        clip_name: &str,
        _on_progress: &mut dyn FnMut(u64, u64) -> Result<(), PipelineError>,
    ) -> Result<Vec<u8>, PipelineError> {
        self.read_m2ts(clip_name)
    }

    /// Visits a stream clip in transport-packet-aligned chunks. The callback
    /// receives the chunk, cumulative bytes read, and clip size. Sources should
    /// override this method for bounded reads on feature-length clips.
    fn stream_m2ts(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        let bytes = self.read_m2ts(clip_name)?;
        let total = bytes.len() as u64;
        for (index, chunk) in bytes.chunks(STREAM_READ_BYTES).enumerate() {
            on_chunk(
                chunk,
                (index * STREAM_READ_BYTES + chunk.len()) as u64,
                total,
            )?;
        }
        Ok(())
    }
}

// 128 Blu-ray transport units (32 x 192 byte packets) per read.
const STREAM_READ_BYTES: usize = 128 * 32 * BDAV_PACKET_SIZE;

/// In-memory [`BdmvSource`] backed by `BTreeMap`s (ideal for unit tests and synthetic discs).
#[derive(Debug, Clone, Default)]
pub struct MemoryBdmvSource {
    pub playlists: BTreeMap<String, Vec<u8>>,
    pub clips: BTreeMap<String, Vec<u8>>,
    pub streams: BTreeMap<String, Vec<u8>>,
}

impl MemoryBdmvSource {
    /// Inserts an MPLS playlist under its canonical base name (e.g. `"00001"`).
    pub fn insert_mpls(&mut self, name: &str, bytes: Vec<u8>) {
        self.playlists.insert(strip_ext(name, ".mpls"), bytes);
    }

    /// Inserts a CLPI clip info under its canonical base name (e.g. `"00001"`).
    pub fn insert_clpi(&mut self, name: &str, bytes: Vec<u8>) {
        self.clips.insert(strip_ext(name, ".clpi"), bytes);
    }

    /// Inserts an `.m2ts` stream clip under its canonical base name (e.g. `"00001"`).
    pub fn insert_m2ts(&mut self, name: &str, bytes: Vec<u8>) {
        self.streams.insert(strip_ext(name, ".m2ts"), bytes);
    }
}

impl BdmvSource for MemoryBdmvSource {
    fn read_mpls(&self, playlist_name: &str) -> Result<Vec<u8>, PipelineError> {
        let key = strip_ext(playlist_name, ".mpls");
        self.playlists
            .get(&key)
            .cloned()
            .ok_or_else(|| PipelineError::MissingResource(format!("PLAYLIST/{key}.mpls")))
    }

    fn read_clpi(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        let key = strip_ext(clip_name, ".clpi");
        self.clips
            .get(&key)
            .cloned()
            .ok_or_else(|| PipelineError::MissingResource(format!("CLIPINF/{key}.clpi")))
    }

    fn read_m2ts(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        let key = strip_ext(clip_name, ".m2ts");
        self.streams
            .get(&key)
            .cloned()
            .ok_or_else(|| PipelineError::MissingResource(format!("STREAM/{key}.m2ts")))
    }

    fn stream_m2ts(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        let key = strip_ext(clip_name, ".m2ts");
        let bytes = self
            .streams
            .get(&key)
            .ok_or_else(|| PipelineError::MissingResource(format!("STREAM/{key}.m2ts")))?;
        for (index, chunk) in bytes.chunks(STREAM_READ_BYTES).enumerate() {
            on_chunk(
                chunk,
                (index * STREAM_READ_BYTES + chunk.len()) as u64,
                bytes.len() as u64,
            )?;
        }
        Ok(())
    }
}

// Upper bound on directory entries inspected during a case-insensitive BDMV
// fallback scan so pathological directories cannot stall lookup.
const MAX_CASE_INSENSITIVE_SCAN_ENTRIES: usize = 16_384;

#[derive(Clone, Copy)]
enum FallbackEntryKind {
    Dir,
    File,
}

fn is_single_normal_component(name: &str) -> bool {
    if name.is_empty() || name.contains(['/', '\\', '\0']) {
        return false;
    }
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    )
}

fn find_child_case_insensitive(
    parent: &Path,
    target_ascii: &str,
    kind: FallbackEntryKind,
) -> Option<PathBuf> {
    let entries = fs::read_dir(parent).ok()?;
    let mut best: Option<(String, PathBuf)> = None;
    for entry in entries.take(MAX_CASE_INSENSITIVE_SCAN_ENTRIES) {
        let Ok(entry) = entry else {
            continue;
        };
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !name.eq_ignore_ascii_case(target_ascii) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let kind_matches = match kind {
            FallbackEntryKind::Dir => file_type.is_dir(),
            FallbackEntryKind::File => file_type.is_file(),
        };
        if !kind_matches {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(best_name, _)| name < best_name.as_str())
        {
            best = Some((name.to_owned(), entry.path()));
        }
    }
    best.map(|(_, path)| path)
}

/// Filesystem [`BdmvSource`] reading from an unencrypted `BDMV/` directory tree.
#[derive(Debug, Clone)]
pub struct DirBdmvSource {
    bdmv_root: PathBuf,
}

impl DirBdmvSource {
    /// Opens a `BDMV/` directory (or disc root containing a `BDMV/` subdirectory).
    #[must_use]
    pub fn new(root: &Path) -> Self {
        let candidate = root.join("BDMV");
        let bdmv_root = if fs::symlink_metadata(&candidate)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
        {
            candidate
        } else if let Some(found) =
            find_child_case_insensitive(root, "BDMV", FallbackEntryKind::Dir)
        {
            found
        } else {
            root.to_path_buf()
        };
        Self { bdmv_root }
    }

    fn resolve_fallback_in_missing_folder(&self, folder: &str, filename: &str) -> Option<PathBuf> {
        let folder_path =
            find_child_case_insensitive(&self.bdmv_root, folder, FallbackEntryKind::Dir)?;
        let direct = folder_path.join(filename);
        match fs::symlink_metadata(&direct) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                return Some(direct);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Ok(_) | Err(_) => return None,
        }
        find_child_case_insensitive(&folder_path, filename, FallbackEntryKind::File)
    }

    fn open_rel(
        &self,
        folder: &str,
        stem: &str,
        ext: &str,
    ) -> Result<(File, PathBuf), PipelineError> {
        let filename = format!("{stem}{ext}");
        if !is_single_normal_component(stem) || !is_single_normal_component(&filename) {
            return Err(PipelineError::Io {
                path: format!("{folder}/{filename}"),
                source: io::Error::new(io::ErrorKind::InvalidInput, "invalid BDMV resource name"),
            });
        }
        let exact_folder = self.bdmv_root.join(folder);
        let exact = exact_folder.join(&filename);
        let (resolved, fallback_err) = match fs::symlink_metadata(&exact_folder) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {
                match fs::symlink_metadata(&exact) {
                    Ok(file_meta)
                        if !file_meta.file_type().is_symlink()
                            && file_meta.file_type().is_file() =>
                    {
                        let file = File::open(&exact).map_err(|source| PipelineError::Io {
                            path: exact.display().to_string(),
                            source,
                        })?;
                        return Ok((file, exact));
                    }
                    Ok(_) => {
                        return Err(PipelineError::Io {
                            path: exact.display().to_string(),
                            source: io::Error::new(
                                io::ErrorKind::NotFound,
                                "BDMV resource must be a non-symlink regular file",
                            ),
                        });
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => (
                        find_child_case_insensitive(
                            &exact_folder,
                            &filename,
                            FallbackEntryKind::File,
                        ),
                        err,
                    ),
                    Err(source) => {
                        return Err(PipelineError::Io {
                            path: exact.display().to_string(),
                            source,
                        });
                    }
                }
            }
            Ok(_) => {
                return Err(PipelineError::Io {
                    path: exact.display().to_string(),
                    source: io::Error::new(
                        io::ErrorKind::NotFound,
                        "BDMV folder must be a non-symlink directory",
                    ),
                });
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => (
                self.resolve_fallback_in_missing_folder(folder, &filename),
                err,
            ),
            Err(source) => {
                return Err(PipelineError::Io {
                    path: exact.display().to_string(),
                    source,
                });
            }
        };

        let Some(resolved) = resolved else {
            return Err(PipelineError::Io {
                path: exact.display().to_string(),
                source: fallback_err,
            });
        };
        let meta = fs::symlink_metadata(&resolved).map_err(|source| PipelineError::Io {
            path: resolved.display().to_string(),
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PipelineError::Io {
                path: exact.display().to_string(),
                source: fallback_err,
            });
        }
        let file = File::open(&resolved).map_err(|source| PipelineError::Io {
            path: resolved.display().to_string(),
            source,
        })?;
        Ok((file, resolved))
    }

    fn read_rel(&self, folder: &str, stem: &str, ext: &str) -> Result<Vec<u8>, PipelineError> {
        let (mut file, path) = self.open_rel(folder, stem, ext)?;
        let mut bytes = file
            .metadata()
            .ok()
            .and_then(|meta| usize::try_from(meta.len()).ok())
            .map_or_else(Vec::new, Vec::with_capacity);
        file.read_to_end(&mut bytes)
            .map_err(|source| PipelineError::Io {
                path: path.display().to_string(),
                source,
            })?;
        Ok(bytes)
    }
}

impl BdmvSource for DirBdmvSource {
    fn read_mpls(&self, playlist_name: &str) -> Result<Vec<u8>, PipelineError> {
        let stem = strip_ext(playlist_name, ".mpls");
        self.read_rel("PLAYLIST", &stem, ".mpls")
    }

    fn read_clpi(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        let stem = strip_ext(clip_name, ".clpi");
        self.read_rel("CLIPINF", &stem, ".clpi")
    }

    fn read_m2ts(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        let stem = strip_ext(clip_name, ".m2ts");
        self.read_rel("STREAM", &stem, ".m2ts")
    }

    fn stream_m2ts(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        let stem = strip_ext(clip_name, ".m2ts");
        let (mut file, path) = self.open_rel("STREAM", &stem, ".m2ts")?;
        let fail = |source| PipelineError::Io {
            path: path.display().to_string(),
            source,
        };
        let total = file.metadata().map_err(fail)?.len();
        let mut buffer = vec![0; STREAM_READ_BYTES];
        let mut done = 0;
        while done < total {
            let size = (total - done).min(STREAM_READ_BYTES as u64) as usize;
            file.read_exact(&mut buffer[..size]).map_err(fail)?;
            done += size as u64;
            on_chunk(&buffer[..size], done, total)?;
        }
        Ok(())
    }
}

pub(crate) fn strip_ext(name: &str, ext: &str) -> String {
    let trimmed = name.trim();
    if trimmed.len() >= ext.len() && trimmed[trimmed.len() - ext.len()..].eq_ignore_ascii_case(ext)
    {
        trimmed[..trimmed.len() - ext.len()].to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Configuration for [`mux_bdmv_playlist`].
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct MuxPipelineOptions {
    /// Split interleaved `0x0B77` AC-3 core frames out of `TrueHD` PIDs into a companion `A_AC3` track.
    pub split_truehd_ac3_core: bool,
    /// Emit provisional trailing `FlagForced=1` PGS tracks and prune empty ones in-place via `Void`.
    pub split_forced_pgs: bool,
    /// Interleave Dolby Vision EL (`0x1015`) with HEVC BL into a single Profile 7 STDL video track.
    pub interleave_dv_stdl: bool,
    /// Holdback AU window used by [`TrueHdSeamProcessor`] for seamless-branching overlap pruning.
    pub truehd_seam_holdback_aus: usize,
    /// Default video pixel width when not derived from SPS.
    pub video_pixel_width: u64,
    /// Default video pixel height when not derived from SPS.
    pub video_pixel_height: u64,
    /// Dolby Vision Profile 7 configuration (`dvcC` + `hvcE`).
    pub dv_config: DvP7Config,
    /// Optional HEVC `hvcC` to use when the clip lacks in-band parameter sets.
    pub video_hvcc: Vec<u8>,
    /// Retain the specified MPLS stream PIDs. Dolby Vision EL is kept separately
    /// when required by a selected base layer and interleaving is enabled.
    pub retained_pids: Option<BTreeSet<u16>>,
    /// Include video streams when `true` (default); set `false` for audio-only `.mka` output.
    pub include_video: bool,
    /// Optional Matroska `Info.Title` metadata.
    pub title: Option<String>,
    /// Optional Matroska `Tags` (`0x1254C367`) metadata entries.
    pub tags: Vec<MatroskaTag>,
}

impl Default for MuxPipelineOptions {
    fn default() -> Self {
        Self {
            split_truehd_ac3_core: true,
            split_forced_pgs: true,
            interleave_dv_stdl: true,
            truehd_seam_holdback_aus: 2,
            video_pixel_width: 3840,
            video_pixel_height: 2160,
            dv_config: DvP7Config::default(),
            video_hvcc: Vec::new(),
            retained_pids: None,
            include_video: true,
            title: None,
            tags: Vec::new(),
        }
    }
}

/// End-to-end statistics returned by [`mux_bdmv_playlist`].
#[derive(Debug)]
pub struct PipelineSummary<W> {
    pub finish: MuxFinishReport<W>,
    pub play_items_muxed: usize,
    pub ep_map_seeks_used: usize,
    pub dv_frames_interleaved: usize,
    pub video_frames_written: usize,
    pub truehd_aus_written: usize,
    pub truehd_pruned_overlap_aus: usize,
    pub ac3_core_frames_written: usize,
    pub dts_aus_written: usize,
    pub lpcm_packets_written: usize,
    pub pgs_full_packets_written: usize,
    pub pgs_forced_packets_written: usize,
    pub chapters_written: usize,
}

/// Samples are written once every continuous (audio/video) track has advanced
/// past them, or once they trail the newest buffered sample by this much, so
/// a track that ends early or stalls cannot hold the others back.
const INTERLEAVE_WINDOW_NS: i128 = 4_000_000_000;
/// Hard cap on buffered sample bytes before the oldest samples are written
/// regardless of the interleave watermark.
const MAX_BUFFERED_BYTES: usize = 128 * 1024 * 1024;
/// Base-layer frames held while waiting for their in-mux Dolby Vision EL frame.
const DV_EL_WAIT_FRAMES: usize = 32;
/// Unmatched in-mux Dolby Vision EL frames retained for later base-layer frames.
const DV_EL_PENDING_CAP: usize = 256;
const OUTPUT_BUFFER_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
struct QueuedPacket {
    key: i128,
    seq: u64,
    timestamp_ns: u64,
    track_number: u64,
    keyframe: bool,
    data: Vec<u8>,
}

impl PartialEq for QueuedPacket {
    fn eq(&self, other: &Self) -> bool {
        (self.key, self.seq) == (other.key, other.seq)
    }
}

impl Eq for QueuedPacket {}

impl PartialOrd for QueuedPacket {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for QueuedPacket {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.key, self.seq).cmp(&(other.key, other.seq))
    }
}

/// Bounded decode-order interleaver between the per-codec processors and the
/// Matroska writer. Memory is bounded by [`INTERLEAVE_WINDOW_NS`] of media and
/// [`MAX_BUFFERED_BYTES`], independent of title length.
#[derive(Debug, Default)]
struct Interleaver {
    heap: BinaryHeap<Reverse<QueuedPacket>>,
    bytes: usize,
    continuous: BTreeSet<u64>,
    last_key: BTreeMap<u64, i128>,
    newest_key: Option<i128>,
    next_seq: u64,
    window_ns: i128,
    max_bytes: usize,
}

impl Interleaver {
    fn new(continuous: BTreeSet<u64>) -> Self {
        Self::with_limits(continuous, INTERLEAVE_WINDOW_NS, MAX_BUFFERED_BYTES)
    }

    fn with_limits(continuous: BTreeSet<u64>, window_ns: i128, max_bytes: usize) -> Self {
        Self {
            continuous,
            window_ns,
            max_bytes,
            ..Self::default()
        }
    }

    fn push(
        &mut self,
        track_number: u64,
        timestamp_ns: u64,
        decode_ns: Option<i128>,
        keyframe: bool,
        data: Vec<u8>,
    ) {
        let key = decode_ns.unwrap_or(i128::from(timestamp_ns));
        if self.continuous.contains(&track_number) {
            let last = self.last_key.entry(track_number).or_insert(key);
            *last = (*last).max(key);
        }
        self.newest_key = Some(self.newest_key.map_or(key, |newest| newest.max(key)));
        self.bytes += data.len();
        self.heap.push(Reverse(QueuedPacket {
            key,
            seq: self.next_seq,
            timestamp_ns,
            track_number,
            keyframe,
            data,
        }));
        self.next_seq += 1;
    }

    fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    fn span_ns(&self) -> i128 {
        match (self.heap.peek(), self.newest_key) {
            (Some(Reverse(oldest)), Some(newest)) => newest - oldest.key,
            _ => 0,
        }
    }

    fn over_budget(&self) -> bool {
        self.span_ns() > self.window_ns || self.bytes > self.max_bytes
    }

    /// Pops the oldest sample once no continuous track can still deliver an
    /// earlier one, or once the buffer exceeds its window/byte budget.
    fn pop_ready(&mut self) -> Option<QueuedPacket> {
        let Reverse(oldest) = self.heap.peek()?;
        // A continuous track that has not delivered anything yet holds the
        // watermark back until the window/byte budget forces a write.
        let watermark = if self.last_key.len() == self.continuous.len() {
            self.last_key.values().min().copied()
        } else {
            None
        };
        if watermark.is_some_and(|mark| oldest.key <= mark) || self.over_budget() {
            self.pop_any()
        } else {
            None
        }
    }

    fn pop_any(&mut self) -> Option<QueuedPacket> {
        let Reverse(packet) = self.heap.pop()?;
        self.bytes -= packet.data.len();
        Some(packet)
    }
}

#[derive(Debug, Clone)]
enum PidTrackPlan {
    Video {
        track_number: u64,
        codec: VideoCodec,
        has_dv_el: bool,
    },
    TrueHd {
        track_number: u64,
        ac3_core_track: Option<u64>,
    },
    Dts {
        track_number: u64,
    },
    Lpcm {
        track_number: u64,
    },
    Ac3 {
        track_number: u64,
    },
    Eac3 {
        track_number: u64,
    },
    Pgs {
        full_track: u64,
        forced_track: Option<u64>,
    },
}

/// Demuxes an unencrypted multi-`PlayItem` BDMV playlist and muxes it into a
/// single-pass verified Matroska stream over `writer`.
pub fn mux_bdmv_playlist<S: BdmvSource, W: Write + Seek>(
    source: &S,
    playlist_name: &str,
    writer: W,
    options: &MuxPipelineOptions,
) -> Result<PipelineSummary<W>, PipelineError> {
    mux_bdmv_playlist_with_progress(source, playlist_name, writer, options, |_, _| Ok(()))
}

/// Muxes a playlist with progress and cancellation checkpoints. The callback
/// receives completed and total work units, with a fixed total for the job.
pub fn mux_bdmv_playlist_with_progress<S: BdmvSource, W: Write + Seek>(
    source: &S,
    playlist_name: &str,
    writer: W,
    options: &MuxPipelineOptions,
    on_progress: impl FnMut(u64, u64) -> Result<(), PipelineError>,
) -> Result<PipelineSummary<W>, PipelineError> {
    mux_playlist(source, playlist_name, writer, options, None, on_progress)
}

/// Muxes with bounded memory, staging only an out-of-mux Dolby Vision
/// enhancement layer (`SubPath` type 10) in `scratch_dir`; it needs free space
/// for that EL clip's elementary stream. Main-path streams are never spooled.
/// Temporary files are removed when the operation exits.
pub fn mux_bdmv_playlist_with_scratch<S: BdmvSource, W: Write + Seek>(
    source: &S,
    playlist_name: &str,
    writer: W,
    options: &MuxPipelineOptions,
    scratch_dir: &Path,
    on_progress: impl FnMut(u64, u64) -> Result<(), PipelineError>,
) -> Result<PipelineSummary<W>, PipelineError> {
    mux_playlist(
        source,
        playlist_name,
        writer,
        options,
        Some(scratch_dir),
        on_progress,
    )
}

#[allow(clippy::too_many_lines)]
fn mux_playlist<S: BdmvSource, W: Write + Seek>(
    source: &S,
    playlist_name: &str,
    writer: W,
    options: &MuxPipelineOptions,
    scratch_dir: Option<&Path>,
    mut on_progress: impl FnMut(u64, u64) -> Result<(), PipelineError>,
) -> Result<PipelineSummary<W>, PipelineError> {
    const TOTAL: u64 = 10_000;
    // Demuxing and muxing run in one pass, so clip bytes read drive progress.
    const DEMUX_END: u64 = TOTAL - 10;
    on_progress(0, TOTAL)?;
    let mpls_bytes = source.read_mpls(playlist_name)?;
    let playlist = parse_mpls(&mpls_bytes)?;
    if playlist.play_items.is_empty() {
        return Err(PipelineError::EmptyPlaylist);
    }

    let (mut ordered_streams, has_in_mux_dv_el) = collect_playlist_streams(&playlist);
    if !options.include_video {
        ordered_streams.retain(|stream| !is_video_stream(stream));
    }
    if let Some(pids) = &options.retained_pids {
        ordered_streams.retain(|stream| pids.contains(&stream.pid));
    }
    let has_dv_subpath = options.include_video
        && playlist
            .sub_paths
            .iter()
            .any(|sp| sp.sub_path_type == SUB_PATH_TYPE_DV_EL);
    let has_dv_el = options.include_video
        && options.interleave_dv_stdl
        && ordered_streams
            .iter()
            .any(|s| s.pid != PID_DV_EL && s.coding_type == CODING_HEVC)
        && (has_dv_subpath || has_in_mux_dv_el);
    let dv_base_pid = playlist
        .play_items
        .iter()
        .flat_map(|item| &item.stn.primary_video)
        .find(|stream| {
            options.include_video
                && stream.coding_type == CODING_HEVC
                && stream.pid != PID_DV_EL
                && options
                    .retained_pids
                    .as_ref()
                    .is_none_or(|pids| pids.contains(&stream.pid))
        })
        .map(|stream| stream.pid)
        .filter(|_| has_dv_el);
    let required_pids: BTreeSet<_> = playlist
        .play_items
        .iter()
        .flat_map(|item| {
            let video = if options.include_video {
                item.stn.primary_video.as_slice()
            } else {
                &[]
            };
            video.iter().chain(&item.stn.primary_audio)
        })
        .filter(|stream| {
            stream.pid != PID_DV_EL
                && (options.include_video || !is_video_stream(stream))
                && options
                    .retained_pids
                    .as_ref()
                    .is_none_or(|pids| pids.contains(&stream.pid))
        })
        .map(|stream| stream.pid)
        .collect();

    // Build Matroska TrackEntryConfig list (non-provisional tracks first,
    // provisional forced PGS tracks trailing so in-place Void pruning is clean).
    let mut regular_tracks: Vec<TrackEntryConfig> = Vec::new();
    let mut provisional_tracks: Vec<TrackEntryConfig> = Vec::new();
    let mut pid_plans: HashMap<u16, PidTrackPlan> = HashMap::new();
    let mut next_track_num = 1u64;

    // First pass: assign track numbers for regular tracks; defer provisional forced PGS numbers.
    let mut pending_pgs_forced: Vec<(u16, String)> = Vec::new();
    for stream in &ordered_streams {
        if stream.pid == PID_DV_EL {
            continue;
        }
        let lang = bdmv_lang_to_bcp47(stream.language_str());
        match stream.coding_type {
            CODING_HEVC => {
                let tn = next_track_num;
                next_track_num += 1;
                let mut cfg = TrackEntryConfig::new(tn, TrackType::Video, "V_MPEGH/ISO/HEVC");
                cfg.codec_private = Some(options.video_hvcc.clone());
                cfg.default_duration_ns = video_frame_duration_ns(stream.format_byte);
                cfg.video = Some(VideoSettings {
                    pixel_width: options.video_pixel_width,
                    pixel_height: options.video_pixel_height,
                    display_width: Some(options.video_pixel_width),
                    display_height: Some(options.video_pixel_height),
                });
                regular_tracks.push(cfg);
                pid_plans.insert(
                    stream.pid,
                    PidTrackPlan::Video {
                        track_number: tn,
                        codec: VideoCodec::Hevc,
                        has_dv_el: dv_base_pid == Some(stream.pid),
                    },
                );
            }
            CODING_MPEG2 => {
                let tn = next_track_num;
                next_track_num += 1;
                let mut cfg = TrackEntryConfig::new(tn, TrackType::Video, "V_MPEG2");
                cfg.default_duration_ns = video_frame_duration_ns(stream.format_byte);
                cfg.video = Some(VideoSettings {
                    pixel_width: options.video_pixel_width,
                    pixel_height: options.video_pixel_height,
                    display_width: Some(options.video_pixel_width),
                    display_height: Some(options.video_pixel_height),
                });
                regular_tracks.push(cfg);
                pid_plans.insert(
                    stream.pid,
                    PidTrackPlan::Video {
                        track_number: tn,
                        codec: VideoCodec::Mpeg2,
                        has_dv_el: false,
                    },
                );
            }
            CODING_AVC => {
                let tn = next_track_num;
                next_track_num += 1;
                let mut cfg = TrackEntryConfig::new(tn, TrackType::Video, "V_MPEG4/ISO/AVC");
                cfg.default_duration_ns = video_frame_duration_ns(stream.format_byte);
                cfg.video = Some(VideoSettings {
                    pixel_width: options.video_pixel_width,
                    pixel_height: options.video_pixel_height,
                    display_width: Some(options.video_pixel_width),
                    display_height: Some(options.video_pixel_height),
                });
                regular_tracks.push(cfg);
                pid_plans.insert(
                    stream.pid,
                    PidTrackPlan::Video {
                        track_number: tn,
                        codec: VideoCodec::Avc,
                        has_dv_el: false,
                    },
                );
            }
            CODING_TRUEHD => {
                let thd_tn = next_track_num;
                next_track_num += 1;
                let mut thd_cfg = truehd_track_config(thd_tn, 48_000, 8);
                thd_cfg.language_bcp47 = Some(lang.clone());
                regular_tracks.push(thd_cfg);
                let ac3_tn = if options.split_truehd_ac3_core {
                    let tn = next_track_num;
                    next_track_num += 1;
                    let mut ac3_cfg = ac3_core_track_config(tn, 48_000, 6);
                    ac3_cfg.language_bcp47 = Some(lang);
                    regular_tracks.push(ac3_cfg);
                    Some(tn)
                } else {
                    None
                };
                pid_plans.insert(
                    stream.pid,
                    PidTrackPlan::TrueHd {
                        track_number: thd_tn,
                        ac3_core_track: ac3_tn,
                    },
                );
            }
            CODING_DTS | CODING_DTS_HD_HR | CODING_DTS_HD_MA => {
                let tn = next_track_num;
                next_track_num += 1;
                let mut cfg = TrackEntryConfig::new(tn, TrackType::Audio, "A_DTS");
                cfg.language_bcp47 = Some(lang);
                cfg.audio = Some(AudioSettings::new(48_000.0, 6, None));
                regular_tracks.push(cfg);
                pid_plans.insert(stream.pid, PidTrackPlan::Dts { track_number: tn });
            }
            CODING_LPCM => {
                let tn = next_track_num;
                next_track_num += 1;
                let mut cfg =
                    TrackEntryConfig::new(tn, TrackType::Audio, MATROSKA_CODEC_ID_PCM_LIT);
                cfg.language_bcp47 = Some(lang);
                cfg.flag_lacing = Some(false);
                cfg.audio = Some(AudioSettings::new(48_000.0, 6, Some(16)));
                regular_tracks.push(cfg);
                pid_plans.insert(stream.pid, PidTrackPlan::Lpcm { track_number: tn });
            }
            CODING_AC3 => {
                let tn = next_track_num;
                next_track_num += 1;
                let mut ac3_cfg = ac3_core_track_config(tn, 48_000, 6);
                ac3_cfg.language_bcp47 = Some(lang);
                regular_tracks.push(ac3_cfg);
                pid_plans.insert(stream.pid, PidTrackPlan::Ac3 { track_number: tn });
            }
            CODING_EAC3 | CODING_EAC3_SECONDARY => {
                let tn = next_track_num;
                next_track_num += 1;
                let mut eac3_cfg = eac3_track_config(tn, 48_000, 6);
                eac3_cfg.language_bcp47 = Some(lang);
                regular_tracks.push(eac3_cfg);
                pid_plans.insert(stream.pid, PidTrackPlan::Eac3 { track_number: tn });
            }
            CODING_PGS => {
                let full_tn = next_track_num;
                next_track_num += 1;
                regular_tracks.push(pgs_track_config(full_tn, Some(lang.as_str()), false, false));
                pid_plans.insert(
                    stream.pid,
                    PidTrackPlan::Pgs {
                        full_track: full_tn,
                        forced_track: None,
                    },
                );
                if options.split_forced_pgs {
                    pending_pgs_forced.push((stream.pid, lang));
                }
            }
            _ if required_pids.contains(&stream.pid) => {
                return Err(PipelineError::UnsupportedStream {
                    pid: stream.pid,
                    coding_type: stream.coding_type,
                });
            }
            _ => {}
        }
    }

    for (pid, lang) in pending_pgs_forced {
        let forced_tn = next_track_num;
        next_track_num += 1;
        provisional_tracks.push(pgs_track_config(forced_tn, Some(lang.as_str()), true, true));
        if let Some(PidTrackPlan::Pgs { forced_track, .. }) = pid_plans.get_mut(&pid) {
            *forced_track = Some(forced_tn);
        }
    }

    if regular_tracks.is_empty() {
        return Err(PipelineError::NoTracks);
    }

    let (el_same_clip_items, el_sub_items): (Vec<_>, Vec<_>) = playlist
        .sub_paths
        .iter()
        .filter(|sp| has_dv_el && sp.sub_path_type == SUB_PATH_TYPE_DV_EL)
        .flat_map(|sp| sp.sub_play_items.iter())
        .partition(|item| playlist.sub_item_arrives_with_play_item(item));
    let clip_count = (playlist.play_items.len() + el_sub_items.len()) as u64;
    let mut next_clip = 0;
    let mut clip_progress = |done, total| {
        let start = DEMUX_END * next_clip / clip_count;
        let end = DEMUX_END * (next_clip + 1) / clip_count;
        on_progress(progress_between(start, end, done, total), TOTAL)?;
        if done == total {
            next_clip += 1;
        }
        Ok(())
    };

    // A Dolby Vision EL in separate clips cannot be read in lockstep with the
    // base layer, so its frames are staged first.
    // This is the only data the pipeline spools; main-path streams are muxed
    // as they are demuxed.
    let mut el_store = PayloadStore::new(scratch_dir.filter(|_| !el_sub_items.is_empty()))?;
    let mut el_index = HashMap::new();
    for item in el_sub_items {
        let clip = DemuxClip {
            name: &item.clip_name,
            index: usize::from(item.sync_play_item_id),
            connection: item.connection_condition,
            in_time: item.in_time,
            out_time: item.out_time,
            seek_pid: PID_DV_EL,
        };
        let mut el_assembler = VideoPesAssembler::default();
        let mut record_el = |pkt: PesPacket| -> Result<(), PipelineError> {
            let sync_pts = pkt.pts_90khz.map(|pts| {
                let offset = pts_diff_90khz(pts, pts_45khz_to_90khz(item.in_time));
                pts_45khz_to_90khz(item.sync_start_pts).wrapping_add_signed(offset)
                    & ((1 << 33) - 1)
            });
            el_index.insert((pkt.clip_index, sync_pts), el_store.append(pkt.payload)?);
            Ok(())
        };
        demux_clip(source, clip, &[PID_DV_EL], &mut clip_progress, |pkt| {
            if let Some(ready) = el_assembler.push(VideoCodec::Hevc, pkt) {
                record_el(ready)?;
            }
            Ok(())
        })?;
        if let Some(ready) = el_assembler.flush() {
            record_el(ready)?;
        }
    }
    el_store.finish_writing()?;

    let mut selected_pids: Vec<_> = pid_plans.keys().copied().collect();
    let el_in_mux = has_dv_el && (has_in_mux_dv_el || !el_same_clip_items.is_empty());
    if el_in_mux {
        selected_pids.push(PID_DV_EL);
    }
    let video_tracks: BTreeSet<u64> = pid_plans
        .values()
        .filter_map(|plan| match plan {
            PidTrackPlan::Video { track_number, .. } => Some(*track_number),
            _ => None,
        })
        .collect();
    let continuous: BTreeSet<u64> = pid_plans
        .values()
        .flat_map(|plan| match *plan {
            PidTrackPlan::Video { track_number, .. }
            | PidTrackPlan::Dts { track_number }
            | PidTrackPlan::Lpcm { track_number }
            | PidTrackPlan::Ac3 { track_number }
            | PidTrackPlan::Eac3 { track_number } => vec![track_number],
            PidTrackPlan::TrueHd {
                track_number,
                ac3_core_track,
            } => std::iter::once(track_number)
                .chain(ac3_core_track)
                .collect(),
            PidTrackPlan::Pgs { .. } => Vec::new(),
        })
        .collect();
    let chapters_written = playlist.chapters().len();
    let mut state = MuxState {
        playlist: &playlist,
        play_item_offsets_ns: compute_play_item_offsets_ns(&playlist),
        options,
        pid_plans,
        provisional_tracks,
        required_pids,
        writer: Some(writer),
        muxer: None,
        sink: Sink {
            interleaver: Interleaver::new(continuous.clone()),
            regular_tracks,
            awaiting: continuous,
            video_tracks,
            counters: Counters::default(),
        },
        el: ElState {
            in_mux: el_in_mux,
            pending: HashMap::new(),
            order: VecDeque::new(),
            waiting: VecDeque::new(),
            store: el_store,
            index: el_index,
        },
        truehd_states: HashMap::new(),
        dts_states: HashMap::new(),
        eac3_states: HashMap::new(),
        pgs_states: HashMap::new(),
        video_assemblers: HashMap::new(),
        video_parameters: HashMap::new(),
        el_parameters: ParameterSets::default(),
        last_video_decode_time: HashMap::new(),
        dv_interleaver: DvStdlInterleaver::new(),
    };

    let mut ep_map_seeks_used = 0;
    for (index, item) in playlist.play_items.iter().enumerate() {
        let clip = DemuxClip {
            name: &item.clip_name,
            index,
            connection: item.connection_condition,
            in_time: item.in_time,
            out_time: item.out_time,
            seek_pid: item
                .stn
                .primary_video
                .first()
                .map_or(0x1011, |stream| stream.pid),
        };
        let used_seek = demux_clip(source, clip, &selected_pids, &mut clip_progress, |pkt| {
            state.push_pes(pkt)
        })?;
        state.end_clip()?;
        ep_map_seeks_used += usize::from(used_seek);
    }
    on_progress(DEMUX_END, TOTAL)?;
    let (finish, counters) = state.finish()?;
    on_progress(TOTAL, TOTAL)?;

    Ok(PipelineSummary {
        finish,
        play_items_muxed: playlist.play_items.len(),
        ep_map_seeks_used,
        dv_frames_interleaved: counters.dv_frames_interleaved,
        video_frames_written: counters.video_frames_written,
        truehd_aus_written: counters.truehd_aus_written,
        truehd_pruned_overlap_aus: counters.truehd_pruned_overlap_aus,
        ac3_core_frames_written: counters.ac3_core_frames_written,
        dts_aus_written: counters.dts_aus_written,
        lpcm_packets_written: counters.lpcm_packets_written,
        pgs_full_packets_written: counters.pgs_full_packets_written,
        pgs_forced_packets_written: counters.pgs_forced_packets_written,
        chapters_written,
    })
}

#[derive(Debug, Default, Clone, Copy)]
struct Counters {
    dv_frames_interleaved: usize,
    video_frames_written: usize,
    truehd_aus_written: usize,
    truehd_pruned_overlap_aus: usize,
    ac3_core_frames_written: usize,
    dts_aus_written: usize,
    lpcm_packets_written: usize,
    pgs_full_packets_written: usize,
    pgs_forced_packets_written: usize,
}

/// Destination for processed samples, plus the track configs that are still
/// being refined until the Matroska header is written.
struct Sink {
    interleaver: Interleaver,
    regular_tracks: Vec<TrackEntryConfig>,
    /// Audio/video tracks whose first sample (and, for video, decoder
    /// configuration) has not been seen yet. The header waits for these,
    /// bounded by the interleave window.
    awaiting: BTreeSet<u64>,
    video_tracks: BTreeSet<u64>,
    counters: Counters,
}

impl Sink {
    fn push(
        &mut self,
        track_number: u64,
        timestamp_ns: u64,
        decode_ns: Option<i128>,
        keyframe: bool,
        data: Vec<u8>,
    ) {
        if !self.video_tracks.contains(&track_number) {
            self.awaiting.remove(&track_number);
        }
        self.interleaver
            .push(track_number, timestamp_ns, decode_ns, keyframe, data);
    }

    fn track_mut(&mut self, track_number: u64) -> Option<&mut TrackEntryConfig> {
        self.regular_tracks
            .iter_mut()
            .find(|t| t.track_number == track_number)
    }
}

type ElKey = (usize, Option<u64>);

struct ElState {
    in_mux: bool,
    pending: HashMap<ElKey, Vec<u8>>,
    order: VecDeque<ElKey>,
    waiting: VecDeque<PesPacket>,
    store: PayloadStore,
    index: HashMap<ElKey, Payload>,
}

impl ElState {
    fn insert_pending(&mut self, key: ElKey, payload: Vec<u8>) {
        self.pending.insert(key, payload);
        self.order.push_back(key);
        while self.order.len() > DV_EL_PENDING_CAP {
            if let Some(old) = self.order.pop_front() {
                self.pending.remove(&old);
            }
        }
    }

    fn take(&mut self, key: ElKey) -> Result<Option<Vec<u8>>, PipelineError> {
        if let Some(payload) = self.pending.remove(&key) {
            return Ok(Some(payload));
        }
        let Some(stored) = self.index.remove(&key) else {
            return Ok(None);
        };
        if let Payload::Memory(bytes) = stored {
            return Ok(Some(bytes));
        }
        let mut buffer = Vec::new();
        self.store.read(&stored, &mut buffer)?;
        Ok(Some(buffer))
    }
}

struct TrueHdState {
    proc: TrueHdSeamProcessor,
    last_clip: usize,
    /// Playlist time of the PID's first PES; the sample clock starts here.
    origin_ns: u64,
}

/// Coalesces multi-PES video access units and realigns non-AU-aligned MPEG-TS
/// video PES boundaries (ISO/IEC 13818-1 §2.4.3.7) so continuation packets
/// (`pts == None`), split start codes (`00 00` | `01`), and header-only +
/// slice PES pairs reassemble into complete Annex-B frames before NAL parsing.
#[derive(Default)]
struct VideoPesAssembler {
    pending: Option<PesPacket>,
}

impl VideoPesAssembler {
    fn push(&mut self, codec: VideoCodec, mut pkt: PesPacket) -> Option<PesPacket> {
        if pkt.payload.is_empty() {
            return None;
        }
        if pkt.pts_90khz.is_none() {
            if let Some(pending) = self.pending.as_mut() {
                if pending.clip_index == pkt.clip_index
                    && pending.payload.len().saturating_add(pkt.payload.len()) <= MAX_PES_BYTES
                {
                    pending.payload.extend_from_slice(&pkt.payload);
                }
            }
            return None;
        }

        if let Some(mut pending) = self.pending.take() {
            if pending.clip_index != pkt.clip_index {
                trim_leading_bytes_before_start_code(&mut pkt.payload);
                self.pending = Some(pkt);
                return Some(pending);
            }

            if let Some(zeros) = split_boundary_start_code_zeros(&pending.payload, &pkt.payload) {
                let trim_to = pending.payload.len() - zeros;
                pending.payload.truncate(trim_to);
                let mut realigned = Vec::with_capacity(zeros + pkt.payload.len());
                realigned.resize(zeros, 0);
                realigned.extend_from_slice(&pkt.payload);
                pkt.payload = realigned;
                return self.finish_or_merge_same_pts(codec, pending, pkt);
            }

            match find_first_annex_b_start_code(&pkt.payload) {
                None => {
                    if pkt.payload.iter().all(|&b| b == 0) || pkt.pts_90khz == pending.pts_90khz {
                        if pending.payload.len().saturating_add(pkt.payload.len()) <= MAX_PES_BYTES
                        {
                            pending.payload.extend_from_slice(&pkt.payload);
                        }
                        self.pending = Some(pending);
                        return None;
                    }
                    self.pending = Some(pkt);
                    return Some(pending);
                }
                Some(0) => {
                    return self.finish_or_merge_same_pts(codec, pending, pkt);
                }
                Some(split_at) => {
                    if pending.payload.len().saturating_add(split_at) <= MAX_PES_BYTES {
                        pending.payload.extend_from_slice(&pkt.payload[..split_at]);
                    }
                    pkt.payload = pkt.payload.split_off(split_at);
                    return self.finish_or_merge_same_pts(codec, pending, pkt);
                }
            }
        }

        trim_leading_bytes_before_start_code(&mut pkt.payload);
        self.pending = Some(pkt);
        None
    }

    fn finish_or_merge_same_pts(
        &mut self,
        codec: VideoCodec,
        mut pending: PesPacket,
        pkt: PesPacket,
    ) -> Option<PesPacket> {
        if pkt.pts_90khz == pending.pts_90khz
            && !video_payload_has_slice(codec, &pending.payload)
            && pending.payload.len().saturating_add(pkt.payload.len()) <= MAX_PES_BYTES
        {
            pending.payload.extend_from_slice(&pkt.payload);
            self.pending = Some(pending);
            return None;
        }
        self.pending = Some(pkt);
        Some(pending)
    }

    fn flush(&mut self) -> Option<PesPacket> {
        self.pending.take()
    }
}

fn trim_leading_bytes_before_start_code(payload: &mut Vec<u8>) {
    if let Some(split_at) = find_first_annex_b_start_code(payload) {
        if split_at > 0 {
            payload.drain(..split_at);
        }
    }
}

fn video_payload_has_slice(codec: VideoCodec, payload: &[u8]) -> bool {
    codec
        .nals(payload)
        .is_some_and(|nals| nals.iter().any(|nal| codec.is_slice(nal)))
}

fn format_hex_preview(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().min(16) * 2);
    for &b in bytes.iter().take(16) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

struct MuxState<'a, W: Write + Seek> {
    playlist: &'a MplsPlaylist,
    play_item_offsets_ns: Vec<u64>,
    options: &'a MuxPipelineOptions,
    pid_plans: HashMap<u16, PidTrackPlan>,
    provisional_tracks: Vec<TrackEntryConfig>,
    required_pids: BTreeSet<u16>,
    writer: Option<W>,
    muxer: Option<MatroskaMuxer<BufWriter<W>>>,
    sink: Sink,
    el: ElState,
    truehd_states: HashMap<u16, TrueHdState>,
    dts_states: HashMap<u16, (DtsAssembler, usize)>,
    eac3_states: HashMap<u16, (Eac3Assembler, usize)>,
    pgs_states: HashMap<u16, ForcedPgsSplitter>,
    video_assemblers: HashMap<u16, VideoPesAssembler>,
    video_parameters: HashMap<u16, ParameterSets>,
    el_parameters: ParameterSets,
    last_video_decode_time: HashMap<u16, i128>,
    dv_interleaver: DvStdlInterleaver,
}

impl<W: Write + Seek> MuxState<'_, W> {
    fn timestamp_ns(&self, clip_index: usize, pts_90khz: Option<u64>) -> u64 {
        compute_packet_timestamp_ns(
            self.playlist,
            &self.play_item_offsets_ns,
            clip_index,
            pts_90khz,
        )
    }

    fn emit_video_packet(
        &mut self,
        pkt: PesPacket,
        track_number: u64,
        codec: VideoCodec,
        has_dv_el: bool,
    ) -> Result<(), PipelineError> {
        if has_dv_el && self.el.in_mux {
            self.el.waiting.push_back(pkt);
            self.resolve_dv_waiting(false)?;
        } else {
            let el = if has_dv_el {
                self.el.take((pkt.clip_index, pkt.pts_90khz))?
            } else {
                None
            };
            self.process_video(pkt, track_number, codec, has_dv_el, el)?;
        }
        Ok(())
    }

    fn push_pes(&mut self, pkt: PesPacket) -> Result<(), PipelineError> {
        if pkt.pid == PID_DV_EL {
            if let Some(mut ready) = self
                .video_assemblers
                .entry(PID_DV_EL)
                .or_default()
                .push(VideoCodec::Hevc, pkt)
            {
                let payload = std::mem::take(&mut ready.payload);
                self.el
                    .insert_pending((ready.clip_index, ready.pts_90khz), payload);
                self.resolve_dv_waiting(false)?;
            }
            return self.pump(false);
        }
        let Some(plan) = self.pid_plans.get(&pkt.pid).cloned() else {
            return Ok(());
        };
        let ts_ns = self.timestamp_ns(pkt.clip_index, pkt.pts_90khz);
        match plan {
            PidTrackPlan::Video {
                track_number,
                codec,
                has_dv_el,
            } => {
                if let Some(ready) = self
                    .video_assemblers
                    .entry(pkt.pid)
                    .or_default()
                    .push(codec, pkt)
                {
                    self.emit_video_packet(ready, track_number, codec, has_dv_el)?;
                }
            }
            PidTrackPlan::TrueHd {
                track_number,
                ac3_core_track,
            } => self.process_truehd(&pkt, ts_ns, track_number, ac3_core_track)?,
            PidTrackPlan::Dts { track_number } => self.process_dts(&pkt, track_number)?,
            PidTrackPlan::Lpcm { track_number } => self.process_lpcm(&pkt, ts_ns, track_number)?,
            PidTrackPlan::Ac3 { track_number } => self.process_ac3(&pkt, ts_ns, track_number)?,
            PidTrackPlan::Eac3 { track_number } => self.process_eac3(&pkt, track_number)?,
            PidTrackPlan::Pgs {
                full_track,
                forced_track,
            } => self.process_pgs(&pkt, ts_ns, full_track, forced_track)?,
        }
        self.pump(false)
    }

    fn process_truehd(
        &mut self,
        pkt: &PesPacket,
        ts_ns: u64,
        track_number: u64,
        ac3_core_track: Option<u64>,
    ) -> Result<(), PipelineError> {
        let holdback = self.options.truehd_seam_holdback_aus;
        let state = self
            .truehd_states
            .entry(pkt.pid)
            .or_insert_with(|| TrueHdState {
                proc: TrueHdSeamProcessor::with_seam_holdback(holdback),
                last_clip: pkt.clip_index,
                origin_ns: ts_ns,
            });
        if pkt.clip_index != state.last_clip {
            state.last_clip = pkt.clip_index;
            let seam = state.proc.begin_next_play_item(holdback)?;
            enqueue_truehd_batch(
                &mut self.sink,
                seam,
                state.origin_ns,
                track_number,
                ac3_core_track,
            );
        }
        let batch = state
            .proc
            .feed_pes_payload(&pkt.payload, pkt.stream_id_extension)?;
        enqueue_truehd_batch(
            &mut self.sink,
            batch,
            state.origin_ns,
            track_number,
            ac3_core_track,
        );
        Ok(())
    }

    fn process_dts(&mut self, pkt: &PesPacket, track_number: u64) -> Result<(), PipelineError> {
        let (playlist, offsets) = (self.playlist, &self.play_item_offsets_ns);
        let (asm, clip_index) = self
            .dts_states
            .entry(pkt.pid)
            .or_insert_with(|| (DtsAssembler::new(), pkt.clip_index));
        if *clip_index != pkt.clip_index {
            if let Some(au) = asm.flush()? {
                let timestamp =
                    compute_packet_timestamp_ns(playlist, offsets, *clip_index, au.pts_90khz);
                enqueue_dts(&mut self.sink, au, timestamp, track_number);
            }
            *clip_index = pkt.clip_index;
        }
        for au in asm.push_pes_payload(&pkt.payload, pkt.pts_90khz)? {
            let timestamp =
                compute_packet_timestamp_ns(playlist, offsets, *clip_index, au.pts_90khz);
            enqueue_dts(&mut self.sink, au, timestamp, track_number);
        }
        Ok(())
    }

    fn process_lpcm(
        &mut self,
        pkt: &PesPacket,
        ts_ns: u64,
        track_number: u64,
    ) -> Result<(), PipelineError> {
        let conv = convert_bd_lpcm_packet(&pkt.payload)?;
        if let Some(audio) = self
            .sink
            .track_mut(track_number)
            .and_then(|track| track.audio.as_mut())
        {
            audio.sampling_frequency = f64::from(conv.header.sampling_frequency_hz);
            audio.channels = u64::from(conv.header.channels);
            // Matroska `A_PCM/INT/LIT` BitDepth is wire sample storage width (16 for 16-bit,
            // 24 for 20/24-bit left-aligned 3-byte samples); writing 20 causes FFmpeg/VLC/mpv
            // to mis-decode the 3-byte stream as 16-bit PCM.
            audio.bit_depth = Some((conv.header.bytes_per_sample * 8) as u64);
        }
        self.sink.counters.lpcm_packets_written += 1;
        self.sink.push(track_number, ts_ns, None, true, conv.pcm_le);
        Ok(())
    }

    fn process_ac3(
        &mut self,
        pkt: &PesPacket,
        ts_ns: u64,
        track_number: u64,
    ) -> Result<(), PipelineError> {
        let mut payload = &pkt.payload[..];
        let mut frame_ts_ns = ts_ns;
        while !payload.is_empty() {
            let invalid = || PipelineError::Ac3 { pid: pkt.pid };
            let header = parse_ac3_header(payload).ok_or_else(invalid)?;
            let (frame, rest) = payload
                .split_at_checked(header.frame_size_bytes)
                .ok_or_else(invalid)?;
            if let Some(track) = self.sink.track_mut(track_number) {
                track.default_duration_ns = Some(header.duration_ns);
                if let Some(audio) = &mut track.audio {
                    audio.sampling_frequency = f64::from(header.sample_rate_hz);
                    audio.channels = ac3_channels(frame[6]);
                }
            }
            self.sink
                .push(track_number, frame_ts_ns, None, true, frame.to_vec());
            payload = rest;
            frame_ts_ns = frame_ts_ns.saturating_add(header.duration_ns);
        }
        Ok(())
    }

    fn process_eac3(&mut self, pkt: &PesPacket, track_number: u64) -> Result<(), PipelineError> {
        let (playlist, offsets) = (self.playlist, &self.play_item_offsets_ns);
        let (asm, clip_index) = self
            .eac3_states
            .entry(pkt.pid)
            .or_insert_with(|| (Eac3Assembler::new(), pkt.clip_index));
        if *clip_index != pkt.clip_index {
            if let Some(au) = asm.flush() {
                enqueue_eac3(&mut self.sink, au, track_number);
            }
            *clip_index = pkt.clip_index;
        }
        let ts_ns = pkt
            .pts_90khz
            .map(|pts| compute_packet_timestamp_ns(playlist, offsets, *clip_index, Some(pts)));
        for au in asm.push_pes_payload(&pkt.payload, ts_ns)? {
            enqueue_eac3(&mut self.sink, au, track_number);
        }
        Ok(())
    }

    fn process_pgs(
        &mut self,
        pkt: &PesPacket,
        ts_ns: u64,
        full_track: u64,
        forced_track: Option<u64>,
    ) -> Result<(), PipelineError> {
        let splitter = self.pgs_states.entry(pkt.pid).or_default();
        for split in splitter.feed_pes_segments(ts_ns, &pkt.payload)? {
            self.sink.counters.pgs_full_packets_written += 1;
            self.sink.push(
                full_track,
                split.full_packet.timestamp_ns,
                None,
                true,
                split.full_packet.payload,
            );
            if let (Some(ftn), Some(forced_pkt)) = (forced_track, split.forced_packet) {
                self.sink.counters.pgs_forced_packets_written += 1;
                self.sink
                    .push(ftn, forced_pkt.timestamp_ns, None, true, forced_pkt.payload);
            }
        }
        Ok(())
    }

    /// Releases base-layer frames in order once their in-mux EL frame arrived,
    /// or once too many are waiting (the frame is then muxed without EL).
    fn resolve_dv_waiting(&mut self, flush_all: bool) -> Result<(), PipelineError> {
        while let Some(front) = self.el.waiting.front() {
            let key = (front.clip_index, front.pts_90khz);
            let el = self.el.take(key)?;
            if el.is_none() && !flush_all && self.el.waiting.len() <= DV_EL_WAIT_FRAMES {
                break;
            }
            let pkt = self.el.waiting.pop_front().expect("front frame exists");
            if let Some(&PidTrackPlan::Video {
                track_number,
                codec,
                ..
            }) = self.pid_plans.get(&pkt.pid)
            {
                self.process_video(pkt, track_number, codec, true, el)?;
            }
        }
        Ok(())
    }

    fn process_video(
        &mut self,
        mut pkt: PesPacket,
        track_number: u64,
        codec: VideoCodec,
        is_dv: bool,
        el_payload: Option<Vec<u8>>,
    ) -> Result<(), PipelineError> {
        let ts_ns = self.timestamp_ns(pkt.clip_index, pkt.pts_90khz);
        codec.strip_cut_end_marker(&mut pkt.payload);
        let nals = codec
            .nals(&pkt.payload)
            .ok_or_else(|| PipelineError::Video {
                pid: pkt.pid,
                reason: format!(
                    "invalid Annex-B framing (clip {}, pts={:?}, len={}, head={})",
                    pkt.clip_index,
                    pkt.pts_90khz,
                    pkt.payload.len(),
                    format_hex_preview(&pkt.payload)
                ),
            })?;
        self.video_parameters
            .entry(pkt.pid)
            .or_default()
            .observe(codec, &nals);
        if !nals.iter().any(|nal| codec.is_slice(nal)) {
            return Ok(());
        }
        let keyframe = nals.iter().any(|nal| codec.is_keyframe(nal));
        let (payload, keyframe) = match el_payload.filter(|_| is_dv) {
            Some(el_payload) => {
                if let Some(el_nals) = VideoCodec::Hevc.nals(&el_payload) {
                    self.el_parameters.observe(VideoCodec::Hevc, &el_nals);
                }
                let stdl = self.dv_interleaver.interleave(
                    &pkt.payload,
                    NalFraming::Auto,
                    &el_payload,
                    NalFraming::Auto,
                )?;
                self.sink.counters.dv_frames_interleaved += 1;
                (stdl.payload, stdl.is_keyframe)
            }
            None if matches!(codec, VideoCodec::Mpeg2) => (pkt.payload, keyframe),
            // One complete NAL with a four-byte prefix can be rewritten in place.
            // A three-byte prefix plus one trailing zero has the same total length.
            None if nals.len() == 1
                && pkt.payload.starts_with(&[0, 0, 0, 1])
                && nals[0].len() + 4 == pkt.payload.len() =>
            {
                let length = u32::try_from(nals[0].len()).expect("PES size is bounded");
                pkt.payload[..4].copy_from_slice(&length.to_be_bytes());
                (pkt.payload, keyframe)
            }
            None => (encode_video_sample(pkt.pid, &nals)?, keyframe),
        };
        // MPEG-TS carries video in decode order. Matroska blocks keep
        // their presentation timestamps even when those jump backward.
        let decode_ns = match (pkt.dts_90khz, pkt.pts_90khz) {
            (Some(dts), Some(pts)) => {
                i128::from(ts_ns) + i128::from(pts_diff_90khz(dts, pts)) * 1_000_000_000 / 90_000
            }
            _ => i128::from(ts_ns),
        };
        let decode_time = self
            .last_video_decode_time
            .entry(pkt.pid)
            .or_insert(decode_ns);
        *decode_time = (*decode_time).max(decode_ns);
        let decode_time = *decode_time;
        self.sink.counters.video_frames_written += 1;
        self.sink
            .push(track_number, ts_ns, Some(decode_time), keyframe, payload);
        if self.sink.awaiting.contains(&track_number)
            && (!is_dv || self.sink.counters.dv_frames_interleaved > 0)
            && (self
                .video_parameters
                .get(&pkt.pid)
                .and_then(|sets| sets.config(codec))
                .is_some()
                || (matches!(codec, VideoCodec::Hevc) && fallback_hvcc_usable(self.options)))
        {
            self.sink.awaiting.remove(&track_number);
        }
        Ok(())
    }

    fn flush_video_assemblers(&mut self) -> Result<(), PipelineError> {
        if let Some(asm) = self.video_assemblers.get_mut(&PID_DV_EL) {
            if let Some(mut ready) = asm.flush() {
                let payload = std::mem::take(&mut ready.payload);
                self.el
                    .insert_pending((ready.clip_index, ready.pts_90khz), payload);
            }
        }
        let pids: Vec<u16> = self
            .video_assemblers
            .keys()
            .copied()
            .filter(|&pid| pid != PID_DV_EL)
            .collect();
        for pid in pids {
            let ready = self
                .video_assemblers
                .get_mut(&pid)
                .and_then(VideoPesAssembler::flush);
            if let (
                Some(ready),
                Some(&PidTrackPlan::Video {
                    track_number,
                    codec,
                    has_dv_el,
                }),
            ) = (ready, self.pid_plans.get(&pid))
            {
                self.emit_video_packet(ready, track_number, codec, has_dv_el)?;
            }
        }
        Ok(())
    }

    fn end_clip(&mut self) -> Result<(), PipelineError> {
        self.flush_video_assemblers()?;
        self.resolve_dv_waiting(true)?;
        for (&pid, (asm, _)) in &mut self.eac3_states {
            if let (Some(&PidTrackPlan::Eac3 { track_number }), Some(au)) =
                (self.pid_plans.get(&pid), asm.flush())
            {
                enqueue_eac3(&mut self.sink, au, track_number);
            }
        }
        self.pump(false)
    }

    /// Writes the Matroska header once every audio/video track has described
    /// itself (or the buffer budget is reached), then drains interleave-ready
    /// samples straight into clusters.
    fn pump(&mut self, finishing: bool) -> Result<(), PipelineError> {
        if self.muxer.is_none() {
            if !(finishing || self.sink.awaiting.is_empty() || self.sink.interleaver.over_budget())
            {
                return Ok(());
            }
            self.start_muxer()?;
        }
        let muxer = self.muxer.as_mut().expect("muxer started above");
        loop {
            let next = if finishing {
                self.sink.interleaver.pop_any()
            } else {
                self.sink.interleaver.pop_ready()
            };
            let Some(pkt) = next else {
                break;
            };
            muxer.write_packet(pkt.track_number, pkt.timestamp_ns, pkt.keyframe, &pkt.data)?;
        }
        Ok(())
    }

    fn start_muxer(&mut self) -> Result<(), PipelineError> {
        for (&pid, plan) in &self.pid_plans {
            let PidTrackPlan::Video {
                track_number,
                codec,
                has_dv_el,
            } = *plan
            else {
                continue;
            };
            let track = self
                .sink
                .regular_tracks
                .iter_mut()
                .find(|t| t.track_number == track_number)
                .expect("video track created with its plan");
            if let Some(config) = self
                .video_parameters
                .get(&pid)
                .and_then(|sets| sets.config(codec))
            {
                track.codec_private =
                    (!config.codec_private.is_empty()).then_some(config.codec_private);
                track.video = Some(VideoSettings {
                    pixel_width: config.width,
                    pixel_height: config.height,
                    display_width: None,
                    display_height: None,
                });
            } else if matches!(codec, VideoCodec::Mpeg2) {
                // MPEG-2 Video in Matroska carries sequence headers in-band; keep default track dimensions if none appeared before header flush.
            } else if !matches!(codec, VideoCodec::Hevc) || !fallback_hvcc_usable(self.options) {
                return Err(PipelineError::Video {
                    pid,
                    reason: "missing decoder parameter sets".to_owned(),
                });
            }
            if has_dv_el && self.sink.counters.dv_frames_interleaved > 0 {
                let mut dv_config = self.options.dv_config.clone();
                if let Some(config) = self.el_parameters.config(VideoCodec::Hevc) {
                    dv_config.el_hvcc = config.codec_private;
                }
                dv_config.apply_to_track(track);
            }
        }

        let mut all_tracks = self.sink.regular_tracks.clone();
        all_tracks.extend(self.provisional_tracks.iter().cloned());
        let mut config = MuxerConfig::new(all_tracks);
        config.info.title.clone_from(&self.options.title);
        config.tags.clone_from(&self.options.tags);
        let chapter_timestamps = self.playlist.chapters();
        if !chapter_timestamps.is_empty() {
            let atoms = chapter_timestamps
                .iter()
                .enumerate()
                .map(|(i, ch)| ChapterAtom {
                    uid: (i as u64) + 1,
                    time_start_ns: ch.timestamp_ns,
                    time_end_ns: None,
                    title: format!("Chapter {:02}", i + 1),
                    language_bcp47: Some("en".to_owned()),
                    hidden: false,
                })
                .collect();
            config.chapters = vec![EditionEntry {
                uid: 1,
                is_default: true,
                is_hidden: false,
                chapters: atoms,
            }];
        }
        // Tracks still silent after the header wait (e.g. a TrueHD stream with
        // no AC-3 core) must not hold every later sample to the full window.
        for track_number in &self.sink.awaiting {
            if !self.sink.interleaver.last_key.contains_key(track_number) {
                self.sink.interleaver.continuous.remove(track_number);
            }
        }
        let writer = self.writer.take().expect("Matroska header is written once");
        self.muxer = Some(MatroskaMuxer::new(
            BufWriter::with_capacity(OUTPUT_BUFFER_BYTES, writer),
            config,
        )?);
        Ok(())
    }

    fn finish(mut self) -> Result<(MuxFinishReport<W>, Counters), PipelineError> {
        self.flush_video_assemblers()?;
        self.resolve_dv_waiting(true)?;
        for (pid, mut state) in std::mem::take(&mut self.truehd_states) {
            if let Some(&PidTrackPlan::TrueHd {
                track_number,
                ac3_core_track,
            }) = self.pid_plans.get(&pid)
            {
                let tail = state.proc.finish()?;
                enqueue_truehd_batch(
                    &mut self.sink,
                    tail,
                    state.origin_ns,
                    track_number,
                    ac3_core_track,
                );
                self.sink.counters.truehd_pruned_overlap_aus +=
                    state.proc.total_pruned_overlap_aus();
            }
        }
        for (pid, (mut asm, clip_index)) in std::mem::take(&mut self.dts_states) {
            if let (Some(&PidTrackPlan::Dts { track_number }), Some(au)) =
                (self.pid_plans.get(&pid), asm.flush()?)
            {
                let timestamp = self.timestamp_ns(clip_index, au.pts_90khz);
                enqueue_dts(&mut self.sink, au, timestamp, track_number);
            }
        }
        for (pid, (mut asm, _clip_index)) in std::mem::take(&mut self.eac3_states) {
            if let (Some(&PidTrackPlan::Eac3 { track_number }), Some(au)) =
                (self.pid_plans.get(&pid), asm.flush())
            {
                enqueue_eac3(&mut self.sink, au, track_number);
            }
        }
        if self.muxer.is_none() && self.sink.interleaver.is_empty() {
            return Err(PipelineError::NoTracks);
        }
        self.pump(true)?;
        let muxer = self.muxer.take().expect("muxer started by final pump");
        for &pid in &self.required_pids {
            let track_number = match self.pid_plans[&pid] {
                PidTrackPlan::Video { track_number, .. }
                | PidTrackPlan::TrueHd { track_number, .. }
                | PidTrackPlan::Dts { track_number }
                | PidTrackPlan::Lpcm { track_number }
                | PidTrackPlan::Ac3 { track_number }
                | PidTrackPlan::Eac3 { track_number } => track_number,
                PidTrackPlan::Pgs { .. } => continue,
            };
            if muxer.track_packet_count(track_number).unwrap_or(0) == 0 {
                return Err(PipelineError::MissingStream { pid });
            }
        }
        let report = muxer.finish()?;
        let writer = report
            .writer
            .into_inner()
            .map_err(|error| PipelineError::Mkv(MkvError::Io(error.into_error())))?;
        Ok((
            MuxFinishReport {
                writer,
                segment_data_offset: report.segment_data_offset,
                cluster_positions: report.cluster_positions,
                cluster_file_offsets: report.cluster_file_offsets,
                pruned_tracks: report.pruned_tracks,
                cue_count: report.cue_count,
                total_bytes: report.total_bytes,
                duration_ns: report.duration_ns,
            },
            self.sink.counters,
        ))
    }
}

fn fallback_hvcc_usable(options: &MuxPipelineOptions) -> bool {
    options.video_hvcc.len() >= 23 && options.video_hvcc[0] == 1 && options.video_hvcc[21] & 3 == 3
}

pub(crate) fn progress_between(start: u64, end: u64, done: u64, total: u64) -> u64 {
    start + (end - start).saturating_mul(done.min(total)) / total.max(1)
}

#[derive(Clone, Copy)]
pub(crate) struct DemuxClip<'a> {
    pub(crate) name: &'a str,
    pub(crate) index: usize,
    pub(crate) connection: u8,
    pub(crate) in_time: u32,
    pub(crate) out_time: u32,
    pub(crate) seek_pid: u16,
}

pub(crate) fn demux_clip(
    source: &impl BdmvSource,
    clip: DemuxClip<'_>,
    pids: &[u16],
    on_progress: &mut impl FnMut(u64, u64) -> Result<(), PipelineError>,
    mut on_packet: impl FnMut(PesPacket) -> Result<(), PipelineError>,
) -> Result<bool, PipelineError> {
    let start_offset = match source.read_clpi(clip.name) {
        Ok(bytes) => parse_clpi(&bytes)?
            .seek_byte_offset_for_in_time(clip.seek_pid, clip.in_time)
            .unwrap_or(0),
        Err(PipelineError::Cancelled) => return Err(PipelineError::Cancelled),
        Err(_) => 0,
    };
    let mut demuxer = BdavDemuxer::new(clip.index, clip.connection)
        .with_time_window_45khz(clip.in_time, clip.out_time)
        .with_pid_filter(pids.iter().copied());
    let mut bytes_read = 0;
    source.stream_m2ts(clip.name, &mut |chunk, done, total| {
        if start_offset > total || !start_offset.is_multiple_of(BDAV_PACKET_SIZE as u64) {
            return Err(TsError::InvalidStartOffset {
                offset: start_offset,
                clip_len: usize::try_from(total).unwrap_or(usize::MAX),
            }
            .into());
        }
        let skip = start_offset
            .saturating_sub(bytes_read)
            .min(chunk.len() as u64) as usize;
        for pkt in demuxer.push_packets(&chunk[skip..])? {
            on_packet(pkt)?;
        }
        bytes_read += chunk.len() as u64;
        on_progress(done, total)
    })?;
    if bytes_read == 0 {
        if start_offset != 0 {
            return Err(TsError::InvalidStartOffset {
                offset: start_offset,
                clip_len: 0,
            }
            .into());
        }
        on_progress(1, 1)?;
    }
    for pkt in demuxer.finish() {
        on_packet(pkt)?;
    }
    Ok(start_offset > 0)
}

fn encode_video_sample(pid: u16, nals: &[&[u8]]) -> Result<Vec<u8>, PipelineError> {
    length_prefixed_sample(nals).ok_or_else(|| PipelineError::Video {
        pid,
        reason: "NAL unit is too large".to_owned(),
    })
}

fn video_frame_duration_ns(format_byte: u8) -> Option<u64> {
    match format_byte & 0x0f {
        1 => Some(1_001_000_000_000 / 24_000),
        2 => Some(1_000_000_000 / 24),
        3 => Some(1_000_000_000 / 25),
        4 => Some(1_001_000_000_000 / 30_000),
        6 => Some(1_000_000_000 / 50),
        7 => Some(1_001_000_000_000 / 60_000),
        _ => None,
    }
}

pub(crate) fn ac3_channels(mode_and_flags: u8) -> u64 {
    let mode = mode_and_flags >> 5;
    let mut lfe_shift = 4;
    if mode & 1 != 0 && mode != 1 {
        lfe_shift -= 2;
    }
    if mode & 4 != 0 {
        lfe_shift -= 2;
    }
    if mode == 2 {
        lfe_shift -= 2;
    }
    let channels = [2, 1, 2, 3, 3, 4, 4, 5][usize::from(mode)];
    channels + u64::from((mode_and_flags >> lfe_shift) & 1)
}

pub(crate) const fn is_video_coding_type(coding_type: u8) -> bool {
    matches!(coding_type, CODING_MPEG2 | CODING_AVC | CODING_HEVC)
}

fn is_video_stream(stream: &StnStream) -> bool {
    stream.pid == PID_DV_EL || is_video_coding_type(stream.coding_type)
}

pub(crate) fn collect_playlist_streams(playlist: &MplsPlaylist) -> (Vec<StnStream>, bool) {
    let mut seen_pids: HashMap<u16, usize> = HashMap::new();
    let mut streams: Vec<StnStream> = Vec::new();
    let mut has_dv_el = false;

    for item in &playlist.play_items {
        if item.stn.dv_el_stream().is_some()
            || item
                .stn
                .primary_video
                .iter()
                .any(|stream| stream.pid == PID_DV_EL)
        {
            has_dv_el = true;
        }
        let all_groups = item
            .stn
            .primary_video
            .iter()
            .chain(item.stn.primary_audio.iter())
            .chain(item.stn.pg_streams.iter())
            .chain(item.stn.secondary_video.iter());
        for s in all_groups {
            if let Some(&idx) = seen_pids.get(&s.pid) {
                if streams[idx].language_str().is_none() && s.language_str().is_some() {
                    streams[idx].language = s.language;
                }
            } else {
                seen_pids.insert(s.pid, streams.len());
                streams.push(s.clone());
            }
        }
    }

    (streams, has_dv_el)
}

pub(crate) fn compute_play_item_offsets_ns(playlist: &MplsPlaylist) -> Vec<u64> {
    let mut offsets = Vec::with_capacity(playlist.play_items.len());
    let mut acc_ticks = 0u64;
    for item in &playlist.play_items {
        offsets.push(ticks_45khz_to_ns(acc_ticks));
        let dur = u64::from(item.out_time.saturating_sub(item.in_time));
        acc_ticks = acc_ticks.saturating_add(dur);
    }
    offsets
}

pub(crate) fn compute_packet_timestamp_ns(
    playlist: &MplsPlaylist,
    play_item_offsets_ns: &[u64],
    clip_index: usize,
    pts_90khz: Option<u64>,
) -> u64 {
    let base_ns = play_item_offsets_ns.get(clip_index).copied().unwrap_or(0);
    let Some(item) = playlist.play_items.get(clip_index) else {
        return base_ns;
    };
    let Some(pts_90k) = pts_90khz else {
        return base_ns;
    };
    let in_90k = pts_45khz_to_90khz(item.in_time);
    let rel_90k = pts_diff_90khz(pts_90k, in_90k).max(0).cast_unsigned();
    base_ns.saturating_add(pts_90khz_to_ns(rel_90k))
}

fn enqueue_dts(sink: &mut Sink, au: DtsAccessUnit, timestamp_ns: u64, track_number: u64) {
    if let Some(track) = sink.track_mut(track_number) {
        track.default_duration_ns = Some(au.default_duration_ns);
        if let Some(audio) = track.audio.as_mut() {
            audio.sampling_frequency = f64::from(au.sampling_frequency_hz);
            audio.channels = u64::from(au.channels);
        }
    }
    sink.counters.dts_aus_written += 1;
    sink.push(track_number, timestamp_ns, None, true, au.data);
}

fn enqueue_eac3(sink: &mut Sink, au: Eac3AccessUnit, track_number: u64) {
    if let Some(track) = sink.track_mut(track_number) {
        track.default_duration_ns = Some(au.duration_ns);
        if let Some(audio) = track.audio.as_mut() {
            audio.sampling_frequency = f64::from(au.sample_rate_hz);
            audio.channels = u64::from(au.channels);
        }
    }
    sink.push(track_number, au.timestamp_ns, None, true, au.data);
}

fn enqueue_truehd_batch(
    sink: &mut Sink,
    batch: crate::truehd::TrueHdBatchOutput,
    origin_ns: u64,
    truehd_track: u64,
    ac3_track: Option<u64>,
) {
    for au in batch.truehd_aus {
        if let Some(track) = sink.track_mut(truehd_track) {
            track.default_duration_ns = Some(au.default_duration_ns);
            if let Some(audio) = track.audio.as_mut() {
                audio.sampling_frequency = f64::from(au.sample_rate_hz);
            }
        }
        sink.counters.truehd_aus_written += 1;
        sink.push(
            truehd_track,
            origin_ns.saturating_add(au.timestamp_ns),
            None,
            au.is_keyframe,
            au.data,
        );
    }
    let Some(ac3_track) = ac3_track else {
        return;
    };
    for frame in batch.ac3_frames {
        if let Some(track) = sink.track_mut(ac3_track) {
            track.default_duration_ns = Some(frame.duration_ns);
            if let Some(audio) = track.audio.as_mut() {
                audio.sampling_frequency = f64::from(frame.sample_rate_hz);
                if let Some(&flags) = frame.data.get(6) {
                    audio.channels = ac3_channels(flags);
                }
            }
        }
        sink.counters.ac3_core_frames_written += 1;
        sink.push(
            ac3_track,
            origin_ns.saturating_add(frame.timestamp_ns),
            None,
            true,
            frame.data,
        );
    }
}

pub(crate) fn bdmv_lang_to_bcp47(lang: Option<&str>) -> String {
    match lang.map(str::trim) {
        Some("eng") => "en".to_owned(),
        Some("jpn") => "ja".to_owned(),
        Some("fra" | "fre") => "fr".to_owned(),
        Some("deu" | "ger") => "de".to_owned(),
        Some("spa") => "es".to_owned(),
        Some("ita") => "it".to_owned(),
        Some(other) if !other.is_empty() => other.to_owned(),
        _ => "und".to_owned(),
    }
}

#[cfg(test)]
mod interleaver_tests {
    use super::*;

    const VIDEO: u64 = 1;
    const AUDIO: u64 = 2;
    const FRAME_NS: u64 = 41_708_333;

    fn drain(il: &mut Interleaver, out: &mut Vec<(u64, i128)>) {
        while let Some(pkt) = il.pop_ready() {
            out.push((pkt.track_number, pkt.key));
        }
    }

    #[test]
    fn writes_in_decode_order_only_after_every_track_has_passed() {
        // Regression: writing a sample before a slower track caught up puts
        // later audio ahead of earlier video in the cluster sequence.
        let mut il = Interleaver::new(BTreeSet::from([VIDEO, AUDIO]));
        let mut out = Vec::new();
        il.push(VIDEO, 0, Some(0), true, vec![0; 8]);
        il.push(
            VIDEO,
            FRAME_NS,
            Some(i128::from(FRAME_NS)),
            false,
            vec![0; 8],
        );
        drain(&mut il, &mut out);
        assert!(out.is_empty(), "audio has not reported yet");
        il.push(AUDIO, 0, None, true, vec![0; 4]);
        il.push(AUDIO, 20_000_000, None, true, vec![0; 4]);
        drain(&mut il, &mut out);
        assert_eq!(out, [(VIDEO, 0), (AUDIO, 0), (AUDIO, 20_000_000)]);
        il.push(AUDIO, 45_000_000, None, true, vec![0; 4]);
        drain(&mut il, &mut out);
        assert_eq!(out[3], (VIDEO, i128::from(FRAME_NS)));
    }

    #[test]
    fn stalled_track_cannot_grow_buffer_past_window() {
        // Regression: a watermark-only interleaver buffers the whole remaining
        // title once one audio track ends early (RAM grows with title length).
        let mut il = Interleaver::new(BTreeSet::from([VIDEO, AUDIO]));
        let mut out = Vec::new();
        il.push(AUDIO, 0, None, true, vec![0; 4]);
        let mut peak = 0usize;
        for frame in 0..(24 * 600) {
            let ts = frame * FRAME_NS;
            il.push(
                VIDEO,
                ts,
                Some(i128::from(ts)),
                frame % 24 == 0,
                vec![0; 64],
            );
            drain(&mut il, &mut out);
            peak = peak.max(il.heap.len());
        }
        let window_frames = usize::try_from(INTERLEAVE_WINDOW_NS / i128::from(FRAME_NS)).unwrap();
        assert!(peak <= window_frames + 2, "peak {peak} frames buffered");
        assert_eq!(out.len() + il.heap.len(), 24 * 600 + 1);
    }

    #[test]
    fn byte_cap_bounds_buffer_when_timestamps_stop_advancing() {
        // Regression: equal timestamps keep the time window from triggering,
        // so only the byte cap bounds memory.
        let mut il = Interleaver::with_limits(BTreeSet::from([VIDEO, AUDIO]), i128::MAX, 4096);
        let mut out = Vec::new();
        il.push(AUDIO, 0, None, true, vec![0; 4]);
        drain(&mut il, &mut out);
        for _ in 0..1000 {
            il.push(VIDEO, 1, Some(1), false, vec![0; 512]);
            drain(&mut il, &mut out);
            assert!(il.bytes <= 4096 + 512, "{} bytes buffered", il.bytes);
        }
    }
}

#[cfg(test)]
mod video_assembler_tests {
    use super::*;

    fn mk_pes(pts: Option<u64>, payload: Vec<u8>) -> PesPacket {
        PesPacket {
            pid: 0x1011,
            stream_id: 0xE0,
            pts_90khz: pts,
            dts_90khz: pts,
            stream_id_extension: None,
            payload,
            clip_index: 0,
            connection_condition: 1,
        }
    }

    #[test]
    fn coalesces_pts_none_continuation_and_unaligned_pes_boundaries() {
        // Regression: multi-PES Blu-ray video frames (pts=None mid-NAL continuation
        // and non-AU-aligned PES where the next timed PES begins with the previous
        // frame's tail bytes) previously failed with "invalid Annex-B framing".
        let mut asm = VideoPesAssembler::default();
        assert!(asm
            .push(
                VideoCodec::Avc,
                mk_pes(
                    Some(90_000),
                    vec![0, 0, 0, 1, 0x09, 0x10, 0, 0, 1, 0x65, 0xAA]
                ),
            )
            .is_none());
        // Mid-NAL continuation without Annex-B start code or PTS
        assert!(asm
            .push(VideoCodec::Avc, mk_pes(None, vec![0xBB, 0xCC]))
            .is_none());
        // Next timed PES carries tail bytes of frame 1 followed by frame 2's start code
        let frame1 = asm
            .push(
                VideoCodec::Avc,
                mk_pes(
                    Some(93_753),
                    vec![0xDD, 0xEE, 0, 0, 0, 1, 0x09, 0x30, 0, 0, 1, 0x41, 0x11],
                ),
            )
            .expect("frame 1 flushed when frame 2 begins");
        assert_eq!(frame1.pts_90khz, Some(90_000));
        let nals1 = VideoCodec::Avc
            .nals(&frame1.payload)
            .expect("valid Annex-B");
        assert_eq!(
            nals1,
            vec![&[0x09, 0x10][..], &[0x65, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE][..]]
        );

        let frame2 = asm.flush().expect("frame 2 flushed at clip end");
        assert_eq!(frame2.pts_90khz, Some(93_753));
        let nals2 = VideoCodec::Avc
            .nals(&frame2.payload)
            .expect("valid Annex-B");
        assert_eq!(nals2, vec![&[0x09, 0x30][..], &[0x41, 0x11][..]]);
    }

    #[test]
    fn realigns_start_code_split_across_pes_boundary_and_merges_same_pts_headers() {
        let mut asm = VideoPesAssembler::default();
        // Header-only PES (AUD + SPS) followed by slice PES with same PTS
        assert!(asm
            .push(
                VideoCodec::Avc,
                mk_pes(Some(90_000), vec![0, 0, 0, 1, 0x09, 0x10])
            )
            .is_none());
        assert!(asm
            .push(
                VideoCodec::Avc,
                mk_pes(Some(90_000), vec![0, 0, 1, 0x65, 0x88, 0, 0])
            )
            .is_none());
        // Split 00 00 | 01 start code across frame 1 -> frame 2 boundary
        let frame1 = asm
            .push(VideoCodec::Avc, mk_pes(Some(93_753), vec![1, 0x41, 0x99]))
            .expect("frame 1 flushed across split start code");
        let nals1 = VideoCodec::Avc
            .nals(&frame1.payload)
            .expect("frame 1 valid");
        assert_eq!(nals1, vec![&[0x09, 0x10][..], &[0x65, 0x88][..]]);

        let frame2 = asm.flush().expect("frame 2 flushed");
        let nals2 = VideoCodec::Avc
            .nals(&frame2.payload)
            .expect("frame 2 valid");
        assert_eq!(nals2, vec![&[0x41, 0x99][..]]);
    }

    #[test]
    fn annex_b_excludes_padding_but_keeps_escaped_start_codes() {
        let data = [
            0, 0, 0, 0, 1, 0x26, 1, 0, 0, 3, 1, 0, 0, 0, 0, 1, 2, 1, 0, 0,
        ];
        assert_eq!(
            VideoCodec::Hevc.nals(&data).unwrap(),
            [&[0x26, 1, 0, 0, 3, 1][..], &[2, 1][..]]
        );
        assert!(VideoCodec::Hevc.nals(&[7, 0, 0, 1, 2, 1]).is_none());
        assert!(VideoCodec::Hevc.nals(&[0, 0, 1, 2]).is_none());
    }

    #[test]
    fn ignores_all_zero_stuffing_and_trailing_start_codes() {
        assert_eq!(VideoCodec::Hevc.nals(&[]), Some(Vec::new()));
        assert_eq!(VideoCodec::Hevc.nals(&[0, 0, 0, 0]), Some(Vec::new()));
        let nals = VideoCodec::Hevc
            .nals(&[0, 0, 0, 1, 0x46, 0x01, 0x50, 0, 0, 1])
            .expect("trailing start code ignored");
        assert_eq!(nals, vec![&[0x46, 0x01, 0x50][..]]);
    }

    #[test]
    fn mpeg2_sequence_header_dimensions_and_iframe_keyframes() {
        // 1920x1080 MPEG-2 sequence header: 1920 = 0x780, 1080 = 0x438 -> bytes 0x78, 0x04, 0x38
        let seq_and_iframe = [
            0, 0, 1, 0xB3, 0x78, 0x04, 0x38, 0x33, 0xFF, 0xFF, 0xE0, 0x18, 0, 0, 1, 0x00, 0x00,
            0x08, 0xFF, 0xF8, // picture_coding_type = 1 (I-frame)
            0, 0, 1, 0x01, 0xAA, 0xBB,
        ];
        let nals = VideoCodec::Mpeg2
            .nals(&seq_and_iframe)
            .expect("valid MPEG-2");
        let mut params = ParameterSets::default();
        params.observe(VideoCodec::Mpeg2, &nals);
        let cfg = params.config(VideoCodec::Mpeg2).expect("MPEG-2 config");
        assert_eq!((cfg.width, cfg.height), (1920, 1080));
        assert_eq!(cfg.codec_private, Vec::<u8>::new());
        assert!(nals.iter().any(|n| VideoCodec::Mpeg2.is_slice(n)));
        assert!(nals.iter().any(|n| VideoCodec::Mpeg2.is_keyframe(n)));

        // P-frame (picture_coding_type = 2 -> (0x10 >> 3) & 7 == 2) is not a keyframe
        let pframe = [0, 0, 1, 0x00, 0x00, 0x10, 0xFF, 0xF8, 0, 0, 1, 0x01, 0xCC];
        let pnals = VideoCodec::Mpeg2
            .nals(&pframe)
            .expect("valid MPEG-2 P-frame");
        assert!(pnals.iter().any(|n| VideoCodec::Mpeg2.is_slice(n)));
        assert!(!pnals.iter().any(|n| VideoCodec::Mpeg2.is_keyframe(n)));
    }
}
