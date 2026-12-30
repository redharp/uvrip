//! Mounted clip access and scan selection binding for the synchronous rip pipeline.

use std::cell::{Cell, RefCell};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use uvrip_bdmv_mux::pipeline::{BdmvSource, ClipChunkSink, PipelineError};
use uvrip_diag::{event, Level};
use uvrip_disc_keys::{
    content_file::ContentFile, resolve_hk_cache, resolve_keydb, DiscKeyContext, Error as KeyError,
    UnitDecryptor, UnitSummary, AACS_UNIT_BYTES,
};
use uvrip_transport::RipJobGuard;

use crate::key_commands::key_error;
use crate::local_backend::{map_pipeline_error, BdmvCatalogSource};
use crate::protocol::{CancelToken, EngineError, RipRequest};

const PACKET_BYTES: usize = 192;
// The drive keeps streaming into a bounded queue while earlier chunks are
// decrypted and muxed; reading and processing in turn left it idle about half
// the time.
const READ_BYTES: usize = 128 * AACS_UNIT_BYTES;
const READ_AHEAD_CHUNKS: usize = 16;
// A drive that takes this long to deliver one chunk is retrying or has stalled.
const SLOW_READ: Duration = Duration::from_secs(5);
pub(crate) const STALE_SELECTION: KeyError = KeyError::new(
    "stale_selection",
    "the selected playlist or disc changed; scan again",
);
const NO_AUTO_KEY_ERROR: KeyError = KeyError::new(
    "key_unavailable",
    "no usable key archive or KEYDB.cfg was found; provide a matching --keydb",
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoKeyKind {
    KeyDb,
    HkCache,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AutoKeySource {
    kind: AutoKeyKind,
    path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscoveryPlatform {
    Windows,
    MacOs,
    Unix,
}

impl AutoKeyKind {
    const fn label(self) -> &'static str {
        match self {
            Self::KeyDb => "keydb",
            Self::HkCache => "key_archive",
        }
    }
}

/// Running totals for the clip being read, reported when it ends or fails.
#[derive(Debug, Clone, Copy, Default)]
struct UnitTally {
    protected: u64,
    clear: u64,
    /// Units cleared by a key set other than the most recent one.
    key_switches: u64,
}

impl DiscoveryPlatform {
    const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Unix
        }
    }
}

#[derive(Debug, Default, Clone)]
struct KeyDiscoveryEnv {
    uvrip_keydb: Option<PathBuf>,
    hk_cache: Option<PathBuf>,
    home: Option<PathBuf>,
    userprofile: Option<PathBuf>,
    xdg_config_home: Option<PathBuf>,
    appdata: Option<PathBuf>,
    programdata: Option<PathBuf>,
}

impl KeyDiscoveryEnv {
    fn from_process() -> Self {
        Self {
            uvrip_keydb: nonempty_env_path("UVRIP_KEYDB"),
            hk_cache: nonempty_env_path("UVRIP_HK_CACHE"),
            home: nonempty_env_path("HOME"),
            userprofile: nonempty_env_path("USERPROFILE"),
            xdg_config_home: nonempty_env_path("XDG_CONFIG_HOME"),
            appdata: nonempty_env_path("APPDATA"),
            programdata: nonempty_env_path("PROGRAMDATA"),
        }
    }
}

pub(crate) fn selection_id(
    playlist: &str,
    bytes: &[u8],
    context: Option<&DiscKeyContext>,
) -> String {
    let mut hash = Sha256::new();
    hash.update(b"uvrip-selection-v1\0");
    hash.update(playlist.as_bytes());
    hash.update(b"\0");
    if let Some(context) = context {
        hash.update(context.unit_key_sha256().as_bytes());
    }
    hash.update(b"\0");
    hash.update(bytes);
    format!("{:x}", hash.finalize())
}

pub(crate) struct RipSource<'a, S> {
    catalog: &'a S,
    mounted: Option<&'a Path>,
    playlist: &'a str,
    playlist_bytes: Vec<u8>,
    context: Option<DiscKeyContext>,
    decryptors: RefCell<Vec<UnitDecryptor>>,
    automatic_sources: Vec<AutoKeySource>,
    automatic_next_index: Cell<usize>,
    bytes_read: Cell<u64>,
    decrypting: Cell<bool>,
    tally: Cell<UnitTally>,
    units_recovered: Cell<u64>,
    clip_started: Cell<Option<(Instant, u64)>>,
    cancel: &'a CancelToken,
    job: &'a RipJobGuard,
}

impl<'a, S: BdmvCatalogSource> RipSource<'a, S> {
    pub(crate) fn open(
        catalog: &'a S,
        playlist: &'a str,
        request: &RipRequest,
        cancel: &'a CancelToken,
        job: &'a RipJobGuard,
    ) -> Result<Self, EngineError> {
        let mounted = catalog.mounted_bdmv_root();
        let context = catalog.open_disc_key_context()?;
        let mut automatic_sources = Vec::new();
        let mut missing_explicit_keydb = false;
        let mut valid_explicit_keydb: Option<&Path> = None;
        if let Some(keydb) = &request.keydb {
            if keydb.is_file() {
                valid_explicit_keydb = Some(keydb.as_path());
                automatic_sources.push(AutoKeySource {
                    kind: AutoKeyKind::KeyDb,
                    path: keydb.clone(),
                });
            } else {
                missing_explicit_keydb = true;
            }
        }
        if mounted.is_some() || catalog.supports_disc_key_context() || context.is_some() {
            for source in discover_automatic_key_sources() {
                push_if_regular_file(&mut automatic_sources, source.kind, source.path);
            }
        }
        if missing_explicit_keydb && context.is_some() && automatic_sources.is_empty() {
            return Err(key_error(KeyError::new(
                "keydb_invalid",
                "local KEYDB must be a regular file within the size limit",
            )));
        }
        let playlist_bytes = catalog.read_mpls(playlist).map_err(map_pipeline_error)?;
        if request.expected_selection.as_ref().is_some_and(|expected| {
            *expected != selection_id(playlist, &playlist_bytes, context.as_ref())
        }) {
            return Err(key_error(STALE_SELECTION));
        }
        // When --keydb is the only available key source, fail fast on missing disc entry;
        // when fallback sources (e.g. key archive or standard KEYDB.cfg) are also present,
        // resolve across the unified chain on the first protected transport unit.
        let mut decryptors = Vec::new();
        let mut automatic_next_index = 0;
        if let (Some(context), Some(keydb)) = (&context, valid_explicit_keydb) {
            match resolve_keydb(context, keydb) {
                Ok(keys) => {
                    decryptors.push(context.decryptor(&keys).map_err(key_error)?);
                    automatic_next_index = 1;
                }
                Err(error) if automatic_sources.len() <= 1 || is_fatal_auto_key_error(error) => {
                    return Err(key_error(error));
                }
                Err(_) => {
                    automatic_next_index = 1;
                }
            }
        }
        let decrypting = !decryptors.is_empty();
        event!(
            Level::Info,
            "rip_source_opened",
            format!(
                "Opened playlist {playlist} with {} key source(s)",
                automatic_sources.len()
            ),
            playlist = playlist,
            mounted = mounted.is_some(),
            protected_disc = context.is_some(),
            explicit_keydb = request.keydb.is_some(),
            explicit_keydb_missing = missing_explicit_keydb,
            keydb_sources = automatic_sources
                .iter()
                .filter(|source| source.kind == AutoKeyKind::KeyDb)
                .count(),
            key_archive_sources = automatic_sources
                .iter()
                .filter(|source| source.kind == AutoKeyKind::HkCache)
                .count(),
            keys_ready = decrypting,
        );
        Ok(Self {
            catalog,
            mounted,
            playlist,
            playlist_bytes,
            context,
            decryptors: RefCell::new(decryptors),
            automatic_sources,
            automatic_next_index: Cell::new(automatic_next_index),
            bytes_read: Cell::new(0),
            decrypting: Cell::new(decrypting),
            tally: Cell::new(UnitTally::default()),
            units_recovered: Cell::new(0),
            clip_started: Cell::new(None),
            cancel,
            job,
        })
    }

    pub(crate) fn playlist_bytes(&self) -> &[u8] {
        &self.playlist_bytes
    }

    pub(crate) fn has_disc_context(&self) -> bool {
        self.context.is_some()
    }

    pub(crate) fn bytes_read(&self) -> u64 {
        self.bytes_read.get()
    }

    pub(crate) fn is_decrypting(&self) -> bool {
        self.decrypting.get()
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled() || self.job.is_cancelled()
    }

    fn record_bytes_read(&self, count: u64) {
        self.bytes_read
            .set(self.bytes_read.get().saturating_add(count));
    }

    pub(crate) fn verify_current(&self) -> Result<(), EngineError> {
        if let Some(context) = &self.context {
            context.verify_current().map_err(|error| {
                event!(
                    Level::Error,
                    "media_changed",
                    "The disc's key metadata no longer matches the scan",
                    code = error.code,
                );
                key_error(error)
            })?;
        }
        let playlist_now = self.catalog.read_mpls(self.playlist);
        if playlist_now.as_ref().ok() != Some(&self.playlist_bytes) {
            event!(
                Level::Error,
                "media_changed",
                "The selected playlist changed or could not be read again after the rip",
                playlist = self.playlist,
                readable = playlist_now.is_ok(),
            );
            return Err(key_error(STALE_SELECTION));
        }
        Ok(())
    }

    fn resolve_automatic_decryptor_for_unit(
        &self,
        unit: &mut [u8; AACS_UNIT_BYTES],
        start_index: usize,
    ) -> Result<UnitDecryptor, KeyError> {
        let Some(context) = &self.context else {
            return Err(NO_AUTO_KEY_ERROR);
        };
        let remaining = self
            .automatic_sources
            .get(start_index..)
            .unwrap_or_default();
        if remaining.is_empty() {
            return Err(NO_AUTO_KEY_ERROR);
        }

        let mut best_error: Option<KeyError> = None;
        for (offset, source) in remaining.iter().enumerate() {
            if self.is_cancelled() {
                return Err(KeyError::new(
                    "cancelled",
                    "disc-key validation was cancelled",
                ));
            }
            let candidates = match source.kind {
                AutoKeyKind::KeyDb => resolve_keydb(context, &source.path),
                AutoKeyKind::HkCache => {
                    resolve_hk_cache(context, &source.path).map(|(keys, _)| keys)
                }
            };
            let attempt = candidates.and_then(|keys| {
                let mut candidate_decryptor = context.decryptor(&keys)?;
                candidate_decryptor.clear_unit(unit, self.cancel.as_atomic())?;
                Ok(candidate_decryptor)
            });
            match attempt {
                Ok(decryptor) => {
                    event!(
                        Level::Info,
                        "key_source_accepted",
                        format!(
                            "Key source {} ({}) cleared the first protected unit",
                            start_index + offset + 1,
                            source.kind.label()
                        ),
                        source_index = start_index + offset,
                        source_kind = source.kind.label(),
                        candidate_keys = decryptor.candidate_count(),
                    );
                    self.automatic_next_index.set(start_index + offset + 1);
                    return Ok(decryptor);
                }
                Err(error) => {
                    event!(
                        Level::Warn,
                        "key_source_rejected",
                        format!(
                            "Key source {} ({}) did not work: {}",
                            start_index + offset + 1,
                            source.kind.label(),
                            error.message
                        ),
                        source_index = start_index + offset,
                        source_kind = source.kind.label(),
                        code = error.code,
                    );
                    if is_fatal_auto_key_error(error) {
                        return Err(error);
                    }
                    best_error = Some(pick_more_specific_key_error(best_error, error));
                }
            }
        }

        Err(best_error.unwrap_or(NO_AUTO_KEY_ERROR))
    }

    fn process_clip_chunk(
        &self,
        path: &Path,
        total: u64,
        clip_offset: u64,
        chunk: &mut [u8],
    ) -> Result<(), PipelineError> {
        let chunk_protected = has_protected_packets(chunk);
        let mut decryptors = self.decryptors.borrow_mut();

        if chunk_protected
            && (!total.is_multiple_of(AACS_UNIT_BYTES as u64)
                || !chunk.len().is_multiple_of(AACS_UNIT_BYTES))
        {
            let error = if !decryptors.is_empty()
                || (self.context.is_some() && !self.automatic_sources.is_empty())
            {
                KeyError::new(
                    "invalid_stream",
                    "protected clip must contain whole AACS units",
                )
            } else {
                NO_AUTO_KEY_ERROR
            };
            event!(
                Level::Error,
                "clip_not_unit_aligned",
                format!(
                    "{} has protected packets but is not a whole number of units",
                    display_clip_path(path)
                ),
                clip = display_clip_path(path),
                clip_bytes = total,
                clip_offset = clip_offset,
                chunk_bytes = chunk.len(),
                code = error.code,
            );
            return Err(clip_key_error(path, error));
        }

        if decryptors.is_empty() && !chunk_protected {
            return Ok(());
        }
        if !total.is_multiple_of(AACS_UNIT_BYTES as u64) {
            // Unencrypted clip encountered after a decryptor was cached for an earlier clip.
            return Ok(());
        }

        let units = chunk.as_chunks_mut::<AACS_UNIT_BYTES>().0;
        for index in 0..units.len() {
            let Err(mut error) = self.clear_one(&mut decryptors, &mut units[index]) else {
                continue;
            };
            // A drive can return wrong bytes without reporting an error. Read the
            // rest of this chunk again before giving up on the rip.
            if self.mounted.is_some() && is_bad_data_error(error) {
                // Each fresh read replaces the units, so keep the first read for the
                // report: it shows what failed, not what the last retry returned.
                let first_read = units[index..].to_vec();
                match self.recover_from_fresh_read(
                    path,
                    total,
                    clip_offset,
                    index,
                    units,
                    &mut decryptors,
                    error,
                ) {
                    Ok(()) => continue,
                    Err(last) if last.code == "cancelled" => error = last,
                    Err(_) => units[index..].copy_from_slice(&first_read),
                }
            }
            if error.code != "cancelled" {
                self.report_rejected_unit(
                    path,
                    total,
                    clip_offset,
                    index,
                    units,
                    decryptors.len(),
                    error,
                );
            }
            return Err(clip_key_error(path, error));
        }

        Ok(())
    }

    /// Clears one unit with the cached key sets, resolving another key source if none fit.
    fn clear_one(
        &self,
        decryptors: &mut Vec<UnitDecryptor>,
        unit: &mut [u8; AACS_UNIT_BYTES],
    ) -> Result<(), KeyError> {
        let mut tally = self.tally.get();
        if decryptors.is_empty() {
            if has_protected_packets(unit) {
                let start_idx = self.automatic_next_index.get();
                let resolved = self.resolve_automatic_decryptor_for_unit(unit, start_idx)?;
                decryptors.push(resolved);
                self.decrypting.set(true);
                tally.protected += 1;
            } else {
                tally.clear += 1;
            }
            self.tally.set(tally);
            return Ok(());
        }

        let mut last_verify_err = None;
        // Try the most recently successful decryptor first, then any earlier cached ones
        // (preserving keys across multi-CPS-unit / multi-clip discs).
        for idx in (0..decryptors.len()).rev() {
            match decryptors[idx].clear_unit(unit, self.cancel.as_atomic()) {
                Ok(protected) => {
                    let last = decryptors.len() - 1;
                    if idx != last {
                        decryptors.swap(idx, last);
                        tally.key_switches += 1;
                    }
                    if protected {
                        tally.protected += 1;
                    } else {
                        tally.clear += 1;
                    }
                    self.tally.set(tally);
                    return Ok(());
                }
                Err(error) if error.code == "key_verification_failed" => {
                    last_verify_err = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        let verify_err = last_verify_err.unwrap_or_else(|| {
            KeyError::new(
                "key_verification_failed",
                "no supplied unit key validated the protected transport unit",
            )
        });
        let next_idx = self.automatic_next_index.get();
        if next_idx >= self.automatic_sources.len() {
            return Err(verify_err);
        }
        let fallback = self
            .resolve_automatic_decryptor_for_unit(unit, next_idx)
            .map_err(|fallback_err| {
                if is_fatal_auto_key_error(fallback_err) {
                    fallback_err
                } else {
                    verify_err
                }
            })?;
        decryptors.push(fallback);
        self.decrypting.set(true);
        tally.protected += 1;
        self.tally.set(tally);
        Ok(())
    }

    /// Reads the chunk again from the rejected unit onward and retries that unit.
    #[allow(clippy::too_many_arguments)]
    fn recover_from_fresh_read(
        &self,
        path: &Path,
        total: u64,
        clip_offset: u64,
        index: usize,
        units: &mut [[u8; AACS_UNIT_BYTES]],
        decryptors: &mut Vec<UnitDecryptor>,
        first_error: KeyError,
    ) -> Result<(), KeyError> {
        let unit_offset = clip_offset + (index * AACS_UNIT_BYTES) as u64;
        let clip = display_clip_path(path);
        // Such a read can take several passes, so try longer, and read elsewhere
        // first so the drive cannot answer from its cache.
        let bad_read = is_bad_read(self.tally.get().protected, &units[index..]);
        let (delays, away): (&[Duration], _) = if bad_read {
            (
                &BAD_READ_REREAD_DELAYS,
                Some(seek_away_offset(unit_offset, total)),
            )
        } else {
            (&UNIT_REREAD_DELAYS, None)
        };
        let mut scratch = Vec::new();
        let outcome = recover_units(
            &mut units[index..],
            first_error,
            delays,
            |delay| self.wait_unless_cancelled(delay),
            |buffer| {
                if let Some(offset) = away {
                    scratch.resize(SEEK_AWAY_BYTES, 0);
                    // Only moves the drive. Its data and any error do not matter.
                    let _ =
                        read_clip_prefix(path, offset, &mut scratch, self.cancel.clone_atomic());
                }
                read_clip_prefix(path, unit_offset, buffer, self.cancel.clone_atomic())
            },
            |unit| self.clear_one(decryptors, unit),
            |attempt, changed, result| match result {
                Ok(()) => event!(
                    Level::Warn,
                    "unit_recovered",
                    format!(
                        "{clip} returned bad data at byte {unit_offset} of {total} ({:.1}%); \
                         read {attempt} of the same position was good, so the rip continues",
                        percent(unit_offset, total),
                    ),
                    clip = clip.clone(),
                    clip_offset = unit_offset,
                    clip_sector = unit_offset / 2048,
                    attempt = attempt,
                    code = first_error.code,
                ),
                Err(reason) => event!(
                    Level::Warn,
                    "unit_reread",
                    format!(
                        "{clip} byte {unit_offset}: read {attempt} of the rejected unit {reason}"
                    ),
                    clip = clip.clone(),
                    clip_offset = unit_offset,
                    attempt = attempt,
                    attempts = delays.len(),
                    bytes_changed = changed,
                    read_away = bad_read,
                    result = reason,
                ),
            },
        );
        if outcome.is_ok() {
            self.units_recovered.set(self.units_recovered.get() + 1);
        }
        outcome
    }

    /// Sleeps for `delay`, waking early with a `cancelled` error if the rip is cancelled.
    fn wait_unless_cancelled(&self, delay: Duration) -> Result<(), KeyError> {
        const STEP: Duration = Duration::from_millis(25);
        let deadline = Instant::now() + delay;
        loop {
            if self.is_cancelled() {
                return Err(KeyError::new("cancelled", "the rip was cancelled"));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            thread::sleep(left.min(STEP));
        }
    }

    /// Records where a unit failed and what the surrounding read looked like.
    ///
    /// The shape of the failing unit and of the rest of the read separates a key
    /// problem (framing intact) from bad data off the drive (padding or noise).
    #[allow(clippy::too_many_arguments)]
    fn report_rejected_unit(
        &self,
        path: &Path,
        total: u64,
        clip_offset: u64,
        index: usize,
        units: &[[u8; AACS_UNIT_BYTES]],
        key_sets: usize,
        error: KeyError,
    ) {
        if !uvrip_diag::enabled(Level::Error) {
            return;
        }
        let summary = UnitSummary::of(&units[index]);
        let unit_offset = clip_offset + (index * AACS_UNIT_BYTES) as u64;
        let later = &units[index + 1..];
        let later_bad = later
            .iter()
            .filter(|unit| !UnitSummary::of(unit).plausible())
            .count();
        let tally = self.tally.get();
        let clip = display_clip_path(path);
        // Only a mounted clip can be opened a second time by path.
        let reread = if self.mounted.is_some() {
            reread_unit(path, unit_offset, &units[index], self.cancel.clone_atomic())
        } else {
            Reread::NotAttempted
        };
        event!(
            Level::Error,
            "unit_rejected",
            format!(
                "{clip} failed at byte {unit_offset} of {total} ({:.1}%): the unit looks {}; \
                 {later_bad} of the next {} unit(s) in the same read do not look like disc \
                 content; {} unit(s) of this clip were good before it; {}",
                percent(unit_offset, total),
                summary.shape(),
                later.len(),
                tally.protected + tally.clear,
                reread.sentence(),
            ),
            reread = reread.label(),
            reread_shape = reread.shape(),
            code = error.code,
            clip = clip,
            clip_bytes = total,
            clip_offset = unit_offset,
            clip_sector = unit_offset / 2048,
            unit_shape = summary.shape(),
            unit_protected = summary.protected,
            first_header_valid = summary.first_header_valid,
            sync_packets = summary.sync_packets,
            zero_bytes = summary.zero_bytes,
            read_unit_index = index,
            read_units = units.len(),
            later_units_implausible = later_bad,
            clip_units_protected = tally.protected,
            clip_units_clear = tally.clear,
            key_sets = key_sets,
            key_sources = self.automatic_sources.len(),
            key_sources_tried = self.automatic_next_index.get(),
            rip_bytes_read = self.bytes_read.get(),
        );
    }

    /// Marks the start of a clip once its size is known, before any unit is checked.
    fn begin_clip(&self, clip: &str, total: u64) {
        if self.clip_started.get().is_some() {
            return;
        }
        self.clip_started.set(Some((Instant::now(), total)));
        event!(
            Level::Info,
            "clip_started",
            format!("Reading {clip} ({total} bytes)"),
            clip = clip,
            clip_bytes = total,
            rip_bytes_read = self.bytes_read.get(),
        );
    }

    fn end_clip(&self, clip: &str, result: &Result<(), PipelineError>) {
        let tally = self.tally.get();
        let (elapsed, total) = self
            .clip_started
            .take()
            .map_or((Duration::ZERO, 0), |(started, total)| {
                (started.elapsed(), total)
            });
        match result {
            Ok(()) => event!(
                Level::Info,
                "clip_finished",
                format!(
                    "Finished {clip}: {} protected and {} clear unit(s) in {:.1}s",
                    tally.protected,
                    tally.clear,
                    elapsed.as_secs_f64()
                ),
                clip = clip,
                clip_bytes = total,
                units_protected = tally.protected,
                units_clear = tally.clear,
                key_switches = tally.key_switches,
                units_recovered = self.units_recovered.get(),
                elapsed_ms = elapsed.as_millis() as u64,
            ),
            Err(PipelineError::Cancelled) => {}
            Err(error) => event!(
                Level::Error,
                "clip_failed",
                format!("Stopped in {clip}: {error}"),
                clip = clip,
                clip_bytes = total,
                units_protected = tally.protected,
                units_clear = tally.clear,
                key_switches = tally.key_switches,
                elapsed_ms = elapsed.as_millis() as u64,
                rip_bytes_read = self.bytes_read.get(),
            ),
        }
    }

    fn stream_mounted_clip(
        &self,
        file: &mut (impl Read + Send),
        path: &Path,
        initial: &Metadata,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        let total = initial.len();
        let stop = AtomicBool::new(false);
        let (sender, receiver) = mpsc::sync_channel::<io::Result<Vec<u8>>>(READ_AHEAD_CHUNKS);
        thread::scope(|scope| {
            spawn_clip_reader(scope, file, total, &stop, sender);
            // Dropping the receiver on any exit unblocks a reader waiting on a full queue.
            let receiver = receiver;
            let result = (|| {
                let mut done = 0;
                while done < total {
                    if self.is_cancelled() {
                        return Err(PipelineError::Cancelled);
                    }
                    let waiting = Instant::now();
                    let next_chunk = receiver.recv();
                    let waited = waiting.elapsed();
                    if waited >= SLOW_READ {
                        event!(
                            Level::Warn,
                            "slow_read",
                            format!(
                                "Waited {:.1}s for the read at byte {done} of {}",
                                waited.as_secs_f64(),
                                display_clip_path(path)
                            ),
                            clip = display_clip_path(path),
                            clip_offset = done,
                            waited_ms = waited.as_millis() as u64,
                        );
                    }
                    let mut chunk = next_chunk
                        .map_err(|_| clip_io(path, io::Error::other("clip reader stopped")))?
                        .map_err(|error| {
                            if self.is_cancelled() {
                                PipelineError::Cancelled
                            } else {
                                event!(
                                    Level::Error,
                                    "clip_read_failed",
                                    format!(
                                        "Read failed at byte {done} of {}: {error}",
                                        display_clip_path(path)
                                    ),
                                    clip = display_clip_path(path),
                                    clip_bytes = total,
                                    clip_offset = done,
                                    os_error = i64::from(error.raw_os_error().unwrap_or(0)),
                                    error_kind = format!("{:?}", error.kind()),
                                );
                                clip_io(path, error)
                            }
                        })?;
                    self.process_clip_chunk(path, total, done, &mut chunk)?;
                    done += chunk.len() as u64;
                    self.record_bytes_read(chunk.len() as u64);
                    on_chunk(&chunk, done, total)?;
                }
                Ok(())
            })();
            stop.store(true, Ordering::Release);
            drop(receiver);
            result
        })?;
        let current = fs::metadata(path).map_err(|error| clip_io(path, error))?;
        if current.len() != total || current.modified().ok() != initial.modified().ok() {
            event!(
                Level::Error,
                "clip_changed",
                format!(
                    "{} changed while it was being read",
                    display_clip_path(path)
                ),
                clip = display_clip_path(path),
                bytes_at_open = total,
                bytes_now = current.len(),
            );
            return Err(clip_io(
                path,
                io::Error::other("clip changed while reading"),
            ));
        }
        Ok(())
    }
}

impl<S: BdmvCatalogSource> BdmvSource for RipSource<'_, S> {
    fn read_mpls(&self, playlist_name: &str) -> Result<Vec<u8>, PipelineError> {
        if playlist_name == self.playlist {
            Ok(self.playlist_bytes.clone())
        } else {
            self.catalog.read_mpls(playlist_name)
        }
    }

    fn read_clpi(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.catalog.read_clpi(clip_name)
    }

    fn read_m2ts(&self, clip_name: &str) -> Result<Vec<u8>, PipelineError> {
        self.read_m2ts_with_progress(clip_name, &mut |_, _| Ok(()))
    }

    fn read_m2ts_with_progress(
        &self,
        clip_name: &str,
        on_progress: &mut dyn FnMut(u64, u64) -> Result<(), PipelineError>,
    ) -> Result<Vec<u8>, PipelineError> {
        let mut bytes = Vec::new();
        self.stream_m2ts(clip_name, &mut |chunk, done, total| {
            bytes.extend_from_slice(chunk);
            on_progress(done, total)
        })?;
        Ok(bytes)
    }

    fn stream_m2ts(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        self.tally.set(UnitTally::default());
        self.clip_started.set(None);
        let result = self.stream_clip(clip_name, on_chunk);
        self.end_clip(clip_name, &result);
        result
    }
}

impl<S: BdmvCatalogSource> RipSource<'_, S> {
    fn stream_clip(
        &self,
        clip_name: &str,
        on_chunk: &mut ClipChunkSink<'_>,
    ) -> Result<(), PipelineError> {
        let Some(mounted) = self.mounted else {
            let clip_path = Path::new(clip_name);
            let mut buf = Vec::new();
            return self
                .catalog
                .stream_m2ts(clip_name, &mut |chunk, done, total| {
                    if self.is_cancelled() {
                        return Err(PipelineError::Cancelled);
                    }
                    self.begin_clip(clip_name, total);
                    buf.clear();
                    buf.extend_from_slice(chunk);
                    let clip_offset = done.saturating_sub(buf.len() as u64);
                    self.process_clip_chunk(clip_path, total, clip_offset, &mut buf)?;
                    self.record_bytes_read(buf.len() as u64);
                    on_chunk(&buf, done, total)
                });
        };
        let stem = clip_name.trim();
        let stem = match stem.get(5..) {
            Some(ext) if ext.eq_ignore_ascii_case(".m2ts") => &stem[..5],
            _ => stem,
        };
        if stem.len() != 5 || !stem.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(PipelineError::MissingResource(
                "invalid M2TS clip name".to_owned(),
            ));
        }
        let relative = PathBuf::from("STREAM").join(format!("{stem}.m2ts"));
        if let Some(context) = &self.context {
            let path = context
                .resolve_clip_path(&Path::new("BDMV").join(&relative))
                .map_err(|error| clip_key_error(&relative, error))?;
            let mut file = ContentFile::open(&path)
                .map_err(|error| clip_io(&relative, error))?
                .with_cancel(self.cancel.clone_atomic());
            let initial = file.metadata().map_err(|error| clip_io(&relative, error))?;
            self.begin_clip(clip_name, initial.len());
            self.stream_mounted_clip(&mut file, &path, &initial, on_chunk)
        } else {
            let path = resolve_mounted_stream_path(mounted, stem);
            let mut file = File::open(&path).map_err(|error| clip_io(&path, error))?;
            let initial = file.metadata().map_err(|error| clip_io(&path, error))?;
            self.begin_clip(clip_name, initial.len());
            self.stream_mounted_clip(&mut file, &path, &initial, on_chunk)
        }
    }
}

/// Waits before each fresh read of a clip's first protected unit when it and the
/// rest of its read still look like disc content. That is more often a wrong key,
/// so the rip fails within about 4 s.
const UNIT_REREAD_DELAYS: [Duration; 4] = [
    Duration::ZERO,
    Duration::from_millis(250),
    Duration::from_secs(1),
    Duration::from_secs(3),
];

/// Waits before each fresh read of a bad read: bad bytes the drive returned
/// without an error. A hard spot can take many passes. In one LG rip, four reads
/// of a zero-filled 64 KiB block over 4.25 s stayed bad and the fifth was good. In
/// one Pioneer rip, 24 bad spots in 365 MB recovered after 1 to 7 reads, and the
/// 25th was still bad after 7. About a minute in all.
const BAD_READ_REREAD_DELAYS: [Duration; 12] = [
    Duration::ZERO,
    Duration::from_millis(250),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(3),
    Duration::from_secs(5),
    Duration::from_secs(8),
    Duration::from_secs(8),
    Duration::from_secs(8),
    Duration::from_secs(8),
    Duration::from_secs(8),
    Duration::from_secs(8),
];

/// Bytes read far from a bad read before each fresh read of it, so the drive
/// reads the disc again rather than answering from its read buffer. In that
/// Pioneer rip every failed re-read after a 1 MiB read away returned the same
/// bytes until one was suddenly good, which is the buffer answering. Drive
/// buffers are commonly 4 to 8 MB, so read past that.
const SEEK_AWAY_BYTES: usize = 16 << 20;

/// How far that read starts from the bad unit.
const SEEK_AWAY_DISTANCE: u64 = 256 << 20;

/// 64 KiB, the content reader's block and a Blu-ray ECC cluster.
const READ_BLOCK: u64 = 1 << 16;

/// Whether the rejected unit (first in `units`) or any unit after it in the same
/// read is zeros, a fill byte or noise. That came from the drive: a wrong key
/// leaves every unit's framing intact. A rejected unit can still look encrypted
/// when only its tail, or the blocks after it, came back bad. In one Pioneer rip
/// the rejected unit looked encrypted and 33 of the next 117 units did not.
fn looks_like_bad_read(units: &[[u8; AACS_UNIT_BYTES]]) -> bool {
    units.iter().any(|unit| !UnitSummary::of(unit).plausible())
}

/// Whether a rejected unit is more likely bad bytes from the drive than a wrong
/// key: a key already decrypted units of this clip, or the read holds zeros, a
/// fill byte or noise. Keys are per clip, so a key that decrypted earlier units
/// still fits; misjudging a wrong key costs about 15 s, the reverse a whole rip.
fn is_bad_read(decrypted_in_clip: u64, units: &[[u8; AACS_UNIT_BYTES]]) -> bool {
    decrypted_in_clip > 0 || looks_like_bad_read(units)
}

/// Errors that bad bytes from the drive can cause, as opposed to a missing key.
/// `protected_media` is a protected unit without its clear header, which noise or
/// a fill byte with the top bits set produces.
fn is_bad_data_error(error: KeyError) -> bool {
    matches!(
        error.code,
        "key_verification_failed" | "invalid_stream" | "protected_media"
    )
}

/// Picks a block-aligned clip offset `SEEK_AWAY_DISTANCE` before the unit, or
/// after it when the unit is near the start, or the clip start when the clip is
/// too short for either.
fn seek_away_offset(unit_offset: u64, total: u64) -> u64 {
    let away = if unit_offset >= SEEK_AWAY_DISTANCE {
        unit_offset - SEEK_AWAY_DISTANCE
    } else if unit_offset + SEEK_AWAY_DISTANCE + SEEK_AWAY_BYTES as u64 <= total {
        unit_offset + SEEK_AWAY_DISTANCE
    } else {
        0
    };
    away / READ_BLOCK * READ_BLOCK
}

/// Reads from `offset` with a new content reader, which bypasses the Windows file
/// cache, so a cached bad read cannot come back. `cancel` also stops the reader's
/// own retries of a read error. See [`read_prefix`].
/// Reads `total` bytes in `READ_BYTES` chunks on a thread of its own until `stop` is set.
/// The thread logs to the caller's engine log, so read retries and failures inside the
/// file's reads are in the rip's log.
fn spawn_clip_reader<'scope>(
    scope: &'scope thread::Scope<'scope, '_>,
    file: &'scope mut (impl Read + Send),
    total: u64,
    stop: &'scope AtomicBool,
    sender: mpsc::SyncSender<io::Result<Vec<u8>>>,
) {
    let sink = uvrip_diag::current();
    scope.spawn(move || {
        let _events = sink.map(uvrip_diag::install);
        let mut remaining = total;
        while remaining > 0 && !stop.load(Ordering::Acquire) {
            let mut chunk = vec![0; remaining.min(READ_BYTES as u64) as usize];
            let result = file.read_exact(&mut chunk).map(|()| chunk);
            let failed = result.is_err();
            remaining -= result.as_ref().map_or(0, |chunk| chunk.len() as u64);
            if sender.send(result).is_err() || failed {
                return;
            }
        }
    });
}

fn read_clip_prefix(
    path: &Path,
    offset: u64,
    buffer: &mut [u8],
    cancel: Arc<AtomicBool>,
) -> io::Result<usize> {
    let mut file = ContentFile::open(path)?.with_cancel(cancel);
    file.seek(SeekFrom::Start(offset))?;
    read_prefix(&mut file, buffer)
}

/// Fills `buffer` until it is full, the source ends or a read fails, and returns
/// how many bytes arrived. A failure after some bytes keeps them, so one bad block
/// later in a chunk does not throw away good blocks before it. A failure before
/// any bytes is returned as the error.
fn read_prefix(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if filled == 0 => return Err(error),
            Err(_) => break,
        }
    }
    Ok(filled)
}

/// Replaces `units` with fresh reads until the first unit clears or the delays run out.
///
/// `units` starts at the rejected unit and runs to the end of the chunk, so units
/// after it are refreshed by the same read. `wait` sleeps for each delay and stops
/// recovery with its error when the rip is cancelled. `fetch` returns how many
/// bytes it read from the start of the buffer; only whole units that arrived are
/// replaced, and a read that misses the first unit leaves `units` untouched.
/// `note` receives the 1-based attempt, whether the first unit's bytes changed,
/// and the outcome.
fn recover_units(
    units: &mut [[u8; AACS_UNIT_BYTES]],
    first_error: KeyError,
    delays: &[Duration],
    mut wait: impl FnMut(Duration) -> Result<(), KeyError>,
    mut fetch: impl FnMut(&mut [u8]) -> io::Result<usize>,
    mut clear: impl FnMut(&mut [u8; AACS_UNIT_BYTES]) -> Result<(), KeyError>,
    mut note: impl FnMut(usize, bool, Result<(), &'static str>),
) -> Result<(), KeyError> {
    let mut last = first_error;
    let mut fresh = vec![0_u8; units.len() * AACS_UNIT_BYTES];
    for (attempt, delay) in delays.iter().enumerate() {
        let attempt = attempt + 1;
        wait(*delay)?;
        let whole = match fetch(&mut fresh) {
            Ok(read) if read >= AACS_UNIT_BYTES => read / AACS_UNIT_BYTES,
            _ => {
                note(attempt, false, Err("failed"));
                continue;
            }
        };
        let changed = fresh[..AACS_UNIT_BYTES] != units[0];
        let bytes = whole * AACS_UNIT_BYTES;
        units[..whole]
            .as_flattened_mut()
            .copy_from_slice(&fresh[..bytes]);
        match clear(&mut units[0]) {
            Ok(()) => {
                note(attempt, changed, Ok(()));
                return Ok(());
            }
            Err(error) if error.code == "cancelled" => return Err(error),
            Err(error) => {
                last = error;
                note(
                    attempt,
                    changed,
                    Err(if changed {
                        "returned different bytes that were also rejected"
                    } else {
                        "returned the same bytes"
                    }),
                );
            }
        }
    }
    Err(last)
}

/// Result of reading a rejected unit from the source a second time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reread {
    NotAttempted,
    Failed,
    /// The same bytes came back, so the fault is stable: the data or the key.
    Identical,
    /// Different bytes came back, so the first read was bad.
    Different(&'static str),
}

impl Reread {
    const fn label(self) -> &'static str {
        match self {
            Self::NotAttempted => "not_attempted",
            Self::Failed => "failed",
            Self::Identical => "identical",
            Self::Different(_) => "different",
        }
    }

    const fn shape(self) -> &'static str {
        match self {
            Self::Different(shape) => shape,
            _ => "",
        }
    }

    fn sentence(self) -> String {
        match self {
            Self::NotAttempted => "the unit was not read again".to_owned(),
            Self::Failed => "another read of the unit failed".to_owned(),
            Self::Identical => "another read returned the same bytes".to_owned(),
            Self::Different(shape) => {
                format!("another read returned different bytes (now {shape})")
            }
        }
    }
}

/// Reads the unit once more around the Windows file cache, which would otherwise
/// hand back the same bytes and make every bad read look stable.
fn reread_unit(
    path: &Path,
    offset: u64,
    original: &[u8; AACS_UNIT_BYTES],
    cancel: Arc<AtomicBool>,
) -> Reread {
    let mut second = [0_u8; AACS_UNIT_BYTES];
    match read_clip_prefix(path, offset, &mut second, cancel) {
        Ok(AACS_UNIT_BYTES) if second == *original => Reread::Identical,
        Ok(AACS_UNIT_BYTES) => Reread::Different(UnitSummary::of(&second).shape()),
        _ => Reread::Failed,
    }
}

fn percent(done: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        done as f64 * 100.0 / total as f64
    }
}

fn has_protected_packets(bytes: &[u8]) -> bool {
    bytes
        .as_chunks::<PACKET_BYTES>()
        .0
        .iter()
        .any(|packet| packet[4] == 0x47 && packet[0] & 0xc0 != 0)
}

fn is_fatal_auto_key_error(error: KeyError) -> bool {
    matches!(
        error.code,
        "cancelled" | "stale_media" | "protected_media" | "invalid_stream"
    )
}

fn key_error_specificity(code: &str) -> u8 {
    match code {
        "key_verification_failed" => 4,
        "hk_cache_invalid" | "keydb_invalid" | "hk_invalid" => 3,
        "hk_cache_unsupported" => 2,
        "key_unavailable" => 1,
        _ => 0,
    }
}

fn pick_more_specific_key_error(current: Option<KeyError>, next: KeyError) -> KeyError {
    match current {
        Some(existing)
            if key_error_specificity(existing.code) >= key_error_specificity(next.code) =>
        {
            existing
        }
        _ => next,
    }
}

fn resolve_mounted_stream_path(mounted: &Path, stem: &str) -> PathBuf {
    for dir_name in ["STREAM", "stream"] {
        let stream_dir = mounted.join(dir_name);
        for ext in [".m2ts", ".M2TS"] {
            let candidate = stream_dir.join(format!("{stem}{ext}"));
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    mounted.join("STREAM").join(format!("{stem}.m2ts"))
}

fn display_clip_path(path: &Path) -> String {
    let raw = path.display().to_string();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc}");
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return rest.to_owned();
        }
    }
    raw
}

fn clip_io(path: &Path, source: io::Error) -> PipelineError {
    PipelineError::Io {
        path: display_clip_path(path),
        source,
    }
}

fn clip_key_error(path: &Path, error: KeyError) -> PipelineError {
    clip_io(path, io::Error::other(error))
}

fn nonempty_env_path(name: &str) -> Option<PathBuf> {
    let raw = std::env::var_os(name)?;
    if raw.is_empty() || raw.to_str().is_some_and(|s| s.trim().is_empty()) {
        return None;
    }
    Some(PathBuf::from(raw))
}

fn push_if_regular_file(out: &mut Vec<AutoKeySource>, kind: AutoKeyKind, path: PathBuf) {
    if path.is_file()
        && !out
            .iter()
            .any(|existing| existing.kind == kind && existing.path == path)
    {
        out.push(AutoKeySource { kind, path });
    }
}

fn discover_automatic_key_sources() -> Vec<AutoKeySource> {
    let env = KeyDiscoveryEnv::from_process();
    discover_key_sources_for_os(&env, DiscoveryPlatform::current())
}

fn discover_key_sources_for_os(
    env: &KeyDiscoveryEnv,
    platform: DiscoveryPlatform,
) -> Vec<AutoKeySource> {
    let mut sources = Vec::new();

    if let Some(path) = &env.uvrip_keydb {
        push_if_regular_file(&mut sources, AutoKeyKind::KeyDb, path.clone());
    }

    if let Some(path) = &env.hk_cache {
        push_if_regular_file(&mut sources, AutoKeyKind::HkCache, path.clone());
    }

    match platform {
        DiscoveryPlatform::Windows => {
            if let Some(appdata) = &env.appdata {
                push_if_regular_file(
                    &mut sources,
                    AutoKeyKind::KeyDb,
                    appdata.join("aacs").join("KEYDB.cfg"),
                );
            }
            if let Some(programdata) = &env.programdata {
                push_if_regular_file(
                    &mut sources,
                    AutoKeyKind::KeyDb,
                    programdata.join("aacs").join("KEYDB.cfg"),
                );
            }
            if let Some(home) = &env.userprofile {
                push_if_regular_file(
                    &mut sources,
                    AutoKeyKind::KeyDb,
                    home.join(".config").join("aacs").join("KEYDB.cfg"),
                );
            }
        }
        DiscoveryPlatform::MacOs => {
            if let Some(home) = &env.home {
                push_if_regular_file(
                    &mut sources,
                    AutoKeyKind::KeyDb,
                    home.join("Library")
                        .join("Preferences")
                        .join("aacs")
                        .join("KEYDB.cfg"),
                );
                push_if_regular_file(
                    &mut sources,
                    AutoKeyKind::KeyDb,
                    home.join(".config").join("aacs").join("KEYDB.cfg"),
                );
            }
        }
        DiscoveryPlatform::Unix => {
            if let Some(xdg) = &env.xdg_config_home {
                push_if_regular_file(
                    &mut sources,
                    AutoKeyKind::KeyDb,
                    xdg.join("aacs").join("KEYDB.cfg"),
                );
            }
            if let Some(home) = &env.home {
                push_if_regular_file(
                    &mut sources,
                    AutoKeyKind::KeyDb,
                    home.join(".config").join("aacs").join("KEYDB.cfg"),
                );
            }
        }
    }

    sources
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "uvrip-rip-source-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn write_file(&self, rel: &str) -> PathBuf {
            let full = self.0.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent dirs");
            }
            fs::write(&full, b"placeholder").expect("write placeholder file");
            full
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn discovery_order_windows_prefers_env_then_archive_then_appdata_then_programdata() {
        // Regression: enforces Windows auto-discovery priority without reading real user directories.
        let root = TempRoot::new("win-order");
        let env_keydb = root.write_file("override/custom.cfg");
        let userprofile = root.0.join("Users/Alice");
        let archive = root.write_file("override/keys.tar");
        let appdata = root.0.join("AppData/Roaming");
        let appdata_keydb = root.write_file("AppData/Roaming/aacs/KEYDB.cfg");
        let programdata = root.0.join("ProgramData");
        let programdata_keydb = root.write_file("ProgramData/aacs/KEYDB.cfg");

        let env = KeyDiscoveryEnv {
            hk_cache: Some(archive.clone()),
            uvrip_keydb: Some(env_keydb.clone()),
            userprofile: Some(userprofile),
            appdata: Some(appdata),
            programdata: Some(programdata),
            ..KeyDiscoveryEnv::default()
        };
        let found = discover_key_sources_for_os(&env, DiscoveryPlatform::Windows);
        assert_eq!(
            found,
            vec![
                AutoKeySource {
                    kind: AutoKeyKind::KeyDb,
                    path: env_keydb,
                },
                AutoKeySource {
                    kind: AutoKeyKind::HkCache,
                    path: archive,
                },
                AutoKeySource {
                    kind: AutoKeyKind::KeyDb,
                    path: appdata_keydb,
                },
                AutoKeySource {
                    kind: AutoKeyKind::KeyDb,
                    path: programdata_keydb,
                },
            ]
        );
    }

    #[test]
    fn discovery_order_macos_prefers_env_then_archive_then_preferences_then_dot_config() {
        // Regression: verifies macOS discovery order (Library/Preferences before ~/.config).
        let root = TempRoot::new("macos-order");
        let env_keydb = root.write_file("env/KEYDB.cfg");
        let home = root.0.join("Users/Bob");
        let archive = root.write_file("override/keys.tar");
        let prefs_keydb = root.write_file("Users/Bob/Library/Preferences/aacs/KEYDB.cfg");
        let dot_config_keydb = root.write_file("Users/Bob/.config/aacs/KEYDB.cfg");

        let env = KeyDiscoveryEnv {
            hk_cache: Some(archive.clone()),
            uvrip_keydb: Some(env_keydb.clone()),
            home: Some(home),
            ..KeyDiscoveryEnv::default()
        };
        let found = discover_key_sources_for_os(&env, DiscoveryPlatform::MacOs);
        assert_eq!(
            found,
            vec![
                AutoKeySource {
                    kind: AutoKeyKind::KeyDb,
                    path: env_keydb,
                },
                AutoKeySource {
                    kind: AutoKeyKind::HkCache,
                    path: archive,
                },
                AutoKeySource {
                    kind: AutoKeyKind::KeyDb,
                    path: prefs_keydb,
                },
                AutoKeySource {
                    kind: AutoKeyKind::KeyDb,
                    path: dot_config_keydb,
                },
            ]
        );
    }

    #[test]
    fn discovery_order_unix_respects_xdg_deduplicates_and_skips_missing_or_directory_paths() {
        // Regression: verifies Linux XDG_CONFIG_HOME precedence, deduplication against ~/.config,
        // and skipping non-existent or directory paths in UVRIP_KEYDB.
        let root = TempRoot::new("unix-order");
        let home = root.0.join("home/carol");
        let xdg = root.0.join("xdg");
        let xdg_keydb = root.write_file("xdg/aacs/KEYDB.cfg");
        let home_keydb = root.write_file("home/carol/.config/aacs/KEYDB.cfg");
        let archive = root.write_file("override/keys.tar");
        let dir_not_file = root.0.join("not-a-file-dir");
        fs::create_dir_all(&dir_not_file).expect("create dir");

        // Directory in UVRIP_KEYDB must be ignored cleanly; XDG takes precedence over ~/.config.
        let env = KeyDiscoveryEnv {
            hk_cache: Some(archive.clone()),
            uvrip_keydb: Some(dir_not_file),
            home: Some(home.clone()),
            xdg_config_home: Some(xdg),
            ..KeyDiscoveryEnv::default()
        };
        let found = discover_key_sources_for_os(&env, DiscoveryPlatform::Unix);
        assert_eq!(
            found,
            vec![
                AutoKeySource {
                    kind: AutoKeyKind::HkCache,
                    path: archive,
                },
                AutoKeySource {
                    kind: AutoKeyKind::KeyDb,
                    path: xdg_keydb,
                },
                AutoKeySource {
                    kind: AutoKeyKind::KeyDb,
                    path: home_keydb.clone(),
                },
            ]
        );

        // When UVRIP_KEYDB and XDG_CONFIG_HOME point to ~/.config/aacs/KEYDB.cfg,
        // it appears once at highest priority without duplicate entries.
        let dedup_env = KeyDiscoveryEnv {
            uvrip_keydb: Some(home_keydb.clone()),
            home: Some(home.clone()),
            xdg_config_home: Some(home.join(".config")),
            ..KeyDiscoveryEnv::default()
        };
        let dedup_found = discover_key_sources_for_os(&dedup_env, DiscoveryPlatform::Unix);
        assert_eq!(
            dedup_found,
            vec![AutoKeySource {
                kind: AutoKeyKind::KeyDb,
                path: home_keydb,
            },]
        );
    }

    fn verify_error() -> KeyError {
        KeyError::new("key_verification_failed", "rejected")
    }

    #[test]
    fn a_fresh_read_replaces_a_bad_unit_and_the_units_after_it() {
        let good = [[7_u8; AACS_UNIT_BYTES], [8_u8; AACS_UNIT_BYTES]];
        let mut units = [[0xee_u8; AACS_UNIT_BYTES], [0xee_u8; AACS_UNIT_BYTES]];
        let mut reads = 0;
        let mut notes = Vec::new();
        let result = recover_units(
            &mut units,
            verify_error(),
            &[Duration::ZERO; 3],
            |_| Ok(()),
            |buffer| {
                reads += 1;
                if reads == 1 {
                    // First retry: the drive still returns the bad bytes.
                    buffer.fill(0xee);
                } else {
                    buffer.copy_from_slice(good.as_flattened());
                }
                Ok(buffer.len())
            },
            |unit| {
                if unit[0] == 7 {
                    Ok(())
                } else {
                    Err(verify_error())
                }
            },
            |attempt, changed, outcome| notes.push((attempt, changed, outcome.is_ok())),
        );
        assert!(result.is_ok());
        assert_eq!(units, good);
        assert_eq!(notes, [(1, false, false), (2, true, true)]);
    }

    #[test]
    fn a_unit_that_stays_bad_fails_with_the_last_error_and_keeps_its_bytes_on_read_errors() {
        let mut units = [[0xee_u8; AACS_UNIT_BYTES]];
        let mut notes = Vec::new();
        let result = recover_units(
            &mut units,
            verify_error(),
            &[Duration::ZERO; 2],
            |_| Ok(()),
            |buffer| {
                buffer.fill(1);
                Err(io::Error::other("drive gone"))
            },
            |_| unreachable!("a failed read must not be retried against the keys"),
            |attempt, changed, outcome| notes.push((attempt, changed, outcome.is_ok())),
        );
        assert_eq!(result.unwrap_err().code, "key_verification_failed");
        assert_eq!(units, [[0xee_u8; AACS_UNIT_BYTES]]);
        assert_eq!(notes, [(1, false, false), (2, false, false)]);
    }

    #[test]
    fn cancelling_during_recovery_stops_at_once() {
        let mut units = [[0xee_u8; AACS_UNIT_BYTES]];
        let mut reads = 0;
        let result = recover_units(
            &mut units,
            verify_error(),
            &[Duration::ZERO; 3],
            |_| Ok(()),
            |buffer| {
                reads += 1;
                Ok(buffer.len())
            },
            |_| Err(KeyError::new("cancelled", "cancelled")),
            |_, _, _| {},
        );
        assert_eq!(result.unwrap_err().code, "cancelled");
        assert_eq!(reads, 1);
    }

    #[test]
    fn a_read_that_fails_partway_still_replaces_the_units_that_arrived() {
        let mut units = vec![[0_u8; AACS_UNIT_BYTES]; 3];
        let result = recover_units(
            &mut units,
            verify_error(),
            &[Duration::ZERO],
            |_| Ok(()),
            |buffer| {
                // One whole unit and part of the next, then the read failed.
                buffer.fill(9);
                Ok(AACS_UNIT_BYTES + 100)
            },
            |unit| {
                if unit[0] == 9 {
                    Ok(())
                } else {
                    Err(verify_error())
                }
            },
            |_, _, _| {},
        );
        assert!(result.is_ok());
        assert_eq!(units[0], [9; AACS_UNIT_BYTES]);
        // The later units keep their old bytes; the main loop checks them next.
        assert_eq!(units[1..], [[0; AACS_UNIT_BYTES]; 2]);
    }

    #[test]
    fn a_read_that_misses_the_first_unit_counts_as_failed() {
        let mut units = [[0xee_u8; AACS_UNIT_BYTES]];
        let mut notes = Vec::new();
        let result = recover_units(
            &mut units,
            verify_error(),
            &[Duration::ZERO; 2],
            |_| Ok(()),
            |buffer| {
                buffer.fill(1);
                Ok(AACS_UNIT_BYTES - 1)
            },
            |_| unreachable!("a short read must not be retried against the keys"),
            |attempt, changed, outcome| notes.push((attempt, changed, outcome.is_ok())),
        );
        assert_eq!(result.unwrap_err().code, "key_verification_failed");
        assert_eq!(units, [[0xee_u8; AACS_UNIT_BYTES]]);
        assert_eq!(notes, [(1, false, false), (2, false, false)]);
    }

    #[test]
    fn cancelling_while_waiting_stops_before_the_next_read() {
        let mut units = [[0xee_u8; AACS_UNIT_BYTES]];
        let mut waits = Vec::new();
        let result = recover_units(
            &mut units,
            verify_error(),
            &[Duration::ZERO, Duration::from_secs(8)],
            |delay| {
                waits.push(delay);
                if delay.is_zero() {
                    Ok(())
                } else {
                    Err(KeyError::new("cancelled", "cancelled"))
                }
            },
            |buffer| {
                buffer.fill(0xee);
                Ok(buffer.len())
            },
            |_| Err(verify_error()),
            |_, _, _| {},
        );
        assert_eq!(result.unwrap_err().code, "cancelled");
        assert_eq!(waits, [Duration::ZERO, Duration::from_secs(8)]);
    }

    #[test]
    fn bad_reads_get_more_attempts_than_a_unit_that_looks_like_disc_content() {
        let total = |delays: &[Duration]| delays.iter().sum::<Duration>();
        assert!(BAD_READ_REREAD_DELAYS.len() > UNIT_REREAD_DELAYS.len());
        // A wrong key still fails within about 4 s.
        assert!(total(&UNIT_REREAD_DELAYS) < Duration::from_secs(5));
        // The Pioneer spot that was still bad after 7 reads gets more.
        assert!(BAD_READ_REREAD_DELAYS.len() > 7);
        assert!(total(&BAD_READ_REREAD_DELAYS) <= Duration::from_secs(60));
        assert!(!UnitSummary::of(&[0; AACS_UNIT_BYTES]).plausible());
    }

    /// A clear unit with every packet in sync.
    fn framed_unit() -> [u8; AACS_UNIT_BYTES] {
        let mut unit = [0x11; AACS_UNIT_BYTES];
        for packet in unit.as_chunks_mut::<192>().0 {
            packet[4] = 0x47;
        }
        unit
    }

    /// A protected unit whose clear first header is intact, as a wrong key leaves it.
    fn encrypted_unit() -> [u8; AACS_UNIT_BYTES] {
        let mut unit = framed_unit();
        unit[0] = 0xc0;
        unit[5] = 0;
        unit[7] = 0x10;
        unit
    }

    #[test]
    fn a_bad_block_after_an_encrypted_looking_unit_is_a_bad_read() {
        assert_eq!(UnitSummary::of(&encrypted_unit()).shape(), "encrypted");
        assert_eq!(UnitSummary::of(&framed_unit()).shape(), "framed");
        // Every unit intact: the key is the likelier cause, so recovery stays short.
        let intact = vec![encrypted_unit(), framed_unit(), encrypted_unit()];
        assert!(!looks_like_bad_read(&intact));
        // Pioneer: the rejected unit looked encrypted, and later units in the read did not.
        let tail_bad = vec![encrypted_unit(), framed_unit(), [0; AACS_UNIT_BYTES]];
        assert!(looks_like_bad_read(&tail_bad));
        // LG: the rejected unit itself was zeros.
        assert!(looks_like_bad_read(&[[0; AACS_UNIT_BYTES]]));
    }

    #[test]
    fn a_rejection_after_this_clip_decrypted_units_is_a_bad_read() {
        let intact = vec![encrypted_unit(), framed_unit(), encrypted_unit()];
        // The clip's first protected unit: a wrong key is still the likelier cause.
        assert!(!is_bad_read(0, &intact));
        // A key that decrypted earlier units of this clip still fits.
        assert!(is_bad_read(1, &intact));
        assert!(is_bad_read(0, &[[0; AACS_UNIT_BYTES]]));
    }

    #[test]
    fn a_protected_unit_without_its_clear_header_is_bad_data() {
        let code = |code| is_bad_data_error(KeyError::new(code, ""));
        assert!(code("key_verification_failed"));
        assert!(code("invalid_stream"));
        assert!(code("protected_media"));
        // Reading again cannot help these.
        assert!(!code("key_unavailable"));
        assert!(!code("cancelled"));
        assert!(!code("stale_media"));
    }

    #[test]
    fn the_read_away_lands_far_from_the_unit_and_inside_the_clip() {
        let gib = 1_u64 << 30;
        // The failing LG unit: block 440,112 of a 94.7 GB clip.
        assert_eq!(
            seek_away_offset(28_843_180_032, 94_723_657_728),
            28_843_180_032 - SEEK_AWAY_DISTANCE
        );
        // Near the start, it reads ahead instead.
        assert_eq!(seek_away_offset(6144, gib), SEEK_AWAY_DISTANCE);
        // A short clip falls back to its start.
        assert_eq!(seek_away_offset(6144, 64 << 20), 0);
        // Always block-aligned.
        assert_eq!(
            seek_away_offset(SEEK_AWAY_DISTANCE + 6144, gib) % READ_BLOCK,
            0
        );
    }

    struct FailsAfter {
        data: Vec<u8>,
        served: usize,
    }

    impl Read for FailsAfter {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.served == self.data.len() {
                return Err(io::Error::other("data error"));
            }
            let n = out.len().min(self.data.len() - self.served).min(4096);
            out[..n].copy_from_slice(&self.data[self.served..self.served + n]);
            self.served += n;
            Ok(n)
        }
    }

    #[test]
    fn read_prefix_keeps_bytes_read_before_an_error() {
        let mut reader = FailsAfter {
            data: vec![5; 10_000],
            served: 0,
        };
        let mut buffer = vec![0; 20_000];
        assert_eq!(read_prefix(&mut reader, &mut buffer).unwrap(), 10_000);
        assert!(buffer[..10_000].iter().all(|byte| *byte == 5));
        let mut empty = FailsAfter {
            data: Vec::new(),
            served: 0,
        };
        assert!(read_prefix(&mut empty, &mut buffer).is_err());
    }

    #[test]
    fn the_clip_reader_logs_to_the_rip_log() {
        struct Names(std::sync::Mutex<Vec<&'static str>>);
        impl uvrip_diag::Sink for Names {
            fn record(&self, event: &uvrip_diag::Event) {
                self.0.lock().unwrap().push(event.name);
            }
        }
        // Stands in for a disc file whose read retries and logs before it succeeds.
        struct RetriedRead;
        impl Read for RetriedRead {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                event!(Level::Warn, "read_retry", "retry 1 of 8");
                out.fill(0);
                Ok(out.len())
            }
        }
        let names = Arc::new(Names(std::sync::Mutex::new(Vec::new())));
        let _log = uvrip_diag::install(names.clone());
        let stop = AtomicBool::new(false);
        let (sender, receiver) = mpsc::sync_channel(READ_AHEAD_CHUNKS);
        let mut file = RetriedRead;
        thread::scope(|scope| {
            spawn_clip_reader(scope, &mut file, 16, &stop, sender);
            assert_eq!(receiver.recv().unwrap().unwrap().len(), 16);
        });
        assert_eq!(*names.0.lock().unwrap(), ["read_retry"]);
    }

    #[test]
    fn read_clip_prefix_reads_from_the_offset_and_stops_at_the_end() {
        let path = std::env::temp_dir().join(format!(
            "uvrip-read-prefix-{}-{:?}.bin",
            std::process::id(),
            thread::current().id()
        ));
        let bytes: Vec<u8> = (0..200_000_u32).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &bytes).unwrap();
        let mut buffer = vec![0; 100_000];
        let read = read_clip_prefix(&path, 150_000, &mut buffer, Arc::default());
        let _ = fs::remove_file(&path);
        assert_eq!(read.unwrap(), 50_000);
        assert_eq!(buffer[..50_000], bytes[150_000..]);
    }

    #[test]
    fn display_clip_path_strips_windows_verbatim_prefixes() {
        assert_eq!(
            display_clip_path(Path::new(r"\\?\M:\BDMV\STREAM\00060.m2ts")),
            r"M:\BDMV\STREAM\00060.m2ts"
        );
        assert_eq!(
            display_clip_path(Path::new(r"\\?\UNC\nas\rips\BDMV\STREAM\00001.m2ts")),
            r"\\nas\rips\BDMV\STREAM\00001.m2ts"
        );
        assert_eq!(
            display_clip_path(Path::new(r"\\?\GLOBALROOT\Device\CdRom0")),
            r"\\?\GLOBALROOT\Device\CdRom0"
        );
        assert_eq!(
            display_clip_path(Path::new("/mnt/disc/BDMV/STREAM/00001.m2ts")),
            "/mnt/disc/BDMV/STREAM/00001.m2ts"
        );
    }
}
