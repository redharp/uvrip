//! Pure Audio Blu-ray disc classification, STN audio format decoding,
//! album metadata assembly, and audio extraction orchestration.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use uvrip_audio_dsp::TrackTags;
use uvrip_bdmv_mux::audio_extract::{
    extract_bdmv_audio_tracks, AudioExtractFormat, AudioExtractOptions, AudioExtractSummary,
};
use uvrip_bdmv_mux::mpls::{parse_mpls, MplsPlaylist, StnStream, PID_DV_EL, SUB_PATH_TYPE_DV_EL};
use uvrip_bdmv_mux::pipeline::{
    PipelineError, CODING_AC3, CODING_DTS, CODING_DTS_HD_HR, CODING_DTS_HD_MA, CODING_EAC3,
    CODING_EAC3_SECONDARY, CODING_LPCM, CODING_PGS, CODING_TRUEHD,
};
use uvrip_diag::{event, Level};
use uvrip_domain::{AudioMode, AudioOutputFormat, DiscType, TitleInfo};

use super::bdmt::{
    contains_bd_audio_marker, is_generic_disc_name, parse_bdj_album_manifests, BdmtMetadata,
};
use super::{
    map_pipeline_error, picked_pids, policy_pids, round_positive_u64, title_tracks,
    BdmvCatalogSource, RipProgressTracker,
};
use crate::protocol::{
    AlbumChapterInfo, AlbumInfo, AudioOutputEntry, EngineError, ProgressFrame, ProtocolError,
    RipOutput, RipRequest,
};
use crate::rip_source::RipSource;

const MOVIE_LENGTH_DISQUALIFIER_SECS: u64 = 30 * 60;
const MOVIE_VIDEO_BITRATE_DISQUALIFIER_MBPS: f64 = 8.0;
const MULTI_LOSSLESS_MAX_VIDEO_MBPS: f64 = 3.0;
const STATIC_ALBUM_MAX_VIDEO_MBPS: f64 = 1.5;
const EXPLICIT_MARKER_MAX_VIDEO_MBPS: f64 = 6.0;

/// Decodes BD-ROM MPLS `STN` audio presentation layout (upper nibble) and
/// sampling rate in Hz (lower nibble) from [`StnStream::format_byte`].
#[must_use]
pub(crate) fn decode_audio_stn_format(format_byte: u8) -> (Option<String>, Option<u32>) {
    let channels = match format_byte >> 4 {
        0x1 => Some("1.0".to_owned()),
        0x3 => Some("2.0".to_owned()),
        0x6 => Some("5.1/7.1".to_owned()),
        0xC => Some("2.0+5.1/7.1".to_owned()),
        _ => None,
    };
    let sample_rate_hz = match format_byte & 0x0F {
        0x1 => Some(48_000),
        0x4 | 0xE => Some(96_000),
        0x5 | 0xC => Some(192_000),
        _ => None,
    };
    (channels, sample_rate_hz)
}

/// Pair of scanned [`TitleInfo`] and its parsed [`MplsPlaylist`] used for disc classification.
pub(crate) struct ScannedPlaylistSummary<'a> {
    pub title: &'a TitleInfo,
    pub playlist: &'a MplsPlaylist,
}

#[derive(Debug, Clone)]
struct PlaylistMediaProfile {
    duration_seconds: u64,
    size_bytes: u64,
    chapters: u32,
    video_count: usize,
    audio_count: usize,
    lossless_audio_count: usize,
    pg_subtitle_count: usize,
    has_dv_el: bool,
    estimated_video_mbps: Option<f64>,
}

const fn is_lossless_audio_coding(coding_type: u8) -> bool {
    matches!(coding_type, CODING_LPCM | CODING_TRUEHD | CODING_DTS_HD_MA)
}

fn estimate_stream_bitrate_mbps(stream: &StnStream) -> f64 {
    let rate_nibble = stream.format_byte & 0x0F;
    let chan_nibble = stream.format_byte >> 4;
    let sample_rate_khz = match rate_nibble {
        0x4 | 0xE => 96.0,
        0x5 | 0xC => 192.0,
        _ => 48.0,
    };
    let channels = match chan_nibble {
        0x1 => 1.0,
        0x6 | 0xC => 6.0,
        _ => 2.0,
    };
    let high_rate = sample_rate_khz >= 96.0;
    let multi_channel = matches!(chan_nibble, 0x6 | 0xC);
    match stream.coding_type {
        // STN does not carry LPCM bit depth. Use a conservative 16-bit floor at 48 kHz so
        // standard movie/TV LPCM tracks never depress estimated video bitrate into false
        // positives, while 96/192 kHz high-res Blu-ray LPCM is 24-bit in practice.
        CODING_LPCM => {
            let bits = if high_rate { 24.0 } else { 16.0 };
            channels * sample_rate_khz * bits / 1_000.0
        }
        CODING_TRUEHD | CODING_DTS_HD_MA => match (multi_channel, high_rate) {
            (true, true) => 6.0,
            (true, false) => 4.0,
            (false, true) => 3.0,
            (false, false) => 1.8,
        },
        CODING_DTS_HD_HR => 2.0,
        CODING_DTS => 1.5,
        CODING_AC3 => 0.448,
        _ => 0.64,
    }
}

fn playlist_media_profile(entry: &ScannedPlaylistSummary<'_>) -> PlaylistMediaProfile {
    let playlist = entry.playlist;
    let mut video_pids = BTreeSet::new();
    let mut audio_streams: BTreeMap<u16, &StnStream> = BTreeMap::new();
    let mut pg_pids = BTreeSet::new();
    let mut has_dv_el = playlist
        .sub_paths
        .iter()
        .any(|sp| sp.sub_path_type == SUB_PATH_TYPE_DV_EL);

    for item in &playlist.play_items {
        if !item.stn.dv_streams.is_empty()
            || item
                .stn
                .secondary_video
                .iter()
                .any(|stream| stream.pid == PID_DV_EL)
        {
            has_dv_el = true;
        }
        for stream in &item.stn.primary_video {
            video_pids.insert(stream.pid);
        }
        for stream in &item.stn.primary_audio {
            audio_streams.entry(stream.pid).or_insert(stream);
        }
        for stream in &item.stn.pg_streams {
            if stream.coding_type == CODING_PGS {
                pg_pids.insert(stream.pid);
            }
        }
    }

    let lossless_audio_count = audio_streams
        .values()
        .filter(|stream| is_lossless_audio_coding(stream.coding_type))
        .count();
    let estimated_audio_mbps: f64 = audio_streams
        .values()
        .map(|stream| estimate_stream_bitrate_mbps(stream))
        .sum();
    let estimated_video_mbps = if entry.title.size_bytes > 0 && entry.title.duration_seconds > 0 {
        let total_mbps =
            (entry.title.size_bytes as f64 * 8.0) / (entry.title.duration_seconds as f64 * 1e6);
        Some((total_mbps - estimated_audio_mbps).max(0.0))
    } else {
        None
    };

    PlaylistMediaProfile {
        duration_seconds: entry.title.duration_seconds,
        size_bytes: entry.title.size_bytes,
        chapters: entry.title.chapters,
        video_count: video_pids.len(),
        audio_count: audio_streams.len(),
        lossless_audio_count,
        pg_subtitle_count: pg_pids.len(),
        has_dv_el,
        estimated_video_mbps,
    }
}

/// Classifies a scanned Blu-ray disc as [`DiscType::BdAudio`] when its playlists,
/// audio stream profiles, bitrates, and metadata match a Pure Audio Blu-ray (HFPA)
/// release, returning `None` for standard BDMV movie/TV/concert discs so normal
/// `v: 1` scan frames stay byte-identical.
#[must_use]
pub(crate) fn classify_bd_audio_disc(
    entries: &[ScannedPlaylistSummary<'_>],
    disc_label: &str,
    bdmt: &BdmtMetadata,
    bdj_manifests: &[(String, String)],
) -> Option<DiscType> {
    if entries.is_empty() {
        return None;
    }

    let bdj = parse_bdj_album_manifests(bdj_manifests);
    let explicit_marker = bdj.has_bd_audio_marker
        || contains_bd_audio_marker(disc_label)
        || bdmt
            .disc_name
            .as_deref()
            .is_some_and(contains_bd_audio_marker);

    let profiles: Vec<PlaylistMediaProfile> = entries.iter().map(playlist_media_profile).collect();

    // Disqualify discs carrying Dolby Vision enhancement layers or any long,
    // high-bitrate video feature (movies / moving-video concert discs).
    for profile in &profiles {
        if profile.has_dv_el {
            return None;
        }
        if profile.duration_seconds >= MOVIE_LENGTH_DISQUALIFIER_SECS && profile.video_count > 0 {
            let video_heavy = match profile.estimated_video_mbps {
                Some(video_mbps) => video_mbps >= MOVIE_VIDEO_BITRATE_DISQUALIFIER_MBPS,
                None => !explicit_marker && profile.lossless_audio_count < 2,
            };
            if video_heavy {
                return None;
            }
        }
    }

    let primary = profiles.iter().max_by_key(|profile| {
        (
            profile.duration_seconds,
            profile.lossless_audio_count,
            profile.audio_count,
            profile.size_bytes,
        )
    })?;

    if primary.audio_count == 0 {
        return None;
    }

    if explicit_marker
        && (primary.video_count == 0
            || primary
                .estimated_video_mbps
                .is_none_or(|video_mbps| video_mbps <= EXPLICIT_MARKER_MAX_VIDEO_MBPS))
    {
        return Some(DiscType::BdAudio);
    }

    // Audio-only playlist with zero video streams.
    if primary.video_count == 0 {
        return Some(DiscType::BdAudio);
    }

    // Multi-lossless Pure Audio Blu-ray (e.g. LPCM + TrueHD Atmos + DTS-HD MA)
    // paired with static still-frame video (<= 3 Mbps) and <= 1 subtitle stream.
    // Never classify unknown-size video playlists as Pure Audio without an explicit marker.
    if primary.lossless_audio_count >= 2
        && primary.pg_subtitle_count <= 1
        && primary
            .estimated_video_mbps
            .is_some_and(|video_mbps| video_mbps <= MULTI_LOSSLESS_MAX_VIDEO_MBPS)
    {
        return Some(DiscType::BdAudio);
    }

    // Single-lossless album disc with >= 4 chapters and bitrate consistent with
    // audio plus static still video (<= 1.5 Mbps).
    if primary.chapters >= 4
        && primary.lossless_audio_count >= 1
        && primary.pg_subtitle_count <= 1
        && primary
            .estimated_video_mbps
            .is_some_and(|video_mbps| video_mbps <= STATIC_ALBUM_MAX_VIDEO_MBPS)
    {
        return Some(DiscType::BdAudio);
    }

    None
}

/// Builds structured [`AlbumInfo`] (title, artist, and per-title chapter spans)
/// for a detected Pure Audio Blu-ray disc.
#[must_use]
pub(crate) fn build_album_info(
    entries: &[ScannedPlaylistSummary<'_>],
    disc_label: &str,
    bdmt: &BdmtMetadata,
    bdj_manifests: &[(String, String)],
) -> AlbumInfo {
    let bdj = parse_bdj_album_manifests(bdj_manifests);
    let title = bdmt
        .disc_name
        .clone()
        .or(bdj.title)
        .or_else(|| (!is_generic_disc_name(disc_label)).then(|| disc_label.trim().to_owned()));
    let artist = bdmt.artist.clone().or(bdj.artist);

    let mut chapters = BTreeMap::new();
    for entry in entries {
        let mpls_chapters = entry.playlist.chapters();
        if mpls_chapters.is_empty() {
            continue;
        }
        let total_ns = entry.playlist.total_duration_ns();
        let mut items = Vec::with_capacity(mpls_chapters.len());
        for (idx, chapter) in mpls_chapters.iter().enumerate() {
            let start_ns = chapter.timestamp_ns;
            let end_ns = mpls_chapters
                .get(idx + 1)
                .map_or(total_ns, |next| next.timestamp_ns)
                .max(start_ns);
            let one_based = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let chapter_title = bdmt
                .chapter_names
                .get(&one_based)
                .or_else(|| bdj.chapter_names.get(&one_based))
                .cloned();
            items.push(AlbumChapterInfo {
                index: u32::try_from(chapter.chapter_index).unwrap_or(u32::MAX),
                start_ns,
                duration_ns: end_ns.saturating_sub(start_ns),
                title: chapter_title,
                ..AlbumChapterInfo::default()
            });
        }
        chapters.insert(entry.title.index, items);
    }

    AlbumInfo {
        title,
        artist,
        catalog_number: None,
        chapters,
        ..AlbumInfo::default()
    }
}

/// Returns `true` when `request` should dispatch to `extract_bdmv_audio_tracks`
/// instead of the single-file streaming Matroska muxer.
#[must_use]
pub(crate) const fn should_use_audio_extractor(request: &RipRequest) -> bool {
    request.split_chapters
        || matches!(
            request.audio_format,
            Some(
                AudioOutputFormat::Flac
                    | AudioOutputFormat::Wav
                    | AudioOutputFormat::M4a
                    | AudioOutputFormat::Dsf
                    | AudioOutputFormat::Dff
                    | AudioOutputFormat::Iso
            )
        )
}

pub(crate) fn extract_format_for_request(
    request: &RipRequest,
) -> Result<AudioExtractFormat, EngineError> {
    match request.audio_format {
        Some(AudioOutputFormat::Mka) | None => Ok(AudioExtractFormat::Mka),
        Some(AudioOutputFormat::Flac) => Ok(AudioExtractFormat::Flac),
        Some(AudioOutputFormat::Wav) => Ok(AudioExtractFormat::Wav),
        Some(AudioOutputFormat::M4a) => Ok(AudioExtractFormat::M4a),
        Some(fmt @ (AudioOutputFormat::Dsf | AudioOutputFormat::Dff | AudioOutputFormat::Iso)) => {
            Err(EngineError::InvalidArguments(format!(
                "--audio-format {fmt} is only supported for SACD sources"
            )))
        }
    }
}

/// Resolves album/artist [`TrackTags`] and optional per-chapter titles from
/// BDMT metadata, BD-J manifests, disc label, and CLI tag overrides.
pub(crate) fn resolve_album_metadata<S: BdmvCatalogSource>(
    source: &S,
    request: &RipRequest,
    playlist: Option<&MplsPlaylist>,
    single_track_title: bool,
) -> (TrackTags, Vec<String>) {
    let bdmt = source.bdmt_metadata();
    let bdj = parse_bdj_album_manifests(&source.read_bdj_manifests());
    let disc_label = source.disc_label();

    let album = request
        .album_title
        .clone()
        .or_else(|| bdmt.disc_name.clone())
        .or(bdj.title)
        .or_else(|| (!is_generic_disc_name(&disc_label)).then(|| disc_label.trim().to_owned()));
    let artist = request
        .artist
        .clone()
        .or_else(|| bdmt.artist.clone())
        .or(bdj.artist);

    let tags = TrackTags {
        title: if single_track_title {
            album.clone()
        } else {
            None
        },
        album,
        artist: artist.clone(),
        album_artist: artist,
        ..TrackTags::default()
    };

    let chapter_count = playlist.map_or(0, |pl| pl.chapters().len());
    let mut chapter_titles = Vec::new();
    if chapter_count > 0 && (!bdmt.chapter_names.is_empty() || !bdj.chapter_names.is_empty()) {
        let mut any_found = false;
        let mut names = Vec::with_capacity(chapter_count);
        for idx in 0..chapter_count {
            let one_based = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            if let Some(name) = bdmt
                .chapter_names
                .get(&one_based)
                .or_else(|| bdj.chapter_names.get(&one_based))
            {
                any_found = true;
                names.push(name.clone());
            } else {
                names.push(String::new());
            }
        }
        if any_found {
            chapter_titles = names;
        }
    }

    (tags, chapter_titles)
}

/// Resolves the audio PID filter to pass into [`AudioExtractOptions`].
///
/// Explicit `--audio-pids` are validated and preserved verbatim. Otherwise, for
/// codec-specific formats (`FLAC`/`WAV` -> `LPCM`, `M4A` -> Dolby), selects the
/// first compatible stream among policy-eligible tracks so multi-codec Pure Audio
/// Blu-rays work without forcing users to look up PIDs first, and returns a clear
/// codec compatibility error when no eligible stream matches the target format.
pub(crate) fn select_audio_extract_pids(
    playlist: &MplsPlaylist,
    request: &RipRequest,
    format: AudioExtractFormat,
) -> Result<Option<BTreeSet<u16>>, EngineError> {
    let tracks = title_tracks(playlist);
    if let Some(picked) = &request.audio_pids {
        return picked_pids("audio", picked, &tracks.audio).map(Some);
    }

    let eligible_pids: Option<BTreeSet<u16>> =
        if request.track_policy.audio_mode == AudioMode::Preferred {
            Some(policy_pids(&tracks.audio, |candidates| {
                request.track_policy.select_audio_tracks(candidates)
            }))
        } else {
            None
        };

    match format {
        AudioExtractFormat::Mka => Ok(eligible_pids),
        AudioExtractFormat::Flac | AudioExtractFormat::Wav => {
            if let Some(pid) =
                first_matching_audio_pid(playlist, eligible_pids.as_ref(), |c| c == CODING_LPCM)
            {
                Ok(Some(BTreeSet::from([pid])))
            } else {
                let format_name = if format == AudioExtractFormat::Flac {
                    "FLAC"
                } else {
                    "WAV"
                };
                Err(EngineError::MuxError(format!(
                    "{format_name} extraction requires an LPCM audio stream, but none of the \
                     eligible tracks on this title are LPCM (use --audio-format mka or \
                     --audio-format m4a for Dolby streams)"
                )))
            }
        }
        AudioExtractFormat::M4a => {
            if let Some(pid) = first_matching_audio_pid(playlist, eligible_pids.as_ref(), |c| {
                matches!(
                    c,
                    CODING_TRUEHD | CODING_EAC3 | CODING_EAC3_SECONDARY | CODING_AC3
                )
            }) {
                Ok(Some(BTreeSet::from([pid])))
            } else {
                Err(EngineError::MuxError(
                    "M4A extraction requires a Dolby TrueHD, E-AC-3, or AC-3 audio stream, but \
                     none of the eligible tracks on this title match (use --audio-format flac \
                     or wav for LPCM, or --audio-format mka for all codecs)"
                        .to_owned(),
                ))
            }
        }
    }
}

fn first_matching_audio_pid(
    playlist: &MplsPlaylist,
    eligible_pids: Option<&BTreeSet<u16>>,
    predicate: impl Fn(u8) -> bool,
) -> Option<u16> {
    for item in &playlist.play_items {
        for stream in &item.stn.primary_audio {
            if eligible_pids.is_some_and(|allowed| !allowed.contains(&stream.pid)) {
                continue;
            }
            if predicate(stream.coding_type) {
                return Some(stream.pid);
            }
        }
    }
    None
}

/// Runs [`extract_bdmv_audio_tracks`] through [`RipSource`] so AACS decryption,
/// optical reread recovery, progress reporting, and cancellation work identically
/// to standard video rips.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rip_with_audio_extractor<S: BdmvCatalogSource>(
    catalog: &S,
    rip_source: &RipSource<'_, S>,
    target: &TitleInfo,
    request: &RipRequest,
    format: AudioExtractFormat,
    total_stream_bytes: u64,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    let playlist = parse_mpls(rip_source.playlist_bytes())
        .map_err(|error| map_pipeline_error(PipelineError::Mpls(error)))?;
    let audio_pids = select_audio_extract_pids(&playlist, request, format)?;
    let (album_tags, chapter_titles) =
        resolve_album_metadata(catalog, request, Some(&playlist), !request.split_chapters);

    let options = AudioExtractOptions {
        format,
        split_chapters: request.split_chapters,
        audio_pids,
        split_truehd_ac3_core: false,
        album_tags,
        chapter_titles,
        write_dr_report: true,
    };

    event!(
        Level::Info,
        "audio_extract_started",
        format!(
            "Extracting {} audio from {} ({total_stream_bytes} bytes)",
            format.extension(),
            target.playlist
        ),
        playlist = target.playlist.as_str(),
        format = format.extension(),
        split_chapters = request.split_chapters,
        stream_bytes = total_stream_bytes,
        decrypting = rip_source.is_decrypting(),
    );

    let started_at = Instant::now();
    let mut tracker = RipProgressTracker::new(total_stream_bytes);
    on_progress(tracker.initial_frame())?;
    let mut progress_error = None;
    let result = extract_bdmv_audio_tracks(
        rip_source,
        &target.playlist,
        &request.output_dir,
        &options,
        |done, total| {
            if rip_source.is_cancelled() {
                return Err(PipelineError::Cancelled);
            }
            if let Some(frame) = tracker.on_mux_progress(
                done,
                total,
                rip_source.bytes_read(),
                rip_source.is_decrypting(),
                started_at.elapsed(),
            ) {
                on_progress(frame).map_err(|error| {
                    progress_error = Some(error);
                    PipelineError::Cancelled
                })?;
            }
            Ok(())
        },
    );

    if let Some(error) = progress_error {
        event!(
            Level::Error,
            "progress_output_failed",
            format!("Could not write a progress frame: {error}"),
        );
        return Err(error.into());
    }

    let summary = finish_audio_extract_result(result, rip_source, started_at)?;

    if !tracker.finalizing_emitted() {
        on_progress(tracker.finalizing_frame(rip_source.bytes_read(), started_at.elapsed()))?;
    }
    let elapsed = started_at.elapsed();
    event!(
        Level::Info,
        "audio_extract_finished",
        format!(
            "Extracted {} track(s) from {} bytes in {:.1}s",
            summary.tracks.len(),
            rip_source.bytes_read(),
            elapsed.as_secs_f64()
        ),
        tracks = summary.tracks.len(),
        bytes_read = rip_source.bytes_read(),
        elapsed_ms = elapsed.as_millis() as u64,
        average_bytes_per_sec =
            round_positive_u64(rip_source.bytes_read() as f64 / elapsed.as_secs_f64().max(0.001))
                .unwrap_or(0),
    );

    rip_source.verify_current()?;
    if rip_source.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    on_progress(tracker.complete_frame(rip_source.bytes_read(), started_at.elapsed()))?;
    Ok(rip_output_from_summary(summary, request.split_chapters))
}

fn finish_audio_extract_result<S: BdmvCatalogSource>(
    result: Result<AudioExtractSummary, PipelineError>,
    rip_source: &RipSource<'_, S>,
    started_at: Instant,
) -> Result<AudioExtractSummary, EngineError> {
    match result {
        Ok(summary) => Ok(summary),
        Err(error) => {
            if matches!(error, PipelineError::Io { .. }) && rip_source.is_cancelled() {
                return Err(EngineError::Cancelled);
            }
            if !matches!(error, PipelineError::Cancelled) {
                event!(
                    Level::Error,
                    "audio_extract_failed",
                    format!("Audio extraction stopped: {error}"),
                    bytes_read = rip_source.bytes_read(),
                    elapsed_ms = started_at.elapsed().as_millis() as u64,
                );
            }
            Err(map_pipeline_error(error))
        }
    }
}

fn rip_output_from_summary(summary: AudioExtractSummary, split_chapters: bool) -> RipOutput {
    let primary_path = if !split_chapters && summary.tracks.len() == 1 {
        summary.tracks[0].path.clone()
    } else {
        summary.output_dir
    };
    let outputs = summary
        .tracks
        .into_iter()
        .map(|track| AudioOutputEntry {
            path: track.path.to_string_lossy().into_owned(),
            track_number: track.track_number,
            title: track.title,
            codec: track.codec,
            duration_ns: track.metrics.duration_ns,
            sha256: track.metrics.sha256,
            dr14: track.metrics.dr14.as_ref().map(|d| d.dr_score),
            loudness_lufs: track.metrics.loudness.as_ref().map(|l| l.integrated_lufs),
            true_peak_dbtp: track.metrics.loudness.as_ref().map(|l| l.true_peak_dbtp),
            ..AudioOutputEntry::default()
        })
        .collect();
    RipOutput {
        path: primary_path,
        outputs,
        dr_report_path: summary.dr_report_path,
        album_dr: summary.album_dr_score,
        cue_path: None,
        log_path: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uvrip_bdmv_mux::mpls::{MplsVersion, PlayItem, PlayListMark, StnTable, SubPath};
    use uvrip_bdmv_mux::pipeline::{CODING_AVC, CODING_HEVC};

    fn audio_stream(pid: u16, coding_type: u8, format_byte: u8) -> StnStream {
        StnStream {
            stream_type: 1,
            pid,
            ref_to_subpath_id: None,
            ref_to_subclip_id: None,
            coding_type,
            language: *b"eng",
            format_byte,
        }
    }

    fn video_stream(pid: u16, coding_type: u8) -> StnStream {
        StnStream {
            stream_type: 1,
            pid,
            ref_to_subpath_id: None,
            ref_to_subclip_id: None,
            coding_type,
            language: *b"und",
            format_byte: 0x61,
        }
    }

    fn pg_stream(pid: u16, lang: [u8; 3]) -> StnStream {
        StnStream {
            stream_type: 1,
            pid,
            ref_to_subpath_id: None,
            ref_to_subclip_id: None,
            coding_type: CODING_PGS,
            language: lang,
            format_byte: 0,
        }
    }

    fn make_playlist(
        duration_secs: u64,
        chapters: u32,
        video: Vec<StnStream>,
        audio: Vec<StnStream>,
        pg: Vec<StnStream>,
        has_dv_el: bool,
    ) -> MplsPlaylist {
        let out_time = (duration_secs * 45_000).min(u64::from(u32::MAX)) as u32;
        let marks = (0..chapters)
            .map(|i| {
                let ts = if chapters > 0 {
                    (u64::from(out_time) * u64::from(i) / u64::from(chapters)) as u32
                } else {
                    0
                };
                PlayListMark {
                    mark_id: 0,
                    mark_type: 1,
                    ref_to_play_item_id: 0,
                    mark_timestamp: ts,
                    entry_es_pid: 0xFFFF,
                    duration: 0,
                }
            })
            .collect();
        let sub_paths = if has_dv_el {
            vec![SubPath {
                sub_path_type: SUB_PATH_TYPE_DV_EL,
                is_repeat: false,
                sub_play_items: Vec::new(),
            }]
        } else {
            Vec::new()
        };
        MplsPlaylist {
            version: MplsVersion::V0200,
            play_items: vec![PlayItem {
                clip_name: "00001".to_owned(),
                codec_id: "M2TS".to_owned(),
                is_multi_angle: false,
                connection_condition: 1,
                ref_to_stc_id: 0,
                in_time: 0,
                out_time,
                extra_angles: Vec::new(),
                stn: StnTable {
                    primary_video: video,
                    primary_audio: audio,
                    pg_streams: pg,
                    ..StnTable::default()
                },
            }],
            sub_paths,
            marks,
        }
    }

    fn make_title(index: u32, duration_seconds: u64, size_bytes: u64, chapters: u32) -> TitleInfo {
        TitleInfo {
            index,
            name: format!("Title {index}"),
            duration_seconds,
            size_bytes,
            chapters,
            playlist: format!("{index:05}.mpls"),
            ..TitleInfo::default()
        }
    }

    #[test]
    fn stn_format_byte_decodes_channel_presentation_and_sample_rate() {
        assert_eq!(
            decode_audio_stn_format(0x11),
            (Some("1.0".to_owned()), Some(48_000))
        );
        assert_eq!(
            decode_audio_stn_format(0x34),
            (Some("2.0".to_owned()), Some(96_000))
        );
        assert_eq!(
            decode_audio_stn_format(0x35),
            (Some("2.0".to_owned()), Some(192_000))
        );
        assert_eq!(
            decode_audio_stn_format(0x61),
            (Some("5.1/7.1".to_owned()), Some(48_000))
        );
        assert_eq!(
            decode_audio_stn_format(0x6E),
            (Some("5.1/7.1".to_owned()), Some(96_000))
        );
        assert_eq!(
            decode_audio_stn_format(0xCC),
            (Some("2.0+5.1/7.1".to_owned()), Some(192_000))
        );
        assert_eq!(decode_audio_stn_format(0x00), (None, None));
    }

    #[test]
    fn classifies_hfpa_multi_lossless_and_static_chapter_albums_as_bd_audio() {
        // 45-minute Pure Audio Blu-ray with 24/96 LPCM 2.0 + TrueHD Atmos 48k + DTS-HD MA 5.1 24/96
        // + 1.5 Mbps static still video (~16.1 Mbps total).
        let duration = 45 * 60;
        let size_bytes = (duration * 16_100_000) / 8;
        let title = make_title(0, duration, size_bytes, 10);
        let pl = make_playlist(
            duration,
            10,
            vec![video_stream(0x1011, CODING_AVC)],
            vec![
                audio_stream(0x1100, CODING_LPCM, 0x34),
                audio_stream(0x1101, CODING_TRUEHD, 0x61),
                audio_stream(0x1102, CODING_DTS_HD_MA, 0x6E),
            ],
            Vec::new(),
            false,
        );
        let entries = [ScannedPlaylistSummary {
            title: &title,
            playlist: &pl,
        }];
        assert_eq!(
            classify_bd_audio_disc(&entries, "ALBUM_DISC", &BdmtMetadata::default(), &[]),
            Some(DiscType::BdAudio)
        );

        // Single-lossless 24/96 LPCM stereo album with 8 chapters and static 1 Mbps video (~5.6 Mbps total).
        let single_size = (duration * 5_600_000) / 8;
        let single_title = make_title(0, duration, single_size, 8);
        let single_pl = make_playlist(
            duration,
            8,
            vec![video_stream(0x1011, CODING_AVC)],
            vec![audio_stream(0x1100, CODING_LPCM, 0x34)],
            Vec::new(),
            false,
        );
        assert_eq!(
            classify_bd_audio_disc(
                &[ScannedPlaylistSummary {
                    title: &single_title,
                    playlist: &single_pl,
                }],
                "SOLO_PIANO",
                &BdmtMetadata::default(),
                &[],
            ),
            Some(DiscType::BdAudio)
        );
    }

    #[test]
    fn rejects_movies_and_tv_episodes_as_normal_bdmv() {
        let cases = [
            // 1. 120-min UHD/BD-50 movie @ 25 Mbps total with 3 lossless tracks and 1 PGS.
            (
                "120-min 25 Mbps UHD movie with 3 lossless tracks",
                120 * 60,
                25_000_000,
                24,
                CODING_HEVC,
                vec![
                    audio_stream(0x1100, CODING_TRUEHD, 0x61),
                    audio_stream(0x1101, CODING_LPCM, 0x61),
                    audio_stream(0x1102, CODING_DTS_HD_MA, 0x61),
                ],
            ),
            // 2. 90-min BD-25 movie @ 18 Mbps total with 2 lossless 5.1 tracks and 1 PGS.
            (
                "90-min 18 Mbps BD-25 movie with 2 lossless tracks",
                90 * 60,
                18_000_000,
                16,
                CODING_AVC,
                vec![
                    audio_stream(0x1100, CODING_TRUEHD, 0x61),
                    audio_stream(0x1101, CODING_DTS_HD_MA, 0x61),
                ],
            ),
            // 3. 24-min TV/anime episode (< 30 min movie floor) @ 17 Mbps total with 2 lossless tracks.
            (
                "24-min 17 Mbps TV/anime episode with 2 lossless tracks",
                24 * 60,
                17_000_000,
                5,
                CODING_AVC,
                vec![
                    audio_stream(0x1100, CODING_TRUEHD, 0x61),
                    audio_stream(0x1101, CODING_LPCM, 0x61),
                ],
            ),
            // 4. 110-min BD-25 catalog/SD-on-BD movie @ 11 Mbps total with 1 DTS-HD MA 5.1, >= 4 chapters.
            (
                "110-min 11 Mbps catalog movie with 1 DTS-HD MA",
                110 * 60,
                11_000_000,
                12,
                CODING_AVC,
                vec![audio_stream(0x1100, CODING_DTS_HD_MA, 0x61)],
            ),
        ];

        for (label, dur, bps, chapters, video_coding, audio) in cases {
            let size_bytes = (dur * bps) / 8;
            let title = make_title(0, dur, size_bytes, chapters);
            let pl = make_playlist(
                dur,
                chapters,
                vec![video_stream(0x1011, video_coding)],
                audio,
                vec![pg_stream(0x1200, *b"eng")],
                false,
            );
            assert_eq!(
                classify_bd_audio_disc(
                    &[ScannedPlaylistSummary {
                        title: &title,
                        playlist: &pl,
                    }],
                    "STANDARD_VIDEO_DISC",
                    &BdmtMetadata::default(),
                    &[],
                ),
                None,
                "{label} must not classify as bd_audio"
            );
        }
    }

    #[test]
    fn rejects_unknown_size_hfpa_golden_globes_and_dolby_vision_as_normal_bdmv() {
        // 5. Unknown clip size (size_bytes == 0) with video streams and 2 lossless tracks.
        let unknown_title = make_title(0, 20 * 60, 0, 6);
        let unknown_pl = make_playlist(
            20 * 60,
            6,
            vec![video_stream(0x1011, CODING_AVC)],
            vec![
                audio_stream(0x1100, CODING_LPCM, 0x31),
                audio_stream(0x1101, CODING_TRUEHD, 0x61),
            ],
            Vec::new(),
            false,
        );
        assert_eq!(
            classify_bd_audio_disc(
                &[ScannedPlaylistSummary {
                    title: &unknown_title,
                    playlist: &unknown_pl,
                }],
                "UNKNOWN_SIZE_VIDEO",
                &BdmtMetadata::default(),
                &[],
            ),
            None,
            "unknown-size video playlist must not classify as bd_audio without explicit marker"
        );

        // 6. BD-J manifest mentioning Hollywood Foreign Press Association (HFPA) Golden Globes.
        let tv_dur = 24 * 60;
        let tv_size = (tv_dur * 17_000_000) / 8;
        let tv_title = make_title(0, tv_dur, tv_size, 5);
        let tv_pl = make_playlist(
            tv_dur,
            5,
            vec![video_stream(0x1011, CODING_AVC)],
            vec![
                audio_stream(0x1100, CODING_TRUEHD, 0x61),
                audio_stream(0x1101, CODING_LPCM, 0x61),
            ],
            vec![pg_stream(0x1200, *b"eng")],
            false,
        );
        let manifests = vec![(
            "BDMV/JAR/00000/awards.txt".to_owned(),
            "Winner of the Hollywood Foreign Press Association (HFPA) Golden Globe Award"
                .to_owned(),
        )];
        assert_eq!(
            classify_bd_audio_disc(
                &[ScannedPlaylistSummary {
                    title: &tv_title,
                    playlist: &tv_pl,
                }],
                "AWARD_WINNER",
                &BdmtMetadata::default(),
                &manifests,
            ),
            None,
            "HFPA Golden Globes text in BD-J must not classify a movie/TV disc as bd_audio"
        );

        // 7. Synthetic Dolby Vision Profile 7 clip with 2 lossless tracks + 2 PGS tracks.
        let dv_title = make_title(0, 4, 200_000, 2);
        let dv_pl = make_playlist(
            4,
            2,
            vec![video_stream(0x1011, CODING_HEVC)],
            vec![
                audio_stream(0x1100, CODING_TRUEHD, 0x61),
                audio_stream(0x1101, CODING_LPCM, 0x31),
            ],
            vec![pg_stream(0x1200, *b"eng"), pg_stream(0x1201, *b"fra")],
            true,
        );
        assert_eq!(
            classify_bd_audio_disc(
                &[ScannedPlaylistSummary {
                    title: &dv_title,
                    playlist: &dv_pl,
                }],
                "DV_MOVIE",
                &BdmtMetadata::default(),
                &[],
            ),
            None
        );
    }

    #[test]
    fn select_audio_extract_pids_picks_compatible_codec_and_rejects_incompatible_preferred() {
        let pl = make_playlist(
            10,
            2,
            vec![video_stream(0x1011, CODING_AVC)],
            vec![
                audio_stream(0x1100, CODING_TRUEHD, 0x61),
                audio_stream(0x1101, CODING_LPCM, 0x34),
                audio_stream(0x1102, CODING_DTS_HD_MA, 0x6E),
            ],
            Vec::new(),
            false,
        );
        let req = RipRequest::default();
        assert_eq!(
            select_audio_extract_pids(&pl, &req, AudioExtractFormat::Flac).unwrap(),
            Some(BTreeSet::from([0x1101]))
        );
        assert_eq!(
            select_audio_extract_pids(&pl, &req, AudioExtractFormat::M4a).unwrap(),
            Some(BTreeSet::from([0x1100]))
        );
        assert_eq!(
            select_audio_extract_pids(&pl, &req, AudioExtractFormat::Mka).unwrap(),
            None
        );

        // Regression (#19 Medium #5): --audio preferred matching 2 incompatible tracks
        // (TrueHD + DTS-HD MA, no LPCM) must surface a clear FLAC-requires-LPCM error
        // rather than forwarding 2 PIDs and claiming the user selected 2 PIDs.
        let no_lpcm = make_playlist(
            10,
            2,
            vec![video_stream(0x1011, CODING_AVC)],
            vec![
                audio_stream(0x1100, CODING_TRUEHD, 0x61),
                audio_stream(0x1101, CODING_DTS_HD_MA, 0x6E),
            ],
            Vec::new(),
            false,
        );
        let mut preferred_req = RipRequest::default();
        preferred_req.track_policy.audio_mode = AudioMode::Preferred;
        let flac_err =
            select_audio_extract_pids(&no_lpcm, &preferred_req, AudioExtractFormat::Flac)
                .unwrap_err();
        assert!(
            flac_err.to_string().contains("FLAC") && flac_err.to_string().contains("LPCM"),
            "unexpected error: {flac_err}"
        );
        assert!(
            !flac_err.to_string().contains("2 PIDs"),
            "must not blame user for selecting 2 PIDs: {flac_err}"
        );

        let no_dolby = make_playlist(
            10,
            2,
            vec![video_stream(0x1011, CODING_AVC)],
            vec![
                audio_stream(0x1100, CODING_LPCM, 0x34),
                audio_stream(0x1101, CODING_DTS_HD_MA, 0x6E),
            ],
            Vec::new(),
            false,
        );
        let m4a_err = select_audio_extract_pids(&no_dolby, &preferred_req, AudioExtractFormat::M4a)
            .unwrap_err();
        assert!(
            m4a_err.to_string().contains("M4A") && m4a_err.to_string().contains("Dolby"),
            "unexpected error: {m4a_err}"
        );
    }
}
