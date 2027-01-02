//! DVD-Audio (`AUDIO_TS`) scan, rip, and compatibility integration for [`super::LocalBdmvBackend`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use uvrip_audio_dsp::TrackTags;
use uvrip_domain::{AudioOutputFormat, CompatibilityInfo, DiscType, TitleInfo};
use uvrip_dvda::{
    extract_dvda_group, scan_dvda_disc, CppmKeySet, DvdaError, DvdaExtractFormat,
    DvdaExtractOptions, DvdaExtractSummary, DvdaSource,
};

use crate::protocol::{
    AlbumChapterInfo, AlbumInfo, AudioOutputEntry, CancelToken, EngineError, ProgressFrame,
    ProtocolError, RipOutput, RipRequest, ScanOutput, TitleTracks, TrackInfo,
};

/// Scans a DVD-Audio `AUDIO_TS` source (directory, UDF 1.02 ISO, or optical drive) into a
/// `v: 1`-compatible [`ScanOutput`] with `disc_type: Some(DiscType::Dvda)`, per-group
/// [`TitleInfo`] entries, audio [`TitleTracks`], and per-group track timings in [`AlbumInfo`].
pub(super) fn scan_dvda_source<S: DvdaSource>(
    source: &S,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<ScanOutput, EngineError> {
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    on_progress(ProgressFrame::new(0.0, "Scanning DVD-Audio disc"))?;

    let disc = scan_dvda_disc(source).map_err(|err| map_dvda_error(&err))?;
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    if disc.groups.is_empty() {
        return Err(EngineError::NoDisc(
            "DVD-Audio AUDIO_TS contains no playable Audio Title Groups".to_owned(),
        ));
    }

    let mut titles = Vec::with_capacity(disc.groups.len());
    let mut tracks = BTreeMap::new();
    let mut chapters_by_title: BTreeMap<u32, Vec<AlbumChapterInfo>> = BTreeMap::new();

    for (idx, group) in disc.groups.iter().enumerate() {
        let title_index = idx as u32;
        let duration_seconds = group.duration_ns.saturating_add(500_000_000) / 1_000_000_000;
        titles.push(TitleInfo {
            index: title_index,
            name: group.display_name.clone(),
            duration_seconds,
            size_bytes: group.size_bytes,
            chapters: group.tracks.len() as u32,
            playlist: format!("ATS_{:02}_0.IFO", group.ats_number),
            source_filename: format!("ATS_{:02}_1.AOB", group.ats_number),
            selected: idx == 0,
            segment_map: String::new(),
        });

        tracks.insert(
            title_index,
            TitleTracks {
                audio: vec![TrackInfo {
                    pid: u16::from(group.ats_number),
                    codec: group.attributes.coding.label().to_owned(),
                    language: String::new(),
                    channels: Some(group.attributes.channel_label().to_owned()),
                    sample_rate_hz: Some(group.attributes.group1_sample_rate_hz),
                }],
                subtitles: Vec::new(),
            },
        );

        let mut offset_ns = 0u64;
        let group_chapters: Vec<AlbumChapterInfo> = group
            .tracks
            .iter()
            .enumerate()
            .map(|(t_idx, trk)| {
                let dur = trk.duration_ns();
                let start = offset_ns;
                offset_ns = offset_ns.saturating_add(dur);
                let num = u32::from(trk.track_number).max((t_idx + 1) as u32);
                AlbumChapterInfo {
                    index: t_idx as u32,
                    start_ns: start,
                    duration_ns: dur,
                    title: Some(format!("Track {num:02}")),
                    ..AlbumChapterInfo::default()
                }
            })
            .collect();
        chapters_by_title.insert(title_index, group_chapters);
    }

    on_progress(ProgressFrame::new(1.0, "DVD-Audio scan complete"))?;
    Ok(ScanOutput {
        disc_name: disc.disc_name.clone(),
        titles,
        selection_ids: BTreeMap::new(),
        tracks,
        disc_type: Some(DiscType::Dvda),
        album: Some(AlbumInfo {
            title: disc.disc_name,
            artist: None,
            chapters: chapters_by_title,
            ..AlbumInfo::default()
        }),
    })
}

/// Extracts the requested Audio Title Group (`request.title_index`) from a DVD-Audio source
/// to `.flac`, `.wav`, or `.mka`, resolving optional BYO CPPM keys from `--cppm-keys` or
/// `UVRIP_CPPM_KEYS`.
pub(super) fn rip_dvda_source<S: DvdaSource>(
    source: &S,
    request: &RipRequest,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let disc = scan_dvda_disc(source).map_err(|err| map_dvda_error(&err))?;
    let Some(group) = disc.groups.get(request.title_index as usize) else {
        return Err(EngineError::InvalidArguments(format!(
            "DVD-Audio title index {} out of range (disc has {} Audio Title Group(s))",
            request.title_index,
            disc.groups.len()
        )));
    };

    let format = match request.audio_format {
        None | Some(AudioOutputFormat::Flac) => DvdaExtractFormat::Flac,
        Some(AudioOutputFormat::Wav) => DvdaExtractFormat::Wav,
        Some(AudioOutputFormat::Mka) => DvdaExtractFormat::Mka,
        Some(
            AudioOutputFormat::M4a
            | AudioOutputFormat::Dsf
            | AudioOutputFormat::Dff
            | AudioOutputFormat::Iso,
        ) => {
            return Err(EngineError::InvalidArguments(
                "DVD-Audio extraction supports --audio-format flac, wav, or mka".to_owned(),
            ));
        }
    };

    let split_tracks = match format {
        DvdaExtractFormat::Flac | DvdaExtractFormat::Wav => true,
        DvdaExtractFormat::Mka => request.split_chapters,
    };

    let cppm_keys = load_optional_cppm_keys(request.cppm_keys.as_deref())?;
    let album_tags = TrackTags {
        album: request.album_title.clone().or(disc.disc_name),
        artist: request.artist.clone(),
        album_artist: request.artist.clone(),
        ..TrackTags::default()
    };

    let options = DvdaExtractOptions {
        format,
        split_tracks,
        album_tags,
        cppm_keys,
        write_dr_report: true,
    };

    on_progress(ProgressFrame::new(
        0.0,
        format!("Extracting DVD-Audio Group {}", group.group_number),
    ))?;

    let mut progress_error: Option<ProtocolError> = None;
    let mut last_bucket: u64 = 0;
    let summary = extract_dvda_group(
        source,
        group.group_number,
        &request.output_dir,
        &options,
        |done, total| {
            if cancel.is_cancelled() {
                return Err(DvdaError::Cancelled);
            }
            let total_safe = total.max(1);
            let bucket = (done.saturating_mul(100)) / total_safe;
            if bucket > last_bucket && bucket < 100 {
                last_bucket = bucket;
                let frac = (done as f64) / (total_safe as f64);
                if let Err(err) = on_progress(ProgressFrame::new(
                    frac,
                    format!("Extracting DVD-Audio Group {}", group.group_number),
                )) {
                    progress_error = Some(err);
                    return Err(DvdaError::Cancelled);
                }
            }
            Ok(())
        },
    );

    if let Some(err) = progress_error {
        return Err(err.into());
    }
    let summary = summary.map_err(|err| map_dvda_error(&err))?;
    on_progress(ProgressFrame::new(1.0, "DVD-Audio extraction complete"))?;

    Ok(rip_output_from_dvda_summary(summary, split_tracks))
}

/// Builds a [`CompatibilityInfo`] report for a DVD-Audio directory or UDF 1.02 image.
pub(super) fn compatibility_for_dvda<S: DvdaSource>(
    source: &S,
    source_path: &Path,
    is_directory: bool,
) -> Result<CompatibilityInfo, EngineError> {
    let disc = scan_dvda_disc(source).map_err(|err| map_dvda_error(&err))?;
    let label = disc.disc_name.as_deref().unwrap_or("DVD-Audio");
    let (product, fw_type, mode) = if is_directory {
        (
            "DVD-Audio AUDIO_TS Directory",
            "Filesystem",
            "Local DVD-Audio directory",
        )
    } else {
        (
            "DVD-Audio UDF Optical Image",
            "UDF 1.02",
            "Direct UDF DVD-Audio reader",
        )
    };
    Ok(CompatibilityInfo {
        manufacturer: "LOCAL".to_owned(),
        product: product.to_owned(),
        revision: env!("CARGO_PKG_VERSION").to_owned(),
        platform: std::env::consts::OS.to_owned(),
        firmware_version: "N/A".to_owned(),
        firmware_type: fw_type.to_owned(),
        firmware_support: "Yes".to_owned(),
        drive_init_status: "Not required".to_owned(),
        drive_init_mode: mode.to_owned(),
        bd_raw_data_read: true,
        status: "ready".to_owned(),
        message: format!(
            "Ready to read DVD-Audio '{}' ({} Audio Title Group(s)) at {}",
            label,
            disc.groups.len(),
            source_path.display()
        ),
    })
}

fn resolve_cppm_keys_path<'a>(
    explicit: Option<&'a Path>,
    env_val: Option<&'a Path>,
) -> Option<&'a Path> {
    explicit
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| env_val.filter(|p| !p.as_os_str().is_empty()))
}

fn load_optional_cppm_keys(explicit: Option<&Path>) -> Result<Option<CppmKeySet>, EngineError> {
    let env_path: Option<PathBuf> = std::env::var_os("UVRIP_CPPM_KEYS").map(PathBuf::from);
    let Some(path) = resolve_cppm_keys_path(explicit, env_path.as_deref()) else {
        return Ok(None);
    };
    CppmKeySet::load_from_path(path)
        .map(Some)
        .map_err(|_| EngineError::KeySource {
            code: "cppm_keys_invalid",
            message: "cannot read or parse local --cppm-keys / UVRIP_CPPM_KEYS file",
        })
}

fn rip_output_from_dvda_summary(summary: DvdaExtractSummary, split_tracks: bool) -> RipOutput {
    let primary_path = if !split_tracks && summary.tracks.len() == 1 {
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

fn map_dvda_error(err: &DvdaError) -> EngineError {
    match err {
        DvdaError::Cancelled => EngineError::Cancelled,
        DvdaError::CppmKeysRequired => EngineError::KeySource {
            code: "cppm_keys_required",
            message: "CPPM-protected DVD-Audio requires --cppm-keys or UVRIP_CPPM_KEYS",
        },
        DvdaError::Cppm(cppm_err) => {
            let (code, message) = match cppm_err {
                uvrip_dvda::CppmError::MissingSbox => (
                    "cppm_keys_invalid",
                    "CPPM key file is missing required SBOX = <512-hex> (256-byte C2 S-box)",
                ),
                uvrip_dvda::CppmError::KeyFileIo { .. }
                | uvrip_dvda::CppmError::InvalidKeyFile { .. } => (
                    "cppm_keys_invalid",
                    "cannot read or parse local --cppm-keys / UVRIP_CPPM_KEYS file",
                ),
                uvrip_dvda::CppmError::MediaKeyNotDerived
                | uvrip_dvda::CppmError::MissingAlbumId => (
                    "cppm_key_mismatch",
                    "CPPM key derivation failed for DVD-Audio disc",
                ),
                _ => return EngineError::ReadError(err.to_string()),
            };
            EngineError::KeySource { code, message }
        }
        DvdaError::GroupNotFound(_) | DvdaError::EmptyGroup(_) => {
            EngineError::InvalidArguments(err.to_string())
        }
        DvdaError::Io { .. } | DvdaError::Udf(_) | DvdaError::Ifo(_) | DvdaError::Aob(_) => {
            EngineError::ReadError(err.to_string())
        }
        DvdaError::Lpcm(_)
        | DvdaError::Mlp(_)
        | DvdaError::AudioDsp(_)
        | DvdaError::Mkv(_)
        | DvdaError::OutputExists(_) => EngineError::MuxError(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_cppm_keys_path_prefers_explicit_flag_over_env_and_ignores_empty() {
        let cli = Path::new("/cli/cppm.cfg");
        let env = Path::new("/env/cppm.cfg");
        let empty = Path::new("");

        assert_eq!(resolve_cppm_keys_path(Some(cli), Some(env)), Some(cli));
        assert_eq!(resolve_cppm_keys_path(None, Some(env)), Some(env));
        assert_eq!(resolve_cppm_keys_path(Some(empty), Some(env)), Some(env));
        assert_eq!(resolve_cppm_keys_path(None, Some(empty)), None);
        assert_eq!(resolve_cppm_keys_path(None, None), None);
    }
}
