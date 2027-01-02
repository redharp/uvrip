//! SACD (local ISO, optical SACD-R, and native TCP:2002 LAN) integration for `LocalBdmvBackend`.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use uvrip_diag::{event, Level};
use uvrip_domain::{AudioOutputFormat, CompatibilityInfo, DiscType, TitleInfo};
use uvrip_sacd::{
    extract_sacd, inspect_sacd_source, IsoFileSectorSource, NetworkSacdSectorSource,
    OpticalSacdSectorSource, SacdAreaInfo, SacdAreaSlot, SacdDiscInfo, SacdError,
    SacdExtractOptions, SacdExtractSummary, SacdOutputFormat, SacdSectorSource, SacdUrl,
    MASTER_TOC_COPY_LSNS, MASTER_TOC_MAGIC, SACD_SECTOR_SIZE,
};
use uvrip_transport::{CancelFlag, OpticalReadTransport, ReadFlags, ReadProfile};

use crate::protocol::{
    AlbumChapterInfo, AlbumInfo, AudioOutputEntry, CancelToken, EngineError, ProgressFrame,
    ProtocolError, RipOutput, RipRequest, ScanOutput, TitleTracks, TrackInfo,
};

/// Returns `true` if `device` uses the `sacd://` TCP:2002 LAN URL scheme.
#[must_use]
pub(crate) fn is_sacd_url(device: &str) -> bool {
    SacdUrl::is_sacd_url(device)
}

/// Returns `true` if `path` is a readable local file carrying a Scarlet Book `SACDMTOC`
/// signature (2048-byte logical or 2064-byte raw sectors).
#[must_use]
pub(crate) fn is_sacd_iso_file(path: &Path) -> bool {
    IsoFileSectorSource::probe_file(path)
        .ok()
        .flatten()
        .is_some()
}

/// Upper sector-count bound for DVD5/DVD9 media that can hold an SACD-R image
/// (a dual-layer DVD-9 holds ~4.17M sectors; BD-25 starts around ~12.2M sectors).
pub(crate) const MAX_SACDR_SECTORS: u64 = 4_500_000;

/// Returns `true` when an MMC Current Profile (if known) could carry a DVD5/DVD9
/// SACD-R image (`0x0010..0x0040`, or `None` when profile probing was unavailable).
///
/// Blu-ray/UHD (`>= 0x0040`) and CD (`< 0x0010`) profiles are never SACD-R.
#[must_use]
pub(crate) const fn is_sacd_profile_eligible(optical_profile: Option<u16>) -> bool {
    match optical_profile {
        Some(profile) => profile >= 0x0010 && profile < 0x0040,
        None => true,
    }
}

/// Returns `true` when both the MMC Current Profile (if known) and `total_sectors`
/// are compatible with a DVD5/DVD9 SACD-R disc.
#[must_use]
pub(crate) const fn is_sacd_optical_probe_eligible(
    optical_profile: Option<u16>,
    total_sectors: u64,
) -> bool {
    total_sectors <= MAX_SACDR_SECTORS && is_sacd_profile_eligible(optical_profile)
}

/// Probes an already-opened [`OpticalReadTransport`] at LSN 510 (and backup copies 520/530)
/// for a Scarlet Book `SACDMTOC` signature (identifying an SACD-R DVD5/DVD9 disc).
///
/// Skips probing completely (zero SCSI reads) for Blu-ray/UHD (`>= 0x0040`) and CD
/// (`< 0x0010`) profiles or discs larger than [`MAX_SACDR_SECTORS`].
pub(crate) fn probe_optical_transport_for_sacd<T: OpticalReadTransport>(
    transport: &mut T,
    optical_profile: Option<u16>,
    total_sectors: u64,
) -> bool {
    if !is_sacd_optical_probe_eligible(optical_profile, total_sectors) {
        return false;
    }
    for lsn in MASTER_TOC_COPY_LSNS {
        if u64::from(lsn) >= total_sectors {
            continue;
        }
        if let Ok(outcome) = transport.read_sectors(u64::from(lsn), 1, ReadFlags::NORMAL) {
            if outcome.data.get(0..8) == Some(MASTER_TOC_MAGIC.as_slice()) {
                return true;
            }
        }
    }
    false
}

/// Maps a [`SacdError`] onto the structured UVRIP [`EngineError`] wire contract.
pub(crate) fn map_sacd_error(err: SacdError) -> EngineError {
    match err {
        SacdError::Cancelled => EngineError::Cancelled,
        SacdError::InvalidArgument(msg) | SacdError::NetworkPolicy(msg) => {
            EngineError::InvalidArguments(msg)
        }
        SacdError::NotSacd(msg) => EngineError::NoDisc(msg),
        SacdError::OutputExists(path) => {
            EngineError::MuxError(format!("output already exists: {}", path.display()))
        }
        SacdError::Io(io_err) => EngineError::ReadError(io_err.to_string()),
        SacdError::Protocol(msg) => EngineError::ReadError(msg),
        SacdError::Transport(t_err) => EngineError::ReadError(t_err.to_string()),
        SacdError::Scarletbook(msg) => EngineError::MuxError(msg),
        SacdError::AudioDsp(dsp_err) => EngineError::MuxError(dsp_err.to_string()),
    }
}

fn title_index_for_area(area: &SacdAreaInfo, has_stereo: bool) -> u32 {
    match area.slot {
        SacdAreaSlot::Stereo => 0,
        SacdAreaSlot::Multichannel => u32::from(has_stereo),
    }
}

fn area_title_name(area: &SacdAreaInfo) -> String {
    let slot_label = match area.slot {
        SacdAreaSlot::Stereo => "Stereo",
        SacdAreaSlot::Multichannel => "Multichannel",
    };
    let codec = area.frame_format.codec_label();
    format!("{slot_label} ({} {codec})", area.channel_layout)
}

/// Converts a parsed [`SacdDiscInfo`] into a `v: 1` backward-compatible [`ScanOutput`].
#[must_use]
pub(crate) fn scan_output_from_sacd_info(info: &SacdDiscInfo) -> ScanOutput {
    let has_stereo = info.area(SacdAreaSlot::Stereo).is_some();
    let mut titles = Vec::with_capacity(info.areas.len());
    let mut tracks = BTreeMap::new();
    let mut chapters = BTreeMap::new();

    for area in &info.areas {
        let index = title_index_for_area(area, has_stereo);
        let area_sectors = u64::from(area.audio_end_lsn.saturating_sub(area.audio_start_lsn)) + 1;
        let duration_seconds = area.duration_ns.saturating_add(500_000_000) / 1_000_000_000;

        titles.push(TitleInfo {
            index,
            name: area_title_name(area),
            duration_seconds,
            size_bytes: area_sectors.saturating_mul(SACD_SECTOR_SIZE as u64),
            chapters: area.tracks.len() as u32,
            playlist: area.signature.clone(),
            source_filename: area.slot.as_str().to_owned(),
            selected: index == 0,
            segment_map: format!("{}..={}", area.audio_start_lsn, area.audio_end_lsn),
        });

        tracks.insert(
            index,
            TitleTracks {
                audio: vec![TrackInfo {
                    pid: (index as u16) + 1,
                    codec: area.frame_format.codec_label().to_owned(),
                    language: area.language.clone(),
                    channels: Some(area.channel_layout.clone()),
                    sample_rate_hz: Some(2_822_400),
                }],
                subtitles: Vec::new(),
            },
        );

        let track_entries: Vec<AlbumChapterInfo> = area
            .tracks
            .iter()
            .map(|tr| AlbumChapterInfo {
                index: u32::from(tr.number.saturating_sub(1)),
                start_ns: tr.start_ns,
                duration_ns: tr.duration_ns,
                title: tr.title.clone(),
                ..AlbumChapterInfo::default()
            })
            .collect();
        chapters.insert(index, track_entries);
    }

    titles.sort_by_key(|t| t.index);

    let disc_name = info
        .album_title
        .clone()
        .or_else(|| info.catalog_number().map(str::to_owned));

    let album = AlbumInfo {
        title: info.album_title.clone(),
        artist: info.album_artist.clone(),
        catalog_number: info.catalog_number().map(str::to_owned),
        chapters,
        ..AlbumInfo::default()
    };

    ScanOutput {
        disc_name,
        titles,
        selection_ids: BTreeMap::new(),
        tracks,
        disc_type: Some(DiscType::Sacd),
        album: Some(album),
    }
}

/// Scans any opened [`SacdSectorSource`] into a [`ScanOutput`].
pub(crate) fn scan_sacd_source<S: SacdSectorSource>(
    source: &mut S,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<ScanOutput, EngineError> {
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    on_progress(ProgressFrame::new(0.0, "Opening Scarlet Book SACD"))?;
    let info = inspect_sacd_source(source).map_err(map_sacd_error)?;
    let _ = source.close_session();
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    on_progress(ProgressFrame::new(1.0, "SACD scan complete"))?;
    event!(
        Level::Info,
        "sacd_scan_complete",
        format!(
            "Scanned SACD '{}' ({} area(s))",
            info.album_title.as_deref().unwrap_or(&info.source_label),
            info.areas.len()
        ),
        disc_type = "sacd",
        areas = info.areas.len(),
        sectors = info.total_sectors,
    );
    Ok(scan_output_from_sacd_info(&info))
}

/// Scans a `sacd://<host>[:<port>]` LAN endpoint.
pub(crate) fn scan_sacd_url(
    device: &str,
    allow_non_lan: bool,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<ScanOutput, EngineError> {
    let url = SacdUrl::parse(device).map_err(map_sacd_error)?;
    let mut source =
        NetworkSacdSectorSource::connect(&url, allow_non_lan).map_err(map_sacd_error)?;
    scan_sacd_source(&mut source, cancel, on_progress)
}

/// Scans a local SACD `.iso` file (2048-byte or 2064-byte raw).
pub(crate) fn scan_sacd_iso(
    path: &Path,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<ScanOutput, EngineError> {
    let mut source = IsoFileSectorSource::open(path).map_err(map_sacd_error)?;
    scan_sacd_source(&mut source, cancel, on_progress)
}

fn resolve_sacd_output_format(request: &RipRequest) -> Result<SacdOutputFormat, EngineError> {
    match request.audio_format {
        None | Some(AudioOutputFormat::Dsf) => Ok(SacdOutputFormat::Dsf),
        Some(AudioOutputFormat::Dff) => Ok(SacdOutputFormat::Dff),
        Some(AudioOutputFormat::Flac) => Ok(SacdOutputFormat::Flac),
        Some(AudioOutputFormat::Wav) => Ok(SacdOutputFormat::Wav),
        Some(AudioOutputFormat::Iso) => Ok(SacdOutputFormat::Iso),
        Some(other) => Err(EngineError::InvalidArguments(format!(
            "unsupported --audio-format '{other}' for SACD (expected dsf, dff, flac, wav, or iso)"
        ))),
    }
}

fn resolve_sacd_area(
    info: &SacdDiscInfo,
    request: &RipRequest,
) -> Result<SacdAreaSlot, EngineError> {
    if let Some(explicit) = request.sacd_area {
        if info.area(explicit).is_none() {
            return Err(EngineError::InvalidArguments(format!(
                "SACD source has no {explicit} area"
            )));
        }
        return Ok(explicit);
    }

    let has_stereo = info.area(SacdAreaSlot::Stereo).is_some();
    for area in &info.areas {
        if title_index_for_area(area, has_stereo) == request.title_index {
            return Ok(area.slot);
        }
    }
    Err(EngineError::InvalidArguments(format!(
        "SACD title index {} not found (available indices: {})",
        request.title_index,
        info.areas
            .iter()
            .map(|a| title_index_for_area(a, has_stereo).to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

fn rip_output_from_sacd_summary(summary: SacdExtractSummary) -> RipOutput {
    let primary_path = if summary.files.len() == 1 {
        summary.files[0].path.clone()
    } else {
        summary.output_dir
    };
    let outputs = summary
        .files
        .into_iter()
        .map(|f| AudioOutputEntry {
            path: f.path.to_string_lossy().into_owned(),
            track_number: f.track_number,
            title: f.title,
            codec: f.codec,
            duration_ns: f.duration_ns,
            sha256: f.sha256,
            dr14: f.dr14.as_ref().map(|d| d.dr_score),
            loudness_lufs: f.loudness.as_ref().map(|l| l.integrated_lufs),
            true_peak_dbtp: f.loudness.as_ref().map(|l| l.true_peak_dbtp),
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

/// Rips any opened [`SacdSectorSource`] according to `request`.
pub(crate) fn rip_sacd_source<S: SacdSectorSource>(
    source: &mut S,
    request: &RipRequest,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let format = resolve_sacd_output_format(request)?;
    let info = inspect_sacd_source(source).map_err(map_sacd_error)?;
    let area = if format == SacdOutputFormat::Iso {
        request.sacd_area.unwrap_or(SacdAreaSlot::Stereo)
    } else {
        resolve_sacd_area(&info, request)?
    };

    let options = SacdExtractOptions {
        area,
        format,
        pcm_rate: request.pcm_rate,
        dsd_cutoff: request.dsd_cutoff,
        dsd_gain: request.dsd_gain.into_gain_mode(),
        album_override: request.album_title.clone(),
        artist_override: request.artist.clone(),
        ..SacdExtractOptions::default()
    };

    event!(
        Level::Info,
        "sacd_rip_started",
        format!(
            "Extracting SACD {} area as {}",
            area.as_str(),
            format.extension()
        ),
        area = area.as_str(),
        format = format.extension(),
        pcm_rate = request.pcm_rate.sample_rate_hz(),
        dsd_cutoff = u32::from(request.dsd_cutoff.khz()),
    );

    let started = Instant::now();
    let mut progress_err: Option<ProtocolError> = None;
    let result = extract_sacd(
        source,
        &request.output_dir,
        &options,
        cancel.as_atomic(),
        |done, total, phase| {
            let frac = if total > 0 {
                (done as f64 / total as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            if let Err(err) = on_progress(ProgressFrame::new(frac, phase)) {
                progress_err = Some(err);
                return Err(SacdError::Cancelled);
            }
            Ok(())
        },
    );
    let _ = source.close_session();

    if let Some(err) = progress_err {
        return Err(err.into());
    }

    let summary = result.map_err(map_sacd_error)?;
    event!(
        Level::Info,
        "sacd_rip_finished",
        format!(
            "Extracted {} SACD file(s) in {:.1}s",
            summary.files.len(),
            started.elapsed().as_secs_f64()
        ),
        files = summary.files.len(),
        invalid_dst_frames = summary.invalid_dst_frames,
        missing_frames = summary.missing_frames,
        elapsed_ms = started.elapsed().as_millis() as u64,
    );

    Ok(rip_output_from_sacd_summary(summary))
}

/// Rips a `sacd://<host>[:<port>]` LAN endpoint.
pub(crate) fn rip_sacd_url(
    request: &RipRequest,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    let url = SacdUrl::parse(&request.device).map_err(map_sacd_error)?;
    let mut source =
        NetworkSacdSectorSource::connect(&url, request.allow_non_lan).map_err(map_sacd_error)?;
    rip_sacd_source(&mut source, request, cancel, on_progress)
}

/// Rips a local SACD `.iso` file.
pub(crate) fn rip_sacd_iso(
    path: &Path,
    request: &RipRequest,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    let mut source = IsoFileSectorSource::open(path).map_err(map_sacd_error)?;
    rip_sacd_source(&mut source, request, cancel, on_progress)
}

/// Opens an optical SACD-R source over an [`OpticalReadTransport`] and scans it
/// without blasting `SET CD SPEED` MAX on read-only metadata inspection.
pub(crate) fn scan_optical_sacd<T: OpticalReadTransport>(
    transport: T,
    total_sectors: u64,
    device: &str,
    profile: ReadProfile,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<ScanOutput, EngineError> {
    let mut source = OpticalSacdSectorSource::open_with_transport_for_scan(
        transport,
        total_sectors,
        profile,
        Some(CancelFlag::from_arc(cancel.clone_atomic())),
        device,
    )
    .map_err(map_sacd_error)?;
    scan_sacd_source(&mut source, cancel, on_progress)
}

/// Opens an optical SACD-R source over an [`OpticalReadTransport`] and rips it.
pub(crate) fn rip_optical_sacd<T: OpticalReadTransport>(
    transport: T,
    total_sectors: u64,
    device: &str,
    profile: ReadProfile,
    request: &RipRequest,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    let mut source = OpticalSacdSectorSource::open_with_transport(
        transport,
        total_sectors,
        profile,
        Some(CancelFlag::from_arc(cancel.clone_atomic())),
        device,
    )
    .map_err(map_sacd_error)?;
    rip_sacd_source(&mut source, request, cancel, on_progress)
}

/// Builds a [`CompatibilityInfo`] report for an SACD source.
pub(crate) fn compatibility_for_sacd_info(
    info: &SacdDiscInfo,
    product: &str,
    firmware_type: &str,
    mode: &str,
) -> CompatibilityInfo {
    let title = info
        .album_title
        .as_deref()
        .or_else(|| info.catalog_number())
        .unwrap_or("SACD");
    CompatibilityInfo {
        manufacturer: "SACD".to_owned(),
        product: product.to_owned(),
        revision: env!("CARGO_PKG_VERSION").to_owned(),
        platform: std::env::consts::OS.to_owned(),
        firmware_version: "N/A".to_owned(),
        firmware_type: firmware_type.to_owned(),
        firmware_support: "Yes".to_owned(),
        drive_init_status: "Not required".to_owned(),
        drive_init_mode: mode.to_owned(),
        bd_raw_data_read: true,
        status: "ready".to_owned(),
        message: format!(
            "Ready to extract SACD '{}' ({} area(s), {}) from {}",
            title,
            info.areas.len(),
            info.sector_format,
            info.source_label
        ),
    }
}

pub(crate) fn compatibility_sacd_url(
    device: &str,
    allow_non_lan: bool,
) -> Result<CompatibilityInfo, EngineError> {
    let url = SacdUrl::parse(device).map_err(map_sacd_error)?;
    let mut source =
        NetworkSacdSectorSource::connect(&url, allow_non_lan).map_err(map_sacd_error)?;
    let info = inspect_sacd_source(&mut source).map_err(map_sacd_error)?;
    let _ = source.close_session();
    Ok(compatibility_for_sacd_info(
        &info,
        "SACD LAN Extraction Daemon",
        "Scarlet Book TCP:2002",
        "Native TCP:2002 LAN client",
    ))
}

pub(crate) fn compatibility_sacd_iso(path: &Path) -> Result<CompatibilityInfo, EngineError> {
    let mut source = IsoFileSectorSource::open(path).map_err(map_sacd_error)?;
    let info = inspect_sacd_source(&mut source).map_err(map_sacd_error)?;
    Ok(compatibility_for_sacd_info(
        &info,
        "Scarlet Book SACD Image",
        "SACD ISO",
        "Direct SACD image reader",
    ))
}

pub(crate) fn compatibility_optical_sacd<T: OpticalReadTransport>(
    transport: T,
    total_sectors: u64,
    device: &str,
    profile: ReadProfile,
) -> Result<CompatibilityInfo, EngineError> {
    let mut source = OpticalSacdSectorSource::open_with_transport_for_scan(
        transport,
        total_sectors,
        profile,
        None,
        device,
    )
    .map_err(map_sacd_error)?;
    let info = inspect_sacd_source(&mut source).map_err(map_sacd_error)?;
    Ok(compatibility_for_sacd_info(
        &info,
        "SACD-R Optical Disc",
        "Scarlet Book SACD-R",
        "Direct optical SACD-R reader with 6-stage recovery",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use uvrip_sacd::fixture::{build_synthetic_sacd_iso, SyntheticSacdSpec};
    use uvrip_transport::{RawReadOutcome, SenseCode, SpeedPreset, TransportError};

    struct MockOpticalSacdr {
        image: Vec<u8>,
        fail_lba_once: Option<u64>,
        reads: Vec<u64>,
        speeds: Vec<SpeedPreset>,
    }

    impl MockOpticalSacdr {
        fn new(image: Vec<u8>, fail_lba_once: Option<u64>) -> Self {
            Self {
                image,
                fail_lba_once,
                reads: Vec::new(),
                speeds: Vec::new(),
            }
        }
    }

    impl OpticalReadTransport for MockOpticalSacdr {
        fn read_sectors(
            &mut self,
            lba: u64,
            sector_count: u32,
            _flags: ReadFlags,
        ) -> Result<RawReadOutcome, TransportError> {
            self.reads.push(lba);
            if let Some(target) = self.fail_lba_once {
                if lba <= target && target < lba + u64::from(sector_count) {
                    self.fail_lba_once = None;
                    return Err(TransportError::Sense(SenseCode::UNRECOVERED_READ_ERROR));
                }
            }
            let start = (lba as usize) * SACD_SECTOR_SIZE;
            let len = (sector_count as usize) * SACD_SECTOR_SIZE;
            let data = self.image[start..start + len].to_vec();
            Ok(RawReadOutcome {
                bytes_transferred: len,
                data,
                csw_residual: 0,
            })
        }

        fn set_speed(&mut self, preset: SpeedPreset) -> Result<(), TransportError> {
            self.speeds.push(preset);
            Ok(())
        }

        fn displacement_seek(&mut self, _target_lba: u64) -> Result<(), TransportError> {
            Ok(())
        }

        fn reset_handle(&mut self) -> Result<(), TransportError> {
            Ok(())
        }

        fn verify_identity(&mut self) -> Result<bool, TransportError> {
            Ok(true)
        }
    }

    #[test]
    fn sacd_probe_skips_bd_uhd_cd_and_oversized_discs_while_detecting_dvd_sacdr() {
        // Regression: Blu-ray/UHD (>= 0x0040), CD (< 0x0010), and > 4.5M-sector discs must
        // issue zero LSN 510/520/530 reads; DVD-family profiles and unknown profiles within
        // DVD bounds must still probe and detect SACD-R.
        let iso = build_synthetic_sacd_iso(&SyntheticSacdSpec::default());
        let total = (iso.len() / SACD_SECTOR_SIZE) as u64;

        for (profile, sectors) in [
            (Some(0x0040), total),                 // BD-ROM
            (Some(0x0041), total),                 // BD-R SRM
            (Some(0x0043), total),                 // BD-RE
            (Some(0x0050), total),                 // HD DVD-ROM
            (Some(0x0008), total),                 // CD-ROM
            (Some(0x0009), total),                 // CD-R
            (None, MAX_SACDR_SECTORS + 1),         // Unknown profile with BD-sized capacity
            (Some(0x0010), MAX_SACDR_SECTORS + 1), // DVD profile exceeding DVD9 capacity
        ] {
            let mut transport = MockOpticalSacdr::new(iso.clone(), None);
            assert!(
                !probe_optical_transport_for_sacd(&mut transport, profile, sectors),
                "unexpected SACD match for profile={profile:?} sectors={sectors}"
            );
            assert!(
                transport.reads.is_empty(),
                "must not read LSN 510/520/530 for profile={profile:?} sectors={sectors}, got {:?}",
                transport.reads
            );
        }

        for profile in [Some(0x0010), Some(0x0011), Some(0x002b), None] {
            let mut transport = MockOpticalSacdr::new(iso.clone(), None);
            assert!(
                probe_optical_transport_for_sacd(&mut transport, profile, total),
                "DVD/unknown profile {profile:?} within DVD bounds must detect SACD-R"
            );
            assert_eq!(transport.reads, vec![510]);
        }
    }

    #[test]
    fn optical_sacdr_scan_and_compatibility_do_not_send_startup_set_cd_speed() {
        let iso = build_synthetic_sacd_iso(&SyntheticSacdSpec::default());
        let total = (iso.len() / SACD_SECTOR_SIZE) as u64;

        let scan_src = OpticalSacdSectorSource::open_with_transport_for_scan(
            MockOpticalSacdr::new(iso.clone(), None),
            total,
            ReadProfile::STANDARD,
            None,
            "/dev/mock-sr0",
        )
        .expect("scan open");
        assert!(
            scan_src
                .into_recovering_reader()
                .into_transport()
                .speeds
                .is_empty(),
            "read-only SACD scan/compatibility must not send SET CD SPEED MAX"
        );

        let rip_src = OpticalSacdSectorSource::open_with_transport(
            MockOpticalSacdr::new(iso, None),
            total,
            ReadProfile::STANDARD,
            None,
            "/dev/mock-sr0",
        )
        .expect("rip open");
        assert_eq!(
            rip_src.into_recovering_reader().into_transport().speeds,
            vec![SpeedPreset::Max]
        );
    }

    #[test]
    fn optical_sacdr_scan_and_rip_recover_medium_errors_end_to_end() {
        let iso = build_synthetic_sacd_iso(&SyntheticSacdSpec::default());
        let total = (iso.len() / SACD_SECTOR_SIZE) as u64;
        let mut transport = MockOpticalSacdr::new(iso.clone(), None);
        assert!(probe_optical_transport_for_sacd(
            &mut transport,
            Some(0x0010),
            total
        ));

        let cancel = CancelToken::new();
        let scan = scan_optical_sacd(
            MockOpticalSacdr::new(iso.clone(), Some(540)),
            total,
            "/dev/mock-sr0",
            ReadProfile::STANDARD,
            &cancel,
            &mut |_| Ok(()),
        )
        .expect("optical SACD-R scan");
        assert_eq!(scan.disc_type, Some(DiscType::Sacd));
        assert_eq!(scan.titles.len(), 2);

        let out_dir =
            std::env::temp_dir().join(format!("uvrip-sacdr-optical-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);
        let req = RipRequest {
            device: "/dev/mock-sr0".to_owned(),
            title_index: 0,
            output_dir: out_dir.clone(),
            audio_format: Some(AudioOutputFormat::Dsf),
            ..RipRequest::default()
        };
        let rip = rip_optical_sacd(
            MockOpticalSacdr::new(iso, Some(546)),
            total,
            "/dev/mock-sr0",
            ReadProfile::STANDARD,
            &req,
            &cancel,
            &mut |_| Ok(()),
        )
        .expect("optical SACD-R rip with recovery");
        assert_eq!(rip.outputs.len(), 2);
        assert!(rip.dr_report_path.as_ref().is_some_and(|p| p.exists()));
        let _ = std::fs::remove_dir_all(&out_dir);
    }
}
