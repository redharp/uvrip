//! Red Book CD-DA auto-detection (`GET CONFIGURATION` CD profile + `READ TOC`),
//! synthetic `cdda-mock://` & local BIN+CUE fixture sources, and `EngineBackend`
//! scan/rip/compatibility integration.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use uvrip_cdda::mock_source::{resolve_cue_file, BinCueCddaDrive, MockCddaDrive};
use uvrip_cdda::pregap::{read_disc_toc, scan_cdda_disc, CddaDiscScan};
use uvrip_cdda::ripper::{rip_cdda_disc, CddaOutputFormat, CddaRipOptions, CddaRipSummary};
use uvrip_cdda::toc::{BYTES_PER_SECTOR, SECTORS_PER_SECOND};
use uvrip_cdda::CddaError;
use uvrip_domain::{AudioOutputFormat, CompatibilityInfo, DiscType, TitleInfo};
use uvrip_drive_init::scsi::ScsiTransport;
use uvrip_scsi::cdda::is_cd_profile;
use uvrip_scsi::{probe_optical_profile, CddaTransport, NativeScsiDevice, ScsiCddaTransport};
use uvrip_transport::limits::AdapterLimits;
use uvrip_transport::TransportError;

use super::{
    is_bdmv_directory, is_optical_device_path, map_optical_open_error, round_positive_u64,
};
use crate::protocol::{
    AlbumChapterInfo, AlbumInfo, AudioOutputEntry, CancelToken, EngineError, ProgressFrame,
    ProtocolError, RipOutput, RipRequest, ScanOutput, TitleTracks, TrackInfo,
};

/// Active CD-DA transport selected for `scan`, `rip`, or `compatibility`.
pub(crate) enum CddaSource {
    Mock(MockCddaDrive),
    BinCue(BinCueCddaDrive),
    Scsi(ScsiCddaTransport<NativeScsiDevice>),
}

impl CddaSource {
    fn as_transport_mut(&mut self) -> &mut dyn CddaTransport {
        match self {
            Self::Mock(d) => d,
            Self::BinCue(d) => d,
            Self::Scsi(d) => d,
        }
    }

    const fn kind_label(&self) -> &'static str {
        match self {
            Self::Mock(_) => "Synthetic CD-DA Mock Drive",
            Self::BinCue(_) => "Local BIN+CUE Audio CD Image",
            Self::Scsi(_) => "SCSI Optical CD-DA Drive",
        }
    }
}

/// Returns `true` when `device` selects the deterministic synthetic CD-DA mock source.
#[must_use]
pub(crate) fn is_cdda_mock_device(device: &str) -> bool {
    device.trim().starts_with("cdda-mock://")
}

/// Result of probing a physical optical device for CD-DA via `ReadOnly` `GET CONFIGURATION`.
pub(crate) enum OpticalCddaProbe {
    /// Device contains a Red Book CD-DA audio disc; handle is already open.
    Cdda(Box<CddaSource>),
    /// Not a Red Book Audio CD; preserves the probed MMC Current Profile (if known)
    /// so downstream SACD probing can skip Blu-ray/UHD and CD profiles without reopening.
    NotCdda(Option<u16>),
}

/// Attempts to open a non-SCSI CD-DA source (`cdda-mock://` or a local BIN+CUE fixture).
///
/// Never opens any physical SCSI handle, so mounted BDMV and DVD-Audio directories can be
/// identified purely from the filesystem before touching optical SCSI handles.
pub(crate) fn try_open_non_scsi_cdda_source(
    device: &str,
    resolved_path: &Path,
) -> Result<Option<CddaSource>, EngineError> {
    if is_cdda_mock_device(device) {
        return Ok(Some(CddaSource::Mock(MockCddaDrive::showcase_disc())));
    }
    if !is_bdmv_directory(resolved_path) && resolve_cue_file(resolved_path).is_some() {
        let drive = BinCueCddaDrive::open(resolved_path).map_err(map_cdda_error)?;
        return Ok(Some(CddaSource::BinCue(drive)));
    }
    Ok(None)
}

/// Checks an already-open `OpticalRead` SCSI transport for Red Book CD-DA audio tracks
/// using the previously queried MMC Current Profile, avoiding a separate `ReadOnly`
/// handle open/close cycle.
///
/// Returns `Ok(Ok(cdda))` when the disc carries Red Book audio tracks, or
/// `Ok(Err(transport))` returning ownership of the same open transport when the
/// profile is non-CD or the CD contains data tracks only.
pub(crate) fn try_open_scsi_cdda_on_transport<T: ScsiTransport>(
    transport: T,
    limits: Option<AdapterLimits>,
    device: &str,
    optical_profile: Option<u16>,
) -> Result<Result<ScsiCddaTransport<T>, T>, EngineError> {
    if !optical_profile.is_some_and(is_cd_profile) {
        return Ok(Err(transport));
    }
    let mut scsi = ScsiCddaTransport::from_transport(transport)
        .map_err(|err| map_optical_open_error(device, &err))?
        .with_adapter_limits(limits);
    match read_disc_toc(&mut scsi) {
        Ok(toc) if !toc.audio_tracks.is_empty() => Ok(Ok(scsi)),
        Ok(_) | Err(CddaError::NoAudioTracks) => {
            // Data-only CD-ROM; return the already-open handle for UDF handling.
            Ok(Err(scsi.into_transport()))
        }
        Err(err) => Err(map_cdda_error(err)),
    }
}

/// Probes an optical device path via non-exclusive `ReadOnly` `GET CONFIGURATION (0x46)`,
/// opening [`ScsiCddaTransport`] only if the disc reports a CD profile with audio tracks,
/// and preserving the queried MMC Current Profile otherwise.
pub(crate) fn probe_optical_cdda_or_profile(device: &str) -> Result<OpticalCddaProbe, EngineError> {
    if !is_optical_device_path(device) {
        return Ok(OpticalCddaProbe::NotCdda(None));
    }
    let target = device.trim();
    let optical_profile = probe_optical_profile(target).ok().flatten();
    if let Some(profile) = optical_profile {
        if is_cd_profile(profile) {
            let mut scsi = ScsiCddaTransport::open(target)
                .map_err(|err| map_optical_open_error(target, &err))?;
            match read_disc_toc(&mut scsi) {
                Ok(toc) if !toc.audio_tracks.is_empty() => {
                    return Ok(OpticalCddaProbe::Cdda(Box::new(CddaSource::Scsi(scsi))));
                }
                Ok(_) | Err(CddaError::NoAudioTracks) => {
                    return Ok(OpticalCddaProbe::NotCdda(Some(profile)));
                }
                Err(err) => return Err(map_cdda_error(err)),
            }
        }
    }
    Ok(OpticalCddaProbe::NotCdda(optical_profile))
}

pub(crate) fn scan_cdda_source(
    source: &mut CddaSource,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<ScanOutput, EngineError> {
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    on_progress(ProgressFrame::new(0.0, "Reading Red Book CD-DA TOC"))?;

    let scan = match source {
        CddaSource::Mock(d) => scan_cdda_disc(d),
        CddaSource::BinCue(d) => scan_cdda_disc(d),
        CddaSource::Scsi(d) => scan_cdda_disc(d),
    }
    .map_err(map_cdda_error)?;

    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    on_progress(ProgressFrame::new(1.0, "CD-DA scan complete"))?;
    Ok(scan_output_from_cdda(&scan))
}

fn scan_output_from_cdda(scan: &CddaDiscScan) -> ScanOutput {
    let album_title = scan.cd_text.album_title.clone();
    let artist = scan.cd_text.album_performer.clone();
    let disc_name = album_title.clone().or_else(|| Some("Audio CD".to_owned()));
    let title_name = album_title
        .clone()
        .unwrap_or_else(|| format!("Audio CD ({} tracks)", scan.tracks.len()));

    let total_sectors = scan.toc.total_audio_sectors();
    let total_bytes = u64::from(total_sectors) * BYTES_PER_SECTOR as u64;
    let total_secs = scan.toc.total_audio_seconds();

    let title = TitleInfo {
        index: 0,
        name: title_name,
        duration_seconds: total_secs,
        size_bytes: total_bytes,
        chapters: u32::try_from(scan.tracks.len()).unwrap_or(u32::MAX),
        playlist: String::new(),
        source_filename: "cdda_disc".to_owned(),
        selected: true,
        segment_map: String::new(),
    };

    let mut tracks_map = BTreeMap::new();
    tracks_map.insert(
        0,
        TitleTracks {
            audio: vec![TrackInfo {
                pid: 1,
                codec: "PCM".to_owned(),
                language: "und".to_owned(),
                channels: Some("2.0".to_owned()),
                sample_rate_hz: Some(44_100),
            }],
            subtitles: Vec::new(),
        },
    );

    let first_start = scan.tracks.first().map_or(0, |t| t.index01_lba);
    let chapter_entries: Vec<AlbumChapterInfo> = scan
        .tracks
        .iter()
        .enumerate()
        .map(|(idx, t)| {
            let rel_lba = t.index01_lba.saturating_sub(first_start);
            let start_ns = (u64::from(rel_lba) * 1_000_000_000) / u64::from(SECTORS_PER_SECOND);
            AlbumChapterInfo {
                index: u32::try_from(idx).unwrap_or(u32::MAX),
                start_ns,
                duration_ns: t.duration_ns,
                title: t.title.clone(),
                performer: t.performer.clone(),
                isrc: t.isrc.clone(),
                pre_emphasis: t.pre_emphasis,
                pregap_sectors: (t.pregap_sectors > 0).then_some(t.pregap_sectors),
            }
        })
        .collect();
    let mut chapters = BTreeMap::new();
    chapters.insert(0, chapter_entries);

    let album = AlbumInfo {
        title: album_title,
        artist,
        catalog_number: None,
        chapters,
        mcn: scan.mcn.clone(),
        is_cd_extra: scan.toc.is_cd_extra,
        htoa_detected: scan.has_htoa_audio(),
        htoa_sectors: scan.htoa.as_ref().map(|h| h.sectors),
        pre_emphasis_detected: scan.any_pre_emphasis(),
        musicbrainz_discid: Some(scan.disc_ids.musicbrainz_discid.clone()),
        ctdb_tocid: Some(scan.disc_ids.ctdb_tocid.clone()),
        cddb_discid: Some(scan.disc_ids.cddb_discid.clone()),
        accuraterip_lookup_key: Some(scan.disc_ids.accuraterip_lookup_key.clone()),
    };

    ScanOutput {
        disc_name,
        titles: vec![title],
        selection_ids: BTreeMap::new(),
        tracks: tracks_map,
        disc_type: Some(DiscType::Cdda),
        album: Some(album),
    }
}

fn build_cdda_rip_options(request: &RipRequest) -> Result<CddaRipOptions, EngineError> {
    let output_format = match request.audio_format {
        None | Some(AudioOutputFormat::Flac) => CddaOutputFormat::Flac,
        Some(AudioOutputFormat::Wav) => CddaOutputFormat::Wav,
        Some(other) => {
            return Err(EngineError::InvalidArguments(format!(
                "CD-DA archival extraction supports --audio-format flac or wav (got '{other}')"
            )));
        }
    };

    let selected_track = if request.title_index == 0 {
        None
    } else if let Ok(track_no) = u8::try_from(request.title_index) {
        Some(track_no)
    } else {
        return Err(EngineError::InvalidArguments(format!(
            "CD-DA track index {} out of Red Book range (0 for full album, 1..=99 for one track)",
            request.title_index
        )));
    };

    Ok(CddaRipOptions {
        output_format,
        read_offset_samples: request.read_offset,
        secure: request.secure,
        use_c2: request.use_c2,
        deemphasize: request.deemphasize,
        decode_hdcd: request.decode_hdcd,
        write_cue: request.write_cue.unwrap_or(true),
        write_log: true,
        write_dr_report: true,
        extract_htoa: selected_track.is_none(),
        selected_track,
        album_title: request.album_title.clone(),
        artist: request.artist.clone(),
        uvrip_version: env!("CARGO_PKG_VERSION").to_owned(),
        ..CddaRipOptions::default()
    })
}

pub(crate) fn rip_cdda_source(
    source: &mut CddaSource,
    request: &RipRequest,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
) -> Result<RipOutput, EngineError> {
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let options = build_cdda_rip_options(request)?;
    let single_track = options.selected_track.is_some();

    let started = Instant::now();
    let mut progress_err: Option<ProtocolError> = None;
    let mut forward_progress =
        |prog: uvrip_cdda::ripper::CddaRipProgress| -> Result<(), CddaError> {
            let fraction = if prog.total_sectors == 0 {
                1.0
            } else {
                (prog.sectors_done as f64 / prog.total_sectors as f64).clamp(0.0, 1.0)
            };
            let elapsed = started.elapsed().as_secs_f64();
            let bps = if elapsed > 0.05 && prog.bytes_done > 0 {
                round_positive_u64(prog.bytes_done as f64 / elapsed)
            } else {
                None
            };
            let eta = bps.and_then(|rate| {
                let rem = prog.total_bytes.saturating_sub(prog.bytes_done);
                (rate > 0).then_some(rem / rate)
            });
            let frame = ProgressFrame::new(fraction, prog.phase).with_transfer_stats(
                Some(prog.bytes_done),
                Some(prog.total_bytes),
                bps,
                eta,
            );
            if let Err(err) = on_progress(frame) {
                progress_err = Some(err);
                return Err(CddaError::Cancelled);
            }
            Ok(())
        };

    let summary_res = match source {
        CddaSource::Mock(d) => rip_cdda_disc(
            d,
            &request.output_dir,
            &options,
            cancel.as_atomic(),
            &mut forward_progress,
        ),
        CddaSource::BinCue(d) => rip_cdda_disc(
            d,
            &request.output_dir,
            &options,
            cancel.as_atomic(),
            &mut forward_progress,
        ),
        CddaSource::Scsi(d) => rip_cdda_disc(
            d,
            &request.output_dir,
            &options,
            cancel.as_atomic(),
            &mut forward_progress,
        ),
    };

    if let Some(err) = progress_err {
        return Err(err.into());
    }

    let summary = summary_res.map_err(map_cdda_error)?;
    Ok(rip_output_from_cdda_summary(summary, single_track))
}

fn rip_output_from_cdda_summary(summary: CddaRipSummary, single_track: bool) -> RipOutput {
    let codec = summary.output_format.codec_label().to_owned();
    let mut outputs = Vec::new();

    if let (Some(htoa_path), Some(htoa_metrics)) = (&summary.htoa_path, &summary.htoa_metrics) {
        outputs.push(AudioOutputEntry {
            path: htoa_path.to_string_lossy().into_owned(),
            track_number: 0,
            title: "Hidden Track One Audio (HTOA)".to_owned(),
            codec: codec.clone(),
            duration_ns: htoa_metrics.duration_ns,
            sha256: htoa_metrics.sha256.clone(),
            dr14: htoa_metrics.dr14.as_ref().map(|d| d.dr_score),
            loudness_lufs: htoa_metrics.loudness.as_ref().map(|l| l.integrated_lufs),
            true_peak_dbtp: htoa_metrics.loudness.as_ref().map(|l| l.true_peak_dbtp),
            ..AudioOutputEntry::default()
        });
    }

    for track in &summary.tracks {
        outputs.push(AudioOutputEntry {
            path: track.archival_path.to_string_lossy().into_owned(),
            track_number: u32::from(track.track_number),
            title: track.title.clone(),
            codec: codec.clone(),
            duration_ns: track.metrics.duration_ns,
            sha256: track.metrics.sha256.clone(),
            dr14: track.metrics.dr14.as_ref().map(|d| d.dr_score),
            loudness_lufs: track.metrics.loudness.as_ref().map(|l| l.integrated_lufs),
            true_peak_dbtp: track.metrics.loudness.as_ref().map(|l| l.true_peak_dbtp),
            copy_crc32: Some(format!("{:08X}", track.copy_crc32)),
            accuraterip_v1: Some(format!("{:08X}", track.accuraterip.v1)),
            accuraterip_v2: Some(format!("{:08X}", track.accuraterip.v2)),
            pre_emphasis: track.pre_emphasis,
            hdcd: track.hdcd.detected,
        });

        if let (Some(deemph_path), Some(metrics)) =
            (&track.deemphasized_path, &track.deemphasized_metrics)
        {
            outputs.push(AudioOutputEntry {
                path: deemph_path.to_string_lossy().into_owned(),
                track_number: u32::from(track.track_number),
                title: format!("{} [De-emphasized 24-bit]", track.title),
                codec: format!("{codec} 24-bit"),
                duration_ns: metrics.duration_ns,
                sha256: metrics.sha256.clone(),
                dr14: metrics.dr14.as_ref().map(|d| d.dr_score),
                loudness_lufs: metrics.loudness.as_ref().map(|l| l.integrated_lufs),
                true_peak_dbtp: metrics.loudness.as_ref().map(|l| l.true_peak_dbtp),
                pre_emphasis: false,
                hdcd: track.hdcd.detected,
                ..AudioOutputEntry::default()
            });
        }

        if let (Some(hdcd_path), Some(metrics)) =
            (&track.hdcd_decoded_path, &track.hdcd_decoded_metrics)
        {
            outputs.push(AudioOutputEntry {
                path: hdcd_path.to_string_lossy().into_owned(),
                track_number: u32::from(track.track_number),
                title: format!("{} [HDCD 24-bit]", track.title),
                codec: format!("{codec} 24-bit"),
                duration_ns: metrics.duration_ns,
                sha256: metrics.sha256.clone(),
                dr14: metrics.dr14.as_ref().map(|d| d.dr_score),
                loudness_lufs: metrics.loudness.as_ref().map(|l| l.integrated_lufs),
                true_peak_dbtp: metrics.loudness.as_ref().map(|l| l.true_peak_dbtp),
                pre_emphasis: track.pre_emphasis,
                hdcd: true,
                ..AudioOutputEntry::default()
            });
        }
    }

    let primary_path = if single_track && summary.tracks.len() == 1 {
        summary.tracks[0].archival_path.clone()
    } else {
        summary.output_dir
    };

    RipOutput {
        path: primary_path,
        outputs,
        dr_report_path: summary.dr_report_path,
        album_dr: summary.album_dr_score,
        cue_path: summary.cue_path,
        log_path: summary.log_path,
    }
}

pub(crate) fn compatibility_cdda_source(
    source: &mut CddaSource,
    device: &str,
) -> Result<CompatibilityInfo, EngineError> {
    let kind = source.kind_label();
    let drive_id_str = source.as_transport_mut().drive_identity();
    let scan = match source {
        CddaSource::Mock(d) => scan_cdda_disc(d),
        CddaSource::BinCue(d) => scan_cdda_disc(d),
        CddaSource::Scsi(d) => scan_cdda_disc(d),
    }
    .map_err(map_cdda_error)?;

    Ok(CompatibilityInfo {
        manufacturer: "CD-DA".to_owned(),
        product: kind.to_owned(),
        revision: env!("CARGO_PKG_VERSION").to_owned(),
        platform: std::env::consts::OS.to_owned(),
        firmware_version: "N/A".to_owned(),
        firmware_type: "Red Book CD-DA".to_owned(),
        firmware_support: "Yes".to_owned(),
        drive_init_status: "Not required".to_owned(),
        drive_init_mode: drive_id_str,
        bd_raw_data_read: true,
        status: "ready".to_owned(),
        message: format!(
            "Ready to extract {} Red Book audio track(s) from {} (DiscID {})",
            scan.tracks.len(),
            device,
            scan.disc_ids.musicbrainz_discid
        ),
    })
}

pub(crate) fn map_cdda_error(err: CddaError) -> EngineError {
    match err {
        CddaError::Cancelled => EngineError::Cancelled,
        CddaError::NoAudioTracks => EngineError::NoDisc(err.to_string()),
        CddaError::TrackNotFound(_) | CddaError::InvalidFixture(_) => {
            EngineError::InvalidArguments(err.to_string())
        }
        CddaError::Transport(TransportError::Sense(sense)) if sense.is_no_medium() => {
            EngineError::NoDisc(format!("no optical medium present ({sense})"))
        }
        CddaError::AudioDsp(dsp_err) => EngineError::MuxError(dsp_err.to_string()),
        CddaError::Transport(_)
        | CddaError::Io(_)
        | CddaError::InvalidToc(_)
        | CddaError::InvalidCdText(_) => EngineError::ReadError(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;

    use uvrip_drive_init::scsi::{ScsiRequest, ScsiResponse};
    use uvrip_scsi::CD_PROFILE_CDROM;

    use super::*;

    struct ScriptedScsi {
        responses: VecDeque<ScsiResponse>,
        opcodes: Vec<u8>,
    }

    impl std::fmt::Debug for ScriptedScsi {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ScriptedScsi")
                .field("opcodes", &self.opcodes)
                .finish_non_exhaustive()
        }
    }

    impl ScriptedScsi {
        fn new(responses: impl IntoIterator<Item = ScsiResponse>) -> Self {
            Self {
                responses: responses.into_iter().collect(),
                opcodes: Vec::new(),
            }
        }
    }

    impl ScsiTransport for ScriptedScsi {
        type Error = io::Error;

        fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
            self.opcodes.push(request.cdb[0]);
            Ok(self
                .responses
                .pop_front()
                .expect("ScriptedScsi ran out of queued responses"))
        }
    }

    fn good(data: Vec<u8>) -> ScsiResponse {
        let len = data.len();
        ScsiResponse {
            data,
            sense: Vec::new(),
            scsi_status: 0,
            host_status: 0,
            driver_status: 0,
            transferred: len,
            residual: 0,
        }
    }

    fn inquiry_36() -> Vec<u8> {
        let mut buf = vec![0u8; 36];
        buf[0] = 0x05;
        buf[8..16].copy_from_slice(b"Slimtype");
        buf[16..32].copy_from_slice(b"EB1             ");
        buf[32..36].copy_from_slice(b"HLE2");
        buf
    }

    #[test]
    fn single_handle_cdda_probe_skips_bd_profile_and_returns_same_transport_for_data_cd() {
        // Blu-ray profile 0x0040 must return the transport immediately with zero SCSI commands.
        let bd_transport = ScriptedScsi::new([]);
        let returned =
            try_open_scsi_cdda_on_transport(bd_transport, None, "/dev/sr0", Some(0x0040))
                .expect("BD profile probe must succeed")
                .expect_err("BD profile must not open CD-DA");
        assert_eq!(returned.opcodes, [] as [u8; 0]);

        // Data-only CD-ROM (control nibble 0x04 = data track, no audio tracks) must return
        // ownership of the same open transport for UDF handling without closing/reopening.
        let mut data_toc = vec![0x00, 0x12, 0x01, 0x01];
        // Track 1: ADR=1, control=0x04 (data), LBA 0
        data_toc.extend_from_slice(&[0x00, 0x14, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]);
        // Lead-out 0xAA: ADR=1, control=0x04, LBA 1000
        data_toc.extend_from_slice(&[0x00, 0x14, 0xaa, 0x00, 0x00, 0x00, 0x03, 0xe8]);
        let empty_full_toc = vec![0x00, 0x02, 0x01, 0x01];
        let data_cd = ScriptedScsi::new([
            good(inquiry_36()),
            good(Vec::new()), // TUR
            good(empty_full_toc),
            good(data_toc[..4].to_vec()),
            good(data_toc),
        ]);
        let returned =
            try_open_scsi_cdda_on_transport(data_cd, None, "/dev/sr0", Some(CD_PROFILE_CDROM))
                .expect("data-only CD-ROM must fall through")
                .expect_err("data-only CD-ROM must return transport");
        assert_eq!(returned.opcodes, [0x12, 0x00, 0x43, 0x43, 0x43]);

        // Red Book Audio CD (control nibble 0x00 = audio track) must open ScsiCddaTransport
        // directly on the same handle.
        let mut audio_toc = vec![0x00, 0x12, 0x01, 0x01];
        audio_toc.extend_from_slice(&[0x00, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]);
        audio_toc.extend_from_slice(&[0x00, 0x10, 0xaa, 0x00, 0x00, 0x00, 0x03, 0xe8]);
        let audio_cd = ScriptedScsi::new([
            good(inquiry_36()),
            good(Vec::new()), // TUR
            good(vec![0x00, 0x02, 0x01, 0x01]),
            good(audio_toc[..4].to_vec()),
            good(audio_toc),
        ]);
        let opened =
            try_open_scsi_cdda_on_transport(audio_cd, None, "/dev/sr0", Some(CD_PROFILE_CDROM))
                .expect("audio CD probe must succeed")
                .expect("audio CD must open ScsiCddaTransport on the same handle");
        assert_eq!(opened.drive_identity(), "Slimtype EB1 HLE2");
    }
}
