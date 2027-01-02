//! End-to-end CLI integration tests for Phase 3: SACD Software & LAN Extraction Suite
//! covering local 2048 B / 2064 B ISOs, loopback TCP:2002 LAN extraction, LAN IP privacy
//! enforcement, `.dsf`/`.dff`/`.flac`/`.wav`/`.iso` + `dr.txt`, and `ffprobe`/`ffmpeg` checks.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;

use serde_json::Value;
use uvrip_cli::local_backend::HybridBackend;
use uvrip_cli::protocol::{CancelToken, RipResultFrame, ScanResultFrame};
use uvrip_cli::run_cli;
use uvrip_domain::DiscType;
use uvrip_sacd::fixture::{build_synthetic_sacd_iso, wrap_iso_as_raw2064, SyntheticSacdSpec};
use uvrip_sacd::{MockSacdServer, MockSacdServerConfig};

fn run_uvrip_json(args: &[&str]) -> (i32, Vec<Value>, String) {
    let raw_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let backend = HybridBackend::default();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let cancel = CancelToken::new();
    let code = run_cli(&raw_args, &backend, &mut stdout, &mut stderr, &cancel);
    let stdout_str = String::from_utf8(stdout).expect("utf8 stdout");
    let stderr_str = String::from_utf8(stderr).expect("utf8 stderr");
    let frames: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid json line"))
        .collect();
    (code, frames, stderr_str)
}

fn verify_media_with_ffmpeg_and_ffprobe(
    path: &Path,
    expected_codec_prefix: &str,
    min_channels: u64,
) {
    let Ok(ff_status) = ProcessCommand::new("ffmpeg")
        .args(["-v", "error", "-i"])
        .arg(path)
        .args(["-f", "null", "-"])
        .status()
    else {
        return;
    };
    assert!(
        ff_status.success(),
        "ffmpeg decode check failed on {}",
        path.display()
    );

    let Ok(probe) = ProcessCommand::new("ffprobe")
        .args([
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
        ])
        .arg(path)
        .output()
    else {
        return;
    };
    assert!(
        probe.status.success(),
        "ffprobe failed on {}",
        path.display()
    );
    let info: Value = serde_json::from_slice(&probe.stdout).expect("ffprobe json");
    let stream = &info["streams"][0];
    let codec = stream["codec_name"].as_str().unwrap_or("");
    assert!(
        codec.starts_with(expected_codec_prefix),
        "expected codec starting with '{expected_codec_prefix}' on {}, got '{codec}'",
        path.display()
    );
    let channels = stream["channels"].as_u64().unwrap_or(0);
    assert!(
        channels >= min_channels,
        "expected >= {min_channels} channels on {}, got {channels}",
        path.display()
    );
}

fn temp_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("uvrip-cli-sacd-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn cli_refuses_public_non_lan_sacd_urls_by_default() {
    let dir = temp_test_dir("lan-policy");
    let out_str = dir.to_string_lossy().into_owned();

    let (scan_code, scan_frames, scan_err) =
        run_uvrip_json(&["scan", "--device", "sacd://8.8.8.8:2002", "--json"]);
    assert_eq!(scan_code, 2, "expected exit code 2, stderr={scan_err}");
    assert_eq!(scan_frames.last().unwrap()["type"], "error");
    assert_eq!(scan_frames.last().unwrap()["code"], "invalid_arguments");
    assert!(
        scan_frames.last().unwrap()["message"]
            .as_str()
            .unwrap()
            .contains("--allow-non-lan"),
        "expected --allow-non-lan guidance in error: {scan_frames:?}"
    );

    let (rip_code, rip_frames, _) = run_uvrip_json(&[
        "rip",
        "--device",
        "sacd://1.1.1.1",
        "--title",
        "0",
        "--output",
        &out_str,
        "--json",
    ]);
    assert_eq!(rip_code, 2);
    assert_eq!(rip_frames.last().unwrap()["code"], "invalid_arguments");

    let (compat_code, _, compat_err) =
        run_uvrip_json(&["compatibility", "--device", "sacd://8.8.8.8:2002", "--json"]);
    assert_eq!(compat_code, 2, "expected exit code 2, stderr={compat_err}");
    assert!(
        compat_err.contains("--allow-non-lan"),
        "expected --allow-non-lan guidance in stderr: {compat_err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[allow(clippy::too_many_lines)]
#[test]
fn cli_scans_and_rips_local_2048_and_2064_sacd_isos_to_all_formats() {
    let dir = temp_test_dir("local-iso");
    let spec = SyntheticSacdSpec::default();
    let plain_iso = build_synthetic_sacd_iso(&spec);
    let raw_2064 = wrap_iso_as_raw2064(&plain_iso);

    let iso_path = dir.join("album_2048.iso");
    let raw_path = dir.join("album_2064.iso");
    fs::write(&iso_path, &plain_iso).unwrap();
    fs::write(&raw_path, &raw_2064).unwrap();

    // Scan 2064-byte raw SACD ISO and verify v:1 ScanResultFrame schema.
    let raw_str = raw_path.to_string_lossy().into_owned();
    let (code, frames, err) = run_uvrip_json(&["scan", "--device", &raw_str, "--json"]);
    assert_eq!(code, 0, "scan failed: {err}");
    let result_val = frames.last().expect("result frame").clone();
    let scan: ScanResultFrame = serde_json::from_value(result_val).expect("parse ScanResultFrame");
    assert_eq!(scan.v, 1);
    assert_eq!(scan.disc_type, Some(DiscType::Sacd));
    assert_eq!(scan.titles.len(), 2);
    assert_eq!(scan.titles[0].index, 0);
    assert_eq!(scan.titles[0].playlist, "TWOCHTOC");
    assert_eq!(scan.titles[0].chapters, 2);
    assert_eq!(scan.titles[1].index, 1);
    assert_eq!(scan.titles[1].playlist, "MULCHTOC");
    assert_eq!(scan.titles[1].chapters, 1);
    let album = scan.album.expect("AlbumInfo populated for SACD");
    assert_eq!(
        album.title.as_deref(),
        Some("Synthetic Audiophile Sessions")
    );
    assert_eq!(album.artist.as_deref(), Some("The Test Quartet"));
    assert_eq!(album.catalog_number.as_deref(), Some("UVR-SACD-001"));
    assert_eq!(album.chapters.get(&0).map(Vec::len), Some(2));
    assert_eq!(album.chapters.get(&1).map(Vec::len), Some(1));

    // Compatibility check on 2048-byte ISO.
    let iso_str = iso_path.to_string_lossy().into_owned();
    let (compat_code, compat_frames, compat_err) =
        run_uvrip_json(&["compatibility", "--device", &iso_str, "--json"]);
    assert_eq!(compat_code, 0, "compatibility failed: {compat_err}");
    assert_eq!(compat_frames[0]["status"], "ready");

    // Rip Stereo from 2064-byte raw ISO to .dsf, .dff, .flac (88.2 kHz), .wav (44.1 kHz), and .iso!
    for (subdir, fmt, rate, expected_codec) in [
        ("out_dsf", "dsf", "88200", "dsd_lsbf"),
        ("out_dff", "dff", "88200", "dsd_msbf"),
        ("out_flac", "flac", "88200", "flac"),
        ("out_wav", "wav", "44100", "pcm_s24le"),
    ] {
        let out_dir = dir.join(subdir);
        let out_str = out_dir.to_string_lossy().into_owned();
        let (rip_code, rip_frames, rip_err) = run_uvrip_json(&[
            "rip",
            "--device",
            &raw_str,
            "--title",
            "0",
            "--output",
            &out_str,
            "--audio-format",
            fmt,
            "--pcm-rate",
            rate,
            "--dsd-cutoff",
            "30",
            "--dsd-gain",
            "auto",
            "--json",
        ]);
        assert_eq!(rip_code, 0, "rip {fmt} failed: {rip_err}");
        let result: RipResultFrame =
            serde_json::from_value(rip_frames.last().unwrap().clone()).expect("RipResultFrame");
        assert_eq!(result.v, 1);
        assert_eq!(result.outputs.len(), 2);
        assert!(result.album_dr.is_some());
        let dr_path = PathBuf::from(result.dr_report_path.expect("dr.txt path"));
        assert!(dr_path.exists());

        for entry in &result.outputs {
            let p = Path::new(&entry.path);
            assert!(p.exists());
            verify_media_with_ffmpeg_and_ffprobe(p, expected_codec, 2);
        }

        // Spot-check DSF ID3v2 tags via ffprobe!
        if fmt == "dsf" {
            if let Ok(probe) = ProcessCommand::new("ffprobe")
                .args(["-v", "quiet", "-print_format", "json", "-show_format"])
                .arg(&result.outputs[0].path)
                .output()
            {
                let v: Value = serde_json::from_slice(&probe.stdout).unwrap();
                let tags = &v["format"]["tags"];
                assert_eq!(tags["title"], "Opening Sine");
                assert_eq!(tags["album"], "Synthetic Audiophile Sessions");
                assert_eq!(tags["artist"], "The Test Quartet");
            }
        }
    }

    // Verbatim ISO dump normalizes 2064-byte raw frames into exact 2048-byte Scarlet Book ISO!
    let iso_out = dir.join("out_iso");
    let iso_out_str = iso_out.to_string_lossy().into_owned();
    let (iso_code, iso_frames, iso_err) = run_uvrip_json(&[
        "rip",
        "--device",
        &raw_str,
        "--title",
        "0",
        "--output",
        &iso_out_str,
        "--audio-format",
        "iso",
        "--json",
    ]);
    assert_eq!(iso_code, 0, "rip iso failed: {iso_err}");
    let iso_res: RipResultFrame =
        serde_json::from_value(iso_frames.last().unwrap().clone()).unwrap();
    assert_eq!(iso_res.outputs.len(), 1);
    let dumped = fs::read(&iso_res.outputs[0].path).unwrap();
    assert_eq!(dumped, plain_iso);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_scans_and_rips_over_loopback_mock_tcp2002_server() {
    let dir = temp_test_dir("tcp2002");
    let spec = SyntheticSacdSpec::default();
    let plain_iso = build_synthetic_sacd_iso(&spec);

    let server = MockSacdServer::start(
        plain_iso.clone(),
        MockSacdServerConfig {
            split_boundary_lsn: Some(548),
            ..MockSacdServerConfig::default()
        },
    )
    .expect("start loopback TCP:2002 mock server");
    let url = server.url_string();

    // 1. Compatibility (with --allow-non-lan flag wired) & Scan over TCP:2002
    let (compat_code, compat_frames, compat_err) = run_uvrip_json(&[
        "compatibility",
        "--device",
        &url,
        "--allow-non-lan",
        "--json",
    ]);
    assert_eq!(compat_code, 0, "LAN compatibility failed: {compat_err}");
    assert_eq!(compat_frames[0]["status"], "ready");

    let (scan_code, scan_frames, scan_err) = run_uvrip_json(&["scan", "--device", &url, "--json"]);
    assert_eq!(scan_code, 0, "LAN scan failed: {scan_err}");
    let scan: ScanResultFrame =
        serde_json::from_value(scan_frames.last().unwrap().clone()).unwrap();
    assert_eq!(scan.disc_type, Some(DiscType::Sacd));
    assert_eq!(scan.titles.len(), 2);

    // 2. Rip 5.1 Multichannel DST area over TCP:2002 -> 5.1 24-bit/88.2 kHz FLAC
    let flac_dir = dir.join("mc_flac");
    let flac_str = flac_dir.to_string_lossy().into_owned();
    let (flac_code, flac_frames, flac_err) = run_uvrip_json(&[
        "rip",
        "--device",
        &url,
        "--title",
        "1",
        "--sacd-area",
        "multichannel",
        "--output",
        &flac_str,
        "--audio-format",
        "flac",
        "--pcm-rate",
        "88200",
        "--dsd-cutoff",
        "30",
        "--dsd-gain",
        "auto",
        "--json",
    ]);
    assert_eq!(flac_code, 0, "LAN 5.1 FLAC rip failed: {flac_err}");
    let flac_res: RipResultFrame =
        serde_json::from_value(flac_frames.last().unwrap().clone()).unwrap();
    assert_eq!(flac_res.outputs.len(), 1);
    assert!(flac_res.dr_report_path.is_some());
    verify_media_with_ffmpeg_and_ffprobe(Path::new(&flac_res.outputs[0].path), "flac", 6);

    // 3. Rip 5.1 Multichannel DST area over TCP:2002 -> DST passthrough .dff
    let dff_dir = dir.join("mc_dff");
    let dff_str = dff_dir.to_string_lossy().into_owned();
    let (dff_code, dff_frames, dff_err) = run_uvrip_json(&[
        "rip",
        "--device",
        &url,
        "--title",
        "1",
        "--output",
        &dff_str,
        "--audio-format",
        "dff",
        "--json",
    ]);
    assert_eq!(dff_code, 0, "LAN 5.1 DFF rip failed: {dff_err}");
    let dff_res: RipResultFrame =
        serde_json::from_value(dff_frames.last().unwrap().clone()).unwrap();
    assert_eq!(dff_res.outputs[0].codec, "DST64");
    verify_media_with_ffmpeg_and_ffprobe(Path::new(&dff_res.outputs[0].path), "dst", 6);

    // 4. Verbatim archival .iso dump over TCP:2002
    let iso_dir = dir.join("net_iso");
    let iso_str = iso_dir.to_string_lossy().into_owned();
    let (iso_code, iso_frames, iso_err) = run_uvrip_json(&[
        "rip",
        "--device",
        &url,
        "--title",
        "0",
        "--output",
        &iso_str,
        "--audio-format",
        "iso",
        "--json",
    ]);
    assert_eq!(iso_code, 0, "LAN ISO dump failed: {iso_err}");
    let iso_res: RipResultFrame =
        serde_json::from_value(iso_frames.last().unwrap().clone()).unwrap();
    let dumped = fs::read(&iso_res.outputs[0].path).unwrap();
    assert_eq!(dumped, plain_iso);
    assert!(server.closed_cleanly());

    let _ = fs::remove_dir_all(&dir);
}
