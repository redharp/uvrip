use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use uvrip_cli::protocol::{
    CancelToken, DrivesResponse, EngineBackend, EngineError, ErrorFrame, NdjsonWriter,
    ProgressFrame, ProtocolError, RipRequest, RipResultFrame, ScanOptions, ScanResultFrame,
    TrackInfo, MAX_FRAME_BYTES, PROTOCOL_VERSION,
};
use uvrip_cli::run_cli;
use uvrip_domain::{drive_id, CompatibilityInfo, DriveInfo, TitleInfo};

const BIN: &str = env!("CARGO_BIN_EXE_uvrip");

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("uvrip-cli-test-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn drives_subcommand_outputs_valid_uvrip_json_object() {
    // Regression: catches drives wire format drift or drive_id mismatch in the host.
    let output = Command::new(BIN)
        .env("UVRIP_ENGINE_MOCK", "1")
        .args(["drives", "--json"])
        .output()
        .expect("spawn uvrip drives");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let response: DrivesResponse =
        serde_json::from_str(stdout.trim()).expect("parse DrivesResponse");
    assert_eq!(response.drives.len(), 1);
    let drive = &response.drives[0];
    assert_eq!(
        drive.id,
        drive_id(drive.disc_index, &drive.name, &drive.device)
    );
    assert_eq!(drive.state, "ready");
    assert_eq!(drive.device, "/dev/sr0");

    // Without UVRIP_ENGINE_MOCK, drives --json must still return a valid JSON DrivesResponse
    // reflecting real host drives (never synthetic mock drives when none are attached).
    let real_output = Command::new(BIN)
        .env_remove("UVRIP_ENGINE_MOCK")
        .args(["drives", "--json"])
        .output()
        .expect("spawn real uvrip drives");
    assert_eq!(real_output.status.code(), Some(0));
    let real_stdout = String::from_utf8(real_output.stdout).expect("utf-8 stdout");
    let real_response: DrivesResponse =
        serde_json::from_str(real_stdout.trim()).expect("parse real DrivesResponse");
    for drv in &real_response.drives {
        assert_ne!(drv.name, "BD-RE MOCK OPTICAL DRIVE");
        assert_eq!(drv.id, drive_id(drv.disc_index, &drv.name, &drv.device));
    }
}

#[test]
fn compatibility_subcommand_outputs_compatibility_info_fields() {
    // Regression: catches field rename or missing CompatibilityInfo keys expected by hosts.
    let output = Command::new(BIN)
        .env("UVRIP_ENGINE_MOCK", "1")
        .args(["compatibility", "--json", "--device", "/dev/sr0"])
        .output()
        .expect("spawn uvrip compatibility");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let info: CompatibilityInfo =
        serde_json::from_str(stdout.trim()).expect("parse CompatibilityInfo");
    assert_eq!(info.status, "ready");
    assert!(info.bd_raw_data_read);
    assert_ne!(info.product, "");
}

#[test]
fn scan_with_200_synthetic_titles_exceeds_64kib_and_succeeds_under_1mib_limit() {
    // Regression: catches the 64 KiB NDJSON frame overflow that broke 164-playlist UHD scans.
    let output = Command::new(BIN)
        .args([
            "scan",
            "--json",
            "--device",
            "/dev/sr0",
            "--mock-titles",
            "200",
        ])
        .output()
        .expect("spawn uvrip scan");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let lines: Vec<&str> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert!(
        lines.len() >= 2,
        "expected progress + result frames, got {}",
        lines.len()
    );

    let mut saw_progress = false;
    let mut result_frame: Option<(usize, ScanResultFrame)> = None;
    for line in lines {
        assert!(
            line.len() <= MAX_FRAME_BYTES,
            "emitted line length {} exceeded MAX_FRAME_BYTES {}",
            line.len(),
            MAX_FRAME_BYTES
        );
        let value: serde_json::Value = serde_json::from_str(line).expect("valid JSON line");
        assert_eq!(value["v"], PROTOCOL_VERSION);
        match value["type"].as_str() {
            Some("progress") => {
                let progress: ProgressFrame =
                    serde_json::from_value(value).expect("parse ProgressFrame");
                assert!((0.0..=1.0).contains(&progress.fraction));
                saw_progress = true;
            }
            Some("result") => {
                let frame: ScanResultFrame =
                    serde_json::from_value(value).expect("parse ScanResultFrame");
                result_frame = Some((line.len(), frame));
            }
            other => panic!("unexpected frame type {other:?}"),
        }
    }

    assert!(saw_progress, "expected at least one progress frame");
    let (frame_bytes, frame) = result_frame.expect("expected ScanResultFrame");
    assert_eq!(frame.titles.len(), 200);
    assert!(
        frame_bytes > 65_536,
        "200-title result frame ({frame_bytes} B) must exceed 64 KiB to exercise the >64 KiB path"
    );
    assert!(
        frame_bytes <= MAX_FRAME_BYTES,
        "200-title result frame ({frame_bytes} B) must remain <= 1 MiB"
    );
}

#[test]
fn oversized_frame_over_1mib_is_rejected_without_partial_write_and_exits_60() {
    // Regression: guarantees frames > 1 MiB fail closed cleanly both in NdjsonWriter and CLI binary.
    let mut buffer = Vec::new();
    let mut writer = NdjsonWriter::new(&mut buffer);
    let huge_payload = ProgressFrame::new(0.5, "x".repeat(MAX_FRAME_BYTES + 128));
    let err = writer
        .write_frame(&huge_payload)
        .expect_err("frame > 1 MiB must be rejected");
    match err {
        ProtocolError::FrameTooLarge { actual, max } => {
            assert!(actual > MAX_FRAME_BYTES);
            assert_eq!(max, MAX_FRAME_BYTES);
        }
        other => panic!("expected FrameTooLarge, got {other:?}"),
    }
    assert_eq!(
        buffer,
        Vec::<u8>::new(),
        "rejected frame must not partially write"
    );

    // End-to-end binary check: 3000 synthetic titles exceed 1 MiB -> structured error frame + exit 60.
    let output = Command::new(BIN)
        .args([
            "scan",
            "--json",
            "--device",
            "/dev/sr0",
            "--mock-titles",
            "3000",
        ])
        .output()
        .expect("spawn oversized scan");
    assert_eq!(output.status.code(), Some(60));

    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let mut saw_error = false;
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.len() <= MAX_FRAME_BYTES,
            "oversized frame leaked onto stdout ({} bytes)",
            line.len()
        );
        let value: serde_json::Value = serde_json::from_str(line).expect("valid JSON line");
        if value["type"] == "error" {
            let err_frame: ErrorFrame = serde_json::from_value(value).expect("parse ErrorFrame");
            assert_eq!(err_frame.v, PROTOCOL_VERSION);
            assert_eq!(err_frame.code, "mux_error");
            assert!(err_frame.message.contains("exceeds maximum"));
            saw_error = true;
        }
    }
    assert!(
        saw_error,
        "expected structured ErrorFrame on oversized scan"
    );
}

#[test]
fn rip_subcommand_parses_all_flags_and_emits_path_result_frame() {
    // Regression: catches rip flag parsing errors, missing `path` key,
    // or leftover `.mkv.partial` files after completion.
    let temp = TempDirGuard::new("rip-ok");
    let output = Command::new(BIN)
        .env("UVRIP_ENGINE_MOCK", "1")
        .args([
            "rip",
            "--json",
            "--device",
            "/dev/sr0",
            "--title",
            "2",
            "--output",
            temp.path().to_str().expect("utf-8 temp path"),
            "--audio",
            "preferred",
            "--subtitles",
            "none",
            "--languages",
            "eng,jpn",
        ])
        .output()
        .expect("spawn uvrip rip");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let mut saw_opening = false;
    let mut saw_ripping = false;
    let mut result_path: Option<PathBuf> = None;

    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let value: serde_json::Value = serde_json::from_str(line).expect("valid JSON line");
        assert_eq!(value["v"], PROTOCOL_VERSION);
        match value["type"].as_str() {
            Some("progress") => {
                let progress: ProgressFrame =
                    serde_json::from_value(value).expect("parse ProgressFrame");
                if progress.phase.contains("Opening") {
                    assert!(
                        progress.fraction.abs() < f64::EPSILON,
                        "opening phase must report fraction 0.0"
                    );
                    saw_opening = true;
                } else if progress.phase.contains("Ripping") {
                    assert!(progress.fraction > 0.0);
                    saw_ripping = true;
                }
            }
            Some("result") => {
                let frame: RipResultFrame =
                    serde_json::from_value(value).expect("parse RipResultFrame");
                result_path = Some(PathBuf::from(frame.path));
            }
            other => panic!("unexpected frame type {other:?}"),
        }
    }

    assert!(
        saw_opening && saw_ripping,
        "expected opening and ripping progress frames"
    );
    let path = result_path.expect("expected RipResultFrame with path");
    assert!(
        path.is_file(),
        "reported path {} must exist on disk",
        path.display()
    );
    assert!(
        path.starts_with(temp.path()),
        "output file must be created inside --output directory"
    );
    assert!(
        !temp.path().join("title_02.mkv.partial").exists(),
        "no .mkv.partial staging file should remain after completion"
    );
}

#[test]
fn rip_with_cancel_on_stdin_eof_exits_130_and_leaves_no_partial_files() {
    // Regression: catches ignored --cancel-on-stdin-eof or leaked partial files on cancellation.
    let temp = TempDirGuard::new("rip-cancel");
    let output = Command::new(BIN)
        .env("UVRIP_ENGINE_MOCK", "1")
        .args([
            "rip",
            "--json",
            "--device",
            "/dev/sr0",
            "--title",
            "0",
            "--output",
            temp.path().to_str().expect("utf-8 temp path"),
            "--cancel-on-stdin-eof",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn cancelled rip");
    assert_eq!(output.status.code(), Some(130));

    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let last_line = stdout
        .lines()
        .rfind(|line| !line.trim().is_empty())
        .expect("expected ErrorFrame");
    let err_frame: ErrorFrame = serde_json::from_str(last_line).expect("parse ErrorFrame");
    assert_eq!(err_frame.code, "cancelled");

    let leftover: Vec<_> = fs::read_dir(temp.path()).expect("read temp dir").collect();
    assert_eq!(
        leftover.len(),
        0,
        "cancelled rip must leave zero files behind"
    );
}

#[test]
fn invalid_arguments_exit_with_code_2() {
    // Regression: ensures CLI argument validation rejects malformed invocations with exit code 2.
    let temp = TempDirGuard::new("bad-args");
    let dir = temp.path().to_str().expect("utf-8 temp path");
    let bad_invocations: Vec<Vec<&str>> = vec![
        vec![],
        vec!["unknown-subcommand"],
        vec!["scan", "--json"],
        vec!["scan", "--json", "--device", "   "],
        vec!["eject", "--json"],
        // Not an optical drive name on any platform: refused before any device is opened.
        vec!["eject", "--json", "--device", "not-a-drive"],
        vec![
            "scan",
            "--json",
            "--device",
            "/dev/sr0",
            "--mock-titles",
            "NaN",
        ],
        vec![
            "rip", "--json", "--device", "/dev/sr0", "--title", "abc", "--output", dir,
        ],
        vec!["rip", "--json", "--device", "/dev/sr0", "--title", "0"],
        vec![
            "rip", "--json", "--device", "/dev/sr0", "--title", "0", "--output", dir, "--audio",
            "stereo",
        ],
        vec![
            "rip",
            "--json",
            "--device",
            "/dev/sr0",
            "--title",
            "0",
            "--output",
            dir,
            "--subtitles",
            "forced",
        ],
        vec![
            "rip",
            "--json",
            "--device",
            "/dev/sr0",
            "--title",
            "0",
            "--output",
            dir,
            "--languages",
            " , ",
        ],
        vec!["compatibility", "--json", "--device", ""],
    ];

    for argv in bad_invocations {
        let output = Command::new(BIN)
            .args(&argv)
            .output()
            .expect("spawn invalid cli invocation");
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected exit code 2 for args={argv:?}, got {:?} (stderr={:?})",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

struct FailingBackend(EngineError);

impl EngineBackend for FailingBackend {
    fn drives(&self) -> Result<Vec<DriveInfo>, EngineError> {
        Err(self.0.clone())
    }

    fn scan(
        &self,
        _device: &str,
        _options: &ScanOptions,
        _cancel: &CancelToken,
        _on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<Vec<TitleInfo>, EngineError> {
        Err(self.0.clone())
    }

    fn rip(
        &self,
        _request: &RipRequest,
        _cancel: &CancelToken,
        _on_progress: &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
    ) -> Result<PathBuf, EngineError> {
        Err(self.0.clone())
    }

    fn compatibility(&self, _device: &str) -> Result<CompatibilityInfo, EngineError> {
        Err(self.0.clone())
    }
}

#[test]
fn structured_engine_errors_emit_matching_error_frames_and_exit_codes() {
    // Regression: verifies the CLI dispatcher emits the exact wire error code and documented
    // process exit code for every EngineError variant.
    let cases = [
        (
            EngineError::DriveBusy("drive locked".into()),
            10,
            "drive_busy",
        ),
        (EngineError::NoDisc("empty tray".into()), 11, "no_disc"),
        (
            EngineError::DeviceAccessDenied("missing /dev/sg0".into()),
            12,
            "device_access_denied",
        ),
        (
            EngineError::ReadError("uncorrectable sector".into()),
            20,
            "read_error",
        ),
        (
            EngineError::InsufficientSpace("need 50 GiB".into()),
            40,
            "insufficient_space",
        ),
        (
            EngineError::AmbiguousPlaylist("4 decoy permutations".into()),
            50,
            "ambiguous_playlist",
        ),
        (
            EngineError::MuxError("matroska write failed".into()),
            60,
            "mux_error",
        ),
        (EngineError::Cancelled, 130, "cancelled"),
    ];

    let args: Vec<String> = ["scan", "--json", "--device", "/dev/sr0"]
        .into_iter()
        .map(String::from)
        .collect();

    for (err, expected_exit, expected_code) in cases {
        let backend = FailingBackend(err);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_cli(
            &args,
            &backend,
            &mut stdout,
            &mut stderr,
            &CancelToken::new(),
        );
        assert_eq!(exit, expected_exit, "code={expected_code}");

        let line = String::from_utf8(stdout).expect("utf-8 stdout");
        let frame: ErrorFrame = serde_json::from_str(line.trim()).expect("parse ErrorFrame");
        assert_eq!(frame.v, PROTOCOL_VERSION);
        assert_eq!(frame.kind, "error");
        assert_eq!(frame.code, expected_code);
        assert_ne!(frame.message, "");
    }
}

#[test]
fn verify_mkv_subcommand_accepts_valid_dv_stdl_and_rejects_dual_hevc_regression() {
    // Regression: verifies the CLI verify-mkv entrypoint exits 0 on valid DV P7 STDL
    // and exits 60 with DualHevcVideoTracks on the dual-track HEVC defect.
    let temp = TempDirGuard::new("verify-mkv");
    let valid_path = temp.path().join("valid-dv.mkv");
    let broken_path = temp.path().join("broken-dual-hevc.mkv");

    fs::write(
        &valid_path,
        &uvrip_testgen::mkv_fixtures::valid_dv_p7_stdl_mkv().bytes,
    )
    .expect("write valid DV MKV");
    fs::write(
        &broken_path,
        &uvrip_testgen::mkv_fixtures::dual_hevc_tracks().bytes,
    )
    .expect("write broken dual-HEVC MKV");

    let ok_out = Command::new(BIN)
        .args([
            "verify-mkv",
            valid_path.to_str().expect("utf-8 path"),
            "--json",
        ])
        .output()
        .expect("spawn verify-mkv valid");
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_report: serde_json::Value =
        serde_json::from_slice(&ok_out.stdout).expect("parse valid VerifyReport JSON");
    assert_eq!(ok_report["passed"], true);

    let bad_out = Command::new(BIN)
        .args([
            "verify-mkv",
            broken_path.to_str().expect("utf-8 path"),
            "--json",
        ])
        .output()
        .expect("spawn verify-mkv broken");
    assert_eq!(bad_out.status.code(), Some(60));
    let bad_report: serde_json::Value =
        serde_json::from_slice(&bad_out.stdout).expect("parse broken VerifyReport JSON");
    assert_eq!(bad_report["passed"], false);
    assert!(
        bad_report["issues"]
            .to_string()
            .contains("dual_hevc_tracks"),
        "expected dual_hevc_tracks in issues: {}",
        bad_report["issues"]
    );
}

const PID_VIDEO_BL: u16 = 0x1011;
const PID_TRUEHD: u16 = 0x1100;
const PID_LPCM: u16 = 0x1101;
const PID_PGS_MIXED: u16 = 0x1200;
const PID_PGS_NORMAL_ONLY: u16 = 0x1201;

fn build_rpu_nal(frame_idx: u8) -> Vec<u8> {
    let mut rbsp = vec![0x19, 0x08, 0x09, frame_idx, 0x00, 0x00, 0x02, 0xAA];
    let crc = crc32fast::hash(&rbsp);
    rbsp.extend_from_slice(&crc.to_be_bytes());
    let escaped = uvrip_testgen::mkv_fixtures::escape_hevc_ebsp(&rbsp);
    let mut nal = Vec::with_capacity(2 + escaped.len());
    nal.extend_from_slice(&[0x7C, 0x01]);
    nal.extend_from_slice(&escaped);
    nal
}

fn annex_b_au(nals: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for nal in nals {
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        out.extend_from_slice(nal);
    }
    out
}

fn push_pes(
    out: &mut Vec<u8>,
    pid: u16,
    stream_id: u8,
    pts_90khz: u64,
    payload: &[u8],
    cc: &mut u8,
    arrival: &mut u32,
) {
    let pes = uvrip_testgen::bdmv::build_pes_packet(stream_id, pts_90khz, payload);
    uvrip_testgen::bdmv::push_bdav_ts_packets(out, pid, cc, arrival, &pes);
}

fn build_minimal_ac3_frame() -> Vec<u8> {
    let mut frame = vec![0x55u8; 128];
    frame[0] = 0x0B;
    frame[1] = 0x77;
    frame[4] = 0x00;
    frame
}

fn build_bd_lpcm_6ch_16bit_pes(sample_frames: usize) -> Vec<u8> {
    let payload_len = (sample_frames * 6 * 2) as u16;
    let mut out = Vec::with_capacity(4 + usize::from(payload_len));
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.push((9u8 << 4) | 1u8); // 5.1 (6ch), 48 kHz
    out.push(1u8 << 6); // 16-bit
    for f in 0..sample_frames {
        for ch in 0u16..6 {
            let sample = ((f as u16) << 4) | (ch + 1);
            out.extend_from_slice(&sample.to_be_bytes());
        }
    }
    out
}

fn build_truehd_clip_stream(base_timing: u16, au_count: u16) -> Vec<u8> {
    let mut stream = build_minimal_ac3_frame();
    let advance = 320u16;
    for idx in 0..au_count {
        let input_timing = base_timing.wrapping_add(idx * 40);
        let output_timing = input_timing.wrapping_add(40).wrapping_add(advance);
        let au = uvrip_testgen::mlp::build_truehd_access_unit(
            idx == 0,
            0,
            input_timing,
            uvrip_testgen::mlp::SubstreamBuildConfig {
                has_restart_header: true,
                output_timing,
                max_matrix_chan: 1,
                crc_present: true,
                corrupt_restart_crc_xor: 0,
                corrupt_parity_xor: 0,
                corrupt_substream_crc_xor: 0,
            },
            0,
        );
        stream.extend_from_slice(&au);
    }
    stream
}

#[allow(clippy::too_many_lines)]
fn write_synthetic_multi_clip_bdmv_dir(root: &Path) -> u64 {
    use uvrip_bdmv_mux::mpls::{
        CONNECTION_NON_SEAMLESS, CONNECTION_SEAMLESS, PID_DV_EL, SUB_PATH_TYPE_DV_EL,
    };
    use uvrip_bdmv_mux::pipeline::{CODING_HEVC, CODING_LPCM, CODING_PGS, CODING_TRUEHD};
    use uvrip_testgen::bdmv::{
        encode_clpi, encode_mpls, EpMapEntry, MplsSpec, PlayItemSpec, StnStream, SubPathSpec,
        SubPlayItemSpec,
    };
    use uvrip_testgen::mkv_fixtures::{
        build_pgs_display_set, escape_hevc_ebsp, PgsCompositionObject,
    };

    fs::create_dir_all(root.join("BDMV/PLAYLIST")).expect("create PLAYLIST");
    fs::create_dir_all(root.join("BDMV/CLIPINF")).expect("create CLIPINF");
    fs::create_dir_all(root.join("BDMV/STREAM")).expect("create STREAM");

    let mut m2ts_01 = Vec::new();
    let mut m2ts_01_el = Vec::new();
    let mut video_cc = 0u8;
    let mut dv_el_cc = 0u8;
    let mut truehd_cc = 0u8;
    let mut lpcm_cc = 0u8;
    let mut pgs_mixed_cc = 0u8;
    let mut pgs_plain_cc = 0u8;
    let mut arr_01 = 0u32;
    let mut arr_01_el = 0u32;

    // Skipped intro frame in Clip 00001 (SPN 0, PTS 90_000 < in_time*2 = 180_000).
    let intro_bl = annex_b_au(&[&[0x26, 0x01, 0xDE, 0xAD]]);
    push_pes(
        &mut m2ts_01,
        PID_VIDEO_BL,
        0xE0,
        90_000,
        &intro_bl,
        &mut video_cc,
        &mut arr_01,
    );
    let ep_start_spn = (m2ts_01.len() / 192) as u32;

    // Parameter sets for the decoder configuration of a synthetic 384x216 HEVC stream.
    let vps = b"\x40\x01\x0c\x01\xff\xff\x01\x60\x00\x00\x03\x00\x90\x00\x00\x03\x00\x00\x03\x00\x3c\x95\x98\x09";
    let sps = b"\x42\x01\x01\x01\x60\x00\x00\x03\x00\x90\x00\x00\x03\x00\x00\x03\x00\x3c\xa0\x0c\x08\x0d\x96\x59\x59\xa4\x93\x2b\xc0\x5a\x02\x00\x00\x07\xd2\x00\x00\xbb\x80\x10";
    let pps = b"\x44\x01\xc1\x72\xb4\x62\x40";
    for i in 0..2u8 {
        let pts = 180_000 + u64::from(i) * 3_753;
        let bl_nal: &[u8] = if i == 0 {
            &[0x26, 0x01, 0x11, 0x22, 0x33]
        } else {
            &[0x02, 0x01, 0x44, 0x55, 0x66]
        };
        let video_au = if i == 0 {
            annex_b_au(&[vps, sps, pps, bl_nal])
        } else {
            annex_b_au(&[bl_nal])
        };
        push_pes(
            &mut m2ts_01,
            PID_VIDEO_BL,
            0xE0,
            pts,
            &video_au,
            &mut video_cc,
            &mut arr_01,
        );

        let el_aud = [0x46, 0x01, 0x10];
        let mut el_slice = vec![0x02, 0x01];
        el_slice.extend_from_slice(&escape_hevc_ebsp(&[0x00, 0x00, 0x01, i]));
        let rpu_nal = build_rpu_nal(i);
        push_pes(
            &mut m2ts_01_el,
            PID_DV_EL,
            0xE0,
            pts,
            &annex_b_au(&[&el_aud, &el_slice, &rpu_nal]),
            &mut dv_el_cc,
            &mut arr_01_el,
        );
    }

    let thd_clip1 = build_truehd_clip_stream(1000, 4);
    push_pes(
        &mut m2ts_01,
        PID_TRUEHD,
        0xBD,
        180_000,
        &thd_clip1,
        &mut truehd_cc,
        &mut arr_01,
    );

    let lpcm_pes = build_bd_lpcm_6ch_16bit_pes(8);
    push_pes(
        &mut m2ts_01,
        PID_LPCM,
        0xBD,
        180_000,
        &lpcm_pes,
        &mut lpcm_cc,
        &mut arr_01,
    );

    let ds_mixed = build_pgs_display_set(
        1,
        0x80,
        &[
            PgsCompositionObject {
                object_id: 1,
                window_id: 0,
                cropped: false,
                forced: false,
                x: 100,
                y: 800,
            },
            PgsCompositionObject {
                object_id: 2,
                window_id: 0,
                cropped: true,
                forced: true,
                x: 200,
                y: 900,
            },
        ],
    );
    push_pes(
        &mut m2ts_01,
        PID_PGS_MIXED,
        0xBD,
        185_000,
        &ds_mixed,
        &mut pgs_mixed_cc,
        &mut arr_01,
    );
    let ds_normal_clear = build_pgs_display_set(
        2,
        0x00,
        &[PgsCompositionObject {
            object_id: 3,
            window_id: 0,
            cropped: false,
            forced: false,
            x: 100,
            y: 800,
        }],
    );
    push_pes(
        &mut m2ts_01,
        PID_PGS_MIXED,
        0xBD,
        200_000,
        &ds_normal_clear,
        &mut pgs_mixed_cc,
        &mut arr_01,
    );

    let ds_only_normal = build_pgs_display_set(
        1,
        0x80,
        &[PgsCompositionObject {
            object_id: 4,
            window_id: 0,
            cropped: false,
            forced: false,
            x: 100,
            y: 800,
        }],
    );
    push_pes(
        &mut m2ts_01,
        PID_PGS_NORMAL_ONLY,
        0xBD,
        185_000,
        &ds_only_normal,
        &mut pgs_plain_cc,
        &mut arr_01,
    );

    // Clip 00002 (seamless PlayItem 1) with +759 ms TrueHD MAT clock-epoch jump (36,432 ticks @ 48 kHz).
    let mut m2ts_02 = Vec::new();
    let mut m2ts_02_el = Vec::new();
    let mut clip2_video_cc = 0u8;
    let mut clip2_el_cc = 0u8;
    let mut clip2_truehd_cc = 0u8;
    let mut arr_02 = 0u32;
    let mut arr_02_el = 0u32;

    for i in 0..2u8 {
        let pts = 90_000 + u64::from(i) * 3_753;
        let bl_nal: &[u8] = if i == 0 {
            &[0x26, 0x01, 0x77, 0x88, 0x99]
        } else {
            &[0x02, 0x01, 0xAA, 0xBB, 0xCC]
        };
        push_pes(
            &mut m2ts_02,
            PID_VIDEO_BL,
            0xE0,
            pts,
            &annex_b_au(&[bl_nal]),
            &mut clip2_video_cc,
            &mut arr_02,
        );

        let mut el_slice = vec![0x02, 0x01];
        el_slice.extend_from_slice(&escape_hevc_ebsp(&[0x00, 0x00, 0x02, i + 2]));
        let rpu_nal = build_rpu_nal(i + 2);
        push_pes(
            &mut m2ts_02_el,
            PID_DV_EL,
            0xE0,
            pts,
            &annex_b_au(&[&el_slice, &rpu_nal]),
            &mut clip2_el_cc,
            &mut arr_02_el,
        );
    }

    let thd_clip2 = build_truehd_clip_stream(1000u16.wrapping_add(36_432), 3);
    push_pes(
        &mut m2ts_02,
        PID_TRUEHD,
        0xBD,
        90_000,
        &thd_clip2,
        &mut clip2_truehd_cc,
        &mut arr_02,
    );

    let clpi_01 = encode_clpi(
        PID_VIDEO_BL,
        &[
            EpMapEntry {
                pts_45khz: 45_000,
                spn: 0,
            },
            EpMapEntry {
                pts_45khz: 90_000,
                spn: ep_start_spn,
            },
        ],
    );
    let clpi_02 = encode_clpi(
        PID_VIDEO_BL,
        &[EpMapEntry {
            pts_45khz: 45_000,
            spn: 0,
        }],
    );

    let mpls = encode_mpls(&MplsSpec {
        play_items: vec![
            PlayItemSpec {
                clip_name: "00001".to_owned(),
                connection_condition: CONNECTION_NON_SEAMLESS,
                in_time: 90_000,
                out_time: 180_000,
                video_streams: vec![StnStream {
                    pid: PID_VIDEO_BL,
                    coding_type: CODING_HEVC,
                    lang: *b"und",
                }],
                audio_streams: vec![
                    StnStream {
                        pid: PID_TRUEHD,
                        coding_type: CODING_TRUEHD,
                        lang: *b"eng",
                    },
                    StnStream {
                        pid: PID_LPCM,
                        coding_type: CODING_LPCM,
                        lang: *b"jpn",
                    },
                ],
                pg_streams: vec![
                    StnStream {
                        pid: PID_PGS_MIXED,
                        coding_type: CODING_PGS,
                        lang: *b"eng",
                    },
                    StnStream {
                        pid: PID_PGS_NORMAL_ONLY,
                        coding_type: CODING_PGS,
                        lang: *b"fra",
                    },
                ],
            },
            PlayItemSpec {
                clip_name: "00002".to_owned(),
                connection_condition: CONNECTION_SEAMLESS,
                in_time: 45_000,
                out_time: 135_000,
                video_streams: vec![StnStream {
                    pid: PID_VIDEO_BL,
                    coding_type: CODING_HEVC,
                    lang: *b"und",
                }],
                audio_streams: vec![StnStream {
                    pid: PID_TRUEHD,
                    coding_type: CODING_TRUEHD,
                    lang: *b"eng",
                }],
                pg_streams: Vec::new(),
            },
        ],
        sub_paths: vec![SubPathSpec {
            sub_path_type: SUB_PATH_TYPE_DV_EL,
            is_repeat: false,
            sub_play_items: vec![
                SubPlayItemSpec {
                    clip_name: "00011".to_owned(),
                    connection_condition: CONNECTION_NON_SEAMLESS,
                    in_time: 90_000,
                    out_time: 180_000,
                    sync_play_item_id: 0,
                    sync_start_pts: 90_000,
                },
                SubPlayItemSpec {
                    clip_name: "00012".to_owned(),
                    connection_condition: CONNECTION_SEAMLESS,
                    in_time: 45_000,
                    out_time: 135_000,
                    sync_play_item_id: 1,
                    sync_start_pts: 45_000,
                },
            ],
        }],
    });

    let total_m2ts_bytes =
        (m2ts_01.len() + m2ts_02.len() + m2ts_01_el.len() + m2ts_02_el.len()) as u64;

    fs::write(root.join("BDMV/PLAYLIST/00100.mpls"), mpls).expect("write mpls");
    fs::write(root.join("BDMV/CLIPINF/00001.clpi"), clpi_01).expect("write clpi 00001");
    fs::write(root.join("BDMV/CLIPINF/00002.clpi"), clpi_02).expect("write clpi 00002");
    fs::write(root.join("BDMV/STREAM/00001.m2ts"), m2ts_01).expect("write m2ts 00001");
    fs::write(root.join("BDMV/STREAM/00002.m2ts"), m2ts_02).expect("write m2ts 00002");
    fs::write(root.join("BDMV/STREAM/00011.m2ts"), m2ts_01_el).expect("write m2ts 00011");
    fs::write(root.join("BDMV/STREAM/00012.m2ts"), m2ts_02_el).expect("write m2ts 00012");

    total_m2ts_bytes
}

fn assert_bdmv_scan_result(disc_arg: &str, expected_m2ts_bytes: u64) -> String {
    let scan_out = Command::new(BIN)
        .args(["scan", "--json", "--device", disc_arg])
        .output()
        .expect("spawn scan on real BDMV dir");
    assert_eq!(
        scan_out.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let scan_stdout = String::from_utf8(scan_out.stdout).expect("utf-8 scan stdout");
    let mut saw_scan_start = false;
    let mut scan_result: Option<ScanResultFrame> = None;
    for line in scan_stdout.lines().filter(|l| !l.trim().is_empty()) {
        let val: serde_json::Value = serde_json::from_str(line).expect("parse scan NDJSON");
        assert_eq!(val["v"], PROTOCOL_VERSION);
        match val["type"].as_str() {
            Some("progress") => {
                let p: ProgressFrame = serde_json::from_value(val).expect("parse ProgressFrame");
                if p.phase == "Scanning BDMV playlists" {
                    assert!(p.fraction.abs() < f64::EPSILON);
                    saw_scan_start = true;
                }
            }
            Some("result") => {
                scan_result = Some(serde_json::from_value(val).expect("parse ScanResultFrame"));
            }
            other => panic!("unexpected scan frame type {other:?}"),
        }
    }
    assert!(saw_scan_start, "expected initial BDMV scan progress frame");
    let scan_frame = scan_result.expect("expected ScanResultFrame");
    assert!(scan_frame.supports_playlist);
    assert_eq!(scan_frame.titles.len(), 1);
    let title = &scan_frame.titles[0];
    assert_eq!(title.index, 0);
    assert_eq!(title.playlist, "00100.mpls");
    assert_eq!(title.duration_seconds, 4);
    assert_eq!(title.chapters, 2);
    assert_eq!(title.segment_map, "1,2");
    assert_eq!(title.size_bytes, expected_m2ts_bytes);
    assert!(
        title.selected,
        "single unambiguous playlist must be marked selected"
    );
    let selection = scan_frame
        .selection_ids
        .get(&title.index)
        .expect("title selection ID");
    assert_eq!(selection.len(), 64);
    assert!(selection.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let listed = |tracks: &[TrackInfo]| -> Vec<(u16, String, String)> {
        tracks
            .iter()
            .map(|track| (track.pid, track.codec.clone(), track.language.clone()))
            .collect()
    };
    let tracks = scan_frame.tracks.get(&title.index).expect("title tracks");
    assert_eq!(
        listed(&tracks.audio),
        [
            (PID_TRUEHD, "TrueHD".to_owned(), "eng".to_owned()),
            (PID_LPCM, "LPCM".to_owned(), "jpn".to_owned()),
        ]
    );
    assert_eq!(
        listed(&tracks.subtitles),
        [
            (PID_PGS_MIXED, "PGS".to_owned(), "eng".to_owned()),
            (PID_PGS_NORMAL_ONLY, "PGS".to_owned(), "fra".to_owned()),
        ]
    );
    selection.clone()
}

fn assert_bdmv_rip_result(disc_arg: &str, out_dir: &Path, selection: &str) -> PathBuf {
    let out_arg = out_dir.to_str().expect("utf-8 output path");
    let rip_out = Command::new(BIN)
        .args([
            "rip",
            "--json",
            "--device",
            disc_arg,
            "--title",
            "0",
            "--output",
            out_arg,
            "--playlist",
            "00100.mpls",
            "--expected-selection",
            selection,
        ])
        .output()
        .expect("spawn rip on real BDMV dir");
    assert_eq!(
        rip_out.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&rip_out.stderr)
    );
    let rip_stdout = String::from_utf8(rip_out.stdout).expect("utf-8 rip stdout");
    let mut phases = Vec::new();
    let mut result_path: Option<PathBuf> = None;
    for line in rip_stdout.lines().filter(|l| !l.trim().is_empty()) {
        let val: serde_json::Value = serde_json::from_str(line).expect("parse rip NDJSON");
        assert_eq!(val["v"], PROTOCOL_VERSION);
        match val["type"].as_str() {
            Some("progress") => {
                let p: ProgressFrame = serde_json::from_value(val).expect("parse ProgressFrame");
                phases.push((p.fraction, p.phase));
            }
            Some("result") => {
                let r: RipResultFrame = serde_json::from_value(val).expect("parse RipResultFrame");
                result_path = Some(PathBuf::from(r.path));
            }
            other => panic!("unexpected rip frame type {other:?}"),
        }
    }
    assert!(
        phases.iter().any(|(_, ph)| ph == "Opening BDMV playlist"),
        "missing Opening BDMV playlist phase: {phases:?}"
    );
    assert!(
        phases.iter().any(|(_, ph)| ph == "Ripping title"),
        "missing Ripping title phase: {phases:?}"
    );
    assert!(
        phases.iter().any(|(_, ph)| ph == "Finalizing Matroska"),
        "missing Finalizing Matroska phase: {phases:?}"
    );
    assert!(phases.windows(2).all(|pair| pair[0].0 <= pair[1].0));
    assert_eq!(phases.last().unwrap(), &(1.0, "Rip complete".to_owned()));
    assert!(phases[..phases.len() - 1]
        .iter()
        .all(|(fraction, _)| *fraction < 1.0));

    let mkv_path = result_path.expect("expected RipResultFrame path");
    assert!(
        mkv_path.is_file(),
        "committed MKV {} must exist",
        mkv_path.display()
    );
    assert_eq!(
        mkv_path.file_name().and_then(|n| n.to_str()),
        Some("title_00.mkv")
    );
    assert!(
        !out_dir.join("title_00.mkv.partial").exists(),
        "zero .mkv.partial staging files may remain after commit"
    );
    mkv_path
}

fn assert_bdmv_verify_mkv_ok(mkv_path: &Path) {
    let verify_out = Command::new(BIN)
        .args([
            "verify-mkv",
            mkv_path.to_str().expect("utf-8 mkv path"),
            "--json",
        ])
        .output()
        .expect("spawn verify-mkv on ripped BDMV MKV");
    assert_eq!(
        verify_out.status.code(),
        Some(0),
        "stdout={} stderr={:?}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&verify_out.stdout).expect("parse VerifyReport JSON");
    assert_eq!(
        report["passed"], true,
        "verify-mkv failed with issues: {}",
        report["issues"]
    );
    assert_eq!(report["issues"], serde_json::json!([]));

    let tracks = report["tracks"].as_array().expect("tracks array");
    let hevc_tracks: Vec<&serde_json::Value> = tracks
        .iter()
        .filter(|t| t["track_type"] == "video")
        .collect();
    assert_eq!(
        hevc_tracks.len(),
        1,
        "DV P7 STDL must produce exactly 1 HEVC video track"
    );
    assert_eq!(hevc_tracks[0]["codec_id"], "V_MPEGH/ISO/HEVC");
    let add_types = hevc_tracks[0]["block_addition_types"]
        .as_array()
        .expect("block_addition_types");
    assert!(add_types.iter().any(|v| v == "dvcC"));
    assert!(add_types.iter().any(|v| v == "hvcE"));

    assert!(tracks
        .iter()
        .any(|t| t["codec_id"] == "A_TRUEHD" && t["flag_lacing"] == false));
    assert!(tracks.iter().any(|t| t["codec_id"] == "A_AC3"));
    assert!(tracks.iter().any(|t| t["codec_id"] == "A_PCM/INT/LIT"));
    assert!(!tracks.iter().any(|t| t["codec_id"] == "A_PCM/INT/BIG"));

    let forced_pgs: Vec<&serde_json::Value> = tracks
        .iter()
        .filter(|t| t["codec_id"] == "S_HDMV/PGS" && t["flag_forced"] == true)
        .collect();
    assert_eq!(
        forced_pgs.len(),
        1,
        "empty provisional forced PGS track must be pruned via Void"
    );
    assert!(
        forced_pgs[0]["block_count"].as_u64().unwrap_or(0) >= 2,
        "populated forced PGS track must retain forced subtitle + Clear PCS blocks"
    );
}

#[test]
fn scanned_playlist_reopens_the_selected_file_when_title_numbers_shift() {
    let disc = TempDirGuard::new("scan-reuse");
    let out = TempDirGuard::new("scan-reuse-out");
    write_synthetic_multi_clip_bdmv_dir(disc.path());
    let playlists = disc.path().join("BDMV/PLAYLIST");
    fs::copy(playlists.join("00100.mpls"), playlists.join("00001.mpls")).unwrap();
    let scan = Command::new(BIN)
        .args(["scan", "--json", "--device"])
        .arg(disc.path())
        .output()
        .unwrap();
    let result: ScanResultFrame = serde_json::from_str(
        String::from_utf8_lossy(&scan.stdout)
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    let title = result
        .titles
        .iter()
        .find(|t| t.playlist == "00100.mpls")
        .unwrap();
    assert_eq!(title.index, 1);
    let selection = &result.selection_ids[&title.index];
    // A directory walk would now resolve title 1 to a different file.
    fs::rename(playlists.join("00001.mpls"), playlists.join("00200.mpls")).unwrap();
    let rip = |playlist: &str| {
        Command::new(BIN)
            .args(["rip", "--json", "--device"])
            .arg(disc.path())
            .args(["--title", "1", "--output"])
            .arg(out.path())
            .args(["--expected-selection", selection, "--playlist", playlist])
            .output()
            .unwrap()
    };
    // Even byte-identical playlists have distinct selection IDs. Never
    // substitute the file now at this index for the one the user picked.
    for name in ["00200.mpls", "00001.mpls"] {
        let failed = rip(name);
        assert_eq!(failed.status.code(), Some(20));
        let error: ErrorFrame = serde_json::from_str(
            String::from_utf8_lossy(&failed.stdout)
                .lines()
                .last()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(error.code, "stale_selection");
        assert_eq!(fs::read_dir(out.path()).unwrap().count(), 0);
    }
    let saved = rip(&title.playlist);
    assert!(
        saved.status.success(),
        "{}",
        String::from_utf8_lossy(&saved.stderr)
    );
    assert_bdmv_verify_mkv_ok(&out.path().join("title_01.mkv"));
}

#[test]
fn cli_scan_rip_verify_end_to_end_on_real_bdmv_directory() {
    // Regression: verifies the compiled uvrip binary runs full real BDMV
    // compatibility + scan + rip (atomic .mkv.partial staging) + verify-mkv end-to-end
    // with DV P7 STDL, TrueHD +759 ms seam + AC-3 split, LPCM LE, and forced PGS pruning.
    let disc = TempDirGuard::new("bdmv-e2e-disc");
    let out_dir = TempDirGuard::new("bdmv-e2e-out");
    let expected_m2ts_bytes = write_synthetic_multi_clip_bdmv_dir(disc.path());
    let disc_arg = disc.path().to_str().expect("utf-8 disc path");
    let bdmv_subdir_arg = disc.path().join("BDMV");

    // 0. compatibility accepts both <disc_root> and <disc_root>/BDMV.
    for target in [disc_arg, bdmv_subdir_arg.to_str().expect("utf-8 subdir")] {
        let compat_out = Command::new(BIN)
            .args(["compatibility", "--json", "--device", target])
            .output()
            .expect("spawn compatibility on BDMV dir");
        assert_eq!(
            compat_out.status.code(),
            Some(0),
            "stderr={:?}",
            String::from_utf8_lossy(&compat_out.stderr)
        );
        let compat: CompatibilityInfo =
            serde_json::from_slice(&compat_out.stdout).expect("parse CompatibilityInfo");
        assert_eq!(compat.status, "ready");
        assert!(compat.bd_raw_data_read);
        assert_eq!(compat.manufacturer, "LOCAL");
    }

    // 1. scan --json --device <bdmv_dir>
    let selection = assert_bdmv_scan_result(disc_arg, expected_m2ts_bytes);

    // 2. rip --json --device <bdmv_dir> --title 0 --output <out_dir>
    let mkv_path = assert_bdmv_rip_result(disc_arg, out_dir.path(), &selection);

    // 3. verify-mkv <result_path> --json
    assert_bdmv_verify_mkv_ok(&mkv_path);

    // 4. Re-running rip into the same out_dir must preserve title_00.mkv without clobbering
    //    or leaving .mkv.partial residue.
    let original_len = fs::metadata(&mkv_path).expect("stat original mkv").len();
    let original_prefix = fs::read(&mkv_path).expect("read original mkv");
    let dup_out = Command::new(BIN)
        .args([
            "rip",
            "--json",
            "--device",
            disc_arg,
            "--title",
            "0",
            "--output",
            out_dir.path().to_str().expect("utf-8 out dir"),
            "--expected-selection",
            &selection,
        ])
        .output()
        .expect("spawn duplicate rip");
    assert_eq!(dup_out.status.code(), Some(60));
    let dup_stdout = String::from_utf8(dup_out.stdout).expect("utf-8 stdout");
    let err_frame: ErrorFrame = serde_json::from_str(
        dup_stdout
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .expect("error frame"),
    )
    .expect("parse error frame");
    assert_eq!(err_frame.code, "mux_error");
    assert_eq!(fs::metadata(&mkv_path).unwrap().len(), original_len);
    assert_eq!(fs::read(&mkv_path).unwrap(), original_prefix);
    assert!(!out_dir.path().join("title_00.mkv.partial").exists());

    // 5. Track filtering flags (--audio preferred --subtitles none --languages eng) drop jpn LPCM and PGS.
    let filtered_out = TempDirGuard::new("bdmv-filtered-out");
    let filtered_rip = Command::new(BIN)
        .args([
            "rip",
            "--json",
            "--device",
            disc_arg,
            "--title",
            "0",
            "--output",
            filtered_out.path().to_str().expect("utf-8 filtered out"),
            "--audio",
            "preferred",
            "--subtitles",
            "none",
            "--languages",
            "eng",
        ])
        .output()
        .expect("spawn filtered rip");
    assert_eq!(
        filtered_rip.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&filtered_rip.stderr)
    );
    let filtered_mkv = filtered_out.path().join("title_00.mkv");
    let verify_filtered = Command::new(BIN)
        .args([
            "verify-mkv",
            filtered_mkv.to_str().expect("utf-8 path"),
            "--json",
        ])
        .output()
        .expect("verify filtered mkv");
    assert_eq!(verify_filtered.status.code(), Some(0));
    let report: serde_json::Value =
        serde_json::from_slice(&verify_filtered.stdout).expect("parse filtered verify report");
    let tracks = report["tracks"].as_array().expect("tracks array");
    assert!(tracks.iter().any(|t| t["codec_id"] == "A_TRUEHD"));
    assert!(!tracks.iter().any(|t| t["codec_id"] == "A_PCM/INT/LIT"));
    assert!(!tracks.iter().any(|t| t["codec_id"] == "S_HDMV/PGS"));
}

#[test]
fn cli_rip_keeps_exactly_the_picked_audio_and_subtitle_streams() {
    // Picked streams win over the mode flags: only the jpn LPCM and the fra PGS survive,
    // even though --audio preferred / --languages eng alone would keep the eng TrueHD.
    let disc = TempDirGuard::new("bdmv-picked-disc");
    let _ = write_synthetic_multi_clip_bdmv_dir(disc.path());
    let disc_arg = disc.path().to_str().expect("utf-8 disc path");
    let picked_out = TempDirGuard::new("bdmv-picked-out");
    let picked_arg = picked_out.path().to_str().expect("utf-8 picked out");
    let lpcm = PID_LPCM.to_string();
    let fra_pgs = PID_PGS_NORMAL_ONLY.to_string();
    let rip_picked = |audio: &str, subtitles: &str| {
        Command::new(BIN)
            .args([
                "rip",
                "--json",
                "--device",
                disc_arg,
                "--title",
                "0",
                "--output",
                picked_arg,
                "--audio",
                "preferred",
                "--languages",
                "eng",
                "--audio-pids",
                audio,
                "--subtitle-pids",
                subtitles,
            ])
            .output()
            .expect("spawn picked-track rip")
    };

    // A PID from the other kind is refused before anything is written.
    let wrong_kind = rip_picked(&lpcm, &lpcm);
    assert_eq!(wrong_kind.status.code(), Some(2));
    assert_eq!(fs::read_dir(picked_out.path()).unwrap().count(), 0);

    let picked_rip = rip_picked(&lpcm, &fra_pgs);
    assert_eq!(
        picked_rip.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&picked_rip.stderr)
    );
    let picked_mkv = picked_out.path().join("title_00.mkv");
    let verify_picked = Command::new(BIN)
        .args([
            "verify-mkv",
            picked_mkv.to_str().expect("utf-8 path"),
            "--json",
        ])
        .output()
        .expect("verify picked mkv");
    let report: serde_json::Value =
        serde_json::from_slice(&verify_picked.stdout).expect("parse picked verify report");
    let kept = |kind: &str| -> Vec<(String, String)> {
        report["tracks"]
            .as_array()
            .expect("tracks array")
            .iter()
            .filter(|t| t["track_type"] == kind)
            .map(|t| {
                (
                    t["codec_id"].as_str().unwrap_or_default().to_owned(),
                    t["language_bcp47"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    };
    assert_eq!(
        kept("audio"),
        [("A_PCM/INT/LIT".to_owned(), "ja".to_owned())]
    );
    assert_eq!(
        kept("subtitle"),
        [("S_HDMV/PGS".to_owned(), "fr".to_owned())]
    );
}

#[test]
fn cli_rip_bdmv_cancel_on_stdin_eof_leaves_no_partial_file() {
    // Regression: verifies --cancel-on-stdin-eof cancels a real local BDMV rip cleanly
    // with exit code 130 and leaves zero .mkv or .mkv.partial files on disk.
    let disc = TempDirGuard::new("bdmv-cancel-disc");
    let out_dir = TempDirGuard::new("bdmv-cancel-out");
    let _ = write_synthetic_multi_clip_bdmv_dir(disc.path());

    let output = Command::new(BIN)
        .args([
            "rip",
            "--json",
            "--device",
            disc.path().to_str().expect("utf-8 disc path"),
            "--title",
            "0",
            "--output",
            out_dir.path().to_str().expect("utf-8 out path"),
            "--cancel-on-stdin-eof",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn cancelled BDMV rip");
    assert_eq!(
        output.status.code(),
        Some(130),
        "stderr={:?}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let last_line = stdout
        .lines()
        .rfind(|line| !line.trim().is_empty())
        .expect("expected ErrorFrame");
    let err_frame: ErrorFrame = serde_json::from_str(last_line).expect("parse ErrorFrame");
    assert_eq!(err_frame.v, PROTOCOL_VERSION);
    assert_eq!(err_frame.kind, "error");
    assert_eq!(err_frame.code, "cancelled");

    let leftover: Vec<_> = fs::read_dir(out_dir.path())
        .expect("read out_dir")
        .collect();
    assert_eq!(
        leftover.len(),
        0,
        "cancelled BDMV rip must leave zero .mkv or .mkv.partial files behind"
    );
}

#[test]
fn cli_rip_rejects_stale_selection_missing_key_and_wrong_key_without_publishing() {
    use std::fmt::Write;
    use uvrip_disc_keys::{DiscKeyContext, AACS_UNIT_BYTES};

    let disc = TempDirGuard::new("bdmv-rip-rejections");
    let out = TempDirGuard::new("bdmv-rip-rejections-out");
    let disc_arg = disc.path().to_str().expect("utf-8 disc path");
    let out_arg = out.path().to_str().expect("utf-8 output path");
    let size = write_synthetic_multi_clip_bdmv_dir(disc.path());
    let selection = assert_bdmv_scan_result(disc_arg, size);
    let run_rip = |extra: &[&str], code: &str| {
        let output = Command::new(BIN)
            .env("USERPROFILE", disc.path())
            .env("HOME", disc.path())
            .env("UVRIP_HK_CACHE", disc.path().join("keys.tar"))
            .env_remove("UVRIP_KEYDB")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("APPDATA")
            .env_remove("PROGRAMDATA")
            .args([
                "rip", "--json", "--device", disc_arg, "--title", "0", "--output", out_arg,
            ])
            .args(extra)
            .output()
            .expect("spawn rejecting rip");
        assert_eq!(
            output.status.code(),
            Some(20),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("utf-8 rip stdout");
        let frame: ErrorFrame =
            serde_json::from_str(stdout.lines().last().unwrap()).expect("terminal error frame");
        assert_eq!(frame.code, code);
        assert_eq!(
            fs::read_dir(out.path()).unwrap().count(),
            0,
            "failed rip must remove output and scratch staging"
        );
        let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
        (frame, stdout, stderr)
    };

    let playlist = disc.path().join("BDMV/PLAYLIST/00100.mpls");
    let mut changed_playlist = fs::read(&playlist).unwrap();
    changed_playlist.push(0);
    fs::write(&playlist, changed_playlist).unwrap();
    run_rip(&["--expected-selection", &selection], "stale_selection");
    let digest = selection.as_str();
    let scanned = ["--playlist", "00100.mpls", "--expected-selection", digest];
    run_rip(&scanned, "stale_selection");

    for rel in [
        "BDMV/STREAM/00001.m2ts",
        "BDMV/STREAM/00002.m2ts",
        "BDMV/STREAM/00011.m2ts",
        "BDMV/STREAM/00012.m2ts",
    ] {
        let stream = disc.path().join(rel);
        let mut transport = fs::read(&stream).unwrap();
        transport.resize(transport.len().next_multiple_of(AACS_UNIT_BYTES), 0);
        transport[0] |= 0x40;
        fs::write(&stream, transport).unwrap();
    }
    run_rip(&[], "key_unavailable");

    let aacs = disc.path().join("AACS");
    fs::create_dir(&aacs).unwrap();
    fs::write(
        aacs.join("MKB_RO.INF"),
        [0x10, 0, 0, 12, 0, 4, 0x10, 3, 0, 0, 0, 0],
    )
    .unwrap();
    let mut units = [0; 112];
    units[3] = 48;
    units[16..18].fill(1);
    units[25] = 1;
    units[49] = 1;
    fs::write(aacs.join("UNIT_KEY_RO.INF"), units).unwrap();
    let context = DiscKeyContext::open(disc.path(), None).unwrap();
    fs::write(disc.path().join("keys.tar"), b"invalid cache fixture").unwrap();
    run_rip(&[], "hk_cache_invalid");
    let mut entry = String::from("0x");
    for byte in context.disc_id() {
        write!(entry, "{byte:02x}").unwrap();
    }
    entry.push_str(" = Synthetic fixture | U | 1-0x36363636363636363636363636363636\n");
    let keydb = disc.path().join("test-keydb.cfg");
    fs::write(&keydb, entry).unwrap();
    let log = disc.path().join("logs").join("rip.jsonl");
    let (frame, stdout, stderr) = run_rip(
        &[
            "--keydb",
            keydb.to_str().unwrap(),
            "--log-file",
            log.to_str().unwrap(),
        ],
        "key_verification_failed",
    );

    assert_wrong_key_report(frame, &stdout, &stderr, &log);
}

/// The wrong key leaves a report that names the clip, the position and the shape
/// of the data, on the error frame, on stderr and in the log file.
fn assert_wrong_key_report(frame: ErrorFrame, stdout: &str, stderr: &str, log: &Path) {
    // Hosts written before `log` frames reject unknown frame types.
    for line in stdout.lines() {
        let frame: serde_json::Value = serde_json::from_str(line).expect("JSON frame");
        assert_ne!(frame["type"], "log", "log frames must stay opt-in");
    }

    let detail = frame.detail.expect("failure detail on the error frame");
    assert_eq!(detail["log_file"], log.to_str().unwrap());
    assert!(
        detail["likely_cause"]
            .as_str()
            .is_some_and(|cause| cause.contains("no available key")),
        "{detail:#}"
    );
    let unit = detail["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["event"] == "unit_rejected")
        .expect("unit_rejected event");
    let fields = &unit["fields"];
    assert!(fields["clip"].as_str().unwrap().contains("STREAM"));
    assert_eq!(fields["clip_offset"], 0);
    assert_eq!(fields["code"], "key_verification_failed");
    assert_eq!(fields["unit_shape"], "encrypted");
    assert_eq!(fields["unit_protected"], true);
    assert_eq!(fields["clip_units_protected"], 0);
    assert_eq!(fields["reread"], "identical");
    assert_eq!(fields["key_sets"], 1);
    assert!(unit.get("type").is_none(), "nested events are not frames");

    let mut lines = stderr.lines();
    assert_eq!(
        lines.next(),
        Some("no supplied unit key validated the protected transport unit")
    );
    assert!(lines.next().unwrap().starts_with("where: "), "{stderr}");
    assert!(lines.next().unwrap().starts_with("likely: "), "{stderr}");
    assert!(
        stderr.lines().last().unwrap().starts_with("log: "),
        "{stderr}"
    );
    assert!(
        stderr.len() < 2048,
        "hosts keep only the last 2 KiB of stderr"
    );

    let events: Vec<String> = fs::read_to_string(log)
        .expect("log file")
        .lines()
        .map(|line| {
            let event: serde_json::Value = serde_json::from_str(line).expect("JSON log line");
            assert_eq!(event["type"], "log");
            event["event"].as_str().unwrap().to_owned()
        })
        .collect();
    for expected in [
        "engine_started",
        "rip_started",
        "title_selected",
        "storage_checked",
        "rip_source_opened",
        "mux_started",
        "clip_started",
        "unit_rejected",
        "clip_failed",
        "pipeline_failed",
        "rip_failed",
    ] {
        assert!(
            events.iter().any(|event| event == expected),
            "missing {expected} in {events:?}"
        );
    }
}

#[test]
fn cli_scan_rip_verify_end_to_end_on_udf_iso_image() {
    // Regression: verifies zero-mount UDF 2.50 .iso compatibility + scan + rip +
    // verify-mkv end-to-end through the compiled uvrip binary.
    let staging = TempDirGuard::new("udf-e2e-stage");
    let iso_dir = TempDirGuard::new("udf-e2e-iso");
    let out_dir = TempDirGuard::new("udf-e2e-out");
    let expected_m2ts_bytes = write_synthetic_multi_clip_bdmv_dir(staging.path());

    let mut builder = uvrip_testgen::udf250::Udf250Builder::new("UHD_CLI_ISO");
    for rel in [
        "BDMV/PLAYLIST/00100.mpls",
        "BDMV/CLIPINF/00001.clpi",
        "BDMV/CLIPINF/00002.clpi",
        "BDMV/STREAM/00001.m2ts",
        "BDMV/STREAM/00002.m2ts",
        "BDMV/STREAM/00011.m2ts",
        "BDMV/STREAM/00012.m2ts",
    ] {
        let bytes = fs::read(staging.path().join(rel)).expect("read staged BDMV file");
        builder.add_file(rel, bytes);
    }
    let volume = builder.build();
    let total_sectors = volume.total_sectors as usize;
    let mut iso_bytes = vec![0u8; total_sectors * uvrip_testgen::udf250::SECTOR_SIZE];
    for (&lba, sector) in &volume.sectors {
        let start = (lba as usize) * uvrip_testgen::udf250::SECTOR_SIZE;
        iso_bytes[start..start + uvrip_testgen::udf250::SECTOR_SIZE].copy_from_slice(sector);
    }
    let iso_path = iso_dir.path().join("disc.iso");
    fs::write(&iso_path, &iso_bytes).expect("write synthetic UDF 2.50 ISO");
    let iso_arg = iso_path.to_str().expect("utf-8 iso path");

    // 0. compatibility reports UDF 2.50/2.60 ready
    let compat_out = Command::new(BIN)
        .args(["compatibility", "--json", "--device", iso_arg])
        .output()
        .expect("spawn compatibility on UDF ISO");
    assert_eq!(
        compat_out.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&compat_out.stderr)
    );
    let compat: CompatibilityInfo =
        serde_json::from_slice(&compat_out.stdout).expect("parse CompatibilityInfo");
    assert_eq!(compat.status, "ready");
    assert_eq!(compat.firmware_type, "UDF 2.50/2.60");
    assert!(compat.message.contains("UHD_CLI_ISO"));

    // 1. scan --json --device <disc.iso>
    let selection = assert_bdmv_scan_result(iso_arg, expected_m2ts_bytes);

    // 2. rip --json --device <disc.iso> --title 0 --output <out_dir>
    let mkv_path = assert_bdmv_rip_result(iso_arg, out_dir.path(), &selection);

    // 3. verify-mkv <result_path> --json
    assert_bdmv_verify_mkv_ok(&mkv_path);
}

#[test]
fn cli_plaintext_rip_ignores_invalid_archive_and_unmatched_explicit_keys() {
    let disc = TempDirGuard::new("hk-plaintext-disc");
    let env = TempDirGuard::new("plaintext-env");
    write_synthetic_multi_clip_bdmv_dir(disc.path());
    fs::write(env.path().join("keys.tar"), b"invalid").unwrap();
    let keydb = env.path().join("unmatched.cfg");
    fs::write(
        &keydb,
        "0x0000000000000000000000000000000000000001 = Other Disc | U | 1-0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    ).unwrap();
    let explicit = ["--keydb", keydb.to_str().unwrap()];
    for args in [&[][..], explicit.as_slice()] {
        let out = TempDirGuard::new("plaintext-output");
        let (code, stdout, stderr) =
            run_isolated_key_rip(disc.path(), out.path(), env.path(), None, args);
        assert_eq!(code, Some(0), "stdout={stdout} stderr={stderr}");
        assert_bdmv_verify_mkv_ok(&out.path().join("title_00.mkv"));
    }
}

#[test]
fn progress_frame_telemetry_serialization_and_live_rip_fields() {
    // Regression: verifies ProgressFrame optional transfer telemetry stays backward-compatible
    // when absent and emits exact JSON field names and accurate phases during live BDMV rips.
    let minimal = ProgressFrame::new(0.25, "Scanning titles");
    let minimal_json = serde_json::to_value(&minimal).expect("serialize minimal ProgressFrame");
    let minimal_obj = minimal_json.as_object().expect("JSON object");
    assert!(!minimal_obj.contains_key("bytes_done"));
    assert!(!minimal_obj.contains_key("total_bytes"));
    assert!(!minimal_obj.contains_key("bytes_per_sec"));
    assert!(!minimal_obj.contains_key("eta_seconds"));

    let legacy: ProgressFrame =
        serde_json::from_str(r#"{"v":1,"type":"progress","fraction":0.5,"phase":"Ripping title"}"#)
            .expect("deserialize legacy ProgressFrame");
    assert_eq!(legacy.bytes_done, None);
    assert_eq!(legacy.total_bytes, None);
    assert_eq!(legacy.bytes_per_sec, None);
    assert_eq!(legacy.eta_seconds, None);

    let rich = ProgressFrame::new(0.42, "Reading, decrypting & muxing").with_transfer_stats(
        Some(12_000_000_000),
        Some(50_000_000_000),
        Some(26_400_000),
        Some(1_439),
    );
    let rich_json = serde_json::to_value(&rich).expect("serialize rich ProgressFrame");
    assert_eq!(rich_json["bytes_done"], 12_000_000_000u64);
    assert_eq!(rich_json["total_bytes"], 50_000_000_000u64);
    assert_eq!(rich_json["bytes_per_sec"], 26_400_000u64);
    assert_eq!(rich_json["eta_seconds"], 1_439u64);
    let roundtrip: ProgressFrame =
        serde_json::from_value(rich_json).expect("roundtrip rich ProgressFrame");
    assert_eq!(roundtrip, rich);

    let disc = TempDirGuard::new("telemetry-bdmv");
    let out = TempDirGuard::new("telemetry-out");
    let expected_bytes = write_synthetic_multi_clip_bdmv_dir(disc.path());
    let output = Command::new(BIN)
        .args([
            "rip",
            "--json",
            "--device",
            disc.path().to_str().expect("utf-8 disc"),
            "--title",
            "0",
            "--output",
            out.path().to_str().expect("utf-8 out"),
        ])
        .output()
        .expect("spawn rip for telemetry check");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let progress_frames: Vec<ProgressFrame> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| {
            let val: serde_json::Value = serde_json::from_str(line).expect("parse NDJSON");
            (val["type"] == "progress")
                .then(|| serde_json::from_value::<ProgressFrame>(val).expect("parse ProgressFrame"))
        })
        .collect();
    assert!(
        progress_frames.iter().any(|f| f.phase == "Reading & muxing"
            && f.bytes_done.is_some_and(|done| done > 0)
            && f.total_bytes == Some(expected_bytes)),
        "expected Reading & muxing frame with live byte totals: {progress_frames:?}"
    );
    assert!(progress_frames
        .windows(2)
        .all(|pair| pair[0].fraction <= pair[1].fraction));
    let final_frame = progress_frames.last().expect("final progress frame");
    assert_eq!(final_frame.phase, "Rip complete");
    assert_eq!(final_frame.bytes_done, Some(expected_bytes));
    assert_eq!(final_frame.total_bytes, Some(expected_bytes));
}

#[rustfmt::skip]
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn aes128_encrypt_block(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let xtime = |b: u8| (b << 1) ^ if b & 0x80 != 0 { 0x1b } else { 0 };

    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for round in 1..=10 {
        let prev = rk[round - 1];
        let mut next = [0u8; 16];
        next[0] = prev[0] ^ AES_SBOX[usize::from(prev[13])] ^ RCON[round - 1];
        next[1] = prev[1] ^ AES_SBOX[usize::from(prev[14])];
        next[2] = prev[2] ^ AES_SBOX[usize::from(prev[15])];
        next[3] = prev[3] ^ AES_SBOX[usize::from(prev[12])];
        for i in 4..16 {
            next[i] = prev[i] ^ next[i - 4];
        }
        rk[round] = next;
    }

    let mut s = *input;
    for (byte, k) in s.iter_mut().zip(&rk[0]) {
        *byte ^= *k;
    }
    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for byte in &mut s {
            *byte = AES_SBOX[usize::from(*byte)];
        }
        s = [
            s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12],
            s[1], s[6], s[11],
        ];
        if round < 10 {
            for col in 0..4 {
                let c = col * 4;
                let (a0, a1, a2, a3) = (s[c], s[c + 1], s[c + 2], s[c + 3]);
                let t = a0 ^ a1 ^ a2 ^ a3;
                s[c] = a0 ^ t ^ xtime(a0 ^ a1);
                s[c + 1] = a1 ^ t ^ xtime(a1 ^ a2);
                s[c + 2] = a2 ^ t ^ xtime(a2 ^ a3);
                s[c + 3] = a3 ^ t ^ xtime(a3 ^ a0);
            }
        }
        for (byte, k) in s.iter_mut().zip(round_key) {
            *byte ^= *k;
        }
    }
    s
}

fn encrypt_m2ts_clip_for_test(path: &Path, unit_key: &[u8; 16]) {
    use uvrip_disc_keys::AACS_UNIT_BYTES;
    const CBC_IV: [u8; 16] = [
        0x0b, 0xa0, 0xf8, 0xdd, 0xfe, 0xa6, 0x1f, 0xb3, 0xd8, 0xdf, 0x9f, 0x56, 0x6a, 0x05, 0x0f,
        0x78,
    ];

    let mut bytes = fs::read(path).expect("read plain synthetic m2ts");
    // Pad to whole 6144-byte AACS units using valid MPEG-TS null packets (PID 0x1FFF).
    let target_len = bytes.len().max(1).next_multiple_of(AACS_UNIT_BYTES);
    let mut null_pkt = [0xFFu8; 192];
    null_pkt[0..8].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x47, 0x1F, 0xFF, 0x10]);
    while bytes.len() < target_len {
        bytes.extend_from_slice(&null_pkt);
    }

    for unit in bytes.as_chunks_mut::<AACS_UNIT_BYTES>().0 {
        for pkt in unit.as_chunks_mut::<192>().0 {
            pkt[0] |= 0x40;
        }
        let seed: [u8; 16] = unit[..16].try_into().expect("seed");
        let mut block_key = aes128_encrypt_block(unit_key, &seed);
        for (dst, src) in block_key.iter_mut().zip(&seed) {
            *dst ^= *src;
        }
        let mut prev = CBC_IV;
        for block in unit[16..].as_chunks_mut::<16>().0 {
            let mut plain = *block;
            for (dst, src) in plain.iter_mut().zip(&prev) {
                *dst ^= *src;
            }
            prev = aes128_encrypt_block(&block_key, &plain);
            *block = prev;
        }
    }
    fs::write(path, bytes).expect("write encrypted synthetic m2ts");
}

fn build_synthetic_hk_tar(keys: &[[u8; 16]]) -> Vec<u8> {
    let count = u16::try_from(keys.len().saturating_sub(1)).expect("key count");
    let mut data = vec![b'H', b'K', b'D', 0x02, 0x00, 0x00];
    data.extend_from_slice(&count.to_be_bytes());
    for key in keys {
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(key);
    }
    let mut header = [0u8; 512];
    let name = b"hkd_00000200.bin";
    header[..name.len()].copy_from_slice(name);
    header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    header[156] = b'0';
    header[148..156].fill(b' ');
    let checksum: usize = header.iter().map(|&b| usize::from(b)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    let mut archive = header.to_vec();
    archive.extend_from_slice(&data);
    archive.resize(archive.len().div_ceil(512) * 512 + 1024, 0);
    archive
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").expect("write hex");
    }
    out
}

fn setup_encrypted_bdmv_fixture(disc_root: &Path, unit_key: &[u8; 16]) -> String {
    use uvrip_disc_keys::DiscKeyContext;

    write_synthetic_multi_clip_bdmv_dir(disc_root);
    for rel in [
        "BDMV/STREAM/00001.m2ts",
        "BDMV/STREAM/00002.m2ts",
        "BDMV/STREAM/00011.m2ts",
        "BDMV/STREAM/00012.m2ts",
    ] {
        encrypt_m2ts_clip_for_test(&disc_root.join(rel), unit_key);
    }

    let aacs = disc_root.join("AACS");
    fs::create_dir(&aacs).expect("create AACS");
    fs::write(
        aacs.join("MKB_RO.INF"),
        [0x10, 0, 0, 12, 0, 4, 0x10, 3, 0, 0, 0, 0],
    )
    .expect("write MKB_RO.INF");
    let mut units = [0u8; 112];
    units[3] = 48;
    units[16..18].fill(1);
    units[25] = 1;
    units[49] = 1;
    fs::write(aacs.join("UNIT_KEY_RO.INF"), units).expect("write UNIT_KEY_RO.INF");

    let context = DiscKeyContext::open(disc_root, None).expect("open AACS context");
    format!(
        "0x{} = Synthetic Protected Feature | U | 1-0x{}\n",
        hex_lower(context.disc_id()),
        hex_lower(unit_key)
    )
}

fn run_isolated_key_rip(
    disc_root: &Path,
    out_dir: &Path,
    fake_env_root: &Path,
    uvrip_keydb: Option<&Path>,
    extra_args: &[&str],
) -> (Option<i32>, String, String) {
    let fake_home = fake_env_root.join("home");
    let mut cmd = Command::new(BIN);
    cmd.env("HOME", &fake_home)
        .env("UVRIP_HK_CACHE", fake_env_root.join("keys.tar"))
        .env("USERPROFILE", &fake_home)
        .env("XDG_CONFIG_HOME", fake_env_root.join("xdg"))
        .env("APPDATA", fake_env_root.join("appdata"))
        .env("PROGRAMDATA", fake_env_root.join("programdata"));
    if let Some(keydb) = uvrip_keydb {
        cmd.env("UVRIP_KEYDB", keydb);
    } else {
        cmd.env_remove("UVRIP_KEYDB");
    }
    let output = cmd
        .args([
            "rip",
            "--json",
            "--device",
            disc_root.to_str().unwrap(),
            "--title",
            "0",
            "--output",
            out_dir.to_str().unwrap(),
        ])
        .args(extra_args)
        .output()
        .expect("spawn isolated rip");
    (
        output.status.code(),
        String::from_utf8(output.stdout).expect("utf-8 stdout"),
        String::from_utf8(output.stderr).expect("utf-8 stderr"),
    )
}

#[test]
fn cli_rip_auto_discovers_uvrip_keydb_and_falls_back_from_archive_to_standard_keydb() {
    let disc = TempDirGuard::new("auto-keydb-disc");
    let fake_env = TempDirGuard::new("auto-keydb-env");
    let unit_key: [u8; 16] = [
        0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93, 0x23, 0x84, 0x62, 0x64, 0x33, 0x83, 0x27,
        0x95,
    ];
    let unit_key_hex = hex_lower(&unit_key);
    let matching_keydb_body = setup_encrypted_bdmv_fixture(disc.path(), &unit_key);
    let unmatched_keydb_body =
        "0x0000000000000000000000000000000000000001 = Different Disc | U | 1-0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";

    let fake_home = fake_env.path().join("home");
    let hk_archive = fake_env.path().join("keys.tar");

    let standard_keydb = if cfg!(windows) {
        fake_env.path().join("appdata/aacs/KEYDB.cfg")
    } else if cfg!(target_os = "macos") {
        fake_home.join("Library/Preferences/aacs/KEYDB.cfg")
    } else {
        fake_env.path().join("xdg/aacs/KEYDB.cfg")
    };
    fs::create_dir_all(standard_keydb.parent().unwrap()).expect("create standard aacs dir");

    let env_keydb = fake_env.path().join("env-override/KEYDB.cfg");
    fs::create_dir_all(env_keydb.parent().unwrap()).expect("create env keydb dir");
    fs::write(&env_keydb, &matching_keydb_body).expect("write UVRIP_KEYDB");

    // 1. UVRIP_KEYDB resolves protected rip even while HK archive is corrupt.
    fs::write(&hk_archive, b"corrupt archive").expect("write corrupt cache");
    let out1 = TempDirGuard::new("auto-keydb-out-env");
    let (code1, stdout1, stderr1) = run_isolated_key_rip(
        disc.path(),
        out1.path(),
        fake_env.path(),
        Some(&env_keydb),
        &[],
    );
    assert_eq!(code1, Some(0), "stdout={stdout1} stderr={stderr1}");
    assert!(
        !stdout1.to_ascii_lowercase().contains(&unit_key_hex)
            && !stderr1.to_ascii_lowercase().contains(&unit_key_hex),
        "unit key material must never appear in stdout or stderr"
    );
    assert!(stdout1.contains("Reading, decrypting & muxing"));
    assert_bdmv_verify_mkv_ok(&out1.path().join("title_00.mkv"));

    // 2. Valid HK archive lacking this disc's key seamlessly falls back to standard OS aacs/KEYDB.cfg.
    fs::write(&hk_archive, build_synthetic_hk_tar(&[[0xAA; 16]])).expect("write unmatched HK tar");
    fs::write(&standard_keydb, &matching_keydb_body).expect("write standard KEYDB.cfg");
    let out2 = TempDirGuard::new("auto-keydb-out-fallback");
    let (code2, stdout2, stderr2) =
        run_isolated_key_rip(disc.path(), out2.path(), fake_env.path(), None, &[]);
    assert_eq!(code2, Some(0), "stdout={stdout2} stderr={stderr2}");
    assert!(stdout2.contains("Reading, decrypting & muxing"));
    assert_bdmv_verify_mkv_ok(&out2.path().join("title_00.mkv"));

    // 3. Corrupt HK archive also seamlessly falls back to standard OS aacs/KEYDB.cfg.
    fs::write(&hk_archive, b"corrupt archive").expect("write corrupt cache");
    let out3 = TempDirGuard::new("auto-keydb-out-corrupt-fallback");
    let (code3, stdout3, stderr3) =
        run_isolated_key_rip(disc.path(), out3.path(), fake_env.path(), None, &[]);
    assert_eq!(code3, Some(0), "stdout={stdout3} stderr={stderr3}");
    assert_bdmv_verify_mkv_ok(&out3.path().join("title_00.mkv"));

    // 4. Explicit --keydb tries the supplied file first and seamlessly falls back to configured sources.
    let explicit_unmatched = fake_env.path().join("explicit-unmatched.cfg");
    fs::write(&explicit_unmatched, unmatched_keydb_body).expect("write unmatched explicit keydb");
    let out4 = TempDirGuard::new("auto-keydb-out-explicit-fallback");
    let (code4, stdout4, stderr4) = run_isolated_key_rip(
        disc.path(),
        out4.path(),
        fake_env.path(),
        Some(&env_keydb),
        &["--keydb", explicit_unmatched.to_str().unwrap()],
    );
    assert_eq!(code4, Some(0), "stdout={stdout4} stderr={stderr4}");
    assert_bdmv_verify_mkv_ok(&out4.path().join("title_00.mkv"));

    // 5. Explicit --keydb with no matching fallback sources fails cleanly with key_unavailable and zero residue.
    let empty_env = TempDirGuard::new("auto-keydb-empty-env");
    let out5 = TempDirGuard::new("auto-keydb-out-explicit-none");
    let (code5, stdout5, _) = run_isolated_key_rip(
        disc.path(),
        out5.path(),
        empty_env.path(),
        None,
        &["--keydb", explicit_unmatched.to_str().unwrap()],
    );
    assert_eq!(code5, Some(20));
    let err5: ErrorFrame =
        serde_json::from_str(stdout5.lines().last().unwrap()).expect("parse ErrorFrame");
    assert_eq!(err5.code, "key_unavailable");
    assert_eq!(fs::read_dir(out5.path()).unwrap().count(), 0);

    // 6. Missing/moved --keydb path falls back cleanly when another key source exists.
    let missing_keydb = fake_env.path().join("moved-away-KEYDB.cfg");
    let out6 = TempDirGuard::new("auto-keydb-out-missing-fallback");
    let (code6, stdout6, stderr6) = run_isolated_key_rip(
        disc.path(),
        out6.path(),
        fake_env.path(),
        Some(&env_keydb),
        &["--keydb", missing_keydb.to_str().unwrap()],
    );
    assert_eq!(code6, Some(0), "stdout={stdout6} stderr={stderr6}");
    assert_bdmv_verify_mkv_ok(&out6.path().join("title_00.mkv"));
}

#[test]
fn cli_rip_uses_only_wrapped_hk_cache_and_publishes_verified_mkv() {
    let disc = TempDirGuard::new("wrapped-hk-disc");
    let env = TempDirGuard::new("wrapped-hk-env");
    let output = TempDirGuard::new("wrapped-hk-output");
    let unit = [0x36; 16];
    // Same synthetic vector independently replayed for disc-keys; no real key.
    let volume = [
        0xfb, 0x57, 0xd6, 0xc0, 0x27, 0x8b, 0x10, 0xeb, 0x24, 0xe0, 0x59, 0x20, 0x17, 0xb7, 0x57,
        0xac,
    ];
    let wrapped: [u8; 16] = std::array::from_fn(|i| i as u8);
    let _ = setup_encrypted_bdmv_fixture(disc.path(), &unit);
    let metadata = disc.path().join("AACS/UNIT_KEY_RO.INF");
    let mut data = fs::read(&metadata).unwrap();
    data[96..112].copy_from_slice(&aes128_encrypt_block(&volume, &unit));
    fs::write(&metadata, data).unwrap();

    let cache = env.path().join("keys.tar");
    fs::create_dir_all(cache.parent().unwrap()).unwrap();
    let mut archive = build_synthetic_hk_tar(&[wrapped]);
    archive[512 + 3] = 0; // HKD type 0, one wrapped volume, zero-selector wildcard.
    archive[512 + 8..512 + 12].copy_from_slice(&0x8000_0000u32.to_be_bytes());
    fs::write(&cache, &archive).unwrap();
    let (code, stdout, stderr) =
        run_isolated_key_rip(disc.path(), output.path(), env.path(), None, &[]);
    assert_eq!(code, Some(0), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("Reading, decrypting & muxing"));
    assert_bdmv_verify_mkv_ok(&output.path().join("title_00.mkv"));
    for value in [&unit, &volume] {
        let secret = hex_lower(value);
        assert!(!stdout.to_ascii_lowercase().contains(&secret));
        assert!(!stderr.to_ascii_lowercase().contains(&secret));
    }

    archive[512 + 12] ^= 1;
    fs::write(&cache, archive).unwrap();
    let rejected = TempDirGuard::new("wrapped-hk-rejected");
    let (code, _, _) = run_isolated_key_rip(disc.path(), rejected.path(), env.path(), None, &[]);
    assert_ne!(code, Some(0));
    assert_eq!(fs::read_dir(rejected.path()).unwrap().count(), 0);
}

#[test]
fn cli_scan_rip_verify_end_to_end_on_encrypted_udf_iso_with_auto_keydb_and_bd_plus_rejection() {
    // Regression: verifies zero-mount UDF 2.50 AACS-encrypted ISO automatically resolves
    // UVRIP_KEYDB, binds matching scan/rip selection_id, decrypts streamed units into a
    // verified MKV, and rejects BD+ UDF images with unsupported_protection.
    let staging = TempDirGuard::new("udf-aacs-stage");
    let iso_dir = TempDirGuard::new("udf-aacs-iso");
    let fake_env = TempDirGuard::new("udf-aacs-env");
    let out_dir = TempDirGuard::new("udf-aacs-out");
    let unit_key = [0x42u8; 16];
    let keydb_line = setup_encrypted_bdmv_fixture(staging.path(), &unit_key);

    let keydb_path = fake_env.path().join("auto-KEYDB.cfg");
    fs::write(&keydb_path, &keydb_line).expect("write auto KEYDB");

    let build_iso = |label: &str, add_bd_plus: bool| -> PathBuf {
        let mut builder = uvrip_testgen::udf250::Udf250Builder::new(label);
        for rel in [
            "AACS/MKB_RO.INF",
            "AACS/UNIT_KEY_RO.INF",
            "BDMV/PLAYLIST/00100.mpls",
            "BDMV/CLIPINF/00001.clpi",
            "BDMV/CLIPINF/00002.clpi",
            "BDMV/STREAM/00001.m2ts",
            "BDMV/STREAM/00002.m2ts",
            "BDMV/STREAM/00011.m2ts",
            "BDMV/STREAM/00012.m2ts",
        ] {
            let bytes = fs::read(staging.path().join(rel)).expect("read staged encrypted file");
            builder.add_file(rel, bytes);
        }
        if add_bd_plus {
            builder.add_file("BDMV/BDPLUS/00000.svm", vec![0u8; 16]);
        }
        let volume = builder.build();
        let total_sectors = volume.total_sectors as usize;
        let mut iso_bytes = vec![0u8; total_sectors * uvrip_testgen::udf250::SECTOR_SIZE];
        for (&lba, sector) in &volume.sectors {
            let start = (lba as usize) * uvrip_testgen::udf250::SECTOR_SIZE;
            iso_bytes[start..start + uvrip_testgen::udf250::SECTOR_SIZE].copy_from_slice(sector);
        }
        let iso_path = iso_dir.path().join(format!("{label}.iso"));
        fs::write(&iso_path, &iso_bytes).expect("write synthetic UDF ISO");
        iso_path
    };

    let iso_path = build_iso("UHD_AACS_ISO", false);
    let scan_out = Command::new(BIN)
        .args(["scan", "--json", "--device", iso_path.to_str().unwrap()])
        .output()
        .expect("spawn scan on encrypted UDF ISO");
    assert_eq!(
        scan_out.status.code(),
        Some(0),
        "stderr={:?}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let scan_stdout = String::from_utf8(scan_out.stdout).expect("utf-8 scan stdout");
    let scan_frame: ScanResultFrame =
        serde_json::from_str(scan_stdout.lines().last().unwrap()).expect("scan result frame");
    let selection = scan_frame
        .selection_ids
        .get(&0)
        .expect("selection_id for title 0")
        .clone();

    // Rip without --keydb (relying solely on automatic UVRIP_KEYDB discovery) and with
    // --expected-selection from scan to prove scan & rip selection_id parity on UDF.
    let (code, stdout, stderr) = run_isolated_key_rip(
        &iso_path,
        out_dir.path(),
        fake_env.path(),
        Some(&keydb_path),
        &["--expected-selection", &selection],
    );
    assert_eq!(code, Some(0), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("Reading, decrypting & muxing"));
    assert_bdmv_verify_mkv_ok(&out_dir.path().join("title_00.mkv"));

    // BD+ marker inside UDF ISO must fail with unsupported_protection rather than silently
    // degrading to an unencrypted context.
    let bdplus_iso = build_iso("UHD_BDPLUS_ISO", true);
    let bdplus_out = TempDirGuard::new("udf-bdplus-out");
    let (bd_code, bd_stdout, bd_stderr) = run_isolated_key_rip(
        &bdplus_iso,
        bdplus_out.path(),
        fake_env.path(),
        Some(&keydb_path),
        &[],
    );
    assert_eq!(bd_code, Some(20), "stdout={bd_stdout} stderr={bd_stderr}");
    let err_frame: ErrorFrame =
        serde_json::from_str(bd_stdout.lines().last().unwrap()).expect("bd+ error frame");
    assert_eq!(err_frame.code, "unsupported_protection");
}
