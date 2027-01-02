//! `uvrip` CLI library exposing the NDJSON wire protocol, argument parser,
//! `EngineBackend` trait, and command runner.

#![forbid(unsafe_code)]

pub mod args;
pub mod diagnostics;
mod display;
pub mod drive_commands;
mod help;
pub mod key_commands;
pub mod local_backend;
pub mod protocol;
mod rip_source;
mod terminal;

use std::ffi::OsString;
use std::io::Write;

use uvrip_domain::TrackSelectionPolicy;
use uvrip_transport::ReadProfile;

use crate::args::{parse_args, Command};
use crate::diagnostics::Recorder;
use crate::protocol::{
    CancelToken, DrivesResponse, EngineBackend, EngineError, ErrorFrame, NdjsonWriter,
    ProtocolError, RipOutput, RipRequest, RipResultFrame, ScanOptions, ScanResultFrame,
};
use crate::terminal::Terminal;

/// Executes a parsed CLI command against `backend`, writing JSON/NDJSON frames to `stdout`
/// and human-readable error diagnostics to `stderr`, and returns the process exit code.
pub fn execute_command<B, W, E>(
    command: Command,
    backend: &B,
    stdout: &mut W,
    stderr: &mut E,
    cancel: &CancelToken,
) -> i32
where
    B: EngineBackend + Sync,
    W: Write,
    E: Write,
{
    execute_command_with_diagnostics(
        command,
        backend,
        stdout,
        stderr,
        cancel,
        diagnostics::Options::default(),
    )
}

/// Like [`execute_command`], sending engine diagnostics where `diagnostics` says.
///
/// A failure always carries its report: as `detail` on the NDJSON error frame and
/// as extra lines after the message on `stderr`.
pub fn execute_command_with_diagnostics<B, W, E>(
    command: Command,
    backend: &B,
    stdout: &mut W,
    stderr: &mut E,
    cancel: &CancelToken,
    diagnostics: diagnostics::Options,
) -> i32
where
    B: EngineBackend + Sync,
    W: Write,
    E: Write,
{
    execute(command, backend, stdout, stderr, cancel, diagnostics, None)
}

fn execute<B: EngineBackend + Sync, W: Write, E: Write>(
    command: Command,
    backend: &B,
    stdout: &mut W,
    stderr: &mut E,
    cancel: &CancelToken,
    diagnostics: diagnostics::Options,
    terminal: Option<Terminal>,
) -> i32 {
    let mut terminal = terminal.filter(|_| terminal::human_output(&command, &diagnostics));
    if let Some(t) = &mut terminal {
        t.live &= !diagnostics.verbose;
    }
    let recorder = Recorder::new(diagnostics, command.name());
    let _events = recorder.install();
    let recorder = &*recorder;
    let is_ndjson = command.is_ndjson();
    let result = dispatch_command(command, backend, stdout, cancel, recorder, terminal);

    match result {
        Ok(()) => 0,
        Err(err) => {
            report_failure(
                &err,
                is_ndjson && terminal.is_none(),
                recorder,
                stdout,
                stderr,
                terminal,
            );
            err.exit_code()
        }
    }
}

#[allow(clippy::too_many_lines)]
fn dispatch_command<B: EngineBackend + Sync, W: Write>(
    command: Command,
    backend: &B,
    stdout: &mut W,
    cancel: &CancelToken,
    recorder: &Recorder,
    terminal: Option<Terminal>,
) -> Result<(), EngineError> {
    match command {
        Command::KeyOperation(options) => key_commands::run(&options, stdout, cancel),
        Command::CaptureDrive {
            device,
            output,
            pioneer_fingerprint,
        } => drive_commands::capture::run(
            &device,
            output.as_deref(),
            pioneer_fingerprint,
            stdout,
            cancel,
        ),
        Command::DriveInitialization(options) => drive_commands::run(&options, stdout, cancel),
        Command::Help | Command::CommandHelp(_) => {
            let topic = if let Command::CommandHelp(name) = command {
                Some(name)
            } else {
                None
            };
            let text = help::render(topic, terminal.is_some_and(|t| t.color));
            terminal::print(stdout, &text)
        }
        Command::Version => {
            let _ = writeln!(stdout, "uvrip {}", env!("CARGO_PKG_VERSION"));
            let _ = stdout.flush();
            Ok(())
        }
        Command::Drives { .. } => run_drives(backend, stdout, terminal),
        Command::Scan {
            device,
            mock_titles,
            allow_non_lan,
            ..
        } => run_scan(
            backend,
            &device,
            &ScanOptions {
                mock_titles,
                allow_non_lan,
            },
            cancel,
            recorder,
            stdout,
            terminal,
        ),
        Command::Rip {
            device,
            title,
            output,
            keydb,
            cppm_keys,
            playlist,
            expected_selection,
            audio,
            subtitles,
            languages,
            audio_pids,
            subtitle_pids,
            read_profile,
            video,
            audio_format,
            split_chapters,
            album_title,
            artist,
            sacd_area,
            pcm_rate,
            dsd_cutoff,
            dsd_gain,
            allow_non_lan,
            read_offset,
            secure,
            use_c2,
            deemphasize,
            decode_hdcd,
            write_cue,
            ..
        } => resolve_rip_read_profile(read_profile).and_then(|resolved_profile| {
            let request = RipRequest {
                device,
                title_index: title,
                output_dir: output,
                keydb,
                cppm_keys,
                playlist,
                expected_selection,
                track_policy: TrackSelectionPolicy::from_flags(audio, subtitles, &languages),
                audio_pids,
                subtitle_pids,
                read_profile: resolved_profile,
                video_mode: video,
                audio_format,
                split_chapters,
                album_title,
                artist,
                sacd_area,
                pcm_rate,
                dsd_cutoff,
                dsd_gain,
                allow_non_lan,
                read_offset,
                secure,
                use_c2,
                deemphasize,
                decode_hdcd,
                write_cue,
            };
            run_rip(backend, &request, cancel, recorder, stdout, terminal)
        }),
        Command::Compatibility {
            device,
            allow_non_lan,
            ..
        } => run_compatibility(backend, &device, allow_non_lan, stdout, terminal),
        Command::Eject { json, device } => run_eject(&device, json, stdout),
        Command::VerifyMkv { json, path } => run_verify_mkv(&path, json, stdout, terminal),
    }
}

/// Writes the terminal error frame and the stderr message for a failed command,
/// each with the recorder's failure report. A cancellation gets no report.
fn report_failure<W: Write, E: Write>(
    err: &EngineError,
    is_ndjson: bool,
    recorder: &Recorder,
    stdout: &mut W,
    stderr: &mut E,
    terminal: Option<Terminal>,
) {
    let cancelled = matches!(
        err,
        EngineError::Cancelled | EngineError::DriveInitCancelled(_)
    );
    if is_ndjson {
        let mut writer = NdjsonWriter::new(&mut *stdout);
        let _ = write_log_frames(&mut writer, recorder);
        let detail = if cancelled {
            None
        } else {
            recorder.failure_detail()
        };
        let _ = writer.write_frame(&ErrorFrame::from_engine_error(err).with_detail(detail));
    }
    if let Some(term) = terminal {
        term.error(stderr, err, None);
    } else {
        let _ = writeln!(stderr, "{err}");
    }
    if !cancelled {
        for line in recorder.failure_report() {
            let _ = writeln!(
                stderr,
                "{}",
                if terminal.is_some() {
                    display::clean(&line)
                } else {
                    line
                }
            );
        }
    }
    let _ = stderr.flush();
}

/// Parses raw arguments (excluding `argv[0]`) and executes them against `backend`.
pub fn run_cli<B, W, E>(
    raw_args: &[String],
    backend: &B,
    stdout: &mut W,
    stderr: &mut E,
    cancel: &CancelToken,
) -> i32
where
    B: EngineBackend + Sync,
    W: Write,
    E: Write,
{
    run(raw_args, backend, stdout, stderr, cancel, None, |_| {})
}

/// Runs the standalone binary with automatic terminal detection. Library calls
/// retain their existing output regardless of the destination writer.
pub fn run_process(raw_args: &[String], watch_stdin: impl FnOnce(&CancelToken)) -> i32 {
    let terminal = Terminal::detect();
    let mut stdout = std::io::stdout().lock();
    // Verbose worker threads can write diagnostics while the main thread waits.
    let mut stderr = std::io::stderr();
    let code = run(
        raw_args,
        &local_backend::HybridBackend::default(),
        &mut stdout,
        &mut stderr,
        &CancelToken::new(),
        terminal,
        watch_stdin,
    );
    let _ = stdout.flush();
    let _ = stderr.flush();
    code
}

/// Runs the standalone binary from OS arguments without panicking on non-UTF-8
/// entries, returning a clean invalid-arguments exit code instead.
pub fn run_process_os(raw_args: &[OsString], watch_stdin: impl FnOnce(&CancelToken)) -> i32 {
    let terminal = Terminal::detect();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr();
    let code = run_os(
        raw_args,
        &local_backend::HybridBackend::default(),
        &mut stdout,
        &mut stderr,
        &CancelToken::new(),
        terminal,
        watch_stdin,
    );
    let _ = stdout.flush();
    let _ = stderr.flush();
    code
}

fn decode_os_args(raw_args: &[OsString]) -> Result<Vec<String>, EngineError> {
    raw_args
        .iter()
        .map(|arg| {
            arg.to_str().map(str::to_owned).ok_or_else(|| {
                EngineError::InvalidArguments(
                    "command-line arguments must be valid UTF-8".to_owned(),
                )
            })
        })
        .collect()
}

fn run_os(
    raw_args: &[OsString],
    backend: &(impl EngineBackend + Sync),
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    cancel: &CancelToken,
    terminal: Option<Terminal>,
    watch_stdin: impl FnOnce(&CancelToken),
) -> i32 {
    match decode_os_args(raw_args) {
        Ok(args) => run(
            &args,
            backend,
            stdout,
            stderr,
            cancel,
            terminal,
            watch_stdin,
        ),
        Err(err) => {
            let machine_mode = raw_args.iter().any(|arg| {
                arg.to_str().is_some_and(|s| {
                    matches!(s, "--json" | "--log-frames" | "--cancel-on-stdin-eof")
                })
            });
            if let Some(term) = terminal.filter(|_| !machine_mode) {
                term.error(stderr, &err, None);
            } else {
                let _ = writeln!(stderr, "{err}");
            }
            let _ = stderr.flush();
            err.exit_code()
        }
    }
}

fn run(
    raw_args: &[String],
    backend: &(impl EngineBackend + Sync),
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    cancel: &CancelToken,
    terminal: Option<Terminal>,
    watch_stdin: impl FnOnce(&CancelToken),
) -> i32 {
    let parsed = diagnostics::Options::split_args(raw_args).and_then(|(options, rest)| {
        let command = if terminal.is_some() && raw_args.is_empty() {
            Command::Help
        } else {
            parse_args(&rest)?
        };
        Ok((command, options))
    });
    match parsed {
        Ok((command, options)) => {
            if command.cancel_on_stdin_eof() {
                watch_stdin(cancel);
            }
            execute(command, backend, stdout, stderr, cancel, options, terminal)
        }
        Err(err) => {
            if let Some(term) = terminal.filter(|_| {
                !raw_args.iter().any(|s| {
                    matches!(
                        s.as_str(),
                        "--json" | "--log-frames" | "--cancel-on-stdin-eof"
                    )
                })
            }) {
                term.error(stderr, &err, Some(raw_args));
            } else {
                let _ = writeln!(stderr, "{err}");
            }
            let _ = stderr.flush();
            err.exit_code()
        }
    }
}

fn run_drives<B: EngineBackend, W: Write>(
    backend: &B,
    stdout: &mut W,
    terminal: Option<Terminal>,
) -> Result<(), EngineError> {
    let drives = backend.drives()?;
    if let Some(t) = terminal {
        return terminal::print(
            stdout,
            &display::drives(
                &drives,
                t.color,
                t.width,
                local_backend::mock_mode_enabled(),
            ),
        );
    }
    let mut writer = NdjsonWriter::new(stdout);
    writer.write_frame(&DrivesResponse { drives })?;
    Ok(())
}

/// Writes the `log` frames queued since the last call. A no-op unless the
/// caller asked for them, because older hosts reject unknown frame types.
fn write_log_frames<W: Write>(
    writer: &mut NdjsonWriter<W>,
    recorder: &Recorder,
) -> Result<(), ProtocolError> {
    for frame in recorder.take_frames() {
        writer.write_frame(&frame)?;
    }
    Ok(())
}

fn run_scan<B: EngineBackend, W: Write>(
    backend: &B,
    device: &str,
    options: &ScanOptions,
    cancel: &CancelToken,
    recorder: &Recorder,
    stdout: &mut W,
    terminal: Option<Terminal>,
) -> Result<(), EngineError> {
    if let Some(t) = terminal {
        let output = t.progress(stdout, recorder, |progress| {
            backend.scan_with_metadata(device, options, cancel, progress)
        })?;
        let source = if local_backend::should_use_mock_for_device(device, options.mock_titles) {
            "mock://"
        } else {
            device
        };
        return terminal::print(stdout, &display::scan(source, &output, t.color, t.width));
    }
    let mut writer = NdjsonWriter::new(stdout);
    let output = backend.scan_with_metadata(device, options, cancel, &mut |frame| {
        recorder.note_progress(&frame);
        write_log_frames(&mut writer, recorder)?;
        writer.write_frame(&frame).map(|_| ())
    })?;
    write_log_frames(&mut writer, recorder)?;
    let mut frame = ScanResultFrame::with_disc_name(output.disc_name, output.titles);
    frame.supports_playlist = !output.selection_ids.is_empty();
    frame.selection_ids = output.selection_ids;
    frame.tracks = output.tracks;
    frame.disc_type = output.disc_type;
    frame.album = output.album;
    writer.write_frame(&frame)?;
    Ok(())
}

fn resolve_rip_read_profile(
    explicit: Option<ReadProfile>,
) -> Result<Option<ReadProfile>, EngineError> {
    if explicit.is_some() {
        return Ok(explicit);
    }
    match std::env::var("UVRIP_READ_PROFILE") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                ReadProfile::from_spec(trimmed).map(Some).map_err(|err| {
                    EngineError::InvalidArguments(format!(
                        "invalid UVRIP_READ_PROFILE '{trimmed}': {err}"
                    ))
                })
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(EngineError::InvalidArguments(
            "UVRIP_READ_PROFILE must be valid UTF-8".to_string(),
        )),
    }
}

fn run_rip<B: EngineBackend + Sync, W: Write>(
    backend: &B,
    request: &RipRequest,
    cancel: &CancelToken,
    recorder: &Recorder,
    stdout: &mut W,
    terminal: Option<Terminal>,
) -> Result<(), EngineError> {
    if let Some(t) = terminal {
        let rip_output = t.progress(stdout, recorder, |progress| {
            backend.rip_detailed(request, cancel, progress)
        })?;
        let simulated = local_backend::should_use_mock_for_device(&request.device, None);
        return terminal::print(
            stdout,
            &display::rip_detailed(&rip_output, t.color, t.width, simulated),
        );
    }
    let mut writer = NdjsonWriter::new(stdout);
    let rip_output = if recorder.streams_frames() {
        stream_rip(backend, request, cancel, recorder, &mut writer)?
    } else {
        backend.rip_detailed(request, cancel, &mut |frame| {
            recorder.note_progress(&frame);
            writer.write_frame(&frame).map(|_| ())
        })?
    };
    write_log_frames(&mut writer, recorder)?;
    writer.write_frame(
        &RipResultFrame::from_rip_output(&rip_output).with_read_profile(request.read_profile),
    )?;
    Ok(())
}

// Progress callbacks stop while the drive retries a sector. Keep a single
// writer draining live events even then, without inventing progress samples.
fn stream_rip<B: EngineBackend + Sync, W: Write>(
    backend: &B,
    request: &RipRequest,
    cancel: &CancelToken,
    recorder: &Recorder,
    writer: &mut NdjsonWriter<W>,
) -> Result<RipOutput, EngineError> {
    use std::sync::mpsc::{sync_channel, RecvTimeoutError};
    let sink = uvrip_diag::current();
    std::thread::scope(|scope| {
        let (tx, rx) = sync_channel(0);
        let (ack, written) = sync_channel(0);
        let worker = scope.spawn(move || {
            let _guard = sink.map(uvrip_diag::install);
            backend.rip_detailed(request, cancel, &mut |frame| {
                let closed = || ProtocolError::Io(std::io::ErrorKind::BrokenPipe.into());
                tx.send(frame).map_err(|_| closed())?;
                written.recv().map_err(|_| closed())?
            })
        });
        loop {
            match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(frame) => {
                    recorder.note_progress(&frame);
                    let result = write_log_frames(writer, recorder)
                        .and_then(|()| writer.write_frame(&frame).map(|_| ()));
                    if ack.send(result).is_err() {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if let Err(error) = write_log_frames(writer, recorder) {
                        cancel.cancel();
                        return Err(error.into());
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        worker
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

fn run_compatibility<B: EngineBackend, W: Write>(
    backend: &B,
    device: &str,
    allow_non_lan: bool,
    stdout: &mut W,
    terminal: Option<Terminal>,
) -> Result<(), EngineError> {
    let info = backend.compatibility_with_options(device, allow_non_lan)?;
    if let Some(t) = terminal {
        return terminal::print(stdout, &display::compatibility(&info, t.color, t.width));
    }
    let mut writer = NdjsonWriter::new(stdout);
    writer.write_frame(&info)?;
    Ok(())
}

fn map_eject_error(device: &str, error: &std::io::Error) -> EngineError {
    let message = format!("Could not eject {device}: {error}");
    match error.kind() {
        std::io::ErrorKind::InvalidInput => EngineError::InvalidArguments(message),
        std::io::ErrorKind::NotFound => EngineError::NoDisc(message),
        std::io::ErrorKind::WouldBlock => EngineError::DriveBusy(message),
        std::io::ErrorKind::PermissionDenied => EngineError::DeviceAccessDenied(message),
        _ => EngineError::ReadError(message),
    }
}

fn run_eject<W: Write>(device: &str, json: bool, stdout: &mut W) -> Result<(), EngineError> {
    let device = device.trim();
    uvrip_scsi::eject_media(device).map_err(|error| map_eject_error(device, &error))?;
    if json {
        let mut writer = NdjsonWriter::new(stdout);
        writer.write_frame(&serde_json::json!({ "device": device, "ejected": true }))?;
    } else {
        writeln!(stdout, "Ejected {}", display::clean(device))
            .map_err(|err| EngineError::ReadError(err.to_string()))?;
    }
    Ok(())
}

fn run_verify_mkv<W: Write>(
    path: &std::path::Path,
    json: bool,
    stdout: &mut W,
    terminal: Option<Terminal>,
) -> Result<(), EngineError> {
    let report = match uvrip_mkv_verify::verify_mkv_file(path) {
        Ok(report) => report,
        Err(err) => {
            let err = EngineError::ReadError(err.to_string());
            if json && terminal.is_none() {
                let mut writer = NdjsonWriter::new(&mut *stdout);
                let _ = writer.write_frame(&ErrorFrame::from_engine_error(&err));
            }
            return Err(err);
        }
    };
    if let Some(t) = terminal {
        terminal::print(stdout, &display::verify(path, &report, t.color, t.width))?;
    } else if json {
        let mut writer = NdjsonWriter::new(stdout);
        writer.write_frame(&report)?;
    } else if report.passed {
        writeln!(
            stdout,
            "PASS: {} ({} track(s))",
            path.display(),
            report.tracks.len()
        )
        .map_err(|err| EngineError::MuxError(err.to_string()))?;
    } else {
        writeln!(
            stdout,
            "FAIL: {} ({} issue(s))",
            path.display(),
            report.issues.len()
        )
        .map_err(|err| EngineError::MuxError(err.to_string()))?;
        for issue in &report.issues {
            writeln!(stdout, "  - {issue:?}")
                .map_err(|err| EngineError::MuxError(err.to_string()))?;
        }
    }
    if report.passed {
        Ok(())
    } else {
        Err(EngineError::MuxError(format!(
            "MKV verification failed with {} issue(s)",
            report.issues.len()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn map_eject_error_maps_missing_busy_denied_and_invalid_consistently() {
        assert!(matches!(
            map_eject_error("/dev/sr99", &io::ErrorKind::NotFound.into()),
            EngineError::NoDisc(_)
        ));
        assert_eq!(
            map_eject_error("/dev/sr99", &io::ErrorKind::NotFound.into()).exit_code(),
            11
        );
        assert!(matches!(
            map_eject_error("/dev/sr0", &io::ErrorKind::WouldBlock.into()),
            EngineError::DriveBusy(_)
        ));
        assert!(matches!(
            map_eject_error("/dev/sr0", &io::ErrorKind::PermissionDenied.into()),
            EngineError::DeviceAccessDenied(_)
        ));
        assert!(matches!(
            map_eject_error("bad", &io::ErrorKind::InvalidInput.into()),
            EngineError::InvalidArguments(_)
        ));
        assert!(matches!(
            map_eject_error("/dev/sr0", &io::Error::other("io failure")),
            EngineError::ReadError(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn run_os_rejects_non_utf8_arguments_with_exit_code_2_without_panicking() {
        use std::os::unix::ffi::OsStringExt;

        let bad_arg = OsString::from_vec(b"/mnt/disc-\xff".to_vec());
        let args = vec![OsString::from("scan"), OsString::from("--device"), bad_arg];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_os(
            &args,
            &crate::protocol::MockBackend::default(),
            &mut stdout,
            &mut stderr,
            &CancelToken::new(),
            None,
            |_| {},
        );
        assert_eq!(code, 2);
        assert_eq!(stdout, [] as [u8; 0]);
        assert!(String::from_utf8_lossy(&stderr).contains("UTF-8"));
    }
}
