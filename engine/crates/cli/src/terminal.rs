//! The executable opts into interactive output. Embedded callers and pipes
//! always get the stable command protocol.
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};

use crate::args::Command;
use crate::diagnostics::{self, clock, size, Recorder};
use crate::display::clean;
use crate::protocol::{EngineError, ProgressFrame, ProtocolError};

#[derive(Clone, Copy)]
pub(super) struct Terminal {
    pub color: bool,
    pub width: usize,
    stderr_color: bool,
    pub live: bool,
}

pub(super) fn human_output(command: &Command, options: &diagnostics::Options) -> bool {
    if options.log_frames || command.cancel_on_stdin_eof() {
        return false;
    }
    match command {
        Command::Drives { json }
        | Command::Scan { json, .. }
        | Command::Rip { json, .. }
        | Command::Compatibility { json, .. }
        | Command::Eject { json, .. }
        | Command::VerifyMkv { json, .. } => !json,
        Command::DriveInitialization(opts) => !opts.json,
        Command::KeyOperation(opts) => !opts.json,
        Command::Help | Command::CommandHelp(_) => true,
        Command::Version | Command::CaptureDrive { .. } => false,
    }
}

pub(super) fn print(stdout: &mut impl Write, text: &str) -> Result<(), EngineError> {
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|err| EngineError::ReadError(format!("Cannot display result: {err}")))
}

impl Terminal {
    pub fn detect() -> Option<Self> {
        if !io::stdout().is_terminal() {
            return None;
        }
        let color = std::env::var_os("NO_COLOR").is_none()
            && std::env::var("TERM").as_deref() != Ok("dumb");
        let width = std::env::var("COLUMNS")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(80)
            .clamp(24, 140);
        Some(Self {
            color,
            live: color,
            width,
            stderr_color: color && io::stderr().is_terminal(),
        })
    }

    pub fn error(self, stderr: &mut impl Write, err: &EngineError, args: Option<&[String]>) {
        let label = if self.stderr_color {
            "\x1b[1;31mError\x1b[0m"
        } else {
            "Error"
        };
        let _ = writeln!(stderr, "{label}  {}", clean(&err.to_string()));
        if let Some(args) = args {
            let topic = args
                .first()
                .and_then(|name| crate::help::command_name(name));
            let command = topic.map(|s| format!(" {s}")).unwrap_or_default();
            let _ = writeln!(stderr, "  Try  uvrip{command} --help");
        }
    }

    pub fn progress<T>(
        self,
        stdout: &mut impl Write,
        recorder: &Recorder,
        operation: impl FnOnce(
            &mut dyn FnMut(ProgressFrame) -> Result<(), ProtocolError>,
        ) -> Result<T, EngineError>,
    ) -> Result<T, EngineError> {
        let mut visible = false;
        let result = operation(&mut |frame| {
            recorder.note_progress(&frame);
            if self.live {
                visible = true;
                write!(stdout, "\r\x1b[2K{}", progress_line(&frame, self.width))?;
                stdout.flush()?;
            }
            Ok(())
        });
        if visible {
            let cleared = stdout.write_all(b"\r\x1b[2K").and_then(|()| stdout.flush());
            if result.is_ok() {
                cleared.map_err(ProtocolError::Io)?;
            }
        }
        result
    }
}

fn progress_line(frame: &ProgressFrame, width: usize) -> String {
    let fraction = frame.fraction.clamp(0.0, 1.0);
    let mut line = format!("  {:>3.0}%  ", fraction * 100.0);
    let cells = if width >= 48 { 16 } else { 0 };
    let filled = (1..=cells)
        .take_while(|&i| i as f64 <= (fraction * cells as f64).round())
        .count();
    let room = width.saturating_sub(line.len() + cells + 3);
    let phase = clean(&frame.phase).replace('_', " ");
    // A wide character may consume two columns.
    let mut remaining = room;
    let mut details = String::new();
    for c in phase.chars() {
        let columns = if c.is_ascii() { 1 } else { 2 };
        if remaining < columns {
            break;
        }
        remaining -= columns;
        details.push(c);
    }
    for extra in [
        frame.bytes_per_sec.map(|n| format!("  {}/s", size(n))),
        frame.eta_seconds.map(|n| format!("  ETA {}", clock(n))),
    ]
    .into_iter()
    .flatten()
    {
        if remaining >= extra.len() {
            remaining -= extra.len();
            details.push_str(&extra);
        }
    }
    if cells > 0 {
        let _ = write!(
            line,
            "\x1b[38;5;118m{}\x1b[38;5;245m{}\x1b[0m  ",
            "━".repeat(filled),
            "─".repeat(cells - filled)
        );
    }
    line.push_str(&details);
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{CancelToken, MockBackend};

    fn interactive(args: &str, color: bool) -> (i32, String, String) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let terminal = Terminal {
            color,
            width: 80,
            stderr_color: color,
            live: color,
        };
        let code = crate::run(
            &args
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
            &MockBackend::default(),
            &mut stdout,
            &mut stderr,
            &CancelToken::new(),
            Some(terminal),
            |_| {},
        );
        (
            code,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    #[test]
    fn terminal_reports_are_readable_without_control_sequences() {
        let (code, welcome, _) = interactive("", false);
        assert_eq!(code, 0);
        assert!(welcome.contains("Quick start"));
        let (code, text, _) = interactive("scan --device mock:// --mock-titles 2", false);
        assert_eq!(code, 0);
        assert!(text.contains("2 titles"));
        assert!(text.contains("uvrip rip --device mock:// --title 0"));
        assert!(!text.contains(['\x1b', '\r']));
        let (code, text, err) = interactive("scan --device mock:// --mock-titles 0", false);
        assert_eq!(code, 11);
        assert_eq!(text, "");
        assert!(err.contains("no disc"));
    }

    #[test]
    fn host_flags_preserve_the_protocol_even_on_a_terminal() {
        for flag in ["--json", "--log-frames", "--cancel-on-stdin-eof"] {
            let (code, text, _) = interactive(
                &format!("scan --device mock:// --mock-titles 2 {flag}"),
                true,
            );
            assert_eq!(code, 0);
            let frames = text
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .collect::<Vec<_>>();
            assert!(frames.iter().any(|f| f["type"] == "progress"));
            let result = frames.last().unwrap();
            assert_eq!(result["type"], "result");
            assert_eq!(result["titles"].as_array().unwrap().len(), 2);
        }
        let (code, text, _) = interactive("scan --device mock:// --mock-titles 0 --json", true);
        assert_eq!(code, 11);
        let error: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(error["type"], "error");
    }

    #[test]
    fn live_progress_clears_before_the_report_and_fits_small_terminals() {
        let (code, text, _) = interactive("scan --device mock:// --mock-titles 2", true);
        assert_eq!(code, 0);
        let (progress, report) = text.rsplit_once("\x1b[2K").unwrap();
        assert!(progress.contains("50%"));
        assert!(report.contains("2 titles"));
        let frame = ProgressFrame::new(0.5, "Scanning\n\x1b[31m multiple titles");
        let narrow = progress_line(&frame, 24);
        assert!(narrow.len() < 24);
        assert!(!narrow.contains(['\x1b', '\n']));
    }
}
