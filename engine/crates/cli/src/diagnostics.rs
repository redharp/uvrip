//! Collects engine events for one command and turns them into a log file, live
//! stderr lines, optional `log` frames and the failure report on an error frame.
//!
//! Hosts that predate `log` frames reject unknown frame types, so those frames
//! are emitted only when asked for. The failure report needs no opt-in: it rides
//! on the error frame as `detail` and on stderr, which hosts already capture.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value as Json};
use uvrip_diag::{Event, Level, Sink, Value};

use crate::protocol::{EngineError, ProgressFrame, PROTOCOL_VERSION};

/// Events kept in memory for the failure report.
const RECENT_EVENTS: usize = 48;
/// Events copied into the error frame. Warnings and errors are kept first.
const DETAIL_EVENTS: usize = 16;
/// Hosts keep roughly the last 2 KiB of stderr, so the report must fit in it.
const REPORT_LINE_BYTES: usize = 600;

/// Where diagnostics go for one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Append every event to this file as one JSON object per line.
    pub log_file: Option<PathBuf>,
    /// Lowest level written to the log file and to stderr.
    pub level: Level,
    /// Print events to stderr as they happen.
    pub verbose: bool,
    /// Emit `{"type":"log"}` frames on stdout between progress frames.
    pub log_frames: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            log_file: None,
            level: Level::Debug,
            verbose: false,
            log_frames: false,
        }
    }
}

impl Options {
    /// Reads `UVRIP_LOG_FILE`, `UVRIP_LOG_DIR`, `UVRIP_LOG_LEVEL` and `UVRIP_VERBOSE`.
    ///
    /// `UVRIP_LOG_DIR` names a folder that receives one new file per command, which
    /// suits a host that starts the engine many times. `off` disables either one.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup_os(|name| std::env::var_os(name))
    }

    #[cfg(test)]
    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        Self::from_lookup_os(|name| lookup(name).map(OsString::from))
    }

    fn from_lookup_os(lookup: impl Fn(&str) -> Option<OsString>) -> Self {
        let value_os = |name: &str| {
            lookup(name).filter(|value| {
                !value.is_empty() && value.to_str().is_none_or(|s| !s.trim().is_empty())
            })
        };
        let value = |name: &str| value_os(name).and_then(|raw| raw.into_string().ok());
        let mut options = Self::default();
        if let Some(file) = value_os("UVRIP_LOG_FILE") {
            options.log_file = (!file.to_str().is_some_and(is_off)).then(|| PathBuf::from(file));
        } else if let Some(dir) = value_os("UVRIP_LOG_DIR") {
            options.log_file =
                (!dir.to_str().is_some_and(is_off)).then(|| log_file_in(Path::new(&dir)));
        }
        if let Some(level) = value("UVRIP_LOG_LEVEL").and_then(|level| Level::parse(&level)) {
            options.level = level;
        }
        options.verbose = value("UVRIP_VERBOSE")
            .is_some_and(|flag| matches!(flag.trim(), "1" | "true" | "TRUE" | "yes"));
        options
    }

    /// Removes `--log-file`, `--log-level`, `--verbose` and `--log-frames` from `args`
    /// and applies them on top of the environment. The flags may appear anywhere.
    pub fn split_args(args: &[String]) -> Result<(Self, Vec<String>), EngineError> {
        Self::split_args_over(Self::from_env(), args)
    }

    fn split_args_over(
        mut options: Self,
        args: &[String],
    ) -> Result<(Self, Vec<String>), EngineError> {
        let mut rest = Vec::with_capacity(args.len());
        let mut iter = args.iter();
        while let Some(raw) = iter.next() {
            let (flag, inline) = match raw.split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_owned())),
                None => (raw.as_str(), None),
            };
            let mut value = |flag: &str| {
                inline
                    .clone()
                    .or_else(|| iter.next().cloned())
                    .filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| {
                        EngineError::InvalidArguments(format!("missing value for {flag}"))
                    })
            };
            match flag {
                "--log-file" => {
                    let path = value(flag)?;
                    options.log_file = (!is_off(&path)).then(|| PathBuf::from(path));
                }
                "--log-level" => {
                    let level = value(flag)?;
                    options.level = Level::parse(&level).ok_or_else(|| {
                        EngineError::InvalidArguments(format!(
                            "invalid --log-level '{level}' (expected debug, info, warn or error)"
                        ))
                    })?;
                }
                "--verbose" if inline.is_none() => options.verbose = true,
                "--log-frames" if inline.is_none() => options.log_frames = true,
                _ => rest.push(raw.clone()),
            }
        }
        Ok((options, rest))
    }
}

fn is_off(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "off" | "none" | "0" | "false"
    )
}

fn log_file_in(dir: &Path) -> PathBuf {
    static SEQUENCE: AtomicU32 = AtomicU32::new(0);
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(
        "uvrip-{seconds}-{}-{sequence}.jsonl",
        std::process::id()
    ))
}

#[derive(Debug, Clone)]
struct Record {
    t_ms: u64,
    event: Event,
}

impl Record {
    fn to_json(&self) -> Json {
        let mut fields = Map::new();
        for (name, value) in &self.event.fields {
            fields.insert((*name).to_owned(), field_json(value));
        }
        json!({
            "v": PROTOCOL_VERSION,
            "type": "log",
            "t_ms": self.t_ms,
            "level": self.event.level.as_str(),
            "event": self.event.name,
            "message": self.event.message,
            "fields": fields,
        })
    }

    fn line(&self) -> String {
        format!(
            "[{:>9.3}s] {:<5} {}",
            self.t_ms as f64 / 1000.0,
            self.event.level.as_str(),
            self.event.message
        )
    }
}

fn field_json(value: &Value) -> Json {
    match value {
        Value::U64(value) => json!(value),
        Value::I64(value) => json!(value),
        Value::F64(value) => json!(value),
        Value::Bool(value) => json!(value),
        Value::Str(value) => json!(value),
    }
}

#[derive(Default)]
struct State {
    file: Option<File>,
    file_failed: bool,
    recent: VecDeque<Record>,
    pending_frames: Vec<Json>,
    position: Option<(u64, u32, u64, Option<u64>)>,
    position_pending: bool,
    warnings: u64,
    errors: u64,
    progress: Option<ProgressFrame>,
}

/// One command's event collector. Install it with [`Recorder::install`].
pub struct Recorder {
    options: Options,
    started: Instant,
    state: Mutex<State>,
}

impl Recorder {
    /// Opens the log file, if one was requested, and records the engine identity.
    #[must_use]
    pub fn new(options: Options, command: &str) -> Arc<Self> {
        let mut state = State::default();
        if let Some(path) = &options.log_file {
            if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                let _ = fs::create_dir_all(parent);
            }
            state.file = OpenOptions::new().create(true).append(true).open(path).ok();
            state.file_failed = state.file.is_none();
        }
        let recorder = Arc::new(Self {
            options,
            started: Instant::now(),
            state: Mutex::new(state),
        });
        recorder.record(&Event {
            level: Level::Info,
            name: "engine_started",
            message: format!(
                "uvrip {} {command} on {} {}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            fields: vec![
                ("engine_version", env!("CARGO_PKG_VERSION").into()),
                ("command", command.into()),
                ("os", std::env::consts::OS.into()),
                ("arch", std::env::consts::ARCH.into()),
                ("pid", u64::from(std::process::id()).into()),
                (
                    "unix_ms",
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |elapsed| elapsed.as_millis() as u64)
                        .into(),
                ),
            ],
        });
        recorder
    }

    /// Routes the calling thread's engine events here until the guard drops.
    #[must_use = "events stop reaching the recorder when the guard drops"]
    pub fn install(self: &Arc<Self>) -> uvrip_diag::SinkGuard {
        uvrip_diag::install(Arc::clone(self) as Arc<dyn Sink>)
    }

    /// The log file in use, if it could be opened.
    #[must_use]
    pub fn log_file(&self) -> Option<&Path> {
        let failed = self.state.lock().unwrap().file_failed;
        self.options.log_file.as_deref().filter(|_| !failed)
    }

    /// Remembers the latest progress and logs each change of phase.
    pub fn note_progress(&self, frame: &ProgressFrame) {
        let changed = {
            let mut state = self.state.lock().unwrap();
            let changed = state
                .progress
                .as_ref()
                .is_none_or(|previous| previous.phase != frame.phase);
            state.progress = Some(frame.clone());
            changed
        };
        if changed {
            self.record(&Event {
                level: Level::Debug,
                name: "phase",
                message: format!("Phase: {}", frame.phase),
                fields: vec![
                    ("phase", frame.phase.as_str().into()),
                    ("fraction", frame.fraction.into()),
                    ("bytes_done", frame.bytes_done.unwrap_or(0).into()),
                ],
            });
        }
    }

    /// Takes the `log` frames queued since the last call. Empty unless
    /// [`Options::log_frames`] is set.
    #[must_use]
    pub fn take_frames(&self) -> Vec<Json> {
        let mut state = self.state.lock().unwrap();
        let mut frames = std::mem::take(&mut state.pending_frames);
        if let Some((lba, count, total, retry_lba)) =
            state.position.filter(|_| state.position_pending)
        {
            state.position_pending = false;
            frames.push(json!({
                "v": PROTOCOL_VERSION, "type": "log", "level": "debug",
                "event": "disc_position", "message": "",
                "t_ms": self.started.elapsed().as_millis() as u64,
                "fields": {"lba": lba, "sector_count": count, "disc_sectors": total, "retry_lba": retry_lba},
            }));
        }
        frames
    }

    pub(crate) fn streams_frames(&self) -> bool {
        self.options.log_frames
    }

    /// Builds the `detail` object for an error frame, or `None` when nothing
    /// beyond the engine identity was recorded.
    #[must_use]
    pub fn failure_detail(&self) -> Option<Json> {
        let state = self.state.lock().unwrap();
        if state.recent.len() <= 1 && state.progress.is_none() {
            return None;
        }
        let mut detail = Map::new();
        detail.insert(
            "elapsed_ms".into(),
            json!(self.started.elapsed().as_millis() as u64),
        );
        if let Some(progress) = &state.progress {
            detail.insert("phase".into(), json!(progress.phase));
            detail.insert("fraction".into(), json!(progress.fraction));
            if let Some(bytes) = progress.bytes_done {
                detail.insert("bytes_done".into(), json!(bytes));
            }
            if let Some(bytes) = progress.total_bytes {
                detail.insert("total_bytes".into(), json!(bytes));
            }
        }
        detail.insert("warnings".into(), json!(state.warnings));
        detail.insert("errors".into(), json!(state.errors));
        if let Some(cause) = likely_cause(&state.recent) {
            detail.insert("likely_cause".into(), json!(cause));
        }
        if let Some(path) = self
            .options
            .log_file
            .as_deref()
            .filter(|_| !state.file_failed)
        {
            detail.insert("log_file".into(), json!(path.display().to_string()));
        }
        detail.insert(
            "events".into(),
            Json::Array(
                detail_events(&state.recent)
                    .into_iter()
                    .map(|record| {
                        // Nested events are data, not frames of their own.
                        let mut event = record.to_json();
                        if let Some(object) = event.as_object_mut() {
                            object.remove("v");
                            object.remove("type");
                        }
                        event
                    })
                    .collect(),
            ),
        );
        Some(Json::Object(detail))
    }

    /// Short lines for a person: where it failed, the likely cause, how far the
    /// command got and where the full log is. Empty when nothing useful was seen.
    #[must_use]
    pub fn failure_report(&self) -> Vec<String> {
        let state = self.state.lock().unwrap();
        let mut lines = Vec::new();
        // The most specific error is the first one: later ones wrap it.
        if let Some(first) = state
            .recent
            .iter()
            .find(|record| record.event.level == Level::Error)
        {
            lines.push(format!("where: {}", clip_text(&first.event.message)));
        }
        if let Some(cause) = likely_cause(&state.recent) {
            lines.push(format!("likely: {cause}"));
        }
        if let Some(progress) = &state.progress {
            let mut line = format!(
                "reached: {} at {:.1}% after {}",
                progress.phase,
                progress.fraction * 100.0,
                clock(self.started.elapsed().as_secs())
            );
            if let Some(bytes) = progress.bytes_done {
                let _ = write!(line, ", {} read", size(bytes));
            }
            if state.warnings > 0 {
                let _ = write!(line, ", {} warning(s)", state.warnings);
            }
            lines.push(line);
        }
        for record in state
            .recent
            .iter()
            .filter(|record| record.event.level == Level::Warn)
            .rev()
            .take(2)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            lines.push(format!("warning: {}", clip_text(&record.event.message)));
        }
        if !lines.is_empty() {
            if let Some(path) = self
                .options
                .log_file
                .as_deref()
                .filter(|_| !state.file_failed)
            {
                lines.push(format!("log: {}", path.display()));
            }
        }
        lines
    }
}

impl Sink for Recorder {
    fn optical_read(&self, lba: u64, count: u32, disc_sectors: u64, retry_lba: Option<u64>) {
        if self.options.log_frames && self.options.level == Level::Debug {
            let mut state = self.state.lock().unwrap();
            state.position = Some((lba, count, disc_sectors, retry_lba));
            state.position_pending = true;
        }
    }

    fn optical_retry_ended(&self) {
        let mut state = self.state.lock().unwrap();
        if let Some((_, _, _, retry)) = &mut state.position {
            *retry = None;
            state.position_pending = true;
        }
    }

    fn min_level(&self) -> Level {
        // The report only needs Info and above; Debug is for the file and stderr.
        if self.options.log_file.is_some() || self.options.verbose || self.options.log_frames {
            self.options.level.min(Level::Info)
        } else {
            Level::Info
        }
    }

    fn record(&self, event: &Event) {
        let record = Record {
            t_ms: self.started.elapsed().as_millis() as u64,
            event: event.clone(),
        };
        let wanted = event.level >= self.options.level;
        if wanted && self.options.verbose {
            eprintln!("{}", record.line());
        }
        let mut state = self.state.lock().unwrap();
        match event.level {
            Level::Warn => state.warnings += 1,
            Level::Error => state.errors += 1,
            Level::Debug | Level::Info => {}
        }
        if wanted && (state.file.is_some() || self.options.log_frames) {
            let json = record.to_json();
            if let Some(file) = &mut state.file {
                // One write per line keeps lines whole when several jobs share a file.
                let mut line = json.to_string();
                line.push('\n');
                if file.write_all(line.as_bytes()).is_err() {
                    state.file = None;
                    state.file_failed = true;
                }
            }
            if self.options.log_frames {
                state.pending_frames.push(json);
            }
        }
        if event.level >= Level::Info {
            if state.recent.len() == RECENT_EVENTS {
                // Drop the oldest routine event before any warning or error.
                let routine = state
                    .recent
                    .iter()
                    .position(|record| record.event.level == Level::Info);
                match routine {
                    Some(index) => {
                        state.recent.remove(index);
                    }
                    None => {
                        state.recent.pop_front();
                    }
                }
            }
            state.recent.push_back(record);
        }
    }
}

fn detail_events(recent: &VecDeque<Record>) -> Vec<&Record> {
    let notable = recent
        .iter()
        .filter(|record| record.event.level >= Level::Warn)
        .count()
        .min(DETAIL_EVENTS);
    let mut routine_budget = DETAIL_EVENTS - notable;
    let mut notable_budget = notable;
    let mut picked: Vec<&Record> = recent
        .iter()
        .rev()
        .filter(|record| {
            let budget = if record.event.level >= Level::Warn {
                &mut notable_budget
            } else {
                &mut routine_budget
            };
            let keep = *budget > 0;
            *budget = budget.saturating_sub(1);
            keep
        })
        .collect();
    picked.reverse();
    picked
}

/// Reads the rejected-unit evidence and names what it is consistent with.
///
/// This is an interpretation for the person reading the report. The raw
/// evidence stays in the `unit_rejected` event.
fn likely_cause(recent: &VecDeque<Record>) -> Option<&'static str> {
    let has = |name: &str| recent.iter().any(|record| record.event.name == name);
    let Some(unit) = recent
        .iter()
        .find(|record| record.event.name == "unit_rejected")
    else {
        if has("read_failed") || has("clip_read_failed") {
            return Some(
                "the drive could not read part of the disc; clean the disc or try another drive",
            );
        }
        if has("media_changed") || has("clip_changed") {
            return Some("the disc or source changed during the operation; scan again");
        }
        return None;
    };
    let text = |key: &str| match unit.event.field(key) {
        Some(Value::Str(value)) => value.as_str(),
        _ => "",
    };
    let good_before = ["clip_units_protected", "clip_units_clear"]
        .iter()
        .any(|key| matches!(unit.event.field(key), Some(Value::U64(count)) if *count > 0));
    let cause = match (text("reread"), text("unit_shape")) {
        ("different", _) => {
            "a second read of the same position returned different bytes, so the first \
             read was bad: this points at the drive, its cable or enclosure, or another \
             program using the drive, not at the keys"
        }
        (_, "zero_filled" | "uniform_fill") => {
            "the read returned filler instead of disc data: the drive or the system \
             gave up on this region without reporting an error"
        }
        // Keys are per clip, so a key that opened earlier units is the right key.
        (_, "encrypted") if good_before => {
            "earlier units of this clip opened with the same key, so the key is right \
             and this unit's data is damaged: a defect on the disc, or a drive that \
             misreads this spot"
        }
        (_, "encrypted") => {
            "no available key opens this clip from its first protected unit: the key \
             sources do not contain the key for this part of the disc"
        }
        (_, "no_transport_sync" | "protected_bad_header") => {
            "the bytes at this position are not disc content: this is what a drive \
             returns when it stops giving plain sector data partway through a disc, \
             so check whether the drive was reset or used by another program during \
             the rip"
        }
        (_, "partial_sync") => {
            "part of this unit is intact and part is not, which fits a damaged or \
             dirty spot on the disc"
        }
        _ => return None,
    };
    Some(cause)
}

fn clip_text(text: &str) -> String {
    if text.len() <= REPORT_LINE_BYTES {
        return text.to_owned();
    }
    let mut end = REPORT_LINE_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

pub(crate) fn clock(seconds: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

pub(crate) fn size(bytes: u64) -> String {
    let mut value = bytes as f64;
    for unit in ["B", "KiB", "MiB", "GiB"] {
        if value < 1024.0 {
            return format!("{value:.1} {unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.1} TiB")
}

#[cfg(test)]
mod tests {
    use super::*;
    use uvrip_diag::event;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    fn rejected(recorder: &Arc<Recorder>, shape: &'static str, reread: &'static str) {
        rejected_after(recorder, shape, reread, 0);
    }

    fn rejected_after(
        recorder: &Arc<Recorder>,
        shape: &'static str,
        reread: &'static str,
        good_units: u64,
    ) {
        let _guard = recorder.install();
        event!(
            Level::Warn,
            "read_retry",
            "The drive reported a data error at byte 65536; retry 1 of 3",
            attempt = 1_u32
        );
        event!(
            Level::Error,
            "unit_rejected",
            "F:\\BDMV\\STREAM\\00800.m2ts failed at byte 6144 of 12288",
            code = "invalid_stream",
            unit_shape = shape,
            reread = reread,
            clip_offset = 6144_u64,
            clip_units_protected = good_units,
        );
        event!(Level::Error, "rip_failed", "Rip failed [invalid_stream]");
    }

    #[test]
    fn diagnostic_flags_are_removed_wherever_they_appear() {
        let (options, rest) = Options::split_args_over(
            Options::default(),
            &args(&[
                "--verbose",
                "rip",
                "--log-file=run.jsonl",
                "--json",
                "--log-level",
                "warn",
                "--device",
                "F:",
                "--log-frames",
            ]),
        )
        .unwrap();
        assert_eq!(rest, args(&["rip", "--json", "--device", "F:"]));
        assert_eq!(options.log_file, Some(PathBuf::from("run.jsonl")));
        assert_eq!(options.level, Level::Warn);
        assert!(options.verbose && options.log_frames);

        let error =
            Options::split_args_over(Options::default(), &args(&["rip", "--log-level", "loud"]))
                .unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(
            Options::split_args_over(Options::default(), &args(&["rip", "--log-file"])).is_err()
        );
    }

    #[test]
    fn environment_names_a_file_or_a_folder_and_off_disables_logging() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            Options::from_lookup(move |name| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            })
        };
        assert_eq!(env(&[]), Options::default());
        assert_eq!(
            env(&[("UVRIP_LOG_FILE", "a.jsonl"), ("UVRIP_LOG_DIR", "logs")]).log_file,
            Some(PathBuf::from("a.jsonl"))
        );
        let in_dir = env(&[("UVRIP_LOG_DIR", "logs"), ("UVRIP_LOG_LEVEL", "INFO")]);
        let file = in_dir.log_file.unwrap();
        assert_eq!(file.parent(), Some(Path::new("logs")));
        assert_eq!(file.extension().unwrap(), "jsonl");
        assert_eq!(in_dir.level, Level::Info);
        assert_eq!(env(&[("UVRIP_LOG_DIR", "off")]).log_file, None);
        assert!(env(&[("UVRIP_VERBOSE", "1")]).verbose);
    }

    #[cfg(unix)]
    #[test]
    fn from_lookup_os_preserves_non_utf8_log_file_and_log_dir_paths() {
        use std::os::unix::ffi::OsStringExt;

        let raw_file = OsString::from_vec(b"/tmp/uvrip-\xff-log.jsonl".to_vec());
        let opts_file =
            Options::from_lookup_os(|name| (name == "UVRIP_LOG_FILE").then(|| raw_file.clone()));
        assert_eq!(opts_file.log_file, Some(PathBuf::from(&raw_file)));

        let raw_dir = OsString::from_vec(b"/tmp/uvrip-dir-\xfe".to_vec());
        let opts_dir =
            Options::from_lookup_os(|name| (name == "UVRIP_LOG_DIR").then(|| raw_dir.clone()));
        let generated = opts_dir.log_file.expect("non-UTF-8 log dir should resolve");
        assert_eq!(generated.parent(), Some(Path::new(&raw_dir)));
    }

    #[test]
    fn failure_detail_carries_the_evidence_the_cause_and_the_progress() {
        let recorder = Recorder::new(Options::default(), "rip");
        assert_eq!(recorder.failure_detail(), None);
        assert_eq!(recorder.failure_report(), Vec::<String>::new());

        recorder.note_progress(
            &ProgressFrame::new(0.52, "Reading, decrypting & muxing").with_transfer_stats(
                Some(40 << 30),
                Some(77 << 30),
                None,
                None,
            ),
        );
        rejected(&recorder, "no_transport_sync", "identical");

        let detail = recorder.failure_detail().unwrap();
        assert_eq!(detail["phase"], "Reading, decrypting & muxing");
        assert_eq!(detail["bytes_done"], 40_u64 << 30);
        assert_eq!(
            (&detail["warnings"], &detail["errors"]),
            (&json!(1), &json!(2))
        );
        assert!(detail["likely_cause"]
            .as_str()
            .unwrap()
            .contains("not disc content"));
        let events = detail["events"].as_array().unwrap();
        let unit = events
            .iter()
            .find(|event| event["event"] == "unit_rejected")
            .unwrap();
        assert_eq!(unit["level"], "error");
        assert_eq!(unit["fields"]["clip_offset"], 6144);
        assert!(unit.get("v").is_none() && unit.get("type").is_none());
        assert!(detail.get("log_file").is_none());

        let report = recorder.failure_report();
        assert!(report[0].starts_with("where: F:\\BDMV\\STREAM\\00800.m2ts failed at byte 6144"));
        assert!(report[1].starts_with("likely: "));
        assert!(report[2].contains("52.0%") && report[2].contains("40.0 GiB read"));
        assert!(report[3].starts_with("warning: The drive reported a data error"));
        // A host keeps about 2 KiB of stderr, and the report has to survive that.
        assert!(report.join("\n").len() < 1800);
    }

    #[test]
    fn the_cause_follows_the_second_read_before_the_shape() {
        let cause = |shape, reread| {
            let recorder = Recorder::new(Options::default(), "rip");
            rejected(&recorder, shape, reread);
            recorder.failure_detail().unwrap()["likely_cause"]
                .as_str()
                .map(str::to_owned)
        };
        assert!(cause("no_transport_sync", "different")
            .unwrap()
            .contains("different bytes"));
        assert!(cause("zero_filled", "identical")
            .unwrap()
            .contains("filler"));
        assert!(cause("partial_sync", "failed").unwrap().contains("damaged"));
        assert!(cause("encrypted", "identical")
            .unwrap()
            .contains("no available key"));
        // Intact framing with invalid_stream has no single explanation.
        assert_eq!(cause("framed", "identical"), None);

        // A key that opened earlier units of the clip is not the problem.
        let recorder = Recorder::new(Options::default(), "rip");
        rejected_after(&recorder, "encrypted", "identical", 9000);
        let detail = recorder.failure_detail().unwrap();
        assert!(detail["likely_cause"]
            .as_str()
            .unwrap()
            .contains("the key is right"));
    }

    #[test]
    fn warnings_and_errors_outlive_routine_events_in_a_long_run() {
        let recorder = Recorder::new(Options::default(), "rip");
        let _guard = recorder.install();
        event!(Level::Warn, "slow_read", "early warning");
        for index in 0..500_u32 {
            event!(Level::Info, "clip_finished", "routine", index = index);
        }
        event!(Level::Error, "rip_failed", "the end");
        let detail = recorder.failure_detail().unwrap();
        let names: Vec<_> = detail["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["event"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(names.len(), DETAIL_EVENTS);
        assert_eq!(names[0], "slow_read");
        assert_eq!(names.last().unwrap(), "rip_failed");
        assert_eq!(detail["events"][DETAIL_EVENTS - 2]["fields"]["index"], 499);
    }

    #[test]
    fn the_log_file_gets_every_level_and_log_frames_are_opt_in() {
        let dir = std::env::temp_dir().join(format!("uvrip-diag-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("run.jsonl");
        let recorder = Recorder::new(
            Options {
                log_file: Some(path.clone()),
                log_frames: true,
                ..Options::default()
            },
            "rip",
        );
        {
            let _guard = recorder.install();
            event!(Level::Debug, "detail", "debug line", sector = 3_u64);
            event!(Level::Error, "rip_failed", "error line");
        }
        assert_eq!(recorder.log_file(), Some(path.as_path()));
        let lines: Vec<Json> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let names: Vec<_> = lines.iter().map(|line| line["event"].clone()).collect();
        assert_eq!(names, ["engine_started", "detail", "rip_failed"]);
        assert_eq!(lines[1]["fields"]["sector"], 3);
        assert_eq!(recorder.take_frames().len(), 3);
        assert_eq!(recorder.take_frames(), Vec::<String>::new());
        assert!(recorder
            .failure_report()
            .last()
            .unwrap()
            .starts_with("log: "));

        let quiet = Recorder::new(Options::default(), "rip");
        {
            let _guard = quiet.install();
            event!(Level::Error, "rip_failed", "error line");
        }
        assert_eq!(quiet.take_frames(), Vec::<String>::new());
        let _ = fs::remove_dir_all(&dir);
    }
}
