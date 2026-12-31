//! Pure-stdlib CLI argument parser for the UVRIP command-line interface.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr;

use uvrip_domain::{parse_languages_csv, AudioMode, SubtitleMode};
use uvrip_transport::{ReadCommand, ReadProfile};

use crate::protocol::EngineError;

/// Parsed CLI command and validated options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    KeyOperation(crate::key_commands::Options),
    DriveInitialization(crate::drive_commands::Options),
    CaptureDrive {
        device: String,
        pioneer_fingerprint: bool,
        output: Option<PathBuf>,
    },
    Help,
    CommandHelp(&'static str),
    Version,
    Drives {
        json: bool,
    },
    Scan {
        json: bool,
        device: String,
        mock_titles: Option<u32>,
        cancel_on_stdin_eof: bool,
    },
    Rip {
        json: bool,
        device: String,
        title: u32,
        output: PathBuf,
        keydb: Option<PathBuf>,
        playlist: Option<String>,
        expected_selection: Option<String>,
        audio: AudioMode,
        subtitles: SubtitleMode,
        languages: String,
        audio_pids: Option<BTreeSet<u16>>,
        subtitle_pids: Option<BTreeSet<u16>>,
        read_profile: Option<ReadProfile>,
        cancel_on_stdin_eof: bool,
    },
    Compatibility {
        json: bool,
        device: String,
    },
    Eject {
        json: bool,
        device: String,
    },
    VerifyMkv {
        json: bool,
        path: PathBuf,
    },
}

impl Command {
    /// Returns true when the command requested stdin-EOF cancellation watching.
    #[must_use]
    pub const fn cancel_on_stdin_eof(&self) -> bool {
        match self {
            Self::Scan {
                cancel_on_stdin_eof,
                ..
            }
            | Self::Rip {
                cancel_on_stdin_eof,
                ..
            } => *cancel_on_stdin_eof,
            Self::CaptureDrive { .. }
            | Self::Help
            | Self::CommandHelp(_)
            | Self::Version
            | Self::Drives { .. }
            | Self::Compatibility { .. }
            | Self::Eject { .. }
            | Self::VerifyMkv { .. } => false,
            Self::KeyOperation(options) => options.cancel_on_stdin_eof,
            Self::DriveInitialization(options) => options.cancel_on_stdin_eof,
        }
    }

    /// Short name of the subcommand, for logs.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::KeyOperation(_) => "keys",
            Self::DriveInitialization(_) => "drive-init",
            Self::CaptureDrive { .. } => "capture-drive",
            Self::Help | Self::CommandHelp(_) => "help",
            Self::Version => "version",
            Self::Drives { .. } => "drives",
            Self::Scan { .. } => "scan",
            Self::Rip { .. } => "rip",
            Self::Compatibility { .. } => "compatibility",
            Self::Eject { .. } => "eject",
            Self::VerifyMkv { .. } => "verify-mkv",
        }
    }

    /// Returns true when the command emits framed NDJSON on stdout.
    #[must_use]
    pub const fn is_ndjson(&self) -> bool {
        match self {
            Self::KeyOperation(options) => options.json,
            Self::DriveInitialization(options) => options.json,
            _ => matches!(self, Self::Scan { .. } | Self::Rip { .. }),
        }
    }
}

/// Plain-text overview printed by `uvrip --help`.
pub const USAGE: &str = crate::help::USAGE;

fn take_value<'a>(
    flag: &str,
    inline: Option<&'a str>,
    iter: &mut std::slice::Iter<'a, String>,
) -> Result<&'a str, EngineError> {
    if let Some(val) = inline {
        return Ok(val);
    }
    iter.next()
        .map(String::as_str)
        .ok_or_else(|| EngineError::InvalidArguments(format!("missing value for {flag}")))
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (arg, None),
    }
}

fn require_nonempty_device(
    device: Option<String>,
    subcommand: &str,
) -> Result<String, EngineError> {
    let value = device.ok_or_else(|| {
        EngineError::InvalidArguments(format!("missing required --device for {subcommand}"))
    })?;
    if value.trim().is_empty() {
        return Err(EngineError::InvalidArguments(format!(
            "--device must not be empty for {subcommand}"
        )));
    }
    Ok(value)
}

/// Parses CLI arguments (excluding `argv[0]`) into a validated `Command`.
pub fn parse_args(args: &[String]) -> Result<Command, EngineError> {
    let Some((first, rest)) = args.split_first() else {
        return Err(EngineError::InvalidArguments(
            "missing subcommand (run uvrip --help for the list)".to_string(),
        ));
    };

    let help_flag = |arg: &String| matches!(arg.as_str(), "-h" | "--help");
    let topic = match (first.as_str(), rest) {
        ("-h" | "--help", _) | ("help", []) => return Ok(Command::Help),
        ("help", [name]) if help_flag(name) || name == "help" => return Ok(Command::Help),
        ("help", [name]) => Some(name),
        ("help", _) => {
            return Err(EngineError::InvalidArguments(
                "use uvrip help <command> for one command at a time".to_string(),
            ));
        }
        (_, [flag]) if help_flag(flag) => Some(first),
        _ => None,
    };
    if let Some(name) = topic {
        return crate::help::command_name(name)
            .map(Command::CommandHelp)
            .ok_or_else(|| unknown_command(name));
    }

    match first.as_str() {
        "-V" | "--version" => Ok(Command::Version),
        "drives" => parse_drives(rest),
        "scan" => parse_scan(rest),
        "rip" => parse_rip(rest),
        "compatibility" => parse_device_command(rest, "compatibility", |json, device| {
            Command::Compatibility { json, device }
        }),
        "eject" => parse_device_command(rest, "eject", |json, device| Command::Eject {
            json,
            device,
        }),
        "verify-mkv" => parse_verify_mkv(rest),
        "check-keys" => crate::key_commands::parse(rest, false).map(Command::KeyOperation),
        "decrypt-clip" => crate::key_commands::parse(rest, true).map(Command::KeyOperation),
        "capture-drive" => parse_capture(rest),
        "check-drive-init" => {
            crate::drive_commands::parse(rest, false).map(Command::DriveInitialization)
        }
        "init-drive" => crate::drive_commands::parse(rest, true).map(Command::DriveInitialization),
        unknown => Err(unknown_command(unknown)),
    }
}

fn unknown_command(name: &str) -> EngineError {
    EngineError::InvalidArguments(format!(
        "unknown subcommand '{name}' (run uvrip --help for the list)"
    ))
}

fn parse_drives(args: &[String]) -> Result<Command, EngineError> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" => return Ok(Command::CommandHelp("drives")),
            unknown => {
                return Err(EngineError::InvalidArguments(format!(
                    "unexpected argument '{unknown}' for drives"
                )));
            }
        }
    }
    Ok(Command::Drives { json })
}

fn parse_scan(args: &[String]) -> Result<Command, EngineError> {
    let mut json = false;
    let mut device: Option<String> = None;
    let mut mock_titles: Option<u32> = None;
    let mut cancel_on_stdin_eof = false;

    let mut iter = args.iter();
    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "--json" if inline.is_none() => json = true,
            "--cancel-on-stdin-eof" if inline.is_none() => cancel_on_stdin_eof = true,
            "-h" | "--help" if inline.is_none() => return Ok(Command::CommandHelp("scan")),
            "--device" => {
                device = Some(take_value(flag, inline, &mut iter)?.to_string());
            }
            "--mock-titles" => {
                let raw_count = take_value(flag, inline, &mut iter)?;
                let parsed = raw_count.parse::<u32>().map_err(|_| {
                    EngineError::InvalidArguments(format!(
                        "invalid --mock-titles value '{raw_count}' (expected non-negative integer)"
                    ))
                })?;
                mock_titles = Some(parsed);
            }
            _ => {
                return Err(EngineError::InvalidArguments(format!(
                    "unexpected argument '{raw}' for scan"
                )));
            }
        }
    }

    let device = require_nonempty_device(device, "scan")?;
    Ok(Command::Scan {
        json,
        device,
        mock_titles,
        cancel_on_stdin_eof,
    })
}

fn parse_rip(args: &[String]) -> Result<Command, EngineError> {
    let mut json = false;
    let mut device: Option<String> = None;
    let mut title: Option<u32> = None;
    let mut output: Option<PathBuf> = None;
    let mut keydb = None;
    let mut playlist = None;
    let mut expected_selection = None;
    let mut audio = AudioMode::All;
    let mut subtitles = SubtitleMode::All;
    let mut languages = "eng".to_string();
    let mut audio_pids = None;
    let mut subtitle_pids = None;
    let mut read_profile_flags = ReadProfileFlags::default();
    let mut cancel_on_stdin_eof = false;

    let mut iter = args.iter();
    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "--json" if inline.is_none() => json = true,
            "--cancel-on-stdin-eof" if inline.is_none() => cancel_on_stdin_eof = true,
            "-h" | "--help" if inline.is_none() => return Ok(Command::CommandHelp("rip")),
            "--device" => device = Some(take_value(flag, inline, &mut iter)?.to_string()),
            "--title" => title = Some(parse_title_index(take_value(flag, inline, &mut iter)?)?),
            "--output" => {
                output = Some(parse_output_dir(take_value(flag, inline, &mut iter)?)?);
            }
            "--audio" => {
                let raw_mode = take_value(flag, inline, &mut iter)?;
                audio = AudioMode::from_str(raw_mode)
                    .map_err(|err| EngineError::InvalidArguments(err.to_string()))?;
            }
            "--keydb" => {
                let value = take_value(flag, inline, &mut iter)?;
                keydb = Some(parse_keydb_path(value, keydb.is_some())?);
            }
            "--playlist" => {
                let value = take_value(flag, inline, &mut iter)?;
                playlist = Some(parse_playlist(value, playlist.is_some())?);
            }
            "--expected-selection" => {
                let value = take_value(flag, inline, &mut iter)?;
                expected_selection =
                    Some(parse_selection_digest(value, expected_selection.is_some())?);
            }
            "--subtitles" => {
                let raw_mode = take_value(flag, inline, &mut iter)?;
                subtitles = SubtitleMode::from_str(raw_mode)
                    .map_err(|err| EngineError::InvalidArguments(err.to_string()))?;
            }
            "--languages" => languages = parse_languages(take_value(flag, inline, &mut iter)?)?,
            "--audio-pids" | "--subtitle-pids" => {
                let slot = if flag == "--audio-pids" {
                    &mut audio_pids
                } else {
                    &mut subtitle_pids
                };
                let value = take_value(flag, inline, &mut iter)?;
                *slot = Some(parse_pid_list(flag, value, slot.is_some())?);
            }
            "--read-profile" | "--read-command" | "--read-chunk-sectors" => {
                read_profile_flags.parse_flag(flag, take_value(flag, inline, &mut iter)?)?;
            }
            _ => {
                return Err(EngineError::InvalidArguments(format!(
                    "unexpected argument '{raw}' for rip"
                )));
            }
        }
    }

    let device = require_nonempty_device(device, "rip")?;
    let title = title.ok_or_else(|| {
        EngineError::InvalidArguments("missing required --title for rip".to_string())
    })?;
    let output = output.ok_or_else(|| {
        EngineError::InvalidArguments("missing required --output for rip".to_string())
    })?;
    if playlist.is_some() && expected_selection.is_none() {
        return Err(EngineError::InvalidArguments(
            "--playlist requires --expected-selection from the same scan".to_owned(),
        ));
    }
    let read_profile = read_profile_flags.resolve()?;

    Ok(Command::Rip {
        json,
        device,
        title,
        output,
        keydb,
        playlist,
        expected_selection,
        audio,
        subtitles,
        languages,
        audio_pids,
        subtitle_pids,
        read_profile,
        cancel_on_stdin_eof,
    })
}

#[derive(Default)]
struct ReadProfileFlags {
    spec: Option<String>,
    command: Option<ReadCommand>,
    chunk_sectors: Option<u32>,
}

impl ReadProfileFlags {
    fn parse_flag(&mut self, flag: &str, value: &str) -> Result<(), EngineError> {
        match flag {
            "--read-profile" => {
                if self.spec.is_some() || value.trim().is_empty() {
                    return Err(EngineError::InvalidArguments(
                        "provide at most one nonempty --read-profile value".to_string(),
                    ));
                }
                self.spec = Some(value.to_string());
            }
            "--read-command" => {
                if self.command.is_some() {
                    return Err(EngineError::InvalidArguments(
                        "provide --read-command at most once".to_string(),
                    ));
                }
                self.command = Some(ReadCommand::from_str(value).map_err(|err| {
                    EngineError::InvalidArguments(format!("invalid --read-command: {err}"))
                })?);
            }
            "--read-chunk-sectors" => {
                self.chunk_sectors = Some(parse_read_chunk_sectors(
                    value,
                    self.chunk_sectors.is_some(),
                )?);
            }
            _ => unreachable!("unexpected read profile flag {flag}"),
        }
        Ok(())
    }

    fn resolve(self) -> Result<Option<ReadProfile>, EngineError> {
        if let Some(spec) = self.spec {
            if self.command.is_some() || self.chunk_sectors.is_some() {
                return Err(EngineError::InvalidArguments(
                    "--read-profile cannot be combined with --read-command or --read-chunk-sectors"
                        .to_string(),
                ));
            }
            return ReadProfile::from_spec(&spec).map(Some).map_err(|err| {
                EngineError::InvalidArguments(format!("invalid --read-profile '{spec}': {err}"))
            });
        }
        if self.command.is_some() || self.chunk_sectors.is_some() {
            let defaults = ReadProfile::default();
            return ReadProfile::new(
                self.command.unwrap_or(defaults.command),
                self.chunk_sectors.unwrap_or(defaults.chunk_sectors()),
            )
            .map(Some)
            .map_err(|err| EngineError::InvalidArguments(err.to_string()));
        }
        Ok(None)
    }
}

fn parse_read_chunk_sectors(value: &str, repeated: bool) -> Result<u32, EngineError> {
    if repeated {
        return Err(EngineError::InvalidArguments(
            "provide --read-chunk-sectors at most once".to_string(),
        ));
    }
    let parsed = value.parse::<u32>().map_err(|_| {
        EngineError::InvalidArguments(format!(
            "invalid --read-chunk-sectors value '{value}' (expected integer in {}..={})",
            ReadProfile::MIN_CHUNK_SECTORS,
            ReadProfile::MAX_CHUNK_SECTORS
        ))
    })?;
    if !(ReadProfile::MIN_CHUNK_SECTORS..=ReadProfile::MAX_CHUNK_SECTORS).contains(&parsed) {
        return Err(EngineError::InvalidArguments(format!(
            "invalid --read-chunk-sectors value '{parsed}' (expected integer in {}..={})",
            ReadProfile::MIN_CHUNK_SECTORS,
            ReadProfile::MAX_CHUNK_SECTORS
        )));
    }
    Ok(parsed)
}

fn parse_output_dir(value: &str) -> Result<PathBuf, EngineError> {
    if value.trim().is_empty() {
        return Err(EngineError::InvalidArguments(
            "--output must not be empty for rip".to_owned(),
        ));
    }
    Ok(PathBuf::from(value))
}

fn parse_keydb_path(value: &str, repeated: bool) -> Result<PathBuf, EngineError> {
    if repeated || value.trim().is_empty() {
        return Err(EngineError::InvalidArguments(
            "provide exactly one nonempty --keydb path".to_owned(),
        ));
    }
    Ok(PathBuf::from(value))
}

pub(crate) fn is_playlist_name(value: &str) -> bool {
    value
        .strip_suffix(".mpls")
        .is_some_and(|id| id.len() == 5 && id.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_playlist(value: &str, repeated: bool) -> Result<String, EngineError> {
    if repeated || !is_playlist_name(value) {
        return Err(EngineError::InvalidArguments(
            "provide exactly one --playlist filename from scan, such as 00800.mpls".to_owned(),
        ));
    }
    Ok(value.to_owned())
}

fn parse_title_index(raw_idx: &str) -> Result<u32, EngineError> {
    raw_idx.parse::<u32>().map_err(|_| {
        EngineError::InvalidArguments(format!(
            "invalid --title value '{raw_idx}' (expected non-negative integer)"
        ))
    })
}

fn parse_languages(raw_langs: &str) -> Result<String, EngineError> {
    if parse_languages_csv(raw_langs).is_empty() {
        return Err(EngineError::InvalidArguments(format!(
            "invalid --languages value '{raw_langs}' (expected comma-separated language codes)"
        )));
    }
    Ok(raw_langs.to_string())
}

fn parse_pid_list(flag: &str, value: &str, repeated: bool) -> Result<BTreeSet<u16>, EngineError> {
    let invalid = || {
        EngineError::InvalidArguments(format!(
            "provide {flag} once as comma-separated stream PIDs from scan (got '{value}')"
        ))
    };
    if repeated {
        return Err(invalid());
    }
    let pids = value
        .split(',')
        .map(|raw| raw.trim().parse::<u16>().map_err(|_| invalid()))
        .collect::<Result<BTreeSet<_>, _>>()?;
    Ok(pids)
}

fn parse_selection_digest(value: &str, repeated: bool) -> Result<String, EngineError> {
    if repeated || value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(EngineError::InvalidArguments(
            "provide exactly one SHA-256 digest for --expected-selection".to_string(),
        ));
    }
    Ok(value.to_ascii_lowercase())
}

fn parse_capture(args: &[String]) -> Result<Command, EngineError> {
    let mut device = None;
    let mut output = None;
    let mut pioneer_fingerprint = false;
    let mut iter = args.iter();
    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "-h" | "--help" if inline.is_none() => {
                return Ok(Command::CommandHelp("capture-drive"))
            }
            "--pioneer-fingerprint" if inline.is_none() && !pioneer_fingerprint => {
                pioneer_fingerprint = true;
            }
            "--device" | "--output" => {
                let value = take_value(flag, inline, &mut iter)?;
                let target = if flag == "--device" {
                    &mut device
                } else {
                    &mut output
                };
                if value.trim().is_empty()
                    || value.starts_with('-')
                    || target.replace(value.to_owned()).is_some()
                {
                    return Err(EngineError::InvalidArguments(format!(
                        "invalid or duplicate {flag}"
                    )));
                }
            }
            _ => {
                return Err(EngineError::InvalidArguments(format!(
                    "unexpected argument '{raw}' for capture-drive"
                )))
            }
        }
    }
    Ok(Command::CaptureDrive {
        device: require_nonempty_device(device, "capture-drive")?,
        output: output.map(PathBuf::from),
        pioneer_fingerprint,
    })
}

fn parse_device_command(
    args: &[String],
    subcommand: &'static str,
    build: fn(bool, String) -> Command,
) -> Result<Command, EngineError> {
    let mut json = false;
    let mut device: Option<String> = None;

    let mut iter = args.iter();
    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "--json" if inline.is_none() => json = true,
            "-h" | "--help" if inline.is_none() => return Ok(Command::CommandHelp(subcommand)),
            "--device" => {
                device = Some(take_value(flag, inline, &mut iter)?.to_string());
            }
            _ => {
                return Err(EngineError::InvalidArguments(format!(
                    "unexpected argument '{raw}' for {subcommand}"
                )));
            }
        }
    }

    let device = require_nonempty_device(device, subcommand)?;
    Ok(build(json, device))
}

fn parse_verify_mkv(args: &[String]) -> Result<Command, EngineError> {
    let mut json = false;
    let mut path: Option<PathBuf> = None;

    for raw in args {
        match raw.as_str() {
            "--json" => json = true,
            "-h" | "--help" => return Ok(Command::CommandHelp("verify-mkv")),
            arg if arg.starts_with('-') => {
                return Err(EngineError::InvalidArguments(format!(
                    "unexpected argument '{arg}' for verify-mkv"
                )));
            }
            arg => {
                if path.is_some() {
                    return Err(EngineError::InvalidArguments(format!(
                        "unexpected extra path '{arg}' for verify-mkv"
                    )));
                }
                if arg.trim().is_empty() {
                    return Err(EngineError::InvalidArguments(
                        "path must not be empty for verify-mkv".to_string(),
                    ));
                }
                path = Some(PathBuf::from(arg));
            }
        }
    }

    let path = path.ok_or_else(|| {
        EngineError::InvalidArguments("missing required <path> for verify-mkv".to_string())
    })?;
    Ok(Command::VerifyMkv { json, path })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rip(extra: &[&str]) -> Result<Command, EngineError> {
        let args = [
            "rip", "--device", "/disc", "--title", "3", "--output", "./rips",
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .map(String::from)
        .collect::<Vec<_>>();
        parse_args(&args)
    }

    #[test]
    fn playlist_and_selection_can_appear_in_either_order() {
        let digest = "AB".repeat(32);
        let command = rip(&["--playlist", "00800.mpls", "--expected-selection", &digest]).unwrap();
        let inline = format!("--expected-selection={digest}");
        assert_eq!(command, rip(&[&inline, "--playlist=00800.mpls"]).unwrap());
        let Command::Rip {
            playlist,
            expected_selection,
            ..
        } = command
        else {
            panic!("expected a rip");
        };
        assert_eq!(playlist.as_deref(), Some("00800.mpls"));
        assert_eq!(expected_selection, Some(digest.to_ascii_lowercase()));
        assert!(matches!(
            rip(&[&inline]),
            Ok(Command::Rip { playlist: None, .. })
        ));
    }

    #[test]
    fn rip_requires_one_canonical_playlist_filename_and_a_selection_id() {
        let digest = "a".repeat(64);
        for invalid in [
            "",
            "800.mpls",
            "000800.mpls",
            "00800.MPLS",
            "00800.m2ts",
            "00800.mpls ",
            "０0800.mpls",
            "a0800.mpls",
            "../00800.mpls",
            r"dir\00800.mpls",
        ] {
            let err = rip(&["--expected-selection", &digest, "--playlist", invalid]).unwrap_err();
            assert!(err.to_string().contains("--playlist"), "{invalid:?}");
        }
        let duplicate = rip(&[
            "--playlist=00000.mpls",
            "--expected-selection",
            &digest,
            "--playlist=99999.mpls",
        ])
        .unwrap_err();
        assert!(duplicate.to_string().contains("--playlist"));
        let missing = rip(&["--playlist=00800.mpls"]).unwrap_err();
        assert!(missing.to_string().contains("--expected-selection"));
        let scan = ["scan", "--device", "/disc", "--playlist=00800.mpls"];
        assert!(parse_args(&scan.map(String::from)).is_err());
    }
}
