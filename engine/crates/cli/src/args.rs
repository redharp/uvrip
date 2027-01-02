//! Pure-stdlib CLI argument parser for the UVRIP command-line interface.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr;

use uvrip_audio_dsp::dsd::{DsdCutoffKhz, DsdPcmRate};
use uvrip_domain::{parse_languages_csv, AudioMode, AudioOutputFormat, SubtitleMode, VideoMode};
use uvrip_sacd::SacdAreaSlot;
use uvrip_transport::{ReadCommand, ReadProfile};

use crate::protocol::{DsdGainChoice, EngineError};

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
        allow_non_lan: bool,
        cancel_on_stdin_eof: bool,
    },
    Rip {
        json: bool,
        device: String,
        title: u32,
        output: PathBuf,
        keydb: Option<PathBuf>,
        cppm_keys: Option<PathBuf>,
        playlist: Option<String>,
        expected_selection: Option<String>,
        audio: AudioMode,
        subtitles: SubtitleMode,
        languages: String,
        audio_pids: Option<BTreeSet<u16>>,
        subtitle_pids: Option<BTreeSet<u16>>,
        read_profile: Option<ReadProfile>,
        video: VideoMode,
        audio_format: Option<AudioOutputFormat>,
        split_chapters: bool,
        album_title: Option<String>,
        artist: Option<String>,
        sacd_area: Option<SacdAreaSlot>,
        pcm_rate: DsdPcmRate,
        dsd_cutoff: DsdCutoffKhz,
        dsd_gain: DsdGainChoice,
        allow_non_lan: bool,
        read_offset: i32,
        secure: bool,
        use_c2: bool,
        deemphasize: bool,
        decode_hdcd: bool,
        write_cue: Option<bool>,
        cancel_on_stdin_eof: bool,
    },
    Compatibility {
        json: bool,
        device: String,
        allow_non_lan: bool,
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
        "compatibility" => parse_compatibility(rest),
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
    let mut allow_non_lan = false;
    let mut cancel_on_stdin_eof = false;

    let mut iter = args.iter();
    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "--json" if inline.is_none() => json = true,
            "--allow-non-lan" if inline.is_none() => allow_non_lan = true,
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
        allow_non_lan,
        cancel_on_stdin_eof,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_rip(args: &[String]) -> Result<Command, EngineError> {
    let mut json = false;
    let mut device = None;
    let mut title = None;
    let mut output = None;
    let mut keydb = None;
    let mut cppm_keys = None;
    let mut playlist = None;
    let mut expected_selection = None;
    let mut audio = AudioMode::All;
    let mut subtitles = SubtitleMode::All;
    let mut languages = "eng".to_string();
    let mut audio_pids = None;
    let mut subtitle_pids = None;
    let mut read_profile_flags = ReadProfileFlags::default();
    let mut audio_rip_flags = AudioRipFlags::default();
    let mut sacd_flags = SacdRipFlags::default();
    let mut cdda_flags = CddaRipFlags::default();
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
            "--output" => output = Some(parse_output_dir(take_value(flag, inline, &mut iter)?)?),
            "--audio" => {
                audio = AudioMode::from_str(take_value(flag, inline, &mut iter)?)
                    .map_err(|err| EngineError::InvalidArguments(err.to_string()))?;
            }
            "--keydb" => {
                keydb = Some(parse_keydb_path(
                    take_value(flag, inline, &mut iter)?,
                    keydb.is_some(),
                )?);
            }
            "--cppm-keys" => {
                cppm_keys = Some(parse_cppm_keys_path(
                    take_value(flag, inline, &mut iter)?,
                    cppm_keys.is_some(),
                )?);
            }
            "--playlist" => {
                playlist = Some(parse_playlist(
                    take_value(flag, inline, &mut iter)?,
                    playlist.is_some(),
                )?);
            }
            "--expected-selection" => {
                expected_selection = Some(parse_selection_digest(
                    take_value(flag, inline, &mut iter)?,
                    expected_selection.is_some(),
                )?);
            }
            "--subtitles" => {
                subtitles = SubtitleMode::from_str(take_value(flag, inline, &mut iter)?)
                    .map_err(|err| EngineError::InvalidArguments(err.to_string()))?;
            }
            "--languages" => languages = parse_languages(take_value(flag, inline, &mut iter)?)?,
            "--audio-pids" | "--subtitle-pids" => {
                let slot = if flag == "--audio-pids" {
                    &mut audio_pids
                } else {
                    &mut subtitle_pids
                };
                *slot = Some(parse_pid_list(
                    flag,
                    take_value(flag, inline, &mut iter)?,
                    slot.is_some(),
                )?);
            }
            "--read-profile" | "--read-command" | "--read-chunk-sectors" => {
                read_profile_flags.parse_flag(flag, take_value(flag, inline, &mut iter)?)?;
            }
            "--audio-only" if inline.is_none() => audio_rip_flags.audio_only = true,
            "--split-chapters" if inline.is_none() => audio_rip_flags.split_chapters = true,
            "--allow-non-lan" if inline.is_none() => sacd_flags.allow_non_lan = true,
            "--video" | "--audio-format" | "--album" | "--artist" => {
                audio_rip_flags.parse_value_flag(flag, take_value(flag, inline, &mut iter)?)?;
            }
            "--sacd-area" | "--pcm-rate" | "--dsd-cutoff" | "--dsd-gain" => {
                sacd_flags.parse_value_flag(flag, take_value(flag, inline, &mut iter)?)?;
            }
            "--read-offset" => {
                cdda_flags.parse_read_offset(take_value(flag, inline, &mut iter)?)?;
            }
            "--secure" if inline.is_none() => cdda_flags.secure = true,
            "--c2" if inline.is_none() => cdda_flags.use_c2 = true,
            "--deemphasize" if inline.is_none() => cdda_flags.deemphasize = true,
            "--decode-hdcd" if inline.is_none() => cdda_flags.decode_hdcd = true,
            "--cue" => cdda_flags.parse_cue(inline)?,
            "--no-cue" if inline.is_none() => cdda_flags.parse_cue(Some("false"))?,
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
    let (video, audio_format, split_chapters, album_title, artist) = audio_rip_flags.resolve()?;
    let read_profile = read_profile_flags.resolve()?;
    let (sacd_area, pcm_rate, dsd_cutoff, dsd_gain, allow_non_lan) = sacd_flags.resolve();

    Ok(Command::Rip {
        json,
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
        read_offset: cdda_flags.read_offset.unwrap_or(0),
        secure: cdda_flags.secure,
        use_c2: cdda_flags.use_c2,
        deemphasize: cdda_flags.deemphasize,
        decode_hdcd: cdda_flags.decode_hdcd,
        write_cue: cdda_flags.write_cue,
        cancel_on_stdin_eof,
    })
}

#[derive(Default)]
struct SacdRipFlags {
    area: Option<SacdAreaSlot>,
    pcm_rate: Option<DsdPcmRate>,
    dsd_cutoff: Option<DsdCutoffKhz>,
    dsd_gain: Option<DsdGainChoice>,
    allow_non_lan: bool,
}

impl SacdRipFlags {
    fn parse_value_flag(&mut self, flag: &str, value: &str) -> Result<(), EngineError> {
        match flag {
            "--sacd-area" => {
                if self.area.is_some() {
                    return Err(EngineError::InvalidArguments(
                        "provide --sacd-area at most once".to_owned(),
                    ));
                }
                self.area = Some(
                    SacdAreaSlot::from_str(value)
                        .map_err(|err| EngineError::InvalidArguments(err.to_string()))?,
                );
            }
            "--pcm-rate" => {
                if self.pcm_rate.is_some() {
                    return Err(EngineError::InvalidArguments(
                        "provide --pcm-rate at most once".to_owned(),
                    ));
                }
                self.pcm_rate = Some(
                    DsdPcmRate::from_str(value)
                        .map_err(|err| EngineError::InvalidArguments(err.to_string()))?,
                );
            }
            "--dsd-cutoff" => {
                if self.dsd_cutoff.is_some() {
                    return Err(EngineError::InvalidArguments(
                        "provide --dsd-cutoff at most once".to_owned(),
                    ));
                }
                self.dsd_cutoff = Some(
                    DsdCutoffKhz::from_str(value)
                        .map_err(|err| EngineError::InvalidArguments(err.to_string()))?,
                );
            }
            "--dsd-gain" => {
                if self.dsd_gain.is_some() {
                    return Err(EngineError::InvalidArguments(
                        "provide --dsd-gain at most once".to_owned(),
                    ));
                }
                self.dsd_gain = Some(DsdGainChoice::from_str(value)?);
            }
            _ => unreachable!("unexpected SACD flag {flag}"),
        }
        Ok(())
    }

    fn resolve(
        self,
    ) -> (
        Option<SacdAreaSlot>,
        DsdPcmRate,
        DsdCutoffKhz,
        DsdGainChoice,
        bool,
    ) {
        (
            self.area,
            self.pcm_rate.unwrap_or_default(),
            self.dsd_cutoff.unwrap_or_default(),
            self.dsd_gain.unwrap_or_default(),
            self.allow_non_lan,
        )
    }
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct CddaRipFlags {
    read_offset: Option<i32>,
    secure: bool,
    use_c2: bool,
    deemphasize: bool,
    decode_hdcd: bool,
    write_cue: Option<bool>,
}

impl CddaRipFlags {
    fn parse_read_offset(&mut self, value: &str) -> Result<(), EngineError> {
        if self.read_offset.is_some() {
            return Err(EngineError::InvalidArguments(
                "provide --read-offset at most once".to_owned(),
            ));
        }
        let parsed = value.trim().parse::<i32>().map_err(|_| {
            EngineError::InvalidArguments(format!(
                "invalid --read-offset value '{value}' (expected signed integer samples, e.g. 6 or -472)"
            ))
        })?;
        if !(-100_000..=100_000).contains(&parsed) {
            return Err(EngineError::InvalidArguments(format!(
                "invalid --read-offset value '{parsed}' (expected range -100000..=100000 samples)"
            )));
        }
        self.read_offset = Some(parsed);
        Ok(())
    }

    fn parse_cue(&mut self, inline: Option<&str>) -> Result<(), EngineError> {
        let parsed = match inline {
            None => true,
            Some(val) => match val.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => true,
                "false" | "0" | "no" => false,
                _ => {
                    return Err(EngineError::InvalidArguments(format!(
                        "invalid --cue value '{val}' (expected true or false)"
                    )));
                }
            },
        };
        if self.write_cue.is_some() {
            return Err(EngineError::InvalidArguments(
                "provide --cue / --no-cue at most once".to_owned(),
            ));
        }
        self.write_cue = Some(parsed);
        Ok(())
    }
}

#[derive(Default)]
struct AudioRipFlags {
    explicit_video: Option<VideoMode>,
    audio_only: bool,
    audio_format: Option<AudioOutputFormat>,
    split_chapters: bool,
    album_title: Option<String>,
    artist: Option<String>,
}

impl AudioRipFlags {
    fn parse_value_flag(&mut self, flag: &str, value: &str) -> Result<(), EngineError> {
        match flag {
            "--video" => {
                if self.explicit_video.is_some() {
                    return Err(EngineError::InvalidArguments(
                        "provide --video at most once".to_string(),
                    ));
                }
                self.explicit_video = Some(
                    VideoMode::from_str(value)
                        .map_err(|err| EngineError::InvalidArguments(err.to_string()))?,
                );
            }
            "--audio-format" => {
                if self.audio_format.is_some() {
                    return Err(EngineError::InvalidArguments(
                        "provide --audio-format at most once".to_string(),
                    ));
                }
                self.audio_format = Some(
                    AudioOutputFormat::from_str(value)
                        .map_err(|err| EngineError::InvalidArguments(err.to_string()))?,
                );
            }
            "--album" => {
                self.album_title =
                    Some(parse_nonempty_tag(flag, value, self.album_title.is_some())?);
            }
            "--artist" => {
                self.artist = Some(parse_nonempty_tag(flag, value, self.artist.is_some())?);
            }
            _ => unreachable!("unexpected audio rip flag {flag}"),
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn resolve(
        self,
    ) -> Result<
        (
            VideoMode,
            Option<AudioOutputFormat>,
            bool,
            Option<String>,
            Option<String>,
        ),
        EngineError,
    > {
        if self.explicit_video == Some(VideoMode::All) {
            if self.audio_only {
                return Err(EngineError::InvalidArguments(
                    "--audio-only conflicts with --video all".to_owned(),
                ));
            }
            if self.audio_format.is_some() {
                return Err(EngineError::InvalidArguments(
                    "--audio-format requires audio-only mode and cannot be combined with --video all"
                        .to_owned(),
                ));
            }
            if self.split_chapters {
                return Err(EngineError::InvalidArguments(
                    "--split-chapters requires audio-only mode and cannot be combined with --video all"
                        .to_owned(),
                ));
            }
        }
        let video = if self.audio_only
            || self.audio_format.is_some()
            || self.split_chapters
            || self.explicit_video == Some(VideoMode::None)
        {
            VideoMode::None
        } else {
            VideoMode::All
        };
        Ok((
            video,
            self.audio_format,
            self.split_chapters,
            self.album_title,
            self.artist,
        ))
    }
}

fn parse_nonempty_tag(flag: &str, value: &str, repeated: bool) -> Result<String, EngineError> {
    if repeated {
        return Err(EngineError::InvalidArguments(format!(
            "provide {flag} at most once"
        )));
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(EngineError::InvalidArguments(format!(
            "{flag} must not be empty"
        )));
    }
    Ok(trimmed.to_owned())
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

fn parse_cppm_keys_path(value: &str, repeated: bool) -> Result<PathBuf, EngineError> {
    if repeated || value.trim().is_empty() {
        return Err(EngineError::InvalidArguments(
            "provide exactly one nonempty --cppm-keys path".to_owned(),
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

fn parse_compatibility(args: &[String]) -> Result<Command, EngineError> {
    let mut json = false;
    let mut device: Option<String> = None;
    let mut allow_non_lan = false;

    let mut iter = args.iter();
    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "--json" if inline.is_none() => json = true,
            "--allow-non-lan" if inline.is_none() => allow_non_lan = true,
            "-h" | "--help" if inline.is_none() => {
                return Ok(Command::CommandHelp("compatibility"))
            }
            "--device" => {
                device = Some(take_value(flag, inline, &mut iter)?.to_string());
            }
            _ => {
                return Err(EngineError::InvalidArguments(format!(
                    "unexpected argument '{raw}' for compatibility"
                )));
            }
        }
    }

    let device = require_nonempty_device(device, "compatibility")?;
    Ok(Command::Compatibility {
        json,
        device,
        allow_non_lan,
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

    #[test]
    fn rip_parses_audio_only_flags_and_implies_video_none() {
        let Command::Rip {
            video,
            audio_format,
            split_chapters,
            album_title,
            artist,
            ..
        } = rip(&[]).unwrap()
        else {
            panic!("expected rip");
        };
        assert_eq!(video, VideoMode::All);
        assert_eq!(audio_format, None);
        assert!(!split_chapters);
        assert_eq!(album_title, None);
        assert_eq!(artist, None);

        let Command::Rip {
            video,
            audio_format,
            split_chapters,
            album_title,
            artist,
            ..
        } = rip(&[
            "--audio-format=flac",
            "--split-chapters",
            "--album",
            "Dark Side",
            "--artist=Pink Floyd",
        ])
        .unwrap()
        else {
            panic!("expected rip");
        };
        assert_eq!(video, VideoMode::None);
        assert_eq!(audio_format, Some(AudioOutputFormat::Flac));
        assert!(split_chapters);
        assert_eq!(album_title.as_deref(), Some("Dark Side"));
        assert_eq!(artist.as_deref(), Some("Pink Floyd"));

        for extra in [
            &["--video", "none"][..],
            &["--video=none"][..],
            &["--audio-only"][..],
            &["--video", "none", "--audio-only"][..],
            &["--split-chapters"][..],
            &["--audio-format", "mka"][..],
            &["--audio-format", "wav"][..],
            &["--audio-format", "m4a"][..],
            &["--audio-format", "dsf"][..],
            &["--audio-format", "dff"][..],
            &["--audio-format", "iso"][..],
        ] {
            let Command::Rip { video, .. } = rip(extra).unwrap() else {
                panic!("expected rip for {extra:?}");
            };
            assert_eq!(video, VideoMode::None, "extra={extra:?}");
        }
    }

    #[test]
    fn rip_and_scan_parse_sacd_flags_and_reject_invalid_values() {
        let Command::Rip {
            sacd_area,
            pcm_rate,
            dsd_cutoff,
            dsd_gain,
            allow_non_lan,
            audio_format,
            ..
        } = rip(&[
            "--audio-format",
            "flac",
            "--sacd-area",
            "multichannel",
            "--pcm-rate",
            "176400",
            "--dsd-cutoff",
            "40",
            "--dsd-gain",
            "3",
            "--allow-non-lan",
        ])
        .unwrap()
        else {
            panic!("expected rip");
        };
        assert_eq!(audio_format, Some(AudioOutputFormat::Flac));
        assert_eq!(sacd_area, Some(SacdAreaSlot::Multichannel));
        assert_eq!(pcm_rate, DsdPcmRate::Rate176400);
        assert_eq!(dsd_cutoff, DsdCutoffKhz::Khz40);
        assert_eq!(dsd_gain, DsdGainChoice::PlusThreeDb);
        assert!(allow_non_lan);

        let scan_args = [
            "scan",
            "--device",
            "sacd://192.168.1.50:2002",
            "--allow-non-lan",
            "--json",
        ]
        .map(String::from);
        let Command::Scan {
            device,
            allow_non_lan,
            ..
        } = parse_args(&scan_args).unwrap()
        else {
            panic!("expected scan");
        };
        assert_eq!(device, "sacd://192.168.1.50:2002");
        assert!(allow_non_lan);

        let compat_args = [
            "compatibility",
            "--device",
            "sacd://192.168.1.50:2002",
            "--allow-non-lan",
            "--json",
        ]
        .map(String::from);
        let Command::Compatibility {
            device,
            allow_non_lan,
            json,
        } = parse_args(&compat_args).unwrap()
        else {
            panic!("expected compatibility");
        };
        assert_eq!(device, "sacd://192.168.1.50:2002");
        assert!(allow_non_lan);
        assert!(json);
        let bad_compat = [
            "compatibility",
            "--device",
            "sacd://192.168.1.50:2002",
            "--allow-non-lan=true",
        ]
        .map(String::from);
        assert_eq!(parse_args(&bad_compat).unwrap_err().exit_code(), 2);

        for bad in [
            &["--sacd-area", "quad"][..],
            &["--pcm-rate", "48000"][..],
            &["--dsd-cutoff", "60"][..],
            &["--dsd-gain", "12"][..],
            &["--sacd-area", "stereo", "--sacd-area", "multichannel"][..],
            &["--pcm-rate", "88200", "--pcm-rate", "44100"][..],
            &["--dsd-cutoff", "30", "--dsd-cutoff", "40"][..],
            &["--dsd-gain", "auto", "--dsd-gain", "0"][..],
            &["--allow-non-lan=true"][..],
        ] {
            let err = rip(bad).unwrap_err();
            assert_eq!(err.exit_code(), 2, "expected InvalidArguments for {bad:?}");
        }
    }

    #[test]
    fn rip_rejects_conflicting_or_invalid_audio_flags() {
        for (extra, needle) in [
            (&["--video", "all", "--audio-only"][..], "--audio-only"),
            (
                &["--video", "all", "--audio-format", "flac"][..],
                "--audio-format",
            ),
            (
                &["--video", "all", "--audio-format", "mka"][..],
                "--audio-format",
            ),
            (
                &["--video", "all", "--split-chapters"][..],
                "--split-chapters",
            ),
            (&["--video", "maybe"][..], "video mode"),
            (&["--video", "none", "--video", "none"][..], "--video"),
            (&["--audio-format", "mp3"][..], "audio format"),
            (
                &["--audio-format", "flac", "--audio-format", "wav"][..],
                "--audio-format",
            ),
            (&["--audio-only=true"][..], "--audio-only"),
            (&["--split-chapters=true"][..], "--split-chapters"),
            (&["--album", "   "][..], "--album"),
            (&["--artist", ""][..], "--artist"),
            (&["--album", "A", "--album", "B"][..], "--album"),
            (&["--artist", "A", "--artist", "B"][..], "--artist"),
        ] {
            let err = rip(extra).unwrap_err();
            assert_eq!(err.exit_code(), 2, "extra={extra:?}");
            assert!(
                err.to_string().contains(needle),
                "expected {needle:?} in error {err:?} for {extra:?}"
            );
        }
    }

    #[test]
    fn rip_parses_and_validates_cppm_keys_flag() {
        let Command::Rip { cppm_keys, .. } = rip(&["--cppm-keys", "/tmp/my-cppm.cfg"]).unwrap()
        else {
            panic!("expected rip");
        };
        assert_eq!(cppm_keys, Some(PathBuf::from("/tmp/my-cppm.cfg")));

        let Command::Rip { cppm_keys, .. } = rip(&["--cppm-keys=/tmp/inline-cppm.cfg"]).unwrap()
        else {
            panic!("expected rip");
        };
        assert_eq!(cppm_keys, Some(PathBuf::from("/tmp/inline-cppm.cfg")));

        for invalid in [
            &["--cppm-keys", ""][..],
            &["--cppm-keys=   "][..],
            &["--cppm-keys", "/a", "--cppm-keys", "/b"][..],
        ] {
            let err = rip(invalid).unwrap_err();
            assert_eq!(err.exit_code(), 2, "invalid={invalid:?}");
            assert!(err.to_string().contains("--cppm-keys"), "err={err:?}");
        }

        let scan_err = parse_args(
            &["scan", "--device", "/disc", "--cppm-keys", "/tmp/k.cfg"].map(String::from),
        )
        .unwrap_err();
        assert_eq!(scan_err.exit_code(), 2);
    }

    #[test]
    fn rip_parses_cdda_flags_including_negative_read_offset_and_cue_toggle() {
        // Regression: verifies signed --read-offset (including negative values after a space),
        // --secure, --c2, --deemphasize, --decode-hdcd, and --cue/--no-cue parsing & rejection.
        let Command::Rip {
            read_offset,
            secure,
            use_c2,
            deemphasize,
            decode_hdcd,
            write_cue,
            ..
        } = rip(&[
            "--read-offset",
            "-472",
            "--secure",
            "--c2",
            "--deemphasize",
            "--decode-hdcd",
            "--cue",
        ])
        .unwrap()
        else {
            panic!("expected rip");
        };
        assert_eq!(read_offset, -472);
        assert!(secure);
        assert!(use_c2);
        assert!(deemphasize);
        assert!(decode_hdcd);
        assert_eq!(write_cue, Some(true));

        let Command::Rip {
            read_offset,
            write_cue,
            ..
        } = rip(&["--read-offset=+667", "--cue=false"]).unwrap()
        else {
            panic!("expected rip");
        };
        assert_eq!(read_offset, 667);
        assert_eq!(write_cue, Some(false));

        for bad in [
            &["--read-offset", "abc"][..],
            &["--read-offset", "200000"][..],
            &["--read-offset", "6", "--read-offset", "12"][..],
            &["--cue=maybe"][..],
            &["--cue", "--no-cue"][..],
            &["--secure=true"][..],
        ] {
            assert_eq!(rip(bad).unwrap_err().exit_code(), 2, "bad={bad:?}");
        }
    }
}
