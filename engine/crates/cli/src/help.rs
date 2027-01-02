//! Command guides shared by the terminal and plain-text output.

pub(crate) const USAGE: &str = concat!(
    "UVRIP  ",
    env!("CARGO_PKG_VERSION"),
    "
  Scan Blu-ray titles and save them as Matroska files.

Quick start
  uvrip drives
  uvrip scan --device /dev/sr0
  uvrip rip --device /dev/sr0 --title 0 --output ./rips

  Replace /dev/sr0 with your device and 0 with a title number from scan.

Titles
  scan              List titles, durations and tracks
  rip               Save one title as an MKV file
  verify-mkv        Check the structure of an MKV file

Drives and sources
  drives            List available optical drives
  compatibility     Check whether UVRIP can open a source
  check-drive-init  Check firmware support without loading a runtime
  init-drive        Load a runtime and optionally prepare the disc
  capture-drive     Create a drive report for manual review
  eject             Eject the disc

Mounted discs
  check-keys        Test local keys against a sample from a clip
  decrypt-clip      Export a complete M2TS clip with all tracks

Options
  --json                 Request machine-readable output in a terminal
  --log-frames           Include diagnostics in scan or rip JSON streams
  --verbose              Show diagnostics on stderr
  --log-file <path>      Append diagnostic events as JSON lines
  --log-level <level>    Choose debug, info, warn or error
  -V, --version          Show the installed version
  -h, --help             Show help for UVRIP or a command

  Piping drives, scan, rip or compatibility selects JSON automatically.
  Use uvrip help <command> to see its options.
"
);

const COMMANDS: &[(&str, &str)] = &[
    (
        "drives",
        "
  List available optical drives and their device paths.

Usage
  uvrip drives [--json]

Options
  --json                 Print the drive list as JSON

Next
  uvrip scan --device /dev/sr0

  Use a drive letter such as F: on Windows or /dev/disk4 on macOS.
",
    ),
    (
        "scan",
        "
  Find titles and inspect audio and subtitle tracks before ripping.

Usage
  uvrip scan --device <source> [options]

Options
  --device <source>      Optical drive, BDMV/AUDIO_TS dir, UDF/SACD ISO or sacd://host
  --mock-titles <n>      Simulate a scan with n titles
  --allow-non-lan        Allow sacd:// connections outside private LAN ranges
  --json                 Print progress and results as JSON lines
  --log-frames           Include diagnostics in the JSON stream
  --cancel-on-stdin-eof  Stop when stdin closes

Examples
  uvrip scan --device /dev/sr0
  uvrip scan --device mock:// --mock-titles 2

  Choose a title number from the results for uvrip rip.
",
    ),
    (
        "rip",
        "
  Save one Blu-ray title as an MKV file. Use scan to find its title number.

Usage
  uvrip rip --device <source> --title <number> --output <dir> [options]

Required
  --device <source>      Optical drive, BDMV/AUDIO_TS directory or UDF image
  --title <number>       Title index from scan
  --output <dir>         Destination directory for the MKV file

Tracks
  --audio <mode>         all (default) or preferred
  --subtitles <mode>     all (default), preferred or none
  --languages <codes>    Preferred languages, e.g. eng,fra (default eng)
  --audio-pids <ids>     Keep only these audio PIDs, e.g. 4352,4353
  --subtitle-pids <ids>  Keep only these subtitle PIDs, e.g. 4608

  Explicit PIDs from scan override the matching track mode.

Audio-only & SACD
  --video <mode>         all (default) or none
  --audio-only           Omit video streams and write audio output
  --audio-format <fmt>   mka, flac, wav, m4a, dsf, dff or iso (implies --video none)
  --split-chapters       Write one audio file per chapter (implies --video none)
  --album <title>        Override the album title tag
  --artist <name>        Override the artist tag
  --sacd-area <area>     stereo (default) or multichannel
  --pcm-rate <hz>        DSD-to-PCM sample rate: 44100, 88200 (default) or 176400
  --dsd-cutoff <khz>     DSD low-pass cutoff: 24, 30 (default), 40 or 50
  --dsd-gain <mode>      DSD-to-PCM gain: auto (default), 0, 3 or 6
  --allow-non-lan        Allow sacd:// connections outside private LAN ranges

Audio CD (CD-DA)
  --read-offset <n>      Signed drive read offset in stereo samples (default 0)
  --secure               Enable secure multi-pass extraction with cache defeat
  --c2                   Enable C2 error pointer inspection
  --deemphasize          Emit a 24-bit de-emphasized copy when pre-emphasis is flagged
  --decode-hdcd          Emit a 24-bit HDCD-decoded copy when HDCD is detected
  --cue                  Write a .cue sheet (default true for CD-DA; --cue=false disables)

Optical reads
  --read-profile <spec>  Use standard, compact or a JSON profile file
  --read-command <name>  Choose read10 or read12
  --read-chunk-sectors <n>
                         Read 1 to 256 sectors per command

  Standard uses read12 with 32 sectors, compact uses read10 with 16.
  Use a profile or set the command and chunk size separately.
  Without these flags, UVRIP uses UVRIP_READ_PROFILE if set.
  By default, UVRIP reads mounted discs through the filesystem.
  On macOS, direct reads can unmount the optical disc.

Options
  --keydb <path>         Use your local KEYDB.cfg for protected media
  --cppm-keys <path>     Use your local CPPM key file for protected DVD-Audio
  --expected-selection <sha256>
                         Stop if the selection ID from scan has changed
  --playlist NNNNN.mpls  Reuse a playlist from scan, e.g. 00800.mpls
                         Requires --expected-selection for that title
  --json                 Print progress and results as JSON lines
  --log-frames           Include diagnostics in the JSON stream
  --cancel-on-stdin-eof  Stop when stdin closes

Example
  uvrip rip --device /dev/sr0 --title 0 --output ./rips --audio preferred

  Key lookup tries --keydb, UVRIP_KEYDB, UVRIP_HK_CACHE, then standard
  aacs/KEYDB.cfg locations. For DVD-Audio CPPM, tries --cppm-keys then
  UVRIP_CPPM_KEYS.

  CPPM key file directives (one per line, # comments allowed):
    SBOX = <512-hex>               Required 256-byte C2 S-box table
    DEVICE_KEY = <col>:<row>:<14-hex>
    MEDIA_KEY = <14-hex>           Optional direct 56-bit Media Key
    ALBUM_ID = <16-hex>            Optional 64-bit Album ID (for ISO/dir backups)
    ALBUM_KEY = <14-hex>           Optional direct 56-bit Album Key
",
    ),
    (
        "verify-mkv",
        "
  Check the Matroska structure of an MKV file. Check playback separately.

Usage
  uvrip verify-mkv <path> [--json]

Options
  --json                 Print the verification report as JSON

Example
  uvrip verify-mkv ./rips/title_00.mkv
",
    ),
    (
        "compatibility",
        "
  Check whether UVRIP can open a source. For firmware, use check-drive-init.

Usage
  uvrip compatibility --device <source> [--allow-non-lan] [--json]

Options
  --device <source>      Optical drive, BDMV/AUDIO_TS dir, UDF/SACD image, or sacd://host[:port]
  --allow-non-lan        Allow non-LAN/public IP addresses for sacd:// URLs
  --json                 Print the compatibility report as JSON

Example
  uvrip compatibility --device /media/disc
",
    ),
    (
        "check-drive-init",
        "
  Check whether UVRIP has a runtime for this exact firmware build.

Usage
  uvrip check-drive-init --device <drive> [options]

Options
  --device <drive>       Optical drive path or drive letter
  --json                 Print command traces and the result as JSON lines
  --cancel-on-stdin-eof  Stop when stdin closes

Example
  uvrip check-drive-init --device /dev/sr0

  Pioneer discovery may temporarily map a firmware sample. No runtime
  is uploaded, and this check does not test whether a disc is readable.
  On macOS, this check can unmount the optical disc.
",
    ),
    (
        "init-drive",
        "
  Load a runtime into drive memory. Optical rips do this automatically.

Usage
  uvrip init-drive --device <drive> [options]

Options
  --device <drive>       Optical drive path or drive letter
  --prepare-read         Set up the disc. Repeat after changing discs.
  --json                 Print command traces and the result as JSON lines
  --cancel-on-stdin-eof  Stop when stdin closes

Example
  uvrip init-drive --device /dev/sr0 --prepare-read

  On macOS, initialization can unmount the optical disc.
",
    ),
    (
        "capture-drive",
        "
  Collect a local JSON drive report for manual review. No disc is required.

Usage
  uvrip capture-drive --device <drive> [options]

Options
  --device <drive>       Optical drive path or drive letter
  --output <path>        Write a new file instead of printing the report
  --pioneer-fingerprint  Include hashes for a known Pioneer drive

Example
  uvrip capture-drive --device /dev/sr0 --output drive-report.json

  On macOS, fingerprinting can unmount the optical disc.
  The report stays local. Review it before sharing.
",
    ),
    (
        "eject",
        "
  Eject the disc from an optical drive.

Usage
  uvrip eject --device <drive> [--json]

Options
  --device <drive>       Optical drive path or drive letter
  --json                 Print the result as JSON

Example
  uvrip eject --device /dev/sr0
",
    ),
    (
        "check-keys",
        "
  Check local keys against a sample from a mounted disc.

Usage
  uvrip check-keys --device <mount> --clip <path> <key source> [options]
",
    ),
    (
        "decrypt-clip",
        "
  Export the full M2TS clip from a mounted disc, keeping all tracks.

Usage
  uvrip decrypt-clip --device <mount> --clip <path> <key source>
                     --output <file.m2ts> [options]
",
    ),
];

const KEY_OPTIONS: &str = "
Required
  --device <mount>       Root of the mounted Blu-ray disc
  --clip <path>          Relative clip path, e.g. BDMV/STREAM/00001.m2ts
";
const KEY_SOURCE: &str = "
Key source (choose one)
  --keydb <path>         Local KEYDB.cfg file
  --hk-cache <path>      Local HK cache archive

Options
  --expected-unit-key-sha256 <sha256>
                         Stop if the unit key metadata has changed
  --json                 Print results as newline-delimited JSON
  --cancel-on-stdin-eof  Stop when stdin closes
";

fn page(name: &str) -> Option<(&'static str, &'static str)> {
    COMMANDS
        .iter()
        .copied()
        .find(|(command, _)| *command == name)
}

pub(crate) fn command_name(name: &str) -> Option<&'static str> {
    page(name).map(|(name, _)| name)
}

pub(crate) fn render(command: Option<&str>, color: bool) -> String {
    let text = if let Some((name, body)) = command.and_then(page) {
        let mut guide = format!("uvrip {name}{body}");
        if matches!(name, "check-keys" | "decrypt-clip") {
            guide.push_str(KEY_OPTIONS);
            if name == "decrypt-clip" {
                guide.push_str("  --output <file.m2ts>   Write a new .m2ts file\n");
            }
            guide.push_str(KEY_SOURCE);
        }
        guide
    } else {
        USAGE.to_owned()
    };
    if color {
        styled(&text)
    } else {
        text
    }
}

fn styled(plain: &str) -> String {
    use std::fmt::Write;

    let mut out = String::new();
    for (index, line) in plain.lines().enumerate() {
        if index == 0 {
            let _ = writeln!(out, "\x1b[1;38;5;118m{line}\x1b[0m");
        } else if line.is_empty() {
            out.push('\n');
        } else if !line.starts_with(' ') {
            let _ = writeln!(out, "\x1b[1m{line}\x1b[0m");
        } else if let Some(args) = line.strip_prefix("  uvrip ") {
            let _ = writeln!(out, "  \x1b[38;5;118muvrip\x1b[0m {args}");
        } else if let Some((label, detail)) =
            line.strip_prefix("  ").and_then(|row| row.split_once("  "))
        {
            let _ = writeln!(out, "  {label}  \x1b[38;5;245m{detail}\x1b[0m");
        } else {
            let _ = writeln!(out, "{line}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{parse_args, Command};

    #[test]
    fn quick_start_examples_parse_as_the_intended_commands() {
        let examples: Vec<_> = USAGE
            .lines()
            .filter_map(|line| line.strip_prefix("  uvrip "))
            .map(|line| {
                let args: Vec<_> = line.split_whitespace().map(String::from).collect();
                parse_args(&args).unwrap().name()
            })
            .collect();
        assert_eq!(examples, ["drives", "scan", "rip"]);
    }

    #[test]
    fn help_skips_required_options_for_all_commands() {
        for name in [
            "drives",
            "scan",
            "rip",
            "verify-mkv",
            "compatibility",
            "check-drive-init",
            "init-drive",
            "capture-drive",
            "eject",
            "check-keys",
            "decrypt-clip",
        ] {
            assert!(USAGE.contains(&format!("\n  {name} ")));
            let guide = render(Some(name), false);
            assert!(guide.contains(&format!("Usage\n  uvrip {name} ")));
            for args in [["help", name], [name, "-h"], [name, "--help"]] {
                let command = parse_args(&args.map(String::from)).unwrap();
                assert_eq!(command, Command::CommandHelp(name));
                assert!(!command.cancel_on_stdin_eof());
            }
        }
        assert!(parse_args(&["help".into(), "typo".into()]).is_err());
        assert!(parse_args(&["typo".into(), "--help".into()]).is_err());
        assert!(parse_args(&[]).is_err());
    }

    #[test]
    fn help_flags_in_value_positions_stay_with_their_options() {
        for flag in ["-h", "--help"] {
            let scan = ["scan", "--json", "--device", flag, "--cancel-on-stdin-eof"];
            assert_eq!(
                parse_args(&scan.map(String::from)).unwrap(),
                Command::Scan {
                    json: true,
                    device: flag.to_owned(),
                    mock_titles: None,
                    allow_non_lan: false,
                    cancel_on_stdin_eof: true,
                }
            );
            let rip = [
                "rip", "--device", "mock://", "--title", "0", "--output", flag,
            ];
            let Command::Rip { output, .. } = parse_args(&rip.map(String::from)).unwrap() else {
                panic!("expected a rip with a literal output path");
            };
            assert_eq!(output, std::path::Path::new(flag));
            let invalid = ["init-drive", "--device", flag];
            assert!(parse_args(&invalid.map(String::from)).is_err());
            let help = ["scan", "--device", "mock://", flag];
            assert_eq!(
                parse_args(&help.map(String::from)).unwrap(),
                Command::CommandHelp("scan")
            );
        }
    }

    #[test]
    fn color_only_changes_styling() {
        for name in std::iter::once(None).chain(COMMANDS.iter().map(|&(name, _)| Some(name))) {
            let plain = render(name, false);
            let colored = render(name, true);
            assert!(!plain.contains('\x1b'));
            assert!(colored.contains("38;5;118m"));
            let stripped: String = colored
                .split('\x1b')
                .map(|part| part.split_once('m').map_or(part, |(_, text)| text))
                .collect();
            assert_eq!(stripped, plain);
        }
    }
}
