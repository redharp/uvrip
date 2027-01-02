//! Interactive reports. Only the renderer supplies terminal controls.
use std::fmt::Write as _;
use std::path::Path;

use uvrip_domain::{CompatibilityInfo, DiscType, DriveInfo};
use uvrip_mkv_verify::{TrackKind, VerifyIssue, VerifyReport};

use crate::diagnostics::{clock, size};
use crate::protocol::{RipOutput, ScanOutput, TrackInfo};

const ACCENT: &str = "1;38;5;118";
const BOLD: &str = "1";
const MUTED: &str = "38;5;245";

pub(crate) fn clean(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}' => Some(' '),
            '\u{061c}'
            | '\u{200e}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => None,
            _ if c.is_control() => None,
            _ => Some(c),
        })
        .collect()
}

fn paint(text: &str, style: &str, color: bool) -> String {
    if color {
        format!("\x1b[{style}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

pub(crate) fn heading(label: &str, color: bool) -> String {
    format!(
        "{}  {}  {}",
        paint("UVRIP", ACCENT, color),
        paint("/", MUTED, color),
        paint(&clean(label), BOLD, color)
    )
}

// Prefer a word break. Long paths and labels still need a UTF-8 boundary.
// Reserve two columns for non-ASCII text so wide glyphs have room.
fn split_line(text: &str, width: usize) -> (&str, &str) {
    let mut used = 0;
    let mut space = None;
    for (i, c) in text.char_indices() {
        used += if c.is_ascii() { 1 } else { 2 };
        if c == ' ' && i > 0 {
            space = Some(i);
        }
        if used > width && i > 0 {
            let (line, rest) = text.split_at(space.unwrap_or(i));
            return (line.trim_end(), rest.trim_start());
        }
    }
    (text, "")
}

struct Report {
    text: String,
    color: bool,
    width: usize,
}

impl Report {
    fn new(label: &str, color: bool, width: usize) -> Self {
        Self {
            text: format!("{}\n", heading(label, color)),
            color,
            width: width.clamp(24, 140),
        }
    }

    fn gap(&mut self) {
        self.text.push('\n');
    }

    // Prefixes contain only ASCII until styling, so their length is the hanging indent.
    fn row(&mut self, prefix: &str, style: &str, value: &str) {
        let prefix = clean(prefix);
        let value = clean(value);
        let mut rest = value.trim();
        let label = if rest.is_empty() {
            prefix.trim_end()
        } else {
            &prefix
        };
        self.text
            .push_str(&paint(label, style, self.color && !label.trim().is_empty()));
        loop {
            let (line, next) = split_line(rest, self.width.saturating_sub(prefix.len()));
            self.text.push_str(line);
            self.text.push('\n');
            if next.is_empty() {
                break;
            }
            self.text.push_str(&" ".repeat(prefix.len()));
            rest = next;
        }
    }

    fn field(&mut self, label: &str, value: &str) {
        if !value.trim().is_empty() {
            self.row(&format!("  {label:<10}  "), MUTED, value);
        }
    }

    fn note(&mut self, text: &str) {
        self.row("  ", MUTED, text);
    }

    fn tracks(&mut self, label: &str, tracks: &[TrackInfo]) {
        if tracks.is_empty() {
            return;
        }
        let mut prefix = format!("    {label:<9}  ");
        let mut line = String::new();
        for track in tracks {
            let language = match track.language.trim() {
                "" => "und",
                code => code,
            };
            let mut stream = format!("{} {language} {}", track.pid, track.codec);
            if let Some(channels) = track.channels.as_deref().filter(|s| !s.trim().is_empty()) {
                stream.push(' ');
                stream.push_str(channels);
            }
            if let Some(hz) = track.sample_rate_hz {
                stream.push(' ');
                if hz % 1000 == 0 {
                    let _ = write!(stream, "{}kHz", hz / 1000);
                } else {
                    let _ = write!(stream, "{hz}Hz");
                }
            }
            if !line.is_empty() {
                if prefix.len() + line.len() + 5 + stream.len() > self.width {
                    self.row(&prefix, MUTED, &line);
                    prefix = " ".repeat(prefix.len());
                    line.clear();
                } else {
                    line.push_str("  /  ");
                }
            }
            line.push_str(&stream);
        }
        self.row(&prefix, MUTED, &line);
    }
}

fn count(n: usize, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

// Check the original argument. Stripping control characters could point to another file.
fn example_arg<'a>(value: &'a str, placeholder: &'a str) -> &'a str {
    if !value.is_empty()
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:".contains(&b))
    {
        value
    } else {
        placeholder
    }
}

pub(crate) fn drives(drives: &[DriveInfo], color: bool, width: usize, mock: bool) -> String {
    let mut report = Report::new(&count(drives.len(), "drive"), color, width);
    if drives.is_empty() {
        report.gap();
        report.note("No optical drives found. Check the connection and device permissions.");
        return report.text;
    }
    for drive in drives {
        report.gap();
        let device = clean(&drive.device);
        let status = if drive.status_text.is_empty() {
            &drive.state
        } else {
            &drive.status_text
        };
        if device.is_ascii() && device.len() <= 10 && report.width >= 48 {
            report.row(&format!("  {device:<10}  "), ACCENT, &drive.name);
        } else {
            report.field("Device", &device);
            report.field("Drive", &drive.name);
        }
        report.field("Status", status);
        if !status.contains(&drive.disc_name) {
            report.field("Disc", &drive.disc_name);
        }
    }
    report.gap();
    let device = match drives {
        [_] if mock => "mock://",
        [drive] => example_arg(&drive.device, "<device>"),
        _ => "<device>",
    };
    report.row("  Next  ", BOLD, &format!("uvrip scan --device {device}"));
    report.text
}

fn render_scan_disc_type_fields(report: &mut Report, output: &ScanOutput) {
    match output.disc_type {
        Some(DiscType::BdAudio) => {
            report.field("Type", "Pure Audio Blu-ray");
            if let Some(artist) = output.album.as_ref().and_then(|a| a.artist.as_deref()) {
                report.field("Artist", artist);
            }
        }
        Some(DiscType::Sacd) => {
            report.field("Type", "Super Audio CD (SACD)");
            if let Some(album) = output.album.as_ref() {
                if let Some(artist) = album.artist.as_deref() {
                    report.field("Artist", artist);
                }
                if let Some(catalog) = album.catalog_number.as_deref() {
                    report.field("Catalog", catalog);
                }
            }
        }
        Some(DiscType::Cdda) => {
            report.field("Type", "Audio CD (CD-DA)");
            if let Some(album) = &output.album {
                if let Some(artist) = album.artist.as_deref() {
                    report.field("Artist", artist);
                }
                if let Some(mb) = album.musicbrainz_discid.as_deref() {
                    report.field("DiscID", mb);
                }
                if let Some(ctdb) = album.ctdb_tocid.as_deref() {
                    report.field("CTDB", ctdb);
                }
            }
        }
        Some(DiscType::Dvda) => {
            report.field("Type", "DVD-Audio");
        }
        _ => {}
    }
}

fn render_scan_disc_type_notes(report: &mut Report, output: &ScanOutput, has_tracks: bool) {
    if has_tracks
        && !matches!(
            output.disc_type,
            Some(DiscType::Sacd | DiscType::Dvda | DiscType::Cdda)
        )
    {
        report.note("Select tracks by PID with --audio-pids or --subtitle-pids.");
    }
    match output.disc_type {
        Some(DiscType::BdAudio) => {
            report.note(
                "Pure Audio Blu-ray detected. Add --audio-only or --audio-format flac --split-chapters for audio output.",
            );
        }
        Some(DiscType::Dvda) => {
            report.note(
                "DVD-Audio detected. Use --audio-format flac, wav, or mka (and --cppm-keys for CPPM discs).",
            );
        }
        Some(DiscType::Sacd) => {
            report.note(
                "SACD detected. Choose --audio-format dsf, dff, flac, wav or iso and --sacd-area stereo|multichannel.",
            );
        }
        Some(DiscType::Cdda) => {
            report.note(
                "Audio CD (CD-DA) detected. Add --secure, --read-offset <n>, --deemphasize, or --decode-hdcd for archival ripping.",
            );
        }
        _ => {}
    }
}

pub(crate) fn scan(device: &str, output: &ScanOutput, color: bool, width: usize) -> String {
    let mut report = Report::new(&count(output.titles.len(), "title"), color, width);
    report.gap();
    report.field("Disc", output.disc_name.as_deref().unwrap_or_default());
    render_scan_disc_type_fields(&mut report, output);
    report.field("Source", device);
    report.gap();
    if output.titles.is_empty() {
        report.note("No titles found.");
        return report.text;
    }

    let wide = report.width >= 72
        && output.titles.iter().all(|title| {
            title.index < 1_000
                && title.duration_seconds < 360_000
                && title.playlist.bytes().all(|b| b.is_ascii_graphic())
                && title.playlist.len() <= 10
        });
    if wide {
        report.row(
            "  Index  Duration       Size  Chapters  Playlist    Title",
            MUTED,
            "",
        );
    }
    let mut has_tracks = false;
    for (position, title) in output.titles.iter().enumerate() {
        if position > 0 && !wide {
            report.gap();
        }
        let marker = if title.selected { "*" } else { " " };
        let style = if title.selected { ACCENT } else { BOLD };
        let duration = clock(title.duration_seconds);
        let bytes = size(title.size_bytes);
        let playlist = if title.playlist.is_empty() {
            "-"
        } else {
            &title.playlist
        };
        if wide {
            let prefix = format!(
                "  {marker} {:<3}  {duration}  {bytes:>9}  {:>8}  {playlist:<10}  ",
                title.index, title.chapters
            );
            report.row(&prefix, style, &title.name);
        } else {
            report.row(&format!("  {marker} {}  ", title.index), style, &title.name);
            report.row("    ", MUTED, &format!("{duration}  /  {bytes}"));
            report.row(
                "    ",
                MUTED,
                &format!(
                    "{playlist}  /  {}",
                    count(title.chapters as usize, "chapter")
                ),
            );
        }
        if let Some(tracks) = output.tracks.get(&title.index) {
            has_tracks |= !tracks.audio.is_empty() || !tracks.subtitles.is_empty();
            report.tracks("Audio", &tracks.audio);
            report.tracks("Subtitles", &tracks.subtitles);
        }
    }
    report.gap();
    let mut suggested = output.titles.iter().filter(|title| title.selected);
    let title = suggested.next();
    if title.is_some() {
        report.row("  *  ", ACCENT, "Suggested title");
    }
    let index = match (title, suggested.next()) {
        (Some(title), None) => title.index.to_string(),
        _ => "<index>".to_owned(),
    };
    let source = example_arg(device, "<source>");
    report.row(
        "  Next  ",
        BOLD,
        &format!("uvrip rip --device {source} --title {index} --output ./rips"),
    );
    render_scan_disc_type_notes(&mut report, output, has_tracks);
    report.text
}

pub(crate) fn compatibility(info: &CompatibilityInfo, color: bool, width: usize) -> String {
    let mut report = Report::new("Compatibility", color, width);
    report.gap();
    report.field("Status", &info.status);
    report.field("Source", &format!("{} {}", info.manufacturer, info.product));
    if !info.revision.is_empty() && info.firmware_version != info.revision {
        report.field("Revision", &info.revision);
    }
    report.field("Platform", &info.platform);
    if info.firmware_version == "N/A" {
        report.field("Format", &info.firmware_type);
    } else {
        let firmware = if info.platform == "MOCK" && info.firmware_type == "Original" {
            "Stock"
        } else {
            &info.firmware_type
        };
        report.field("Firmware", &format!("{} {firmware}", info.firmware_version));
        report.field("Supported", &info.firmware_support);
    }
    report.field("Drive init", &info.drive_init_status);
    report.field("Mode", &info.drive_init_mode);
    report.field(
        "Raw reads",
        if info.bd_raw_data_read { "Yes" } else { "No" },
    );
    if !info.message.trim().is_empty() {
        report.gap();
        report.note(&info.message);
    }
    report.text
}

pub(crate) fn rip(path: &Path, color: bool, width: usize, mock: bool) -> String {
    let label = if mock { "Mock rip" } else { "Rip complete" };
    let mut report = Report::new(label, color, width);
    report.gap();
    report.field("Saved to", &path.to_string_lossy());
    report.gap();
    if mock {
        report.note("The mock file contains test data and cannot be played or verified as MKV.");
    } else {
        let file = example_arg(path.to_str().unwrap_or_default(), "<path>");
        report.row("  Next  ", BOLD, &format!("uvrip verify-mkv {file}"));
    }
    report.text
}

pub(crate) fn rip_detailed(output: &RipOutput, color: bool, width: usize, mock: bool) -> String {
    if output.outputs.is_empty() && output.dr_report_path.is_none() && output.album_dr.is_none() {
        return rip(&output.path, color, width, mock);
    }
    let label = if mock {
        "Mock audio rip"
    } else {
        "Audio rip complete"
    };
    let mut report = Report::new(label, color, width);
    report.gap();
    report.field("Saved to", &output.path.to_string_lossy());
    report.field("Tracks", &count(output.outputs.len(), "track"));
    if let Some(dr) = output.album_dr {
        report.field("Album DR", &format!("DR{dr}"));
    }
    if let Some(dr_path) = &output.dr_report_path {
        report.field("DR report", &dr_path.to_string_lossy());
    }
    if let Some(cue_path) = &output.cue_path {
        report.field("CUE sheet", &cue_path.to_string_lossy());
    }
    if let Some(log_path) = &output.log_path {
        report.field("Rip log", &log_path.to_string_lossy());
    }
    if !output.outputs.is_empty() {
        report.gap();
        for entry in &output.outputs {
            let duration_secs = entry.duration_ns.saturating_add(500_000_000) / 1_000_000_000;
            let mut details = format!("{}  {}", entry.codec, clock(duration_secs));
            if let Some(dr) = entry.dr14 {
                let _ = write!(details, "  DR{dr}");
            }
            if let Some(lufs) = entry.loudness_lufs {
                let _ = write!(details, "  {lufs:.1} LUFS");
            }
            if let Some(tp) = entry.true_peak_dbtp {
                let _ = write!(details, "  {tp:+.1} dBTP");
            }
            let prefix = format!("  {:02}  ", entry.track_number);
            report.row(&prefix, BOLD, &format!("{}  ({details})", entry.title));
        }
    }
    if !mock && output.outputs.len() == 1 {
        let single_path = Path::new(&output.outputs[0].path);
        if single_path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("mka") || ext.eq_ignore_ascii_case("mkv"))
        {
            report.gap();
            let file = example_arg(&output.outputs[0].path, "<path>");
            report.row("  Next  ", BOLD, &format!("uvrip verify-mkv {file}"));
        }
    }
    report.text
}

pub(crate) fn verify(path: &Path, report: &VerifyReport, color: bool, width: usize) -> String {
    let label = match (report.passed, width >= 26) {
        (true, true) => "MKV check passed",
        (false, true) => "MKV check failed",
        (true, false) => "MKV passed",
        (false, false) => "MKV failed",
    };
    let mut out = Report::new(label, color, width);
    out.gap();
    out.field("File", &path.to_string_lossy());
    if let Some(scale) = report.timestamp_scale_ns {
        out.field("Time scale", &format!("{scale} ns"));
    }
    if !report.tracks.is_empty() {
        out.gap();
        out.note(&count(report.tracks.len(), "track"));
    }
    for track in &report.tracks {
        let kind = match track.track_type {
            TrackKind::Video => "Video".to_owned(),
            TrackKind::Audio => "Audio".to_owned(),
            TrackKind::Subtitle => "Subtitle".to_owned(),
            TrackKind::Other(id) => format!("Type {id}"),
        };
        let language = track.language_bcp47.as_deref().unwrap_or("und");
        let blocks = track.block_count;
        let suffix = if blocks == 1 { "" } else { "s" };
        out.row(
            "    ",
            BOLD,
            &format!(
                "{:>2}  {kind:<8}  {language:<3}  {}  /  {blocks} block{suffix}",
                track.track_number, track.codec_id
            ),
        );
    }
    if !report.issues.is_empty() {
        out.gap();
        out.note(&count(report.issues.len(), "issue"));
        for issue in &report.issues {
            out.row("    - ", BOLD, &issue_text(issue));
        }
    }
    out.gap();
    if report.passed {
        out.note("Check playback before archiving. These checks do not decode every track.");
    } else {
        out.note("Keep the source and check the reported issues before archiving.");
    }
    out.text
}

#[expect(
    clippy::too_many_lines,
    reason = "Keep issue formatting exhaustive as the verifier adds checks"
)]
fn issue_text(issue: &VerifyIssue) -> String {
    use VerifyIssue as Issue;
    match issue {
        Issue::MissingSegmentInfo => "Missing segment information.".into(),
        Issue::MissingTracks => "Missing track list.".into(),
        Issue::MissingTimestampScale => "Missing timestamp scale.".into(),
        Issue::InvalidTimestampScale { scale_ns } => {
            format!("Invalid timestamp scale of {scale_ns} ns.")
        }
        Issue::DualHevcTracks { track_numbers } => format!(
            "Separate HEVC tracks {track_numbers:?} found. Check that the video layers were \
             combined."
        ),
        Issue::MissingHvceMapping { track_number } => {
            format!("Track {track_number} lacks the hvcE enhancement layer mapping.")
        }
        Issue::InvalidDolbyVisionConfig {
            track_number,
            detail,
        } => {
            format!("Track {track_number} has invalid Dolby Vision settings. {detail}")
        }
        Issue::InvertedElRpuOrder {
            track_number,
            block_index,
        } => format!(
            "Track {track_number}, block {block_index} has Dolby Vision layers in reverse \
             order."
        ),
        Issue::CorruptRpuCrc32 {
            track_number,
            block_index,
            expected,
            actual,
        } => format!(
            "Track {track_number}, block {block_index} failed the RPU CRC-32 check. Expected \
             {expected:#010x}, found {actual:#010x}."
        ),
        Issue::TrueHdLacingForbidden {
            track_number,
            block_index,
        } => {
            let location = block_index.map_or_else(String::new, |i| format!(", block {i}"));
            format!("Track {track_number}{location} uses lacing. TrueHD requires unlaced blocks.")
        }
        Issue::TrueHdInvalidDefaultDuration {
            track_number,
            default_duration_ns,
        } => {
            let value =
                default_duration_ns.map_or_else(|| "missing".to_owned(), |ns| format!("{ns} ns"));
            format!("Track {track_number} has an invalid TrueHD default duration ({value}).")
        }
        Issue::TrueHdKeyframeOnMinorAu {
            track_number,
            block_index,
        } => format!(
            "Track {track_number}, block {block_index} marks a minor TrueHD access unit as a \
             keyframe."
        ),
        Issue::TrueHdMissingKeyframeOnMajorSync {
            track_number,
            block_index,
        } => format!(
            "Track {track_number}, block {block_index} lacks a keyframe flag at a TrueHD \
             major sync."
        ),
        Issue::TrueHdOutputTimingGap {
            track_number,
            block_index,
            expected_timing,
            actual_timing,
            delta_samples,
        } => format!(
            "Track {track_number}, block {block_index} has a TrueHD timing gap of \
             {delta_samples:+} samples. Expected {expected_timing}, found {actual_timing}."
        ),
        Issue::TrueHdCorruptCheckNibble {
            track_number,
            block_index,
            actual_fold,
        } => format!(
            "Track {track_number}, block {block_index} failed the TrueHD check nibble test \
             (fold {actual_fold:#x})."
        ),
        Issue::TrueHdCorruptRestartHeaderCrc {
            track_number,
            block_index,
            substream_index,
            expected,
            actual,
        }
        | Issue::TrueHdCorruptSubstreamParity {
            track_number,
            block_index,
            substream_index,
            expected,
            actual,
        }
        | Issue::TrueHdCorruptSubstreamCrc {
            track_number,
            block_index,
            substream_index,
            expected,
            actual,
        } => {
            let check = match issue {
                Issue::TrueHdCorruptRestartHeaderCrc { .. } => "restart header CRC",
                Issue::TrueHdCorruptSubstreamParity { .. } => "parity",
                _ => "CRC",
            };
            format!(
                "Track {track_number}, block {block_index}, substream {substream_index} \
                 failed the TrueHD {check} check. Expected {expected:#04x}, found {actual:#04x}."
            )
        }
        Issue::TrueHdMalformedAu {
            track_number,
            block_index,
            detail,
        } => format!(
            "Track {track_number}, block {block_index} has a malformed TrueHD access unit. \
             {detail}"
        ),
        Issue::UnprunedEmptyForcedPgsTrack { track_number } => {
            format!("Track {track_number} is empty. Remove this forced PGS track.")
        }
        Issue::NonForcedObjectInForcedPgs {
            track_number,
            block_index,
            object_index,
        } => format!(
            "Track {track_number}, block {block_index}, object {object_index} lacks the \
             forced flag on a forced PGS track."
        ),
        Issue::MalformedPgsSegment {
            track_number,
            block_index,
            detail,
        } => format!(
            "Track {track_number}, block {block_index} has a malformed PGS segment. {detail}"
        ),
        Issue::BigEndianLpcm { track_number } => {
            format!("Track {track_number} uses big-endian LPCM. Check the audio byte order.")
        }
        Issue::InvalidCueClusterPosition { cue_time, position } => {
            format!("Cue at time {cue_time} points to an invalid cluster position ({position}).")
        }
        Issue::IssueLimitReached => {
            "The verifier reached its reporting limit. More issues may exist.".into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{AlbumInfo, TitleTracks};
    use uvrip_domain::TitleInfo;

    fn sample_scan() -> ScanOutput {
        ScanOutput {
            disc_name: Some("Le Voyage".into()),
            titles: vec![TitleInfo {
                index: 7,
                name: "Main feature".into(),
                playlist: "00800.mpls".into(),
                duration_seconds: 5_461,
                chapters: 12,
                size_bytes: 5 << 29,
                selected: true,
                ..TitleInfo::default()
            }],
            selection_ids: std::collections::BTreeMap::new(),
            tracks: [(
                7,
                TitleTracks {
                    audio: vec![TrackInfo {
                        pid: 4352,
                        language: "fra".into(),
                        codec: "TrueHD".into(),
                        ..TrackInfo::default()
                    }],
                    subtitles: vec![TrackInfo {
                        pid: 4608,
                        codec: "PGS".into(),
                        ..TrackInfo::default()
                    }],
                },
            )]
            .into(),
            disc_type: None,
            album: None,
        }
    }

    #[test]
    fn scan_aligns_the_title_index_and_shows_track_numbers_accepted_by_rip() {
        let plain = scan("/dev/sr0", &sample_scan(), false, 80);
        let mut rows = plain.lines().skip_while(|line| !line.contains("Index"));
        let header = rows.next().unwrap();
        let title = rows.next().unwrap();
        for (label, value) in [
            ("Duration", "01:31:01"),
            ("Playlist", "00800.mpls"),
            ("Title", "Main feature"),
        ] {
            assert_eq!(header.find(label).unwrap(), title.find(value).unwrap());
        }
        assert!(title.contains("* 7"));
        assert!(title.contains("2.5 GiB"));
        assert!(title.contains("12"));
        assert!(plain.contains("4352 fra TrueHD"));
        assert!(plain.contains("4608 und PGS"));
        assert!(plain.contains("uvrip rip --device /dev/sr0 --title 7 --output ./rips"));
        assert!(!plain.contains('\x1b'));
        let colored = scan("/dev/sr0", &sample_scan(), true, 80);
        assert!(colored.contains("\x1b[1;38;5;118m"));
        assert_eq!(
            colored
                .replace("\x1b[1;38;5;118m", "")
                .replace("\x1b[0m", "")
                .replace("\x1b[1m", "")
                .replace("\x1b[38;5;245m", ""),
            plain
        );
    }

    #[test]
    fn compact_scan_wraps_unicode_and_does_not_inject_controls_or_commands() {
        let mut output = sample_scan();
        let name = "東京映画特別版".repeat(7);
        output.disc_name = Some(name.clone());
        output.tracks.get_mut(&7).unwrap().audio.push(TrackInfo {
            pid: 4353,
            language: "deu".into(),
            codec: "DTS-HD MA".into(),
            ..TrackInfo::default()
        });
        output.titles[0].playlist = "a\x1b[2J\n".into();
        output.titles[0].selected = false;
        let source = "$(untrusted)";
        let text = scan(source, &output, false, 36);
        assert!(text.lines().all(|line| line.chars().count() <= 36));
        assert!(text.split_whitespace().collect::<String>().contains(&name));
        assert_eq!(text.matches(source).count(), 1);
        assert!(!text.contains("Suggested"));
        assert!(!text.contains('\x1b'));
        assert!(text.contains("12 chapters"));
        assert!(text.contains("4353 deu DTS-HD MA"));
    }

    #[test]
    fn local_source_reports_format_without_a_firmware_claim() {
        let info = CompatibilityInfo {
            product: "UDF Optical Image".into(),
            status: "ready".into(),
            firmware_version: "N/A".into(),
            firmware_type: "UDF 2.50/2.60".into(),
            drive_init_status: "Not required".into(),
            ..CompatibilityInfo::default()
        };
        let report = compatibility(&info, false, 60);
        assert!(report.contains("UDF 2.50/2.60"));
        assert!(report.contains("Not required"));
        assert!(!report.contains("Firmware"));
    }

    #[test]
    fn empty_lists_do_not_prompt_for_nonexistent_drives_or_titles() {
        let mut output = sample_scan();
        output.titles.clear();
        let report = scan("mock://", &output, false, 80);
        assert!(report.contains("No titles found"));
        assert!(!report.contains("--title"));
        let report = drives(&[], false, 80, false);
        assert!(report.contains("No optical drives found"));
        assert!(!report.contains("--device"));
    }

    #[test]
    fn drive_and_file_names_cannot_override_report_lines() {
        let drive = DriveInfo {
            device: "/dev/sr0".into(),
            name: "Drive\r\nname".into(),
            disc_name: "Film".into(),
            status_text: "Disc ready: Film".into(),
            ..DriveInfo::default()
        };
        let report = drives(&[drive], false, 80, false);
        assert_eq!(report.matches("Film").count(), 1);
        assert!(report.contains("uvrip scan --device /dev/sr0"));
        assert!(!report.contains('\r'));
        let saved = rip(
            Path::new("rips/Movie\u{202e}\x1b\x07.mkv"),
            false,
            80,
            false,
        );
        assert!(saved.contains("rips/Movie.mkv"));
        assert!(saved.contains("uvrip verify-mkv <path>"));
    }

    #[test]
    fn examples_keep_mock_drives_and_outputs_separate_from_real_ones() {
        use crate::protocol::{EngineBackend, MockBackend};
        let backend = MockBackend::default();
        let report = drives(&backend.drives().unwrap(), false, 80, true);
        assert!(report.contains("uvrip scan --device mock://"));
        assert!(!report.contains("--device /dev/sr0"));
        let info = backend.compatibility("mock://").unwrap();
        assert!(compatibility(&info, false, 80).contains("1.00 Stock"));
        let path = Path::new("./rips/title_00.mkv");
        assert!(!rip(path, false, 80, true).contains("verify-mkv"));
        assert!(rip(path, false, 80, false).contains("uvrip verify-mkv ./rips/title_00.mkv"));
    }

    #[test]
    fn examples_omit_ambiguous_title_numbers_and_unsafe_arguments() {
        let mut output = sample_scan();
        output.titles.push(TitleInfo {
            index: 21,
            selected: true,
            ..TitleInfo::default()
        });
        for device in ["-x", "a b", "a;b", "$(foo)", "a\nb", "%PATH%", "a'b"] {
            let text = scan(device, &output, false, 80);
            assert!(text.contains("uvrip rip --device <source> --title <index> --output ./rips"));
        }
    }

    #[test]
    fn verification_shows_the_actual_tracks_and_explains_split_video_layers() {
        use uvrip_testgen::mkv_fixtures::{dual_hevc_tracks, valid_dv_p7_stdl_mkv};
        let path = Path::new("film.mkv");
        let valid = uvrip_mkv_verify::verify_mkv_bytes(&valid_dv_p7_stdl_mkv().bytes).unwrap();
        let text = verify(path, &valid, false, 80);
        assert!(text.contains("MKV check passed"));
        assert!(text.contains("1 track"));
        assert!(text.contains("V_MPEGH/ISO/HEVC"));
        assert!(text.contains("2 blocks"));
        let compact = verify(path, &valid, false, 24);
        assert!(compact.lines().all(|line| line.len() <= 24));

        let invalid = uvrip_mkv_verify::verify_mkv_bytes(&dual_hevc_tracks().bytes).unwrap();
        let text = verify(path, &invalid, false, 80);
        assert!(text.contains("MKV check failed"));
        assert!(text.contains("HEVC tracks [1, 2]"));
    }

    #[test]
    fn verification_retains_issue_locations_values_and_truncation_warning() {
        let report = VerifyReport {
            passed: false,
            timestamp_scale_ns: None,
            tracks: vec![],
            issues: vec![
                VerifyIssue::TrueHdOutputTimingGap {
                    track_number: 4,
                    block_index: 123,
                    expected_timing: 765,
                    actual_timing: 725,
                    delta_samples: -40,
                },
                VerifyIssue::IssueLimitReached,
            ],
            tags: vec![],
        };
        let text = verify(Path::new("film.mkv"), &report, false, 48);
        assert!(text.lines().all(|line| line.len() <= 48));
        let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for value in [
            "Track 4",
            "block 123",
            "-40 samples",
            "Expected 765, found 725",
            "reporting limit",
        ] {
            assert!(words.contains(value), "{words}");
        }
    }

    #[test]
    fn pure_audio_scan_and_detailed_audio_rip_display_metrics_and_tracks() {
        use crate::protocol::AudioOutputEntry;
        let mut scan_out = sample_scan();
        scan_out.disc_type = Some(DiscType::BdAudio);
        scan_out.album = Some(AlbumInfo {
            title: Some("Pure Album".into()),
            artist: Some("The Quartet".into()),
            catalog_number: None,
            chapters: std::collections::BTreeMap::new(),
            ..AlbumInfo::default()
        });
        scan_out.tracks.get_mut(&7).unwrap().audio[0].channels = Some("2.0".into());
        scan_out.tracks.get_mut(&7).unwrap().audio[0].sample_rate_hz = Some(96_000);
        let scan_text = scan("/dev/sr0", &scan_out, false, 80);
        let scan_words = scan_text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(scan_text.contains("Pure Audio Blu-ray"));
        assert!(scan_text.contains("The Quartet"));
        assert!(scan_text.contains("4352 fra TrueHD 2.0 96kHz"));
        assert!(scan_words.contains("--audio-format flac --split-chapters"));

        let rip_out = RipOutput {
            path: Path::new("./album").to_path_buf(),
            outputs: vec![
                AudioOutputEntry {
                    path: "./album/01 - Overture.flac".into(),
                    track_number: 1,
                    title: "Overture".into(),
                    codec: "FLAC".into(),
                    duration_ns: 185_000_000_000,
                    sha256: "0".repeat(64),
                    dr14: Some(13),
                    loudness_lufs: Some(-15.4),
                    true_peak_dbtp: Some(-0.6),
                    ..AudioOutputEntry::default()
                },
                AudioOutputEntry {
                    path: "./album/02 - Finale.flac".into(),
                    track_number: 2,
                    title: "Finale".into(),
                    codec: "FLAC".into(),
                    duration_ns: 240_000_000_000,
                    sha256: "1".repeat(64),
                    dr14: Some(11),
                    loudness_lufs: Some(-14.1),
                    true_peak_dbtp: Some(-0.3),
                    ..AudioOutputEntry::default()
                },
            ],
            dr_report_path: Some(Path::new("./album/dr.txt").to_path_buf()),
            album_dr: Some(12),
            cue_path: None,
            log_path: None,
        };
        let rip_text = rip_detailed(&rip_out, false, 90, false);
        assert!(rip_text.contains("Audio rip complete"));
        assert!(rip_text.contains("2 tracks"));
        assert!(rip_text.contains("DR12"));
        assert!(rip_text.contains("./album/dr.txt"));
        assert!(rip_text.contains("Overture"));
        assert!(rip_text.contains("DR13"));
        assert!(rip_text.contains("-15.4 LUFS"));
        assert!(rip_text.contains("-0.6 dBTP"));
        assert!(!rip_text.contains("verify-mkv"));
    }

    #[test]
    fn sacd_scan_display_omits_bluray_pid_hint() {
        // Regression: SACD scans must not print Blu-ray --audio-pids/--subtitle-pids guidance.
        let mut scan_out = sample_scan();
        scan_out.disc_type = Some(DiscType::Sacd);
        scan_out.album = Some(AlbumInfo {
            title: Some("Synthetic Sessions".into()),
            artist: Some("The Test Quartet".into()),
            catalog_number: Some("UVR-SACD-001".into()),
            chapters: std::collections::BTreeMap::new(),
            ..AlbumInfo::default()
        });
        let text = scan("sacd://192.168.1.50:2002", &scan_out, false, 80);
        assert!(text.contains("Super Audio CD (SACD)"));
        assert!(text.contains("UVR-SACD-001"));
        assert!(text.contains("SACD detected."));
        assert!(!text.contains("--audio-pids"));
        assert!(!text.contains("--subtitle-pids"));
    }
}
