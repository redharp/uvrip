//! Standard EAC / CUETools-compatible `.cue` sheet generator for CD-DA archival rips.

use std::fmt::Write as _;

use crate::pregap::CddaDiscScan;
use crate::toc::Msf;

/// Per-track file mapping supplied when formatting a track-mode `.cue` sheet.
#[derive(Debug, Clone)]
pub struct CueTrackFile {
    pub track_number: u8,
    /// Relative audio filename (e.g. `"01 - Opening Theme.flac"`).
    pub filename: String,
    /// Optional separate HTOA filename (when Track 1 `INDEX 00` was extracted separately).
    pub htoa_filename: Option<String>,
}

fn escape_cue_str(raw: &str) -> String {
    raw.replace('"', "'")
        .replace(['\r', '\n'], " ")
        .trim()
        .to_owned()
}

fn write_track_metadata(
    out: &mut String,
    scan: &CddaDiscScan,
    track: &crate::pregap::ScannedTrack,
    artist_override: Option<&str>,
) {
    let _ = writeln!(out, "  TRACK {:02} AUDIO", track.number);

    let track_title = track
        .title
        .as_deref()
        .map(escape_cue_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Track {:02}", track.number));
    let track_performer = track
        .performer
        .as_deref()
        .or(artist_override)
        .or(scan.cd_text.album_performer.as_deref())
        .map(escape_cue_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown Artist".to_owned());
    let _ = writeln!(out, "    TITLE \"{track_title}\"");
    let _ = writeln!(out, "    PERFORMER \"{track_performer}\"");

    if let Some(songwriter) = track
        .songwriter
        .as_deref()
        .map(escape_cue_str)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "    SONGWRITER \"{songwriter}\"");
    }

    let mut flags = Vec::new();
    if track.pre_emphasis {
        flags.push("PRE");
    }
    if track.digital_copy_permitted {
        flags.push("DCP");
    }
    if track.four_channel {
        flags.push("4CH");
    }
    if !flags.is_empty() {
        let _ = writeln!(out, "    FLAGS {}", flags.join(" "));
    }

    if let Some(isrc) = track.isrc.as_deref().filter(|s| !s.trim().is_empty()) {
        let _ = writeln!(out, "    ISRC {}", isrc.trim());
    }
}

/// Formats a standard archival EAC/CUETools `.cue` sheet (append-gaps-to-previous-track
/// layout matching `AccurateRip` and CTDB track boundaries) containing `CATALOG`, `ISRC`,
/// `FLAGS PRE`, `PREGAP`, `INDEX 00`/`01`, `REM DISCID`, `REM MUSICBRAINZ_DISCID`,
/// `REM CTDB_TOCID`, and `REM COMMENT`.
#[must_use]
pub fn format_cue_sheet(
    scan: &CddaDiscScan,
    track_files: &[CueTrackFile],
    album_title_override: Option<&str>,
    artist_override: Option<&str>,
    uvrip_version: &str,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "REM DISCID {}",
        scan.disc_ids.cddb_discid.to_ascii_uppercase()
    );
    let _ = writeln!(
        out,
        "REM MUSICBRAINZ_DISCID {}",
        scan.disc_ids.musicbrainz_discid
    );
    let _ = writeln!(out, "REM CTDB_TOCID {}", scan.disc_ids.ctdb_tocid);
    let _ = writeln!(
        out,
        "REM ACCURATERIP_ID {}",
        scan.disc_ids.accuraterip_lookup_key
    );
    if scan.toc.is_cd_extra {
        let _ = writeln!(out, "REM SESSION 01 AUDIO (CD-EXTRA)");
    }
    let _ = writeln!(out, "REM COMMENT \"UVRIP {uvrip_version}\"");

    if let Some(mcn) = scan.mcn.as_deref().filter(|s| !s.trim().is_empty()) {
        let _ = writeln!(out, "CATALOG {}", mcn.trim());
    }
    let album_artist = artist_override
        .or(scan.cd_text.album_performer.as_deref())
        .unwrap_or("Unknown Artist");
    let album_title = album_title_override
        .or(scan.cd_text.album_title.as_deref())
        .unwrap_or("Unknown Album");
    let _ = writeln!(out, "PERFORMER \"{}\"", escape_cue_str(album_artist));
    let _ = writeln!(out, "TITLE \"{}\"", escape_cue_str(album_title));

    let mut pending_header_written = false;
    for (idx, track) in scan.tracks.iter().enumerate() {
        let Some(file_entry) = track_files.iter().find(|f| f.track_number == track.number) else {
            continue;
        };

        let _ = writeln!(
            out,
            "FILE \"{}\" WAVE",
            escape_cue_str(&file_entry.filename)
        );
        if !pending_header_written {
            write_track_metadata(&mut out, scan, track, artist_override);
        }
        pending_header_written = false;

        if idx == 0 && track.pregap_sectors > 0 {
            if let Some(htoa_name) = file_entry.htoa_filename.as_deref() {
                let _ = writeln!(out, "    REM HTOA_FILE \"{}\"", escape_cue_str(htoa_name));
            }
            let _ = writeln!(
                out,
                "    PREGAP {}",
                Msf::from_relative_sectors(track.pregap_sectors)
            );
        }
        let _ = writeln!(out, "    INDEX 01 00:00:00");

        // If the next track has an INDEX 00 pre-gap appended to the tail of this track's file,
        // emit its TRACK header and INDEX 00 position inside this file before opening the next FILE.
        if let Some(next_track) = scan.tracks.get(idx + 1) {
            if next_track.pregap_sectors > 0
                && track_files
                    .iter()
                    .any(|f| f.track_number == next_track.number)
            {
                if let Some(next_i00) = next_track.index00_lba {
                    if next_i00 >= track.index01_lba && next_i00 < track.end_lba {
                        let gap_offset = next_i00 - track.index01_lba;
                        write_track_metadata(&mut out, scan, next_track, artist_override);
                        let _ = writeln!(
                            out,
                            "    INDEX 00 {}",
                            Msf::from_relative_sectors(gap_offset)
                        );
                        pending_header_written = true;
                    }
                }
            }
        }
    }

    out
}
