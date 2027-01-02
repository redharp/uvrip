//! Structured archival CD-DA extraction `.log` report generator.

use std::fmt::Write as _;

use crate::ripper::CddaRipSummary;
use crate::toc::Msf;

/// Formats a structured archival CD-DA extraction `.log` report capturing drive settings,
/// read offset, cache defeat, TOC, offline verification digests (`MusicBrainz`, `AccurateRip` v1/v2,
/// CTDB TOCID + GF(2^16) RS parity), per-track copy/test CRCs, C2/retry statistics,
/// pre-emphasis/HDCD metadata, and DR14 / EBU R128 loudness measurements.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn format_rip_log(summary: &CddaRipSummary, uvrip_version: &str) -> String {
    let scan = &summary.scan;
    let mut out = String::new();

    let _ = writeln!(
        out,
        "UVRIP CD-DA Archival Extraction Log (v{uvrip_version})"
    );
    let _ = writeln!(
        out,
        "=========================================================================================="
    );
    let _ = writeln!(out, "Used drive              : {}", scan.drive_identity);
    let _ = writeln!(
        out,
        "Read mode               : {}",
        if summary.secure_mode {
            "Secure (multi-pass with displacement-seek cache defeat)"
        } else {
            "Burst (single-pass)"
        }
    );
    let _ = writeln!(
        out,
        "Utilize C2 pointers     : {}",
        if summary.c2_enabled { "Yes" } else { "No" }
    );
    let _ = writeln!(
        out,
        "Read offset correction  : {:+} samples",
        summary.read_offset_samples
    );
    let _ = writeln!(
        out,
        "Overread Lead-In/Out    : Lead-In={} / Lead-Out={}",
        overread_label(summary.overread_leadin_supported),
        overread_label(summary.overread_leadout_supported)
    );
    let _ = writeln!(
        out,
        "Defeat audio cache      : {}",
        if summary.cache_defeated {
            "Yes (>= 10,000 LBA displacement seek)"
        } else {
            "No (burst mode)"
        }
    );
    let _ = writeln!(
        out,
        "Audio format            : {} (16-bit / 44.1 kHz archival)",
        summary.output_format.extension().to_ascii_uppercase()
    );
    if let Some(album) = summary.album_title.as_deref() {
        let _ = writeln!(out, "Album                   : {album}");
    }
    if let Some(artist) = summary.artist.as_deref() {
        let _ = writeln!(out, "Artist                  : {artist}");
    }
    if let Some(mcn) = scan.mcn.as_deref() {
        let _ = writeln!(out, "Catalog / MCN           : {mcn}");
    }
    if scan.toc.is_cd_extra {
        let _ = writeln!(
            out,
            "Disc layout             : Blue Book CD-Extra (Session 1 audio Lead-Out LBA {}, {} data track(s) skipped)",
            scan.toc.audio_leadout_lba,
            scan.toc.data_tracks.len()
        );
    }
    if let Some(htoa) = &scan.htoa {
        let _ = writeln!(
            out,
            "Hidden Track One Audio  : {} ({} sectors, peak={})",
            if htoa.has_audio {
                "Detected (non-silent audio)"
            } else {
                "Silent pre-gap"
            },
            htoa.sectors,
            htoa.peak_sample
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "Offline Verification Digests (zero network calls):");
    let _ = writeln!(
        out,
        "  MusicBrainz DiscID    : {}",
        scan.disc_ids.musicbrainz_discid
    );
    let _ = writeln!(
        out,
        "  FreeDB / CDDB DiscID  : {}",
        scan.disc_ids.cddb_discid
    );
    let _ = writeln!(
        out,
        "  AccurateRip DiscIDs   : ID1={:08x}  ID2={:08x}  Key={}",
        scan.disc_ids.accuraterip_disc_id1,
        scan.disc_ids.accuraterip_disc_id2,
        scan.disc_ids.accuraterip_lookup_key
    );
    let _ = writeln!(
        out,
        "  CTDB TOCID            : {}",
        scan.disc_ids.ctdb_tocid
    );
    if let Some(ctdb) = &summary.ctdb_parity {
        let syn_hex: String = ctdb
            .syndromes
            .iter()
            .map(|s| format!("{s:04x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(out, "  CTDB Disc CRC32       : {:08X}", ctdb.disc_crc32);
        let _ = writeln!(
            out,
            "  CTDB RS Parity        : npar={} stride={} syndromes=[{}]",
            ctdb.npar, ctdb.stride_samples, syn_hex
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "TOC of the extracted CD:");
    let _ = writeln!(
        out,
        "  Track |   Start  |  Length  | Start sector | End sector | Pre-gap | Pre-emph | ISRC"
    );
    let _ = writeln!(
        out,
        "  ----------------------------------------------------------------------------------------"
    );
    for t in &scan.tracks {
        let pre_str = match (t.pre_emphasis_toc, t.pre_emphasis_subchannel) {
            (true, true) => "TOC+SubQ",
            (true, false) => "TOC",
            (false, true) => "SubQ",
            (false, false) => "No",
        };
        let _ = writeln!(
            out,
            "   {:>2}   | {} | {} | {:>12} | {:>10} | {:>7} | {:<8} | {}",
            t.number,
            Msf::from_relative_sectors(t.index01_lba),
            Msf::from_relative_sectors(t.length_sectors),
            t.index01_lba,
            t.end_lba.saturating_sub(1),
            t.pregap_sectors,
            pre_str,
            t.isrc.as_deref().unwrap_or("-")
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "Track Extraction Results:");
    let _ = writeln!(
        out,
        "------------------------------------------------------------------------------------------"
    );
    for track in &summary.tracks {
        let _ = writeln!(out, "Track {:02} — {}", track.track_number, track.title);
        let _ = writeln!(
            out,
            "  Filename              : {}",
            track.archival_path.display()
        );
        if let Some(deemph) = &track.deemphasized_path {
            let _ = writeln!(out, "  De-emphasized 24-bit  : {}", deemph.display());
        }
        if let Some(hdcd_path) = &track.hdcd_decoded_path {
            let _ = writeln!(out, "  HDCD Decoded 24-bit   : {}", hdcd_path.display());
        }
        let _ = writeln!(out, "  Copy CRC32            : {:08X}", track.copy_crc32);
        if let Some(test_crc) = track.test_crc32 {
            let _ = writeln!(
                out,
                "  Test CRC32            : {:08X} ({})",
                test_crc,
                if test_crc == track.copy_crc32 {
                    "MATCH"
                } else {
                    "RECOVERED"
                }
            );
        }
        let _ = writeln!(
            out,
            "  AccurateRip v1 / v2   : {:08X} / {:08X}",
            track.accuraterip.v1, track.accuraterip.v2
        );
        let _ = writeln!(
            out,
            "  Sector Verification   : retries={}  c2_errors={}  suspicious_sectors={}",
            track.retries_performed, track.c2_error_sectors, track.suspicious_sectors
        );
        let _ = writeln!(
            out,
            "  Pre-emphasis / HDCD   : Pre-emphasis={}  HDCD={}",
            if track.pre_emphasis { "Yes" } else { "No" },
            if track.hdcd.detected {
                let pkt_label = match track.hdcd.packet_type {
                    Some(uvrip_audio_dsp::hdcd::HdcdPacketType::TypeA) => "TypeA",
                    Some(uvrip_audio_dsp::hdcd::HdcdPacketType::TypeB) => "TypeB",
                    None => "Unknown",
                };
                format!(
                    "Yes ({pkt_label}, PE={}, LLE={:.1} dB, TF={})",
                    if track.hdcd.peak_extend_ever {
                        "on"
                    } else {
                        "off"
                    },
                    track.hdcd.max_gain_adj_db,
                    if track.hdcd.transient_filter_detected {
                        "on"
                    } else {
                        "off"
                    }
                )
            } else {
                "No".to_owned()
            }
        );
        if let Some(dr) = &track.metrics.dr14 {
            let _ = writeln!(
                out,
                "  Dynamic Range         : DR{} (exact {:.2}, peak {:+.2} dBFS, RMS {:+.2} dBFS)",
                dr.dr_score, dr.dr_exact, dr.peak_dbfs, dr.rms_dbfs
            );
        }
        if let Some(loud) = &track.metrics.loudness {
            let _ = writeln!(
                out,
                "  EBU R128 Loudness     : {:+.2} LUFS  LRA {:.2} LU  True Peak {:+.2} dBTP  RG {:+.2} dB",
                loud.integrated_lufs,
                loud.loudness_range_lu,
                loud.true_peak_dbtp,
                loud.replaygain_db
            );
        }
        let _ = writeln!(out, "  SHA-256               : {}", track.metrics.sha256);
        let _ = writeln!(out);
    }

    let total_retries: u32 = summary.tracks.iter().map(|t| t.retries_performed).sum();
    let total_c2: u32 = summary.tracks.iter().map(|t| t.c2_error_sectors).sum();
    let total_suspicious: u32 = summary.tracks.iter().map(|t| t.suspicious_sectors).sum();
    let _ = writeln!(
        out,
        "=========================================================================================="
    );
    let _ = writeln!(
        out,
        "Summary: {} track(s) extracted, retries={}, c2_error_sectors={}, suspicious_sectors={}",
        summary.tracks.len(),
        total_retries,
        total_c2,
        total_suspicious
    );
    if let Some(album_dr) = summary.album_dr_score {
        let _ = writeln!(out, "Official Album DR value : DR{album_dr}");
    }
    if total_suspicious == 0 {
        let _ = writeln!(
            out,
            "Status                  : No unverified/suspicious sectors"
        );
    } else {
        let _ = writeln!(
            out,
            "Status                  : Completed with {total_suspicious} suspicious sector(s) — check playback"
        );
    }
    out
}

const fn overread_label(state: Option<bool>) -> &'static str {
    match state {
        Some(true) => "Supported",
        Some(false) => "Zero-padded fallback",
        None => "Not needed",
    }
}
