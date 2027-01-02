//! Binary-search Q sub-channel pre-gap (`INDEX 00`) scanner, Hidden Track One
//! Audio (HTOA) detector, dual TOC + Q-subchannel Pre-emphasis detector, and
//! complete CD-DA disc scanner (`scan_cdda_disc`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uvrip_scsi::{
    CddaReadOptions, CddaTransport, SubChannelFormat, TocFormat, CDDA_SUBCHANNEL_Q_BYTES,
};

use crate::cdtext::{parse_cdtext, parse_subchannel_isrc, parse_subchannel_mcn, CdTextMetadata};
use crate::toc::{
    parse_formatted_toc, parse_full_toc, DiscToc, Msf, OfflineDiscIds, SECTORS_PER_SECOND,
};
use crate::CddaError;

/// Peak sample threshold above which Track 1 `INDEX 00` pre-gap audio counts as non-silent HTOA.
const HTOA_AUDIO_PEAK_THRESHOLD: u16 = 16;

/// Parsed fields from one 16-byte MMC Formatted Q sub-channel block (`READ CD` mode `0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormattedQSubchannel {
    /// 4-bit Control nibble (Byte 0 bits 7..4): bit 0 = pre-emphasis, bit 1 = DCP, bit 2 = data, bit 3 = 4-ch.
    pub control: u8,
    /// 4-bit ADR nibble (Byte 0 bits 3..0): `1` = track/index position.
    pub adr: u8,
    /// Track number (`1..=99`).
    pub track: u8,
    /// Index number (`0` = pre-gap `INDEX 00`, `1` = `INDEX 01`, `2..=99` = sub-index).
    pub index: u8,
    /// Track-relative MSF.
    pub rel_msf: Msf,
    /// Disc-absolute MSF.
    pub abs_msf: Msf,
}

impl FormattedQSubchannel {
    /// Parses one 16-byte Formatted Q sub-channel response block (MMC-5 Table 350).
    #[must_use]
    pub const fn parse(raw: &[u8; CDDA_SUBCHANNEL_Q_BYTES]) -> Self {
        let control = raw[0] >> 4;
        let adr = raw[0] & 0x0F;
        Self {
            control,
            adr,
            track: raw[1],
            index: raw[2],
            rel_msf: Msf {
                minutes: raw[3],
                seconds: raw[4],
                frames: raw[5],
            },
            abs_msf: Msf {
                minutes: raw[7],
                seconds: raw[8],
                frames: raw[9],
            },
        }
    }

    /// Encodes a 16-byte Formatted Q sub-channel block (for synthetic test drives / fixtures).
    #[must_use]
    pub const fn encode(self) -> [u8; CDDA_SUBCHANNEL_Q_BYTES] {
        let mut out = [0u8; CDDA_SUBCHANNEL_Q_BYTES];
        out[0] = ((self.control & 0x0F) << 4) | (self.adr & 0x0F);
        out[1] = self.track;
        out[2] = self.index;
        out[3] = self.rel_msf.minutes;
        out[4] = self.rel_msf.seconds;
        out[5] = self.rel_msf.frames;
        out[6] = 0;
        out[7] = self.abs_msf.minutes;
        out[8] = self.abs_msf.seconds;
        out[9] = self.abs_msf.frames;
        out
    }

    /// Returns `true` when Q-subchannel Control bit 0 flags 50/15 µs pre-emphasis on an audio track.
    #[must_use]
    pub const fn pre_emphasis(self) -> bool {
        (self.control & 0x04) == 0 && (self.control & 0x01) != 0
    }
}

/// Hidden Track One Audio (HTOA) scan summary when Track 1 `INDEX 01 > LBA 0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtoaInfo {
    pub start_lba: u32,
    pub end_lba: u32,
    pub sectors: u32,
    pub duration_ns: u64,
    pub has_audio: bool,
    pub peak_sample: u16,
}

/// Per-track scan details combining TOC, Q-subchannel pre-gap, dual-source pre-emphasis,
/// CD-Text, and ISRC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ScannedTrack {
    /// 1-based CD track number (`1..=99`).
    pub number: u8,
    /// Optional `INDEX 00` pre-gap start LBA when a pre-gap precedes `INDEX 01`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index00_lba: Option<u32>,
    /// `INDEX 01` start LBA from TOC.
    pub index01_lba: u32,
    /// Exclusive ending LBA (next track's `INDEX 01` or Session 1 audio Lead-Out).
    pub end_lba: u32,
    /// Pre-gap length in sectors (`index01_lba - index00_lba`, `0` when absent).
    pub pregap_sectors: u32,
    /// Track `INDEX 01` length in sectors.
    pub length_sectors: u32,
    /// Duration in nanoseconds.
    pub duration_ns: u64,
    /// Raw TOC control nibble.
    pub toc_control: u8,
    /// Pre-emphasis flag present in the disc TOC control nibble (`control & 0x01`).
    pub pre_emphasis_toc: bool,
    /// Pre-emphasis flag detected inside the Q sub-channel (`control & 0x01`), catching
    /// early 1980s CBS/Sony/Denon/EMI pressings that omit the TOC flag.
    pub pre_emphasis_subchannel: bool,
    /// Effective pre-emphasis status (`pre_emphasis_toc || pre_emphasis_subchannel`).
    pub pre_emphasis: bool,
    /// Digital Copy Permitted flag.
    pub digital_copy_permitted: bool,
    /// Four-channel audio flag.
    pub four_channel: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub songwriter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isrc: Option<String>,
}

/// Complete read-only CD-DA scan report produced by [`scan_cdda_disc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CddaDiscScan {
    pub drive_identity: String,
    pub toc: DiscToc,
    pub disc_ids: OfflineDiscIds,
    pub cd_text: CdTextMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htoa: Option<HtoaInfo>,
    pub tracks: Vec<ScannedTrack>,
    /// Number of Q-subchannel sector probes performed during pre-gap / pre-emphasis scanning.
    pub q_probes_issued: u32,
}

impl CddaDiscScan {
    /// Returns `true` if any audio track has pre-emphasis flagged in TOC or Q sub-channel.
    #[must_use]
    pub fn any_pre_emphasis(&self) -> bool {
        self.tracks.iter().any(|t| t.pre_emphasis)
    }

    /// Returns `true` when non-silent Hidden Track One Audio was detected.
    #[must_use]
    pub fn has_htoa_audio(&self) -> bool {
        self.htoa.as_ref().is_some_and(|h| h.has_audio)
    }
}

/// Probes one sector's Mode-1 (`ADR = 1`) Q sub-channel, returning `(actual_lba, q)`.
///
/// Steps downward before upward (`lba`, `lba - 1`, `lba + 1`, `lba - 2`, `lba + 2`) if an
/// interleaved Mode-2 (MCN) or Mode-3 (ISRC) Q packet occupies `lba`, so binary-search
/// `INDEX 00` detection cannot overshoot 1 sector early when Mode-2/3 sits at `index00_lba - 1`.
fn probe_mode1_q<T: CddaTransport>(
    transport: &mut T,
    lba: u32,
    min_lba: u32,
    max_lba_exclusive: u32,
    q_probes: &mut u32,
) -> Option<(u32, FormattedQSubchannel)> {
    let candidates = [
        Some(lba),
        lba.checked_sub(1).filter(|&v| v >= min_lba),
        lba.checked_add(1).filter(|&v| v < max_lba_exclusive),
        lba.checked_sub(2).filter(|&v| v >= min_lba),
        lba.checked_add(2).filter(|&v| v < max_lba_exclusive),
    ];
    for cand in candidates.into_iter().flatten() {
        *q_probes = q_probes.saturating_add(1);
        let Ok(res) = transport.read_cd(
            i32::try_from(cand).unwrap_or(i32::MAX),
            1,
            CddaReadOptions::audio_with_q(),
        ) else {
            continue;
        };
        if let Some(q_bytes) = res.subchannel_q.and_then(|v| v.into_iter().next()) {
            let q = FormattedQSubchannel::parse(&q_bytes);
            if q.adr == 1 {
                return Some((cand, q));
            }
        }
    }
    None
}

/// Binary-searches `[prev_start, track_start - 1]` in `O(log N)` reads to locate the exact
/// first sector of `track_number` `INDEX 00` pre-gap, returning `None` if no pre-gap exists.
pub fn find_track_pregap_index00<T: CddaTransport>(
    transport: &mut T,
    track_number: u8,
    prev_track_start: u32,
    track_start: u32,
    q_probes: &mut u32,
) -> Option<u32> {
    if track_start <= prev_track_start {
        return None;
    }
    let last_before = track_start - 1;
    let (_, boundary_q) = probe_mode1_q(
        transport,
        last_before,
        prev_track_start,
        track_start,
        q_probes,
    )?;
    if boundary_q.track != track_number || boundary_q.index != 0 {
        return None;
    }

    // Binary search for the smallest LBA in [prev_track_start, last_before] carrying
    // (track == track_number, index == 0), using the actual Mode-1 LBA returned by
    // `probe_mode1_q` so interleaved Mode-2/3 Q frames never bias the boundary early.
    let mut lo = prev_track_start;
    let mut hi = last_before;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match probe_mode1_q(transport, mid, prev_track_start, track_start, q_probes) {
            Some((actual_lba, q)) if q.track == track_number && q.index == 0 => {
                if actual_lba < hi {
                    hi = actual_lba;
                } else {
                    // `mid` had no Mode-1 Q and the nearest Mode-1 Q in INDEX 00 was already `hi`.
                    lo = mid + 1;
                }
            }
            Some((actual_lba, _)) => {
                lo = actual_lba.max(mid).saturating_add(1).min(hi);
            }
            None => {
                lo = mid + 1;
            }
        }
    }
    Some(lo)
}

/// Scans `0..track1_start_lba` for Hidden Track One Audio (HTOA) by sampling audio sectors
/// and checking whether peak amplitude exceeds the digital silence threshold.
pub fn detect_htoa<T: CddaTransport>(transport: &mut T, track1_start_lba: u32) -> Option<HtoaInfo> {
    if track1_start_lba == 0 {
        return None;
    }
    let sectors = track1_start_lba;
    let duration_ns = (u64::from(sectors) * 1_000_000_000) / u64::from(SECTORS_PER_SECOND);

    // Sample up to 32 evenly spaced sectors across the Track 1 pre-gap (or all sectors when <= 32).
    let sample_points = sectors.min(32);
    let mut peak_sample = 0u16;
    for i in 0..sample_points {
        let lba = if sample_points == sectors {
            i
        } else {
            ((u64::from(i) * u64::from(sectors - 1)) / u64::from(sample_points - 1)) as u32
        };
        if let Ok(res) = transport.read_cd(
            i32::try_from(lba).unwrap_or(i32::MAX),
            1,
            CddaReadOptions::audio_only(),
        ) {
            for sample_bytes in res.audio.as_chunks::<2>().0 {
                let abs = i16::from_le_bytes(*sample_bytes).unsigned_abs();
                if abs > peak_sample {
                    peak_sample = abs;
                }
            }
        }
        if peak_sample > HTOA_AUDIO_PEAK_THRESHOLD {
            break;
        }
    }

    Some(HtoaInfo {
        start_lba: 0,
        end_lba: track1_start_lba,
        sectors,
        duration_ns,
        has_audio: peak_sample > HTOA_AUDIO_PEAK_THRESHOLD,
        peak_sample,
    })
}

/// Probes Q sub-channel inside a track's `INDEX 01` body to detect Q-subchannel-only
/// pre-emphasis flags (common on early 1980s CBS/Sony/Denon/EMI CD pressings).
fn probe_track_subchannel_pre_emphasis<T: CddaTransport>(
    transport: &mut T,
    track_start: u32,
    track_end: u32,
    q_probes: &mut u32,
) -> bool {
    let len = track_end.saturating_sub(track_start);
    if len == 0 {
        return false;
    }
    let probe_offsets = [
        track_start.saturating_add(1).min(track_end - 1),
        track_start.saturating_add(len / 2).min(track_end - 1),
    ];
    let mut seen_pre = 0u8;
    let mut seen_total = 0u8;
    for lba in probe_offsets {
        if let Some((_, q)) = probe_mode1_q(transport, lba, track_start, track_end, q_probes) {
            seen_total += 1;
            if q.pre_emphasis() {
                seen_pre += 1;
            }
        }
    }
    seen_total > 0 && seen_pre > 0
}

/// Performs a complete read-only CD-DA scan over `transport`:
/// 1. Reads Full Raw TOC (`0x02`) with Formatted TOC (`0x00`) fallback (separating CD-Extra Session 1 audio).
/// 2. Reads CD-Text (`0x05`), MCN (`0x42` format `0x02`), and per-track ISRCs (`0x42` format `0x03`).
/// 3. Binary-searches `INDEX 00` pre-gaps (`O(log N)` reads), detects HTOA, and checks BOTH
///    TOC control nibble and Q-subchannel control nibble for 1980s pre-emphasis.
/// 4. Computes all offline verification IDs (`MusicBrainz` `DiscID`, CTDB TOCID, CDDB, `AccurateRip` `DiscID`s).
pub fn scan_cdda_disc<T: CddaTransport>(transport: &mut T) -> Result<CddaDiscScan, CddaError> {
    let toc = read_disc_toc(transport)?;
    let disc_ids = toc.disc_ids();

    let cd_text = transport
        .read_toc(TocFormat::CdText, false, 0)
        .ok()
        .and_then(|raw| parse_cdtext(&raw).ok())
        .unwrap_or_default();

    let mcn = transport
        .read_subchannel(SubChannelFormat::Mcn, 0)
        .ok()
        .and_then(|raw| parse_subchannel_mcn(&raw))
        .or_else(|| cd_text.upc_ean.clone());

    let mut subchannel_isrcs: BTreeMap<u8, String> = BTreeMap::new();
    for track in &toc.audio_tracks {
        if let Some(isrc) = transport
            .read_subchannel(SubChannelFormat::Isrc, track.number)
            .ok()
            .and_then(|raw| parse_subchannel_isrc(&raw))
            .or_else(|| cd_text.track_isrcs.get(&track.number).cloned())
        {
            subchannel_isrcs.insert(track.number, isrc);
        }
    }

    let mut q_probes = 0u32;
    // HTOA only exists when Track 1 itself is audio with INDEX 01 > LBA 0 (never on a
    // Data-First Mixed-Mode CD where Track 1 is data and audio starts at Track 2+).
    let htoa = toc
        .audio_tracks
        .first()
        .filter(|t| t.number == 1 && t.start_lba > 0)
        .and_then(|t| detect_htoa(transport, t.start_lba));

    let mut tracks = Vec::with_capacity(toc.audio_tracks.len());
    for (idx, toc_track) in toc.audio_tracks.iter().enumerate() {
        let index00_lba = if idx == 0 {
            (toc_track.number == 1 && toc_track.start_lba > 0).then_some(0)
        } else {
            let prev_start = toc.audio_tracks[idx - 1].start_lba;
            find_track_pregap_index00(
                transport,
                toc_track.number,
                prev_start,
                toc_track.start_lba,
                &mut q_probes,
            )
        };
        let pregap_sectors = index00_lba.map_or(0, |i00| toc_track.start_lba.saturating_sub(i00));
        let pre_emphasis_toc = toc_track.pre_emphasis_toc();
        let pre_emphasis_subchannel = probe_track_subchannel_pre_emphasis(
            transport,
            toc_track.start_lba,
            toc_track.end_lba,
            &mut q_probes,
        );

        tracks.push(ScannedTrack {
            number: toc_track.number,
            index00_lba,
            index01_lba: toc_track.start_lba,
            end_lba: toc_track.end_lba,
            pregap_sectors,
            length_sectors: toc_track.length_sectors(),
            duration_ns: toc_track.duration_ns(),
            toc_control: toc_track.control,
            pre_emphasis_toc,
            pre_emphasis_subchannel,
            pre_emphasis: pre_emphasis_toc || pre_emphasis_subchannel,
            digital_copy_permitted: toc_track.digital_copy_permitted(),
            four_channel: toc_track.four_channel(),
            title: cd_text.track_titles.get(&toc_track.number).cloned(),
            performer: cd_text
                .track_performers
                .get(&toc_track.number)
                .or(cd_text.album_performer.as_ref())
                .cloned(),
            songwriter: cd_text.track_songwriters.get(&toc_track.number).cloned(),
            composer: cd_text.track_composers.get(&toc_track.number).cloned(),
            isrc: subchannel_isrcs.get(&toc_track.number).cloned(),
        });
    }

    Ok(CddaDiscScan {
        drive_identity: transport.drive_identity(),
        toc,
        disc_ids,
        cd_text,
        mcn,
        htoa,
        tracks,
        q_probes_issued: q_probes,
    })
}

/// Reads and parses the disc TOC, preferring Full Raw TOC (`0x02`) for accurate CD-Extra
/// multisession separation and falling back to Formatted TOC (`0x00`).
pub fn read_disc_toc<T: CddaTransport>(transport: &mut T) -> Result<DiscToc, CddaError> {
    if let Ok(full_raw) = transport.read_toc(TocFormat::FullRaw, true, 1) {
        if let Ok(toc) = parse_full_toc(&full_raw) {
            return Ok(toc);
        }
    }
    let formatted_raw = transport.read_toc(TocFormat::Formatted, false, 0)?;
    parse_formatted_toc(&formatted_raw, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_source::MockCddaDrive;

    #[test]
    fn binary_search_pregap_ignores_interleaved_mode2_q_at_boundary_minus_one() {
        // Regression (Minor #2): an interleaved Mode-2 (MCN) or Mode-3 (ISRC) Q packet placed
        // at `index00_lba - 1` must NOT shift the detected INDEX 00 boundary 1 sector early.
        let mut drive = MockCddaDrive::showcase_disc();
        // Track 2 INDEX 00 starts at LBA 270; inject a Mode-2 (ADR=2) Q frame at LBA 269.
        let mut mode2_q = [0u8; CDDA_SUBCHANNEL_Q_BYTES];
        mode2_q[0] = 0x02; // control=0, adr=2 (MCN)
        drive.q_overrides.insert(269, mode2_q);

        let mut probes = 0u32;
        let found = find_track_pregap_index00(&mut drive, 2, 75, 300, &mut probes);
        assert_eq!(
            found,
            Some(270),
            "Mode-2 Q frame at index00_lba - 1 must not shift INDEX 00 early"
        );
        assert!(probes <= 20, "expected O(log N) probes, got {probes}");
    }
}
