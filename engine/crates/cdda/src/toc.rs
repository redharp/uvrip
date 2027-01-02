//! Red Book CD-DA TOC parsers (`0x00` Formatted TOC and `0x02` Full Raw TOC with
//! Blue Book CD-Extra multisession separation) and offline verification digests:
//! `MusicBrainz` `DiscID`, `FreeDB`/CDDB `DiscID`, `AccurateRip` v1/v2 `DiscID`s & per-track CRCs,
//! and `CUETools` Database (CTDB) TOCID, CRC32 & GF(2^16) Reed-Solomon parity syndromes.

use std::fmt;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::CddaError;

/// Red Book audio sectors (frames) per second (`75` sectors/s).
pub const SECTORS_PER_SECOND: u32 = 75;
/// Stereo 16-bit PCM sample frames per CD-DA sector (`44,100 / 75 = 588`).
pub const SAMPLES_PER_SECTOR: u32 = 588;
/// Bytes per Red Book CD-DA audio sector (`588 * 4 = 2352`).
pub const BYTES_PER_SECTOR: usize = 2352;
/// Standard 2-second Red Book lead-in pregap offset (`150` sectors = `00:02:00`).
pub const RED_BOOK_PREGAP_SECTORS: u32 = 150;
/// Blue Book CD-Extra inter-session gap between Session 1 audio Lead-Out and Session 2 data (`11,400` sectors = `02:32:00`).
pub const CD_EXTRA_INTERSESSION_GAP_SECTORS: u32 = 11_400;
/// `AccurateRip` boundary trim: 5 CD sectors (`2,940` stereo samples).
pub const ACCURATERIP_TRIM_SAMPLES: u64 = 5 * 588;
/// `CUETools` Database (CTDB) Reed-Solomon parity stride: 10 CD sectors (`5,880` stereo samples).
pub const CTDB_STRIDE_SAMPLES: usize = 10 * 588;
/// Default CTDB Reed-Solomon parity symbol count (`npar = 8`).
pub const CTDB_RS_NPAR: usize = 8;

/// Minutes:Seconds:Frames Red Book time address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Msf {
    pub minutes: u8,
    pub seconds: u8,
    pub frames: u8,
}

impl Msf {
    /// Converts absolute Red Book MSF (where `00:02:00` == LBA 0) to signed LBA.
    #[must_use]
    pub const fn to_lba(self) -> i32 {
        (self.minutes as i32 * 60 + self.seconds as i32) * 75 + self.frames as i32
            - RED_BOOK_PREGAP_SECTORS.cast_signed()
    }

    /// Converts a non-negative LBA to absolute Red Book MSF (adding the 150-sector lead-in).
    #[must_use]
    pub const fn from_lba(lba: u32) -> Self {
        let abs = lba.saturating_add(RED_BOOK_PREGAP_SECTORS);
        Self::from_relative_sectors(abs)
    }

    /// Converts a sector count or 0-based CUE offset (without +150) to `MM:SS:FF`.
    #[must_use]
    pub const fn from_relative_sectors(sectors: u32) -> Self {
        let minutes = (sectors / 4500) as u8;
        let rem = sectors % 4500;
        let seconds = (rem / 75) as u8;
        let frames = (rem % 75) as u8;
        Self {
            minutes,
            seconds,
            frames,
        }
    }
}

impl fmt::Display for Msf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02}:{:02}:{:02}",
            self.minutes, self.seconds, self.frames
        )
    }
}

/// One parsed track entry from a CD TOC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TocTrack {
    /// 1-based CD track number (`1..=99`).
    pub number: u8,
    /// 1-based session number (`1` for standard audio, `2+` for CD-Extra data).
    pub session: u8,
    /// LBA of `INDEX 01`.
    pub start_lba: u32,
    /// Exclusive ending LBA (next track start or session Lead-Out).
    pub end_lba: u32,
    /// Raw 4-bit Q-channel control nibble from TOC (`bit 0` = pre-emphasis, `bit 1` = DCP, `bit 2` = data, `bit 3` = 4-ch).
    pub control: u8,
}

impl TocTrack {
    /// Returns `true` when this track is a Red Book audio track (`(control & 0x04) == 0`).
    #[must_use]
    pub const fn is_audio(&self) -> bool {
        (self.control & 0x04) == 0
    }

    /// Returns `true` when the TOC control nibble flags 50/15 µs pre-emphasis (`(control & 0x01) != 0`).
    #[must_use]
    pub const fn pre_emphasis_toc(&self) -> bool {
        self.is_audio() && (self.control & 0x01) != 0
    }

    /// Returns `true` when digital copy permitted flag is set (`(control & 0x02) != 0`).
    #[must_use]
    pub const fn digital_copy_permitted(&self) -> bool {
        (self.control & 0x02) != 0
    }

    /// Returns `true` when four-channel audio flag is set (`(control & 0x08) != 0`).
    #[must_use]
    pub const fn four_channel(&self) -> bool {
        self.is_audio() && (self.control & 0x08) != 0
    }

    /// Track length in 2352-byte sectors.
    #[must_use]
    pub const fn length_sectors(&self) -> u32 {
        self.end_lba.saturating_sub(self.start_lba)
    }

    /// Track duration in nanoseconds (`sectors * 1e9 / 75`).
    #[must_use]
    pub const fn duration_ns(&self) -> u64 {
        (self.length_sectors() as u64 * 1_000_000_000) / SECTORS_PER_SECOND as u64
    }
}

/// Parsed CD-DA Table of Contents with Blue Book CD-Extra multisession separation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscToc {
    pub first_audio_track: u8,
    pub last_audio_track: u8,
    /// Audio tracks from Session 1 (ordered by track number).
    pub audio_tracks: Vec<TocTrack>,
    /// Data tracks (e.g., Session 2 CD-ROM XA track on a CD-Extra disc).
    pub data_tracks: Vec<TocTrack>,
    /// Session 1 audio Lead-Out LBA (strictly before any 11,400-sector CD-Extra inter-session gap).
    pub audio_leadout_lba: u32,
    /// Full disc Lead-Out LBA (equals `audio_leadout_lba` for single-session discs, Session 2 Lead-Out for CD-Extra).
    pub disc_leadout_lba: u32,
    /// `true` when a multisession data session follows the audio session (Blue Book CD-Extra / Enhanced CD).
    pub is_cd_extra: bool,
    /// Total number of sessions reported by Full TOC (defaults to 1 for Formatted TOC without data tracks).
    pub session_count: u8,
}

impl DiscToc {
    /// Total playable audio length in sectors from Track 1 `INDEX 01` to `audio_leadout_lba`.
    #[must_use]
    pub fn total_audio_sectors(&self) -> u32 {
        let first_start = self.audio_tracks.first().map_or(0, |t| t.start_lba);
        self.audio_leadout_lba.saturating_sub(first_start)
    }

    /// Total playable audio duration in whole seconds (rounded).
    #[must_use]
    pub fn total_audio_seconds(&self) -> u64 {
        (u64::from(self.total_audio_sectors()) + 37) / u64::from(SECTORS_PER_SECOND)
    }

    /// Computes all offline disc-level verification IDs (`MusicBrainz`, CDDB, `AccurateRip`, CTDB TOCID).
    #[must_use]
    pub fn disc_ids(&self) -> OfflineDiscIds {
        OfflineDiscIds::from_toc(self)
    }
}

/// Offline-computed CD-DA disc identifiers for external host lookup (zero network calls).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineDiscIds {
    /// 28-character `MusicBrainz` `DiscID` (`SHA-1` + modified Base64).
    pub musicbrainz_discid: String,
    /// 28-character `CUETools` Database (CTDB) TOCID (`SHA-1` + modified Base64).
    pub ctdb_tocid: String,
    /// Legacy 32-bit `FreeDB`/CDDB `DiscID` (8 lowercase hex chars).
    pub cddb_discid: String,
    /// `AccurateRip` `DiscID1` (sum of relative track offsets + leadout/data boundary).
    pub accuraterip_disc_id1: u32,
    /// `AccurateRip` `DiscID2` (track-weighted sum).
    pub accuraterip_disc_id2: u32,
    /// Offline `AccurateRip` lookup filename (`dBAR-NNN-XXXXXXXX-YYYYYYYY-ZZZZZZZZ.bin`).
    pub accuraterip_lookup_key: String,
}

impl OfflineDiscIds {
    /// Computes all offline disc identifiers strictly from `toc`.
    #[must_use]
    pub fn from_toc(toc: &DiscToc) -> Self {
        let musicbrainz_discid = compute_musicbrainz_discid(toc);
        let ctdb_tocid = compute_ctdb_tocid(toc);
        let cddb_raw = compute_cddb_discid(toc);
        let cddb_discid = format!("{cddb_raw:08x}");
        let (ar_id1, ar_id2) = compute_accuraterip_disc_ids(toc);
        let accuraterip_lookup_key = format!(
            "dBAR-{:03}-{ar_id1:08x}-{ar_id2:08x}-{cddb_raw:08x}.bin",
            toc.audio_tracks.len()
        );
        Self {
            musicbrainz_discid,
            ctdb_tocid,
            cddb_discid,
            accuraterip_disc_id1: ar_id1,
            accuraterip_disc_id2: ar_id2,
            accuraterip_lookup_key,
        }
    }
}

/// Parses an MMC `READ TOC (0x43)` Format `0x00` (Formatted TOC) response.
///
/// When trailing data tracks are present (Enhanced CD / CD-Extra) and only Formatted TOC
/// is available, subtracts the standard Blue Book 11,400-sector inter-session gap from the
/// first data track to determine the Session 1 audio Lead-Out.
#[allow(clippy::too_many_lines)]
pub fn parse_formatted_toc(raw: &[u8], msf_addressed: bool) -> Result<DiscToc, CddaError> {
    if raw.len() < 4 {
        return Err(CddaError::InvalidToc(format!(
            "Formatted TOC too short: {} bytes",
            raw.len()
        )));
    }
    let declared_len = usize::from(u16::from_be_bytes([raw[0], raw[1]])).saturating_add(2);
    let body = &raw[4..raw.len().min(declared_len)];
    if body.len() < 8 {
        return Err(CddaError::InvalidToc(
            "Formatted TOC contains no track descriptors".to_owned(),
        ));
    }

    let mut raw_tracks: Vec<(u8, u8, u32)> = Vec::new();
    let mut disc_leadout_lba: Option<u32> = None;

    for desc in body.as_chunks::<8>().0 {
        let control = desc[1] & 0x0F;
        let track_no = desc[2];
        let lba = if msf_addressed {
            let msf = Msf {
                minutes: desc[5],
                seconds: desc[6],
                frames: desc[7],
            };
            u32::try_from(msf.to_lba().max(0)).unwrap_or(0)
        } else {
            u32::from_be_bytes([desc[4], desc[5], desc[6], desc[7]])
        };

        if track_no == 0xAA {
            disc_leadout_lba = Some(lba);
        } else if (1..=99).contains(&track_no) {
            raw_tracks.push((track_no, control, lba));
        }
    }

    let disc_leadout = disc_leadout_lba.ok_or_else(|| {
        CddaError::InvalidToc("Formatted TOC missing Lead-Out (0xAA) descriptor".to_owned())
    })?;
    raw_tracks.sort_by_key(|&(n, _, _)| n);

    let has_audio = raw_tracks.iter().any(|&(_, ctrl, _)| (ctrl & 0x04) == 0);
    if !has_audio {
        return Err(CddaError::NoAudioTracks);
    }

    // Compute every track's end_lba from the full sorted track list (including data tracks)
    // BEFORE separating audio vs data tracks, so a trailing same-session data track is never
    // absorbed into the preceding audio track.
    let last_audio_idx = raw_tracks
        .iter()
        .rposition(|&(_, ctrl, _)| (ctrl & 0x04) == 0)
        .ok_or(CddaError::NoAudioTracks)?;
    let trailing_data_start = raw_tracks[last_audio_idx + 1..]
        .iter()
        .find(|&&(_, ctrl, _)| (ctrl & 0x04) != 0)
        .map(|&(_, _, lba)| lba);

    // Formatted TOC (0x00) does not carry session numbers. When a trailing data track sits
    // more than 11,400 sectors past the last audio track's start, treat it as a Blue Book
    // CD-Extra Session 2 track and subtract the standard 11,400-sector inter-session gap;
    // otherwise treat it as a single-session Mixed-Mode CD where audio ends strictly at the
    // data track's start LBA.
    let last_audio_start = raw_tracks[last_audio_idx].2;
    let (is_cd_extra, cd_extra_audio_leadout) = match trailing_data_start {
        Some(data_start)
            if data_start > last_audio_start.saturating_add(CD_EXTRA_INTERSESSION_GAP_SECTORS) =>
        {
            (true, Some(data_start - CD_EXTRA_INTERSESSION_GAP_SECTORS))
        }
        _ => (false, None),
    };

    let mut audio_tracks = Vec::new();
    let mut data_tracks = Vec::new();
    for (idx, &(number, control, start_lba)) in raw_tracks.iter().enumerate() {
        let mut end_lba = raw_tracks.get(idx + 1).map_or(disc_leadout, |next| next.2);
        if idx == last_audio_idx {
            if let Some(session1_leadout) = cd_extra_audio_leadout {
                end_lba = session1_leadout;
            }
        }
        if end_lba < start_lba {
            return Err(CddaError::InvalidToc(format!(
                "track {number} start LBA {start_lba} exceeds end LBA {end_lba}"
            )));
        }
        let is_audio = (control & 0x04) == 0;
        let session = if !is_audio && is_cd_extra && idx > last_audio_idx {
            2
        } else {
            1
        };
        let track = TocTrack {
            number,
            session,
            start_lba,
            end_lba,
            control,
        };
        if is_audio {
            audio_tracks.push(track);
        } else {
            data_tracks.push(track);
        }
    }

    let audio_leadout = audio_tracks.last().map_or(disc_leadout, |t| t.end_lba);

    Ok(DiscToc {
        first_audio_track: audio_tracks[0].number,
        last_audio_track: audio_tracks[audio_tracks.len() - 1].number,
        audio_tracks,
        data_tracks,
        audio_leadout_lba: audio_leadout,
        disc_leadout_lba: disc_leadout,
        is_cd_extra,
        session_count: if is_cd_extra { 2 } else { 1 },
    })
}

/// Parses an MMC `READ TOC (0x43)` Format `0x02` (Full Raw TOC) response,
/// cleanly separating Blue Book CD-Extra Session 1 audio (`point = 0xA2`) from
/// Session 2 data tracks without ever crossing the 11,400-sector inter-session gap.
#[allow(clippy::too_many_lines)]
pub fn parse_full_toc(raw: &[u8]) -> Result<DiscToc, CddaError> {
    if raw.len() < 4 {
        return Err(CddaError::InvalidToc(format!(
            "Full TOC too short: {} bytes",
            raw.len()
        )));
    }
    let declared_len = usize::from(u16::from_be_bytes([raw[0], raw[1]])).saturating_add(2);
    let last_session = raw[3].max(1);
    let body = &raw[4..raw.len().min(declared_len)];
    if body.len() < 11 {
        return Err(CddaError::InvalidToc(
            "Full TOC contains no 11-byte session descriptors".to_owned(),
        ));
    }

    let mut tracks_raw: Vec<(u8, u8, u8, u32)> = Vec::new(); // (session, track_no, control, lba)
    let mut session_leadouts: Vec<(u8, u32)> = Vec::new();

    for desc in body.as_chunks::<11>().0 {
        let session = desc[0];
        let adr = desc[1] >> 4;
        let control = desc[1] & 0x0F;
        let point = desc[3];
        if adr != 1 {
            continue;
        }
        let msf = Msf {
            minutes: desc[8],
            seconds: desc[9],
            frames: desc[10],
        };
        let lba = u32::try_from(msf.to_lba().max(0)).unwrap_or(0);

        if (1..=99).contains(&point) {
            tracks_raw.push((session, point, control, lba));
        } else if point == 0xA2 {
            session_leadouts.push((session, lba));
        }
    }

    tracks_raw.sort_by_key(|&(s, n, _, _)| (s, n));
    session_leadouts.sort_by_key(|&(s, _)| s);

    let audio_session = tracks_raw
        .iter()
        .find(|&&(_, _, ctrl, _)| (ctrl & 0x04) == 0)
        .map(|&(s, _, _, _)| s)
        .ok_or(CddaError::NoAudioTracks)?;

    let session_audio_leadout_lba = session_leadouts
        .iter()
        .find(|&&(s, _)| s == audio_session)
        .map(|&(_, lba)| lba)
        .ok_or_else(|| {
            CddaError::InvalidToc(format!(
                "Full TOC missing Lead-Out (0xA2) for audio session {audio_session}"
            ))
        })?;
    let disc_leadout_lba = session_leadouts
        .last()
        .map_or(session_audio_leadout_lba, |&(_, lba)| lba);

    // Compute every track's end_lba from ALL tracks in its session (audio + data together)
    // BEFORE separating audio vs data tracks, so a same-session Mixed-Mode data track
    // (Audio 1..N + Data N+1) terminates Track N strictly at Data N+1's start_lba instead
    // of falling through to Session 1's 0xA2 Lead-Out.
    let mut audio_tracks = Vec::new();
    let mut data_tracks = Vec::new();
    for (idx, &(session, number, control, start_lba)) in tracks_raw.iter().enumerate() {
        let session_end = session_leadouts
            .iter()
            .find(|&&(s, _)| s == session)
            .map_or(disc_leadout_lba, |&(_, lba)| lba);
        let end_lba = tracks_raw
            .get(idx + 1)
            .filter(|next| next.0 == session)
            .map_or(session_end, |next| next.3);
        if end_lba < start_lba {
            return Err(CddaError::InvalidToc(format!(
                "Full TOC track {number} start LBA {start_lba} exceeds end LBA {end_lba}"
            )));
        }
        let track = TocTrack {
            number,
            session,
            start_lba,
            end_lba,
            control,
        };
        if session == audio_session && track.is_audio() {
            audio_tracks.push(track);
        } else {
            data_tracks.push(track);
        }
    }

    if audio_tracks.is_empty() {
        return Err(CddaError::NoAudioTracks);
    }

    // Blue Book CD-Extra requires a data track in a subsequent session (session > audio_session).
    // Single-session Mixed-Mode CDs (Audio + Data or Data + Audio in Session 1) are NOT CD-Extra.
    let is_cd_extra = data_tracks.iter().any(|d| d.session > audio_session);
    // Audio ends at the last audio track's end_lba (equals Session 1 0xA2 for Pure Audio,
    // CD-Extra, and Data-First Mixed-Mode; equals the trailing Data track's start_lba for
    // single-session Audio + Data Mixed-Mode).
    let audio_leadout_lba = audio_tracks
        .last()
        .map_or(session_audio_leadout_lba, |t| t.end_lba);
    let max_track_session = data_tracks
        .iter()
        .map(|d| d.session)
        .max()
        .unwrap_or(audio_session);

    Ok(DiscToc {
        first_audio_track: audio_tracks[0].number,
        last_audio_track: audio_tracks[audio_tracks.len() - 1].number,
        audio_tracks,
        data_tracks,
        audio_leadout_lba,
        disc_leadout_lba,
        is_cd_extra,
        session_count: last_session.max(max_track_session).max(1),
    })
}

/// Computes the exact 28-character **`MusicBrainz` `DiscID`** offline.
///
/// Format: SHA-1 over `"{first:02X}{last:02X}{leadout+150:08X}{t1+150:08X}...{t99:08X}"`,
/// encoded in `MusicBrainz` modified Base64 (`+` -> `.`, `/` -> `_`, `=` -> `-`).
#[must_use]
pub fn compute_musicbrainz_discid(toc: &DiscToc) -> String {
    let mut input = String::with_capacity(4 + 100 * 8);
    let _ = write!(
        input,
        "{:02X}{:02X}{:08X}",
        toc.first_audio_track,
        toc.last_audio_track,
        toc.audio_leadout_lba
            .saturating_add(RED_BOOK_PREGAP_SECTORS)
    );
    let mut offsets = [0u32; 99];
    for track in &toc.audio_tracks {
        if (1..=99).contains(&track.number) {
            offsets[usize::from(track.number - 1)] =
                track.start_lba.saturating_add(RED_BOOK_PREGAP_SECTORS);
        }
    }
    for offset in offsets {
        let _ = write!(input, "{offset:08X}");
    }
    let sha1 = uvrip_crypto::sha1::digest(input.as_bytes());
    encode_discid_base64(&sha1)
}

/// Computes the offline **`CUETools` Database (CTDB) TOCID** (28-char modified Base64 SHA-1).
///
/// Uses `CUETools`' exact 100-entry (800-byte) uppercase hex offset representation:
/// audio track offsets `2..=N` relative to the first audio track, followed by `audio_leadout_lba`
/// relative to the first audio track, zero-padded to 100 8-character hex slots (`"00000000"`).
/// On Blue Book CD-Extra discs this uses Session 1's `audio_leadout_lba` (before the 11,400-sector
/// inter-session gap) so HTOA/pregap and data-session differences resolve to the exact CTDB TOCID.
#[must_use]
pub fn compute_ctdb_tocid(toc: &DiscToc) -> String {
    let base = toc.audio_tracks.first().map_or(0, |t| t.start_lba);
    let mut input = String::with_capacity(100 * 8);
    let mut count = 0usize;
    for track in toc.audio_tracks.iter().skip(1) {
        let rel = track.start_lba.saturating_sub(base);
        let _ = write!(input, "{rel:08X}");
        count += 1;
    }
    let leadout_rel = toc.audio_leadout_lba.saturating_sub(base);
    let _ = write!(input, "{leadout_rel:08X}");
    count += 1;
    while count < 100 {
        input.push_str("00000000");
        count += 1;
    }
    let sha1 = uvrip_crypto::sha1::digest(input.as_bytes());
    encode_discid_base64(&sha1)
}

/// Computes the legacy 32-bit **`FreeDB` / CDDB `DiscID`** (used inside `AccurateRip` lookup keys).
#[must_use]
pub fn compute_cddb_discid(toc: &DiscToc) -> u32 {
    let mut all_starts: Vec<u32> = toc.audio_tracks.iter().map(|t| t.start_lba).collect();
    for data in &toc.data_tracks {
        all_starts.push(data.start_lba);
    }
    all_starts.sort_unstable();
    let mut n = 0u32;
    for &start in &all_starts {
        let secs = start.saturating_add(RED_BOOK_PREGAP_SECTORS) / SECTORS_PER_SECOND;
        n = n.wrapping_add(cddb_digit_sum(secs));
    }
    let first_secs = all_starts
        .first()
        .copied()
        .unwrap_or(0)
        .saturating_add(RED_BOOK_PREGAP_SECTORS)
        / SECTORS_PER_SECOND;
    let leadout_secs =
        toc.disc_leadout_lba.saturating_add(RED_BOOK_PREGAP_SECTORS) / SECTORS_PER_SECOND;
    let total_secs = leadout_secs.saturating_sub(first_secs);
    let track_count = u32::try_from(all_starts.len()).unwrap_or(0) & 0xFF;

    ((n % 0xFF) << 24) | ((total_secs & 0xFFFF) << 8) | track_count
}

const fn cddb_digit_sum(mut n: u32) -> u32 {
    let mut sum = 0u32;
    while n > 0 {
        sum += n % 10;
        n /= 10;
    }
    sum
}

/// Computes exact **`AccurateRip` `DiscID1` and `DiscID2`** from `toc`.
///
/// Uses 0-based LBAs (Red Book frame address minus 150) for every audio track followed by
/// the full disc Lead-Out (`disc_leadout_lba`), matching `AccurateRip`'s exact handling of
/// pure audio, CD-Extra, and Mixed-Mode (including Track-1-Data) layouts.
#[must_use]
pub fn compute_accuraterip_disc_ids(toc: &DiscToc) -> (u32, u32) {
    let mut id1 = 0u32;
    let mut id2 = 0u32;
    for (idx, track) in toc.audio_tracks.iter().enumerate() {
        let rel = track.start_lba;
        let weight = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        id1 = id1.wrapping_add(rel);
        id2 = id2.wrapping_add(rel.max(1).wrapping_mul(weight));
    }
    let boundary_lba = toc.disc_leadout_lba;
    let end_weight = u32::try_from(toc.audio_tracks.len() + 1).unwrap_or(u32::MAX);
    id1 = id1.wrapping_add(boundary_lba);
    id2 = id2.wrapping_add(boundary_lba.max(1).wrapping_mul(end_weight));
    (id1, id2)
}

/// Encodes a 20-byte SHA-1 digest in `MusicBrainz` / CTDB modified Base64 (`+`->`.`, `/`->`_`, `=`->`-`).
#[must_use]
pub fn encode_discid_base64(digest: &[u8; 20]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._";
    let mut out = String::with_capacity(28);
    let mut i = 0usize;
    while i < 20 {
        let b0 = u32::from(digest[i]);
        let b1 = if i + 1 < 20 {
            u32::from(digest[i + 1])
        } else {
            0
        };
        let b2 = if i + 2 < 20 {
            u32::from(digest[i + 2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < 20 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('-');
        }
        if i + 2 < 20 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('-');
        }
        i += 3;
    }
    out
}

/// Exact per-track **`AccurateRip` v1 & v2** checksum pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AccurateRipTrackCrcs {
    pub v1: u32,
    pub v2: u32,
}

/// Streaming exact EAC / `AccurateRip` v1 & v2 per-track checksum accumulator.
///
/// Enforces the exact 5-frame boundary exclusion rules:
/// - First audio track skips the first `2,939` stereo samples (`pos = 1..=2939`, starting accumulation at `pos = 2940`).
/// - Last audio track excludes the final `2,940` stereo samples (`5 * 588`).
/// - Intermediate tracks accumulate all stereo samples with 1-based `pos = 1..=total_samples`.
#[derive(Debug, Clone)]
pub struct AccurateRipTrackHasher {
    is_first_track: bool,
    is_last_track: bool,
    total_samples: u64,
    pos: u64,
    crc_v1: u32,
    crc_v2: u32,
}

impl AccurateRipTrackHasher {
    /// Creates a new `AccurateRip` track hasher for a track containing `total_samples` stereo frames.
    #[must_use]
    pub const fn new(is_first_track: bool, is_last_track: bool, total_samples: u64) -> Self {
        Self {
            is_first_track,
            is_last_track,
            total_samples,
            pos: 0,
            crc_v1: 0,
            crc_v2: 0,
        }
    }

    /// Feeds interleaved 16-bit signed LE stereo PCM bytes (4 bytes per stereo sample).
    pub fn update_pcm16_le(&mut self, pcm16_le: &[u8]) {
        let start_pos = if self.is_first_track {
            ACCURATERIP_TRIM_SAMPLES // first accumulated pos == 2940 (skips 1..=2939)
        } else {
            1
        };
        let end_pos = if self.is_last_track {
            self.total_samples.saturating_sub(ACCURATERIP_TRIM_SAMPLES)
        } else {
            self.total_samples
        };

        for frame in pcm16_le.as_chunks::<4>().0 {
            self.pos += 1;
            if self.pos < start_pos || self.pos > end_pos {
                continue;
            }
            let sample_u32 = u32::from_le_bytes(*frame);
            let prod = u64::from(sample_u32).wrapping_mul(self.pos);
            let lo = prod as u32;
            let hi = (prod >> 32) as u32;
            self.crc_v1 = self.crc_v1.wrapping_add(lo);
            self.crc_v2 = self.crc_v2.wrapping_add(lo).wrapping_add(hi);
        }
    }

    /// Returns the finalized `AccurateRip` v1 and v2 checksums.
    #[must_use]
    pub const fn finish(self) -> AccurateRipTrackCrcs {
        AccurateRipTrackCrcs {
            v1: self.crc_v1,
            v2: self.crc_v2,
        }
    }
}

/// Offline **`CUETools` Database (CTDB)** verification & Reed-Solomon parity metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtdbParityMetadata {
    /// 28-char CTDB TOCID.
    pub tocid: String,
    /// IEEE CRC-32 of the audio stream excluding the first and last `stride` stereo samples.
    pub disc_crc32: u32,
    /// Interleaving stride in stereo samples (`5880` = 10 CD-DA sectors).
    pub stride_samples: usize,
    /// Number of GF(2^16) Reed-Solomon parity symbols (`npar = 8`).
    pub npar: usize,
    /// Computed GF(2^16) Reed-Solomon parity syndromes over the audio stream (16-bit symbols).
    pub syndromes: Vec<u16>,
}

/// Number of 16-bit PCM words per CTDB stride block (`5,880` stereo samples = `11,760` words).
const CTDB_STRIDE_WORDS: usize = CTDB_STRIDE_SAMPLES * 2;

/// Primitive polynomial for GF(2^16): `x^16 + x^12 + x^3 + x + 1` (`0x1100B`).
const GF16_POLY: u32 = 0x1_100B;

/// Compile-time 512-byte GF(2^16) high-byte modular reduction table (`hi * x^16 mod 0x1100B`).
///
/// Fits in 8 L1 cache lines so multiplying any `u16` by `alpha^s` (`1 <= s <= 8`) reduces to
/// `(x << s) ^ GF16_REDUCE_HIGH8[usize::from(x >> (16 - s))]` with zero loops and zero `unsafe`.
const GF16_REDUCE_HIGH8: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut hi = 0usize;
    while hi < 256 {
        let mut val = (hi as u32) << 16;
        let mut bit = 23u32;
        while bit >= 16 {
            if (val & (1u32 << bit)) != 0 {
                val ^= GF16_POLY << (bit - 16);
            }
            bit -= 1;
        }
        table[hi] = val as u16;
        hi += 1;
    }
    table
};

/// Multiplies `x` in GF(2^16) (mod `0x1100B`) by `alpha^S` for `1 <= S <= 8`.
#[inline]
const fn gf16_mul_alpha_pow<const S: u32>(x: u16) -> u16 {
    (x << S) ^ GF16_REDUCE_HIGH8[(x >> (16 - S)) as usize]
}

/// Offline streaming accumulator computing CTDB trimmed disc CRC32 and stride-folded GF(2^16)
/// Reed-Solomon parity syndromes (`stride = 5880` stereo samples = `11,760` 16-bit words/block,
/// `npar = 8`, primitive polynomial `0x1100B`).
///
/// Folding each `11,760`-word stride block with inner roots `alpha^1..=alpha^8` and combining
/// consecutive stride blocks (`<= ~44,550 < 65,535` even on a 99-minute CD) with outer roots
/// `alpha^9..=alpha^16` eliminates the `2^16 - 1 = 65,535`-symbol periodic aliasing bug of
/// un-folded whole-disc Horner evaluation (`det([[j+1, j+9], [k+1, k+9]]) = 8(k - j)` is
/// coprime to `65,535` for all adjacent syndrome pairs).
#[derive(Debug, Clone)]
pub struct CtdbParityAccumulator {
    total_samples: u64,
    samples_seen: u64,
    crc: crc32fast::Hasher,
    /// Outer RS syndromes accumulated across completed `11,760`-word stride blocks (`alpha^9..=alpha^16`).
    syndromes: [u16; CTDB_RS_NPAR],
    /// Inner RS fold for the currently open `11,760`-word stride block (`alpha^1..=alpha^8`).
    block_fold: [u16; CTDB_RS_NPAR],
    /// Number of 16-bit words accumulated into `block_fold` (`0..CTDB_STRIDE_WORDS`).
    block_words: usize,
}

impl CtdbParityAccumulator {
    /// Creates an offline CTDB CRC32 + stride-folded RS parity accumulator for an audio disc
    /// containing `total_samples` stereo frames.
    #[must_use]
    pub fn new(total_samples: u64) -> Self {
        Self {
            total_samples,
            samples_seen: 0,
            crc: crc32fast::Hasher::new(),
            syndromes: [0u16; CTDB_RS_NPAR],
            block_fold: [0u16; CTDB_RS_NPAR],
            block_words: 0,
        }
    }

    #[inline]
    fn flush_stride_block(&mut self) {
        // Outer roots alpha^(k + 9) = (x * alpha^8) * alpha^(k + 1) using the same L1 table.
        self.syndromes[0] = gf16_mul_alpha_pow::<1>(gf16_mul_alpha_pow::<8>(self.syndromes[0]))
            ^ self.block_fold[0];
        self.syndromes[1] = gf16_mul_alpha_pow::<2>(gf16_mul_alpha_pow::<8>(self.syndromes[1]))
            ^ self.block_fold[1];
        self.syndromes[2] = gf16_mul_alpha_pow::<3>(gf16_mul_alpha_pow::<8>(self.syndromes[2]))
            ^ self.block_fold[2];
        self.syndromes[3] = gf16_mul_alpha_pow::<4>(gf16_mul_alpha_pow::<8>(self.syndromes[3]))
            ^ self.block_fold[3];
        self.syndromes[4] = gf16_mul_alpha_pow::<5>(gf16_mul_alpha_pow::<8>(self.syndromes[4]))
            ^ self.block_fold[4];
        self.syndromes[5] = gf16_mul_alpha_pow::<6>(gf16_mul_alpha_pow::<8>(self.syndromes[5]))
            ^ self.block_fold[5];
        self.syndromes[6] = gf16_mul_alpha_pow::<7>(gf16_mul_alpha_pow::<8>(self.syndromes[6]))
            ^ self.block_fold[6];
        self.syndromes[7] = gf16_mul_alpha_pow::<8>(gf16_mul_alpha_pow::<8>(self.syndromes[7]))
            ^ self.block_fold[7];
        self.block_fold = [0u16; CTDB_RS_NPAR];
        self.block_words = 0;
    }

    /// Feeds interleaved 16-bit LE stereo PCM bytes sequentially across the full audio disc.
    pub fn update_pcm16_le(&mut self, pcm16_le: &[u8]) {
        let frames_in_chunk = (pcm16_le.len() / 4) as u64;
        if frames_in_chunk == 0 {
            return;
        }
        let chunk_start = self.samples_seen;
        let chunk_end = chunk_start.saturating_add(frames_in_chunk);
        self.samples_seen = chunk_end;

        let trim = CTDB_STRIDE_SAMPLES as u64;
        let end_exclusive = self.total_samples.saturating_sub(trim);
        if end_exclusive <= trim || chunk_end <= trim || chunk_start >= end_exclusive {
            return;
        }

        let skip_frames = usize::try_from(trim.saturating_sub(chunk_start)).unwrap_or(0);
        let take_end_frames =
            usize::try_from(chunk_end.min(end_exclusive).saturating_sub(chunk_start)).unwrap_or(0);
        if take_end_frames <= skip_frames {
            return;
        }

        let interior = &pcm16_le[skip_frames * 4..take_end_frames * 4];
        self.crc.update(interior);

        let mut words = interior.as_chunks::<2>().0;
        while !words.is_empty() {
            let room = CTDB_STRIDE_WORDS - self.block_words;
            let take = words.len().min(room);
            let (head, tail) = words.split_at(take);
            words = tail;

            let [mut f0, mut f1, mut f2, mut f3, mut f4, mut f5, mut f6, mut f7] = self.block_fold;
            for &word_bytes in head {
                let sym = u16::from_le_bytes(word_bytes);
                f0 = gf16_mul_alpha_pow::<1>(f0) ^ sym;
                f1 = gf16_mul_alpha_pow::<2>(f1) ^ sym;
                f2 = gf16_mul_alpha_pow::<3>(f2) ^ sym;
                f3 = gf16_mul_alpha_pow::<4>(f3) ^ sym;
                f4 = gf16_mul_alpha_pow::<5>(f4) ^ sym;
                f5 = gf16_mul_alpha_pow::<6>(f5) ^ sym;
                f6 = gf16_mul_alpha_pow::<7>(f6) ^ sym;
                f7 = gf16_mul_alpha_pow::<8>(f7) ^ sym;
            }
            self.block_fold = [f0, f1, f2, f3, f4, f5, f6, f7];
            self.block_words += take;

            if self.block_words == CTDB_STRIDE_WORDS {
                self.flush_stride_block();
            }
        }
    }

    /// Finalizes offline CTDB CRC32 and stride-folded GF(2^16) RS parity metadata.
    #[must_use]
    pub fn finish(mut self, tocid: String) -> CtdbParityMetadata {
        if self.block_words > 0 {
            self.flush_stride_block();
        }
        CtdbParityMetadata {
            tocid,
            disc_crc32: self.crc.finalize(),
            stride_samples: CTDB_STRIDE_SAMPLES,
            npar: CTDB_RS_NPAR,
            syndromes: self.syndromes.to_vec(),
        }
    }
}

/// Computes standard IEEE 802.3 CRC-32 over raw audio bytes (EAC Copy/Test CRC).
#[must_use]
pub fn eac_crc32(pcm16_le: &[u8]) -> u32 {
    crc32fast::hash(pcm16_le)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_full_toc_bytes(
        sessions: u8,
        entries: &[(u8, u8, u8, Msf)], // (session, adr_ctrl, point, p_msf)
    ) -> Vec<u8> {
        let data_len = (2 + entries.len() * 11) as u16;
        let mut out = Vec::with_capacity(usize::from(data_len) + 2);
        out.extend_from_slice(&data_len.to_be_bytes());
        out.push(1);
        out.push(sessions);
        for &(session, adr_ctrl, point, msf) in entries {
            out.push(session);
            out.push(adr_ctrl);
            out.push(0); // tno
            out.push(point);
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.push(msf.minutes);
            out.push(msf.seconds);
            out.push(msf.frames);
        }
        out
    }

    #[test]
    fn musicbrainz_discid_matches_official_reference_vector() {
        // Regression: verifies exact MusicBrainz DiscID calculation (150-sector lead-in offset,
        // 99-slot zero-padding, SHA-1, and modified Base64 `.` `_` `-`) against the official
        // MusicBrainz documentation reference vector `49HHV7Eb8UKF3aQiNmu1GR8vKTY-`.
        let starts = [0u32, 15_213, 32_164, 46_442, 63_264, 80_339];
        let leadout = 95_312u32;
        let mut audio_tracks = Vec::new();
        for (i, &start) in starts.iter().enumerate() {
            let end = starts.get(i + 1).copied().unwrap_or(leadout);
            audio_tracks.push(TocTrack {
                number: (i + 1) as u8,
                session: 1,
                start_lba: start,
                end_lba: end,
                control: 0x00,
            });
        }
        let toc = DiscToc {
            first_audio_track: 1,
            last_audio_track: 6,
            audio_tracks,
            data_tracks: Vec::new(),
            audio_leadout_lba: leadout,
            disc_leadout_lba: leadout,
            is_cd_extra: false,
            session_count: 1,
        };
        assert_eq!(
            compute_musicbrainz_discid(&toc),
            "49HHV7Eb8UKF3aQiNmu1GR8vKTY-"
        );

        let ids = toc.disc_ids();
        assert_eq!(ids.ctdb_tocid.len(), 28);
        assert!(ids.ctdb_tocid.ends_with('-'));
        assert_eq!(ids.cddb_discid.len(), 8);
        assert!(ids.accuraterip_lookup_key.starts_with("dBAR-006-"));
        assert!(std::path::Path::new(&ids.accuraterip_lookup_key)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("bin")));
    }

    #[test]
    fn full_toc_separates_cd_extra_session1_audio_leadout_before_intersession_gap() {
        // Regression: Blue Book CD-Extra discs place a 11,400-sector inter-session gap between
        // Session 1's audio Lead-Out (0xA2) and Session 2's data track. Ripping into the gap
        // causes unreadable sector errors and corrupts DiscIDs.
        let t1 = Msf::from_lba(0);
        let t2 = Msf::from_lba(10_000);
        let audio_leadout = Msf::from_lba(20_000);
        let data_track = Msf::from_lba(20_000 + CD_EXTRA_INTERSESSION_GAP_SECTORS); // 31,400
        let disc_leadout = Msf::from_lba(40_000);

        let full_toc = build_full_toc_bytes(
            2,
            &[
                (
                    1,
                    0x10,
                    0xA0,
                    Msf {
                        minutes: 1,
                        seconds: 0,
                        frames: 0,
                    },
                ),
                (
                    1,
                    0x10,
                    0xA1,
                    Msf {
                        minutes: 2,
                        seconds: 0,
                        frames: 0,
                    },
                ),
                (1, 0x10, 0xA2, audio_leadout),
                (1, 0x11, 1, t1), // Track 1 with TOC pre-emphasis bit set (0x01)
                (1, 0x10, 2, t2),
                (
                    2,
                    0x14,
                    0xA0,
                    Msf {
                        minutes: 3,
                        seconds: 0x20,
                        frames: 0,
                    },
                ),
                (
                    2,
                    0x14,
                    0xA1,
                    Msf {
                        minutes: 3,
                        seconds: 0,
                        frames: 0,
                    },
                ),
                (2, 0x14, 0xA2, disc_leadout),
                (2, 0x14, 3, data_track), // Session 2 data track (control=0x04)
            ],
        );

        let toc = parse_full_toc(&full_toc).expect("parse CD-Extra Full TOC");
        assert!(toc.is_cd_extra);
        assert_eq!(toc.session_count, 2);
        assert_eq!(toc.audio_tracks.len(), 2);
        assert_eq!(toc.data_tracks.len(), 1);
        assert_eq!(toc.audio_leadout_lba, 20_000);
        assert_eq!(toc.disc_leadout_lba, 40_000);
        assert_eq!(toc.audio_tracks[0].end_lba, 10_000);
        assert_eq!(toc.audio_tracks[1].end_lba, 20_000);
        assert!(toc.audio_tracks[0].pre_emphasis_toc());
        assert!(!toc.audio_tracks[1].pre_emphasis_toc());
        assert_eq!(toc.data_tracks[0].start_lba, 31_400);

        // Formatted TOC fallback must also subtract the 11,400-sector inter-session gap.
        let mut fmt_toc = vec![0x00, 34, 1, 3]; // 4 descriptors * 8 + 2 = 34
        for (ctrl, num, lba) in [
            (0x11u8, 1u8, 0u32),
            (0x10, 2, 10_000),
            (0x14, 3, 31_400),
            (0x14, 0xAA, 40_000),
        ] {
            fmt_toc.extend_from_slice(&[0, ctrl, num, 0]);
            fmt_toc.extend_from_slice(&lba.to_be_bytes());
        }
        let parsed_fmt = parse_formatted_toc(&fmt_toc, false).unwrap();
        assert_eq!(parsed_fmt.audio_leadout_lba, 20_000);
        assert!(parsed_fmt.is_cd_extra);
        assert_eq!(
            compute_musicbrainz_discid(&parsed_fmt),
            compute_musicbrainz_discid(&toc)
        );
    }

    #[test]
    fn accuraterip_v1_v2_enforces_first_and_last_track_5_frame_trims_and_overflow_carry() {
        // Regression: verifies AccurateRip v1 vs v2 64-bit upper-word accumulation, first-track
        // 2939-sample skip (keeping 1-based pos=2940), and last-track 2940-sample exclusion.
        // Middle track with 2 stereo samples:
        // sample 1: L=0x0001, R=0x8000 => u32 = 0x8000_0001, pos=1 => prod = 0x0000_0000_8000_0001
        // sample 2: L=0x0002, R=0x8000 => u32 = 0x8000_0002, pos=2 => prod = 0x0000_0001_0000_0004
        // v1 = 0x8000_0001 + 0x0000_0004 = 0x8000_0005
        // v2 = 0x8000_0001 + 0x0000_0004 + 0x0000_0001 = 0x8000_0006
        let mut pcm = Vec::new();
        pcm.extend_from_slice(&0x8000_0001u32.to_le_bytes());
        pcm.extend_from_slice(&0x8000_0002u32.to_le_bytes());
        let mut mid = AccurateRipTrackHasher::new(false, false, 2);
        mid.update_pcm16_le(&pcm);
        let res = mid.finish();
        assert_eq!(res.v1, 0x8000_0005);
        assert_eq!(res.v2, 0x8000_0006);

        // First track: samples 1..=2939 ignored, sample 2940 included with weight 2940.
        let mut first_pcm = vec![0xFFu8; 2939 * 4];
        first_pcm.extend_from_slice(&1u32.to_le_bytes()); // pos 2940: value 1 * 2940 = 2940
        let mut first = AccurateRipTrackHasher::new(true, false, 2940);
        first.update_pcm16_le(&first_pcm);
        assert_eq!(first.finish().v1, 2940);

        // Last track: sample 1 included with weight 1, last 2940 samples ignored.
        let mut last_pcm = Vec::new();
        last_pcm.extend_from_slice(&7u32.to_le_bytes()); // pos 1: value 7 * 1 = 7
        last_pcm.extend_from_slice(&vec![0xAAu8; 2940 * 4]);
        let mut last = AccurateRipTrackHasher::new(false, true, 2941);
        last.update_pcm16_le(&last_pcm);
        assert_eq!(last.finish().v1, 7);
    }

    #[test]
    fn ctdb_parity_changes_on_single_bit_flip_inside_interior_and_ignores_trimmed_edges() {
        // Regression: verifies CTDB trimmed disc CRC32 & GF(2^16) RS parity syndromes exclude
        // the leading/trailing 5880-sample margins and detect any 1-bit interior audio corruption.
        let total = CTDB_STRIDE_SAMPLES * 2 + 128;
        let mut clean = vec![0u8; total * 4];
        for (i, chunk) in clean.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let v = (i as u32).wrapping_mul(0x0103_0005);
            chunk.copy_from_slice(&v.to_le_bytes());
        }

        let compute = |buf: &[u8]| {
            let mut acc = CtdbParityAccumulator::new(total as u64);
            acc.update_pcm16_le(buf);
            acc.finish("TESTTOCID-------------------".to_owned())
        };

        let base = compute(&clean);
        assert_eq!(base.npar, CTDB_RS_NPAR);
        assert_eq!(base.syndromes.len(), CTDB_RS_NPAR);

        // Mutating edge samples inside the trimmed 5880-sample lead-in/lead-out must not alter CTDB digest.
        let mut edge_mut = clean.clone();
        edge_mut[0] ^= 0xFF;
        edge_mut[total * 4 - 1] ^= 0xFF;
        let edge_res = compute(&edge_mut);
        assert_eq!(edge_res.disc_crc32, base.disc_crc32);
        assert_eq!(edge_res.syndromes, base.syndromes);

        // Flipping 1 bit in the interior must change BOTH disc_crc32 and every RS syndrome.
        let mut inner_mut = clean;
        inner_mut[(CTDB_STRIDE_SAMPLES + 10) * 4] ^= 0x01;
        let inner_res = compute(&inner_mut);
        assert_ne!(inner_res.disc_crc32, base.disc_crc32);
        assert!(
            inner_res
                .syndromes
                .iter()
                .zip(&base.syndromes)
                .all(|(a, b)| a != b),
            "every GF(2^16) RS syndrome must reflect a single-bit interior error"
        );
    }

    #[test]
    fn ctdb_parity_has_no_65535_symbol_aliasing_and_is_chunk_invariant() {
        // Regression (Blocker #1): un-folded whole-disc Horner over GF(2^16) aliases every
        // 2^16 - 1 = 65,535 16-bit symbols (two identical 1-bit errors 65,535 u16 words apart
        // cancel to 0x0000 across all 8 syndromes). Stride-folded RS over 5,880-sample
        // (11,760-word) blocks eliminates this aliasing and must also be chunk-size invariant.
        let interior_samples = 40_000usize; // 80,000 u16 words > 65,535
        let total = CTDB_STRIDE_SAMPLES * 2 + interior_samples;
        let mut clean = vec![0u8; total * 4];
        for (i, chunk) in clean.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let v = (i as u32).wrapping_mul(0x9E37_79B9);
            chunk.copy_from_slice(&v.to_le_bytes());
        }

        let mut acc_whole = CtdbParityAccumulator::new(total as u64);
        acc_whole.update_pcm16_le(&clean);
        let base = acc_whole.finish("TESTTOCID-------------------".to_owned());

        // Feeding the identical audio in irregular sector-sized chunks must match bit-for-bit.
        let mut acc_chunked = CtdbParityAccumulator::new(total as u64);
        for chunk in clean.chunks(BYTES_PER_SECTOR) {
            acc_chunked.update_pcm16_le(chunk);
        }
        let chunked = acc_chunked.finish("TESTTOCID-------------------".to_owned());
        assert_eq!(chunked, base);

        // Inject two IDENTICAL 1-bit flips spaced exactly 65,535 16-bit symbols apart
        // (byte offset 65,535 * 2 = 131,070 bytes apart inside the trimmed interior).
        let mut aliased = clean;
        let p0 = (CTDB_STRIDE_SAMPLES + 17) * 4;
        let p1 = p0 + 65_535 * 2;
        aliased[p0] ^= 0x01;
        aliased[p1] ^= 0x01;

        let mut acc_mut = CtdbParityAccumulator::new(total as u64);
        acc_mut.update_pcm16_le(&aliased);
        let mutated = acc_mut.finish("TESTTOCID-------------------".to_owned());
        assert_ne!(mutated.disc_crc32, base.disc_crc32);
        assert!(
            mutated
                .syndromes
                .iter()
                .zip(&base.syndromes)
                .all(|(a, b)| a != b),
            "65,535-symbol-spaced identical errors must NOT cancel in stride-folded GF(2^16) RS"
        );
    }

    #[test]
    fn ctdb_tocid_accuraterip_and_musicbrainz_match_verified_audio_and_cd_extra_vectors() {
        // Regression (Blocker #1): verifies exact 100-slot CTDB TOCID, MusicBrainz DiscID,
        // AccurateRip ID1/ID2, and CDDB DiscID against verified commercial disc layouts:
        // 1) Pure audio 4-track CD (`4+96+2D2B+6256+B327+D84A`):
        //    MB=`nljDXdC8B_pDwbdY1vZJvdrAZI4-`, CTDB=`VukMWWItblELRM.CEFpXxw0FlME-`,
        //    AR=`dBAR-004-0002189a-00087f33-1f02e004.bin`.
        let audio4_starts = [0u32, 11_413, 25_024, 45_713];
        let audio4_leadout = 55_220u32;
        let audio4_toc = DiscToc {
            first_audio_track: 1,
            last_audio_track: 4,
            audio_tracks: audio4_starts
                .iter()
                .enumerate()
                .map(|(i, &s)| TocTrack {
                    number: (i + 1) as u8,
                    session: 1,
                    start_lba: s,
                    end_lba: audio4_starts.get(i + 1).copied().unwrap_or(audio4_leadout),
                    control: 0,
                })
                .collect(),
            data_tracks: Vec::new(),
            audio_leadout_lba: audio4_leadout,
            disc_leadout_lba: audio4_leadout,
            is_cd_extra: false,
            session_count: 1,
        };
        let ids4 = audio4_toc.disc_ids();
        assert_eq!(ids4.musicbrainz_discid, "nljDXdC8B_pDwbdY1vZJvdrAZI4-");
        assert_eq!(ids4.ctdb_tocid, "VukMWWItblELRM.CEFpXxw0FlME-");
        assert_eq!(
            ids4.accuraterip_lookup_key,
            "dBAR-004-0002189a-00087f33-1f02e004.bin"
        );

        // 2) Blue Book CD-Extra 13 audio + 1 Session-2 data track
        //    (`D+96+3B5D+78E3+B441+EC83+134F4+17225+1A801+1EA5C+23B5B+27CEF+2B58B+2F974+35D56+514C8`):
        //    MB=`ucgpiD84p.2iBxO4j3hdjSjhtnw-`, CTDB=`gmEsiU5wvQFA1Nq9YE_posiwgK8-`,
        //    AR=`dBAR-013-001802ed-00f8ee31-b611560e.bin`.
        let cdx_starts = [
            0u32, 15_047, 30_797, 45_995, 60_397, 78_942, 94_607, 108_395, 125_382, 146_117,
            162_905, 177_397, 194_782,
        ];
        let cdx_data_start = 220_352u32;
        let cdx_audio_leadout = cdx_data_start - CD_EXTRA_INTERSESSION_GAP_SECTORS; // 208,952
        let cdx_disc_leadout = 332_850u32;
        let cdx_toc = DiscToc {
            first_audio_track: 1,
            last_audio_track: 13,
            audio_tracks: cdx_starts
                .iter()
                .enumerate()
                .map(|(i, &s)| TocTrack {
                    number: (i + 1) as u8,
                    session: 1,
                    start_lba: s,
                    end_lba: cdx_starts.get(i + 1).copied().unwrap_or(cdx_audio_leadout),
                    control: 0,
                })
                .collect(),
            data_tracks: vec![TocTrack {
                number: 14,
                session: 2,
                start_lba: cdx_data_start,
                end_lba: cdx_disc_leadout,
                control: 0x04,
            }],
            audio_leadout_lba: cdx_audio_leadout,
            disc_leadout_lba: cdx_disc_leadout,
            is_cd_extra: true,
            session_count: 2,
        };
        let ids_cdx = cdx_toc.disc_ids();
        assert_eq!(ids_cdx.musicbrainz_discid, "ucgpiD84p.2iBxO4j3hdjSjhtnw-");
        assert_eq!(ids_cdx.ctdb_tocid, "gmEsiU5wvQFA1Nq9YE_posiwgK8-");
        assert_eq!(
            ids_cdx.accuraterip_lookup_key,
            "dBAR-013-001802ed-00f8ee31-b611560e.bin"
        );
    }

    #[test]
    fn single_session_mixed_mode_audio_plus_data_stops_before_data_track() {
        // Regression (Blocker #3): on a single-session Mixed-Mode CD (Session 1 Audio 1..2 +
        // same-session Data Track 3), Track 2 must end strictly at Data Track 3's start_lba
        // (never falling through to Session 1's 0xA2 Lead-Out), and is_cd_extra must be false.
        let full_toc = build_full_toc_bytes(
            1,
            &[
                (
                    1,
                    0x10,
                    0xA0,
                    Msf {
                        minutes: 1,
                        seconds: 0,
                        frames: 0,
                    },
                ),
                (
                    1,
                    0x10,
                    0xA1,
                    Msf {
                        minutes: 3,
                        seconds: 0,
                        frames: 0,
                    },
                ),
                (1, 0x10, 0xA2, Msf::from_lba(25_000)),
                (1, 0x10, 1, Msf::from_lba(0)),
                (1, 0x10, 2, Msf::from_lba(8_000)),
                (1, 0x14, 3, Msf::from_lba(16_000)), // Same-session Data Track 3 (gap < 11,400)
            ],
        );

        let toc = parse_full_toc(&full_toc).expect("parse single-session Audio+Data Full TOC");
        assert!(!toc.is_cd_extra);
        assert_eq!(toc.session_count, 1);
        assert_eq!(toc.audio_tracks.len(), 2);
        assert_eq!(toc.data_tracks.len(), 1);
        assert_eq!(toc.audio_tracks[0].end_lba, 8_000);
        assert_eq!(toc.audio_tracks[1].end_lba, 16_000);
        assert_eq!(toc.audio_leadout_lba, 16_000);
        assert_eq!(toc.disc_leadout_lba, 25_000);
        assert_eq!(toc.data_tracks[0].session, 1);
        assert_eq!(toc.data_tracks[0].start_lba, 16_000);
        assert_eq!(toc.data_tracks[0].end_lba, 25_000);

        // Formatted TOC fallback with gap <= 11,400 must match the same single-session layout.
        let mut fmt_toc = vec![0x00, 34, 1, 3];
        for (ctrl, num, lba) in [
            (0x10u8, 1u8, 0u32),
            (0x10, 2, 8_000),
            (0x14, 3, 16_000),
            (0x14, 0xAA, 25_000),
        ] {
            fmt_toc.extend_from_slice(&[0, ctrl, num, 0]);
            fmt_toc.extend_from_slice(&lba.to_be_bytes());
        }
        let parsed_fmt = parse_formatted_toc(&fmt_toc, false).unwrap();
        assert_eq!(parsed_fmt, toc);
    }

    #[test]
    fn single_session_mixed_mode_data_first_parses_cleanly_in_full_and_formatted_toc() {
        // Regression (Blocker #3): Track-1-Data + Tracks-2..3-Audio Mixed-Mode CDs must parse
        // cleanly in both Full TOC and Formatted TOC, set is_cd_extra=false / session_count=1,
        // and compute valid non-zero AccurateRip DiscIDs & CTDB TOCID (never using Data Track 1's
        // LBA 0 as audio lead-out).
        let full_toc = build_full_toc_bytes(
            1,
            &[
                (
                    1,
                    0x14,
                    0xA0,
                    Msf {
                        minutes: 1,
                        seconds: 0,
                        frames: 0,
                    },
                ),
                (
                    1,
                    0x10,
                    0xA1,
                    Msf {
                        minutes: 3,
                        seconds: 0,
                        frames: 0,
                    },
                ),
                (1, 0x10, 0xA2, Msf::from_lba(30_000)),
                (1, 0x14, 1, Msf::from_lba(0)), // Track 1: Data (LBA 0..10,000)
                (1, 0x10, 2, Msf::from_lba(10_000)), // Track 2: Audio (LBA 10,000..20,000)
                (1, 0x10, 3, Msf::from_lba(20_000)), // Track 3: Audio (LBA 20,000..30,000)
            ],
        );

        let toc = parse_full_toc(&full_toc).expect("parse Data-First Full TOC");
        assert!(!toc.is_cd_extra);
        assert_eq!(toc.session_count, 1);
        assert_eq!(toc.first_audio_track, 2);
        assert_eq!(toc.last_audio_track, 3);
        assert_eq!(toc.audio_tracks.len(), 2);
        assert_eq!(toc.data_tracks.len(), 1);
        assert_eq!(toc.data_tracks[0].start_lba, 0);
        assert_eq!(toc.data_tracks[0].end_lba, 10_000);
        assert_eq!(toc.audio_tracks[0].start_lba, 10_000);
        assert_eq!(toc.audio_tracks[0].end_lba, 20_000);
        assert_eq!(toc.audio_tracks[1].start_lba, 20_000);
        assert_eq!(toc.audio_tracks[1].end_lba, 30_000);
        assert_eq!(toc.audio_leadout_lba, 30_000);
        assert_eq!(toc.disc_leadout_lba, 30_000);

        let mut fmt_toc = vec![0x00, 34, 1, 3];
        for (ctrl, num, lba) in [
            (0x14u8, 1u8, 0u32),
            (0x10, 2, 10_000),
            (0x10, 3, 20_000),
            (0x10, 0xAA, 30_000),
        ] {
            fmt_toc.extend_from_slice(&[0, ctrl, num, 0]);
            fmt_toc.extend_from_slice(&lba.to_be_bytes());
        }
        let parsed_fmt =
            parse_formatted_toc(&fmt_toc, false).expect("parse Data-First Formatted TOC");
        assert_eq!(parsed_fmt, toc);

        let ids = toc.disc_ids();
        // AR ID1 = 10_000 + 20_000 + 30_000 = 60_000 (must include disc_leadout 30,000, never 0!)
        // AR ID2 = 10_000*1 + 20_000*2 + 30_000*3 = 140_000
        assert_eq!(ids.accuraterip_disc_id1, 60_000);
        assert_eq!(ids.accuraterip_disc_id2, 140_000);
        assert_eq!(ids.ctdb_tocid.len(), 28);
        assert!(ids.ctdb_tocid.ends_with('-'));
        // CDDB total duration must span from Track 1 (LBA 0) to disc leadout (30,000), not Track 2!
        let cddb_val = u32::from_str_radix(&ids.cddb_discid, 16).unwrap();
        let total_secs = (cddb_val >> 8) & 0xFFFF;
        assert_eq!(total_secs, (30_000 + 150) / 75 - 150 / 75);
        assert_eq!(cddb_val & 0xFF, 3); // 3 total tracks (1 data + 2 audio)
    }
}
