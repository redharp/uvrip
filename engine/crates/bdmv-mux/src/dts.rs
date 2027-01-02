//! DTS-HD Master Audio & DTS:X XLL access-unit assembler and seamless-branching guard.
//!
//! - Bundles `core (0x7FFE8001) + FFALIGN(core, 4) + EXSS (0x64582025)` into one
//!   [`DtsAccessUnit`] anchored strictly to the core PES PTS.
//! - Parses core `SFREQ` + `NBLKS` (`512` -> `10_666_667 ns`, `1024` ->
//!   `21_333_333 ns` at 48 kHz) and EXSS `nuMaxSampleRate` so Matroska
//!   `SamplingFrequency` reports `96_000` / `192_000` while `DefaultDuration`
//!   and cumulative PTS remain strictly on core framing.
//! - Tracks XLL PBR smoothing-buffer closure (`xll_sync_present`,
//!   `xll_delay_nframes`, `remaining_pbr`) and forbids pruning a `PlayItem` seam
//!   overlap AU via [`can_prune_seam_overlap`] whenever `remaining_pbr > 0`.

use thiserror::Error;

/// Big-endian 16-bit DTS Coherent Acoustics Core sync word (`0x7FFE8001`).
pub const DTS_CORE_SYNC: [u8; 4] = [0x7F, 0xFE, 0x80, 0x01];
/// DTS Extension Substream (EXSS) sync word (`0x64582025`).
pub const DTS_EXSS_SYNC: [u8; 4] = [0x64, 0x58, 0x20, 0x25];
/// DTS-HD XLL lossless frame sync word (`0x41A29547`).
pub const DTS_XLL_SYNC: [u8; 4] = [0x41, 0xA2, 0x95, 0x47];

/// EXSS extension mask bit for core (`0x001`).
const EXSS_MASK_CORE: u32 = 0x001;
/// EXSS extension mask bit for XBR (`0x002`).
const EXSS_MASK_XBR: u32 = 0x002;
/// EXSS extension mask bit for XXCH (`0x004`).
const EXSS_MASK_XXCH: u32 = 0x004;
/// EXSS extension mask bit for X96 (`0x008`).
const EXSS_MASK_X96: u32 = 0x008;
/// EXSS extension mask bit for LBR (`0x010`).
const EXSS_MASK_LBR: u32 = 0x010;
/// EXSS extension mask bit for XLL (`0x020`).
const EXSS_MASK_XLL: u32 = 0x020;

/// Errors produced while parsing or bundling DTS core + EXSS/XLL frames.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DtsError {
    /// Core frame does not start with `0x7FFE8001` or is too short.
    #[error("invalid DTS core header sync or truncated core header")]
    InvalidCoreHeader,
    /// Core `SFREQ` code is reserved or unsupported.
    #[error("unsupported DTS core sample rate code {0}")]
    UnsupportedCoreSampleRate(u8),
    /// Core `NBLKS` produces zero PCM samples.
    #[error("invalid DTS core NBLKS value")]
    InvalidCoreNblks,
    /// EXSS substream does not start with `0x64582025` or is truncated.
    #[error("invalid or truncated DTS EXSS header: {0}")]
    InvalidExssHeader(&'static str),
    /// Elementary stream chunk does not start with a recognized DTS sync word.
    #[error("unrecognized DTS sync word")]
    UnrecognizedSync,
}

/// Rounds `len` up to the next 4-byte boundary (`FFALIGN(len, 4)`).
#[must_use]
pub const fn ffalign4(len: usize) -> usize {
    (len + 3) & !3
}

/// Computes rounded Matroska `DefaultDuration` in nanoseconds from core framing.
///
/// At 48 kHz: `512` samples -> `10_666_667 ns`, `1024` samples -> `21_333_333 ns`.
#[must_use]
pub const fn core_frame_duration_ns(samples_per_frame: u32, core_sample_rate_hz: u32) -> u64 {
    let num = (samples_per_frame as u128) * 1_000_000_000u128 + (core_sample_rate_hz as u128 / 2);
    (num / core_sample_rate_hz as u128) as u64
}

/// Parsed DTS Coherent Acoustics Core header (`0x7FFE8001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtsCoreHeader {
    /// Normal frame (`true`) vs termination frame (`false`).
    pub is_normal_frame: bool,
    /// CRC present flag (`CPF`).
    pub crc_present: bool,
    /// Number of 32-sample PCM blocks (`NBLKS + 1`, typically `16` or `32`).
    pub nblks: u8,
    /// PCM samples per core frame (`nblks * 32`, typically `512` or `1024`).
    pub samples_per_frame: u32,
    /// Declared core frame byte size (`FSIZE + 1`).
    pub frame_size_bytes: usize,
    /// Audio channel arrangement code (`AMODE`).
    pub amode: u8,
    /// Core sampling frequency in Hz (e.g. `48_000`, `44_100`).
    pub sample_rate_hz: u32,
    /// Bit-rate code (`RATE`).
    pub rate_code: u8,
    /// Whether an LFE channel is signaled (`LFF == 1 || LFF == 2`).
    pub has_lfe: bool,
    /// Derived core channel count (`amode` + LFE).
    pub channels: u8,
}

/// Parsed XLL Common Header (`0x41A29547`) fields relevant to PBR tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XllCommonHeader {
    /// XLL bitstream version (`nVersion`).
    pub version: u8,
    /// Common header size in bytes (`nHeaderSize + 1`).
    pub header_size_bytes: usize,
    /// Logical XLL frame size in bytes (`nLLFrameSize + 1`).
    pub frame_size_bytes: usize,
    /// Number of channel sets in this XLL frame.
    pub num_channel_sets: u8,
}

/// Parsed DTS EXSS (Extension Substream, `0x64582025`) header and primary asset metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtsExssHeader {
    /// Extension substream index (`0..=3`).
    pub ext_ss_index: u8,
    /// EXSS header size in bytes (`nuExtSSHeaderSize + 1`).
    pub header_size_bytes: usize,
    /// Total EXSS frame size in bytes (`nuExtSSFsize + 1`).
    pub frame_size_bytes: usize,
    /// Reference clock rate in Hz when static fields are present (`32_000`, `44_100`, `48_000`).
    pub ref_clock_hz: Option<u32>,
    /// Maximum sampling rate signaled by `nuMaxSampleRate` (e.g. `96_000`, `192_000`).
    pub max_sample_rate_hz: Option<u32>,
    /// PCM bit resolution (`nuBitResolution + 1`, e.g. `16` or `24`).
    pub bit_resolution: Option<u8>,
    /// Total channel count (`nuTotalNumChs + 1`).
    pub total_channels: Option<u8>,
    /// Whether the asset carries an XLL lossless extension.
    pub has_xll: bool,
    /// Size in bytes of the XLL payload carried inside this EXSS frame.
    pub xll_size: usize,
    /// Whether an XLL sync word (`0x41A29547`) is signaled in this EXSS frame.
    pub xll_sync_present: bool,
    /// PBR lookahead delay in frames (`nuXLLDelayNFrames`).
    pub xll_delay_nframes: u32,
    /// Byte offset inside the XLL payload to the first `0x41A29547` sync header.
    pub xll_sync_offset: usize,
    /// Logical XLL frame size parsed from `0x41A29547` when present and readable.
    pub xll_frame_size: Option<usize>,
    /// Remaining continuation bytes needed by the last XLL frame started in this EXSS packet.
    pub xll_trailing_open_bytes: Option<usize>,
}

/// Bundled DTS-HD MA / DTS:X access unit ready for Matroska `A_DTS` muxing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtsAccessUnit {
    /// Bundled payload: `core + zero-pad to FFALIGN(core, 4) + optional EXSS`.
    pub data: Vec<u8>,
    /// Presentation timestamp anchored strictly to the core PES PTS (90 kHz).
    pub pts_90khz: Option<u64>,
    /// Core sampling rate in Hz (e.g. `48_000`).
    pub core_sample_rate_hz: u32,
    /// Core PCM block count (`NBLKS + 1`, e.g. `16` or `32`).
    pub core_nblks: u8,
    /// Core PCM samples per frame (`512` or `1024`).
    pub core_samples_per_frame: u32,
    /// Matroska `SamplingFrequency` in Hz (reports EXSS `nuMaxSampleRate` such as `96_000`/`192_000`).
    pub sampling_frequency_hz: u32,
    /// Matroska `DefaultDuration` in nanoseconds (anchored strictly to core framing).
    pub default_duration_ns: u64,
    /// Raw byte length of the DTS core frame before 4-byte alignment padding.
    pub core_len: usize,
    /// Aligned byte length of the DTS core region (`FFALIGN(core_len, 4)`).
    pub core_aligned_len: usize,
    /// Byte length of the appended EXSS frame (`0` for lossy core-only AUs).
    pub exss_len: usize,
    /// Whether this AU carries an EXSS XLL payload.
    pub has_xll: bool,
    /// Size of the XLL payload carried inside this AU's EXSS frame.
    pub xll_size: usize,
    /// EXSS `xll_sync_present` flag.
    pub xll_sync_present: bool,
    /// EXSS `xll_delay_nframes` PBR smoothing delay.
    pub xll_delay_nframes: u32,
    /// EXSS `xll_sync_offset` leading continuation bytes before the new XLL sync header.
    pub xll_sync_offset: usize,
    /// Logical XLL frame size from `0x41A29547` when present.
    pub xll_frame_size: Option<usize>,
    /// Unfinished trailing bytes of the final XLL frame started in this AU (if any).
    pub xll_trailing_open_bytes: Option<usize>,
    /// Optional PCM bit depth from EXSS `nuBitResolution`.
    pub bit_depth: Option<u8>,
    /// Total output channel count (EXSS `nuTotalNumChs` or core channels).
    pub channels: u8,
}

/// Tracks XLL Peak Bit-Rate (PBR) smoothing-buffer closure across consecutive AUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XllPbrState {
    /// Whether an XLL sync header has been seen on the active stream.
    pub synced: bool,
    /// Most recent AU's `xll_sync_present` flag.
    pub xll_sync_present: bool,
    /// Most recent EXSS `xll_delay_nframes` value.
    pub xll_delay_nframes: u32,
    /// Unfinished continuation bytes still required to close the active XLL frame.
    ///
    /// While `remaining_pbr > 0`, pruning an overlap AU drops required continuation
    /// bytes and causes momentary lossy core fallback or mute across `PlayItem` seams.
    pub remaining_pbr: usize,
}

impl XllPbrState {
    /// Advances PBR smoothing-buffer state after keeping and emitting `au`.
    pub fn advance(&mut self, au: &DtsAccessUnit) {
        if !au.has_xll {
            return;
        }
        self.xll_sync_present = au.xll_sync_present;
        if au.xll_sync_present {
            self.synced = true;
            self.xll_delay_nframes = au.xll_delay_nframes;
            // Leading bytes before `xll_sync_offset` finish the prior XLL frame.
            self.remaining_pbr = self.remaining_pbr.saturating_sub(au.xll_sync_offset);

            if let Some(open) = au.xll_trailing_open_bytes {
                self.remaining_pbr = open;
            } else if let Some(frame_size) = au.xll_frame_size {
                let avail = au.xll_size.saturating_sub(au.xll_sync_offset);
                self.remaining_pbr = frame_size.saturating_sub(avail);
            } else {
                // Without a readable XLL header, treat non-zero delay as potentially open.
                self.remaining_pbr = usize::from(au.xll_delay_nframes > 0);
            }
        } else if self.synced {
            self.remaining_pbr = self.remaining_pbr.saturating_sub(au.xll_size);
        }
    }

    /// Returns `true` when the active XLL PBR buffer is cleanly closed at a frame boundary.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.remaining_pbr == 0
    }

    /// Returns `true` when a chapter or track split may cleanly begin on `au`
    /// without orphaning any in-flight XLL PBR continuation bytes.
    #[must_use]
    pub const fn can_split_before(&self, au: &DtsAccessUnit) -> bool {
        can_prune_seam_overlap(au, self)
    }
}

/// Determines whether a candidate `PlayItem` seam overlap AU may be safely pruned.
///
/// Forbids pruning whenever `pbr_state.remaining_pbr > 0` or when `au` carries
/// XLL continuation bytes for an unclosed prior frame (`!xll_sync_present` or
/// `xll_sync_offset > 0`), preventing lossy core fallback or audio dropouts at
/// seamless-branching `PlayItem` joins.
#[must_use]
pub const fn can_prune_seam_overlap(au: &DtsAccessUnit, pbr_state: &XllPbrState) -> bool {
    if pbr_state.remaining_pbr > 0 {
        return false;
    }
    if au.has_xll && (!au.xll_sync_present || au.xll_sync_offset > 0) {
        return false;
    }
    true
}

/// Rational integer cumulative timestamp clock anchored strictly to DTS core framing.
///
/// Even when EXSS XLL signals `96_000` or `192_000` Hz, cumulative PTS advances by
/// `core_samples_per_frame / core_sample_rate_hz` (`512/48000` or `1024/48000`)
/// so there is zero drift across multi-hour streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtsCoreClock {
    core_sample_rate_hz: u32,
    total_core_samples: u64,
}

impl DtsCoreClock {
    /// Creates a new cumulative clock anchored to `core_sample_rate_hz` (e.g. `48_000`).
    #[must_use]
    pub const fn new(core_sample_rate_hz: u32) -> Self {
        Self {
            core_sample_rate_hz,
            total_core_samples: 0,
        }
    }

    /// Returns the current cumulative timestamp in nanoseconds and advances by one AU.
    pub fn next_timestamp_ns(&mut self, au: &DtsAccessUnit) -> u64 {
        let ts_ns = self.current_timestamp_ns();
        self.total_core_samples = self
            .total_core_samples
            .saturating_add(u64::from(au.core_samples_per_frame));
        ts_ns
    }

    /// Returns the current cumulative timestamp in nanoseconds without advancing.
    #[must_use]
    pub const fn current_timestamp_ns(&self) -> u64 {
        let rate = self.core_sample_rate_hz as u128;
        ((self.total_core_samples as u128 * 1_000_000_000u128 + rate / 2) / rate) as u64
    }
}

/// Stateful assembler pairing DTS Core PES frames (`0x7FFE8001`) with following
/// EXSS PES frames (`0x64582025`) into unified [`DtsAccessUnit`]s.
#[derive(Debug, Default)]
pub struct DtsAssembler {
    pending_core: Option<(Vec<u8>, Option<u64>)>,
}

impl DtsAssembler {
    /// Creates a new empty DTS core+EXSS assembler.
    #[must_use]
    pub const fn new() -> Self {
        Self { pending_core: None }
    }

    /// Feeds one elementary stream chunk (core-only, EXSS-only, or combined core+EXSS).
    pub fn push_pes_payload(
        &mut self,
        payload: &[u8],
        pts_90khz: Option<u64>,
    ) -> Result<Vec<DtsAccessUnit>, DtsError> {
        let mut out = Vec::new();
        if payload.len() < 4 {
            return Err(DtsError::UnrecognizedSync);
        }

        if payload[0..4] == DTS_CORE_SYNC {
            if let Some((prev_core, prev_pts)) = self.pending_core.take() {
                out.push(bundle_core_and_exss(&prev_core, None, prev_pts)?);
            }
            let core_hdr = parse_dts_core_header(payload)?;
            let core_end = core_hdr.frame_size_bytes.min(payload.len());
            let core_slice = &payload[..core_end];

            // Check whether an EXSS substream immediately follows inside the same PES payload.
            if let Some(exss_offset) = find_following_exss(payload, core_end) {
                let exss_slice = &payload[exss_offset..];
                out.push(bundle_core_and_exss(
                    core_slice,
                    Some(exss_slice),
                    pts_90khz,
                )?);
            } else {
                self.pending_core = Some((core_slice.to_vec(), pts_90khz));
            }
        } else if payload[0..4] == DTS_EXSS_SYNC {
            if let Some((prev_core, prev_pts)) = self.pending_core.take() {
                // Anchor strictly to core PES PTS (`prev_pts`).
                out.push(bundle_core_and_exss(&prev_core, Some(payload), prev_pts)?);
            } else {
                return Err(DtsError::InvalidCoreHeader);
            }
        } else {
            return Err(DtsError::UnrecognizedSync);
        }

        Ok(out)
    }

    /// Flushes any trailing pending core frame that had no following EXSS packet.
    pub fn flush(&mut self) -> Result<Option<DtsAccessUnit>, DtsError> {
        match self.pending_core.take() {
            Some((core, pts)) => Ok(Some(bundle_core_and_exss(&core, None, pts)?)),
            None => Ok(None),
        }
    }
}

fn find_following_exss(payload: &[u8], core_end: usize) -> Option<usize> {
    let aligned = ffalign4(core_end);
    for candidate in [core_end, aligned] {
        if candidate + 4 <= payload.len() && payload[candidate..candidate + 4] == DTS_EXSS_SYNC {
            return Some(candidate);
        }
    }
    None
}

/// Bundles a DTS Core frame (`0x7FFE8001`), `FFALIGN(core, 4)` zero-padding, and an
/// optional EXSS substream (`0x64582025`) into a single [`DtsAccessUnit`].
pub fn bundle_core_and_exss(
    core: &[u8],
    exss: Option<&[u8]>,
    core_pts_90khz: Option<u64>,
) -> Result<DtsAccessUnit, DtsError> {
    let core_hdr = parse_dts_core_header(core)?;
    let exss_hdr = match exss {
        Some(exss_bytes) => Some(parse_dts_exss_header(exss_bytes)?),
        None => None,
    };

    let core_len = core.len();
    let core_aligned_len = ffalign4(core_len);
    let exss_len = exss.map_or(0, <[u8]>::len);

    let mut data = Vec::with_capacity(if exss_len > 0 {
        core_aligned_len + exss_len
    } else {
        core_len
    });
    data.extend_from_slice(core);
    if let Some(exss_bytes) = exss {
        data.resize(core_aligned_len, 0u8);
        data.extend_from_slice(exss_bytes);
    }

    let sampling_frequency_hz = exss_hdr
        .as_ref()
        .and_then(|e| e.max_sample_rate_hz)
        .unwrap_or(core_hdr.sample_rate_hz);
    let default_duration_ns =
        core_frame_duration_ns(core_hdr.samples_per_frame, core_hdr.sample_rate_hz);

    let (
        has_xll,
        xll_size,
        xll_sync_present,
        xll_delay_nframes,
        xll_sync_offset,
        xll_frame_size,
        xll_trailing_open_bytes,
        bit_depth,
        channels,
    ) = match exss_hdr {
        Some(e) => (
            e.has_xll,
            e.xll_size,
            e.xll_sync_present,
            e.xll_delay_nframes,
            e.xll_sync_offset,
            e.xll_frame_size,
            e.xll_trailing_open_bytes,
            e.bit_resolution,
            e.total_channels.unwrap_or(core_hdr.channels),
        ),
        None => (false, 0, false, 0, 0, None, None, None, core_hdr.channels),
    };

    Ok(DtsAccessUnit {
        data,
        pts_90khz: core_pts_90khz,
        core_sample_rate_hz: core_hdr.sample_rate_hz,
        core_nblks: core_hdr.nblks,
        core_samples_per_frame: core_hdr.samples_per_frame,
        sampling_frequency_hz,
        default_duration_ns,
        core_len,
        core_aligned_len,
        exss_len,
        has_xll,
        xll_size,
        xll_sync_present,
        xll_delay_nframes,
        xll_sync_offset,
        xll_frame_size,
        xll_trailing_open_bytes,
        bit_depth,
        channels,
    })
}

/// Parses a big-endian 16-bit DTS Coherent Acoustics Core header (`0x7FFE8001`).
pub fn parse_dts_core_header(bytes: &[u8]) -> Result<DtsCoreHeader, DtsError> {
    if bytes.len() < 11 || bytes[0..4] != DTS_CORE_SYNC {
        return Err(DtsError::InvalidCoreHeader);
    }
    let mut br = BitReader::new(bytes);
    let _sync = br.read_bits(32).ok_or(DtsError::InvalidCoreHeader)?;
    let ftype = br.read_bits(1).ok_or(DtsError::InvalidCoreHeader)?;
    let _short = br.read_bits(5).ok_or(DtsError::InvalidCoreHeader)?;
    let cpf = br.read_bits(1).ok_or(DtsError::InvalidCoreHeader)?;
    let nblks_raw = br.read_bits(7).ok_or(DtsError::InvalidCoreHeader)?;
    let fsize_raw = br.read_bits(14).ok_or(DtsError::InvalidCoreHeader)?;
    let amode = br.read_bits(6).ok_or(DtsError::InvalidCoreHeader)? as u8;
    let sfreq_code = br.read_bits(4).ok_or(DtsError::InvalidCoreHeader)? as u8;
    let rate_code = br.read_bits(5).ok_or(DtsError::InvalidCoreHeader)? as u8;
    // FixedBit(1) + DYNF(1) + TIMEF(1) + AUXF(1) + HDCD(1) + EXT_AUDIO_ID(3) + EXT_AUDIO(1) + ASPF(1)
    br.skip_bits(10).ok_or(DtsError::InvalidCoreHeader)?;
    let lff = br.read_bits(2).ok_or(DtsError::InvalidCoreHeader)? as u8;

    let nblks = (nblks_raw + 1) as u8;
    if nblks < 5 {
        return Err(DtsError::InvalidCoreNblks);
    }
    let sample_rate_hz = decode_core_sfreq(sfreq_code)?;
    let has_lfe = lff == 1 || lff == 2;
    let channels = decode_core_amode_channels(amode).saturating_add(u8::from(has_lfe));

    Ok(DtsCoreHeader {
        is_normal_frame: ftype == 1,
        crc_present: cpf == 1,
        nblks,
        samples_per_frame: u32::from(nblks) * 32,
        frame_size_bytes: (fsize_raw as usize) + 1,
        amode,
        sample_rate_hz,
        rate_code,
        has_lfe,
        channels,
    })
}

/// Parses an XLL Common Header (`0x41A29547`) starting at `bytes[0]`.
#[must_use]
pub fn parse_xll_common_header(bytes: &[u8]) -> Option<XllCommonHeader> {
    if bytes.len() < 8 || bytes[0..4] != DTS_XLL_SYNC {
        return None;
    }
    let mut br = BitReader::new(bytes);
    let _sync = br.read_bits(32)?;
    let version = br.read_bits(4)? as u8;
    let header_size_bytes = (br.read_bits(8)? as usize) + 1;
    let bits_for_fsize = (br.read_bits(5)? as usize) + 1;
    if bits_for_fsize > 32 {
        return None;
    }
    let frame_size_bytes = (br.read_bits(bits_for_fsize)? as usize) + 1;
    let num_channel_sets = (br.read_bits(4)? as u8) + 1;
    Some(XllCommonHeader {
        version,
        header_size_bytes,
        frame_size_bytes,
        num_channel_sets,
    })
}

struct ExssStaticFields {
    ref_clock_hz: Option<u32>,
    num_assets: usize,
    mix_metadata_enabled: bool,
    mix_out_channels: Vec<usize>,
}

fn parse_exss_static_fields(
    br: &mut BitReader<'_>,
    ext_ss_index: u8,
) -> Result<ExssStaticFields, DtsError> {
    let ref_clock_code = br
        .read_bits(2)
        .ok_or(DtsError::InvalidExssHeader("ref_clock_code"))?;
    let ref_clock_hz = match ref_clock_code {
        0 => Some(32_000),
        1 => Some(44_100),
        2 => Some(48_000),
        _ => None,
    };
    br.skip_bits(3)
        .ok_or(DtsError::InvalidExssHeader("frame_duration_code"))?;
    if br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("timestamp_flag"))?
        != 0
    {
        br.skip_bits(36)
            .ok_or(DtsError::InvalidExssHeader("timestamp"))?;
    }
    let num_pres = (br
        .read_bits(3)
        .ok_or(DtsError::InvalidExssHeader("num_presentations"))? as usize)
        + 1;
    let num_assets = (br
        .read_bits(3)
        .ok_or(DtsError::InvalidExssHeader("num_assets"))? as usize)
        + 1;

    let mut active_exss_masks = Vec::with_capacity(num_pres);
    for _ in 0..num_pres {
        let mask = br
            .read_bits(usize::from(ext_ss_index) + 1)
            .ok_or(DtsError::InvalidExssHeader("active_exss_mask"))?;
        active_exss_masks.push(mask);
    }
    for &mask in &active_exss_masks {
        for ss in 0..=usize::from(ext_ss_index) {
            if ((mask >> ss) & 1) != 0 {
                br.skip_bits(8)
                    .ok_or(DtsError::InvalidExssHeader("active_asset_mask"))?;
            }
        }
    }

    let mix_metadata_enabled = br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("mix_metadata_enbl"))?
        != 0;
    let mut mix_out_channels = Vec::new();
    if mix_metadata_enabled {
        br.skip_bits(2)
            .ok_or(DtsError::InvalidExssHeader("mix_adj_level"))?;
        let bits_for_mix_mask =
            ((br.read_bits(2)
                .ok_or(DtsError::InvalidExssHeader("bits4mix"))? as usize)
                + 1)
                << 2;
        let num_mix_configs =
            (br.read_bits(2)
                .ok_or(DtsError::InvalidExssHeader("num_mix_configs"))? as usize)
                + 1;
        for _ in 0..num_mix_configs {
            let mix_mask = br
                .read_bits(bits_for_mix_mask)
                .ok_or(DtsError::InvalidExssHeader("mix_out_mask"))?;
            mix_out_channels.push(mix_mask.count_ones() as usize);
        }
    }

    Ok(ExssStaticFields {
        ref_clock_hz,
        num_assets,
        mix_metadata_enabled,
        mix_out_channels,
    })
}

/// Parses a DTS EXSS (`0x64582025`) header, extracting `nuMaxSampleRate` and XLL PBR metadata.
pub fn parse_dts_exss_header(bytes: &[u8]) -> Result<DtsExssHeader, DtsError> {
    if bytes.len() < 12 || bytes[0..4] != DTS_EXSS_SYNC {
        return Err(DtsError::InvalidExssHeader("missing 0x64582025 sync word"));
    }
    let mut br = BitReader::new(bytes);
    let _sync = br
        .read_bits(32)
        .ok_or(DtsError::InvalidExssHeader("sync"))?;
    br.skip_bits(8)
        .ok_or(DtsError::InvalidExssHeader("user defined bits"))?;
    let ext_ss_index = br
        .read_bits(2)
        .ok_or(DtsError::InvalidExssHeader("ext_ss_index"))? as u8;
    let header_size_type = br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("header_size_type"))?;

    let (hdr_bits, fsize_bits) = if header_size_type == 0 {
        (8usize, 16usize)
    } else {
        (12usize, 20usize)
    };
    let header_size_bytes = (br
        .read_bits(hdr_bits)
        .ok_or(DtsError::InvalidExssHeader("header_size"))? as usize)
        + 1;
    let frame_size_bytes = (br
        .read_bits(fsize_bits)
        .ok_or(DtsError::InvalidExssHeader("frame_size"))? as usize)
        + 1;

    let static_fields_present = br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("static_fields_present"))?
        != 0;

    let static_fields = if static_fields_present {
        parse_exss_static_fields(&mut br, ext_ss_index)?
    } else {
        ExssStaticFields {
            ref_clock_hz: None,
            num_assets: 1,
            mix_metadata_enabled: false,
            mix_out_channels: Vec::new(),
        }
    };

    let mut asset_sizes = Vec::with_capacity(static_fields.num_assets);
    for _ in 0..static_fields.num_assets {
        let size = (br
            .read_bits(fsize_bits)
            .ok_or(DtsError::InvalidExssHeader("asset_fsize"))? as usize)
            + 1;
        asset_sizes.push(size);
    }

    let mut parsed_primary = ParsedAssetInfo::default();
    let mut asset_payload_offset = header_size_bytes;

    for (asset_idx, &asset_size) in asset_sizes.iter().enumerate() {
        let asset = parse_exss_asset_descriptor(
            &mut br,
            static_fields_present,
            fsize_bits,
            static_fields.mix_metadata_enabled,
            &static_fields.mix_out_channels,
        )?;
        if asset_idx == 0 {
            parsed_primary = asset;
            break;
        }
        asset_payload_offset = asset_payload_offset.saturating_add(asset_size);
    }

    let (xll_frame_size, xll_trailing_open_bytes) = if parsed_primary.has_xll
        && parsed_primary.xll_sync_present
    {
        let xll_base = asset_payload_offset.saturating_add(parsed_primary.pre_xll_component_bytes);
        let xll_end = xll_base
            .saturating_add(parsed_primary.xll_size)
            .min(bytes.len());
        if xll_base < xll_end {
            inspect_xll_pbr_frames(&bytes[xll_base..xll_end], parsed_primary.xll_sync_offset)
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    Ok(DtsExssHeader {
        ext_ss_index,
        header_size_bytes,
        frame_size_bytes,
        ref_clock_hz: static_fields.ref_clock_hz,
        max_sample_rate_hz: parsed_primary.max_sample_rate_hz,
        bit_resolution: parsed_primary.bit_resolution,
        total_channels: parsed_primary.total_channels,
        has_xll: parsed_primary.has_xll,
        xll_size: parsed_primary.xll_size,
        xll_sync_present: parsed_primary.xll_sync_present,
        xll_delay_nframes: parsed_primary.xll_delay_nframes,
        xll_sync_offset: parsed_primary.xll_sync_offset,
        xll_frame_size,
        xll_trailing_open_bytes,
    })
}

#[derive(Debug, Default)]
struct ParsedAssetInfo {
    max_sample_rate_hz: Option<u32>,
    bit_resolution: Option<u8>,
    total_channels: Option<u8>,
    has_xll: bool,
    xll_size: usize,
    xll_sync_present: bool,
    xll_delay_nframes: u32,
    xll_sync_offset: usize,
    pre_xll_component_bytes: usize,
}

fn parse_asset_static_fields(
    br: &mut BitReader<'_>,
    info: &mut ParsedAssetInfo,
) -> Result<(bool, bool), DtsError> {
    if br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("asset_type_present"))?
        != 0
    {
        br.skip_bits(4)
            .ok_or(DtsError::InvalidExssHeader("asset_type"))?;
    }
    if br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("lang_present"))?
        != 0
    {
        br.skip_bits(24)
            .ok_or(DtsError::InvalidExssHeader("lang_code"))?;
    }
    if br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("info_text_present"))?
        != 0
    {
        let text_len = (br
            .read_bits(10)
            .ok_or(DtsError::InvalidExssHeader("info_text_len"))? as usize)
            + 1;
        br.skip_bits(text_len * 8)
            .ok_or(DtsError::InvalidExssHeader("info_text"))?;
    }

    info.bit_resolution = Some(
        (br.read_bits(5)
            .ok_or(DtsError::InvalidExssHeader("bit_resolution"))? as u8)
            + 1,
    );
    let max_sr_code = br
        .read_bits(4)
        .ok_or(DtsError::InvalidExssHeader("max_sample_rate"))? as u8;
    info.max_sample_rate_hz = Some(decode_exss_max_sample_rate(max_sr_code));
    let total_chs = (br
        .read_bits(8)
        .ok_or(DtsError::InvalidExssHeader("total_num_chs"))? as u8)
        + 1;
    info.total_channels = Some(total_chs);

    let mut embedded_stereo = false;
    let one_to_one_map = br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("one2one_map"))?
        != 0;
    if one_to_one_map {
        let spkr_mask_enabled = if total_chs > 2 {
            embedded_stereo = br
                .read_bits(1)
                .ok_or(DtsError::InvalidExssHeader("embedded_stereo"))?
                != 0;
            let _embedded_six_ch = br
                .read_bits(1)
                .ok_or(DtsError::InvalidExssHeader("embedded_6ch"))?;
            br.read_bits(1)
                .ok_or(DtsError::InvalidExssHeader("spkr_mask_enabled"))?
                != 0
        } else {
            false
        };
        let spkr_mask_bits = if spkr_mask_enabled {
            let n = ((br
                .read_bits(2)
                .ok_or(DtsError::InvalidExssHeader("bits4samask"))?
                as usize)
                + 1)
                << 2;
            br.skip_bits(n)
                .ok_or(DtsError::InvalidExssHeader("spkr_activity_mask"))?;
            n
        } else {
            0
        };
        let num_remap_sets =
            br.read_bits(3)
                .ok_or(DtsError::InvalidExssHeader("num_remap_sets"))? as usize;
        skip_speaker_remap_sets(br, num_remap_sets, spkr_mask_bits)?;
    } else {
        br.skip_bits(3)
            .ok_or(DtsError::InvalidExssHeader("representation_type"))?;
    }
    Ok((embedded_stereo, one_to_one_map))
}

fn parse_exss_asset_descriptor(
    br: &mut BitReader<'_>,
    static_fields_present: bool,
    fsize_bits: usize,
    mix_metadata_enabled: bool,
    mix_out_channels: &[usize],
) -> Result<ParsedAssetInfo, DtsError> {
    let descr_start_bit = br.bit_pos;
    let descr_size_bytes =
        (br.read_bits(9)
            .ok_or(DtsError::InvalidExssHeader("asset_descr_fsize"))? as usize)
            + 1;
    let descr_end_bit = descr_start_bit
        .checked_add(descr_size_bytes * 8)
        .ok_or(DtsError::InvalidExssHeader("asset_descr_fsize overflow"))?;
    let _asset_index = br
        .read_bits(3)
        .ok_or(DtsError::InvalidExssHeader("asset_index"))?;

    let mut info = ParsedAssetInfo::default();
    let (embedded_stereo, one_to_one_map) = if static_fields_present {
        parse_asset_static_fields(br, &mut info)?
    } else {
        (false, false)
    };

    let drc_present = br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("drc_present"))?
        != 0;
    if drc_present {
        br.skip_bits(8)
            .ok_or(DtsError::InvalidExssHeader("drc_coef"))?;
    }
    if br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("dialnorm_present"))?
        != 0
    {
        br.skip_bits(5)
            .ok_or(DtsError::InvalidExssHeader("dialnorm"))?;
    }
    if drc_present && embedded_stereo {
        br.skip_bits(8)
            .ok_or(DtsError::InvalidExssHeader("drc_2ch_coef"))?;
    }

    if mix_metadata_enabled && one_to_one_map {
        skip_asset_mix_metadata(br, mix_out_channels)?;
    }

    let coding_mode = br
        .read_bits(2)
        .ok_or(DtsError::InvalidExssHeader("coding_mode"))?;
    match coding_mode {
        0 => {
            let ext_mask = br
                .read_bits(12)
                .ok_or(DtsError::InvalidExssHeader("core_ext_mask"))?;
            parse_exss_extension_components(br, ext_mask, fsize_bits, &mut info)?;
        }
        1 => {
            // Lossless-only XLL asset without embedded core.
            parse_xll_asset_fields(br, fsize_bits, &mut info)?;
        }
        _ => {}
    }

    if descr_end_bit <= br.total_bits() && br.bit_pos < descr_end_bit {
        br.bit_pos = descr_end_bit;
    }

    Ok(info)
}

fn skip_speaker_remap_sets(
    br: &mut BitReader<'_>,
    num_remap_sets: usize,
    spkr_mask_bits: usize,
) -> Result<(), DtsError> {
    let mut spkr_counts = Vec::with_capacity(num_remap_sets);
    for _ in 0..num_remap_sets {
        let mask = br
            .read_bits(spkr_mask_bits)
            .ok_or(DtsError::InvalidExssHeader("remap_spkr_mask"))?;
        spkr_counts.push(mask.count_ones() as usize);
    }
    for spkrs in spkr_counts {
        let num_dec_ch =
            (br.read_bits(5)
                .ok_or(DtsError::InvalidExssHeader("remap_dec_ch"))? as usize)
                + 1;
        for _ in 0..spkrs {
            let ch_mask = br
                .read_bits(num_dec_ch)
                .ok_or(DtsError::InvalidExssHeader("remap_ch_mask"))?;
            br.skip_bits((ch_mask.count_ones() as usize) * 5)
                .ok_or(DtsError::InvalidExssHeader("remap_coeffs"))?;
        }
    }
    Ok(())
}

fn skip_asset_mix_metadata(
    br: &mut BitReader<'_>,
    mix_out_channels: &[usize],
) -> Result<(), DtsError> {
    if br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("mix_meta_present"))?
        == 0
    {
        return Ok(());
    }
    br.skip_bits(7)
        .ok_or(DtsError::InvalidExssHeader("mix_gain"))?;
    let drc_mix = br
        .read_bits(2)
        .ok_or(DtsError::InvalidExssHeader("mix_drc"))?;
    br.skip_bits(if drc_mix < 3 { 4 } else { 8 })
        .ok_or(DtsError::InvalidExssHeader("mix_drc_code"))?;
    let per_ch_scaling = br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("mix_per_ch_scaling"))?
        != 0;
    for &n_ch in mix_out_channels {
        let skip = if per_ch_scaling { n_ch * 6 } else { 6 };
        br.skip_bits(skip)
            .ok_or(DtsError::InvalidExssHeader("mix_scaling"))?;
    }
    Ok(())
}

fn parse_exss_extension_components(
    br: &mut BitReader<'_>,
    ext_mask: u32,
    fsize_bits: usize,
    info: &mut ParsedAssetInfo,
) -> Result<(), DtsError> {
    let mut pre_xll_bytes = 0usize;
    if (ext_mask & EXSS_MASK_CORE) != 0 {
        let size = (br
            .read_bits(14)
            .ok_or(DtsError::InvalidExssHeader("ext_core_size"))? as usize)
            + 1;
        pre_xll_bytes = pre_xll_bytes.saturating_add(size);
        if br
            .read_bits(1)
            .ok_or(DtsError::InvalidExssHeader("core_sync_dist_flag"))?
            != 0
        {
            br.skip_bits(2)
                .ok_or(DtsError::InvalidExssHeader("core_sync_dist"))?;
        }
    }
    if (ext_mask & EXSS_MASK_XBR) != 0 {
        let size = (br
            .read_bits(14)
            .ok_or(DtsError::InvalidExssHeader("xbr_size"))? as usize)
            + 1;
        pre_xll_bytes = pre_xll_bytes.saturating_add(size);
    }
    if (ext_mask & EXSS_MASK_XXCH) != 0 {
        let size = (br
            .read_bits(14)
            .ok_or(DtsError::InvalidExssHeader("xxch_size"))? as usize)
            + 1;
        pre_xll_bytes = pre_xll_bytes.saturating_add(size);
    }
    if (ext_mask & EXSS_MASK_X96) != 0 {
        let size = (br
            .read_bits(12)
            .ok_or(DtsError::InvalidExssHeader("x96_size"))? as usize)
            + 1;
        pre_xll_bytes = pre_xll_bytes.saturating_add(size);
    }
    if (ext_mask & EXSS_MASK_LBR) != 0 {
        let size = (br
            .read_bits(14)
            .ok_or(DtsError::InvalidExssHeader("lbr_size"))? as usize)
            + 1;
        pre_xll_bytes = pre_xll_bytes.saturating_add(size);
        if br
            .read_bits(1)
            .ok_or(DtsError::InvalidExssHeader("lbr_sync_dist_flag"))?
            != 0
        {
            br.skip_bits(2)
                .ok_or(DtsError::InvalidExssHeader("lbr_sync_dist"))?;
        }
    }
    info.pre_xll_component_bytes = pre_xll_bytes;
    if (ext_mask & EXSS_MASK_XLL) != 0 {
        parse_xll_asset_fields(br, fsize_bits, info)?;
    }
    Ok(())
}

fn parse_xll_asset_fields(
    br: &mut BitReader<'_>,
    fsize_bits: usize,
    info: &mut ParsedAssetInfo,
) -> Result<(), DtsError> {
    info.has_xll = true;
    info.xll_size = (br
        .read_bits(fsize_bits)
        .ok_or(DtsError::InvalidExssHeader("xll_size"))? as usize)
        + 1;
    info.xll_sync_present = br
        .read_bits(1)
        .ok_or(DtsError::InvalidExssHeader("xll_sync_present"))?
        != 0;
    if info.xll_sync_present {
        br.skip_bits(4)
            .ok_or(DtsError::InvalidExssHeader("pbr_buffer_size"))?;
        let delay_bits =
            (br.read_bits(5)
                .ok_or(DtsError::InvalidExssHeader("xll_delay_bits"))? as usize)
                + 1;
        info.xll_delay_nframes = br
            .read_bits(delay_bits)
            .ok_or(DtsError::InvalidExssHeader("xll_delay_nframes"))?;
        info.xll_sync_offset =
            br.read_bits(fsize_bits)
                .ok_or(DtsError::InvalidExssHeader("xll_sync_offset"))? as usize;
    } else {
        info.xll_delay_nframes = 0;
        info.xll_sync_offset = 0;
    }
    Ok(())
}

/// Walks packed XLL frames starting at `sync_offset` inside `xll_chunk`, returning
/// `(first_xll_frame_size, trailing_open_bytes)`.
fn inspect_xll_pbr_frames(xll_chunk: &[u8], sync_offset: usize) -> (Option<usize>, Option<usize>) {
    if sync_offset >= xll_chunk.len() {
        return (None, None);
    }
    let mut pos = sync_offset;
    let mut first_size = None;
    let mut trailing_open = 0usize;

    while pos + 8 <= xll_chunk.len() {
        let Some(hdr) = parse_xll_common_header(&xll_chunk[pos..]) else {
            break;
        };
        if first_size.is_none() {
            first_size = Some(hdr.frame_size_bytes);
        }
        let avail = xll_chunk.len() - pos;
        if hdr.frame_size_bytes > avail {
            trailing_open = hdr.frame_size_bytes - avail;
            break;
        }
        pos += hdr.frame_size_bytes;
        trailing_open = 0;
    }

    (first_size, first_size.map(|_| trailing_open))
}

const fn decode_core_sfreq(code: u8) -> Result<u32, DtsError> {
    match code {
        1 => Ok(8_000),
        2 => Ok(16_000),
        3 => Ok(32_000),
        6 => Ok(11_025),
        7 => Ok(22_050),
        8 => Ok(44_100),
        11 => Ok(12_000),
        12 => Ok(24_000),
        13 => Ok(48_000),
        _ => Err(DtsError::UnsupportedCoreSampleRate(code)),
    }
}

const fn decode_exss_max_sample_rate(code: u8) -> u32 {
    match code {
        0 => 8_000,
        1 => 16_000,
        2 => 32_000,
        3 => 64_000,
        4 => 128_000,
        5 => 22_050,
        6 => 44_100,
        7 => 88_200,
        8 => 176_400,
        9 => 352_800,
        10 => 12_000,
        11 => 24_000,
        12 => 48_000,
        13 => 96_000,
        14 => 192_000,
        _ => 384_000,
    }
}

const fn decode_core_amode_channels(amode: u8) -> u8 {
    match amode {
        0 => 1,
        5 | 6 => 3,
        7 | 8 => 4,
        9 => 5,
        10..=12 => 6,
        13 => 7,
        14 | 15 => 8,
        // Codes 1..=4 (dual mono / stereo) and user-defined fallback.
        _ => 2,
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    const fn total_bits(&self) -> usize {
        self.data.len() * 8
    }

    const fn remaining_bits(&self) -> usize {
        self.total_bits().saturating_sub(self.bit_pos)
    }

    fn read_bits(&mut self, count: usize) -> Option<u32> {
        if count > 32 || self.remaining_bits() < count {
            return None;
        }
        let mut val = 0u32;
        for _ in 0..count {
            let byte = self.data[self.bit_pos / 8];
            let bit = u32::from((byte >> (7 - (self.bit_pos % 8))) & 1);
            val = (val << 1) | bit;
            self.bit_pos += 1;
        }
        Some(val)
    }

    fn skip_bits(&mut self, count: usize) -> Option<()> {
        if self.remaining_bits() < count {
            return None;
        }
        self.bit_pos += count;
        Some(())
    }
}
