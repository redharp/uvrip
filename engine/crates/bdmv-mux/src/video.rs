//! Video sample framing and decoder configuration for the Matroska tracks.

use crate::dv_stdl::{build_default_hvcc, hevc_nal_type, is_hevc_irap, unescape_hevc_rbsp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VideoCodec {
    Mpeg2,
    Avc,
    Hevc,
}

impl VideoCodec {
    pub(crate) fn nal_type(self, nal: &[u8]) -> u8 {
        match self {
            Self::Mpeg2 => nal[0],
            Self::Avc => nal[0] & 0x1f,
            Self::Hevc => hevc_nal_type(nal[0]),
        }
    }

    pub(crate) fn is_keyframe(self, nal: &[u8]) -> bool {
        match self {
            Self::Mpeg2 => {
                nal[0] == 0xB3 || (nal[0] == 0x00 && nal.len() >= 3 && ((nal[2] >> 3) & 0x07) == 1)
            }
            Self::Avc => self.nal_type(nal) == 5,
            Self::Hevc => is_hevc_irap(self.nal_type(nal)),
        }
    }

    pub(crate) fn is_slice(self, nal: &[u8]) -> bool {
        match self {
            Self::Mpeg2 => nal[0] <= 0xAF,
            Self::Avc => matches!(self.nal_type(nal), 1..=5),
            Self::Hevc => self.nal_type(nal) <= 31,
        }
    }

    /// Removes an HEVC end-of-sequence or end-of-bitstream unit cut to the first byte
    /// of its two-byte header at the end of an access unit. Some discs end their last
    /// frame with `00 00 01 48`; the unit carries no data, and its one byte is not a
    /// whole NAL unit header.
    pub(crate) fn strip_cut_end_marker(self, payload: &mut Vec<u8>) {
        if self != Self::Hevc {
            return;
        }
        let end = payload
            .iter()
            .rposition(|&byte| byte != 0)
            .map_or(0, |last| last + 1);
        if end >= 4
            && payload[end - 4..end - 1] == [0, 0, 1]
            && matches!(payload[end - 1], 0x48 | 0x4A)
        {
            let mut cut = end - 4;
            while cut > 0 && payload[cut - 1] == 0 {
                cut -= 1;
            }
            payload.truncate(cut);
        }
    }

    pub(crate) fn nals(self, data: &[u8]) -> Option<Vec<&[u8]>> {
        let mut starts = memchr::memmem::find_iter(data, &[0, 0, 1]);
        let Some(first) = starts.next() else {
            return data.iter().all(|&byte| byte == 0).then(Vec::new);
        };
        if data[..first].iter().any(|&byte| byte != 0) {
            return None;
        }
        let mut nals = Vec::new();
        let mut body = first + 3;
        for end in starts.chain(std::iter::once(data.len())) {
            // Annex B permits zero padding before each start code and at EOF.
            let mut nal = &data[body..end];
            while let Some(trimmed) = nal.strip_suffix(&[0]) {
                nal = trimmed;
            }
            if !nal.is_empty() {
                nals.push(nal);
            }
            body = end + 3;
        }
        let header_len = match self {
            Self::Mpeg2 | Self::Avc => 1,
            Self::Hevc => 2,
        };
        nals.iter()
            .all(|nal| nal.len() >= header_len)
            .then_some(nals)
    }
}

/// Finds the byte offset of the first Annex-B start code (`00 00 01`) in `data`,
/// including any immediately preceding `0x00` bytes (`leading_zero_8bits` / `zero_byte`).
pub(crate) fn find_first_annex_b_start_code(data: &[u8]) -> Option<usize> {
    let mut zero_count = 0usize;
    for (index, &byte) in data.iter().enumerate() {
        if byte == 1 && zero_count >= 2 {
            return Some(index - zero_count);
        }
        if byte == 0 {
            zero_count += 1;
        } else {
            zero_count = 0;
        }
    }
    None
}

/// Detects a 3-byte Annex-B start code (`00 00 01`) split across the boundary
/// between `prev` and `next` (e.g. `prev` ending in `00 00` + `next` starting
/// with `01`, or `prev` ending in `00` + `next` starting with `00 01`).
/// Returns the number of trailing `0x00` bytes to move from `prev` to the front
/// of `next`.
pub(crate) fn split_boundary_start_code_zeros(prev: &[u8], next: &[u8]) -> Option<usize> {
    let trailing_zeros = prev.iter().rev().take_while(|&&b| b == 0).count();
    if trailing_zeros >= 2 && next.first() == Some(&1) {
        return Some(trailing_zeros);
    }
    if trailing_zeros >= 1 && next.get(..2) == Some(&[0, 1]) {
        return Some(trailing_zeros);
    }
    None
}

pub(crate) fn length_prefixed_sample(nals: &[&[u8]]) -> Option<Vec<u8>> {
    let mut sample = Vec::with_capacity(nals.iter().map(|nal| 4 + nal.len()).sum());
    for nal in nals {
        sample.extend_from_slice(&u32::try_from(nal.len()).ok()?.to_be_bytes());
        sample.extend_from_slice(nal);
    }
    Some(sample)
}

pub(crate) struct VideoConfig {
    pub(crate) codec_private: Vec<u8>,
    pub(crate) width: u64,
    pub(crate) height: u64,
}

#[derive(Default)]
pub(crate) struct ParameterSets {
    vps: Option<Vec<u8>>,
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    mpeg2_seq: Option<Vec<u8>>,
    mpeg2_seq_ext: Option<Vec<u8>>,
}

impl ParameterSets {
    pub(crate) fn observe(&mut self, codec: VideoCodec, nals: &[&[u8]]) {
        for &nal in nals {
            if matches!(codec, VideoCodec::Mpeg2) {
                match nal[0] {
                    0xB3 if nal.len() >= 4 => {
                        self.mpeg2_seq.get_or_insert_with(|| nal.to_vec());
                    }
                    0xB5 if nal.len() >= 4 && (nal[1] >> 4) == 1 => {
                        self.mpeg2_seq_ext.get_or_insert_with(|| nal.to_vec());
                    }
                    _ => {}
                }
                continue;
            }
            let slot = match (codec, codec.nal_type(nal)) {
                (VideoCodec::Hevc, 32) => &mut self.vps,
                (VideoCodec::Avc, 7) | (VideoCodec::Hevc, 33) => &mut self.sps,
                (VideoCodec::Avc, 8) | (VideoCodec::Hevc, 34) => &mut self.pps,
                _ => continue,
            };
            slot.get_or_insert_with(|| nal.to_vec());
        }
    }

    pub(crate) fn config(&self, codec: VideoCodec) -> Option<VideoConfig> {
        if matches!(codec, VideoCodec::Mpeg2) {
            return mpeg2_config(self.mpeg2_seq.as_deref()?, self.mpeg2_seq_ext.as_deref());
        }
        let sps = self.sps.as_deref()?;
        let pps = self.pps.as_deref()?;
        match codec {
            VideoCodec::Mpeg2 => unreachable!(),
            VideoCodec::Avc => avc_config(sps, pps),
            VideoCodec::Hevc => hevc_config(self.vps.as_deref()?, sps, pps),
        }
    }
}

fn mpeg2_config(seq: &[u8], seq_ext: Option<&[u8]>) -> Option<VideoConfig> {
    if seq.len() < 4 || seq[0] != 0xB3 {
        return None;
    }
    let mut width = (u64::from(seq[1]) << 4) | (u64::from(seq[2]) >> 4);
    let mut height = ((u64::from(seq[2]) & 0x0F) << 8) | u64::from(seq[3]);
    if let Some(ext) = seq_ext.filter(|e| e.len() >= 4 && e[0] == 0xB5 && (e[1] >> 4) == 1) {
        let width_ext = u64::from(((ext[2] & 0x01) << 1) | ((ext[3] >> 7) & 0x01));
        let height_ext = u64::from((ext[3] >> 5) & 0x03);
        width |= width_ext << 12;
        height |= height_ext << 12;
    }
    (width > 0 && height > 0).then_some(VideoConfig {
        codec_private: Vec::new(),
        width,
        height,
    })
}

fn write_parameter_set(config: &mut Vec<u8>, nal: &[u8]) -> Option<()> {
    config.extend_from_slice(&u16::try_from(nal.len()).ok()?.to_be_bytes());
    config.extend_from_slice(nal);
    Some(())
}

fn avc_config(sps: &[u8], pps: &[u8]) -> Option<VideoConfig> {
    let rbsp = unescape_hevc_rbsp(sps.get(1..)?);
    let (width, height, chroma, luma_depth, chroma_depth) = avc_sps(&rbsp)?;
    let mut codec_private = vec![1, rbsp[0], rbsp[1], rbsp[2], 0xff, 0xe1];
    write_parameter_set(&mut codec_private, sps)?;
    codec_private.push(1);
    write_parameter_set(&mut codec_private, pps)?;
    // ISO/IEC 14496-15 AVCDecoderConfigurationRecord extension.
    if matches!(rbsp[0], 100 | 110 | 122 | 144) {
        codec_private.extend_from_slice(&[
            0xfc | chroma,
            0xf8 | luma_depth,
            0xf8 | chroma_depth,
            0,
        ]);
    }
    Some(VideoConfig {
        codec_private,
        width,
        height,
    })
}

fn avc_sps(rbsp: &[u8]) -> Option<(u64, u64, u8, u8, u8)> {
    let mut bits = Bits::new(rbsp);
    let profile = bits.read(8)?;
    bits.skip(16)?;
    bits.ue()?; // seq_parameter_set_id
    let mut chroma = 1;
    let mut luma_depth = 0;
    let mut chroma_depth = 0;
    let mut separate_colour_plane = false;
    if matches!(
        profile,
        44 | 83 | 86 | 100 | 110 | 118 | 122 | 128 | 134 | 135 | 138 | 139 | 144 | 244
    ) {
        chroma = bits.ue()?;
        if chroma > 3 {
            return None;
        }
        if chroma == 3 {
            separate_colour_plane = bits.read(1)? != 0;
        }
        luma_depth = bits.ue()?;
        chroma_depth = bits.ue()?;
        if luma_depth > 7 || chroma_depth > 7 {
            return None;
        }
        bits.skip(1)?; // qpprime_y_zero_transform_bypass_flag
        if bits.read(1)? != 0 {
            for i in 0..if chroma == 3 { 12 } else { 8 } {
                if bits.read(1)? != 0 {
                    let mut scale = 8;
                    for _ in 0..if i < 6 { 16 } else { 64 } {
                        if scale == 0 {
                            break;
                        }
                        scale = (scale + bits.se()?).rem_euclid(256);
                    }
                }
            }
        }
    }
    bits.ue()?; // log2_max_frame_num_minus4
    match bits.ue()? {
        0 => {
            bits.ue()?;
        }
        1 => {
            bits.skip(1)?;
            bits.se()?;
            bits.se()?;
            let count = bits.ue()?;
            if count > 255 {
                return None;
            }
            for _ in 0..count {
                bits.se()?;
            }
        }
        2 => {}
        _ => return None,
    }
    bits.ue()?; // max_num_ref_frames
    bits.skip(1)?;
    let width = (bits.ue()? + 1) * 16;
    let height_map_units = bits.ue()? + 1;
    let frame_only = bits.read(1)?;
    if frame_only == 0 {
        bits.skip(1)?;
    }
    let height = height_map_units * 16 * (2 - frame_only);
    bits.skip(1)?;
    let (width, height) = if bits.read(1)? != 0 {
        let (x, y) = chroma_subsampling(chroma, separate_colour_plane);
        crop_dimensions(&mut bits, width, height, x, y * (2 - frame_only))?
    } else {
        (width, height)
    };
    Some((
        width,
        height,
        chroma as u8,
        luma_depth as u8,
        chroma_depth as u8,
    ))
}

fn hevc_config(vps: &[u8], sps: &[u8], pps: &[u8]) -> Option<VideoConfig> {
    let rbsp = unescape_hevc_rbsp(sps.get(2..)?);
    let mut bits = Bits::new(&rbsp);
    bits.skip(4)?; // sps_video_parameter_set_id
    let max_sub_layers = usize::try_from(bits.read(3)?).ok()?;
    let temporal_nested = bits.read(1)? as u8;
    if max_sub_layers > 6 {
        return None;
    }
    let mut codec_private = build_default_hvcc();
    codec_private[1..13].copy_from_slice(rbsp.get(1..13)?); // general_profile_tier_level
    bits.skip(96)?;
    let mut sub_layers = [0; 6];
    for flags in &mut sub_layers[..max_sub_layers] {
        *flags = bits.read(2)?;
    }
    if max_sub_layers > 0 {
        bits.skip(2 * (8 - max_sub_layers))?;
    }
    for flags in &sub_layers[..max_sub_layers] {
        if flags & 2 != 0 {
            bits.skip(88)?;
        }
        if flags & 1 != 0 {
            bits.skip(8)?;
        }
    }
    bits.ue()?; // sps_seq_parameter_set_id
    let chroma = bits.ue()?;
    if chroma > 3 {
        return None;
    }
    let separate_colour_plane = chroma == 3 && bits.read(1)? != 0;
    let width = bits.ue()?;
    let height = bits.ue()?;
    let (width, height) = if bits.read(1)? != 0 {
        let (x, y) = chroma_subsampling(chroma, separate_colour_plane);
        crop_dimensions(&mut bits, width, height, x, y)?
    } else {
        (width, height)
    };
    let luma_depth = bits.ue()?;
    let chroma_depth = bits.ue()?;
    if luma_depth > 7 || chroma_depth > 7 {
        return None;
    }
    codec_private[16] = 0xfc | chroma as u8;
    codec_private[17] = 0xf8 | luma_depth as u8;
    codec_private[18] = 0xf8 | chroma_depth as u8;
    codec_private[21] = (((max_sub_layers + 1) as u8) << 3) | (temporal_nested << 2) | 3;
    codec_private[22] = 3;
    for (nal_type, nal) in [(32, vps), (33, sps), (34, pps)] {
        // The coded stream may also carry parameter sets in-band.
        codec_private.extend_from_slice(&[nal_type, 0, 1]);
        write_parameter_set(&mut codec_private, nal)?;
    }
    Some(VideoConfig {
        codec_private,
        width,
        height,
    })
}

fn chroma_subsampling(chroma: u64, separate_colour_plane: bool) -> (u64, u64) {
    match (chroma, separate_colour_plane) {
        (1, false) => (2, 2),
        (2, false) => (2, 1),
        _ => (1, 1),
    }
}

fn crop_dimensions(
    bits: &mut Bits<'_>,
    width: u64,
    height: u64,
    x: u64,
    y: u64,
) -> Option<(u64, u64)> {
    let width = width.checked_sub((bits.ue()? + bits.ue()?) * x)?;
    let height = height.checked_sub((bits.ue()? + bits.ue()?) * y)?;
    (width > 0 && height > 0).then_some((width, height))
}

struct Bits<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn read(&mut self, count: usize) -> Option<u64> {
        let mut value = 0;
        for _ in 0..count {
            let byte = self.data.get(self.position / 8)?;
            value = (value << 1) | u64::from((byte >> (7 - self.position % 8)) & 1);
            self.position += 1;
        }
        Some(value)
    }

    fn skip(&mut self, count: usize) -> Option<()> {
        self.position = self.position.checked_add(count)?;
        (self.position <= self.data.len() * 8).then_some(())
    }

    fn ue(&mut self) -> Option<u64> {
        let mut zeroes = 0;
        while self.read(1)? == 0 {
            zeroes += 1;
            if zeroes > 31 {
                return None;
            }
        }
        Some((1 << zeroes) - 1 + self.read(zeroes)?)
    }

    fn se(&mut self) -> Option<i64> {
        let value = self.ue()?.cast_signed();
        Some(if value & 1 == 0 {
            -value / 2
        } else {
            (value + 1) / 2
        })
    }
}
