//! Streaming pure-Rust FLAC encoder with Vorbis Comment metadata injection and DR14/R128 metering.

use std::io::{Cursor, Seek, Write};

use flacenc::bitsink::ByteSink;
use flacenc::component::{BitRepr, Frame, FrameHeader, FrameOffset, StreamInfo};
use flacenc::config::Encoder as FlacEncoderConfig;
use flacenc::error::{Verified, Verify};
use flacenc::source::{Context, Fill, FrameBuf};

use crate::loudness::{Dr14Meter, LoudnessMeter};
use crate::spool::{ByteSpool, HashingWriter};
use crate::{AudioDspError, AudioTrackMetrics, PcmFormat, TrackTags};

/// Fixed FLAC block size in inter-channel sample frames.
const FLAC_BLOCK_SIZE: usize = 4096;
/// FLAC `STREAMINFO` metadata block type.
const BLOCK_TYPE_STREAMINFO: u8 = 0;
/// FLAC `VORBIS_COMMENT` metadata block type.
const BLOCK_TYPE_VORBIS_COMMENT: u8 = 4;
/// Exact byte size of a `STREAMINFO` payload.
const STREAMINFO_PAYLOAD_LEN: usize = 34;
/// Maximum 24-bit metadata block payload size (`2^24 - 1`).
const MAX_METADATA_BLOCK_LEN: usize = 0x00FF_FFFF;
/// Vorbis Comment vendor string written by UVRIP.
const VORBIS_VENDOR: &str = "UVRIP";

/// Streaming pure-Rust FLAC encoder with bounded memory, inline DR14/EBU R128 analysis,
/// `VORBIS_COMMENT` tagging, and exact output SHA-256 + PCM MD5.
pub struct FlacWriter<W: Write + Seek> {
    writer: W,
    format: PcmFormat,
    tags: TrackTags,
    encoder_config: Verified<FlacEncoderConfig>,
    proxy_stream_info: StreamInfo,
    framebuf: FrameBuf,
    md5_ctx: Context,
    pending_samples: Vec<i32>,
    frame_sink: ByteSink,
    spool: ByteSpool,
    dr14: Dr14Meter,
    loudness: LoudnessMeter,
    min_frame_size: u32,
    max_frame_size: u32,
    frame_count: usize,
    total_frames: u64,
}

impl<W: Write + Seek> FlacWriter<W> {
    pub fn new(writer: W, format: PcmFormat, tags: TrackTags) -> Result<Self, AudioDspError> {
        format.validate()?;
        let channels = usize::from(format.channels);
        let bps = usize::from(format.bits_per_sample);

        let encoder_config = FlacEncoderConfig::default()
            .into_verified()
            .map_err(|(_, err)| {
                AudioDspError::FlacEncode(format!("invalid FLAC encoder config: {err}"))
            })?;

        // `flacenc 0.5.1`'s `StreamInfo::verify()` caps `sample_rate <= 96_000`, whereas
        // `FrameHeader::new` supports all FLAC rates including 176.4/192/384 kHz. For rates
        // above 96 kHz we encode subframes against a 48 kHz proxy `StreamInfo` and rewrite
        // each `FrameHeader` + our serialized `STREAMINFO` with the true sample rate.
        let proxy_rate = if format.sample_rate_hz <= 96_000 {
            format.sample_rate_hz as usize
        } else {
            48_000
        };
        let proxy_stream_info = StreamInfo::new(proxy_rate, channels, bps)
            .map_err(|err| AudioDspError::FlacEncode(format!("invalid FLAC StreamInfo: {err}")))?;
        let framebuf = FrameBuf::with_size(channels, FLAC_BLOCK_SIZE)
            .map_err(|err| AudioDspError::FlacEncode(format!("invalid FLAC FrameBuf: {err}")))?;
        let md5_ctx = Context::new(bps, channels);

        let dr14 = Dr14Meter::new(format.sample_rate_hz, format.channels);
        let loudness = LoudnessMeter::with_channel_mask(
            format.sample_rate_hz,
            format.channels,
            Some(format.resolved_channel_mask()),
        )?;

        Ok(Self {
            writer,
            format,
            tags,
            encoder_config,
            proxy_stream_info,
            framebuf,
            md5_ctx,
            pending_samples: Vec::with_capacity(FLAC_BLOCK_SIZE * channels),
            frame_sink: ByteSink::new(),
            spool: ByteSpool::new(),
            dr14,
            loudness,
            min_frame_size: u32::MAX,
            max_frame_size: 0,
            frame_count: 0,
            total_frames: 0,
        })
    }

    pub fn write_pcm_le(&mut self, pcm_le: &[u8]) -> Result<(), AudioDspError> {
        let frame_bytes = self.format.frame_bytes();
        if !pcm_le.len().is_multiple_of(frame_bytes) {
            return Err(AudioDspError::InvalidFormat(format!(
                "FLAC PCM chunk length {} is not aligned to {frame_bytes}-byte frame",
                pcm_le.len()
            )));
        }
        if pcm_le.is_empty() {
            return Ok(());
        }

        self.dr14.feed_pcm_le(self.format.bits_per_sample, pcm_le)?;
        self.loudness
            .feed_pcm_le(self.format.bits_per_sample, pcm_le)?;

        let channels = usize::from(self.format.channels);
        let block_samples = FLAC_BLOCK_SIZE * channels;
        let bytes_per_sample = self.format.bytes_per_sample();

        for sample_bytes in pcm_le.chunks_exact(bytes_per_sample) {
            let sample = decode_pcm_le_to_flac_i32(self.format.bits_per_sample, sample_bytes);
            self.pending_samples.push(sample);
            if self.pending_samples.len() == block_samples {
                let mut block = Vec::with_capacity(block_samples);
                std::mem::swap(&mut self.pending_samples, &mut block);
                self.encode_block(&block)?;
                block.clear();
                self.pending_samples = block;
            }
        }

        Ok(())
    }

    fn encode_block(&mut self, interleaved: &[i32]) -> Result<(), AudioDspError> {
        if interleaved.is_empty() {
            return Ok(());
        }
        let channels = usize::from(self.format.channels);
        let block_frames = interleaved.len() / channels;

        self.framebuf
            .fill_interleaved(interleaved)
            .map_err(|err| AudioDspError::FlacEncode(format!("FLAC frame fill failed: {err}")))?;
        self.md5_ctx
            .fill_interleaved(interleaved)
            .map_err(|err| AudioDspError::FlacEncode(format!("FLAC MD5 update failed: {err}")))?;

        let mut frame = flacenc::encode_fixed_size_frame(
            &self.encoder_config,
            &self.framebuf,
            self.frame_count,
            &self.proxy_stream_info,
        )
        .map_err(|err| AudioDspError::FlacEncode(format!("FLAC frame encode failed: {err}")))?;

        if self.format.sample_rate_hz > 96_000 {
            let (old_header, subframes) = frame.into_parts();
            let frame_no = u32::try_from(self.frame_count).map_err(|_| {
                AudioDspError::FlacEncode("FLAC frame counter exceeded 32-bit limit".to_owned())
            })?;
            let new_header = FrameHeader::new(
                old_header.block_size(),
                old_header.channel_assignment().clone(),
                usize::from(self.format.bits_per_sample),
                self.format.sample_rate_hz as usize,
                FrameOffset::Frame(frame_no),
            )
            .map_err(|err| {
                AudioDspError::FlacEncode(format!("high-rate FLAC frame header failed: {err}"))
            })?;
            frame = Frame::new(new_header, subframes.into_iter()).map_err(|err| {
                AudioDspError::FlacEncode(format!("high-rate FLAC frame rebuild failed: {err}"))
            })?;
        }

        self.frame_sink.clear();
        frame.write(&mut self.frame_sink).map_err(|err| {
            AudioDspError::FlacEncode(format!("FLAC frame serialize failed: {err}"))
        })?;
        let frame_bytes = self.frame_sink.as_slice();
        let frame_len = u32::try_from(frame_bytes.len()).unwrap_or(u32::MAX);
        if frame_len < self.min_frame_size {
            self.min_frame_size = frame_len;
        }
        if frame_len > self.max_frame_size {
            self.max_frame_size = frame_len;
        }

        self.spool.append(frame_bytes)?;
        self.frame_count += 1;
        self.total_frames += block_frames as u64;
        Ok(())
    }

    pub fn finish(mut self) -> Result<(W, AudioTrackMetrics), AudioDspError> {
        if !self.pending_samples.is_empty() {
            let trailing = std::mem::take(&mut self.pending_samples);
            self.encode_block(&trailing)?;
        }
        if self.total_frames == 0 {
            return Err(AudioDspError::EmptyStream);
        }

        let dr14 = self.dr14.finish();
        let loudness = self.loudness.finish()?;

        if self.tags.dynamic_range_dr.is_none() {
            self.tags.dynamic_range_dr = dr14.as_ref().map(|d| d.dr_score);
        }
        if self.tags.replaygain_track_gain_db.is_none() {
            self.tags.replaygain_track_gain_db = Some(loudness.replaygain_db);
        }
        if self.tags.replaygain_track_peak.is_none() {
            self.tags.replaygain_track_peak = Some(loudness.sample_peak);
        }

        let md5 = self.md5_ctx.md5_digest();
        let min_frame = if self.min_frame_size == u32::MAX {
            0
        } else {
            self.min_frame_size.min(MAX_METADATA_BLOCK_LEN as u32)
        };
        let max_frame = self.max_frame_size.min(MAX_METADATA_BLOCK_LEN as u32);
        let streaminfo = encode_streaminfo(
            FLAC_BLOCK_SIZE as u16,
            FLAC_BLOCK_SIZE as u16,
            min_frame,
            max_frame,
            self.format.sample_rate_hz,
            self.format.channels,
            self.format.bits_per_sample,
            self.total_frames,
            &md5,
        );
        let vorbis_payload = encode_vorbis_comment_payload(&self.tags)?;

        let mut hw = HashingWriter::new(self.writer);
        hw.write_bytes(b"fLaC")?;
        write_metadata_block(&mut hw, false, BLOCK_TYPE_STREAMINFO, &streaminfo)?;
        write_metadata_block(&mut hw, true, BLOCK_TYPE_VORBIS_COMMENT, &vorbis_payload)?;
        self.spool.stream_to(&mut hw)?;

        let (writer, bytes_written, sha256) = hw.finish()?;
        let duration_ns = ((u128::from(self.total_frames) * 1_000_000_000u128)
            / u128::from(self.format.sample_rate_hz)) as u64;
        let pcm_md5 = Some(hex::encode(&streaminfo[18..34]));

        Ok((
            writer,
            AudioTrackMetrics {
                duration_ns,
                sample_frames: self.total_frames,
                bytes_written,
                sha256,
                pcm_md5,
                dr14,
                loudness: Some(loudness),
            },
        ))
    }
}

/// Decodes one little-endian signed PCM sample into the exact signed integer expected by `flacenc`.
///
/// For 20-bit Blu-ray LPCM (stored left-aligned inside 24-bit LE words), shifts right by 4 bits
/// so each sample sits in the exact signed 20-bit range `[-524_288, 524_287]`.
#[inline]
fn decode_pcm_le_to_flac_i32(bits_per_sample: u8, sample_bytes: &[u8]) -> i32 {
    match (bits_per_sample, sample_bytes) {
        (16, [b0, b1]) => i32::from(i16::from_le_bytes([*b0, *b1])),
        (20, [b0, b1, b2]) => (i32::from_le_bytes([0, *b0, *b1, *b2]) >> 8) >> 4,
        (24, [b0, b1, b2]) => i32::from_le_bytes([0, *b0, *b1, *b2]) >> 8,
        _ => 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_streaminfo(
    min_block_size: u16,
    max_block_size: u16,
    min_frame_size: u32,
    max_frame_size: u32,
    sample_rate_hz: u32,
    channels: u8,
    bits_per_sample: u8,
    total_samples: u64,
    md5: &[u8; 16],
) -> [u8; STREAMINFO_PAYLOAD_LEN] {
    let mut out = [0u8; STREAMINFO_PAYLOAD_LEN];
    out[0..2].copy_from_slice(&min_block_size.to_be_bytes());
    out[2..4].copy_from_slice(&max_block_size.to_be_bytes());
    out[4..7].copy_from_slice(&min_frame_size.to_be_bytes()[1..4]);
    out[7..10].copy_from_slice(&max_frame_size.to_be_bytes()[1..4]);

    let packed: u64 = (u64::from(sample_rate_hz & 0x000F_FFFF) << 44)
        | (u64::from((channels - 1) & 0x07) << 41)
        | (u64::from((bits_per_sample - 1) & 0x1F) << 36)
        | (total_samples & 0x000F_FFFF_FFFF);
    out[10..18].copy_from_slice(&packed.to_be_bytes());
    out[18..34].copy_from_slice(md5);
    out
}

fn encode_vorbis_comment_payload(tags: &TrackTags) -> Result<Vec<u8>, AudioDspError> {
    let fields = tags.to_vorbis_fields();
    let vendor_bytes = VORBIS_VENDOR.as_bytes();
    let mut payload = Vec::with_capacity(8 + vendor_bytes.len() + fields.len() * 24);
    payload.extend_from_slice(&(vendor_bytes.len() as u32).to_le_bytes());
    payload.extend_from_slice(vendor_bytes);
    let count = u32::try_from(fields.len())
        .map_err(|_| AudioDspError::FlacEncode("too many Vorbis Comment fields".to_owned()))?;
    payload.extend_from_slice(&count.to_le_bytes());

    for (key, value) in &fields {
        let entry = format!("{key}={value}");
        let entry_len = u32::try_from(entry.len()).map_err(|_| {
            AudioDspError::FlacEncode("Vorbis Comment field exceeds 32-bit length".to_owned())
        })?;
        payload.extend_from_slice(&entry_len.to_le_bytes());
        payload.extend_from_slice(entry.as_bytes());
    }

    if payload.len() > MAX_METADATA_BLOCK_LEN {
        return Err(AudioDspError::FlacEncode(
            "VORBIS_COMMENT metadata block exceeds 16 MiB FLAC limit".to_owned(),
        ));
    }
    Ok(payload)
}

fn write_metadata_block<W: Write>(
    dst: &mut HashingWriter<W>,
    is_last: bool,
    block_type: u8,
    payload: &[u8],
) -> Result<(), AudioDspError> {
    if payload.len() > MAX_METADATA_BLOCK_LEN {
        return Err(AudioDspError::FlacEncode(
            "FLAC metadata block exceeds 24-bit size limit".to_owned(),
        ));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    let header = [
        (block_type & 0x7F) | if is_last { 0x80 } else { 0x00 },
        len_be[1],
        len_be[2],
        len_be[3],
    ];
    dst.write_bytes(&header)?;
    dst.write_bytes(payload)?;
    Ok(())
}

/// Encodes an in-memory interleaved little-endian PCM buffer into a complete tagged FLAC stream.
pub fn encode_pcm_le_to_flac(
    format: PcmFormat,
    pcm_le: &[u8],
    tags: &TrackTags,
) -> Result<(Vec<u8>, AudioTrackMetrics), AudioDspError> {
    let mut writer = FlacWriter::new(Cursor::new(Vec::new()), format, tags.clone())?;
    writer.write_pcm_le(pcm_le)?;
    let (cursor, metrics) = writer.finish()?;
    Ok((cursor.into_inner(), metrics))
}

/// Injects (or replaces) a standards-compliant `VORBIS_COMMENT` metadata block right after
/// `STREAMINFO` in an existing FLAC stream, updating all `0x80` last-metadata-block flags.
pub fn inject_vorbis_comment(
    flac_bytes: &[u8],
    tags: &TrackTags,
) -> Result<Vec<u8>, AudioDspError> {
    if flac_bytes.len() < 4 + 4 + STREAMINFO_PAYLOAD_LEN || &flac_bytes[0..4] != b"fLaC" {
        return Err(AudioDspError::FlacEncode(
            "input is not a valid FLAC stream (missing fLaC magic or STREAMINFO)".to_owned(),
        ));
    }

    let mut blocks: Vec<(u8, &[u8])> = Vec::new();
    let mut pos = 4usize;
    let mut saw_last = false;

    while !saw_last {
        if pos + 4 > flac_bytes.len() {
            return Err(AudioDspError::FlacEncode(
                "truncated FLAC metadata block header".to_owned(),
            ));
        }
        let head = flac_bytes[pos];
        let is_last = (head & 0x80) != 0;
        let block_type = head & 0x7F;
        if block_type == 127 {
            return Err(AudioDspError::FlacEncode(
                "invalid FLAC metadata block type 127".to_owned(),
            ));
        }
        let block_len = (usize::from(flac_bytes[pos + 1]) << 16)
            | (usize::from(flac_bytes[pos + 2]) << 8)
            | usize::from(flac_bytes[pos + 3]);
        pos += 4;
        if pos + block_len > flac_bytes.len() {
            return Err(AudioDspError::FlacEncode(
                "truncated FLAC metadata block payload".to_owned(),
            ));
        }
        let payload = &flac_bytes[pos..pos + block_len];
        pos += block_len;

        if blocks.is_empty()
            && (block_type != BLOCK_TYPE_STREAMINFO || block_len != STREAMINFO_PAYLOAD_LEN)
        {
            return Err(AudioDspError::FlacEncode(
                "first FLAC metadata block must be 34-byte STREAMINFO".to_owned(),
            ));
        }
        blocks.push((block_type, payload));
        saw_last = is_last;
    }

    let frames = &flac_bytes[pos..];
    let vorbis_payload = encode_vorbis_comment_payload(tags)?;

    // Keep STREAMINFO first, place our VORBIS_COMMENT immediately after STREAMINFO,
    // and preserve all other non-VORBIS_COMMENT metadata blocks in order.
    let mut rebuilt: Vec<(u8, &[u8])> = Vec::with_capacity(blocks.len() + 1);
    rebuilt.push(blocks[0]);
    rebuilt.push((BLOCK_TYPE_VORBIS_COMMENT, &vorbis_payload));
    for &(block_type, payload) in &blocks[1..] {
        if block_type != BLOCK_TYPE_VORBIS_COMMENT {
            rebuilt.push((block_type, payload));
        }
    }

    let mut out = Vec::with_capacity(flac_bytes.len() + vorbis_payload.len() + 4);
    out.extend_from_slice(b"fLaC");
    let last_idx = rebuilt.len() - 1;
    for (idx, &(block_type, payload)) in rebuilt.iter().enumerate() {
        let len_be = (payload.len() as u32).to_be_bytes();
        let flag = if idx == last_idx { 0x80 } else { 0x00 };
        out.push((block_type & 0x7F) | flag);
        out.extend_from_slice(&len_be[1..4]);
        out.extend_from_slice(payload);
    }
    out.extend_from_slice(frames);
    Ok(out)
}
