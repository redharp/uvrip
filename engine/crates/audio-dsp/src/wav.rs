//! Streaming RIFF/WAVE writer supporting standard PCM and `WAVEFORMATEXTENSIBLE`.

use std::io::{Seek, Write};

use crate::loudness::{Dr14Meter, LoudnessMeter};
use crate::spool::{ByteSpool, HashingWriter};
use crate::{AudioDspError, AudioTrackMetrics, PcmFormat, TrackTags};

/// Standard PCM format tag (`WAVE_FORMAT_PCM`).
const WAVE_FORMAT_PCM: u16 = 0x0001;
/// Extensible format tag (`WAVE_FORMAT_EXTENSIBLE`).
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

/// Microsoft `KSDATAFORMAT_SUBTYPE_PCM` GUID (`{00000001-0000-0010-8000-00aa00389b71}`).
const KSDATAFORMAT_SUBTYPE_PCM: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// Streaming RIFF/WAVE writer with inline TT-DR (DR14), EBU R128 loudness, and exact SHA-256.
pub struct WavWriter<W: Write + Seek> {
    writer: W,
    format: PcmFormat,
    tags: TrackTags,
    spool: ByteSpool,
    dr14: Dr14Meter,
    loudness: LoudnessMeter,
    sample_frames: u64,
}

impl<W: Write + Seek> WavWriter<W> {
    pub fn new(writer: W, format: PcmFormat, tags: TrackTags) -> Result<Self, AudioDspError> {
        format.validate()?;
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
            spool: ByteSpool::new(),
            dr14,
            loudness,
            sample_frames: 0,
        })
    }

    pub fn write_pcm_le(&mut self, pcm_le: &[u8]) -> Result<(), AudioDspError> {
        let frame_bytes = self.format.frame_bytes();
        if !pcm_le.len().is_multiple_of(frame_bytes) {
            return Err(AudioDspError::InvalidFormat(format!(
                "WAV PCM chunk length {} is not aligned to {frame_bytes}-byte frame",
                pcm_le.len()
            )));
        }
        if pcm_le.is_empty() {
            return Ok(());
        }

        let projected = self.spool.len().saturating_add(pcm_le.len() as u64);
        if projected > u64::from(u32::MAX) {
            return Err(AudioDspError::InvalidFormat(
                "WAV data chunk exceeds 4 GiB RIFF size limit".to_owned(),
            ));
        }

        self.dr14.feed_pcm_le(self.format.bits_per_sample, pcm_le)?;
        self.loudness
            .feed_pcm_le(self.format.bits_per_sample, pcm_le)?;
        self.spool.append(pcm_le)?;
        self.sample_frames += (pcm_le.len() / frame_bytes) as u64;
        Ok(())
    }

    pub fn finish(self) -> Result<(W, AudioTrackMetrics), AudioDspError> {
        if self.sample_frames == 0 {
            return Err(AudioDspError::EmptyStream);
        }

        let data_bytes = self.spool.len();
        let data_size_u32 = u32::try_from(data_bytes).map_err(|_| {
            AudioDspError::InvalidFormat("WAV data chunk exceeds 4 GiB RIFF limit".to_owned())
        })?;
        let data_pad = u64::from(!data_bytes.is_multiple_of(2));

        let fmt_chunk = build_fmt_chunk(self.format);
        let list_chunk = build_list_info_chunk(&self.tags);

        let riff_payload_u64 = 4u64
            .saturating_add(fmt_chunk.len() as u64)
            .saturating_add(8)
            .saturating_add(data_bytes)
            .saturating_add(data_pad)
            .saturating_add(list_chunk.len() as u64);
        let riff_size_u32 = u32::try_from(riff_payload_u64).map_err(|_| {
            AudioDspError::InvalidFormat("WAV file exceeds 4 GiB RIFF size limit".to_owned())
        })?;

        let mut header = Vec::with_capacity(12 + fmt_chunk.len() + 8);
        header.extend_from_slice(b"RIFF");
        header.extend_from_slice(&riff_size_u32.to_le_bytes());
        header.extend_from_slice(b"WAVE");
        header.extend_from_slice(&fmt_chunk);
        header.extend_from_slice(b"data");
        header.extend_from_slice(&data_size_u32.to_le_bytes());

        let mut hw = HashingWriter::new(self.writer);
        hw.write_bytes(&header)?;
        self.spool.stream_to(&mut hw)?;
        if data_pad == 1 {
            hw.write_bytes(&[0u8])?;
        }
        if !list_chunk.is_empty() {
            hw.write_bytes(&list_chunk)?;
        }
        let (writer, bytes_written, sha256) = hw.finish()?;

        let duration_ns = ((u128::from(self.sample_frames) * 1_000_000_000u128)
            / u128::from(self.format.sample_rate_hz)) as u64;
        let dr14 = self.dr14.finish();
        let loudness = Some(self.loudness.finish()?);

        Ok((
            writer,
            AudioTrackMetrics {
                duration_ns,
                sample_frames: self.sample_frames,
                bytes_written,
                sha256,
                pcm_md5: None,
                dr14,
                loudness,
            },
        ))
    }
}

fn build_fmt_chunk(format: PcmFormat) -> Vec<u8> {
    let use_extensible =
        format.bits_per_sample > 16 || format.channels > 2 || format.channel_mask.is_some();
    let container_bits = (format.bytes_per_sample() * 8) as u16;
    let block_align = format.frame_bytes() as u16;
    let byte_rate = format.sample_rate_hz * u32::from(block_align);

    let mut chunk = Vec::with_capacity(if use_extensible { 48 } else { 24 });
    chunk.extend_from_slice(b"fmt ");
    if use_extensible {
        chunk.extend_from_slice(&40u32.to_le_bytes());
        chunk.extend_from_slice(&WAVE_FORMAT_EXTENSIBLE.to_le_bytes());
    } else {
        chunk.extend_from_slice(&16u32.to_le_bytes());
        chunk.extend_from_slice(&WAVE_FORMAT_PCM.to_le_bytes());
    }
    chunk.extend_from_slice(&u16::from(format.channels).to_le_bytes());
    chunk.extend_from_slice(&format.sample_rate_hz.to_le_bytes());
    chunk.extend_from_slice(&byte_rate.to_le_bytes());
    chunk.extend_from_slice(&block_align.to_le_bytes());
    chunk.extend_from_slice(&container_bits.to_le_bytes());

    if use_extensible {
        chunk.extend_from_slice(&22u16.to_le_bytes()); // cbSize
        chunk.extend_from_slice(&u16::from(format.bits_per_sample).to_le_bytes()); // wValidBitsPerSample
        chunk.extend_from_slice(&format.resolved_channel_mask().to_le_bytes()); // dwChannelMask
        chunk.extend_from_slice(&KSDATAFORMAT_SUBTYPE_PCM);
    }

    chunk
}

fn push_info_subchunk(buf: &mut Vec<u8>, fourcc: [u8; 4], value: &str) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return;
    }
    let payload_len = trimmed.len() + 1; // ZSTR includes trailing NUL
    let Ok(size_u32) = u32::try_from(payload_len) else {
        return;
    };
    buf.extend_from_slice(&fourcc);
    buf.extend_from_slice(&size_u32.to_le_bytes());
    buf.extend_from_slice(trimmed.as_bytes());
    buf.push(0);
    if !payload_len.is_multiple_of(2) {
        buf.push(0);
    }
}

fn build_list_info_chunk(tags: &TrackTags) -> Vec<u8> {
    let mut subchunks = Vec::new();
    if let Some(title) = tags.title.as_deref() {
        push_info_subchunk(&mut subchunks, *b"INAM", title);
    }
    if let Some(album) = tags.album.as_deref() {
        push_info_subchunk(&mut subchunks, *b"IPRD", album);
    }
    if let Some(artist) = tags.artist.as_deref().or(tags.album_artist.as_deref()) {
        push_info_subchunk(&mut subchunks, *b"IART", artist);
    }
    if let Some(track) = tags.track_number {
        let track_str = track.to_string();
        push_info_subchunk(&mut subchunks, *b"ITRK", &track_str);
    }
    if let Some(date) = tags.date.as_deref() {
        push_info_subchunk(&mut subchunks, *b"ICRD", date);
    }
    if let Some(comment) = tags.comment.as_deref() {
        push_info_subchunk(&mut subchunks, *b"ICMT", comment);
    }

    if subchunks.is_empty() {
        return Vec::new();
    }

    let list_payload_len = (4 + subchunks.len()) as u32;
    let mut out = Vec::with_capacity(12 + subchunks.len());
    out.extend_from_slice(b"LIST");
    out.extend_from_slice(&list_payload_len.to_le_bytes());
    out.extend_from_slice(b"INFO");
    out.extend_from_slice(&subchunks);
    out
}
