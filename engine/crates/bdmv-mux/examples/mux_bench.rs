//! File-backed, synthetic workload driven by bench/mux.py.
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

use uvrip_bdmv_mux::mpls::CONNECTION_NON_SEAMLESS;
use uvrip_bdmv_mux::pipeline::{
    mux_bdmv_playlist, DirBdmvSource, MuxPipelineOptions, CODING_HEVC, CODING_LPCM,
};
use uvrip_mkv_verify::verify_mkv_file;
use uvrip_testgen::bdmv::{
    build_pes_packet, encode_mpls, push_bdav_ts_packets, MplsSpec, PlayItemSpec, StnStream,
};
use uvrip_testgen::mkv_fixtures::build_hvcc_config;

const FRAMES: u32 = 768;
const VIDEO: u16 = 0x1011;
const AUDIO: u16 = 0x1100;

fn generate() -> std::io::Result<()> {
    let playlist = encode_mpls(&MplsSpec {
        play_items: vec![PlayItemSpec {
            clip_name: "00001".into(),
            connection_condition: CONNECTION_NON_SEAMLESS,
            in_time: 0,
            out_time: FRAMES * 45_000 / 24,
            video_streams: vec![StnStream {
                pid: VIDEO,
                coding_type: CODING_HEVC,
                lang: *b"und",
            }],
            audio_streams: vec![StnStream {
                pid: AUDIO,
                coding_type: CODING_LPCM,
                lang: *b"eng",
            }],
            pg_streams: vec![],
        }],
        sub_paths: vec![],
    });
    fs::create_dir("PLAYLIST")?;
    fs::create_dir("STREAM")?;
    fs::write("PLAYLIST/00001.mpls", playlist)?;
    let mut out = File::create_new("STREAM/00001.m2ts")?;
    let mut packets = Vec::new();
    let (mut vcc, mut acc, mut arrival) = (0, 0, 0);
    // 2,000 samples per channel per video frame at 48 kHz, 5.1, 16 bit.
    let mut audio = vec![0x5d, 0xc0, 0x91, 0x40];
    audio.extend((0..12_000_u16).flat_map(u16::to_be_bytes));
    let mut raw = Vec::new();
    let mut seed = 42_u32;
    for _ in 0..(256 * 1024) {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        raw.push((seed >> 24) as u8);
    }
    let mut video = vec![0, 0, 0, 1, 0x26, 1];
    video.extend(uvrip_testgen::mkv_fixtures::escape_hevc_ebsp(&raw));
    for frame in 0..FRAMES {
        packets.clear();
        let pts = u64::from(frame) * 3750;
        video[4] = if frame % 24 == 0 { 0x26 } else { 0x02 };
        video[6] = (frame % 255 + 1) as u8;
        push_bdav_ts_packets(
            &mut packets,
            VIDEO,
            &mut vcc,
            &mut arrival,
            &build_pes_packet(0xe0, pts, &video),
        );
        push_bdav_ts_packets(
            &mut packets,
            AUDIO,
            &mut acc,
            &mut arrival,
            &build_pes_packet(0xbd, pts, &audio),
        );
        out.write_all(&packets)?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some("generate") {
        generate()?;
        return Ok(());
    }
    let source = DirBdmvSource::new(Path::new("."));
    let options = MuxPipelineOptions {
        video_hvcc: build_hvcc_config(),
        ..MuxPipelineOptions::default()
    };
    let path = Path::new("result.mkv");
    let start = Instant::now();
    let writer = BufWriter::new(File::create_new(path)?);
    let mut summary = mux_bdmv_playlist(&source, "00001", writer, &options)?;
    summary.finish.writer.flush()?;
    drop(summary.finish.writer);
    let mux = start.elapsed();
    let report = verify_mkv_file(path)?;
    let total = start.elapsed();
    assert!(report.passed, "{:?}", report.issues);
    assert_eq!(report.tracks.len(), 2);
    for track in &report.tracks {
        assert_eq!(track.block_count, u64::from(FRAMES));
    }
    println!("{} {}", mux.as_nanos(), total.as_nanos());
    Ok(())
}
