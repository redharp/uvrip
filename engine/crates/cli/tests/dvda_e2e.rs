//! End-to-end CLI tests for DVD-Audio (`AUDIO_TS` directory, UDF 1.02 `.iso` image,
//! hybrid DVD-A/DVD-V layout, unencrypted LPCM, BYO-key CPPM-encrypted MLP, `.flac`,
//! `.wav`, `.mka`, `dr.txt`, and `ffmpeg -v error` verification).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use uvrip_cli::local_backend::LocalBdmvBackend;
use uvrip_cli::protocol::CancelToken;
use uvrip_cli::run_cli;
use uvrip_dvda::aob::{pack_stream_into_aob_sectors, SUBSTREAM_DVDA_MLP};
use uvrip_dvda::cppm::{build_synthetic_mkb, C2Cipher, CppmDecryptor, DeviceKeyRecord};
use uvrip_dvda::ifo::{
    build_ats_ifo, build_audio_ts_ifo, AmgTitleEntry, AtsProgramChain, AtsTrack,
    AudioStreamAttributes, DvdaCoding, DVD_SECTOR_BYTES,
};
use uvrip_dvda::lpcm::{pack_dvda_lpcm_samples, DvdaLpcmHeader};
use uvrip_dvda::mlp::encode_uncompressed_mlp_stream;
use uvrip_udf::{
    descriptor_tag_checksum, udf_crc16, AVDP_PRIMARY_LBA, FID_CHAR_DIRECTORY, FID_CHAR_PARENT,
    ICB_FT_DIRECTORY, ICB_FT_FILE, SECTOR_SIZE, TAG_AVDP, TAG_FE, TAG_FID, TAG_FSD, TAG_LVD,
    TAG_PD, TAG_PVD, TAG_TD,
};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("uvrip_dvda_cli_e2e_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Deterministic non-secret test S-box (bijective affine map, NOT any proprietary 4C table).
fn test_c2_sbox() -> [u8; 256] {
    let mut table = [0u8; 256];
    for (idx, slot) in table.iter_mut().enumerate() {
        *slot = ((idx.wrapping_mul(173).wrapping_add(91)) & 0xFF) as u8;
    }
    table
}

fn write_tag(buf: &mut [u8], tag_id: u16, tag_location: u32, crc_len: u16) {
    buf[0..2].copy_from_slice(&tag_id.to_le_bytes());
    buf[2..4].copy_from_slice(&2u16.to_le_bytes());
    buf[5] = 0;
    buf[6..8].copy_from_slice(&1u16.to_le_bytes());
    buf[10..12].copy_from_slice(&crc_len.to_le_bytes());
    buf[12..16].copy_from_slice(&tag_location.to_le_bytes());
    let crc = udf_crc16(&buf[16..16 + usize::from(crc_len)]);
    buf[8..10].copy_from_slice(&crc.to_le_bytes());
    let mut hdr = [0u8; 16];
    hdr.copy_from_slice(&buf[0..16]);
    buf[4] = descriptor_tag_checksum(&hdr);
}

fn write_dstring(dst: &mut [u8], text: &str) {
    dst.fill(0);
    if text.is_empty() {
        return;
    }
    let max_chars = dst.len().saturating_sub(2);
    let bytes = &text.as_bytes()[..text.len().min(max_chars)];
    dst[0] = 8;
    dst[1..=bytes.len()].copy_from_slice(bytes);
    dst[dst.len() - 1] = (1 + bytes.len()) as u8;
}

fn encode_fid(name: &str, characteristics: u8, icb_block: u32, tag_location: u32) -> Vec<u8> {
    let mut name_bytes = Vec::new();
    if !name.is_empty() {
        name_bytes.push(8u8);
        name_bytes.extend_from_slice(name.as_bytes());
    }
    let raw_len = 38 + name_bytes.len();
    let pad = (4 - (raw_len % 4)) % 4;
    let mut buf = vec![0u8; raw_len + pad];
    buf[16..18].copy_from_slice(&1u16.to_le_bytes());
    buf[18] = characteristics;
    buf[19] = name_bytes.len() as u8;
    buf[20..24].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
    buf[24..28].copy_from_slice(&icb_block.to_le_bytes());
    buf[28..30].copy_from_slice(&0u16.to_le_bytes());
    buf[36..38].copy_from_slice(&0u16.to_le_bytes());
    buf[38..38 + name_bytes.len()].copy_from_slice(&name_bytes);
    let crc_len = (buf.len() - 16) as u16;
    write_tag(&mut buf, TAG_FID, tag_location, crc_len);
    buf
}

fn encode_fe_short_ad(
    tag_location: u32,
    file_type: u8,
    info_len: u64,
    extent_len: u32,
    extent_block: u32,
    unique_id: u64,
) -> [u8; SECTOR_SIZE] {
    let mut sec = [0u8; SECTOR_SIZE];
    sec[27] = file_type;
    sec[34..36].copy_from_slice(&0u16.to_le_bytes());
    sec[56..64].copy_from_slice(&info_len.to_le_bytes());
    sec[144..152].copy_from_slice(&unique_id.to_le_bytes());
    let l_ad = if extent_len > 0 { 8u32 } else { 0u32 };
    sec[172..176].copy_from_slice(&l_ad.to_le_bytes());
    if extent_len > 0 {
        sec[176..180].copy_from_slice(&extent_len.to_le_bytes());
        sec[180..184].copy_from_slice(&extent_block.to_le_bytes());
    }
    write_tag(
        &mut sec,
        TAG_FE,
        tag_location,
        (176 + l_ad as usize - 16) as u16,
    );
    sec
}

/// Builds a pure UDF 1.02 ISO image containing BOTH `AUDIO_TS/` and `VIDEO_TS/` (hybrid disc)
/// to verify `AUDIO_TS` lossless groups are prioritized cleanly over `VIDEO_TS`.
#[allow(clippy::too_many_lines)]
fn build_hybrid_udf102_dvda_iso(
    volume_label: &str,
    audio_ts_files: &BTreeMap<String, Vec<u8>>,
) -> Vec<u8> {
    const PART_START: u32 = 260;
    // Partition blocks:
    //   0: FSD
    //   1: Root dir FE
    //   2: Root dir FID stream (parent + AUDIO_TS + VIDEO_TS)
    //   3: AUDIO_TS dir FE
    //   4: AUDIO_TS dir FID stream
    //   5: VIDEO_TS dir FE
    //   6: VIDEO_TS dir FID stream (parent only — simulates hybrid disc)
    //   7..: AUDIO_TS file FEs + data sectors
    let mut next_block = 7u32;
    let mut part_blocks: Vec<[u8; SECTOR_SIZE]> = vec![[0u8; SECTOR_SIZE]; 7];
    let mut audio_fids = encode_fid("", FID_CHAR_DIRECTORY | FID_CHAR_PARENT, 1, 4);

    for (idx, (name, data)) in audio_ts_files.iter().enumerate() {
        let fe_block = next_block;
        next_block += 1;
        part_blocks.push([0u8; SECTOR_SIZE]);

        let data_block = next_block;
        let data_sectors = data.len().div_ceil(SECTOR_SIZE);
        for s in 0..data_sectors {
            let mut sec = [0u8; SECTOR_SIZE];
            let start = s * SECTOR_SIZE;
            let end = (start + SECTOR_SIZE).min(data.len());
            sec[..end - start].copy_from_slice(&data[start..end]);
            part_blocks.push(sec);
            next_block += 1;
        }

        part_blocks[fe_block as usize] = encode_fe_short_ad(
            fe_block,
            ICB_FT_FILE,
            data.len() as u64,
            data.len() as u32,
            data_block,
            (32 + idx) as u64,
        );
        audio_fids.extend_from_slice(&encode_fid(name, 0, fe_block, 4));
    }

    assert!(audio_fids.len() <= SECTOR_SIZE);
    part_blocks[4][..audio_fids.len()].copy_from_slice(&audio_fids);
    part_blocks[3] = encode_fe_short_ad(
        3,
        ICB_FT_DIRECTORY,
        audio_fids.len() as u64,
        audio_fids.len() as u32,
        4,
        2,
    );

    let video_fids = encode_fid("", FID_CHAR_DIRECTORY | FID_CHAR_PARENT, 1, 6);
    part_blocks[6][..video_fids.len()].copy_from_slice(&video_fids);
    part_blocks[5] = encode_fe_short_ad(
        5,
        ICB_FT_DIRECTORY,
        video_fids.len() as u64,
        video_fids.len() as u32,
        6,
        3,
    );

    let mut root_fids = encode_fid("", FID_CHAR_DIRECTORY | FID_CHAR_PARENT, 1, 2);
    root_fids.extend_from_slice(&encode_fid("AUDIO_TS", FID_CHAR_DIRECTORY, 3, 2));
    root_fids.extend_from_slice(&encode_fid("VIDEO_TS", FID_CHAR_DIRECTORY, 5, 2));
    part_blocks[2][..root_fids.len()].copy_from_slice(&root_fids);
    part_blocks[1] = encode_fe_short_ad(
        1,
        ICB_FT_DIRECTORY,
        root_fids.len() as u64,
        root_fids.len() as u32,
        2,
        1,
    );

    let mut fsd = [0u8; SECTOR_SIZE];
    fsd[400..404].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
    fsd[404..408].copy_from_slice(&1u32.to_le_bytes());
    fsd[408..410].copy_from_slice(&0u16.to_le_bytes());
    write_tag(&mut fsd, TAG_FSD, 0, 512 - 16);
    part_blocks[0] = fsd;

    let part_len = part_blocks.len() as u32;
    let total_sectors = (PART_START + part_len + 4) as usize;
    let mut img = vec![0u8; total_sectors * SECTOR_SIZE];

    let put_sector = |img: &mut [u8], lba: u32, sec: &[u8; SECTOR_SIZE]| {
        let off = lba as usize * SECTOR_SIZE;
        img[off..off + SECTOR_SIZE].copy_from_slice(sec);
    };

    let mut pvd = [0u8; SECTOR_SIZE];
    write_dstring(&mut pvd[24..56], volume_label);
    write_tag(&mut pvd, TAG_PVD, 32, 512 - 16);
    put_sector(&mut img, 32, &pvd);

    let mut pd = [0u8; SECTOR_SIZE];
    pd[22..24].copy_from_slice(&0u16.to_le_bytes());
    pd[188..192].copy_from_slice(&PART_START.to_le_bytes());
    pd[192..196].copy_from_slice(&part_len.to_le_bytes());
    write_tag(&mut pd, TAG_PD, 33, 512 - 16);
    put_sector(&mut img, 33, &pd);

    let mut lvd = [0u8; SECTOR_SIZE];
    write_dstring(&mut lvd[84..212], volume_label);
    lvd[212..216].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
    lvd[248..252].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
    lvd[252..256].copy_from_slice(&0u32.to_le_bytes());
    lvd[256..258].copy_from_slice(&0u16.to_le_bytes());
    lvd[264..268].copy_from_slice(&6u32.to_le_bytes());
    lvd[268..272].copy_from_slice(&1u32.to_le_bytes());
    lvd[440] = 1;
    lvd[441] = 6;
    lvd[442..444].copy_from_slice(&1u16.to_le_bytes());
    lvd[444..446].copy_from_slice(&0u16.to_le_bytes());
    write_tag(&mut lvd, TAG_LVD, 34, 446 - 16);
    put_sector(&mut img, 34, &lvd);

    let mut td = [0u8; SECTOR_SIZE];
    write_tag(&mut td, TAG_TD, 35, 512 - 16);
    put_sector(&mut img, 35, &td);

    let mut avdp = [0u8; SECTOR_SIZE];
    avdp[16..20].copy_from_slice(&(4 * SECTOR_SIZE as u32).to_le_bytes());
    avdp[20..24].copy_from_slice(&32u32.to_le_bytes());
    avdp[24..28].copy_from_slice(&(4 * SECTOR_SIZE as u32).to_le_bytes());
    avdp[28..32].copy_from_slice(&32u32.to_le_bytes());
    write_tag(&mut avdp, TAG_AVDP, AVDP_PRIMARY_LBA as u32, 512 - 16);
    put_sector(&mut img, AVDP_PRIMARY_LBA as u32, &avdp);

    for (i, sec) in part_blocks.iter().enumerate() {
        put_sector(&mut img, PART_START + i as u32, sec);
    }
    img
}

fn invoke_cli(args: &[&str]) -> (i32, Vec<Value>, String) {
    let backend = LocalBdmvBackend::default();
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_cli(
        &owned,
        &backend,
        &mut stdout,
        &mut stderr,
        &CancelToken::new(),
    );
    let out_str = String::from_utf8(stdout).unwrap();
    let frames: Vec<Value> = out_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (code, frames, String::from_utf8_lossy(&stderr).into_owned())
}

fn verify_with_ffmpeg(path: &Path) {
    let Ok(probe) = Command::new("ffmpeg").arg("-version").output() else {
        return;
    };
    if !probe.status.success() {
        return;
    }
    let out = Command::new("ffmpeg")
        .args(["-hide_banner", "-v", "error", "-i"])
        .arg(path)
        .args(["-f", "null", "-"])
        .output()
        .expect("run ffmpeg verify");
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "ffmpeg rejected {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn end_to_end_udf102_dvda_iso_scan_and_rip_lpcm_and_cppm_mlp_with_ffmpeg_validation() {
    let work = temp_dir("udf102_hybrid");

    // Group 1: 2 tracks of unencrypted 24-bit/96 kHz stereo LPCM (0.15s per track -> non-trivial DR/R128)
    let lpcm_hdr = DvdaLpcmHeader {
        continuity_counter: 0,
        first_access_unit_pointer: 4,
        emphasis_flags: 0,
        group1_bits: 24,
        group2_bits: None,
        group1_sample_rate_hz: 96_000,
        group2_sample_rate_hz: None,
        channel_assignment: 1,
        dynamic_range_control: 0x80,
    };
    let frames_per_track = 14_400usize; // 0.15 s @ 96 kHz
    let make_tone = |freq: f64| -> Vec<Vec<i32>> {
        (0..frames_per_track)
            .map(|i| {
                let t = (i as f64) / 96_000.0;
                let l = ((2.0 * std::f64::consts::PI * freq * t).sin() * 3_200_000.0) as i32;
                let r =
                    ((2.0 * std::f64::consts::PI * (freq * 1.25) * t).cos() * 2_800_000.0) as i32;
                vec![l, r]
            })
            .collect()
    };
    let aob1_t1 = pack_stream_into_aob_sectors(
        &lpcm_hdr.to_private_header_bytes().unwrap(),
        &pack_dvda_lpcm_samples(lpcm_hdr, &make_tone(440.0), &[]).unwrap(),
        585,
    )
    .unwrap();
    let aob1_t2 = pack_stream_into_aob_sectors(
        &lpcm_hdr.to_private_header_bytes().unwrap(),
        &pack_dvda_lpcm_samples(lpcm_hdr, &make_tone(660.0), &[]).unwrap(),
        585 + 13_500,
    )
    .unwrap();
    let t1_secs = (aob1_t1.len() / DVD_SECTOR_BYTES) as u32;
    let t2_secs = (aob1_t2.len() / DVD_SECTOR_BYTES) as u32;
    let mut aob1 = aob1_t1;
    aob1.extend_from_slice(&aob1_t2);

    // Group 2: synthetic-key CPPM-encrypted 16-bit/48 kHz stereo MLP (1600 frames = 40 AUs)
    let mlp_frames = 1_600usize;
    let mut mlp_pcm = Vec::with_capacity(mlp_frames * 2);
    for i in 0..mlp_frames {
        let t = (i as f64) / 48_000.0;
        mlp_pcm.push(((2.0 * std::f64::consts::PI * 523.25 * t).sin() * 14_000.0) as i32);
        mlp_pcm.push(((2.0 * std::f64::consts::PI * 783.99 * t).cos() * 12_000.0) as i32);
    }
    let mlp_stream = encode_uncompressed_mlp_stream(48_000, 16, 1, &mlp_pcm).unwrap();
    let mlp_priv = [SUBSTREAM_DVDA_MLP, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    let mut aob2 = pack_stream_into_aob_sectors(&mlp_priv, &mlp_stream, 585).unwrap();
    let aob2_secs = (aob2.len() / DVD_SECTOR_BYTES) as u32;

    // Synthetic CPPM keys (zero real 4C keys or S-boxes!)
    let sbox = test_c2_sbox();
    let cipher = C2Cipher::with_sbox(sbox);
    let dk = DeviceKeyRecord {
        col: 5,
        row: 19,
        key: [0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97],
    };
    let media_key = [0x27, 0x18, 0x28, 0x18, 0x28, 0x45, 0x90];
    let album_id = [0xDE, 0xAD, 0xC0, 0xDE, 0x12, 0x34, 0x56, 0x78];
    let mkb = build_synthetic_mkb(&cipher, media_key, &[dk]);
    let enc = CppmDecryptor::from_media_key_and_album_id(cipher, media_key, album_id);
    for sec in aob2.as_chunks_mut::<DVD_SECTOR_BYTES>().0 {
        enc.encrypt_aob_sector(sec).unwrap();
    }

    let amg = build_audio_ts_ifo(
        2,
        &[
            AmgTitleEntry {
                title_type: 0x80,
                track_count: 2,
                visible_track_count: 2,
                total_pts: 27_000,
                group_number: 1,
                title_in_group: 1,
                ats_number: 1,
                ats_sector_pointer: 10,
            },
            AmgTitleEntry {
                title_type: 0x80,
                track_count: 1,
                visible_track_count: 1,
                total_pts: 3_000,
                group_number: 2,
                title_in_group: 1,
                ats_number: 2,
                ats_sector_pointer: 200,
            },
        ],
    );
    let ats1 = build_ats_ifo(
        &[AudioStreamAttributes {
            coding: DvdaCoding::Lpcm,
            group1_sample_rate_hz: 96_000,
            group1_bits_per_sample: 24,
            group2_sample_rate_hz: None,
            group2_bits_per_sample: None,
            channel_assignment: 1,
        }],
        &[AtsProgramChain {
            title_id: 1,
            total_pts: 27_000,
            tracks: vec![
                AtsTrack {
                    track_number: 1,
                    stream_attr_index: 0,
                    first_pts: 585,
                    pts_length: 13_500,
                    first_sector: 0,
                    last_sector: t1_secs - 1,
                },
                AtsTrack {
                    track_number: 2,
                    stream_attr_index: 0,
                    first_pts: 585 + 13_500,
                    pts_length: 13_500,
                    first_sector: t1_secs,
                    last_sector: t1_secs + t2_secs - 1,
                },
            ],
        }],
    )
    .unwrap();
    let ats2 = build_ats_ifo(
        &[AudioStreamAttributes {
            coding: DvdaCoding::Mlp,
            group1_sample_rate_hz: 48_000,
            group1_bits_per_sample: 16,
            group2_sample_rate_hz: None,
            group2_bits_per_sample: None,
            channel_assignment: 1,
        }],
        &[AtsProgramChain {
            title_id: 1,
            total_pts: 3_000,
            tracks: vec![AtsTrack {
                track_number: 1,
                stream_attr_index: 0,
                first_pts: 585,
                pts_length: 3_000,
                first_sector: 0,
                last_sector: aob2_secs - 1,
            }],
        }],
    )
    .unwrap();

    let mut files = BTreeMap::new();
    files.insert("AUDIO_TS.IFO".to_owned(), amg);
    files.insert("DVDAUDIO.MKB".to_owned(), mkb);
    files.insert("ATS_01_0.IFO".to_owned(), ats1);
    files.insert("ATS_01_1.AOB".to_owned(), aob1);
    files.insert("ATS_02_0.IFO".to_owned(), ats2);
    files.insert("ATS_02_1.AOB".to_owned(), aob2);

    let iso_bytes = build_hybrid_udf102_dvda_iso("HYBRID_DVDA_ALBUM", &files);
    let iso_path = work.join("hybrid_dvda.iso");
    fs::write(&iso_path, &iso_bytes).unwrap();
    let iso_str = iso_path.to_str().unwrap();

    // 1. Scan UDF 1.02 ISO -> verifies DiscType::Dvda, both groups, and AlbumInfo track durations.
    let (code, frames, stderr) = invoke_cli(&["scan", "--device", iso_str, "--json"]);
    assert_eq!(code, 0, "scan stderr: {stderr}");
    let result = frames.last().unwrap();
    assert_eq!(result["v"], 1);
    assert_eq!(result["type"], "result");
    assert_eq!(result["disc_type"], "dvda");
    assert_eq!(result["disc_name"], "HYBRID_DVDA_ALBUM");
    let titles = result["titles"].as_array().unwrap();
    assert_eq!(titles.len(), 2);
    assert_eq!(titles[0]["name"], "Group 1 — 2.0 24-bit/96 kHz LPCM");
    assert_eq!(titles[0]["chapters"], 2);
    assert_eq!(titles[1]["name"], "Group 2 — 2.0 16-bit/48 kHz MLP");
    assert_eq!(titles[1]["chapters"], 1);
    assert_eq!(
        result["album"]["chapters"]["0"].as_array().unwrap().len(),
        2
    );

    // 2. Rip Group 1 (unencrypted 2-track 24/96 LPCM) to FLAC (zero keys!) + verify with ffmpeg.
    let out_flac = work.join("out_flac");
    let (code, frames, stderr) = invoke_cli(&[
        "rip",
        "--device",
        iso_str,
        "--title",
        "0",
        "--output",
        out_flac.to_str().unwrap(),
        "--audio-format",
        "flac",
        "--album",
        "Test Hi-Res Album",
        "--artist",
        "Test Artist",
        "--json",
    ]);
    assert_eq!(code, 0, "rip flac stderr: {stderr}");
    let res = frames.last().unwrap();
    let outputs = res["outputs"].as_array().unwrap();
    assert_eq!(outputs.len(), 2);
    assert_eq!(outputs[0]["codec"], "FLAC");
    assert_eq!(outputs[0]["sha256"].as_str().unwrap().len(), 64);
    for entry in outputs {
        let p = PathBuf::from(entry["path"].as_str().unwrap());
        assert!(p.is_file());
        verify_with_ffmpeg(&p);
    }

    // 3. Rip Group 1 to WAV + verify with ffmpeg.
    let out_wav = work.join("out_wav");
    let (code, frames, stderr) = invoke_cli(&[
        "rip",
        "--device",
        iso_str,
        "--title",
        "0",
        "--output",
        out_wav.to_str().unwrap(),
        "--audio-format",
        "wav",
        "--json",
    ]);
    assert_eq!(code, 0, "rip wav stderr: {stderr}");
    let res = frames.last().unwrap();
    for entry in res["outputs"].as_array().unwrap() {
        let p = PathBuf::from(entry["path"].as_str().unwrap());
        assert!(p.is_file());
        verify_with_ffmpeg(&p);
    }

    // 4. Rip Group 2 (CPPM-encrypted MLP) WITHOUT --cppm-keys -> must fail cleanly!
    let out_fail = work.join("out_fail");
    let (code, frames, _) = invoke_cli(&[
        "rip",
        "--device",
        iso_str,
        "--title",
        "1",
        "--output",
        out_fail.to_str().unwrap(),
        "--audio-format",
        "flac",
        "--json",
    ]);
    assert_ne!(code, 0);
    assert_eq!(frames.last().unwrap()["code"], "cppm_keys_required");

    // 5a. Omitting SBOX= in --cppm-keys MUST fail explicitly (no silent fallback!).
    let no_sbox_path = work.join("cppm_keys_no_sbox.cfg");
    fs::write(
        &no_sbox_path,
        format!(
            "DEVICE_KEY = {}:{}:{}\nALBUM_ID = {}\n",
            dk.col,
            dk.row,
            hex::encode(dk.key),
            hex::encode(album_id)
        ),
    )
    .unwrap();
    let out_no_sbox = work.join("out_no_sbox");
    let (code, frames, _) = invoke_cli(&[
        "rip",
        "--device",
        iso_str,
        "--title",
        "1",
        "--output",
        out_no_sbox.to_str().unwrap(),
        "--audio-format",
        "flac",
        "--cppm-keys",
        no_sbox_path.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(code, 0);
    assert_eq!(frames.last().unwrap()["code"], "cppm_keys_invalid");
    assert!(
        frames.last().unwrap()["message"]
            .as_str()
            .unwrap()
            .contains("SBOX"),
        "{:?}",
        frames.last()
    );

    // 5b. Write BYO synthetic --cppm-keys file (including explicit SBOX=) and rip Group 2 to FLAC & A_MLP MKA!
    let keys_path = work.join("cppm_keys.cfg");
    fs::write(
        &keys_path,
        format!(
            "SBOX = {}\nDEVICE_KEY = {}:{}:{}\nALBUM_ID = {}\n",
            hex::encode(sbox),
            dk.col,
            dk.row,
            hex::encode(dk.key),
            hex::encode(album_id)
        ),
    )
    .unwrap();

    let out_mlp_flac = work.join("out_mlp_flac");
    let (code, frames, stderr) = invoke_cli(&[
        "rip",
        "--device",
        iso_str,
        "--title",
        "1",
        "--output",
        out_mlp_flac.to_str().unwrap(),
        "--audio-format",
        "flac",
        "--cppm-keys",
        keys_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "rip cppm mlp->flac stderr: {stderr}");
    let mlp_flac_path = PathBuf::from(
        frames.last().unwrap()["outputs"][0]["path"]
            .as_str()
            .unwrap(),
    );
    assert!(mlp_flac_path.is_file());
    verify_with_ffmpeg(&mlp_flac_path);

    let out_mlp_mka = work.join("out_mlp_mka");
    let (code, frames, stderr) = invoke_cli(&[
        "rip",
        "--device",
        iso_str,
        "--title",
        "1",
        "--output",
        out_mlp_mka.to_str().unwrap(),
        "--audio-format",
        "mka",
        "--cppm-keys",
        keys_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "rip cppm mlp->mka stderr: {stderr}");
    let res = frames.last().unwrap();
    assert_eq!(res["outputs"][0]["codec"], "MLP");
    let mka_path = PathBuf::from(res["outputs"][0]["path"].as_str().unwrap());
    assert!(mka_path.is_file());
    verify_with_ffmpeg(&mka_path);

    // 6. Compatibility check on UDF 1.02 ISO reports ready.
    let (code, frames, stderr) = invoke_cli(&["compatibility", "--device", iso_str, "--json"]);
    assert_eq!(code, 0, "compatibility stderr: {stderr}");
    assert_eq!(frames.last().unwrap()["status"], "ready");

    let _ = fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)]
fn local_audio_ts_dir_rip_produces_dr_txt_and_r128_metrics() {
    // Regression: verifies a >= 3s DVD-Audio track in a local AUDIO_TS directory produces
    // non-null DR14 score, EBU R128 loudness, dr.txt report, and ffmpeg-valid FLAC output.
    let work = temp_dir("dir_dr_report");
    let audio_ts = work.join("AUDIO_TS");
    fs::create_dir_all(&audio_ts).unwrap();

    let lpcm_hdr = DvdaLpcmHeader {
        continuity_counter: 0,
        first_access_unit_pointer: 4,
        emphasis_flags: 0,
        group1_bits: 16,
        group2_bits: None,
        group1_sample_rate_hz: 48_000,
        group2_sample_rate_hz: None,
        channel_assignment: 1,
        dynamic_range_control: 0x80,
    };
    // 3.1 seconds @ 48 kHz = 148_800 frames (> 3.0s TT-DR14 block window)
    let frames = 148_800usize;
    let g1: Vec<Vec<i32>> = (0..frames)
        .map(|i| {
            let t = (i as f64) / 48_000.0;
            // Amplitude envelope creates real dynamic range contrast.
            let env = if (i / 4800).is_multiple_of(2) {
                0.75
            } else {
                0.25
            };
            let l = ((2.0 * std::f64::consts::PI * 440.0 * t).sin() * 24_000.0 * env) as i32;
            let r = ((2.0 * std::f64::consts::PI * 660.0 * t).cos() * 20_000.0 * env) as i32;
            vec![l, r]
        })
        .collect();
    let aob = pack_stream_into_aob_sectors(
        &lpcm_hdr.to_private_header_bytes().unwrap(),
        &pack_dvda_lpcm_samples(lpcm_hdr, &g1, &[]).unwrap(),
        585,
    )
    .unwrap();
    let secs = (aob.len() / DVD_SECTOR_BYTES) as u32;

    let amg = build_audio_ts_ifo(
        1,
        &[AmgTitleEntry {
            title_type: 0x80,
            track_count: 1,
            visible_track_count: 1,
            total_pts: 279_000,
            group_number: 1,
            title_in_group: 1,
            ats_number: 1,
            ats_sector_pointer: 10,
        }],
    );
    let ats = build_ats_ifo(
        &[AudioStreamAttributes {
            coding: DvdaCoding::Lpcm,
            group1_sample_rate_hz: 48_000,
            group1_bits_per_sample: 16,
            group2_sample_rate_hz: None,
            group2_bits_per_sample: None,
            channel_assignment: 1,
        }],
        &[AtsProgramChain {
            title_id: 1,
            total_pts: 279_000,
            tracks: vec![AtsTrack {
                track_number: 1,
                stream_attr_index: 0,
                first_pts: 585,
                pts_length: 279_000,
                first_sector: 0,
                last_sector: secs - 1,
            }],
        }],
    )
    .unwrap();

    fs::write(audio_ts.join("AUDIO_TS.IFO"), &amg).unwrap();
    fs::write(audio_ts.join("ATS_01_0.IFO"), &ats).unwrap();
    fs::write(audio_ts.join("ATS_01_1.AOB"), &aob).unwrap();

    let out_dir = work.join("out");
    let (code, frames_json, stderr) = invoke_cli(&[
        "rip",
        "--device",
        work.to_str().unwrap(),
        "--title",
        "0",
        "--output",
        out_dir.to_str().unwrap(),
        "--audio-format",
        "flac",
        "--json",
    ]);
    assert_eq!(code, 0, "dir rip stderr: {stderr}");
    let res = frames_json.last().unwrap();
    assert!(res["album_dr"].as_u64().is_some());
    let dr_path = PathBuf::from(res["dr_report_path"].as_str().unwrap());
    assert!(dr_path.is_file());
    let dr_text = fs::read_to_string(&dr_path).unwrap();
    assert!(
        dr_text.contains("DR"),
        "dr.txt missing DR summary: {dr_text}"
    );

    let entry = &res["outputs"][0];
    assert!(entry["dr14"].as_u64().is_some());
    assert!(entry["loudness_lufs"].as_f64().is_some());
    assert!(entry["true_peak_dbtp"].as_f64().is_some());
    verify_with_ffmpeg(&PathBuf::from(entry["path"].as_str().unwrap()));

    let _ = fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)]
fn optical_scsi_dvda_transport_reads_media_id_and_mkb_for_cppm_decryption() {
    // Regression: verifies ScsiOpticalTransport + DvdaKeyTransport + UdfDvdaAdapter
    // fetch 64-bit Album ID via SCSI READ DISC STRUCTURE (0x06) and MKB via format (0x07),
    // decrypting a CPPM DVD-Audio disc over SCSI READ(12) with zero ALBUM_ID in the keyfile.
    use std::io;
    use uvrip_drive_init::scsi::{DataTransfer, ScsiRequest, ScsiResponse, ScsiTransport};
    use uvrip_dvda::{
        extract_dvda_group, CppmKeySet, DvdaExtractFormat, DvdaExtractOptions, UdfDvdaAdapter,
    };
    use uvrip_scsi::ScsiOpticalTransport;
    use uvrip_transport::{NoopIntegrityVerifier, ReadCommand, ReadProfile, RecoveringReader};
    use uvrip_udf::{TransportSectorReader, UdfDvdaSource};

    struct MockDvdaDrive {
        image: Vec<u8>,
        media_id: [u8; 8],
        mkb: Vec<u8>,
    }

    impl ScsiTransport for MockDvdaDrive {
        type Error = io::Error;

        fn execute(&mut self, request: ScsiRequest<'_>) -> io::Result<ScsiResponse> {
            let total_sectors = (self.image.len() / SECTOR_SIZE) as u32;
            let data = match request.cdb[0] {
                0x12 => {
                    let mut inq = vec![0u8; 36];
                    inq[0] = 0x05;
                    inq[8..16].copy_from_slice(b"PIONEER ");
                    inq[16..32].copy_from_slice(b"BD-RW   BDR-S13U");
                    inq[32..36].copy_from_slice(b"1.02");
                    inq
                }
                0x25 => {
                    let mut cap = Vec::with_capacity(8);
                    cap.extend_from_slice(&(total_sectors - 1).to_be_bytes());
                    cap.extend_from_slice(&(SECTOR_SIZE as u32).to_be_bytes());
                    cap
                }
                0xBB => Vec::new(), // SET CD SPEED
                0xA8 => {
                    let lba = u32::from_be_bytes([
                        request.cdb[2],
                        request.cdb[3],
                        request.cdb[4],
                        request.cdb[5],
                    ]) as usize;
                    let blocks = u32::from_be_bytes([
                        request.cdb[6],
                        request.cdb[7],
                        request.cdb[8],
                        request.cdb[9],
                    ]) as usize;
                    let start = lba * SECTOR_SIZE;
                    let end = (start + blocks * SECTOR_SIZE).min(self.image.len());
                    self.image[start..end].to_vec()
                }
                0xAD => match request.cdb[7] {
                    0x06 => {
                        let mut resp = vec![0x00, 0x12, 0x00, 0x00];
                        resp.extend_from_slice(&self.media_id);
                        resp.extend_from_slice(&[0u8; 8]);
                        resp
                    }
                    0x07 => {
                        let alloc = match request.transfer {
                            DataTransfer::Read(n) => n,
                            DataTransfer::Write(_) => 0,
                        };
                        let data_len = (self.mkb.len() + 2) as u16;
                        let mut resp = Vec::with_capacity(4 + self.mkb.len());
                        resp.extend_from_slice(&data_len.to_be_bytes());
                        resp.push(0x00);
                        resp.push(0x01); // 1 pack
                        resp.extend_from_slice(&self.mkb);
                        resp.truncate(alloc);
                        resp
                    }
                    other => panic!("unexpected READ DISC STRUCTURE format {other:#x}"),
                },
                other => panic!("unexpected SCSI opcode {other:#x}"),
            };
            let len = data.len();
            Ok(ScsiResponse {
                data,
                sense: Vec::new(),
                scsi_status: 0,
                host_status: 0,
                driver_status: 0,
                transferred: len,
                residual: 0,
            })
        }
    }

    let work = temp_dir("optical_scsi");
    let frames = 800usize;
    let mut pcm = Vec::with_capacity(frames * 2);
    for i in 0..frames {
        let t = (i as f64) / 48_000.0;
        pcm.push(((2.0 * std::f64::consts::PI * 440.0 * t).sin() * 12_000.0) as i32);
        pcm.push(((2.0 * std::f64::consts::PI * 880.0 * t).cos() * 10_000.0) as i32);
    }
    let mlp_stream = encode_uncompressed_mlp_stream(48_000, 16, 1, &pcm).unwrap();
    let mlp_priv = [SUBSTREAM_DVDA_MLP, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    let mut aob = pack_stream_into_aob_sectors(&mlp_priv, &mlp_stream, 585).unwrap();
    let secs = (aob.len() / DVD_SECTOR_BYTES) as u32;

    let sbox = test_c2_sbox();
    let cipher = C2Cipher::with_sbox(sbox);
    let dk = DeviceKeyRecord {
        col: 1,
        row: 3,
        key: [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE],
    };
    let media_key = [0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32];
    let album_id = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let mkb = build_synthetic_mkb(&cipher, media_key, &[dk]);
    let enc = CppmDecryptor::from_media_key_and_album_id(cipher, media_key, album_id);
    for sec in aob.as_chunks_mut::<DVD_SECTOR_BYTES>().0 {
        enc.encrypt_aob_sector(sec).unwrap();
    }

    let amg = build_audio_ts_ifo(
        1,
        &[AmgTitleEntry {
            title_type: 0x80,
            track_count: 1,
            visible_track_count: 1,
            total_pts: 1_500,
            group_number: 1,
            title_in_group: 1,
            ats_number: 1,
            ats_sector_pointer: 10,
        }],
    );
    let ats = build_ats_ifo(
        &[AudioStreamAttributes {
            coding: DvdaCoding::Mlp,
            group1_sample_rate_hz: 48_000,
            group1_bits_per_sample: 16,
            group2_sample_rate_hz: None,
            group2_bits_per_sample: None,
            channel_assignment: 1,
        }],
        &[AtsProgramChain {
            title_id: 1,
            total_pts: 1_500,
            tracks: vec![AtsTrack {
                track_number: 1,
                stream_attr_index: 0,
                first_pts: 585,
                pts_length: 1_500,
                first_sector: 0,
                last_sector: secs - 1,
            }],
        }],
    )
    .unwrap();

    // Notice: omit DVDAUDIO.MKB from UDF filesystem so MKB MUST come from SCSI format 0x07,
    // and omit ALBUM_ID from key_set so Album ID MUST come from SCSI format 0x06!
    let mut files = BTreeMap::new();
    files.insert("AUDIO_TS.IFO".to_owned(), amg);
    files.insert("ATS_01_0.IFO".to_owned(), ats);
    files.insert("ATS_01_1.AOB".to_owned(), aob);
    let iso = build_hybrid_udf102_dvda_iso("OPTICAL_CPPM_DVDA", &files);
    let total_sectors = (iso.len() / SECTOR_SIZE) as u64;

    let drive = MockDvdaDrive {
        image: iso,
        media_id: album_id,
        mkb,
    };
    let optical = ScsiOpticalTransport::from_transport(drive, ReadCommand::Read12).unwrap();
    let recovering = RecoveringReader::new(
        optical,
        NoopIntegrityVerifier,
        ReadProfile::STANDARD.recovery_config(),
    )
    .with_disc_sectors(total_sectors);
    let sector_reader = TransportSectorReader::new(recovering, Some(total_sectors));
    let mut dvda_src = UdfDvdaSource::open(sector_reader).unwrap();
    assert!(dvda_src.has_audio_ts());

    let (probed_id, probed_mkb) = UdfDvdaAdapter::<
        TransportSectorReader<ScsiOpticalTransport<MockDvdaDrive>, NoopIntegrityVerifier>,
    >::probe_optical_cppm_info(
        dvda_src
            .volume_mut()
            .reader_mut()
            .inner_mut()
            .transport_mut(),
    );
    assert_eq!(probed_id, Some(album_id));
    assert!(probed_mkb.is_some());

    let adapter = UdfDvdaAdapter::new(dvda_src).with_optical_cppm_info(probed_id, probed_mkb);
    let key_set = CppmKeySet {
        device_keys: vec![dk],
        sbox: Some(sbox),
        ..CppmKeySet::default()
    };
    let out_dir = work.join("optical_out");
    let summary = extract_dvda_group(
        &adapter,
        1,
        &out_dir,
        &DvdaExtractOptions {
            format: DvdaExtractFormat::Flac,
            cppm_keys: Some(key_set),
            ..DvdaExtractOptions::default()
        },
        |_, _| Ok(()),
    )
    .unwrap();
    assert_eq!(summary.tracks.len(), 1);
    assert_eq!(summary.tracks[0].metrics.sample_frames, frames as u64);
    verify_with_ffmpeg(&summary.tracks[0].path);

    let _ = fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_binary_json_scan_and_rip_uses_uvrip_cppm_keys_env_and_validates_protocol_v1() {
    let work = temp_dir("cli_bin_json");

    // Build a synthetic CPPM-encrypted 16-bit/48 kHz stereo MLP DVD-Audio UDF 1.02 ISO.
    let frames = 800usize;
    let mut pcm = Vec::with_capacity(frames * 2);
    for i in 0..frames {
        let t = (i as f64) / 48_000.0;
        pcm.push(((2.0 * std::f64::consts::PI * 523.25 * t).sin() * 14_000.0) as i32);
        pcm.push(((2.0 * std::f64::consts::PI * 659.25 * t).cos() * 12_000.0) as i32);
    }
    let mlp_stream = encode_uncompressed_mlp_stream(48_000, 16, 1, &pcm).unwrap();
    let mlp_priv = [SUBSTREAM_DVDA_MLP, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    let mut aob = pack_stream_into_aob_sectors(&mlp_priv, &mlp_stream, 585).unwrap();
    let secs = (aob.len() / DVD_SECTOR_BYTES) as u32;

    let sbox = test_c2_sbox();
    let cipher = C2Cipher::with_sbox(sbox);
    let dk = DeviceKeyRecord {
        col: 2,
        row: 4,
        key: [0x21, 0x43, 0x65, 0x87, 0xA9, 0xCB, 0xED],
    };
    let media_key = [0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69];
    let album_id = [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
    let mkb = build_synthetic_mkb(&cipher, media_key, &[dk]);
    let enc = CppmDecryptor::from_media_key_and_album_id(cipher, media_key, album_id);
    for sec in aob.as_chunks_mut::<DVD_SECTOR_BYTES>().0 {
        enc.encrypt_aob_sector(sec).unwrap();
    }

    let amg = build_audio_ts_ifo(
        1,
        &[AmgTitleEntry {
            title_type: 0x80,
            track_count: 1,
            visible_track_count: 1,
            total_pts: 1_500,
            group_number: 1,
            title_in_group: 1,
            ats_number: 1,
            ats_sector_pointer: 10,
        }],
    );
    let ats = build_ats_ifo(
        &[AudioStreamAttributes {
            coding: DvdaCoding::Mlp,
            group1_sample_rate_hz: 48_000,
            group1_bits_per_sample: 16,
            group2_sample_rate_hz: None,
            group2_bits_per_sample: None,
            channel_assignment: 1,
        }],
        &[AtsProgramChain {
            title_id: 1,
            total_pts: 1_500,
            tracks: vec![AtsTrack {
                track_number: 1,
                stream_attr_index: 0,
                first_pts: 585,
                pts_length: 1_500,
                first_sector: 0,
                last_sector: secs - 1,
            }],
        }],
    )
    .unwrap();

    let mut files = BTreeMap::new();
    files.insert("AUDIO_TS.IFO".to_owned(), amg);
    files.insert("DVDAUDIO.MKB".to_owned(), mkb);
    files.insert("ATS_01_0.IFO".to_owned(), ats);
    files.insert("ATS_01_1.AOB".to_owned(), aob);
    let iso_path = work.join("cli_cppm_dvda.iso");
    fs::write(
        &iso_path,
        build_hybrid_udf102_dvda_iso("CLI_JSON_DVDA", &files),
    )
    .unwrap();

    let keyfile_path = work.join("cppm_env.cfg");
    fs::write(
        &keyfile_path,
        format!(
            "SBOX = {}\nDEVICE_KEY = 2:4:21436587A9CBED\nALBUM_ID = 8877665544332211\n",
            hex::encode(sbox)
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_uvrip");

    // 1. Scan via CLI --json and verify v: 1 frame schema.
    let scan_out = Command::new(bin)
        .args(["scan", "--json", "--device"])
        .arg(&iso_path)
        .output()
        .unwrap();
    assert!(
        scan_out.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let scan_stdout = String::from_utf8(scan_out.stdout).unwrap();
    let scan_result_line = scan_stdout
        .lines()
        .find(|line| line.contains(r#""type":"result""#))
        .expect("scan result JSON frame");
    assert!(scan_result_line.contains(r#""v":1"#), "{scan_result_line}");
    assert!(
        scan_result_line.contains(r#""disc_type":"dvda""#),
        "{scan_result_line}"
    );
    assert!(scan_result_line.contains("Group 1"), "{scan_result_line}");

    // 2. Rip via CLI --json using UVRIP_CPPM_KEYS env var (no --cppm-keys flag) to FLAC.
    let flac_dir = work.join("cli_flac_out");
    let rip_out = Command::new(bin)
        .env("UVRIP_CPPM_KEYS", &keyfile_path)
        .args([
            "rip",
            "--json",
            "--device",
            iso_path.to_str().unwrap(),
            "--title",
            "0",
            "--output",
            flac_dir.to_str().unwrap(),
            "--audio-format",
            "flac",
        ])
        .output()
        .unwrap();
    assert!(
        rip_out.status.success(),
        "rip via UVRIP_CPPM_KEYS failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rip_out.stdout),
        String::from_utf8_lossy(&rip_out.stderr)
    );
    let rip_stdout = String::from_utf8(rip_out.stdout).unwrap();
    let rip_result_line = rip_stdout
        .lines()
        .find(|line| line.contains(r#""type":"result""#))
        .expect("rip result JSON frame");
    assert!(rip_result_line.contains(r#""v":1"#), "{rip_result_line}");
    assert!(
        rip_result_line.contains("01 - Track 01.flac"),
        "{rip_result_line}"
    );
    verify_with_ffmpeg(&flac_dir.join("01 - Track 01.flac"));

    // 3. Rip via CLI --cppm-keys flag to raw A_MLP MKA.
    let mka_dir = work.join("cli_mka_out");
    let mka_out = Command::new(bin)
        .env_remove("UVRIP_CPPM_KEYS")
        .args([
            "rip",
            "--json",
            "--device",
            iso_path.to_str().unwrap(),
            "--title",
            "0",
            "--output",
            mka_dir.to_str().unwrap(),
            "--audio-format",
            "mka",
            "--cppm-keys",
            keyfile_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        mka_out.status.success(),
        "rip --cppm-keys to MKA failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mka_out.stdout),
        String::from_utf8_lossy(&mka_out.stderr)
    );
    let mka_stdout = String::from_utf8(mka_out.stdout).unwrap();
    let mka_result_line = mka_stdout
        .lines()
        .find(|line| line.contains(r#""type":"result""#))
        .expect("mka result JSON frame");
    let mka_json: Value = serde_json::from_str(mka_result_line).unwrap();
    let mka_path = PathBuf::from(mka_json["path"].as_str().expect("mka result path"));
    assert!(mka_path.is_file(), "missing {}", mka_path.display());
    assert_eq!(mka_path.extension().and_then(|e| e.to_str()), Some("mka"));
    verify_with_ffmpeg(&mka_path);

    let _ = fs::remove_dir_all(&work);
}
