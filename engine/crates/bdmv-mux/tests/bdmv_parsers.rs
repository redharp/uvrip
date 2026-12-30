//! Integration tests for `uvrip-bdmv-mux` BDMV parsing, CLPI `EP_map` seeking,
//! 192-byte BDAV MPEG-TS demuxing, DTS-HD MA / DTS:X XLL PBR tracking, and BD LPCM
//! big-endian to little-endian WAV channel conversion.

use std::collections::HashMap;

use uvrip_bdmv_mux::clpi::{parse_clpi, reconstruct_spn_ep, ClpiVersion};
use uvrip_bdmv_mux::dts::{
    bundle_core_and_exss, can_prune_seam_overlap, ffalign4, parse_dts_core_header,
    parse_dts_exss_header, DtsAssembler, DtsCoreClock, XllPbrState, DTS_EXSS_SYNC,
};
use uvrip_bdmv_mux::lpcm::{
    convert_bd_lpcm_packet, parse_lpcm_header, BdLpcmLayout, LpcmError, MATROSKA_CODEC_ID_PCM_LIT,
};
use uvrip_bdmv_mux::mpls::{
    parse_mpls, ticks_45khz_to_ns, MplsVersion, CONNECTION_NON_SEAMLESS, CONNECTION_SEAMLESS,
    CONNECTION_SEAMLESS_BRIDGE, PID_DV_EL, SUB_PATH_TYPE_DV_EL, SUB_PATH_TYPE_TEXTST,
};
use uvrip_bdmv_mux::ts::{
    demux_bdav_packets, demux_playlist_clips, demux_subpath_dv_el, pts_diff_90khz,
    pts_in_range_90khz, unwrap_pts_90khz, BdavDemuxer, PlayItemSource, TsError, BDAV_PACKET_SIZE,
    MAX_PES_BYTES, PTS_MODULUS_90KHZ,
};
use uvrip_testgen::bdmv::{
    bdav_branch_synth, build_pes_packet, encode_clpi, push_bdav_ts_packets, EpMapEntry,
    PID_AUDIO_TRUEHD, PID_SUBTITLE_PGS, PID_VIDEO_BL, PID_VIDEO_EL,
};

// ---------------------------------------------------------------------------
// Bit-level encoder helpers for synthetic DTS Core / EXSS / XLL binary frames
// ---------------------------------------------------------------------------

struct BitWriter {
    bytes: Vec<u8>,
    bit_pos: usize,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            bit_pos: 0,
        }
    }

    fn push_bits(&mut self, value: u32, count: usize) {
        for shift in (0..count).rev() {
            let bit = ((value >> shift) & 1) as u8;
            let byte_idx = self.bit_pos / 8;
            let bit_in_byte = 7 - (self.bit_pos % 8);
            if byte_idx == self.bytes.len() {
                self.bytes.push(0);
            }
            self.bytes[byte_idx] |= bit << bit_in_byte;
            self.bit_pos += 1;
        }
    }

    fn finish_padded_to(mut self, total_bytes: usize) -> Vec<u8> {
        if self.bytes.len() < total_bytes {
            self.bytes.resize(total_bytes, 0);
        }
        self.bytes
    }
}

/// Builds a valid ETSI TS 102 114 DTS Core frame (`0x7FFE8001`).
fn build_dts_core_frame(nblks: u8, sfreq_code: u8, frame_size: usize) -> Vec<u8> {
    let mut bw = BitWriter::new();
    bw.push_bits(0x7FFE_8001, 32); // SYNC
    bw.push_bits(1, 1); // FTYPE = normal
    bw.push_bits(31, 5); // SHORT
    bw.push_bits(0, 1); // CPF = no CRC
    bw.push_bits(u32::from(nblks - 1), 7); // NBLKS
    bw.push_bits((frame_size - 1) as u32, 14); // FSIZE
    bw.push_bits(9, 6); // AMODE = 5ch (3/2)
    bw.push_bits(u32::from(sfreq_code), 4); // SFREQ
    bw.push_bits(24, 5); // RATE = 1536 kbps
    bw.push_bits(0, 10); // Fixed/DYNF/TIMEF/AUXF/HDCD/EXT_AUDIO/ASPF
    bw.push_bits(1, 2); // LFF = LFE present (5.1 core)
    bw.finish_padded_to(frame_size)
}

/// Builds a valid XLL Common Header (`0x41A29547`) declaring `logical_frame_size`.
fn build_xll_header_bytes(logical_frame_size: usize, chunk_len: usize) -> Vec<u8> {
    let mut bw = BitWriter::new();
    bw.push_bits(0x41A2_9547, 32); // SYNCXLL
    bw.push_bits(0, 4); // nVersion
    bw.push_bits(15, 8); // nHeaderSize = 16 bytes
    bw.push_bits(15, 5); // nBits4FrameFsize = 16 bits
    bw.push_bits((logical_frame_size - 1) as u32, 16); // nLLFrameSize
    bw.push_bits(0, 4); // nNumChSetsInFrame = 1
    bw.finish_padded_to(chunk_len)
}

/// Builds a valid ETSI TS 102 114 DTS EXSS (`0x64582025`) packet carrying XLL metadata.
fn build_dts_exss_xll_frame(
    max_sr_code: u8,
    bit_resolution: u8,
    total_channels: u8,
    xll_sync_present: bool,
    xll_delay_nframes: u32,
    xll_sync_offset: usize,
    xll_payload: &[u8],
) -> Vec<u8> {
    // Build asset descriptor first to compute exact byte length.
    let mut ad = BitWriter::new();
    ad.push_bits(0, 9); // placeholder for nuAssetDescriptFsize (patched below)
    ad.push_bits(0, 3); // nuAssetIndex
                        // Static fields inside asset descriptor:
    ad.push_bits(0, 1); // bAssetTypeDescrPresent
    ad.push_bits(0, 1); // bLanguageDescrPresent
    ad.push_bits(0, 1); // bInfoTextPresent
    ad.push_bits(u32::from(bit_resolution - 1), 5); // nuBitResolution
    ad.push_bits(u32::from(max_sr_code), 4); // nuMaxSampleRate
    ad.push_bits(u32::from(total_channels - 1), 8); // nuTotalNumChs
    ad.push_bits(1, 1); // bOne2OneMapChannels2Speakers
    if total_channels > 2 {
        ad.push_bits(0, 1); // bEmbeddedStereoFlag
        ad.push_bits(0, 1); // bEmbeddedSixChFlag
        ad.push_bits(0, 1); // bSpkrMaskEnabled
    }
    ad.push_bits(0, 3); // nuNumSpkrRemapSets
                        // Dynamic fields:
    ad.push_bits(0, 1); // bDRCCoefPresent
    ad.push_bits(0, 1); // bDialNormPresent
    ad.push_bits(0, 2); // nuCodingMode = 0 (extension components)
    ad.push_bits(0x020, 12); // nuCoreExtensionMask = EXSS_XLL
    ad.push_bits((xll_payload.len() - 1) as u32, 16); // nuXLLSize (16-bit short header mode)
    ad.push_bits(u32::from(xll_sync_present), 1);
    if xll_sync_present {
        ad.push_bits(4, 4); // nuPeakBRSmoothingBufSize
        ad.push_bits(7, 5); // nuBits4XLLDelay = 8 bits
        ad.push_bits(xll_delay_nframes, 8); // nuXLLDelayNFrames
        ad.push_bits(xll_sync_offset as u32, 16); // nuXLLSyncOffset
    }
    let descr_bit_len = ad.bit_pos;
    let descr_bytes = descr_bit_len.div_ceil(8);

    // Re-encode asset descriptor with accurate nuAssetDescriptFsize.
    let mut ad2 = BitWriter::new();
    ad2.push_bits((descr_bytes - 1) as u32, 9);
    let mut raw_ad = ad.finish_padded_to(descr_bytes);
    let patched_prefix = ad2.finish_padded_to(2);
    raw_ad[0] = patched_prefix[0];
    raw_ad[1] = (raw_ad[1] & 0x7F) | (patched_prefix[1] & 0x80);

    // Build EXSS outer header (short header mode: 8-bit header size, 16-bit fsize).
    let header_size_bytes = 24 + descr_bytes;
    let total_frame_bytes = header_size_bytes + xll_payload.len();

    let mut exss = BitWriter::new();
    exss.push_bits(0x6458_2025, 32); // SYNCEXTSSH
    exss.push_bits(0, 8); // UserDefinedBits
    exss.push_bits(0, 2); // nExtSSIndex
    exss.push_bits(0, 1); // bHeaderSizeType = 0 (8-bit header, 16-bit fsize)
    exss.push_bits((header_size_bytes - 1) as u32, 8);
    exss.push_bits((total_frame_bytes - 1) as u32, 16);
    exss.push_bits(1, 1); // bStaticFieldsPresent
    exss.push_bits(2, 2); // nuRefClockCode = 48 kHz
    exss.push_bits(0, 3); // nuExSSFrameDurationCode = 512
    exss.push_bits(0, 1); // bTimeStampFlag
    exss.push_bits(0, 3); // nuNumAudioPresnt = 1
    exss.push_bits(0, 3); // nuNumAssets = 1
    exss.push_bits(1, 1); // active ExSS mask for pres 0
    exss.push_bits(1, 8); // active asset mask for pres 0, ss 0
    exss.push_bits(0, 1); // bMixMetadataEnbl = 0
    exss.push_bits((xll_payload.len() - 1) as u32, 16); // nuAssetFsize[0]
    for &b in &raw_ad {
        exss.push_bits(u32::from(b), 8);
    }

    let mut frame = exss.finish_padded_to(header_size_bytes);
    frame.extend_from_slice(xll_payload);
    frame
}

// ---------------------------------------------------------------------------
// 1. End-to-end `bdav_branch_synth` test (MPLS + CLPI + multi-PlayItem TS)
// ---------------------------------------------------------------------------

fn assert_bdav_branch_playlist_metadata(playlist: &uvrip_bdmv_mux::mpls::MplsPlaylist) {
    assert_eq!(playlist.version, MplsVersion::V0200);
    assert_eq!(playlist.play_items.len(), 5);

    // Every PlayItem (including indices 1..5, never just index 0) must carry its own STN.
    for (idx, item) in playlist.play_items.iter().enumerate() {
        assert_eq!(item.clip_name, format!("{:05}", idx + 1));
        assert_eq!(item.codec_id, "M2TS");
        let expected_cc = if idx == 0 {
            CONNECTION_NON_SEAMLESS
        } else {
            CONNECTION_SEAMLESS
        };
        assert_eq!(item.connection_condition, expected_cc);
        assert_eq!(item.in_time, 45_056);
        assert_eq!(item.out_time, 135_168);
        assert_eq!(item.stn.primary_video.len(), 1);
        assert_eq!(item.stn.primary_video[0].pid, PID_VIDEO_BL);
        assert_eq!(item.stn.primary_video[0].coding_type, 0x24);
        assert_eq!(item.stn.primary_audio.len(), 1);
        assert_eq!(item.stn.primary_audio[0].pid, PID_AUDIO_TRUEHD);
        assert_eq!(item.stn.primary_audio[0].language_str(), Some("eng"));
        assert_eq!(item.stn.pg_streams.len(), 1);
        assert_eq!(item.stn.pg_streams[0].pid, PID_SUBTITLE_PGS);
        assert_eq!(item.stn.pg_streams[0].language_str(), Some("eng"));
    }

    // Out-of-mux Dolby Vision Enhancement Layer SubPath (sub_path_type == 10).
    let dv_sp = playlist
        .dv_el_sub_path()
        .expect("DV EL SubPath type 10 must be parsed");
    assert_eq!(dv_sp.sub_path_type, SUB_PATH_TYPE_DV_EL);
    assert!(!dv_sp.is_repeat);
    assert_eq!(dv_sp.sub_play_items.len(), 5);
    for (idx, spi) in dv_sp.sub_play_items.iter().enumerate() {
        assert_eq!(spi.clip_name, format!("{:05}", 101 + idx));
        assert_eq!(spi.sync_play_item_id, idx as u16);
        assert_eq!(spi.sync_start_pts, 45_056);
    }

    // Multi-PlayItem cumulative nanosecond chapter timestamps.
    let chapters = playlist.chapters();
    assert_eq!(chapters.len(), 5);
    for (idx, ch) in chapters.iter().enumerate() {
        let expected_ticks = (idx as u64) * 90_112;
        assert_eq!(ch.chapter_index, idx);
        assert_eq!(ch.play_item_id, idx as u16);
        assert_eq!(ch.timestamp_45khz, expected_ticks);
        assert_eq!(ch.timestamp_ns, ticks_45khz_to_ns(expected_ticks));
    }
}

#[test]
fn bdav_branch_synth_end_to_end_mpls_clpi_and_ts() {
    // Regression caught: broken MPLS PlayItem/SubPath/Mark parsing, broken CLPI EP_map
    // SPN reconstruction, or broken multi-PlayItem BDAV TS PES reassembly.
    let disc = bdav_branch_synth();
    let mpls_bytes = disc
        .files
        .get("BDMV/PLAYLIST/00800.mpls")
        .expect("00800.mpls missing from preset");
    let playlist = parse_mpls(mpls_bytes).expect("parse 00800.mpls");
    assert_bdav_branch_playlist_metadata(&playlist);

    // Parse all 5 CLPI files and verify EP_map offsets align to real BDAV packet boundaries.
    let mut parsed_clpis = HashMap::new();
    for idx in 1..=5 {
        let clip_name = format!("{idx:05}");
        let clpi_bytes = disc
            .files
            .get(&format!("BDMV/CLIPINF/{clip_name}.clpi"))
            .expect("missing clpi");
        let clpi = parse_clpi(clpi_bytes).expect("parse clpi");
        assert_eq!(clpi.version, ClpiVersion::V0200);
        let ep = clpi
            .ep_map_for_pid(PID_VIDEO_BL)
            .expect("EP_map for primary video PID");
        assert_eq!(ep.entries.len(), 2);
        assert_eq!(ep.entries[0].pts_45khz, 45_056);
        assert_eq!(ep.entries[1].pts_45khz, 90_112);
        assert_eq!(
            clpi.seek_byte_offset_for_in_time(PID_VIDEO_BL, 45_056),
            Some(u64::from(ep.entries[0].spn_ep) * 192)
        );
        assert_eq!(
            clpi.seek_byte_offset_for_in_time(PID_VIDEO_BL, 90_112),
            Some(u64::from(ep.entries[1].spn_ep) * 192)
        );
        parsed_clpis.insert(clip_name, clpi);
    }

    // Demux all 5 PlayItems end-to-end with CLPI EP_map seeking enabled.
    let demux = demux_playlist_clips(
        &playlist,
        |clip| {
            disc.files
                .get(&format!("BDMV/STREAM/{clip}.m2ts"))
                .map(Vec::as_slice)
        },
        |clip| parsed_clpis.get(clip),
        None,
    )
    .expect("demux 5-PlayItem playlist");

    assert_eq!(demux.continuity_errors, 0);
    assert_eq!(demux.seams.len(), 5);
    // Each clip has 2 frames * (1 video + 1 TrueHD + 1 AC-3 + 1 PGS) = 8 PES packets -> 40 total.
    assert_eq!(demux.packets.len(), 40);

    for (clip_idx, seam) in demux.seams.iter().enumerate() {
        assert_eq!(seam.clip_index, clip_idx);
        assert_eq!(seam.packet_count, 8);
        assert_eq!(seam.first_packet_index, clip_idx * 8);
        assert!(
            seam.start_byte_offset >= 2 * BDAV_PACKET_SIZE as u64,
            "EP_map seek must skip leading PAT/PMT packets"
        );
        let clip_pkts =
            &demux.packets[seam.first_packet_index..seam.first_packet_index + seam.packet_count];
        let video_pkts: Vec<_> = clip_pkts.iter().filter(|p| p.pid == PID_VIDEO_BL).collect();
        assert_eq!(video_pkts.len(), 2);
        // Verify real HEVC IDR payload carries clip_seed = (clip_idx + 1).
        assert_eq!(video_pkts[0].payload[6], (clip_idx + 1) as u8);
        assert_eq!(video_pkts[0].pts_90khz, Some(90_112));
        assert_eq!(video_pkts[1].pts_90khz, Some(180_224));
        assert_eq!(video_pkts[0].clip_index, clip_idx);
        assert_eq!(
            video_pkts[0].connection_condition,
            seam.connection_condition
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Per-PlayItem STN beyond item_idx == 0, DV EL 0x1015, TextST, MPLS0300
// ---------------------------------------------------------------------------

fn encode_test_stn_stream(stream_type: u8, pid: u16, coding: u8, lang: [u8; 3]) -> Vec<u8> {
    let mut s = Vec::new();
    s.push(9); // entry_len
    s.push(stream_type);
    if stream_type == 2 {
        s.push(0); // subpath_id
        s.push(0); // subclip_id
        s.extend_from_slice(&pid.to_be_bytes());
        s.extend_from_slice(&[0u8; 4]);
    } else {
        s.extend_from_slice(&pid.to_be_bytes());
        s.extend_from_slice(&[0u8; 6]);
    }
    s.push(5); // attr_len
    s.push(coding);
    if coding == 0x90 {
        // Real BD-ROM PG layout: lang at attr[1..4], pad 0 at attr[4].
        s.extend_from_slice(&lang);
        s.push(0);
    } else {
        s.push(0x11);
        s.extend_from_slice(&lang);
    }
    s
}

fn encode_test_play_item(clip: &str, cc: u8, in_t: u32, out_t: u32, with_extra: bool) -> Vec<u8> {
    let mut pi = Vec::new();
    pi.extend_from_slice(clip.as_bytes());
    pi.extend_from_slice(b"M2TS");
    pi.extend_from_slice(&u16::from(cc).to_be_bytes());
    pi.push(0); // stc_id
    pi.extend_from_slice(&in_t.to_be_bytes());
    pi.extend_from_slice(&out_t.to_be_bytes());
    pi.extend_from_slice(&[0u8; 8]); // UO mask
    pi.extend_from_slice(&[0u8; 4]); // flags/still

    let mut stn = Vec::new();
    stn.extend_from_slice(&0u16.to_be_bytes()); // reserved
    stn.push(1); // primary video
    stn.push(if with_extra { 2 } else { 1 }); // primary audio
    stn.push(if with_extra { 2 } else { 1 }); // pg / textst
    stn.push(0); // ig
    stn.push(0); // sec audio
    stn.push(u8::from(with_extra)); // sec video (0x1015 DV EL)
    stn.push(0); // pip pg
    stn.push(0); // dv
    stn.extend_from_slice(&[0u8; 4]); // reserved

    stn.extend_from_slice(&encode_test_stn_stream(1, PID_VIDEO_BL, 0x24, *b"und"));
    stn.extend_from_slice(&encode_test_stn_stream(1, 0x1100, 0x83, *b"eng"));
    if with_extra {
        stn.extend_from_slice(&encode_test_stn_stream(1, 0x1101, 0x86, *b"jpn"));
    }
    stn.extend_from_slice(&encode_test_stn_stream(1, 0x1200, 0x90, *b"eng"));
    if with_extra {
        stn.extend_from_slice(&encode_test_stn_stream(2, 0x1201, 0x92, *b"fra"));
        stn.extend_from_slice(&encode_test_stn_stream(2, PID_DV_EL, 0x24, *b"und"));
        // Real BD-ROM secondary video comb_info blocks (0 sec_audio refs + 0 pip_pg refs).
        stn.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    }

    pi.extend_from_slice(&(stn.len() as u16).to_be_bytes());
    pi.extend_from_slice(&stn);
    let mut wrapped = Vec::with_capacity(2 + pi.len());
    wrapped.extend_from_slice(&(pi.len() as u16).to_be_bytes());
    wrapped.extend_from_slice(&pi);
    wrapped
}

fn encode_test_subpath(sp_type: u8, clip: &str, sync_pi: u16, in_t: u32, out_t: u32) -> Vec<u8> {
    let mut spi = Vec::new();
    spi.extend_from_slice(clip.as_bytes());
    spi.extend_from_slice(b"M2TS");
    spi.extend_from_slice(&(u32::from(CONNECTION_SEAMLESS) << 1).to_be_bytes());
    spi.push(0);
    spi.extend_from_slice(&in_t.to_be_bytes());
    spi.extend_from_slice(&out_t.to_be_bytes());
    spi.extend_from_slice(&sync_pi.to_be_bytes());
    spi.extend_from_slice(&in_t.to_be_bytes());

    let mut sp = Vec::new();
    sp.push(0); // reserved
    sp.push(sp_type);
    sp.extend_from_slice(&0u16.to_be_bytes()); // is_repeat = false
    sp.push(0); // reserved
    sp.push(1); // 1 sub_play_item
    sp.extend_from_slice(&(spi.len() as u16).to_be_bytes());
    sp.extend_from_slice(&spi);

    let mut wrapped = Vec::with_capacity(4 + sp.len());
    wrapped.extend_from_slice(&(sp.len() as u32).to_be_bytes());
    wrapped.extend_from_slice(&sp);
    wrapped
}

#[test]
fn mpls0300_parses_distinct_per_playitem_stn_dv_el_0x1015_and_textst_subpaths() {
    // Regression caught: parsing STN only for PlayItem 0, dropping secondary video 0x1015
    // (with BD-ROM comb_info), ignoring TextST SubPath type 4, or including link marks
    // (mark_type == 2) in chapter timestamps.
    let mut pl_body = Vec::new();
    pl_body.extend_from_slice(&0u16.to_be_bytes());
    pl_body.extend_from_slice(&2u16.to_be_bytes()); // 2 PlayItems
    pl_body.extend_from_slice(&2u16.to_be_bytes()); // 2 SubPaths (DV EL + TextST)
    pl_body.extend_from_slice(&encode_test_play_item("00010", 1, 45_000, 90_000, false));
    pl_body.extend_from_slice(&encode_test_play_item(
        "00011",
        CONNECTION_SEAMLESS_BRIDGE,
        90_000,
        180_000,
        true,
    ));
    pl_body.extend_from_slice(&encode_test_subpath(
        SUB_PATH_TYPE_DV_EL,
        "00201",
        1,
        90_000,
        180_000,
    ));
    pl_body.extend_from_slice(&encode_test_subpath(
        SUB_PATH_TYPE_TEXTST,
        "00301",
        1,
        90_000,
        180_000,
    ));

    let playlist_start = 40u32;
    let mark_start = playlist_start + 4 + pl_body.len() as u32;

    // 3 marks: chapter at PI 0 start (0s), link mark (type=2, ignored), chapter mid-PI 1 (+1s -> 2s total).
    let mut mark_body = Vec::new();
    mark_body.extend_from_slice(&3u16.to_be_bytes());
    for (mtype, pi_id, ts) in [(1u8, 0u16, 45_000u32), (2, 0, 67_500), (1, 1, 135_000)] {
        mark_body.push(0);
        mark_body.push(mtype);
        mark_body.extend_from_slice(&pi_id.to_be_bytes());
        mark_body.extend_from_slice(&ts.to_be_bytes());
        mark_body.extend_from_slice(&0xFFFFu16.to_be_bytes());
        mark_body.extend_from_slice(&0u32.to_be_bytes());
    }

    let mut raw = Vec::new();
    raw.extend_from_slice(b"MPLS0300");
    raw.extend_from_slice(&playlist_start.to_be_bytes());
    raw.extend_from_slice(&mark_start.to_be_bytes());
    raw.extend_from_slice(&0u32.to_be_bytes());
    raw.extend_from_slice(&[0u8; 20]);
    raw.extend_from_slice(&(pl_body.len() as u32).to_be_bytes());
    raw.extend_from_slice(&pl_body);
    raw.extend_from_slice(&(mark_body.len() as u32).to_be_bytes());
    raw.extend_from_slice(&mark_body);

    let parsed = parse_mpls(&raw).expect("parse MPLS0300");
    assert_eq!(parsed.version, MplsVersion::V0300);
    assert_eq!(parsed.play_items.len(), 2);
    assert_eq!(parsed.play_items[0].stn.primary_audio.len(), 1);
    assert!(parsed.play_items[0].stn.dv_el_stream().is_none());

    // PlayItem 1 must carry the added Japanese DTS-HD MA track, French TextST, and 0x1015 DV EL.
    let pi1 = &parsed.play_items[1];
    assert_eq!(pi1.connection_condition, CONNECTION_SEAMLESS_BRIDGE);
    assert!(pi1.is_seamless());
    assert_eq!(pi1.stn.primary_audio.len(), 2);
    assert_eq!(pi1.stn.primary_audio[1].pid, 0x1101);
    assert_eq!(pi1.stn.primary_audio[1].coding_type, 0x86);
    assert_eq!(pi1.stn.primary_audio[1].language_str(), Some("jpn"));
    assert_eq!(pi1.stn.pg_streams[0].language_str(), Some("eng"));
    assert_eq!(pi1.stn.pg_streams[1].coding_type, 0x92);
    assert_eq!(pi1.stn.pg_streams[1].language_str(), Some("fra"));
    let dv_el = pi1.stn.dv_el_stream().expect("0x1015 DV EL in PlayItem 1");
    assert_eq!(dv_el.pid, PID_DV_EL);
    assert_eq!(dv_el.stream_type, 2);
    assert_eq!(dv_el.ref_to_subpath_id, Some(0));

    assert_eq!(parsed.textst_sub_paths().len(), 1);
    assert_eq!(
        parsed.textst_sub_paths()[0].sub_play_items[0].clip_name,
        "00301"
    );
    assert_eq!(parsed.chapter_timestamps_ns(), vec![0, 2_000_000_000]);
    assert_eq!(parsed.total_duration_ns(), 3_000_000_000);
}

// ---------------------------------------------------------------------------
// 3. CLPI EP_map high-SPN reconstruction & trimmed PlayItem intro skipping
// ---------------------------------------------------------------------------

#[test]
fn clpi_ep_map_high_spn_reconstruction_and_trimmed_playitem_skips_intro_bytes() {
    // Regression caught: truncating SPN to 17 bits when coarse SPN crosses 0x20000,
    // or scanning skipped intro bytes instead of seeking directly via EP_map.
    let entries = [
        EpMapEntry {
            pts_45khz: 45_056,
            spn: 2,
        },
        EpMapEntry {
            pts_45khz: 90_112,
            spn: 0x1_FFFE,
        },
        EpMapEntry {
            pts_45khz: 180_224,
            spn: 0x2_0005,
        },
        EpMapEntry {
            pts_45khz: 360_448,
            spn: 0x4_1234,
        },
    ];
    let mut clpi_bytes = encode_clpi(PID_VIDEO_BL, &entries);
    clpi_bytes[4..8].copy_from_slice(b"0300"); // verify HDMV0300 magic support

    let clpi = parse_clpi(&clpi_bytes).expect("parse HDMV0300 CLPI");
    assert_eq!(clpi.version, ClpiVersion::V0300);
    let ep = clpi.ep_map_for_pid(PID_VIDEO_BL).expect("video EP_map");
    assert!(
        ep.coarse.len() >= 3,
        "entries crossing 0x20000 SPN boundary must span multiple coarse entries"
    );
    for (parsed_e, expected_e) in ep.entries.iter().zip(entries.iter()) {
        assert_eq!(parsed_e.pts_45khz, expected_e.pts_45khz);
        assert_eq!(parsed_e.spn_ep, expected_e.spn);
        assert_eq!(parsed_e.byte_offset, u64::from(expected_e.spn) * 192);
    }
    assert_eq!(reconstruct_spn_ep(0x0004_FFFF, 0x1234), 0x0004_1234);

    // Mid-interval seek selects highest entry <= in_time; query before first entry yields None.
    assert_eq!(
        clpi.seek_byte_offset_for_in_time(PID_VIDEO_BL, 40_000),
        None
    );
    assert_eq!(
        clpi.seek_byte_offset_for_in_time(PID_VIDEO_BL, 200_000),
        Some(0x2_0005u64 * 192)
    );
    assert_eq!(
        clpi.seek_byte_offset_for_in_time(PID_VIDEO_BL, 999_999),
        Some(0x4_1234u64 * 192)
    );

    // Now prove a trimmed PlayItem seeks straight past skipped intro bytes on a real clip:
    // poison EVERY intro packet before frame 1's EP_map offset with invalid sync bytes (0x00).
    // If the demuxer scanned from offset 0, it would immediately fail with MissingSyncByte.
    let disc = bdav_branch_synth();
    let clpi_001 = parse_clpi(disc.files.get("BDMV/CLIPINF/00001.clpi").unwrap()).unwrap();
    let mut poisoned_m2ts = disc.files.get("BDMV/STREAM/00001.m2ts").unwrap().clone();

    let seek_offset = clpi_001
        .seek_byte_offset_for_in_time(PID_VIDEO_BL, 90_112)
        .expect("EP_map offset for frame 1");
    assert!(seek_offset > 2 * BDAV_PACKET_SIZE as u64);
    poisoned_m2ts[..seek_offset as usize].fill(0x00);

    let trimmed = demux_bdav_packets(
        &[PlayItemSource {
            clip_index: 0,
            connection_condition: CONNECTION_NON_SEAMLESS,
            in_time_45khz: 90_112,
            out_time_45khz: 135_168,
            m2ts_bytes: &poisoned_m2ts,
            start_byte_offset: seek_offset,
        }],
        Some(&[PID_VIDEO_BL, PID_AUDIO_TRUEHD]),
    )
    .expect("trimmed PlayItem must seek directly past poisoned intro bytes");

    assert_eq!(trimmed.packets.len(), 3); // 1 video + 1 TrueHD + 1 AC-3 for frame 1 only
    assert!(trimmed.packets.iter().all(|p| p.pts_90khz == Some(180_224)));
}

// ---------------------------------------------------------------------------
// 4. BDAV TS: 33-bit PTS wrap, multi-packet PES, SubPath DV EL 0x1015, errors
// ---------------------------------------------------------------------------

#[test]
fn ts_demux_handles_33bit_pts_wrap_multipacket_pes_and_subpath_dv_el() {
    // Regression caught: 33-bit PTS wraparound failing naive integer comparison,
    // multi-TS-packet PES truncation, or failing to demux out-of-mux 0x1015 DV EL SubPath.
    let near_wrap: u64 = PTS_MODULUS_90KHZ - 1_000;
    let after_wrap: u64 = 2_000;
    assert_eq!(pts_diff_90khz(after_wrap, near_wrap), 3_000);
    assert_eq!(pts_diff_90khz(near_wrap, after_wrap), -3_000);
    assert!(pts_in_range_90khz(after_wrap, near_wrap, 5_000));
    assert!(!pts_in_range_90khz(6_000, near_wrap, 5_000));
    assert_eq!(
        unwrap_pts_90khz(near_wrap, after_wrap),
        PTS_MODULUS_90KHZ + 2_000
    );

    // Build a 450-byte DV EL payload spanning 3 BDAV packets on PID 0x1015.
    let el_payload: Vec<u8> = (0..450u16)
        .map(|i| (i.wrapping_mul(7) & 0xFF) as u8)
        .collect();
    let el_pes = build_pes_packet(0xE0, 90_112, &el_payload);
    let mut el_m2ts = Vec::new();
    let mut cc = 0u8;
    let mut arrival = 500u32;
    push_bdav_ts_packets(&mut el_m2ts, PID_VIDEO_EL, &mut cc, &mut arrival, &el_pes);
    assert_eq!(el_m2ts.len() / BDAV_PACKET_SIZE, 3);

    let disc = bdav_branch_synth();
    let playlist = parse_mpls(disc.files.get("BDMV/PLAYLIST/00800.mpls").unwrap()).unwrap();
    let dv_subpath = playlist.dv_el_sub_path().unwrap();
    let single_item_subpath = uvrip_bdmv_mux::mpls::SubPath {
        sub_path_type: dv_subpath.sub_path_type,
        is_repeat: dv_subpath.is_repeat,
        sub_play_items: vec![dv_subpath.sub_play_items[0].clone()],
    };

    let dv_demux = demux_subpath_dv_el(
        &single_item_subpath,
        |clip| (clip == "00101").then_some(el_m2ts.as_slice()),
        |_| None,
    )
    .expect("demux out-of-mux DV EL SubPath");

    assert_eq!(dv_demux.packets.len(), 1);
    assert_eq!(dv_demux.packets[0].pid, PID_DV_EL);
    assert_eq!(dv_demux.packets[0].pts_90khz, Some(90_112));
    assert_eq!(dv_demux.packets[0].payload, el_payload);

    // Verify encrypted/scrambled packet rejection (strictly unencrypted scope).
    let mut scrambled = el_m2ts[..BDAV_PACKET_SIZE].to_vec();
    scrambled[7] |= 0xC0; // transport_scrambling_control = 11
    let mut demuxer = BdavDemuxer::new(0, 1);
    assert_eq!(
        demuxer.push_packets(&scrambled),
        Err(TsError::ScrambledPacket {
            pid: PID_VIDEO_EL,
            packet_index: 0,
        })
    );
}

#[test]
fn ts_demux_drops_unterminated_zero_length_pes_at_cap() {
    // Regression: a zero-length (unbounded) video PES that never sees its next
    // PUSI grew the per-PID buffer without limit on malformed or truncated clips.
    let mut m2ts = Vec::new();
    let mut cc = 0u8;
    let mut arrival = 0u32;
    let oversized = build_pes_packet(0xE0, 90_000, &vec![0x5A; MAX_PES_BYTES + 4096]);
    assert_eq!(
        &oversized[4..6],
        &[0, 0],
        "PES length field must be unbounded"
    );
    push_bdav_ts_packets(&mut m2ts, PID_VIDEO_BL, &mut cc, &mut arrival, &oversized);
    let next = build_pes_packet(0xE0, 93_003, &[0x11; 300]);
    push_bdav_ts_packets(&mut m2ts, PID_VIDEO_BL, &mut cc, &mut arrival, &next);

    let mut demuxer = BdavDemuxer::new(0, 1);
    let mut packets = demuxer.push_packets(&m2ts).expect("demux oversized PES");
    packets.extend(demuxer.finish());
    assert_eq!(demuxer.oversized_pes_dropped(), 1);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].pts_90khz, Some(93_003));
    assert_eq!(packets[0].payload, vec![0x11; 300]);
}

#[test]
fn ts_demux_reports_hdmv_stream_id_extension() {
    // Regression: TrueHD PIDs carry TrueHD AUs (0x72) and AC-3 core frames
    // (0x76) in separate PES; routing must use the extension, not byte sniffing.
    let mut pes = vec![0x00, 0x00, 0x01, 0xFD, 0x00, 0x00, 0x81, 0x81, 8];
    pes.extend_from_slice(&[0x21, 0x00, 0x05, 0xBF, 0x21]); // PTS 90_000
    pes.extend_from_slice(&[0x01, 0x81, 0x76]); // PES_extension_2: stream_id_extension 0x76
    pes.extend_from_slice(&[0x0B, 0x77, 0x00, 0x00, 0x00, 0x00]);
    let body_len = u16::try_from(pes.len() - 6).unwrap();
    pes[4..6].copy_from_slice(&body_len.to_be_bytes());
    let mut m2ts = Vec::new();
    push_bdav_ts_packets(&mut m2ts, PID_AUDIO_TRUEHD, &mut 0, &mut 0, &pes);

    let packets = BdavDemuxer::new(0, 1).push_packets(&m2ts).expect("demux");
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].pts_90khz, Some(90_000));
    assert_eq!(packets[0].stream_id_extension, Some(0x76));
    assert_eq!(packets[0].payload, [0x0B, 0x77, 0x00, 0x00, 0x00, 0x00]);
}

// ---------------------------------------------------------------------------
// 5. DTS-HD MA 96/192 kHz core+EXSS bundling & core-anchored framing duration
// ---------------------------------------------------------------------------

#[test]
fn dts_hd_96khz_and_192khz_bundling_preserves_core_duration_and_ffalign4() {
    // Regression caught: setting DefaultDuration / cumulative PTS from EXSS nuMaxSampleRate
    // (halving/quartering audio duration) or forgetting FFALIGN(core, 4) zero-padding.
    // Core length 97 bytes is intentionally non-multiple of 4 -> FFALIGN(97, 4) = 100.
    let core_512 = build_dts_core_frame(16, 13, 97); // 48 kHz, 16*32 = 512 samples
    let core_hdr = parse_dts_core_header(&core_512).expect("parse 512-sample core");
    assert_eq!(core_hdr.sample_rate_hz, 48_000);
    assert_eq!(core_hdr.samples_per_frame, 512);
    assert_eq!(core_hdr.channels, 6);

    let xll_chunk = build_xll_header_bytes(24, 24);
    let exss_96k = build_dts_exss_xll_frame(13, 24, 8, true, 0, 0, &xll_chunk); // code 13 = 96 kHz
    let exss_hdr = parse_dts_exss_header(&exss_96k).expect("parse 96 kHz EXSS");
    assert_eq!(exss_hdr.max_sample_rate_hz, Some(96_000));
    assert_eq!(exss_hdr.bit_resolution, Some(24));
    assert_eq!(exss_hdr.total_channels, Some(8));
    assert!(exss_hdr.has_xll);
    assert_eq!(exss_hdr.xll_frame_size, Some(24));

    // Feed core PES and EXSS PES separately; AU must anchor to core PTS (90_000), not EXSS PTS.
    let mut assembler = DtsAssembler::new();
    let pending = assembler.push_pes_payload(&core_512, Some(90_000)).unwrap();
    assert_eq!(pending.len(), 0);
    let aus = assembler
        .push_pes_payload(&exss_96k, Some(99_999))
        .expect("pair EXSS with pending core");
    assert_eq!(aus.len(), 1);
    let au = &aus[0];

    assert_eq!(au.pts_90khz, Some(90_000));
    assert_eq!(au.core_len, 97);
    assert_eq!(au.core_aligned_len, ffalign4(97));
    assert_eq!(au.core_aligned_len, 100);
    assert_eq!(&au.data[97..100], &[0, 0, 0]);
    assert_eq!(&au.data[100..104], &DTS_EXSS_SYNC);
    assert_eq!(au.data.len(), 100 + exss_96k.len());

    // Critical 96 kHz invariant: Matroska SamplingFrequency = 96_000, DefaultDuration = 10_666_667!
    assert_eq!(au.sampling_frequency_hz, 96_000);
    assert_eq!(au.default_duration_ns, 10_666_667);

    // Verify 192 kHz + 1024-sample core framing (DefaultDuration = 21_333_333 ns).
    let core_1024 = build_dts_core_frame(32, 13, 128);
    let exss_192k = build_dts_exss_xll_frame(14, 24, 8, true, 0, 0, &xll_chunk); // code 14 = 192 kHz
    let au_192 = bundle_core_and_exss(&core_1024, Some(&exss_192k), Some(180_000)).unwrap();
    assert_eq!(au_192.sampling_frequency_hz, 192_000);
    assert_eq!(au_192.default_duration_ns, 21_333_333);

    // Cumulative clock stays strictly on core framing with zero truncation drift (3 * 512 / 48kHz = 32ms).
    let mut clock = DtsCoreClock::new(au.core_sample_rate_hz);
    assert_eq!(clock.next_timestamp_ns(au), 0);
    assert_eq!(clock.next_timestamp_ns(au), 10_666_667);
    assert_eq!(clock.next_timestamp_ns(au), 21_333_333);
    assert_eq!(clock.current_timestamp_ns(), 32_000_000);
}

// ---------------------------------------------------------------------------
// 6. DTS-HD MA / DTS:X XLL PBR smoothing-buffer seam overlap guard
// ---------------------------------------------------------------------------

#[test]
fn dts_xll_pbr_forbids_seam_overlap_pruning_while_remaining_pbr_nonzero() {
    // Regression caught: pruning an overlap AU at a PlayItem seam while XLL PBR smoothing
    // buffer still holds unfinished continuation bytes (`remaining_pbr > 0`), causing lossy
    // core fallback or audio mute in segment N+1.
    let core = build_dts_core_frame(16, 13, 96);

    // AU 0 starts a 40-byte logical XLL frame but only delivers 24 bytes in this EXSS packet.
    let xll_open_chunk = build_xll_header_bytes(40, 24);
    let exss_open = build_dts_exss_xll_frame(13, 24, 8, true, 2, 0, &xll_open_chunk);
    let au0 = bundle_core_and_exss(&core, Some(&exss_open), Some(90_000)).unwrap();
    assert_eq!(au0.xll_delay_nframes, 2);
    assert_eq!(au0.xll_frame_size, Some(40));
    assert_eq!(au0.xll_trailing_open_bytes, Some(16));

    // AU 1 carries the remaining 16 continuation bytes (`xll_sync_present = false`).
    let exss_cont = build_dts_exss_xll_frame(13, 24, 8, false, 0, 0, &[0xAB; 16]);
    let au1 = bundle_core_and_exss(&core, Some(&exss_cont), Some(90_960)).unwrap();
    assert!(!au1.xll_sync_present);

    // AU 2 starts a fresh, self-contained 24-byte XLL frame (`xll_sync_offset = 0`).
    let xll_closed_chunk = build_xll_header_bytes(24, 24);
    let exss_closed = build_dts_exss_xll_frame(13, 24, 8, true, 0, 0, &xll_closed_chunk);
    let au2 = bundle_core_and_exss(&core, Some(&exss_closed), Some(91_920)).unwrap();

    let mut pbr = XllPbrState::default();
    assert!(pbr.is_closed());
    pbr.advance(&au0);
    assert_eq!(pbr.remaining_pbr, 16);
    assert_eq!(pbr.xll_delay_nframes, 2);
    assert!(!pbr.is_closed());

    // While remaining_pbr > 0, pruning MUST be forbidden for BOTH continuation and fresh AUs.
    assert!(!can_prune_seam_overlap(&au1, &pbr));
    assert!(!can_prune_seam_overlap(&au2, &pbr));

    // Feed AU 1 to close the active XLL frame cleanly.
    pbr.advance(&au1);
    assert_eq!(pbr.remaining_pbr, 0);
    assert!(pbr.is_closed());

    // Once remaining_pbr == 0, pruning a fresh XLL sync AU (xll_sync_offset == 0) is allowed,
    // while pruning a continuation-only AU (xll_sync_present == false) remains forbidden.
    assert!(can_prune_seam_overlap(&au2, &pbr));
    assert!(!can_prune_seam_overlap(&au1, &pbr));

    // Lossy core-only AU can also be pruned safely when PBR is closed.
    let core_only = bundle_core_and_exss(&core, None, Some(92_880)).unwrap();
    assert!(can_prune_seam_overlap(&core_only, &pbr));
}

// ---------------------------------------------------------------------------
// 7. Blu-ray LPCM (16-bit & 24-bit, 5.1, 7ch odd-pad strip, 7.1, LE swap)
// ---------------------------------------------------------------------------

#[test]
fn lpcm_16bit_and_24bit_5_1_and_7_1_remap_to_little_endian_wav() {
    // Regression caught: emitting big-endian PCM (`A_PCM/INT/BIG`) or failing to remap
    // BD 5.1 / 7.1 speaker order to WAV/Matroska channel order.
    assert_eq!(MATROSKA_CODEC_ID_PCM_LIT, "A_PCM/INT/LIT");

    // --- 16-bit 6ch (5.1, code 9, 48 kHz) ---
    // BD wire order: [0:L, 1:R, 2:C, 3:LS, 4:RS, 5:LFE]
    // Expected WAV:  [L, R, C, LFE, LS, RS] in little-endian.
    let bd_51_16: [u8; 12] = [
        0x11, 0x01, // L
        0x22, 0x02, // R
        0x33, 0x03, // C
        0x44, 0x04, // LS
        0x55, 0x05, // RS
        0x66, 0x06, // LFE
    ];
    let mut pkt_51_16 = vec![0x00, 12, (9 << 4) | 1, (1 << 6) | (1 << 5)];
    pkt_51_16.extend_from_slice(&bd_51_16);
    let conv_51_16 = convert_bd_lpcm_packet(&pkt_51_16).expect("convert 16-bit 5.1");
    assert_eq!(conv_51_16.header.layout, BdLpcmLayout::Surround51);
    assert_eq!(conv_51_16.header.channels, 6);
    assert_eq!(conv_51_16.header.sampling_frequency_hz, 48_000);
    assert_eq!(conv_51_16.header.bits_per_sample, 16);
    assert_eq!(conv_51_16.sample_frames, 1);
    assert_eq!(
        conv_51_16.pcm_le,
        vec![
            0x01, 0x11, // L
            0x02, 0x22, // R
            0x03, 0x33, // C
            0x06, 0x66, // LFE (remapped from slot 5 -> 3)
            0x04, 0x44, // LS  (remapped from slot 3 -> 4)
            0x05, 0x55, // RS  (remapped from slot 4 -> 5)
        ]
    );

    // --- 24-bit 6ch (5.1, code 9, 96 kHz) ---
    let bd_51_24: [u8; 18] = [
        0x10, 0x11, 0x12, // L
        0x20, 0x21, 0x22, // R
        0x30, 0x31, 0x32, // C
        0x40, 0x41, 0x42, // LS
        0x50, 0x51, 0x52, // RS
        0x60, 0x61, 0x62, // LFE
    ];
    let mut pkt_51_24 = vec![0x00, 18, (9 << 4) | 4, 3 << 6];
    pkt_51_24.extend_from_slice(&bd_51_24);
    let conv_51_24 = convert_bd_lpcm_packet(&pkt_51_24).expect("convert 24-bit 5.1");
    assert_eq!(conv_51_24.header.sampling_frequency_hz, 96_000);
    assert_eq!(conv_51_24.header.bits_per_sample, 24);
    assert_eq!(
        conv_51_24.pcm_le,
        vec![
            0x12, 0x11, 0x10, // L
            0x22, 0x21, 0x20, // R
            0x32, 0x31, 0x30, // C
            0x62, 0x61, 0x60, // LFE
            0x42, 0x41, 0x40, // LS
            0x52, 0x51, 0x50, // RS
        ]
    );

    // --- 16-bit 8ch (7.1, code 11) ---
    // BD wire: [0:L, 1:R, 2:C, 3:LS, 4:BL, 5:BR, 6:RS, 7:LFE]
    // WAV 7.1: [L, R, C, LFE, BL, BR, LS, RS]
    let bd_71_16: [u8; 16] = [
        0x11, 0x01, 0x22, 0x02, 0x33, 0x03, 0x44, 0x04, 0x55, 0x05, 0x66, 0x06, 0x77, 0x07, 0x88,
        0x08,
    ];
    let mut pkt_71_16 = vec![0x00, 16, (11 << 4) | 1, 1 << 6];
    pkt_71_16.extend_from_slice(&bd_71_16);
    let conv_71_16 = convert_bd_lpcm_packet(&pkt_71_16).expect("convert 16-bit 7.1");
    assert_eq!(
        conv_71_16.pcm_le,
        vec![
            0x01, 0x11, 0x02, 0x22, 0x03, 0x33, 0x08, 0x88, 0x05, 0x55, 0x06, 0x66, 0x04, 0x44,
            0x07, 0x77,
        ]
    );
}

#[test]
fn lpcm_odd_channel_pad_strip_for_7ch_mono_3ch_and_5ch() {
    // Regression caught: retaining odd-channel trailing pad slots on BD LPCM streams
    // (1ch->2, 3ch->4, 5ch->6, 7ch->8) or failing to remap 7ch channels into WAV order.
    // --- 16-bit 7ch (code 10, odd-channel padded to 8 wire slots) ---
    // BD wire order: [0:L, 1:R, 2:C, 3:LS, 4:BL, 5:BR, 6:RS, 7:pad]
    // Expected WAV:  [L, R, C, BL, BR, LS, RS] with slot 7 stripped (14 bytes, NOT 16).
    let bd_7ch_16: [u8; 16] = [
        0x11, 0x01, // 0: L
        0x22, 0x02, // 1: R
        0x33, 0x03, // 2: C
        0x44, 0x04, // 3: LS
        0x55, 0x05, // 4: BL
        0x66, 0x06, // 5: BR
        0x77, 0x07, // 6: RS
        0xDE, 0xAD, // 7: trailing odd-channel pad (must be stripped)
    ];
    let mut pkt_7ch_16 = vec![0x00, 16, (10 << 4) | 1, 1 << 6];
    pkt_7ch_16.extend_from_slice(&bd_7ch_16);
    let conv_7ch_16 = convert_bd_lpcm_packet(&pkt_7ch_16).expect("convert 16-bit 7ch");
    assert_eq!(conv_7ch_16.header.channels, 7);
    assert_eq!(conv_7ch_16.header.wire_channels, 8);
    assert!(conv_7ch_16.header.layout.has_odd_channel_pad());
    assert_eq!(conv_7ch_16.pcm_le.len(), 14);
    assert_eq!(
        conv_7ch_16.pcm_le,
        vec![
            0x01, 0x11, // L
            0x02, 0x22, // R
            0x03, 0x33, // C
            0x05, 0x55, // BL (slot 4)
            0x06, 0x66, // BR (slot 5)
            0x04, 0x44, // LS (slot 3)
            0x07, 0x77, // RS (slot 6)
        ]
    );

    // --- 24-bit 7ch (code 10, 192 kHz, 24 wire bytes -> 21 WAV bytes) ---
    let bd_7ch_24: [u8; 24] = [
        0x10, 0x11, 0x12, 0x20, 0x21, 0x22, 0x30, 0x31, 0x32, 0x40, 0x41, 0x42, 0x50, 0x51, 0x52,
        0x60, 0x61, 0x62, 0x70, 0x71, 0x72, 0x00, 0x00, 0x00,
    ];
    let mut pkt_7ch_24 = vec![0x00, 24, (10 << 4) | 5, 3 << 6];
    pkt_7ch_24.extend_from_slice(&bd_7ch_24);
    let conv_7ch_24 = convert_bd_lpcm_packet(&pkt_7ch_24).expect("convert 24-bit 7ch");
    assert_eq!(conv_7ch_24.header.sampling_frequency_hz, 192_000);
    assert_eq!(conv_7ch_24.pcm_le.len(), 21);
    assert_eq!(
        conv_7ch_24.pcm_le,
        vec![
            0x12, 0x11, 0x10, 0x22, 0x21, 0x20, 0x32, 0x31, 0x30, 0x52, 0x51, 0x50, 0x62, 0x61,
            0x60, 0x42, 0x41, 0x40, 0x72, 0x71, 0x70,
        ]
    );

    // --- Mono (1ch padded to 2) & 5.0 (5ch padded to 6) strip trailing pad ---
    let pkt_mono = vec![0x00, 4, (1 << 4) | 1, 1 << 6, 0xAB, 0xCD, 0xFF, 0xEE];
    let conv_mono = convert_bd_lpcm_packet(&pkt_mono).expect("convert mono");
    assert_eq!(conv_mono.pcm_le, vec![0xCD, 0xAB]);

    let pkt_50 = vec![
        0x00,
        12,
        (8 << 4) | 1,
        1 << 6,
        0x11,
        0x01,
        0x22,
        0x02,
        0x33,
        0x03,
        0x44,
        0x04,
        0x55,
        0x05,
        0xBE,
        0xEF,
    ];
    let conv_50 = convert_bd_lpcm_packet(&pkt_50).expect("convert 5.0");
    assert_eq!(
        conv_50.pcm_le,
        vec![0x01, 0x11, 0x02, 0x22, 0x03, 0x33, 0x04, 0x44, 0x05, 0x55]
    );

    // Reject unsupported channel_assignment code (e.g. reserved code 2).
    assert_eq!(
        parse_lpcm_header(&[0x00, 0x04, (2 << 4) | 1, 1 << 6]),
        Err(LpcmError::UnsupportedChannelAssignment(2))
    );
}
