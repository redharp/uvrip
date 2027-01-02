//! Unencrypted synthetic BDMV builder (`PLAYLIST/*.mpls`, `CLIPINF/*.clpi`,
//! 192-byte BDAV `STREAM/*.m2ts`) plus the `bdav_branch_synth` preset (5
//! `PlayItems` + decoy playlists + out-of-mux DV EL `SubPath` + `EP_map`).

use std::collections::BTreeMap;

use serde::Serialize;

use crate::mlp::{build_truehd_access_unit, SubstreamBuildConfig};
use crate::udf250::{Udf250Builder, Udf250Volume};

/// BDAV source packet size (4-byte `TP_extra_header` + 188-byte MPEG-2 TS).
pub const BDAV_PACKET_SIZE: usize = 192;

/// Primary HEVC video PID in BDAV streams.
pub const PID_VIDEO_BL: u16 = 0x1011;
/// Out-of-mux / secondary Dolby Vision EL PID.
pub const PID_VIDEO_EL: u16 = 0x1015;
/// Primary `TrueHD` + interleaved AC-3 audio PID.
pub const PID_AUDIO_TRUEHD: u16 = 0x1100;
/// Primary PGS subtitle PID.
pub const PID_SUBTITLE_PGS: u16 = 0x1200;
/// Synthetic Pure Audio Blu-ray primary LPCM audio PID (`24-bit / 48 kHz 2.0`).
pub const PID_PURE_AUDIO_LPCM: u16 = 0x1100;
/// Synthetic Pure Audio Blu-ray Dolby `TrueHD` / Atmos audio PID.
pub const PID_PURE_AUDIO_TRUEHD: u16 = 0x1101;
/// Synthetic Pure Audio Blu-ray DTS-HD Master Audio PID.
pub const PID_PURE_AUDIO_DTS_HD_MA: u16 = 0x1102;

/// MPLS `STN_table` stream entry descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StnStream {
    pub pid: u16,
    pub coding_type: u8,
    pub lang: [u8; 3],
}

/// MPLS `PlayItem` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlayItemSpec {
    pub clip_name: String,
    /// `1` = non-seamless, `5` = seamless, `6` = seamless bridge.
    pub connection_condition: u8,
    /// 45 kHz start PTS.
    pub in_time: u32,
    /// 45 kHz end PTS.
    pub out_time: u32,
    pub video_streams: Vec<StnStream>,
    pub audio_streams: Vec<StnStream>,
    pub pg_streams: Vec<StnStream>,
}

/// MPLS `SubPlayItem` descriptor inside a `SubPath`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubPlayItemSpec {
    pub clip_name: String,
    pub connection_condition: u8,
    pub in_time: u32,
    pub out_time: u32,
    pub sync_play_item_id: u16,
    pub sync_start_pts: u32,
}

/// MPLS `SubPath` descriptor (e.g. `sub_path_type = 10` for out-of-mux DV EL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubPathSpec {
    pub sub_path_type: u8,
    pub is_repeat: bool,
    pub sub_play_items: Vec<SubPlayItemSpec>,
}

/// Complete MPLS specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MplsSpec {
    pub play_items: Vec<PlayItemSpec>,
    pub sub_paths: Vec<SubPathSpec>,
}

impl MplsSpec {
    /// Serializes this playlist specification as compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// Single `EP_map` entry (PTS in 45 kHz ticks + BDAV Source Packet Number).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EpMapEntry {
    pub pts_45khz: u32,
    pub spn: u32,
}

/// Complete synthetic unencrypted BDMV disc tree.
#[derive(Debug, Clone)]
pub struct BdmvDisc {
    pub volume_label: String,
    /// Relative paths under disc root (e.g. `"BDMV/PLAYLIST/00800.mpls"`).
    pub files: BTreeMap<String, Vec<u8>>,
}

impl BdmvDisc {
    /// Packages all BDMV files into a sparse unencrypted UDF 2.50 volume.
    #[must_use]
    pub fn to_udf250_volume(&self) -> Udf250Volume {
        let mut builder = Udf250Builder::new(&self.volume_label);
        for (path, data) in &self.files {
            builder.add_file(path, data.clone());
        }
        builder.build()
    }
}

/// Encodes a synthetic `MPLS0200` playlist with `PlayItem`s, per-PlayItem
/// `STN_table`, `connection_condition`, `SubPath`s, and `PlayListMark`s.
#[must_use]
pub fn encode_mpls(spec: &MplsSpec) -> Vec<u8> {
    // AppInfoPlayList at offset 40 (length-prefixed: 4-byte len + 14-byte body = 18 bytes).
    let mut app_info = Vec::new();
    app_info.extend_from_slice(&14u32.to_be_bytes());
    app_info.extend_from_slice(&[0u8; 14]);

    let playlist_start: u32 = 40 + app_info.len() as u32;

    let mut pl_body = Vec::new();
    pl_body.extend_from_slice(&0u16.to_be_bytes()); // reserved
    pl_body.extend_from_slice(&(spec.play_items.len() as u16).to_be_bytes());
    pl_body.extend_from_slice(&(spec.sub_paths.len() as u16).to_be_bytes());

    for item in &spec.play_items {
        encode_play_item(&mut pl_body, item);
    }
    for sp in &spec.sub_paths {
        encode_sub_path(&mut pl_body, sp);
    }

    let mut playlist_section = Vec::with_capacity(4 + pl_body.len());
    playlist_section.extend_from_slice(&(pl_body.len() as u32).to_be_bytes());
    playlist_section.extend_from_slice(&pl_body);

    let mark_start = playlist_start + playlist_section.len() as u32;
    let mut mark_body = Vec::new();
    mark_body.extend_from_slice(&(spec.play_items.len() as u16).to_be_bytes());
    for (idx, item) in spec.play_items.iter().enumerate() {
        mark_body.push(0); // reserved
        mark_body.push(1); // mark_type = entry mark (chapter)
        mark_body.extend_from_slice(&(idx as u16).to_be_bytes());
        mark_body.extend_from_slice(&item.in_time.to_be_bytes());
        mark_body.extend_from_slice(&0xFFFFu16.to_be_bytes());
        mark_body.extend_from_slice(&0u32.to_be_bytes());
    }
    let mut mark_section = Vec::with_capacity(4 + mark_body.len());
    mark_section.extend_from_slice(&(mark_body.len() as u32).to_be_bytes());
    mark_section.extend_from_slice(&mark_body);

    let mut out = Vec::new();
    out.extend_from_slice(b"MPLS0200");
    out.extend_from_slice(&playlist_start.to_be_bytes());
    out.extend_from_slice(&mark_start.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // extension_data_start_address
    out.extend_from_slice(&[0u8; 20]);
    out.extend_from_slice(&app_info);
    out.extend_from_slice(&playlist_section);
    out.extend_from_slice(&mark_section);
    out
}

fn encode_play_item(pl_body: &mut Vec<u8>, item: &PlayItemSpec) {
    let mut pi = Vec::new();
    let mut clip_id = [b'0'; 5];
    let src = item.clip_name.as_bytes();
    let copy_len = src.len().min(5);
    clip_id[..copy_len].copy_from_slice(&src[..copy_len]);
    pi.extend_from_slice(&clip_id);
    pi.extend_from_slice(b"M2TS");
    // reserved(11) + is_multi_angle(1) + connection_condition(4)
    let cc_word = u16::from(item.connection_condition & 0x0F);
    pi.extend_from_slice(&cc_word.to_be_bytes());
    pi.push(0); // ref_to_stc_id
    pi.extend_from_slice(&item.in_time.to_be_bytes());
    pi.extend_from_slice(&item.out_time.to_be_bytes());
    pi.extend_from_slice(&[0u8; 8]); // UO_mask_table
    pi.push(0); // random_access_flag
    pi.push(0); // still_mode
    pi.extend_from_slice(&0u16.to_be_bytes()); // still_time

    // STN_table
    let mut stn = Vec::new();
    stn.extend_from_slice(&0u16.to_be_bytes()); // reserved
    stn.push(item.video_streams.len() as u8);
    stn.push(item.audio_streams.len() as u8);
    stn.push(item.pg_streams.len() as u8);
    stn.extend_from_slice(&[0u8; 5]); // ig, sec_aud, sec_vid, pip_pg, dv
    stn.extend_from_slice(&[0u8; 4]); // reserved
    for stream in item
        .video_streams
        .iter()
        .chain(item.audio_streams.iter())
        .chain(item.pg_streams.iter())
    {
        stn.push(9);
        stn.push(1);
        stn.extend_from_slice(&stream.pid.to_be_bytes());
        stn.extend_from_slice(&[0u8; 6]);
        stn.push(5);
        stn.push(stream.coding_type);
        stn.push(0x11);
        stn.extend_from_slice(&stream.lang);
    }
    pi.extend_from_slice(&(stn.len() as u16).to_be_bytes());
    pi.extend_from_slice(&stn);

    pl_body.extend_from_slice(&(pi.len() as u16).to_be_bytes());
    pl_body.extend_from_slice(&pi);
}

fn encode_sub_path(pl_body: &mut Vec<u8>, sp: &SubPathSpec) {
    let mut sp_body = Vec::new();
    sp_body.push(0); // reserved
    sp_body.push(sp.sub_path_type);
    sp_body.extend_from_slice(&u16::from(sp.is_repeat).to_be_bytes());
    sp_body.push(0); // reserved
    sp_body.push(sp.sub_play_items.len() as u8);
    for spi in &sp.sub_play_items {
        let mut b = Vec::new();
        let mut clip_id = [b'0'; 5];
        let src = spi.clip_name.as_bytes();
        let copy_len = src.len().min(5);
        clip_id[..copy_len].copy_from_slice(&src[..copy_len]);
        b.extend_from_slice(&clip_id);
        b.extend_from_slice(b"M2TS");
        let flags = u32::from(spi.connection_condition & 0x0F) << 1;
        b.extend_from_slice(&flags.to_be_bytes());
        b.push(0); // ref_to_stc_id
        b.extend_from_slice(&spi.in_time.to_be_bytes());
        b.extend_from_slice(&spi.out_time.to_be_bytes());
        b.extend_from_slice(&spi.sync_play_item_id.to_be_bytes());
        b.extend_from_slice(&spi.sync_start_pts.to_be_bytes());

        sp_body.extend_from_slice(&(b.len() as u16).to_be_bytes());
        sp_body.extend_from_slice(&b);
    }
    pl_body.extend_from_slice(&(sp_body.len() as u32).to_be_bytes());
    pl_body.extend_from_slice(&sp_body);
}

/// Parses an `MPLS0200`/`MPLS0300` byte slice back into an `MplsSpec`.
pub fn parse_mpls(bytes: &[u8]) -> Result<MplsSpec, String> {
    if bytes.len() < 40 || (&bytes[0..8] != b"MPLS0200" && &bytes[0..8] != b"MPLS0300") {
        return Err("invalid MPLS header magic".to_owned());
    }
    let playlist_start = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if playlist_start + 10 > bytes.len() {
        return Err("MPLS playlist section truncated".to_owned());
    }
    let section_len = u32::from_be_bytes(
        bytes[playlist_start..playlist_start + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let pl_end = playlist_start + 4 + section_len;
    if pl_end > bytes.len() {
        return Err("MPLS playlist length exceeds buffer".to_owned());
    }
    let mut pos = playlist_start + 6; // skip len(4) + reserved(2)
    let num_play_items = usize::from(u16::from_be_bytes(bytes[pos..pos + 2].try_into().unwrap()));
    let num_sub_paths = usize::from(u16::from_be_bytes(
        bytes[pos + 2..pos + 4].try_into().unwrap(),
    ));
    pos += 4;

    let mut play_items = Vec::with_capacity(num_play_items);
    for _ in 0..num_play_items {
        play_items.push(parse_play_item(bytes, &mut pos, pl_end)?);
    }

    let mut sub_paths = Vec::with_capacity(num_sub_paths);
    for _ in 0..num_sub_paths {
        sub_paths.push(parse_sub_path(bytes, &mut pos, pl_end)?);
    }

    Ok(MplsSpec {
        play_items,
        sub_paths,
    })
}

fn parse_play_item(bytes: &[u8], pos: &mut usize, pl_end: usize) -> Result<PlayItemSpec, String> {
    if *pos + 2 > pl_end {
        return Err("truncated PlayItem length".to_owned());
    }
    let item_len = usize::from(u16::from_be_bytes(
        bytes[*pos..*pos + 2].try_into().unwrap(),
    ));
    *pos += 2;
    if *pos + item_len > pl_end || item_len < 34 {
        return Err("truncated PlayItem payload".to_owned());
    }
    let pi = &bytes[*pos..*pos + item_len];
    *pos += item_len;

    let clip_name = String::from_utf8_lossy(&pi[0..5]).into_owned();
    let cc_word = u16::from_be_bytes([pi[9], pi[10]]);
    let connection_condition = (cc_word & 0x0F) as u8;
    let in_time = u32::from_be_bytes(pi[12..16].try_into().unwrap());
    let out_time = u32::from_be_bytes(pi[16..20].try_into().unwrap());

    let stn_len = usize::from(u16::from_be_bytes([pi[32], pi[33]]));
    if 34 + stn_len > pi.len() || stn_len < 14 {
        return Err("truncated STN table".to_owned());
    }
    let stn = &pi[34..34 + stn_len];
    let num_v = usize::from(stn[2]);
    let num_a = usize::from(stn[3]);
    let num_pg = usize::from(stn[4]);
    let mut spos = 14usize;
    let video_streams = parse_stn_streams(stn, &mut spos, num_v)?;
    let audio_streams = parse_stn_streams(stn, &mut spos, num_a)?;
    let pg_streams = parse_stn_streams(stn, &mut spos, num_pg)?;

    Ok(PlayItemSpec {
        clip_name,
        connection_condition,
        in_time,
        out_time,
        video_streams,
        audio_streams,
        pg_streams,
    })
}

fn parse_stn_streams(stn: &[u8], spos: &mut usize, count: usize) -> Result<Vec<StnStream>, String> {
    let mut list = Vec::with_capacity(count);
    for _ in 0..count {
        if *spos >= stn.len() {
            return Err("truncated STN entry".to_owned());
        }
        let entry_len = usize::from(stn[*spos]);
        *spos += 1;
        if *spos + entry_len > stn.len() || entry_len < 3 {
            return Err("truncated STN stream entry".to_owned());
        }
        let pid = u16::from_be_bytes([stn[*spos + 1], stn[*spos + 2]]);
        *spos += entry_len;
        if *spos >= stn.len() {
            return Err("truncated STN attrs len".to_owned());
        }
        let attr_len = usize::from(stn[*spos]);
        *spos += 1;
        if *spos + attr_len > stn.len() || attr_len < 5 {
            return Err("truncated STN attrs".to_owned());
        }
        let coding_type = stn[*spos];
        let lang = [stn[*spos + 2], stn[*spos + 3], stn[*spos + 4]];
        *spos += attr_len;
        list.push(StnStream {
            pid,
            coding_type,
            lang,
        });
    }
    Ok(list)
}

fn parse_sub_path(bytes: &[u8], pos: &mut usize, pl_end: usize) -> Result<SubPathSpec, String> {
    if *pos + 4 > pl_end {
        return Err("truncated SubPath length".to_owned());
    }
    let path_len = u32::from_be_bytes(bytes[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if *pos + path_len > pl_end || path_len < 6 {
        return Err("truncated SubPath payload".to_owned());
    }
    let sp = &bytes[*pos..*pos + path_len];
    *pos += path_len;

    let sub_path_type = sp[1];
    let is_repeat = (u16::from_be_bytes([sp[2], sp[3]]) & 1) != 0;
    let num_spi = usize::from(sp[5]);
    let mut p = 6usize;
    let mut sub_play_items = Vec::with_capacity(num_spi);
    for _ in 0..num_spi {
        if p + 2 > sp.len() {
            return Err("truncated SubPlayItem length".to_owned());
        }
        let sub_item_len = usize::from(u16::from_be_bytes([sp[p], sp[p + 1]]));
        p += 2;
        if p + sub_item_len > sp.len() || sub_item_len < 28 {
            return Err("truncated SubPlayItem payload".to_owned());
        }
        let b = &sp[p..p + sub_item_len];
        p += sub_item_len;
        let clip_name = String::from_utf8_lossy(&b[0..5]).into_owned();
        let flags = u32::from_be_bytes(b[9..13].try_into().unwrap());
        let connection_condition = ((flags >> 1) & 0x0F) as u8;
        let in_time = u32::from_be_bytes(b[14..18].try_into().unwrap());
        let out_time = u32::from_be_bytes(b[18..22].try_into().unwrap());
        let sync_play_item_id = u16::from_be_bytes([b[22], b[23]]);
        let sync_start_pts = u32::from_be_bytes(b[24..28].try_into().unwrap());
        sub_play_items.push(SubPlayItemSpec {
            clip_name,
            connection_condition,
            in_time,
            out_time,
            sync_play_item_id,
            sync_start_pts,
        });
    }
    Ok(SubPathSpec {
        sub_path_type,
        is_repeat,
        sub_play_items,
    })
}

/// Encodes a synthetic `HDMV0200` CLPI file containing a real coarse+fine
/// `EP_map` (`spn = (coarse.spn_ep & !0x1_FFFF) | fine.spn_ep`) for `stream_pid`.
#[must_use]
pub fn encode_clpi(stream_pid: u16, entries: &[EpMapEntry]) -> Vec<u8> {
    // Minimal ClipInfo(16B) + SequenceInfo(8B) + ProgramInfo(8B) before CPI.
    let clip_info = [0u8; 16];
    let seq_info_start: u32 = 40 + clip_info.len() as u32;
    let seq_info = 4u32.to_be_bytes();
    let prog_info_start: u32 = seq_info_start + 8;
    let prog_info = 4u32.to_be_bytes();
    let cpi_start: u32 = prog_info_start + 8;

    // Build EP_map_for_one_stream_pid (1 coarse entry per unique high-bit prefix,
    // plus 1 fine entry per EpMapEntry).
    let mut coarse_entries: Vec<(u32, u32)> = Vec::new();
    let mut fine_entries: Vec<u32> = Vec::new();

    for (fine_idx, entry) in entries.iter().enumerate() {
        // Convert 45 kHz PTS to 90 kHz representation used by Blu-ray EP_map:
        // coarse holds bits [32:19] (14 bits), fine holds bits [19:9] (11 bits).
        let pts_90k = u64::from(entry.pts_45khz) << 1;
        let pts_coarse = ((pts_90k >> 19) & 0x3FFF) as u32;
        let pts_fine = ((pts_90k >> 9) & 0x07FF) as u32;
        let spn_coarse = entry.spn & !0x1_FFFF;
        let spn_fine = entry.spn & 0x1_FFFF;

        let need_new_coarse = coarse_entries.last().is_none_or(|&(prev_w0, prev_spn)| {
            (prev_w0 & 0x3FFF) != pts_coarse || prev_spn != spn_coarse
        });
        if need_new_coarse {
            let w0 = ((fine_idx as u32) << 14) | pts_coarse;
            coarse_entries.push((w0, spn_coarse));
        }
        let fine_word = (pts_fine << 17) | spn_fine;
        fine_entries.push(fine_word);
    }

    // EP_map_for_one_stream_pid layout:
    //   0..4                     : ep_fine_table_start_address (relative to this table)
    //   4 .. 4 + 8*coarse.len()  : coarse table
    //   fine_start ..            : fine table
    let fine_table_start = (4 + 8 * coarse_entries.len()) as u32;
    let mut pid_ep_table = Vec::new();
    pid_ep_table.extend_from_slice(&fine_table_start.to_be_bytes());
    for &(w0, spn_coarse) in &coarse_entries {
        pid_ep_table.extend_from_slice(&w0.to_be_bytes());
        pid_ep_table.extend_from_slice(&spn_coarse.to_be_bytes());
    }
    for &fw in &fine_entries {
        pid_ep_table.extend_from_slice(&fw.to_be_bytes());
    }

    // EP_map layout (relative to start of EP_map at cpi_body + 2):
    //   0     : reserved (0)
    //   1     : number_of_stream_pid_entries (1)
    //   2..14 : 12-byte PID entry:
    //           stream_pid(2),
    //           reserved(10) | ep_stream_type(4)=1 | num_coarse(16) | num_fine(18) -> 6 bytes,
    //           ep_map_for_one_stream_pid_start_address(4)
    let ep_table_rel_start: u32 = 14;
    let mut ep_map = Vec::new();
    ep_map.push(0); // reserved
    ep_map.push(1); // 1 stream PID entry
    ep_map.extend_from_slice(&stream_pid.to_be_bytes());
    let packed_48: u64 = (1u64 << 34)
        | ((coarse_entries.len() as u64 & 0xFFFF) << 18)
        | (fine_entries.len() as u64 & 0x3_FFFF);
    let packed_be = packed_48.to_be_bytes();
    ep_map.extend_from_slice(&packed_be[2..8]);
    ep_map.extend_from_slice(&ep_table_rel_start.to_be_bytes());
    ep_map.extend_from_slice(&pid_ep_table);

    // CPI section: length(4) + reserved(1) + cpi_type(1=EP_map) + ep_map.
    let cpi_body_len = (2 + ep_map.len()) as u32;
    let mut cpi = Vec::new();
    cpi.extend_from_slice(&cpi_body_len.to_be_bytes());
    cpi.push(0); // reserved
    cpi.push(1); // cpi_type = 1 (EP_map)
    cpi.extend_from_slice(&ep_map);

    let mut out = Vec::new();
    out.extend_from_slice(b"HDMV0200");
    out.extend_from_slice(&seq_info_start.to_be_bytes());
    out.extend_from_slice(&prog_info_start.to_be_bytes());
    out.extend_from_slice(&cpi_start.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // clip_mark_start
    out.extend_from_slice(&0u32.to_be_bytes()); // ext_data_start
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(&clip_info);
    out.extend_from_slice(&seq_info);
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&prog_info);
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&cpi);
    out
}

/// Parses `EP_map` entries from a `CLPI` byte slice, returning `(stream_pid, entries)`
/// using the Blu-ray coarse+fine reconstruction formula:
/// `spn = (coarse.spn_ep & !0x1_FFFF) | fine.spn_ep`.
pub fn parse_clpi_ep_map(bytes: &[u8]) -> Result<(u16, Vec<EpMapEntry>), String> {
    if bytes.len() < 40 || (&bytes[0..8] != b"HDMV0200" && &bytes[0..8] != b"HDMV0300") {
        return Err("invalid CLPI header magic".to_owned());
    }
    let cpi_start = u32::from_be_bytes(bytes[16..20].try_into().unwrap()) as usize;
    if cpi_start + 6 > bytes.len() {
        return Err("truncated CLPI CPI header".to_owned());
    }
    let cpi_len = u32::from_be_bytes(bytes[cpi_start..cpi_start + 4].try_into().unwrap()) as usize;
    if cpi_start + 4 + cpi_len > bytes.len() || bytes[cpi_start + 5] != 1 {
        return Err("missing or unsupported CPI EP_map".to_owned());
    }
    let ep_base = cpi_start + 6;
    if ep_base + 14 > bytes.len() {
        return Err("truncated EP_map PID header".to_owned());
    }
    let num_pids = bytes[ep_base + 1];
    if num_pids == 0 {
        return Err("EP_map contains 0 stream PIDs".to_owned());
    }
    let stream_pid = u16::from_be_bytes([bytes[ep_base + 2], bytes[ep_base + 3]]);
    let mut packed_be = [0u8; 8];
    packed_be[2..8].copy_from_slice(&bytes[ep_base + 4..ep_base + 10]);
    let packed_48 = u64::from_be_bytes(packed_be);
    let num_coarse = ((packed_48 >> 18) & 0xFFFF) as usize;
    let num_fine = (packed_48 & 0x3_FFFF) as usize;
    let table_rel =
        u32::from_be_bytes(bytes[ep_base + 10..ep_base + 14].try_into().unwrap()) as usize;
    let table_start = ep_base + table_rel;
    if table_start + 4 + num_coarse * 8 > bytes.len() {
        return Err("truncated EP_map coarse table".to_owned());
    }
    let fine_rel =
        u32::from_be_bytes(bytes[table_start..table_start + 4].try_into().unwrap()) as usize;
    let fine_start = table_start + fine_rel;
    if fine_start + num_fine * 4 > bytes.len() {
        return Err("truncated EP_map fine table".to_owned());
    }

    let mut coarse = Vec::with_capacity(num_coarse);
    for i in 0..num_coarse {
        let off = table_start + 4 + i * 8;
        let w0 = u32::from_be_bytes(bytes[off..off + 4].try_into().unwrap());
        let spn_coarse = u32::from_be_bytes(bytes[off + 4..off + 8].try_into().unwrap());
        let ref_fine = (w0 >> 14) as usize;
        let pts_coarse = w0 & 0x3FFF;
        coarse.push((ref_fine, pts_coarse, spn_coarse));
    }

    let mut entries = Vec::with_capacity(num_fine);
    for fine_idx in 0..num_fine {
        // Find the latest coarse entry whose ref_fine <= fine_idx.
        let &(_, pts_coarse, spn_coarse) = coarse
            .iter()
            .rev()
            .find(|&&(ref_fine, _, _)| ref_fine <= fine_idx)
            .ok_or_else(|| "missing coarse EP_map entry for fine index".to_owned())?;
        let foff = fine_start + fine_idx * 4;
        let fw = u32::from_be_bytes(bytes[foff..foff + 4].try_into().unwrap());
        let pts_fine = (fw >> 17) & 0x07FF;
        let spn_fine = fw & 0x1_FFFF;

        let spn = (spn_coarse & !0x1_FFFF) | spn_fine;
        let pts_90k = (u64::from(pts_coarse) << 19) | (u64::from(pts_fine) << 9);
        let pts_45khz = (pts_90k >> 1) as u32;
        entries.push(EpMapEntry { pts_45khz, spn });
    }
    Ok((stream_pid, entries))
}

/// Encodes a 5-byte MPEG-2 PES PTS timestamp (90 kHz ticks).
fn encode_pes_pts(pts_90khz: u64) -> [u8; 5] {
    let p = pts_90khz & 0x1_FFFF_FFFF;
    [
        0x21 | (((p >> 30) as u8 & 0x07) << 1),
        ((p >> 22) & 0xFF) as u8,
        0x01 | (((p >> 15) as u8 & 0x7F) << 1),
        ((p >> 7) & 0xFF) as u8,
        0x01 | (((p & 0x7F) as u8) << 1),
    ]
}

/// Builds a PES packet (`0x00 0x00 0x01 stream_id ...`) with a 90 kHz PTS header.
#[must_use]
pub fn build_pes_packet(stream_id: u8, pts_90khz: u64, elementary_payload: &[u8]) -> Vec<u8> {
    let pts = encode_pes_pts(pts_90khz);
    let pes_body_len = 3 + pts.len() + elementary_payload.len();
    let pes_len_field = u16::try_from(pes_body_len).unwrap_or(0);
    let mut out = Vec::with_capacity(6 + pes_body_len);
    out.extend_from_slice(&[0x00, 0x00, 0x01, stream_id]);
    out.extend_from_slice(&pes_len_field.to_be_bytes());
    out.push(0x80); // '10' marker
    out.push(0x80); // PTS_DTS_flags = 10 (PTS only)
    out.push(5); // PES_header_data_length = 5
    out.extend_from_slice(&pts);
    out.extend_from_slice(elementary_payload);
    out
}

/// Packetizes a payload into 192-byte unencrypted BDAV source packets
/// (`CPI = 00`, 30-bit arrival timestamp, 188-byte TS packet starting with `0x47`).
pub fn push_bdav_ts_packets(
    out: &mut Vec<u8>,
    pid: u16,
    continuity: &mut u8,
    arrival_ts: &mut u32,
    payload: &[u8],
) {
    let mut offset = 0usize;
    let mut first = true;
    while offset < payload.len() || first {
        let mut pkt = [0xFFu8; BDAV_PACKET_SIZE];
        // 4-byte TP_extra_header: CPI=00 (unencrypted) + 30-bit arrival timestamp.
        let hdr = *arrival_ts & 0x3FFF_FFFF;
        pkt[0..4].copy_from_slice(&hdr.to_be_bytes());
        *arrival_ts = arrival_ts.wrapping_add(192);

        // 188-byte MPEG-2 TS packet starting at pkt[4].
        pkt[4] = 0x47;
        let pusi_bit = if first { 0x40 } else { 0x00 };
        pkt[5] = pusi_bit | ((pid >> 8) as u8 & 0x1F);
        pkt[6] = (pid & 0xFF) as u8;

        let remaining = payload.len() - offset;
        if remaining >= 184 {
            pkt[7] = 0x10 | (*continuity & 0x0F); // payload only
            pkt[8..192].copy_from_slice(&payload[offset..offset + 184]);
            offset += 184;
        } else {
            // Adaptation field stuffing to pad the final TS packet to 188 bytes.
            let stuff_total = 184 - remaining;
            pkt[7] = 0x30 | (*continuity & 0x0F); // adaptation + payload
            pkt[8] = (stuff_total - 1) as u8; // adaptation_field_length
            if stuff_total >= 2 {
                pkt[9] = 0x00; // flags
            }
            let payload_start = 8 + stuff_total;
            pkt[payload_start..192].copy_from_slice(&payload[offset..]);
            offset = payload.len();
        }
        *continuity = (*continuity + 1) & 0x0F;
        first = false;
        out.extend_from_slice(&pkt);
    }
}

/// Parsed summary of a single 192-byte BDAV source packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BdavPacketHeader {
    pub cpi: u8,
    pub arrival_timestamp: u32,
    pub pusi: bool,
    pub pid: u16,
    pub continuity_counter: u8,
}

/// Validates and parses all 192-byte BDAV packets in an `.m2ts` buffer.
pub fn parse_bdav_packets(m2ts: &[u8]) -> Result<Vec<BdavPacketHeader>, String> {
    if !m2ts.len().is_multiple_of(BDAV_PACKET_SIZE) {
        return Err(format!(
            "m2ts length {} is not a multiple of {BDAV_PACKET_SIZE}",
            m2ts.len()
        ));
    }
    let (chunks, _) = m2ts.as_chunks::<BDAV_PACKET_SIZE>();
    let mut headers = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        if chunk[4] != 0x47 {
            return Err(format!("missing 0x47 sync byte at BDAV packet {idx}"));
        }
        let tp_extra = u32::from_be_bytes(chunk[0..4].try_into().unwrap());
        let cpi = ((tp_extra >> 30) & 0x03) as u8;
        let arrival_timestamp = tp_extra & 0x3FFF_FFFF;
        let pusi = (chunk[5] & 0x40) != 0;
        let pid = u16::from_be_bytes([chunk[5] & 0x1F, chunk[6]]);
        let continuity_counter = chunk[7] & 0x0F;
        headers.push(BdavPacketHeader {
            cpi,
            arrival_timestamp,
            pusi,
            pid,
            continuity_counter,
        });
    }
    Ok(headers)
}

/// Builds a synthetic unencrypted `.m2ts` clip (PAT, PMT, HEVC IDR PES, `TrueHD` +
/// interleaved `0x0B77` AC-3 core PES, PGS PES) and returns `(m2ts_bytes, ep_map)`.
#[must_use]
pub fn build_synthetic_m2ts_clip(
    start_pts_45khz: u32,
    clip_seed: u16,
) -> (Vec<u8>, Vec<EpMapEntry>) {
    let mut m2ts = Vec::new();
    let mut arrival = 1000u32;
    let mut assoc_table_cc = 0u8;
    let mut program_map_cc = 0u8;
    let mut video_cc = 0u8;
    let mut audio_cc = 0u8;
    let mut pgs_cc = 0u8;

    // Minimal PAT (PID 0x0000) pointing Program 1 -> PMT PID 0x0100.
    let pat = [
        0x00, 0x00, 0xB0, 0x0D, 0x00, 0x01, 0xC1, 0x00, 0x00, 0x00, 0x01, 0xE1, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    push_bdav_ts_packets(&mut m2ts, 0x0000, &mut assoc_table_cc, &mut arrival, &pat);

    // Minimal PMT (PID 0x0100) referencing Video 0x1011, Audio 0x1100, PGS 0x1200.
    let pmt = [
        0x00, 0x02, 0xB0, 0x1B, 0x00, 0x01, 0xC1, 0x00, 0x00, 0xF0, 0x11, 0xF0, 0x00, 0x24, 0xF0,
        0x11, 0xF0, 0x00, 0x83, 0xF1, 0x00, 0xF0, 0x00, 0x90, 0xF2, 0x00, 0xF0, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    push_bdav_ts_packets(&mut m2ts, 0x0100, &mut program_map_cc, &mut arrival, &pmt);

    let mut ep_entries = Vec::new();

    for frame_idx in 0u32..2 {
        // Align PTS on the EP_map 90 kHz 512-tick grid (`256` 45 kHz ticks) so
        // coarse+fine reconstruction round-trips bit-exact.
        let pts_45k = (start_pts_45khz + frame_idx * 45_056) & !0xFF;
        let pts_90k = u64::from(pts_45k) << 1;

        let spn = (m2ts.len() / BDAV_PACKET_SIZE) as u32;
        ep_entries.push(EpMapEntry {
            pts_45khz: pts_45k,
            spn,
        });

        // HEVC Annex-B IDR payload inside Video PES (stream_id = 0xE0).
        let hevc_annex_b = [
            0x00,
            0x00,
            0x00,
            0x01,
            0x26,
            0x01,
            (clip_seed & 0xFF) as u8,
            frame_idx as u8,
            0xAA,
            0xBB,
        ];
        let video_pes = build_pes_packet(0xE0, pts_90k, &hevc_annex_b);
        push_bdav_ts_packets(
            &mut m2ts,
            PID_VIDEO_BL,
            &mut video_cc,
            &mut arrival,
            &video_pes,
        );

        // TrueHD AU + interleaved AC-3 core sync (0x0B77) inside private stream 1 (0xBD).
        let in_t = clip_seed
            .wrapping_mul(1000)
            .wrapping_add(frame_idx as u16 * 40);
        let thd_au = build_truehd_access_unit(
            true,
            0,
            in_t,
            SubstreamBuildConfig {
                has_restart_header: true,
                output_timing: in_t.wrapping_add(360),
                max_matrix_chan: 1,
                crc_present: true,
                corrupt_restart_crc_xor: 0,
                corrupt_parity_xor: 0,
                corrupt_substream_crc_xor: 0,
            },
            0,
        );
        let thd_pes = build_pes_packet(0xBD, pts_90k, &thd_au);
        push_bdav_ts_packets(
            &mut m2ts,
            PID_AUDIO_TRUEHD,
            &mut audio_cc,
            &mut arrival,
            &thd_pes,
        );

        // Interleaved AC-3 core frame (0x0B 0x77 sync) on the same PID.
        let ac3_core = [0x0B, 0x77, 0x00, 0x00, 0x1C, 0x40, 0x00, 0x00];
        let ac3_pes = build_pes_packet(0xBD, pts_90k, &ac3_core);
        push_bdav_ts_packets(
            &mut m2ts,
            PID_AUDIO_TRUEHD,
            &mut audio_cc,
            &mut arrival,
            &ac3_pes,
        );

        // Minimal PGS END segment inside private stream 1 (0xBD).
        let pgs_pes = build_pes_packet(0xBD, pts_90k, &[0x80, 0x00, 0x00]);
        push_bdav_ts_packets(
            &mut m2ts,
            PID_SUBTITLE_PGS,
            &mut pgs_cc,
            &mut arrival,
            &pgs_pes,
        );
    }

    (m2ts, ep_entries)
}

/// Builds the `bdav_branch_synth` unencrypted BDMV disc preset:
/// - Main playlist `00800.mpls`: 5 seamless-branched `PlayItems` (`00001`..`00005`,
///   `connection_condition = 5` on joins) + out-of-mux DV EL `SubPath` (`type = 10`)
/// - 10 decoy playlists (`00801.mpls`..`00810.mpls`) permuting the same 5 clips
/// - Matching `CLIPINF/00001.clpi`..`00005.clpi` with exact `EP_map` entries
/// - Matching 192-byte BDAV `STREAM/00001.m2ts`..`00005.m2ts` clips
#[must_use]
pub fn bdav_branch_synth() -> BdmvDisc {
    let mut files = BTreeMap::new();
    let clip_names = ["00001", "00002", "00003", "00004", "00005"];
    let base_pts: u32 = 45_056; // ~1s aligned on 256-tick EP_map grid
    let clip_duration: u32 = 90_112; // ~2s

    let default_video = vec![StnStream {
        pid: PID_VIDEO_BL,
        coding_type: 0x24, // HEVC
        lang: *b"und",
    }];
    let default_audio = vec![StnStream {
        pid: PID_AUDIO_TRUEHD,
        coding_type: 0x83, // TrueHD
        lang: *b"eng",
    }];
    let default_pg = vec![StnStream {
        pid: PID_SUBTITLE_PGS,
        coding_type: 0x90, // PGS
        lang: *b"eng",
    }];

    let mut main_play_items = Vec::with_capacity(5);
    let mut dv_el_sub_items = Vec::with_capacity(5);

    for (idx, clip) in clip_names.iter().enumerate() {
        let in_time = base_pts;
        let out_time = base_pts + clip_duration;
        let (m2ts, ep_map) = build_synthetic_m2ts_clip(in_time, (idx + 1) as u16);
        let clpi = encode_clpi(PID_VIDEO_BL, &ep_map);

        files.insert(format!("BDMV/STREAM/{clip}.m2ts"), m2ts);
        files.insert(format!("BDMV/CLIPINF/{clip}.clpi"), clpi);

        main_play_items.push(PlayItemSpec {
            clip_name: (*clip).to_owned(),
            connection_condition: if idx == 0 { 1 } else { 5 },
            in_time,
            out_time,
            video_streams: default_video.clone(),
            audio_streams: default_audio.clone(),
            pg_streams: default_pg.clone(),
        });

        dv_el_sub_items.push(SubPlayItemSpec {
            clip_name: format!("{:05}", 101 + idx),
            connection_condition: if idx == 0 { 1 } else { 5 },
            in_time,
            out_time,
            sync_play_item_id: idx as u16,
            sync_start_pts: in_time,
        });
    }

    let main_mpls = encode_mpls(&MplsSpec {
        play_items: main_play_items.clone(),
        sub_paths: vec![SubPathSpec {
            sub_path_type: 10, // Out-of-mux Dolby Vision Enhancement Layer
            is_repeat: false,
            sub_play_items: dv_el_sub_items,
        }],
    });
    files.insert("BDMV/PLAYLIST/00800.mpls".to_owned(), main_mpls);

    // 10 decoy playlists permuting the 5 clips (Screen Pass style).
    let decoy_orders: [[usize; 5]; 10] = [
        [0, 2, 1, 3, 4],
        [0, 1, 3, 2, 4],
        [0, 3, 1, 2, 4],
        [0, 2, 3, 1, 4],
        [0, 3, 2, 1, 4],
        [1, 0, 2, 3, 4],
        [0, 1, 2, 4, 3],
        [0, 2, 1, 4, 3],
        [1, 2, 0, 3, 4],
        [2, 0, 1, 3, 4],
    ];
    for (decoy_idx, order) in decoy_orders.iter().enumerate() {
        let items: Vec<PlayItemSpec> = order
            .iter()
            .enumerate()
            .map(|(pos, &orig_idx)| {
                let mut item = main_play_items[orig_idx].clone();
                item.connection_condition = if pos == 0 { 1 } else { 5 };
                item
            })
            .collect();
        let bytes = encode_mpls(&MplsSpec {
            play_items: items,
            sub_paths: Vec::new(),
        });
        files.insert(format!("BDMV/PLAYLIST/{:05}.mpls", 801 + decoy_idx), bytes);
    }

    // Minimal index.bdmv marker (unencrypted synthetic header).
    files.insert("BDMV/index.bdmv".to_owned(), b"INDX0200SYNTHETIC".to_vec());

    BdmvDisc {
        volume_label: "BDAV_BRANCH_SYNTH".to_owned(),
        files,
    }
}

/// Encodes an `MPLS0200` playlist with explicit chapter entry marks
/// `(play_item_id, mark_timestamp_45khz)` and optional per-PID STN attribute
/// `format_byte` overrides.
#[must_use]
pub fn encode_mpls_with_marks(
    spec: &MplsSpec,
    chapter_marks: &[(u16, u32)],
    format_overrides: &BTreeMap<u16, u8>,
) -> Vec<u8> {
    let mut app_info = Vec::new();
    app_info.extend_from_slice(&14u32.to_be_bytes());
    app_info.extend_from_slice(&[0u8; 14]);

    let playlist_start: u32 = 40 + app_info.len() as u32;

    let mut pl_body = Vec::new();
    pl_body.extend_from_slice(&0u16.to_be_bytes());
    pl_body.extend_from_slice(&(spec.play_items.len() as u16).to_be_bytes());
    pl_body.extend_from_slice(&(spec.sub_paths.len() as u16).to_be_bytes());

    for item in &spec.play_items {
        encode_play_item_with_formats(&mut pl_body, item, format_overrides);
    }
    for sp in &spec.sub_paths {
        encode_sub_path(&mut pl_body, sp);
    }

    let mut playlist_section = Vec::with_capacity(4 + pl_body.len());
    playlist_section.extend_from_slice(&(pl_body.len() as u32).to_be_bytes());
    playlist_section.extend_from_slice(&pl_body);

    let mark_start = playlist_start + playlist_section.len() as u32;
    let mut mark_body = Vec::new();
    mark_body.extend_from_slice(&(chapter_marks.len() as u16).to_be_bytes());
    for &(play_item_id, mark_ts) in chapter_marks {
        mark_body.push(0); // reserved
        mark_body.push(1); // mark_type = entry mark (chapter)
        mark_body.extend_from_slice(&play_item_id.to_be_bytes());
        mark_body.extend_from_slice(&mark_ts.to_be_bytes());
        mark_body.extend_from_slice(&0xFFFFu16.to_be_bytes());
        mark_body.extend_from_slice(&0u32.to_be_bytes());
    }
    let mut mark_section = Vec::with_capacity(4 + mark_body.len());
    mark_section.extend_from_slice(&(mark_body.len() as u32).to_be_bytes());
    mark_section.extend_from_slice(&mark_body);

    let mut out = Vec::new();
    out.extend_from_slice(b"MPLS0200");
    out.extend_from_slice(&playlist_start.to_be_bytes());
    out.extend_from_slice(&mark_start.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&[0u8; 20]);
    out.extend_from_slice(&app_info);
    out.extend_from_slice(&playlist_section);
    out.extend_from_slice(&mark_section);
    out
}

fn encode_play_item_with_formats(
    pl_body: &mut Vec<u8>,
    item: &PlayItemSpec,
    format_overrides: &BTreeMap<u16, u8>,
) {
    let mut pi = Vec::new();
    let mut clip_id = [b'0'; 5];
    let src = item.clip_name.as_bytes();
    let copy_len = src.len().min(5);
    clip_id[..copy_len].copy_from_slice(&src[..copy_len]);
    pi.extend_from_slice(&clip_id);
    pi.extend_from_slice(b"M2TS");
    let cc_word = u16::from(item.connection_condition & 0x0F);
    pi.extend_from_slice(&cc_word.to_be_bytes());
    pi.push(0); // ref_to_stc_id
    pi.extend_from_slice(&item.in_time.to_be_bytes());
    pi.extend_from_slice(&item.out_time.to_be_bytes());
    pi.extend_from_slice(&[0u8; 8]); // UO_mask_table
    pi.push(0); // random_access_flag
    pi.push(0); // still_mode
    pi.extend_from_slice(&0u16.to_be_bytes()); // still_time

    let mut stn = Vec::new();
    stn.extend_from_slice(&0u16.to_be_bytes());
    stn.push(item.video_streams.len() as u8);
    stn.push(item.audio_streams.len() as u8);
    stn.push(item.pg_streams.len() as u8);
    stn.extend_from_slice(&[0u8; 5]);
    stn.extend_from_slice(&[0u8; 4]);
    for stream in item
        .video_streams
        .iter()
        .chain(item.audio_streams.iter())
        .chain(item.pg_streams.iter())
    {
        let fmt = format_overrides.get(&stream.pid).copied().unwrap_or(0x11);
        stn.push(9);
        stn.push(1);
        stn.extend_from_slice(&stream.pid.to_be_bytes());
        stn.extend_from_slice(&[0u8; 6]);
        stn.push(5);
        stn.push(stream.coding_type);
        stn.push(fmt);
        stn.extend_from_slice(&stream.lang);
    }
    pi.extend_from_slice(&(stn.len() as u16).to_be_bytes());
    pi.extend_from_slice(&stn);

    pl_body.extend_from_slice(&(pi.len() as u16).to_be_bytes());
    pl_body.extend_from_slice(&pi);
}

#[derive(Default)]
struct SimpleBitWriter {
    bytes: Vec<u8>,
    bit_pos: usize,
}

impl SimpleBitWriter {
    fn push_bits(&mut self, value: u32, count: usize) {
        for shift in (0..count).rev() {
            let bit = ((value >> shift) & 1) as u8;
            let byte_idx = self.bit_pos / 8;
            let bit_idx = 7 - (self.bit_pos % 8);
            if byte_idx >= self.bytes.len() {
                self.bytes.push(0);
            }
            self.bytes[byte_idx] |= bit << bit_idx;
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

fn build_synth_dts_core_512_48khz(frame_size: usize) -> Vec<u8> {
    let mut bw = SimpleBitWriter::default();
    bw.push_bits(0x7FFE_8001, 32); // DTS core sync
    bw.push_bits(1, 1); // FTYPE = normal
    bw.push_bits(31, 5); // SHORT
    bw.push_bits(0, 1); // CPF = 0
    bw.push_bits(15, 7); // NBLKS = 16 (512 samples)
    bw.push_bits((frame_size - 1) as u32, 14); // FSIZE
    bw.push_bits(9, 6); // AMODE = 5ch (3/2)
    bw.push_bits(13, 4); // SFREQ = 48 kHz
    bw.push_bits(24, 5); // RATE = 1536 kbps
    bw.push_bits(0, 10);
    bw.push_bits(1, 2); // LFF = LFE present (5.1)
    bw.finish_padded_to(frame_size)
}

fn build_synth_xll_header(logical_frame_size: usize, chunk_len: usize) -> Vec<u8> {
    let mut bw = SimpleBitWriter::default();
    bw.push_bits(0x41A2_9547, 32); // XLL sync
    bw.push_bits(0, 4); // nVersion
    bw.push_bits(15, 8); // nHeaderSize = 16
    bw.push_bits(15, 5); // nBits4FrameFsize = 16
    bw.push_bits((logical_frame_size - 1) as u32, 16);
    bw.push_bits(0, 4); // nNumChSetsInFrame = 1
    bw.finish_padded_to(chunk_len)
}

fn build_synth_dts_exss_xll(
    max_sr_code: u8,
    bit_resolution: u8,
    total_channels: u8,
    xll_sync_present: bool,
    xll_delay_nframes: u32,
    xll_sync_offset: usize,
    xll_payload: &[u8],
) -> Vec<u8> {
    let mut ad = SimpleBitWriter::default();
    ad.push_bits(0, 9); // placeholder nuAssetDescriptFsize
    ad.push_bits(0, 3); // nuAssetIndex
    ad.push_bits(0, 1); // bAssetTypeDescrPresent
    ad.push_bits(0, 1); // bLanguageDescrPresent
    ad.push_bits(0, 1); // bInfoTextPresent
    ad.push_bits(u32::from(bit_resolution - 1), 5);
    ad.push_bits(u32::from(max_sr_code), 4);
    ad.push_bits(u32::from(total_channels - 1), 8);
    ad.push_bits(1, 1); // bOne2OneMapChannels2Speakers
    if total_channels > 2 {
        ad.push_bits(0, 1); // bEmbeddedStereoFlag
        ad.push_bits(0, 1); // bEmbeddedSixChFlag
        ad.push_bits(0, 1); // bSpkrMaskEnabled
    }
    ad.push_bits(0, 3); // nuNumSpkrRemapSets
    ad.push_bits(0, 1); // bDRCCoefPresent
    ad.push_bits(0, 1); // bDialNormPresent
    ad.push_bits(0, 2); // nuCodingMode = 0
    ad.push_bits(0x020, 12); // EXSS_XLL
    ad.push_bits((xll_payload.len() - 1) as u32, 16);
    ad.push_bits(u32::from(xll_sync_present), 1);
    if xll_sync_present {
        ad.push_bits(4, 4); // nuPeakBRSmoothingBufSize
        ad.push_bits(7, 5); // nuBits4XLLDelay = 8 bits
        ad.push_bits(xll_delay_nframes, 8);
        ad.push_bits(xll_sync_offset as u32, 16);
    }
    let descr_bytes = ad.bit_pos.div_ceil(8);
    let mut raw_ad = ad.finish_padded_to(descr_bytes);
    let mut ad_len_bits = SimpleBitWriter::default();
    ad_len_bits.push_bits((descr_bytes - 1) as u32, 9);
    let patched = ad_len_bits.finish_padded_to(2);
    raw_ad[0] = patched[0];
    raw_ad[1] = (raw_ad[1] & 0x7F) | (patched[1] & 0x80);

    let header_size_bytes = 24 + descr_bytes;
    let total_frame_bytes = header_size_bytes + xll_payload.len();
    let mut exss = SimpleBitWriter::default();
    exss.push_bits(0x6458_2025, 32); // EXSS sync
    exss.push_bits(0, 8); // UserDefinedBits
    exss.push_bits(0, 2); // nExtSSIndex
    exss.push_bits(0, 1); // bHeaderSizeType = 0
    exss.push_bits((header_size_bytes - 1) as u32, 8);
    exss.push_bits((total_frame_bytes - 1) as u32, 16);
    exss.push_bits(1, 1); // bStaticFieldsPresent
    exss.push_bits(2, 2); // nuRefClockCode = 48 kHz
    exss.push_bits(0, 3); // nuExSSFrameDurationCode = 512
    exss.push_bits(0, 1); // bTimeStampFlag
    exss.push_bits(0, 3); // nuNumAudioPresnt = 1
    exss.push_bits(0, 3); // nuNumAssets = 1
    exss.push_bits(1, 1); // active ExSS mask
    exss.push_bits(1, 8); // active asset mask
    exss.push_bits(0, 1); // bMixMetadataEnbl
    exss.push_bits((xll_payload.len() - 1) as u32, 16);
    for &b in &raw_ad {
        exss.push_bits(u32::from(b), 8);
    }
    let mut frame = exss.finish_padded_to(header_size_bytes);
    frame.extend_from_slice(xll_payload);
    frame
}

fn build_synth_ac3_5_1_48khz() -> Vec<u8> {
    let mut frame = vec![0u8; 128];
    frame[0] = 0x0B;
    frame[1] = 0x77;
    frame[4] = 0x00; // fscod=0 (48 kHz), frmsizecod=0 (128 bytes)
    frame[5] = 8 << 3; // bsid=8
    frame[6] = 0b1110_0001; // acmod=7 (3/2) + lfeon=1 (5.1)
    frame
}

fn build_synth_lpcm_24bit_stereo_48khz_pes(
    start_sample: u64,
    sample_frames: usize,
    chapter_samples: u64,
) -> Vec<u8> {
    let payload_len = (sample_frames * 2 * 3) as u16;
    let mut out = Vec::with_capacity(4 + usize::from(payload_len));
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.push((3u8 << 4) | 1u8); // stereo (2.0), 48 kHz
    out.push(3u8 << 6); // 24-bit signed BE

    let scale = 8_388_607.0_f64;
    for offset in 0..sample_frames {
        let global_idx = start_sample + offset as u64;
        let ch_idx = global_idx / chapter_samples;
        let local_idx = global_idx % chapter_samples;
        let t = (local_idx as f64) / 48_000.0;
        let (freq_hz, amp) = match ch_idx {
            0 => (440.0, 0.50),
            1 => {
                // Dynamic envelope so chapter 1 has measurably higher crest factor.
                let env = if (local_idx / 480).is_multiple_of(8) {
                    0.75
                } else {
                    0.12
                };
                (660.0, env)
            }
            _ => {
                let env = if (local_idx / 240).is_multiple_of(12) {
                    0.85
                } else {
                    0.08
                };
                (880.0, env)
            }
        };
        let phase = 2.0 * std::f64::consts::PI * freq_hz * t;
        let left = (phase.sin() * amp * scale).round() as i32;
        let right = ((phase + 0.35).sin() * amp * scale).round() as i32;
        for sample in [left, right] {
            let be = sample.to_be_bytes();
            out.extend_from_slice(&be[1..4]);
        }
    }
    out
}

/// Builds a synthetic unencrypted Pure Audio Blu-ray (HFPA / BD-Audio) disc:
/// - Main playlist `BDMV/PLAYLIST/00001.mpls`: 1 `PlayItem` (`00001.m2ts`,
///   exact `1.5 s` duration) with **3 chapters** (`0.0 s`, `0.5 s`, `1.0 s`)
///   so every chapter is `>= 400 ms` for valid DR14 + EBU R128 LUFS metering.
/// - Minimal static MPEG-2 1080p video on `PID_VIDEO_BL` (`0x1011`)
/// - **24-bit / 48 kHz LPCM 2.0** on `PID_PURE_AUDIO_LPCM` (`0x1100`) with
///   distinct waveforms per chapter
/// - **Dolby `TrueHD` / Atmos + interleaved AC-3 core** on
///   `PID_PURE_AUDIO_TRUEHD` (`0x1101`) with continuous MAT `output_timing`
/// - **DTS-HD Master Audio (96 kHz XLL PBR)** on `PID_PURE_AUDIO_DTS_HD_MA`
///   (`0x1102`) with multi-AU XLL PBR frames crossing chapter 1's boundary
/// - Valid `BDMV/CLIPINF/00001.clpi`, `BDMV/META/DL/bdmt_eng.xml`, and
///   `BDMV/index.bdmv`
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_pure_audio_bdmv_fixture() -> BdmvDisc {
    const IN_TIME_45KHZ: u32 = 45_056; // EP_map 256-tick aligned
    const CHAPTER_TICKS_45KHZ: u32 = 22_500; // exact 0.500_000_000 s
    const TOTAL_TICKS_45KHZ: u32 = CHAPTER_TICKS_45KHZ * 3; // exact 1.500_000_000 s
    const OUT_TIME_45KHZ: u32 = IN_TIME_45KHZ + TOTAL_TICKS_45KHZ;
    const IN_TIME_90KHZ: u64 = (IN_TIME_45KHZ as u64) * 2;
    const CHAPTER_SAMPLES_48K: u64 = 24_000; // 0.5 s @ 48 kHz

    // Collect (pts_90khz, order_tiebreaker, pid, stream_id, payload) so all streams
    // are interleaved chronologically like a real BDAV .m2ts clip.
    let mut events: Vec<(u64, u8, u16, u8, Vec<u8>)> = Vec::new();

    // 1. Minimal static MPEG-2 1080p still frames (1 per chapter).
    for ch in 0u32..3 {
        let pts_90k = IN_TIME_90KHZ + u64::from(ch) * u64::from(CHAPTER_TICKS_45KHZ) * 2;
        let mpeg2_frame = vec![
            0x00, 0x00, 0x01, 0xB3, // sequence_header_code
            0x78, 0x04, 0x38, 0x13, // 1920x1080, aspect 16:9, 24fps
            0xFF, 0xFF, 0xE0, 0x20, // bitrate + vbv
            0x00, 0x00, 0x01, 0x00, 0x00, 0x08, 0x00, // I-picture header
            0x00, 0x00, 0x01, 0x01, 0xAA, ch as u8, // slice 1
        ];
        events.push((pts_90k, 0, PID_VIDEO_BL, 0xE0, mpeg2_frame));
    }

    // 2. 24-bit / 48 kHz LPCM 2.0 (300 x 5ms packets = 72,000 samples = 1.500 s).
    for pkt_idx in 0u64..300 {
        let start_sample = pkt_idx * 240;
        let pts_90k = IN_TIME_90KHZ + pkt_idx * 450;
        let payload =
            build_synth_lpcm_24bit_stereo_48khz_pes(start_sample, 240, CHAPTER_SAMPLES_48K);
        events.push((pts_90k, 1, PID_PURE_AUDIO_LPCM, 0xBD, payload));
    }

    // 3. Dolby TrueHD 48 kHz (1800 AUs = 72,000 samples = 1.500 s, 10 AUs per PES)
    //    with Major Sync every 40 AUs and interleaved AC-3 5.1 core every 4 PES.
    let ac3_core = build_synth_ac3_5_1_48khz();
    for group in 0u64..180 {
        let pts_90k = IN_TIME_90KHZ + group * 750;
        let mut pes_payload = Vec::new();
        if group.is_multiple_of(4) {
            pes_payload.extend_from_slice(&ac3_core);
        }
        for sub in 0u64..10 {
            let au_idx = group * 10 + sub;
            let is_major = au_idx.is_multiple_of(40);
            let input_timing = 1000u16.wrapping_add((au_idx as u16).wrapping_mul(40));
            let output_timing = input_timing.wrapping_add(360);
            let au = build_truehd_access_unit(
                is_major,
                0, // 48 kHz (40 samples/AU)
                input_timing,
                SubstreamBuildConfig {
                    has_restart_header: is_major,
                    output_timing,
                    max_matrix_chan: 1,
                    crc_present: true,
                    corrupt_restart_crc_xor: 0,
                    corrupt_parity_xor: 0,
                    corrupt_substream_crc_xor: 0,
                },
                0,
            );
            pes_payload.extend_from_slice(&au);
        }
        events.push((pts_90k, 2, PID_PURE_AUDIO_TRUEHD, 0xBD, pes_payload));
    }

    // 4. DTS-HD MA (48 kHz core 512 samples/frame + 96 kHz 24-bit 6ch EXSS XLL).
    //    Even frames open a 64-byte XLL frame (32 bytes carried, 32 remaining_pbr);
    //    odd frames carry the 32-byte continuation (closing PBR to 0). Frame 46
    //    (490.67 ms) leaves PBR open across the 500 ms chapter 1 mark so Frame 47
    //    stays in chapter 0 and chapter 1 cleanly starts on Frame 48!
    let dts_core = build_synth_dts_core_512_48khz(96);
    let xll_open_chunk = build_synth_xll_header(64, 32);
    let xll_cont_chunk = vec![0x5Au8; 32];
    let exss_open = build_synth_dts_exss_xll(13, 24, 6, true, 1, 0, &xll_open_chunk);
    let exss_cont = build_synth_dts_exss_xll(13, 24, 6, false, 0, 0, &xll_cont_chunk);

    for frame_idx in 0u64..140 {
        let pts_90k = IN_TIME_90KHZ + frame_idx * 960;
        let mut combined = Vec::with_capacity(dts_core.len() + exss_open.len());
        combined.extend_from_slice(&dts_core);
        if frame_idx.is_multiple_of(2) {
            combined.extend_from_slice(&exss_open);
        } else {
            combined.extend_from_slice(&exss_cont);
        }
        events.push((pts_90k, 3, PID_PURE_AUDIO_DTS_HD_MA, 0xBD, combined));
    }

    events.sort_by_key(|&(pts, order, _, _, _)| (pts, order));

    let mut m2ts = Vec::new();
    let mut arrival = 1000u32;
    let mut assoc_table_cc = 0u8;
    let mut program_map_cc = 0u8;
    let mut cc_by_pid: BTreeMap<u16, u8> = BTreeMap::new();

    let pat = [
        0x00, 0x00, 0xB0, 0x0D, 0x00, 0x01, 0xC1, 0x00, 0x00, 0x00, 0x01, 0xE1, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    push_bdav_ts_packets(&mut m2ts, 0x0000, &mut assoc_table_cc, &mut arrival, &pat);

    // PMT listing MPEG-2 0x1011, LPCM 0x1100, TrueHD 0x1101, DTS-HD MA 0x1102.
    let pmt = [
        0x00, 0x02, 0xB0, 0x20, 0x00, 0x01, 0xC1, 0x00, 0x00, 0xF0, 0x11, 0xF0, 0x00, 0x02, 0xF0,
        0x11, 0xF0, 0x00, 0x80, 0xF1, 0x00, 0xF0, 0x00, 0x83, 0xF1, 0x01, 0xF0, 0x00, 0x86, 0xF1,
        0x02, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    push_bdav_ts_packets(&mut m2ts, 0x0100, &mut program_map_cc, &mut arrival, &pmt);

    let mut ep_entries = Vec::new();
    for (pts_90k, _, pid, stream_id, payload) in events {
        if pid == PID_VIDEO_BL && ep_entries.is_empty() {
            ep_entries.push(EpMapEntry {
                pts_45khz: IN_TIME_45KHZ,
                spn: (m2ts.len() / BDAV_PACKET_SIZE) as u32,
            });
        }
        let cc = cc_by_pid.entry(pid).or_insert(0);
        let pes = build_pes_packet(stream_id, pts_90k, &payload);
        push_bdav_ts_packets(&mut m2ts, pid, cc, &mut arrival, &pes);
    }

    let clpi = encode_clpi(PID_VIDEO_BL, &ep_entries);

    let spec = MplsSpec {
        play_items: vec![PlayItemSpec {
            clip_name: "00001".to_owned(),
            connection_condition: 1,
            in_time: IN_TIME_45KHZ,
            out_time: OUT_TIME_45KHZ,
            video_streams: vec![StnStream {
                pid: PID_VIDEO_BL,
                coding_type: 0x02, // MPEG-2 still video
                lang: *b"und",
            }],
            audio_streams: vec![
                StnStream {
                    pid: PID_PURE_AUDIO_LPCM,
                    coding_type: 0x80, // LPCM 24-bit / 48 kHz 2.0
                    lang: *b"eng",
                },
                StnStream {
                    pid: PID_PURE_AUDIO_TRUEHD,
                    coding_type: 0x83, // Dolby TrueHD / Atmos
                    lang: *b"eng",
                },
                StnStream {
                    pid: PID_PURE_AUDIO_DTS_HD_MA,
                    coding_type: 0x86, // DTS-HD Master Audio
                    lang: *b"eng",
                },
            ],
            pg_streams: Vec::new(),
        }],
        sub_paths: Vec::new(),
    };

    let chapter_marks = [
        (0u16, IN_TIME_45KHZ),
        (0u16, IN_TIME_45KHZ + CHAPTER_TICKS_45KHZ),
        (0u16, IN_TIME_45KHZ + CHAPTER_TICKS_45KHZ * 2),
    ];
    let mut format_overrides = BTreeMap::new();
    format_overrides.insert(PID_VIDEO_BL, 0x41); // 1080p, 23.976 fps
    format_overrides.insert(PID_PURE_AUDIO_LPCM, 0x31); // 2.0 stereo, 48 kHz
    format_overrides.insert(PID_PURE_AUDIO_TRUEHD, 0x61); // multi-ch, 48 kHz
    format_overrides.insert(PID_PURE_AUDIO_DTS_HD_MA, 0x6E); // multi-ch, 48/96 kHz
    let mpls = encode_mpls_with_marks(&spec, &chapter_marks, &format_overrides);

    let bdmt_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<disclib xmlns="urn:BDA:bdmv;disclib" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <di:discinfo xmlns:di="urn:BDA:bdmv;discinfo">
    <di:title>
      <di:name>Synthetic Pure Audio Album</di:name>
      <di:creator>Test Ensemble</di:creator>
    </di:title>
    <di:description>
      <di:tableOfContents>
        <di:titleName titleNumber="1">High Fidelity Pure Audio Suite</di:titleName>
      </di:tableOfContents>
    </di:description>
  </di:discinfo>
</disclib>
"#
    .to_vec();

    let mut files = BTreeMap::new();
    files.insert("BDMV/PLAYLIST/00001.mpls".to_owned(), mpls);
    files.insert("BDMV/CLIPINF/00001.clpi".to_owned(), clpi);
    files.insert("BDMV/STREAM/00001.m2ts".to_owned(), m2ts);
    files.insert("BDMV/META/DL/bdmt_eng.xml".to_owned(), bdmt_xml);
    files.insert("BDMV/index.bdmv".to_owned(), b"INDX0200SYNTHETIC".to_vec());

    BdmvDisc {
        volume_label: "PURE_AUDIO_BD_SYNTH".to_owned(),
        files,
    }
}
