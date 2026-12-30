//! Programmatic builders for valid reference MKVs and targeted single-defect
//! mutated MKVs across Dolby Vision P7 STDL, `TrueHD`/Atmos MAT seams, forced
//! PGS with in-place EBML `Void` header pruning, and LPCM + RFC 9559 flags.

use crate::ebml::{
    write_void_exact, AudioSettings, BlockAdditionMapping, BuiltMatroska, ClusterSpec,
    CueEntrySpec, MatroskaBuilder, SimpleBlockSpec, TrackSpec, TrackType, VideoSettings,
};
use crate::mlp::{build_truehd_access_unit, with_major_sync_extension, SubstreamBuildConfig};

/// `FourCC` `dvcC` (`BlockAddIDType` for Dolby Vision configuration).
pub const FOURCC_DVCC: u32 = u32::from_be_bytes(*b"dvcC");

/// `FourCC` `hvcE` (`BlockAddIDType` for HEVC Enhancement Layer configuration).
pub const FOURCC_HVCE: u32 = u32::from_be_bytes(*b"hvcE");

/// Standard 48 kHz `TrueHD` `DefaultDuration` in nanoseconds (`40 / 48000 s`).
pub const TRUEHD_48KHZ_DEFAULT_DURATION_NS: u64 = 833_333;

/// HEVC NAL unit type 19 (`IDR_W_RADL`) 2-byte header.
const HEVC_NAL_IDR: [u8; 2] = [0x26, 0x01];

/// HEVC NAL unit type 63 (`NAL_UNSPEC63`, Dolby Vision EL) 2-byte header.
pub const HEVC_NAL_UNSPEC63_EL: [u8; 2] = [0x7E, 0x01];

/// HEVC NAL unit type 62 (`NAL_UNSPEC62`, Dolby Vision RPU) 2-byte header.
pub const HEVC_NAL_UNSPEC62_RPU: [u8; 2] = [0x7C, 0x01];

/// Builds a minimal 23-byte HEVC `hvcC` (`HEVCDecoderConfigurationRecord`)
/// configured for 4-byte length-prefixed NAL units (`lengthSizeMinusOne = 3`).
#[must_use]
pub fn build_hvcc_config() -> Vec<u8> {
    let mut cfg = vec![0u8; 23];
    cfg[0] = 1; // configurationVersion
    cfg[1] = 0x02; // general_profile_idc = Main 10
    cfg[12] = 153; // general_level_idc = 5.1
    cfg[13] = 0xF0; // min_spatial_segmentation_idc
    cfg[15] = 0xFC; // parallelismType
    cfg[16] = 0xFD; // chromaFormat = 4:2:0
    cfg[17] = 0xFA; // bitDepthLumaMinus8 = 2 (10-bit)
    cfg[18] = 0xFA; // bitDepthChromaMinus8 = 2 (10-bit)
    cfg[21] = 0x0F; // lengthSizeMinusOne = 3 (4-byte NAL length prefix)
    cfg[22] = 0; // numOfArrays
    cfg
}

/// Builds a 24-byte `DOVIDecoderConfigurationRecord` (`dvcC`).
#[must_use]
pub fn build_dvcc_record(
    dv_profile: u8,
    dv_level: u8,
    rpu_present: bool,
    el_present: bool,
    bl_present: bool,
    bl_compat_id: u8,
) -> Vec<u8> {
    let mut rec = vec![0u8; 24];
    rec[0] = 1; // dv_version_major
    rec[1] = 0; // dv_version_minor
    let packed = (u16::from(dv_profile & 0x7F) << 9)
        | (u16::from(dv_level & 0x3F) << 3)
        | (u16::from(rpu_present) << 2)
        | (u16::from(el_present) << 1)
        | u16::from(bl_present);
    rec[2..4].copy_from_slice(&packed.to_be_bytes());
    rec[4] = (bl_compat_id & 0x0F) << 4;
    rec
}

/// Encodes RBSP bytes into EBSP by inserting `0x03` emulation-prevention bytes
/// whenever `0x00 0x00 0x00..=0x03` would otherwise occur.
#[must_use]
pub fn escape_hevc_ebsp(rbsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rbsp.len() + 4);
    let mut zero_run = 0usize;
    for &b in rbsp {
        if zero_run >= 2 && b <= 0x03 {
            out.push(0x03);
            zero_run = 0;
        }
        out.push(b);
        if b == 0 {
            zero_run += 1;
        } else {
            zero_run = 0;
        }
    }
    out
}

/// Appends a 4-byte length-prefixed HEVC NAL unit (`header[2] || ebsp`).
fn push_hevc_nal(frame: &mut Vec<u8>, nal_header: [u8; 2], rbsp: &[u8]) {
    let ebsp = escape_hevc_ebsp(rbsp);
    let len = (2 + ebsp.len()) as u32;
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&nal_header);
    frame.extend_from_slice(&ebsp);
}

/// Builds a Dolby Vision P7 STDL video frame containing an HEVC BL IDR slice,
/// `NAL_UNSPEC63` (EL), and `NAL_UNSPEC62` (RPU payload + trailing big-endian
/// IEEE CRC-32).
#[must_use]
pub fn build_dv_p7_frame(
    frame_index: u32,
    invert_el_rpu_order: bool,
    corrupt_rpu_crc: bool,
) -> Vec<u8> {
    let mut frame = Vec::new();
    let bl_payload = [0xAA, 0xBB, (frame_index & 0xFF) as u8, 0xCC, 0xDD, 0xEE];
    push_hevc_nal(&mut frame, HEVC_NAL_IDR, &bl_payload);

    let el_payload = [0x26, 0x01, 0x55, 0x66, (frame_index & 0xFF) as u8, 0x77];

    let rpu_body = [
        0x19,
        0x08,
        0x09,
        0x10,
        (frame_index & 0xFF) as u8,
        0x42,
        0x24,
        0x99,
    ];
    let mut crc = crc32fast::hash(&rpu_body);
    if corrupt_rpu_crc {
        crc ^= 0x0000_00FF;
    }
    let mut rpu_rbsp = Vec::with_capacity(rpu_body.len() + 4);
    rpu_rbsp.extend_from_slice(&rpu_body);
    rpu_rbsp.extend_from_slice(&crc.to_be_bytes());

    if invert_el_rpu_order {
        push_hevc_nal(&mut frame, HEVC_NAL_UNSPEC62_RPU, &rpu_rbsp);
        push_hevc_nal(&mut frame, HEVC_NAL_UNSPEC63_EL, &el_payload);
    } else {
        push_hevc_nal(&mut frame, HEVC_NAL_UNSPEC63_EL, &el_payload);
        push_hevc_nal(&mut frame, HEVC_NAL_UNSPEC62_RPU, &rpu_rbsp);
    }
    frame
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DvMutation {
    Valid,
    DualHevcTracks,
    MissingHvceMapping,
    InvertedElRpuOrder,
    CorruptRpuCrc32,
}

fn build_dv_p7_mkv_inner(mutation: DvMutation) -> BuiltMatroska {
    let include_hvce = mutation != DvMutation::MissingHvceMapping;
    let add_second_hevc_track = mutation == DvMutation::DualHevcTracks;
    let invert_el_rpu_order = mutation == DvMutation::InvertedElRpuOrder;
    let corrupt_rpu_crc = mutation == DvMutation::CorruptRpuCrc32;

    let mut video = TrackSpec::new(1, TrackType::Video, "V_MPEGH/ISO/HEVC");
    video.codec_private = Some(build_hvcc_config());
    video.default_duration_ns = Some(41_708_333);
    video.max_block_addition_id = Some(1);
    video.video = Some(VideoSettings {
        pixel_width: 3840,
        pixel_height: 2160,
    });
    video.block_addition_mappings.push(BlockAdditionMapping {
        value: 1,
        name: "Dolby Vision configuration".to_owned(),
        mapping_type: FOURCC_DVCC,
        extra_data: build_dvcc_record(7, 6, true, true, true, 6),
    });
    if include_hvce {
        video.block_addition_mappings.push(BlockAdditionMapping {
            value: 1,
            name: "HEVC Enhancement Layer".to_owned(),
            mapping_type: FOURCC_HVCE,
            extra_data: build_hvcc_config(),
        });
    }

    let mut builder = MatroskaBuilder::new();
    builder.timestamp_scale_ns = Some(100_000);
    builder.tracks.push(video);

    if add_second_hevc_track {
        let mut el_track = TrackSpec::new(2, TrackType::Video, "V_MPEGH/ISO/HEVC");
        el_track.codec_private = Some(build_hvcc_config());
        el_track.default_duration_ns = Some(41_708_333);
        el_track.video = Some(VideoSettings {
            pixel_width: 1920,
            pixel_height: 1080,
        });
        builder.tracks.push(el_track);
    }

    let mut blocks = vec![
        SimpleBlockSpec::unlaced(
            1,
            0,
            true,
            build_dv_p7_frame(0, invert_el_rpu_order, corrupt_rpu_crc),
        ),
        SimpleBlockSpec::unlaced(1, 417, false, build_dv_p7_frame(1, false, false)),
    ];
    if add_second_hevc_track {
        let mut el_only = Vec::new();
        push_hevc_nal(&mut el_only, HEVC_NAL_IDR, &[0x11, 0x22, 0x33, 0x44]);
        blocks.push(SimpleBlockSpec::unlaced(2, 0, true, el_only));
    }
    builder.clusters.push(ClusterSpec {
        timestamp: 0,
        blocks,
    });
    builder.build()
}

/// Valid Dolby Vision Profile 7 Single-Track Dual-Layer (STDL) MKV.
#[must_use]
pub fn valid_dv_p7_stdl_mkv() -> BuiltMatroska {
    build_dv_p7_mkv_inner(DvMutation::Valid)
}

/// Mutation: emits two separate `V_MPEGH/ISO/HEVC` tracks (3840x2160 + 1920x1080),
/// reproducing the Dec 3 dual-track defect.
#[must_use]
pub fn dual_hevc_tracks() -> BuiltMatroska {
    build_dv_p7_mkv_inner(DvMutation::DualHevcTracks)
}

/// Mutation: omits the required `hvcE` `BlockAdditionMapping` on a DV P7 STDL track.
#[must_use]
pub fn missing_hvce_mapping() -> BuiltMatroska {
    build_dv_p7_mkv_inner(DvMutation::MissingHvceMapping)
}

/// Mutation: places `NAL_UNSPEC62` (RPU) before `NAL_UNSPEC63` (EL).
#[must_use]
pub fn inverted_el_rpu_order() -> BuiltMatroska {
    build_dv_p7_mkv_inner(DvMutation::InvertedElRpuOrder)
}

/// Mutation: corrupts the trailing 4-byte IEEE CRC-32 on `NAL_UNSPEC62` (RPU).
#[must_use]
pub fn corrupt_rpu_crc32() -> BuiltMatroska {
    build_dv_p7_mkv_inner(DvMutation::CorruptRpuCrc32)
}

// ---------------------------------------------------------------------------
// TrueHD / Atmos MAT timing & unlaced framing fixtures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrueHdMutation {
    Valid,
    Laced,
    ZeroDefaultDuration,
    KeyframeOnMinorAu,
    /// `+759 ms` at 48 kHz = `+36_432` samples.
    UnshiftedJump(u16),
    InputOnlyShift,
    CorruptCheckNibble,
    CorruptRestartCrc,
    CorruptSubstreamParity,
    CorruptSubstreamCrc,
    ExtendedMajorSync,
}

fn build_truehd_mkv_inner(mutation: TrueHdMutation) -> BuiltMatroska {
    const SAMPLES_PER_AU: u16 = 40; // 48 kHz
    const BASELINE_ADVANCE: u16 = 320;
    const RATE_CODE_48KHZ: u8 = 0;

    let mut track = TrackSpec::new(1, TrackType::Audio, "A_TRUEHD");
    track.flag_lacing = Some(mutation == TrueHdMutation::Laced);
    track.default_duration_ns = Some(if mutation == TrueHdMutation::ZeroDefaultDuration {
        0
    } else {
        TRUEHD_48KHZ_DEFAULT_DURATION_NS
    });
    track.audio = Some(AudioSettings {
        sampling_frequency: 48_000.0,
        channels: 8,
        bit_depth: Some(24),
    });

    // 2 PlayItems, 4 AUs each (8 AUs total).
    // PlayItem 1: AUs 0..4, PlayItem 2 seam at AU 4 (Major Sync + Restart Header).
    let mut aus: Vec<(bool, Vec<u8>)> = Vec::with_capacity(8);
    let base_in: u16 = 1000;

    for idx in 0u16..8 {
        let is_major = idx == 0 || idx == 4;
        let has_restart = is_major;
        let mut in_timing = base_in.wrapping_add(idx.wrapping_mul(SAMPLES_PER_AU));
        let mut out_timing = in_timing
            .wrapping_add(SAMPLES_PER_AU)
            .wrapping_add(BASELINE_ADVANCE);

        if idx >= 4 {
            match mutation {
                TrueHdMutation::UnshiftedJump(jump_samples) => {
                    // Both input_timing and output_timing jump together (+759 ms),
                    // preserving advance while breaking Shield HAL input_timing continuity.
                    in_timing = in_timing.wrapping_add(jump_samples);
                    out_timing = out_timing.wrapping_add(jump_samples);
                }
                TrueHdMutation::InputOnlyShift => {
                    // Input timing is kept contiguous, while output_timing retains the
                    // unshifted PlayItem 2 clock epoch (+759 ms), breaking MAT advance.
                    out_timing = out_timing.wrapping_add(36_432);
                }
                _ => {}
            }
        }

        let sub_cfg = SubstreamBuildConfig {
            has_restart_header: has_restart,
            output_timing: out_timing,
            max_matrix_chan: 1,
            crc_present: true,
            corrupt_restart_crc_xor: u8::from(
                mutation == TrueHdMutation::CorruptRestartCrc && idx == 4,
            ),
            corrupt_parity_xor: if mutation == TrueHdMutation::CorruptSubstreamParity && idx == 4 {
                0x80
            } else {
                0
            },
            corrupt_substream_crc_xor: if mutation == TrueHdMutation::CorruptSubstreamCrc
                && idx == 4
            {
                0x40
            } else {
                0
            },
        };
        let nibble_xor = u8::from(mutation == TrueHdMutation::CorruptCheckNibble && idx == 1);
        let au =
            build_truehd_access_unit(is_major, RATE_CODE_48KHZ, in_timing, sub_cfg, nibble_xor);
        let au = if is_major && mutation == TrueHdMutation::ExtendedMajorSync {
            with_major_sync_extension(&au)
        } else {
            au
        };
        aus.push((is_major, au));
    }

    let mut blocks = Vec::new();
    if mutation == TrueHdMutation::Laced {
        // Pack two equal-length minor AUs into one fixed-size laced SimpleBlock.
        blocks.push(SimpleBlockSpec::unlaced(1, 0, true, aus[0].1.clone()));
        blocks.push(SimpleBlockSpec::fixed_laced(
            1,
            8,
            false,
            &[&aus[1].1, &aus[2].1],
        ));
        blocks.push(SimpleBlockSpec::unlaced(1, 25, false, aus[3].1.clone()));
    } else {
        for (i, (is_major, au)) in aus.into_iter().enumerate() {
            let rel_ts = ((i as u64 * 833_333) / 100_000) as i16;
            let keyframe = if mutation == TrueHdMutation::KeyframeOnMinorAu && i == 1 {
                true
            } else {
                is_major
            };
            blocks.push(SimpleBlockSpec::unlaced(1, rel_ts, keyframe, au));
        }
    }

    let mut builder = MatroskaBuilder::new();
    builder.timestamp_scale_ns = Some(100_000);
    builder.tracks.push(track);
    builder.clusters.push(ClusterSpec {
        timestamp: 0,
        blocks,
    });
    builder.build()
}

/// Valid unlaced `TrueHD`/Atmos MKV spanning a seamless 2-`PlayItem` seam with
/// paired mod-65536 shifted `input_timing` & `output_timing` and valid CRCs.
#[must_use]
pub fn valid_truehd_seam_mkv() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::Valid)
}

/// Mutation: `FlagLacing = 1` + fixed-size laced `TrueHD` `SimpleBlock`.
#[must_use]
pub fn laced_truehd_block() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::Laced)
}

/// Mutation: `DefaultDuration = 0` on `A_TRUEHD` track.
#[must_use]
pub fn zero_default_duration() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::ZeroDefaultDuration)
}

/// Mutation: `SimpleBlock` keyframe (`0x80`) set on a minor `TrueHD` AU.
#[must_use]
pub fn keyframe_on_minor_au() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::KeyframeOnMinorAu)
}

/// Mutation: unshifted `+759 ms` (`+36_432` samples at 48 kHz) `input_timing`
/// jump across `PlayItem` 2 seam.
#[must_use]
pub fn unshifted_input_timing_jump() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::UnshiftedJump(36_432))
}

/// Mutation: shifts `input_timing` without paired `output_timing` shift,
/// breaking the MAT `advance` invariant.
#[must_use]
pub fn input_only_shift_breaking_advance() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::InputOnlyShift)
}

/// Valid `TrueHD` whose major syncs carry the extension block used by
/// object-audio (Atmos) streams.
#[must_use]
pub fn truehd_extended_major_sync() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::ExtendedMajorSync)
}

/// Mutation: corrupts the top-4-bit AU `check_nibble`.
#[must_use]
pub fn corrupt_check_nibble() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::CorruptCheckNibble)
}

/// Mutation: corrupts the 8-bit Restart Header CRC-8 (`poly = 0x1D`) while
/// recomputing outer substream checksums.
#[must_use]
pub fn corrupt_restart_header_crc() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::CorruptRestartCrc)
}

/// Mutation: corrupts the trailing substream parity byte (`(XOR payload) ^ 0xA9`).
#[must_use]
pub fn corrupt_substream_parity() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::CorruptSubstreamParity)
}

/// Mutation: corrupts the trailing substream CRC-8 (`poly = 0x63, init = 0xA2`).
#[must_use]
pub fn corrupt_substream_parity_or_crc() -> BuiltMatroska {
    build_truehd_mkv_inner(TrueHdMutation::CorruptSubstreamCrc)
}

// ---------------------------------------------------------------------------
// Forced PGS & EBML Void Header Pruning fixtures
// ---------------------------------------------------------------------------

/// A single PGS composition object within a `PCS` (`0x16`) segment.
#[derive(Debug, Clone, Copy)]
pub struct PgsCompositionObject {
    pub object_id: u16,
    pub window_id: u8,
    pub forced: bool,
    pub cropped: bool,
    pub x: u16,
    pub y: u16,
}

fn push_pgs_segment(out: &mut Vec<u8>, seg_type: u8, payload: &[u8]) {
    out.push(seg_type);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Encodes a Matroska PGS Display Set (`PCS` + optional `WDS`/`PDS`/`ODS` + `END`).
#[must_use]
pub fn build_pgs_display_set(
    composition_number: u16,
    composition_state: u8,
    objects: &[PgsCompositionObject],
) -> Vec<u8> {
    let mut pcs = Vec::new();
    pcs.extend_from_slice(&1920u16.to_be_bytes());
    pcs.extend_from_slice(&1080u16.to_be_bytes());
    pcs.push(0x10); // 23.976 fps
    pcs.extend_from_slice(&composition_number.to_be_bytes());
    pcs.push(composition_state);
    pcs.push(0x00); // palette_update_flag
    pcs.push(0x00); // palette_id
    pcs.push(objects.len() as u8);
    for obj in objects {
        pcs.extend_from_slice(&obj.object_id.to_be_bytes());
        pcs.push(obj.window_id);
        let mut flags = 0u8;
        if obj.cropped {
            flags |= 0x80;
        }
        if obj.forced {
            flags |= 0x40;
        }
        pcs.push(flags);
        pcs.extend_from_slice(&obj.x.to_be_bytes());
        pcs.extend_from_slice(&obj.y.to_be_bytes());
        if obj.cropped {
            // 8 extra cropping bytes (total 16 bytes for cropped object).
            pcs.extend_from_slice(&0u16.to_be_bytes());
            pcs.extend_from_slice(&0u16.to_be_bytes());
            pcs.extend_from_slice(&320u16.to_be_bytes());
            pcs.extend_from_slice(&64u16.to_be_bytes());
        }
    }

    let mut out = Vec::new();
    push_pgs_segment(&mut out, 0x16, &pcs);
    if !objects.is_empty() {
        // Minimal WDS (0x17), PDS (0x14), ODS (0x15).
        let wds = [1, 0, 0x00, 0x64, 0x03, 0x20, 0x01, 0x40, 0x00, 0x40];
        push_pgs_segment(&mut out, 0x17, &wds);
        let pds = [0, 0, 0, 0xEB, 0x80, 0x80, 0xFF];
        push_pgs_segment(&mut out, 0x14, &pds);
        let ods = [0, 0, 0, 0xC0, 0, 0, 4, 0, 2, 0, 2, 0x00, 0x00];
        push_pgs_segment(&mut out, 0x15, &ods);
    }
    push_pgs_segment(&mut out, 0x80, &[]); // END
    out
}

fn build_forced_pgs_mkv_inner(
    prune_empty_provisional_track: bool,
    inject_non_forced_object: bool,
) -> BuiltMatroska {
    let mut video = TrackSpec::new(1, TrackType::Video, "V_MPEGH/ISO/HEVC");
    video.codec_private = Some(build_hvcc_config());
    video.video = Some(VideoSettings {
        pixel_width: 1920,
        pixel_height: 1080,
    });

    let mut forced_en = TrackSpec::new(2, TrackType::Subtitle, "S_HDMV/PGS");
    forced_en.flag_forced = true;
    forced_en.language_bcp47 = Some("en".to_owned());

    // Provisional Track 3: another forced PGS track that receives 0 packets.
    let mut provisional_fr = TrackSpec::new(3, TrackType::Subtitle, "S_HDMV/PGS");
    provisional_fr.flag_forced = true;
    provisional_fr.language_bcp47 = Some("fr".to_owned());

    let mut video_frame = Vec::new();
    push_hevc_nal(&mut video_frame, HEVC_NAL_IDR, &[0x12, 0x34, 0x56, 0x78]);

    let objects = [
        PgsCompositionObject {
            object_id: 0,
            window_id: 0,
            forced: true,
            cropped: false, // 8 bytes
            x: 100,
            y: 800,
        },
        PgsCompositionObject {
            object_id: 1,
            window_id: 0,
            forced: true,
            cropped: true, // 16 bytes (0x80 cropped + 0x40 forced = 0xC0)
            x: 100,
            y: 880,
        },
        PgsCompositionObject {
            object_id: 2,
            window_id: 0,
            forced: !inject_non_forced_object, // placed AFTER 16-byte cropped object
            cropped: false,
            x: 100,
            y: 960,
        },
    ];
    let display_set_show = build_pgs_display_set(0, 0x80, &objects);
    let display_set_clear = build_pgs_display_set(1, 0x00, &[]);

    let mut builder = MatroskaBuilder::new();
    builder.tracks.push(video);
    builder.tracks.push(forced_en);
    builder.tracks.push(provisional_fr);
    builder.clusters.push(ClusterSpec {
        timestamp: 0,
        blocks: vec![
            SimpleBlockSpec::unlaced(1, 0, true, video_frame),
            SimpleBlockSpec::unlaced(2, 100, true, display_set_show),
            SimpleBlockSpec::unlaced(2, 5000, true, display_set_clear),
        ],
    });

    let mut built = builder.build();
    if prune_empty_provisional_track {
        // In-place EBML Void (0xEC) pruning: replace provisional Track 3 bytes
        // inside `Tracks` without shifting a single Cluster or Cue byte offset!
        let (start, len) = built.track_entry_spans[2];
        let mut void_buf = Vec::with_capacity(len);
        write_void_exact(&mut void_buf, len);
        debug_assert_eq!(void_buf.len(), len);
        built.bytes[start..start + len].copy_from_slice(&void_buf);
    }
    built
}

/// Valid forced PGS MKV containing multi-object (uncropped 8B + cropped 16B)
/// forced `PCS` + Clear `PCS` exit AND an in-place EBML `Void` (`0xEC`) gap in
/// `Tracks` where an empty provisional forced track was pruned with zero shift.
#[must_use]
pub fn valid_forced_pgs_void_pruned_mkv() -> BuiltMatroska {
    build_forced_pgs_mkv_inner(true, false)
}

/// Mutation: leaves an empty provisional `FlagForced = 1` `S_HDMV/PGS` track
/// unpruned in `Tracks`.
#[must_use]
pub fn unpruned_empty_forced_pgs_track() -> BuiltMatroska {
    build_forced_pgs_mkv_inner(false, false)
}

/// Mutation: injects a non-forced composition object (`0x40` clear) after a
/// 16-byte `0x80`-cropped forced object inside a `FlagForced = 1` PGS track.
#[must_use]
pub fn non_forced_object_in_forced_pgs() -> BuiltMatroska {
    build_forced_pgs_mkv_inner(true, true)
}

// ---------------------------------------------------------------------------
// LPCM & RFC 9559 Track Flags fixtures
// ---------------------------------------------------------------------------

fn build_lpcm_mkv_inner(big_endian: bool) -> BuiltMatroska {
    let codec_id = if big_endian {
        "A_PCM/INT/BIG"
    } else {
        "A_PCM/INT/LIT"
    };
    let mut track = TrackSpec::new(1, TrackType::Audio, codec_id);
    track.language_bcp47 = Some("en-US".to_owned());
    track.flag_commentary = true;
    track.flag_hearing_impaired = true;
    track.flag_visual_impaired = true;
    track.flag_original = true;
    track.flag_lacing = Some(false);
    track.default_duration_ns = Some(5_000_000);
    track.audio = Some(AudioSettings {
        sampling_frequency: 48_000.0,
        channels: 6,
        bit_depth: Some(24),
    });

    // 4 samples * 6 channels * 3 bytes/sample = 72 bytes of little-endian 24-bit PCM.
    let pcm_block: Vec<u8> = (0u8..72).collect();

    let mut builder = MatroskaBuilder::new();
    builder.tracks.push(track);
    builder.clusters.push(ClusterSpec {
        timestamp: 0,
        blocks: vec![SimpleBlockSpec::unlaced(1, 0, true, pcm_block)],
    });
    builder.build()
}

/// Valid little-endian LPCM (`A_PCM/INT/LIT`) MKV with `LanguageBCP47` and
/// RFC 9559 track flags (`FlagCommentary`, `FlagHearingImpaired`,
/// `FlagVisualImpaired`, `FlagOriginal`).
#[must_use]
pub fn valid_lpcm_rfc9559_mkv() -> BuiltMatroska {
    build_lpcm_mkv_inner(false)
}

/// Mutation: big-endian LPCM (`A_PCM/INT/BIG`), reproducing Dec 3's Warcraft defect.
#[must_use]
pub fn big_endian_lpcm() -> BuiltMatroska {
    build_lpcm_mkv_inner(true)
}

/// Mutation: writes a `> 4 GiB` `CueClusterPosition` (`(1 << 32) + valid_pos`)
/// to verify 64-bit `u64` cue position parsing and bounds validation (catching
/// any parser that truncates `CueClusterPosition` to `u32`).
#[must_use]
pub fn out_of_bounds_64bit_cue_mkv() -> BuiltMatroska {
    let base = valid_lpcm_rfc9559_mkv();
    let valid_cluster_pos = base.cluster_positions[0];

    let mut track = TrackSpec::new(1, TrackType::Audio, "A_PCM/INT/LIT");
    track.language_bcp47 = Some("en-US".to_owned());
    track.flag_lacing = Some(false);
    track.audio = Some(AudioSettings {
        sampling_frequency: 48_000.0,
        channels: 6,
        bit_depth: Some(24),
    });

    let mut builder = MatroskaBuilder::new();
    builder.tracks.push(track);
    builder.clusters.push(ClusterSpec {
        timestamp: 0,
        blocks: vec![SimpleBlockSpec::unlaced(1, 0, true, vec![0u8; 72])],
    });
    builder.custom_cues = Some(vec![CueEntrySpec {
        cue_time: 0,
        cue_track: 1,
        cue_cluster_position: (1u64 << 32) + valid_cluster_pos,
    }]);
    builder.build()
}
