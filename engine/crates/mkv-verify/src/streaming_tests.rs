use std::io::{self, Read, Seek, SeekFrom};

use uvrip_testgen::ebml::{
    id, write_ebml_header, write_element, write_uint, write_vint, ClusterSpec, MatroskaBuilder,
    SimpleBlockSpec, TrackSpec, TrackType,
};
use uvrip_testgen::mlp::{build_truehd_access_unit, SubstreamBuildConfig};

use crate::{verify_mkv_bytes, verify_reader, VerifyIssue};

/// A sparse source where a sequential attempt to read the hole fails outright.
struct SparseFixture {
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    suffix_offset: u64,
    position: u64,
}

impl Read for SparseFixture {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut data = match self.position {
            pos if pos < self.prefix.len() as u64 => &self.prefix[pos as usize..],
            pos if pos >= self.suffix_offset => self
                .suffix
                .get((pos - self.suffix_offset) as usize..)
                .unwrap_or_default(),
            _ => return Err(io::Error::other("attempted to read the virtual payload")),
        };
        let count = data.read(out)?;
        self.position += count as u64;
        Ok(count)
    }
}

impl Seek for SparseFixture {
    fn seek(&mut self, offset: SeekFrom) -> io::Result<u64> {
        let end = self.suffix_offset + self.suffix.len() as u64;
        self.position = match offset {
            SeekFrom::Start(pos) => Some(pos),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
            SeekFrom::End(delta) => end.checked_add_signed(delta),
        }
        .ok_or_else(|| io::Error::other("invalid virtual seek"))?;
        Ok(self.position)
    }
}

fn truehd_cluster(timestamp: u64, input_timing: u16) -> Vec<u8> {
    let au = build_truehd_access_unit(
        true,
        0,
        input_timing,
        SubstreamBuildConfig {
            has_restart_header: true,
            output_timing: input_timing + 40 + 256,
            max_matrix_chan: 1,
            crc_present: true,
            corrupt_restart_crc_xor: 0,
            corrupt_parity_xor: 0,
            corrupt_substream_crc_xor: 0,
        },
        0,
    );
    ClusterSpec {
        timestamp,
        blocks: vec![SimpleBlockSpec::unlaced(1, 0, true, au)],
    }
    .encode()
}

#[test]
fn seeks_over_five_gibibytes_and_preserves_truehd_state_across_clusters() {
    let mut prefix = Vec::new();
    write_ebml_header(&mut prefix);
    prefix.extend_from_slice(id::SEGMENT);
    prefix.push(0xFF); // Unknown-sized Segment ends at EOF.
    let segment_start = prefix.len() as u64;
    prefix.extend_from_slice(&truehd_cluster(0, 1000));

    let gap_size = 5 * 1024 * 1024 * 1024;
    prefix.extend_from_slice(id::VOID);
    write_vint(&mut prefix, gap_size);
    let suffix_offset = prefix.len() as u64 + gap_size;
    let mut suffix = truehd_cluster(8, 2000);

    // Metadata may arrive after media blocks.
    let mut info = Vec::new();
    write_uint(&mut info, id::TIMESTAMP_SCALE, 100_000);
    write_element(&mut suffix, id::INFO, &info);
    let mut track = TrackSpec::new(1, TrackType::Audio, "A_TRUEHD");
    track.flag_lacing = Some(false);
    track.default_duration_ns = Some(833_333);
    write_element(&mut suffix, id::TRACKS, &track.encode());

    let mut position = Vec::new();
    write_uint(&mut position, id::CUE_TRACK, 1);
    write_uint(
        &mut position,
        id::CUE_CLUSTER_POSITION,
        suffix_offset - segment_start,
    );
    let mut cue = Vec::new();
    write_uint(&mut cue, id::CUE_TIME, 8);
    write_element(&mut cue, id::CUE_TRACK_POSITIONS, &position);
    let mut cues = Vec::new();
    write_element(&mut cues, id::CUE_POINT, &cue);
    write_element(&mut suffix, id::CUES, &cues);

    let report = verify_reader(SparseFixture {
        prefix,
        suffix,
        suffix_offset,
        position: 0,
    })
    .expect("the sparse payload is skipped");
    assert_eq!(report.tracks[0].block_count, 2);
    assert_eq!(
        report.issues,
        [VerifyIssue::TrueHdOutputTimingGap {
            track_number: 1,
            block_index: 1,
            expected_timing: 1336,
            actual_timing: 2296,
            delta_samples: 960,
        }]
    );
}

#[test]
fn repetitive_corruption_bounds_findings_and_counts_remaining_blocks() {
    let mut builder = MatroskaBuilder::new();
    let mut track = TrackSpec::new(1, TrackType::Audio, "A_TRUEHD");
    track.flag_lacing = Some(false);
    track.default_duration_ns = Some(833_333);
    builder.tracks.push(track);
    builder.clusters.push(ClusterSpec {
        timestamp: 0,
        blocks: (0..2048)
            .map(|i| SimpleBlockSpec::unlaced(1, i, false, vec![0]))
            .collect(),
    });
    let report = verify_mkv_bytes(&builder.build().bytes).unwrap();
    assert!(!report.passed);
    assert_eq!(report.issues.len(), 1025);
    assert_eq!(report.issues.last(), Some(&VerifyIssue::IssueLimitReached));
    assert_eq!(report.tracks[0].block_count, 2048);
}

#[test]
fn standard_mkv_verifies_in_one_forward_pass_without_backward_seeks() {
    struct CountingCursor {
        data: Vec<u8>,
        pos: u64,
        backward_seeks_after_open: usize,
        saw_segment_body: bool,
    }

    impl Read for CountingCursor {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let mut slice = self.data.get(self.pos as usize..).unwrap_or_default();
            let n = slice.read(out)?;
            self.pos += n as u64;
            if self.pos > 64 {
                self.saw_segment_body = true;
            }
            Ok(n)
        }
    }

    impl Seek for CountingCursor {
        fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
            let next = match style {
                SeekFrom::Start(p) => Some(p),
                SeekFrom::Current(d) => self.pos.checked_add_signed(d),
                SeekFrom::End(d) => (self.data.len() as u64).checked_add_signed(d),
            }
            .ok_or_else(|| io::Error::other("invalid seek"))?;
            if self.saw_segment_body && next < self.pos {
                self.backward_seeks_after_open += 1;
            }
            self.pos = next;
            Ok(self.pos)
        }
    }

    let mut builder = MatroskaBuilder::new();
    let mut track = TrackSpec::new(1, TrackType::Audio, "A_TRUEHD");
    track.flag_lacing = Some(false);
    track.default_duration_ns = Some(833_333);
    builder.tracks.push(track);
    for idx in 0..4u64 {
        let au = build_truehd_access_unit(
            true,
            0,
            (1000 + idx * 40) as u16,
            SubstreamBuildConfig {
                has_restart_header: true,
                output_timing: (1000 + idx * 40 + 296) as u16,
                max_matrix_chan: 1,
                crc_present: true,
                corrupt_restart_crc_xor: 0,
                corrupt_parity_xor: 0,
                corrupt_substream_crc_xor: 0,
            },
            0,
        );
        builder.clusters.push(ClusterSpec {
            timestamp: idx * 10,
            blocks: vec![SimpleBlockSpec::unlaced(1, 0, true, au)],
        });
    }

    let mut cursor = CountingCursor {
        data: builder.build().bytes,
        pos: 0,
        backward_seeks_after_open: 0,
        saw_segment_body: false,
    };
    let report = verify_reader(&mut cursor).expect("single-pass verify succeeds");
    assert!(report.passed, "unexpected issues: {:?}", report.issues);
    assert_eq!(report.tracks[0].block_count, 4);
    assert_eq!(
        cursor.backward_seeks_after_open, 0,
        "standard MKV with Info+Tracks before Cluster must not perform a second pass"
    );
}

fn encode_test_tags_element(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut entry_body = Vec::new();
    for &(name, value) in pairs {
        let mut simple_body = Vec::new();
        write_element(&mut simple_body, &[0x45, 0xA3], name.as_bytes());
        write_element(&mut simple_body, &[0x44, 0x87], value.as_bytes());
        write_element(&mut entry_body, &[0x67, 0xC8], &simple_body);
    }
    let mut tags_body = Vec::new();
    write_element(&mut tags_body, &[0x73, 0x73], &entry_body);
    let mut out = Vec::new();
    write_element(&mut out, &[0x12, 0x54, 0xC3, 0x67], &tags_body);
    out
}

struct ForwardOnlyCursor {
    data: Vec<u8>,
    pos: u64,
    backward_seeks: usize,
    entered_segment: bool,
}

impl Read for ForwardOnlyCursor {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut slice = self.data.get(self.pos as usize..).unwrap_or_default();
        let n = slice.read(out)?;
        self.pos += n as u64;
        if self.pos > 64 {
            self.entered_segment = true;
        }
        Ok(n)
    }
}

impl Seek for ForwardOnlyCursor {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = match style {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
            SeekFrom::End(d) => (self.data.len() as u64).checked_add_signed(d),
        }
        .ok_or_else(|| io::Error::other("invalid seek"))?;
        if self.entered_segment && next < self.pos {
            self.backward_seeks += 1;
        }
        self.pos = next;
        Ok(self.pos)
    }
}

#[test]
fn audio_only_mka_with_tags_and_all_audio_codecs_verifies_in_one_pass() {
    // Regression: audio-only .mka files (0 video tracks, A_TRUEHD + A_PCM/INT/LIT +
    // A_DTS + A_EAC3 + A_AC3 + Cues + Tags) must verify cleanly in a single forward
    // pass and expose all Matroska SimpleTag (name, value) pairs.
    let mut builder = MatroskaBuilder::new();
    let mut thd = TrackSpec::new(1, TrackType::Audio, "A_TRUEHD");
    thd.flag_lacing = Some(false);
    thd.default_duration_ns = Some(833_333);
    builder.tracks.push(thd);
    let mut lpcm = TrackSpec::new(2, TrackType::Audio, "A_PCM/INT/LIT");
    lpcm.flag_lacing = Some(false);
    builder.tracks.push(lpcm);
    builder
        .tracks
        .push(TrackSpec::new(3, TrackType::Audio, "A_DTS"));
    builder
        .tracks
        .push(TrackSpec::new(4, TrackType::Audio, "A_EAC3"));
    builder
        .tracks
        .push(TrackSpec::new(5, TrackType::Audio, "A_AC3"));

    let au0 = build_truehd_access_unit(
        true,
        0,
        1000,
        SubstreamBuildConfig {
            has_restart_header: true,
            output_timing: 1360,
            max_matrix_chan: 1,
            crc_present: true,
            corrupt_restart_crc_xor: 0,
            corrupt_parity_xor: 0,
            corrupt_substream_crc_xor: 0,
        },
        0,
    );
    let au1 = build_truehd_access_unit(
        false,
        0,
        1040,
        SubstreamBuildConfig {
            has_restart_header: false,
            output_timing: 1400,
            max_matrix_chan: 1,
            crc_present: true,
            corrupt_restart_crc_xor: 0,
            corrupt_parity_xor: 0,
            corrupt_substream_crc_xor: 0,
        },
        0,
    );
    builder.clusters.push(ClusterSpec {
        timestamp: 0,
        blocks: vec![
            SimpleBlockSpec::unlaced(1, 0, true, au0),
            SimpleBlockSpec::unlaced(1, 8, false, au1),
            SimpleBlockSpec::unlaced(2, 0, true, vec![0x01, 0x02, 0x03, 0x04]),
            SimpleBlockSpec::unlaced(3, 0, true, vec![0x7F, 0xFE, 0x80, 0x01]),
            SimpleBlockSpec::unlaced(4, 0, true, vec![0x0B, 0x77, 0x00, 0x10]),
            SimpleBlockSpec::unlaced(5, 0, true, vec![0x0B, 0x77, 0x00, 0x00]),
        ],
    });
    let built = builder.build();

    // Re-wrap with unknown-size Segment so appending Tags at EOF is valid EBML.
    let mut bytes = Vec::new();
    write_ebml_header(&mut bytes);
    bytes.extend_from_slice(id::SEGMENT);
    bytes.push(0xFF);
    let seg_payload_start = built.segment_data_offset;
    bytes.extend_from_slice(&built.bytes[seg_payload_start..]);
    bytes.extend_from_slice(&encode_test_tags_element(&[
        ("TITLE", "Overture"),
        ("ALBUM", "Pure Audio Suite"),
        ("ARTIST", "Test Ensemble"),
        ("TRACKNUMBER", "1"),
    ]));

    let mut cursor = ForwardOnlyCursor {
        data: bytes,
        pos: 0,
        backward_seeks: 0,
        entered_segment: false,
    };
    let report = verify_reader(&mut cursor).expect("verify audio-only mka");
    assert!(report.passed, "unexpected issues: {:?}", report.issues);
    assert_eq!(report.tracks.len(), 5);
    assert!(report
        .tracks
        .iter()
        .all(|t| t.track_type == crate::TrackKind::Audio));
    assert_eq!(cursor.backward_seeks, 0);
    assert_eq!(
        report.tags,
        vec![
            ("TITLE".to_owned(), "Overture".to_owned()),
            ("ALBUM".to_owned(), "Pure Audio Suite".to_owned()),
            ("ARTIST".to_owned(), "Test Ensemble".to_owned()),
            ("TRACKNUMBER".to_owned(), "1".to_owned()),
        ]
    );
}

#[test]
fn audio_only_mka_still_rejects_big_endian_lpcm_and_corrupt_truehd() {
    // Regression: accepting zero-video .mka containers must not weaken TrueHD or
    // LPCM elementary-stream checks inside audio-only files.
    let mut lpcm_builder = MatroskaBuilder::new();
    lpcm_builder
        .tracks
        .push(TrackSpec::new(1, TrackType::Audio, "A_PCM/INT/BIG"));
    lpcm_builder.clusters.push(ClusterSpec {
        timestamp: 0,
        blocks: vec![SimpleBlockSpec::unlaced(1, 0, true, vec![0; 12])],
    });
    let lpcm_report = verify_mkv_bytes(&lpcm_builder.build().bytes).expect("parse big-endian mka");
    assert!(!lpcm_report.passed);
    assert_eq!(
        lpcm_report.issues,
        vec![VerifyIssue::BigEndianLpcm { track_number: 1 }]
    );

    let mut thd_builder = MatroskaBuilder::new();
    let mut thd = TrackSpec::new(1, TrackType::Audio, "A_TRUEHD");
    thd.flag_lacing = Some(false);
    thd.default_duration_ns = Some(833_333);
    thd_builder.tracks.push(thd);
    let corrupt_au = build_truehd_access_unit(
        true,
        0,
        1000,
        SubstreamBuildConfig {
            has_restart_header: true,
            output_timing: 1360,
            max_matrix_chan: 1,
            crc_present: true,
            corrupt_restart_crc_xor: 0x01,
            corrupt_parity_xor: 0,
            corrupt_substream_crc_xor: 0,
        },
        0,
    );
    thd_builder.clusters.push(ClusterSpec {
        timestamp: 0,
        blocks: vec![SimpleBlockSpec::unlaced(1, 0, true, corrupt_au)],
    });
    let thd_report =
        verify_mkv_bytes(&thd_builder.build().bytes).expect("parse corrupt truehd mka");
    assert!(!thd_report.passed);
    assert!(thd_report
        .issues
        .iter()
        .any(|i| matches!(i, VerifyIssue::TrueHdCorruptRestartHeaderCrc { .. })));
}

#[test]
fn two_pass_fallback_parses_tags_when_metadata_follows_cluster() {
    // Regression: when Info/Tracks arrive after Clusters (triggering the two-pass
    // metadata() path), Tags must still be extracted into VerifyReport::tags.
    let mut bytes = Vec::new();
    write_ebml_header(&mut bytes);
    bytes.extend_from_slice(id::SEGMENT);
    bytes.push(0xFF);
    bytes.extend_from_slice(&truehd_cluster(0, 1000));

    let mut info = Vec::new();
    write_uint(&mut info, id::TIMESTAMP_SCALE, 100_000);
    write_element(&mut bytes, id::INFO, &info);
    let mut track = TrackSpec::new(1, TrackType::Audio, "A_TRUEHD");
    track.flag_lacing = Some(false);
    track.default_duration_ns = Some(833_333);
    write_element(&mut bytes, id::TRACKS, &track.encode());
    bytes.extend_from_slice(&encode_test_tags_element(&[("ALBUM", "Late Tags")]));

    let report = verify_mkv_bytes(&bytes).expect("two-pass verify with tags");
    assert!(report.passed, "unexpected issues: {:?}", report.issues);
    assert_eq!(
        report.tags,
        vec![("ALBUM".to_owned(), "Late Tags".to_owned())]
    );
}
