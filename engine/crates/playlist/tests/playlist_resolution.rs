//! Integration tests for the 3-stage Zero-JVM Blu-ray playlist resolution
//! waterfall (`TheDiscDB` cross-validation, bounded HDMV VM with `RND` taint
//! tracking, static BD-J manifest inspection, and Stage 3 ambiguity gating).

use uvrip_domain::disc_id::{matrix256, thediscdb_content_hash};
use uvrip_domain::{AmbiguityReason, MediaType, RipMode, TitleInfo};
use uvrip_playlist::{
    encode_index_bdmv, encode_movie_object_bdmv, execute_hdmv, parse_index_bdmv,
    parse_movie_object_bdmv, resolve_playlists, scan_static_bdj_manifests, BdjManifestKind,
    BdmvVersion, CompareOp, CrossValidationConfig, CrossValidationFailure, DiscDbIndex,
    DiscHashMatchKind, DiscTitleKind, EscalationRecommendation, HdmvCommand, HdmvError,
    HdmvOperand, HdmvReg, HdmvVmConfig, IndexBdmv, IndexObjectRef, IndexTitleEntry, MovieObject,
    MovieObjectBdmv, PlaylistResolutionInput, ResolutionAmbiguityReason, ResolutionOutcome,
    ResolutionSource,
};

fn make_title(
    index: u32,
    playlist: &str,
    duration_seconds: u64,
    size_bytes: u64,
    chapters: u32,
    segment_map: &str,
) -> TitleInfo {
    TitleInfo {
        index,
        name: format!("Title {index}"),
        duration_seconds,
        size_bytes,
        chapters,
        playlist: playlist.to_string(),
        source_filename: playlist.to_string(),
        selected: false,
        segment_map: segment_map.to_string(),
    }
}

/// Builds a 25-playlist Screen Pass decoy disc where `00800.mpls` (at index 14)
/// is the authentic cut and 24 sibling playlists permute the same 5 segments.
/// Decoy index 0 intentionally has +1s duration and slightly larger size so
/// structural ranking alone would pick the decoy if verification were broken.
fn screen_pass_25_decoys() -> Vec<TitleInfo> {
    let mut titles = Vec::with_capacity(25);
    let perms = [
        "1,2,3,4,5",
        "1,2,3,5,4",
        "1,2,4,3,5",
        "1,2,4,5,3",
        "1,2,5,3,4",
        "1,2,5,4,3",
        "1,3,2,4,5",
        "1,3,2,5,4",
        "1,3,4,2,5",
        "1,3,4,5,2",
        "1,3,5,2,4",
        "1,3,5,4,2",
        "1,4,2,3,5",
        "1,4,2,5,3",
        "5,1,4,2,3", // index 14 -> authentic 00800.mpls
        "1,4,3,2,5",
        "1,4,3,5,2",
        "1,4,5,2,3",
        "1,4,5,3,2",
        "1,5,2,3,4",
        "1,5,2,4,3",
        "1,5,3,2,4",
        "1,5,3,4,2",
        "1,5,4,2,3",
        "1,5,4,3,2",
    ];

    for (idx, segs) in perms.iter().enumerate() {
        let playlist = if idx == 14 {
            "00800.mpls".to_string()
        } else {
            format!("{:05}.mpls", 100 + idx)
        };
        let duration = if idx == 0 { 6601 } else { 6600 };
        let size = if idx == 0 {
            28_050_000_000
        } else {
            28_000_000_000
        };
        titles.push(make_title(idx as u32, &playlist, duration, size, 16, segs));
    }
    titles
}

fn sample_disc_files() -> Vec<(String, u64)> {
    vec![
        ("BDMV/index.bdmv".to_string(), 144),
        ("BDMV/MovieObject.bdmv".to_string(), 512),
        ("BDMV/STREAM/00001.m2ts".to_string(), 5_100_000_000),
        ("BDMV/STREAM/00002.m2ts".to_string(), 6_200_000_000),
        ("BDMV/STREAM/00003.m2ts".to_string(), 5_800_000_000),
        ("BDMV/STREAM/00004.m2ts".to_string(), 4_900_000_000),
        ("BDMV/STREAM/00005.m2ts".to_string(), 6_000_000_000),
    ]
}

#[test]
fn stage1_discdb_resolves_screen_pass_when_cross_validated() {
    // Catches regressions where Stage 1 fails to match computed disc hashes or
    // Stage 3 picks decoy index 0 instead of the cross-validated playlist 00800.mpls.
    let disc_files = sample_disc_files();
    let refs: Vec<(&str, u64)> = disc_files
        .iter()
        .map(|(path, size)| (path.as_str(), *size))
        .collect();
    let content_hash = thediscdb_content_hash(&refs);
    let m256 = matrix256(&refs);

    let index_json = format!(
        r#"{{
            "schema_version": 1,
            "entries": [
                {{
                    "contentHash": "{content_hash}",
                    "matrix256": "{m256}",
                    "title": "Synthetic Mystery",
                    "year": 2024,
                    "media_type": "movie",
                    "titles": [
                        {{
                            "sourceFile": "BDMV/PLAYLIST/00800.MPLS",
                            "segmentMap": "00005, 00001, 00004, 00002, 00003",
                            "durationSeconds": 6602,
                            "title": "Theatrical Cut",
                            "type": "MainMovie",
                            "edition": "Theatrical"
                        }}
                    ]
                }}
            ]
        }}"#
    );

    let db = DiscDbIndex::from_json_str(&index_json).expect("valid DiscDbIndex JSON");
    let input = PlaylistResolutionInput {
        titles: screen_pass_25_decoys(),
        min_seconds: 1200,
        mode: RipMode::Smart,
        disc_files,
        disc_db: Some(&db),
        cross_validation: CrossValidationConfig::default(), // 2s tolerance accepts 6602 vs 6600
        ..PlaylistResolutionInput::default()
    };

    let report = resolve_playlists(&input);
    let db_match = report
        .stage1_discdb
        .as_ref()
        .expect("Stage 1 should match disc");
    assert_eq!(db_match.match_kind, DiscHashMatchKind::Both);
    assert_eq!(db_match.rejected_titles, Vec::new());
    assert_eq!(db_match.verified_titles.len(), 1);

    let label = report
        .label_for_playlist("00800.MPLS")
        .expect("verified title label stored");
    assert_eq!(label.name, "Theatrical Cut");
    assert_eq!(label.kind, DiscTitleKind::MainMovie);
    assert_eq!(label.edition.as_deref(), Some("Theatrical"));

    match report.outcome {
        ResolutionOutcome::Resolved {
            selected,
            source,
            verified_playlists,
        } => {
            assert_eq!(source, ResolutionSource::TheDiscDb);
            assert_eq!(verified_playlists, vec!["00800.mpls"]);
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].index, 14);
            assert_eq!(selected[0].playlist, "00800.mpls");
            assert!(selected[0].selected);
        }
        ResolutionOutcome::Ambiguous { reasons, .. } => {
            panic!("expected Resolved via Stage 1 TheDiscDB, got Ambiguous: {reasons:?}");
        }
    }
}

#[test]
fn stage1_discdb_rejects_tampered_segment_map_and_falls_through_to_ambiguous() {
    // Catches skipping segment_map cross-validation on a matching content_hash:
    // a stale/tampered DB row pointing to 00800.mpls with the wrong segment order
    // MUST be rejected with SegmentMapMismatch and fall through to Ambiguous.
    let disc_files = sample_disc_files();
    let refs: Vec<(&str, u64)> = disc_files
        .iter()
        .map(|(path, size)| (path.as_str(), *size))
        .collect();
    let content_hash = thediscdb_content_hash(&refs);

    let index_json = format!(
        r#"{{
            "schema_version": 1,
            "entries": [
                {{
                    "content_hash": "{content_hash}",
                    "title": "Tampered Entry",
                    "titles": [
                        {{
                            "source_file": "00800.mpls",
                            "segment_map": "1,2,3,4,5",
                            "duration_seconds": 6600,
                            "name": "Wrong Cut",
                            "kind": "main_movie"
                        }}
                    ]
                }}
            ]
        }}"#
    );

    let db = DiscDbIndex::from_json_str(&index_json).expect("valid JSON");
    let input = PlaylistResolutionInput {
        titles: screen_pass_25_decoys(),
        min_seconds: 1200,
        mode: RipMode::Smart,
        disc_files,
        disc_db: Some(&db),
        ..PlaylistResolutionInput::default()
    };

    let report = resolve_playlists(&input);
    let db_match = report
        .stage1_discdb
        .as_ref()
        .expect("entry matched by content_hash");
    assert_eq!(db_match.verified_titles, Vec::new());
    assert_eq!(
        db_match.rejected_titles,
        vec![CrossValidationFailure::SegmentMapMismatch {
            source_file: "00800.mpls".to_string(),
            scanned_title_index: 14,
            db_segments: vec![1, 2, 3, 4, 5],
            scanned_segments: vec![5, 1, 4, 2, 3],
        }]
    );

    assert!(
        matches!(report.outcome, ResolutionOutcome::Ambiguous { .. }),
        "tampered TheDiscDB row must not bypass Screen Pass ambiguity gate"
    );
}

#[test]
fn stage1_discdb_rejects_duration_over_tolerance_and_hash_contradictions() {
    // Catches off-by-one duration tolerance bugs (> 2s must fail) and silent
    // acceptance of an entry whose matrix256 contradicts the scanned disc.
    let disc_files = sample_disc_files();
    let refs: Vec<(&str, u64)> = disc_files
        .iter()
        .map(|(path, size)| (path.as_str(), *size))
        .collect();
    let content_hash = thediscdb_content_hash(&refs);
    let m256 = matrix256(&refs);

    let stale_duration_json = format!(
        r#"{{
            "entries": [
                {{
                    "matrix256": "{m256}",
                    "title": "Stale Runtime",
                    "titles": [
                        {{
                            "source_file": "00800.mpls",
                            "segment_map": "5,1,4,2,3",
                            "duration_seconds": 6603,
                            "name": "Stale Cut"
                        }}
                    ]
                }}
            ]
        }}"#
    );

    let db = DiscDbIndex::from_json_str(&stale_duration_json).expect("valid JSON");
    let report = resolve_playlists(&PlaylistResolutionInput {
        titles: screen_pass_25_decoys(),
        min_seconds: 1200,
        disc_files: disc_files.clone(),
        disc_db: Some(&db),
        cross_validation: CrossValidationConfig {
            duration_tolerance_seconds: 2,
        },
        ..PlaylistResolutionInput::default()
    });

    let db_match = report
        .stage1_discdb
        .as_ref()
        .expect("should match via matrix256");
    assert_eq!(db_match.match_kind, DiscHashMatchKind::Matrix256);
    assert_eq!(db_match.verified_titles, Vec::new());
    assert_eq!(
        db_match.rejected_titles,
        vec![CrossValidationFailure::DurationMismatch {
            source_file: "00800.mpls".to_string(),
            scanned_title_index: 14,
            db_duration_seconds: 6603,
            scanned_duration_seconds: 6600,
            tolerance_seconds: 2,
        }]
    );
    assert!(matches!(
        report.outcome,
        ResolutionOutcome::Ambiguous { .. }
    ));

    // Entry with matching content_hash but conflicting matrix256 must NOT match.
    let conflicting_json = format!(
        r#"{{
            "entries": [
                {{
                    "content_hash": "{content_hash}",
                    "matrix256": "0000000000000000000000000000000000000000000000000000000000000000",
                    "title": "Different Layout Same Streams",
                    "titles": [
                        {{
                            "source_file": "00800.mpls",
                            "segment_map": "5,1,4,2,3",
                            "duration_seconds": 6600
                        }}
                    ]
                }}
            ]
        }}"#
    );
    let conflicting_db = DiscDbIndex::from_json_str(&conflicting_json).expect("valid JSON");
    assert!(
        conflicting_db.lookup_from_disc_files(&refs).is_none(),
        "contradictory matrix256 must prevent matching"
    );
}

#[test]
fn stage2_hdmv_vm_parses_binary_indx0200_mobj0200_and_resolves_screen_pass() {
    // Exercises full binary encoding/parsing of INDX0200 + MOBJ0200 and VM
    // execution: FirstPlayback -> JumpTitle(1) -> CallObject(2) -> arithmetic
    // on GPR/PSR -> Resume -> Compare -> SetStream -> PlayPL(800).
    let index = IndexBdmv {
        version: BdmvVersion::V0200,
        first_playback: IndexObjectRef::hdmv(0),
        top_menu: IndexObjectRef::hdmv(0),
        titles: vec![IndexTitleEntry {
            access_type: 0,
            target: IndexObjectRef::hdmv(1),
        }],
    };

    let mobj = MovieObjectBdmv {
        version: BdmvVersion::V0200,
        objects: vec![
            // Object 0 (FirstPlayback): initialize GPR[0] = PSR[20] (region 1), JumpTitle(1).
            MovieObject {
                commands: vec![
                    HdmvCommand::move_op(0, HdmvOperand::Register(HdmvReg::Psr(20))),
                    HdmvCommand::jump_title(1),
                ],
                ..MovieObject::default()
            },
            // Object 1 (Title 1): CallObject(2) to compute playlist ID in GPR[10], verify, PlayPL.
            MovieObject {
                resume_intention: true,
                commands: vec![
                    HdmvCommand::call_object(2),
                    // Compare EQ GPR[10], 800 -> true, executes PlayPL GPR[10]
                    HdmvCommand::compare(
                        CompareOp::Eq,
                        HdmvOperand::Register(HdmvReg::Gpr(10)),
                        HdmvOperand::Immediate(800),
                    ),
                    HdmvCommand::goto(5),
                    HdmvCommand::play_pl(100), // skipped decoy branch
                    HdmvCommand::break_cmd(),
                    HdmvCommand::set_stream(
                        HdmvOperand::Immediate(0x8001_0000),
                        HdmvOperand::Immediate(0),
                    ),
                    HdmvCommand::play_pl_reg(HdmvReg::Gpr(10)),
                    HdmvCommand::break_cmd(),
                ],
                ..MovieObject::default()
            },
            // Object 2 (Helper): GPR[10] = ((799 + GPR[0]) & 0x3FF) | 0 -> 800, Resume.
            MovieObject {
                commands: vec![
                    HdmvCommand::move_op(10, HdmvOperand::Immediate(805)),
                    HdmvCommand::sub_op(10, HdmvOperand::Immediate(6)), // 799
                    HdmvCommand::add_op(10, HdmvOperand::Register(HdmvReg::Gpr(0))), // 800
                    HdmvCommand::and_op(10, HdmvOperand::Immediate(0x03FF)), // 800
                    HdmvCommand::or_op(10, HdmvOperand::Immediate(0)),  // 800
                    HdmvCommand::resume(),
                ],
                ..MovieObject::default()
            },
        ],
    };

    let index_bytes = encode_index_bdmv(&index).expect("encode INDX0200");
    let mobj_bytes = encode_movie_object_bdmv(&mobj).expect("encode MOBJ0200");
    assert_eq!(&index_bytes[0..8], b"INDX0200");
    assert_eq!(&mobj_bytes[0..8], b"MOBJ0200");

    // Verify wire round-trip fidelity on parsed structures.
    assert_eq!(parse_index_bdmv(&index_bytes).expect("parse index"), index);
    assert_eq!(
        parse_movie_object_bdmv(&mobj_bytes).expect("parse mobj"),
        mobj
    );

    let report = resolve_playlists(&PlaylistResolutionInput {
        titles: screen_pass_25_decoys(),
        min_seconds: 1200,
        mode: RipMode::Smart,
        index_bdmv: Some(&index_bytes),
        movie_object_bdmv: Some(&mobj_bytes),
        hdmv_config: HdmvVmConfig::default(),
        ..PlaylistResolutionInput::default()
    });

    let hdmv = report.stage2_hdmv.as_ref().expect("HDMV executed");
    assert!(report.stage2_hdmv_error.is_none());
    assert!(!hdmv.rnd_encountered);
    assert!(!hdmv.step_limit_hit);
    assert!(hdmv.deterministic_playlists.contains("00800.mpls"));
    assert!(!hdmv.deterministic_playlists.contains("00100.mpls"));
    assert!(hdmv.tainted_playlists.is_empty());

    match report.outcome {
        ResolutionOutcome::Resolved {
            selected,
            source,
            verified_playlists,
        } => {
            assert_eq!(source, ResolutionSource::HdmvVm);
            assert_eq!(verified_playlists, vec!["00800.mpls"]);
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].playlist, "00800.mpls");
            assert_eq!(selected[0].index, 14);
        }
        ResolutionOutcome::Ambiguous { reasons, .. } => {
            panic!("expected Resolved via deterministic HDMV VM, got Ambiguous: {reasons:?}");
        }
    }
}

#[test]
fn stage2_hdmv_vm_taints_rnd_branch_and_fails_closed_as_ambiguous() {
    // Catches failure to propagate RND taint across Compare branches:
    // RND GPR[1], 2 -> Compare EQ GPR[1], 1 -> PlayPL(800) vs PlayPL(801)
    // must put BOTH playlists in tainted_playlists, leave deterministic_playlists
    // empty, and fail closed as Ambiguous.
    let index = IndexBdmv {
        version: BdmvVersion::V0200,
        first_playback: IndexObjectRef::hdmv(0),
        top_menu: IndexObjectRef::hdmv(0),
        titles: vec![IndexTitleEntry {
            access_type: 0,
            target: IndexObjectRef::hdmv(1),
        }],
    };

    let mobj = MovieObjectBdmv {
        version: BdmvVersion::V0200,
        objects: vec![
            MovieObject {
                commands: vec![HdmvCommand::jump_title(1)],
                ..MovieObject::default()
            },
            MovieObject {
                commands: vec![
                    HdmvCommand::rnd_op(1, HdmvOperand::Immediate(2)),
                    HdmvCommand::compare(
                        CompareOp::Eq,
                        HdmvOperand::Register(HdmvReg::Gpr(1)),
                        HdmvOperand::Immediate(1),
                    ),
                    HdmvCommand::goto(5),
                    HdmvCommand::play_pl(801),
                    HdmvCommand::break_cmd(),
                    HdmvCommand::play_pl(800),
                    HdmvCommand::break_cmd(),
                ],
                ..MovieObject::default()
            },
        ],
    };

    let index_bytes = encode_index_bdmv(&index).expect("encode index");
    let mobj_bytes = encode_movie_object_bdmv(&mobj).expect("encode mobj");

    let titles = vec![
        make_title(0, "00800.mpls", 6600, 28_000_000_000, 16, "1,2,3,4"),
        make_title(1, "00801.mpls", 6600, 28_000_000_000, 16, "1,3,2,4"),
    ];

    let report = resolve_playlists(&PlaylistResolutionInput {
        titles,
        min_seconds: 1200,
        index_bdmv: Some(&index_bytes),
        movie_object_bdmv: Some(&mobj_bytes),
        ..PlaylistResolutionInput::default()
    });

    let hdmv = report.stage2_hdmv.as_ref().expect("HDMV executed");
    assert!(hdmv.rnd_encountered);
    assert!(hdmv.deterministic_playlists.is_empty());
    assert!(hdmv.tainted_playlists.contains("00800.mpls"));
    assert!(hdmv.tainted_playlists.contains("00801.mpls"));
    assert_eq!(hdmv.branches_explored, 1);

    match report.outcome {
        ResolutionOutcome::Ambiguous {
            reasons,
            recommended_escalation,
            ..
        } => {
            assert_eq!(
                recommended_escalation,
                EscalationRecommendation::ManualSelectionOrDiscDb
            );
            assert!(
                reasons
                    .iter()
                    .any(|r| matches!(r, ResolutionAmbiguityReason::HdmvRndTainted { .. })),
                "expected HdmvRndTainted reason, got {reasons:?}"
            );
            assert!(
                reasons.iter().any(|r| matches!(
                    r,
                    ResolutionAmbiguityReason::Structural(AmbiguityReason::ExactPermutation { .. })
                )),
                "expected Structural ExactPermutation reason, got {reasons:?}"
            );
        }
        ResolutionOutcome::Resolved { .. } => {
            panic!("RND-tainted HDMV selection MUST fail closed as Ambiguous");
        }
    }
}

#[test]
fn stage2_hdmv_vm_propagates_rnd_taint_through_arithmetic_and_isolates_dead_rnd() {
    // Part 1: RND GPR[1] -> Move GPR[2], GPR[1] -> Add GPR[2], 799 -> PlayPL_PI GPR[2], 0
    // must taint the computed playlist (00800.mpls) even without a Compare instruction,
    // and fail closed as Ambiguous even when no structural twin exists.
    let index = IndexBdmv {
        version: BdmvVersion::V0300,
        first_playback: IndexObjectRef::hdmv(0),
        top_menu: IndexObjectRef::hdmv(0),
        titles: vec![],
    };
    let tainted_mobj = MovieObjectBdmv {
        version: BdmvVersion::V0300,
        objects: vec![MovieObject {
            commands: vec![
                HdmvCommand::rnd_op(1, HdmvOperand::Immediate(5)),
                HdmvCommand::move_op(2, HdmvOperand::Register(HdmvReg::Gpr(1))),
                HdmvCommand::add_op(2, HdmvOperand::Immediate(799)),
                HdmvCommand::play_pl_pi(
                    HdmvOperand::Register(HdmvReg::Gpr(2)),
                    HdmvOperand::Immediate(0),
                ),
                HdmvCommand::break_cmd(),
            ],
            ..MovieObject::default()
        }],
    };

    let idx_bytes = encode_index_bdmv(&index).expect("encode INDX0300");
    let mobj_bytes = encode_movie_object_bdmv(&tainted_mobj).expect("encode MOBJ0300");
    let report = resolve_playlists(&PlaylistResolutionInput {
        titles: vec![make_title(0, "00800.mpls", 6600, 28_000_000_000, 16, "1,2")],
        min_seconds: 1200,
        index_bdmv: Some(&idx_bytes),
        movie_object_bdmv: Some(&mobj_bytes),
        ..PlaylistResolutionInput::default()
    });
    let hdmv = report.stage2_hdmv.as_ref().expect("HDMV executed");
    assert!(hdmv.deterministic_playlists.is_empty());
    assert!(hdmv.tainted_playlists.contains("00800.mpls"));
    assert!(matches!(
        report.outcome,
        ResolutionOutcome::Ambiguous { .. }
    ));

    // Part 2: An unrelated RND into GPR[99] that never feeds into PlayPL(800)
    // must NOT taint deterministic PlayPL(800).
    let isolated_mobj = MovieObjectBdmv {
        version: BdmvVersion::V0200,
        objects: vec![MovieObject {
            commands: vec![
                HdmvCommand::rnd_op(99, HdmvOperand::Immediate(10)),
                HdmvCommand::play_pl(800),
                HdmvCommand::break_cmd(),
            ],
            ..MovieObject::default()
        }],
    };
    let res = execute_hdmv(&index, &isolated_mobj, HdmvVmConfig::default());
    assert!(res.rnd_encountered);
    assert!(res.deterministic_playlists.contains("00800.mpls"));
    assert!(res.tainted_playlists.is_empty());
}

#[test]
fn stage2_hdmv_vm_step_cap_halts_infinite_goto_loop_and_parser_rejects_corrupt_bytes() {
    // Catches infinite-loop hangs in Goto cycles and panics on corrupt BDMV headers.
    let index = IndexBdmv {
        version: BdmvVersion::V0100,
        first_playback: IndexObjectRef::hdmv(0),
        top_menu: IndexObjectRef::hdmv(0),
        titles: vec![],
    };
    let loop_mobj = MovieObjectBdmv {
        version: BdmvVersion::V0100,
        objects: vec![MovieObject {
            commands: vec![HdmvCommand::nop(), HdmvCommand::goto(0)],
            ..MovieObject::default()
        }],
    };

    let idx_bytes = encode_index_bdmv(&index).expect("encode INDX0100");
    let mobj_bytes = encode_movie_object_bdmv(&loop_mobj).expect("encode MOBJ0100");
    let parsed_idx = parse_index_bdmv(&idx_bytes).expect("parse INDX0100");
    let parsed_mobj = parse_movie_object_bdmv(&mobj_bytes).expect("parse MOBJ0100");

    let cfg = HdmvVmConfig {
        max_steps: 128,
        max_branches: 16,
        region_code: 1,
    };
    let res = execute_hdmv(&parsed_idx, &parsed_mobj, cfg);
    assert!(res.step_limit_hit);
    assert_eq!(res.steps_executed, 128);
    assert!(res.deterministic_playlists.is_empty());

    // Parser error guards on malformed binary inputs.
    assert!(matches!(
        parse_index_bdmv(b"SHORT"),
        Err(HdmvError::Truncated { .. })
    ));
    let mut bad_magic = idx_bytes.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    assert!(matches!(
        parse_index_bdmv(&bad_magic),
        Err(HdmvError::InvalidMagic { .. })
    ));
    let mut bad_ver = mobj_bytes;
    bad_ver[4..8].copy_from_slice(b"0999");
    assert!(matches!(
        parse_movie_object_bdmv(&bad_ver),
        Err(HdmvError::UnsupportedVersion { .. })
    ));
}

#[test]
fn stage2_static_bdj_extracts_valid_manifests_ignores_malformed_and_gates_ambiguity() {
    // Exercises static extraction across dcx.xml, playlists.xml, and .properties,
    // verifying comment/malformed filtering, provenance, and ambiguity gating.
    let dcx_xml = r#"
        <?xml version="1.0" encoding="UTF-8"?>
        <dcx>
            <!-- <playlist>00999.mpls</playlist> -->
            <feature>
                <playlist>00800.mpls</playlist>
                <bad>123456.mpls</bad>
                <short>80.mpls</short>
            </feature>
        </dcx>
    "#;
    let playlists_xml = r#"
        <playlists>
            <entry id="main" playlist="00801" />
            <playlist>00802</playlist>
            <entry playlist="notanumber" />
        </playlists>
    "#;
    let properties = r"
        # main.playlist=00998
        ! backup.playlist=00997.mpls
        main.playlist = 00803
        extra.playlists = 00804, 123456, bad, 00800.MPLS
        playlist_count = 00805
    ";

    let hints = scan_static_bdj_manifests(&[
        ("BDMV/JAR/00001/dcx.xml", dcx_xml),
        ("BDMV/JAR/00001/playlists.xml", playlists_xml),
        ("BDMV/JAR/00001/config.properties", properties),
    ]);

    assert_eq!(hints.files_scanned, 3);
    assert_eq!(
        hints.playlists,
        vec![
            "00800.mpls",
            "00801.mpls",
            "00802.mpls",
            "00803.mpls",
            "00804.mpls",
        ]
    );
    assert!(hints.hints.iter().any(|h| {
        h.playlist == "00800.mpls"
            && h.manifest_kind == BdjManifestKind::DcxXml
            && h.source_path == "BDMV/JAR/00001/dcx.xml"
    }));
    assert!(hints.hints.iter().any(|h| {
        h.playlist == "00803.mpls"
            && h.manifest_kind == BdjManifestKind::Properties
            && h.source_path == "BDMV/JAR/00001/config.properties"
    }));

    // Unambiguous single-playlist dcx.xml resolves a 25-decoy Screen Pass disc.
    let resolved_report = resolve_playlists(&PlaylistResolutionInput {
        titles: screen_pass_25_decoys(),
        min_seconds: 1200,
        bdj_manifests: vec![("BDMV/JAR/00000/dcx.xml".to_string(), dcx_xml.to_string())],
        ..PlaylistResolutionInput::default()
    });
    match resolved_report.outcome {
        ResolutionOutcome::Resolved {
            selected,
            source,
            verified_playlists,
        } => {
            assert_eq!(source, ResolutionSource::StaticBdjManifest);
            assert_eq!(verified_playlists, vec!["00800.mpls"]);
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].playlist, "00800.mpls");
        }
        ResolutionOutcome::Ambiguous { reasons, .. } => {
            panic!("unambiguous dcx.xml should resolve Screen Pass disc, got {reasons:?}");
        }
    }

    // Ambiguous playlists.xml naming two twin decoys MUST NOT be trusted.
    let ambiguous_xml = r"
        <playlists>
            <playlist>00100.mpls</playlist>
            <playlist>00800.mpls</playlist>
        </playlists>
    ";
    let ambiguous_report = resolve_playlists(&PlaylistResolutionInput {
        titles: screen_pass_25_decoys(),
        min_seconds: 1200,
        bdj_manifests: vec![(
            "BDMV/JAR/00000/playlists.xml".to_string(),
            ambiguous_xml.to_string(),
        )],
        ..PlaylistResolutionInput::default()
    });
    assert!(
        matches!(
            ambiguous_report.outcome,
            ResolutionOutcome::Ambiguous { .. }
        ),
        "BD-J manifest listing twin decoys must fail closed as Ambiguous"
    );
}

#[test]
fn stage3_unresolved_screen_pass_is_ambiguous_while_clean_movie_and_tv_resolve() {
    // 1. Unresolved 25-decoy Screen Pass disc fails closed as Ambiguous.
    let sp_report = resolve_playlists(&PlaylistResolutionInput {
        titles: screen_pass_25_decoys(),
        min_seconds: 1200,
        mode: RipMode::Smart,
        ..PlaylistResolutionInput::default()
    });
    match sp_report.outcome {
        ResolutionOutcome::Ambiguous {
            reasons,
            recommended_escalation,
            ..
        } => {
            assert_ne!(reasons, Vec::new());
            assert_eq!(
                recommended_escalation,
                EscalationRecommendation::OutOfProcessBdjOrManual
            );
        }
        ResolutionOutcome::Resolved { .. } => {
            panic!("unresolved 25-decoy Screen Pass disc must fail closed");
        }
    }

    // 2. Clean single-feature movie + short extras resolves cleanly in Stage 3.
    let movie_titles = vec![
        make_title(0, "00800.mpls", 7200, 32_000_000_000, 20, "1,2,3"),
        make_title(1, "00801.mpls", 7200, 32_000_000_000, 12, "1,2,3"), // duplicate content_key
        make_title(2, "00900.mpls", 900, 3_500_000_000, 4, "10"),       // short extra
    ];
    let movie_report = resolve_playlists(&PlaylistResolutionInput {
        titles: movie_titles,
        min_seconds: 1200,
        mode: RipMode::Smart,
        ..PlaylistResolutionInput::default()
    });
    match movie_report.outcome {
        ResolutionOutcome::Resolved {
            selected,
            source,
            verified_playlists,
        } => {
            assert_eq!(source, ResolutionSource::StructuralRanking);
            assert_eq!(verified_playlists, Vec::<String>::new());
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].playlist, "00800.mpls");
        }
        ResolutionOutcome::Ambiguous { reasons, .. } => {
            panic!("clean single-feature disc should resolve, got {reasons:?}");
        }
    }

    // 3. Clean 4-episode TV disc (equal-length disjoint segments) resolves all 4 episodes.
    let tv_titles = vec![
        make_title(0, "00010.mpls", 2700, 9_500_000_000, 6, "10"),
        make_title(1, "00011.mpls", 2700, 9_500_000_000, 6, "11"),
        make_title(2, "00012.mpls", 2700, 9_500_000_000, 6, "12"),
        make_title(3, "00013.mpls", 2700, 9_500_000_000, 6, "13"),
        make_title(4, "00900.mpls", 240, 600_000_000, 1, "90"),
    ];
    let tv_report = resolve_playlists(&PlaylistResolutionInput {
        titles: tv_titles,
        min_seconds: 1200,
        mode: RipMode::Smart,
        media_type: Some(MediaType::Tv),
        ..PlaylistResolutionInput::default()
    });
    match tv_report.outcome {
        ResolutionOutcome::Resolved {
            selected,
            source,
            verified_playlists,
        } => {
            assert_eq!(source, ResolutionSource::StructuralRanking);
            assert_eq!(verified_playlists, Vec::<String>::new());
            let playlists: Vec<&str> = selected.iter().map(|t| t.playlist.as_str()).collect();
            assert_eq!(
                playlists,
                vec!["00010.mpls", "00011.mpls", "00012.mpls", "00013.mpls"]
            );
        }
        ResolutionOutcome::Ambiguous { reasons, .. } => {
            panic!("clean TV episode disc should resolve, got {reasons:?}");
        }
    }
}

#[test]
fn stage2_short_intro_logo_from_hdmv_does_not_hijack_feature_selection() {
    // Catches a subtle regression where HDMV FirstPlayback only plays a 15s
    // studio logo (< min_seconds) and stops at TopMenu (BD-J); Stage 3 must NOT
    // select the 15s logo instead of flagging the 25 unresolved feature decoys.
    let index = IndexBdmv {
        version: BdmvVersion::V0200,
        first_playback: IndexObjectRef::hdmv(0),
        top_menu: IndexObjectRef::bdj("00000"),
        titles: vec![IndexTitleEntry {
            access_type: 0,
            target: IndexObjectRef::bdj("00001"),
        }],
    };
    let mobj = MovieObjectBdmv {
        version: BdmvVersion::V0200,
        objects: vec![MovieObject {
            commands: vec![HdmvCommand::play_pl(1), HdmvCommand::jump_title(0)],
            ..MovieObject::default()
        }],
    };
    let idx_bytes = encode_index_bdmv(&index).expect("encode index");
    let mobj_bytes = encode_movie_object_bdmv(&mobj).expect("encode mobj");

    let mut titles = vec![make_title(99, "00001.mpls", 15, 45_000_000, 1, "99")];
    titles.extend(screen_pass_25_decoys());

    let report = resolve_playlists(&PlaylistResolutionInput {
        titles,
        min_seconds: 1200,
        index_bdmv: Some(&idx_bytes),
        movie_object_bdmv: Some(&mobj_bytes),
        ..PlaylistResolutionInput::default()
    });

    let hdmv = report.stage2_hdmv.as_ref().expect("HDMV ran");
    assert!(hdmv.encountered_bdj_objects.contains("00000"));
    match report.outcome {
        ResolutionOutcome::Ambiguous {
            selected,
            recommended_escalation,
            ..
        } => {
            assert_ne!(selected[0].playlist, "00001.mpls");
            assert_eq!(
                recommended_escalation,
                EscalationRecommendation::OutOfProcessBdjOrManual
            );
        }
        ResolutionOutcome::Resolved { selected, .. } => {
            panic!("15s intro logo must not resolve 25-decoy Screen Pass disc: {selected:?}");
        }
    }
}

#[test]
fn stage1_discdb_resolves_tv_episodes_and_ignores_extra_in_smart_mode() {
    // Catches TV episode metadata loss and ensures Stage 1 Episode rows
    // infer TV mode when caller omits media_type, excluding tagged Extras.
    let disc_files = sample_disc_files();
    let refs: Vec<(&str, u64)> = disc_files
        .iter()
        .map(|(path, size)| (path.as_str(), *size))
        .collect();
    let content_hash = thediscdb_content_hash(&refs);

    let json = format!(
        r#"{{
            "entries": [
                {{
                    "content_hash": "{content_hash}",
                    "title": "Synthetic Anthology S01D01",
                    "titles": [
                        {{
                            "source_file": "00010.mpls",
                            "segment_map": "10,11",
                            "duration_seconds": 2650,
                            "name": "Pilot",
                            "kind": "episode",
                            "season": 1,
                            "episode": 1
                        }},
                        {{
                            "source_file": "00012.mpls",
                            "segment_map": "12,13",
                            "duration_seconds": 2710,
                            "name": "Second Contact",
                            "kind": "episode",
                            "season": 1,
                            "episode": 2
                        }},
                        {{
                            "source_file": "00900.mpls",
                            "segment_map": "90",
                            "duration_seconds": 2400,
                            "name": "Making Of",
                            "kind": "extra"
                        }}
                    ]
                }}
            ]
        }}"#
    );

    let db = DiscDbIndex::from_json_str(&json).expect("valid TV JSON");
    let titles = vec![
        make_title(0, "00010.mpls", 2650, 9_100_000_000, 6, "10,11"),
        make_title(1, "00012.mpls", 2710, 9_300_000_000, 6, "12,13"),
        make_title(2, "00900.mpls", 2400, 8_800_000_000, 4, "90"),
    ];

    let report = resolve_playlists(&PlaylistResolutionInput {
        titles,
        min_seconds: 1200,
        mode: RipMode::Smart,
        disc_files,
        disc_db: Some(&db),
        ..PlaylistResolutionInput::default()
    });

    assert_eq!(
        report
            .label_for_playlist("00010.mpls")
            .and_then(|l| l.episode),
        Some(1)
    );
    assert_eq!(
        report
            .label_for_playlist("00012.mpls")
            .and_then(|l| l.episode),
        Some(2)
    );
    match report.outcome {
        ResolutionOutcome::Resolved {
            selected, source, ..
        } => {
            assert_eq!(source, ResolutionSource::TheDiscDb);
            let playlists: Vec<&str> = selected.iter().map(|t| t.playlist.as_str()).collect();
            assert_eq!(playlists, vec!["00010.mpls", "00012.mpls"]);
        }
        ResolutionOutcome::Ambiguous { reasons, .. } => {
            panic!("verified 2-episode TV disc should resolve, got {reasons:?}");
        }
    }
}

#[test]
fn stage2_hdmv_branch_cap_and_all_compare_predicates_plus_bdj_first_playback() {
    // 1. Verify NE/GE/GT/LE/LT compare predicates and JumpObject control flow.
    let index = IndexBdmv {
        version: BdmvVersion::V0200,
        first_playback: IndexObjectRef::hdmv(0),
        top_menu: IndexObjectRef::hdmv(0),
        titles: vec![],
    };
    let cmp_mobj = MovieObjectBdmv {
        version: BdmvVersion::V0200,
        objects: vec![
            MovieObject {
                commands: vec![
                    HdmvCommand::move_op(1, HdmvOperand::Immediate(10)),
                    HdmvCommand::compare(
                        CompareOp::Ne,
                        HdmvOperand::Register(HdmvReg::Gpr(1)),
                        HdmvOperand::Immediate(10),
                    ),
                    HdmvCommand::play_pl(901), // skipped (10 != 10 is false)
                    HdmvCommand::compare(
                        CompareOp::Gt,
                        HdmvOperand::Register(HdmvReg::Gpr(1)),
                        HdmvOperand::Immediate(5),
                    ),
                    HdmvCommand::jump_object(1), // taken (10 > 5 is true)
                    HdmvCommand::play_pl(902),   // skipped by JumpObject
                ],
                ..MovieObject::default()
            },
            MovieObject {
                commands: vec![
                    HdmvCommand::compare(
                        CompareOp::Ge,
                        HdmvOperand::Register(HdmvReg::Gpr(1)),
                        HdmvOperand::Immediate(10),
                    ),
                    HdmvCommand::compare(
                        CompareOp::Le,
                        HdmvOperand::Register(HdmvReg::Gpr(1)),
                        HdmvOperand::Immediate(10),
                    ),
                    HdmvCommand::compare(
                        CompareOp::Lt,
                        HdmvOperand::Register(HdmvReg::Gpr(1)),
                        HdmvOperand::Immediate(11),
                    ),
                    HdmvCommand::play_pl(800), // taken only if GE && LE && LT all hold
                    HdmvCommand::break_cmd(),
                ],
                ..MovieObject::default()
            },
        ],
    };
    let cmp_res = execute_hdmv(&index, &cmp_mobj, HdmvVmConfig::default());
    assert_eq!(cmp_res.deterministic_playlists.len(), 1);
    assert!(cmp_res.deterministic_playlists.contains("00800.mpls"));

    // 2. Verify max_branches caps exponential RND branch cascades cleanly.
    let branch_bomb = MovieObjectBdmv {
        version: BdmvVersion::V0200,
        objects: vec![MovieObject {
            commands: vec![
                HdmvCommand::rnd_op(1, HdmvOperand::Immediate(2)),
                HdmvCommand::compare(
                    CompareOp::Eq,
                    HdmvOperand::Register(HdmvReg::Gpr(1)),
                    HdmvOperand::Immediate(1),
                ),
                HdmvCommand::goto(0),
                HdmvCommand::goto(0),
            ],
            ..MovieObject::default()
        }],
    };
    let capped = execute_hdmv(
        &index,
        &branch_bomb,
        HdmvVmConfig {
            max_steps: 4096,
            max_branches: 4,
            region_code: 1,
        },
    );
    assert!(capped.branch_limit_hit);
    assert_eq!(capped.branches_explored, 4);
    assert!(capped.deterministic_playlists.is_empty());

    // 3. Verify BD-J FirstPlayback never fabricates HDMV playlists and records BDJO ID.
    let bdj_index = IndexBdmv {
        version: BdmvVersion::V0200,
        first_playback: IndexObjectRef::bdj("00000"),
        top_menu: IndexObjectRef::bdj("00000"),
        titles: vec![IndexTitleEntry {
            access_type: 0,
            target: IndexObjectRef::hdmv(0),
        }],
    };
    let bdj_res = execute_hdmv(&bdj_index, &cmp_mobj, HdmvVmConfig::default());
    assert!(bdj_res.deterministic_playlists.is_empty());
    assert!(bdj_res.encountered_bdj_objects.contains("00000"));
}
