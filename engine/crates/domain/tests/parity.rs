use std::collections::HashSet;

use serde::Deserialize;
use uvrip_domain::{
    ambiguous_title_pairs, choose_titles, content_key, detect_ambiguity, drive_id,
    fingerprint_disc, has_ambiguous_selection, matrix256, parse_segment_map,
    thediscdb_content_hash, unique_titles, AmbiguityReason, AudioMode, CompatibilityInfo,
    DriveInfo, MediaType, RipMode, SubtitleMode, TitleInfo, TrackDescriptor, TrackSelectionPolicy,
};

const PARITY_JSON: &str = include_str!("vectors/domain_parity.json");

#[derive(Deserialize)]
struct ParityFixture {
    #[serde(rename = "drive_id_cases")]
    drive_ids: Vec<DriveIdCase>,
    #[serde(rename = "fingerprint_cases")]
    fingerprints: Vec<FingerprintCase>,
    #[serde(rename = "unique_titles_cases")]
    unique_titles: Vec<UniqueTitlesCase>,
    #[serde(rename = "choose_titles_cases")]
    choose_titles: Vec<ChooseTitlesCase>,
    #[serde(rename = "disc_hash_cases")]
    disc_hashes: DiscHashCases,
}

#[derive(Deserialize)]
struct DriveIdCase {
    label: String,
    index: u32,
    name: String,
    device: String,
    expected: String,
}

#[derive(Deserialize)]
struct FingerprintCase {
    label: String,
    disc_name: String,
    titles: Vec<TitleInfo>,
    expected: String,
}

#[derive(Deserialize)]
struct UniqueTitlesCase {
    label: String,
    titles: Vec<TitleInfo>,
    expected_indexes: Vec<u32>,
}

#[derive(Deserialize)]
struct ChooseTitlesCase {
    label: String,
    min_seconds: u64,
    mode: RipMode,
    media_type: Option<MediaType>,
    titles: Vec<TitleInfo>,
    expected_indexes: Vec<u32>,
}

#[derive(Deserialize)]
struct DiscHashCases {
    thediscdb_entries: Vec<(String, u64)>,
    expected_thediscdb_content_hash: String,
    matrix256_entries: Vec<(String, u64)>,
    expected_matrix256: String,
}

fn load_fixture() -> ParityFixture {
    serde_json::from_str(PARITY_JSON).expect("valid domain_parity.json")
}

#[test]
fn drive_id_matches_uvrip_v041_vectors() {
    // Regression: catches delimiter, index-fallback, or SHA-256 truncation drift from the reference vectors.
    let fixture = load_fixture();
    for case in fixture.drive_ids {
        assert_eq!(
            drive_id(case.index, &case.name, &case.device),
            case.expected,
            "case={}",
            case.label
        );
    }
}

#[test]
fn fingerprint_disc_matches_uvrip_v041_vectors() {
    // Regression: catches field-order or delimiter drift from the reference vectors.
    let fixture = load_fixture();
    for case in fixture.fingerprints {
        assert_eq!(
            fingerprint_disc(&case.disc_name, &case.titles),
            case.expected,
            "case={}",
            case.label
        );
    }
}

#[test]
fn unique_titles_matches_uvrip_v041_vectors() {
    // Regression: catches .mpls priority, chapter preference, or order-preservation drift.
    let fixture = load_fixture();
    for case in fixture.unique_titles {
        let kept: Vec<u32> = unique_titles(&case.titles)
            .into_iter()
            .map(|t| t.index)
            .collect();
        assert_eq!(kept, case.expected_indexes, "case={}", case.label);
    }
}

#[test]
fn choose_titles_matches_uvrip_v041_vectors_and_fixes_tie_break_and_decoy_guard() {
    // Regression: catches Rust max_by_key last-element tie-break drift vs first-maximum selection,
    // UHD bitrate tier filtering, and <=95 min movie decoy misclassification as TV episodes.
    let fixture = load_fixture();
    for mut case in fixture.choose_titles {
        let selected = choose_titles(
            &mut case.titles,
            case.min_seconds,
            case.mode,
            case.media_type,
        );
        let selected_indexes: Vec<u32> = selected.iter().map(|t| t.index).collect();
        assert_eq!(
            selected_indexes, case.expected_indexes,
            "case={}",
            case.label
        );
        assert!(
            selected.iter().all(|t| t.selected),
            "returned selected titles must have selected=true for case={}",
            case.label
        );
        let marked_in_place: Vec<u32> = case
            .titles
            .iter()
            .filter(|t| t.selected)
            .map(|t| t.index)
            .collect();
        assert_eq!(
            marked_in_place, case.expected_indexes,
            "in-place selected flags mismatch for case={}",
            case.label
        );
    }
}

#[test]
fn parse_segment_map_handles_m2ts_fallback_and_rejects_malformed_inputs() {
    // Regression: catches bare .m2ts fallback failure or accepting trailing whitespace/alpha garbage.
    assert_eq!(
        parse_segment_map("10, 20, 30", "00800.mpls"),
        Some(vec![10, 20, 30])
    );
    assert_eq!(parse_segment_map("", "00056.m2ts"), Some(vec![56]));
    assert_eq!(parse_segment_map("", "00056.M2TS"), Some(vec![56]));
    assert_eq!(parse_segment_map("", "00800.mpls"), None);
    assert_eq!(parse_segment_map(" 10,20", ""), None);
    assert_eq!(parse_segment_map("10,20 ", ""), None);
    assert_eq!(parse_segment_map("10,abc", ""), None);
    assert_eq!(parse_segment_map("", ".m2ts"), None);

    let zero_size = TitleInfo {
        index: 0,
        duration_seconds: 5400,
        size_bytes: 0,
        segment_map: "1,2".to_string(),
        ..Default::default()
    };
    assert_eq!(content_key(&zero_size), None);
}

#[test]
fn ambiguity_gap1_missing_map_twins_caught_for_single_and_multi_selection() {
    // Gap 1 regression: 1-element movie selection with missing segment map must flag unselected twin.
    let twin_a = TitleInfo {
        index: 0,
        duration_seconds: 7200,
        size_bytes: 30_000_000_000,
        playlist: "00800.mpls".to_string(),
        ..Default::default()
    };
    let twin_b = TitleInfo {
        index: 1,
        duration_seconds: 7200,
        size_bytes: 30_000_000_000,
        playlist: "00801.mpls".to_string(),
        ..Default::default()
    };
    let verified = HashSet::new();

    let reasons = detect_ambiguity(
        std::slice::from_ref(&twin_a),
        &[twin_a.clone(), twin_b.clone()],
        Some(MediaType::Movie),
        &verified,
    );
    assert_eq!(
        reasons,
        vec![AmbiguityReason::MissingMapTwin {
            selected_index: 0,
            other_index: 1,
            duration_seconds: 7200,
            size_bytes: 30_000_000_000,
        }]
    );
    assert!(ambiguous_title_pairs(&[twin_a, twin_b]));

    // Zero-size missing-map pairs must NOT trigger MissingMapTwin.
    let zero_a = TitleInfo {
        index: 0,
        duration_seconds: 7200,
        size_bytes: 0,
        ..Default::default()
    };
    let zero_b = TitleInfo {
        index: 1,
        duration_seconds: 7200,
        size_bytes: 0,
        ..Default::default()
    };
    assert!(!has_ambiguous_selection(
        std::slice::from_ref(&zero_a),
        &[zero_a.clone(), zero_b],
        Some(MediaType::Movie),
        &verified
    ));
}

#[test]
fn ambiguity_gap2_exact_and_near_twin_permutations_are_detected() {
    // Gap 2 regression: catches exact reorders ("1,2" vs "2,1") AND 1-clip Screen Pass swaps
    // within <= 2s and <= 0.5% size with >= 50% shared segments.
    let verified = HashSet::new();

    let exact_a = TitleInfo {
        index: 0,
        duration_seconds: 2700,
        size_bytes: 20_000_000_000,
        playlist: "00800.mpls".to_string(),
        segment_map: "1,2".to_string(),
        ..Default::default()
    };
    let exact_b = TitleInfo {
        index: 1,
        duration_seconds: 2700,
        size_bytes: 20_000_000_000,
        playlist: "00801.mpls".to_string(),
        segment_map: "2,1".to_string(),
        ..Default::default()
    };
    let exact_reasons = detect_ambiguity(
        std::slice::from_ref(&exact_a),
        &[exact_a.clone(), exact_b],
        Some(MediaType::Movie),
        &verified,
    );
    assert_eq!(
        exact_reasons,
        vec![AmbiguityReason::ExactPermutation {
            selected_index: 0,
            other_index: 1,
            duration_delta_seconds: 0,
        }]
    );

    let sp_a = TitleInfo {
        index: 0,
        duration_seconds: 7200,
        size_bytes: 30_000_000_000,
        playlist: "00800.mpls".to_string(),
        segment_map: "10,20,30,40".to_string(),
        ..Default::default()
    };
    let sp_b = TitleInfo {
        index: 1,
        duration_seconds: 7202,
        size_bytes: 30_100_000_000,
        playlist: "00801.mpls".to_string(),
        segment_map: "10,20,30,41".to_string(),
        ..Default::default()
    };
    let near_reasons = detect_ambiguity(
        std::slice::from_ref(&sp_a),
        &[sp_a.clone(), sp_b],
        Some(MediaType::Movie),
        &verified,
    );
    assert_eq!(
        near_reasons,
        vec![AmbiguityReason::NearTwinPermutation {
            selected_index: 0,
            other_index: 1,
            duration_delta_seconds: 2,
            shared_segments: 3,
            total_segments: 4,
        }]
    );
}

#[test]
fn ambiguity_gap2_tolerances_and_disjoint_tv_episodes_do_not_false_positive() {
    // Regression: verifies > 2s duration delta, > 0.5% size delta, and disjoint TV episodes
    // ("56" vs "57") are never falsely flagged as near-twin permutations.
    let verified = HashSet::new();
    let sp_a = TitleInfo {
        index: 0,
        duration_seconds: 7200,
        size_bytes: 30_000_000_000,
        playlist: "00800.mpls".to_string(),
        segment_map: "10,20,30,40".to_string(),
        ..Default::default()
    };
    let too_far_dur = TitleInfo {
        index: 2,
        duration_seconds: 7203,
        size_bytes: 30_000_000_000,
        playlist: "00802.mpls".to_string(),
        segment_map: "10,20,30,41".to_string(),
        ..Default::default()
    };
    let too_far_size = TitleInfo {
        index: 3,
        duration_seconds: 7200,
        size_bytes: 30_200_000_000,
        playlist: "00803.mpls".to_string(),
        segment_map: "10,20,30,41".to_string(),
        ..Default::default()
    };
    assert!(!has_ambiguous_selection(
        std::slice::from_ref(&sp_a),
        &[sp_a.clone(), too_far_dur, too_far_size],
        Some(MediaType::Movie),
        &verified
    ));

    let ep1 = TitleInfo {
        index: 4,
        duration_seconds: 2700,
        size_bytes: 25_000_000_000,
        playlist: "00801.mpls".to_string(),
        segment_map: "56".to_string(),
        ..Default::default()
    };
    let ep2 = TitleInfo {
        index: 5,
        duration_seconds: 2700,
        size_bytes: 25_000_000_000,
        playlist: "00802.mpls".to_string(),
        segment_map: "57".to_string(),
        ..Default::default()
    };
    assert!(!has_ambiguous_selection(
        &[ep1.clone(), ep2.clone()],
        &[ep1, ep2],
        Some(MediaType::Tv),
        &verified
    ));
}

#[test]
fn ambiguity_gap3_include_extras_still_detects_movie_decoys() {
    // Gap 3 regression: UVRIP v0.4.1 skipped permutation checks whenever len(selected) > 1,
    // so include_extras=true silently bypassed the obfuscation gate on both unselected decoys
    // and decoys appended into selected.
    let verified = HashSet::new();
    let main_feature = TitleInfo {
        index: 0,
        duration_seconds: 7200,
        size_bytes: 30_000_000_000,
        playlist: "00800.mpls".to_string(),
        segment_map: "10,20,30,40".to_string(),
        ..Default::default()
    };
    let decoy = TitleInfo {
        index: 1,
        duration_seconds: 7201,
        size_bytes: 30_050_000_000,
        playlist: "00801.mpls".to_string(),
        segment_map: "10,30,20,40".to_string(),
        ..Default::default()
    };
    let extra = TitleInfo {
        index: 2,
        duration_seconds: 900,
        size_bytes: 2_500_000_000,
        playlist: "00120.mpls".to_string(),
        segment_map: "90".to_string(),
        ..Default::default()
    };
    let all = vec![main_feature.clone(), decoy.clone(), extra.clone()];

    // Case 3A: selected has main feature + extra (len=2), decoy remains unselected.
    assert!(has_ambiguous_selection(
        &[main_feature.clone(), extra.clone()],
        &all,
        Some(MediaType::Movie),
        &verified
    ));

    // Case 3B: service.py-style include_extras appends decoy into selected (len=3).
    assert!(has_ambiguous_selection(
        &[main_feature, decoy, extra],
        &all,
        Some(MediaType::Movie),
        &verified
    ));
}

#[test]
fn ambiguity_gap4_verified_playlists_bypass_only_when_selected_playlist_is_verified() {
    // Gap 4 regression: externally verified playlist (TheDiscDB/HDMV) clears ambiguity when chosen,
    // but selecting an unverified decoy when only the real playlist is verified must STILL flag.
    let real_feature = TitleInfo {
        index: 0,
        duration_seconds: 7200,
        size_bytes: 30_000_000_000,
        playlist: "00800.mpls".to_string(),
        segment_map: "10,20,30".to_string(),
        ..Default::default()
    };
    let decoy = TitleInfo {
        index: 1,
        duration_seconds: 7200,
        size_bytes: 30_000_000_000,
        playlist: "00801.mpls".to_string(),
        segment_map: "10,99,30".to_string(),
        ..Default::default()
    };
    let all = vec![real_feature.clone(), decoy.clone()];

    let verified: HashSet<String> = HashSet::from(["00800.MPLS".to_string()]);
    assert!(!has_ambiguous_selection(
        std::slice::from_ref(&real_feature),
        &all,
        Some(MediaType::Movie),
        &verified
    ));

    // Choosing the unverified decoy while only 00800.mpls is verified must still trigger review.
    assert!(has_ambiguous_selection(
        std::slice::from_ref(&decoy),
        &all,
        Some(MediaType::Movie),
        &verified
    ));

    // Selecting both verified + unverified together must still trigger review.
    assert!(has_ambiguous_selection(
        &[real_feature.clone(), decoy.clone()],
        &all,
        Some(MediaType::Movie),
        &verified
    ));

    // Explicitly verifying both editions (e.g. Theatrical + Director's Cut) clears review.
    let both_verified: HashSet<String> =
        HashSet::from(["00800.mpls".to_string(), "00801.mpls".to_string()]);
    assert!(!has_ambiguous_selection(
        &[real_feature, decoy],
        &all,
        Some(MediaType::Movie),
        &both_verified
    ));
}

#[test]
fn ambiguity_gap5_under_95m_movie_decoys_end_to_end_choose_and_flag() {
    // Gap 5 regression: a <= 95 min movie with 4 Screen Pass decoys and media_type=None must
    // select only 1 primary title (not all 4 as TV episodes) and flag it as ambiguous.
    let mut titles = vec![
        TitleInfo {
            index: 0,
            duration_seconds: 5400,
            size_bytes: 30_000_000_000,
            chapters: 12,
            playlist: "00800.mpls".to_string(),
            segment_map: "10,20,30,40".to_string(),
            ..Default::default()
        },
        TitleInfo {
            index: 1,
            duration_seconds: 5400,
            size_bytes: 30_000_000_000,
            chapters: 12,
            playlist: "00801.mpls".to_string(),
            segment_map: "10,30,20,40".to_string(),
            ..Default::default()
        },
        TitleInfo {
            index: 2,
            duration_seconds: 5401,
            size_bytes: 30_010_000_000,
            chapters: 12,
            playlist: "00802.mpls".to_string(),
            segment_map: "10,20,30,41".to_string(),
            ..Default::default()
        },
        TitleInfo {
            index: 3,
            duration_seconds: 5399,
            size_bytes: 29_990_000_000,
            chapters: 12,
            playlist: "00803.mpls".to_string(),
            segment_map: "10,20,40,30".to_string(),
            ..Default::default()
        },
    ];
    let unique = unique_titles(&titles);
    let selected = choose_titles(&mut titles, 1200, RipMode::Smart, None);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].index, 2);

    let reasons = detect_ambiguity(&selected, &unique, None, &HashSet::new());
    assert_eq!(reasons.len(), 3);
}

#[test]
fn track_selection_policy_prevents_silent_mute_rip_on_foreign_language_discs() {
    // Regression: preferred=["eng"] on a Japanese-only disc must keep the primary non-commentary
    // audio track by default instead of silently producing a mute rip.
    let tracks = vec![
        TrackDescriptor {
            index: 1,
            language: "jpn".to_string(),
            is_default: false,
            is_forced: false,
            is_commentary: true,
        },
        TrackDescriptor {
            index: 2,
            language: "jpn".to_string(),
            is_default: true,
            is_forced: false,
            is_commentary: false,
        },
        TrackDescriptor {
            index: 3,
            language: "fre".to_string(),
            is_default: false,
            is_forced: false,
            is_commentary: false,
        },
    ];

    let default_policy =
        TrackSelectionPolicy::from_flags(AudioMode::Preferred, SubtitleMode::Preferred, "eng");
    assert!(default_policy.keep_primary_audio_if_none_match);
    assert_eq!(default_policy.select_audio_tracks(&tracks), vec![2]);

    // Explicitly disabling fallback returns empty when nothing matches.
    let mut strict_policy = default_policy.clone();
    strict_policy.keep_primary_audio_if_none_match = false;
    assert_eq!(
        strict_policy.select_audio_tracks(&tracks),
        Vec::<u32>::new()
    );

    // When a preferred language DOES match, only matching tracks are selected.
    let french_policy =
        TrackSelectionPolicy::from_flags(AudioMode::Preferred, SubtitleMode::None, "eng, fre");
    assert_eq!(french_policy.select_audio_tracks(&tracks), vec![3]);
    assert_eq!(
        french_policy.select_subtitle_tracks(&tracks),
        Vec::<u32>::new()
    );

    // Subtitle Preferred keeps matching languages (e.g. English subs on a Japanese disc).
    let subs = vec![
        TrackDescriptor {
            index: 10,
            language: "jpn".to_string(),
            ..Default::default()
        },
        TrackDescriptor {
            index: 11,
            language: "eng".to_string(),
            ..Default::default()
        },
    ];
    assert_eq!(default_policy.select_subtitle_tracks(&subs), vec![11]);
}

#[test]
fn disc_hashes_match_frozen_vectors_and_are_order_and_path_prefix_invariant() {
    // Regression: catches sorting, path-prefix stripping, .m2ts filtering, or endianness drift.
    let fixture = load_fixture();
    let tdb_refs: Vec<(&str, u64)> = fixture
        .disc_hashes
        .thediscdb_entries
        .iter()
        .map(|(p, s)| (p.as_str(), *s))
        .collect();
    assert_eq!(
        thediscdb_content_hash(&tdb_refs),
        fixture.disc_hashes.expected_thediscdb_content_hash
    );

    // Reordered bare filenames and Windows separators must hash identically.
    let bare_reordered = [
        ("00010.m2ts", 4_096_000),
        (r"BDMV\STREAM\00001.m2ts", 1_024_000),
        ("00002.m2ts", 2_048_000),
    ];
    assert_eq!(
        thediscdb_content_hash(&bare_reordered),
        fixture.disc_hashes.expected_thediscdb_content_hash
    );

    let mat_refs: Vec<(&str, u64)> = fixture
        .disc_hashes
        .matrix256_entries
        .iter()
        .map(|(p, s)| (p.as_str(), *s))
        .collect();
    assert_eq!(matrix256(&mat_refs), fixture.disc_hashes.expected_matrix256);

    let mat_reordered: Vec<(&str, u64)> = mat_refs.into_iter().rev().collect();
    assert_eq!(
        matrix256(&mat_reordered),
        fixture.disc_hashes.expected_matrix256
    );
}

#[test]
fn matrix256_normalizes_windows_separators_before_sorting_and_hashing() {
    // Regression: Windows callers supplying backslash paths must match Unix forward-slash
    // digests, including when '/' vs '\' would otherwise invert lexicographic sort order
    // against siblings like 'BDMV2/...' ('/' = 0x2F < '2' = 0x32 < '\' = 0x5C).
    assert_eq!(
        matrix256(&[(r"BDMV\STREAM\00001.m2ts", 1_024_000)]),
        matrix256(&[("BDMV/STREAM/00001.m2ts", 1_024_000)])
    );

    let unix_entries = [
        ("BDMV/STREAM/00001.m2ts", 1_024_000),
        ("BDMV2/index.bdmv", 120),
        ("BDMV/index.bdmv", 120),
    ];
    let windows_entries = [
        (r"BDMV\STREAM\00001.m2ts", 1_024_000),
        (r"BDMV2\index.bdmv", 120),
        (r"BDMV\index.bdmv", 120),
    ];
    assert_eq!(matrix256(&windows_entries), matrix256(&unix_entries));

    let fixture = load_fixture();
    let win_fixture_owned: Vec<(String, u64)> = fixture
        .disc_hashes
        .matrix256_entries
        .iter()
        .map(|(p, s)| (p.replace('/', "\\"), *s))
        .collect();
    let win_fixture_refs: Vec<(&str, u64)> = win_fixture_owned
        .iter()
        .map(|(p, s)| (p.as_str(), *s))
        .collect();
    assert_eq!(
        matrix256(&win_fixture_refs),
        fixture.disc_hashes.expected_matrix256
    );
}

#[test]
fn json_wire_field_names_match_uvrip_v041_contract() {
    // Regression: catches serde rename drift against UVRIP CommandRipperBackend field names.
    let drive = DriveInfo {
        id: "drive-7dbcf6a7e85c".to_string(),
        disc_index: 0,
        name: "PIONEER BD-RW BDR-212U 1.02".to_string(),
        device: "/dev/sr0".to_string(),
        disc_name: "TEST_DISC".to_string(),
        state: "ready".to_string(),
        status_text: "Disc ready".to_string(),
    };
    let drive_json: serde_json::Value = serde_json::to_value(&drive).expect("serialize DriveInfo");
    for key in [
        "id",
        "disc_index",
        "name",
        "device",
        "disc_name",
        "state",
        "status_text",
    ] {
        assert!(drive_json.get(key).is_some(), "missing DriveInfo key {key}");
    }

    let compat = CompatibilityInfo::default();
    let compat_json: serde_json::Value =
        serde_json::to_value(&compat).expect("serialize CompatibilityInfo");
    for key in [
        "manufacturer",
        "product",
        "revision",
        "platform",
        "firmware_version",
        "firmware_type",
        "firmware_support",
        "drive_init_status",
        "drive_init_mode",
        "bd_raw_data_read",
        "status",
        "message",
    ] {
        assert!(
            compat_json.get(key).is_some(),
            "missing CompatibilityInfo key {key}"
        );
    }
    assert_eq!(compat_json["status"], "unknown");
}
