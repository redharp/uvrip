//! Unified 3-stage Zero-JVM Blu-ray playlist resolution waterfall:
//!
//! 1. **Stage 1 (`TheDiscDB`):** Open disc-hash lookup (`thediscdb_content_hash`
//!    / `matrix256`) with mandatory `source_file` + `segment_map` + `duration`
//!    cross-validation.
//! 2. **Stage 2 (Static Disc Nav):** Bounded pure-Rust HDMV VM with `RND` taint
//!    tracking + zero-JVM static BD-J manifest scanning.
//! 3. **Stage 3 (Structural Ranking & Ambiguity Gate):** `unique_titles` +
//!    `choose_titles` + `detect_ambiguity`, failing closed as `Ambiguous` rather
//!    than guessing on unresolved Screen Pass decoys or `RND`-tainted selection.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use uvrip_domain::disc_id::{matrix256, thediscdb_content_hash};
use uvrip_domain::{
    choose_titles, detect_ambiguity, unique_titles, AmbiguityReason, MediaType, RipMode, TitleInfo,
};

use crate::bdj_static::{scan_static_bdj_manifests, StaticBdjHints};
use crate::hdmv::{
    execute_hdmv, parse_index_bdmv, parse_movie_object_bdmv, HdmvExecutionResult, HdmvVmConfig,
};
use crate::normalize_playlist_name;
use crate::thediscdb::{
    CrossValidationConfig, DiscDbIndex, DiscDbMatch, DiscDbQuery, DiscTitleKind,
    VerifiedDiscDbTitle,
};

/// Input bundle for the 3-stage Zero-JVM Blu-ray playlist resolver.
#[derive(Debug, Clone, Default)]
pub struct PlaylistResolutionInput<'a> {
    /// Scanned disc titles from UDF/MPLS inspection.
    pub titles: Vec<TitleInfo>,
    /// Minimum duration threshold (seconds) forwarded to `choose_titles`.
    pub min_seconds: u64,
    /// Selection strategy (`Smart`, `MainFeature`, `All`).
    pub mode: RipMode,
    /// Optional caller-provided media type hint (`Movie` or `Tv`).
    pub media_type: Option<MediaType>,
    /// Optional disc file listing `(path, size_bytes)` for computing
    /// `thediscdb_content_hash` and `matrix256` when explicit hashes are unset.
    pub disc_files: Vec<(String, u64)>,
    /// Optional precomputed `thediscdb_content_hash`.
    pub content_hash: Option<String>,
    /// Optional precomputed `matrix256`.
    pub matrix256: Option<String>,
    /// Optional offline `TheDiscDB` index for Stage 1.
    pub disc_db: Option<&'a DiscDbIndex>,
    /// Cross-validation tolerance settings for Stage 1.
    pub cross_validation: CrossValidationConfig,
    /// Optional raw `BDMV/index.bdmv` bytes for Stage 2 HDMV execution.
    pub index_bdmv: Option<&'a [u8]>,
    /// Optional raw `BDMV/MovieObject.bdmv` bytes for Stage 2 HDMV execution.
    pub movie_object_bdmv: Option<&'a [u8]>,
    /// Step and branch bounds for Stage 2 HDMV execution.
    pub hdmv_config: HdmvVmConfig,
    /// Optional static BD-J manifest `(path, contents)` pairs for Stage 2.
    pub bdj_manifests: Vec<(String, String)>,
}

/// Which stage established the resolved title selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionSource {
    TheDiscDb,
    HdmvVm,
    StaticBdjManifest,
    StructuralRanking,
}

/// Specific ambiguity condition preventing automatic fail-closed resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResolutionAmbiguityReason {
    Structural(AmbiguityReason),
    HdmvRndTainted {
        selected_playlists: Vec<String>,
        tainted_playlists: Vec<String>,
    },
}

/// Recommended next action when the Zero-JVM waterfall fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationRecommendation {
    /// Invoke optional out-of-process BD-J helper (Stage 4) or prompt user.
    OutOfProcessBdjOrManual,
    /// Prompt user to pick manually or verify against `TheDiscDB`.
    ManualSelectionOrDiscDb,
}

/// Final fail-closed outcome of the 3-stage playlist resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ResolutionOutcome {
    Resolved {
        selected: Vec<TitleInfo>,
        source: ResolutionSource,
        verified_playlists: Vec<String>,
    },
    Ambiguous {
        selected: Vec<TitleInfo>,
        reasons: Vec<ResolutionAmbiguityReason>,
        recommended_escalation: EscalationRecommendation,
    },
}

/// Full diagnostic report produced by `resolve_playlists`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolutionReport {
    pub content_hash: Option<String>,
    pub matrix256: Option<String>,
    pub stage1_discdb: Option<DiscDbMatch>,
    pub stage2_hdmv: Option<HdmvExecutionResult>,
    pub stage2_hdmv_error: Option<String>,
    pub stage2_bdj: Option<StaticBdjHints>,
    pub title_labels: BTreeMap<String, VerifiedDiscDbTitle>,
    pub outcome: ResolutionOutcome,
}

impl ResolutionReport {
    /// Looks up a Stage 1 verified title/episode label for a playlist name.
    #[must_use]
    pub fn label_for_playlist(&self, playlist: &str) -> Option<&VerifiedDiscDbTitle> {
        let normalized = normalize_playlist_name(playlist)?;
        self.title_labels.get(&normalized)
    }
}

fn normalized_title_playlist(title: &TitleInfo) -> Option<String> {
    normalize_playlist_name(&title.playlist)
        .or_else(|| normalize_playlist_name(&title.source_filename))
}

fn resolve_hashes(input: &PlaylistResolutionInput<'_>) -> (Option<String>, Option<String>) {
    let explicit_content = input
        .content_hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let explicit_matrix = input
        .matrix256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    if (explicit_content.is_some() && explicit_matrix.is_some()) || input.disc_files.is_empty() {
        return (explicit_content, explicit_matrix);
    }

    let file_refs: Vec<(&str, u64)> = input
        .disc_files
        .iter()
        .map(|(path, size)| (path.as_str(), *size))
        .collect();

    let content = explicit_content.or_else(|| Some(thediscdb_content_hash(&file_refs)));
    let matrix = explicit_matrix.or_else(|| Some(matrix256(&file_refs)));
    (content, matrix)
}

fn infer_stage1_media_type(
    caller_hint: Option<MediaType>,
    db_match: &DiscDbMatch,
) -> Option<MediaType> {
    if caller_hint.is_some() {
        return caller_hint;
    }
    if db_match.verified_titles.is_empty() {
        return None;
    }
    if let Some(mt) = db_match.media_type {
        return Some(mt);
    }
    let episode_count = db_match
        .verified_titles
        .iter()
        .filter(|item| item.kind == DiscTitleKind::Episode)
        .count();
    let movie_count = db_match
        .verified_titles
        .iter()
        .filter(|item| item.kind == DiscTitleKind::MainMovie)
        .count();

    if episode_count >= 2 && movie_count == 0 {
        Some(MediaType::Tv)
    } else if movie_count > 0 && episode_count == 0 {
        Some(MediaType::Movie)
    } else {
        None
    }
}

fn run_stage2_hdmv(
    input: &PlaylistResolutionInput<'_>,
) -> (Option<HdmvExecutionResult>, Option<String>) {
    let (Some(index_bytes), Some(mobj_bytes)) = (input.index_bdmv, input.movie_object_bdmv) else {
        return (None, None);
    };

    let index = match parse_index_bdmv(index_bytes) {
        Ok(parsed) => parsed,
        Err(err) => return (None, Some(err.to_string())),
    };
    let mobj = match parse_movie_object_bdmv(mobj_bytes) {
        Ok(parsed) => parsed,
        Err(err) => return (None, Some(err.to_string())),
    };

    (Some(execute_hdmv(&index, &mobj, input.hdmv_config)), None)
}

fn run_stage2_bdj(
    input: &PlaylistResolutionInput<'_>,
    deduped_titles: &[TitleInfo],
    hdmv_tainted: &BTreeSet<String>,
    effective_media_type: Option<MediaType>,
) -> (Option<StaticBdjHints>, BTreeSet<String>) {
    if input.bdj_manifests.is_empty() {
        return (None, BTreeSet::new());
    }

    let manifest_refs: Vec<(&str, &str)> = input
        .bdj_manifests
        .iter()
        .map(|(path, content)| (path.as_str(), content.as_str()))
        .collect();
    let hints = scan_static_bdj_manifests(&manifest_refs);

    let candidate_set: BTreeSet<String> = hints
        .playlists
        .iter()
        .filter(|pl| !hdmv_tainted.contains(*pl))
        .cloned()
        .collect();

    let matched_titles: Vec<TitleInfo> = deduped_titles
        .iter()
        .filter(|title| {
            normalized_title_playlist(title).is_some_and(|pl| candidate_set.contains(&pl))
        })
        .cloned()
        .collect();

    let verified = if matched_titles.is_empty() {
        BTreeSet::new()
    } else {
        let empty_verified: HashSet<String> = HashSet::new();
        let internal_ambiguity = detect_ambiguity(
            &matched_titles,
            &matched_titles,
            effective_media_type,
            &empty_verified,
        );
        if internal_ambiguity.is_empty() {
            matched_titles
                .iter()
                .filter_map(normalized_title_playlist)
                .collect()
        } else {
            BTreeSet::new()
        }
    };

    (Some(hints), verified)
}

fn select_stage3_titles(
    input: &PlaylistResolutionInput<'_>,
    deduped: &[TitleInfo],
    preferred_playlists: &BTreeSet<String>,
    effective_media_type: Option<MediaType>,
) -> (Vec<TitleInfo>, bool) {
    if input.mode == RipMode::All {
        let mut all_titles = input.titles.clone();
        let selected = choose_titles(
            &mut all_titles,
            input.min_seconds,
            RipMode::All,
            effective_media_type,
        );
        return (selected, false);
    }

    if !preferred_playlists.is_empty() {
        let mut verified_subset: Vec<TitleInfo> = deduped
            .iter()
            .filter(|title| {
                normalized_title_playlist(title).is_some_and(|pl| preferred_playlists.contains(&pl))
            })
            .cloned()
            .collect();

        let any_deduped_eligible = deduped
            .iter()
            .any(|title| title.duration_seconds >= input.min_seconds);
        let any_verified_eligible = verified_subset
            .iter()
            .any(|title| title.duration_seconds >= input.min_seconds);

        if !verified_subset.is_empty() && (any_verified_eligible || !any_deduped_eligible) {
            let selected = choose_titles(
                &mut verified_subset,
                input.min_seconds,
                input.mode,
                effective_media_type,
            );
            return (selected, true);
        }
    }

    let mut fallback_pool = deduped.to_vec();
    let selected = choose_titles(
        &mut fallback_pool,
        input.min_seconds,
        input.mode,
        effective_media_type,
    );
    (selected, false)
}

fn build_gate_verified_set(
    verified_all: &BTreeSet<String>,
    deduped: &[TitleInfo],
) -> HashSet<String> {
    let mut gate_set: HashSet<String> = verified_all.iter().cloned().collect();
    for title in deduped {
        if let Some(norm) = normalized_title_playlist(title) {
            if verified_all.contains(&norm) {
                let raw = title.playlist.trim().to_ascii_lowercase();
                if !raw.is_empty() {
                    gate_set.insert(raw);
                }
            }
        }
    }
    gate_set
}

fn check_hdmv_rnd_ambiguity(
    selected: &[TitleInfo],
    verified_all: &BTreeSet<String>,
    active_source: Option<ResolutionSource>,
    stage2_hdmv: Option<&HdmvExecutionResult>,
) -> Option<ResolutionAmbiguityReason> {
    if active_source == Some(ResolutionSource::TheDiscDb) {
        return None;
    }
    let hdmv = stage2_hdmv?;
    if hdmv.tainted_playlists.is_empty() {
        return None;
    }

    let unverified_selected: Vec<String> = selected
        .iter()
        .filter_map(normalized_title_playlist)
        .filter(|pl| !verified_all.contains(pl))
        .collect();

    if unverified_selected.is_empty() {
        return None;
    }

    let hits_tainted = unverified_selected
        .iter()
        .any(|pl| hdmv.tainted_playlists.contains(pl));
    if hits_tainted || hdmv.deterministic_playlists.is_empty() {
        return Some(ResolutionAmbiguityReason::HdmvRndTainted {
            selected_playlists: unverified_selected,
            tainted_playlists: hdmv.tainted_playlists.iter().cloned().collect(),
        });
    }

    None
}

fn choose_escalation(
    input: &PlaylistResolutionInput<'_>,
    stage2_hdmv: Option<&HdmvExecutionResult>,
    stage2_bdj: Option<&StaticBdjHints>,
) -> EscalationRecommendation {
    let has_bdj_signal = stage2_hdmv.is_some_and(|res| !res.encountered_bdj_objects.is_empty())
        || stage2_bdj.is_some()
        || (input.index_bdmv.is_none() && input.movie_object_bdmv.is_none());

    if has_bdj_signal {
        EscalationRecommendation::OutOfProcessBdjOrManual
    } else {
        EscalationRecommendation::ManualSelectionOrDiscDb
    }
}

fn choose_winning_stage(
    stage1_all: BTreeSet<String>,
    stage1_primary: BTreeSet<String>,
    hdmv_verified: BTreeSet<String>,
    bdj_verified: BTreeSet<String>,
) -> (Option<ResolutionSource>, BTreeSet<String>, BTreeSet<String>) {
    if !stage1_all.is_empty() {
        (
            Some(ResolutionSource::TheDiscDb),
            stage1_all,
            stage1_primary,
        )
    } else if !hdmv_verified.is_empty() {
        (
            Some(ResolutionSource::HdmvVm),
            hdmv_verified.clone(),
            hdmv_verified,
        )
    } else if !bdj_verified.is_empty() {
        (
            Some(ResolutionSource::StaticBdjManifest),
            bdj_verified.clone(),
            bdj_verified,
        )
    } else {
        (None, BTreeSet::new(), BTreeSet::new())
    }
}

struct OutcomeContext<'a> {
    input: &'a PlaylistResolutionInput<'a>,
    deduped: &'a [TitleInfo],
    selected: Vec<TitleInfo>,
    used_verified_pool: bool,
    active_source: Option<ResolutionSource>,
    verified_all: BTreeSet<String>,
    effective_media_type: Option<MediaType>,
    stage2_hdmv: Option<&'a HdmvExecutionResult>,
    stage2_bdj: Option<&'a StaticBdjHints>,
}

fn finalize_outcome(ctx: OutcomeContext<'_>) -> ResolutionOutcome {
    let gate_verified = build_gate_verified_set(&ctx.verified_all, ctx.deduped);
    let mut reasons: Vec<ResolutionAmbiguityReason> = detect_ambiguity(
        &ctx.selected,
        ctx.deduped,
        ctx.effective_media_type,
        &gate_verified,
    )
    .into_iter()
    .map(ResolutionAmbiguityReason::Structural)
    .collect();

    if let Some(rnd_reason) = check_hdmv_rnd_ambiguity(
        &ctx.selected,
        &ctx.verified_all,
        ctx.active_source,
        ctx.stage2_hdmv,
    ) {
        reasons.push(rnd_reason);
    }

    if reasons.is_empty() {
        let selected_uses_verified = ctx.used_verified_pool
            || ctx.selected.iter().any(|title| {
                normalized_title_playlist(title).is_some_and(|pl| ctx.verified_all.contains(&pl))
            });
        let source = if selected_uses_verified {
            ctx.active_source
                .unwrap_or(ResolutionSource::StructuralRanking)
        } else {
            ResolutionSource::StructuralRanking
        };
        ResolutionOutcome::Resolved {
            selected: ctx.selected,
            source,
            verified_playlists: ctx.verified_all.into_iter().collect(),
        }
    } else {
        ResolutionOutcome::Ambiguous {
            selected: ctx.selected,
            reasons,
            recommended_escalation: choose_escalation(ctx.input, ctx.stage2_hdmv, ctx.stage2_bdj),
        }
    }
}

/// Runs the unified 3-stage Zero-JVM Blu-ray playlist resolution waterfall.
#[must_use]
pub fn resolve_playlists(input: &PlaylistResolutionInput<'_>) -> ResolutionReport {
    let (content_hash, matrix256_hash) = resolve_hashes(input);
    let deduped = unique_titles(&input.titles);
    let scanned_playlists: BTreeSet<String> = deduped
        .iter()
        .filter_map(normalized_title_playlist)
        .collect();

    // Stage 1: TheDiscDB hash lookup + mandatory cross-validation.
    let stage1_discdb = input.disc_db.and_then(|db| {
        db.match_disc(
            &DiscDbQuery {
                content_hash: content_hash.clone(),
                matrix256: matrix256_hash.clone(),
            },
            &input.titles,
            input.cross_validation,
        )
    });

    let mut title_labels = BTreeMap::new();
    let mut stage1_verified_all = BTreeSet::new();
    let mut stage1_primary = BTreeSet::new();
    let mut effective_media_type = input.media_type;

    if let Some(db_match) = &stage1_discdb {
        effective_media_type = infer_stage1_media_type(input.media_type, db_match);
        stage1_verified_all = db_match.verified_playlists();
        stage1_primary = db_match.primary_verified_playlists();
        for item in &db_match.verified_titles {
            title_labels
                .entry(item.source_file.clone())
                .or_insert_with(|| item.clone());
        }
    }

    // Stage 2: Bounded HDMV VM + static BD-J manifest scanning.
    let (stage2_hdmv, stage2_hdmv_error) = run_stage2_hdmv(input);
    let hdmv_tainted = stage2_hdmv
        .as_ref()
        .map(|res| res.tainted_playlists.clone())
        .unwrap_or_default();
    let hdmv_verified = stage2_hdmv
        .as_ref()
        .map(|res| {
            res.deterministic_playlists
                .iter()
                .filter(|pl| scanned_playlists.contains(*pl))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let (stage2_bdj, bdj_verified) =
        run_stage2_bdj(input, &deduped, &hdmv_tainted, effective_media_type);

    let (active_source, verified_all, preferred_playlists) = choose_winning_stage(
        stage1_verified_all,
        stage1_primary,
        hdmv_verified,
        bdj_verified,
    );

    // Stage 3: Structural ranking & ambiguity gate.
    let (selected, used_verified_pool) =
        select_stage3_titles(input, &deduped, &preferred_playlists, effective_media_type);
    let outcome = finalize_outcome(OutcomeContext {
        input,
        deduped: &deduped,
        selected,
        used_verified_pool,
        active_source,
        verified_all,
        effective_media_type,
        stage2_hdmv: stage2_hdmv.as_ref(),
        stage2_bdj: stage2_bdj.as_ref(),
    });

    ResolutionReport {
        content_hash,
        matrix256: matrix256_hash,
        stage1_discdb,
        stage2_hdmv,
        stage2_hdmv_error,
        stage2_bdj,
        title_labels,
        outcome,
    }
}
