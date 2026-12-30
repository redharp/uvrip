//! Drive/disc fingerprinting, title deduplication, title selection, and
//! playlist ambiguity detection.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::hash::BuildHasher;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::types::TitleInfo;

/// Minimum relative bitrate ratio (vs the largest title in an episode pool)
/// required to keep a title in the main episode tier, filtering out lower-bitrate
/// bonus featurettes on 4K UHD TV discs.
pub const EPISODE_MIN_BITRATE_RATIO: f64 = 0.45;

/// Maximum runtime difference (in seconds) between two near-twin playlists.
pub const NEAR_TWIN_MAX_DURATION_DELTA_SECONDS: u64 = 2;

/// Title-selection strategy matching `UVRIP` `rip_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RipMode {
    #[default]
    Smart,
    MainFeature,
    All,
}

/// Optional disc media classification matching `UVRIP` `media_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaType {
    Movie,
    Tv,
}

/// Canonical deduplication key for a title with an ordered segment map,
/// non-zero duration, and non-zero size.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContentKey {
    pub segments: Vec<u32>,
    pub duration_seconds: u64,
    pub size_bytes: u64,
}

/// Specific ambiguity condition detected for a title selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AmbiguityReason {
    /// Two titles share identical `(duration_seconds, size_bytes)` with `size_bytes > 0`
    /// while at least one lacks a valid ordered segment map (`content_key` is `None`).
    MissingMapTwin {
        selected_index: u32,
        other_index: u32,
        duration_seconds: u64,
        size_bytes: u64,
    },
    /// Two titles reuse the exact same segment multiset in a different playback order
    /// within the duration (`<= 2s`) and size (`<= 0.5%`) tolerances.
    ExactPermutation {
        selected_index: u32,
        other_index: u32,
        duration_delta_seconds: u64,
    },
    /// Two titles have distinct ordered segment maps sharing `>= 50%` of unique segments
    /// within the duration (`<= 2s`) and size (`<= 0.5%`) tolerances (e.g. 1-clip
    /// Screen Pass swaps or unverified localized seamless-branch cuts).
    NearTwinPermutation {
        selected_index: u32,
        other_index: u32,
        duration_delta_seconds: u64,
        shared_segments: usize,
        total_segments: usize,
    },
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// Computes the deterministic `UVRIP` drive identifier (`drive-<12 hex>`),
/// matching the reference vectors byte-for-byte.
#[must_use]
pub fn drive_id(index: u32, name: &str, device: &str) -> String {
    let stable = if !device.is_empty() || !name.is_empty() {
        format!("{device}|{name}")
    } else {
        format!("index:{index}")
    };
    let digest = hex::encode(Sha256::digest(stable.as_bytes()));
    format!("drive-{}", &digest[..12])
}

/// Computes the deterministic `UVRIP` disc fingerprint (64-char SHA-256 hex),
/// matching the reference vectors byte-for-byte.
#[must_use]
pub fn fingerprint_disc(disc_name: &str, titles: &[TitleInfo]) -> String {
    let mut payload = String::with_capacity(disc_name.len() + 1 + titles.len() * 32);
    payload.push_str(disc_name);
    payload.push('|');
    for (pos, title) in titles.iter().enumerate() {
        if pos > 0 {
            payload.push('|');
        }
        let _ = write!(
            payload,
            "{}:{}:{}:{}",
            title.index, title.duration_seconds, title.size_bytes, title.playlist
        );
    }
    hex::encode(Sha256::digest(payload.as_bytes()))
}

/// Parses an ordered numeric segment map from `segment_map`, falling back to a bare
/// `<digits>.m2ts` playlist name when `segment_map` is empty.
#[must_use]
pub fn parse_segment_map(segment_map: &str, playlist: &str) -> Option<Vec<u32>> {
    let effective = if segment_map.is_empty() {
        let (stem, ext) = playlist.rsplit_once('.')?;
        if !ext.eq_ignore_ascii_case("m2ts")
            || stem.is_empty()
            || !stem.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        stem
    } else {
        segment_map
    };

    let bytes = effective.as_bytes();
    if bytes.is_empty()
        || !bytes.first().is_some_and(u8::is_ascii_digit)
        || !bytes.last().is_some_and(u8::is_ascii_digit)
    {
        return None;
    }

    let mut parsed = Vec::new();
    for part in effective.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parsed.push(trimmed.parse::<u32>().ok()?);
    }
    Some(parsed)
}

/// Returns the ordered content identity key when a title has a valid segment map,
/// non-zero duration, and non-zero size.
#[must_use]
pub fn content_key(title: &TitleInfo) -> Option<ContentKey> {
    if title.duration_seconds == 0 || title.size_bytes == 0 {
        return None;
    }
    let segments = parse_segment_map(&title.segment_map, &title.playlist)?;
    Some(ContentKey {
        segments,
        duration_seconds: title.duration_seconds,
        size_bytes: title.size_bytes,
    })
}

/// Deduplicates titles with identical `content_key`, preferring `.mpls` playlists,
/// then highest chapter count, then lowest title index, while preserving original
/// input order.
#[must_use]
pub fn unique_titles(titles: &[TitleInfo]) -> Vec<TitleInfo> {
    let mut preferred: Vec<&TitleInfo> = titles.iter().collect();
    preferred.sort_by_key(|title| {
        (
            !ends_with_ignore_ascii_case(&title.playlist, ".mpls"),
            Reverse(title.chapters),
            title.index,
        )
    });

    let mut seen = HashSet::new();
    let mut keep = HashSet::new();
    for title in preferred {
        match content_key(title) {
            None => {
                keep.insert(title.index);
            }
            Some(key) => {
                if seen.insert(key) {
                    keep.insert(title.index);
                }
            }
        }
    }

    titles
        .iter()
        .filter(|title| keep.contains(&title.index))
        .cloned()
        .collect()
}

fn is_missing_map_twin(left: &TitleInfo, right: &TitleInfo) -> bool {
    left.size_bytes > 0
        && left.duration_seconds == right.duration_seconds
        && left.size_bytes == right.size_bytes
        && (content_key(left).is_none() || content_key(right).is_none())
}

/// Returns `true` if `size_a` and `size_b` are both non-zero and differ by at most `0.5%`
/// (`|a - b| / max(a, b) <= 1 / 200`, evaluated in exact integer arithmetic).
fn size_within_half_percent(size_a: u64, size_b: u64) -> bool {
    if size_a == 0 || size_b == 0 {
        return false;
    }
    let max_size = u128::from(size_a.max(size_b));
    let diff = u128::from(size_a.abs_diff(size_b));
    diff * 200 <= max_size
}

fn classify_segment_twin(
    selected: &TitleInfo,
    other: &TitleInfo,
    require_nonzero_size: bool,
) -> Option<AmbiguityReason> {
    if selected.duration_seconds == 0 || other.duration_seconds == 0 {
        return None;
    }
    let duration_delta = selected.duration_seconds.abs_diff(other.duration_seconds);
    if duration_delta > NEAR_TWIN_MAX_DURATION_DELTA_SECONDS {
        return None;
    }

    if require_nonzero_size {
        if !size_within_half_percent(selected.size_bytes, other.size_bytes) {
            return None;
        }
    } else if (selected.size_bytes > 0 || other.size_bytes > 0)
        && !size_within_half_percent(selected.size_bytes, other.size_bytes)
    {
        return None;
    }

    let left_segs = parse_segment_map(&selected.segment_map, &selected.playlist)?;
    let right_segs = parse_segment_map(&other.segment_map, &other.playlist)?;
    if left_segs == right_segs {
        return None;
    }

    let mut left_sorted = left_segs.clone();
    let mut right_sorted = right_segs.clone();
    left_sorted.sort_unstable();
    right_sorted.sort_unstable();
    if left_sorted == right_sorted {
        return Some(AmbiguityReason::ExactPermutation {
            selected_index: selected.index,
            other_index: other.index,
            duration_delta_seconds: duration_delta,
        });
    }

    let left_unique: HashSet<u32> = left_segs.into_iter().collect();
    let right_unique: HashSet<u32> = right_segs.into_iter().collect();
    let shared = left_unique.intersection(&right_unique).count();
    let total = left_unique.len().max(right_unique.len());
    if shared > 0 && shared * 2 >= total {
        return Some(AmbiguityReason::NearTwinPermutation {
            selected_index: selected.index,
            other_index: other.index,
            duration_delta_seconds: duration_delta,
            shared_segments: shared,
            total_segments: total,
        });
    }

    None
}

fn classify_pair(selected: &TitleInfo, other: &TitleInfo) -> Option<AmbiguityReason> {
    if is_missing_map_twin(selected, other) {
        return Some(AmbiguityReason::MissingMapTwin {
            selected_index: selected.index,
            other_index: other.index,
            duration_seconds: selected.duration_seconds,
            size_bytes: selected.size_bytes,
        });
    }
    classify_segment_twin(selected, other, true)
}

/// Checks whether any pair inside `titles` forms a missing-segment-map twin
/// (matching `UVRIP` `ambiguous_title_pairs`).
#[must_use]
pub fn ambiguous_title_pairs(titles: &[TitleInfo]) -> bool {
    for (idx, left) in titles.iter().enumerate() {
        for right in &titles[idx + 1..] {
            if is_missing_map_twin(left, right) {
                return true;
            }
        }
    }
    false
}

fn normalize_verified_playlists<S: BuildHasher>(verified: &HashSet<String, S>) -> HashSet<String> {
    verified
        .iter()
        .map(|item| item.trim().to_ascii_lowercase())
        .filter(|item| !item.is_empty())
        .collect()
}

fn is_playlist_verified(title: &TitleInfo, normalized_verified: &HashSet<String>) -> bool {
    let trimmed = title.playlist.trim();
    !trimmed.is_empty() && normalized_verified.contains(&trimmed.to_ascii_lowercase())
}

/// Detects all ambiguity conditions across `selected` (both internally and against
/// unselected `candidates`).
///
/// Closes all 5 `UVRIP v0.4.1` ambiguity gaps:
/// 1. Missing-map twins (`content_key` is `None` with matching `(duration_seconds, size_bytes)` and `size_bytes > 0`).
/// 2. Exact AND near-twin permutations (`|dur_a - dur_b| <= 2s`, size delta `<= 0.5%`,
///    and `>= 50%` shared unique segments with distinct ordered segment maps), catching
///    `"1,2"` vs `"2,1"` and 1-clip Screen Pass swaps without flagging disjoint TV episodes.
/// 3. Works even when `selected.len() > 1` (e.g. `include_extras == true`), checking
///    both pairs inside `selected` and every selected title against unselected candidates.
/// 4. Honors `verified_playlists` (e.g. `TheDiscDB` / HDMV verified playlists), bypassing
///    ambiguity when the selected playlist is verified (or both titles in an internal pair
///    are verified).
/// 5. Works cleanly for equal-length `<= 95 min` movie decoy clusters regardless of `media_type`.
#[must_use]
pub fn detect_ambiguity<S: BuildHasher>(
    selected: &[TitleInfo],
    candidates: &[TitleInfo],
    _media_type: Option<MediaType>,
    verified_playlists: &HashSet<String, S>,
) -> Vec<AmbiguityReason> {
    let normalized_verified = normalize_verified_playlists(verified_playlists);
    let mut reasons = Vec::new();

    for (pos, left) in selected.iter().enumerate() {
        for right in &selected[pos + 1..] {
            if is_playlist_verified(left, &normalized_verified)
                && is_playlist_verified(right, &normalized_verified)
            {
                continue;
            }
            if let Some(reason) = classify_pair(left, right) {
                reasons.push(reason);
            }
        }
    }

    let selected_indexes: HashSet<u32> = selected.iter().map(|title| title.index).collect();
    let unselected: Vec<&TitleInfo> = candidates
        .iter()
        .filter(|title| !selected_indexes.contains(&title.index))
        .collect();

    for chosen in selected {
        if is_playlist_verified(chosen, &normalized_verified) {
            continue;
        }
        for other in &unselected {
            if let Some(reason) = classify_pair(chosen, other) {
                reasons.push(reason);
            }
        }
    }

    reasons
}

/// Returns `true` when `detect_ambiguity` reports at least one unresolved ambiguity.
#[must_use]
pub fn has_ambiguous_selection<S: BuildHasher>(
    selected: &[TitleInfo],
    candidates: &[TitleInfo],
    media_type: Option<MediaType>,
    verified_playlists: &HashSet<String, S>,
) -> bool {
    !detect_ambiguity(selected, candidates, media_type, verified_playlists).is_empty()
}

fn prefer_authored_episodes(episode_like: &[TitleInfo]) -> Vec<TitleInfo> {
    let authored: Vec<&TitleInfo> = episode_like
        .iter()
        .filter(|title| ends_with_ignore_ascii_case(&title.playlist, ".mpls"))
        .collect();
    if authored.is_empty() {
        return episode_like.to_vec();
    }

    let ambiguous_signatures: HashSet<(u64, u64)> = authored
        .iter()
        .filter(|title| title.size_bytes > 0 && content_key(title).is_none())
        .map(|title| (title.duration_seconds, title.size_bytes))
        .collect();

    episode_like
        .iter()
        .filter(|title| {
            !(ends_with_ignore_ascii_case(&title.playlist, ".m2ts") && title.chapters == 0)
                || ambiguous_signatures.contains(&(title.duration_seconds, title.size_bytes))
        })
        .cloned()
        .collect()
}

fn filter_episode_quality_tier(episode_pool: &[TitleInfo]) -> Vec<TitleInfo> {
    if episode_pool.len() < 2
        || !episode_pool
            .iter()
            .all(|title| title.size_bytes > 0 && title.duration_seconds > 0)
    {
        return episode_pool.to_vec();
    }
    // Use Reverse(pos) so ties select the first element.
    let Some((_, largest)) = episode_pool
        .iter()
        .enumerate()
        .max_by_key(|(pos, title)| (title.size_bytes, Reverse(*pos)))
    else {
        return episode_pool.to_vec();
    };
    let min_bitrate =
        (largest.size_bytes as f64 / largest.duration_seconds as f64) * EPISODE_MIN_BITRATE_RATIO;
    episode_pool
        .iter()
        .filter(|title| (title.size_bytes as f64 / title.duration_seconds as f64) >= min_bitrate)
        .cloned()
        .collect()
}

fn pick_primary_title(eligible: &[TitleInfo]) -> TitleInfo {
    // Use Reverse(pos) so ties return the first matching element.
    let winner = if eligible.iter().all(|title| title.size_bytes > 0) {
        eligible
            .iter()
            .enumerate()
            .max_by_key(|(pos, item)| (item.size_bytes, item.duration_seconds, Reverse(*pos)))
            .map(|(_, item)| item)
    } else {
        eligible
            .iter()
            .enumerate()
            .max_by_key(|(pos, item)| (item.duration_seconds, Reverse(*pos)))
            .map(|(_, item)| item)
    };
    winner.cloned().unwrap_or_else(|| eligible[0].clone())
}

/// Counts independent (non-twin) connected components inside a candidate episode cluster.
///
/// Two titles belong to the same decoy component when they are missing-map twins OR
/// exact/near-twin overlapping segment permutations (`<= 2s`, `<= 0.5%` size when sizes are
/// known, `>= 50%` shared unique segments). Disjoint equal-length TV episodes remain separate
/// components.
fn count_independent_components(cluster: &[TitleInfo]) -> usize {
    let n = cluster.len();
    let mut visited = vec![false; n];
    let mut components = 0;

    for start in 0..n {
        if visited[start] {
            continue;
        }
        components += 1;
        let mut stack = vec![start];
        visited[start] = true;

        while let Some(curr) = stack.pop() {
            for next in 0..n {
                if visited[next] {
                    continue;
                }
                let linked = is_missing_map_twin(&cluster[curr], &cluster[next])
                    || classify_segment_twin(&cluster[curr], &cluster[next], false).is_some();
                if linked {
                    visited[next] = true;
                    stack.push(next);
                }
            }
        }
    }

    components
}

/// Selects titles from a disc scan, updating
/// `title.selected` in place on `titles` and returning the selected titles.
///
/// Differences fixed intentionally over `UVRIP v0.4.1`:
/// - Uses `Reverse(pos)` tie-breaking so `max_by_key` picks the first maximum.
/// - When `media_type` is `None`, guards equal-length overlapping `<= 95 min` movie decoy
///   clusters (fewer than 3 independent non-twin components) so they fall back to primary
///   feature selection instead of being misclassified as TV episodes.
pub fn choose_titles(
    titles: &mut [TitleInfo],
    min_seconds: u64,
    mode: RipMode,
    media_type: Option<MediaType>,
) -> Vec<TitleInfo> {
    let candidates = if mode == RipMode::All {
        titles.to_vec()
    } else {
        unique_titles(titles)
    };

    let mut eligible: Vec<TitleInfo> = candidates
        .iter()
        .filter(|title| title.duration_seconds >= min_seconds)
        .cloned()
        .collect();
    if eligible.is_empty() {
        // First maximum wins, as a stable descending sort would pick.
        if let Some((_, longest)) = candidates
            .iter()
            .enumerate()
            .max_by_key(|(pos, item)| (item.duration_seconds, Reverse(*pos)))
        {
            eligible.push(longest.clone());
        }
    }
    if eligible.is_empty() {
        for title in titles.iter_mut() {
            title.selected = false;
        }
        return Vec::new();
    }

    let mut selected = if mode == RipMode::All {
        eligible
    } else if mode == RipMode::MainFeature || media_type == Some(MediaType::Movie) {
        vec![pick_primary_title(&eligible)]
    } else {
        let episode_like: Vec<TitleInfo> = eligible
            .iter()
            .filter(|title| (18 * 60..=95 * 60).contains(&title.duration_seconds))
            .cloned()
            .collect();
        let episode_pool = filter_episode_quality_tier(&prefer_authored_episodes(&episode_like));
        let minimum_episodes = if media_type == Some(MediaType::Tv) {
            2
        } else {
            3
        };
        if episode_pool.len() >= minimum_episodes {
            let mut durations: Vec<u64> = episode_pool
                .iter()
                .map(|title| title.duration_seconds)
                .collect();
            durations.sort_unstable();
            let median = durations[durations.len() / 2] as f64;
            let low = median * 0.68;
            let high = median * 1.35;
            let cluster: Vec<TitleInfo> = episode_pool
                .into_iter()
                .filter(|title| {
                    let dur = title.duration_seconds as f64;
                    dur >= low && dur <= high
                })
                .collect();
            let decoy_cluster =
                media_type.is_none() && count_independent_components(&cluster) < minimum_episodes;
            if cluster.len() < minimum_episodes || decoy_cluster {
                vec![pick_primary_title(&eligible)]
            } else {
                cluster
            }
        } else {
            vec![pick_primary_title(&eligible)]
        }
    };

    let selected_indexes: HashSet<u32> = selected.iter().map(|title| title.index).collect();
    for title in titles.iter_mut() {
        title.selected = selected_indexes.contains(&title.index);
    }
    for title in &mut selected {
        title.selected = true;
    }
    selected
}
