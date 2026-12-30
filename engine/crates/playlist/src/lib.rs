//! Zero-JVM Blu-ray playlist resolution (`TheDiscDB`, bounded HDMV VM,
//! static BD-J manifest scanning, and 3-stage ambiguity-gated waterfall).

#![forbid(unsafe_code)]

pub mod bdj_static;
pub mod hdmv;
pub mod resolver;
pub mod thediscdb;

pub use bdj_static::{scan_static_bdj_manifests, BdjManifestKind, BdjPlaylistHint, StaticBdjHints};
pub use hdmv::{
    encode_index_bdmv, encode_movie_object_bdmv, execute_hdmv, parse_index_bdmv,
    parse_movie_object_bdmv, BdmvVersion, CompareOp, HdmvCommand, HdmvError, HdmvExecutionResult,
    HdmvOperand, HdmvPlayEvent, HdmvReg, HdmvVmConfig, IndexBdmv, IndexObjectRef, IndexTitleEntry,
    MovieObject, MovieObjectBdmv,
};
pub use resolver::{
    resolve_playlists, EscalationRecommendation, PlaylistResolutionInput,
    ResolutionAmbiguityReason, ResolutionOutcome, ResolutionReport, ResolutionSource,
};
pub use thediscdb::{
    CrossValidationConfig, CrossValidationFailure, DiscDbEntry, DiscDbError, DiscDbIndex,
    DiscDbMatch, DiscDbQuery, DiscDbTitle, DiscHashMatchKind, DiscTitleKind, VerifiedDiscDbTitle,
    DEFAULT_DURATION_TOLERANCE_SECONDS,
};

/// Normalizes a Blu-ray playlist or stream filename (e.g.
/// `"BDMV/PLAYLIST/00800.MPLS"` or `"800.mpls"`) into canonical lowercase
/// 5-digit form (`"00800.mpls"` or `"00001.m2ts"`).
///
/// Returns `None` for empty, malformed, or out-of-range (`> 99999`) values.
#[must_use]
pub fn normalize_playlist_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bare = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let (stem, ext) = bare.rsplit_once('.')?;
    if stem.is_empty() || stem.len() > 5 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = stem.parse::<u32>().ok()?;
    if ext.eq_ignore_ascii_case("mpls") {
        Some(format!("{id:05}.mpls"))
    } else if ext.eq_ignore_ascii_case("m2ts") {
        Some(format!("{id:05}.m2ts"))
    } else {
        None
    }
}
