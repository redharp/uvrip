//! Backend-neutral drive, title, ambiguity, and disc-hashing domain logic.

#![forbid(unsafe_code)]

pub mod disc_id;
pub mod md5;
pub mod selection;
pub mod types;

pub use disc_id::{matrix256, thediscdb_content_hash};
pub use selection::{
    ambiguous_title_pairs, choose_titles, content_key, detect_ambiguity, drive_id,
    fingerprint_disc, has_ambiguous_selection, parse_segment_map, unique_titles, AmbiguityReason,
    ContentKey, MediaType, RipMode, EPISODE_MIN_BITRATE_RATIO,
    NEAR_TWIN_MAX_DURATION_DELTA_SECONDS,
};
pub use types::{
    parse_languages_csv, AudioMode, AudioOutputFormat, CompatibilityInfo, DiscType, DriveInfo,
    ParseModeError, SubtitleMode, TitleInfo, TrackDescriptor, TrackSelectionPolicy, VideoMode,
};
