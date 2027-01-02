//! Pure-Rust multi-clip BDMV demuxer and Matroska muxer.

#![forbid(unsafe_code)]

pub mod audio_extract;
pub mod clpi;
pub mod dts;
pub mod dv_stdl;
pub mod eac3;
pub mod ebml;
pub mod lpcm;
pub mod mkv;
pub mod mpls;
pub mod pgs;
pub mod pipeline;
mod spool;
pub mod truehd;
pub mod ts;
mod video;
