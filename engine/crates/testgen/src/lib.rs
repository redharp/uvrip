//! Pure-Rust programmatic synthetic fixtures for unencrypted optical and Matroska testing.
//!
//! Strictly non-DRM scope: emits only unencrypted synthetic Matroska containers,
//! Dolby Vision P7 STDL / `TrueHD` / PGS / LPCM elementary streams, UDF 2.50
//! volumes, BDMV playlists/clipinfo/BDAV clips, and fault-injecting mock
//! transports.

#![forbid(unsafe_code)]

pub mod bdmv;
pub mod ebml;
pub mod mkv_fixtures;
pub mod mlp;
pub mod mock_transport;
pub mod udf250;
