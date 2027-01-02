//! Pure-Rust DVD-Audio (`AUDIO_TS`) parser, LPCM unpacker, clean-room MLP decoder,
//! BYO-key C2/CPPM decryptor, and lossless audio extractor.

#![forbid(unsafe_code)]

pub mod aob;
pub mod cppm;
pub mod extract;
pub mod ifo;
pub mod lpcm;
pub mod mlp;

pub use cppm::{C2Cipher, CppmDecryptor, CppmError, CppmKeySet, DeviceKeyRecord};
pub use extract::{
    extract_dvda_group, resolve_audio_ts_dir, scan_dvda_disc, DirDvdaSource, DvdaDiscInfo,
    DvdaError, DvdaExtractFormat, DvdaExtractOptions, DvdaExtractSummary, DvdaExtractedTrack,
    DvdaGroupInfo, DvdaSource, UdfDvdaAdapter, MATROSKA_CODEC_ID_MLP,
};
pub use ifo::{
    parse_ats_ifo, parse_audio_ts_ifo, AmgTitleEntry, AtsProgramChain, AtsTrack, AudioManagerIfo,
    AudioStreamAttributes, AudioTitleSetIfo, DvdaCoding, DVD_SECTOR_BYTES,
};
pub use lpcm::{parse_dvda_lpcm_header, DvdaLpcmHeader, DvdaLpcmUnpacker};
pub use mlp::{MlpAccessUnit, MlpDecoder, MlpFramer, MlpMajorSync};
