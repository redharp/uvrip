//! Pure-Rust Super Audio CD (SACD) extraction suite:
//! local `.iso` (2048 B / 2064 B), optical SACD-R with 6-stage scratched-disc recovery,
//! native TCP:2002 LAN client, Scarlet Book TOC parsing, parallel DST decompression,
//! and `.dsf`/`.dff`/`.flac`/`.wav`/`.iso` export.

#![forbid(unsafe_code)]

pub mod error;
pub mod extract;
pub mod fixture;
pub mod network;
pub mod reader;

pub use error::SacdError;
pub use extract::{
    extract_sacd, inspect_sacd_source, sacd_frames_to_ns, MasterTextChannel, SacdAreaInfo,
    SacdAreaSlot, SacdDiscInfo, SacdExtractOptions, SacdExtractSummary, SacdExtractedFile,
    SacdFrameFormat, SacdOutputFormat, SacdTrackInfo,
};
pub use network::{
    is_allowed_lan_ip, resolve_sacd_socket_addr, MockSacdServer, MockSacdServerConfig, RequestType,
    ResponseType, SacdNetworkClient, SacdUrl, ServerRequest, ServerResponse, DEFAULT_SACD_PORT,
    MAX_NETWORK_READ_SECTORS, SACD_SECTOR_SIZE,
};
pub use reader::{
    IsoFileSectorSource, MemorySacdSectorSource, NetworkSacdSectorSource, OpticalSacdSectorSource,
    SacdReadSeek, SacdSectorFormat, SacdSectorSource, MASTER_TOC_COPY_LSNS, MASTER_TOC_LSN,
    MASTER_TOC_MAGIC, RAW2064_DATA_OFFSET, RAW2064_SECTOR_SIZE,
};
