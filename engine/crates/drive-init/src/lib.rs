//! Drive profiles, runtime payloads and initialization protocols.
//!
//! Callers supply the device transport. The payload module checks compiled
//! programs before the LG or Pioneer protocol uploads them.

pub mod lg;
pub mod payload;
pub mod pioneer;
pub mod scsi;
