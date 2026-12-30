//! Cryptographic primitives used by disc formats and drive transports.
#![forbid(unsafe_code)]

mod aes;
pub mod sha1;

pub use aes::Aes128;
