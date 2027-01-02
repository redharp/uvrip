//! Clean-room MIT implementation of the public 4C Entity C2 (Cryptomeria) block cipher,
//! DVD-Audio `DVDAUDIO.MKB` record walker, BYO `--cppm-keys` parser, Album Key derivation,
//! and per-sector `.AOB` C-CBC decryptor.
//!
//! Legal and repository policy compliance:
//! - Contains ZERO bundled 4C Entity Device Keys, Media Keys, Album Keys, or licensed
//!   trade-secret S-box tables.
//! - Users with CPPM-protected media supply their own local key material via
//!   `--cppm-keys <path>` or `UVRIP_CPPM_KEYS`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use thiserror::Error;

use crate::aob::{PACK_START_CODE, STREAM_ID_PRIVATE_1, SYSTEM_HEADER_START_CODE};
use crate::ifo::DVD_SECTOR_BYTES;

/// Number of Feistel rounds in the C2 (Cryptomeria) block cipher.
pub const C2_ROUNDS: usize = 10;
/// C2 cipher block size in bytes (64 bits).
pub const C2_BLOCK_BYTES: usize = 8;
/// C2 cipher key size in bytes (56 bits).
pub const C2_KEY_BYTES: usize = 7;
/// Offsets of the 5 unencrypted 64-bit CPPM key-conversion chunks (`D_kc_i`) inside the clear
/// first 128 bytes of a 2048-byte `.AOB` sector (`0x18`, `0x20`, `0x28`, `0x30`, `0x54`).
pub const AOB_KEY_CONVERSION_OFFSETS: [usize; 5] = [24, 32, 40, 48, 84];
/// Offset where CPPM C-CBC payload encryption begins inside a 2048-byte `.AOB` sector.
pub const AOB_ENCRYPTED_OFFSET: usize = 0x80;
/// Length in bytes of the CPPM-encrypted region (`2048 - 128 = 1920 = 240 * 8`).
pub const AOB_ENCRYPTED_LEN: usize = DVD_SECTOR_BYTES - AOB_ENCRYPTED_OFFSET;

/// 32-bit magic prefix expected in the top half of a decrypted CPPM MKB verify block (`0xDEAD_BEEF`).
pub const MKB_VERIFY_MAGIC: u32 = 0xDEAD_BEEF;

/// Errors produced by C2 cipher, MKB processing, BYO key parsing, or CPPM decryption.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CppmError {
    #[error("failed to read CPPM key file {path}: {reason}")]
    KeyFileIo { path: String, reason: String },
    #[error("invalid CPPM key file syntax at line {line}: {reason}")]
    InvalidKeyFile { line: usize, reason: String },
    #[error("CPPM key file is missing required SBOX = <512-hex> (256-byte C2 S-box table)")]
    MissingSbox,
    #[error("malformed DVDAUDIO.MKB at offset {offset}: {reason}")]
    MalformedMkb { offset: usize, reason: String },
    #[error("no valid Media Key could be derived from DVDAUDIO.MKB with the supplied device keys")]
    MediaKeyNotDerived,
    #[error("missing 64-bit Album Identifier (Media ID) required to derive CPPM Album Key")]
    MissingAlbumId,
    #[error("invalid AOB sector length {0} (expected 2048 bytes)")]
    InvalidSectorLength(usize),
}

/// Clean-room MIT C2 (Cryptomeria) 56-bit key / 64-bit block 10-round Feistel cipher.
///
/// The 256-byte substitution box is injected via [`C2Cipher::with_sbox`] (supplied by
/// tests or local `--cppm-keys` configuration) so no proprietary 4C trade-secret S-box
/// is embedded in this repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct C2Cipher {
    sbox: [u8; 256],
}

impl C2Cipher {
    /// Constructs a C2 cipher instance using the caller-provided 256-byte S-box.
    #[must_use]
    pub const fn with_sbox(sbox: [u8; 256]) -> Self {
        Self { sbox }
    }

    /// Deterministic non-secret bijective test S-box compiled strictly under `#[cfg(test)]`
    /// (NOT any proprietary 4C Entity licensed table; never used as a runtime fallback).
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn test_evaluation_sbox() -> [u8; 256] {
        let mut table = [0u8; 256];
        let mut idx = 0usize;
        while idx < 256 {
            table[idx] = ((idx.wrapping_mul(173).wrapping_add(91)) & 0xFF) as u8;
            idx += 1;
        }
        table
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn test_evaluation() -> Self {
        Self::with_sbox(Self::test_evaluation_sbox())
    }

    /// Expands the low 56 bits of `inkey` into the first `rounds` (`<= 10`) subkeys of `sk`.
    fn fill_subkeys(&self, inkey: u64, sk: &mut [u32; C2_ROUNDS], rounds: usize) {
        let mut hi24: u32 = ((inkey >> 32) as u32) & 0x00FF_FFFF;
        let mut lo32: u32 = inkey as u32;

        for (round, slot) in sk.iter_mut().take(rounds).enumerate() {
            let sbox_idx = ((hi24 & 0xFF) as usize) ^ round;
            *slot = lo32.wrapping_add(u32::from(self.sbox[sbox_idx]) << 4);
            // 56-bit cyclic left rotation by 17 bits across (hi24: 24b, lo32: 32b).
            let carry_from_lo = lo32 >> (32 - 17);
            let carry_from_hi = hi24 >> (24 - 17);
            hi24 = ((hi24 << 17) | carry_from_lo) & 0x00FF_FFFF;
            lo32 = (lo32 << 17) | carry_from_hi;
        }
    }

    /// Expands a 56-bit (7-byte) key into 10 32-bit round subkeys per C2 Specification Rev 1.0.
    #[must_use]
    pub fn key_schedule(&self, key: [u8; C2_KEY_BYTES]) -> [u32; C2_ROUNDS] {
        let mut sk = [0u32; C2_ROUNDS];
        self.fill_subkeys(key56_to_u64(key), &mut sk, C2_ROUNDS);
        sk
    }

    /// Feistel round function `F(data, round_key)` per C2 Block Cipher Specification Rev 1.0.
    #[inline]
    fn round_f(&self, data: u32, round_key: u32) -> u32 {
        let t = data.wrapping_add(round_key);
        let mut v3 = ((t >> 24) & 0xFF) as u8;
        let mut v2 = ((t >> 16) & 0xFF) as u8;
        let mut v1 = ((t >> 8) & 0xFF) as u8;
        let v0 = self.sbox[(t & 0xFF) as usize];

        v1 ^= (v0 ^ 0x65).rotate_left(1);
        v2 ^= (v0 ^ 0x2B).rotate_left(5);
        v3 ^= (v0 ^ 0xC9).rotate_left(2);

        let mixed = u32::from_be_bytes([v3, v2, v1, v0]);
        mixed ^ mixed.rotate_left(9) ^ mixed.rotate_left(22)
    }

    /// `C2_E`: Encrypts a single 64-bit big-endian block under a 56-bit key in ECB mode.
    #[must_use]
    pub fn c2_e(&self, key: [u8; C2_KEY_BYTES], block: u64) -> u64 {
        let sk = self.key_schedule(key);
        let mut left = (block >> 32) as u32;
        let mut right = block as u32;
        for &rk in &sk {
            left = left.wrapping_add(self.round_f(right, rk));
            std::mem::swap(&mut left, &mut right);
        }
        std::mem::swap(&mut left, &mut right);
        (u64::from(left) << 32) | u64::from(right)
    }

    /// `C2_D`: Decrypts a single 64-bit big-endian block under a 56-bit key in ECB mode.
    #[must_use]
    pub fn c2_d(&self, key: [u8; C2_KEY_BYTES], block: u64) -> u64 {
        let sk = self.key_schedule(key);
        let mut left = (block >> 32) as u32;
        let mut right = block as u32;
        for &rk in sk.iter().rev() {
            left = left.wrapping_sub(self.round_f(right, rk));
            std::mem::swap(&mut left, &mut right);
        }
        std::mem::swap(&mut left, &mut right);
        (u64::from(left) << 32) | u64::from(right)
    }

    /// `C2_G`: One-way key derivation function `C2_E(key, data) ^ data`, returning the
    /// 56-bit (7-byte) derived key (`low 56 bits`).
    #[must_use]
    pub fn c2_g(&self, key: [u8; C2_KEY_BYTES], data: u64) -> [u8; C2_KEY_BYTES] {
        let out = self.c2_e(key, data) ^ data;
        let bytes = out.to_be_bytes();
        [
            bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]
    }

    /// `C2_H`: 64-bit C2 cryptographic hash over arbitrary byte input using `0x80 0x00*` padding.
    #[must_use]
    pub fn c2_h(&self, data: &[u8]) -> u64 {
        let mut padded = Vec::with_capacity(data.len() + C2_BLOCK_BYTES);
        padded.extend_from_slice(data);
        padded.push(0x80);
        while !padded.len().is_multiple_of(C2_BLOCK_BYTES) {
            padded.push(0x00);
        }
        let mut h = 0u64;
        for chunk in padded.as_chunks::<8>().0 {
            let h_bytes = h.to_be_bytes();
            let k = [
                h_bytes[1], h_bytes[2], h_bytes[3], h_bytes[4], h_bytes[5], h_bytes[6], h_bytes[7],
            ];
            let block = u64::from_be_bytes(*chunk);
            h = self.c2_e(k, block) ^ block;
        }
        h
    }

    /// `C2_ECBC`: Encrypts an 8-byte-aligned buffer in-place in 4C Entity C2 Converted CBC
    /// (C-CBC) mode: converts `inkey` at Feistel midpoint (after 5 rounds) via
    /// `key ^ (((L_5 & 0x00ff_ffff) << 32) | R_5)` and runs `key_round = 2` on subsequent blocks.
    pub fn c2_ecbc(&self, key: [u8; C2_KEY_BYTES], data: &mut [u8]) {
        let base_key = key56_to_u64(key);
        let mut inkey = base_key;
        let mut sk = [0u32; C2_ROUNDS];
        let mut key_round = C2_ROUNDS;

        for chunk in data.as_chunks_mut::<8>().0 {
            self.fill_subkeys(inkey, &mut sk, key_round);
            key_round = 2;

            let block = u64::from_be_bytes(*chunk);
            let mut left = (block >> 32) as u32;
            let mut right = block as u32;
            for (round, &rk) in sk.iter().enumerate() {
                if round == 5 {
                    inkey = base_key ^ ((u64::from(left & 0x00FF_FFFF) << 32) | u64::from(right));
                }
                left = left.wrapping_add(self.round_f(right, rk));
                std::mem::swap(&mut left, &mut right);
            }
            std::mem::swap(&mut left, &mut right);
            *chunk = ((u64::from(left) << 32) | u64::from(right)).to_be_bytes();
        }
    }

    /// `C2_DCBC`: Decrypts an 8-byte-aligned buffer in-place in 4C Entity C2 Converted CBC
    /// (C-CBC) mode: converts `inkey` at Feistel round 5 via
    /// `key ^ (((R & 0x00ff_ffff) << 32) | L)` and runs `key_round = 2` on subsequent blocks.
    pub fn c2_dcbc(&self, key: [u8; C2_KEY_BYTES], data: &mut [u8]) {
        let base_key = key56_to_u64(key);
        let mut inkey = base_key;
        let mut sk = [0u32; C2_ROUNDS];
        let mut key_round = C2_ROUNDS;

        for chunk in data.as_chunks_mut::<8>().0 {
            self.fill_subkeys(inkey, &mut sk, key_round);
            key_round = 2;

            let block = u64::from_be_bytes(*chunk);
            let mut left = (block >> 32) as u32;
            let mut right = block as u32;
            for round in (0..C2_ROUNDS).rev() {
                left = left.wrapping_sub(self.round_f(right, sk[round]));
                std::mem::swap(&mut left, &mut right);
                if round == 5 {
                    // After 5 decrypt rounds (9..=5 including swap), `right == L_5` and `left == R_5`.
                    inkey = base_key ^ ((u64::from(right & 0x00FF_FFFF) << 32) | u64::from(left));
                }
            }
            std::mem::swap(&mut left, &mut right);
            *chunk = ((u64::from(left) << 32) | u64::from(right)).to_be_bytes();
        }
    }
}

#[inline]
fn key56_to_u64(key: [u8; C2_KEY_BYTES]) -> u64 {
    u64::from_be_bytes([0, key[0], key[1], key[2], key[3], key[4], key[5], key[6]])
}

/// One user-provided CPPM Device Key entry `(col, row, key_56bit)` from `--cppm-keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceKeyRecord {
    /// Column index in the MKB matrix (`0..=15`).
    pub col: u8,
    /// Row index in the MKB matrix (`0..=4095`).
    pub row: u16,
    /// 56-bit (7-byte) device key.
    pub key: [u8; C2_KEY_BYTES],
}

/// User-supplied local CPPM key material loaded from `--cppm-keys <path>` / `UVRIP_CPPM_KEYS`.
///
/// Mirrors UVRIP's BYO-key AACS model: zero keys are embedded in the binary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CppmKeySet {
    pub device_keys: Vec<DeviceKeyRecord>,
    /// Optional direct 56-bit Media Key override (`MEDIA_KEY = <14-hex>`).
    pub media_key: Option<[u8; C2_KEY_BYTES]>,
    /// Optional direct 64-bit Album ID override for ISO / directory backups without physical lead-in.
    pub album_id: Option<[u8; 8]>,
    /// Optional direct 56-bit Album Key overrides keyed by 64-bit Album ID (or global fallback).
    pub album_keys: BTreeMap<[u8; 8], [u8; C2_KEY_BYTES]>,
    pub default_album_key: Option<[u8; C2_KEY_BYTES]>,
    /// Optional user-supplied 256-byte C2 S-box (`SBOX = <512-hex>`).
    pub sbox: Option<[u8; 256]>,
}

impl CppmKeySet {
    /// Loads and parses a local BYO `--cppm-keys` file.
    pub fn load_from_path(path: &Path) -> Result<Self, CppmError> {
        let text = fs::read_to_string(path).map_err(|err| CppmError::KeyFileIo {
            path: path.display().to_string(),
            reason: err.to_string(),
        })?;
        Self::parse(&text)
    }

    /// Parses a BYO CPPM key file supporting comments (`#` or `;`) and directives:
    /// - `DEVICE_KEY = <col>:<row>:<14-hex>` (also `DK = <col>:<row>:<14-hex>`)
    /// - `MEDIA_KEY = <14-hex>`
    /// - `ALBUM_ID = <16-hex>` (or `<14-hex>` left-padded with `0x00`)
    /// - `ALBUM_KEY = <14-hex>` or `ALBUM_KEY = <16-hex-album-id>:<14-hex-key>`
    /// - `SBOX = <512-hex>`
    pub fn parse(text: &str) -> Result<Self, CppmError> {
        let mut set = Self::default();
        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let stripped = raw_line.split(['#', ';']).next().unwrap_or("").trim();
            if stripped.is_empty() {
                continue;
            }
            let Some((raw_lhs, raw_rhs)) = stripped.split_once('=') else {
                return Err(CppmError::InvalidKeyFile {
                    line: line_no,
                    reason: "expected KEY = VALUE".to_owned(),
                });
            };
            let lhs = raw_lhs.trim().to_ascii_uppercase();
            let rhs = raw_rhs.trim();

            match lhs.as_str() {
                "DEVICE_KEY" | "DK" => {
                    let parts: Vec<&str> = rhs.split(':').map(str::trim).collect();
                    if parts.len() != 3 {
                        return Err(CppmError::InvalidKeyFile {
                            line: line_no,
                            reason: "DEVICE_KEY must have format <col>:<row>:<14-hex>".to_owned(),
                        });
                    }
                    let col: u8 = parts[0].parse().map_err(|_| CppmError::InvalidKeyFile {
                        line: line_no,
                        reason: format!("invalid device key column '{}'", parts[0]),
                    })?;
                    let row: u16 = parts[1].parse().map_err(|_| CppmError::InvalidKeyFile {
                        line: line_no,
                        reason: format!("invalid device key row '{}'", parts[1]),
                    })?;
                    let key = parse_hex_fixed::<C2_KEY_BYTES>(parts[2], line_no)?;
                    set.device_keys.push(DeviceKeyRecord { col, row, key });
                }
                "MEDIA_KEY" | "KM" => {
                    set.media_key = Some(parse_hex_fixed::<C2_KEY_BYTES>(rhs, line_no)?);
                }
                "ALBUM_ID" | "MEDIA_ID" => {
                    let clean = strip_hex_prefix(rhs);
                    if clean.len() == 14 {
                        let k7 = parse_hex_fixed::<7>(clean, line_no)?;
                        set.album_id = Some([0, k7[0], k7[1], k7[2], k7[3], k7[4], k7[5], k7[6]]);
                    } else {
                        set.album_id = Some(parse_hex_fixed::<8>(clean, line_no)?);
                    }
                }
                "ALBUM_KEY" | "KA" => {
                    if let Some((id_str, key_str)) = rhs.split_once(':') {
                        let id = parse_hex_fixed::<8>(id_str.trim(), line_no)?;
                        let key = parse_hex_fixed::<C2_KEY_BYTES>(key_str.trim(), line_no)?;
                        set.album_keys.insert(id, key);
                    } else {
                        set.default_album_key =
                            Some(parse_hex_fixed::<C2_KEY_BYTES>(rhs, line_no)?);
                    }
                }
                "SBOX" => {
                    set.sbox = Some(parse_hex_fixed::<256>(rhs, line_no)?);
                }
                other => {
                    return Err(CppmError::InvalidKeyFile {
                        line: line_no,
                        reason: format!("unknown directive '{other}'"),
                    });
                }
            }
        }
        Ok(set)
    }

    /// Returns the configured [`C2Cipher`] from the required BYO `SBOX = <512-hex>` directive.
    ///
    /// Fails with [`CppmError::MissingSbox`] if `SBOX` was omitted (zero placeholder or
    /// proprietary S-boxes are ever silently substituted at runtime).
    pub fn cipher(&self) -> Result<C2Cipher, CppmError> {
        self.sbox
            .map(C2Cipher::with_sbox)
            .ok_or(CppmError::MissingSbox)
    }
}

fn strip_hex_prefix(s: &str) -> &str {
    s.trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or_else(|| s.trim())
}

fn parse_hex_fixed<const N: usize>(raw: &str, line: usize) -> Result<[u8; N], CppmError> {
    let clean = strip_hex_prefix(raw);
    let bytes = hex::decode(clean).map_err(|err| CppmError::InvalidKeyFile {
        line,
        reason: format!("invalid hex: {err}"),
    })?;
    if bytes.len() != N {
        return Err(CppmError::InvalidKeyFile {
            line,
            reason: format!(
                "expected {N} bytes ({} hex chars), got {}",
                N * 2,
                bytes.len()
            ),
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ---------------------------------------------------------------------------
// DVDAUDIO.MKB Record Walker (4C CPPM spec: 0x01, 0x02, 0x81, 0x82)
// ---------------------------------------------------------------------------

/// MKB Record Type: Calculate Media Key (`0x01`).
pub const MKB_REC_CALCULATE_MEDIA_KEY: u8 = 0x01;
/// MKB Record Type: End of MKB (`0x02`).
pub const MKB_REC_END: u8 = 0x02;
/// MKB Record Type: Verify Media Key (`0x81`).
pub const MKB_REC_VERIFY_MEDIA_KEY: u8 = 0x81;
/// MKB Record Type: Conditionally Calculate Media Key (`0x82`).
pub const MKB_REC_CONDITIONALLY_CALCULATE: u8 = 0x82;

/// Parsed MKB record summary returned when inspecting a `DVDAUDIO.MKB` blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MkbRecordSummary {
    pub record_type: u8,
    pub offset: usize,
    pub length: usize,
}

/// Processes a `DVDAUDIO.MKB` buffer using the supplied [`C2Cipher`] and user [`DeviceKeyRecord`]s
/// to derive and verify the 56-bit Media Key (`K_m`).
///
/// Follows the 4C Entity CPPM MKB record format:
/// - `0x81`: Verify Media Key (decrypts 8-byte verify block; top 32 bits must equal `0xDEAD_BEEF`)
/// - `0x01`: Calculate Media Key
/// - `0x82`: Conditionally Calculate Media Key (verifies 8-byte condition check block with the
///   current candidate Media Key against `0xDEAD_BEEF` before evaluating the conditional table)
/// - `0x02`: End of MKB
pub fn process_mkb(
    cipher: &C2Cipher,
    mkb_bytes: &[u8],
    device_keys: &[DeviceKeyRecord],
) -> Result<[u8; C2_KEY_BYTES], CppmError> {
    let body = strip_mkb_file_header(mkb_bytes)?;

    let mut verify_blocks: Vec<u64> = Vec::new();
    let mut records: Vec<(u8, &[u8])> = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= body.len() {
        let rec_type = body[pos];
        if rec_type == 0x00 || rec_type == MKB_REC_END {
            break;
        }
        let rec_len = usize::from_be_bytes_24(body[pos + 1], body[pos + 2], body[pos + 3]);
        if rec_len < 4 || pos + rec_len > body.len() {
            return Err(CppmError::MalformedMkb {
                offset: pos,
                reason: format!("invalid MKB record {rec_type:#04x} length {rec_len}"),
            });
        }
        let payload = &body[pos + 4..pos + rec_len];
        if rec_type == MKB_REC_VERIFY_MEDIA_KEY && payload.len() >= 8 {
            let block = read_be_u64(payload, 0);
            verify_blocks.push(block);
        }
        records.push((rec_type, payload));
        pos += rec_len;
    }

    let verify_key = |candidate: [u8; C2_KEY_BYTES]| -> bool {
        if verify_blocks.is_empty() {
            return true;
        }
        verify_blocks.iter().any(|&enc| {
            let dec = cipher.c2_d(candidate, enc);
            ((dec >> 32) as u32) == MKB_VERIFY_MAGIC
        })
    };

    for dk in device_keys {
        let mut current_media_key: Option<[u8; C2_KEY_BYTES]> = None;
        for &(rec_type, payload) in &records {
            match rec_type {
                MKB_REC_CALCULATE_MEDIA_KEY => {
                    if let Some(derived) =
                        eval_calculate_table(cipher, payload, dk.col, dk.row, dk.key)
                    {
                        if verify_key(derived) {
                            return Ok(derived);
                        }
                        current_media_key = Some(derived);
                    }
                }
                MKB_REC_CONDITIONALLY_CALCULATE => {
                    // 0x82 Conditionally Calculate Media Key: first 8 payload bytes are an
                    // encrypted verification block under the current `media_key`; only evaluate
                    // the remaining table when decrypting yields `0xDEAD_BEEF` in the upper 32 bits.
                    if payload.len() < 16 {
                        continue;
                    }
                    let Some(active_km) = current_media_key else {
                        continue;
                    };
                    let check_block = read_be_u64(payload, 0);
                    let check_plain = cipher.c2_d(active_km, check_block);
                    if ((check_plain >> 32) as u32) != MKB_VERIFY_MAGIC {
                        continue;
                    }
                    let table = &payload[8..];
                    if let Some(derived) =
                        eval_calculate_table(cipher, table, dk.col, dk.row, dk.key)
                    {
                        if verify_key(derived) {
                            return Ok(derived);
                        }
                        // Also try chained decryption `C2_D(active_km, C2_D(dk.key, entry))`.
                        if let Some(enc_entry) = lookup_table_entry(table, dk.col, dk.row) {
                            let inner = cipher.c2_d(dk.key, enc_entry);
                            let chained = cipher.c2_d(active_km, inner).to_be_bytes();
                            let km = [
                                chained[1], chained[2], chained[3], chained[4], chained[5],
                                chained[6], chained[7],
                            ];
                            if verify_key(km) {
                                return Ok(km);
                            }
                            current_media_key = Some(km);
                        } else {
                            current_media_key = Some(derived);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Err(CppmError::MediaKeyNotDerived)
}

#[inline]
fn read_be_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

trait UsizeBe24 {
    fn from_be_bytes_24(b0: u8, b1: u8, b2: u8) -> usize;
}

impl UsizeBe24 for usize {
    fn from_be_bytes_24(b0: u8, b1: u8, b2: u8) -> usize {
        ((Self::from(b0)) << 16) | ((Self::from(b1)) << 8) | Self::from(b2)
    }
}

fn strip_mkb_file_header(bytes: &[u8]) -> Result<&[u8], CppmError> {
    // Standard DVD-Audio `DVDAUDIO.MKB` files may carry a 16-byte file prefix
    // (`b"DVDAUDIO.MKB"` + 4-byte length) before the first MKB record.
    if bytes.len() >= 16 && &bytes[0..12] == b"DVDAUDIO.MKB" {
        let declared = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        if declared > bytes.len() - 16 {
            return Err(CppmError::MalformedMkb {
                offset: 12,
                reason: format!(
                    "DVDAUDIO.MKB header declares {declared} bytes, only {} available",
                    bytes.len() - 16
                ),
            });
        }
        return Ok(&bytes[16..16 + declared]);
    }
    Ok(bytes)
}

/// Looks up the encrypted 64-bit MKB entry for `(dk_col, dk_row)`.
///
/// Supports both:
/// - Column-scoped tables (`payload.len() % 8 == 4`): `[col: u8, reserved: u8, row_start: u16 BE, entries: [u64 BE; N]]`
/// - Flat 16-column matrix tables (`payload.len() % 8 == 0`): `entries[row * 16 + col]`
fn lookup_table_entry(payload: &[u8], dk_col: u8, dk_row: u16) -> Option<u64> {
    if payload.len() >= 12 && payload.len() % 8 == 4 {
        let rec_col = payload[0];
        if rec_col != dk_col {
            return None;
        }
        let row_start = u16::from_be_bytes([payload[2], payload[3]]);
        if dk_row < row_start {
            return None;
        }
        let entry_off = 4 + usize::from(dk_row - row_start) * 8;
        if entry_off + 8 > payload.len() {
            return None;
        }
        return Some(read_be_u64(payload, entry_off));
    }
    if payload.len() >= 8 && payload.len().is_multiple_of(8) && dk_col < 16 {
        let entry_off = (usize::from(dk_row) * 16 + usize::from(dk_col)) * 8;
        if entry_off + 8 <= payload.len() {
            return Some(read_be_u64(payload, entry_off));
        }
    }
    None
}

fn eval_calculate_table(
    cipher: &C2Cipher,
    payload: &[u8],
    dk_col: u8,
    dk_row: u16,
    decrypt_key: [u8; C2_KEY_BYTES],
) -> Option<[u8; C2_KEY_BYTES]> {
    let enc_block = lookup_table_entry(payload, dk_col, dk_row)?;
    let plain = cipher.c2_d(decrypt_key, enc_block);
    let bytes = plain.to_be_bytes();
    Some([
        bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Builds a synthetic `DVDAUDIO.MKB` binary using 4C spec record types (`0x81` Verify Media Key,
/// `0x01` Calculate Media Key, and `0x02` End of MKB) encrypted for `device_keys`.
///
/// Used exclusively for synthetic clean-room unit and end-to-end tests.
#[must_use]
pub fn build_synthetic_mkb(
    cipher: &C2Cipher,
    media_key: [u8; C2_KEY_BYTES],
    device_keys: &[DeviceKeyRecord],
) -> Vec<u8> {
    let mut records = Vec::new();

    // 0x81 Verify Media Key record: encrypts (MKB_VERIFY_MAGIC << 32) | 0x0123_4567 under K_m.
    let verify_plain = (u64::from(MKB_VERIFY_MAGIC) << 32) | 0x0123_4567u64;
    let verify_enc = cipher.c2_e(media_key, verify_plain);
    let verify_len = 12u32;
    records.push(MKB_REC_VERIFY_MEDIA_KEY);
    records.extend_from_slice(&verify_len.to_be_bytes()[1..4]);
    records.extend_from_slice(&verify_enc.to_be_bytes());

    // Emit one 0x01 Calculate Media Key record per synthetic DeviceKeyRecord.
    let km_block = key56_to_u64(media_key);
    for dk in device_keys {
        let enc_km = cipher.c2_e(dk.key, km_block);
        let rec_len = 16u32; // 4-byte record header + 4-byte col/row header + 8-byte entry
        records.push(MKB_REC_CALCULATE_MEDIA_KEY);
        records.extend_from_slice(&rec_len.to_be_bytes()[1..4]);
        records.push(dk.col);
        records.push(0x00);
        records.extend_from_slice(&dk.row.to_be_bytes());
        records.extend_from_slice(&enc_km.to_be_bytes());
    }

    // 0x02 End of MKB record.
    records.extend_from_slice(&[MKB_REC_END, 0x00, 0x00, 0x04]);

    let mut file = Vec::with_capacity(16 + records.len());
    file.extend_from_slice(b"DVDAUDIO.MKB");
    file.extend_from_slice(&(records.len() as u32).to_be_bytes());
    file.extend_from_slice(&records);
    file
}

// ---------------------------------------------------------------------------
// Album Key derivation & per-sector AOB C-CBC encryption / decryption
// ---------------------------------------------------------------------------

/// Stateful DVD-Audio CPPM sector decryptor initialized with an Album Key `K_a`.
#[derive(Debug, Clone)]
pub struct CppmDecryptor {
    cipher: C2Cipher,
    album_key: [u8; C2_KEY_BYTES],
}

impl CppmDecryptor {
    /// Creates a decryptor directly from a [`C2Cipher`] and 56-bit Album Key `K_a`.
    #[must_use]
    pub const fn from_album_key(cipher: C2Cipher, album_key: [u8; C2_KEY_BYTES]) -> Self {
        Self { cipher, album_key }
    }

    /// Derives `K_a = C2_G(K_m, Album_ID)` from a 56-bit Media Key and 64-bit Album ID.
    #[must_use]
    pub fn from_media_key_and_album_id(
        cipher: C2Cipher,
        media_key: [u8; C2_KEY_BYTES],
        album_id: [u8; 8],
    ) -> Self {
        let album_key = cipher.c2_g(media_key, u64::from_be_bytes(album_id));
        Self { cipher, album_key }
    }

    /// Resolves `K_a` from user [`CppmKeySet`], optional disc `DVDAUDIO.MKB`, and optional
    /// 64-bit Album ID (from optical `READ DISC STRUCTURE` format `0x06` or keyfile `ALBUM_ID`).
    pub fn resolve(
        key_set: &CppmKeySet,
        mkb_bytes: Option<&[u8]>,
        disc_album_id: Option<[u8; 8]>,
    ) -> Result<Self, CppmError> {
        let cipher = key_set.cipher()?;
        let album_id = disc_album_id.or(key_set.album_id);

        if let Some(id) = album_id {
            if let Some(&direct_ka) = key_set.album_keys.get(&id) {
                return Ok(Self::from_album_key(cipher, direct_ka));
            }
        }
        if let Some(default_ka) = key_set.default_album_key {
            return Ok(Self::from_album_key(cipher, default_ka));
        }

        let media_key = if let Some(km) = key_set.media_key {
            km
        } else if let Some(mkb) = mkb_bytes {
            process_mkb(&cipher, mkb, &key_set.device_keys)?
        } else {
            return Err(CppmError::MediaKeyNotDerived);
        };

        let id = album_id.ok_or(CppmError::MissingAlbumId)?;
        Ok(Self::from_media_key_and_album_id(cipher, media_key, id))
    }

    /// Returns the derived 56-bit Album Key `K_a`.
    #[must_use]
    pub const fn album_key(&self) -> [u8; C2_KEY_BYTES] {
        self.album_key
    }

    /// Derives the per-sector 56-bit Content Key `K_c` by chaining `K_a` (`K_au`) through the
    /// 5 unencrypted 64-bit CPPM key-conversion chunks at `.AOB` offsets `24`, `32`, `40`, `48`,
    /// and `84` (`0x18`, `0x20`, `0x28`, `0x30`, `0x54`) via `C2_G`.
    #[must_use]
    pub fn derive_sector_key(&self, sector: &[u8]) -> [u8; C2_KEY_BYTES] {
        let mut k = self.album_key;
        for off in AOB_KEY_CONVERSION_OFFSETS {
            let d_kc = read_be_u64(sector, off);
            k = self.cipher.c2_g(k, d_kc);
        }
        k
    }

    /// Decrypts a 2048-byte `.AOB` sector in-place if its `PES_scrambling_control` bits are set,
    /// clearing the scrambling bits after `C2_DCBC` decrypts bytes `128..2048`.
    ///
    /// Returns `Ok(true)` if the sector was encrypted and decrypted, `Ok(false)` if already clear.
    pub fn decrypt_aob_sector(&self, sector: &mut [u8]) -> Result<bool, CppmError> {
        if sector.len() != DVD_SECTOR_BYTES {
            return Err(CppmError::InvalidSectorLength(sector.len()));
        }
        let Some(flags_offset) = locate_pes_flags_offset(sector) else {
            return Ok(false);
        };
        if (sector[flags_offset] >> 4).trailing_zeros() >= 2 {
            return Ok(false);
        }
        let sector_key = self.derive_sector_key(sector);
        self.cipher
            .c2_dcbc(sector_key, &mut sector[AOB_ENCRYPTED_OFFSET..]);
        // Clear PES_scrambling_control bits (5..4) once payload is decrypted.
        sector[flags_offset] &= !0x30;
        Ok(true)
    }

    /// Encrypts a clear 2048-byte `.AOB` sector in-place (for synthetic CPPM test fixtures),
    /// applying `C2_ECBC` over bytes `128..2048` and setting `PES_scrambling_control = 1`.
    pub fn encrypt_aob_sector(&self, sector: &mut [u8]) -> Result<(), CppmError> {
        if sector.len() != DVD_SECTOR_BYTES {
            return Err(CppmError::InvalidSectorLength(sector.len()));
        }
        let Some(flags_offset) = locate_pes_flags_offset(sector) else {
            return Ok(());
        };
        let sector_key = self.derive_sector_key(sector);
        self.cipher
            .c2_ecbc(sector_key, &mut sector[AOB_ENCRYPTED_OFFSET..]);
        sector[flags_offset] = (sector[flags_offset] & !0x30) | 0x10;
        Ok(())
    }
}

fn locate_pes_flags_offset(sector: &[u8]) -> Option<usize> {
    if sector.len() < DVD_SECTOR_BYTES || sector[0..4] != PACK_START_CODE {
        return None;
    }
    let stuffing = usize::from(sector[13] & 0x07);
    let mut pos = 14 + stuffing;
    if pos + 6 <= sector.len() && sector[pos..pos + 4] == SYSTEM_HEADER_START_CODE {
        let sys_len = usize::from(u16::from_be_bytes([sector[pos + 4], sector[pos + 5]]));
        pos = pos.saturating_add(6 + sys_len);
    }
    if pos + 9 <= sector.len()
        && sector[pos..pos + 3] == [0x00, 0x00, 0x01]
        && sector[pos + 3] == STREAM_ID_PRIVATE_1
    {
        return Some(pos + 6);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aob::{
        build_aob_sector, is_sector_cppm_encrypted, parse_aob_sector, SUBSTREAM_DVDA_MLP,
    };

    #[test]
    fn c2_ecb_converted_cbc_one_way_and_hash_round_trip_with_synthetic_key() {
        // Regression: verifies C2_E/C2_D invert across all 10 rounds, C2_ECBC/C2_DCBC implement
        // real 4C C-CBC (round-5 key conversion + key_round=2, distinct from vanilla CBC), and
        // round-trip a full 1920-byte (240-block) AOB payload bit-exact.
        let cipher = C2Cipher::test_evaluation();
        let key = [0x13, 0x37, 0x42, 0x99, 0xAB, 0xCD, 0xEF];
        for plain in [
            0x0000_0000_0000_0000u64,
            0x0123_4567_89AB_CDEF,
            0xFFFF_FFFF_FFFF_FFFF,
            0xDEAD_BEEF_CAFE_BABE,
        ] {
            let ct = cipher.c2_e(key, plain);
            assert_ne!(ct, plain);
            assert_eq!(cipher.c2_d(key, ct), plain);
        }

        let original: Vec<u8> = (0..AOB_ENCRYPTED_LEN)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8)
            .collect();
        let mut buf = original.clone();
        cipher.c2_ecbc(key, &mut buf);
        assert_ne!(buf, original);
        // Block 0 uses the unmodified 10-round key schedule, so it matches C2_E(key, block0).
        let b0_plain = read_be_u64(&original, 0);
        let b0_ct = read_be_u64(&buf, 0);
        assert_eq!(b0_ct, cipher.c2_e(key, b0_plain));
        // Block 1 uses C-CBC round-5 converted key (`key_round = 2`), NOT vanilla CBC!
        let b1_plain = read_be_u64(&original, 8);
        let b1_ct = read_be_u64(&buf, 8);
        let vanilla_cbc_b1 = cipher.c2_e(key, b1_plain ^ b0_ct);
        assert_ne!(b1_ct, vanilla_cbc_b1);
        assert_ne!(b1_ct, cipher.c2_e(key, b1_plain));

        cipher.c2_dcbc(key, &mut buf);
        assert_eq!(buf, original);

        let g1 = cipher.c2_g(key, 0x1122_3344_5566_7788);
        let g2 = cipher.c2_g(key, 0x1122_3344_5566_7789);
        assert_ne!(g1, g2);
        assert_ne!(cipher.c2_h(b"abc"), cipher.c2_h(b"abd"));
    }

    #[test]
    fn missing_sbox_in_keyfile_fails_explicitly_without_silent_fallback() {
        // Regression: production CppmKeySet::cipher() MUST reject missing SBOX rather than
        // silently substituting a non-4C test S-box.
        let key_set =
            CppmKeySet::parse("DEVICE_KEY = 3:42:21436587A9CBED\nALBUM_ID = 0102030405060708\n")
                .unwrap();
        assert!(matches!(key_set.cipher(), Err(CppmError::MissingSbox)));
        assert!(matches!(
            CppmDecryptor::resolve(&key_set, None, None),
            Err(CppmError::MissingSbox)
        ));
    }

    #[test]
    fn synthetic_mkb_walk_album_key_and_aob_sector_decrypt_round_trip() {
        // Regression: exercises the full BYO-key CPPM pipeline with synthetic test keys:
        // keyfile parse (with explicit SBOX=) -> DVDAUDIO.MKB walk (0x81 Verify + 0x01 Calculate + 0x02 End)
        // -> K_a = C2_G(K_m, Album_ID) -> 5-offset key conversion chain -> C2_DCBC round-trip.
        let sbox = C2Cipher::test_evaluation_sbox();
        let cipher = C2Cipher::with_sbox(sbox);
        let dk = DeviceKeyRecord {
            col: 3,
            row: 42,
            key: [0x21, 0x43, 0x65, 0x87, 0xA9, 0xCB, 0xED],
        };
        let wrong_dk = DeviceKeyRecord {
            col: 3,
            row: 42,
            key: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
        };
        let media_key = [0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB];
        let album_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mkb = build_synthetic_mkb(&cipher, media_key, &[dk]);
        assert_eq!(mkb[16], MKB_REC_VERIFY_MEDIA_KEY); // 0x81
        assert_eq!(mkb[28], MKB_REC_CALCULATE_MEDIA_KEY); // 0x01

        // Wrong device key must fail MKB verification (0x81 check).
        assert!(matches!(
            process_mkb(&cipher, &mkb, &[wrong_dk]),
            Err(CppmError::MediaKeyNotDerived)
        ));

        // Parse BYO keyfile containing explicit SBOX, Device Key, and Album ID.
        let key_text = format!(
            "# Synthetic CPPM test keys\n\
             SBOX = {}\n\
             DEVICE_KEY = {}:{}:{}\n\
             ALBUM_ID = {}\n",
            hex::encode(sbox),
            dk.col,
            dk.row,
            hex::encode(dk.key),
            hex::encode(album_id)
        );
        let key_set = CppmKeySet::parse(&key_text).unwrap();
        let decryptor = CppmDecryptor::resolve(&key_set, Some(&mkb), None).unwrap();
        assert_eq!(
            decryptor.album_key(),
            cipher.c2_g(media_key, u64::from_be_bytes(album_id))
        );

        let mlp_hdr = [SUBSTREAM_DVDA_MLP, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
        let payload: Vec<u8> = (0..1800u16)
            .map(|i| (i.wrapping_mul(13) & 0xFF) as u8)
            .collect();
        let clear_sector = build_aob_sector(&mlp_hdr, &payload, Some(90_000), 0).unwrap();

        // Confirm every offset in the 5-step key-conversion chain affects K_c.
        let base_kc = decryptor.derive_sector_key(&clear_sector);
        for off in AOB_KEY_CONVERSION_OFFSETS {
            let mut mutated = clear_sector;
            mutated[off] ^= 0x01;
            assert_ne!(
                decryptor.derive_sector_key(&mutated),
                base_kc,
                "offset {off} must feed K_c derivation"
            );
        }

        let mut encrypted_sector = clear_sector;
        decryptor.encrypt_aob_sector(&mut encrypted_sector).unwrap();
        assert!(is_sector_cppm_encrypted(&encrypted_sector));
        assert_ne!(
            &encrypted_sector[AOB_ENCRYPTED_OFFSET..],
            &clear_sector[AOB_ENCRYPTED_OFFSET..]
        );

        assert!(decryptor.decrypt_aob_sector(&mut encrypted_sector).unwrap());
        assert!(!is_sector_cppm_encrypted(&encrypted_sector));
        assert_eq!(encrypted_sector, clear_sector);

        let demuxed = parse_aob_sector(&encrypted_sector).unwrap();
        assert!(!demuxed.cppm_encrypted);
        assert_eq!(demuxed.packets[0].payload, payload);
    }

    #[test]
    fn conditional_mkb_0x82_requires_deadbeef_verification_under_current_media_key() {
        // Regression: verifies 4C spec 0x81 Verify + 0x01 Calculate (intermediate K_m0) +
        // 0x82 Conditionally Calculate (verifying 0xDEADBEEF under K_m0 before deriving K_m) + 0x02 End.
        let cipher = C2Cipher::test_evaluation();
        let dk = DeviceKeyRecord {
            col: 1,
            row: 5,
            key: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70],
        };
        let km_stage1 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
        let km_final = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11];

        let build_cond_mkb = |check_key: [u8; C2_KEY_BYTES]| -> Vec<u8> {
            let mut mkb = Vec::new();
            // 0x81 Verify Media Key (verifies km_final).
            let verify_enc = cipher.c2_e(km_final, (u64::from(MKB_VERIFY_MAGIC) << 32) | 0x99);
            mkb.extend_from_slice(&[MKB_REC_VERIFY_MEDIA_KEY, 0, 0, 12]);
            mkb.extend_from_slice(&verify_enc.to_be_bytes());
            // 0x01 Calculate Media Key yielding intermediate km_stage1.
            let stage1_enc = cipher.c2_e(dk.key, key56_to_u64(km_stage1));
            mkb.extend_from_slice(&[MKB_REC_CALCULATE_MEDIA_KEY, 0, 0, 16, dk.col, 0, 0, 5]);
            mkb.extend_from_slice(&stage1_enc.to_be_bytes());
            // 0x82 Conditionally Calculate Media Key: 8-byte check encrypted under `check_key`,
            // followed by 4-byte col/row header + 8-byte encrypted km_final (total 24 bytes).
            let check_enc = cipher.c2_e(check_key, u64::from(MKB_VERIFY_MAGIC) << 32);
            let final_enc = cipher.c2_e(dk.key, key56_to_u64(km_final));
            mkb.extend_from_slice(&[MKB_REC_CONDITIONALLY_CALCULATE, 0, 0, 24]);
            mkb.extend_from_slice(&check_enc.to_be_bytes());
            mkb.extend_from_slice(&[dk.col, 0, 0, 5]);
            mkb.extend_from_slice(&final_enc.to_be_bytes());
            // 0x02 End of MKB.
            mkb.extend_from_slice(&[MKB_REC_END, 0, 0, 4]);
            mkb
        };

        // Matching check_key (km_stage1) satisfies 0x82 condition and derives km_final.
        let valid_mkb = build_cond_mkb(km_stage1);
        assert_eq!(process_mkb(&cipher, &valid_mkb, &[dk]).unwrap(), km_final);

        // Wrong check_key fails 0xDEAD_BEEF gate so 0x82 is skipped and derivation fails.
        let gated_mkb = build_cond_mkb([0x99; C2_KEY_BYTES]);
        assert!(matches!(
            process_mkb(&cipher, &gated_mkb, &[dk]),
            Err(CppmError::MediaKeyNotDerived)
        ));
    }
}
