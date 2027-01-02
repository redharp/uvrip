//! Native TCP:2002 SACD LAN extraction client (`sacd_extract_160` / `MediaTek` / PS3)
//! with zero-dependency nanopb Protobuf v2 wire codec, strict LAN-only IP policy,
//! and realistic in-process mock server for integration tests.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::error::SacdError;

/// Default TCP port used by `MediaTek` / Oppo / Pioneer / Sony / PS3 `sacd_extract` daemons.
pub const DEFAULT_SACD_PORT: u16 = 2002;

/// Logical sector size in bytes for Scarlet Book SACD images and TCP:2002 `DISC_READ`.
pub const SACD_SECTOR_SIZE: usize = 2048;

/// Maximum sectors per `DISC_READ` request (`sacd_extract_160` internal daemon buffer limit).
pub const MAX_NETWORK_READ_SECTORS: u32 = 128;

/// Upper bound on `ServerResponse.data` payload bytes to prevent hostile OOM.
const MAX_RESPONSE_DATA_BYTES: usize = 1024 * 1024;

/// TCP connect timeout for LAN SACD daemons.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Socket read/write timeout for `DISC_OPEN`, `DISC_SIZE`, and `DISC_READ`.
pub const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Socket read/write timeout for `DISC_CLOSE`.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Post-`DISC_CLOSED` wait timeout for server TCP FIN before closing locally.
pub const HANGUP_WAIT_TIMEOUT: Duration = Duration::from_secs(1);

/// Maximum unsolicited trailing bytes drained while waiting for server TCP FIN.
const MAX_HANGUP_DRAIN_BYTES: usize = 4096;

/// Parsed `sacd://<host>[:<port>]` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SacdUrl {
    pub host: String,
    pub port: u16,
}

impl SacdUrl {
    /// Returns `true` if `raw` begins with the `sacd://` URL scheme (case-insensitive).
    #[must_use]
    pub fn is_sacd_url(raw: &str) -> bool {
        let trimmed = raw.trim();
        trimmed
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sacd://"))
    }

    /// Parses a `sacd://<host>[:<port>]` URL (defaulting to port `2002`).
    pub fn parse(raw: &str) -> Result<Self, SacdError> {
        let trimmed = raw.trim();
        if !Self::is_sacd_url(trimmed) {
            return Err(SacdError::InvalidArgument(format!(
                "expected sacd://<host>[:<port>] URL, got '{trimmed}'"
            )));
        }
        let authority = trimmed[7..].trim_end_matches('/');
        if authority.is_empty() {
            return Err(SacdError::InvalidArgument(
                "sacd:// URL is missing host".to_owned(),
            ));
        }
        if authority.contains('/')
            || authority.contains('?')
            || authority.contains('#')
            || authority.contains('@')
        {
            return Err(SacdError::InvalidArgument(format!(
                "sacd:// URL must contain only host and optional port: '{trimmed}'"
            )));
        }

        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (addr, tail) = rest.split_once(']').ok_or_else(|| {
                SacdError::InvalidArgument(format!("unclosed IPv6 literal in '{trimmed}'"))
            })?;
            let port = if tail.is_empty() {
                DEFAULT_SACD_PORT
            } else if let Some(port_str) = tail.strip_prefix(':') {
                parse_port(port_str, trimmed)?
            } else {
                return Err(SacdError::InvalidArgument(format!(
                    "unexpected characters after IPv6 literal in '{trimmed}'"
                )));
            };
            (addr.to_owned(), port)
        } else if let Some((h, port_str)) = authority.rsplit_once(':') {
            // Bare IPv6 without brackets contains multiple colons; reject cleanly.
            if h.contains(':') {
                return Err(SacdError::InvalidArgument(format!(
                    "wrap IPv6 addresses in brackets, e.g. sacd://[{authority}]:{DEFAULT_SACD_PORT}"
                )));
            }
            (h.to_owned(), parse_port(port_str, trimmed)?)
        } else {
            (authority.to_owned(), DEFAULT_SACD_PORT)
        };

        if host.trim().is_empty() {
            return Err(SacdError::InvalidArgument(format!(
                "sacd:// URL host must not be empty: '{trimmed}'"
            )));
        }

        Ok(Self { host, port })
    }

    /// Formats the canonical `sacd://` display string.
    #[must_use]
    pub fn display_url(&self) -> String {
        if self.host.contains(':') {
            format!("sacd://[{}]:{}", self.host, self.port)
        } else {
            format!("sacd://{}:{}", self.host, self.port)
        }
    }
}

fn parse_port(port_str: &str, full: &str) -> Result<u16, SacdError> {
    let port = port_str.parse::<u16>().map_err(|_| {
        SacdError::InvalidArgument(format!("invalid port '{port_str}' in '{full}'"))
    })?;
    if port == 0 {
        return Err(SacdError::InvalidArgument(format!(
            "port must be non-zero in '{full}'"
        )));
    }
    Ok(port)
}

/// Returns `true` if `ip` is strictly within the allowed private LAN / loopback ranges:
/// RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv4 link-local
/// (`169.254.0.0/16`), IPv4 loopback (`127.0.0.0/8`), IPv6 loopback (`::1`),
/// IPv6 link-local (`fe80::/10`), IPv6 unique-local (`fc00::/7`), or an IPv4-mapped
/// IPv6 address pointing to an allowed IPv4 range.
#[must_use]
pub fn is_allowed_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
                || a == 127
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_allowed_lan_ip(IpAddr::V4(mapped));
            }
            if v6.is_loopback() {
                return true;
            }
            let first = v6.segments()[0];
            // fe80::/10 (link-local) or fc00::/7 (unique-local)
            (first & 0xFFC0) == 0xFE80 || (first & 0xFE00) == 0xFC00
        }
    }
}

/// Resolves `url` to a socket address and enforces the LAN-only IP invariant unless
/// `allow_non_lan` is explicitly set.
pub fn resolve_sacd_socket_addr(
    url: &SacdUrl,
    allow_non_lan: bool,
) -> Result<SocketAddr, SacdError> {
    if let Ok(ip) = url.host.parse::<IpAddr>() {
        if !allow_non_lan && !is_allowed_lan_ip(ip) {
            return Err(SacdError::NetworkPolicy(format!(
                "refusing non-LAN SACD endpoint {ip}:{} (only private LAN/loopback addresses are allowed by default; pass --allow-non-lan to override)",
                url.port
            )));
        }
        return Ok(SocketAddr::new(ip, url.port));
    }

    let addrs: Vec<SocketAddr> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|err| {
            SacdError::Io(io::Error::new(
                err.kind(),
                format!("failed to resolve SACD host '{}': {err}", url.host),
            ))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(SacdError::Protocol(format!(
            "SACD host '{}' resolved to no IP addresses",
            url.host
        )));
    }
    if !allow_non_lan {
        if let Some(bad) = addrs.iter().find(|addr| !is_allowed_lan_ip(addr.ip())) {
            return Err(SacdError::NetworkPolicy(format!(
                "refusing SACD host '{}' resolving to non-LAN IP {} (only private LAN/loopback addresses are allowed by default; pass --allow-non-lan to override)",
                url.host,
                bad.ip()
            )));
        }
    }
    Ok(addrs[0])
}

/// `ServerRequest.Type` enum from `sacd_ripper.proto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RequestType {
    DiscOpen = 1,
    DiscClose = 2,
    DiscRead = 3,
    DiscSize = 4,
}

impl RequestType {
    fn from_u64(v: u64) -> Result<Self, SacdError> {
        match v {
            1 => Ok(Self::DiscOpen),
            2 => Ok(Self::DiscClose),
            3 => Ok(Self::DiscRead),
            4 => Ok(Self::DiscSize),
            other => Err(SacdError::Protocol(format!(
                "unknown ServerRequest.Type value {other}"
            ))),
        }
    }
}

/// `ServerResponse.Type` enum from `sacd_ripper.proto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ResponseType {
    DiscOpened = 1,
    DiscClosed = 2,
    DiscRead = 3,
    DiscSize = 4,
}

impl ResponseType {
    fn from_u64(v: u64) -> Result<Self, SacdError> {
        match v {
            1 => Ok(Self::DiscOpened),
            2 => Ok(Self::DiscClosed),
            3 => Ok(Self::DiscRead),
            4 => Ok(Self::DiscSize),
            other => Err(SacdError::Protocol(format!(
                "unknown ServerResponse.Type value {other}"
            ))),
        }
    }
}

/// Wire message sent by the SACD client (`sacd_ripper.proto` `ServerRequest`).
///
/// In `sacd_ripper.proto`, all three fields (`type`, `sector_offset`, `sector_count`)
/// are `required` (`PB_HTYPE_REQUIRED`), so real nanopb daemons reject frames that
/// omit `sector_offset` (`0x10`) or `sector_count` (`0x18`) even for `DISC_OPEN`,
/// `DISC_SIZE`, and `DISC_CLOSE` (where both fields are `0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRequest {
    pub req_type: RequestType,
    pub sector_offset: u32,
    pub sector_count: u32,
}

impl ServerRequest {
    /// Encodes this request in nanopb Protobuf v2 format with NO length prefix,
    /// all three required fields (`0x08`, `0x10`, `0x18`), and the mandatory
    /// trailing `0x00` terminator byte.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.push(0x08); // field 1, required varint
        encode_varint_u64(u64::from(self.req_type as u8), &mut out);
        out.push(0x10); // field 2, required varint
        encode_varint_u64(u64::from(self.sector_offset), &mut out);
        out.push(0x18); // field 3, required varint
        encode_varint_u64(u64::from(self.sector_count), &mut out);
        out.push(0x00); // mandatory nanopb terminator
        out
    }

    /// Decodes one `ServerRequest` terminated by a `0x00` byte from `reader`,
    /// enforcing all three `PB_HTYPE_REQUIRED` fields (`type`, `sector_offset`, `sector_count`).
    pub fn decode<R: Read>(reader: &mut R) -> Result<Self, SacdError> {
        let mut req_type = None;
        let mut sector_offset = None;
        let mut sector_count = None;

        loop {
            let tag = read_varint_u64(reader)?;
            if tag == 0 {
                break;
            }
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match (field_num, wire_type) {
                (1, 0) => req_type = Some(RequestType::from_u64(read_varint_u64(reader)?)?),
                (2, 0) => {
                    let v = read_varint_u64(reader)?;
                    let u = u32::try_from(v).map_err(|_| {
                        SacdError::Protocol(format!("sector_offset {v} overflows u32"))
                    })?;
                    sector_offset = Some(u);
                }
                (3, 0) => {
                    let v = read_varint_u64(reader)?;
                    let u = u32::try_from(v).map_err(|_| {
                        SacdError::Protocol(format!("sector_count {v} overflows u32"))
                    })?;
                    sector_count = Some(u);
                }
                (_, wt) => skip_unknown_field(reader, wt)?,
            }
        }

        let req_type = req_type.ok_or_else(|| {
            SacdError::Protocol("ServerRequest missing required field 'type'".to_owned())
        })?;
        let sector_offset = sector_offset.ok_or_else(|| {
            SacdError::Protocol("ServerRequest missing required field 'sector_offset'".to_owned())
        })?;
        let sector_count = sector_count.ok_or_else(|| {
            SacdError::Protocol("ServerRequest missing required field 'sector_count'".to_owned())
        })?;
        Ok(Self {
            req_type,
            sector_offset,
            sector_count,
        })
    }
}

/// Wire message returned by the SACD daemon (`sacd_ripper.proto` `ServerResponse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerResponse {
    pub resp_type: ResponseType,
    pub result: i64,
    pub data: Vec<u8>,
}

impl ServerResponse {
    /// Encodes this response in nanopb Protobuf v2 format with NO length prefix
    /// and the mandatory trailing `0x00` terminator byte.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.data.len());
        out.push(0x08); // field 1, varint
        encode_varint_u64(u64::from(self.resp_type as u8), &mut out);
        out.push(0x10); // field 2, int64 varint (two's complement 10-byte when negative)
        #[allow(clippy::cast_sign_loss)]
        encode_varint_u64(self.result as u64, &mut out);
        if !self.data.is_empty() {
            out.push(0x1A); // field 3, length-delimited bytes
            encode_varint_u64(self.data.len() as u64, &mut out);
            out.extend_from_slice(&self.data);
        }
        out.push(0x00); // mandatory nanopb terminator
        out
    }

    /// Decodes one `ServerResponse` terminated by a `0x00` byte from `reader`.
    pub fn decode<R: Read>(reader: &mut R) -> Result<Self, SacdError> {
        let mut resp_type = None;
        let mut result = None;
        let mut data = Vec::new();

        loop {
            let tag = read_varint_u64(reader)?;
            if tag == 0 {
                break;
            }
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match (field_num, wire_type) {
                (1, 0) => resp_type = Some(ResponseType::from_u64(read_varint_u64(reader)?)?),
                (2, 0) => {
                    let raw = read_varint_u64(reader)?;
                    #[allow(clippy::cast_possible_wrap)]
                    {
                        result = Some(raw as i64);
                    }
                }
                (3, 2) => {
                    let len_u64 = read_varint_u64(reader)?;
                    let len = usize::try_from(len_u64).map_err(|_| {
                        SacdError::Protocol(format!("response data length {len_u64} overflows"))
                    })?;
                    if len > MAX_RESPONSE_DATA_BYTES {
                        return Err(SacdError::Protocol(format!(
                            "response data length {len} exceeds maximum {MAX_RESPONSE_DATA_BYTES}"
                        )));
                    }
                    let mut buf = vec![0u8; len];
                    read_exact_retry(reader, &mut buf)?;
                    data = buf;
                }
                (_, wt) => skip_unknown_field(reader, wt)?,
            }
        }

        let resp_type = resp_type.ok_or_else(|| {
            SacdError::Protocol("ServerResponse missing required field 'type'".to_owned())
        })?;
        let result = result.ok_or_else(|| {
            SacdError::Protocol("ServerResponse missing required field 'result'".to_owned())
        })?;
        Ok(Self {
            resp_type,
            result,
            data,
        })
    }
}

fn encode_varint_u64(mut v: u64, dst: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            dst.push(byte);
        } else {
            dst.push(byte);
            break;
        }
    }
}

fn read_byte_retry<R: Read>(reader: &mut R) -> Result<u8, SacdError> {
    let mut b = [0u8; 1];
    read_exact_retry(reader, &mut b)?;
    Ok(b[0])
}

fn read_exact_retry<R: Read>(reader: &mut R, mut buf: &mut [u8]) -> Result<(), SacdError> {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => {
                return Err(SacdError::Io(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF reading SACD TCP:2002 message",
                )));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(SacdError::Io(err)),
        }
    }
    Ok(())
}

fn read_varint_u64<R: Read>(reader: &mut R) -> Result<u64, SacdError> {
    let mut val = 0u64;
    for idx in 0..10u32 {
        let b = read_byte_retry(reader)?;
        if idx == 9 && b > 0x01 {
            return Err(SacdError::Protocol(
                "malformed 10-byte protobuf varint (overflows 64 bits)".to_owned(),
            ));
        }
        val |= u64::from(b & 0x7F) << (idx * 7);
        if (b & 0x80) == 0 {
            return Ok(val);
        }
    }
    Err(SacdError::Protocol(
        "protobuf varint exceeded 10 bytes".to_owned(),
    ))
}

fn skip_unknown_field<R: Read>(reader: &mut R, wire_type: u64) -> Result<(), SacdError> {
    match wire_type {
        0 => {
            let _ = read_varint_u64(reader)?;
            Ok(())
        }
        1 => {
            let mut buf = [0u8; 8];
            read_exact_retry(reader, &mut buf)
        }
        2 => {
            let len = read_varint_u64(reader)?;
            if len > MAX_RESPONSE_DATA_BYTES as u64 {
                return Err(SacdError::Protocol(format!(
                    "unknown protobuf field length {len} exceeds maximum"
                )));
            }
            let mut remaining = len as usize;
            let mut scratch = [0u8; 4096];
            while remaining > 0 {
                let step = remaining.min(scratch.len());
                read_exact_retry(reader, &mut scratch[..step])?;
                remaining -= step;
            }
            Ok(())
        }
        5 => {
            let mut buf = [0u8; 4];
            read_exact_retry(reader, &mut buf)
        }
        other => Err(SacdError::Protocol(format!(
            "unsupported protobuf wire type {other}"
        ))),
    }
}

/// Native TCP:2002 client for `MediaTek` / Oppo / Pioneer / Sony / PS3 SACD extraction daemons.
///
/// Enforces all three verified daemon quirks:
/// 1. Clamps every `DISC_READ` to `<= 128` sectors and loops on short reads across area boundaries,
///    strictly validating `data.len() == result * 2048`.
/// 2. After receiving `DISC_CLOSED`, waits up to 1 s for server TCP FIN/EOF before closing locally.
/// 3. Enforces client-side connect (10 s), read/reply (60 s), close (5 s), and FIN wait (1 s) timeouts.
#[derive(Debug)]
pub struct SacdNetworkClient {
    stream: TcpStream,
    endpoint: String,
    total_sectors: u64,
    closed: bool,
}

impl SacdNetworkClient {
    /// Connects to a `sacd://<host>[:<port>]` daemon, validates LAN-only IP policy
    /// (unless `allow_non_lan` is `true`), opens the disc (`DISC_OPEN`), and queries
    /// its total sector count (`DISC_SIZE`).
    pub fn connect(url: &SacdUrl, allow_non_lan: bool) -> Result<Self, SacdError> {
        let addr = resolve_sacd_socket_addr(url, allow_non_lan)?;
        let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(|err| {
            SacdError::Io(io::Error::new(
                err.kind(),
                format!(
                    "failed to connect to SACD daemon {}: {err}",
                    url.display_url()
                ),
            ))
        })?;
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(Some(READ_TIMEOUT))?;
        stream.set_write_timeout(Some(READ_TIMEOUT))?;

        let open_req = ServerRequest {
            req_type: RequestType::DiscOpen,
            sector_offset: 0,
            sector_count: 0,
        };
        send_request(&mut stream, &open_req)?;
        let open_resp = ServerResponse::decode(&mut stream)?;
        if open_resp.resp_type != ResponseType::DiscOpened {
            return Err(SacdError::Protocol(format!(
                "expected DISC_OPENED response, got {:?}",
                open_resp.resp_type
            )));
        }
        if open_resp.result < 0 {
            return Err(SacdError::Protocol(format!(
                "SACD daemon rejected DISC_OPEN (result={})",
                open_resp.result
            )));
        }

        let size_req = ServerRequest {
            req_type: RequestType::DiscSize,
            sector_offset: 0,
            sector_count: 0,
        };
        send_request(&mut stream, &size_req)?;
        let size_resp = ServerResponse::decode(&mut stream)?;
        if size_resp.resp_type != ResponseType::DiscSize {
            let mut client = Self {
                stream,
                endpoint: url.display_url(),
                total_sectors: 0,
                closed: false,
            };
            let _ = client.close_inner();
            return Err(SacdError::Protocol(format!(
                "expected DISC_SIZE response, got {:?}",
                size_resp.resp_type
            )));
        }
        if size_resp.result <= 0 || size_resp.result > i64::from(u32::MAX) {
            let mut client = Self {
                stream,
                endpoint: url.display_url(),
                total_sectors: 0,
                closed: false,
            };
            let _ = client.close_inner();
            return Err(SacdError::Protocol(format!(
                "SACD daemon returned invalid disc size (result={})",
                size_resp.result
            )));
        }

        #[allow(clippy::cast_sign_loss)]
        let total_sectors = size_resp.result as u64;
        Ok(Self {
            stream,
            endpoint: url.display_url(),
            total_sectors,
            closed: false,
        })
    }

    /// Returns the `sacd://host:port` endpoint string.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Returns total 2048-byte logical sectors reported by `DISC_SIZE`.
    #[must_use]
    pub const fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    /// Reads `count` contiguous 2048-byte logical sectors starting at `lsn`, clamping
    /// every `DISC_READ` to `<= 128` sectors and looping on short reads.
    pub fn read_sectors(
        &mut self,
        lsn: u32,
        count: u32,
        out: &mut Vec<u8>,
    ) -> Result<(), SacdError> {
        if self.closed {
            return Err(SacdError::Protocol(
                "cannot read sectors after SACD network session closed".to_owned(),
            ));
        }
        if count == 0 {
            return Ok(());
        }
        let end = u64::from(lsn)
            .checked_add(u64::from(count))
            .ok_or_else(|| SacdError::Protocol("sector read LSN overflow".to_owned()))?;
        if end > self.total_sectors {
            return Err(SacdError::Protocol(format!(
                "requested sectors {lsn}..{end} exceed disc size {}",
                self.total_sectors
            )));
        }

        out.reserve((count as usize).saturating_mul(SACD_SECTOR_SIZE));
        let mut cur_lsn = lsn;
        let mut remaining = count;

        while remaining > 0 {
            let chunk = remaining.min(MAX_NETWORK_READ_SECTORS);
            let req = ServerRequest {
                req_type: RequestType::DiscRead,
                sector_offset: cur_lsn,
                sector_count: chunk,
            };
            send_request(&mut self.stream, &req)?;
            let resp = ServerResponse::decode(&mut self.stream)?;
            if resp.resp_type != ResponseType::DiscRead {
                return Err(SacdError::Protocol(format!(
                    "expected DISC_READ response, got {:?}",
                    resp.resp_type
                )));
            }
            if resp.result < 0 {
                return Err(SacdError::Protocol(format!(
                    "SACD daemon read error at LSN {cur_lsn} (result={})",
                    resp.result
                )));
            }
            let got = u32::try_from(resp.result).map_err(|_| {
                SacdError::Protocol(format!(
                    "SACD daemon returned invalid sector count {}",
                    resp.result
                ))
            })?;
            if got == 0 || got > chunk {
                return Err(SacdError::Protocol(format!(
                    "SACD daemon returned {got} sectors for request of {chunk} at LSN {cur_lsn}"
                )));
            }
            let expected_bytes = (got as usize) * SACD_SECTOR_SIZE;
            if resp.data.len() != expected_bytes {
                return Err(SacdError::Protocol(format!(
                    "SACD daemon byte length mismatch at LSN {cur_lsn}: result={got} sectors ({expected_bytes} B), got {} B",
                    resp.data.len()
                )));
            }

            out.extend_from_slice(&resp.data);
            cur_lsn = cur_lsn
                .checked_add(got)
                .ok_or_else(|| SacdError::Protocol("LSN counter overflow".to_owned()))?;
            remaining -= got;
        }
        Ok(())
    }

    /// Cleanly closes the remote disc (`DISC_CLOSE`) and waits for server TCP FIN.
    pub fn close(mut self) -> Result<(), SacdError> {
        self.close_inner()
    }

    fn close_inner(&mut self) -> Result<(), SacdError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;

        let _ = self.stream.set_read_timeout(Some(CLOSE_TIMEOUT));
        let _ = self.stream.set_write_timeout(Some(CLOSE_TIMEOUT));

        let req = ServerRequest {
            req_type: RequestType::DiscClose,
            sector_offset: 0,
            sector_count: 0,
        };
        send_request(&mut self.stream, &req)?;
        let resp = ServerResponse::decode(&mut self.stream)?;
        if resp.resp_type != ResponseType::DiscClosed {
            return Err(SacdError::Protocol(format!(
                "expected DISC_CLOSED response, got {:?}",
                resp.resp_type
            )));
        }

        // Wait up to HANGUP_WAIT_TIMEOUT (1 s) total wall-clock time (and at most
        // MAX_HANGUP_DRAIN_BYTES) for the server's TCP FIN/EOF before tearing down
        // the client socket, mitigating sacd_extract_160's stack-slot pthread_create
        // race on MediaTek Blu-ray players without letting a trickling peer stall close.
        let deadline = Instant::now() + HANGUP_WAIT_TIMEOUT;
        let mut drained = 0usize;
        let mut sink = [0u8; 64];
        while drained < MAX_HANGUP_DRAIN_BYTES {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let _ = self
                .stream
                .set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
            let step = sink.len().min(MAX_HANGUP_DRAIN_BYTES - drained);
            match self.stream.read(&mut sink[..step]) {
                Ok(0) => break,
                Ok(n) => drained += n,
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        Ok(())
    }
}

impl Drop for SacdNetworkClient {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.close_inner();
        }
    }
}

fn send_request(stream: &mut TcpStream, req: &ServerRequest) -> Result<(), SacdError> {
    let encoded = req.encode();
    stream.write_all(&encoded)?;
    stream.flush()?;
    Ok(())
}

/// Configuration for the in-process [`MockSacdServer`] simulating real `MediaTek` / PS3 daemon quirks.
#[derive(Debug, Clone, Default)]
pub struct MockSacdServerConfig {
    /// If set, splits any `DISC_READ` crossing this LSN boundary into a short read ending here.
    pub split_boundary_lsn: Option<u32>,
    /// If set, returns `result = -1` (10-byte negative varint) when reading at or past this LSN.
    pub fail_read_at_lsn: Option<u32>,
    /// If true, rejects `DISC_OPEN` with `result = -1`.
    pub fail_open: bool,
    /// Optional delay before the server closes the TCP socket (sends FIN) after `DISC_CLOSED`.
    pub fin_delay: Duration,
}

/// Realistic in-process loopback TCP:2002 mock server for testing the native SACD LAN client.
pub struct MockSacdServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    max_requested_chunk: Arc<AtomicUsize>,
    total_reads: Arc<AtomicUsize>,
    closed_cleanly: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockSacdServer {
    /// Starts a mock TCP:2002 server on `127.0.0.1:0` serving `image` (2048-byte sectors).
    pub fn start(image: Vec<u8>, config: MockSacdServerConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let max_requested_chunk = Arc::new(AtomicUsize::new(0));
        let total_reads = Arc::new(AtomicUsize::new(0));
        let closed_cleanly = Arc::new(AtomicBool::new(false));

        let stop_bg = Arc::clone(&stop);
        let max_chunk_bg = Arc::clone(&max_requested_chunk);
        let reads_bg = Arc::clone(&total_reads);
        let closed_bg = Arc::clone(&closed_cleanly);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        serve_mock_connection(
                            stream,
                            &image,
                            &config,
                            &max_chunk_bg,
                            &reads_bg,
                            &closed_bg,
                        );
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            max_requested_chunk,
            total_reads,
            closed_cleanly,
            handle: Some(handle),
        })
    }

    /// Returns the bound `sacd://127.0.0.1:<port>` URL.
    #[must_use]
    pub fn url(&self) -> SacdUrl {
        SacdUrl {
            host: self.addr.ip().to_string(),
            port: self.addr.port(),
        }
    }

    /// Returns the `sacd://127.0.0.1:<port>` URL string.
    #[must_use]
    pub fn url_string(&self) -> String {
        self.url().display_url()
    }

    /// Largest single `DISC_READ` `sector_count` requested by any client.
    #[must_use]
    pub fn max_requested_chunk(&self) -> usize {
        self.max_requested_chunk.load(Ordering::SeqCst)
    }

    /// Total number of `DISC_READ` requests handled.
    #[must_use]
    pub fn total_reads(&self) -> usize {
        self.total_reads.load(Ordering::SeqCst)
    }

    /// Returns `true` if a client completed the `DISC_CLOSE` handshake cleanly.
    #[must_use]
    pub fn closed_cleanly(&self) -> bool {
        self.closed_cleanly.load(Ordering::SeqCst)
    }
}

impl Drop for MockSacdServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve_mock_connection(
    mut stream: TcpStream,
    image: &[u8],
    config: &MockSacdServerConfig,
    max_chunk: &AtomicUsize,
    total_reads: &AtomicUsize,
    closed_cleanly: &AtomicBool,
) {
    let total_sectors = (image.len() / SACD_SECTOR_SIZE) as u64;
    while let Ok(req) = ServerRequest::decode(&mut stream) {
        match req.req_type {
            RequestType::DiscOpen => {
                let resp = ServerResponse {
                    resp_type: ResponseType::DiscOpened,
                    result: if config.fail_open { -1 } else { 0 },
                    data: Vec::new(),
                };
                if stream.write_all(&resp.encode()).is_err() {
                    return;
                }
                if config.fail_open {
                    return;
                }
            }
            RequestType::DiscSize => {
                #[allow(clippy::cast_possible_wrap)]
                let resp = ServerResponse {
                    resp_type: ResponseType::DiscSize,
                    result: total_sectors as i64,
                    data: Vec::new(),
                };
                if stream.write_all(&resp.encode()).is_err() {
                    return;
                }
            }
            RequestType::DiscRead => {
                total_reads.fetch_add(1, Ordering::SeqCst);
                let lsn = req.sector_offset;
                let req_count = req.sector_count;
                max_chunk.fetch_max(req_count as usize, Ordering::SeqCst);

                let resp = if req_count == 0
                    || req_count > MAX_NETWORK_READ_SECTORS
                    || u64::from(lsn) >= total_sectors
                    || config.fail_read_at_lsn.is_some_and(|bad| lsn >= bad)
                {
                    ServerResponse {
                        resp_type: ResponseType::DiscRead,
                        result: -1,
                        data: Vec::new(),
                    }
                } else {
                    let mut deliver = u64::from(req_count).min(total_sectors - u64::from(lsn));
                    if let Some(boundary) = config.split_boundary_lsn {
                        if lsn < boundary && u64::from(lsn) + deliver > u64::from(boundary) {
                            deliver = u64::from(boundary - lsn);
                        }
                    }
                    let start = (lsn as usize) * SACD_SECTOR_SIZE;
                    let end = start + (deliver as usize) * SACD_SECTOR_SIZE;
                    #[allow(clippy::cast_possible_wrap)]
                    ServerResponse {
                        resp_type: ResponseType::DiscRead,
                        result: deliver as i64,
                        data: image[start..end].to_vec(),
                    }
                };
                if stream.write_all(&resp.encode()).is_err() {
                    return;
                }
            }
            RequestType::DiscClose => {
                let resp = ServerResponse {
                    resp_type: ResponseType::DiscClosed,
                    result: 0,
                    data: Vec::new(),
                };
                let _ = stream.write_all(&resp.encode());
                let _ = stream.flush();
                if !config.fin_delay.is_zero() {
                    thread::sleep(config.fin_delay);
                }
                closed_cleanly.store(true, Ordering::SeqCst);
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn nanopb_wire_encoding_emits_required_fields_with_trailing_zero() {
        // Regression: real MediaTek/PS3 nanopb daemons enforce PB_HTYPE_REQUIRED on
        // sector_offset (0x10) and sector_count (0x18) even for DISC_OPEN/SIZE/CLOSE.
        let open = ServerRequest {
            req_type: RequestType::DiscOpen,
            sector_offset: 0,
            sector_count: 0,
        };
        assert_eq!(
            open.encode(),
            vec![0x08, 0x01, 0x10, 0x00, 0x18, 0x00, 0x00]
        );
        assert_eq!(
            ServerRequest::decode(&mut Cursor::new(open.encode())).expect("decode DISC_OPEN"),
            open
        );

        let size = ServerRequest {
            req_type: RequestType::DiscSize,
            sector_offset: 0,
            sector_count: 0,
        };
        assert_eq!(
            size.encode(),
            vec![0x08, 0x04, 0x10, 0x00, 0x18, 0x00, 0x00]
        );

        let close = ServerRequest {
            req_type: RequestType::DiscClose,
            sector_offset: 0,
            sector_count: 0,
        };
        assert_eq!(
            close.encode(),
            vec![0x08, 0x02, 0x10, 0x00, 0x18, 0x00, 0x00]
        );

        let read = ServerRequest {
            req_type: RequestType::DiscRead,
            sector_offset: 510,
            sector_count: 1,
        };
        assert_eq!(
            read.encode(),
            vec![0x08, 0x03, 0x10, 0xFE, 0x03, 0x18, 0x01, 0x00]
        );
        assert_eq!(
            ServerRequest::decode(&mut Cursor::new(read.encode())).expect("decode DISC_READ"),
            read
        );

        // Missing required fields (3-byte or 5-byte frames) must be rejected like nanopb.
        assert!(matches!(
            ServerRequest::decode(&mut Cursor::new(&[0x08, 0x01, 0x00])),
            Err(SacdError::Protocol(_))
        ));
        assert!(matches!(
            ServerRequest::decode(&mut Cursor::new(&[0x08, 0x01, 0x10, 0x00, 0x00])),
            Err(SacdError::Protocol(_))
        ));

        // Negative int64 (-1) must encode as 10-byte two's-complement protobuf varint.
        let err_resp = ServerResponse {
            resp_type: ResponseType::DiscRead,
            result: -1,
            data: Vec::new(),
        };
        let encoded = err_resp.encode();
        assert_eq!(
            encoded,
            vec![
                0x08, 0x03, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x00
            ]
        );
        let decoded = ServerResponse::decode(&mut Cursor::new(&encoded)).expect("decode -1");
        assert_eq!(decoded, err_resp);
    }

    #[test]
    fn lan_ip_policy_allows_private_and_loopback_and_rejects_public_ips() {
        for allowed in [
            "10.0.0.1",
            "172.16.0.5",
            "172.31.255.254",
            "192.168.1.42",
            "169.254.10.20",
            "127.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:192.168.1.10",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                is_allowed_lan_ip(ip),
                "expected LAN IP {allowed} to be allowed"
            );
        }

        for denied in [
            "8.8.8.8",
            "1.1.1.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.169.1.1",
            "203.0.113.5",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            let ip: IpAddr = denied.parse().unwrap();
            assert!(
                !is_allowed_lan_ip(ip),
                "expected public IP {denied} to be refused"
            );
            let url_str = if denied.contains(':') {
                format!("sacd://[{denied}]")
            } else {
                format!("sacd://{denied}")
            };
            let url = SacdUrl::parse(&url_str).unwrap();
            let err = resolve_sacd_socket_addr(&url, false).unwrap_err();
            assert!(matches!(err, SacdError::NetworkPolicy(_)));
            // Explicit --allow-non-lan override must succeed.
            assert!(resolve_sacd_socket_addr(&url, true).is_ok());
        }
    }

    #[test]
    fn mock_tcp2002_client_clamps_128_sectors_loops_short_reads_and_waits_for_fin() {
        // Regression: MediaTek/PS3 daemons reject >128-sector reads, split across encryption
        // area boundaries, return 10-byte -1 error varints, and require post-DISC_CLOSED FIN wait.
        let total_sectors = 300usize;
        let mut image = vec![0u8; total_sectors * SACD_SECTOR_SIZE];
        for s in 0..total_sectors {
            let base = s * SACD_SECTOR_SIZE;
            image[base..base + 4].copy_from_slice(&(s as u32).to_be_bytes());
            image[base + SACD_SECTOR_SIZE - 1] = (s & 0xFF) as u8;
        }

        let server = MockSacdServer::start(
            image.clone(),
            MockSacdServerConfig {
                split_boundary_lsn: Some(150),
                fail_read_at_lsn: Some(290),
                fail_open: false,
                fin_delay: Duration::from_millis(30),
            },
        )
        .expect("start mock server");

        let mut client = SacdNetworkClient::connect(&server.url(), false).expect("connect");
        assert_eq!(client.total_sectors(), total_sectors as u64);

        // Request 260 sectors starting at LSN 10 (crosses 128-sector clamp AND boundary LSN 150).
        let mut buf = Vec::new();
        client
            .read_sectors(10, 260, &mut buf)
            .expect("read 260 sectors");
        assert_eq!(buf.len(), 260 * SACD_SECTOR_SIZE);
        assert_eq!(buf, image[10 * SACD_SECTOR_SIZE..270 * SACD_SECTOR_SIZE]);
        assert!(
            server.max_requested_chunk() <= MAX_NETWORK_READ_SECTORS as usize,
            "client violated 128-sector clamp: max={}",
            server.max_requested_chunk()
        );
        // 10..138 (128), 138..150 (short read 12 at boundary), 150..270 (120) => >= 3 reads.
        assert!(server.total_reads() >= 3);

        // Reading at fail_read_at_lsn must cleanly surface negative -1 varint protocol error.
        let mut err_buf = Vec::new();
        let err = client.read_sectors(290, 2, &mut err_buf).unwrap_err();
        assert!(matches!(err, SacdError::Protocol(_)));

        client.close().expect("clean close + FIN wait");
        assert!(server.closed_cleanly());
    }

    #[test]
    fn connect_rejects_disc_size_exceeding_u32_max() {
        // Regression: protocol DISC_READ LSNs are u32, so DISC_SIZE > u32::MAX must be rejected.
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let req1 = ServerRequest::decode(&mut stream).expect("DISC_OPEN");
            assert_eq!(req1.req_type, RequestType::DiscOpen);
            stream
                .write_all(
                    &ServerResponse {
                        resp_type: ResponseType::DiscOpened,
                        result: 0,
                        data: Vec::new(),
                    }
                    .encode(),
                )
                .expect("write open");
            let req2 = ServerRequest::decode(&mut stream).expect("DISC_SIZE");
            assert_eq!(req2.req_type, RequestType::DiscSize);
            stream
                .write_all(
                    &ServerResponse {
                        resp_type: ResponseType::DiscSize,
                        result: i64::from(u32::MAX) + 1,
                        data: Vec::new(),
                    }
                    .encode(),
                )
                .expect("write huge size");
            if let Ok(req3) = ServerRequest::decode(&mut stream) {
                if req3.req_type == RequestType::DiscClose {
                    let _ = stream.write_all(
                        &ServerResponse {
                            resp_type: ResponseType::DiscClosed,
                            result: 0,
                            data: Vec::new(),
                        }
                        .encode(),
                    );
                }
            }
        });

        let url = SacdUrl {
            host: addr.ip().to_string(),
            port: addr.port(),
        };
        let err = SacdNetworkClient::connect(&url, false).unwrap_err();
        assert!(matches!(err, SacdError::Protocol(_)));
        let _ = server.join();
    }

    #[test]
    fn close_fin_wait_is_bounded_against_flooding_and_trickling_peers() {
        // Regression: post-DISC_CLOSED FIN wait must enforce both a byte cap and
        // a total wall-clock deadline so a misbehaving peer cannot stall close/Drop.
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = thread::spawn(move || {
            for mode in ["flood", "trickle"] {
                let (mut stream, _) = listener.accept().expect("accept");
                let _ = ServerRequest::decode(&mut stream).expect("open");
                stream
                    .write_all(
                        &ServerResponse {
                            resp_type: ResponseType::DiscOpened,
                            result: 0,
                            data: Vec::new(),
                        }
                        .encode(),
                    )
                    .unwrap();
                let _ = ServerRequest::decode(&mut stream).expect("size");
                stream
                    .write_all(
                        &ServerResponse {
                            resp_type: ResponseType::DiscSize,
                            result: 600,
                            data: Vec::new(),
                        }
                        .encode(),
                    )
                    .unwrap();
                let _ = ServerRequest::decode(&mut stream).expect("close");
                stream
                    .write_all(
                        &ServerResponse {
                            resp_type: ResponseType::DiscClosed,
                            result: 0,
                            data: Vec::new(),
                        }
                        .encode(),
                    )
                    .unwrap();
                let _ = stream.flush();
                if mode == "flood" {
                    let junk = vec![0xAAu8; MAX_HANGUP_DRAIN_BYTES * 2];
                    let _ = stream.write_all(&junk);
                    thread::sleep(Duration::from_millis(200));
                } else {
                    for _ in 0..40 {
                        if stream.write_all(&[0x55]).is_err() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(60));
                    }
                }
            }
        });

        let url = SacdUrl {
            host: addr.ip().to_string(),
            port: addr.port(),
        };

        // Flooding peer: byte cap stops draining immediately well below 1 s.
        let client1 = SacdNetworkClient::connect(&url, false).expect("connect 1");
        let t1 = Instant::now();
        client1.close().expect("close flood");
        assert!(
            t1.elapsed() < Duration::from_millis(500),
            "byte cap failed to stop flood promptly: {:?}",
            t1.elapsed()
        );

        // Trickling peer: wall-clock deadline bounds wait around HANGUP_WAIT_TIMEOUT (1 s).
        let client2 = SacdNetworkClient::connect(&url, false).expect("connect 2");
        let t2 = Instant::now();
        client2.close().expect("close trickle");
        assert!(
            t2.elapsed() < Duration::from_millis(1600),
            "wall-clock deadline failed to bound trickling peer: {:?}",
            t2.elapsed()
        );

        let _ = server.join();
    }
}
