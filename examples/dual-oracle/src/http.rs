//! Strictly read-only, loopback-only HTTP/1.1 client for consuming a local DHC
//! oracle HTTP service.
//!
//! Consumed endpoints (read-only `GET` only):
//! - `GET /v1/key` -> raw `hdk::signing::Key`
//! - `GET /v1/events/{lowercase64hex}/announcement` -> raw `hdk::oracle::Announcement`
//! - `GET /v1/events/{lowercase64hex}/receipt` -> raw `hdk::contract::events::Receipt`
//!
//! Safety invariants:
//! - Never reads `DHC_ADMIN_TOKEN` or any credential environment variable.
//! - Never sends `POST` requests or `Authorization` headers.
//! - Rejects non-`http://` schemes, non-loopback hostnames/IPs, URL credentials,
//!   query strings, fragments, and non-loopback DNS resolutions.
//! - Ignores HTTP proxy environment variables by connecting directly to the
//!   verified loopback `SocketAddr`.

use crate::EventId;
use hdk::contract::events::Receipt;
use hdk::oracle::Announcement as DhcAnnouncement;
use hdk::signing::Key as DhcKey;
use serde::de::DeserializeOwned;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Errors returned by [`LoopbackDhcClient`].
#[derive(Debug)]
pub enum HttpError {
    /// Rejected base URL (non-http, non-loopback, malformed, or credentials present).
    InvalidBaseUrl(String),
    /// Network or I/O failure while talking to the local loopback server.
    Transport(String),
    /// Malformed or oversized HTTP response.
    InvalidResponse(String),
    /// Non-200 HTTP status returned by the local server.
    Status { status: u16, body: String },
    /// Response body could not be deserialized as the expected HDK JSON type.
    Json(String),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBaseUrl(msg) => write!(f, "invalid loopback base URL: {msg}"),
            Self::Transport(msg) => write!(f, "loopback HTTP transport error: {msg}"),
            Self::InvalidResponse(msg) => write!(f, "invalid HTTP response: {msg}"),
            Self::Status { status, body } => {
                write!(f, "local DHC service returned HTTP {status}: {body}")
            }
            Self::Json(msg) => write!(f, "failed to decode HDK JSON response: {msg}"),
        }
    }
}

impl std::error::Error for HttpError {}

/// Strictly read-only HTTP/1.1 client restricted to local loopback addresses.
#[derive(Clone, Debug)]
pub struct LoopbackDhcClient {
    host_header: String,
    addrs: Vec<SocketAddr>,
    timeout: Duration,
}

impl LoopbackDhcClient {
    /// Validate `base_url` as a plain `http://` loopback endpoint (`127.0.0.1`,
    /// `localhost`, or `[::1]`) and resolve it strictly to loopback addresses.
    pub fn new(base_url: &str) -> Result<Self, HttpError> {
        let trimmed = base_url.trim();
        let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
            HttpError::InvalidBaseUrl("only plain http:// loopback URLs are permitted".into())
        })?;
        if rest.is_empty()
            || rest
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(HttpError::InvalidBaseUrl(
                "URL authority must not be empty or contain whitespace".into(),
            ));
        }
        if rest.contains('@') || rest.contains('?') || rest.contains('#') {
            return Err(HttpError::InvalidBaseUrl(
                "URL must not contain credentials, query strings, or fragments".into(),
            ));
        }

        let authority = match rest.find('/') {
            Some(idx) => {
                let tail = &rest[idx..];
                if tail != "/" {
                    return Err(HttpError::InvalidBaseUrl(
                        "base URL must not include a non-root path".into(),
                    ));
                }
                &rest[..idx]
            }
            None => rest,
        };

        let (host, port, host_header) = parse_loopback_authority(authority)?;
        let addrs: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| HttpError::InvalidBaseUrl(format!("cannot resolve {host}:{port}: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(HttpError::InvalidBaseUrl(format!(
                "no socket addresses resolved for {host}:{port}"
            )));
        }
        if !addrs.iter().all(|addr| addr.ip().is_loopback()) {
            return Err(HttpError::InvalidBaseUrl(format!(
                "resolved address for {host} is not loopback"
            )));
        }

        Ok(Self {
            host_header,
            addrs,
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Override the per-request connect/read/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// `GET /v1/key` -> raw `hdk::signing::Key`.
    pub fn get_key(&self) -> Result<DhcKey, HttpError> {
        self.get_json("/v1/key")
    }

    /// `GET /v1/events/{lowercase64hex}/announcement` -> raw `hdk::oracle::Announcement`.
    pub fn get_announcement(&self, event_id: EventId) -> Result<DhcAnnouncement, HttpError> {
        self.get_json(&format!("/v1/events/{}/announcement", event_id.to_hex()))
    }

    /// `GET /v1/events/{lowercase64hex}/receipt` -> raw `hdk::contract::events::Receipt`.
    pub fn get_receipt(&self, event_id: EventId) -> Result<Receipt, HttpError> {
        self.get_json(&format!("/v1/events/{}/receipt", event_id.to_hex()))
    }

    fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, HttpError> {
        let (status, body) = self.get_raw(path)?;
        if status != 200 {
            let text = String::from_utf8_lossy(&body).trim().to_owned();
            return Err(HttpError::Status { status, body: text });
        }
        serde_json::from_slice(&body).map_err(|e| HttpError::Json(e.to_string()))
    }

    fn get_raw(&self, path: &str) -> Result<(u16, Vec<u8>), HttpError> {
        let mut last_err = None;
        let mut stream = None;
        for addr in &self.addrs {
            if !addr.ip().is_loopback() {
                return Err(HttpError::InvalidBaseUrl(format!(
                    "refusing to connect to non-loopback address {addr}"
                )));
            }
            match TcpStream::connect_timeout(addr, self.timeout) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = stream.ok_or_else(|| {
            HttpError::Transport(format!(
                "connect failed: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no loopback addresses".into())
            ))
        })?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| HttpError::Transport(e.to_string()))?;

        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            self.host_header
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        stream
            .flush()
            .map_err(|e| HttpError::Transport(e.to_string()))?;

        let mut reader = BufReader::new(stream);
        read_http_response(&mut reader)
    }
}

fn parse_loopback_authority(authority: &str) -> Result<(String, u16, String), HttpError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or_else(|| {
            HttpError::InvalidBaseUrl("unclosed IPv6 bracket in authority".into())
        })?;
        let host = &rest[..close];
        if host != "::1" {
            return Err(HttpError::InvalidBaseUrl(format!(
                "IPv6 host [{host}] is not loopback [::1]"
            )));
        }
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            80
        } else {
            let port_str = after.strip_prefix(':').ok_or_else(|| {
                HttpError::InvalidBaseUrl("unexpected characters after IPv6 host".into())
            })?;
            parse_port(port_str)?
        };
        let header = if after.is_empty() {
            "[::1]".to_owned()
        } else {
            format!("[::1]:{port}")
        };
        return Ok(("::1".to_owned(), port, header));
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, parse_port(p)?),
        None => (authority, 80),
    };
    let lower = host.to_ascii_lowercase();
    if lower != "127.0.0.1" && lower != "localhost" {
        return Err(HttpError::InvalidBaseUrl(format!(
            "host {host:?} is not a permitted loopback host (use 127.0.0.1, localhost, or [::1])"
        )));
    }
    let header = if authority.contains(':') {
        format!("{lower}:{port}")
    } else {
        lower.clone()
    };
    Ok((lower, port, header))
}

fn parse_port(raw: &str) -> Result<u16, HttpError> {
    let port: u16 = raw
        .parse()
        .map_err(|_| HttpError::InvalidBaseUrl(format!("invalid port {raw:?}")))?;
    if port == 0 {
        return Err(HttpError::InvalidBaseUrl("port must be non-zero".into()));
    }
    Ok(port)
}

fn read_http_response<R: Read>(reader: &mut BufReader<R>) -> Result<(u16, Vec<u8>), HttpError> {
    let mut header_bytes = 0usize;
    let status_line = read_crlf_line(reader, &mut header_bytes)?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| HttpError::InvalidResponse("missing HTTP version".into()))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpError::InvalidResponse(format!(
            "unsupported HTTP version {version:?}"
        )));
    }
    let status_str = parts
        .next()
        .ok_or_else(|| HttpError::InvalidResponse("missing HTTP status code".into()))?;
    let status: u16 = status_str
        .parse()
        .map_err(|_| HttpError::InvalidResponse(format!("invalid status code {status_str:?}")))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    loop {
        let line = read_crlf_line(reader, &mut header_bytes)?;
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpError::InvalidResponse(format!(
                "malformed header line {line:?}"
            )));
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            let parsed: usize = value.parse().map_err(|_| {
                HttpError::InvalidResponse(format!("invalid Content-Length {value:?}"))
            })?;
            if parsed > MAX_RESPONSE_BYTES {
                return Err(HttpError::InvalidResponse(format!(
                    "response Content-Length {parsed} exceeds {MAX_RESPONSE_BYTES} byte limit"
                )));
            }
            content_length = Some(parsed);
        } else if name == "transfer-encoding"
            && value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        }
    }

    let body = if chunked {
        read_chunked_body(reader)?
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| HttpError::InvalidResponse(format!("truncated response body: {e}")))?;
        buf
    } else {
        let mut buf = Vec::new();
        let mut limited = reader.take((MAX_RESPONSE_BYTES + 1) as u64);
        limited
            .read_to_end(&mut buf)
            .map_err(|e| HttpError::Transport(format!("failed reading response body: {e}")))?;
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(HttpError::InvalidResponse(format!(
                "response body exceeded {MAX_RESPONSE_BYTES} byte limit"
            )));
        }
        buf
    };

    Ok((status, body))
}

fn read_crlf_line<R: Read>(
    reader: &mut BufReader<R>,
    budget: &mut usize,
) -> Result<String, HttpError> {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| HttpError::Transport(format!("failed reading HTTP line: {e}")))?;
    if n == 0 {
        return Err(HttpError::InvalidResponse(
            "unexpected EOF while reading HTTP header".into(),
        ));
    }
    *budget = budget.saturating_add(n);
    if *budget > MAX_HEADER_BYTES {
        return Err(HttpError::InvalidResponse(
            "HTTP header section exceeded size limit".into(),
        ));
    }
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    Ok(line)
}

fn read_chunked_body<R: Read>(reader: &mut BufReader<R>) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    let mut meta_budget = 0usize;
    loop {
        let size_line = read_crlf_line(reader, &mut meta_budget)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpError::InvalidResponse(format!("invalid chunk size {size_hex:?}")))?;
        if chunk_len == 0 {
            // Drain optional trailer headers until empty line.
            loop {
                let trailer = read_crlf_line(reader, &mut meta_budget)?;
                if trailer.is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_RESPONSE_BYTES {
            return Err(HttpError::InvalidResponse(format!(
                "chunked response exceeded {MAX_RESPONSE_BYTES} byte limit"
            )));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|e| HttpError::InvalidResponse(format!("truncated chunk: {e}")))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| HttpError::InvalidResponse(format!("missing chunk CRLF: {e}")))?;
        if crlf != *b"\r\n" {
            return Err(HttpError::InvalidResponse(
                "invalid chunk terminator (expected CRLF)".into(),
            ));
        }
    }
    Ok(out)
}
