//! Minimal loopback HTTP/1.1 transport.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::engine::GuardEngine;
use crate::protocol::PROTOCOL;
use crate::rpc::{DoctorInfo, handle_rpc};

/// Default loopback bind address.
pub const DEFAULT_BIND: &str = "127.0.0.1:18791";
/// Maximum request header size.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum request body size.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum BindError {
    #[error("invalid bind address '{0}': {1}")]
    Invalid(String, String),
    #[error("refusing to bind non-loopback address '{0}'; vanta-guard only listens on loopback")]
    NotLoopback(String),
}

/// Resolves `bind` and fails unless every resolved address is loopback.
pub fn resolve_loopback(bind: &str) -> Result<SocketAddr, BindError> {
    let addrs: Vec<SocketAddr> = bind
        .to_socket_addrs()
        .map_err(|e| BindError::Invalid(bind.to_string(), e.to_string()))?
        .collect();
    if addrs.is_empty() {
        return Err(BindError::Invalid(bind.to_string(), "no addresses".into()));
    }
    if let Some(bad) = addrs.iter().find(|a| !a.ip().is_loopback()) {
        return Err(BindError::NotLoopback(bad.to_string()));
    }
    Ok(addrs[0])
}

/// Constant-time comparison of two secrets, comparing SHA-256 digests so length is not leaked.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = 0u8;
    for i in 0..da.len() {
        diff |= da[i] ^ db[i];
    }
    diff == 0
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

enum ParseError {
    Eof,
    Bad(()),
    TooLarge,
    Io,
}

const MAX_CONNECTIONS: usize = 64;

// Only the accept loop acquires slots. Workers release them on drop.
fn acquire_slot(slots: &Arc<()>) -> Option<Arc<()>> {
    (Arc::strong_count(slots) <= MAX_CONNECTIONS).then(|| slots.clone())
}

struct RequestReader<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

fn remaining_time(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

impl Read for RequestReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = remaining_time(self.deadline)?;
        self.stream.set_read_timeout(Some(remaining))?;
        let n = self.stream.read(buf)?;
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(n)
    }
}

pub fn valid_token(token: &str) -> bool {
    token.len() >= 16 && token.bytes().all(|b| b.is_ascii_graphic())
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, ParseError> {
    parse_request(RequestReader {
        stream,
        deadline: Instant::now() + Duration::from_secs(30),
    })
}

fn parse_request(input: impl Read) -> Result<HttpRequest, ParseError> {
    let mut reader = BufReader::new(input).take((MAX_HEADER_BYTES + 1) as u64);
    let mut total = 0usize;
    let mut line = String::new();
    let n = reader.read_line(&mut line).map_err(|_| ParseError::Io)?;
    if n == 0 {
        return Err(ParseError::Eof);
    }
    total += n;
    if total > MAX_HEADER_BYTES {
        return Err(ParseError::TooLarge);
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or(ParseError::Bad(()))?.to_string();
    let target = parts.next().ok_or(ParseError::Bad(()))?;
    let version = parts.next().ok_or(ParseError::Bad(()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ParseError::Bad(()));
    }
    let path = target.split('?').next().unwrap_or(target).to_string();
    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        let n = reader.read_line(&mut h).map_err(|_| ParseError::Io)?;
        if n == 0 {
            return Err(ParseError::Bad(()));
        }
        total += n;
        if total > MAX_HEADER_BYTES {
            return Err(ParseError::TooLarge);
        }
        let t = h.trim_end_matches(['\r', '\n']);
        if t.is_empty() {
            break;
        }
        let (k, v) = t.split_once(':').ok_or(ParseError::Bad(()))?;
        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
    }
    if headers.contains_key("transfer-encoding") {
        return Err(ParseError::Bad(()));
    }
    let len = match headers.get("content-length") {
        Some(v) => v.parse::<usize>().map_err(|_| ParseError::Bad(()))?,
        None => 0,
    };
    if len > MAX_BODY_BYTES {
        return Err(ParseError::TooLarge);
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        reader
            .into_inner()
            .read_exact(&mut body)
            .map_err(|_| ParseError::Io)?;
    }
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &serde_json::Value,
    extra_headers: &str,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n{extra_headers}Connection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}

/// Server configuration shared by connection handlers.
#[derive(Clone)]
pub struct HttpServer {
    pub engine: Arc<GuardEngine>,
    pub token: Arc<String>,
    pub doctor: DoctorInfo,
}

impl HttpServer {
    fn authorized(&self, req: &HttpRequest) -> bool {
        if !valid_token(&self.token) {
            return false;
        }
        let Some(value) = req.headers.get("authorization") else {
            return false;
        };
        let Some(presented) = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
        else {
            return false;
        };
        constant_time_eq(presented.trim().as_bytes(), self.token.as_bytes())
    }

    fn handle(&self, stream: &mut TcpStream) -> io::Result<()> {
        // Only serve peers on loopback, even if the listener were somehow misconfigured.
        if let Ok(peer) = stream.peer_addr()
            && !peer.ip().is_loopback()
        {
            return write_response(
                stream,
                403,
                "Forbidden",
                &json!({"error": "loopback clients only"}),
                "",
            );
        }
        let req = match read_request(stream) {
            Ok(r) => r,
            Err(ParseError::Eof) | Err(ParseError::Io) => return Ok(()),
            Err(ParseError::TooLarge) => {
                return write_response(
                    stream,
                    413,
                    "Payload Too Large",
                    &json!({"error": "request too large"}),
                    "",
                );
            }
            Err(ParseError::Bad(_)) => {
                return write_response(
                    stream,
                    400,
                    "Bad Request",
                    &json!({"error": "bad request"}),
                    "",
                );
            }
        };
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/healthz") => {
                let halted = self.engine.is_halted();
                let entries = self.engine.audit().count().unwrap_or(-1);
                let status = self.engine.status().ok();
                let pending = status.as_ref().map(|s| s.pending_prompts).unwrap_or(0);
                let grants = status.as_ref().map(|s| s.session_grants_count).unwrap_or(0);
                write_response(
                    stream,
                    200,
                    "OK",
                    &json!({
                        "status": if halted { "halted" } else { "ok" },
                        "protocol": PROTOCOL,
                        "version": env!("CARGO_PKG_VERSION"),
                        "halted": halted,
                        "audit_entries": entries,
                        "pending_prompts": pending,
                        "session_grants_count": grants,
                        "indicator": crate::engine::indicator_for(halted, pending),
                    }),
                    "",
                )
            }
            ("POST", "/rpc") => {
                if !self.authorized(&req) {
                    return write_response(
                        stream,
                        401,
                        "Unauthorized",
                        &json!({"error": "missing or invalid bearer token"}),
                        "WWW-Authenticate: Bearer\r\n",
                    );
                }
                let resp = handle_rpc(&self.engine, &self.doctor, &req.body);
                write_response(stream, 200, "OK", &resp, "")
            }
            (_, "/healthz") | (_, "/rpc") => write_response(
                stream,
                405,
                "Method Not Allowed",
                &json!({"error": "method not allowed"}),
                "",
            ),
            _ => write_response(stream, 404, "Not Found", &json!({"error": "not found"}), ""),
        }
    }

    /// Serves until `shutdown` is set. `listener` must already be bound to loopback.
    pub fn serve(self, listener: TcpListener, shutdown: Arc<AtomicBool>) -> io::Result<()> {
        listener.set_nonblocking(true)?;
        let slots = Arc::new(());
        while !shutdown.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let Some(slot) = acquire_slot(&slots) else {
                        continue;
                    };
                    stream.set_nonblocking(false)?;
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                    let server = self.clone();
                    let _ = std::thread::Builder::new().spawn(move || {
                        let _slot = slot;
                        let _ = server.handle(&mut stream);
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        Ok(())
    }
}

/// Binds a loopback listener, rejecting non-loopback addresses.
pub fn bind_loopback(bind: &str) -> Result<TcpListener, String> {
    let addr = resolve_loopback(bind).map_err(|e| e.to_string())?;
    TcpListener::bind(addr).map_err(|e| format!("cannot bind {addr}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_addresses_are_accepted() {
        assert!(
            resolve_loopback("127.0.0.1:18791")
                .unwrap()
                .ip()
                .is_loopback()
        );
        assert!(resolve_loopback("127.0.0.2:0").unwrap().ip().is_loopback());
        assert!(resolve_loopback("localhost:0").is_ok());
        assert!(resolve_loopback("[::1]:0").is_ok());
    }

    #[test]
    fn non_loopback_addresses_are_rejected() {
        for bad in [
            "0.0.0.0:18791",
            "[::]:18791",
            "192.0.2.10:18791",
            "10.0.0.1:80",
        ] {
            assert!(
                matches!(resolve_loopback(bad), Err(BindError::NotLoopback(_))),
                "{bad}"
            );
        }
        assert!(resolve_loopback("not an address").is_err());
    }

    #[test]
    fn oversized_unterminated_lines_are_bounded() {
        for prefix in ["", "GET / HTTP/1.1\r\nX: "] {
            let input = prefix.as_bytes().chain(io::repeat(b'a').take(1024 * 1024));
            assert!(matches!(parse_request(input), Err(ParseError::TooLarge)));
        }
    }

    #[test]
    fn expired_request_budget_cannot_be_renewed() {
        let deadline = Instant::now() - Duration::from_millis(1);
        assert_eq!(
            remaining_time(deadline).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn worker_capacity_returns_on_drop() {
        let slots = Arc::new(());
        let mut held: Vec<_> = (0..MAX_CONNECTIONS)
            .map(|_| acquire_slot(&slots).unwrap())
            .collect();
        assert!(acquire_slot(&slots).is_none());
        held.pop();
        assert!(acquire_slot(&slots).is_some());
    }

    #[test]
    fn token_format() {
        assert!(valid_token("0123456789abcdef"));
        for suffix in [" ", "\r\n", "é"] {
            assert!(!valid_token(&format!("0123456789abcdef{suffix}")));
        }
    }

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
        assert!(!constant_time_eq(b"", b"x"));
    }
}
