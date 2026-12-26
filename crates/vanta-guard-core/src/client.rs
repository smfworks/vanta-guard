//! Minimal HTTP client for the loopback daemon.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::http::resolve_loopback;

/// Sends an HTTP request to a loopback daemon and returns `(status, body)`.
pub fn http_request(
    bind: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&serde_json::Value>,
) -> Result<(u16, String), String> {
    if token.is_some_and(|t| !crate::http::valid_token(t)) {
        return Err("invalid bearer token".into());
    }
    let addr = resolve_loopback(bind).map_err(|e| e.to_string())?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("cannot connect to {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(900)))
        .map_err(|e| e.to_string())?;
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "malformed HTTP status".to_string())?;
    Ok((status, body.to_string()))
}

/// Calls one JSON-RPC method over loopback HTTP.
pub fn call_http(
    bind: &str,
    token: &str,
    request: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let (status, body) = http_request(bind, "POST", "/rpc", Some(token), Some(request))?;
    if status != 200 {
        return Err(format!("daemon returned HTTP {status}: {}", body.trim()));
    }
    serde_json::from_str(body.trim()).map_err(|e| format!("invalid response: {e}"))
}

/// Checks that `bind` can be resolved for client use.
pub fn check_bind(bind: &str) -> Result<(), String> {
    let addr = resolve_loopback(bind).map_err(|e| e.to_string())?;
    addr.to_socket_addrs()
        .map(|_| ())
        .map_err(|e| e.to_string())
}
