//! Unix domain socket transport: newline-delimited JSON-RPC, socket file mode 0600.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::json;

use crate::engine::GuardEngine;
use crate::rpc::{DoctorInfo, handle_rpc};

/// Maximum length of one JSON-RPC line.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Binds a Unix socket at `path` with mode 0600.
///
/// A stale socket left by a previous run is removed; any other existing file is refused.
pub fn bind_socket(path: &Path) -> Result<UnixListener, String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create socket dir: {e}"))?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(format!(
                "refusing to replace {}: exists and is not a socket",
                path.display()
            ));
        }
        if UnixStream::connect(path).is_ok() {
            return Err(format!(
                "socket {} is already in use by a running daemon",
                path.display()
            ));
        }
        std::fs::remove_file(path).map_err(|e| format!("cannot remove stale socket: {e}"))?;
    }
    let listener =
        UnixListener::bind(path).map_err(|e| format!("cannot bind {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot set socket permissions: {e}"))?;
    Ok(listener)
}

fn handle_conn(engine: &GuardEngine, doctor: &DoctorInfo, stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(900)));
    let Ok(write_half) = stream.try_clone() else {
        return;
    };
    let mut writer = write_half;
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = Vec::new();
        let mut limited = (&mut reader).take((MAX_LINE_BYTES + 1) as u64);
        match limited.read_until(b'\n', &mut line) {
            Ok(0) => return,
            Ok(_) => {}
            Err(_) => return,
        }
        if line.len() > MAX_LINE_BYTES {
            let err = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"request too large"}});
            let _ = writeln!(writer, "{err}");
            return;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let resp = handle_rpc(engine, doctor, &line);
        if writeln!(writer, "{resp}")
            .and_then(|_| writer.flush())
            .is_err()
        {
            return;
        }
    }
}

/// Serves newline-delimited JSON-RPC on `listener` until `shutdown` is set.
pub fn serve_socket(
    listener: UnixListener,
    engine: Arc<GuardEngine>,
    doctor: DoctorInfo,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let engine = Arc::clone(&engine);
                let doctor = doctor.clone();
                std::thread::spawn(move || handle_conn(&engine, &doctor, stream));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    Ok(())
}

/// Removes the socket file on shutdown.
pub fn cleanup_socket(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_socket()
    {
        let _ = std::fs::remove_file(path);
    }
}

/// Default socket path: `$XDG_RUNTIME_DIR/vanta-guard/guard.sock`, else the temp dir.
pub fn default_socket_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir).join("vanta-guard").join("guard.sock");
    }
    std::env::temp_dir().join("vanta-guard").join("guard.sock")
}

/// Sends one JSON-RPC request over a Unix socket and reads one response line.
pub fn call_socket(path: &Path, request: &serde_json::Value) -> Result<serde_json::Value, String> {
    let mut stream = UnixStream::connect(path)
        .map_err(|e| format!("cannot connect to {}: {e}", path.display()))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(900)))
        .map_err(|e| e.to_string())?;
    writeln!(stream, "{request}").map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid response: {e}"))
}
