//! Unix domain socket transport: newline-delimited JSON-RPC, socket file mode 0600.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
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

fn uid() -> libc::uid_t {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    unsafe { libc::geteuid() }
}

fn private_dir(dir: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !dir.is_absolute() || !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
        return Err(
            "socket directory must be absolute, private and owned by the current user".into(),
        );
    }
    Ok(())
}

fn check_peer(stream: &UnixStream) -> Result<(), String> {
    check_peer_uid(peer_uid(stream)?)
}

fn check_peer_uid(peer: libc::uid_t) -> Result<(), String> {
    if peer == uid() {
        Ok(())
    } else {
        Err("Unix peer has a different user ID".into())
    }
}

fn peer_uid(stream: &UnixStream) -> Result<libc::uid_t, String> {
    use std::os::fd::AsRawFd;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
        // SAFETY: the stream owns a live descriptor and len describes the writable credential buffer.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len,
            )
        };
        if rc == 0 && len as usize == std::mem::size_of_val(&cred) {
            return Ok(cred.uid);
        }
    }
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let (mut user, mut group) = (0, 0);
        // SAFETY: both output pointers are valid for the duration of the call.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut user, &mut group) };
        if rc == 0 {
            return Ok(user);
        }
    }
    Err("cannot verify same-user Unix peer".into())
}

/// Binds a Unix socket at `path` with mode 0600.
///
/// A stale socket left by a previous run is removed; any other existing file is refused.
pub fn bind_socket(path: &Path) -> Result<UnixListener, String> {
    let parent = path.parent().ok_or("missing socket directory")?;
    if !parent.is_absolute() {
        return Err("use an absolute socket path".into());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .map_err(|e| e.to_string())?;
    private_dir(parent)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.uid() != uid() || !meta.file_type().is_socket() {
            return Err(format!(
                "refusing to replace {}: exists and is not a socket",
                path.display()
            ));
        }
        if !matches!(UnixStream::connect(path), Err(e) if e.kind()==std::io::ErrorKind::ConnectionRefused)
        {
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
                if check_peer(&stream).is_err() {
                    continue;
                }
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

/// Only discover sockets in a trusted per-user runtime directory.
pub fn default_socket_path() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    private_dir(&dir).ok()?;
    Some(dir.join("vanta-guard/guard.sock"))
}

/// Sends one JSON-RPC request over a Unix socket and reads one response line.
pub fn call_socket(path: &Path, request: &serde_json::Value) -> Result<serde_json::Value, String> {
    private_dir(path.parent().ok_or("missing socket directory")?)?;
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_socket() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
        return Err("untrusted socket".into());
    }
    let mut stream = UnixStream::connect(path)
        .map_err(|e| format!("cannot connect to {}: {e}", path.display()))?;
    check_peer(&stream)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verify_socket_peer_before_exchanging_data() {
        check_peer_uid(uid()).unwrap();
        assert!(check_peer_uid(uid().wrapping_add(1)).is_err());
    }

    #[test]
    fn reject_shared_and_symlinked_socket_directories() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(bind_socket(&dir.path().join("guard.sock")).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(bind_socket(&link.join("guard.sock")).is_err());
        assert!(call_socket(&link.join("guard.sock"), &json!({})).is_err());
    }
}
