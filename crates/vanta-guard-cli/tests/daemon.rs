//! End-to-end tests that start the real `vanta-guard` daemon binary.

#[cfg(unix)]
use std::io::{BufRead, BufReader};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use vanta_guard_core::client::{call_http, http_request};

const TOKEN: &str = "test-token-0123456789abcdef";

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[derive(Debug)]
struct Daemon {
    child: Child,
    bind: String,
    _dir: tempfile::TempDir,
    db: std::path::PathBuf,
    #[cfg(unix)]
    socket: std::path::PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn(
    extra: &[&str],
    token: Option<&str>,
    stdin: Stdio,
) -> (Child, tempfile::TempDir, std::path::PathBuf, String) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.db");
    let bind = format!("127.0.0.1:{}", free_port());
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vanta-guard"));
    cmd.arg("serve")
        .arg("--bind")
        .arg(&bind)
        .arg("--audit-db")
        .arg(&db)
        .args(extra)
        .env_remove("VANTA_GUARD_TOKEN")
        .stdin(stdin)
        .env("VANTA_GUARD_PROMPT_INPUT", "stdin")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(t) = token {
        cmd.env("VANTA_GUARD_TOKEN", t);
    }
    #[cfg(unix)]
    cmd.arg("--socket").arg(dir.path().join("guard.sock"));
    (cmd.spawn().unwrap(), dir, db, bind)
}

fn wait_ready(child: &mut Child, bind: &str) -> Result<(), String> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = e.read_to_string(&mut err);
            }
            return Err(format!("daemon exited with {status}: {err}"));
        }
        if http_request(bind, "GET", "/healthz", None, None).is_ok_and(|(s, _)| s == 200) {
            return Ok(());
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            return Err("daemon did not start".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn start(extra: &[&str], token: Option<&str>) -> Result<Daemon, String> {
    let (mut child, dir, db, bind) = spawn(extra, token, Stdio::null());
    wait_ready(&mut child, &bind)?;
    #[cfg(unix)]
    let socket = dir.path().join("guard.sock");
    Ok(Daemon {
        child,
        bind,
        _dir: dir,
        db,
        #[cfg(unix)]
        socket,
    })
}

fn rpc(d: &Daemon, method: &str, params: Value) -> Value {
    let req = json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params});
    let resp = call_http(&d.bind, TOKEN, &req).unwrap();
    assert_eq!(resp["id"], 7);
    resp
}

fn uuid_v4() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    format!(
        "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
        (t >> 32) as u32,
        (t >> 16) as u16,
        (t & 0xfff) as u16,
        (n & 0xfff) as u16,
        (t ^ n.rotate_left(17)) & 0xffff_ffff_ffff
    )
}

fn approval(task: &str) -> Value {
    json!({
        "request_id": uuid_v4(),
        "task_id": task,
        "addon": "vanta-desk",
        "tool": "shell.exec",
        "risk": "high",
        "summary": "Delete temporary files",
        "arguments": {"count": 2}
    })
}

#[test]
fn healthz_is_public_and_rpc_requires_bearer_token() {
    let d = start(&[], Some(TOKEN)).unwrap();
    let (status, body) = http_request(&d.bind, "GET", "/healthz", None, None).unwrap();
    assert_eq!(status, 200);
    let health: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["protocol"], "vanta.guard/v1");
    assert_eq!(health["halted"], false);
    assert!(health.get("audit_entries").is_some());
    assert!(!body.contains(TOKEN));

    let req = json!({"jsonrpc": "2.0", "id": 1, "method": "guard.status"});
    let (s, _) = http_request(&d.bind, "POST", "/rpc", None, Some(&req)).unwrap();
    assert_eq!(s, 401);
    let (s, _) = http_request(
        &d.bind,
        "POST",
        "/rpc",
        Some("wrong-token-wrong-token"),
        Some(&req),
    )
    .unwrap();
    assert_eq!(s, 401);
    let (s, body) = http_request(&d.bind, "POST", "/rpc", Some(TOKEN), Some(&req)).unwrap();
    assert_eq!(s, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["result"]["prompt_backend"], "auto-deny");
    assert!(!body.contains(TOKEN));

    let (s, _) = http_request(&d.bind, "GET", "/nope", None, None).unwrap();
    assert_eq!(s, 404);
}

#[test]
fn rpc_methods_round_trip_over_http() {
    let d = start(&[], Some(TOKEN)).unwrap();
    let r = rpc(&d, "guard.approve", approval("task-a"));
    assert_eq!(r["result"]["decision"], "DENY");
    assert_eq!(r["result"]["via"], "fail_closed");
    assert_eq!(r["result"]["protocol"], "vanta.guard/v1");

    let r = rpc(&d, "guard.halt", json!({"reason": "test halt"}));
    assert_eq!(r["result"]["halted"], true);
    let (_, body) = http_request(&d.bind, "GET", "/healthz", None, None).unwrap();
    assert!(body.contains("\"halted\":true"));

    let r = rpc(&d, "guard.approve", approval("task-a"));
    assert_eq!(r["result"]["decision"], "ABORT_TASK");
    assert_eq!(r["result"]["via"], "halted");

    let r = rpc(&d, "guard.resume", json!({}));
    assert_eq!(r["result"]["halted"], false);

    let r = rpc(&d, "guard.audit.verify", json!({}));
    assert_eq!(r["result"]["valid"], true);

    let r = rpc(
        &d,
        "guard.audit.query",
        json!({"since": "1h", "addon": "vanta-desk", "task_id": "task-a"}),
    );
    let rows = r["result"].as_array().unwrap();
    assert!(rows.len() >= 4, "{r}");

    let r = rpc(&d, "guard.session.clear", json!({}));
    assert_eq!(r["result"]["removed"], 0);

    let r = rpc(&d, "guard.doctor", json!({}));
    assert_eq!(r["result"]["token_configured"], true);

    let r = rpc(&d, "guard.nope", json!({}));
    assert_eq!(r["error"]["code"], -32601);
}

#[test]
fn serve_refuses_non_loopback_bind_and_missing_token() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vanta-guard"))
        .args(["serve", "--bind", "0.0.0.0:0", "--audit-db"])
        .arg(dir.path().join("a.db"))
        .env("VANTA_GUARD_TOKEN", TOKEN)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("non-loopback"), "{err}");

    let err = start(&[], None).unwrap_err();
    assert!(err.contains("VANTA_GUARD_TOKEN"), "{err}");
}

fn cli(d: &Daemon, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_vanta-guard"))
        .args(args)
        .args(["--bind", &d.bind])
        .env("VANTA_GUARD_TOKEN", TOKEN)
        .output()
        .unwrap()
}

#[test]
fn cli_status_halt_resume_log_and_verify() {
    let d = start(&[], Some(TOKEN)).unwrap();
    rpc(&d, "guard.approve", approval("task-cli"));
    let bin = env!("CARGO_BIN_EXE_vanta-guard");

    let out = cli(&d, &["status"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["halted"], false);

    let out = cli(&d, &["halt", "--reason", "cli"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["halted"], true);

    let out = cli(&d, &["resume"]);
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["halted"], false);

    let out = Command::new(bin)
        .args([
            "log",
            "--since",
            "1h",
            "--addon",
            "vanta-desk",
            "--json",
            "--audit-db",
        ])
        .arg(&d.db)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("approval_request"));

    let out = Command::new(bin)
        .args(["audit", "verify", "--audit-db"])
        .arg(&d.db)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("audit chain valid"));

    let out = Command::new(bin)
        .args(["doctor", "--json", "--bind", &d.bind, "--audit-db"])
        .arg(&d.db)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["daemon_running"], true);
    assert_eq!(v["bind_loopback"], true);
}

#[cfg(unix)]
#[test]
fn unix_socket_is_private_and_speaks_ndjson_rpc() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    let d = start(&[], Some(TOKEN)).unwrap();
    let mode = std::fs::metadata(&d.socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let mut stream = UnixStream::connect(&d.socket).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    for method in ["guard.status", "guard.audit.verify"] {
        writeln!(
            stream,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":method})
        )
        .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert!(v.get("result").is_some(), "{line}");
    }

    // CLI over an explicit socket needs no token.
    let out = Command::new(env!("CARGO_BIN_EXE_vanta-guard"))
        .args(["halt", "--socket"])
        .arg(&d.socket)
        .env_remove("VANTA_GUARD_TOKEN")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["halted"], true);
}

#[test]
fn terminal_prompt_backend_answers_allow_and_deny_over_stdin() {
    let (mut child, _dir, db, bind) = spawn(
        &["--prompt", "tui", "--timeout-secs", "20"],
        Some(TOKEN),
        Stdio::piped(),
    );
    wait_ready(&mut child, &bind).unwrap();
    let mut stdin = child.stdin.take().unwrap();

    let call = |params: Value| {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "guard.approve", "params": params});
        let b = bind.clone();
        std::thread::spawn(move || call_http(&b, TOKEN, &req).unwrap())
    };

    let h = call(approval("task-tui"));
    std::thread::sleep(Duration::from_millis(400));
    stdin.write_all(b"o\n").unwrap();
    stdin.flush().unwrap();
    let r = h.join().unwrap();
    assert_eq!(r["result"]["decision"], "ALLOW_ONCE", "{r}");
    assert_eq!(r["result"]["via"], "prompt");

    let h = call(approval("task-tui"));
    std::thread::sleep(Duration::from_millis(400));
    stdin.write_all(b"d\n").unwrap();
    stdin.flush().unwrap();
    let r = h.join().unwrap();
    assert_eq!(r["result"]["decision"], "DENY", "{r}");
    assert_eq!(r["result"]["via"], "prompt");

    let _ = child.kill();
    let _ = child.wait();
    let out = Command::new(env!("CARGO_BIN_EXE_vanta-guard"))
        .args(["audit", "verify", "--audit-db"])
        .arg(&db)
        .output()
        .unwrap();
    assert!(out.status.success());
}
