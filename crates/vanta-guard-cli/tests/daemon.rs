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
    cmd.arg("--socket")
        .arg(dir.path().join("private/guard.sock"));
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
    let socket = dir.path().join("private/guard.sock");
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

// ---------------------------------------------------------------------------
// Slice 1: persisted kill switch, status formats, terminal timeout recovery.

struct Restartable {
    child: Child,
    bind: String,
    db: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Restartable {
    fn spawn_on(
        db: std::path::PathBuf,
        dir: tempfile::TempDir,
        extra: &[&str],
        stdin: Stdio,
    ) -> Self {
        let bind = format!("127.0.0.1:{}", free_port());
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vanta-guard"));
        cmd.arg("serve")
            .arg("--bind")
            .arg(&bind)
            .arg("--audit-db")
            .arg(&db)
            .args(extra)
            .env("VANTA_GUARD_TOKEN", TOKEN)
            .env("VANTA_GUARD_PROMPT_INPUT", "stdin")
            .stdin(stdin)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        cmd.arg("--socket")
            .arg(dir.path().join("private/guard.sock"));
        let mut child = cmd.spawn().unwrap();
        wait_ready(&mut child, &bind).unwrap();
        Self {
            child,
            bind,
            db,
            _dir: dir,
        }
    }

    fn new(extra: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.db");
        Self::spawn_on(db, dir, extra, Stdio::null())
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        #[cfg(unix)]
        let _ = std::fs::remove_file(self._dir.path().join("private/guard.sock"));
    }

    fn restart(&mut self, extra: &[&str]) {
        self.stop();
        // Give the OS a moment to release the old loopback port.
        std::thread::sleep(Duration::from_millis(200));
        let dir_path = self.db.parent().unwrap().to_path_buf();
        let _ = dir_path;
        let bind = format!("127.0.0.1:{}", free_port());
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vanta-guard"));
        cmd.arg("serve")
            .arg("--bind")
            .arg(&bind)
            .arg("--audit-db")
            .arg(&self.db)
            .args(extra)
            .env("VANTA_GUARD_TOKEN", TOKEN)
            .env("VANTA_GUARD_PROMPT_INPUT", "stdin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        cmd.arg("--socket")
            .arg(self._dir.path().join("private/guard.sock"));
        let mut child = cmd.spawn().unwrap();
        wait_ready(&mut child, &bind).unwrap();
        self.child = child;
        self.bind = bind;
    }

    fn rpc(&self, method: &str, params: Value) -> Value {
        let req = json!({"jsonrpc": "2.0", "id": 3, "method": method, "params": params});
        call_http(&self.bind, TOKEN, &req).unwrap()
    }

    fn cli(&self, args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_vanta-guard"))
            .args(args)
            .args(["--bind", &self.bind])
            .env("VANTA_GUARD_TOKEN", TOKEN)
            .output()
            .unwrap()
    }
}

impl Drop for Restartable {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn halt_survives_daemon_restart_until_resume() {
    let mut d = Restartable::new(&[]);
    let h = d.rpc("guard.halt", json!({"reason": "persist me"}));
    assert_eq!(h["result"]["halted"], true, "{h}");

    d.restart(&[]);
    let s = d.rpc("guard.status", json!({}));
    assert_eq!(s["result"]["halted"], true, "{s}");
    assert_eq!(s["result"]["halt_reason"], "persist me");
    assert_eq!(s["result"]["indicator"], "halted");
    let r = d.rpc("guard.approve", approval("task-restart"));
    assert_eq!(r["result"]["decision"], "ABORT_TASK", "{r}");
    assert_eq!(r["result"]["via"], "halted");
    let (_, body) = http_request(&d.bind, "GET", "/healthz", None, None).unwrap();
    let hz: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(hz["halted"], true);
    assert_eq!(hz["indicator"], "halted");

    // A second restart while still halted stays halted.
    d.restart(&[]);
    let r = d.rpc("guard.approve", approval("task-restart"));
    assert_eq!(r["result"]["via"], "halted", "{r}");

    let res = d.rpc("guard.resume", json!({}));
    assert_eq!(res["result"]["halted"], false, "{res}");
    d.restart(&[]);
    let s = d.rpc("guard.status", json!({}));
    assert_eq!(s["result"]["halted"], false, "{s}");
    let r = d.rpc("guard.approve", approval("task-restart"));
    assert_eq!(r["result"]["decision"], "DENY", "{r}");
    assert_eq!(r["result"]["via"], "fail_closed");

    let out = Command::new(env!("CARGO_BIN_EXE_vanta-guard"))
        .args(["audit", "verify", "--audit-db"])
        .arg(&d.db)
        .output()
        .unwrap();
    assert!(out.status.success());
}

#[test]
fn healthz_reports_pending_prompts_and_grants() {
    let d = Restartable::new(&[]);
    let (_, body) = http_request(&d.bind, "GET", "/healthz", None, None).unwrap();
    let hz: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(hz["pending_prompts"], 0);
    assert_eq!(hz["session_grants_count"], 0);
    assert_eq!(hz["indicator"], "idle");
    let s = d.rpc("guard.status", json!({}));
    assert_eq!(s["result"]["session_grants_count"], 0);
    assert_eq!(s["result"]["indicator"], "idle");
}

#[test]
fn pending_prompt_shows_in_status_and_waybar() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.db");
    let mut d = Restartable::spawn_on(
        db,
        dir,
        &["--prompt", "tui", "--timeout-secs", "8"],
        Stdio::piped(),
    );
    let bind = d.bind.clone();
    let h = std::thread::spawn(move || {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "guard.approve", "params": approval("task-pending")});
        call_http(&bind, TOKEN, &req).unwrap()
    });
    let start = Instant::now();
    loop {
        let s = d.rpc("guard.status", json!({}));
        if s["result"]["pending_prompts"] == 1 {
            assert_eq!(s["result"]["indicator"], "pending");
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "prompt never became pending: {s}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let (_, body) = http_request(&d.bind, "GET", "/healthz", None, None).unwrap();
    let hz: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(hz["pending_prompts"], 1);
    assert_eq!(hz["indicator"], "pending");

    let out = d.cli(&["status", "--format", "waybar"]);
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["class"], "pending");
    assert_eq!(v["text"], "GUARD PENDING (1)");
    let out = d.cli(&["status", "--format", "polybar"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "GUARD PENDING (1)"
    );

    d.child.stdin.as_mut().unwrap().write_all(b"d\n").unwrap();
    let r = h.join().unwrap();
    assert_eq!(r["result"]["decision"], "DENY", "{r}");
}

#[test]
fn status_formats_idle_halted_and_unreachable() {
    let d = Restartable::new(&[]);
    let out = d.cli(&["status", "--format", "waybar"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.lines().count(), 1);
    let v: Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(v["class"], "idle");
    let out = d.cli(&["status", "--format", "polybar"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "GUARD OK");
    let out = d.cli(&["status", "--format", "text"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("GUARD OK"));
    let out = d.cli(&["status"]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["halted"], false);

    d.rpc("guard.halt", json!({"reason": "bar test"}));
    let out = d.cli(&["status", "--format", "waybar"]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["class"], "halted");
    assert_eq!(v["text"], "GUARD HALTED");
    assert!(v["tooltip"].as_str().unwrap().contains("bar test"));
    let out = d.cli(&["status", "--format", "polybar"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "GUARD HALTED");

    // Unreachable daemon: Waybar and Polybar still exit 0.
    let dead = format!("127.0.0.1:{}", free_port());
    let out = Command::new(env!("CARGO_BIN_EXE_vanta-guard"))
        .args(["status", "--format", "waybar", "--bind", &dead])
        .env_remove("VANTA_GUARD_TOKEN")
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["class"], "unreachable");
    let out = Command::new(env!("CARGO_BIN_EXE_vanta-guard"))
        .args(["status", "--format", "polybar", "--bind", &dead])
        .env_remove("VANTA_GUARD_TOKEN")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "GUARD OFF");
    let out = Command::new(env!("CARGO_BIN_EXE_vanta-guard"))
        .args(["status", "--bind", &dead])
        .env_remove("VANTA_GUARD_TOKEN")
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn terminal_prompt_recovers_after_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.db");
    let mut d = Restartable::spawn_on(
        db,
        dir,
        &["--prompt", "tui", "--timeout-secs", "2"],
        Stdio::piped(),
    );
    let mut stdin = d.child.stdin.take().unwrap();

    // Prompt 1: nobody answers, so it times out and is denied.
    let r = d.rpc("guard.approve", approval("task-timeout-1"));
    assert_eq!(r["result"]["decision"], "DENY", "{r}");
    assert_eq!(r["result"]["via"], "timeout", "{r}");

    // A late answer typed after the timeout must not approve the next request.
    stdin.write_all(b"o\n").unwrap();
    stdin.flush().unwrap();
    std::thread::sleep(Duration::from_millis(300));

    // Prompt 2: must reach the terminal again (no wedged reader) and accept fresh input.
    let bind = d.bind.clone();
    let h = std::thread::spawn(move || {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "guard.approve", "params": approval("task-timeout-2")});
        call_http(&bind, TOKEN, &req).unwrap()
    });
    std::thread::sleep(Duration::from_millis(600));
    stdin.write_all(b"s\n").unwrap();
    stdin.flush().unwrap();
    let r = h.join().unwrap();
    assert_eq!(r["result"]["decision"], "ALLOW_SESSION", "{r}");
    assert_eq!(r["result"]["via"], "prompt", "{r}");

    // Prompt 3 times out again, and prompt 4 still works.
    let r = d.rpc("guard.approve", approval("task-timeout-3"));
    assert_eq!(r["result"]["via"], "timeout", "{r}");
    let bind = d.bind.clone();
    let h = std::thread::spawn(move || {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "guard.approve", "params": approval("task-timeout-4")});
        call_http(&bind, TOKEN, &req).unwrap()
    });
    std::thread::sleep(Duration::from_millis(600));
    stdin.write_all(b"o\n").unwrap();
    stdin.flush().unwrap();
    let r = h.join().unwrap();
    assert_eq!(r["result"]["decision"], "ALLOW_ONCE", "{r}");
}

#[test]
fn doctor_reports_display_environment_and_backends() {
    let out = Command::new(env!("CARGO_BIN_EXE_vanta-guard"))
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let env = v["display_env"].as_str().unwrap();
    assert!(["wayland", "x11", "headless"].contains(&env), "{v}");
    let backends: Vec<&str> = v["prompt_backends_available"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_str().unwrap())
        .collect();
    assert!(backends.contains(&"auto-deny"));
    assert!(backends.contains(&"auto"));
    assert!(v["prompt_auto_selects"].is_string());
}

#[test]
fn serve_accepts_overlay_and_auto_prompt_modes() {
    for mode in ["overlay", "auto"] {
        let d = Restartable::new(&["--prompt", mode]);
        let s = d.rpc("guard.status", json!({}));
        let backend = s["result"]["prompt_backend"].as_str().unwrap().to_string();
        assert!(
            ["overlay-wayland", "overlay-x11", "terminal", "auto-deny"].contains(&backend.as_str()),
            "{mode}: {backend}"
        );
        if mode == "overlay" {
            assert_ne!(backend, "terminal");
        }
    }
}
