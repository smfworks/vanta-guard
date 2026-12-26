//! `vanta-guard` command-line interface and daemon.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
#[cfg(unix)]
use std::sync::atomic::Ordering;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use vanta_guard_core::audit::{AuditLog, AuditQuery};
use vanta_guard_core::client::{call_http, http_request};
use vanta_guard_core::engine::{GuardConfig, GuardEngine};
use vanta_guard_core::http::{DEFAULT_BIND, HttpServer, bind_loopback, resolve_loopback};
use vanta_guard_core::paths::default_audit_db;
use vanta_guard_core::prompt::{AutoDenyBackend, PromptBackend, TerminalPromptBackend};
use vanta_guard_core::protocol::PROTOCOL;
use vanta_guard_core::rpc::DoctorInfo;

#[derive(Parser)]
#[command(
    name = "vanta-guard",
    version,
    about = "Human-in-the-loop approval overlay and tamper-evident audit log for the Vanta AI Agent Suite"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
enum PromptMode {
    /// Deny every request that needs a human answer (fail-closed default).
    AutoDeny,
    /// Ask on the controlling terminal (/dev/tty) or stdin/stdout.
    Tui,
    /// Show the native Linux overlay (Wayland layer shell, then X11); auto-deny if neither opens.
    Overlay,
    /// Pick the best available backend: overlay on a Linux desktop, else terminal, else auto-deny.
    Auto,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
enum StatusFormat {
    /// Pretty JSON (default).
    Json,
    /// Short human-readable lines.
    Text,
    /// Single-line JSON for a Waybar custom module.
    Waybar,
    /// Single-line text for Polybar.
    Polybar,
}

#[derive(clap::Args, Debug, Clone)]
struct DaemonTarget {
    /// Loopback address of the daemon.
    #[arg(long, default_value = DEFAULT_BIND, global = false)]
    bind: String,
    /// Unix socket path to try before loopback HTTP.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Environment variable holding the bearer token for loopback HTTP.
    #[arg(long, default_value = "VANTA_GUARD_TOKEN")]
    token_env: String,
}

#[derive(Subcommand)]
enum Command {
    /// Report platform, bind/socket readiness, and audit database status.
    Doctor {
        #[arg(long, default_value = DEFAULT_BIND)]
        bind: String,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        audit_db: Option<PathBuf>,
        #[arg(long, default_value = "VANTA_GUARD_TOKEN")]
        token_env: String,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run the approval daemon.
    Serve {
        #[arg(long, default_value = DEFAULT_BIND)]
        bind: String,
        /// Also listen on this Unix domain socket (Unix only).
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        audit_db: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = PromptMode::AutoDeny)]
        prompt: PromptMode,
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
        /// Optional lifetime in seconds for ALLOW_SESSION grants.
        #[arg(long)]
        session_ttl_secs: Option<u64>,
        #[arg(long, default_value = "VANTA_GUARD_TOKEN")]
        token_env: String,
    },
    /// Engage the global kill switch on the running daemon.
    Halt {
        #[command(flatten)]
        target: DaemonTarget,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Release the global kill switch on the running daemon.
    Resume {
        #[command(flatten)]
        target: DaemonTarget,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Show daemon status.
    Status {
        #[command(flatten)]
        target: DaemonTarget,
        /// Output format.
        #[arg(long, value_enum, default_value_t = StatusFormat::Json)]
        format: StatusFormat,
    },
    /// Clear session grants on the running daemon.
    SessionClear {
        #[command(flatten)]
        target: DaemonTarget,
        #[arg(long)]
        task: Option<String>,
    },
    /// Show audit log entries.
    Log {
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        addon: Option<String>,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        audit_db: Option<PathBuf>,
        /// Print JSON lines instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Audit log maintenance.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Print the version.
    Version,
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Verify the SHA-256 hash chain. Exits 2 if tampering is detected.
    Verify {
        #[arg(long)]
        audit_db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("vanta-guard: {msg}");
    ExitCode::from(1)
}

fn token_from_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|t| !t.trim().is_empty())
}

fn rpc(target: &DaemonTarget, method: &str, params: Value) -> Result<Value, String> {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    #[cfg(unix)]
    {
        let path = target
            .socket
            .clone()
            .or_else(vanta_guard_core::uds::default_socket_path)
            .unwrap_or_default();
        if path.exists() {
            match vanta_guard_core::uds::call_socket(&path, &request) {
                Ok(v) => return unwrap_rpc(v),
                Err(e) if target.socket.is_some() => return Err(e),
                Err(_) => {}
            }
        } else if target.socket.is_some() {
            return Err(format!("socket {} does not exist", path.display()));
        }
    }
    #[cfg(not(unix))]
    if target.socket.is_some() {
        return Err("Unix sockets are not supported on this platform".to_string());
    }
    let token = token_from_env(&target.token_env).ok_or_else(|| {
        format!(
            "no daemon socket found and {} is not set for loopback HTTP",
            target.token_env
        )
    })?;
    unwrap_rpc(call_http(&target.bind, &token, &request)?)
}

fn unwrap_rpc(v: Value) -> Result<Value, String> {
    if let Some(err) = v.get("error") {
        return Err(format!(
            "daemon error: {}",
            err.get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
        ));
    }
    Ok(v.get("result").cloned().unwrap_or(Value::Null))
}

fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn doctor(
    bind: &str,
    socket: Option<PathBuf>,
    audit_db: Option<PathBuf>,
    token_env: &str,
    as_json: bool,
) -> ExitCode {
    let bind_ok = resolve_loopback(bind);
    let db = audit_db.unwrap_or_else(default_audit_db);
    let (db_status, entries, valid) = match AuditLog::open(&db) {
        Ok(log) => {
            let count = log.count().unwrap_or(-1);
            let valid = log.verify().map(|r| r.valid).unwrap_or(false);
            let mode = log.journal_mode().unwrap_or_default();
            (format!("ok (journal_mode={mode})"), count, valid)
        }
        Err(e) => (format!("error: {e}"), -1, false),
    };
    let daemon = http_request(bind, "GET", "/healthz", None, None)
        .ok()
        .filter(|(s, _)| *s == 200)
        .and_then(|(_, b)| serde_json::from_str::<Value>(&b).ok());
    #[cfg(unix)]
    let socket_path = socket
        .or_else(vanta_guard_core::uds::default_socket_path)
        .unwrap_or_default();
    #[cfg(not(unix))]
    let socket_path = socket.unwrap_or_default();
    #[cfg(unix)]
    let socket_supported = true;
    #[cfg(not(unix))]
    let socket_supported = false;

    let facts = vanta_guard_core::overlay::EnvFacts::detect();
    let display_env = facts.display_env();
    let backends = vanta_guard_core::overlay::available_backends(&facts);
    let planned = vanta_guard_core::overlay::planned_auto_backend(&facts);
    let persisted_halt = AuditLog::open(&db)
        .ok()
        .and_then(|l| l.load_guard_state().ok().flatten())
        .map(|s| s.halted);

    let report = json!({
        "protocol": PROTOCOL,
        "version": env!("CARGO_PKG_VERSION"),
        "platform": {"os": std::env::consts::OS, "arch": std::env::consts::ARCH},
        "bind": bind,
        "bind_loopback": bind_ok.is_ok(),
        "bind_error": bind_ok.as_ref().err().map(|e| e.to_string()),
        "unix_socket_supported": socket_supported,
        "socket": socket_path.display().to_string(),
        "socket_present": socket_path.exists(),
        "token_env": token_env,
        "token_configured": token_from_env(token_env).is_some(),
        "audit_db": db.display().to_string(),
        "audit_db_status": db_status,
        "audit_entries": entries,
        "audit_valid": valid,
        "daemon_running": daemon.is_some(),
        "daemon_health": daemon,
        "display_env": display_env.as_str(),
        "wayland_display": facts.wayland_display,
        "x11_display": facts.x11_display,
        "ssh_session": facts.ssh,
        "interactive_tty": facts.interactive_tty,
        "prompt_backends_available": backends,
        "prompt_auto_selects": planned,
        "persisted_halted": persisted_halt,
    });
    if as_json {
        print_json(&report);
    } else {
        println!("vanta-guard {} ({PROTOCOL})", env!("CARGO_PKG_VERSION"));
        println!(
            "platform:        {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        match &bind_ok {
            Ok(a) => println!("bind:            {bind} (loopback, resolves to {a})"),
            Err(e) => println!("bind:            {bind} (rejected: {e})"),
        }
        println!(
            "unix socket:     {} ({})",
            socket_path.display(),
            if !socket_supported {
                "not supported on this platform"
            } else if socket_path.exists() {
                "present"
            } else {
                "not present"
            }
        );
        println!(
            "token:           {} ({token_env})",
            if token_from_env(token_env).is_some() {
                "configured"
            } else {
                "not configured"
            }
        );
        println!("audit db:        {} - {db_status}", db.display());
        println!("audit entries:   {entries}");
        println!(
            "audit chain:     {}",
            if valid { "valid" } else { "INVALID" }
        );
        println!(
            "daemon:          {}",
            if daemon.is_some() {
                "running"
            } else {
                "not reachable on loopback"
            }
        );
        println!("display:         {}", display_env.as_str());
        println!("prompt backends: {}", backends.join(", "));
        println!("--prompt auto:   {planned}");
        if let Some(h) = persisted_halt {
            println!(
                "persisted halt:  {}",
                if h { "halted" } else { "not halted" }
            );
        }
    }
    if bind_ok.is_err() || !valid {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(unix)]
fn install_signal_flag(flag: Arc<AtomicBool>) {
    static mut FLAG: Option<Arc<AtomicBool>> = None;
    extern "C" fn handler(_: libc::c_int) {
        // Async-signal-safe: only stores to an atomic.
        unsafe {
            let p = std::ptr::addr_of!(FLAG);
            if let Some(f) = (*p).as_ref() {
                f.store(true, Ordering::SeqCst);
            }
        }
    }
    unsafe {
        FLAG = Some(flag);
        libc::signal(libc::SIGINT, handler as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handler as *const () as libc::sighandler_t);
    }
}

#[allow(clippy::too_many_arguments)]
fn serve(
    bind: String,
    socket: Option<PathBuf>,
    audit_db: Option<PathBuf>,
    prompt: PromptMode,
    timeout_secs: u64,
    session_ttl_secs: Option<u64>,
    token_env: String,
) -> ExitCode {
    if let Err(e) = resolve_loopback(&bind) {
        return fail(e);
    }
    let Some(token) = token_from_env(&token_env) else {
        return fail(format!(
            "{token_env} is not set; refusing to start without a bearer token"
        ));
    };
    if !vanta_guard_core::http::valid_token(&token) {
        return fail(format!(
            "{token_env} must be at least 16 visible ASCII characters without spaces"
        ));
    }
    let db = audit_db.unwrap_or_else(default_audit_db);
    let audit = match AuditLog::open(&db) {
        Ok(a) => Arc::new(a),
        Err(e) => return fail(format!("cannot open audit db {}: {e}", db.display())),
    };
    match audit.verify() {
        Ok(r) if r.valid => {}
        Ok(r) => eprintln!(
            "vanta-guard: warning: audit chain verification failed at seq {:?}: {}",
            r.failed_seq,
            r.reason.unwrap_or_default()
        ),
        Err(e) => return fail(format!("cannot verify audit db: {e}")),
    }
    let backend: Arc<dyn PromptBackend> = match prompt {
        PromptMode::AutoDeny => Arc::new(AutoDenyBackend),
        PromptMode::Tui => Arc::new(TerminalPromptBackend::new()),
        PromptMode::Overlay => {
            let facts = vanta_guard_core::overlay::EnvFacts::detect();
            let b = vanta_guard_core::overlay::select_overlay(&facts);
            if b.name() == "auto-deny" {
                eprintln!(
                    "vanta-guard: warning: --prompt overlay requested but no overlay could be opened; using auto-deny"
                );
            }
            b
        }
        PromptMode::Auto => {
            let facts = vanta_guard_core::overlay::EnvFacts::detect();
            vanta_guard_core::overlay::select_auto(&facts)
        }
    };
    let engine = Arc::new(GuardEngine::new(
        Arc::clone(&audit),
        backend,
        GuardConfig {
            timeout_secs,
            session_ttl: session_ttl_secs.map(std::time::Duration::from_secs),
        },
    ));
    let listener = match bind_loopback(&bind) {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind.clone());

    #[cfg(unix)]
    let socket_path = socket.clone();
    #[cfg(not(unix))]
    if socket.is_some() {
        return fail("--socket is only supported on Unix platforms");
    }

    let doctor = DoctorInfo {
        bind: Some(local.clone()),
        socket: socket.as_ref().map(|p| p.display().to_string()),
        audit_db: Some(db.display().to_string()),
        token_configured: true,
    };

    let shutdown = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    install_signal_flag(Arc::clone(&shutdown));

    #[cfg(unix)]
    if let Some(path) = &socket_path {
        let ul = match vanta_guard_core::uds::bind_socket(path) {
            Ok(l) => l,
            Err(e) => return fail(e),
        };
        let engine = Arc::clone(&engine);
        let doctor = doctor.clone();
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            let _ = vanta_guard_core::uds::serve_socket(ul, engine, doctor, shutdown);
        });
        eprintln!("vanta-guard: unix socket {}", path.display());
    }

    eprintln!(
        "vanta-guard {} listening on {local} ({PROTOCOL}), prompt={}, timeout={}s",
        env!("CARGO_PKG_VERSION"),
        engine.backend_name(),
        engine.config().timeout_secs
    );
    let server = HttpServer {
        engine,
        token: Arc::new(token),
        doctor,
    };
    let result = server.serve(listener, Arc::clone(&shutdown));
    #[cfg(unix)]
    if let Some(path) = &socket_path {
        vanta_guard_core::uds::cleanup_socket(path);
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

/// Status bar state derived from a daemon status response.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BarState {
    Idle,
    Pending(u64),
    Halted,
    Unreachable,
}

fn bar_state(status: Option<&Value>) -> BarState {
    let Some(s) = status else {
        return BarState::Unreachable;
    };
    if s.get("halted").and_then(Value::as_bool).unwrap_or(false) {
        return BarState::Halted;
    }
    let pending = s
        .get("pending_prompts")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if pending > 0 {
        BarState::Pending(pending)
    } else {
        BarState::Idle
    }
}

fn waybar_json(state: &BarState, status: Option<&Value>) -> String {
    let grants = status
        .and_then(|s| s.get("session_grants_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let backend = status
        .and_then(|s| s.get("prompt_backend"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let (text, tooltip, class) = match state {
        BarState::Idle => (
            "GUARD".to_string(),
            format!("Vanta Guard: idle, {grants} session grant(s), prompt backend {backend}"),
            "idle",
        ),
        BarState::Pending(n) => (
            format!("GUARD PENDING ({n})"),
            format!("Vanta Guard: {n} approval prompt(s) waiting, {grants} session grant(s)"),
            "pending",
        ),
        BarState::Halted => {
            let reason = status
                .and_then(|s| s.get("halt_reason"))
                .and_then(Value::as_str)
                .unwrap_or("halted");
            (
                "GUARD HALTED".to_string(),
                format!("Vanta Guard: kill switch engaged ({reason})"),
                "halted",
            )
        }
        BarState::Unreachable => (
            "GUARD OFF".to_string(),
            "Vanta Guard: daemon not reachable".to_string(),
            "unreachable",
        ),
    };
    json!({"text": text, "tooltip": tooltip, "class": class}).to_string()
}

fn polybar_text(state: &BarState) -> String {
    match state {
        BarState::Idle => "GUARD OK".to_string(),
        BarState::Pending(n) => format!("GUARD PENDING ({n})"),
        BarState::Halted => "GUARD HALTED".to_string(),
        BarState::Unreachable => "GUARD OFF".to_string(),
    }
}

fn status_cmd(target: &DaemonTarget, format: StatusFormat) -> ExitCode {
    let result = rpc(target, "guard.status", json!({}));
    match format {
        StatusFormat::Json => match result {
            Ok(v) => {
                print_json(&v);
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        StatusFormat::Text => match result {
            Ok(v) => {
                let state = bar_state(Some(&v));
                println!("state:           {}", polybar_text(&state));
                println!(
                    "halted:          {}",
                    v.get("halted").and_then(Value::as_bool).unwrap_or(false)
                );
                if let Some(r) = v.get("halt_reason").and_then(Value::as_str) {
                    println!("halt reason:     {r}");
                }
                println!(
                    "pending prompts: {}",
                    v.get("pending_prompts")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                );
                println!(
                    "session grants:  {}",
                    v.get("session_grants_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                );
                println!(
                    "prompt backend:  {}",
                    v.get("prompt_backend")
                        .and_then(Value::as_str)
                        .unwrap_or("?")
                );
                println!(
                    "audit:           {} entries, chain {}",
                    v.get("audit_entries").and_then(Value::as_i64).unwrap_or(-1),
                    if v.get("audit_valid")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        "valid"
                    } else {
                        "INVALID"
                    }
                );
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        StatusFormat::Waybar => {
            let v = result.ok();
            println!("{}", waybar_json(&bar_state(v.as_ref()), v.as_ref()));
            ExitCode::SUCCESS
        }
        StatusFormat::Polybar => {
            let v = result.ok();
            println!("{}", polybar_text(&bar_state(v.as_ref())));
            ExitCode::SUCCESS
        }
    }
}

fn log_cmd(
    since: Option<String>,
    addon: Option<String>,
    task: Option<String>,
    limit: Option<usize>,
    audit_db: Option<PathBuf>,
    as_json: bool,
) -> ExitCode {
    let db = audit_db.unwrap_or_else(default_audit_db);
    if !db.exists() {
        return fail(format!("audit db {} does not exist", db.display()));
    }
    let log = match AuditLog::open(&db) {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    let q = AuditQuery {
        since,
        addon,
        task_id: task,
        event_type: None,
        limit,
    };
    let rows = match log.query(&q) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    for r in rows {
        if as_json {
            println!("{}", serde_json::to_string(&r).unwrap_or_default());
        } else {
            println!(
                "{:>6}  {}  {:<16}  {:<12}  {:<20}  {:<12}  {}",
                r.seq,
                r.timestamp,
                r.event_type,
                r.addon.as_deref().unwrap_or("-"),
                r.tool.as_deref().unwrap_or("-"),
                r.decision.as_deref().unwrap_or("-"),
                r.task_id.as_deref().unwrap_or("-")
            );
        }
    }
    ExitCode::SUCCESS
}

fn verify_cmd(audit_db: Option<PathBuf>, as_json: bool) -> ExitCode {
    let db = audit_db.unwrap_or_else(default_audit_db);
    if !db.exists() {
        return fail(format!("audit db {} does not exist", db.display()));
    }
    let log = match AuditLog::open(&db) {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    match log.verify() {
        Ok(r) => {
            if as_json {
                print_json(&serde_json::to_value(&r).unwrap_or_default());
            } else if r.valid {
                println!(
                    "audit chain valid: {} entries, head {}",
                    r.entries, r.head_hash
                );
            } else {
                println!(
                    "audit chain INVALID at seq {}: {}",
                    r.failed_seq.map(|s| s.to_string()).unwrap_or_default(),
                    r.reason.clone().unwrap_or_default()
                );
            }
            if r.valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Err(e) => fail(e),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Doctor {
            bind,
            socket,
            audit_db,
            token_env,
            json,
        } => doctor(&bind, socket, audit_db, &token_env, json),
        Command::Serve {
            bind,
            socket,
            audit_db,
            prompt,
            timeout_secs,
            session_ttl_secs,
            token_env,
        } => serve(
            bind,
            socket,
            audit_db,
            prompt,
            timeout_secs,
            session_ttl_secs,
            token_env,
        ),
        Command::Halt { target, reason } => {
            match rpc(&target, "guard.halt", json!({"reason": reason})) {
                Ok(v) => {
                    print_json(&v);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        Command::Resume { target, reason } => {
            match rpc(&target, "guard.resume", json!({"reason": reason})) {
                Ok(v) => {
                    print_json(&v);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        Command::Status { target, format } => status_cmd(&target, format),
        Command::SessionClear { target, task } => {
            match rpc(&target, "guard.session.clear", json!({"task_id": task})) {
                Ok(v) => {
                    print_json(&v);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        Command::Log {
            since,
            addon,
            task,
            limit,
            audit_db,
            json,
        } => log_cmd(since, addon, task, limit, audit_db, json),
        Command::Audit {
            command: AuditCommand::Verify { audit_db, json },
        } => verify_cmd(audit_db, json),
        Command::Version => {
            println!("vanta-guard {} ({PROTOCOL})", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod status_format_tests {
    use super::*;

    #[test]
    fn bar_states() {
        assert_eq!(bar_state(None), BarState::Unreachable);
        assert_eq!(
            bar_state(Some(&json!({"halted": false, "pending_prompts": 0}))),
            BarState::Idle
        );
        assert_eq!(
            bar_state(Some(&json!({"halted": false, "pending_prompts": 2}))),
            BarState::Pending(2)
        );
        assert_eq!(
            bar_state(Some(&json!({"halted": true, "pending_prompts": 2}))),
            BarState::Halted
        );
    }

    #[test]
    fn waybar_output_is_single_line_json_with_class() {
        for (state, class) in [
            (BarState::Idle, "idle"),
            (BarState::Pending(3), "pending"),
            (BarState::Halted, "halted"),
            (BarState::Unreachable, "unreachable"),
        ] {
            let out = waybar_json(&state, None);
            assert!(!out.contains('\n'));
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["class"], class);
            assert!(v["text"].is_string() && v["tooltip"].is_string());
        }
        assert_eq!(
            serde_json::from_str::<Value>(&waybar_json(&BarState::Pending(3), None)).unwrap()["text"],
            "GUARD PENDING (3)"
        );
    }

    #[test]
    fn polybar_output() {
        assert_eq!(polybar_text(&BarState::Idle), "GUARD OK");
        assert_eq!(polybar_text(&BarState::Pending(1)), "GUARD PENDING (1)");
        assert_eq!(polybar_text(&BarState::Halted), "GUARD HALTED");
        assert_eq!(polybar_text(&BarState::Unreachable), "GUARD OFF");
    }
}
