# Vanta Guard

Human-in-the-loop approval overlay and tamper-evident audit log for the Vanta AI Agent Suite.

Vanta Guard sits between the Vanta control plane (`vanta-prime`) and its execution addons (`vanta-desk`, `vanta-web`, `vanta-vault`). When an agent asks to do something outside its pre-approved capabilities, the caller sends an approval request to Vanta Guard. Vanta Guard decides using a session grant, a human prompt, a timeout, or the global kill switch, returns one of four decisions, and appends every step to a local SHA-256 hash-chained audit log.

> **Status:** Slice 0. Protocol, policy engine, audit log, loopback HTTP and Unix socket daemon, and CLI. The native Wayland/X11 overlay, global hotkey, and status-bar output are planned for later slices.

## Features (Slice 0)

- **`vanta.guard/v1` protocol** with decisions `ALLOW_ONCE`, `ALLOW_SESSION`, `DENY`, and `ABORT_TASK`.
- **Fail closed by default.** The default prompt backend (`auto-deny`) denies every request that needs a human answer. Invalid requests, unavailable prompts, and timeouts are denied.
- **Timeout.** If nobody answers within the timeout (default 60 seconds, clamped to 1-600 seconds), the request is denied with `via: "timeout"`.
- **Session grants.** `ALLOW_SESSION` grants are scoped to `(task_id, addon, tool)`, can expire, and are revoked by `halt` or `guard.session.clear`.
- **Global kill switch.** While halted, every approval request returns `ABORT_TASK` with `via: "halted"`, and open prompts are interrupted.
- **Hash-chained audit log.** SQLite in WAL mode. Each entry stores `prev_hash` and `entry_hash`. `audit verify` reports the exact sequence number of the first edited, deleted, or reordered entry, and detects truncation of the tail.
- **Loopback transports.** HTTP on `127.0.0.1:18791` with bearer-token auth, and an optional Unix domain socket with mode `0600`.
- **Terminal prompt.** `--prompt tui` asks on `/dev/tty`, or on stdin/stdout when no terminal is available.

## Quickstart

```bash
cargo build --release
export VANTA_GUARD_TOKEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"

# Start the daemon (fail-closed auto-deny prompts)
./target/release/vanta-guard serve --socket "${XDG_RUNTIME_DIR:-/tmp}/vanta-guard/guard.sock"

# Or ask on the terminal
./target/release/vanta-guard serve --prompt tui --timeout-secs 60

# Operate it
vanta-guard doctor
vanta-guard status
vanta-guard halt --reason "unexpected activity"
vanta-guard resume
vanta-guard log --since 1h --addon vanta-desk
vanta-guard audit verify
```

Send an approval request over loopback HTTP:

```bash
curl -s http://127.0.0.1:18791/healthz

curl -s http://127.0.0.1:18791/rpc \
  -H "Authorization: Bearer $VANTA_GUARD_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "guard.approve",
    "params": {
      "request_id": "6f1c2a4e-8b3d-4c5e-9f70-1a2b3c4d5e6f",
      "task_id": "task-123",
      "addon": "vanta-desk",
      "tool": "shell.exec",
      "risk": "high",
      "summary": "Delete temporary files",
      "arguments": {"count": 14}
    }
  }'
```

## CLI

| Command | Purpose |
| --- | --- |
| `vanta-guard doctor` | Platform, bind and socket readiness, token presence, audit database status |
| `vanta-guard serve [--bind 127.0.0.1:18791] [--socket <path>] [--audit-db <path>] [--prompt auto-deny\|tui] [--timeout-secs 60] [--session-ttl-secs <n>] [--token-env VANTA_GUARD_TOKEN]` | Run the daemon |
| `vanta-guard halt [--reason <text>]` | Engage the kill switch on the running daemon |
| `vanta-guard resume` | Release the kill switch |
| `vanta-guard status` | Show halt state, grants, and audit status |
| `vanta-guard session-clear [--task <id>]` | Revoke session grants |
| `vanta-guard log [--since 1h] [--addon vanta-desk] [--task <id>] [--limit <n>] [--json]` | Read audit entries |
| `vanta-guard audit verify [--audit-db <path>]` | Verify the hash chain (exit code 2 if tampering is found) |

`halt`, `resume`, `status`, and `session-clear` talk to the daemon over the Unix socket when one is present, otherwise over loopback HTTP with the bearer token.

## Architecture

```
vanta-prime ──guard.approve──▶ vanta-guard daemon
                                 │  kill switch ─▶ ABORT_TASK
                                 │  session grant ─▶ ALLOW_SESSION
                                 │  PromptBackend (auto-deny | terminal | future overlay)
                                 ▼
                               decision ──▶ SHA-256 hash-chained SQLite audit log
```

Workspace crates:

- `vanta-guard-core`: protocol types, policy and session engine, prompt backends, audit log, JSON-RPC dispatch, HTTP and Unix socket transports.
- `vanta-guard-cli`: the `vanta-guard` binary.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Security model

- The HTTP listener refuses any non-loopback bind address, and refuses connections from non-loopback peers.
- `POST /rpc` requires `Authorization: Bearer <token>` from `VANTA_GUARD_TOKEN` (or the variable named by `--token-env`). The comparison is constant time. The daemon refuses to start without a token of at least 16 characters. `GET /healthz` needs no token and never returns it.
- The Unix socket is created with mode `0600`, so only the owning user can connect. Access control there relies on filesystem permissions.
- The audit database and its WAL files are set to mode `0600` on Unix.
- Text shown in the terminal prompt is stripped of control characters so request content cannot inject terminal escape sequences.
- The hash chain detects accidental damage and naive edits. It does not stop an attacker who can rewrite the whole database and recompute every hash. Run Vanta Guard as a separate user-owned daemon, and do not give agents write access to its audit database.
- The kill switch state lives in memory. After a daemon restart the guard starts un-halted, and the halt and resume history remains in the audit log.

## Roadmap

1. **Slice 0 (this release):** protocol, policy engine, hash-chained SQLite audit log, loopback HTTP and Unix socket daemon, terminal prompt, CLI.
2. **Slice 1:** native Wayland layer-shell and X11 approval overlay, Waybar/Polybar status JSON, interactive TUI polish.
3. **Later:** global kill-switch hotkey, policy suggestions from repeated approvals, remote approval forwarding through `vanta-link`.

## License

MIT. See [LICENSE](LICENSE).
