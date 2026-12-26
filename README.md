# Vanta Guard

Human-in-the-loop approval overlay and tamper-evident audit log for the Vanta AI Agent Suite.

Vanta Guard sits between the Vanta control plane (`vanta-prime`) and its execution addons (`vanta-desk`, `vanta-web`, `vanta-vault`). When an agent asks to do something outside its pre-approved capabilities, the caller sends an approval request to Vanta Guard. Vanta Guard decides using a session grant, a human prompt, a timeout, or the global kill switch, returns one of four decisions, and appends every step to a local SHA-256 hash-chained audit log.

> **Status:** Slice 1. Adds the native Linux Wayland layer-shell and X11 approval overlay, Waybar/Polybar status output, a persisted kill switch, and terminal prompt timeout recovery. The global hotkey is planned for a later slice.

## Features

- **`vanta.guard/v1` protocol** with decisions `ALLOW_ONCE`, `ALLOW_SESSION`, `DENY`, and `ABORT_TASK`.
- **Fail closed by default.** The default prompt backend (`auto-deny`) denies every request that needs a human answer. Invalid requests, unavailable prompts, and timeouts are denied.
- **Timeout.** If nobody answers within the timeout (default 60 seconds, clamped to 1-600 seconds), the request is denied with `via: "timeout"`.
- **Session grants.** `ALLOW_SESSION` grants are scoped to `(task_id, addon, tool)`, can expire, and are revoked by `halt` or `guard.session.clear`.
- **Global kill switch.** While halted, every approval request returns `ABORT_TASK` with `via: "halted"`, and open prompts are interrupted.
- **Hash-chained audit log.** SQLite in WAL mode. Each entry stores `prev_hash` and `entry_hash`. `audit verify` reports the exact sequence number of the first edited, deleted, or reordered entry, and detects truncation of the tail.
- **Loopback transports.** HTTP on `127.0.0.1:18791` with bearer-token auth, and an optional Unix domain socket with mode `0600`.
- **Terminal prompt.** `--prompt tui` asks on `/dev/tty`, or on stdin/stdout when no terminal is available. A timed-out prompt no longer blocks the next one: on Unix the input is read with `poll(2)` in short slices, and input typed while no prompt is open is discarded so a late answer cannot approve a later request.
- **Native Linux approval overlay.** `--prompt overlay` shows a keyboard-driven overlay through Wayland layer shell (`zwlr_layer_shell_v1`, for Hyprland, Sway, and other wlroots compositors) or X11. It is written in pure Rust (no GTK or C GUI libraries) and draws with a built-in bitmap font. The overlay shows a `VANTA GUARD | APPROVAL REQUIRED` banner with a risk-colored accent (green low, amber medium, red high), the addon, tool, task, summary, a sanitized arguments preview, and a live countdown. Keys: `1`/`o` allow once, `2`/`s` allow session, `3`/`d`/`Esc` deny, `4`/`k` abort task. A timeout denies, and `halt` closes the overlay right away.
- **Automatic backend choice.** `--prompt auto` uses the Wayland overlay when `WAYLAND_DISPLAY` is set, then the X11 overlay when `DISPLAY` is set, then the terminal when a terminal is available, otherwise fail-closed auto-deny. SSH sessions, headless machines, macOS, and Windows skip the overlay.
- **Persisted kill switch.** The halted flag, reason, and time are stored in the `guard_state` table of the audit database, so restarting the daemon while halted keeps it halted until `vanta-guard resume`.
- **Status bar output.** `vanta-guard status --format waybar|polybar|text|json` reports idle, pending, halted, and unreachable states. Waybar and Polybar output exits 0 even when the daemon is not running.

## Quickstart

Build with Rust 1.88 or later. On Unix, start the daemon with the default auto-deny backend.

```bash
cargo build --release
export VANTA_GUARD_TOKEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
./target/release/vanta-guard serve
```

On Windows, use PowerShell.

```powershell
cargo build --release
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$env:VANTA_GUARD_TOKEN = [Convert]::ToBase64String($bytes)
.\target\release\vanta-guard.exe serve
```

For interactive prompts, add `--prompt tui --timeout-secs 60` or use `--prompt auto` for a desktop overlay when available. Run commands in a second terminal with the same token. In PowerShell use `.\target\release\vanta-guard.exe` for the executable.

```bash
./target/release/vanta-guard doctor
./target/release/vanta-guard status
./target/release/vanta-guard halt --reason "unexpected activity"
./target/release/vanta-guard resume
./target/release/vanta-guard log --since 1h --addon vanta-desk
./target/release/vanta-guard audit verify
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
| `vanta-guard doctor` | Platform, bind and socket readiness, token presence, audit database status, display environment (`wayland`, `x11`, `headless`), available prompt backends |
| `vanta-guard serve [--bind 127.0.0.1:18791] [--socket <path>] [--audit-db <path>] [--prompt auto-deny\|tui\|overlay\|auto] [--timeout-secs 60] [--session-ttl-secs <n>] [--token-env VANTA_GUARD_TOKEN]` | Run the daemon |
| `vanta-guard halt [--reason <text>]` | Engage the kill switch on the running daemon |
| `vanta-guard resume` | Release the kill switch |
| `vanta-guard status [--format json\|text\|waybar\|polybar]` | Show halt state, pending prompts, grants, and audit status |
| `vanta-guard session-clear [--task <id>]` | Revoke session grants |
| `vanta-guard log [--since 1h] [--addon vanta-desk] [--task <id>] [--limit <n>] [--json]` | Read audit entries |
| `vanta-guard audit verify [--audit-db <path>]` | Verify the hash chain (exit code 2 if tampering is found) |

`halt`, `resume`, `status`, and `session-clear` talk to the daemon over the Unix socket when one is present, otherwise over loopback HTTP with the bearer token.

## Architecture

```
vanta-prime ──guard.approve──▶ vanta-guard daemon
                                 │  kill switch ─▶ ABORT_TASK
                                 │  session grant ─▶ ALLOW_SESSION
                                 │  PromptBackend (auto-deny | terminal | Wayland/X11 overlay)
                                 ▼
                               decision ──▶ SHA-256 hash-chained SQLite audit log
```

Workspace crates:

- `vanta-guard-core`: protocol types, policy and session engine, prompt backends, audit log, JSON-RPC dispatch, HTTP and Unix socket transports.
- `vanta-guard-cli`: the `vanta-guard` binary.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Security model

- The HTTP listener refuses any non-loopback bind address, and refuses connections from non-loopback peers.
- `POST /rpc` requires `Authorization: Bearer <token>` from `VANTA_GUARD_TOKEN` (or the variable named by `--token-env`). The comparison is constant time. The daemon refuses to start without a token of at least 16 visible ASCII characters without whitespace. `GET /healthz` needs no token and never returns it.
- For optional Unix discovery, pass `--socket "${XDG_RUNTIME_DIR:?}/vanta-guard/guard.sock"` to `serve`. Discovery requires a private, user-owned runtime directory. Explicit socket paths must be absolute and use a private, user-owned parent directory (mode `0700`). The daemon creates the socket with mode `0600`. Both ends require matching peer user IDs. Use HTTP where peer credentials are unavailable.
- The audit database and its WAL files are set to mode `0600` on Unix.
- Text shown in the terminal prompt is stripped of control characters so request content cannot inject terminal escape sequences.
- The hash chain detects accidental damage and naive edits. It does not stop an attacker who can rewrite the whole database and recompute every hash. Run Vanta Guard as a separate user-owned daemon, and do not give agents write access to its audit database.
- The kill switch state is persisted in the audit database (`guard_state`). A daemon restarted while halted stays halted until `resume`. If the persisted state cannot be read, the daemon starts halted. Like the audit chain, this does not stop someone who can rewrite the database.
- The overlay is keyboard-only, so a stray click cannot approve a request. Any application can draw a look-alike window, so check for the `VANTA GUARD | APPROVAL REQUIRED` banner before answering.

## Roadmap

1. **Slice 0:** protocol, policy engine, hash-chained SQLite audit log, loopback HTTP and Unix socket daemon, terminal prompt, CLI.
2. **Slice 1 (this release):** native Wayland layer-shell and X11 approval overlay, Waybar/Polybar status output, persisted kill switch, terminal prompt timeout recovery.
3. **Later:** global kill-switch hotkey, policy suggestions from repeated approvals, remote approval forwarding through `vanta-link`.

## Status bar modules

Waybar custom module (`~/.config/waybar/config`):

```json
"custom/vanta-guard": {
  "exec": "vanta-guard status --format waybar",
  "return-type": "json",
  "interval": 2
}
```

Waybar styles (`~/.config/waybar/style.css`):

```css
#custom-vanta-guard.pending { color: #d29922; }
#custom-vanta-guard.halted { color: #f85139; }
#custom-vanta-guard.unreachable { color: #6e7681; }
```

Polybar custom module:

```ini
[module/vanta-guard]
type = custom/script
exec = vanta-guard status --format polybar
interval = 2
```

The Waybar output is one JSON line, for example `{"text":"GUARD PENDING (1)","tooltip":"...","class":"pending"}`. The class is `idle`, `pending`, `halted`, or `unreachable`. Polybar prints `GUARD OK`, `GUARD PENDING (N)`, `GUARD HALTED`, or `GUARD OFF`.

`status` reaches the daemon over the Unix socket when one is present, otherwise over loopback HTTP, which needs `VANTA_GUARD_TOKEN`. Start the status bar from a session that has the token, or use the socket.

## Kill-switch key binding

Hyprland (`~/.config/hypr/hyprland.conf`):

```
bind = SUPER, Escape, exec, vanta-guard halt --reason "hotkey"
```

Sway (`~/.config/sway/config`):

```
bindsym Mod4+Escape exec vanta-guard halt --reason "hotkey"
```

## License

MIT. See [LICENSE](LICENSE).
