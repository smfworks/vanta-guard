# Vanta Guard Architecture

## Components

```
                 ┌──────────────────────────────────────────────┐
 loopback HTTP ─▶│ transports: HTTP (127.0.0.1) / Unix socket   │
 Unix socket ───▶│ JSON-RPC dispatch (rpc.rs)                   │
                 │                                              │
                 │ GuardEngine (engine.rs)                      │
                 │   ├─ kill switch (halted flag, reason, time) │
                 │   ├─ session grants (task_id, addon, tool)   │
                 │   ├─ timeout + halt-aware prompt wait        │
                 │   └─ PromptBackend                           │
                 │        ├─ AutoDenyBackend (default)          │
                 │        ├─ TerminalPromptBackend              │
                 │        ├─ WaylandOverlayBackend (Linux)      │
                 │        ├─ X11OverlayBackend (Linux)          │
                 │        └─ MockPromptBackend (tests)          │
                 │                                              │
                 │ AuditLog (audit.rs): SQLite WAL, SHA-256     │
                 └──────────────────────────────────────────────┘
```

## Approval flow

1. Validate the request. Invalid requests are logged and denied with `via: "fail_closed"`.
2. Append an `approval_request` entry with the summary, arguments, and effective timeout.
3. If halted, return `ABORT_TASK` with `via: "halted"`.
4. If an unexpired session grant matches `(task_id, addon, tool)`, return `ALLOW_SESSION` with `via: "session_grant"`.
5. Otherwise run the prompt backend on a worker thread and wait for an answer, the deadline, or a halt.
   - Answer: return it with `via: "prompt"`. `ALLOW_SESSION` also stores a grant and logs `session_grant`.
   - Deadline passed: `DENY` with `via: "timeout"`.
   - Backend unavailable or failed: `DENY` with `via: "fail_closed"`.
   - Halt while waiting: `ABORT_TASK` with `via: "halted"`.
6. Append a `decision` entry. Its sequence number and hash go into the response.

A late answer that arrives after a timeout or halt is ignored and never turns into an allow.

## Kill switch

`halt` writes the halted state to the `guard_state` table (`halted`, `reason`, `updated_at`), sets the halted flag, records the reason and time, revokes every session grant, wakes waiting prompts, signals open prompt backends to close, and logs a `halt` entry. `resume` writes the released state first, then clears the flag and logs `resume`. If the release cannot be written, the guard stays halted. Grants are not restored.

When the engine starts, it reads `guard_state`. If the stored state is halted, the daemon starts halted, so a restart does not release the kill switch. If the stored state cannot be read, the daemon starts halted (fail closed).

## Audit chain

Rows are appended in one immediate transaction that reads the previous `entry_hash`, computes the new hash, inserts the row, and updates the `audit_head` record.

`verify()` walks rows in `seq` order and checks:

- sequence numbers are contiguous from 1 (detects deletion in the middle and reordering),
- each `prev_hash` equals the previous `entry_hash`,
- each `entry_hash` matches the recomputed hash of the stored fields (detects edits),
- the `audit_head` record matches the last row (detects removal of entries from the end).

The first failure is reported with its sequence number.

## Concurrency

Each connection runs on its own thread. The audit log serializes writes through a mutex and SQLite transactions. Prompts from different requests may be open at the same time, except terminal prompts, which are serialized on one terminal.

## Platform notes

- Loopback HTTP works on Linux, macOS, and Windows.
- The Unix socket transport is compiled only on Unix (`#[cfg(unix)]`).
- The terminal prompt uses `/dev/tty` on Unix when it can be opened, and stdin/stderr otherwise.
- On Unix the terminal prompt reads its input descriptor directly with `poll(2)`, waking every 50 ms to check the deadline and the halt signal. No reader thread is left blocked after a timeout, so the next prompt works. On Windows a single long-lived reader thread feeds a channel, which avoids the same problem.
- Before each terminal prompt, input that arrived while no prompt was open is discarded, so a late answer to a timed-out prompt cannot answer the next request.

## Overlay

The overlay module has three parts:

- `overlay::render`: platform-independent layout, the 5x7 bitmap font, key mapping, and software rendering into a 32-bit pixel buffer. Built and tested on all three operating systems.
- `overlay::wayland` (Linux): connects with `wayland-client`, binds `zwlr_layer_shell_v1`, and creates a centered overlay-layer surface with exclusive keyboard interactivity. Frames are drawn into shared memory (`memfd`) and attached as `wl_shm` ARGB8888 buffers. Key events arrive as evdev codes.
- `overlay::x11` (Linux): connects with `x11rb`, creates a centered override-redirect window, grabs the keyboard, and draws with `PutImage`. Keys are mapped through the server keyboard mapping.

Both backends poll for events in short slices and close on a decision, the deadline, or a halt. If the overlay cannot be opened, the backend reports unavailable and the request is denied.

Backend selection for `--prompt auto`:

| Environment | Choice |
| --- | --- |
| Linux, `WAYLAND_DISPLAY` set | Wayland layer-shell overlay; if it cannot connect and `DISPLAY` is set, X11 overlay; then terminal if a terminal is available; else auto-deny |
| Linux, only `DISPLAY` set | X11 overlay; then terminal; else auto-deny |
| SSH session, headless, macOS, Windows | Terminal if a terminal is available; else auto-deny |

`--prompt overlay` tries the Wayland overlay, then the X11 overlay, and otherwise uses auto-deny.
