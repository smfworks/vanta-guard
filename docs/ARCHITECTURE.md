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

`halt` sets the halted flag, records the reason and time, revokes every session grant, wakes waiting prompts, and logs a `halt` entry. `resume` clears the flag and logs `resume`. Grants are not restored.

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
