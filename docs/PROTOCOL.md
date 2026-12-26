# Vanta Guard Protocol (`vanta.guard/v1`)

## Transports

| Transport | Endpoint | Authentication |
| --- | --- | --- |
| Loopback HTTP | `POST http://127.0.0.1:18791/rpc` | `Authorization: Bearer <token>` |
| Loopback HTTP | `GET http://127.0.0.1:18791/healthz` | none |
| Unix domain socket (Unix only) | newline-delimited JSON-RPC, one request per line | private user-owned directory, socket mode `0600`, matching peer user IDs |

Requests and responses use JSON-RPC 2.0:

```json
{"jsonrpc": "2.0", "id": 1, "method": "guard.status", "params": {}}
```

## Health

`GET /healthz` returns:

```json
{"status": "ok", "protocol": "vanta.guard/v1", "version": "0.1.0", "halted": false, "audit_entries": 0, "pending_prompts": 0, "session_grants_count": 0, "indicator": "idle"}
```

`status` is `halted` while the kill switch is engaged. `indicator` is `halted`, `pending` (at least one prompt is waiting for a human), or `idle`.

## Approval request

| Field | Type | Notes |
| --- | --- | --- |
| `request_id` | string | UUID v4 |
| `task_id` | string | Task the action belongs to |
| `addon` | string | Requesting addon, for example `vanta-desk` |
| `tool` | string | Tool name, for example `shell.exec` |
| `risk` | `low` \| `medium` \| `high` | |
| `summary` | string | Human-readable description |
| `arguments` | any JSON | Raw tool arguments |
| `timeout_secs` | integer, optional | Overrides the daemon timeout; clamped to 1-600 |

```json
{
  "request_id": "6f1c2a4e-8b3d-4c5e-9f70-1a2b3c4d5e6f",
  "task_id": "task-123",
  "addon": "vanta-desk",
  "tool": "shell.exec",
  "risk": "high",
  "summary": "Delete temporary files",
  "arguments": {"count": 14}
}
```

## Decisions

| Decision | Meaning |
| --- | --- |
| `ALLOW_ONCE` | Allow this exact call |
| `ALLOW_SESSION` | Allow, and grant `(task_id, addon, tool)` for the session |
| `DENY` | Refuse this call; the agent may adapt |
| `ABORT_TASK` | Stop the active task |

## Approval response

| Field | Type | Notes |
| --- | --- | --- |
| `protocol` | string | Always `vanta.guard/v1` |
| `request_id` | string | Echo of the request |
| `decision` | decision | |
| `reason` | string | Human-readable explanation |
| `audit_id` | integer | Sequence number of the decision's audit entry |
| `audit_hash` | string | `entry_hash` of that entry |
| `decided_at` | string | RFC 3339 UTC |
| `via` | string | `session_grant`, `prompt`, `timeout`, `halted`, or `fail_closed` |

```json
{
  "protocol": "vanta.guard/v1",
  "request_id": "6f1c2a4e-8b3d-4c5e-9f70-1a2b3c4d5e6f",
  "decision": "DENY",
  "reason": "no answer within 60s; denied",
  "audit_id": 12,
  "audit_hash": "…",
  "decided_at": "2026-01-01T12:00:00.000Z",
  "via": "timeout"
}
```

A session grant match returns `decision: "ALLOW_SESSION"` with `via: "session_grant"`.

## Methods

| Method | Params | Result |
| --- | --- | --- |
| `guard.doctor` | none | Platform, bind, socket, audit database, backend, audit validity |
| `guard.status` | none | Halt state, backend, timeout, pending prompts, session grants and their count, `indicator`, audit counts |
| `guard.approve` | approval request | Approval response |
| `guard.halt` | `reason` (optional) | Halt state |
| `guard.resume` | `reason` (optional) | Halt state |
| `guard.audit.verify` | none | `{valid, entries, failed_seq?, reason?, head_hash}` |
| `guard.audit.query` | `since`, `addon`, `task_id`, `event_type`, `limit` (all optional) | Audit entries, oldest first |
| `guard.audit.outcome` | `{request_id, task_id, addon, tool, status, exit_code?, detail?}` | `{audit_id, audit_hash}` |
| `guard.session.clear` | `task_id` (optional) | `{removed}` |

`since` accepts `30s`, `15m`, `1h`, `7d`, `2w`, or an RFC 3339 timestamp.

Errors use JSON-RPC codes: `-32700` parse error, `-32600` invalid request, `-32601` method not found, `-32602` invalid params, `-32000` internal error. A malformed `guard.approve` body returns `-32602`; a well-formed request that fails validation returns a `DENY` response with `via: "fail_closed"`.

## Audit entries

Each row has `seq`, `timestamp`, `event_type`, `request_id`, `task_id`, `addon`, `tool`, `risk`, `decision`, `payload_json`, `prev_hash`, and `entry_hash`.

`event_type` is one of `approval_request`, `decision`, `halt`, `resume`, `session_grant`, `session_clear`, `tool_outcome`.

`entry_hash = SHA-256(canonical_json({seq, timestamp, event_type, request_id, task_id, addon, tool, risk, decision, payload_json, prev_hash}))`, with object keys sorted. The first entry's `prev_hash` is 64 zeroes.

## Kill switch persistence

The kill switch state is stored in the `guard_state` table of the audit database. While halted, every `guard.approve` returns `ABORT_TASK` with `via: "halted"`, including after the daemon restarts, until `guard.resume` is called.

## Status bar formats

`vanta-guard status --format waybar` prints one JSON line with `text`, `tooltip`, and `class` (`idle`, `pending`, `halted`, or `unreachable`). It exits 0 when the daemon is unreachable and reports `class: "unreachable"`.

`vanta-guard status --format polybar` prints `GUARD OK`, `GUARD PENDING (N)`, `GUARD HALTED`, or `GUARD OFF`, and exits 0 when the daemon is unreachable.
