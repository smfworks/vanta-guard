//! JSON-RPC 2.0 dispatch for `vanta.guard/v1`.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::audit::AuditQuery;
use crate::engine::GuardEngine;
use crate::protocol::{ApprovalRequest, PROTOCOL, ToolOutcome};

/// Supported RPC methods.
pub const METHODS: [&str; 9] = [
    "guard.doctor",
    "guard.status",
    "guard.approve",
    "guard.halt",
    "guard.resume",
    "guard.audit.verify",
    "guard.audit.query",
    "guard.audit.outcome",
    "guard.session.clear",
];

#[derive(Debug, Deserialize)]
struct RpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct RpcError {
    code: i64,
    message: String,
}

fn error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": RpcError { code, message: message.into() }})
}

fn ok(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn opt_string(params: &Value, key: &str) -> Option<String> {
    params.get(key).and_then(Value::as_str).map(str::to_string)
}

/// Static facts about the running daemon, supplied by the server.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DoctorInfo {
    pub bind: Option<String>,
    pub socket: Option<String>,
    pub audit_db: Option<String>,
    pub token_configured: bool,
}

/// Handles one JSON-RPC request body and returns the response body.
pub fn handle_rpc(engine: &GuardEngine, doctor: &DoctorInfo, body: &[u8]) -> Value {
    let req: RpcRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return error(Value::Null, -32700, format!("parse error: {e}")),
    };
    let id = req.id.clone();
    if let Some(v) = &req.jsonrpc
        && v != "2.0"
    {
        return error(id, -32600, "jsonrpc must be \"2.0\"");
    }
    let params = if req.params.is_null() {
        json!({})
    } else {
        req.params.clone()
    };

    let result: Result<Value, (i64, String)> = match req.method.as_str() {
        "guard.doctor" => (|| {
            let status = engine.status().map_err(|e| (-32000, e.to_string()))?;
            Ok(json!({
                "protocol": PROTOCOL,
                "version": env!("CARGO_PKG_VERSION"),
                "platform": {"os": std::env::consts::OS, "arch": std::env::consts::ARCH},
                "bind": doctor.bind,
                "socket": doctor.socket,
                "audit_db": doctor.audit_db,
                "token_configured": doctor.token_configured,
                "prompt_backend": status.prompt_backend,
                "halted": status.halted,
                "audit_entries": status.audit_entries,
                "audit_valid": status.audit_valid,
                "methods": METHODS,
            }))
        })(),
        "guard.status" => engine
            .status()
            .map_err(|e| (-32000, e.to_string()))
            .and_then(|s| serde_json::to_value(s).map_err(|e| (-32000, e.to_string()))),
        "guard.approve" => {
            let parsed: Result<ApprovalRequest, _> = serde_json::from_value(params.clone());
            match parsed {
                Ok(r) => engine
                    .approve(r)
                    .map_err(|e| (-32000, e.to_string()))
                    .and_then(|r| serde_json::to_value(r).map_err(|e| (-32000, e.to_string()))),
                Err(e) => Err((-32602, format!("invalid approval request: {e}"))),
            }
        }
        "guard.halt" => engine
            .halt(opt_string(&params, "reason"))
            .map_err(|e| (-32000, e.to_string()))
            .and_then(|s| serde_json::to_value(s).map_err(|e| (-32000, e.to_string()))),
        "guard.resume" => engine
            .resume(opt_string(&params, "reason"))
            .map_err(|e| (-32000, e.to_string()))
            .and_then(|s| serde_json::to_value(s).map_err(|e| (-32000, e.to_string()))),
        "guard.audit.verify" => engine
            .verify()
            .map_err(|e| (-32000, e.to_string()))
            .and_then(|s| serde_json::to_value(s).map_err(|e| (-32000, e.to_string()))),
        "guard.audit.query" => {
            let q: Result<AuditQuery, _> = serde_json::from_value(params.clone());
            match q {
                Ok(q) => engine
                    .query(&q)
                    .map_err(|e| (-32602, e.to_string()))
                    .and_then(|s| serde_json::to_value(s).map_err(|e| (-32000, e.to_string()))),
                Err(e) => Err((-32602, format!("invalid query: {e}"))),
            }
        }
        "guard.audit.outcome" => {
            let o: Result<ToolOutcome, _> = serde_json::from_value(params.clone());
            match o {
                Ok(o) => engine
                    .record_outcome(&o)
                    .map_err(|e| (-32000, e.to_string()))
                    .and_then(|s| serde_json::to_value(s).map_err(|e| (-32000, e.to_string()))),
                Err(e) => Err((-32602, format!("invalid tool outcome: {e}"))),
            }
        }
        "guard.session.clear" => {
            let task = opt_string(&params, "task_id");
            engine
                .clear_sessions(task.as_deref())
                .map(|n| json!({"removed": n}))
                .map_err(|e| (-32000, e.to_string()))
        }
        other => Err((-32601, format!("method not found: {other}"))),
    };

    match result {
        Ok(v) => ok(id, v),
        Err((code, msg)) => error(id, code, msg),
    }
}

/// Shared engine handle type used by transports.
pub type SharedEngine = Arc<GuardEngine>;
