//! Policy and session engine: kill switch, session grants, timeouts, and audit recording.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::{
    AuditEntry, AuditError, AuditLog, AuditQuery, EventType, NewEntry, VerifyReport,
};
use crate::prompt::{PromptBackend, PromptOutcome};
use crate::protocol::{
    ApprovalRequest, ApprovalResponse, DEFAULT_TIMEOUT_SECS, Decision, PROTOCOL, SessionKey,
    ToolOutcome, Via, clamp_timeout_secs,
};

#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error("internal lock poisoned")]
    Poisoned,
}

/// Status indicator name for the current halt and pending state.
pub fn indicator_for(halted: bool, pending_prompts: usize) -> &'static str {
    if halted {
        "halted"
    } else if pending_prompts > 0 {
        "pending"
    } else {
        "idle"
    }
}

/// Engine configuration.
#[derive(Debug, Clone)]
pub struct GuardConfig {
    /// Default prompt timeout in seconds (clamped to safe bounds).
    pub timeout_secs: u64,
    /// Optional lifetime of an `ALLOW_SESSION` grant.
    pub session_ttl: Option<Duration>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            session_ttl: None,
        }
    }
}

/// Kill switch state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltState {
    pub halted: bool,
    pub reason: Option<String>,
    pub since: Option<String>,
}

/// One active session grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGrantInfo {
    pub task_id: String,
    pub addon: String,
    pub tool: String,
    pub granted_at: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone)]
struct Grant {
    granted_at: String,
    expires: Option<(Instant, String)>,
}

/// Snapshot returned by `guard.status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub protocol: String,
    pub version: String,
    pub halted: bool,
    pub halt_reason: Option<String>,
    pub halted_since: Option<String>,
    pub prompt_backend: String,
    pub timeout_secs: u64,
    pub pending_prompts: usize,
    pub session_grants_count: usize,
    pub session_grants: Vec<SessionGrantInfo>,
    /// One of halted, pending, or idle.
    pub indicator: String,
    pub audit_entries: i64,
    pub audit_valid: bool,
}

/// Result of recording a tool outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutcomeReceipt {
    pub audit_id: i64,
    pub audit_hash: String,
}

/// The approval engine shared by every transport.
pub struct GuardEngine {
    audit: Arc<AuditLog>,
    backend: Arc<dyn PromptBackend>,
    config: GuardConfig,
    halted: AtomicBool,
    halt_info: RwLock<(Option<String>, Option<String>)>,
    grants: Mutex<HashMap<SessionKey, Grant>>,
    halt_signal: (Mutex<u64>, Condvar),
    pending: AtomicUsize,
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn clean_reason(reason: Option<String>, fallback: &str) -> String {
    let r = reason.unwrap_or_default();
    let r: String = r.chars().filter(|c| !c.is_control()).take(512).collect();
    if r.trim().is_empty() {
        fallback.to_string()
    } else {
        r
    }
}

struct PendingGuard<'a>(&'a AtomicUsize);

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl GuardEngine {
    /// Creates an engine and restores the persisted kill-switch state.
    ///
    /// If the persisted state cannot be read, the engine starts halted (fail closed).
    pub fn new(audit: Arc<AuditLog>, backend: Arc<dyn PromptBackend>, config: GuardConfig) -> Self {
        let config = GuardConfig {
            timeout_secs: clamp_timeout_secs(config.timeout_secs),
            session_ttl: config.session_ttl,
        };
        let engine = Self {
            audit,
            backend,
            config,
            halted: AtomicBool::new(false),
            halt_info: RwLock::new((None, None)),
            grants: Mutex::new(HashMap::new()),
            halt_signal: (Mutex::new(0), Condvar::new()),
            pending: AtomicUsize::new(0),
        };
        engine.restore_halt_state();
        engine
    }

    /// Restores the kill switch from the persisted guard state table.
    fn restore_halt_state(&self) {
        match self.audit.load_guard_state() {
            Ok(Some(state)) if state.halted => {
                self.halted.store(true, Ordering::SeqCst);
                if let Ok(mut info) = self.halt_info.write() {
                    *info = (state.reason, Some(state.updated_at));
                }
            }
            Ok(_) => {}
            Err(_) => {
                // Unreadable state: stay halted until an operator runs resume.
                self.halted.store(true, Ordering::SeqCst);
                if let Ok(mut info) = self.halt_info.write() {
                    *info = (
                        Some("persisted kill-switch state could not be read".to_string()),
                        Some(crate::audit::now_rfc3339()),
                    );
                }
            }
        }
    }

    pub fn audit(&self) -> &Arc<AuditLog> {
        &self.audit
    }

    pub fn config(&self) -> &GuardConfig {
        &self.config
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.name()
    }

    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    pub fn halt_state(&self) -> Result<HaltState, GuardError> {
        let info = self.halt_info.read().map_err(|_| GuardError::Poisoned)?;
        Ok(HaltState {
            halted: self.is_halted(),
            reason: info.0.clone(),
            since: info.1.clone(),
        })
    }

    fn request_entry(req: &ApprovalRequest, event: EventType) -> NewEntry {
        let mut e = NewEntry::new(event);
        e.request_id = Some(req.request_id.clone());
        e.task_id = Some(req.task_id.clone());
        e.addon = Some(req.addon.clone());
        e.tool = Some(req.tool.clone());
        e.risk = Some(req.risk.as_str().to_string());
        e
    }

    fn finish(
        &self,
        req: &ApprovalRequest,
        decision: Decision,
        via: Via,
        reason: String,
        extra: serde_json::Value,
    ) -> Result<ApprovalResponse, GuardError> {
        let mut e = Self::request_entry(req, EventType::Decision);
        e.decision = Some(decision.as_str().to_string());
        e.payload = json!({"via": via.as_str(), "reason": reason, "detail": extra});
        let row = self.audit.append(&e)?;
        Ok(ApprovalResponse {
            protocol: PROTOCOL.to_string(),
            request_id: req.request_id.clone(),
            decision,
            reason,
            audit_id: row.seq,
            audit_hash: row.entry_hash,
            decided_at: row.timestamp,
            via,
        })
    }

    fn lookup_grant(&self, key: &SessionKey) -> Result<bool, GuardError> {
        let mut grants = self.grants.lock().map_err(|_| GuardError::Poisoned)?;
        match grants.get(key) {
            Some(g) => {
                if let Some((exp, _)) = &g.expires
                    && Instant::now() >= *exp
                {
                    grants.remove(key);
                    Ok(false)
                } else {
                    Ok(true)
                }
            }
            None => Ok(false),
        }
    }

    /// Evaluates one approval request. Always returns a decision; failures deny.
    pub fn approve(&self, req: ApprovalRequest) -> Result<ApprovalResponse, GuardError> {
        if let Err(err) = req.validate() {
            let mut e = NewEntry::new(EventType::ApprovalRequest);
            e.request_id = Some(req.request_id.chars().take(64).collect());
            e.payload = json!({"valid": false, "error": err.to_string()});
            self.audit.append(&e)?;
            return self.finish(
                &req,
                Decision::Deny,
                Via::FailClosed,
                format!("invalid approval request: {err}"),
                json!({}),
            );
        }

        let timeout_secs = req.effective_timeout_secs(self.config.timeout_secs);
        let mut e = Self::request_entry(&req, EventType::ApprovalRequest);
        e.payload = json!({
            "summary": req.summary,
            "arguments": req.arguments,
            "timeout_secs": timeout_secs,
        });
        self.audit.append(&e)?;

        // Serialize authorization and grant changes with both state transitions.
        let transition = self
            .halt_signal
            .0
            .lock()
            .map_err(|_| GuardError::Poisoned)?;
        let epoch = *transition;
        if self.is_halted() {
            let state = self.halt_state()?;
            return self.finish(
                &req,
                Decision::AbortTask,
                Via::Halted,
                clean_reason(state.reason, "guard is halted"),
                json!({"halted_since": state.since}),
            );
        }

        let key = req.session_key();
        if self.lookup_grant(&key)? {
            return self.finish(
                &req,
                Decision::AllowSession,
                Via::SessionGrant,
                "allowed by an active session grant".to_string(),
                json!({"scope": key}),
            );
        }

        drop(transition);
        let timeout = Duration::from_secs(timeout_secs);
        self.pending.fetch_add(1, Ordering::SeqCst);
        let outcome = {
            let _pending = PendingGuard(&self.pending);
            self.prompt_with_halt(&req, timeout, epoch)
        };

        let transition = self
            .halt_signal
            .0
            .lock()
            .map_err(|_| GuardError::Poisoned)?;
        // A halt that happened while the prompt was open wins over any answer.
        if self.is_halted() || *transition != epoch {
            let state = self.halt_state()?;
            return self.finish(
                &req,
                Decision::AbortTask,
                Via::Halted,
                clean_reason(state.reason, "guard was halted while the prompt was open"),
                json!({"halted_since": state.since}),
            );
        }

        match outcome {
            Some(PromptOutcome::Answered { decision, reason }) => {
                let pending_grant = if decision == Decision::AllowSession {
                    let granted_at = crate::audit::now_rfc3339();
                    let expires = self.config.session_ttl.map(|ttl| {
                        let at = Utc::now()
                            + chrono::Duration::from_std(ttl).unwrap_or(chrono::Duration::zero());
                        (Instant::now() + ttl, rfc3339(at))
                    });
                    let expires_at = expires.as_ref().map(|(_, s)| s.clone());
                    let grant = Grant {
                        granted_at: granted_at.clone(),
                        expires,
                    };
                    let mut g = Self::request_entry(&req, EventType::SessionGrant);
                    g.decision = Some(Decision::AllowSession.as_str().to_string());
                    g.payload =
                        json!({"scope": key, "granted_at": granted_at, "expires_at": expires_at});
                    self.audit.append(&g)?;
                    Some(grant)
                } else {
                    None
                };
                let response = self.finish(
                    &req,
                    decision,
                    Via::Prompt,
                    clean_reason(reason, "answered at prompt"),
                    json!({"backend": self.backend.name()}),
                )?;
                if let Some(grant) = pending_grant {
                    self.grants
                        .lock()
                        .map_err(|_| GuardError::Poisoned)?
                        .insert(key, grant);
                }
                Ok(response)
            }
            Some(PromptOutcome::TimedOut) | None => self.finish(
                &req,
                Decision::Deny,
                Via::Timeout,
                format!("no answer within {timeout_secs}s; denied"),
                json!({"timeout_secs": timeout_secs}),
            ),
            Some(PromptOutcome::Unavailable(why)) => self.finish(
                &req,
                Decision::Deny,
                Via::FailClosed,
                format!("approval unavailable: {why}"),
                json!({"backend": self.backend.name()}),
            ),
        }
    }

    /// Runs the backend on a worker thread and waits for the answer, the deadline, or a halt.
    fn prompt_with_halt(
        &self,
        req: &ApprovalRequest,
        timeout: Duration,
        epoch: u64,
    ) -> Option<PromptOutcome> {
        let deadline = Instant::now() + timeout;
        let (tx, rx) = std::sync::mpsc::channel();
        let backend = Arc::clone(&self.backend);
        let owned = req.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancelled);
        std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                backend.prompt_until(&owned, timeout, &|| worker_cancel.load(Ordering::SeqCst))
            }))
            .unwrap_or_else(|_| PromptOutcome::Unavailable("prompt backend panicked".to_string()));
            let _ = tx.send((Instant::now(), result));
        });

        let (lock, cv) = &self.halt_signal;
        let mut guard = lock.lock().ok()?;
        loop {
            if let Ok((answered_at, outcome)) = rx.try_recv() {
                // An answer that arrives after the deadline does not count.
                if answered_at >= deadline {
                    return None;
                }
                return Some(outcome);
            }
            if *guard != epoch || self.is_halted() {
                cancelled.store(true, Ordering::SeqCst);
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                cancelled.store(true, Ordering::SeqCst);
                return None;
            }
            let slice = (deadline - now).min(Duration::from_millis(50));
            let (g, _) = cv.wait_timeout(guard, slice).ok()?;
            guard = g;
        }
    }

    /// Engages the kill switch, revokes all session grants, and logs the event.
    pub fn halt(&self, reason: Option<String>) -> Result<HaltState, GuardError> {
        let mut transition = self
            .halt_signal
            .0
            .lock()
            .map_err(|_| GuardError::Poisoned)?;
        let reason = clean_reason(reason, "halted by operator");
        let since = crate::audit::now_rfc3339();
        // Persist first so a crash right after halt still restarts halted.
        let persisted = self
            .audit
            .save_guard_state(true, Some(&reason), &since)
            .map_err(GuardError::from);
        let already = self.halted.swap(true, Ordering::SeqCst);
        {
            let mut info = self.halt_info.write().map_err(|_| GuardError::Poisoned)?;
            *info = (Some(reason.clone()), Some(since.clone()));
        }
        let revoked = {
            let mut grants = self.grants.lock().map_err(|_| GuardError::Poisoned)?;
            let n = grants.len();
            grants.clear();
            n
        };
        *transition += 1;
        self.halt_signal.1.notify_all();
        let mut e = NewEntry::new(EventType::Halt);
        e.payload = json!({"reason": reason, "already_halted": already, "revoked_grants": revoked});
        self.audit.append(&e)?;
        persisted?;
        self.halt_state()
    }

    /// Releases the kill switch. Session grants are not restored.
    pub fn resume(&self, reason: Option<String>) -> Result<HaltState, GuardError> {
        let _transition = self
            .halt_signal
            .0
            .lock()
            .map_err(|_| GuardError::Poisoned)?;
        // Persist the release before clearing memory; if it fails, stay halted.
        let at = crate::audit::now_rfc3339();
        self.audit.save_guard_state(false, None, &at)?;
        let was_halted = self.halted.swap(false, Ordering::SeqCst);
        if was_halted {
            let mut info = self.halt_info.write().map_err(|_| GuardError::Poisoned)?;
            *info = (None, None);
        }
        let mut e = NewEntry::new(EventType::Resume);
        e.payload = json!({"reason": clean_reason(reason, "resumed by operator"), "was_halted": was_halted});
        self.audit.append(&e)?;
        self.halt_state()
    }

    /// Clears session grants, optionally restricted to one task. Returns the number removed.
    pub fn clear_sessions(&self, task_id: Option<&str>) -> Result<usize, GuardError> {
        let _transition = self
            .halt_signal
            .0
            .lock()
            .map_err(|_| GuardError::Poisoned)?;
        let removed = {
            let mut grants = self.grants.lock().map_err(|_| GuardError::Poisoned)?;
            let before = grants.len();
            match task_id {
                Some(t) => grants.retain(|k, _| k.task_id != t),
                None => grants.clear(),
            }
            before - grants.len()
        };
        let mut e = NewEntry::new(EventType::SessionClear);
        e.task_id = task_id.map(str::to_string);
        e.payload = json!({"removed": removed});
        self.audit.append(&e)?;
        Ok(removed)
    }

    /// Lists active (non-expired) session grants.
    pub fn session_grants(&self) -> Result<Vec<SessionGrantInfo>, GuardError> {
        let mut grants = self.grants.lock().map_err(|_| GuardError::Poisoned)?;
        let now = Instant::now();
        grants.retain(|_, g| g.expires.as_ref().is_none_or(|(exp, _)| now < *exp));
        let mut out: Vec<SessionGrantInfo> = grants
            .iter()
            .map(|(k, g)| SessionGrantInfo {
                task_id: k.task_id.clone(),
                addon: k.addon.clone(),
                tool: k.tool.clone(),
                granted_at: g.granted_at.clone(),
                expires_at: g.expires.as_ref().map(|(_, s)| s.clone()),
            })
            .collect();
        out.sort_by(|a, b| (&a.task_id, &a.addon, &a.tool).cmp(&(&b.task_id, &b.addon, &b.tool)));
        Ok(out)
    }

    /// Records the outcome of a tool execution.
    pub fn record_outcome(&self, outcome: &ToolOutcome) -> Result<OutcomeReceipt, GuardError> {
        let mut e = NewEntry::new(EventType::ToolOutcome);
        e.request_id = Some(outcome.request_id.clone());
        e.task_id = Some(outcome.task_id.clone());
        e.addon = Some(outcome.addon.clone());
        e.tool = Some(outcome.tool.clone());
        e.payload = json!({
            "status": outcome.status,
            "exit_code": outcome.exit_code,
            "detail": outcome.detail,
        });
        let row = self.audit.append(&e)?;
        Ok(OutcomeReceipt {
            audit_id: row.seq,
            audit_hash: row.entry_hash,
        })
    }

    pub fn status(&self) -> Result<StatusReport, GuardError> {
        let halt = self.halt_state()?;
        let verify = self.audit.verify()?;
        let pending_prompts = self.pending.load(Ordering::SeqCst);
        let session_grants = self.session_grants()?;
        Ok(StatusReport {
            protocol: PROTOCOL.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            halted: halt.halted,
            halt_reason: halt.reason,
            halted_since: halt.since,
            prompt_backend: self.backend.name().to_string(),
            timeout_secs: self.config.timeout_secs,
            pending_prompts,
            session_grants_count: session_grants.len(),
            session_grants,
            indicator: indicator_for(halt.halted, pending_prompts).to_string(),
            audit_entries: self.audit.count()?,
            audit_valid: verify.valid,
        })
    }

    pub fn verify(&self) -> Result<VerifyReport, GuardError> {
        Ok(self.audit.verify()?)
    }

    pub fn query(&self, q: &AuditQuery) -> Result<Vec<AuditEntry>, GuardError> {
        Ok(self.audit.query(q)?)
    }
}
