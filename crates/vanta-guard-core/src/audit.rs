//! SQLite (WAL) audit log with a SHA-256 hash chain.
//!
//! Every approval request, decision, halt/resume event, session change, and tool
//! outcome is appended as one row. Each row stores `prev_hash` (the previous
//! row's `entry_hash`) and `entry_hash`, the SHA-256 of the canonical JSON of
//! all of its fields plus `prev_hash`. The first row links to [`GENESIS_HASH`].
//!
//! A separate `audit_head` row records the latest sequence number and hash, so
//! truncating the tail of the log is detected as well as edits, deletions in the
//! middle, and reordering. The head lives in the same database, so it detects
//! accidental damage and naive tampering; it is not a defense against an
//! attacker who can rewrite the whole database and recompute every hash. Keep
//! the database writable only by the user account that runs the daemon.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// `prev_hash` of the first entry: 64 hexadecimal zeroes.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Default maximum number of rows returned by a query.
pub const DEFAULT_QUERY_LIMIT: usize = 100;
/// Hard cap on rows returned by a query.
pub const MAX_QUERY_LIMIT: usize = 10_000;

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "invalid --since value '{0}': use a duration such as 30m, 1h, 7d, or an RFC 3339 timestamp"
    )]
    BadSince(String),
    #[error("audit database lock poisoned")]
    Poisoned,
}

/// Kind of audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    ApprovalRequest,
    Decision,
    Halt,
    Resume,
    SessionGrant,
    SessionClear,
    ToolOutcome,
}

impl EventType {
    pub fn as_str(self) -> &'static str {
        match self {
            EventType::ApprovalRequest => "approval_request",
            EventType::Decision => "decision",
            EventType::Halt => "halt",
            EventType::Resume => "resume",
            EventType::SessionGrant => "session_grant",
            EventType::SessionClear => "session_clear",
            EventType::ToolOutcome => "tool_outcome",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "approval_request" => Some(EventType::ApprovalRequest),
            "decision" => Some(EventType::Decision),
            "halt" => Some(EventType::Halt),
            "resume" => Some(EventType::Resume),
            "session_grant" => Some(EventType::SessionGrant),
            "session_clear" => Some(EventType::SessionClear),
            "tool_outcome" => Some(EventType::ToolOutcome),
            _ => None,
        }
    }
}

/// Fields supplied when appending an entry.
#[derive(Debug, Clone, Default)]
pub struct NewEntry {
    pub event_type: Option<EventType>,
    pub request_id: Option<String>,
    pub task_id: Option<String>,
    pub addon: Option<String>,
    pub tool: Option<String>,
    pub risk: Option<String>,
    pub decision: Option<String>,
    pub payload: Value,
}

impl NewEntry {
    pub fn new(event_type: EventType) -> Self {
        Self {
            event_type: Some(event_type),
            payload: Value::Null,
            ..Self::default()
        }
    }
}

/// One stored audit row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: i64,
    pub timestamp: String,
    pub event_type: String,
    pub request_id: Option<String>,
    pub task_id: Option<String>,
    pub addon: Option<String>,
    pub tool: Option<String>,
    pub risk: Option<String>,
    pub decision: Option<String>,
    pub payload_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Filters for [`AuditLog::query`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditQuery {
    /// Lower bound (inclusive) as a duration (`30m`, `1h`, `7d`) or RFC 3339 timestamp.
    pub since: Option<String>,
    pub addon: Option<String>,
    pub task_id: Option<String>,
    pub event_type: Option<String>,
    pub limit: Option<usize>,
}

/// Result of walking the hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub valid: bool,
    pub entries: i64,
    /// Sequence number where verification first failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Hash of the last verified entry.
    pub head_hash: String,
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Current UTC time as RFC 3339 with millisecond precision.
pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    seq: i64,
    timestamp: &str,
    event_type: &str,
    request_id: Option<&str>,
    task_id: Option<&str>,
    addon: Option<&str>,
    tool: Option<&str>,
    risk: Option<&str>,
    decision: Option<&str>,
    payload_json: &str,
    prev_hash: &str,
) -> String {
    // serde_json::Map is a BTreeMap by default, so keys are serialized in sorted order.
    let canonical = json!({
        "seq": seq,
        "timestamp": timestamp,
        "event_type": event_type,
        "request_id": request_id,
        "task_id": task_id,
        "addon": addon,
        "tool": tool,
        "risk": risk,
        "decision": decision,
        "payload_json": payload_json,
        "prev_hash": prev_hash,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

/// Parses `30s`, `15m`, `1h`, `7d`, `2w`, or an RFC 3339 timestamp into an RFC 3339 UTC lower bound.
pub fn parse_since(input: &str, now: DateTime<Utc>) -> Result<String, AuditError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(AuditError::BadSince(input.to_string()));
    }
    if let Ok(ts) = DateTime::parse_from_rfc3339(s) {
        return Ok(ts
            .with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Millis, true));
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: i64 = num
        .parse()
        .map_err(|_| AuditError::BadSince(input.to_string()))?;
    let dur = match unit {
        "s" => Duration::try_seconds(n),
        "m" => Duration::try_minutes(n),
        "h" => Duration::try_hours(n),
        "d" => Duration::try_days(n),
        "w" => Duration::try_weeks(n),
        _ => None,
    }
    .ok_or_else(|| AuditError::BadSince(input.to_string()))?;
    let bound = now
        .checked_sub_signed(dur)
        .ok_or_else(|| AuditError::BadSince(input.to_string()))?;
    Ok(bound.to_rfc3339_opts(SecondsFormat::Millis, true))
}

/// Kill-switch state persisted in the guard_state table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedGuardState {
    pub halted: bool,
    pub reason: Option<String>,
    pub updated_at: String,
}

/// Hash-chained audit log backed by SQLite in WAL mode.
pub struct AuditLog {
    conn: Mutex<Connection>,
    path: Option<String>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS audit_log (
    seq          INTEGER PRIMARY KEY,
    timestamp    TEXT NOT NULL,
    event_type   TEXT NOT NULL,
    request_id   TEXT,
    task_id      TEXT,
    addon        TEXT,
    tool         TEXT,
    risk         TEXT,
    decision     TEXT,
    payload_json TEXT NOT NULL,
    prev_hash    TEXT NOT NULL,
    entry_hash   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_addon ON audit_log(addon);
CREATE INDEX IF NOT EXISTS idx_audit_task ON audit_log(task_id);
CREATE TABLE IF NOT EXISTS audit_head (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    last_seq  INTEGER NOT NULL,
    last_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS guard_state (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    halted     INTEGER NOT NULL,
    reason     TEXT,
    updated_at TEXT NOT NULL
);
";

const SELECT_COLS: &str = "seq, timestamp, event_type, request_id, task_id, addon, tool, risk, decision, payload_json, prev_hash, entry_hash";

fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEntry> {
    Ok(AuditEntry {
        seq: row.get(0)?,
        timestamp: row.get(1)?,
        event_type: row.get(2)?,
        request_id: row.get(3)?,
        task_id: row.get(4)?,
        addon: row.get(5)?,
        tool: row.get(6)?,
        risk: row.get(7)?,
        decision: row.get(8)?,
        payload_json: row.get(9)?,
        prev_hash: row.get(10)?,
        entry_hash: row.get(11)?,
    })
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["", "-wal", "-shm"] {
        let p = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
        if p.exists() {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

fn fail(entries: i64, seq: i64, reason: String, head: &str) -> VerifyReport {
    VerifyReport {
        valid: false,
        entries,
        failed_seq: Some(seq),
        reason: Some(reason),
        head_hash: head.to_string(),
    }
}

impl AuditLog {
    /// Opens or creates the audit database at `path` in WAL mode.
    pub fn open(path: &Path) -> Result<Self, AuditError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let log = Self::init(conn, Some(path.display().to_string()))?;
        restrict_permissions(path)?;
        Ok(log)
    }

    /// Creates an in-memory audit log (tests).
    pub fn open_in_memory() -> Result<Self, AuditError> {
        Self::init(Connection::open_in_memory()?, None)
    }

    fn init(conn: Connection, path: Option<String>) -> Result<Self, AuditError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        conn.execute(
            "INSERT OR IGNORE INTO audit_head (id, last_seq, last_hash) VALUES (1, 0, ?1)",
            params![GENESIS_HASH],
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            path,
        })
    }

    /// Path of the database, or `None` for in-memory logs.
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, AuditError> {
        self.conn.lock().map_err(|_| AuditError::Poisoned)
    }

    /// Journal mode reported by SQLite (`wal` for file databases).
    pub fn journal_mode(&self) -> Result<String, AuditError> {
        let conn = self.lock()?;
        Ok(conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?)
    }

    /// Reads the persisted kill-switch state.
    ///
    /// Returns None when the state was never written. A stored row whose
    /// halted column is neither 0 nor 1 is reported as halted (fail closed).
    pub fn load_guard_state(&self) -> Result<Option<PersistedGuardState>, AuditError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT halted, reason, updated_at FROM guard_state WHERE id = 1",
                [],
                |r| {
                    let halted: i64 = r.get(0)?;
                    Ok(PersistedGuardState {
                        halted: halted != 0,
                        reason: r.get(1)?,
                        updated_at: r.get(2)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Writes the persisted kill-switch state (single row, id = 1).
    pub fn save_guard_state(
        &self,
        halted: bool,
        reason: Option<&str>,
        updated_at: &str,
    ) -> Result<(), AuditError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO guard_state (id, halted, reason, updated_at) VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET halted = excluded.halted, reason = excluded.reason, updated_at = excluded.updated_at",
            params![i64::from(halted), reason, updated_at],
        )?;
        Ok(())
    }

    /// Appends an entry, linking it to the current head. Returns the stored row.
    pub fn append(&self, entry: &NewEntry) -> Result<AuditEntry, AuditError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prev: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (prev_seq, prev_hash) = prev.unwrap_or((0, GENESIS_HASH.to_string()));
        let head_seq: i64 =
            tx.query_row("SELECT last_seq FROM audit_head WHERE id = 1", [], |r| {
                r.get(0)
            })?;
        // Never reuse a sequence number, even if tail rows were removed, so the gap stays visible.
        let seq = prev_seq.max(head_seq) + 1;
        let timestamp = now_rfc3339();
        let event_type = entry
            .event_type
            .map(EventType::as_str)
            .unwrap_or("unknown")
            .to_string();
        let payload_json = serde_json::to_string(&entry.payload)?;
        let entry_hash = compute_entry_hash(
            seq,
            &timestamp,
            &event_type,
            entry.request_id.as_deref(),
            entry.task_id.as_deref(),
            entry.addon.as_deref(),
            entry.tool.as_deref(),
            entry.risk.as_deref(),
            entry.decision.as_deref(),
            &payload_json,
            &prev_hash,
        );
        tx.execute(
            "INSERT INTO audit_log (seq, timestamp, event_type, request_id, task_id, addon, tool, risk, decision, payload_json, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                seq,
                timestamp,
                event_type,
                entry.request_id,
                entry.task_id,
                entry.addon,
                entry.tool,
                entry.risk,
                entry.decision,
                payload_json,
                prev_hash,
                entry_hash
            ],
        )?;
        tx.execute(
            "UPDATE audit_head SET last_seq = ?1, last_hash = ?2 WHERE id = 1",
            params![seq, entry_hash],
        )?;
        tx.commit()?;
        Ok(AuditEntry {
            seq,
            timestamp,
            event_type,
            request_id: entry.request_id.clone(),
            task_id: entry.task_id.clone(),
            addon: entry.addon.clone(),
            tool: entry.tool.clone(),
            risk: entry.risk.clone(),
            decision: entry.decision.clone(),
            payload_json,
            prev_hash,
            entry_hash,
        })
    }

    /// Number of stored rows.
    pub fn count(&self) -> Result<i64, AuditError> {
        let conn = self.lock()?;
        Ok(conn.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?)
    }

    /// Walks the whole chain in `seq` order and reports the first corrupted sequence number.
    pub fn verify(&self) -> Result<VerifyReport, AuditError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {SELECT_COLS} FROM audit_log ORDER BY seq ASC"
        ))?;
        let mut rows = stmt.query([])?;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut expected_seq: i64 = 1;
        let mut last_seq: i64 = 0;
        let mut count: i64 = 0;

        while let Some(row) = rows.next()? {
            let e = row_to_entry(row)?;
            count += 1;
            if e.seq != expected_seq {
                return Ok(fail(
                    count - 1,
                    e.seq,
                    format!(
                        "non-contiguous sequence: expected {expected_seq}, found {}",
                        e.seq
                    ),
                    &expected_prev,
                ));
            }
            if e.prev_hash != expected_prev {
                return Ok(fail(
                    count - 1,
                    e.seq,
                    "prev_hash does not match the previous entry_hash".to_string(),
                    &expected_prev,
                ));
            }
            let recomputed = compute_entry_hash(
                e.seq,
                &e.timestamp,
                &e.event_type,
                e.request_id.as_deref(),
                e.task_id.as_deref(),
                e.addon.as_deref(),
                e.tool.as_deref(),
                e.risk.as_deref(),
                e.decision.as_deref(),
                &e.payload_json,
                &e.prev_hash,
            );
            if recomputed != e.entry_hash {
                return Ok(fail(
                    count - 1,
                    e.seq,
                    "entry_hash does not match the stored fields".to_string(),
                    &expected_prev,
                ));
            }
            expected_prev = e.entry_hash;
            last_seq = e.seq;
            expected_seq += 1;
        }
        drop(rows);
        drop(stmt);

        let head: Option<(i64, String)> = conn
            .query_row(
                "SELECT last_seq, last_hash FROM audit_head WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match head {
            Some((hseq, hhash)) if hseq == last_seq && hhash == expected_prev => Ok(VerifyReport {
                valid: true,
                entries: count,
                failed_seq: None,
                reason: None,
                head_hash: expected_prev,
            }),
            Some((hseq, _)) => Ok(fail(
                count,
                hseq.max(last_seq + 1),
                format!(
                    "audit head records seq {hseq} but the last stored entry is seq {last_seq}; entries may have been removed from the end"
                ),
                &expected_prev,
            )),
            None => Ok(fail(
                count,
                last_seq,
                "audit head record is missing".to_string(),
                &expected_prev,
            )),
        }
    }

    /// Returns matching entries in ascending `seq` order, keeping the most recent `limit` rows.
    pub fn query(&self, q: &AuditQuery) -> Result<Vec<AuditEntry>, AuditError> {
        let since = match q.since.as_deref() {
            Some(s) => Some(parse_since(s, Utc::now())?),
            None => None,
        };
        let limit = q
            .limit
            .unwrap_or(DEFAULT_QUERY_LIMIT)
            .clamp(1, MAX_QUERY_LIMIT) as i64;
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {SELECT_COLS} FROM audit_log
             WHERE (?1 IS NULL OR timestamp >= ?1)
               AND (?2 IS NULL OR addon = ?2)
               AND (?3 IS NULL OR task_id = ?3)
               AND (?4 IS NULL OR event_type = ?4)
             ORDER BY seq DESC LIMIT ?5"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(
            params![since, q.addon, q.task_id, q.event_type, limit],
            row_to_entry,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out.reverse();
        Ok(out)
    }

    /// Runs raw SQL against the database. Test helper for tamper simulations.
    #[doc(hidden)]
    pub fn execute_raw_for_tests(&self, sql: &str) -> Result<(), AuditError> {
        let conn = self.lock()?;
        conn.execute_batch(sql)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(log: &AuditLog, n: usize) {
        for i in 0..n {
            let mut e = NewEntry::new(if i % 2 == 0 {
                EventType::ApprovalRequest
            } else {
                EventType::Decision
            });
            e.request_id = Some(format!("req-{i}"));
            e.task_id = Some(format!("task-{}", i % 2));
            e.addon = Some(
                if i % 3 == 0 {
                    "vanta-desk"
                } else {
                    "vanta-web"
                }
                .into(),
            );
            e.tool = Some("shell.exec".into());
            e.risk = Some("high".into());
            e.payload = json!({"i": i});
            log.append(&e).unwrap();
        }
    }

    fn seqs(v: &[AuditEntry]) -> Vec<i64> {
        v.iter().map(|e| e.seq).collect()
    }

    #[test]
    fn empty_log_verifies_and_uses_wal() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(&dir.path().join("audit.db")).unwrap();
        assert_eq!(log.journal_mode().unwrap(), "wal");
        let r = log.verify().unwrap();
        assert!(r.valid);
        assert_eq!(r.entries, 0);
        assert_eq!(r.head_hash, GENESIS_HASH);
    }

    #[test]
    fn chain_links_entries() {
        let log = AuditLog::open_in_memory().unwrap();
        seed(&log, 5);
        let all = log
            .query(&AuditQuery {
                limit: Some(100),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(all.len(), 5);
        assert_eq!(all[0].prev_hash, GENESIS_HASH);
        for w in all.windows(2) {
            assert_eq!(w[1].prev_hash, w[0].entry_hash);
            assert_eq!(w[1].seq, w[0].seq + 1);
        }
        let r = log.verify().unwrap();
        assert!(r.valid, "{r:?}");
        assert_eq!(r.entries, 5);
        assert_eq!(r.head_hash, all[4].entry_hash);
    }

    #[test]
    fn modified_row_fails_with_exact_seq() {
        let log = AuditLog::open_in_memory().unwrap();
        seed(&log, 5);
        log.execute_raw_for_tests("UPDATE audit_log SET decision = 'ALLOW_ONCE' WHERE seq = 3")
            .unwrap();
        let r = log.verify().unwrap();
        assert!(!r.valid);
        assert_eq!(r.failed_seq, Some(3));
    }

    #[test]
    fn modified_payload_fails_with_exact_seq() {
        let log = AuditLog::open_in_memory().unwrap();
        seed(&log, 4);
        log.execute_raw_for_tests(
            "UPDATE audit_log SET payload_json = '{\"forged\":true}' WHERE seq = 2",
        )
        .unwrap();
        let r = log.verify().unwrap();
        assert!(!r.valid);
        assert_eq!(r.failed_seq, Some(2));
    }

    #[test]
    fn deleted_middle_row_fails() {
        let log = AuditLog::open_in_memory().unwrap();
        seed(&log, 5);
        log.execute_raw_for_tests("DELETE FROM audit_log WHERE seq = 3")
            .unwrap();
        let r = log.verify().unwrap();
        assert!(!r.valid);
        assert_eq!(r.failed_seq, Some(4));
        assert!(r.reason.unwrap().contains("expected 3"));
    }

    #[test]
    fn deleted_tail_rows_are_detected() {
        let log = AuditLog::open_in_memory().unwrap();
        seed(&log, 5);
        log.execute_raw_for_tests("DELETE FROM audit_log WHERE seq >= 4")
            .unwrap();
        let r = log.verify().unwrap();
        assert!(!r.valid);
        assert_eq!(r.failed_seq, Some(5));
    }

    #[test]
    fn reordered_rows_fail() {
        let log = AuditLog::open_in_memory().unwrap();
        seed(&log, 4);
        log.execute_raw_for_tests(
            "UPDATE audit_log SET seq = 100 WHERE seq = 2;
             UPDATE audit_log SET seq = 2 WHERE seq = 3;
             UPDATE audit_log SET seq = 3 WHERE seq = 100;",
        )
        .unwrap();
        let r = log.verify().unwrap();
        assert!(!r.valid);
        assert_eq!(r.failed_seq, Some(2));
    }

    #[test]
    fn recomputed_hash_after_edit_still_breaks_next_link() {
        let log = AuditLog::open_in_memory().unwrap();
        seed(&log, 4);
        let all = log.query(&AuditQuery::default()).unwrap();
        let e = &all[1];
        let forged = compute_entry_hash(
            e.seq,
            &e.timestamp,
            &e.event_type,
            e.request_id.as_deref(),
            e.task_id.as_deref(),
            e.addon.as_deref(),
            e.tool.as_deref(),
            e.risk.as_deref(),
            Some("ALLOW_ONCE"),
            &e.payload_json,
            &e.prev_hash,
        );
        log.execute_raw_for_tests(&format!(
            "UPDATE audit_log SET decision = 'ALLOW_ONCE', entry_hash = '{forged}' WHERE seq = 2"
        ))
        .unwrap();
        let r = log.verify().unwrap();
        assert!(!r.valid);
        assert_eq!(r.failed_seq, Some(3));
    }

    #[test]
    fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("audit.db");
        {
            let log = AuditLog::open(&path).unwrap();
            seed(&log, 3);
        }
        let log = AuditLog::open(&path).unwrap();
        assert_eq!(log.count().unwrap(), 3);
        assert!(log.verify().unwrap().valid);
        seed(&log, 1);
        let r = log.verify().unwrap();
        assert!(r.valid);
        assert_eq!(r.entries, 4);
    }

    #[cfg(unix)]
    #[test]
    fn database_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let log = AuditLog::open(&path).unwrap();
        seed(&log, 1);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn query_filters_by_addon_task_and_limit() {
        let log = AuditLog::open_in_memory().unwrap();
        seed(&log, 6);
        let desk = log
            .query(&AuditQuery {
                addon: Some("vanta-desk".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(seqs(&desk), vec![1, 4]);
        let t1 = log
            .query(&AuditQuery {
                task_id: Some("task-1".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(seqs(&t1), vec![2, 4, 6]);
        let last2 = log
            .query(&AuditQuery {
                limit: Some(2),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(seqs(&last2), vec![5, 6]);
        let decisions = log
            .query(&AuditQuery {
                event_type: Some("decision".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(decisions.len(), 3);
    }

    #[test]
    fn since_parses_durations_and_rfc3339() {
        let now = DateTime::parse_from_rfc3339("2026-06-10T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(parse_since("1h", now).unwrap(), "2026-06-10T11:00:00.000Z");
        assert_eq!(parse_since("30m", now).unwrap(), "2026-06-10T11:30:00.000Z");
        assert_eq!(parse_since("7d", now).unwrap(), "2026-06-03T12:00:00.000Z");
        assert_eq!(parse_since("45s", now).unwrap(), "2026-06-10T11:59:15.000Z");
        assert_eq!(
            parse_since("2026-06-01T08:00:00-04:00", now).unwrap(),
            "2026-06-01T12:00:00.000Z"
        );
        for bad in ["", "h", "1y", "yesterday", "-3h", "99999999999999999999d"] {
            assert!(parse_since(bad, now).is_err(), "{bad}");
        }
    }

    #[test]
    fn query_since_excludes_older_entries() {
        let log = AuditLog::open_in_memory().unwrap();
        seed(&log, 2);
        log.execute_raw_for_tests(
            "UPDATE audit_log SET timestamp = '2000-01-01T00:00:00.000Z' WHERE seq = 1",
        )
        .unwrap();
        let recent = log
            .query(&AuditQuery {
                since: Some("1h".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(seqs(&recent), vec![2]);
        assert!(
            log.query(&AuditQuery {
                since: Some("bogus".into()),
                ..Default::default()
            })
            .is_err()
        );
    }
}
