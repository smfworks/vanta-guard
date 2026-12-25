//! `vanta.guard/v1` protocol types.
//!
//! The wire format uses the exact uppercase decision strings from the Vanta Guard
//! specification: `ALLOW_ONCE`, `ALLOW_SESSION`, `DENY`, and `ABORT_TASK`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Protocol identifier carried by every response.
pub const PROTOCOL: &str = "vanta.guard/v1";

/// Default time a prompt may wait for a human answer, in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// Smallest accepted prompt timeout, in seconds.
pub const MIN_TIMEOUT_SECS: u64 = 1;
/// Largest accepted prompt timeout, in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 600;

/// Largest accepted length for identifier-like string fields.
pub const MAX_ID_LEN: usize = 256;
/// Largest accepted length for the human-readable summary.
pub const MAX_SUMMARY_LEN: usize = 4096;
/// Largest accepted serialized size of the raw arguments.
pub const MAX_ARGUMENTS_BYTES: usize = 64 * 1024;

/// Clamps a timeout to the safe bounds `[MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS]`.
pub fn clamp_timeout_secs(secs: u64) -> u64 {
    secs.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS)
}

/// Risk level of the requested action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Low,
    Medium,
    High,
}

impl Risk {
    pub fn as_str(self) -> &'static str {
        match self {
            Risk::Low => "low",
            Risk::Medium => "medium",
            Risk::High => "high",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Risk::Low),
            "medium" => Some(Risk::Medium),
            "high" => Some(Risk::High),
            _ => None,
        }
    }
}

/// Human decision for an approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Decision {
    #[serde(rename = "ALLOW_ONCE")]
    AllowOnce,
    #[serde(rename = "ALLOW_SESSION")]
    AllowSession,
    #[serde(rename = "DENY")]
    Deny,
    #[serde(rename = "ABORT_TASK")]
    AbortTask,
}

impl Decision {
    pub const ALL: [Decision; 4] = [
        Decision::AllowOnce,
        Decision::AllowSession,
        Decision::Deny,
        Decision::AbortTask,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Decision::AllowOnce => "ALLOW_ONCE",
            Decision::AllowSession => "ALLOW_SESSION",
            Decision::Deny => "DENY",
            Decision::AbortTask => "ABORT_TASK",
        }
    }

    /// Parses an exact uppercase decision string.
    pub fn parse(s: &str) -> Option<Self> {
        Decision::ALL.into_iter().find(|d| d.as_str() == s)
    }

    /// True when the decision permits the action to run.
    pub fn is_allow(self) -> bool {
        matches!(self, Decision::AllowOnce | Decision::AllowSession)
    }
}

/// How a decision was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// A previous `ALLOW_SESSION` grant matched `(task_id, addon, tool)`.
    SessionGrant,
    /// A prompt backend answered.
    Prompt,
    /// No answer arrived before the timeout; denied.
    Timeout,
    /// The global kill switch was engaged.
    Halted,
    /// The request was invalid or the guard could not decide safely; denied.
    FailClosed,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::SessionGrant => "session_grant",
            Via::Prompt => "prompt",
            Via::Timeout => "timeout",
            Via::Halted => "halted",
            Via::FailClosed => "fail_closed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "session_grant" => Some(Via::SessionGrant),
            "prompt" => Some(Via::Prompt),
            "timeout" => Some(Via::Timeout),
            "halted" => Some(Via::Halted),
            "fail_closed" => Some(Via::FailClosed),
            _ => None,
        }
    }
}

/// An approval request sent by the control plane before an elevated action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// UUID v4 chosen by the caller.
    pub request_id: String,
    pub task_id: String,
    pub addon: String,
    pub tool: String,
    pub risk: Risk,
    pub summary: String,
    #[serde(default)]
    pub arguments: Value,
    /// Optional prompt timeout. Defaults to the daemon timeout and is clamped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

/// Why an approval request was rejected as invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("request_id must be a UUID v4")]
    BadRequestId,
    #[error(
        "{field} must be a non-empty string of at most {max} characters without control characters"
    )]
    BadField { field: &'static str, max: usize },
    #[error(
        "summary must be at most {MAX_SUMMARY_LEN} characters and contain no control characters other than newline or tab"
    )]
    BadSummary,
    #[error("arguments exceed {MAX_ARGUMENTS_BYTES} bytes")]
    ArgumentsTooLarge,
}

fn valid_id(field: &'static str, value: &str) -> Result<(), RequestError> {
    let ok = !value.trim().is_empty()
        && value.chars().count() <= MAX_ID_LEN
        && !value.chars().any(char::is_control);
    if ok {
        Ok(())
    } else {
        Err(RequestError::BadField {
            field,
            max: MAX_ID_LEN,
        })
    }
}

impl ApprovalRequest {
    /// Validates identifiers, summary, and argument size.
    pub fn validate(&self) -> Result<(), RequestError> {
        let parsed = Uuid::parse_str(&self.request_id).map_err(|_| RequestError::BadRequestId)?;
        if parsed.get_version_num() != 4 {
            return Err(RequestError::BadRequestId);
        }
        valid_id("task_id", &self.task_id)?;
        valid_id("addon", &self.addon)?;
        valid_id("tool", &self.tool)?;
        if self.summary.chars().count() > MAX_SUMMARY_LEN
            || self
                .summary
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(RequestError::BadSummary);
        }
        let size = serde_json::to_vec(&self.arguments)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        if size > MAX_ARGUMENTS_BYTES {
            return Err(RequestError::ArgumentsTooLarge);
        }
        Ok(())
    }

    /// Effective timeout for this request, clamped to safe bounds.
    pub fn effective_timeout_secs(&self, default_secs: u64) -> u64 {
        clamp_timeout_secs(self.timeout_secs.unwrap_or(default_secs))
    }

    /// Session grant key for this request.
    pub fn session_key(&self) -> SessionKey {
        SessionKey {
            task_id: self.task_id.clone(),
            addon: self.addon.clone(),
            tool: self.tool.clone(),
        }
    }
}

/// Scope of an `ALLOW_SESSION` grant.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SessionKey {
    pub task_id: String,
    pub addon: String,
    pub tool: String,
}

/// Decision returned to the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalResponse {
    pub protocol: String,
    pub request_id: String,
    pub decision: Decision,
    pub reason: String,
    /// Sequence number of the audit entry that recorded the decision.
    pub audit_id: i64,
    /// SHA-256 entry hash of that audit entry.
    pub audit_hash: String,
    /// RFC 3339 UTC timestamp.
    pub decided_at: String,
    pub via: Via,
}

/// Outcome of a tool execution, recorded after the action ran.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolOutcome {
    pub request_id: String,
    pub task_id: String,
    pub addon: String,
    pub tool: String,
    /// Short status such as `ok`, `error`, or `aborted`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req() -> ApprovalRequest {
        ApprovalRequest {
            request_id: Uuid::new_v4().to_string(),
            task_id: "task-123".into(),
            addon: "vanta-desk".into(),
            tool: "shell.exec".into(),
            risk: Risk::High,
            summary: "Delete temporary files".into(),
            arguments: json!({"cmd": "example"}),
            timeout_secs: None,
        }
    }

    #[test]
    fn decisions_serialize_as_exact_uppercase_strings() {
        let expected = [
            "\"ALLOW_ONCE\"",
            "\"ALLOW_SESSION\"",
            "\"DENY\"",
            "\"ABORT_TASK\"",
        ];
        for (d, e) in Decision::ALL.into_iter().zip(expected) {
            assert_eq!(serde_json::to_string(&d).unwrap(), e);
            let back: Decision = serde_json::from_str(e).unwrap();
            assert_eq!(back, d);
        }
        assert!(serde_json::from_str::<Decision>("\"deny\"").is_err());
        assert!(serde_json::from_str::<Decision>("\"allow_once\"").is_err());
    }

    #[test]
    fn risk_and_via_use_lowercase_strings() {
        assert_eq!(serde_json::to_string(&Risk::High).unwrap(), "\"high\"");
        assert_eq!(
            serde_json::to_string(&Via::SessionGrant).unwrap(),
            "\"session_grant\""
        );
        assert_eq!(
            serde_json::to_string(&Via::FailClosed).unwrap(),
            "\"fail_closed\""
        );
        for v in [
            Via::SessionGrant,
            Via::Prompt,
            Via::Timeout,
            Via::Halted,
            Via::FailClosed,
        ] {
            assert_eq!(Via::parse(v.as_str()), Some(v));
        }
    }

    #[test]
    fn spec_example_request_parses() {
        let raw = json!({
            "request_id": "6f1c2a4e-8b3d-4c5e-9f70-1a2b3c4d5e6f",
            "task_id": "task-123",
            "addon": "vanta-desk",
            "tool": "shell.exec",
            "risk": "high",
            "summary": "Delete temporary files",
            "arguments": {"cmd": "example"}
        });
        let r: ApprovalRequest = serde_json::from_value(raw).unwrap();
        assert_eq!(r.risk, Risk::High);
        assert_eq!(r.timeout_secs, None);
        r.validate().unwrap();
    }

    #[test]
    fn timeout_is_clamped_to_safe_bounds() {
        assert_eq!(clamp_timeout_secs(0), MIN_TIMEOUT_SECS);
        assert_eq!(clamp_timeout_secs(60), 60);
        assert_eq!(clamp_timeout_secs(u64::MAX), MAX_TIMEOUT_SECS);
        let mut r = req();
        assert_eq!(r.effective_timeout_secs(DEFAULT_TIMEOUT_SECS), 60);
        r.timeout_secs = Some(0);
        assert_eq!(r.effective_timeout_secs(60), 1);
        r.timeout_secs = Some(100_000);
        assert_eq!(r.effective_timeout_secs(60), MAX_TIMEOUT_SECS);
    }

    #[test]
    fn validation_rejects_bad_ids_and_control_characters() {
        let mut r = req();
        r.request_id = "not-a-uuid".into();
        assert_eq!(r.validate(), Err(RequestError::BadRequestId));
        // UUID v1 is not accepted.
        r.request_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8".into();
        assert_eq!(r.validate(), Err(RequestError::BadRequestId));

        let mut r = req();
        r.task_id = "   ".into();
        assert!(matches!(
            r.validate(),
            Err(RequestError::BadField {
                field: "task_id",
                ..
            })
        ));

        let mut r = req();
        r.tool = "shell\u{1b}[31m.exec".into();
        assert!(matches!(
            r.validate(),
            Err(RequestError::BadField { field: "tool", .. })
        ));

        let mut r = req();
        r.addon = "a".repeat(MAX_ID_LEN + 1);
        assert!(r.validate().is_err());

        let mut r = req();
        r.summary = "line one\nline two\tok".into();
        r.validate().unwrap();
        r.summary = "escape \u{1b}[2J".into();
        assert_eq!(r.validate(), Err(RequestError::BadSummary));

        let mut r = req();
        r.arguments = json!({"blob": "x".repeat(MAX_ARGUMENTS_BYTES)});
        assert_eq!(r.validate(), Err(RequestError::ArgumentsTooLarge));
    }
}
