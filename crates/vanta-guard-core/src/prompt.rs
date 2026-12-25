//! Pluggable prompt backends that ask a human for an approval decision.

use std::io::{BufRead, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::protocol::{ApprovalRequest, Decision};

/// A backend's answer to one prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptOutcome {
    /// The human chose a decision, with an optional reason.
    Answered {
        decision: Decision,
        reason: Option<String>,
    },
    /// No answer arrived before the deadline.
    TimedOut,
    /// The backend cannot ask a human (no terminal, closed input, internal error).
    Unavailable(String),
}

/// Asks a human to approve or deny one request.
///
/// Implementations must return within `timeout` plus a small grace period.
/// The engine treats a backend that overruns its deadline as a timeout.
pub trait PromptBackend: Send + Sync {
    /// Short backend name for diagnostics.
    fn name(&self) -> &'static str;

    /// Presents `request` and waits up to `timeout` for an answer.
    fn prompt(&self, request: &ApprovalRequest, timeout: Duration) -> PromptOutcome;
}

/// Fail-closed default for non-interactive daemons: every request is denied.
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoDenyBackend;

impl PromptBackend for AutoDenyBackend {
    fn name(&self) -> &'static str {
        "auto-deny"
    }

    fn prompt(&self, _request: &ApprovalRequest, _timeout: Duration) -> PromptOutcome {
        PromptOutcome::Unavailable(
            "no interactive approval backend is configured; denied by default".to_string(),
        )
    }
}

/// Removes control characters (except newline and tab) so untrusted text cannot
/// emit terminal escape sequences.
pub fn sanitize_for_terminal(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

fn pretty_arguments(args: &Value) -> String {
    let text = serde_json::to_string_pretty(args).unwrap_or_else(|_| "<unprintable>".to_string());
    const MAX: usize = 4000;
    if text.len() > MAX {
        let mut cut = MAX;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        format!(
            "{}
... (truncated)",
            &text[..cut]
        )
    } else {
        text
    }
}

/// Renders the approval prompt text for a request.
pub fn render_prompt(request: &ApprovalRequest, timeout: Duration) -> String {
    format!(
        "\n=== Vanta Guard approval request ===\n\
         Addon:   {addon}\n\
         Tool:    {tool}\n\
         Risk:    {risk}\n\
         Task:    {task}\n\
         Request: {rid}\n\
         Summary: {summary}\n\
         Arguments:\n{args}\n\
         Answer within {secs}s. [o] allow once  [s] allow session  [d] deny  [a] abort task\n\
         Decision: ",
        addon = sanitize_for_terminal(&request.addon),
        tool = sanitize_for_terminal(&request.tool),
        risk = request.risk.as_str().to_uppercase(),
        task = sanitize_for_terminal(&request.task_id),
        rid = sanitize_for_terminal(&request.request_id),
        summary = sanitize_for_terminal(&request.summary),
        args = sanitize_for_terminal(&pretty_arguments(&request.arguments)),
        secs = timeout.as_secs(),
    )
}

/// Parses one line of terminal input into a decision.
pub fn parse_terminal_answer(line: &str) -> Option<Decision> {
    match line.trim().to_ascii_lowercase().as_str() {
        "o" | "once" | "allow" | "allow_once" | "y" | "yes" => Some(Decision::AllowOnce),
        "s" | "session" | "allow_session" => Some(Decision::AllowSession),
        "d" | "deny" | "n" | "no" => Some(Decision::Deny),
        "a" | "abort" | "abort_task" | "kill" => Some(Decision::AbortTask),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputSource {
    #[cfg(unix)]
    Tty,
    Stdin,
}

/// Interactive line prompt on `/dev/tty` when available, otherwise on stdin/stdout.
///
/// Set `VANTA_GUARD_PROMPT_INPUT=stdin` to always use stdin/stdout.
///
/// Prompts are serialized so concurrent requests never interleave on one terminal.
#[derive(Debug)]
pub struct TerminalPromptBackend {
    source: InputSource,
    lock: Mutex<()>,
    reader_active: std::sync::Arc<AtomicBool>,
}

impl Default for TerminalPromptBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalPromptBackend {
    pub fn new() -> Self {
        #[cfg(unix)]
        let source = {
            let forced_stdin = std::env::var("VANTA_GUARD_PROMPT_INPUT")
                .is_ok_and(|v| v.eq_ignore_ascii_case("stdin"));
            if !forced_stdin
                && std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/tty")
                    .is_ok()
            {
                InputSource::Tty
            } else {
                InputSource::Stdin
            }
        };
        #[cfg(not(unix))]
        let source = InputSource::Stdin;
        Self {
            source,
            lock: Mutex::new(()),
            reader_active: std::sync::Arc::new(AtomicBool::new(false)),
        }
    }

    /// Forces the prompt to use stdin/stdout instead of `/dev/tty`.
    pub fn stdin_only() -> Self {
        Self {
            source: InputSource::Stdin,
            lock: Mutex::new(()),
            reader_active: std::sync::Arc::new(AtomicBool::new(false)),
        }
    }

    fn open_streams(&self) -> std::io::Result<(Box<dyn BufRead + Send>, Box<dyn Write + Send>)> {
        match self.source {
            #[cfg(unix)]
            InputSource::Tty => {
                let tty = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/tty")?;
                let reader = tty.try_clone()?;
                Ok((Box::new(std::io::BufReader::new(reader)), Box::new(tty)))
            }
            InputSource::Stdin => Ok((
                Box::new(std::io::BufReader::new(std::io::stdin())),
                Box::new(std::io::stderr()),
            )),
        }
    }
}

impl PromptBackend for TerminalPromptBackend {
    fn name(&self) -> &'static str {
        "terminal"
    }

    fn prompt(&self, request: &ApprovalRequest, timeout: Duration) -> PromptOutcome {
        let deadline = Instant::now() + timeout;
        let _guard = match self.lock.lock() {
            Ok(g) => g,
            Err(_) => return PromptOutcome::Unavailable("prompt lock poisoned".to_string()),
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return PromptOutcome::TimedOut;
        }
        if self.reader_active.load(Ordering::SeqCst) {
            // A previous prompt timed out while its reader was still blocked on input.
            return PromptOutcome::Unavailable(
                "terminal is still waiting for an earlier answer".to_string(),
            );
        }
        let (mut reader, mut writer) = match self.open_streams() {
            Ok(s) => s,
            Err(e) => return PromptOutcome::Unavailable(format!("cannot open terminal: {e}")),
        };

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = writeln!(writer, "\nNo answer; request denied.");
                return PromptOutcome::TimedOut;
            }
            if write!(writer, "{}", render_prompt(request, remaining))
                .and_then(|_| writer.flush())
                .is_err()
            {
                return PromptOutcome::Unavailable("cannot write to terminal".to_string());
            }

            let (tx, rx) = mpsc::channel();
            let active = self.reader_active.clone();
            active.store(true, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut line = String::new();
                let res = reader.read_line(&mut line).map(|n| (n, line, reader));
                active.store(false, Ordering::SeqCst);
                let _ = tx.send(res);
            });

            match rx.recv_timeout(remaining) {
                Ok(Ok((0, _, _))) => {
                    return PromptOutcome::Unavailable("terminal input closed".to_string());
                }
                Ok(Ok((_, line, returned))) => {
                    reader = returned;
                    match parse_terminal_answer(&line) {
                        Some(decision) => {
                            return PromptOutcome::Answered {
                                decision,
                                reason: Some("answered at terminal prompt".to_string()),
                            };
                        }
                        None => {
                            let _ = writeln!(writer, "Unrecognized answer. Use o, s, d, or a.");
                            continue;
                        }
                    }
                }
                Ok(Err(e)) => {
                    return PromptOutcome::Unavailable(format!("terminal read failed: {e}"));
                }
                Err(RecvTimeoutError::Timeout) => {
                    let _ = writeln!(writer, "\nNo answer within the timeout; request denied.");
                    return PromptOutcome::TimedOut;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return PromptOutcome::Unavailable("terminal reader stopped".to_string());
                }
            }
        }
    }
}

/// Scripted backend for deterministic tests.
#[derive(Debug, Default)]
pub struct MockPromptBackend {
    answers: Mutex<std::collections::VecDeque<MockAnswer>>,
    seen: Mutex<Vec<ApprovalRequest>>,
}

#[derive(Debug, Clone)]
enum MockAnswer {
    Decide(Decision),
    Delay(Duration, Decision),
    Unavailable,
}

impl MockPromptBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues an immediate decision.
    pub fn push_decision(&self, decision: Decision) {
        self.answers
            .lock()
            .unwrap()
            .push_back(MockAnswer::Decide(decision));
    }

    /// Queues a decision that arrives after `delay` (or a timeout if the delay exceeds the deadline).
    pub fn push_delayed(&self, delay: Duration, decision: Decision) {
        self.answers
            .lock()
            .unwrap()
            .push_back(MockAnswer::Delay(delay, decision));
    }

    /// Queues an unavailable result.
    pub fn push_unavailable(&self) {
        self.answers
            .lock()
            .unwrap()
            .push_back(MockAnswer::Unavailable);
    }

    /// Requests that reached the backend, in order.
    pub fn seen(&self) -> Vec<ApprovalRequest> {
        self.seen.lock().unwrap().clone()
    }
}

impl PromptBackend for MockPromptBackend {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn prompt(&self, request: &ApprovalRequest, timeout: Duration) -> PromptOutcome {
        self.seen.lock().unwrap().push(request.clone());
        let next = self.answers.lock().unwrap().pop_front();
        match next {
            Some(MockAnswer::Decide(decision)) => PromptOutcome::Answered {
                decision,
                reason: Some("mock answer".to_string()),
            },
            Some(MockAnswer::Delay(delay, decision)) => {
                if delay > timeout {
                    std::thread::sleep(timeout);
                    PromptOutcome::TimedOut
                } else {
                    std::thread::sleep(delay);
                    PromptOutcome::Answered {
                        decision,
                        reason: Some("mock delayed answer".to_string()),
                    }
                }
            }
            Some(MockAnswer::Unavailable) => {
                PromptOutcome::Unavailable("mock backend unavailable".to_string())
            }
            None => PromptOutcome::Unavailable("mock backend has no scripted answer".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Risk;
    use serde_json::json;

    fn req() -> ApprovalRequest {
        ApprovalRequest {
            request_id: uuid::Uuid::new_v4().to_string(),
            task_id: "task-1".into(),
            addon: "vanta-desk".into(),
            tool: "shell.exec".into(),
            risk: Risk::Medium,
            summary: "Run a command".into(),
            arguments: json!({"cmd": "ls"}),
            timeout_secs: None,
        }
    }

    #[test]
    fn auto_deny_is_unavailable() {
        let b = AutoDenyBackend;
        assert!(matches!(
            b.prompt(&req(), Duration::from_secs(1)),
            PromptOutcome::Unavailable(_)
        ));
    }

    #[test]
    fn terminal_answers_parse() {
        assert_eq!(parse_terminal_answer("o\n"), Some(Decision::AllowOnce));
        assert_eq!(parse_terminal_answer(" S "), Some(Decision::AllowSession));
        assert_eq!(parse_terminal_answer("deny"), Some(Decision::Deny));
        assert_eq!(parse_terminal_answer("A"), Some(Decision::AbortTask));
        assert_eq!(parse_terminal_answer("maybe"), None);
        assert_eq!(parse_terminal_answer(""), None);
    }

    #[test]
    fn prompt_text_strips_escape_sequences() {
        let mut r = req();
        r.summary = "safe\u{1b}[2Jtext".into();
        r.arguments = json!({"x": "\u{1b}]0;title\u{7}"});
        let text = render_prompt(&r, Duration::from_secs(60));
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{7}'));
        assert!(text.contains("safe[2Jtext"));
        assert!(text.contains("Risk:    MEDIUM"));
    }

    #[test]
    fn mock_backend_records_requests() {
        let m = MockPromptBackend::new();
        m.push_decision(Decision::AllowOnce);
        let r = req();
        assert_eq!(
            m.prompt(&r, Duration::from_secs(1)),
            PromptOutcome::Answered {
                decision: Decision::AllowOnce,
                reason: Some("mock answer".into())
            }
        );
        assert_eq!(m.seen(), vec![r]);
        assert!(matches!(
            m.prompt(&req(), Duration::from_secs(1)),
            PromptOutcome::Unavailable(_)
        ));
    }
}
