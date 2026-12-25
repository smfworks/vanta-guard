//! Pluggable prompt backends that ask a human for an approval decision.

use std::io::Write;
use std::sync::Mutex;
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

/// Returns true when the prompt should stop early (deadline passed or guard halted).
pub type CancelCheck<'a> = &'a dyn Fn() -> bool;

/// Asks a human to approve or deny one request.
///
/// Implementations must return within timeout plus a small grace period.
/// The engine treats a backend that overruns its deadline as a timeout.
pub trait PromptBackend: Send + Sync {
    /// Short backend name for diagnostics.
    fn name(&self) -> &'static str;

    /// Presents request and waits up to timeout for an answer.
    fn prompt(&self, request: &ApprovalRequest, timeout: Duration) -> PromptOutcome;

    /// Like prompt(), but also returns early when cancelled() becomes true
    /// (for example when the guard is halted or the engine deadline passed).
    ///
    /// The default ignores cancellation; backends that block on a human should override it
    /// so an overlay or terminal prompt closes promptly on halt.
    fn prompt_until(
        &self,
        request: &ApprovalRequest,
        timeout: Duration,
        cancelled: CancelCheck<'_>,
    ) -> PromptOutcome {
        let _ = cancelled;
        self.prompt(request, timeout)
    }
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

pub(crate) fn pretty_arguments(args: &Value) -> String {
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
        "o" | "once" | "allow" | "allow_once" | "y" | "yes" | "1" => Some(Decision::AllowOnce),
        "s" | "session" | "allow_session" | "2" => Some(Decision::AllowSession),
        "d" | "deny" | "n" | "no" | "3" => Some(Decision::Deny),
        "a" | "abort" | "abort_task" | "kill" | "4" => Some(Decision::AbortTask),
        _ => None,
    }
}

/// Short wake interval for polling input, so deadlines and halt are noticed quickly.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputSource {
    #[cfg(unix)]
    Tty,
    Stdin,
}

/// Result of waiting for one input line.
enum LineRead {
    Line(String),
    Eof,
    TimedOut,
    Cancelled,
    Error(String),
}

/// Interactive line prompt on /dev/tty when available, otherwise on stdin/stdout.
///
/// Set VANTA_GUARD_PROMPT_INPUT=stdin to always use stdin/stdout.
///
/// Prompts are serialized so concurrent requests never interleave on one terminal.
///
/// On Unix the input descriptor is read directly with poll(2) in short slices, so a
/// timeout or halt returns without leaving a reader thread blocked on the descriptor.
/// Input typed while no prompt is open is discarded before the next prompt is shown,
/// so a late answer to a timed-out prompt can never approve a later request.
#[derive(Debug)]
pub struct TerminalPromptBackend {
    source: InputSource,
    lock: Mutex<()>,
    #[cfg(unix)]
    partial: Mutex<Vec<u8>>,
    #[cfg(not(unix))]
    shared: std::sync::Arc<SharedReader>,
}

/// Windows (and other non-Unix) input: one long-lived reader thread feeds a channel.
#[cfg(not(unix))]
#[derive(Debug, Default)]
struct SharedReader {
    rx: Mutex<Option<std::sync::mpsc::Receiver<std::io::Result<Option<String>>>>>,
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
        Self::with_source(source)
    }

    /// Forces the prompt to use stdin/stdout instead of /dev/tty.
    pub fn stdin_only() -> Self {
        Self::with_source(InputSource::Stdin)
    }

    fn with_source(source: InputSource) -> Self {
        Self {
            source,
            lock: Mutex::new(()),
            #[cfg(unix)]
            partial: Mutex::new(Vec::new()),
            #[cfg(not(unix))]
            shared: std::sync::Arc::new(SharedReader::default()),
        }
    }

    fn writer(&self) -> Box<dyn Write + Send> {
        match self.source {
            #[cfg(unix)]
            InputSource::Tty => match std::fs::OpenOptions::new().write(true).open("/dev/tty") {
                Ok(f) => Box::new(f),
                Err(_) => Box::new(std::io::stderr()),
            },
            InputSource::Stdin => Box::new(std::io::stderr()),
        }
    }
}

#[cfg(unix)]
mod unix_input {
    use super::*;
    use std::os::fd::AsRawFd;

    pub(super) struct InputFd {
        fd: std::os::fd::RawFd,
        _owned: Option<std::fs::File>,
    }

    impl TerminalPromptBackend {
        pub(super) fn open_input(&self) -> std::io::Result<InputFd> {
            match self.source {
                InputSource::Tty => {
                    let f = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open("/dev/tty")?;
                    Ok(InputFd {
                        fd: f.as_raw_fd(),
                        _owned: Some(f),
                    })
                }
                InputSource::Stdin => Ok(InputFd {
                    fd: libc::STDIN_FILENO,
                    _owned: None,
                }),
            }
        }

        /// Polls fd until readable, the deadline passes, or cancelled() is true.
        fn wait_readable(
            fd: std::os::fd::RawFd,
            deadline: Instant,
            cancelled: CancelCheck<'_>,
        ) -> Result<bool, String> {
            loop {
                if cancelled() {
                    return Ok(false);
                }
                let now = Instant::now();
                if now >= deadline {
                    return Ok(false);
                }
                let slice = (deadline - now).min(POLL_INTERVAL);
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ms = slice.as_millis().max(1) as libc::c_int;
                // SAFETY: pfd points to one valid pollfd for the duration of the call.
                let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(format!("poll failed: {err}"));
                }
                if rc > 0 {
                    if pfd.revents & libc::POLLNVAL != 0 {
                        return Err("terminal input descriptor is invalid".to_string());
                    }
                    return Ok(true);
                }
            }
        }

        fn read_some(fd: std::os::fd::RawFd, buf: &mut [u8]) -> std::io::Result<usize> {
            loop {
                // SAFETY: buf is valid for writes of buf.len() bytes.
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        return Ok(0);
                    }
                    return Err(err);
                }
                return Ok(n as usize);
            }
        }

        /// Drops bytes already waiting on the descriptor and any partial line saved earlier.
        pub(super) fn discard_stale_input(&self, input: &InputFd) {
            if let Ok(mut p) = self.partial.lock() {
                p.clear();
            }
            let mut buf = [0u8; 1024];
            loop {
                let mut pfd = libc::pollfd {
                    fd: input.fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: pfd is a valid pollfd.
                let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
                if rc <= 0 || pfd.revents & libc::POLLIN == 0 {
                    break;
                }
                match Self::read_some(input.fd, &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        }

        pub(super) fn read_line(
            &self,
            input: &InputFd,
            deadline: Instant,
            cancelled: CancelCheck<'_>,
        ) -> LineRead {
            let mut partial = match self.partial.lock() {
                Ok(p) => p.clone(),
                Err(_) => return LineRead::Error("input buffer lock poisoned".to_string()),
            };
            let save = |data: &[u8]| {
                if let Ok(mut p) = self.partial.lock() {
                    *p = data.to_vec();
                }
            };
            loop {
                if let Some(pos) = partial.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = partial.drain(..=pos).collect();
                    save(&partial);
                    return LineRead::Line(String::from_utf8_lossy(&line).into_owned());
                }
                match Self::wait_readable(input.fd, deadline, cancelled) {
                    Ok(true) => {}
                    Ok(false) => {
                        save(&partial);
                        return if cancelled() {
                            LineRead::Cancelled
                        } else {
                            LineRead::TimedOut
                        };
                    }
                    Err(e) => return LineRead::Error(e),
                }
                let mut buf = [0u8; 512];
                match Self::read_some(input.fd, &mut buf) {
                    Ok(0) => {
                        save(&[]);
                        if partial.is_empty() {
                            return LineRead::Eof;
                        }
                        return LineRead::Line(String::from_utf8_lossy(&partial).into_owned());
                    }
                    Ok(n) => partial.extend_from_slice(&buf[..n]),
                    Err(e) => return LineRead::Error(format!("terminal read failed: {e}")),
                }
            }
        }
    }
}

#[cfg(not(unix))]
impl TerminalPromptBackend {
    fn receiver_setup(&self) -> Result<(), String> {
        let mut slot = self
            .shared
            .rx
            .lock()
            .map_err(|_| "input lock poisoned".to_string())?;
        if slot.is_none() {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let stdin = std::io::stdin();
                loop {
                    let mut line = String::new();
                    match std::io::BufRead::read_line(&mut stdin.lock(), &mut line) {
                        Ok(0) => {
                            let _ = tx.send(Ok(None));
                            break;
                        }
                        Ok(_) => {
                            if tx.send(Ok(Some(line))).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    }
                }
            });
            *slot = Some(rx);
        }
        Ok(())
    }

    fn discard_stale_input(&self) {
        if self.receiver_setup().is_err() {
            return;
        }
        if let Ok(slot) = self.shared.rx.lock()
            && let Some(rx) = slot.as_ref()
        {
            while rx.try_recv().is_ok() {}
        }
    }

    fn read_line(&self, deadline: Instant, cancelled: CancelCheck<'_>) -> LineRead {
        if let Err(e) = self.receiver_setup() {
            return LineRead::Error(e);
        }
        let slot = match self.shared.rx.lock() {
            Ok(s) => s,
            Err(_) => return LineRead::Error("input lock poisoned".to_string()),
        };
        let Some(rx) = slot.as_ref() else {
            return LineRead::Error("input reader missing".to_string());
        };
        loop {
            if cancelled() {
                return LineRead::Cancelled;
            }
            let now = Instant::now();
            if now >= deadline {
                return LineRead::TimedOut;
            }
            let slice = (deadline - now).min(POLL_INTERVAL);
            match rx.recv_timeout(slice) {
                Ok(Ok(Some(line))) => return LineRead::Line(line),
                Ok(Ok(None)) => return LineRead::Eof,
                Ok(Err(e)) => return LineRead::Error(format!("terminal read failed: {e}")),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return LineRead::Eof,
            }
        }
    }
}

impl PromptBackend for TerminalPromptBackend {
    fn name(&self) -> &'static str {
        "terminal"
    }

    fn prompt(&self, request: &ApprovalRequest, timeout: Duration) -> PromptOutcome {
        self.prompt_until(request, timeout, &|| false)
    }

    fn prompt_until(
        &self,
        request: &ApprovalRequest,
        timeout: Duration,
        cancelled: CancelCheck<'_>,
    ) -> PromptOutcome {
        let deadline = Instant::now() + timeout;
        let _guard = match self.lock.lock() {
            Ok(g) => g,
            Err(_) => return PromptOutcome::Unavailable("prompt lock poisoned".to_string()),
        };
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return PromptOutcome::TimedOut;
        }
        if cancelled() {
            return PromptOutcome::Unavailable("guard halted before the prompt opened".to_string());
        }

        #[cfg(unix)]
        let input = match self.open_input() {
            Ok(i) => i,
            Err(e) => return PromptOutcome::Unavailable(format!("cannot open terminal: {e}")),
        };
        #[cfg(unix)]
        self.discard_stale_input(&input);
        #[cfg(not(unix))]
        self.discard_stale_input();
        let mut writer = self.writer();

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

            #[cfg(unix)]
            let read = self.read_line(&input, deadline, cancelled);
            #[cfg(not(unix))]
            let read = self.read_line(deadline, cancelled);

            match read {
                LineRead::Line(line) => match parse_terminal_answer(&line) {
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
                },
                LineRead::Eof => {
                    return PromptOutcome::Unavailable("terminal input closed".to_string());
                }
                LineRead::TimedOut => {
                    let _ = writeln!(writer, "\nNo answer within the timeout; request denied.");
                    return PromptOutcome::TimedOut;
                }
                LineRead::Cancelled => {
                    let _ = writeln!(writer, "\nPrompt closed.");
                    return PromptOutcome::Unavailable("prompt cancelled".to_string());
                }
                LineRead::Error(e) => return PromptOutcome::Unavailable(e),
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
