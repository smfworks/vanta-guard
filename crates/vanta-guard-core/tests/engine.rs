use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use uuid::Uuid;
use vanta_guard_core::audit::{AuditLog, AuditQuery};
use vanta_guard_core::engine::{GuardConfig, GuardEngine};
use vanta_guard_core::prompt::{AutoDenyBackend, MockPromptBackend, PromptBackend};
use vanta_guard_core::protocol::{
    ApprovalRequest, ApprovalResponse, Decision, Risk, ToolOutcome, Via,
};

fn request(task: &str, tool: &str) -> ApprovalRequest {
    ApprovalRequest {
        request_id: Uuid::new_v4().to_string(),
        task_id: task.into(),
        addon: "vanta-desk".into(),
        tool: tool.into(),
        risk: Risk::High,
        summary: "Delete temporary files".into(),
        arguments: json!({"paths": ["a", "b"]}),
        timeout_secs: None,
    }
}

fn engine_with(backend: Arc<dyn PromptBackend>, timeout_secs: u64) -> (GuardEngine, Arc<AuditLog>) {
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());
    let engine = GuardEngine::new(
        Arc::clone(&audit),
        backend,
        GuardConfig {
            timeout_secs,
            session_ttl: None,
        },
    );
    (engine, audit)
}

fn events(audit: &AuditLog) -> Vec<String> {
    audit
        .query(&AuditQuery {
            limit: Some(1000),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|e| e.event_type)
        .collect()
}

fn assert_logged(audit: &AuditLog, resp: &ApprovalResponse) {
    let rows = audit
        .query(&AuditQuery {
            limit: Some(1000),
            ..Default::default()
        })
        .unwrap();
    let row = rows
        .iter()
        .find(|r| r.seq == resp.audit_id)
        .expect("decision row");
    assert_eq!(row.entry_hash, resp.audit_hash);
    assert_eq!(row.event_type, "decision");
    assert_eq!(row.decision.as_deref(), Some(resp.decision.as_str()));
    assert!(audit.verify().unwrap().valid);
}

#[test]
fn auto_deny_backend_fails_closed() {
    let (engine, audit) = engine_with(Arc::new(AutoDenyBackend), 60);
    let resp = engine.approve(request("t1", "shell.exec")).unwrap();
    assert_eq!(resp.decision, Decision::Deny);
    assert_eq!(resp.via, Via::FailClosed);
    assert_eq!(resp.protocol, "vanta.guard/v1");
    assert_logged(&audit, &resp);
    assert_eq!(events(&audit), vec!["approval_request", "decision"]);
}

#[test]
fn prompt_answers_are_returned_and_logged() {
    let mock = Arc::new(MockPromptBackend::new());
    for d in Decision::ALL {
        mock.push_decision(d);
    }
    let (engine, audit) = engine_with(mock.clone(), 60);
    for (i, d) in Decision::ALL.into_iter().enumerate() {
        let resp = engine
            .approve(request("t1", &format!("shell.exec.{i}")))
            .unwrap();
        assert_eq!(resp.decision, d);
        assert_eq!(resp.via, Via::Prompt);
        assert_logged(&audit, &resp);
    }
    assert_eq!(mock.seen().len(), 4);
}

#[test]
fn unanswered_prompt_times_out_to_deny() {
    let mock = Arc::new(MockPromptBackend::new());
    mock.push_delayed(Duration::from_secs(30), Decision::AllowOnce);
    let (engine, audit) = engine_with(mock, 1);
    let start = Instant::now();
    let resp = engine.approve(request("t1", "shell.exec")).unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(resp.decision, Decision::Deny);
    assert_eq!(resp.via, Via::Timeout);
    assert_logged(&audit, &resp);
}

#[test]
fn request_timeout_overrides_default_and_is_clamped() {
    let mock = Arc::new(MockPromptBackend::new());
    mock.push_delayed(Duration::from_secs(30), Decision::AllowOnce);
    let (engine, _) = engine_with(mock, 600);
    let mut req = request("t1", "shell.exec");
    req.timeout_secs = Some(0); // clamps to 1 second
    let start = Instant::now();
    let resp = engine.approve(req).unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(resp.via, Via::Timeout);
}

#[test]
fn session_grant_is_scoped_to_task_addon_tool() {
    let mock = Arc::new(MockPromptBackend::new());
    mock.push_decision(Decision::AllowSession);
    let (engine, audit) = engine_with(mock.clone(), 60);

    let first = engine.approve(request("t1", "shell.exec")).unwrap();
    assert_eq!(first.decision, Decision::AllowSession);
    assert_eq!(first.via, Via::Prompt);

    let same = engine.approve(request("t1", "shell.exec")).unwrap();
    assert_eq!(same.decision, Decision::AllowSession);
    assert_eq!(same.via, Via::SessionGrant);

    // Different tool and different task still need a prompt (mock has no answer -> fail closed).
    let other_tool = engine.approve(request("t1", "file.delete")).unwrap();
    assert_eq!(other_tool.via, Via::FailClosed);
    let other_task = engine.approve(request("t2", "shell.exec")).unwrap();
    assert_eq!(other_task.via, Via::FailClosed);
    assert_eq!(mock.seen().len(), 3);

    assert_eq!(engine.session_grants().unwrap().len(), 1);
    assert_eq!(engine.clear_sessions(Some("other")).unwrap(), 0);
    assert_eq!(engine.clear_sessions(Some("t1")).unwrap(), 1);
    let after = engine.approve(request("t1", "shell.exec")).unwrap();
    assert_eq!(after.via, Via::FailClosed);
    assert!(events(&audit).contains(&"session_grant".to_string()));
    assert!(events(&audit).contains(&"session_clear".to_string()));
    assert!(audit.verify().unwrap().valid);
}

#[test]
fn session_grant_expires_after_ttl() {
    let mock = Arc::new(MockPromptBackend::new());
    mock.push_decision(Decision::AllowSession);
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());
    let engine = GuardEngine::new(
        audit,
        mock,
        GuardConfig {
            timeout_secs: 60,
            session_ttl: Some(Duration::from_millis(150)),
        },
    );
    engine.approve(request("t1", "shell.exec")).unwrap();
    let granted = engine.approve(request("t1", "shell.exec")).unwrap();
    assert_eq!(granted.via, Via::SessionGrant);
    std::thread::sleep(Duration::from_millis(250));
    let expired = engine.approve(request("t1", "shell.exec")).unwrap();
    assert_eq!(expired.via, Via::FailClosed);
    assert_eq!(expired.decision, Decision::Deny);
}

#[test]
fn halt_aborts_requests_and_revokes_grants_until_resume() {
    let mock = Arc::new(MockPromptBackend::new());
    mock.push_decision(Decision::AllowSession);
    mock.push_decision(Decision::AllowOnce);
    let (engine, audit) = engine_with(mock.clone(), 60);
    engine.approve(request("t1", "shell.exec")).unwrap();
    assert_eq!(engine.session_grants().unwrap().len(), 1);

    let state = engine.halt(Some("operator stop".into())).unwrap();
    assert!(state.halted);
    assert_eq!(state.reason.as_deref(), Some("operator stop"));
    assert!(state.since.is_some());
    assert!(engine.session_grants().unwrap().is_empty());

    let resp = engine.approve(request("t1", "shell.exec")).unwrap();
    assert_eq!(resp.decision, Decision::AbortTask);
    assert_eq!(resp.via, Via::Halted);
    assert_eq!(resp.reason, "operator stop");
    assert_logged(&audit, &resp);
    // The halted request never reached the prompt.
    assert_eq!(mock.seen().len(), 1);

    let resumed = engine.resume(None).unwrap();
    assert!(!resumed.halted);
    // Grants are not restored by resume.
    let after = engine.approve(request("t1", "shell.exec")).unwrap();
    assert_eq!(after.decision, Decision::AllowOnce);
    assert_eq!(after.via, Via::Prompt);

    let ev = events(&audit);
    assert!(ev.contains(&"halt".to_string()));
    assert!(ev.contains(&"resume".to_string()));
    assert!(audit.verify().unwrap().valid);
}

#[test]
fn halt_interrupts_an_open_prompt() {
    let mock = Arc::new(MockPromptBackend::new());
    mock.push_delayed(Duration::from_secs(20), Decision::AllowOnce);
    let (engine, _) = engine_with(mock, 60);
    let engine = Arc::new(engine);
    let e2 = Arc::clone(&engine);
    let handle = std::thread::spawn(move || e2.approve(request("t1", "shell.exec")).unwrap());
    std::thread::sleep(Duration::from_millis(300));
    let start = Instant::now();
    engine.halt(Some("stop now".into())).unwrap();
    let resp = handle.join().unwrap();
    assert!(start.elapsed() < Duration::from_secs(3));
    assert_eq!(resp.decision, Decision::AbortTask);
    assert_eq!(resp.via, Via::Halted);
}

#[test]
fn invalid_requests_fail_closed() {
    let mock = Arc::new(MockPromptBackend::new());
    mock.push_decision(Decision::AllowOnce);
    let (engine, audit) = engine_with(mock.clone(), 60);
    let mut req = request("t1", "shell.exec");
    req.request_id = "123".into();
    let resp = engine.approve(req).unwrap();
    assert_eq!(resp.decision, Decision::Deny);
    assert_eq!(resp.via, Via::FailClosed);
    assert!(mock.seen().is_empty());
    assert!(audit.verify().unwrap().valid);
}

#[test]
fn tool_outcomes_are_recorded_in_the_chain() {
    let (engine, audit) = engine_with(Arc::new(AutoDenyBackend), 60);
    let req = request("t1", "shell.exec");
    engine.approve(req.clone()).unwrap();
    let receipt = engine
        .record_outcome(&ToolOutcome {
            request_id: req.request_id.clone(),
            task_id: req.task_id.clone(),
            addon: req.addon.clone(),
            tool: req.tool.clone(),
            status: "ok".into(),
            exit_code: Some(0),
            detail: None,
        })
        .unwrap();
    assert_eq!(receipt.audit_id, 3);
    let rows = audit.query(&AuditQuery::default()).unwrap();
    assert_eq!(rows[2].event_type, "tool_outcome");
    assert!(audit.verify().unwrap().valid);
}

#[test]
fn status_reports_backend_and_audit() {
    let (engine, _) = engine_with(Arc::new(AutoDenyBackend), 45);
    engine.approve(request("t1", "shell.exec")).unwrap();
    let s = engine.status().unwrap();
    assert_eq!(s.prompt_backend, "auto-deny");
    assert_eq!(s.timeout_secs, 45);
    assert_eq!(s.audit_entries, 2);
    assert!(s.audit_valid);
    assert!(!s.halted);
}

#[test]
fn concurrent_requests_keep_the_chain_valid() {
    let (engine, audit) = engine_with(Arc::new(AutoDenyBackend), 60);
    let engine = Arc::new(engine);
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let e = Arc::clone(&engine);
            std::thread::spawn(move || {
                for _ in 0..5 {
                    e.approve(request(&format!("t{i}"), "shell.exec")).unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let r = audit.verify().unwrap();
    assert!(r.valid, "{r:?}");
    assert_eq!(r.entries, 80);
}

#[test]
fn failed_grant_or_decision_write_never_publishes_a_grant() {
    for event in ["session_grant", "decision"] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.db");
        let audit = Arc::new(AuditLog::open(&db).unwrap());
        rusqlite::Connection::open(&db).unwrap().execute_batch(&format!("CREATE TRIGGER reject_event BEFORE INSERT ON audit_log WHEN NEW.event_type='{event}' BEGIN SELECT RAISE(ABORT,'write failed'); END;")).unwrap();
        let mock = Arc::new(MockPromptBackend::new());
        mock.push_decision(Decision::AllowSession);
        let engine = GuardEngine::new(audit, mock, GuardConfig::default());
        assert!(engine.approve(request("task", "tool")).is_err());
        assert!(engine.session_grants().unwrap().is_empty());
    }
}

#[test]
fn halt_then_immediate_resume_invalidates_pending_session_answer() {
    let mock = Arc::new(MockPromptBackend::new());
    mock.push_delayed(Duration::from_millis(500), Decision::AllowSession);
    let (engine, _) = engine_with(mock, 5);
    std::thread::scope(|scope| {
        let approval = scope.spawn(|| engine.approve(request("task", "tool")).unwrap());
        let start = Instant::now();
        while engine.status().unwrap().pending_prompts == 0 {
            assert!(start.elapsed() < Duration::from_secs(3));
            std::thread::yield_now();
        }
        engine.halt(None).unwrap();
        engine.resume(None).unwrap();
        assert_eq!(approval.join().unwrap().decision, Decision::AbortTask);
        assert!(engine.session_grants().unwrap().is_empty());
    });
}

#[test]
fn concurrent_transitions_agree_with_persisted_state_and_event_order() {
    let (engine, audit) = engine_with(Arc::new(AutoDenyBackend), 5);
    for _ in 0..32 {
        std::thread::scope(|scope| {
            scope.spawn(|| engine.halt(None).unwrap());
            scope.spawn(|| engine.resume(None).unwrap());
        });
        assert_eq!(
            engine.is_halted(),
            audit.load_guard_state().unwrap().unwrap().halted
        );
        assert_eq!(engine.is_halted(), events(&audit).last().unwrap() == "halt");
    }
}
