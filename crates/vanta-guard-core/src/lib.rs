//! Vanta Guard core: `vanta.guard/v1` protocol, approval policy engine, prompt backends,
//! SHA-256 hash-chained SQLite audit log, and loopback transports.

pub mod audit;
pub mod client;
pub mod engine;
pub mod http;
pub mod overlay;
pub mod paths;
pub mod prompt;
pub mod protocol;
pub mod rpc;
#[cfg(unix)]
pub mod uds;

pub use audit::{
    AuditEntry, AuditLog, AuditQuery, EventType, GENESIS_HASH, NewEntry, PersistedGuardState,
    VerifyReport,
};
pub use engine::{GuardConfig, GuardEngine, GuardError, HaltState, StatusReport};
pub use prompt::{
    AutoDenyBackend, MockPromptBackend, PromptBackend, PromptOutcome, TerminalPromptBackend,
};
pub use protocol::{
    ApprovalRequest, ApprovalResponse, Decision, PROTOCOL, Risk, SessionKey, ToolOutcome, Via,
};
