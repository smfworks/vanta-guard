//! Default filesystem locations.

use std::path::PathBuf;

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let var = "USERPROFILE";
    #[cfg(not(windows))]
    let var = "HOME";
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Default audit database path.
///
/// `VANTA_GUARD_AUDIT_DB` overrides everything. Otherwise:
/// - Linux and other Unix: `$XDG_STATE_HOME/vanta-guard/audit.db` or `~/.local/state/vanta-guard/audit.db`
/// - macOS: `~/Library/Application Support/vanta-guard/audit.db`
/// - Windows: `%LOCALAPPDATA%\\vanta-guard\\audit.db`
pub fn default_audit_db() -> PathBuf {
    if let Some(p) = std::env::var_os("VANTA_GUARD_AUDIT_DB")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(h) = home_dir() {
            return h
                .join("Library")
                .join("Application Support")
                .join("vanta-guard")
                .join("audit.db");
        }
    }
    #[cfg(windows)]
    {
        if let Some(d) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(d).join("vanta-guard").join("audit.db");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(d) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(d).join("vanta-guard").join("audit.db");
        }
        if let Some(h) = home_dir() {
            return h
                .join(".local")
                .join("state")
                .join("vanta-guard")
                .join("audit.db");
        }
    }
    let _ = home_dir();
    std::env::temp_dir().join("vanta-guard").join("audit.db")
}
