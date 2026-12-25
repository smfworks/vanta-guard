//! Display environment detection and prompt backend selection.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::prompt::{AutoDenyBackend, PromptBackend, TerminalPromptBackend};

/// Display server detected from the environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayEnv {
    Wayland,
    X11,
    Headless,
}

impl DisplayEnv {
    pub fn as_str(self) -> &'static str {
        match self {
            DisplayEnv::Wayland => "wayland",
            DisplayEnv::X11 => "x11",
            DisplayEnv::Headless => "headless",
        }
    }
}

/// Environment facts used to choose a prompt backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvFacts {
    pub os: String,
    pub wayland_display: bool,
    pub x11_display: bool,
    pub ssh: bool,
    pub interactive_tty: bool,
}

fn non_empty(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// True when stdin or /dev/tty is a terminal.
pub fn interactive_tty() -> bool {
    use std::io::IsTerminal;
    let stdin_tty = std::io::stdin().is_terminal();
    #[cfg(unix)]
    {
        stdin_tty
            || std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .is_ok()
    }
    #[cfg(not(unix))]
    {
        stdin_tty
    }
}

impl EnvFacts {
    /// Reads the current process environment.
    pub fn detect() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            wayland_display: non_empty("WAYLAND_DISPLAY"),
            x11_display: non_empty("DISPLAY"),
            ssh: non_empty("SSH_CONNECTION") || non_empty("SSH_TTY"),
            interactive_tty: interactive_tty(),
        }
    }

    /// Display environment: Wayland when WAYLAND_DISPLAY is set, else X11 when DISPLAY is set.
    /// SSH sessions and non-Linux systems count as headless for overlay purposes.
    pub fn display_env(&self) -> DisplayEnv {
        if self.os != "linux" || self.ssh {
            return DisplayEnv::Headless;
        }
        if self.wayland_display {
            DisplayEnv::Wayland
        } else if self.x11_display {
            DisplayEnv::X11
        } else {
            DisplayEnv::Headless
        }
    }
}

/// Prompt backends that can be used on this machine.
pub fn available_backends(facts: &EnvFacts) -> Vec<&'static str> {
    let mut out = vec!["auto-deny"];
    if facts.interactive_tty {
        out.push("tui");
    }
    if facts.os == "linux" && !facts.ssh {
        if facts.wayland_display {
            out.push("overlay-wayland");
        }
        if facts.x11_display {
            out.push("overlay-x11");
        }
    }
    out.push("auto");
    out
}

/// Tries to build an overlay backend for the given display kind. Returns None when
/// the compositor or server cannot be reached or does not support the overlay.
#[cfg(target_os = "linux")]
fn try_overlay(kind: DisplayEnv) -> Option<Arc<dyn PromptBackend>> {
    match kind {
        DisplayEnv::Wayland => super::wayland::WaylandOverlayBackend::connect()
            .ok()
            .map(|b| Arc::new(b) as Arc<dyn PromptBackend>),
        DisplayEnv::X11 => super::x11::X11OverlayBackend::connect()
            .ok()
            .map(|b| Arc::new(b) as Arc<dyn PromptBackend>),
        DisplayEnv::Headless => None,
    }
}

#[cfg(not(target_os = "linux"))]
fn try_overlay(_kind: DisplayEnv) -> Option<Arc<dyn PromptBackend>> {
    None
}

fn tui_or_deny(facts: &EnvFacts) -> Arc<dyn PromptBackend> {
    if facts.interactive_tty {
        Arc::new(TerminalPromptBackend::new())
    } else {
        Arc::new(AutoDenyBackend)
    }
}

/// Selects the backend for --prompt auto.
pub fn select_auto(facts: &EnvFacts) -> Arc<dyn PromptBackend> {
    match facts.display_env() {
        DisplayEnv::Wayland => {
            if let Some(b) = try_overlay(DisplayEnv::Wayland) {
                return b;
            }
            if facts.x11_display
                && let Some(b) = try_overlay(DisplayEnv::X11)
            {
                return b;
            }
            tui_or_deny(facts)
        }
        DisplayEnv::X11 => {
            if let Some(b) = try_overlay(DisplayEnv::X11) {
                return b;
            }
            tui_or_deny(facts)
        }
        DisplayEnv::Headless => tui_or_deny(facts),
    }
}

/// Selects the backend for --prompt overlay: Wayland layer shell, then X11.
/// Falls back to fail-closed auto-deny when no overlay can be opened.
pub fn select_overlay(facts: &EnvFacts) -> Arc<dyn PromptBackend> {
    if facts.os == "linux" {
        if facts.wayland_display
            && let Some(b) = try_overlay(DisplayEnv::Wayland)
        {
            return b;
        }
        if facts.x11_display
            && let Some(b) = try_overlay(DisplayEnv::X11)
        {
            return b;
        }
    }
    Arc::new(AutoDenyBackend)
}

/// Name the auto selection would pick, without connecting (for doctor output).
pub fn planned_auto_backend(facts: &EnvFacts) -> &'static str {
    match facts.display_env() {
        DisplayEnv::Wayland => "overlay-wayland",
        DisplayEnv::X11 => "overlay-x11",
        DisplayEnv::Headless => {
            if facts.interactive_tty {
                "tui"
            } else {
                "auto-deny"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(os: &str, wl: bool, x: bool, ssh: bool, tty: bool) -> EnvFacts {
        EnvFacts {
            os: os.into(),
            wayland_display: wl,
            x11_display: x,
            ssh,
            interactive_tty: tty,
        }
    }

    #[test]
    fn display_environment_detection() {
        assert_eq!(
            facts("linux", true, true, false, false).display_env(),
            DisplayEnv::Wayland
        );
        assert_eq!(
            facts("linux", true, false, false, false).display_env(),
            DisplayEnv::Wayland
        );
        assert_eq!(
            facts("linux", false, true, false, false).display_env(),
            DisplayEnv::X11
        );
        assert_eq!(
            facts("linux", false, false, false, true).display_env(),
            DisplayEnv::Headless
        );
        assert_eq!(
            facts("linux", true, true, true, true).display_env(),
            DisplayEnv::Headless
        );
        assert_eq!(
            facts("macos", false, true, false, true).display_env(),
            DisplayEnv::Headless
        );
        assert_eq!(
            facts("windows", false, false, false, true).display_env(),
            DisplayEnv::Headless
        );
    }

    #[test]
    fn auto_plan_follows_environment() {
        assert_eq!(
            planned_auto_backend(&facts("linux", true, false, false, false)),
            "overlay-wayland"
        );
        assert_eq!(
            planned_auto_backend(&facts("linux", false, true, false, false)),
            "overlay-x11"
        );
        assert_eq!(
            planned_auto_backend(&facts("linux", false, false, false, true)),
            "tui"
        );
        assert_eq!(
            planned_auto_backend(&facts("linux", false, false, false, false)),
            "auto-deny"
        );
        assert_eq!(
            planned_auto_backend(&facts("linux", true, true, true, true)),
            "tui"
        );
        assert_eq!(
            planned_auto_backend(&facts("macos", false, false, false, false)),
            "auto-deny"
        );
    }

    #[test]
    fn headless_auto_uses_tui_or_auto_deny() {
        let b = select_auto(&facts("linux", false, false, false, true));
        assert_eq!(b.name(), "terminal");
        let b = select_auto(&facts("linux", false, false, false, false));
        assert_eq!(b.name(), "auto-deny");
        let b = select_auto(&facts("windows", true, true, false, false));
        assert_eq!(b.name(), "auto-deny");
    }

    #[test]
    fn unreachable_wayland_falls_back() {
        // A Wayland socket name that does not exist: layer shell cannot connect.
        // Only meaningful when the variable is not a real compositor; set a bogus name.
        let _guard = ENV_LOCK.lock().unwrap();
        // SAFETY: guarded by ENV_LOCK within this test module.
        unsafe {
            std::env::set_var("WAYLAND_DISPLAY", "vanta-guard-no-such-wayland-socket");
            std::env::remove_var("DISPLAY");
        }
        let b = select_auto(&facts("linux", true, false, false, false));
        assert_eq!(b.name(), "auto-deny");
        let b = select_overlay(&facts("linux", true, false, false, true));
        assert_eq!(b.name(), "auto-deny");
        unsafe {
            std::env::remove_var("WAYLAND_DISPLAY");
        }
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn available_backends_list() {
        let list = available_backends(&facts("linux", true, true, false, true));
        assert_eq!(
            list,
            vec!["auto-deny", "tui", "overlay-wayland", "overlay-x11", "auto"]
        );
        let list = available_backends(&facts("macos", false, false, false, false));
        assert_eq!(list, vec!["auto-deny", "auto"]);
    }
}
