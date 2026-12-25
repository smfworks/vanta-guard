//! Approval overlay: platform-independent rendering and key mapping on every OS,
//! plus native Wayland layer-shell and X11 backends on Linux.

pub mod font;
pub mod render;
pub mod select;
#[cfg(target_os = "linux")]
pub mod wayland;
#[cfg(target_os = "linux")]
pub mod x11;

pub use render::{KeyAction, OverlayExit, OverlayKey, key_action};
pub use select::{
    DisplayEnv, EnvFacts, available_backends, planned_auto_backend, select_auto, select_overlay,
};
