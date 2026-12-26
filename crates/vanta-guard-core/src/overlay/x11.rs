//! X11 approval overlay using x11rb (pure Rust, no libxcb).

use std::time::{Duration, Instant};

use x11rb::COPY_DEPTH_FROM_PARENT;
use x11rb::connection::{Connection, RequestConnection};
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    ConnectionExt, CreateWindowAux, EventMask, GrabMode, ImageFormat, WindowClass,
};
use x11rb::rust_connection::RustConnection;

use crate::prompt::{CancelCheck, PromptBackend, PromptOutcome};
use crate::protocol::ApprovalRequest;

use super::render::{HEIGHT, KeyAction, OverlayExit, WIDTH, key_action, key_from_keysym, render};

const TICK: Duration = Duration::from_millis(50);

/// Native X11 overlay.
#[derive(Debug, Default)]
pub struct X11OverlayBackend {
    lock: std::sync::Mutex<()>,
}

impl X11OverlayBackend {
    /// Checks that the X server named by DISPLAY is reachable.
    pub fn connect() -> Result<Self, String> {
        RustConnection::connect(None).map_err(|e| format!("x11 connect: {e}"))?;
        Ok(Self::default())
    }
}

fn run(request: &ApprovalRequest, timeout: Duration, cancelled: CancelCheck<'_>) -> OverlayExit {
    let deadline = Instant::now() + timeout;
    let (conn, screen_num) = match RustConnection::connect(None) {
        Ok(v) => v,
        Err(e) => return OverlayExit::Failed(format!("x11 connect: {e}")),
    };
    let screen = &conn.setup().roots[screen_num];
    let root = screen.root;
    let depth = screen.root_depth;
    let x = (i32::from(screen.width_in_pixels) - WIDTH as i32).max(0) / 2;
    let y = (i32::from(screen.height_in_pixels) - HEIGHT as i32).max(0) / 2;

    let win = match conn.generate_id() {
        Ok(w) => w,
        Err(e) => return OverlayExit::Failed(format!("x11 id: {e}")),
    };
    let aux = CreateWindowAux::new()
        .override_redirect(1)
        .background_pixel(screen.black_pixel)
        .event_mask(EventMask::EXPOSURE | EventMask::KEY_PRESS | EventMask::STRUCTURE_NOTIFY);
    if conn
        .create_window(
            COPY_DEPTH_FROM_PARENT,
            win,
            root,
            x as i16,
            y as i16,
            WIDTH as u16,
            HEIGHT as u16,
            0,
            WindowClass::INPUT_OUTPUT,
            0,
            &aux,
        )
        .is_err()
        || conn.map_window(win).is_err()
    {
        return OverlayExit::Failed("x11 window creation failed".into());
    }
    let _ = conn.set_input_focus(
        x11rb::protocol::xproto::InputFocus::PARENT,
        win,
        x11rb::CURRENT_TIME,
    );

    // Keyboard only: grab the keyboard so decisions cannot leak to the focused window.
    let grab_deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match conn.grab_keyboard(
            true,
            win,
            x11rb::CURRENT_TIME,
            GrabMode::ASYNC,
            GrabMode::ASYNC,
        ) {
            Ok(cookie) => match cookie.reply() {
                Ok(reply) if reply.status == x11rb::protocol::xproto::GrabStatus::SUCCESS => break,
                _ => {}
            },
            Err(_) => return OverlayExit::Failed("x11 keyboard grab failed".into()),
        }
        if Instant::now() > grab_deadline {
            let _ = conn.destroy_window(win);
            return OverlayExit::Failed("could not grab keyboard for overlay".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let gc = match conn.generate_id() {
        Ok(g) => g,
        Err(e) => return OverlayExit::Failed(format!("x11 id: {e}")),
    };
    if conn.create_gc(gc, win, &Default::default()).is_err() {
        let _ = conn.destroy_window(win);
        return OverlayExit::Failed("x11 gc failed".into());
    }

    let mut drawn_secs: Option<u64> = None;
    let draw = |remaining: Duration| -> Result<(), String> {
        let frame = render(request, remaining, timeout);
        // X11 TrueColor on little-endian hosts uses B, G, R, X byte order, same as the frame bytes.
        let mut data = frame.to_le_bytes();
        if conn.setup().image_byte_order == x11rb::protocol::xproto::ImageOrder::MSB_FIRST {
            for px in data.as_chunks_mut::<4>().0 {
                px.reverse();
            }
        }
        // PutImage requests are limited by the maximum request length; send in row bands.
        let max_bytes = conn
            .maximum_request_bytes()
            .saturating_sub(64)
            .max(WIDTH * 4);
        let rows_per_band = (max_bytes / (WIDTH * 4)).clamp(1, HEIGHT);
        let mut row = 0;
        while row < HEIGHT {
            let rows = rows_per_band.min(HEIGHT - row);
            let start = row * WIDTH * 4;
            let end = start + rows * WIDTH * 4;
            conn.put_image(
                ImageFormat::Z_PIXMAP,
                win,
                gc,
                WIDTH as u16,
                rows as u16,
                0,
                row as i16,
                0,
                depth,
                &data[start..end],
            )
            .map_err(|e| format!("x11 put_image: {e}"))?;
            row += rows;
        }
        conn.flush().map_err(|e| format!("x11 flush: {e}"))?;
        Ok(())
    };

    let exit = loop {
        if cancelled() {
            break OverlayExit::Halted;
        }
        let now = Instant::now();
        if now >= deadline {
            break OverlayExit::TimedOut;
        }
        let mut decided = None;
        let mut exposed = false;
        loop {
            match conn.poll_for_event() {
                Ok(Some(Event::KeyPress(k))) => {
                    let sym = conn
                        .get_keyboard_mapping(k.detail, 1)
                        .ok()
                        .and_then(|c| c.reply().ok())
                        .and_then(|r| {
                            let per = r.keysyms_per_keycode as usize;
                            let shifted = u16::from(k.state) & 1 == 1;
                            let idx = if shifted && per > 1 { 1 } else { 0 };
                            r.keysyms
                                .get(idx)
                                .copied()
                                .filter(|s| *s != 0)
                                .or_else(|| r.keysyms.first().copied())
                        })
                        .unwrap_or(0);
                    if let KeyAction::Decide(d) = key_action(key_from_keysym(sym)) {
                        decided = Some(d);
                    }
                }
                Ok(Some(Event::Expose(_))) => exposed = true,
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(e) => {
                    return OverlayExit::Failed(format!("x11 event: {e}"));
                }
            }
        }
        if let Some(d) = decided {
            break OverlayExit::Decided(d);
        }
        let remaining = deadline - Instant::now();
        let secs = remaining.as_secs() + 1;
        if exposed || drawn_secs != Some(secs) {
            if let Err(e) = draw(remaining) {
                break OverlayExit::Failed(e);
            }
            drawn_secs = Some(secs);
        }
        std::thread::sleep(TICK.min(remaining));
    };
    let _ = conn.ungrab_keyboard(x11rb::CURRENT_TIME);
    let _ = conn.free_gc(gc);
    let _ = conn.destroy_window(win);
    let _ = conn.flush();
    exit
}

impl PromptBackend for X11OverlayBackend {
    fn name(&self) -> &'static str {
        "overlay-x11"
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
        let _guard = match self.lock.lock() {
            Ok(g) => g,
            Err(_) => return PromptOutcome::Unavailable("overlay lock poisoned".into()),
        };
        match run(request, timeout, cancelled) {
            OverlayExit::Decided(decision) => PromptOutcome::Answered {
                decision,
                reason: Some("answered in X11 overlay".into()),
            },
            OverlayExit::TimedOut => PromptOutcome::TimedOut,
            OverlayExit::Halted => {
                PromptOutcome::Unavailable("overlay closed: guard halted".into())
            }
            OverlayExit::Failed(e) => PromptOutcome::Unavailable(format!("overlay failed: {e}")),
        }
    }
}
