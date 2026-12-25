//! Wayland approval overlay using wlr layer shell (zwlr_layer_shell_v1).
//!
//! Pure Rust: wayland-client uses its Rust backend, so no libwayland is needed at build time.

use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

use wayland_client::backend::WaylandError;
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{
    wl_buffer, wl_compositor, wl_keyboard, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_surface,
};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle, WEnum, delegate_noop};
use wayland_protocols_wlr::layer_shell::v1::client::{zwlr_layer_shell_v1, zwlr_layer_surface_v1};

use crate::prompt::{CancelCheck, PromptBackend, PromptOutcome};
use crate::protocol::ApprovalRequest;

use super::render::{HEIGHT, KeyAction, OverlayExit, WIDTH, key_action, key_from_evdev, render};

/// How often the event loop wakes to check the deadline, halt, and countdown.
const TICK: Duration = Duration::from_millis(100);

struct State {
    compositor: Option<wl_compositor::WlCompositor>,
    shm: Option<wl_shm::WlShm>,
    layer_shell: Option<zwlr_layer_shell_v1::ZwlrLayerShellV1>,
    seat: Option<wl_seat::WlSeat>,
    keyboard: Option<wl_keyboard::WlKeyboard>,
    configured: bool,
    closed: bool,
    key: Option<u32>,
}

impl State {
    fn new() -> Self {
        Self {
            compositor: None,
            shm: None,
            layer_shell: None,
            seat: None,
            keyboard: None,
            configured: false,
            closed: false,
            key: None,
        }
    }
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

delegate_noop!(State: ignore wl_compositor::WlCompositor);
delegate_noop!(State: ignore wl_surface::WlSurface);
delegate_noop!(State: ignore wl_shm::WlShm);
delegate_noop!(State: ignore wl_shm_pool::WlShmPool);
delegate_noop!(State: ignore wl_buffer::WlBuffer);
delegate_noop!(State: ignore zwlr_layer_shell_v1::ZwlrLayerShellV1);

impl Dispatch<wl_seat::WlSeat, ()> for State {
    fn event(
        state: &mut Self,
        seat: &wl_seat::WlSeat,
        event: wl_seat::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_seat::Event::Capabilities {
            capabilities: WEnum::Value(caps),
        } = event
            && caps.contains(wl_seat::Capability::Keyboard)
            && state.keyboard.is_none()
        {
            state.keyboard = Some(seat.get_keyboard(qh, ()));
        }
    }
}

impl Dispatch<wl_keyboard::WlKeyboard, ()> for State {
    fn event(
        state: &mut Self,
        _: &wl_keyboard::WlKeyboard,
        event: wl_keyboard::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_keyboard::Event::Key {
            key,
            state: WEnum::Value(s),
            ..
        } = event
            && matches!(s, wl_keyboard::KeyState::Pressed)
        {
            state.key = Some(key);
        }
    }
}

impl Dispatch<zwlr_layer_surface_v1::ZwlrLayerSurfaceV1, ()> for State {
    fn event(
        state: &mut Self,
        layer: &zwlr_layer_surface_v1::ZwlrLayerSurfaceV1,
        event: zwlr_layer_surface_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_layer_surface_v1::Event::Configure { serial, .. } => {
                layer.ack_configure(serial);
                state.configured = true;
            }
            zwlr_layer_surface_v1::Event::Closed => state.closed = true,
            _ => {}
        }
    }
}

fn bind_globals(
    globals: &wayland_client::globals::GlobalList,
    qh: &QueueHandle<State>,
    state: &mut State,
) {
    state.compositor = globals.bind(qh, 1..=4, ()).ok();
    state.shm = globals.bind(qh, 1..=1, ()).ok();
    state.layer_shell = globals.bind(qh, 1..=4, ()).ok();
    state.seat = globals.bind(qh, 1..=7, ()).ok();
}

/// Creates an anonymous shared memory file holding the frame bytes.
fn shm_file(bytes: &[u8]) -> std::io::Result<std::fs::File> {
    use std::io::{Seek, Write};
    let mut file = tempfile_shm()?;
    file.write_all(bytes)?;
    file.flush()?;
    file.seek(std::io::SeekFrom::Start(0))?;
    Ok(file)
}

fn tempfile_shm() -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    let name = std::ffi::CString::new("vanta-guard-overlay").unwrap();
    // SAFETY: name is a valid C string.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor owned by this call.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Native Wayland layer-shell overlay.
#[derive(Debug, Default)]
pub struct WaylandOverlayBackend {
    lock: std::sync::Mutex<()>,
}

impl WaylandOverlayBackend {
    /// Checks that a Wayland compositor with layer shell and shared memory is reachable.
    pub fn connect() -> Result<Self, String> {
        let conn = Connection::connect_to_env().map_err(|e| format!("wayland connect: {e}"))?;
        let (globals, mut queue) =
            registry_queue_init::<State>(&conn).map_err(|e| format!("wayland registry: {e}"))?;
        let mut state = State::new();
        let qh = queue.handle();
        bind_globals(&globals, &qh, &mut state);
        queue
            .roundtrip(&mut state)
            .map_err(|e| format!("wayland roundtrip: {e}"))?;
        if state.compositor.is_none() || state.shm.is_none() {
            return Err("wayland compositor lacks wl_compositor or wl_shm".into());
        }
        if state.layer_shell.is_none() {
            return Err("wayland compositor does not support zwlr_layer_shell_v1".into());
        }
        Ok(Self::default())
    }
}

fn wait_readable(fd: BorrowedFd<'_>, timeout: Duration) -> bool {
    use std::os::fd::AsRawFd;
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = timeout.as_millis().clamp(1, 1000) as libc::c_int;
    // SAFETY: pfd is one valid pollfd.
    unsafe { libc::poll(&mut pfd, 1, ms) > 0 }
}

fn run(request: &ApprovalRequest, timeout: Duration, cancelled: CancelCheck<'_>) -> OverlayExit {
    let started = Instant::now();
    let deadline = started + timeout;
    let conn = match Connection::connect_to_env() {
        Ok(c) => c,
        Err(e) => return OverlayExit::Failed(format!("wayland connect: {e}")),
    };
    let (globals, mut queue): (_, EventQueue<State>) = match registry_queue_init(&conn) {
        Ok(v) => v,
        Err(e) => return OverlayExit::Failed(format!("wayland registry: {e}")),
    };
    let qh = queue.handle();
    let mut state = State::new();
    bind_globals(&globals, &qh, &mut state);
    if queue.roundtrip(&mut state).is_err() {
        return OverlayExit::Failed("wayland roundtrip failed".into());
    }
    let (Some(compositor), Some(shm), Some(layer_shell)) = (
        state.compositor.clone(),
        state.shm.clone(),
        state.layer_shell.clone(),
    ) else {
        return OverlayExit::Failed("wayland layer shell unavailable".into());
    };

    let surface = compositor.create_surface(&qh, ());
    let layer = layer_shell.get_layer_surface(
        &surface,
        None,
        zwlr_layer_shell_v1::Layer::Overlay,
        "vanta-guard".to_string(),
        &qh,
        (),
    );
    layer.set_size(WIDTH as u32, HEIGHT as u32);
    layer.set_keyboard_interactivity(zwlr_layer_surface_v1::KeyboardInteractivity::Exclusive);
    surface.commit();

    // Keep shm files alive while buffers may be in use.
    let mut files = Vec::new();
    let mut draw = |state_unused: &mut State,
                    queue: &mut EventQueue<State>,
                    remaining: Duration|
     -> Result<(), String> {
        let _ = (state_unused, queue);
        let frame = render(request, remaining, timeout);
        let bytes = frame.to_le_bytes();
        let file = shm_file(&bytes).map_err(|e| format!("overlay shm: {e}"))?;
        let pool = shm.create_pool(file.as_fd(), bytes.len() as i32, &qh, ());
        let buffer = pool.create_buffer(
            0,
            WIDTH as i32,
            HEIGHT as i32,
            (WIDTH * 4) as i32,
            wl_shm::Format::Argb8888,
            &qh,
            (),
        );
        pool.destroy();
        surface.attach(Some(&buffer), 0, 0);
        surface.damage_buffer(0, 0, WIDTH as i32, HEIGHT as i32);
        surface.commit();
        files.push((file, buffer));
        if files.len() > 3 {
            let (_, old) = files.remove(0);
            old.destroy();
        }
        Ok(())
    };

    let mut drawn_secs: Option<u64> = None;
    let exit = loop {
        if cancelled() {
            break OverlayExit::Halted;
        }
        let now = Instant::now();
        if now >= deadline {
            break OverlayExit::TimedOut;
        }
        if state.closed {
            break OverlayExit::Failed("overlay closed by compositor".into());
        }
        if let Some(code) = state.key.take()
            && let KeyAction::Decide(d) = key_action(key_from_evdev(code))
        {
            break OverlayExit::Decided(d);
        }
        if state.configured {
            let remaining = deadline - now;
            let secs = remaining.as_secs() + 1;
            if drawn_secs != Some(secs) {
                if let Err(e) = draw(&mut state, &mut queue, remaining) {
                    break OverlayExit::Failed(e);
                }
                drawn_secs = Some(secs);
            }
        }
        if let Err(e) = queue.dispatch_pending(&mut state) {
            break OverlayExit::Failed(format!("wayland dispatch: {e}"));
        }
        if let Err(e) = conn.flush() {
            break OverlayExit::Failed(format!("wayland flush: {e}"));
        }
        if let Some(guard) = queue.prepare_read() {
            let wait = (deadline - Instant::now()).min(TICK);
            if wait_readable(conn.as_fd(), wait) {
                match guard.read() {
                    Ok(_) => {}
                    Err(WaylandError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => break OverlayExit::Failed(format!("wayland read: {e}")),
                }
            } else {
                drop(guard);
            }
        }
    };
    layer.destroy();
    surface.destroy();
    let _ = conn.flush();
    exit
}

impl PromptBackend for WaylandOverlayBackend {
    fn name(&self) -> &'static str {
        "overlay-wayland"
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
                reason: Some("answered in Wayland overlay".into()),
            },
            OverlayExit::TimedOut => PromptOutcome::TimedOut,
            OverlayExit::Halted => {
                PromptOutcome::Unavailable("overlay closed: guard halted".into())
            }
            OverlayExit::Failed(e) => PromptOutcome::Unavailable(format!("overlay failed: {e}")),
        }
    }
}
