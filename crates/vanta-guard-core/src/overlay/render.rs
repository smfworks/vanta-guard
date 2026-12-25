//! Platform-independent overlay model: key mapping, text layout, and software rendering
//! into a 32-bit pixel buffer (0xAARRGGBB, the wl_shm ARGB8888 / X11 TrueColor layout).

use std::time::Duration;

use crate::prompt::pretty_arguments;
use crate::protocol::{ApprovalRequest, Decision, Risk};

use super::font::{GLYPH_H, GLYPH_W, glyph};

/// Overlay width in pixels.
pub const WIDTH: usize = 760;
/// Overlay height in pixels.
pub const HEIGHT: usize = 500;

/// Security banner text. Always drawn, so a look-alike window is easier to spot.
pub const BANNER: &str = "VANTA GUARD | APPROVAL REQUIRED";

/// A key press, normalized across Wayland (evdev codes) and X11 (keysyms).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayKey {
    Char(char),
    Escape,
    Other,
}

/// What a key press does to the overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    Decide(Decision),
    Ignore,
}

/// Maps a key to a decision. Keyboard only, so stray clicks cannot approve anything.
///
/// 1 or o = ALLOW_ONCE, 2 or s = ALLOW_SESSION, 3, d, or Esc = DENY, 4 or k = ABORT_TASK.
pub fn key_action(key: OverlayKey) -> KeyAction {
    match key {
        OverlayKey::Escape => KeyAction::Decide(Decision::Deny),
        OverlayKey::Char(c) => match c.to_ascii_lowercase() {
            '1' | 'o' => KeyAction::Decide(Decision::AllowOnce),
            '2' | 's' => KeyAction::Decide(Decision::AllowSession),
            '3' | 'd' => KeyAction::Decide(Decision::Deny),
            '4' | 'k' => KeyAction::Decide(Decision::AbortTask),
            _ => KeyAction::Ignore,
        },
        OverlayKey::Other => KeyAction::Ignore,
    }
}

/// Maps a Linux evdev key code (as delivered by wl_keyboard) to an overlay key.
pub fn key_from_evdev(code: u32) -> OverlayKey {
    match code {
        1 => OverlayKey::Escape,
        2 => OverlayKey::Char('1'),
        3 => OverlayKey::Char('2'),
        4 => OverlayKey::Char('3'),
        5 => OverlayKey::Char('4'),
        24 => OverlayKey::Char('o'),
        31 => OverlayKey::Char('s'),
        32 => OverlayKey::Char('d'),
        37 => OverlayKey::Char('k'),
        79 => OverlayKey::Char('1'),
        80 => OverlayKey::Char('2'),
        81 => OverlayKey::Char('3'),
        75 => OverlayKey::Char('4'),
        _ => OverlayKey::Other,
    }
}

/// Maps an X11 keysym to an overlay key.
pub fn key_from_keysym(keysym: u32) -> OverlayKey {
    match keysym {
        0xff1b => OverlayKey::Escape,
        0x20..=0x7e => OverlayKey::Char(keysym as u8 as char),
        0xffb1..=0xffb9 => OverlayKey::Char((b'1' + (keysym - 0xffb1) as u8) as char),
        _ => OverlayKey::Other,
    }
}

/// Why an overlay closed without a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayExit {
    Decided(Decision),
    TimedOut,
    Halted,
    Failed(String),
}

/// Risk accent color (0xRRGGBB).
pub fn risk_color(risk: Risk) -> u32 {
    match risk {
        Risk::Low => 0x3F_B950,
        Risk::Medium => 0xD2_9922,
        Risk::High => 0xF8_5139,
    }
}

/// Replaces control characters and non-ASCII characters so request text cannot
/// draw misleading glyphs or hide content.
pub fn sanitize_display(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\n' || c == '\t' {
                ' '
            } else if c.is_control() || !c.is_ascii() {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// A rendered frame: WIDTH x HEIGHT pixels of 0xAARRGGBB.
#[derive(Debug, Clone)]
pub struct Frame {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u32>,
}

impl Frame {
    fn new(width: usize, height: usize, color: u32) -> Self {
        Self {
            width,
            height,
            pixels: vec![color; width * height],
        }
    }

    fn put(&mut self, x: usize, y: usize, color: u32) {
        if x < self.width && y < self.height {
            self.pixels[y * self.width + x] = color;
        }
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: u32) {
        for yy in y..y + h {
            for xx in x..x + w {
                self.put(xx, yy, color);
            }
        }
    }

    fn rect_outline(&mut self, x: usize, y: usize, w: usize, h: usize, t: usize, color: u32) {
        self.fill_rect(x, y, w, t, color);
        self.fill_rect(x, y + h.saturating_sub(t), w, t, color);
        self.fill_rect(x, y, t, h, color);
        self.fill_rect(x + w.saturating_sub(t), y, t, h, color);
    }

    /// Draws text with the top-left corner at (x, y), scaled by an integer factor.
    pub fn draw_text(&mut self, x: usize, y: usize, text: &str, scale: usize, color: u32) {
        let mut cx = x;
        for c in text.chars() {
            let g = glyph(c);
            for (col, bits) in g.iter().enumerate() {
                for row in 0..GLYPH_H {
                    if bits & (1 << row) != 0 {
                        self.fill_rect(cx + col * scale, y + row * scale, scale, scale, color);
                    }
                }
            }
            cx += (GLYPH_W + 1) * scale;
        }
    }

    /// Pixel at (x, y), for tests.
    pub fn pixel(&self, x: usize, y: usize) -> u32 {
        self.pixels[y * self.width + x]
    }

    /// Bytes in little-endian memory order (B, G, R, A), as expected by wl_shm ARGB8888.
    pub fn to_le_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.pixels.len() * 4);
        for p in &self.pixels {
            out.extend_from_slice(&p.to_le_bytes());
        }
        out
    }
}

/// Width of text in pixels at a scale.
pub fn text_width(text: &str, scale: usize) -> usize {
    let n = text.chars().count();
    if n == 0 {
        0
    } else {
        (n * (GLYPH_W + 1) - 1) * scale
    }
}

/// Wraps text into lines of at most cols characters, breaking long words.
pub fn wrap(text: &str, cols: usize, max_lines: usize) -> Vec<String> {
    let cols = cols.max(1);
    let mut lines = Vec::new();
    let mut truncated = false;
    'outer: for raw in text.split('\n') {
        let mut current = String::new();
        for word in raw.split(' ') {
            let mut word = word.to_string();
            while word.chars().count() > cols {
                if !current.is_empty() {
                    lines.push(std::mem::take(&mut current));
                }
                let head: String = word.chars().take(cols).collect();
                word = word.chars().skip(cols).collect();
                lines.push(head);
                if lines.len() >= max_lines {
                    truncated = true;
                    break 'outer;
                }
            }
            let need = if current.is_empty() {
                word.chars().count()
            } else {
                current.chars().count() + 1 + word.chars().count()
            };
            if need > cols && !current.is_empty() {
                lines.push(std::mem::take(&mut current));
                if lines.len() >= max_lines {
                    truncated = true;
                    break 'outer;
                }
            }
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(&word);
        }
        lines.push(current);
        if lines.len() >= max_lines {
            truncated = true;
            break;
        }
    }
    if truncated {
        if let Some(last) = lines.last_mut() {
            let mut s: String = last.chars().take(cols.saturating_sub(4)).collect();
            s.push_str(" ...");
            *last = s;
        }
    }
    lines
}

const BG: u32 = 0xFF14_161B;
const PANEL: u32 = 0xFF1E_222A;
const FG: u32 = 0xFFE6_E6E6;
const MUTED: u32 = 0xFF9A_A0AA;
const WHITE: u32 = 0xFFFF_FFFF;

const MARGIN: usize = 24;
const SCALE: usize = 2;
const COLS: usize = (WIDTH - 2 * MARGIN - 16) / ((GLYPH_W + 1) * SCALE);

/// Lines of the arguments preview shown on the overlay.
pub fn arguments_preview(request: &ApprovalRequest) -> Vec<String> {
    let text = sanitize_display(&pretty_arguments(&request.arguments));
    wrap(&text, COLS, 9)
}

/// Renders one overlay frame with the remaining time shown as a countdown.
pub fn render(request: &ApprovalRequest, remaining: Duration, total: Duration) -> Frame {
    let accent = 0xFF00_0000 | risk_color(request.risk);
    let mut f = Frame::new(WIDTH, HEIGHT, BG);
    f.rect_outline(0, 0, WIDTH, HEIGHT, 4, accent);

    // Security banner.
    let banner_h = 56;
    f.fill_rect(4, 4, WIDTH - 8, banner_h, accent);
    f.draw_text(MARGIN, 18, BANNER, 3, WHITE);
    let risk = format!("RISK {}", request.risk.as_str().to_uppercase());
    let rw = text_width(&risk, 2);
    f.draw_text(WIDTH - MARGIN - rw, 22, &risk, 2, WHITE);

    let label_x = MARGIN;
    let value_x = MARGIN + 8 * (GLYPH_W + 1) * SCALE;
    let mut y = 4 + banner_h + 18;
    let line_h = GLYPH_H * SCALE + 10;

    let field = |f: &mut Frame, label: &str, value: &str, y: &mut usize| {
        f.draw_text(label_x, *y, label, SCALE, MUTED);
        let v: String = sanitize_display(value).chars().take(COLS).collect();
        f.draw_text(value_x, *y, &v, SCALE, FG);
        *y += line_h;
    };
    field(&mut f, "Addon:", &request.addon, &mut y);
    field(&mut f, "Tool:", &request.tool, &mut y);
    field(&mut f, "Task:", &request.task_id, &mut y);

    f.draw_text(label_x, y, "Summary:", SCALE, MUTED);
    y += line_h;
    for line in wrap(&sanitize_display(&request.summary), COLS + 8, 2) {
        f.draw_text(label_x, y, &line, SCALE, FG);
        y += line_h;
    }

    f.draw_text(label_x, y, "Arguments:", SCALE, MUTED);
    y += line_h;
    let panel_top = y - 4;
    let preview = arguments_preview(request);
    let panel_h = 9 * line_h + 4;
    f.fill_rect(
        MARGIN - 8,
        panel_top,
        WIDTH - 2 * MARGIN + 16,
        panel_h,
        PANEL,
    );
    for line in &preview {
        f.draw_text(label_x, y, line, SCALE, FG);
        y += line_h;
    }

    // Countdown bar and text.
    let bottom = HEIGHT - 64;
    let secs = remaining.as_secs() + u64::from(remaining.subsec_millis() > 0);
    let countdown = format!("Time left: {secs}s (no answer = DENY)");
    f.draw_text(MARGIN, bottom, &countdown, SCALE, FG);
    let bar_y = bottom + line_h;
    let bar_w = WIDTH - 2 * MARGIN;
    f.fill_rect(MARGIN, bar_y, bar_w, 8, PANEL);
    let total_ms = total.as_millis().max(1);
    let frac = (remaining.as_millis().min(total_ms) * bar_w as u128 / total_ms) as usize;
    f.fill_rect(MARGIN, bar_y, frac, 8, accent);

    let keys = "1/o once     2/s session     3/d/Esc deny     4/k kill task";
    f.draw_text(MARGIN, HEIGHT - 26, keys, SCALE, MUTED);
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req(risk: Risk) -> ApprovalRequest {
        ApprovalRequest {
            request_id: "6f1c2a4e-8b3d-4c5e-9f70-1a2b3c4d5e6f".into(),
            task_id: "task-1".into(),
            addon: "vanta-desk".into(),
            tool: "shell.exec".into(),
            risk,
            summary: "Delete temporary files".into(),
            arguments: json!({"cmd": "rm -rf /tmp/example", "count": 2}),
            timeout_secs: None,
        }
    }

    #[test]
    fn keybindings_map_to_decisions() {
        let d = |k| key_action(k);
        assert_eq!(
            d(OverlayKey::Char('1')),
            KeyAction::Decide(Decision::AllowOnce)
        );
        assert_eq!(
            d(OverlayKey::Char('o')),
            KeyAction::Decide(Decision::AllowOnce)
        );
        assert_eq!(
            d(OverlayKey::Char('O')),
            KeyAction::Decide(Decision::AllowOnce)
        );
        assert_eq!(
            d(OverlayKey::Char('2')),
            KeyAction::Decide(Decision::AllowSession)
        );
        assert_eq!(
            d(OverlayKey::Char('s')),
            KeyAction::Decide(Decision::AllowSession)
        );
        assert_eq!(d(OverlayKey::Char('3')), KeyAction::Decide(Decision::Deny));
        assert_eq!(d(OverlayKey::Char('d')), KeyAction::Decide(Decision::Deny));
        assert_eq!(d(OverlayKey::Escape), KeyAction::Decide(Decision::Deny));
        assert_eq!(
            d(OverlayKey::Char('4')),
            KeyAction::Decide(Decision::AbortTask)
        );
        assert_eq!(
            d(OverlayKey::Char('k')),
            KeyAction::Decide(Decision::AbortTask)
        );
        assert_eq!(d(OverlayKey::Char('x')), KeyAction::Ignore);
        assert_eq!(d(OverlayKey::Char('\n')), KeyAction::Ignore);
        assert_eq!(d(OverlayKey::Other), KeyAction::Ignore);
    }

    #[test]
    fn evdev_and_keysym_codes_map() {
        assert_eq!(key_from_evdev(1), OverlayKey::Escape);
        assert_eq!(key_from_evdev(2), OverlayKey::Char('1'));
        assert_eq!(key_from_evdev(24), OverlayKey::Char('o'));
        assert_eq!(key_from_evdev(31), OverlayKey::Char('s'));
        assert_eq!(key_from_evdev(32), OverlayKey::Char('d'));
        assert_eq!(key_from_evdev(37), OverlayKey::Char('k'));
        assert_eq!(key_from_evdev(30), OverlayKey::Other);
        assert_eq!(key_from_keysym(0xff1b), OverlayKey::Escape);
        assert_eq!(key_from_keysym(u32::from(b'S')), OverlayKey::Char('S'));
        assert_eq!(key_from_keysym(0xffb4), OverlayKey::Char('4'));
        assert_eq!(
            key_action(key_from_keysym(u32::from(b'K'))),
            KeyAction::Decide(Decision::AbortTask)
        );
    }

    #[test]
    fn risk_colors_are_distinct() {
        assert_ne!(risk_color(Risk::Low), risk_color(Risk::Medium));
        assert_ne!(risk_color(Risk::Medium), risk_color(Risk::High));
        assert_ne!(risk_color(Risk::Low), risk_color(Risk::High));
    }

    #[test]
    fn render_draws_banner_in_risk_color_and_countdown() {
        for risk in [Risk::Low, Risk::Medium, Risk::High] {
            let f = render(&req(risk), Duration::from_secs(30), Duration::from_secs(60));
            assert_eq!(f.pixels.len(), WIDTH * HEIGHT);
            let accent = 0xFF00_0000 | risk_color(risk);
            // Banner background just inside the border.
            assert_eq!(f.pixel(WIDTH - 10, 8), accent);
            assert_eq!(f.pixel(0, 0), accent);
            // Banner text has white pixels.
            let white = (20..400)
                .flat_map(|x| (18..40).map(move |y| (x, y)))
                .filter(|&(x, y)| f.pixel(x, y) == WHITE)
                .count();
            assert!(white > 200, "banner text missing for {risk:?}");
            // Countdown bar is about half full at 30s of 60s.
            let bar_y = HEIGHT - 64 + GLYPH_H * SCALE + 10 + 2;
            let filled = (MARGIN..WIDTH - MARGIN)
                .filter(|&x| f.pixel(x, bar_y) == accent)
                .count();
            let half = (WIDTH - 2 * MARGIN) / 2;
            assert!(filled.abs_diff(half) <= 2, "filled {filled} half {half}");
        }
    }

    #[test]
    fn countdown_changes_between_seconds() {
        let a = render(
            &req(Risk::Low),
            Duration::from_secs(10),
            Duration::from_secs(60),
        );
        let b = render(
            &req(Risk::Low),
            Duration::from_secs(9),
            Duration::from_secs(60),
        );
        assert_ne!(a.pixels, b.pixels);
    }

    #[test]
    fn display_text_is_sanitized() {
        let s = sanitize_display("a\u{1b}[2Jb\u{202e}c\nd");
        assert_eq!(s, "a?[2Jb?c d");
        let mut r = req(Risk::High);
        r.arguments = json!({"x": "\u{1b}]0;t\u{7}"});
        let lines = arguments_preview(&r).join("\n");
        assert!(!lines.contains('\u{1b}'));
        assert!(!lines.contains('\u{7}'));
    }

    #[test]
    fn wrap_limits_lines_and_marks_truncation() {
        let lines = wrap(&"word ".repeat(400), 20, 3);
        assert_eq!(lines.len(), 3);
        assert!(lines[2].ends_with("..."));
        let long = wrap(&"x".repeat(50), 20, 5);
        assert_eq!(long.len(), 3);
        assert!(long.iter().all(|l| l.chars().count() <= 20));
    }

    #[test]
    fn frame_bytes_are_little_endian_bgra() {
        let f = Frame {
            width: 1,
            height: 1,
            pixels: vec![0xFF11_2233],
        };
        assert_eq!(f.to_le_bytes(), vec![0x33, 0x22, 0x11, 0xFF]);
    }
}
