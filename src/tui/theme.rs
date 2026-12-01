//! Colour themes for the TUI. Nord is the default; the choice is kept in the database settings.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::BorderType;
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Theme {
    pub name: &'static str,
    pub description: &'static str,
    /// Screen background and default text.
    pub bg: Color,
    pub fg: Color,
    /// Secondary text (labels, hints, unchecked rows).
    pub muted: Color,
    pub border: Color,
    pub border_type: BorderType,
    /// Panel titles.
    pub title: Color,
    /// Table header.
    pub header: Color,
    /// Key names in hints.
    pub key: Color,
    /// Running jobs, focus.
    pub accent: Color,
    pub ok: Color,
    pub warn: Color,
    pub fail: Color,
    pub info: Color,
    pub ssh: Color,
    pub https: Color,
    /// Highlighted (cursor) row background; None = reverse video.
    pub cursor_bg: Option<Color>,
    /// Modal background.
    pub modal_bg: Color,
    /// Text on coloured buttons / segments.
    pub on_color: Color,
    /// Draw titles and the footer as powerline segments (needs a Powerline / Nerd Font).
    pub powerline: bool,
    /// Segment backgrounds for powerline titles and the footer (cycled).
    pub segments: &'static [Color],
}

const fn rgb(hex: u32) -> Color {
    Color::Rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub static THEMES: [Theme; 4] = [
    Theme {
        name: "nord",
        description: "Arctic blues on polar night (default)",
        bg: rgb(0x2E3440),
        fg: rgb(0xD8DEE9),
        muted: rgb(0x7B88A1),
        border: rgb(0x4C566A),
        border_type: BorderType::Rounded,
        title: rgb(0x88C0D0),
        header: rgb(0x81A1C1),
        key: rgb(0x88C0D0),
        accent: rgb(0x8FBCBB),
        ok: rgb(0xA3BE8C),
        warn: rgb(0xEBCB8B),
        fail: rgb(0xBF616A),
        info: rgb(0x81A1C1),
        ssh: rgb(0x81A1C1),
        https: rgb(0xB48EAD),
        cursor_bg: Some(rgb(0x434C5E)),
        modal_bg: rgb(0x3B4252),
        on_color: rgb(0x2E3440),
        powerline: false,
        segments: &[rgb(0x5E81AC), rgb(0x434C5E)],
    },
    Theme {
        name: "pastel",
        description: "Soft pastel colours on a dark base",
        bg: rgb(0x1E1E2E),
        fg: rgb(0xCDD6F4),
        muted: rgb(0x8087A2),
        border: rgb(0x585B70),
        border_type: BorderType::Rounded,
        title: rgb(0xF5C2E7),
        header: rgb(0xB4BEFE),
        key: rgb(0x89DCEB),
        accent: rgb(0x94E2D5),
        ok: rgb(0xA6E3A1),
        warn: rgb(0xF9E2AF),
        fail: rgb(0xF38BA8),
        info: rgb(0x89B4FA),
        ssh: rgb(0x89B4FA),
        https: rgb(0xF5C2E7),
        cursor_bg: Some(rgb(0x45475A)),
        modal_bg: rgb(0x313244),
        on_color: rgb(0x1E1E2E),
        powerline: false,
        segments: &[rgb(0xCBA6F7), rgb(0x45475A)],
    },
    Theme {
        name: "powerline",
        description: "Powerline segments (needs a Powerline / Nerd Font)",
        bg: rgb(0x1C1C1C),
        fg: rgb(0xE4E4E4),
        muted: rgb(0x8A8A8A),
        border: rgb(0x444444),
        border_type: BorderType::Plain,
        title: rgb(0x0087AF),
        header: rgb(0x5FAFD7),
        key: rgb(0xFFAF00),
        accent: rgb(0x00AFAF),
        ok: rgb(0x87AF00),
        warn: rgb(0xFFAF00),
        fail: rgb(0xD75F5F),
        info: rgb(0x5FAFD7),
        ssh: rgb(0x5FAFD7),
        https: rgb(0xAF87D7),
        cursor_bg: Some(rgb(0x3A3A3A)),
        modal_bg: rgb(0x262626),
        on_color: rgb(0xFFFFFF),
        powerline: true,
        segments: &[rgb(0x005F87), rgb(0x444444), rgb(0x5F5F87)],
    },
    Theme {
        name: "classic",
        description: "Terminal's own 16 colours (for terminals without 24-bit colour)",
        bg: Color::Reset,
        fg: Color::Reset,
        muted: Color::DarkGray,
        border: Color::DarkGray,
        border_type: BorderType::Rounded,
        title: Color::Reset,
        header: Color::DarkGray,
        key: Color::Cyan,
        accent: Color::Cyan,
        ok: Color::Green,
        warn: Color::Yellow,
        fail: Color::Red,
        info: Color::Blue,
        ssh: Color::Blue,
        https: Color::Magenta,
        cursor_bg: None,
        modal_bg: Color::Reset,
        on_color: Color::Black,
        powerline: false,
        segments: &[Color::Blue, Color::DarkGray],
    },
];

pub const DEFAULT: &str = "nord";

static CURRENT: AtomicUsize = AtomicUsize::new(0);

pub fn get() -> &'static Theme {
    &THEMES[CURRENT.load(Ordering::Relaxed) % THEMES.len()]
}

pub fn index_of(name: &str) -> Option<usize> {
    THEMES.iter().position(|t| t.name.eq_ignore_ascii_case(name.trim()))
}

pub fn names() -> String {
    THEMES.iter().map(|t| t.name).collect::<Vec<_>>().join(", ")
}

pub fn set(i: usize) {
    CURRENT.store(i % THEMES.len(), Ordering::Relaxed);
}

pub fn current_index() -> usize {
    CURRENT.load(Ordering::Relaxed) % THEMES.len()
}

const SEP: &str = "\u{e0b0}"; // Powerline right-pointing separator

/// Powerline segments: text on cycling backgrounds joined by arrow separators.
pub fn segments<'a>(parts: impl IntoIterator<Item = Vec<Span<'a>>>, t: &Theme, end_bg: Color) -> Vec<Span<'a>> {
    let parts: Vec<Vec<Span>> = parts.into_iter().collect();
    let mut out = vec![];
    for (i, p) in parts.iter().enumerate() {
        let bg = t.segments[i % t.segments.len()];
        out.push(Span::styled(" ", Style::new().bg(bg)));
        for s in p {
            out.push(s.clone().patch_style(Style::new().bg(bg)));
        }
        out.push(Span::styled(" ", Style::new().bg(bg)));
        let next = if i + 1 < parts.len() { t.segments[(i + 1) % t.segments.len()] } else { end_bg };
        out.push(Span::styled(SEP, Style::new().fg(bg).bg(next)));
    }
    out
}

/// A panel title in the theme's style; " · " separated parts become segments in the powerline theme.
pub fn title(text: &str) -> Line<'static> {
    let t = get();
    if t.powerline {
        let parts = text.trim().split(" · ").map(|p| vec![Span::styled(p.to_string(), Style::new().fg(t.on_color).add_modifier(Modifier::BOLD))]);
        Line::from(segments(parts, t, t.bg))
    } else {
        Line::from(Span::styled(text.to_string(), Style::new().fg(t.title).add_modifier(Modifier::BOLD)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nord_is_default_and_lookup_works() {
        assert_eq!(THEMES[0].name, DEFAULT);
        assert_eq!(index_of(DEFAULT), Some(0));
        assert_eq!(index_of("Pastel"), Some(1));
        assert_eq!(index_of("powerline"), Some(2));
        assert_eq!(index_of("nope"), None);
    }

    #[test]
    fn powerline_segments_alternate_and_close() {
        let t = &THEMES[2];
        let s = segments(vec![vec![Span::raw("a")], vec![Span::raw("b")]], t, t.bg);
        let seps: Vec<&Span> = s.iter().filter(|x| x.content == SEP).collect();
        assert_eq!(seps.len(), 2);
        assert_eq!(seps[0].style.fg, Some(t.segments[0]));
        assert_eq!(seps[0].style.bg, Some(t.segments[1]));
        assert_eq!(seps[1].style.bg, Some(t.bg));
    }
}
