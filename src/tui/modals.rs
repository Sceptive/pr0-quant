//! Modal dialogs: confirmations, operator questions, credentials, help.

use super::theme::{self, Theme};
use crate::remediate::Ask;
use ratatui::layout::{Constraint, Flex, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};
use ratatui::Frame;

pub const CRED_FIELDS: [&str; 5] = ["User", "Password", "Sudo password", "Key file", "Key passphrase"];
pub const ADD_FIELDS: [&str; 7] = ["Type", "Alias", "Host", "Port", "User", "Key file", "SNI"];

pub enum Modal {
    ConfirmRemediate { idxs: Vec<usize>, lines: Vec<String> },
    Ask(Ask),
    Creds { idxs: Vec<usize>, title: String, fields: [String; 5], focus: usize, rerun: bool },
    AddTarget { fields: [String; 7], focus: usize, error: Option<String> },
    Scan { fields: [String; 2], focus: usize, error: Option<String> },
    ConfirmDelete { idx: usize, alias: String },
    /// Settings: theme, policy, dry-run (focus = selected item).
    Settings { focus: usize },
    Help,
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let [v] = Layout::vertical([Constraint::Length(h.min(area.height))]).flex(Flex::Center).areas(area);
    let [r] = Layout::horizontal([Constraint::Length(w.min(area.width))]).flex(Flex::Center).areas(v);
    r
}

fn frame_block(title: &str, color: Color) -> Block<'static> {
    let t = theme::get();
    let title = if t.powerline {
        Line::from(vec![
            Span::styled(format!(" {title} "), Style::new().fg(t.on_color).bg(color).add_modifier(Modifier::BOLD)),
            Span::styled("\u{e0b0}", Style::new().fg(color).bg(t.modal_bg)),
        ])
    } else {
        Line::from(Span::styled(format!(" {title} "), Style::new().fg(color).add_modifier(Modifier::BOLD)))
    };
    Block::bordered().border_type(t.border_type).border_style(Style::new().fg(color)).style(Style::new().bg(t.modal_bg).fg(t.fg)).title(title)
}

/// Style of the focused input field.
fn focus_style(t: &Theme) -> Style {
    match t.cursor_bg {
        Some(bg) => Style::new().bg(bg).fg(t.accent).add_modifier(Modifier::BOLD),
        None => Style::new().add_modifier(Modifier::REVERSED),
    }
}

fn button(t: &Theme, key: &'static str, bg: Color) -> Span<'static> {
    Span::styled(key, Style::new().fg(t.on_color).bg(bg).add_modifier(Modifier::BOLD))
}

pub const SETTINGS: [&str; 3] = ["Theme", "Policy", "Dry-run"];

pub fn draw(f: &mut Frame, m: &Modal, strict: bool, dry_run: bool) {
    let t = theme::get();
    let area = f.area();
    match m {
        Modal::ConfirmRemediate { lines, .. } => {
            let mut text: Vec<Line> = lines.iter().map(|l| Line::from(l.as_str())).collect();
            text.push(Line::from(""));
            text.push(Line::from(vec![
                button(t, " y ", t.ok),
                Span::raw(" apply   "),
                button(t, " n ", t.fail),
                Span::raw(" cancel"),
            ]));
            let h = (text.len() as u16 + 2).min(area.height.saturating_sub(2));
            let r = centered(area, 96, h.max(8));
            f.render_widget(Clear, r);
            f.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }).block(frame_block("Remediate", t.warn)), r);
        }
        Modal::Ask(a) => {
            let mut text: Vec<Line> = a.body.lines().map(|l| Line::from(l.to_string())).collect();
            text.push(Line::from(""));
            text.push(Line::from(vec![
                button(t, " y ", t.ok),
                Span::raw(" approve   "),
                button(t, " n ", t.fail),
                Span::raw(" decline"),
            ]));
            let r = centered(area, 100, (text.len() as u16 + 6).max(10));
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(text).wrap(Wrap { trim: false }).block(frame_block(&format!("{}: {}", a.target, a.title), t.https)),
                r,
            );
        }
        Modal::Creds { title, fields, focus, .. } => {
            let mut text = vec![Line::from(title.as_str().fg(t.muted)), Line::from("")];
            for (i, name) in CRED_FIELDS.iter().enumerate() {
                let secret = matches!(i, 1 | 2 | 4);
                let val = if secret { "•".repeat(fields[i].chars().count()) } else { fields[i].clone() };
                let st = if i == *focus { focus_style(t) } else { Style::new() };
                text.push(Line::from(vec![
                    Span::raw(format!("{name:>15}: ")),
                    Span::styled(format!("{val:<40}"), st),
                ]));
            }
            text.push(Line::from(""));
            text.push(Line::from("Tab/↑↓ move · Enter apply · Esc cancel · empty fields keep current value".fg(t.muted)));
            let r = centered(area, 76, text.len() as u16 + 2);
            f.render_widget(Clear, r);
            f.render_widget(Paragraph::new(text).block(frame_block("Credentials", t.accent)), r);
        }
        Modal::AddTarget { fields, focus, error } => {
            let https = fields[0] == "https";
            let hints = [
                "space: ssh ↔ https",
                if https { "default: https://host:port" } else { "default: the host" },
                "name or IP (required)",
                if https { "default: 443" } else { "default: 22" },
                if https { "(ssh only)" } else { "default: --user or root" },
                if https { "(ssh only)" } else { "optional, e.g. ~/.ssh/id_ed25519" },
                if https { "optional TLS server name" } else { "(https only)" },
            ];
            let mut text = vec![Line::from("Saved in the database and loaded on every start.".fg(t.muted)), Line::from("")];
            for (i, name) in ADD_FIELDS.iter().enumerate() {
                let unused = (https && matches!(i, 4 | 5)) || (!https && i == 6);
                let st = if i == *focus { focus_style(t) } else if unused { Style::new().fg(t.muted) } else { Style::new() };
                let mut l = vec![Span::raw(format!("{name:>9}: ")), Span::styled(format!("{:<34}", fields[i]), st)];
                if fields[i].is_empty() || i == 0 {
                    l.push(Span::raw(format!("  {}", hints[i])).fg(t.muted));
                }
                text.push(Line::from(l));
            }
            text.push(Line::from(""));
            if let Some(e) = error {
                text.push(Line::from(e.as_str()).fg(t.fail));
            }
            text.push(Line::from("Tab/↑↓ move · Enter add · Esc cancel · passwords: p after adding".fg(t.muted)));
            let r = centered(area, 84, text.len() as u16 + 2);
            f.render_widget(Clear, r);
            f.render_widget(Paragraph::new(text).block(frame_block("Add target", t.ok)), r);
        }
        Modal::Scan { fields, focus, error } => {
            let names = ["Ranges", "Ports"];
            let hints = ["10.0.0.0/24, 10.0.1.5-40, host.example", "comma separated, ranges allowed"];
            let mut text = vec![
                Line::from("Finds HTTPS (TLS) services, checks their post-quantum key exchange".fg(t.muted)),
                Line::from("and saves them as targets.".fg(t.muted)),
                Line::from(""),
            ];
            for i in 0..2 {
                let st = if i == *focus { focus_style(t) } else { Style::new() };
                let mut l = vec![Span::raw(format!("{:>7}: ", names[i])), Span::styled(format!("{:<40}", fields[i]), st)];
                if fields[i].is_empty() {
                    l.push(Span::raw(format!("  {}", hints[i])).fg(t.muted));
                }
                text.push(Line::from(l));
            }
            text.push(Line::from(""));
            if let Some(e) = error {
                text.push(Line::from(e.as_str()).fg(t.fail));
            }
            text.push(Line::from("Tab move · Enter scan · Esc cancel · only scan networks you are allowed to".fg(t.muted)));
            let r = centered(area, 96, text.len() as u16 + 2);
            f.render_widget(Clear, r);
            f.render_widget(Paragraph::new(text).block(frame_block("Scan for HTTPS services", t.ok)), r);
        }
        Modal::ConfirmDelete { alias, .. } => {
            let text = vec![
                Line::from(format!("Remove {alias} and its saved results from the database?")),
                Line::from(""),
                Line::from(vec![
                    button(t, " y ", t.fail),
                    Span::raw(" remove   "),
                    button(t, " n ", t.ok),
                    Span::raw(" keep"),
                ]),
            ];
            let r = centered(area, 64, 5);
            f.render_widget(Clear, r);
            f.render_widget(Paragraph::new(text).block(frame_block("Remove target", t.fail)), r);
        }
        Modal::Settings { focus } => {
            let value = |i: usize| -> String {
                match i {
                    0 => t.name.to_string(),
                    1 => if strict { "strict (PQ only)".into() } else { "pq-first".into() },
                    _ => if dry_run { "on".into() } else { "off".into() },
                }
            };
            let mut text = vec![Line::from("↑↓ choose · ←→ / space change · Enter / Esc close".fg(t.muted)), Line::from("")];
            for (i, name) in SETTINGS.iter().enumerate() {
                let st = if i == *focus { focus_style(t) } else { Style::new() };
                text.push(Line::from(vec![
                    Span::styled(format!("{name:>9}: "), Style::new().fg(t.muted)),
                    Span::styled(format!(" ‹ {:<18} › ", value(i)), st),
                ]));
            }
            text.push(Line::from(""));
            text.push(Line::from(Span::styled("Themes", Style::new().fg(t.header).add_modifier(Modifier::BOLD))));
            for th in theme::THEMES.iter() {
                let mark = if th.name == t.name { "●" } else { "○" };
                // colour swatch in the theme's own palette
                let mut l = vec![Span::styled(format!("  {mark} {:<10}", th.name), Style::new().fg(if th.name == t.name { t.accent } else { t.fg }))];
                for c in [th.bg, th.title, th.ok, th.warn, th.fail, th.https] {
                    l.push(Span::styled("██", Style::new().fg(c)));
                }
                l.push(Span::styled(format!("  {}", th.description), Style::new().fg(t.muted)));
                text.push(Line::from(l));
            }
            text.push(Line::from(""));
            text.push(Line::from("The theme is saved in the database; --theme NAME overrides it.".fg(t.muted)));
            let r = centered(area, 104, text.len() as u16 + 2);
            f.render_widget(Clear, r);
            f.render_widget(Paragraph::new(text).block(frame_block("Settings", t.accent)), r);
        }
        Modal::Help => {
            let keys = [
                ("↑↓ / j k", "move"),
                ("space", "select / unselect target"),
                ("a", "select all / none (visible)"),
                ("/", "filter by alias or host"),
                ("l", "reload targets from ssh_config"),
                ("c", "check selected (or current) targets without a saved result"),
                ("C", "check again, even if a result is saved"),
                ("+ / Ins", "add an SSH or HTTPS target (saved in the database)"),
                ("S", "scan IP ranges for HTTPS services"),
                ("x / Del", "remove an added or scanned target"),
                ("r", "remediate selected (or current) targets"),
                ("s", "toggle strict policy (PQ-only KEX)"),
                ("n", "toggle dry-run"),
                ("o / F2", "settings: theme, policy, dry-run"),
                ("p", "set credentials for selected targets"),
                ("e", "export JSON + HTML report"),
                ("PgUp/PgDn", "page through targets (also Ctrl-b / Ctrl-f)"),
                ("Ctrl-u/d", "half a page up / down"),
                ("Home/End g/G", "first / last target"),
                ("[ / ]", "scroll details"),
                ("q", "quit (writes a report if actions ran)"),
            ];
            let text: Vec<Line> = keys.iter().map(|(k, d)| Line::from(vec![Span::styled(format!("{k:>12}  "), Style::new().fg(t.key).bold()), Span::raw(*d)])).collect();
            let r = centered(area, 72, text.len() as u16 + 2);
            f.render_widget(Clear, r);
            f.render_widget(Paragraph::new(text).block(frame_block("Keys", t.info)), r);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    /// Every dialog draws under every theme (a theme-specific bug once recursed forever in Settings).
    #[test]
    fn all_modals_render_in_all_themes() {
        for i in 0..theme::THEMES.len() {
            theme::set(i);
            let (reply, _rx) = tokio::sync::oneshot::channel();
            let modals = vec![
                Modal::ConfirmRemediate { idxs: vec![0], lines: vec!["a".into(), "b".into()] },
                Modal::Ask(Ask { target: "t".into(), title: "upgrade?".into(), body: "line 1\nline 2".into(), reply }),
                Modal::Creds { idxs: vec![0], title: "For: t".into(), fields: Default::default(), focus: 1, rerun: false },
                Modal::AddTarget { fields: ["https".into(), String::new(), "h".into(), String::new(), String::new(), String::new(), String::new()], focus: 0, error: Some("bad".into()) },
                Modal::Scan { fields: ["10.0.0.0/30".into(), "443".into()], focus: 0, error: None },
                Modal::ConfirmDelete { idx: 0, alias: "x".into() },
                Modal::Settings { focus: 0 },
                Modal::Settings { focus: 2 },
                Modal::Help,
            ];
            for m in &modals {
                for (w, h) in [(160, 45), (60, 12)] {
                    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
                    term.draw(|f| draw(f, m, i % 2 == 0, i % 2 == 1)).unwrap();
                }
            }
        }
        theme::set(0);
    }
}
