//! Layout and widgets.

use super::app::{App, Status};
use super::modals;
use super::theme::{self, Theme};
use crate::algorithms as alg;
use crate::model::{Severity, Verdict};
use crate::report;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

const SPIN: [&str; 8] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧"];

fn verdict_style(t: &Theme, v: Verdict) -> Style {
    match v {
        Verdict::Compliant => Style::new().fg(t.ok).bold(),
        Verdict::Partial => Style::new().fg(t.warn).bold(),
        Verdict::NonCompliant => Style::new().fg(t.fail).bold(),
        Verdict::Unknown => Style::new().fg(t.muted),
    }
}

pub fn block(title: String) -> Block<'static> {
    let t = theme::get();
    Block::bordered()
        .border_type(t.border_type)
        .border_style(Style::new().fg(t.border))
        .style(Style::new().bg(t.bg).fg(t.fg))
        .title(theme::title(&title))
}

pub fn draw(f: &mut Frame, app: &App) {
    let t = theme::get();
    f.render_widget(Block::new().style(Style::new().bg(t.bg).fg(t.fg)), f.area());
    let [top, bottom, help] = Layout::vertical([Constraint::Percentage(55), Constraint::Min(8), Constraint::Length(2)]).areas(f.area());
    draw_table(f, app, top);
    let [details, log] = Layout::horizontal([Constraint::Percentage(58), Constraint::Percentage(42)]).areas(bottom);
    draw_details(f, app, details);
    draw_log(f, app, log);
    draw_help(f, app, help);
    if let Some(m) = &app.modal {
        modals::draw(f, m, app.strict(), app.dry_run());
    }
}

fn draw_table(f: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let th = theme::get();
    let vis = app.visible();
    let rows: Vec<Row> = vis
        .iter()
        .map(|&i| {
            let r = &app.rows[i];
            let sel = if app.selected.contains(&i) { "[x]" } else { "[ ]" };
            let ver = r.result.as_ref().map(report::version_str).unwrap_or_else(|| "-".into());
            let (status, st) = match (&r.status, &r.result) {
                (Status::Running(what), _) => (format!("{} {what}", SPIN[app.spinner % SPIN.len()]), Style::new().fg(th.accent)),
                (_, Some(res)) => {
                    let v = res.final_verdict();
                    let label = match res.verdict_after {
                        Some(a) if a != res.verdict => format!("● {} → {}", res.verdict.label(), a.label()),
                        _ => format!("● {}", v.label()),
                    };
                    (label, verdict_style(th, v))
                }
                _ if r.target.proxy.is_some() => ("○ proxy unsupported".into(), Style::new().fg(th.muted)),
                _ => ("○ not checked".into(), Style::new().fg(th.muted)),
            };
            let info = match &r.result {
                Some(res) => {
                    let s = res.remediation_summary.clone().unwrap_or_else(|| {
                        let pq = report::pq_offered(res);
                        if pq.is_empty() { res.remediability.label() } else { pq.join(",") }
                    });
                    match r.saved {
                        Some(at) => format!("saved {} · {s}", at.with_timezone(&chrono::Local).format("%m-%d %H:%M")),
                        None => s,
                    }
                }
                None => r.target.source.clone(),
            };
            let kind = if r.target.is_https() { Cell::from("https").fg(th.https) } else { Cell::from("ssh").fg(th.ssh) };
            Row::new(vec![
                Cell::from(sel).fg(if app.selected.contains(&i) { th.accent } else { th.muted }),
                kind,
                Cell::from(r.target.alias.clone()).bold(),
                Cell::from(r.target.addr()),
                Cell::from(r.target.user_label()),
                Cell::from(ver),
                Cell::from(status).style(st),
                Cell::from(info).fg(th.muted),
            ])
        })
        .collect();
    let header = Row::new(["", "TYPE", "TARGET", "ADDRESS", "USER", "SERVER", "STATUS", "INFO"]).style(Style::new().fg(th.header).bold());
    let title = format!(
        " pr0quant · {} targets · {} saved · {} selected · {}{} ",
        app.rows.len(),
        app.rows.iter().filter(|r| r.saved.is_some()).count(),
        app.selected.len(),
        app.sources,
        if app.filter.is_empty() && !app.filtering { String::new() } else { format!(" · filter: {}{}", app.filter, if app.filtering { "▏" } else { "" }) }
    );
    let t = Table::new(
        rows,
        [
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Length(26),
            Constraint::Length(26),
            Constraint::Length(10),
            Constraint::Length(13),
            Constraint::Length(32),
            Constraint::Fill(1),
        ],
    )
    .header(header)
    .row_highlight_style(match th.cursor_bg {
        Some(bg) => Style::new().bg(bg).add_modifier(Modifier::BOLD),
        None => Style::new().add_modifier(Modifier::REVERSED),
    })
    .block(block(title));
    // Rows visible inside the borders, below the header.
    let page = area.height.saturating_sub(3) as usize;
    app.page.set(page);
    let mut state = TableState::default()
        .with_selected(if vis.is_empty() { None } else { Some(app.cursor) })
        .with_offset(centered_offset(app.cursor, vis.len(), page));
    f.render_stateful_widget(t, area, &mut state);
}

/// First row to show so the cursor stays in the middle of the page while there is more list
/// above and below it; at either end the list stops and the cursor moves to the edge.
fn centered_offset(cursor: usize, len: usize, page: usize) -> usize {
    if page == 0 || len <= page {
        return 0;
    }
    cursor.saturating_sub((page - 1) / 2).min(len - page)
}


fn kv(k: &str, v: String) -> Line<'static> {
    Line::from(vec![Span::styled(format!("{k:>12}: "), Style::new().fg(theme::get().muted)), Span::raw(v)])
}

fn draw_details(f: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let th = theme::get();
    let Some(i) = app.current() else {
        f.render_widget(Paragraph::new("No targets.").block(block(" details ".into())), area);
        return;
    };
    let row = &app.rows[i];
    let t = &row.target;
    let mut lines = vec![
        if t.is_https() {
            kv("target", format!("https://{}{} ({})", t.addr(), t.server_name().map(|n| format!(" · SNI {n}")).unwrap_or_default(), t.source))
        } else {
            kv("target", format!("{}@{} ({})", t.user_or_default(), t.addr(), t.source))
        },
    ];
    if let Some(p) = &t.proxy {
        lines.push(kv("proxy", format!("{p} (not supported)")));
    }
    if let Some(at) = row.saved {
        lines.push(kv("saved", format!("{} (C to check again)", at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M"))));
    }
    if let Some(res) = &row.result {
        if let Some(tf) = &res.tls {
            lines.push(kv("tls", tf.version.clone().unwrap_or_else(|| "-".into())));
            let groups = if tf.pq_groups.is_empty() { Span::styled("none", Style::new().fg(th.fail)) } else { Span::styled(tf.pq_groups.join(", "), Style::new().fg(th.ok)) };
            lines.push(Line::from(vec![Span::styled(format!("{:>12}: ", "pq groups"), Style::new().fg(th.muted)), groups]));
            if let Some(g) = &tf.mixed_selected {
                lines.push(kv("browser-like", format!("{g}{}", if tf.mixed_retry { " (server asked for PQ)" } else { "" })));
            }
            lines.push(kv("classical", match tf.classical_accepted { Some(true) => "accepted".into(), Some(false) => "refused (PQ-only)".into(), None => "-".to_string() }));
        }
        if let Some(fa) = res.latest_facts() {
            lines.push(kv("banner", fa.kexinit.banner.clone()));
            if let Some(h) = &fa.host {
                let os = if h.os_pretty.is_empty() { format!("{} {}", h.uname, h.os_version) } else { h.os_pretty.clone() };
                lines.push(kv("os", format!("{os} · pkg: {} · init: {}", h.pkg_manager.clone().unwrap_or("-".into()), h.init)));
                lines.push(kv("privilege", if h.privileged { if h.priv_tool.is_empty() { "root".into() } else { h.priv_tool.clone() } } else { "none".into() }));
                lines.push(kv("sshd", format!("{} ({})", h.sshd_path, h.sshd_config)));
            }
            let kex = alg::real_kex(&fa.kexinit.kex);
            let spans: Vec<Span> = kex
                .iter()
                .enumerate()
                .flat_map(|(n, k)| {
                    let s = if alg::is_pq_kex(k) { Style::new().fg(th.ok) } else { Style::new() };
                    let mut v = vec![Span::styled(k.clone(), s)];
                    if n + 1 < kex.len() {
                        v.push(Span::raw(", "));
                    }
                    v
                })
                .collect();
            let mut l = vec![Span::styled(format!("{:>12}: ", "kex offered"), Style::new().fg(th.muted))];
            l.extend(spans);
            lines.push(Line::from(l));
            lines.push(kv("host keys", fa.kexinit.host_key.join(", ")));
        }
        lines.push(Line::from(""));
        if res.verdict_after.is_some() {
            lines.push(Line::from("findings (before remediation):").fg(th.muted));
        }
        for fi in &res.findings {
            let (tag, st) = match fi.severity {
                Severity::Fail => ("FAIL", Style::new().fg(th.fail).bold()),
                Severity::Warn => ("WARN", Style::new().fg(th.warn).bold()),
                Severity::Info => ("INFO", Style::new().fg(th.info)),
            };
            lines.push(Line::from(vec![Span::styled(format!("{tag} "), st), Span::raw(fi.title.clone()).bold()]));
            lines.push(Line::from(format!("     {}", fi.detail)).fg(th.muted));
        }
        if !res.actions.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from("actions:").bold());
            for a in &res.actions {
                let mark = if a.dry_run { "plan" } else if a.ok { " ok " } else { "FAIL" };
                let st = if a.dry_run { th.info } else if a.ok { th.ok } else { th.fail };
                lines.push(Line::from(vec![Span::raw("  ["), Span::styled(mark, Style::new().fg(st)), Span::raw(format!("] {}", a.step))]));
                if !a.ok && !a.dry_run {
                    lines.push(Line::from(format!("         {}", a.stderr.trim())).fg(th.fail));
                }
            }
        }
        if let Some(s) = &res.remediation_summary {
            lines.push(Line::from(""));
            lines.push(Line::from(vec![Span::raw("result: ").bold(), Span::raw(s.clone())]));
        }
    } else {
        lines.push(Line::from(""));
        lines.push(Line::from("Press c to check, r to remediate.").fg(th.muted));
    }
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).scroll((app.detail_scroll, 0)).block(block(format!(" details: {} ", t.alias))),
        area,
    );
}

fn draw_log(f: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let h = area.height.saturating_sub(2) as usize;
    let th = theme::get();
    let lines: Vec<Line> = app
        .logs
        .iter()
        .rev()
        .take(h)
        .rev()
        .map(|l| match l.split_once(' ') {
            Some((ts, rest)) => Line::from(vec![Span::styled(format!("{ts} "), Style::new().fg(th.muted)), Span::raw(rest.to_string())]),
            None => Line::from(l.clone()),
        })
        .collect();
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block(" log ".into())), area);
}

fn draw_help(f: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let t = theme::get();
    let on = |b: bool| if b { "on" } else { "off" };
    let row1: Vec<(&str, String)> = vec![
        ("↑↓", "move".into()), ("space", "select".into()), ("a", "all".into()), ("/", "filter".into()), ("l", "reload".into()),
        ("c", "check".into()), ("C", "re-check".into()), ("r", "remediate".into()), ("+", "add".into()), ("S", "scan".into()), ("?", "help".into()),
    ];
    let row2: Vec<(&str, String)> = vec![
        ("s", format!("strict:{}", on(app.strict()))), ("n", format!("dry-run:{}", on(app.dry_run()))), ("p", "credentials".into()),
        ("e", "export".into()), ("o", format!("settings · theme:{}", t.name)), ("q", "quit".into()),
    ];
    let line = |items: Vec<(&str, String)>| -> Line<'static> {
        if t.powerline {
            let parts = items.into_iter().map(|(k, d)| {
                vec![Span::styled(k.to_string(), Style::new().fg(t.key).bold()), Span::styled(format!(" {d}"), Style::new().fg(t.on_color))]
            });
            Line::from(theme::segments(parts, t, t.bg))
        } else {
            let mut v = vec![Span::raw(" ")];
            for (k, d) in items {
                let warn = d.ends_with(":on");
                v.push(Span::styled(k.to_string(), Style::new().fg(t.key).bold()));
                v.push(Span::styled(format!(" {d}  "), Style::new().fg(if warn { t.warn } else { t.muted })));
            }
            Line::from(v)
        }
    };
    f.render_widget(Paragraph::new(vec![line(row1), line(row2)]).style(Style::new().bg(t.bg)), area);
}

#[cfg(test)]
mod tests {
    use super::centered_offset;

    #[test]
    fn scroll_keeps_cursor_centered() {
        // 100 rows, 9 visible: middle slot is index 4.
        assert_eq!(centered_offset(0, 100, 9), 0);
        assert_eq!(centered_offset(4, 100, 9), 0);
        assert_eq!(centered_offset(5, 100, 9), 1);
        assert_eq!(centered_offset(50, 100, 9), 46);
        // near the end the list stops, cursor walks to the bottom
        assert_eq!(centered_offset(95, 100, 9), 91);
        assert_eq!(centered_offset(99, 100, 9), 91);
        // list shorter than the page never scrolls
        assert_eq!(centered_offset(5, 6, 9), 0);
        assert_eq!(centered_offset(3, 10, 0), 0);
    }
}
