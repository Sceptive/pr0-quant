//! TUI state, input handling and background jobs.

use super::modals::Modal;
use super::ui;
use crate::algorithms::{self as alg, Policy};
use crate::model::{Proto, Remediability, Target, TargetResult};
use crate::remediate::{self, Ask, RemediateOpts};
use crate::scan::{self, ScanEvent, ScanOpts};
use crate::{audit, check_target, load_targets, manual_target, report, save_scanned, Global, Settings};
use chrono::{DateTime, Utc};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::DefaultTerminal;
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};

#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Idle,
    Running(&'static str),
    Done,
}

pub struct Row {
    pub target: Target,
    pub status: Status,
    pub result: Option<TargetResult>,
    /// When the shown result was saved in the database under the current policy (None: not saved).
    pub saved: Option<DateTime<Utc>>,
}

enum Ev {
    Key(KeyEvent),
    Tick,
    Result(usize, String, TargetResult),
    Log(String),
    Ask(Ask),
    Scan(ScanEvent),
    ScanDone(usize),
}

pub struct App {
    pub g: Global,
    pub s: Settings,
    pub rows: Vec<Row>,
    pub cursor: usize,
    pub selected: BTreeSet<usize>,
    pub filter: String,
    pub filtering: bool,
    pub modal: Option<Modal>,
    asks: VecDeque<Ask>,
    pub logs: VecDeque<String>,
    pub sources: String,
    pub detail_scroll: u16,
    /// Rows visible in the target table (set while drawing; used for paging).
    pub page: std::cell::Cell<usize>,
    pub spinner: usize,
    any_action: bool,
    pub scanning: bool,
    quit: bool,
    tx: mpsc::UnboundedSender<Ev>,
    rx: Option<mpsc::UnboundedReceiver<Ev>>,
    sem: Arc<Semaphore>,
    ask_tx: mpsc::UnboundedSender<Ask>,
    prog_tx: mpsc::UnboundedSender<String>,
}

impl App {
    pub fn new(g: Global, s: Settings) -> App {
        let (tx, rx) = mpsc::unbounded_channel();
        let (ask_tx, mut ask_rx) = mpsc::unbounded_channel::<Ask>();
        let (prog_tx, mut prog_rx) = mpsc::unbounded_channel::<String>();
        let t1 = tx.clone();
        tokio::spawn(async move {
            while let Some(a) = ask_rx.recv().await {
                if t1.send(Ev::Ask(a)).is_err() {
                    break;
                }
            }
        });
        let t2 = tx.clone();
        tokio::spawn(async move {
            while let Some(m) = prog_rx.recv().await {
                if t2.send(Ev::Log(m)).is_err() {
                    break;
                }
            }
        });
        let sem = Arc::new(Semaphore::new(s.concurrency));
        let mut app = App {
            g, s, rows: vec![], cursor: 0, selected: BTreeSet::new(), filter: String::new(), filtering: false,
            modal: None, asks: VecDeque::new(), logs: VecDeque::new(), sources: String::new(), detail_scroll: 0, page: std::cell::Cell::new(10),
            spinner: 0, any_action: false, scanning: false, quit: false, tx, rx: Some(rx), sem, ask_tx, prog_tx,
        };
        app.reload();
        app
    }

    pub fn log(&mut self, m: impl Into<String>) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        let m = m.into();
        tracing::info!("{m}");
        self.logs.push_back(format!("{ts} {m}"));
        while self.logs.len() > 500 {
            self.logs.pop_front();
        }
    }

    fn reload(&mut self) {
        match load_targets(&self.g, &self.s) {
            Ok((targets, notes)) => {
                let old: Vec<Row> = std::mem::take(&mut self.rows);
                for t in targets {
                    let prev = old.iter().find(|r| r.target.alias == t.alias && r.target.host == t.host);
                    let (status, result, creds, saved) = match prev {
                        Some(p) => (if matches!(p.status, Status::Running(_)) { Status::Idle } else { p.status.clone() }, p.result.clone(), Some(p.target.creds.clone()), p.saved),
                        None => (Status::Idle, None, None, None),
                    };
                    let mut t = t;
                    if let Some(c) = creds {
                        t.creds = c.or(&t.creds);
                    }
                    self.rows.push(Row { target: t, status, result, saved });
                }
                self.refresh_saved();
                self.sources = notes.iter().find(|n| n.starts_with("ssh_config:")).cloned().unwrap_or_else(|| "cli/targets file".into());
                for n in notes.iter().filter(|n| !n.starts_with("ssh_config:")) {
                    self.log(n.clone());
                }
                let n = self.rows.len();
                let saved = self.rows.iter().filter(|r| r.saved.is_some()).count();
                self.log(format!("loaded {n} target(s), {saved} with a saved result"));
                if let Some(st) = &self.s.store {
                    self.log(format!("database: {}", st.path.display()));
                }
                if n == 0 {
                    self.log("no targets: mount ~/.ssh at /ssh, or pass --host / --targets / --ssh-config");
                }
            }
            Err(e) => self.log(format!("error loading targets: {e:#}")),
        }
        self.selected.retain(|i| *i < self.rows.len());
        self.cursor = self.cursor.min(self.visible().len().saturating_sub(1));
    }

    /// Attach saved results (current policy) to rows that are not running.
    fn refresh_saved(&mut self) {
        let Some(st) = self.s.store.clone() else { return };
        let policy = self.s.policy;
        for r in self.rows.iter_mut().filter(|r| !matches!(r.status, Status::Running(_))) {
            match st.saved(&r.target, policy) {
                Some(sv) => {
                    r.result = Some(sv.result);
                    r.saved = Some(sv.checked_at);
                    r.status = Status::Done;
                }
                None => r.saved = None,
            }
        }
    }

    pub fn visible(&self) -> Vec<usize> {
        let f = self.filter.to_ascii_lowercase();
        (0..self.rows.len())
            .filter(|&i| f.is_empty() || self.rows[i].target.alias.to_ascii_lowercase().contains(&f) || self.rows[i].target.host.to_ascii_lowercase().contains(&f))
            .collect()
    }

    pub fn current(&self) -> Option<usize> {
        self.visible().get(self.cursor).copied()
    }

    /// Selected visible rows, or the current row if nothing is selected.
    fn action_set(&self) -> Vec<usize> {
        let vis = self.visible();
        let sel: Vec<usize> = vis.iter().copied().filter(|i| self.selected.contains(i)).collect();
        if !sel.is_empty() {
            sel
        } else {
            self.current().into_iter().collect()
        }
    }

    fn policy(&self) -> Policy {
        self.s.policy
    }

    pub fn strict(&self) -> bool {
        self.s.policy == Policy::Strict
    }

    pub fn dry_run(&self) -> bool {
        self.s.dry_run
    }

    pub async fn run(mut self, term: &mut DefaultTerminal) -> Result<Option<String>> {
        let mut rx = self.rx.take().unwrap();
        // Input thread: crossterm's blocking reader feeding the async loop.
        let ktx = self.tx.clone();
        std::thread::spawn(move || loop {
            if event::poll(Duration::from_millis(200)).unwrap_or(false) {
                match event::read() {
                    Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => {
                        if ktx.send(Ev::Key(k)).is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            } else if ktx.is_closed() {
                break;
            }
        });
        let ttx = self.tx.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_millis(120));
            loop {
                iv.tick().await;
                if ttx.send(Ev::Tick).is_err() {
                    break;
                }
            }
        });

        while !self.quit {
            term.draw(|f| ui::draw(f, &self))?;
            let Some(ev) = rx.recv().await else { break };
            self.handle(ev);
            // drain bursts without redrawing every time
            while let Ok(ev) = rx.try_recv() {
                self.handle(ev);
                if self.quit {
                    break;
                }
            }
        }
        if self.any_action {
            return Ok(self.export().map(|(j, h)| format!("reports written: {} {}", j.display(), h.display())));
        }
        Ok(None)
    }

    fn handle(&mut self, ev: Ev) {
        match ev {
            Ev::Tick => self.spinner = self.spinner.wrapping_add(1),
            Ev::Log(m) => self.log(m),
            Ev::Ask(a) => {
                self.log(format!("{}: waiting for approval: {}", a.target, a.title));
                self.asks.push_back(a);
                self.next_modal();
            }
            Ev::Result(i, alias, res) => {
                if i < self.rows.len() && self.rows[i].target.alias == alias {
                    let auth_failed = res.before.as_ref().and_then(|f| f.auth_error.clone()).filter(|e| e.contains("authentication failed"));
                    let summary = res.remediation_summary.clone().unwrap_or_else(|| format!("{} ({})", res.verdict.label(), res.remediability.label()));
                    self.log(format!("{alias}: {summary}"));
                    self.rows[i].status = Status::Done;
                    self.rows[i].saved = None;
                    if let Some(st) = &self.s.store {
                        match st.save_result(&res, self.s.policy, self.s.dry_run) {
                            Ok(true) => self.rows[i].saved = Some(Utc::now()),
                            Ok(false) => {}
                            Err(e) => self.log(format!("{alias}: could not save result: {e:#}")),
                        }
                    }
                    self.rows[i].result = Some(res);
                    if let Some(e) = auth_failed {
                        self.log(format!("{alias}: {e}"));
                        if self.modal.is_none() {
                            self.open_creds(vec![i], true);
                        }
                    }
                }
            }
            Ev::Key(k) => self.key(k),
            Ev::Scan(ScanEvent::Progress { done, total, found }) => self.log(format!("scan: {done}/{total} probed, {found} HTTPS service(s)")),
            Ev::Scan(ScanEvent::Found(res)) => self.scanned(res),
            Ev::ScanDone(n) => {
                self.scanning = false;
                self.log(format!("scan finished: {n} HTTPS service(s)"));
            }
        }
    }

    fn next_modal(&mut self) {
        if self.modal.is_none() {
            if let Some(a) = self.asks.pop_front() {
                self.modal = Some(Modal::Ask(a));
            }
        }
    }

    fn key(&mut self, k: KeyEvent) {
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if let Some(m) = self.modal.take() {
            self.modal_key(m, k);
            self.next_modal();
            return;
        }
        if self.filtering {
            match k.code {
                KeyCode::Esc => {
                    self.filter.clear();
                    self.filtering = false;
                }
                KeyCode::Enter => self.filtering = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            self.cursor = 0;
            return;
        }
        let n = self.visible().len();
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let page = self.page.get().max(1);
        match k.code {
            // Paging through the list: PgUp/PgDn or Ctrl-b/Ctrl-f (full page), Ctrl-u/Ctrl-d (half page)
            KeyCode::PageDown | KeyCode::Char('f') if k.code == KeyCode::PageDown || ctrl => self.move_cursor(page as isize, n),
            KeyCode::PageUp | KeyCode::Char('b') if k.code == KeyCode::PageUp || ctrl => self.move_cursor(-(page as isize), n),
            KeyCode::Char('d') if ctrl => self.move_cursor((page / 2).max(1) as isize, n),
            KeyCode::Char('u') if ctrl => self.move_cursor(-((page / 2).max(1) as isize), n),
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Up | KeyCode::Char('k') => {
                self.cursor = self.cursor.saturating_sub(1);
                self.detail_scroll = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.cursor + 1 < n {
                    self.cursor += 1;
                }
                self.detail_scroll = 0;
            }
            KeyCode::Home | KeyCode::Char('g') => self.move_cursor(-(n as isize), n),
            KeyCode::End | KeyCode::Char('G') => self.move_cursor(n as isize, n),
            // Details pane scrolling
            KeyCode::Char(']') => self.detail_scroll = self.detail_scroll.saturating_add(5),
            KeyCode::Char('[') => self.detail_scroll = self.detail_scroll.saturating_sub(5),
            KeyCode::Char(' ') => {
                if let Some(i) = self.current() {
                    if !self.selected.remove(&i) {
                        self.selected.insert(i);
                    }
                    if self.cursor + 1 < n {
                        self.cursor += 1;
                    }
                }
            }
            KeyCode::Char('a') => {
                let vis = self.visible();
                if vis.iter().all(|i| self.selected.contains(i)) {
                    for i in vis {
                        self.selected.remove(&i);
                    }
                } else {
                    self.selected.extend(vis);
                }
            }
            KeyCode::Char('/') => {
                self.filtering = true;
            }
            KeyCode::Char('l') => self.reload(),
            KeyCode::Char('c') => {
                // Check only targets without a saved result; C checks again regardless.
                let set = self.action_set();
                let (saved, todo): (Vec<usize>, Vec<usize>) = set.into_iter().partition(|&i| self.rows[i].saved.is_some());
                if !saved.is_empty() {
                    self.log(format!("{} target(s) have a saved result, not checked again (C re-checks)", saved.len()));
                }
                self.start(todo, false);
            }
            KeyCode::Char('C') => {
                let set = self.action_set();
                self.start(set, false);
            }
            KeyCode::Char('+') | KeyCode::Insert => {
                let mut fields: [String; 7] = Default::default();
                fields[0] = "ssh".into();
                self.modal = Some(Modal::AddTarget { fields, focus: 2, error: None });
            }
            KeyCode::Char('S') => {
                if self.scanning {
                    self.log("a scan is already running");
                } else {
                    self.modal = Some(Modal::Scan { fields: [String::new(), "443,8443".into()], focus: 0, error: None });
                }
            }
            KeyCode::Char('x') | KeyCode::Delete => {
                if let Some(i) = self.current() {
                    if self.rows[i].target.source == "manual" || self.rows[i].target.source.starts_with("scan") {
                        self.modal = Some(Modal::ConfirmDelete { idx: i, alias: self.rows[i].target.alias.clone() });
                    } else {
                        self.log(format!("{}: only added or scanned targets can be removed here; edit ssh_config for the others", self.rows[i].target.alias));
                    }
                }
            }
            KeyCode::Char('r') => self.confirm_remediate(),
            KeyCode::Char('s') => {
                self.s.policy = if self.strict() { Policy::PqFirst } else { Policy::Strict };
                self.log(format!("policy: {}", self.s.policy.name()));
                self.refresh_saved();
            }
            KeyCode::Char('n') => {
                self.s.dry_run = !self.s.dry_run;
                self.log(format!("dry-run: {}", if self.s.dry_run { "on" } else { "off" }));
            }
            KeyCode::Char('p') => {
                let set = self.action_set();
                self.open_creds(set, false);
            }
            KeyCode::Char('e') => {
                if let Some((j, h)) = self.export() {
                    self.log(format!("report: {}", j.display()));
                    self.log(format!("report: {}", h.display()));
                }
            }
            KeyCode::Char('?') | KeyCode::F(1) => self.modal = Some(Modal::Help),
            KeyCode::Char('o') | KeyCode::F(2) => self.modal = Some(Modal::Settings { focus: 0 }),
            _ => {}
        }
    }

    fn modal_key(&mut self, m: Modal, k: KeyEvent) {
        match m {
            Modal::Help => {}
            Modal::Settings { mut focus } => {
                let n = super::modals::SETTINGS.len();
                match k.code {
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') | KeyCode::Char('o') | KeyCode::F(2) => return,
                    KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => focus = (focus + n - 1) % n,
                    KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => focus = (focus + 1) % n,
                    KeyCode::Left | KeyCode::Char('h') => self.change_setting(focus, false),
                    KeyCode::Right | KeyCode::Char('l') | KeyCode::Char(' ') => self.change_setting(focus, true),
                    _ => {}
                }
                self.modal = Some(Modal::Settings { focus });
            }
            Modal::ConfirmDelete { idx, alias } => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => self.remove_target(idx, &alias),
                KeyCode::Char('n') | KeyCode::Esc | KeyCode::Char('q') => {}
                _ => self.modal = Some(Modal::ConfirmDelete { idx, alias }),
            },
            Modal::Scan { mut fields, mut focus, error } => match k.code {
                KeyCode::Esc => {}
                KeyCode::Enter => match self.start_scan(&fields) {
                    Ok(()) => {}
                    Err(e) => self.modal = Some(Modal::Scan { fields, focus, error: Some(format!("{e:#}")) }),
                },
                KeyCode::Tab | KeyCode::Down | KeyCode::BackTab | KeyCode::Up => {
                    focus = 1 - focus;
                    self.modal = Some(Modal::Scan { fields, focus, error });
                }
                KeyCode::Backspace => {
                    fields[focus].pop();
                    self.modal = Some(Modal::Scan { fields, focus, error: None });
                }
                KeyCode::Char(c) => {
                    fields[focus].push(c);
                    self.modal = Some(Modal::Scan { fields, focus, error: None });
                }
                _ => self.modal = Some(Modal::Scan { fields, focus, error }),
            },
            Modal::AddTarget { mut fields, mut focus, error } => match k.code {
                KeyCode::Esc => {}
                // Type field: space / ←→ toggle ssh ↔ https
                KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right if focus == 0 => {
                    fields[0] = if fields[0] == "https" { "ssh".into() } else { "https".into() };
                    self.modal = Some(Modal::AddTarget { fields, focus, error: None });
                }
                KeyCode::Enter => match self.add_target(&fields) {
                    Ok(()) => {}
                    Err(e) => self.modal = Some(Modal::AddTarget { fields, focus, error: Some(format!("{e:#}")) }),
                },
                KeyCode::Tab | KeyCode::Down => {
                    focus = (focus + 1) % fields.len();
                    self.modal = Some(Modal::AddTarget { fields, focus, error });
                }
                KeyCode::BackTab | KeyCode::Up => {
                    focus = (focus + fields.len() - 1) % fields.len();
                    self.modal = Some(Modal::AddTarget { fields, focus, error });
                }
                KeyCode::Backspace => {
                    fields[focus].pop();
                    self.modal = Some(Modal::AddTarget { fields, focus, error: None });
                }
                KeyCode::Char(c) => {
                    fields[focus].push(c);
                    self.modal = Some(Modal::AddTarget { fields, focus, error: None });
                }
                _ => self.modal = Some(Modal::AddTarget { fields, focus, error }),
            },
            Modal::ConfirmRemediate { idxs, lines } => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => self.start(idxs, true),
                KeyCode::Char('n') | KeyCode::Esc | KeyCode::Char('q') => self.log("remediation cancelled"),
                _ => self.modal = Some(Modal::ConfirmRemediate { idxs, lines }),
            },
            Modal::Ask(a) => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.log(format!("{}: approved: {}", a.target, a.title));
                    let _ = a.reply.send(true);
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.log(format!("{}: declined: {}", a.target, a.title));
                    let _ = a.reply.send(false);
                }
                _ => self.modal = Some(Modal::Ask(a)),
            },
            Modal::Creds { idxs, title, mut fields, mut focus, rerun } => match k.code {
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    for &i in &idxs {
                        let t = &mut self.rows[i].target;
                        let v = |s: &str| if s.is_empty() { None } else { Some(s.to_string()) };
                        if let Some(u) = v(&fields[0]) {
                            t.user = Some(u);
                        }
                        if let Some(p) = v(&fields[1]) {
                            t.creds.password = Some(p);
                        }
                        if let Some(p) = v(&fields[2]) {
                            t.creds.sudo_password = Some(p);
                        }
                        if let Some(p) = v(&fields[3]) {
                            t.creds.key = Some(PathBuf::from(p));
                        }
                        if let Some(p) = v(&fields[4]) {
                            t.creds.key_passphrase = Some(p);
                        }
                    }
                    self.log(format!("credentials updated for {} target(s)", idxs.len()));
                    if rerun {
                        self.start(idxs, false);
                    }
                }
                KeyCode::Tab | KeyCode::Down => {
                    focus = (focus + 1) % fields.len();
                    self.modal = Some(Modal::Creds { idxs, title, fields, focus, rerun });
                }
                KeyCode::BackTab | KeyCode::Up => {
                    focus = (focus + fields.len() - 1) % fields.len();
                    self.modal = Some(Modal::Creds { idxs, title, fields, focus, rerun });
                }
                KeyCode::Backspace => {
                    fields[focus].pop();
                    self.modal = Some(Modal::Creds { idxs, title, fields, focus, rerun });
                }
                KeyCode::Char(c) => {
                    fields[focus].push(c);
                    self.modal = Some(Modal::Creds { idxs, title, fields, focus, rerun });
                }
                _ => self.modal = Some(Modal::Creds { idxs, title, fields, focus, rerun }),
            },
        }
    }

    /// Add a hand-entered target (type, alias, host, port, user, key file, SNI), save it and move the cursor to it.
    fn add_target(&mut self, f: &[String; 7]) -> Result<()> {
        let kind: Proto = f[0].parse().map_err(anyhow::Error::msg)?;
        let mut t = manual_target(kind, &f[1], &f[2], &f[3], &f[4], &f[5], &f[6])?;
        if self.rows.iter().any(|r| r.target.alias == t.alias) {
            anyhow::bail!("a target named {} already exists", t.alias);
        }
        if t.user.is_none() && !t.is_https() {
            t.user = self.s.default_user.clone();
        }
        t.creds = self.s.creds.clone();
        match &self.s.store {
            Some(st) => st.add_manual(&t)?,
            None => self.log("database disabled (--no-db): target added for this session only"),
        }
        self.log(format!("added {} ({} {})", t.alias, t.kind.name(), t.addr()));
        self.rows.push(Row { target: t, status: Status::Idle, result: None, saved: None });
        self.filter.clear();
        self.cursor = self.rows.len() - 1;
        Ok(())
    }

    /// Start a background scan from the Scan form (ranges, ports).
    fn start_scan(&mut self, f: &[String; 2]) -> Result<()> {
        let hosts = scan::parse_ranges(&[f[0].clone()], 4096)?;
        if hosts.is_empty() {
            anyhow::bail!("enter at least one range, e.g. 192.168.1.0/24");
        }
        let ports = scan::parse_ports(&[f[1].clone()])?;
        let o = ScanOpts { connect_timeout: Duration::from_millis(1500), tls_timeout: self.s.connect.timeout, concurrency: 128, policy: self.s.policy };
        self.log(format!("scan: {} host(s) × ports {}", hosts.len(), ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")));
        self.scanning = true;
        self.any_action = true;
        let (etx, mut erx) = mpsc::unbounded_channel();
        let tx = self.tx.clone();
        let fwd = tx.clone();
        tokio::spawn(async move {
            while let Some(e) = erx.recv().await {
                if fwd.send(Ev::Scan(e)).is_err() {
                    break;
                }
            }
        });
        let source = format!("scan:{}", f[0].trim());
        tokio::spawn(async move {
            let found = scan::scan(hosts, ports, source, o, etx).await;
            let _ = tx.send(Ev::ScanDone(found.len()));
        });
        Ok(())
    }

    /// A scan found an HTTPS service: add or update its row and save it.
    fn scanned(&mut self, res: TargetResult) {
        let alias = res.target.alias.clone();
        self.log(format!("scan: found {alias}: {}", res.final_verdict().label()));
        let saved = match save_scanned(&self.s, &res) {
            Ok(()) => self.s.store.as_ref().map(|_| Utc::now()),
            Err(e) => {
                self.log(format!("{alias}: could not save: {e:#}"));
                None
            }
        };
        match self.rows.iter().position(|r| r.target.alias == alias) {
            Some(i) => {
                if !matches!(self.rows[i].status, Status::Running(_)) {
                    self.rows[i].result = Some(res);
                    self.rows[i].status = Status::Done;
                    self.rows[i].saved = saved;
                }
            }
            None => self.rows.push(Row { target: res.target.clone(), status: Status::Done, result: Some(res), saved }),
        }
    }

    fn remove_target(&mut self, idx: usize, alias: &str) {
        if idx >= self.rows.len() || self.rows[idx].target.alias != alias || matches!(self.rows[idx].status, Status::Running(_)) {
            self.log(format!("{alias}: cannot remove right now"));
            return;
        }
        if let Some(st) = &self.s.store {
            if let Err(e) = st.remove(alias) {
                self.log(format!("{alias}: remove failed: {e:#}"));
                return;
            }
        }
        self.rows.remove(idx);
        // indices after idx shift down by one
        self.selected = self.selected.iter().filter(|&&i| i != idx).map(|&i| if i > idx { i - 1 } else { i }).collect();
        self.cursor = self.cursor.min(self.visible().len().saturating_sub(1));
        self.log(format!("removed {alias}"));
    }

    /// Change one setting from the Settings dialog (theme / policy / dry-run).
    fn change_setting(&mut self, item: usize, forward: bool) {
        match item {
            0 => {
                let n = super::theme::THEMES.len();
                let i = super::theme::current_index();
                super::theme::set(if forward { (i + 1) % n } else { (i + n - 1) % n });
                let name = super::theme::get().name;
                match &self.s.store {
                    Some(st) => {
                        if let Err(e) = st.set_setting("theme", name) {
                            self.log(format!("could not save theme: {e:#}"));
                        }
                    }
                    None => {}
                }
                self.log(format!("theme: {name}"));
            }
            1 => {
                self.s.policy = if self.strict() { Policy::PqFirst } else { Policy::Strict };
                self.log(format!("policy: {}", self.s.policy.name()));
                self.refresh_saved();
            }
            _ => {
                self.s.dry_run = !self.s.dry_run;
                self.log(format!("dry-run: {}", if self.s.dry_run { "on" } else { "off" }));
            }
        }
    }

    /// Move the cursor by `delta` rows, clamped to the visible list.
    fn move_cursor(&mut self, delta: isize, n: usize) {
        if n == 0 {
            return;
        }
        let c = (self.cursor as isize + delta).clamp(0, n as isize - 1) as usize;
        if c != self.cursor {
            self.cursor = c;
            self.detail_scroll = 0;
        }
    }

    fn open_creds(&mut self, idxs: Vec<usize>, rerun: bool) {
        if idxs.is_empty() {
            return;
        }
        let names: Vec<String> = idxs.iter().map(|&i| self.rows[i].target.alias.clone()).collect();
        let title = if rerun { format!("Login failed for {}; enter credentials and retry", names.join(", ")) } else { format!("For: {}", names.join(", ")) };
        let user = if idxs.len() == 1 { self.rows[idxs[0]].target.user.clone().unwrap_or_default() } else { String::new() };
        self.modal = Some(Modal::Creds { idxs, title, fields: [user, String::new(), String::new(), String::new(), String::new()], focus: if rerun { 1 } else { 0 }, rerun });
    }

    fn confirm_remediate(&mut self) {
        let idxs = self.action_set();
        if idxs.is_empty() {
            return;
        }
        let mut lines = vec![format!(
            "Policy: {}   Dry-run: {}",
            self.policy().name(),
            if self.dry_run() { "ON (nothing will change)" } else { "off" }
        ), String::new()];
        for &i in &idxs {
            let row = &self.rows[i];
            let a = &row.target.alias;
            let line = match &row.result {
                None => format!("• {a}: not checked yet; will check first, then fix if needed"),
                Some(r) => match &r.remediability {
                    Remediability::NotNeeded => format!("• {a}: already compliant (re-checked under current policy)"),
                    Remediability::Config => {
                        let f = r.before.as_ref().unwrap();
                        let k = alg::build_policy(&audit::supported_kex(f), self.policy()).unwrap_or_default();
                        let how = if f.host.as_ref().map(|h| h.has_dropin_include).unwrap_or(false) { "drop-in sshd_config.d/00-pr0quant-kex.conf" } else { "block at top of sshd_config" };
                        format!("• {a}: set KexAlgorithms {} ({how}), validate, reload, verify", k.join(","))
                    }
                    Remediability::Upgrade(why) => format!("• {a}: {why}; you will be asked before upgrading"),
                    Remediability::None(why) | Remediability::Unknown(why) => format!("• {a}: skipped ({why})"),
                },
            };
            lines.push(line);
        }
        self.modal = Some(Modal::ConfirmRemediate { idxs, lines });
    }

    /// Run check (and optionally remediation) jobs for rows.
    fn start(&mut self, idxs: Vec<usize>, remediate_too: bool) {
        for i in idxs {
            if matches!(self.rows[i].status, Status::Running(_)) {
                continue;
            }
            let row = &mut self.rows[i];
            let t = row.target.clone();
            row.status = Status::Running(if remediate_too && !t.is_https() { "remediating" } else { "checking" });
            let tx = self.tx.clone();
            let sem = self.sem.clone();
            let s = self.s.clone();
            let ropts = RemediateOpts { policy: s.policy, dry_run: s.dry_run, connect: s.connect.clone(), asker: self.ask_tx.clone(), progress: self.prog_tx.clone() };
            let remediate_too = remediate_too && !t.is_https();
            self.any_action = true;
            self.log(format!("{}: {} started", t.alias, if remediate_too { "remediation" } else { "check" }));
            tokio::spawn(async move {
                let _p = sem.acquire().await;
                let (mut res, remote) = check_target(&t, &s).await;
                if remediate_too && res.error.is_none() {
                    remediate::remediate(&mut res, remote, &ropts).await;
                } else if let Some(r) = remote {
                    r.close().await;
                }
                let _ = tx.send(Ev::Result(i, t.alias.clone(), res));
            });
        }
    }

    fn export(&mut self) -> Option<(PathBuf, PathBuf)> {
        let results: Vec<TargetResult> = self.rows.iter().filter_map(|r| r.result.clone()).collect();
        if results.is_empty() {
            self.log("nothing to export yet: run a check first");
            return None;
        }
        let rep = report::build(results, self.policy().name(), self.dry_run());
        match report::write(&rep, &self.s.out) {
            Ok(p) => Some(p),
            Err(e) => {
                self.log(format!("report failed: {e:#}"));
                None
            }
        }
    }
}
