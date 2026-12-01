mod algorithms;
mod audit;
mod kexinit;
mod model;
mod remediate;
mod remote;
mod report;
mod scan;
mod sshconfig;
mod store;
mod tls;
mod tui;

use algorithms::Policy;
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use model::{Creds, Proto, Target, TargetResult};
use remediate::{Ask, RemediateOpts};
use remote::ConnectOpts;
use serde::Deserialize;
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};

#[derive(Parser, Debug)]
#[command(name = "pr0quant", version, about = "Check post-quantum key exchange on SSH and HTTPS servers, and remediate SSH")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    g: Global,
}

#[derive(Subcommand, Debug, Clone, PartialEq)]
enum Cmd {
    /// Interactive terminal UI (default)
    Tui,
    /// List targets (ssh_config / CLI / targets file / added) with their saved results
    List,
    /// Check targets and write reports. Targets with a saved result are not checked again (see --recheck)
    Check,
    /// Check, then remediate non-compliant targets (saved compliant targets are skipped, see --recheck)
    Remediate,
    /// Scan IP ranges for HTTPS services and check their post-quantum support; found services are saved
    Scan {
        /// Ranges: CIDR (10.0.0.0/24), a-b (10.0.0.5-10.0.0.40 or 10.0.0.5-40), addresses or host names
        #[arg(required = true, value_name = "RANGE")]
        ranges: Vec<String>,
        /// Ports to scan, comma separated, ranges allowed (default 443,8443)
        #[arg(long, short = 'P', value_delimiter = ',', value_name = "PORTS")]
        ports: Vec<String>,
        /// Refuse ranges with more hosts than this
        #[arg(long, default_value_t = 4096)]
        max_hosts: usize,
        /// TCP connect timeout per host:port, in milliseconds
        #[arg(long, default_value_t = 1500)]
        connect_timeout_ms: u64,
        /// Parallel connections while scanning
        #[arg(long, default_value_t = 128)]
        scan_concurrency: usize,
        /// Do not save found services as targets
        #[arg(long)]
        no_save: bool,
    },
    /// Add a target to the database: pr0quant add --host H [--port P] [-u USER] [-i KEY] [--alias NAME], or --https
    Add {
        /// Name for the target (default: the host)
        #[arg(long)]
        alias: Option<String>,
    },
    /// Remove added targets (and saved results) from the database
    Remove {
        #[arg(required = true)]
        aliases: Vec<String>,
    },
    /// Forget saved results, so the targets are checked again (all targets if none given)
    Forget { aliases: Vec<String> },
}

#[derive(clap::Args, Debug, Clone)]
pub struct Global {
    /// ssh_config file(s) to read targets from (default: /ssh/config, ~/.ssh/config, /etc/ssh/ssh_config)
    #[arg(long = "ssh-config", global = true)]
    ssh_config: Vec<PathBuf>,
    /// Single target host (skips ssh_config discovery unless --ssh-config is given)
    #[arg(long, global = true)]
    host: Option<String>,
    /// Port of --host (default 22, or 443 with --https)
    #[arg(long, global = true)]
    port: Option<u16>,
    /// --host (and `add`) is an HTTPS service instead of SSH
    #[arg(long, global = true)]
    https: bool,
    /// TLS server name (SNI) for --https targets (default: the host, when it is a name)
    #[arg(long, global = true)]
    sni: Option<String>,
    /// Only targets of this type: ssh or https
    #[arg(long, global = true)]
    kind: Option<Proto>,
    /// Login user (default for targets without one)
    #[arg(long, short = 'u', global = true)]
    user: Option<String>,
    /// Login password (prefer the env var)
    #[arg(long, env = "PR0QUANT_PASSWORD", hide_env_values = true, global = true)]
    password: Option<String>,
    /// sudo password (defaults to the login password)
    #[arg(long, env = "PR0QUANT_SUDO_PASSWORD", hide_env_values = true, global = true)]
    sudo_password: Option<String>,
    /// Private key file
    #[arg(long, short = 'i', global = true)]
    key: Option<PathBuf>,
    #[arg(long, env = "PR0QUANT_KEY_PASSPHRASE", hide_env_values = true, global = true)]
    key_passphrase: Option<String>,
    /// TOML file with [[target]] entries
    #[arg(long, global = true)]
    targets: Option<PathBuf>,
    /// Only these aliases (comma separated)
    #[arg(long, global = true, value_delimiter = ',')]
    only: Vec<String>,
    /// Skip these aliases (comma separated)
    #[arg(long, global = true, value_delimiter = ',')]
    exclude: Vec<String>,
    /// known_hosts file(s) (default: /ssh/known_hosts, ~/.ssh/known_hosts)
    #[arg(long = "known-hosts", global = true)]
    known_hosts: Vec<PathBuf>,
    /// Trust unknown host keys on first use and record them
    #[arg(long, global = true)]
    accept_new: bool,
    /// Report output directory (default: /out if it exists, else ./pr0quant-out)
    #[arg(long, global = true)]
    out: Option<PathBuf>,
    /// Network timeout in seconds
    #[arg(long, global = true, default_value_t = 10)]
    timeout: u64,
    #[arg(long, global = true, default_value_t = 8)]
    concurrency: usize,
    /// PQ-only KEX policy (no classical fallback)
    #[arg(long, global = true)]
    strict: bool,
    /// Show planned changes without applying them
    #[arg(long, global = true)]
    dry_run: bool,
    /// Pre-approve OpenSSH upgrades (non-interactive)
    #[arg(long, short = 'y', global = true)]
    yes: bool,
    /// Always use the OpenSSH client binary instead of the built-in SSH client
    #[arg(long, global = true)]
    openssh: bool,
    /// Print the JSON report on stdout instead of the table (check/remediate)
    #[arg(long, global = true)]
    json: bool,
    /// SQLite database for targets and saved results (default: /out/pr0quant.db in the container,
    /// otherwise the user data directory, e.g. ~/.local/share/pr0quant/pr0quant.db)
    #[arg(long, env = "PR0QUANT_DB", global = true)]
    db: Option<PathBuf>,
    /// Do not read or write the database
    #[arg(long, global = true)]
    no_db: bool,
    /// Check targets again even if a result is saved
    #[arg(long, global = true)]
    recheck: bool,
    /// TUI colour theme: nord (default), pastel, powerline, classic. Saved choice is used if not given
    #[arg(long, env = "PR0QUANT_THEME", global = true)]
    pub theme: Option<String>,
}

#[derive(Deserialize)]
struct TargetFile {
    #[serde(default)]
    target: Vec<FileTarget>,
}

#[derive(Deserialize)]
struct FileTarget {
    alias: Option<String>,
    host: String,
    port: Option<u16>,
    user: Option<String>,
    #[serde(default)]
    identity_files: Vec<PathBuf>,
    password_env: Option<String>,
    sudo_password_env: Option<String>,
    /// "ssh" (default) or "https"
    kind: Option<Proto>,
    sni: Option<String>,
}

/// Everything the engine needs, shared by headless and TUI modes.
#[derive(Clone)]
pub struct Settings {
    pub connect: ConnectOpts,
    pub policy: Policy,
    pub dry_run: bool,
    pub out: PathBuf,
    pub concurrency: usize,
    pub creds: Creds,
    pub default_user: Option<String>,
    pub config_files: Vec<PathBuf>,
    pub yes: bool,
    pub store: Option<store::Store>,
    pub recheck: bool,
}

impl Global {
    fn settings(&self) -> Result<Settings> {
        let ssh_dir = sshconfig::default_ssh_dir();
        let home_ssh = dirs::home_dir().map(|h| h.join(".ssh")).unwrap_or_else(|| PathBuf::from(".ssh"));
        let known_hosts = if self.known_hosts.is_empty() {
            let mut v = vec![PathBuf::from("/ssh/known_hosts"), home_ssh.join("known_hosts")];
            v.dedup();
            v
        } else {
            self.known_hosts.clone()
        };
        let mut default_keys = ssh_dir.as_deref().map(remote::default_keys).unwrap_or_default();
        default_keys.extend(remote::default_keys(&home_ssh));
        default_keys.dedup();
        let store = if self.no_db {
            None
        } else {
            let path = self.db.clone().unwrap_or_else(store::default_path);
            Some(store::Store::open(&path).with_context(|| "pass --db PATH or --no-db")?)
        };
        Ok(Settings {
            connect: ConnectOpts {
                known_hosts,
                learn_known_hosts: home_ssh.join("known_hosts"),
                accept_new: self.accept_new,
                timeout: Duration::from_secs(self.timeout.max(1)),
                default_keys,
                force_openssh: self.openssh,
            },
            policy: if self.strict { Policy::Strict } else { Policy::PqFirst },
            dry_run: self.dry_run,
            out: self.out.clone().unwrap_or_else(|| {
                let p = PathBuf::from("/out");
                if p.is_dir() { p } else { PathBuf::from("pr0quant-out") }
            }),
            concurrency: self.concurrency.max(1),
            creds: Creds {
                password: self.password.clone(),
                sudo_password: self.sudo_password.clone(),
                key_passphrase: self.key_passphrase.clone(),
                key: self.key.clone(),
            },
            default_user: self.user.clone(),
            config_files: if self.ssh_config.is_empty() { sshconfig::default_files() } else { self.ssh_config.clone() },
            yes: self.yes,
            store,
            recheck: self.recheck,
        })
    }
}

/// Assemble the target list: explicit (--host/--targets) or discovered from ssh_config.
pub fn load_targets(g: &Global, s: &Settings) -> Result<(Vec<Target>, Vec<String>)> {
    let mut v = vec![];
    let mut notes = vec![];
    if let Some(h) = &g.host {
        let kind = if g.https { Proto::Https } else { Proto::Ssh };
        let mut t = Target {
            host: h.clone(), port: g.port.unwrap_or(kind.default_port()), user: g.user.clone(), source: "cli".into(),
            kind, sni: g.sni.clone(), ..Default::default()
        };
        t.alias = if g.https { format!("https://{}", t.addr()) } else { h.clone() };
        v.push(t);
    }
    if let Some(f) = &g.targets {
        let text = std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
        let tf: TargetFile = toml::from_str(&text).with_context(|| format!("parse {}", f.display()))?;
        for t in tf.target {
            let env = |k: &Option<String>| k.as_ref().and_then(|k| std::env::var(k).ok());
            v.push(Target {
                alias: t.alias.clone().unwrap_or_else(|| t.host.clone()),
                port: t.port.unwrap_or_else(|| t.kind.unwrap_or_default().default_port()),
                user: t.user.clone(),
                identity_files: t.identity_files.clone(),
                proxy: None,
                source: format!("file:{}", f.display()),
                creds: Creds { password: env(&t.password_env), sudo_password: env(&t.sudo_password_env), ..Default::default() },
                kind: t.kind.unwrap_or_default(),
                sni: t.sni.clone(),
                host: t.host,
            });
        }
    }
    if v.is_empty() || !g.ssh_config.is_empty() {
        let cfg = sshconfig::SshConfig::load(&s.config_files, sshconfig::default_ssh_dir())?;
        notes.extend(cfg.warnings.clone());
        notes.push(format!(
            "ssh_config: {}",
            if cfg.files.is_empty() { "(none found)".into() } else { cfg.files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ") }
        ));
        v.extend(cfg.targets());
        if let Some(st) = &s.store {
            st.record_loaded(&v).context("save targets to the database")?;
            let manual = st.manual_targets().context("read added targets from the database")?;
            if !manual.is_empty() {
                notes.push(format!("{} added target(s) from {}", manual.len(), st.path.display()));
            }
            for m in manual {
                if !v.iter().any(|t| t.alias == m.alias) {
                    v.push(m);
                }
            }
        }
    } else if let Some(st) = &s.store {
        st.record_loaded(&v).context("save targets to the database")?;
    }
    for t in v.iter_mut() {
        if t.user.is_none() {
            t.user = s.default_user.clone();
        }
        t.creds = t.creds.or(&s.creds);
    }
    if !g.only.is_empty() {
        v.retain(|t| g.only.contains(&t.alias));
    }
    v.retain(|t| !g.exclude.contains(&t.alias));
    if let Some(k) = g.kind {
        v.retain(|t| t.kind == k);
    }
    Ok((v, notes))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let rt = tokio::runtime::Runtime::new()?;
    let res = rt.block_on(run(cli));
    rt.shutdown_timeout(Duration::from_secs(1));
    remote::cleanup();
    let code = res?;
    std::process::exit(code);
}

async fn run(cli: Cli) -> Result<i32> {
    let s = cli.g.settings()?;
    let cmd = cli.cmd.clone().unwrap_or(Cmd::Tui);
    if cmd == Cmd::Tui {
        std::fs::create_dir_all(&s.out).ok();
        let appender = tracing_appender::rolling::never(&s.out, "pr0quant.log");
        tracing_subscriber::fmt().with_writer(appender).with_ansi(false)
            .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "pr0quant=info".into()))
            .init();
        if !std::io::stdout().is_terminal() {
            bail!("the TUI needs a terminal (run the container with -it), or use the list/check/remediate subcommands");
        }
        return tui::run(cli.g.clone(), s).await;
    }
    tracing_subscriber::fmt().with_writer(std::io::stderr).with_ansi(std::io::stderr().is_terminal()).without_time().with_target(false)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "pr0quant=warn".into()))
        .init();

    match &cmd {
        Cmd::Add { alias } => return add_target(&cli.g, &s, alias.clone()),
        Cmd::Scan { ranges, ports, max_hosts, connect_timeout_ms, scan_concurrency, no_save } => {
            let hosts = scan::parse_ranges(ranges, *max_hosts)?;
            let ports = scan::parse_ports(ports)?;
            let o = scan::ScanOpts {
                connect_timeout: Duration::from_millis((*connect_timeout_ms).max(50)),
                tls_timeout: s.connect.timeout,
                concurrency: *scan_concurrency,
                policy: s.policy,
            };
            return run_scan(&s, hosts, ports, ranges.join(","), o, !*no_save, cli.g.json).await;
        }
        Cmd::Remove { aliases } => {
            let st = s.store.as_ref().context("the database is disabled (--no-db)")?;
            let mut code = 0;
            for a in aliases {
                if !st.is_stored(a) {
                    eprintln!("{a}: not an added or scanned target (targets from ssh_config are removed by editing ssh_config)");
                    code = 1;
                } else if st.remove(a)? {
                    println!("removed {a}");
                }
            }
            return Ok(code);
        }
        _ => {}
    }

    let (targets, notes) = load_targets(&cli.g, &s)?;
    for n in &notes {
        eprintln!("{n}");
    }
    if targets.is_empty() {
        bail!("no targets: pass --host, --targets FILE, or mount an ssh_config (e.g. -v ~/.ssh:/ssh:ro)");
    }
    match cmd {
        Cmd::List => {
            println!("{:<26} {:<6} {:<32} {:<12} {:<6} {:<32} SOURCE", "ALIAS", "TYPE", "HOST:PORT", "USER", "PROXY", "SAVED RESULT");
            for t in &targets {
                let saved = s.store.as_ref().and_then(|st| st.saved(t, s.policy)).map(|sv| {
                    format!("{} {}", sv.result.final_verdict().label(), sv.checked_at.format("%Y-%m-%d %H:%M"))
                });
                println!(
                    "{:<26} {:<6} {:<32} {:<12} {:<6} {:<32} {}",
                    t.alias, t.kind.name(), t.addr(), t.user_label(), if t.proxy.is_some() { "yes" } else { "-" },
                    saved.unwrap_or_else(|| "-".into()), t.source
                );
            }
            Ok(0)
        }
        Cmd::Forget { aliases } => {
            let st = s.store.as_ref().context("the database is disabled (--no-db)")?;
            let mut n = 0;
            for t in targets.iter().filter(|t| aliases.is_empty() || aliases.contains(&t.alias)) {
                st.forget_results(&t.alias)?;
                n += 1;
            }
            println!("forgot saved results of {n} target(s)");
            Ok(0)
        }
        Cmd::Check | Cmd::Remediate => headless(targets, &s, cmd == Cmd::Remediate, cli.g.json).await,
        Cmd::Tui | Cmd::Add { .. } | Cmd::Remove { .. } | Cmd::Scan { .. } => unreachable!(),
    }
}

/// Validate and build a hand-entered target. HTTPS targets ignore user and key; their default alias is https://host:port.
pub fn manual_target(kind: Proto, alias: &str, host: &str, port: &str, user: &str, key: &str, sni: &str) -> Result<Target> {
    let host = host.trim().trim_start_matches("https://").trim_end_matches('/');
    if host.is_empty() || host.contains(char::is_whitespace) || host.contains('/') {
        bail!("host is required and must not contain spaces or slashes");
    }
    let port: u16 = if port.trim().is_empty() {
        kind.default_port()
    } else {
        port.trim().parse().ok().filter(|p| *p > 0).context("port must be 1-65535")?
    };
    let mut t = Target { host: host.trim_start_matches('[').trim_end_matches(']').to_string(), port, kind, source: "manual".into(), ..Default::default() };
    t.alias = if !alias.trim().is_empty() {
        alias.trim().to_string()
    } else if kind == Proto::Https {
        format!("https://{}", t.addr())
    } else {
        t.host.clone()
    };
    if t.alias.contains(char::is_whitespace) {
        bail!("alias must not contain spaces");
    }
    if kind == Proto::Ssh {
        t.user = Some(user.trim()).filter(|u| !u.is_empty()).map(str::to_string);
        t.identity_files = Some(key.trim()).filter(|k| !k.is_empty()).map(|k| vec![PathBuf::from(k)]).unwrap_or_default();
    } else {
        t.sni = Some(sni.trim()).filter(|s| !s.is_empty()).map(str::to_string);
    }
    Ok(t)
}

/// Check one target: SSH (returns the open session for remediation) or HTTPS.
pub async fn check_target(t: &Target, s: &Settings) -> (TargetResult, Option<remote::Remote>) {
    if t.proxy.is_some() {
        return (audit::failed(t, "proxy targets are not supported in this version".into()), None);
    }
    match t.kind {
        Proto::Ssh => audit::check(t, &s.connect, s.policy).await,
        Proto::Https => (tls::check(t, s.connect.timeout, s.policy).await, None),
    }
}

/// Save scan findings as targets with their results.
pub fn save_scanned(s: &Settings, r: &TargetResult) -> Result<()> {
    if let Some(st) = &s.store {
        st.add_scanned(&r.target)?;
        st.save_result(r, s.policy, false)?;
    }
    Ok(())
}

async fn run_scan(s: &Settings, hosts: Vec<String>, ports: Vec<u16>, source: String, o: scan::ScanOpts, save: bool, json: bool) -> Result<i32> {
    eprintln!("scanning {} host(s) × {} port(s) [{}] for HTTPS services", hosts.len(), ports.len(), ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(scan::scan(hosts, ports, format!("scan:{source}"), o, tx));
    while let Some(ev) = rx.recv().await {
        match ev {
            scan::ScanEvent::Progress { done, total, found } => eprintln!("  {done}/{total} probed, {found} HTTPS service(s)"),
            scan::ScanEvent::Found(r) => {
                eprintln!("  found {}: {}", r.target.alias, r.final_verdict().label());
                if save {
                    if let Err(e) = save_scanned(s, &r) {
                        eprintln!("  {}: could not save: {e:#}", r.target.alias);
                    }
                }
            }
        }
    }
    let results = task.await?;
    if results.is_empty() {
        eprintln!("no HTTPS services found");
        return Ok(0);
    }
    if save {
        if let Some(st) = &s.store {
            eprintln!("saved {} service(s) to {}", results.len(), st.path.display());
        }
    }
    let rep = report::build(results, s.policy.name(), false);
    let (j, h) = report::write(&rep, &s.out)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
        eprintln!("reports: {}  {}", j.display(), h.display());
    } else {
        println!("\n{}", report::console_table(&rep.results));
        println!("reports: {}  {}", j.display(), h.display());
    }
    Ok(report::exit_code(&rep))
}

fn add_target(g: &Global, s: &Settings, alias: Option<String>) -> Result<i32> {
    let st = s.store.as_ref().context("the database is disabled (--no-db)")?;
    let host = g.host.as_deref().context("pass --host HOST (and optionally --port, -u USER, -i KEY, --alias NAME, or --https [--sni NAME])")?;
    let key = g.key.as_ref().map(|k| k.display().to_string()).unwrap_or_default();
    let kind = if g.https { Proto::Https } else { Proto::Ssh };
    let port = g.port.map(|p| p.to_string()).unwrap_or_default();
    let t = manual_target(kind, alias.as_deref().unwrap_or(""), host, &port, g.user.as_deref().unwrap_or(""), &key, g.sni.as_deref().unwrap_or(""))?;
    if !st.is_stored(&t.alias) {
        let cfg = sshconfig::SshConfig::load(&s.config_files, sshconfig::default_ssh_dir())?;
        if cfg.aliases().iter().any(|(a, _)| *a == t.alias) {
            bail!("{} is already a Host in ssh_config; pick another --alias", t.alias);
        }
    }
    st.add_manual(&t)?;
    if t.is_https() {
        println!("added {} (https {}) to {}", t.alias, t.addr(), st.path.display());
    } else {
        println!("added {} ({}@{}) to {}", t.alias, t.user_or_default(), t.addr(), st.path.display());
    }
    Ok(0)
}

async fn headless(targets: Vec<Target>, s: &Settings, do_remediate: bool, json: bool) -> Result<i32> {
    let (ask_tx, mut ask_rx) = mpsc::unbounded_channel::<Ask>();
    let (prog_tx, mut prog_rx) = mpsc::unbounded_channel::<String>();
    let yes = s.yes;
    tokio::spawn(async move {
        while let Some(a) = ask_rx.recv().await {
            let answer = if yes {
                eprintln!("[{}] {} -> approved by --yes", a.target, a.title);
                true
            } else if std::io::stdin().is_terminal() {
                let prompt = format!("\n[{}] {}\n{}\nProceed? [y/N] ", a.target, a.title, a.body);
                tokio::task::spawn_blocking(move || {
                    eprint!("{prompt}");
                    let _ = std::io::stderr().flush();
                    let mut l = String::new();
                    let _ = std::io::stdin().lock().read_line(&mut l);
                    matches!(l.trim(), "y" | "Y" | "yes")
                }).await.unwrap_or(false)
            } else {
                eprintln!("[{}] {} -> skipped (no TTY; pass --yes to approve)", a.target, a.title);
                false
            };
            let _ = a.reply.send(answer);
        }
    });
    tokio::spawn(async move {
        while let Some(m) = prog_rx.recv().await {
            eprintln!("  {m}");
        }
    });

    let sem = Arc::new(Semaphore::new(s.concurrency));
    let mut handles = vec![];
    let mut results: Vec<(usize, TargetResult)> = vec![];
    for (n, t) in targets.into_iter().enumerate() {
        // Reuse saved results: `check` for every saved target, `remediate` for saved compliant ones.
        if !s.recheck {
            if let Some(sv) = s.store.as_ref().and_then(|st| st.saved(&t, s.policy)) {
                let v = sv.result.final_verdict();
                if !do_remediate || v == model::Verdict::Compliant {
                    eprintln!("{}: {} (saved {}; --recheck to check again)", t.alias, v.label(), sv.checked_at.format("%Y-%m-%d %H:%M"));
                    results.push((n, sv.result));
                    continue;
                }
            }
        }
        let sem = sem.clone();
        let s = s.clone();
        let ropts = RemediateOpts { policy: s.policy, dry_run: s.dry_run, connect: s.connect.clone(), asker: ask_tx.clone(), progress: prog_tx.clone() };
        handles.push(tokio::spawn(async move {
            let _p = sem.acquire().await;
            eprintln!("checking {} ({})", t.alias, t.addr());
            let (mut res, remote) = check_target(&t, &s).await;
            eprintln!("  {}: {} ({})", t.alias, res.verdict.label(), res.remediability.label());
            if do_remediate && res.error.is_none() && !t.is_https() {
                remediate::remediate(&mut res, remote, &ropts).await;
            } else if let Some(r) = remote {
                r.close().await;
            }
            if let Some(st) = &s.store {
                if let Err(e) = st.save_result(&res, s.policy, s.dry_run) {
                    eprintln!("  {}: could not save result: {e:#}", res.target.alias);
                }
            }
            (n, res)
        }));
    }
    for h in handles {
        results.push(h.await?);
    }
    results.sort_by_key(|(n, _)| *n);
    let results: Vec<TargetResult> = results.into_iter().map(|(_, r)| r).collect();
    drop(ask_tx);
    let rep = report::build(results, s.policy.name(), s.dry_run);
    let (j, h) = report::write(&rep, &s.out)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
        eprintln!("reports: {}  {}", j.display(), h.display());
    } else {
        println!("\n{}", report::console_table(&rep.results));
        println!("reports: {}  {}", j.display(), h.display());
    }
    Ok(report::exit_code(&rep))
}
