//! Remediation: switch sshd to a post-quantum KEX policy, upgrading OpenSSH on approval.
//!
//! Safety model:
//! * every file touched is backed up first (`*.pr0quant.bak.<ts>`);
//! * `sshd -t` must pass before reload;
//! * after reload a *new* KEXINIT probe and a *new* login must succeed, otherwise the
//!   change is rolled back through the still-open original session.

use crate::algorithms::{self as alg, Policy};
use crate::audit;
use crate::kexinit;
use crate::model::*;
use crate::remote::{ConnectOpts, ExecOut, Remote};
use anyhow::{bail, Result};
use chrono::Utc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// A yes/no question to the operator (TUI modal or terminal prompt).
pub struct Ask {
    pub target: String,
    pub title: String,
    pub body: String,
    pub reply: oneshot::Sender<bool>,
}

pub type Asker = mpsc::UnboundedSender<Ask>;

#[derive(Clone)]
pub struct RemediateOpts {
    pub policy: Policy,
    pub dry_run: bool,
    pub connect: ConnectOpts,
    pub asker: Asker,
    /// Progress messages (shown in TUI log / stderr).
    pub progress: mpsc::UnboundedSender<String>,
}

const DROPIN_NAME: &str = "00-pr0quant-kex.conf";
/// Drop-in written by earlier versions (named pqssh); it sorts first, so it is moved aside.
const LEGACY_DROPIN_NAME: &str = "00-pqssh-kex.conf";

struct Ctx<'a> {
    r: &'a Remote,
    o: &'a RemediateOpts,
    actions: Vec<ActionLog>,
    ts: String,
    alias: String,
}

impl<'a> Ctx<'a> {
    fn say(&self, m: impl AsRef<str>) {
        let _ = self.o.progress.send(format!("{}: {}", self.alias, m.as_ref()));
    }

    /// Run a privileged step (or just record it in dry-run mode).
    async fn step(&mut self, name: &str, cmd: &str) -> Result<ExecOut> {
        self.step_t(name, cmd, Duration::from_secs(120), false).await
    }

    async fn step_t(&mut self, name: &str, cmd: &str, to: Duration, always_run: bool) -> Result<ExecOut> {
        self.say(name);
        if self.o.dry_run && !always_run {
            self.actions.push(ActionLog {
                at: Utc::now(), step: name.into(), command: cmd.into(), exit_code: None,
                stdout: String::new(), stderr: String::new(), dry_run: true, ok: true,
            });
            return Ok(ExecOut { code: Some(0), stdout: String::new(), stderr: String::new() });
        }
        let out = self.r.priv_exec_timeout(cmd, to).await;
        let (code, so, se) = match &out {
            Ok(o) => (o.code, o.stdout.clone(), o.stderr.clone()),
            Err(e) => (None, String::new(), format!("{e:#}")),
        };
        self.actions.push(ActionLog {
            at: Utc::now(), step: name.into(), command: cmd.into(), exit_code: code,
            stdout: tail(&so, 8000), stderr: tail(&se, 8000), dry_run: false, ok: code == Some(0),
        });
        out
    }

    async fn ask(&self, title: String, body: String) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.o.asker.send(Ask { target: self.alias.clone(), title, body, reply: tx }).is_err() {
            return false;
        }
        rx.await.unwrap_or(false)
    }
}

fn tail(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        let mut i = s.len() - n;
        while !s.is_char_boundary(i) {
            i += 1;
        }
        format!("…{}", &s[i..])
    }
}

/// Shell command that reloads sshd for the detected init system.
pub fn reload_cmd(h: &HostInfo) -> String {
    match h.init.as_str() {
        "systemd" => "systemctl reload ssh.service 2>/dev/null || systemctl reload sshd.service".into(),
        "rc.d" => "if [ \"$(sysrc -n openssh_enable 2>/dev/null)\" = YES ]; then service openssh reload; else service sshd reload; fi".into(),
        "openrc" => "rc-service sshd reload".into(),
        // No service manager (containers): SIGHUP makes the sshd listener re-exec itself.
        _ => "for f in /run/sshd.pid /var/run/sshd.pid; do [ -s $f ] && kill -HUP \"$(cat $f)\" && exit 0; done; pkill -HUP -o -x sshd".into(),
    }
}

pub fn upgrade_cmd(h: &HostInfo) -> Option<(String, String)> {
    let pm = h.pkg_manager.as_deref()?;
    let (cmd, note) = match pm {
        "apt-get" => ("export DEBIAN_FRONTEND=noninteractive; apt-get update -q && apt-get install -y -q --only-upgrade -o Dpkg::Options::=--force-confold openssh-server openssh-client", "Upgrades openssh-server/openssh-client from the configured APT repositories; existing configuration is kept."),
        "dnf" => ("dnf -y upgrade openssh-server openssh-clients openssh", "Upgrades OpenSSH packages via dnf."),
        "yum" => ("yum -y update openssh-server openssh-clients openssh", "Upgrades OpenSSH packages via yum."),
        "zypper" => ("zypper -n update openssh-server openssh-clients || zypper -n update openssh", "Upgrades OpenSSH packages via zypper."),
        "apk" => ("apk update && apk upgrade openssh-server openssh-client openssh", "Upgrades OpenSSH packages via apk."),
        "pacman" => ("pacman -Syu --noconfirm openssh", "WARNING: on Arch Linux this performs a FULL system upgrade (pacman -Syu); partial upgrades are unsupported."),
        "pkg" => ("(FreeBSD) pkg install openssh-portable, then switch the sshd service to it", "FreeBSD base sshd cannot be upgraded by package. This installs security/openssh-portable, copies the base sshd_config (keeping the existing /etc/ssh host keys, so clients see the same host identity), validates it, and switches the service: sshd_enable=NO, openssh_enable=YES. Existing sessions survive. Alternative (manual): upgrade the base system with freebsd-update."),
        _ => return None,
    };
    Some((cmd.to_string(), note.to_string()))
}

fn freebsd_portable_install(ts: &str) -> String {
    format!(
        r##"set -e
export ASSUME_ALWAYS_YES=yes
pkg install -y openssh-portable
B=/etc/ssh/sshd_config; P=/usr/local/etc/ssh/sshd_config
mkdir -p /usr/local/etc/ssh
[ -f "$P" ] && cp -p "$P" "$P.pr0quant.bak.{ts}"
{{ echo "# Generated by pr0quant from $B ({ts}); host keys kept from /etc/ssh"
  for k in /etc/ssh/ssh_host_*_key; do [ -f "$k" ] && echo "HostKey $k"; done
  grep -Eiv '^[[:space:]]*(HostKey|UseBlacklist|UseBlocklist|VersionAddendum)[[:space:]]' "$B" || true
}} > "$P.pr0quant.new"
mv "$P.pr0quant.new" "$P"
/usr/local/sbin/sshd -t -f "$P""##
    )
}

const FREEBSD_SWITCH: &str = r#"sysrc sshd_enable=NO openssh_enable=YES >/dev/null
nohup sh -c 'service sshd onestop; sleep 1; service openssh start || { sysrc openssh_enable=NO sshd_enable=YES; service sshd start; }' >/var/log/pr0quant-switch.log 2>&1 &
sleep 4; service openssh status"#;

const FREEBSD_SWITCH_BACK: &str = r#"sysrc openssh_enable=NO sshd_enable=YES >/dev/null
nohup sh -c 'service openssh onestop; sleep 1; service sshd start' >/var/log/pr0quant-switch.log 2>&1 &
sleep 4; service sshd status"#;

/// Content of the managed config fragment.
pub fn config_fragment(kex: &[String], hostkeys: &[String], policy: Policy, ts: &str) -> String {
    let mut s = format!(
        "# Managed by pr0quant {} ({ts}), policy: {}\n# Hybrid post-quantum key exchange first. Delete this block/file and reload sshd to revert.\nKexAlgorithms {}\n",
        env!("CARGO_PKG_VERSION"),
        policy.name(),
        kex.join(",")
    );
    for h in hostkeys {
        s.push_str(&format!("HostKey {h}\n"));
    }
    s
}

fn heredoc(content: &str) -> String {
    format!("<<'PR0QUANT_EOF'\n{}PR0QUANT_EOF", if content.ends_with('\n') { content.to_string() } else { format!("{content}\n") })
}

pub fn write_dropin_cmd(h: &HostInfo, content: &str, ts: &str) -> (String, String) {
    let f = format!("{}/sshd_config.d/{DROPIN_NAME}", h.config_dir);
    let old = format!("{}/sshd_config.d/{LEGACY_DROPIN_NAME}", h.config_dir);
    let write = format!(
        "set -e\nmkdir -p {dir}/sshd_config.d\nF={f}\nO={old}\nif [ -f \"$F\" ]; then cp -p \"$F\" \"$F.pr0quant.bak.{ts}\"; fi\nif [ -f \"$O\" ]; then mv \"$O\" \"$O.pr0quant.bak.{ts}\"; fi\ncp -p {conf} {conf}.pr0quant.bak.{ts}\ncat > \"$F\" {doc}\nchmod 644 \"$F\"",
        dir = h.config_dir, conf = h.sshd_config, doc = heredoc(content)
    );
    let rollback = format!(
        "F={f}; O={old}; if [ -f \"$F.pr0quant.bak.{ts}\" ]; then mv \"$F.pr0quant.bak.{ts}\" \"$F\"; else rm -f \"$F\"; fi; if [ -f \"$O.pr0quant.bak.{ts}\" ]; then mv \"$O.pr0quant.bak.{ts}\" \"$O\"; fi"
    );
    (write, rollback)
}

pub fn write_block_cmd(h: &HostInfo, content: &str, ts: &str) -> (String, String) {
    let c = &h.sshd_config;
    let block = format!("# BEGIN pr0quant\n{content}# END pr0quant\n");
    let write = format!(
        "set -e\nC={c}\nB=\"$C.pr0quant.bak.{ts}\"\n[ -f \"$B\" ] || cp -p \"$C\" \"$B\"\n{{ cat {doc}\nsed -e '/^# BEGIN pr0quant$/,/^# END pr0quant$/d' -e '/^# BEGIN pqssh$/,/^# END pqssh$/d' \"$B\"; }} > \"$C.pr0quant.new\"\ncat \"$C.pr0quant.new\" > \"$C\"\nrm -f \"$C.pr0quant.new\"",
        doc = heredoc(&block)
    );
    let rollback = format!("C={c}; cat \"$C.pr0quant.bak.{ts}\" > \"$C\"");
    (write, rollback)
}

/// Remediate one target. `remote` is the session left open by the check, if any.
pub async fn remediate(res: &mut TargetResult, remote: Option<Remote>, o: &RemediateOpts) {
    let t = res.target.clone();
    let r = match remote {
        Some(r) => r,
        None => match Remote::connect(&t, &o.connect).await {
            Ok(r) => r,
            Err(e) => {
                res.remediation_summary = Some(format!("not remediated: cannot log in ({e:#})"));
                return;
            }
        },
    };
    let mut ctx = Ctx { r: &r, o, actions: vec![], ts: Utc::now().format("%Y%m%dT%H%M%SZ").to_string(), alias: t.alias.clone() };
    let summary = match run(res, &mut ctx).await {
        Ok(s) => s,
        Err(e) => format!("failed: {e:#}"),
    };
    res.actions.extend(std::mem::take(&mut ctx.actions));
    ctx.say(&summary);
    res.remediation_summary = Some(summary);
    r.close().await;
}

async fn run(res: &mut TargetResult, ctx: &mut Ctx<'_>) -> Result<String> {
    let o = ctx.o;
    let Some(mut facts) = res.before.clone() else { bail!("target was not checked") };
    if facts.host.is_none() {
        facts.host = Some(audit::gather_host(ctx.r).await?);
        res.remediability = audit::remediability(&facts, res.verdict);
    }

    match res.remediability.clone() {
        Remediability::NotNeeded => return Ok("already compliant, nothing to do".into()),
        Remediability::None(r) => return Ok(format!("not remediable: {r}")),
        Remediability::Unknown(r) => return Ok(format!("not remediable: {r}")),
        Remediability::Upgrade(reason) => {
            let h = facts.host.clone().unwrap();
            let Some((cmd, note)) = upgrade_cmd(&h) else {
                return Ok(format!("upgrade required ({reason}); no supported package manager found"));
            };
            let body = format!("{reason}.\n\n{note}\n\nCommand:\n  {cmd}");
            if o.dry_run {
                ctx.step("upgrade OpenSSH (planned, needs approval)", &cmd).await?;
            } else if !ctx.ask(format!("Upgrade OpenSSH on {}?", ctx.alias), body).await {
                return Ok(format!("upgrade declined by operator, upgrade required: {reason}"));
            } else if h.pkg_manager.as_deref() == Some("pkg") {
                freebsd_switch(ctx, &h).await?;
            } else {
                let out = ctx.step_t("upgrade OpenSSH packages", &cmd, Duration::from_secs(1800), false).await?;
                if !out.ok() {
                    bail!("package upgrade failed (exit {:?}): {}", out.code, tail(out.stderr.trim(), 400));
                }
                // Make the running listener pick up the new binary (SIGHUP re-execs sshd).
                ctx.step("reload sshd onto upgraded binary", &reload_cmd(&h)).await?;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            if !o.dry_run {
                facts.host = Some(audit::gather_host(ctx.r).await?);
                facts.kexinit = kexinit::probe(&res.target.host, res.target.port, o.connect.timeout).await?;
                facts.server_version = alg::parse_openssh_version(&facts.kexinit.banner);
                if !audit::supported_kex(&facts).iter().any(|k| alg::is_pq_kex(k)) {
                    let found = facts.host.as_ref()
                        .and_then(|h| alg::parse_openssh_version(&h.binary_version))
                        .map(|(a, b)| format!("OpenSSH {a}.{b}"))
                        .unwrap_or_else(|| "unknown version".into());
                    let hint = if facts.host.as_ref().map(|h| h.os_id == "debian").unwrap_or(false) {
                        " Consider enabling the distribution's backports repository or upgrading the OS release."
                    } else {
                        " Upgrade the OS release to get a PQ-capable OpenSSH."
                    };
                    return Ok(format!(
                        "upgrade ran but the package repository has no PQ-capable OpenSSH (found {found}, need >= {}.{}).{hint}",
                        alg::MIN_PQ_VERSION.0, alg::MIN_PQ_VERSION.1
                    ));
                }
                res.before.as_mut().map(|b| b.host = facts.host.clone());
            } else {
                // In dry-run assume the upgrade brings in at least ML-KEM-capable OpenSSH.
                if let Some(h) = facts.host.as_mut() {
                    h.supported_kex = alg::assumed_supported_kex((10, 0));
                }
            }
        }
        Remediability::Config => {}
    }

    let upgrade_planned = o.dry_run && matches!(res.remediability, Remediability::Upgrade(_));
    configure(res, ctx, &facts, upgrade_planned).await
}

async fn freebsd_switch(ctx: &mut Ctx<'_>, h: &HostInfo) -> Result<()> {
    let ts = ctx.ts.clone();
    let out = ctx.step_t("install openssh-portable and build its config", &freebsd_portable_install(&ts), Duration::from_secs(1800), false).await?;
    if !out.ok() {
        let err = format!("{}{}", out.stdout, out.stderr);
        if err.contains("could not be found for your system") || err.contains("No packages available") {
            bail!("no FreeBSD package repository for this release (end of life?); upgrade the OS with freebsd-update instead. sshd was not changed");
        }
        bail!("openssh-portable install/validation failed, sshd was not changed: {}", tail(err.trim(), 400));
    }
    ctx.step("switch sshd service to openssh-portable", FREEBSD_SWITCH).await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    if let Err(e) = lockout_guard(ctx, None).await {
        ctx.say(format!("service switch failed verification ({e:#}); switching back"));
        ctx.step("switch back to base sshd", FREEBSD_SWITCH_BACK).await?;
        bail!("openssh-portable switch rolled back: {e:#}");
    }
    let _ = h;
    Ok(())
}

/// After a change: new probe must succeed (and offer the expected PQ KEX), new login must succeed.
async fn lockout_guard(ctx: &Ctx<'_>, expect_kex: Option<&[String]>) -> Result<KexInit> {
    let t = ctx.r.target();
    if std::env::var_os("PR0QUANT_TEST_FAIL_VERIFY").is_some() {
        bail!("forced verification failure (PR0QUANT_TEST_FAIL_VERIFY test hook)");
    }
    let k = kexinit::probe(&t.host, t.port, ctx.o.connect.timeout).await?;
    if let Some(expect) = expect_kex {
        let offered = alg::real_kex(&k.kex);
        if offered != expect {
            bail!("server now offers [{}] but expected [{}]", offered.join(","), expect.join(","));
        }
    }
    let fresh = Remote::connect(t, &ctx.o.connect).await?;
    let ok = fresh.exec("true").await.map(|o| o.ok()).unwrap_or(false);
    fresh.close().await;
    if !ok {
        bail!("fresh login succeeded but command execution failed");
    }
    Ok(k)
}

async fn configure(res: &mut TargetResult, ctx: &mut Ctx<'_>, facts: &Facts, upgrade_planned: bool) -> Result<String> {
    let o = ctx.o;
    let h = facts.host.clone().expect("host facts");
    let sup = audit::supported_kex(facts);
    // KEX already compliant (only host keys to add): keep the server's current list.
    let kex_ok = audit::verdict(&facts.kexinit, o.policy) == Verdict::Compliant;
    let kex = if kex_ok && !h.effective_kex.is_empty() {
        h.effective_kex.clone()
    } else {
        match alg::build_policy(&sup, o.policy) {
            Some(k) => k,
            None => bail!("no PQ KEX supported by installed OpenSSH"),
        }
    };

    // Post-quantum host keys: only when this OpenSSH build has such a key type.
    let mut hostkeys = vec![];
    let pq_types = audit::pq_hostkey_gap(facts);
    if !audit::pq_hostkey_types(&h).is_empty() && pq_types.is_empty() {
        res.findings.push(Finding::new(Severity::Info, "PQ host key already offered",
            format!("Server already offers {}; host keys left unchanged.", audit::pq_hostkey_types(&h).join(", "))));
    } else if pq_types.is_empty() {
        res.findings.push(Finding::new(Severity::Info, "No PQ host key created",
            "This OpenSSH build has no post-quantum signature key type (ssh -Q key), so host keys stay classical. KEX remediation is what protects session confidentiality."));
    } else {
        hostkeys = h.effective_hostkeys.clone();
        for ty in &pq_types {
            let short = ty.trim_start_matches("ssh-").split('@').next().unwrap_or(ty).to_string();
            // OpenSSH naming: ssh-mldsa44-ed25519 -> ssh_host_mldsa44_ed25519_key
            let path = format!("{}/ssh_host_{}_key", h.config_dir, short.replace('-', "_"));
            let keygen = h.sshd_path.replace("sbin/sshd", "bin/ssh-keygen");
            let cmd = format!("if [ -f {path} ]; then echo reuse; else {keygen} -q -t {short} -N '' -f {path} && echo created; fi");
            let out = ctx.step(&format!("ensure PQ host key {ty}"), &cmd).await?;
            if !o.dry_run && !out.ok() {
                res.findings.push(Finding::new(Severity::Warn, format!("Could not create {ty} host key"), out.stderr.clone()));
                continue;
            }
            let state = if out.stdout.contains("reuse") { "reused existing" } else { "created" };
            res.findings.push(Finding::new(Severity::Info, format!("PQ host key {ty}"), format!("{state} {path}")));
            if !hostkeys.contains(&path) {
                hostkeys.push(path);
            }
        }
    }

    let ts = ctx.ts.clone();
    let content = config_fragment(&kex, &hostkeys, o.policy, &ts);
    let mut modes = vec![];
    if h.has_dropin_include {
        modes.push(("drop-in", write_dropin_cmd(&h, &content, &ts)));
    }
    modes.push(("sshd_config block", write_block_cmd(&h, &content, &ts)));

    let validate = format!("{} -t -f {}", h.sshd_path, h.sshd_config);
    let effective = format!("{} -T -f {} | grep -i '^kexalgorithms '", h.sshd_path, h.sshd_config);
    let reload = reload_cmd(&h);

    if o.dry_run {
        let (mode, (write, _)) = &modes[0];
        ctx.step(&format!("write {mode} with KexAlgorithms"), write).await?;
        ctx.step("validate sshd config", &validate).await?;
        ctx.step("reload sshd", &reload).await?;
        let hk = if hostkeys.is_empty() { String::new() } else { format!(" and HostKey {}", hostkeys.join(",")) };
        let up = if upgrade_planned { "ask to upgrade OpenSSH, then " } else { "" };
        return Ok(format!("dry-run: would {up}set KexAlgorithms {}{hk} via {mode}", kex.join(",")));
    }

    for (mode, (write, rollback)) in &modes {
        let out = ctx.step(&format!("write {mode} with KexAlgorithms"), write).await?;
        if !out.ok() {
            ctx.step("rollback config write", rollback).await?;
            bail!("writing {mode} failed: {}", out.stderr.trim());
        }
        let v = ctx.step("validate sshd config (sshd -t)", &validate).await?;
        if !v.ok() {
            ctx.step("rollback (validation failed)", rollback).await?;
            bail!("sshd -t rejected the new config: {}", v.stderr.trim());
        }
        let eff = ctx.step("read effective KexAlgorithms (sshd -T)", &effective).await?;
        let eff_list: Vec<String> = eff.stdout.split_whitespace().nth(1).unwrap_or("").split(',').map(String::from).collect();
        if eff_list != kex {
            ctx.say(format!("{mode}: effective KexAlgorithms is overridden by another directive; trying next method"));
            ctx.step("rollback (overridden)", rollback).await?;
            continue;
        }
        let rl = ctx.step("reload sshd", &reload).await?;
        if !rl.ok() {
            ctx.step("rollback (reload failed)", rollback).await?;
            ctx.step("reload sshd (restore)", &reload).await?;
            bail!("reload failed: {}", rl.stderr.trim());
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        match lockout_guard(ctx, Some(&kex)).await {
            Ok(k) => {
                let after = Facts {
                    server_version: alg::parse_openssh_version(&k.banner),
                    kexinit: k,
                    authenticated: true,
                    auth_error: None,
                    host: audit::gather_host(ctx.r).await.ok(),
                };
                res.verdict_after = Some(audit::verdict(&after.kexinit, o.policy));
                res.after = Some(after);
                let hk = if hostkeys.is_empty() { String::new() } else { format!("; HostKey {}", hostkeys.join(",")) };
                return Ok(format!("KexAlgorithms set via {mode} ({}): {}{hk}", o.policy.name(), kex.join(",")));
            }
            Err(e) => {
                ctx.say(format!("verification failed: {e:#}; rolling back"));
                ctx.step("rollback (verification failed)", rollback).await?;
                ctx.step("reload sshd (restore)", &reload).await?;
                bail!("change rolled back, post-reload verification failed: {e:#}");
            }
        }
    }
    bail!("KexAlgorithms is overridden by an earlier directive in every location tried; fix sshd_config manually")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> HostInfo {
        HostInfo { config_dir: "/etc/ssh".into(), sshd_config: "/etc/ssh/sshd_config".into(), sshd_path: "/usr/sbin/sshd".into(), init: "none".into(), ..Default::default() }
    }

    #[test]
    fn fragment() {
        let f = config_fragment(&["mlkem768x25519-sha256".into(), "curve25519-sha256".into()], &[], Policy::PqFirst, "T");
        assert!(f.contains("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"));
        assert!(!f.contains("HostKey"));
    }

    #[test]
    fn scripts_run_locally() {
        // Exercise the generated shell against a temp dir to make sure quoting/heredocs work.
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().display().to_string();
        let conf = format!("{dir}/sshd_config");
        std::fs::write(&conf, "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n").unwrap();
        let h = HostInfo { config_dir: dir.clone(), sshd_config: conf.clone(), ..host() };
        let content = "KexAlgorithms a,b\n";
        let sh = |s: &str| assert!(std::process::Command::new("sh").arg("-c").arg(s).status().unwrap().success(), "{s}");

        let (w, rb) = write_block_cmd(&h, content, "T1");
        sh(&w);
        let c = std::fs::read_to_string(&conf).unwrap();
        assert!(c.starts_with("# BEGIN pr0quant\nKexAlgorithms a,b\n# END pr0quant\nInclude"));
        sh(&w); // idempotent: block not duplicated
        assert_eq!(std::fs::read_to_string(&conf).unwrap().matches("BEGIN pr0quant").count(), 1);
        sh(&rb);
        assert_eq!(std::fs::read_to_string(&conf).unwrap(), "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n");

        // a block written under the old name is replaced, not duplicated
        let legacy = "# BEGIN pqssh\nKexAlgorithms old\n# END pqssh\nInclude /etc/ssh/sshd_config.d/*.conf\nPort 22\n";
        std::fs::write(&conf, legacy).unwrap();
        let (w, rb) = write_block_cmd(&h, content, "T3");
        sh(&w);
        let c = std::fs::read_to_string(&conf).unwrap();
        assert!(!c.contains("KexAlgorithms old") && c.matches("KexAlgorithms a,b").count() == 1, "{c}");
        sh(&rb);
        assert_eq!(std::fs::read_to_string(&conf).unwrap(), legacy);
        std::fs::write(&conf, "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n").unwrap();

        // the old drop-in is moved aside (it would win, being first) and restored on rollback
        std::fs::create_dir_all(format!("{dir}/sshd_config.d")).unwrap();
        let old = format!("{dir}/sshd_config.d/{LEGACY_DROPIN_NAME}");
        std::fs::write(&old, "KexAlgorithms old\n").unwrap();
        let (w, rb) = write_dropin_cmd(&h, content, "T4");
        sh(&w);
        assert!(!std::path::Path::new(&old).exists());
        sh(&rb);
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "KexAlgorithms old\n");
        std::fs::remove_file(&old).unwrap();

        let (w, rb) = write_dropin_cmd(&h, content, "T2");
        sh(&w);
        let f = format!("{dir}/sshd_config.d/{DROPIN_NAME}");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), content);
        sh(&rb);
        assert!(!std::path::Path::new(&f).exists());
    }

    #[test]
    fn upgrade_commands() {
        let mut h = host();
        h.pkg_manager = Some("pacman".into());
        assert!(upgrade_cmd(&h).unwrap().1.contains("FULL system upgrade"));
        h.pkg_manager = Some("pkg".into());
        assert!(upgrade_cmd(&h).unwrap().1.contains("openssh-portable"));
        h.pkg_manager = None;
        assert!(upgrade_cmd(&h).is_none());
    }
}
