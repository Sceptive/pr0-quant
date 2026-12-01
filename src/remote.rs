//! Authenticated SSH sessions: russh first, container OpenSSH client as fallback.

use crate::model::Target;
use anyhow::{anyhow, bail, Context, Result};
use russh::keys::{self, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{client, ChannelMsg, Disconnect, Preferred};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

#[derive(Clone, Debug)]
pub struct ConnectOpts {
    /// known_hosts files to verify host keys against.
    pub known_hosts: Vec<PathBuf>,
    /// Writable file that new host keys are recorded into when `accept_new`.
    pub learn_known_hosts: PathBuf,
    pub accept_new: bool,
    pub timeout: Duration,
    /// Keys tried when the target defines none (e.g. `/ssh/id_ed25519`).
    pub default_keys: Vec<PathBuf>,
    /// Force the OpenSSH client backend.
    pub force_openssh: bool,
}

#[derive(Debug, Clone)]
pub struct ExecOut {
    pub code: Option<u32>,
    pub stdout: String,
    pub stderr: String,
}

impl ExecOut {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priv {
    Root,
    Sudo,
    Doas,
    None,
}

impl Priv {
    pub fn tool(&self) -> &'static str {
        match self {
            Priv::Root => "",
            Priv::Sudo => "sudo",
            Priv::Doas => "doas",
            Priv::None => "",
        }
    }
}

pub struct HostKeyCheck {
    host: String,
    port: u16,
    opts: ConnectOpts,
    error: Arc<Mutex<Option<String>>>,
}

impl client::Handler for HostKeyCheck {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let pk: keys::PublicKey = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(c) => keys::PublicKey::from(c.public_key().clone()),
        };
        Ok(verify_host_key(&self.host, self.port, &pk, &self.opts, &self.error))
    }
}

fn verify_host_key(host: &str, port: u16, pk: &keys::PublicKey, opts: &ConnectOpts, err: &Mutex<Option<String>>) -> bool {
    let mut files = opts.known_hosts.clone();
    if !files.contains(&opts.learn_known_hosts) {
        files.push(opts.learn_known_hosts.clone());
    }
    for f in files.iter().filter(|f| f.exists()) {
        match keys::check_known_hosts_path(host, port, pk, f) {
            Ok(true) => return true,
            Ok(false) => {}
            Err(keys::Error::KeyChanged { line }) => {
                *err.lock().unwrap() = Some(format!(
                    "HOST KEY CHANGED for {host}:{port} ({}:{line}); refusing to connect",
                    f.display()
                ));
                return false;
            }
            Err(e) => tracing::warn!("known_hosts {}: {e}", f.display()),
        }
    }
    if opts.accept_new {
        if let Some(p) = opts.learn_known_hosts.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        if let Err(e) = keys::known_hosts::learn_known_hosts_path(host, port, pk, &opts.learn_known_hosts) {
            tracing::warn!("could not record host key: {e}");
        }
        tracing::warn!("accepted new host key for {host}:{port} (TOFU)");
        true
    } else {
        *err.lock().unwrap() = Some(format!(
            "host key for {host}:{port} not found in known_hosts ({}); use --accept-new to trust on first use",
            files.iter().map(|f| f.display().to_string()).collect::<Vec<_>>().join(", ")
        ));
        false
    }
}

enum Backend {
    Russh(client::Handle<HostKeyCheck>),
    OpenSsh { args: Vec<String>, password: Option<String> },
}

pub struct Remote {
    backend: Backend,
    #[allow(dead_code)]
    pub user: String,
    pub via: &'static str,
    pub priv_mode: Priv,
    sudo_password: Option<String>,
    target: Target,
}

fn candidate_keys(t: &Target, opts: &ConnectOpts) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = vec![];
    if let Some(k) = &t.creds.key {
        v.push(k.clone());
    }
    v.extend(t.identity_files.iter().cloned());
    if v.is_empty() {
        v.extend(opts.default_keys.iter().cloned());
    }
    v.retain(|p| p.is_file());
    v.dedup();
    v
}

fn client_config(timeout: Duration) -> client::Config {
    use russh::kex;
    client::Config {
        inactivity_timeout: Some(timeout * 30),
        preferred: Preferred {
            kex: Cow::Owned(vec![
                kex::MLKEM768X25519_SHA256,
                kex::CURVE25519,
                kex::CURVE25519_PRE_RFC_8731,
                kex::ECDH_SHA2_NISTP256,
                kex::ECDH_SHA2_NISTP384,
                kex::ECDH_SHA2_NISTP521,
                kex::DH_GEX_SHA256,
                kex::DH_G16_SHA512,
                kex::DH_G18_SHA512,
                kex::DH_G14_SHA256,
                kex::EXTENSION_SUPPORT_AS_CLIENT,
                kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            ]),
            ..Default::default()
        },
        ..Default::default()
    }
}

pub fn openssh_available() -> bool {
    which("ssh").is_some()
}

fn which(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join(bin)).find(|p| p.is_file()))
}

impl Remote {
    pub async fn connect(t: &Target, opts: &ConnectOpts) -> Result<Remote> {
        if t.proxy.is_some() {
            bail!("proxy targets are not supported in this version ({})", t.proxy.as_deref().unwrap_or(""));
        }
        let mut r = if opts.force_openssh {
            Self::connect_openssh(t, opts).await?
        } else {
            match Self::connect_russh(t, opts).await {
                Ok(r) => r,
                Err(e) if is_negotiation_error(&e) && openssh_available() => {
                    tracing::info!("{}: russh negotiation failed ({e:#}); falling back to OpenSSH client", t.alias);
                    Self::connect_openssh(t, opts).await.map_err(|e2| {
                        anyhow!("{e2:#} (built-in client could not negotiate: {})", short_err(&e))
                    })?
                }
                Err(e) => return Err(e),
            }
        };
        r.detect_priv().await?;
        Ok(r)
    }

    async fn connect_russh(t: &Target, opts: &ConnectOpts) -> Result<Remote> {
        let err = Arc::new(Mutex::new(None));
        let handler = HostKeyCheck { host: t.host.clone(), port: t.port, opts: opts.clone(), error: err.clone() };
        let user = t.user_or_default();
        let fut = client::connect(Arc::new(client_config(opts.timeout)), (t.host.as_str(), t.port), handler);
        let mut h = match tokio::time::timeout(opts.timeout, fut).await {
            Err(_) => bail!("timeout connecting to {}", t.addr()),
            Ok(Err(e)) => {
                if let Some(m) = err.lock().unwrap().take() {
                    bail!(m);
                }
                return Err(anyhow!(e).context(format!("ssh connect {}", t.addr())));
            }
            Ok(Ok(h)) => h,
        };

        let mut tried = vec![];
        for k in candidate_keys(t, opts) {
            let key = match keys::load_secret_key(&k, t.creds.key_passphrase.as_deref()) {
                Ok(k) => k,
                Err(e) => {
                    tried.push(format!("{} (load: {e})", k.display()));
                    continue;
                }
            };
            let hash = h.best_supported_rsa_hash().await.ok().flatten().flatten();
            let res = h.authenticate_publickey(&user, PrivateKeyWithHashAlg::new(Arc::new(key), hash)).await?;
            if res.success() {
                return Ok(Remote::new(Backend::Russh(h), user, "russh", t));
            }
            tried.push(format!("{} (rejected)", k.display()));
        }
        if let Some(pw) = &t.creds.password {
            if h.authenticate_password(&user, pw).await?.success() {
                return Ok(Remote::new(Backend::Russh(h), user, "russh", t));
            }
            tried.push("password (rejected)".into());
        }
        let _ = h.disconnect(Disconnect::ByApplication, "", "en").await;
        if tried.is_empty() {
            bail!("authentication failed for {user}@{}: no usable key or password", t.addr());
        }
        bail!("authentication failed for {user}@{}: tried {}", t.addr(), tried.join(", "))
    }

    async fn connect_openssh(t: &Target, opts: &ConnectOpts) -> Result<Remote> {
        let user = t.user_or_default();
        let mut args: Vec<String> = vec![
            "-F".into(), "none".into(),
            "-p".into(), t.port.to_string(),
            "-l".into(), user.clone(),
            "-o".into(), format!("ConnectTimeout={}", opts.timeout.as_secs().max(1)),
            "-o".into(), format!("StrictHostKeyChecking={}", if opts.accept_new { "accept-new" } else { "yes" }),
            "-o".into(), format!(
                "UserKnownHostsFile={}",
                std::iter::once(&opts.learn_known_hosts)
                    .chain(opts.known_hosts.iter())
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            "-o".into(), "ControlMaster=auto".into(),
            "-o".into(), format!("ControlPath={}/pr0quant-%C", std::env::temp_dir().display()),
            "-o".into(), "ControlPersist=120".into(),
            "-o".into(), "LogLevel=ERROR".into(),
        ];
        let keys = candidate_keys(t, opts);
        for k in &keys {
            args.push("-i".into());
            args.push(private_copy(k)?.display().to_string());
        }
        if !keys.is_empty() {
            args.extend(["-o".into(), "IdentitiesOnly=yes".into()]);
        }
        let password = t.creds.password.clone();
        if password.is_some() {
            if which("sshpass").is_none() {
                bail!("password auth with the OpenSSH fallback needs sshpass");
            }
            args.extend(["-o".into(), "BatchMode=no".into(), "-o".into(), "NumberOfPasswordPrompts=1".into()]);
        } else {
            args.extend(["-o".into(), "BatchMode=yes".into()]);
        }
        args.push(t.host.clone());
        let r = Remote::new(Backend::OpenSsh { args, password }, user.clone(), "openssh", t);
        let out = r.exec("true").await?;
        if !out.ok() {
            let err = out.stderr.trim();
            if err.contains("Permission denied") {
                bail!("authentication failed for {user}@{} (OpenSSH client): {err}", t.addr());
            }
            bail!("OpenSSH client login to {} failed: {err}", t.addr());
        }
        Ok(r)
    }

    fn new(backend: Backend, user: String, via: &'static str, t: &Target) -> Remote {
        let sudo_password = t.creds.sudo_password.clone().or_else(|| t.creds.password.clone());
        Remote { backend, user, via, priv_mode: Priv::None, sudo_password, target: t.clone() }
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    async fn detect_priv(&mut self) -> Result<()> {
        let out = self.exec("id -u").await?;
        if out.stdout.trim() == "0" {
            self.priv_mode = Priv::Root;
            return Ok(());
        }
        let has = self.exec("command -v sudo >/dev/null 2>&1 && echo sudo; command -v doas >/dev/null 2>&1 && echo doas").await?;
        for tool in has.stdout.split_whitespace() {
            let mode = if tool == "sudo" { Priv::Sudo } else { Priv::Doas };
            self.priv_mode = mode;
            if self.priv_exec("true").await.map(|o| o.ok()).unwrap_or(false) {
                return Ok(());
            }
        }
        self.priv_mode = Priv::None;
        Ok(())
    }

    pub fn privileged(&self) -> bool {
        self.priv_mode != Priv::None
    }

    /// Run `cmd` (a POSIX sh script) as the login user.
    pub async fn exec(&self, cmd: &str) -> Result<ExecOut> {
        self.exec_stdin("sh -s", Some(script_stdin(None, cmd)), Duration::from_secs(120)).await
    }

    /// Run `cmd` with root privileges (root login, sudo or doas).
    pub async fn priv_exec(&self, cmd: &str) -> Result<ExecOut> {
        self.priv_exec_timeout(cmd, Duration::from_secs(120)).await
    }

    // Scripts travel on stdin to `sh -s`, so the remote command line contains no quoting or
    // newlines: that works whatever the login shell is (sh, bash, csh/tcsh on FreeBSD root).
    pub async fn priv_exec_timeout(&self, cmd: &str, to: Duration) -> Result<ExecOut> {
        match self.priv_mode {
            Priv::Root => self.exec_stdin("sh -s", Some(script_stdin(None, cmd)), to).await,
            Priv::Sudo => match &self.sudo_password {
                // sudo reads the password byte by byte up to the newline; the rest is the script.
                Some(pw) => self.exec_stdin("sudo -S -p '' sh -s", Some(script_stdin(Some(pw), cmd)), to).await,
                None => self.exec_stdin("sudo -n sh -s", Some(script_stdin(None, cmd)), to).await,
            },
            Priv::Doas => self.exec_stdin("doas -n sh -s", Some(script_stdin(None, cmd)), to).await,
            Priv::None => bail!("no root privileges on {} (need root login, sudo or passwordless doas)", self.target.alias),
        }
    }

    async fn exec_stdin(&self, command: &str, stdin: Option<Vec<u8>>, to: Duration) -> Result<ExecOut> {
        let fut = async {
            match &self.backend {
                Backend::Russh(h) => {
                    let mut ch = h.channel_open_session().await?;
                    ch.exec(true, command).await?;
                    if let Some(data) = stdin {
                        ch.data_bytes(data).await?;
                    }
                    ch.eof().await?;
                    let (mut out, mut err, mut code) = (vec![], vec![], None);
                    while let Some(msg) = ch.wait().await {
                        match msg {
                            ChannelMsg::Data { data } => out.extend_from_slice(&data),
                            ChannelMsg::ExtendedData { data, .. } => err.extend_from_slice(&data),
                            ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                            _ => {}
                        }
                    }
                    Ok(ExecOut {
                        code,
                        stdout: String::from_utf8_lossy(&out).into_owned(),
                        stderr: String::from_utf8_lossy(&err).into_owned(),
                    })
                }
                Backend::OpenSsh { args, password } => {
                    let mut cmd = if password.is_some() {
                        let mut c = tokio::process::Command::new("sshpass");
                        c.arg("-e").arg("ssh");
                        c
                    } else {
                        tokio::process::Command::new("ssh")
                    };
                    if let Some(pw) = password {
                        cmd.env("SSHPASS", pw);
                    }
                    cmd.args(args).arg("--").arg(command);
                    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
                    let mut child = cmd.spawn().context("spawn ssh")?;
                    let mut sin = child.stdin.take().unwrap();
                    if let Some(data) = stdin {
                        sin.write_all(&data).await?;
                    }
                    drop(sin);
                    let o = child.wait_with_output().await?;
                    Ok(ExecOut {
                        code: o.status.code().map(|c| c as u32),
                        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
                    })
                }
            }
        };
        tokio::time::timeout(to, fut).await.map_err(|_| anyhow!("remote command timed out after {}s", to.as_secs()))?
    }

    pub async fn close(self) {
        match self.backend {
            Backend::Russh(h) => {
                let _ = h.disconnect(Disconnect::ByApplication, "", "en").await;
            }
            Backend::OpenSsh { mut args, password } => {
                let host = args.pop().unwrap_or_default();
                let mut c = tokio::process::Command::new("ssh");
                c.args(&args).args(["-O", "exit", &host]).stdout(Stdio::null()).stderr(Stdio::null());
                let _ = password;
                let _ = c.status().await;
            }
        }
    }
}

/// The OpenSSH client refuses keys that are group/world readable, which is common for
/// bind-mounted `~/.ssh`. Copy the key into a private 0600 file and use that instead.
fn key_copy_dir() -> PathBuf {
    std::env::temp_dir().join(format!("pr0quant-keys-{}", std::process::id()))
}

/// Remove private key copies made for the OpenSSH backend.
pub fn cleanup() {
    let _ = std::fs::remove_dir_all(key_copy_dir());
}

fn private_copy(k: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = key_copy_dir();
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let data = std::fs::read(k).with_context(|| format!("read key {}", k.display()))?;
    let name = k.to_string_lossy().replace(['/', ' '], "_");
    let dst = dir.join(name);
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&dst)?;
    std::io::Write::write_all(&mut f, &data)?;
    Ok(dst)
}

fn short_err(e: &anyhow::Error) -> String {
    let s = e.root_cause().to_string();
    match s.find(" - ours:") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

fn is_negotiation_error(e: &anyhow::Error) -> bool {
    if let Some(re) = e.downcast_ref::<russh::Error>() {
        return matches!(re, russh::Error::NoCommonAlgo { .. });
    }
    let s = format!("{e:#}").to_ascii_lowercase();
    s.contains("no common") || s.contains("algorithm")
}

/// stdin for `sh -s`: optional password line, then the script as one brace group. sh parses
/// the whole group before running it, and `exec </dev/null` stops commands in the script from
/// reading the rest of stdin.
fn script_stdin(password: Option<&str>, script: &str) -> Vec<u8> {
    let mut v = String::new();
    if let Some(pw) = password {
        v.push_str(pw);
        v.push('\n');
    }
    v.push_str("{ exec </dev/null\n");
    v.push_str(script);
    v.push_str("\n}\n");
    v.into_bytes()
}

/// Default private keys inside an ssh dir.
pub fn default_keys(dir: &Path) -> Vec<PathBuf> {
    ["id_ed25519", "id_ecdsa", "id_rsa"].iter().map(|k| dir.join(k)).filter(|p| p.is_file()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn script_stdin_runs() {
        let input = script_stdin(None, "set -e\nread x || echo no-stdin\ncat <<'E'\nhere\nE");
        let out = std::process::Command::new("sh").arg("-s").stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped()).spawn().and_then(|mut c| {
                use std::io::Write;
                c.stdin.take().unwrap().write_all(&input)?;
                c.wait_with_output()
            }).unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "no-stdin\nhere\n");
    }

}
