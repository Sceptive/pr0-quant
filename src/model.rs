//! Shared data model (serialised into JSON reports).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Secrets used to log in. Never serialised.
#[derive(Clone, Default, Debug)]
pub struct Creds {
    pub password: Option<String>,
    pub sudo_password: Option<String>,
    pub key_passphrase: Option<String>,
    pub key: Option<PathBuf>,
}

impl Creds {
    /// Fill unset fields from `other`.
    pub fn or(&self, other: &Creds) -> Creds {
        Creds {
            password: self.password.clone().or_else(|| other.password.clone()),
            sudo_password: self.sudo_password.clone().or_else(|| other.sudo_password.clone()),
            key_passphrase: self.key_passphrase.clone().or_else(|| other.key_passphrase.clone()),
            key: self.key.clone().or_else(|| other.key.clone()),
        }
    }
}

/// What kind of service a target is.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    #[default]
    Ssh,
    /// TLS service (HTTPS); check only.
    Https,
}

impl Proto {
    pub fn name(&self) -> &'static str {
        match self {
            Proto::Ssh => "ssh",
            Proto::Https => "https",
        }
    }
    pub fn default_port(&self) -> u16 {
        match self {
            Proto::Ssh => 22,
            Proto::Https => 443,
        }
    }
}

impl std::str::FromStr for Proto {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "ssh" => Ok(Proto::Ssh),
            "https" | "tls" => Ok(Proto::Https),
            o => Err(format!("unknown target type {o:?} (use ssh or https)")),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Target {
    /// Alias (ssh_config `Host`) or the host name for CLI targets.
    pub alias: String,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    #[serde(default)]
    pub identity_files: Vec<PathBuf>,
    #[serde(default)]
    pub proxy: Option<String>,
    /// Where this target came from (`ssh_config:/ssh/config:12`, `cli`, `file:...`).
    #[serde(default)]
    pub source: String,
    #[serde(skip)]
    pub creds: Creds,
    #[serde(default)]
    pub kind: Proto,
    /// TLS server name (SNI) for HTTPS targets; defaults to the host when it is a name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
}

impl Target {
    pub fn user_or_default(&self) -> String {
        self.user.clone().unwrap_or_else(|| "root".into())
    }
    pub fn addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
    pub fn is_https(&self) -> bool {
        self.kind == Proto::Https
    }
    /// The user shown in lists ("-" for HTTPS).
    pub fn user_label(&self) -> String {
        if self.is_https() { "-".into() } else { self.user_or_default() }
    }
    /// SNI to send: explicit, else the host if it is not an IP address.
    pub fn server_name(&self) -> Option<String> {
        self.sni.clone().filter(|s| !s.is_empty()).or_else(|| {
            (self.host.parse::<std::net::IpAddr>().is_err() && !self.host.is_empty()).then(|| self.host.clone())
        })
    }
}

/// What the server advertises in SSH_MSG_KEXINIT.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct KexInit {
    pub banner: String,
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub compression: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HostInfo {
    pub uname: String,
    pub os_id: String,
    pub os_version: String,
    pub os_pretty: String,
    pub uid: Option<u32>,
    pub pkg_manager: Option<String>,
    pub init: String,
    pub sshd_path: String,
    pub ssh_path: String,
    pub sshd_config: String,
    pub config_dir: String,
    pub binary_version: String,
    pub supported_kex: Vec<String>,
    pub supported_keys: Vec<String>,
    pub has_dropin_include: bool,
    /// `sudo`, `doas` or empty (root / none).
    pub priv_tool: String,
    pub privileged: bool,
    pub effective_kex: Vec<String>,
    pub effective_hostkeys: Vec<String>,
    /// SSH client backend used for the session (`russh` or `openssh`).
    #[serde(default)]
    pub backend: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Facts {
    pub kexinit: KexInit,
    /// `(major, minor)` of the running sshd, from its banner.
    pub server_version: Option<(u32, u32)>,
    pub authenticated: bool,
    pub auth_error: Option<String>,
    pub host: Option<HostInfo>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Compliant,
    Partial,
    NonCompliant,
    Unknown,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Compliant => "COMPLIANT",
            Verdict::Partial => "PARTIAL",
            Verdict::NonCompliant => "NON-COMPLIANT",
            Verdict::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", content = "reason", rename_all = "snake_case")]
pub enum Remediability {
    /// Nothing to do.
    NotNeeded,
    /// Installed OpenSSH already supports PQ KEX; a config change fixes it.
    Config,
    /// OpenSSH must be upgraded first.
    Upgrade(String),
    /// Cannot be remediated (reason).
    None(String),
    /// Not enough information (e.g. not authenticated).
    Unknown(String),
}

impl Remediability {
    pub fn label(&self) -> String {
        match self {
            Remediability::NotNeeded => "-".into(),
            Remediability::Config => "config change".into(),
            Remediability::Upgrade(_) => "upgrade needed".into(),
            Remediability::None(r) => format!("no: {r}"),
            Remediability::Unknown(r) => format!("? {r}"),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    Fail,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

impl Finding {
    pub fn new(severity: Severity, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { severity, title: title.into(), detail: detail.into() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActionLog {
    pub at: DateTime<Utc>,
    pub step: String,
    pub command: String,
    pub exit_code: Option<u32>,
    pub stdout: String,
    pub stderr: String,
    pub dry_run: bool,
    pub ok: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TargetResult {
    pub target: Target,
    pub checked_at: DateTime<Utc>,
    pub verdict: Verdict,
    pub remediability: Remediability,
    pub before: Option<Facts>,
    pub findings: Vec<Finding>,
    pub actions: Vec<ActionLog>,
    pub after: Option<Facts>,
    pub verdict_after: Option<Verdict>,
    pub remediation_summary: Option<String>,
    pub error: Option<String>,
    /// HTTPS targets: what the TLS probes found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsFacts>,
}

/// Result of the TLS probes against an HTTPS target.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct TlsFacts {
    /// Highest protocol version the server negotiated ("TLS 1.3", "TLS 1.2").
    pub version: Option<String>,
    /// Hybrid PQ groups the server accepts (each offered alone).
    pub pq_groups: Vec<String>,
    /// Obsolete pre-standard PQ groups the server still accepts (not counted as compliant).
    #[serde(default)]
    pub legacy_pq_groups: Vec<String>,
    /// Group picked when the client offers PQ and classical groups with an X25519 key share (browser-like).
    pub mixed_selected: Option<String>,
    /// The server answered the mixed offer with HelloRetryRequest for a PQ group (it prefers PQ).
    #[serde(default)]
    pub mixed_retry: bool,
    /// Whether a classical-only offer (X25519, P-256, P-384) is accepted.
    pub classical_accepted: Option<bool>,
    /// Negotiated ALPN-less TLS details / probe notes.
    #[serde(default)]
    pub notes: Vec<String>,
}

impl TargetResult {
    pub fn final_verdict(&self) -> Verdict {
        self.verdict_after.unwrap_or(self.verdict)
    }
    pub fn latest_facts(&self) -> Option<&Facts> {
        self.after.as_ref().or(self.before.as_ref())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub generated_at: DateTime<Utc>,
    pub policy: String,
    pub dry_run: bool,
    pub results: Vec<TargetResult>,
}
