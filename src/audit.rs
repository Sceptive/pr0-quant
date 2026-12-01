//! Check: gather facts about a target and decide its PQ compliance.

use crate::algorithms::{self as alg, Policy};
use crate::kexinit;
use crate::model::*;
use crate::remote::{ConnectOpts, Remote};
use anyhow::Result;
use chrono::Utc;
use std::collections::HashMap;

/// POSIX sh script printing `KEY=value` facts. Runs unprivileged.
const FACTS_SCRIPT: &str = r#"
os_field() { sed -n "s/^$1=//p" /etc/os-release /var/run/os-release 2>/dev/null | head -n1 | tr -d '"'; }
echo "UNAME=$(uname -s)"
echo "UID=$(id -u)"
echo "OS_ID=$(os_field ID)"
echo "OS_VERSION=$(os_field VERSION_ID)"
echo "OS_PRETTY=$(os_field PRETTY_NAME)"
[ "$(uname -s)" = FreeBSD ] && echo "OS_VERSION=$(freebsd-version 2>/dev/null)"
PM=""
for p in apt-get dnf yum zypper apk pacman pkg; do command -v $p >/dev/null 2>&1 && { PM=$p; break; }; done
echo "PKG=$PM"
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then echo "INIT=systemd"
elif [ "$(uname -s)" = FreeBSD ]; then echo "INIT=rc.d"
elif command -v rc-service >/dev/null 2>&1; then echo "INIT=openrc"
else echo "INIT=none"; fi
SSHD=""
if [ "$(uname -s)" = FreeBSD ] && [ -x /usr/local/sbin/sshd ] && [ "$(sysrc -n openssh_enable 2>/dev/null)" = YES ]; then SSHD=/usr/local/sbin/sshd
else for s in /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd; do [ -x $s ] && { SSHD=$s; break; }; done; fi
[ -z "$SSHD" ] && SSHD=$(command -v sshd 2>/dev/null)
echo "SSHD=$SSHD"
case "$SSHD" in /usr/local/*) CONF=/usr/local/etc/ssh/sshd_config; SSH=/usr/local/bin/ssh ;; *) CONF=/etc/ssh/sshd_config; SSH=/usr/bin/ssh ;; esac
[ -x "$SSH" ] || SSH=$(command -v ssh 2>/dev/null)
echo "CONF=$CONF"
echo "SSH=$SSH"
echo "BINVER=$($SSH -V 2>&1 | head -n1)"
echo "QKEX=$($SSH -Q kex 2>/dev/null | tr '\n' ',')"
echo "QKEY=$($SSH -Q key 2>/dev/null | tr '\n' ',')"
grep -Eiq '^[[:space:]]*Include[[:space:]]+.*sshd_config\.d' "$CONF" 2>/dev/null && echo "DROPIN=1" || echo "DROPIN=0"
"#;

pub fn parse_kv(s: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for l in s.lines() {
        if let Some((k, v)) = l.split_once('=') {
            // later values override (OS_VERSION on FreeBSD)
            if !v.trim().is_empty() || !m.contains_key(k) {
                m.insert(k.to_string(), v.trim().to_string());
            }
        }
    }
    m
}

fn csv(s: &str) -> Vec<String> {
    s.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
}

pub async fn gather_host(r: &Remote) -> Result<HostInfo> {
    let out = r.exec(FACTS_SCRIPT).await?;
    let kv = parse_kv(&out.stdout);
    let g = |k: &str| kv.get(k).cloned().unwrap_or_default();
    let conf = g("CONF");
    let mut hi = HostInfo {
        uname: g("UNAME"),
        os_id: g("OS_ID"),
        os_version: g("OS_VERSION"),
        os_pretty: g("OS_PRETTY"),
        uid: g("UID").parse().ok(),
        pkg_manager: Some(g("PKG")).filter(|s| !s.is_empty()),
        init: g("INIT"),
        sshd_path: g("SSHD"),
        ssh_path: g("SSH"),
        config_dir: conf.rsplit_once('/').map(|x| x.0.to_string()).unwrap_or_else(|| "/etc/ssh".into()),
        sshd_config: conf,
        binary_version: g("BINVER"),
        supported_kex: csv(&g("QKEX")),
        supported_keys: csv(&g("QKEY")),
        has_dropin_include: g("DROPIN") == "1",
        priv_tool: r.priv_mode.tool().to_string(),
        privileged: r.privileged(),
        backend: r.via.to_string(),
        ..Default::default()
    };
    if hi.os_id.is_empty() {
        hi.os_id = hi.uname.to_ascii_lowercase();
    }
    if r.privileged() && !hi.sshd_path.is_empty() {
        let t = r.priv_exec(&format!("{} -T -f {} 2>&1", hi.sshd_path, hi.sshd_config)).await?;
        for l in t.stdout.lines() {
            // `sshd -T` prints lowercase keywords up to 10.x and CamelCase in newer releases.
            let mut it = l.splitn(2, ' ');
            match (it.next().map(|k| k.to_ascii_lowercase()), it.next()) {
                (Some(k), Some(v)) if k == "kexalgorithms" => hi.effective_kex = csv(v),
                (Some(k), Some(v)) if k == "hostkey" => hi.effective_hostkeys.push(v.trim().to_string()),
                _ => {}
            }
        }
    }
    Ok(hi)
}

/// Probe + (optionally authenticated) fact gathering. Returns the open session for reuse.
pub async fn collect(t: &Target, opts: &ConnectOpts) -> (Result<Facts>, Option<Remote>) {
    let kex = match kexinit::probe(&t.host, t.port, opts.timeout).await {
        Ok(k) => k,
        Err(e) => return (Err(e), None),
    };
    let mut f = Facts { server_version: alg::parse_openssh_version(&kex.banner), kexinit: kex, ..Default::default() };
    match Remote::connect(t, opts).await {
        Ok(r) => {
            f.authenticated = true;
            match gather_host(&r).await {
                Ok(h) => f.host = Some(h),
                Err(e) => f.auth_error = Some(format!("fact gathering failed: {e:#}")),
            }
            (Ok(f), Some(r))
        }
        Err(e) => {
            f.auth_error = Some(format!("{e:#}"));
            (Ok(f), None)
        }
    }
}

pub fn verdict(k: &KexInit, policy: Policy) -> Verdict {
    let kex = alg::real_kex(&k.kex);
    if kex.is_empty() {
        return Verdict::Unknown;
    }
    let pq = kex.iter().any(|x| alg::is_pq_kex(x));
    let classical = kex.iter().any(|x| !alg::is_pq_kex(x));
    match (pq, policy, classical) {
        (false, _, _) => Verdict::NonCompliant,
        (true, Policy::Strict, true) => Verdict::Partial,
        (true, _, _) => Verdict::Compliant,
    }
}

/// The KEX list the server binary supports (from `ssh -Q kex`, else assumed from version).
pub fn supported_kex(f: &Facts) -> Vec<String> {
    if let Some(h) = &f.host {
        if !h.supported_kex.is_empty() {
            return h.supported_kex.clone();
        }
    }
    f.server_version.map(alg::assumed_supported_kex).unwrap_or_default()
}

pub fn assess(t: &Target, f: Facts, policy: Policy) -> TargetResult {
    let v = verdict(&f.kexinit, policy);
    let mut findings = vec![];
    let kex = alg::real_kex(&f.kexinit.kex);
    let pq: Vec<_> = kex.iter().filter(|k| alg::is_pq_kex(k)).cloned().collect();
    let ver = f.server_version.map(|(a, b)| format!("{a}.{b}")).unwrap_or_else(|| "unknown".into());

    if pq.is_empty() {
        findings.push(Finding::new(Severity::Fail, "No post-quantum key exchange offered",
            format!("Server offers only classical KEX: {}. Sessions recorded today could be decrypted by a future quantum computer (harvest-now-decrypt-later).", kex.join(", "))));
    } else {
        findings.push(Finding::new(Severity::Info, "Post-quantum hybrid KEX offered", pq.join(", ")));
        if !kex.first().map(|k| alg::is_pq_kex(k)).unwrap_or(false) {
            findings.push(Finding::new(Severity::Warn, "PQ KEX is not first in server preference",
                "The client's preference order decides the negotiated KEX; modern OpenSSH clients pick PQ, but older or third-party clients may still choose a classical method."));
        }
        if policy == Policy::Strict && kex.iter().any(|k| !alg::is_pq_kex(k)) {
            findings.push(Finding::new(Severity::Warn, "Classical KEX still allowed (strict policy)",
                kex.iter().filter(|k| !alg::is_pq_kex(k)).cloned().collect::<Vec<_>>().join(", ")));
        }
        if !pq.iter().any(|k| k.starts_with("mlkem")) {
            findings.push(Finding::new(Severity::Info, "ML-KEM (FIPS 203) not offered",
                "Only sntrup761 hybrid is offered. ML-KEM hybrid needs OpenSSH >= 9.9."));
        }
    }

    if kex.iter().any(|k| alg::is_legacy_pq_kex(k)) {
        findings.push(Finding::new(Severity::Warn, "Deprecated experimental PQ KEX offered",
            "sntrup4591761x25519-sha512@tinyssh.org (OpenSSH 7.9-8.4) is an obsolete experimental method, removed in 8.5. It is not counted as compliant."));
    }

    let hk = &f.kexinit.host_key;
    if hk.iter().any(|h| alg::is_pq_sig(h)) {
        findings.push(Finding::new(Severity::Info, "Post-quantum host key signature offered",
            hk.iter().filter(|h| alg::is_pq_sig(h)).cloned().collect::<Vec<_>>().join(", ")));
    } else {
        let avail: Vec<String> = f.host.as_ref().map(|h| pq_hostkey_types(h)).unwrap_or_default();
        if avail.is_empty() {
            findings.push(Finding::new(Severity::Info, "Host key signatures are classical",
                format!("{}. This OpenSSH build offers no post-quantum host key type (ssh -Q key). Signatures only need to resist forgery at connection time, so this is not a harvest-now-decrypt-later risk.", hk.join(", "))));
        } else {
            findings.push(Finding::new(Severity::Warn, "PQ host key type available but not configured",
                format!("Offered: {}. This OpenSSH build supports {}; remediation will reuse an existing key of that type or create one.", hk.join(", "), avail.join(", "))));
        }
    }
    if let Some(e) = &f.auth_error {
        findings.push(Finding::new(Severity::Warn, "Not authenticated, limited checks", e.clone()));
    }

    let remediability = remediability(&f, v);
    if let Remediability::Upgrade(r) = &remediability {
        findings.push(Finding::new(Severity::Warn, "OpenSSH upgrade required", r.clone()));
    }
    let _ = ver;

    TargetResult {
        target: t.clone(),
        checked_at: Utc::now(),
        verdict: v,
        remediability,
        before: Some(f),
        findings,
        actions: vec![],
        after: None,
        verdict_after: None,
        remediation_summary: None,
        error: None,
        tls: None,
    }
}

/// Post-quantum signature key types this OpenSSH build supports (plain types, no certs).
pub fn pq_hostkey_types(h: &HostInfo) -> Vec<String> {
    h.supported_keys.iter().filter(|k| alg::is_pq_sig(k) && !k.contains("-cert")).cloned().collect()
}

/// PQ host key types supported by the binary but not offered by the server.
pub fn pq_hostkey_gap(f: &Facts) -> Vec<String> {
    let Some(h) = &f.host else { return vec![] };
    pq_hostkey_types(h).into_iter().filter(|t| !f.kexinit.host_key.contains(t)).collect()
}

pub fn remediability(f: &Facts, v: Verdict) -> Remediability {
    if std::env::var_os("PR0QUANT_TEST_FORCE_UPGRADE").is_some() && f.host.as_ref().map(|h| h.privileged).unwrap_or(false) {
        return Remediability::Upgrade("upgrade forced by PR0QUANT_TEST_FORCE_UPGRADE (test hook)".into());
    }
    if v == Verdict::Compliant && pq_hostkey_gap(f).is_empty() {
        return Remediability::NotNeeded;
    }
    let Some(h) = &f.host else {
        return Remediability::Unknown("not authenticated".into());
    };
    if !h.privileged {
        return Remediability::None("no root/sudo/doas privileges".into());
    }
    if h.sshd_path.is_empty() {
        return Remediability::None("sshd binary not found".into());
    }
    let sup = supported_kex(f);
    let bin_ver = alg::parse_openssh_version(&h.binary_version).or(f.server_version);
    if sup.iter().any(|k| alg::is_pq_kex(k)) {
        Remediability::Config
    } else {
        let found = bin_ver.map(|(a, b)| format!("{a}.{b}")).unwrap_or_else(|| "unknown".into());
        Remediability::Upgrade(format!(
            "installed OpenSSH {found} has no post-quantum KEX (need >= {}.{}; ML-KEM needs >= {}.{})",
            alg::MIN_PQ_VERSION.0, alg::MIN_PQ_VERSION.1, alg::MIN_MLKEM_VERSION.0, alg::MIN_MLKEM_VERSION.1
        ))
    }
}

pub async fn check(t: &Target, opts: &ConnectOpts, policy: Policy) -> (TargetResult, Option<Remote>) {
    match collect(t, opts).await {
        (Ok(f), r) => (assess(t, f, policy), r),
        (Err(e), _) => (failed(t, format!("{e:#}")), None),
    }
}

pub fn failed(t: &Target, err: String) -> TargetResult {
    TargetResult {
        target: t.clone(),
        checked_at: Utc::now(),
        verdict: Verdict::Unknown,
        remediability: Remediability::Unknown("unreachable".into()),
        before: None,
        findings: vec![Finding::new(Severity::Fail, "Check failed", err.clone())],
        actions: vec![],
        after: None,
        verdict_after: None,
        remediation_summary: None,
        error: Some(err),
        tls: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(list: &[&str]) -> KexInit {
        KexInit { kex: list.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn verdicts() {
        assert_eq!(verdict(&k(&["curve25519-sha256", "ext-info-s"]), Policy::PqFirst), Verdict::NonCompliant);
        assert_eq!(verdict(&k(&["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]), Policy::PqFirst), Verdict::Compliant);
        assert_eq!(verdict(&k(&["mlkem768x25519-sha256", "curve25519-sha256"]), Policy::Strict), Verdict::Partial);
        assert_eq!(verdict(&k(&["mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com"]), Policy::Strict), Verdict::Compliant);
        assert_eq!(verdict(&k(&[]), Policy::PqFirst), Verdict::Unknown);
    }

    #[test]
    fn remediability_paths() {
        let mut f = Facts { kexinit: k(&["curve25519-sha256"]), server_version: Some((8, 4)), ..Default::default() };
        assert!(matches!(remediability(&f, Verdict::NonCompliant), Remediability::Unknown(_)));
        f.host = Some(HostInfo { privileged: true, sshd_path: "/usr/sbin/sshd".into(), binary_version: "OpenSSH_8.4p1".into(), ..Default::default() });
        assert!(matches!(remediability(&f, Verdict::NonCompliant), Remediability::Upgrade(_)));
        f.server_version = Some((9, 2));
        f.host.as_mut().unwrap().binary_version = "OpenSSH_9.2p1".into();
        assert_eq!(remediability(&f, Verdict::NonCompliant), Remediability::Config);
        f.host.as_mut().unwrap().privileged = false;
        assert!(matches!(remediability(&f, Verdict::NonCompliant), Remediability::None(_)));
    }

    #[test]
    fn kv() {
        let m = parse_kv("A=1\nOS_VERSION=\nOS_VERSION=14.1-RELEASE\nB=x=y\n");
        assert_eq!(m["OS_VERSION"], "14.1-RELEASE");
        assert_eq!(m["B"], "x=y");
    }
}
