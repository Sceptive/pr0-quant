//! Catalogue of post-quantum algorithms, version thresholds and policy building.

/// Hybrid post-quantum key exchange methods, most preferred first.
pub const PQ_KEX: &[&str] = &[
    "mlkem768x25519-sha256",      // OpenSSH >= 9.9, default since 10.0
    "mlkem1024nistp384-sha384",   // draft, some non-OpenSSH servers
    "mlkem768nistp256-sha256",    // draft, some non-OpenSSH servers
    "sntrup761x25519-sha512",     // OpenSSH >= 9.9 (alias of the @openssh.com name)
    "sntrup761x25519-sha512@openssh.com", // OpenSSH >= 8.5, default since 9.0
];

/// Classical KEX methods kept as fallback in `pq-first` policy, in order.
pub const CLASSICAL_FALLBACK: &[&str] = &[
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
];

/// Prefixes of post-quantum signature (host/user key) algorithms. Upstream OpenSSH
/// ships none of these yet; OQS-OpenSSH and future releases may.
pub const PQ_SIG_PREFIXES: &[&str] = &["ssh-mldsa", "ssh-slhdsa", "ssh-falcon", "ssh-sphincs", "ssh-dilithium"];

/// Minimum OpenSSH version with any PQ KEX (sntrup761x25519-sha512@openssh.com).
pub const MIN_PQ_VERSION: (u32, u32) = (8, 5);
/// Minimum OpenSSH version with ML-KEM.
pub const MIN_MLKEM_VERSION: (u32, u32) = (9, 9);

/// Deprecated experimental PQ KEX in OpenSSH 7.9-8.4 (`sntrup4591761x25519-sha512@tinyssh.org`).
/// Never enabled by default and removed in 8.5; not accepted as compliant.
pub fn is_legacy_pq_kex(name: &str) -> bool {
    name.starts_with("sntrup4591761")
}

pub fn is_pq_kex(name: &str) -> bool {
    PQ_KEX.contains(&name) || name.starts_with("mlkem")
}

/// Extension markers that appear in the KEX list but are not real algorithms.
pub fn is_pseudo_kex(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-")
}

pub fn is_pq_sig(name: &str) -> bool {
    PQ_SIG_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Real KEX algorithms (pseudo markers removed).
pub fn real_kex(list: &[String]) -> Vec<String> {
    list.iter().filter(|k| !is_pseudo_kex(k)).cloned().collect()
}

/// Parse `(major, minor)` from an SSH banner or `ssh -V` output, e.g.
/// `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13` or `OpenSSH_8.4p1 Debian-5+deb11u3, OpenSSL ...`.
pub fn parse_openssh_version(s: &str) -> Option<(u32, u32)> {
    let idx = s.find("OpenSSH_")?;
    let rest = &s[idx + "OpenSSH_".len()..];
    let mut it = rest.split(|c: char| !c.is_ascii_digit());
    let major = it.next()?.parse().ok()?;
    let minor = it.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    Some((major, minor))
}

#[cfg(test)]
pub fn version_supports_pq(v: (u32, u32)) -> bool {
    v >= MIN_PQ_VERSION
}

/// Best-known KEX list for an OpenSSH version when `ssh -Q kex` is unavailable.
pub fn assumed_supported_kex(v: (u32, u32)) -> Vec<String> {
    let mut out = vec![];
    if v >= MIN_MLKEM_VERSION {
        out.push("mlkem768x25519-sha256".to_string());
        out.push("sntrup761x25519-sha512".to_string());
    }
    if v >= MIN_PQ_VERSION {
        out.push("sntrup761x25519-sha512@openssh.com".to_string());
    }
    out.extend(CLASSICAL_FALLBACK.iter().map(|s| s.to_string()));
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// PQ algorithms first, classical fallback after.
    PqFirst,
    /// Only PQ algorithms.
    Strict,
}

impl Policy {
    pub fn name(&self) -> &'static str {
        match self {
            Policy::PqFirst => "pq-first",
            Policy::Strict => "strict",
        }
    }
}

/// Build the `KexAlgorithms` list for a server whose binary supports `supported`.
/// Returns `None` when the server supports no PQ KEX at all.
pub fn build_policy(supported: &[String], policy: Policy) -> Option<Vec<String>> {
    let has = |n: &str| supported.iter().any(|s| s == n);
    let mut out: Vec<String> = PQ_KEX.iter().filter(|n| has(n)).map(|s| s.to_string()).collect();
    if out.is_empty() {
        return None;
    }
    if policy == Policy::PqFirst {
        out.extend(CLASSICAL_FALLBACK.iter().filter(|n| has(n)).map(|s| s.to_string()));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn versions() {
        assert_eq!(parse_openssh_version("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"), Some((9, 6)));
        assert_eq!(parse_openssh_version("OpenSSH_8.4p1 Debian-5+deb11u3, OpenSSL 1.1.1w"), Some((8, 4)));
        assert_eq!(parse_openssh_version("SSH-2.0-OpenSSH_9.7 FreeBSD-20240318"), Some((9, 7)));
        assert_eq!(parse_openssh_version("SSH-2.0-OpenSSH_10.0"), Some((10, 0)));
        assert_eq!(parse_openssh_version("SSH-2.0-dropbear_2022.83"), None);
        assert!(version_supports_pq((8, 5)));
        assert!(!version_supports_pq((8, 4)));
        assert!(version_supports_pq((10, 0)));
    }

    #[test]
    fn policy() {
        let sup = s(&["sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group1-sha1"]);
        assert_eq!(
            build_policy(&sup, Policy::PqFirst).unwrap(),
            s(&["sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256"])
        );
        assert_eq!(build_policy(&sup, Policy::Strict).unwrap(), s(&["sntrup761x25519-sha512@openssh.com"]));
        assert!(build_policy(&s(&["curve25519-sha256"]), Policy::PqFirst).is_none());

        let sup10 = assumed_supported_kex((10, 0));
        let p = build_policy(&sup10, Policy::Strict).unwrap();
        assert_eq!(p[0], "mlkem768x25519-sha256");
        assert!(p.iter().all(|k| is_pq_kex(k)));
    }

    #[test]
    fn classification() {
        assert!(is_pq_kex("mlkem768x25519-sha256"));
        assert!(!is_pq_kex("curve25519-sha256"));
        assert!(!is_pq_kex("sntrup4591761x25519-sha512@tinyssh.org"));
        assert!(is_legacy_pq_kex("sntrup4591761x25519-sha512@tinyssh.org"));
        assert!(is_pseudo_kex("kex-strict-s-v00@openssh.com"));
        assert!(is_pq_sig("ssh-mldsa65"));
        assert!(!is_pq_sig("ssh-ed25519"));
    }
}
