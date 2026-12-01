//! HTTPS / TLS post-quantum check with raw ClientHello probes (no TLS library involved).
//!
//! * One probe per hybrid PQ group, offered alone with an **empty key_share**. A TLS 1.3 server that
//!   supports the group must answer with a HelloRetryRequest naming it; one that does not sends an alert
//!   or closes. No ML-KEM key material is needed.
//! * A browser-like probe (X25519MLKEM768, X25519, P-256, P-384, with an X25519 key share, TLS 1.2 + 1.3)
//!   finds the protocol version and whether the server prefers PQ.
//! * A classical-only probe tells whether clients without PQ are still accepted (for `--strict`).

use crate::algorithms::Policy;
use crate::model::{Finding, Remediability, Severity, Target, TargetResult, TlsFacts, Verdict};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const X25519MLKEM768: u16 = 0x11ec;
pub const SECP256R1MLKEM768: u16 = 0x11eb;
pub const SECP384R1MLKEM1024: u16 = 0x11ed;
pub const X25519KYBER768DRAFT00: u16 = 0x6399;
const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;

/// Standardised hybrid groups (draft-ietf-tls-ecdhe-mlkem), most common first.
pub const PQ_GROUPS: [u16; 3] = [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024];
/// Pre-standard Kyber group, obsolete: reported but not compliant.
pub const LEGACY_PQ_GROUPS: [u16; 1] = [X25519KYBER768DRAFT00];

pub fn group_name(g: u16) -> String {
    match g {
        X25519MLKEM768 => "X25519MLKEM768".into(),
        SECP256R1MLKEM768 => "SecP256r1MLKEM768".into(),
        SECP384R1MLKEM1024 => "SecP384r1MLKEM1024".into(),
        X25519KYBER768DRAFT00 => "X25519Kyber768Draft00".into(),
        X25519 => "x25519".into(),
        SECP256R1 => "secp256r1".into(),
        SECP384R1 => "secp384r1".into(),
        0x0019 => "secp521r1".into(),
        0x001e => "x448".into(),
        0x0100..=0x0104 => format!("ffdhe{}", [2048, 3072, 4096, 6144, 8192][(g - 0x0100) as usize]),
        _ => format!("0x{g:04x}"),
    }
}

pub fn is_pq_group_name(n: &str) -> bool {
    n.contains("MLKEM")
}

fn version_name(v: u16) -> String {
    match v {
        0x0304 => "TLS 1.3".into(),
        0x0303 => "TLS 1.2".into(),
        0x0302 => "TLS 1.1".into(),
        0x0301 => "TLS 1.0".into(),
        _ => format!("0x{v:04x}"),
    }
}

/// SHA-256("HelloRetryRequest"), the ServerHello.random of a HelloRetryRequest (RFC 8446 4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a,
    0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Non-cryptographic random bytes (ClientHello random, session id, X25519 share).
fn random_bytes(n: usize) -> Vec<u8> {
    use std::hash::{BuildHasher, Hasher};
    let mut out = Vec::with_capacity(n + 8);
    let rs = std::collections::hash_map::RandomState::new();
    let mut i = 0u64;
    while out.len() < n {
        let mut h = rs.build_hasher();
        h.write_u64(i);
        h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
        out.extend_from_slice(&h.finish().to_le_bytes());
        i += 1;
    }
    out.truncate(n);
    out
}

#[derive(Clone, Debug)]
pub struct Hello {
    pub groups: Vec<u16>,
    /// Key share to send (group, key bytes). None: empty key_share list.
    pub share: Option<(u16, Vec<u8>)>,
    /// Also offer TLS 1.2 (versions + cipher suites).
    pub tls12: bool,
    pub sni: Option<String>,
}

fn u16be(v: &mut Vec<u8>, x: usize) {
    v.extend_from_slice(&(x as u16).to_be_bytes());
}

fn ext(out: &mut Vec<u8>, typ: u16, body: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    u16be(out, body.len());
    out.extend_from_slice(body);
}

/// A complete TLS record carrying a ClientHello.
pub fn client_hello(h: &Hello) -> Vec<u8> {
    let mut b = vec![0x03, 0x03];
    b.extend(random_bytes(32));
    b.push(32);
    b.extend(random_bytes(32));
    let mut suites: Vec<u16> = vec![0x1301, 0x1302, 0x1303];
    if h.tls12 {
        suites.extend([0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d]);
    }
    suites.push(0x00ff);
    u16be(&mut b, suites.len() * 2);
    for s in suites {
        b.extend_from_slice(&s.to_be_bytes());
    }
    b.extend_from_slice(&[1, 0]); // compression: null

    let mut e = vec![];
    if let Some(name) = &h.sni {
        let n = name.as_bytes();
        let mut sn = vec![];
        u16be(&mut sn, n.len() + 3);
        sn.push(0);
        u16be(&mut sn, n.len());
        sn.extend_from_slice(n);
        ext(&mut e, 0x0000, &sn);
    }
    let mut g = vec![];
    u16be(&mut g, h.groups.len() * 2);
    for x in &h.groups {
        g.extend_from_slice(&x.to_be_bytes());
    }
    ext(&mut e, 0x000a, &g);
    if h.tls12 {
        ext(&mut e, 0x000b, &[1, 0]); // ec_point_formats: uncompressed
        ext(&mut e, 0x0017, &[]); // extended_master_secret
        ext(&mut e, 0xff01, &[0]); // renegotiation_info
    }
    let sigs: [u16; 10] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0808];
    let mut s = vec![];
    u16be(&mut s, sigs.len() * 2);
    for x in sigs {
        s.extend_from_slice(&x.to_be_bytes());
    }
    ext(&mut e, 0x000d, &s);
    let mut alpn = vec![];
    let protos: [&[u8]; 2] = [b"h2", b"http/1.1"];
    let total: usize = protos.iter().map(|p| p.len() + 1).sum();
    u16be(&mut alpn, total);
    for p in protos {
        alpn.push(p.len() as u8);
        alpn.extend_from_slice(p);
    }
    ext(&mut e, 0x0010, &alpn);
    let versions: &[u8] = if h.tls12 { &[4, 0x03, 0x04, 0x03, 0x03] } else { &[2, 0x03, 0x04] };
    ext(&mut e, 0x002b, versions);
    ext(&mut e, 0x002d, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke
    let mut ks = vec![];
    if let Some((grp, key)) = &h.share {
        u16be(&mut ks, key.len() + 4);
        ks.extend_from_slice(&grp.to_be_bytes());
        u16be(&mut ks, key.len());
        ks.extend_from_slice(key);
    } else {
        u16be(&mut ks, 0);
    }
    ext(&mut e, 0x0033, &ks);
    u16be(&mut b, e.len());
    b.extend(e);

    let mut hs = vec![1u8];
    hs.extend_from_slice(&(b.len() as u32).to_be_bytes()[1..]);
    hs.extend(b);
    let mut rec = vec![0x16, 0x03, 0x01];
    u16be(&mut rec, hs.len());
    rec.extend(hs);
    rec
}

#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    /// ServerHello or HelloRetryRequest.
    Hello { version: u16, retry: bool, group: Option<u16>, cipher: u16 },
    /// TLS alert (description code).
    Alert(u8),
    /// Connection closed without a TLS answer (typical "no common group" behaviour of some stacks).
    Closed,
    /// The service does not speak TLS.
    NotTls(String),
}

/// Parse the server's first flight (only the first handshake message matters).
pub fn parse_reply(data: &[u8]) -> Option<Reply> {
    let mut hs = vec![];
    let mut p = 0;
    while p + 5 <= data.len() {
        let typ = data[p];
        let len = u16::from_be_bytes([data[p + 3], data[p + 4]]) as usize;
        if !(0x14..=0x17).contains(&typ) || data[p + 1] != 3 {
            let text: String = String::from_utf8_lossy(&data[..data.len().min(40)]).chars().filter(|c| !c.is_control()).collect();
            return Some(Reply::NotTls(text));
        }
        if p + 5 + len > data.len() {
            return None; // need more data
        }
        let body = &data[p + 5..p + 5 + len];
        match typ {
            0x15 if body.len() >= 2 => return Some(Reply::Alert(body[1])),
            0x16 => {
                hs.extend_from_slice(body);
                if hs.len() >= 4 {
                    let hl = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
                    if hs.len() >= 4 + hl {
                        return Some(parse_server_hello(&hs[..4 + hl]).unwrap_or_else(|| Reply::NotTls("unexpected handshake message".into())));
                    }
                }
            }
            _ => {}
        }
        p += 5 + len;
    }
    if data.len() >= 5 && !(0x14..=0x17).contains(&data[0]) {
        let text: String = String::from_utf8_lossy(&data[..data.len().min(40)]).chars().filter(|c| !c.is_control()).collect();
        return Some(Reply::NotTls(text));
    }
    None
}

fn parse_server_hello(m: &[u8]) -> Option<Reply> {
    if m.first() != Some(&2) {
        return None;
    }
    let b = &m[4..];
    let mut p = 0;
    let take = |p: &mut usize, n: usize| -> Option<&[u8]> {
        let s = b.get(*p..*p + n)?;
        *p += n;
        Some(s)
    };
    let legacy = u16::from_be_bytes(take(&mut p, 2)?.try_into().ok()?);
    let random = take(&mut p, 32)?;
    let retry = random == HRR_RANDOM;
    let sid = take(&mut p, 1)?[0] as usize;
    take(&mut p, sid)?;
    let cipher = u16::from_be_bytes(take(&mut p, 2)?.try_into().ok()?);
    take(&mut p, 1)?;
    let mut version = legacy;
    let mut group = None;
    if let Some(el) = take(&mut p, 2) {
        let el = u16::from_be_bytes(el.try_into().ok()?) as usize;
        let exts = take(&mut p, el)?;
        let mut q = 0;
        while q + 4 <= exts.len() {
            let typ = u16::from_be_bytes([exts[q], exts[q + 1]]);
            let len = u16::from_be_bytes([exts[q + 2], exts[q + 3]]) as usize;
            let body = exts.get(q + 4..q + 4 + len)?;
            match typ {
                0x002b if len >= 2 => version = u16::from_be_bytes([body[0], body[1]]),
                0x0033 if len >= 2 => group = Some(u16::from_be_bytes([body[0], body[1]])),
                _ => {}
            }
            q += 4 + len;
        }
    }
    Some(Reply::Hello { version, retry, group, cipher })
}

/// Send one ClientHello and classify the answer. Errors only for connection problems.
pub async fn probe(host: &str, port: u16, hello: &Hello, timeout: Duration) -> Result<Reply> {
    let mut s = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .with_context(|| format!("connect {host}:{port}: timed out"))?
        .with_context(|| format!("connect {host}:{port}"))?;
    s.write_all(&client_hello(hello)).await?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let res = tokio::time::timeout(timeout, async {
        loop {
            let n = match s.read(&mut chunk).await {
                Ok(n) => n,
                Err(e) if buf.is_empty() && matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted) => {
                    return Ok(Reply::Closed)
                }
                Err(e) => return Err(anyhow::Error::from(e)),
            };
            if n == 0 {
                return Ok(match parse_reply(&buf) {
                    Some(r) => r,
                    None if buf.is_empty() => Reply::Closed,
                    None => Reply::NotTls("truncated answer".into()),
                });
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(r) = parse_reply(&buf) {
                return Ok(r);
            }
            if buf.len() > 256 * 1024 {
                bail!("oversized answer");
            }
        }
    })
    .await;
    match res {
        Ok(r) => r,
        Err(_) if buf.is_empty() => Ok(Reply::Closed),
        Err(_) => bail!("timed out reading the TLS answer"),
    }
}

/// Browser-like offer: PQ + classical groups, X25519 key share, TLS 1.2 and 1.3.
pub fn browser_hello(sni: Option<String>) -> Hello {
    Hello { groups: vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1], share: Some((X25519, random_bytes(32))), tls12: true, sni }
}

/// Is this a TLS service? (used by the scanner before the full check)
pub async fn is_tls(host: &str, port: u16, sni: Option<String>, timeout: Duration) -> bool {
    matches!(probe(host, port, &browser_hello(sni), timeout).await, Ok(Reply::Hello { .. }) | Ok(Reply::Alert(_)))
}

/// Gather TLS facts for a target. Err only if the service cannot be reached or is not TLS.
pub async fn gather(t: &Target, timeout: Duration) -> Result<TlsFacts> {
    let sni = t.server_name();
    let mut f = TlsFacts::default();
    match probe(&t.host, t.port, &browser_hello(sni.clone()), timeout).await? {
        Reply::Hello { version, retry, group, .. } => {
            f.version = Some(version_name(version));
            f.mixed_selected = group.map(group_name);
            f.mixed_retry = retry;
        }
        Reply::Alert(a) => f.notes.push(format!("browser-like offer refused with TLS alert {a}")),
        Reply::Closed => f.notes.push("browser-like offer: connection closed without an answer".into()),
        Reply::NotTls(s) => bail!("not a TLS service (answered {s:?})"),
    }
    let tls13_possible = f.version.as_deref().map(|v| v == "TLS 1.3").unwrap_or(true);
    if tls13_possible {
        for g in PQ_GROUPS.iter().chain(LEGACY_PQ_GROUPS.iter()) {
            let h = Hello { groups: vec![*g], share: None, tls12: false, sni: sni.clone() };
            if let Reply::Hello { group: Some(sel), version: 0x0304, .. } = probe(&t.host, t.port, &h, timeout).await? {
                if sel == *g {
                    if LEGACY_PQ_GROUPS.contains(g) {
                        f.legacy_pq_groups.push(group_name(*g));
                    } else {
                        f.pq_groups.push(group_name(*g));
                    }
                }
            }
        }
    }
    let h = Hello { groups: vec![X25519, SECP256R1, SECP384R1], share: Some((X25519, random_bytes(32))), tls12: true, sni };
    f.classical_accepted = Some(matches!(probe(&t.host, t.port, &h, timeout).await?, Reply::Hello { .. }));
    Ok(f)
}

/// Verdict, findings and advice from TLS facts.
pub fn assess(t: &Target, f: TlsFacts, policy: Policy) -> TargetResult {
    let mut findings = vec![];
    let pq = !f.pq_groups.is_empty();
    let verdict = if !pq {
        Verdict::NonCompliant
    } else if policy == Policy::Strict && f.classical_accepted == Some(true) {
        Verdict::Partial
    } else {
        Verdict::Compliant
    };
    if f.version.as_deref() != Some("TLS 1.3") && f.version.is_some() {
        findings.push(Finding::new(
            Severity::Fail,
            format!("No TLS 1.3 (server negotiated {})", f.version.clone().unwrap_or_default()),
            "Hybrid post-quantum key exchange needs TLS 1.3.",
        ));
    }
    if pq {
        findings.push(Finding::new(Severity::Info, "Post-quantum key exchange supported", format!("Hybrid groups accepted: {}", f.pq_groups.join(", "))));
    } else {
        findings.push(Finding::new(
            Severity::Fail,
            "No post-quantum key exchange",
            "None of X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 is accepted. Recorded sessions could be decrypted by a future quantum computer.",
        ));
    }
    if !f.legacy_pq_groups.is_empty() {
        findings.push(Finding::new(
            Severity::Warn,
            "Obsolete pre-standard Kyber group accepted",
            format!("{} is a draft codepoint that clients have dropped; it does not count as compliant.", f.legacy_pq_groups.join(", ")),
        ));
    }
    match (&f.mixed_selected, f.mixed_retry) {
        (Some(g), true) if is_pq_group_name(g) => findings.push(Finding::new(
            Severity::Info,
            "Server prefers post-quantum",
            format!("Offered X25519MLKEM768 and X25519 with only an X25519 key share, the server asked for {g} (HelloRetryRequest)."),
        )),
        (Some(g), false) if is_pq_group_name(g) => {}
        (Some(g), _) if pq => findings.push(Finding::new(
            Severity::Info,
            "Classical group used when the client's key share is classical",
            format!("With an X25519 key share the server chose {g}. Clients that send an X25519MLKEM768 key share (current browsers, OpenSSL 3.5+) get PQ."),
        )),
        _ => {}
    }
    match f.classical_accepted {
        Some(true) if policy == Policy::Strict => findings.push(Finding::new(
            Severity::Warn,
            "Classical key exchange still accepted (strict)",
            "Clients without PQ support can still connect with X25519 / P-256 / P-384.",
        )),
        Some(false) if pq => findings.push(Finding::new(Severity::Info, "PQ-only", "A classical-only offer is refused.")),
        _ => {}
    }
    findings.push(Finding::new(
        Severity::Info,
        "Certificate signature not assessed",
        "The certificate is sent encrypted in TLS 1.3 and public CAs do not issue post-quantum certificates yet; key exchange is what protects recorded traffic.",
    ));
    for n in &f.notes {
        findings.push(Finding::new(Severity::Info, "Probe note", n.clone()));
    }
    let remediability = match verdict {
        Verdict::Compliant => Remediability::NotNeeded,
        _ if pq => Remediability::None("check only: remove classical groups from the server's TLS group list".into()),
        _ => Remediability::None(
            "check only: use OpenSSL 3.5+ / BoringSSL / AWS-LC and enable X25519MLKEM768 (nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1)".into(),
        ),
    };
    TargetResult {
        target: t.clone(),
        checked_at: Utc::now(),
        verdict,
        remediability,
        before: None,
        findings,
        actions: vec![],
        after: None,
        verdict_after: None,
        remediation_summary: None,
        error: None,
        tls: Some(f),
    }
}

pub async fn check(t: &Target, timeout: Duration, policy: Policy) -> TargetResult {
    match gather(t, timeout).await {
        Ok(f) => assess(t, f, policy),
        Err(e) => crate::audit::failed(t, format!("{e:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn client_hello_is_well_formed() {
        let h = Hello { groups: vec![X25519MLKEM768], share: None, tls12: false, sni: Some("example.com".into()) };
        let r = client_hello(&h);
        assert_eq!(&r[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(u16::from_be_bytes([r[3], r[4]]) as usize, r.len() - 5);
        assert_eq!(r[5], 1);
        let hl = u32::from_be_bytes([0, r[6], r[7], r[8]]) as usize;
        assert_eq!(hl, r.len() - 9);
        assert!(r.windows(11).any(|w| w == b"example.com"));
        assert!(r.windows(2).any(|w| w == [0x11, 0xec]));
    }

    fn server_hello(random: [u8; 32], exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend(random);
        b.push(0);
        b.extend([0x13, 0x01, 0]);
        let mut e = vec![];
        for (t, body) in exts {
            ext(&mut e, *t, body);
        }
        u16be(&mut b, e.len());
        b.extend(e);
        let mut hs = vec![2u8];
        hs.extend_from_slice(&(b.len() as u32).to_be_bytes()[1..]);
        hs.extend(b);
        let mut rec = vec![0x16, 3, 3];
        u16be(&mut rec, hs.len());
        rec.extend(hs);
        rec
    }

    #[test]
    fn parses_hrr_server_hello_alert_and_garbage() {
        let hrr = server_hello(HRR_RANDOM, &[(0x002b, vec![3, 4]), (0x0033, vec![0x11, 0xec])]);
        assert_eq!(parse_reply(&hrr), Some(Reply::Hello { version: 0x0304, retry: true, group: Some(X25519MLKEM768), cipher: 0x1301 }));
        let mut ks = vec![0x00, 0x1d, 0, 32];
        ks.extend([7u8; 32]);
        let sh = server_hello([1; 32], &[(0x002b, vec![3, 4]), (0x0033, ks)]);
        assert_eq!(parse_reply(&sh), Some(Reply::Hello { version: 0x0304, retry: false, group: Some(X25519), cipher: 0x1301 }));
        let tls12 = server_hello([1; 32], &[]);
        assert!(matches!(parse_reply(&tls12), Some(Reply::Hello { version: 0x0303, group: None, .. })));
        assert_eq!(parse_reply(&[0x15, 3, 3, 0, 2, 2, 40]), Some(Reply::Alert(40)));
        assert!(matches!(parse_reply(b"HTTP/1.1 400 Bad Request\r\n"), Some(Reply::NotTls(_))));
        assert_eq!(parse_reply(&hrr[..10]), None);
    }

    #[tokio::test]
    async fn probe_against_fake_server() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let hrr = server_hello(HRR_RANDOM, &[(0x002b, vec![3, 4]), (0x0033, vec![0x11, 0xec])]);
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 2048];
            let _ = s.read(&mut b).await;
            s.write_all(&hrr).await.unwrap();
        });
        let h = Hello { groups: vec![X25519MLKEM768], share: None, tls12: false, sni: None };
        let r = probe("127.0.0.1", port, &h, Duration::from_secs(2)).await.unwrap();
        assert!(matches!(r, Reply::Hello { retry: true, group: Some(X25519MLKEM768), .. }));
    }

    #[test]
    fn verdicts() {
        let t = Target { alias: "w".into(), host: "w".into(), port: 443, kind: crate::model::Proto::Https, ..Default::default() };
        let pq = TlsFacts { version: Some("TLS 1.3".into()), pq_groups: vec!["X25519MLKEM768".into()], classical_accepted: Some(true), ..Default::default() };
        assert_eq!(assess(&t, pq.clone(), Policy::PqFirst).verdict, Verdict::Compliant);
        assert_eq!(assess(&t, pq.clone(), Policy::Strict).verdict, Verdict::Partial);
        let only = TlsFacts { classical_accepted: Some(false), ..pq };
        assert_eq!(assess(&t, only, Policy::Strict).verdict, Verdict::Compliant);
        let legacy = TlsFacts { version: Some("TLS 1.3".into()), legacy_pq_groups: vec!["X25519Kyber768Draft00".into()], ..Default::default() };
        assert_eq!(assess(&t, legacy, Policy::PqFirst).verdict, Verdict::NonCompliant);
    }
}
