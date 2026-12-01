//! Reports: JSON, self-contained HTML, plain console table.

use crate::algorithms as alg;
use crate::model::*;
use anyhow::{Context, Result};
use askama::Template;
use std::path::{Path, PathBuf};

pub fn build(results: Vec<TargetResult>, policy: &str, dry_run: bool) -> Report {
    Report {
        tool: "pr0quant".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        generated_at: chrono::Utc::now(),
        policy: policy.into(),
        dry_run,
        results,
    }
}

/// Write JSON + HTML into `dir`; returns their paths.
pub fn write(report: &Report, dir: &Path) -> Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let stamp = report.generated_at.format("%Y%m%dT%H%M%SZ");
    let json = dir.join(format!("pr0quant-report-{stamp}.json"));
    let html = dir.join(format!("pr0quant-report-{stamp}.html"));
    std::fs::write(&json, serde_json::to_string_pretty(report)?)?;
    std::fs::write(&html, render_html(report)?)?;
    Ok((json, html))
}

pub fn exit_code(report: &Report) -> i32 {
    if report.results.iter().any(|r| r.error.is_some() || r.final_verdict() == Verdict::Unknown) {
        2
    } else if report.results.iter().all(|r| r.final_verdict() == Verdict::Compliant) {
        0
    } else {
        1
    }
}

pub fn version_str(r: &TargetResult) -> String {
    if let Some(t) = &r.tls {
        return t.version.clone().unwrap_or_else(|| "TLS ?".into());
    }
    r.latest_facts()
        .and_then(|f| f.server_version)
        .map(|(a, b)| format!("OpenSSH_{a}.{b}"))
        .or_else(|| r.latest_facts().map(|f| f.kexinit.banner.trim_start_matches("SSH-2.0-").to_string()))
        .unwrap_or_else(|| "-".into())
}

/// PQ key exchange methods the target offers (SSH KEX or TLS groups).
pub fn pq_offered(r: &TargetResult) -> Vec<String> {
    if let Some(t) = &r.tls {
        return t.pq_groups.clone();
    }
    pq_kex(r.latest_facts())
}

fn pq_kex(f: Option<&Facts>) -> Vec<String> {
    f.map(|f| alg::real_kex(&f.kexinit.kex).into_iter().filter(|k| alg::is_pq_kex(k)).collect()).unwrap_or_default()
}

fn verdict_cell(r: &TargetResult) -> String {
    match r.verdict_after {
        Some(a) if a != r.verdict => format!("{} -> {}", r.verdict.label(), a.label()),
        _ => r.verdict.label().to_string(),
    }
}

/// Plain aligned table for headless output.
pub fn console_table(results: &[TargetResult]) -> String {
    let mut rows = vec![vec![
        "TARGET".to_string(), "TYPE".into(), "ADDRESS".into(), "SERVER".into(), "VERDICT".into(), "PQ KEX".into(), "REMEDIATION".into(),
    ]];
    for r in results {
        let pq = pq_offered(r);
        rows.push(vec![
            r.target.alias.clone(),
            r.target.kind.name().into(),
            r.target.addr(),
            version_str(r),
            verdict_cell(r),
            if pq.is_empty() { "none".into() } else { pq.join(",") },
            r.remediation_summary.clone().unwrap_or_else(|| r.remediability.label()),
        ]);
    }
    let w: Vec<usize> = (0..rows[0].len()).map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0)).collect();
    let mut s = String::new();
    for (n, row) in rows.iter().enumerate() {
        let line: Vec<String> = row.iter().enumerate().map(|(i, c)| {
            if i + 1 == row.len() { c.clone() } else { format!("{c:<width$}", width = w[i]) }
        }).collect();
        s.push_str(line.join("  ").trim_end());
        s.push('\n');
        if n == 0 {
            s.push_str(&w.iter().map(|x| "-".repeat(*x)).collect::<Vec<_>>().join("  "));
            s.push('\n');
        }
    }
    s
}

struct Row {
    alias: String,
    kind: String,
    kex_label: String,
    keys_label: String,
    addr: String,
    source: String,
    version: String,
    os: String,
    verdict: String,
    verdict_class: String,
    pq: String,
    kex_before: String,
    kex_after: String,
    hostkeys: String,
    remediation: String,
    findings: Vec<(String, String, String)>,
    actions: Vec<(String, String, String, String)>,
    error: String,
}

#[derive(Template)]
#[template(path = "report.html")]
struct HtmlReport {
    generated: String,
    version: String,
    policy: String,
    dry_run: bool,
    total: usize,
    compliant: usize,
    partial: usize,
    noncompliant: usize,
    unknown: usize,
    rows: Vec<Row>,
}

fn class(v: Verdict) -> &'static str {
    match v {
        Verdict::Compliant => "ok",
        Verdict::Partial => "warn",
        Verdict::NonCompliant => "fail",
        Verdict::Unknown => "unknown",
    }
}

/// One-line summary of the TLS probes.
pub fn tls_groups_text(t: &crate::model::TlsFacts) -> String {
    let mut parts = vec![if t.pq_groups.is_empty() { "PQ groups: none".to_string() } else { format!("PQ groups: {}", t.pq_groups.join(", ")) }];
    if !t.legacy_pq_groups.is_empty() {
        parts.push(format!("obsolete: {}", t.legacy_pq_groups.join(", ")));
    }
    if let Some(g) = &t.mixed_selected {
        parts.push(format!("browser-like offer → {g}{}", if t.mixed_retry { " (HelloRetryRequest)" } else { "" }));
    }
    parts.join(" · ")
}

pub fn render_html(rep: &Report) -> Result<String> {
    let count = |v: Verdict| rep.results.iter().filter(|r| r.final_verdict() == v).count();
    let rows = rep
        .results
        .iter()
        .map(|r| {
            let before = r.before.as_ref();
            let os = r.latest_facts().and_then(|f| f.host.as_ref()).map(|h| {
                if h.os_pretty.is_empty() { format!("{} {}", h.uname, h.os_version) } else { h.os_pretty.clone() }
            });
            Row {
                alias: r.target.alias.clone(),
                addr: if r.target.is_https() { format!("https://{}", r.target.addr()) } else { format!("{}@{}", r.target.user_or_default(), r.target.addr()) },
                kind: r.target.kind.name().into(),
                source: r.target.source.clone(),
                version: version_str(r),
                os: os.unwrap_or_else(|| "-".into()),
                verdict: verdict_cell(r).replace(" -> ", " → "),
                verdict_class: class(r.final_verdict()).into(),
                pq: { let p = pq_offered(r); if p.is_empty() { "none".into() } else { p.join(", ") } },
                kex_label: if r.tls.is_some() { "TLS groups".into() } else { "KEX before".into() },
                keys_label: if r.tls.is_some() { "Classical offer".into() } else { "Host keys".into() },
                kex_before: match &r.tls {
                    Some(t) => tls_groups_text(t),
                    None => before.map(|f| alg::real_kex(&f.kexinit.kex).join(", ")).unwrap_or_default(),
                },
                kex_after: r.after.as_ref().map(|f| alg::real_kex(&f.kexinit.kex).join(", ")).unwrap_or_default(),
                hostkeys: match &r.tls {
                    Some(t) => match t.classical_accepted {
                        Some(true) => "accepted (X25519 / P-256 / P-384)".into(),
                        Some(false) => "refused (PQ-only)".into(),
                        None => "-".into(),
                    },
                    None => r.latest_facts().map(|f| f.kexinit.host_key.join(", ")).unwrap_or_default(),
                },
                // Zero-width space after commas so long algorithm lists wrap between names, not inside them.
                remediation: r.remediation_summary.clone().unwrap_or_else(|| r.remediability.label()).replace(',', ",\u{200b}"),
                findings: r.findings.iter().map(|f| (format!("{:?}", f.severity).to_lowercase(), f.title.clone(), f.detail.clone())).collect(),
                actions: r.actions.iter().map(|a| (
                    a.step.clone(),
                    if a.dry_run { "planned".into() } else if a.ok { "ok".into() } else { format!("exit {:?}", a.exit_code) },
                    a.command.clone(),
                    format!("{}{}", a.stdout, a.stderr),
                )).collect(),
                error: r.error.clone().unwrap_or_default(),
            }
        })
        .collect();
    let t = HtmlReport {
        generated: rep.generated_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        version: rep.version.clone(),
        policy: rep.policy.clone(),
        dry_run: rep.dry_run,
        total: rep.results.len(),
        compliant: count(Verdict::Compliant),
        partial: count(Verdict::Partial),
        noncompliant: count(Verdict::NonCompliant),
        unknown: count(Verdict::Unknown),
        rows,
    };
    Ok(t.render()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Report {
        let t = Target { alias: "web<1>".into(), host: "10.0.0.1".into(), port: 22, user: None, identity_files: vec![], proxy: None, source: "cli".into(), creds: Default::default(), kind: Default::default(), sni: None };
        let f = Facts {
            kexinit: KexInit { banner: "SSH-2.0-OpenSSH_9.6p1".into(), kex: vec!["sntrup761x25519-sha512@openssh.com".into(), "curve25519-sha256".into()], host_key: vec!["ssh-ed25519".into()], ..Default::default() },
            server_version: Some((9, 6)),
            ..Default::default()
        };
        let r = crate::audit::assess(&t, f, crate::algorithms::Policy::PqFirst);
        build(vec![r], "pq-first", false)
    }

    #[test]
    fn html_escapes_and_renders() {
        let h = render_html(&sample()).unwrap();
        assert!(h.contains("web&#60;1&#62;") || h.contains("web&lt;1&gt;"));
        assert!(h.contains("COMPLIANT"));
        assert!(!h.contains("<script src"));
    }

    #[test]
    fn json_and_exit_code() {
        let r = sample();
        let j = serde_json::to_string(&r).unwrap();
        assert!(j.contains("\"verdict\":\"COMPLIANT\""));
        assert_eq!(exit_code(&r), 0);
        assert!(console_table(&r.results).contains("OpenSSH_9.6"));
    }
}
