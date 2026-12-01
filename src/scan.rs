//! Network scan for HTTPS (TLS) services and their post-quantum support.
//!
//! Ranges: `10.0.0.0/24`, `10.0.0.5-10.0.0.40`, `10.0.0.5-40`, single addresses, IPv6 (`/112` or smaller
//! ranges) and host names. Every open port that answers a TLS ClientHello becomes an HTTPS target.

use crate::algorithms::Policy;
use crate::model::{Proto, Target, TargetResult};
use crate::tls;
use anyhow::{bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};

pub const DEFAULT_PORTS: [u16; 2] = [443, 8443];

/// Expand range specs (comma or whitespace separated) into hosts, keeping order and dropping duplicates.
pub fn parse_ranges(specs: &[String], max_hosts: usize) -> Result<Vec<String>> {
    let mut out: Vec<String> = vec![];
    let mut seen = std::collections::HashSet::new();
    for spec in specs.iter().flat_map(|s| s.split([',', ' ', '\n', '\t'])).map(str::trim).filter(|s| !s.is_empty()) {
        for h in expand(spec, max_hosts)? {
            if seen.insert(h.clone()) {
                out.push(h);
                if out.len() > max_hosts {
                    bail!("ranges expand to more than {max_hosts} hosts; narrow them or raise --max-hosts");
                }
            }
        }
    }
    Ok(out)
}

fn expand(spec: &str, max: usize) -> Result<Vec<String>> {
    if let Some((net, bits)) = spec.split_once('/') {
        let bits: u32 = bits.parse().with_context(|| format!("bad prefix length in {spec}"))?;
        return match net.parse::<IpAddr>().with_context(|| format!("bad network address in {spec}"))? {
            IpAddr::V4(a) => {
                if bits > 32 {
                    bail!("bad prefix length in {spec}");
                }
                let size = 1u64 << (32 - bits);
                if size as usize > max + 2 {
                    bail!("{spec} has {size} addresses (limit {max}; see --max-hosts)");
                }
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                let base = u32::from(a) & mask;
                // skip network and broadcast addresses for /0../30
                let (lo, hi) = if bits <= 30 { (base as u64 + 1, base as u64 + size - 2) } else { (base as u64, base as u64 + size - 1) };
                Ok((lo..=hi).map(|n| Ipv4Addr::from(n as u32).to_string()).collect())
            }
            IpAddr::V6(a) => {
                if bits > 128 || 128 - bits > 20 {
                    bail!("{spec}: IPv6 ranges must be /108 or smaller");
                }
                let size = 1u128 << (128 - bits);
                if size as usize > max {
                    bail!("{spec} has {size} addresses (limit {max}; see --max-hosts)");
                }
                let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
                let base = u128::from(a) & mask;
                Ok((0..size).map(|i| Ipv6Addr::from(base + i).to_string()).collect())
            }
        };
    }
    if let Some((a, b)) = spec.split_once('-') {
        if let Ok(start) = a.parse::<Ipv4Addr>() {
            let end = match b.parse::<Ipv4Addr>() {
                Ok(e) => e,
                Err(_) => {
                    let last: u8 = b.parse().with_context(|| format!("bad range end in {spec}"))?;
                    let o = start.octets();
                    Ipv4Addr::new(o[0], o[1], o[2], last)
                }
            };
            let (s, e) = (u32::from(start), u32::from(end));
            if e < s {
                bail!("range {spec} ends before it starts");
            }
            if (e - s) as usize >= max {
                bail!("{spec} has {} addresses (limit {max}; see --max-hosts)", e - s + 1);
            }
            return Ok((s..=e).map(|n| Ipv4Addr::from(n).to_string()).collect());
        }
    }
    let host = spec.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host.contains(char::is_whitespace) || host.contains('/') {
        bail!("cannot parse range {spec:?}");
    }
    Ok(vec![host.to_string()])
}

pub fn parse_ports(specs: &[String]) -> Result<Vec<u16>> {
    let mut v = vec![];
    for p in specs.iter().flat_map(|s| s.split(',')).map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = p.split_once('-') {
            let (a, b): (u16, u16) = (a.parse().context("bad port")?, b.parse().context("bad port")?);
            if a == 0 || b < a {
                bail!("bad port range {p}");
            }
            v.extend(a..=b);
        } else {
            let n: u16 = p.parse().with_context(|| format!("bad port {p:?}"))?;
            if n == 0 {
                bail!("port 0 is not valid");
            }
            v.push(n);
        }
    }
    if v.is_empty() {
        v.extend(DEFAULT_PORTS);
    }
    v.dedup();
    Ok(v)
}

/// Target for a discovered HTTPS service.
pub fn https_target(host: &str, port: u16, source: &str) -> Target {
    let mut t = Target { host: host.to_string(), port, kind: Proto::Https, source: source.to_string(), ..Default::default() };
    t.alias = format!("https://{}", t.addr());
    t
}

#[derive(Clone)]
pub struct ScanOpts {
    pub connect_timeout: Duration,
    pub tls_timeout: Duration,
    pub concurrency: usize,
    pub policy: Policy,
}

pub enum ScanEvent {
    /// Progress: probed / total host:port pairs, services found so far.
    Progress { done: usize, total: usize, found: usize },
    /// An HTTPS service and its check result.
    Found(TargetResult),
}

/// Scan hosts × ports; every TLS service found is checked and reported through `events`.
pub async fn scan(hosts: Vec<String>, ports: Vec<u16>, source: String, o: ScanOpts, events: mpsc::UnboundedSender<ScanEvent>) -> Vec<TargetResult> {
    let total = hosts.len() * ports.len();
    let sem = Arc::new(Semaphore::new(o.concurrency.max(1)));
    let done = Arc::new(AtomicUsize::new(0));
    let found = Arc::new(AtomicUsize::new(0));
    let step = (total / 20).max(1);
    let mut handles = vec![];
    for h in &hosts {
        for &p in &ports {
            let (h, sem, done, found, events, o, source) = (h.clone(), sem.clone(), done.clone(), found.clone(), events.clone(), o.clone(), source.clone());
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire().await;
                let open = matches!(tokio::time::timeout(o.connect_timeout, TcpStream::connect((h.as_str(), p))).await, Ok(Ok(_)));
                let mut res = None;
                if open {
                    let t = https_target(&h, p, &source);
                    if tls::is_tls(&h, p, t.server_name(), o.tls_timeout).await {
                        let r = tls::check(&t, o.tls_timeout, o.policy).await;
                        found.fetch_add(1, Ordering::Relaxed);
                        let _ = events.send(ScanEvent::Found(r.clone()));
                        res = Some(r);
                    }
                }
                let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                if d % step == 0 || d == total {
                    let _ = events.send(ScanEvent::Progress { done: d, total, found: found.load(Ordering::Relaxed) });
                }
                res
            }));
        }
    }
    let mut out = vec![];
    for h in handles {
        if let Ok(Some(r)) = h.await {
            out.push(r);
        }
    }
    // stable order: as given in the ranges, then port
    let order = |r: &TargetResult| (hosts.iter().position(|h| *h == r.target.host).unwrap_or(usize::MAX), r.target.port);
    out.sort_by_key(order);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Vec<String> {
        vec![v.to_string()]
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_ranges(&s("10.0.0.0/30"), 100).unwrap(), vec!["10.0.0.1", "10.0.0.2"]);
        assert_eq!(parse_ranges(&s("10.0.0.7/32"), 100).unwrap(), vec!["10.0.0.7"]);
        assert_eq!(parse_ranges(&s("10.0.0.250-10.0.1.1"), 100).unwrap().len(), 8);
        assert_eq!(parse_ranges(&s("192.168.1.10-12, example.com 192.168.1.11"), 100).unwrap(), vec!["192.168.1.10", "192.168.1.11", "192.168.1.12", "example.com"]);
        assert_eq!(parse_ranges(&s("fd00::/126"), 100).unwrap().len(), 4);
        assert_eq!(parse_ranges(&s("10.0.0.0/24"), 254).unwrap().len(), 254);
        assert!(parse_ranges(&s("10.0.0.0/16"), 1000).is_err());
        assert!(parse_ranges(&s("10.0.0.9-3"), 100).is_err());
        assert!(parse_ranges(&s("10.0.0.0/40"), 100).is_err());
    }

    #[test]
    fn ports() {
        assert_eq!(parse_ports(&[]).unwrap(), vec![443, 8443]);
        assert_eq!(parse_ports(&s("443,8000-8002")).unwrap(), vec![443, 8000, 8001, 8002]);
        assert!(parse_ports(&s("0")).is_err());
        assert!(parse_ports(&s("x")).is_err());
    }

    #[test]
    fn target_alias() {
        assert_eq!(https_target("10.0.0.1", 8443, "scan").alias, "https://10.0.0.1:8443");
        assert_eq!(https_target("fd00::1", 443, "scan").alias, "https://[fd00::1]:443");
    }
}
