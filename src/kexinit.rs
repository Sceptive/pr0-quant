//! Unauthenticated probe: read the server banner and its SSH_MSG_KEXINIT.
//!
//! This doesn't depend on which algorithms our SSH client library implements, so
//! it always shows exactly what the server offers.

use crate::model::KexInit;
use anyhow::{anyhow, bail, Context, Result};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

const SSH_MSG_KEXINIT: u8 = 20;
const MAX_PACKET: usize = 256 * 1024;

pub async fn probe(host: &str, port: u16, to: Duration) -> Result<KexInit> {
    timeout(to, probe_inner(host, port))
        .await
        .map_err(|_| anyhow!("timeout after {}s probing {host}:{port}", to.as_secs()))?
}

async fn probe_inner(host: &str, port: u16) -> Result<KexInit> {
    let stream = TcpStream::connect((host, port)).await.with_context(|| format!("connect {host}:{port}"))?;
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);

    // RFC 4253 4.2: the server may send other lines before the identification string.
    let mut banner = String::new();
    for _ in 0..50 {
        banner.clear();
        let n = r.read_line(&mut banner).await?;
        if n == 0 {
            bail!("connection closed before SSH banner");
        }
        if banner.starts_with("SSH-") {
            break;
        }
    }
    if !banner.starts_with("SSH-") {
        bail!("no SSH banner received");
    }
    let banner = banner.trim_end().to_string();
    w.write_all(b"SSH-2.0-pr0quant_0.1\r\n").await?;

    // Binary packet: uint32 packet_length, byte padding_length, payload, padding.
    let len = r.read_u32().await? as usize;
    if !(5..=MAX_PACKET).contains(&len) {
        bail!("implausible packet length {len}");
    }
    let mut pkt = vec![0u8; len];
    r.read_exact(&mut pkt).await?;
    let pad = pkt[0] as usize;
    if pad + 1 > len {
        bail!("bad padding length");
    }
    let payload = &pkt[1..len - pad];
    let mut k = parse_kexinit(payload)?;
    k.banner = banner;
    Ok(k)
}

/// Parse an SSH_MSG_KEXINIT payload (starting at the message type byte).
pub fn parse_kexinit(payload: &[u8]) -> Result<KexInit> {
    if payload.first() != Some(&SSH_MSG_KEXINIT) {
        bail!("expected SSH_MSG_KEXINIT, got message type {:?}", payload.first());
    }
    let mut p = &payload[1..];
    if p.len() < 16 {
        bail!("short KEXINIT");
    }
    p = &p[16..]; // cookie
    let mut lists = Vec::with_capacity(10);
    for _ in 0..10 {
        if p.len() < 4 {
            bail!("truncated name-list");
        }
        let l = u32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize;
        p = &p[4..];
        if p.len() < l {
            bail!("truncated name-list body");
        }
        let s = std::str::from_utf8(&p[..l]).context("name-list not UTF-8")?;
        lists.push(if s.is_empty() { vec![] } else { s.split(',').map(str::to_string).collect::<Vec<_>>() });
        p = &p[l..];
    }
    // lists: kex, hostkey, enc c2s, enc s2c, mac c2s, mac s2c, comp c2s, comp s2c, lang c2s, lang s2c
    Ok(KexInit {
        banner: String::new(),
        kex: lists[0].clone(),
        host_key: lists[1].clone(),
        ciphers: lists[3].clone(),
        macs: lists[5].clone(),
        compression: lists[7].clone(),
    })
}

#[cfg(test)]
pub fn build_kexinit(kex: &[&str], hostkey: &[&str]) -> Vec<u8> {
    let mut v = vec![SSH_MSG_KEXINIT];
    v.extend([7u8; 16]);
    let lists: [String; 10] = [
        kex.join(","),
        hostkey.join(","),
        "aes128-ctr".into(),
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com".into(),
        "hmac-sha2-256".into(),
        "umac-128-etm@openssh.com".into(),
        "none".into(),
        "none,zlib@openssh.com".into(),
        String::new(),
        String::new(),
    ];
    for l in lists {
        v.extend((l.len() as u32).to_be_bytes());
        v.extend(l.as_bytes());
    }
    v.push(0);
    v.extend(0u32.to_be_bytes());
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses() {
        let p = build_kexinit(
            &["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"],
            &["rsa-sha2-512", "ssh-ed25519"],
        );
        let k = parse_kexinit(&p).unwrap();
        assert_eq!(k.kex.len(), 5);
        assert_eq!(k.kex[0], "mlkem768x25519-sha256");
        assert_eq!(k.host_key, vec!["rsa-sha2-512", "ssh-ed25519"]);
        assert_eq!(k.ciphers, vec!["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"]);
        assert_eq!(k.compression, vec!["none", "zlib@openssh.com"]);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_kexinit(&[21, 0, 0]).is_err());
        assert!(parse_kexinit(&[20, 1, 2]).is_err());
        let mut p = build_kexinit(&["a"], &["b"]);
        p.truncate(30);
        assert!(parse_kexinit(&p).is_err());
    }

    #[tokio::test]
    async fn probes_fake_server() {
        use tokio::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"hello pre-banner line\r\nSSH-2.0-OpenSSH_9.6p1 Test\r\n").await.unwrap();
            let payload = build_kexinit(&["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], &["ssh-ed25519"]);
            let pad = 8 - ((payload.len() + 5) % 8) + 4;
            let len = (payload.len() + pad + 1) as u32;
            s.write_all(&len.to_be_bytes()).await.unwrap();
            s.write_all(&[pad as u8]).await.unwrap();
            s.write_all(&payload).await.unwrap();
            s.write_all(&vec![0u8; pad]).await.unwrap();
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
        });
        let k = probe("127.0.0.1", port, Duration::from_secs(5)).await.unwrap();
        assert_eq!(k.banner, "SSH-2.0-OpenSSH_9.6p1 Test");
        assert_eq!(k.kex, vec!["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]);
    }
}
