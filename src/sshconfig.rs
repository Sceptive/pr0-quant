//! Minimal OpenSSH client config (`ssh_config(5)`) parser, used to discover targets.
//!
//! Supports `Host` blocks with several patterns and `!` negation, `Include` with globs,
//! case-insensitive keywords, `key value` and `key=value`, quoting, and first-value-wins
//! resolution. `Match` blocks are skipped.

use crate::model::Target;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
struct Directive {
    key: String,
    args: Vec<String>,
    file: PathBuf,
    line: usize,
}

#[derive(Debug, Clone)]
enum Cond {
    /// Before any Host/Match line: applies to everything.
    Global,
    Host(Vec<String>),
    Match,
}

#[derive(Debug, Clone)]
struct Block {
    cond: Cond,
    file: PathBuf,
    line: usize,
    entries: Vec<Directive>,
}

#[derive(Debug, Default)]
pub struct SshConfig {
    blocks: Vec<Block>,
    /// Directory that `~/.ssh` paths are rewritten to (e.g. `/ssh` in the container).
    ssh_dir: Option<PathBuf>,
    pub files: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

/// Default config files: mounted `/ssh/config`, `$HOME/.ssh/config`, `/etc/ssh/ssh_config`.
pub fn default_files() -> Vec<PathBuf> {
    let mut v = vec![];
    let mounted = PathBuf::from("/ssh/config");
    if mounted.exists() {
        v.push(mounted);
    }
    if let Some(h) = dirs::home_dir() {
        let p = h.join(".ssh/config");
        if p.exists() && !v.contains(&p) {
            v.push(p);
        }
    }
    let sys = PathBuf::from("/etc/ssh/ssh_config");
    if sys.exists() {
        v.push(sys);
    }
    v
}

/// Where `~/.ssh/...` paths in the config should point to.
pub fn default_ssh_dir() -> Option<PathBuf> {
    let mounted = PathBuf::from("/ssh");
    if mounted.is_dir() {
        return Some(mounted);
    }
    dirs::home_dir().map(|h| h.join(".ssh"))
}

impl SshConfig {
    pub fn load(files: &[PathBuf], ssh_dir: Option<PathBuf>) -> Result<Self> {
        let mut cfg = SshConfig { ssh_dir, ..Default::default() };
        for f in files {
            let base = if f.starts_with("/etc/ssh") {
                PathBuf::from("/etc/ssh")
            } else {
                f.parent().map(Path::to_path_buf).unwrap_or_default()
            };
            let mut directives = vec![];
            cfg.read_file(f, &base, 0, &mut directives).with_context(|| format!("reading {}", f.display()))?;
            cfg.files.push(f.clone());
            cfg.build_blocks(f, directives);
        }
        Ok(cfg)
    }

    #[cfg(test)]
    pub fn parse_str(text: &str, name: &str) -> Self {
        let mut cfg = SshConfig::default();
        let mut d = vec![];
        let p = PathBuf::from(name);
        for (i, l) in text.lines().enumerate() {
            if let Some((key, args)) = tokenize(l) {
                d.push(Directive { key, args, file: p.clone(), line: i + 1 });
            }
        }
        cfg.build_blocks(&p, d);
        cfg
    }

    fn read_file(&mut self, path: &Path, base: &Path, depth: usize, out: &mut Vec<Directive>) -> Result<()> {
        if depth > 16 {
            self.warnings.push(format!("Include depth exceeded at {}", path.display()));
            return Ok(());
        }
        let text = std::fs::read_to_string(path)?;
        for (i, l) in text.lines().enumerate() {
            let Some((key, args)) = tokenize(l) else { continue };
            if key == "include" {
                for pat in &args {
                    let pat = self.expand_path(pat, base);
                    let matches: Vec<PathBuf> = glob::glob(&pat.to_string_lossy())
                        .map(|g| g.filter_map(|r| r.ok()).collect())
                        .unwrap_or_default();
                    let mut matches = matches;
                    matches.sort();
                    for m in matches {
                        if m.is_file() {
                            if let Err(e) = self.read_file(&m, base, depth + 1, out) {
                                self.warnings.push(format!("Include {}: {e}", m.display()));
                            }
                        }
                    }
                }
                continue;
            }
            out.push(Directive { key, args, file: path.to_path_buf(), line: i + 1 });
        }
        Ok(())
    }

    fn build_blocks(&mut self, file: &Path, ds: Vec<Directive>) {
        let mut cur = Block { cond: Cond::Global, file: file.to_path_buf(), line: 0, entries: vec![] };
        for d in ds {
            match d.key.as_str() {
                "host" => {
                    self.blocks.push(std::mem::replace(
                        &mut cur,
                        Block { cond: Cond::Host(d.args.clone()), file: d.file.clone(), line: d.line, entries: vec![] },
                    ));
                }
                "match" => {
                    self.blocks.push(std::mem::replace(
                        &mut cur,
                        Block { cond: Cond::Match, file: d.file.clone(), line: d.line, entries: vec![] },
                    ));
                }
                _ => cur.entries.push(d),
            }
        }
        self.blocks.push(cur);
    }

    /// Expand `~`, `%d` and relative paths; rewrite `~/.ssh`-style paths into `ssh_dir`.
    fn expand_path(&self, p: &str, base: &Path) -> PathBuf {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root"));
        let mut s = p.replace("%d", &home.to_string_lossy());
        if let Some(rest) = s.strip_prefix("~/") {
            s = format!("{}/{}", home.display(), rest);
        }
        let mut path = PathBuf::from(&s);
        if path.is_relative() {
            path = base.join(path);
        }
        self.remap(&path)
    }

    fn remap(&self, path: &Path) -> PathBuf {
        let Some(dir) = &self.ssh_dir else { return path.to_path_buf() };
        remap_ssh_path(path, dir)
    }

    /// Concrete aliases (no wildcards / negation), in file order, with their origin.
    pub fn aliases(&self) -> Vec<(String, String)> {
        let mut seen = std::collections::HashSet::new();
        let mut v = vec![];
        for b in &self.blocks {
            if let Cond::Host(pats) = &b.cond {
                for p in pats {
                    if p.contains(['*', '?', '!']) {
                        continue;
                    }
                    if seen.insert(p.clone()) {
                        v.push((p.clone(), format!("ssh_config:{}:{}", b.file.display(), b.line)));
                    }
                }
            }
        }
        v
    }

    /// Resolve all options for `alias` (first value wins; IdentityFile accumulates).
    pub fn resolve(&self, alias: &str) -> HashMap<String, Vec<String>> {
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        for b in &self.blocks {
            let applies = match &b.cond {
                Cond::Global => true,
                Cond::Host(p) => host_matches(p, alias),
                Cond::Match => false,
            };
            if !applies {
                continue;
            }
            for d in &b.entries {
                if d.key == "identityfile" || d.key == "certificatefile" {
                    out.entry(d.key.clone()).or_default().extend(d.args.iter().cloned());
                } else {
                    out.entry(d.key.clone()).or_insert_with(|| d.args.clone());
                }
            }
        }
        out
    }

    pub fn target(&self, alias: &str, source: &str) -> Target {
        let o = self.resolve(alias);
        let first = |k: &str| o.get(k).and_then(|v| v.first()).cloned();
        let host = first("hostname").map(|h| h.replace("%h", alias)).unwrap_or_else(|| alias.to_string());
        let port = first("port").and_then(|p| p.parse().ok()).unwrap_or(22);
        let home = dirs::home_dir().unwrap_or_default();
        let identity_files = o
            .get("identityfile")
            .map(|v| {
                v.iter()
                    .filter(|f| !f.eq_ignore_ascii_case("none"))
                    .map(|f| self.expand_path(&f.replace("%h", &host).replace("%r", &first("user").unwrap_or_default()), &home.join(".ssh")))
                    .collect()
            })
            .unwrap_or_default();
        let proxy = first("proxyjump")
            .map(|p| format!("ProxyJump {p}"))
            .or_else(|| first("proxycommand").map(|p| format!("ProxyCommand {p}")))
            .filter(|p| !p.ends_with(" none"));
        Target {
            alias: alias.to_string(),
            host,
            port,
            user: first("user"),
            identity_files,
            proxy,
            source: source.to_string(),
            creds: Default::default(), kind: Default::default(), sni: None,
        }
    }

    pub fn targets(&self) -> Vec<Target> {
        self.aliases().into_iter().map(|(a, src)| self.target(&a, &src)).collect()
    }
}

/// Rewrite `/Users/<u>/.ssh/x`, `/home/<u>/.ssh/x`, `/root/.ssh/x` and `$HOME/.ssh/x` to `dir/x`.
pub fn remap_ssh_path(path: &Path, dir: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(i) = s.find("/.ssh/") {
        let prefix = &s[..i];
        let is_home = prefix.starts_with("/Users/") || prefix.starts_with("/home/") || prefix == "/root"
            || dirs::home_dir().map(|h| h.to_string_lossy() == prefix).unwrap_or(false);
        if is_home && prefix.matches('/').count() <= 2 {
            return dir.join(&s[i + "/.ssh/".len()..]);
        }
    }
    path.to_path_buf()
}

fn wildcard(pat: &str, s: &str) -> bool {
    fn m(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => m(&p[1..], s) || (!s.is_empty() && m(p, &s[1..])),
            (Some(b'?'), Some(_)) => m(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => m(&p[1..], &s[1..]),
            _ => false,
        }
    }
    m(pat.as_bytes(), s.as_bytes())
}

fn host_matches(patterns: &[String], host: &str) -> bool {
    let mut any = false;
    for p in patterns {
        if let Some(neg) = p.strip_prefix('!') {
            if wildcard(neg, host) {
                return false;
            }
        } else if wildcard(p, host) {
            any = true;
        }
    }
    any
}

/// Split a config line into lowercase keyword and arguments.
fn tokenize(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(line.len());
    let key = line[..end].to_ascii_lowercase();
    let mut rest = line[end..].trim_start();
    if let Some(r) = rest.strip_prefix('=') {
        rest = r.trim_start();
    }
    let mut args = vec![];
    let mut cur = String::new();
    let mut in_q = false;
    let mut has = false;
    for c in rest.chars() {
        match c {
            '"' => {
                in_q = !in_q;
                has = true;
            }
            c if c.is_whitespace() && !in_q => {
                if has {
                    args.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            '#' if !in_q && !has => break,
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has {
        args.push(cur);
    }
    Some((key, args))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = r#"
# global
User globaluser

Host web1 web2
    HostName %h.example.com
    Port 2222

Host db1
  hostname=10.0.0.9
  IdentityFile "/Users/alice/.ssh/id db"
  User dbadmin

Host bastion
  ProxyJump jump.example.com

Host *.internal !secret.internal
  Port 2200

Match host foo
  User nope

Host *
  User fallback
  IdentityFile ~/.ssh/id_ed25519
"#;

    #[test]
    fn lists_concrete_aliases() {
        let c = SshConfig::parse_str(CFG, "cfg");
        let a: Vec<_> = c.aliases().into_iter().map(|x| x.0).collect();
        assert_eq!(a, vec!["web1", "web2", "db1", "bastion"]);
    }

    #[test]
    fn resolves_first_wins() {
        let c = SshConfig::parse_str(CFG, "cfg");
        let t = c.target("web2", "x");
        assert_eq!(t.host, "web2.example.com");
        assert_eq!(t.port, 2222);
        assert_eq!(t.user.as_deref(), Some("globaluser")); // global set before Host * wins
        let t = c.target("db1", "x");
        assert_eq!(t.host, "10.0.0.9");
        assert_eq!(t.port, 22);
        assert_eq!(t.identity_files.len(), 2);
        assert!(c.target("bastion", "x").proxy.unwrap().contains("jump.example.com"));
    }

    #[test]
    fn negation_and_wildcards() {
        assert!(host_matches(&["*.internal".into(), "!secret.internal".into()], "a.internal"));
        assert!(!host_matches(&["*.internal".into(), "!secret.internal".into()], "secret.internal"));
        assert!(wildcard("db?", "db1"));
        assert!(!wildcard("db?", "db12"));
    }

    #[test]
    fn remaps_paths() {
        let d = Path::new("/ssh");
        assert_eq!(remap_ssh_path(Path::new("/Users/alice/.ssh/id_rsa"), d), PathBuf::from("/ssh/id_rsa"));
        assert_eq!(remap_ssh_path(Path::new("/home/bob/.ssh/keys/k"), d), PathBuf::from("/ssh/keys/k"));
        assert_eq!(remap_ssh_path(Path::new("/opt/keys/.ssh/k"), d), PathBuf::from("/opt/keys/.ssh/k"));
        let mut c = SshConfig::parse_str(CFG, "cfg");
        c.ssh_dir = Some(PathBuf::from("/ssh"));
        let t = c.target("db1", "x");
        assert_eq!(t.identity_files[0], PathBuf::from("/ssh/id db"));
        assert_eq!(t.identity_files[1], PathBuf::from("/ssh/id_ed25519"));
    }

    #[test]
    fn include_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("conf.d")).unwrap();
        std::fs::write(dir.path().join("config"), "Include conf.d/*.conf\nHost main\n  Port 1\n").unwrap();
        std::fs::write(dir.path().join("conf.d/a.conf"), "Host inc1\n  HostName 1.2.3.4\n").unwrap();
        std::fs::write(dir.path().join("conf.d/b.conf"), "Host inc2\n").unwrap();
        let c = SshConfig::load(&[dir.path().join("config")], None).unwrap();
        let a: Vec<_> = c.aliases().into_iter().map(|x| x.0).collect();
        assert_eq!(a, vec!["inc1", "inc2", "main"]);
        assert_eq!(c.target("inc1", "").host, "1.2.3.4");
        assert_eq!(c.target("main", "").port, 1);
    }

    #[test]
    fn tokenizer() {
        assert_eq!(tokenize("  Port=22"), Some(("port".into(), vec!["22".into()])));
        assert_eq!(tokenize("Host a b # c"), Some(("host".into(), vec!["a".into(), "b".into()])));
        assert_eq!(tokenize("# x"), None);
    }
}
