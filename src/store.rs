//! SQLite store for targets and their last check results.
//!
//! * `targets`: every target pr0quant has loaded (from ssh_config, CLI or a targets file), targets
//!   added by hand (`origin = 'manual'`) and HTTPS services found by `scan` (`origin = 'scan'`).
//!   Added and scanned targets are loaded again on every run.
//! * `results`: the last successful check of a target under a given policy. A saved result is
//!   reused instead of checking again while host, port and user are unchanged.
//!
//! Passwords and passphrases are never stored.

use crate::algorithms::Policy;
use crate::model::{Target, TargetResult, Verdict};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS targets (
    alias          TEXT PRIMARY KEY,
    host           TEXT NOT NULL,
    port           INTEGER NOT NULL,
    user           TEXT,
    identity_files TEXT NOT NULL DEFAULT '[]',
    proxy          TEXT,
    source         TEXT NOT NULL DEFAULT '',
    origin         TEXT NOT NULL DEFAULT 'loaded',
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    kind           TEXT NOT NULL DEFAULT 'ssh',
    sni            TEXT
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS results (
    alias       TEXT NOT NULL,
    policy      TEXT NOT NULL,
    host        TEXT NOT NULL,
    port        INTEGER NOT NULL,
    user        TEXT NOT NULL,
    verdict     TEXT NOT NULL,
    checked_at  TEXT NOT NULL,
    result_json TEXT NOT NULL,
    PRIMARY KEY (alias, policy)
);
"#;
const VERSION: i64 = 2;

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    pub path: PathBuf,
}

/// A saved result that still matches the target's connection info.
#[derive(Clone)]
pub struct Saved {
    pub result: TargetResult,
    pub checked_at: DateTime<Utc>,
}

/// Default location: `/out/pr0quant.db` in the container, otherwise the user's data directory.
/// An existing database from before the rename (pqssh) is moved to the new location first.
pub fn default_path() -> PathBuf {
    let out = Path::new("/out");
    let (path, legacy) = if out.is_dir() {
        (out.join("pr0quant.db"), Some(out.join("pqssh.db")))
    } else {
        match dirs::data_dir() {
            Some(d) => (d.join("pr0quant").join("pr0quant.db"), Some(d.join("pqssh").join("pqssh.db"))),
            None => (PathBuf::from("pr0quant.db"), None),
        }
    };
    if let Some(old) = legacy {
        adopt_legacy(&old, &path);
    }
    path
}

/// Move a database from its pre-rename location, unless the new one already exists.
fn adopt_legacy(old: &Path, new: &Path) {
    if new.exists() || !old.is_file() {
        return;
    }
    if let Some(dir) = new.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if std::fs::rename(old, new).is_ok() {
        for ext in ["-wal", "-shm", "-journal"] {
            let o = PathBuf::from(format!("{}{ext}", old.display()));
            if o.exists() {
                let _ = std::fs::rename(&o, format!("{}{ext}", new.display()));
            }
        }
        if let Some(dir) = old.parent() {
            let _ = std::fs::remove_dir(dir); // only succeeds if it is now empty
        }
    }
}

/// Bring an older database up to the current schema.
fn migrate(conn: &Connection) -> Result<()> {
    let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if v < 2 {
        let cols: Vec<String> = conn.prepare("SELECT name FROM pragma_table_info('targets')")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        if !cols.iter().any(|c| c == "kind") {
            conn.execute_batch("ALTER TABLE targets ADD COLUMN kind TEXT NOT NULL DEFAULT 'ssh'; ALTER TABLE targets ADD COLUMN sni TEXT;")?;
        }
    }
    conn.execute_batch(&format!("PRAGMA user_version = {VERSION};"))?;
    Ok(())
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        }
        let conn = Connection::open(path).with_context(|| format!("open database {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA).context("create database schema")?;
        migrate(&conn)?;
        Ok(Store { conn: Arc::new(Mutex::new(conn)), path: path.to_path_buf() })
    }

    #[cfg(test)]
    pub fn memory() -> Store {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        migrate(&conn).unwrap();
        Store { conn: Arc::new(Mutex::new(conn)), path: PathBuf::from(":memory:") }
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn put(&self, t: &Target, origin: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let ids = serde_json::to_string(&t.identity_files)?;
        self.db().execute(
            "INSERT INTO targets (alias, host, port, user, identity_files, proxy, source, origin, created_at, updated_at, kind, sni)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10, ?11)
             ON CONFLICT(alias) DO UPDATE SET host = ?2, port = ?3, user = ?4, identity_files = ?5, proxy = ?6,
               source = ?7, origin = ?8, updated_at = ?9, kind = ?10, sni = ?11",
            params![t.alias, t.host, t.port, t.user, ids, t.proxy, t.source, origin, now, t.kind.name(), t.sni],
        )?;
        Ok(())
    }

    /// Record targets loaded from ssh_config / CLI / targets file. Added and scanned entries are left alone.
    pub fn record_loaded(&self, targets: &[Target]) -> Result<()> {
        for t in targets.iter().filter(|t| t.source != "manual" && !t.source.starts_with("scan")) {
            if self.is_stored(&t.alias) {
                continue;
            }
            self.put(t, "loaded")?;
        }
        Ok(())
    }

    /// Add (or replace) a target entered by hand.
    pub fn add_manual(&self, t: &Target) -> Result<()> {
        let mut t = t.clone();
        t.source = "manual".into();
        self.put(&t, "manual")
    }

    /// Add or refresh an HTTPS service found by a scan (a hand-added entry with the same alias stays manual).
    pub fn add_scanned(&self, t: &Target) -> Result<()> {
        if self.is_manual(&t.alias) {
            return Ok(());
        }
        self.put(t, "scan")
    }

    fn origin(&self, alias: &str) -> Result<Option<String>> {
        Ok(self.db().query_row("SELECT origin FROM targets WHERE alias = ?1", [alias], |r| r.get(0)).optional()?)
    }

    pub fn is_manual(&self, alias: &str) -> bool {
        self.origin(alias).ok().flatten().as_deref() == Some("manual")
    }

    /// Added by hand or found by a scan (removable, loaded from the database).
    pub fn is_stored(&self, alias: &str) -> bool {
        matches!(self.origin(alias).ok().flatten().as_deref(), Some("manual") | Some("scan"))
    }

    /// Targets added by hand or found by scans, in the order they were added.
    pub fn manual_targets(&self) -> Result<Vec<Target>> {
        let db = self.db();
        let mut st = db.prepare(
            "SELECT alias, host, port, user, identity_files, proxy, kind, sni, origin, source FROM targets
             WHERE origin IN ('manual', 'scan') ORDER BY created_at, alias",
        )?;
        let rows = st.query_map([], |r| {
            let ids: String = r.get(4)?;
            Ok(Target {
                alias: r.get(0)?,
                host: r.get(1)?,
                port: r.get(2)?,
                user: r.get(3)?,
                identity_files: serde_json::from_str(&ids).unwrap_or_default(),
                proxy: r.get(5)?,
                kind: r.get::<_, String>(6)?.parse().unwrap_or_default(),
                sni: r.get(7)?,
                source: if r.get::<_, String>(8)? == "scan" { r.get(9)? } else { "manual".into() },
                creds: Default::default(),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn setting(&self, key: &str) -> Option<String> {
        self.db().query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0)).optional().ok().flatten()
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.db().execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2",
            params![key, value],
        )?;
        Ok(())
    }

    /// Remove a target and its saved results. Returns false if it did not exist.
    pub fn remove(&self, alias: &str) -> Result<bool> {
        let db = self.db();
        db.execute("DELETE FROM results WHERE alias = ?1", [alias])?;
        Ok(db.execute("DELETE FROM targets WHERE alias = ?1", [alias])? > 0)
    }

    /// Forget the saved results of a target (all policies).
    pub fn forget_results(&self, alias: &str) -> Result<()> {
        self.db().execute("DELETE FROM results WHERE alias = ?1", [alias])?;
        Ok(())
    }

    /// Save a check result. Unknown verdicts (unreachable, login failed) are not saved, so they are retried.
    /// Dry-run plans are saved as plain check results.
    pub fn save_result(&self, res: &TargetResult, policy: Policy, dry_run: bool) -> Result<bool> {
        if res.final_verdict() == Verdict::Unknown || res.error.is_some() {
            return Ok(false);
        }
        let mut r = res.clone();
        if dry_run {
            r.actions.clear();
            r.remediation_summary = None;
            r.after = None;
            r.verdict_after = None;
        }
        let t = &r.target;
        self.db().execute(
            "INSERT INTO results (alias, policy, host, port, user, verdict, checked_at, result_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(alias, policy) DO UPDATE SET host = ?3, port = ?4, user = ?5, verdict = ?6, checked_at = ?7, result_json = ?8",
            params![
                t.alias, policy.name(), t.host, t.port, t.user_or_default(), r.final_verdict().label(),
                Utc::now().to_rfc3339(), serde_json::to_string(&r)?
            ],
        )?;
        Ok(true)
    }

    /// The saved result for this target under `policy`, if host, port and user still match.
    pub fn saved(&self, t: &Target, policy: Policy) -> Option<Saved> {
        let row: Option<(String, u16, String, String, String)> = self
            .db()
            .query_row(
                "SELECT host, port, user, checked_at, result_json FROM results WHERE alias = ?1 AND policy = ?2",
                params![t.alias, policy.name()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .ok()
            .flatten();
        let (host, port, user, at, json) = row?;
        if host != t.host || port != t.port || user != t.user_or_default() {
            return None;
        }
        let mut result: TargetResult = serde_json::from_str(&json).ok()?;
        // Keep the live target (credentials, source) but the saved facts.
        result.target = Target { creds: t.creds.clone(), ..t.clone() };
        let checked_at = DateTime::parse_from_rfc3339(&at).ok()?.with_timezone(&Utc);
        Some(Saved { result, checked_at })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Proto, Remediability};

    fn target(alias: &str, host: &str) -> Target {
        Target {
            alias: alias.into(), host: host.into(), port: 22, user: Some("ops".into()), identity_files: vec![PathBuf::from("/ssh/k")],
            proxy: None, source: "ssh_config:x:1".into(), creds: Default::default(), kind: Default::default(), sni: None,
        }
    }

    fn result(t: &Target, v: Verdict) -> TargetResult {
        TargetResult {
            target: t.clone(), checked_at: Utc::now(), verdict: v, remediability: Remediability::NotNeeded, before: None,
            findings: vec![], actions: vec![], after: None, verdict_after: None, remediation_summary: None, error: None, tls: None,
        }
    }

    #[test]
    fn settings_roundtrip() {
        let s = Store::memory();
        assert_eq!(s.setting("theme"), None);
        s.set_setting("theme", "pastel").unwrap();
        s.set_setting("theme", "nord").unwrap();
        assert_eq!(s.setting("theme").as_deref(), Some("nord"));
    }

    #[test]
    fn manual_targets_roundtrip() {
        let s = Store::memory();
        s.add_manual(&target("box", "10.0.0.1")).unwrap();
        let m = s.manual_targets().unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].host, "10.0.0.1");
        assert_eq!(m[0].identity_files, vec![PathBuf::from("/ssh/k")]);
        assert_eq!(m[0].source, "manual");
        // a loaded target with the same alias does not take over the manual one
        s.record_loaded(&[target("box", "other")]).unwrap();
        assert_eq!(s.manual_targets().unwrap()[0].host, "10.0.0.1");
        assert!(s.remove("box").unwrap());
        assert!(s.manual_targets().unwrap().is_empty());
        assert!(!s.remove("box").unwrap());
    }

    #[test]
    fn https_and_scanned_targets() {
        let s = Store::memory();
        let mut t = crate::scan::https_target("10.0.0.9", 8443, "scan:10.0.0.0/24");
        s.add_scanned(&t).unwrap();
        t.sni = Some("intranet.local".into());
        s.add_scanned(&t).unwrap();
        let m = s.manual_targets().unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].kind, Proto::Https);
        assert_eq!(m[0].sni.as_deref(), Some("intranet.local"));
        assert_eq!(m[0].source, "scan:10.0.0.0/24");
        assert!(s.is_stored(&t.alias) && !s.is_manual(&t.alias));
        // loaded targets never replace scanned ones
        s.record_loaded(&[Target { alias: t.alias.clone(), host: "x".into(), ..Default::default() }]).unwrap();
        assert_eq!(s.manual_targets().unwrap()[0].host, "10.0.0.9");
    }

    #[test]
    fn adopts_database_from_old_location() {
        let d = tempfile::tempdir().unwrap();
        let old = d.path().join("pqssh").join("pqssh.db");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        Store::open(&old).unwrap().add_manual(&target("kept", "10.0.0.3")).unwrap();
        let new = d.path().join("pr0quant").join("pr0quant.db");
        adopt_legacy(&old, &new);
        assert!(!old.exists() && !old.parent().unwrap().exists());
        assert_eq!(Store::open(&new).unwrap().manual_targets().unwrap()[0].alias, "kept");
        // an existing new database is never replaced
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, b"x").unwrap();
        adopt_legacy(&old, &new);
        assert!(old.exists());
    }

    #[test]
    fn migrates_v1_database() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("old.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch("CREATE TABLE targets (alias TEXT PRIMARY KEY, host TEXT NOT NULL, port INTEGER NOT NULL, user TEXT,
                identity_files TEXT NOT NULL DEFAULT '[]', proxy TEXT, source TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL DEFAULT 'loaded',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                INSERT INTO targets VALUES ('old', 'h', 22, NULL, '[]', NULL, 'manual', 'manual', 'x', 'x');
                PRAGMA user_version = 1;").unwrap();
        }
        let s = Store::open(&p).unwrap();
        let m = s.manual_targets().unwrap();
        assert_eq!((m[0].alias.as_str(), m[0].kind), ("old", Proto::Ssh));
    }

    #[test]
    fn saved_results_match_connection_and_policy() {
        let s = Store::memory();
        let t = target("web", "10.0.0.5");
        s.record_loaded(&[t.clone()]).unwrap();
        assert!(s.saved(&t, Policy::PqFirst).is_none());
        assert!(s.save_result(&result(&t, Verdict::Compliant), Policy::PqFirst, false).unwrap());
        assert_eq!(s.saved(&t, Policy::PqFirst).unwrap().result.verdict, Verdict::Compliant);
        // other policy: not saved
        assert!(s.saved(&t, Policy::Strict).is_none());
        // changed connection info: not saved
        assert!(s.saved(&Target { port: 2222, ..t.clone() }, Policy::PqFirst).is_none());
        assert!(s.saved(&Target { user: Some("root".into()), ..t.clone() }, Policy::PqFirst).is_none());
        // unknown verdicts are never saved
        assert!(!s.save_result(&result(&t, Verdict::Unknown), Policy::Strict, false).unwrap());
        s.forget_results("web").unwrap();
        assert!(s.saved(&t, Policy::PqFirst).is_none());
    }
}
