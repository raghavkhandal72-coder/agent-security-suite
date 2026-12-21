//! Ephemeral capability leases: time-boxed, scoped, call-counted
//! permissions for agents instead of permanent session access.
//!
//! ```text
//! agent-suite lease issue --scope fs:read:src/* --ttl-secs 60 --max-calls 5
//! agent-suite lease check --token <token> --scope fs:read:src/main.rs
//! agent-suite lease revoke --id <id>
//! agent-suite lease list
//! ```
//!
//! A lease is a record in a local JSON store (default
//! `./.agent-suite-leases.json`, override with `--store` or
//! `AGENT_SUITE_LEASE_STORE`). The bearer token is shown exactly
//! once at issue time; only its SHA-256 hash is stored, so reading
//! the store does not hand out usable leases. The store file is
//! written atomically with 0600 permissions on Unix.
//!
//! Scope grammar: `kind:action:resource-glob`, e.g. `fs:read:src/*`,
//! `net:post:api.example.com/*`, `tool:call:search`. `kind`/`action`
//! match exactly or via `*`; the resource is a glob where `*`
//! matches any characters **including `/`** (so `src/*` also covers
//! `src/deep/file.rs` — scope accordingly) and `?` matches one
//! character. A successful `check` consumes one call; expiry and
//! max-calls both auto-revoke. Denied checks consume nothing.
//!
//! Honest limits: this is a local capability *check*, not kernel
//! enforcement — a process that ignores the lease system is not
//! stopped by it (pair with `agent-suite sandbox` for enforcement).
//! The store is single-writer (a lock file serialises check/issue;
//! do not share one store across machines). Token randomness comes
//! from `/dev/urandom` on Unix; on other platforms it falls back to
//! a time/pid hash and is weaker — documented, not hidden.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const DEFAULT_TTL_SECS: u64 = 60;
pub const MAX_TTL_SECS: u64 = 86_400;
pub const DEFAULT_MAX_CALLS: u64 = 5;
pub const MAX_CALLS_CAP: u64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub id: String,
    pub token_hash: String,
    pub scopes: Vec<String>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub max_calls: u64,
    pub calls_used: u64,
    pub revoked: bool,
}

impl Lease {
    pub fn status(&self, now: u64) -> &'static str {
        if self.revoked {
            "revoked"
        } else if now >= self.expires_at {
            "expired"
        } else if self.calls_used >= self.max_calls {
            "exhausted"
        } else {
            "active"
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "token_hash": self.token_hash,
            "scopes": self.scopes,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "max_calls": self.max_calls,
            "calls_used": self.calls_used,
            "revoked": self.revoked,
        })
    }

    fn from_json(v: &Value) -> Result<Self> {
        let get_str = |k: &str| {
            v[k].as_str()
                .map(str::to_owned)
                .with_context(|| format!("lease store: entry missing string field {k}"))
        };
        let get_u64 = |k: &str| {
            v[k].as_u64()
                .with_context(|| format!("lease store: entry missing numeric field {k}"))
        };
        Ok(Lease {
            id: get_str("id")?,
            token_hash: get_str("token_hash")?,
            scopes: v["scopes"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
            issued_at: get_u64("issued_at")?,
            expires_at: get_u64("expires_at")?,
            max_calls: get_u64("max_calls")?,
            calls_used: get_u64("calls_used")?,
            revoked: v["revoked"].as_bool().unwrap_or(false),
        })
    }

    /// Public view: never includes the token or its hash.
    pub fn public_json(&self, now: u64) -> Value {
        json!({
            "id": self.id,
            "scopes": self.scopes,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "ttl_remaining_secs": self.expires_at.saturating_sub(now),
            "max_calls": self.max_calls,
            "calls_used": self.calls_used,
            "calls_remaining": self.max_calls.saturating_sub(self.calls_used),
            "status": self.status(now),
        })
    }
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn default_store_path() -> PathBuf {
    if let Ok(p) = std::env::var("AGENT_SUITE_LEASE_STORE") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(".agent-suite-leases.json")
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                return buf.iter().map(|b| format!("{b:02x}")).collect();
            }
        }
    }
    // Fallback (non-Unix or no /dev/urandom): weaker, documented.
    let seed = format!(
        "{}-{}-{:p}",
        now_secs(),
        std::process::id(),
        &buf as *const Vec<u8>
    );
    let mut out = String::new();
    let mut counter = 0u64;
    while out.len() < bytes * 2 {
        out.push_str(&sha256_hex(format!("{seed}-{counter}").as_bytes()));
        counter += 1;
    }
    out.truncate(bytes * 2);
    out
}

/// Validate `kind:action:resource` scope syntax.
pub fn validate_scope(scope: &str) -> Result<()> {
    let parts: Vec<&str> = scope.splitn(3, ':').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.trim().is_empty()) {
        bail!(
            "invalid scope `{scope}`: expected kind:action:resource-glob, \
             e.g. fs:read:src/*"
        );
    }
    Ok(())
}

/// Glob match: `*` = any run (including `/`), `?` = one char.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let v: Vec<char> = value.chars().collect();
    glob_inner(&p, &v)
}

fn glob_inner(p: &[char], v: &[char]) -> bool {
    if p.is_empty() {
        return v.is_empty();
    }
    match p[0] {
        '*' => {
            // Collapse consecutive stars; try every split.
            let rest = &p[1..];
            if rest.is_empty() {
                return true;
            }
            (0..=v.len()).any(|i| glob_inner(rest, &v[i..]))
        }
        '?' => !v.is_empty() && glob_inner(&p[1..], &v[1..]),
        c => !v.is_empty() && v[0] == c && glob_inner(&p[1..], &v[1..]),
    }
}

/// Does granted scope cover requested scope?
pub fn scope_covers(granted: &str, requested: &str) -> bool {
    let g: Vec<&str> = granted.splitn(3, ':').collect();
    let r: Vec<&str> = requested.splitn(3, ':').collect();
    if g.len() != 3 || r.len() != 3 {
        return false;
    }
    (g[0] == "*" || g[0] == r[0]) && (g[1] == "*" || g[1] == r[1]) && glob_match(g[2], r[2])
}

// --- store ---------------------------------------------------------------

struct StoreLock {
    path: PathBuf,
}

impl StoreLock {
    fn acquire(store: &Path) -> Result<Self> {
        let lock_path = store.with_extension("lock");
        for _ in 0..100 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(_) => return Ok(StoreLock { path: lock_path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => return Err(e).context("lease store lock"),
            }
        }
        bail!(
            "lease store {} is locked by another process (stale lock? remove {})",
            store.display(),
            lock_path.display()
        )
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn load(store: &Path) -> Result<Vec<Lease>> {
    match std::fs::read_to_string(store) {
        Ok(text) => {
            if text.trim().is_empty() {
                return Ok(Vec::new());
            }
            let v: Value = serde_json::from_str(&text)
                .with_context(|| format!("lease store {} is not valid JSON", store.display()))?;
            let arr = v["leases"].as_array().with_context(|| {
                format!("lease store {}: missing \"leases\" array", store.display())
            })?;
            arr.iter().map(Lease::from_json).collect()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("reading lease store {}", store.display())),
    }
}

fn save(store: &Path, leases: &[Lease]) -> Result<()> {
    if let Some(parent) = store.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let body = serde_json::to_string_pretty(&json!({
        "version": 1,
        "leases": leases.iter().map(|l| l.to_json()).collect::<Vec<_>>(),
    }))?;
    let tmp = store.with_extension("json.tmp");
    std::fs::write(&tmp, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    // Portable replace: Unix rename overwrites, Windows rename
    // fails when the destination exists. The store lock is held by
    // callers, so removing first on that path is safe.
    if let Err(first) = std::fs::rename(&tmp, store) {
        if store.exists() {
            std::fs::remove_file(store)
                .with_context(|| format!("replacing lease store {} ({first})", store.display()))?;
            std::fs::rename(&tmp, store)
                .with_context(|| format!("writing lease store {}", store.display()))?;
        } else {
            return Err(first).with_context(|| format!("writing lease store {}", store.display()));
        }
    }
    Ok(())
}

// --- operations ----------------------------------------------------------

#[derive(Debug)]
pub struct IssuedLease {
    pub lease: Lease,
    /// Bearer token — shown once, never stored.
    pub token: String,
}

pub fn issue(
    store: &Path,
    scopes: &[String],
    ttl_secs: u64,
    max_calls: u64,
    now: u64,
) -> Result<IssuedLease> {
    if scopes.is_empty() {
        bail!("lease issue: at least one --scope is required");
    }
    for scope in scopes {
        validate_scope(scope)?;
    }
    let ttl = ttl_secs.clamp(1, MAX_TTL_SECS);
    let max_calls = max_calls.clamp(1, MAX_CALLS_CAP);
    let _lock = StoreLock::acquire(store)?;
    let mut leases = load(store)?;
    // Prune long-dead leases so the store does not grow forever.
    leases.retain(|l| !(l.revoked || now >= l.expires_at.saturating_add(86_400)));
    let token = format!("lease_{}", random_hex(24));
    let lease = Lease {
        id: random_hex(6),
        token_hash: sha256_hex(token.as_bytes()),
        scopes: scopes.to_vec(),
        issued_at: now,
        expires_at: now + ttl,
        max_calls,
        calls_used: 0,
        revoked: false,
    };
    leases.push(lease.clone());
    save(store, &leases)?;
    Ok(IssuedLease { lease, token })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    Allowed {
        lease_id: String,
        calls_remaining: u64,
    },
    Denied {
        reason: String,
    },
}

/// Check (and on success, consume) one call. Identify the lease by
/// token (preferred) or id+token; id alone is not a credential, so
/// `--id` without `--token` is refused.
pub fn check(
    store: &Path,
    id: Option<&str>,
    token: Option<&str>,
    requested_scope: &str,
    now: u64,
) -> Result<CheckOutcome> {
    validate_scope(requested_scope)?;
    let token = match token {
        Some(t) if !t.trim().is_empty() => t,
        _ => {
            return Ok(CheckOutcome::Denied {
                reason: "no token presented (lease id alone is not a credential)".to_string(),
            })
        }
    };
    let token_hash = sha256_hex(token.as_bytes());
    let _lock = StoreLock::acquire(store)?;
    let mut leases = load(store)?;
    let idx = leases
        .iter()
        .position(|l| l.token_hash == token_hash && id.map(|i| i == l.id).unwrap_or(true));
    let idx = match idx {
        Some(i) => i,
        None => {
            return Ok(CheckOutcome::Denied {
                reason: "unknown lease token".to_string(),
            })
        }
    };
    let lease = &mut leases[idx];
    let denied = |reason: String| CheckOutcome::Denied { reason };
    if lease.revoked {
        return Ok(denied(format!("lease {} was revoked", lease.id)));
    }
    if now >= lease.expires_at {
        lease.revoked = true; // auto-revoke on expiry
        let id = lease.id.clone();
        save(store, &leases)?;
        return Ok(denied(format!("lease {id} expired (auto-revoked)")));
    }
    if lease.calls_used >= lease.max_calls {
        lease.revoked = true;
        let id = lease.id.clone();
        save(store, &leases)?;
        return Ok(denied(format!(
            "lease {id} exhausted its call budget (auto-revoked)"
        )));
    }
    if !lease
        .scopes
        .iter()
        .any(|g| scope_covers(g, requested_scope))
    {
        return Ok(denied(format!(
            "scope {requested_scope} is outside lease {} scopes {:?}",
            lease.id, lease.scopes
        )));
    }
    lease.calls_used += 1;
    let outcome = CheckOutcome::Allowed {
        lease_id: lease.id.clone(),
        calls_remaining: lease.max_calls - lease.calls_used,
    };
    if lease.calls_used >= lease.max_calls {
        lease.revoked = true; // budget spent: auto-revoke immediately
    }
    save(store, &leases)?;
    Ok(outcome)
}

pub fn revoke(store: &Path, id: Option<&str>, token: Option<&str>) -> Result<String> {
    if id.is_none() && token.is_none() {
        bail!("lease revoke: pass --id or --token");
    }
    let token_hash = token.map(|t| sha256_hex(t.as_bytes()));
    let _lock = StoreLock::acquire(store)?;
    let mut leases = load(store)?;
    let found = leases.iter_mut().find(|l| {
        id.map(|i| i == l.id).unwrap_or(false)
            || token_hash
                .as_deref()
                .map(|h| h == l.token_hash)
                .unwrap_or(false)
    });
    match found {
        Some(lease) => {
            lease.revoked = true;
            let id = lease.id.clone();
            save(store, &leases)?;
            Ok(id)
        }
        None => bail!("lease revoke: no matching lease"),
    }
}

pub fn list(store: &Path) -> Result<Vec<Lease>> {
    load(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "agent-suite-lease-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("leases.json")
    }

    #[test]
    fn scope_glob_matching() {
        assert!(scope_covers("fs:read:src/*", "fs:read:src/main.rs"));
        assert!(scope_covers("fs:read:src/*", "fs:read:src/deep/x.rs")); // * crosses /
        assert!(!scope_covers("fs:read:src/*", "fs:write:src/main.rs"));
        assert!(!scope_covers("fs:read:src/*", "fs:read:etc/passwd"));
        assert!(scope_covers("*:*:*", "net:post:api.example.com/x"));
        assert!(scope_covers("fs:read:src/?.rs", "fs:read:src/a.rs"));
        assert!(!scope_covers("fs:read:src/?.rs", "fs:read:src/ab.rs"));
        assert!(validate_scope("fs:read").is_err());
        assert!(validate_scope("fs::src/*").is_err());
        assert!(validate_scope("fs:read:src/*").is_ok());
    }

    #[test]
    fn issue_check_consume_and_exhaust() {
        let store = temp_store("exhaust");
        let issued = issue(&store, &["fs:read:src/*".into()], 60, 2, 1_000).unwrap();
        // Token is not in the store file; only its hash.
        let raw = std::fs::read_to_string(&store).unwrap();
        assert!(!raw.contains(&issued.token));
        assert!(raw.contains(&issued.lease.token_hash));

        let ok = check(&store, None, Some(&issued.token), "fs:read:src/a.rs", 1_001).unwrap();
        assert_eq!(
            ok,
            CheckOutcome::Allowed {
                lease_id: issued.lease.id.clone(),
                calls_remaining: 1
            }
        );
        // Scope deny consumes nothing.
        let denied = check(
            &store,
            None,
            Some(&issued.token),
            "fs:write:src/a.rs",
            1_001,
        )
        .unwrap();
        assert!(matches!(denied, CheckOutcome::Denied { .. }));
        let ok2 = check(&store, None, Some(&issued.token), "fs:read:src/b.rs", 1_002).unwrap();
        assert!(matches!(
            ok2,
            CheckOutcome::Allowed {
                calls_remaining: 0,
                ..
            }
        ));
        // Budget spent -> auto-revoked.
        let third = check(&store, None, Some(&issued.token), "fs:read:src/c.rs", 1_003).unwrap();
        assert!(matches!(third, CheckOutcome::Denied { .. }));
        assert_eq!(list(&store).unwrap()[0].status(1_003), "revoked");
    }

    #[test]
    fn expiry_and_revoke_and_bad_token() {
        let store = temp_store("expiry");
        let issued = issue(&store, &["tool:call:search".into()], 60, 5, 1_000).unwrap();
        // Expired at exactly expires_at.
        let out = check(&store, None, Some(&issued.token), "tool:call:search", 1_060).unwrap();
        assert!(matches!(out, CheckOutcome::Denied { ref reason } if reason.contains("expired")));
        // Unknown token / id-only.
        assert!(matches!(
            check(&store, None, Some("lease_nope"), "tool:call:search", 1_000).unwrap(),
            CheckOutcome::Denied { .. }
        ));
        assert!(matches!(
            check(
                &store,
                Some(&issued.lease.id),
                None,
                "tool:call:search",
                1_000
            )
            .unwrap(),
            CheckOutcome::Denied { .. }
        ));
        // Revoke path.
        let issued2 = issue(&store, &["tool:call:search".into()], 60, 5, 1_000).unwrap();
        let id = revoke(&store, Some(&issued2.lease.id), None).unwrap();
        assert_eq!(id, issued2.lease.id);
        assert!(matches!(
            check(
                &store,
                None,
                Some(&issued2.token),
                "tool:call:search",
                1_001
            )
            .unwrap(),
            CheckOutcome::Denied { .. }
        ));
        assert!(revoke(&store, Some("missing"), None).is_err());
    }

    #[test]
    fn ttl_and_calls_are_clamped() {
        let store = temp_store("clamp");
        let issued = issue(&store, &["fs:read:*".into()], 999_999, 999_999, 0).unwrap();
        assert_eq!(issued.lease.expires_at, MAX_TTL_SECS);
        assert_eq!(issued.lease.max_calls, MAX_CALLS_CAP);
    }
}
