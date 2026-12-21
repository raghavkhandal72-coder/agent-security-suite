//! Shared `policy.toml` (Policy-as-Code) parsing and the hash-chained,
//! tamper-evident audit log used by every agent-security-suite tool.
//!
//! The TOML parser intentionally supports only the subset the policy
//! schema needs — `[section]` headers, `key = value` with booleans,
//! integers, quoted strings, and arrays of quoted strings, plus `#`
//! comments. Unknown sections/keys are rejected so a typo in a security
//! policy fails loudly instead of silently doing nothing.

pub mod alert;
pub use alert::{alert_from_env, AlertConfig};

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// One parsed `policy.toml`. Every field is optional; CLI flags always
/// override policy values.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Policy {
    pub mcp_lock: McpLockPolicy,
    pub pii_shield: PiiShieldPolicy,
    pub slop_guard: SlopGuardPolicy,
    pub audit: AuditPolicy,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct McpLockPolicy {
    /// When false, schema mismatches warn instead of failing (default true).
    pub block_schema_changes: Option<bool>,
    pub allow_added: Option<bool>,
    pub allow_removed: Option<bool>,
    /// Enforcement preset: "strict" | "balanced" | "relaxed"
    /// (validated at parse time; CLI `--preset` overrides this,
    /// which overrides the preset stored in the lockfile).
    pub preset: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct PiiShieldPolicy {
    /// Built-in categories to redact, e.g. `["SECRET", "EMAIL"]`.
    /// Empty/absent = all categories.
    pub redact: Vec<String>,
    pub patterns_file: Option<PathBuf>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct SlopGuardPolicy {
    pub min_package_age_days: Option<u64>,
    pub min_downloads: Option<u64>,
    /// Report blocked packages but exit 0.
    pub warn_only: Option<bool>,
    pub allowlist: Option<PathBuf>,
    pub offline: Option<bool>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct AuditPolicy {
    pub log_path: Option<PathBuf>,
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read policy {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("invalid policy {}", path.display()))
    }

    /// Load if a path was given, else an empty policy.
    pub fn load_opt(path: Option<&Path>) -> Result<Self> {
        match path {
            Some(p) => Self::load(p),
            None => Ok(Self::default()),
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut policy = Policy::default();
        let mut section = String::new();
        for (lineno, raw) in text.lines().enumerate() {
            let line = strip_comment(raw).trim().to_owned();
            if line.is_empty() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = name.trim().to_owned();
                match section.as_str() {
                    "mcp_lock" | "pii_shield" | "slop_guard" | "audit" => {}
                    other => bail!("line {}: unknown policy section [{other}]", lineno + 1),
                }
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .with_context(|| format!("line {}: expected `key = value`", lineno + 1))?;
            let key = key.trim();
            let value = value.trim();
            let ctx = || format!("line {}: [{section}] {key}", lineno + 1);
            match (section.as_str(), key) {
                ("mcp_lock", "block_schema_changes") => {
                    policy.mcp_lock.block_schema_changes = Some(parse_bool(value).context(ctx())?)
                }
                ("mcp_lock", "allow_added") => {
                    policy.mcp_lock.allow_added = Some(parse_bool(value).context(ctx())?)
                }
                ("mcp_lock", "allow_removed") => {
                    policy.mcp_lock.allow_removed = Some(parse_bool(value).context(ctx())?)
                }
                ("mcp_lock", "preset") => {
                    let preset = parse_string(value).context(ctx())?;
                    match preset.as_str() {
                        "strict" | "balanced" | "relaxed" => {
                            policy.mcp_lock.preset = Some(preset)
                        }
                        other => bail!(
                            "line {}: [mcp_lock] preset must be strict|balanced|relaxed, got `{other}`",
                            lineno + 1
                        ),
                    }
                }
                ("pii_shield", "redact") => {
                    policy.pii_shield.redact = parse_string_array(value)
                        .context(ctx())?
                        .into_iter()
                        .map(|s| s.to_ascii_uppercase())
                        .collect()
                }
                ("pii_shield", "patterns_file") => {
                    policy.pii_shield.patterns_file =
                        Some(PathBuf::from(parse_string(value).context(ctx())?))
                }
                ("slop_guard", "min_package_age_days") => {
                    policy.slop_guard.min_package_age_days = Some(parse_u64(value).context(ctx())?)
                }
                ("slop_guard", "min_downloads") => {
                    policy.slop_guard.min_downloads = Some(parse_u64(value).context(ctx())?)
                }
                ("slop_guard", "warn_only") => {
                    policy.slop_guard.warn_only = Some(parse_bool(value).context(ctx())?)
                }
                ("slop_guard", "offline") => {
                    policy.slop_guard.offline = Some(parse_bool(value).context(ctx())?)
                }
                ("slop_guard", "allowlist") => {
                    policy.slop_guard.allowlist =
                        Some(PathBuf::from(parse_string(value).context(ctx())?))
                }
                ("audit", "log_path") => {
                    policy.audit.log_path = Some(PathBuf::from(parse_string(value).context(ctx())?))
                }
                ("", _) => bail!("line {}: key `{key}` outside any [section]", lineno + 1),
                _ => bail!("line {}: unknown policy key [{section}] {key}", lineno + 1),
            }
        }
        Ok(policy)
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_string = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_string = !in_string,
            '#' if !in_string => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_bool(v: &str) -> Result<bool> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => bail!("expected true/false, got `{v}`"),
    }
}

fn parse_u64(v: &str) -> Result<u64> {
    v.parse::<u64>()
        .with_context(|| format!("expected a non-negative integer, got `{v}`"))
}

fn parse_string(v: &str) -> Result<String> {
    let inner = v
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .with_context(|| format!("expected a quoted string, got `{v}`"))?;
    Ok(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
}

fn parse_string_array(v: &str) -> Result<Vec<String>> {
    let inner = v
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .with_context(|| format!("expected an array like [\"A\", \"B\"], got `{v}`"))?;
    if inner.trim().is_empty() {
        return Ok(Vec::new());
    }
    inner
        .split(',')
        .map(|item| parse_string(item.trim()))
        .collect()
}

// ---------------------------------------------------------------------------
// Hash-chained tamper-evident audit log (JSON Lines).
//
// Each entry: {ts, tool, event, details, prev_hash, hash} where
// hash = SHA256(prev_hash + "\n" + canonical_json(entry_without_hash)).
// Editing, deleting, or reordering any past entry breaks every later
// hash, which `verify_chain` detects. Callers must only pass details
// that are safe to persist (counts, names, package names — never secret
// values or raw PII).
// ---------------------------------------------------------------------------

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn sha256_hex(data: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn entry_hash(prev_hash: &str, entry_without_hash: &Value) -> String {
    // serde_json::Value objects serialize with sorted keys (no
    // preserve_order feature), so this canonical form is stable.
    sha256_hex(&format!("{prev_hash}\n{entry_without_hash}"))
}

fn last_hash(path: &Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => match text.lines().rev().find(|l| !l.trim().is_empty()) {
            Some(line) => {
                let entry: Value = serde_json::from_str(line).with_context(|| {
                    format!("audit log {} has a corrupt last entry", path.display())
                })?;
                entry["hash"]
                    .as_str()
                    .map(str::to_owned)
                    .with_context(|| format!("audit log {} last entry has no hash", path.display()))
            }
            None => Ok(GENESIS_HASH.to_owned()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(GENESIS_HASH.to_owned()),
        Err(e) => Err(e).with_context(|| format!("failed to read audit log {}", path.display())),
    }
}

/// Append one hash-chained entry. Returns the new entry's hash.
pub fn append_audit(path: &Path, tool: &str, event: &str, details: Value) -> Result<String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
    }
    let prev_hash = last_hash(path)?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut entry = json!({
        "ts": ts,
        "tool": tool,
        "event": event,
        "details": details,
        "prev_hash": prev_hash,
    });
    let hash = entry_hash(&prev_hash, &entry);
    entry["hash"] = json!(hash);
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open audit log {}", path.display()))?;
    writeln!(file, "{entry}")
        .with_context(|| format!("failed to write audit log {}", path.display()))?;
    Ok(hash)
}

/// Append if a path is configured; failures are returned, not swallowed.
pub fn append_audit_opt(
    path: Option<&Path>,
    tool: &str,
    event: &str,
    details: Value,
) -> Result<()> {
    if let Some(path) = path {
        append_audit(path, tool, event, details)?;
    }
    Ok(())
}

/// Validate the whole chain. Returns the number of entries.
pub fn verify_chain(path: &Path) -> Result<usize> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read audit log {}", path.display()))?;
    let mut prev_hash = GENESIS_HASH.to_owned();
    let mut count = 0usize;
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut entry: Value = serde_json::from_str(line)
            .with_context(|| format!("audit log line {} is not valid JSON", i + 1))?;
        let recorded_prev = entry["prev_hash"].as_str().unwrap_or_default().to_owned();
        if recorded_prev != prev_hash {
            bail!(
                "audit chain broken at line {}: prev_hash does not match the previous entry (entry deleted, inserted, or reordered)",
                i + 1
            );
        }
        let recorded_hash = entry["hash"].as_str().unwrap_or_default().to_owned();
        if let Value::Object(map) = &mut entry {
            map.remove("hash");
        }
        if entry_hash(&prev_hash, &entry) != recorded_hash {
            bail!(
                "audit chain broken at line {}: entry contents were modified after writing (tamper detected)",
                i + 1
            );
        }
        prev_hash = recorded_hash;
        count += 1;
    }
    Ok(count)
}

/// Convenience: resolve audit path = CLI flag, else policy `[audit]`.
pub fn resolve_audit_path(cli: Option<PathBuf>, policy: &Policy) -> Option<PathBuf> {
    cli.or_else(|| policy.audit.log_path.clone())
}

/// Counts map → JSON object (for pii-shield audit details).
pub fn counts_json(counts: &BTreeMap<String, usize>) -> Value {
    json!(counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("suite-policy-test-{}-{name}", std::process::id()))
    }

    #[test]
    fn parses_full_policy() {
        let p = Policy::parse(
            r#"
            # team policy
            [mcp_lock]
            block_schema_changes = true
            allow_added = false
            preset = "balanced"

            [pii_shield]
            redact = ["SECRET", "email"]
            patterns_file = "patterns.txt"

            [slop_guard]
            min_package_age_days = 45
            warn_only = true
            offline = true

            [audit]
            log_path = "audit.jsonl" # trailing comment
            "#,
        )
        .unwrap();
        assert_eq!(p.mcp_lock.block_schema_changes, Some(true));
        assert_eq!(p.mcp_lock.allow_added, Some(false));
        assert_eq!(p.mcp_lock.preset.as_deref(), Some("balanced"));
        assert_eq!(p.pii_shield.redact, vec!["SECRET", "EMAIL"]);
        assert_eq!(
            p.pii_shield.patterns_file.as_deref(),
            Some(Path::new("patterns.txt"))
        );
        assert_eq!(p.slop_guard.min_package_age_days, Some(45));
        assert_eq!(p.slop_guard.warn_only, Some(true));
        assert_eq!(p.audit.log_path.as_deref(), Some(Path::new("audit.jsonl")));
    }

    #[test]
    fn rejects_unknown_keys_and_bad_values() {
        assert!(Policy::parse("[mcp_lock]\nallow_everything = true").is_err());
        assert!(Policy::parse("[nope]\nx = 1").is_err());
        assert!(Policy::parse("allow_added = true").is_err());
        assert!(Policy::parse("[slop_guard]\nmin_package_age_days = -1").is_err());
        assert!(Policy::parse("[pii_shield]\nredact = [SECRET]").is_err());
        assert!(Policy::parse("[mcp_lock]\npreset = \"yolo\"").is_err());
        assert!(Policy::parse("[mcp_lock]\npreset = relaxed").is_err());
    }

    #[test]
    fn audit_chain_appends_and_verifies() {
        let path = temp_path("chain.jsonl");
        let _ = std::fs::remove_file(&path);
        append_audit(&path, "mcp-lock", "verify_ok", json!({"tools": 3})).unwrap();
        append_audit(&path, "slop-guard", "check", json!({"blocked": 1})).unwrap();
        append_audit(
            &path,
            "pii-shield",
            "filter",
            json!({"counts": {"EMAIL": 1}}),
        )
        .unwrap();
        assert_eq!(verify_chain(&path).unwrap(), 3);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_chain_detects_tampering_and_deletion() {
        let path = temp_path("tamper.jsonl");
        let _ = std::fs::remove_file(&path);
        append_audit(
            &path,
            "mcp-lock",
            "verify_blocked",
            json!({"changed": ["a"]}),
        )
        .unwrap();
        append_audit(&path, "mcp-lock", "verify_ok", json!({"tools": 1})).unwrap();

        // Tamper: rewrite history to hide the blocked event.
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("verify_blocked", "verify_ok")).unwrap();
        assert!(verify_chain(&path).is_err());

        // Deletion: drop the first entry entirely.
        let _ = std::fs::remove_file(&path);
        append_audit(&path, "a", "one", json!({})).unwrap();
        append_audit(&path, "a", "two", json!({})).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let second = text.lines().nth(1).unwrap().to_owned();
        std::fs::write(&path, second + "\n").unwrap();
        assert!(verify_chain(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
