//! Core logic for `env-ghost`: secret-name validation, the names-only
//! registry, and secret backends.
//!
//! Security invariants:
//! - Secret *values* live only in the OS keychain (or, for the `env`
//!   backend used in CI/tests, the current process environment) and in
//!   the memory of the child process they are injected into.
//! - Values are never written to disk by env-ghost and never printed.
//! - The registry file stores secret *names* only, so `env-ghost list`
//!   works without touching the keychain.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// Keychain service name under which all env-ghost secrets are stored.
pub const KEYCHAIN_SERVICE: &str = "env-ghost";

/// Where secrets are fetched from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// OS keychain (macOS Keychain / Windows Credential Manager /
    /// Linux Secret Service) via the `keyring` crate.
    Keychain,
    /// Current process environment. Intended for CI and tests, where
    /// secrets are already injected by the platform.
    Env,
}

impl std::str::FromStr for Backend {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "keychain" => Ok(Backend::Keychain),
            "env" => Ok(Backend::Env),
            other => bail!("unknown backend `{other}` (expected `keychain` or `env`)"),
        }
    }
}

/// Secret names double as environment variable names.
pub fn validate_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let valid = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        bail!("invalid secret name `{name}` (must be a valid environment variable name)");
    }
    Ok(())
}

/// Fetch one secret value. The caller must treat the returned string as
/// sensitive: inject it, never log it.
pub fn fetch_secret(backend: Backend, name: &str) -> Result<String> {
    validate_name(name)?;
    match backend {
        Backend::Env => std::env::var(name).with_context(|| {
            format!("secret `{name}` is not set in the environment (env backend)")
        }),
        Backend::Keychain => {
            let entry = keyring::Entry::new(KEYCHAIN_SERVICE, name)
                .context("failed to access the OS keychain")?;
            entry.get_password().with_context(|| {
                format!("secret `{name}` not found in the keychain — store it with `env-ghost set {name}`")
            })
        }
    }
}

pub fn store_secret(name: &str, value: &str) -> Result<()> {
    validate_name(name)?;
    let entry =
        keyring::Entry::new(KEYCHAIN_SERVICE, name).context("failed to access the OS keychain")?;
    entry
        .set_password(value)
        .with_context(|| format!("failed to store secret `{name}` in the keychain"))
}

/// Delete from the keychain. Returns false if it was not present.
pub fn delete_secret(name: &str) -> Result<bool> {
    validate_name(name)?;
    let entry =
        keyring::Entry::new(KEYCHAIN_SERVICE, name).context("failed to access the OS keychain")?;
    match entry.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(err) => Err(err).with_context(|| format!("failed to delete secret `{name}`")),
    }
}

/// Names-only registry, persisted as JSON in the config directory.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Registry {
    pub names: Vec<String>,
}

impl Registry {
    pub fn add(&mut self, name: &str) {
        if !self.names.iter().any(|n| n == name) {
            self.names.push(name.to_owned());
            self.names.sort();
        }
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.names.len();
        self.names.retain(|n| n != name);
        self.names.len() != before
    }
}

/// Directory holding the registry. `ENV_GHOST_CONFIG_DIR` overrides it
/// (used by tests); otherwise the platform config dir.
pub fn config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("ENV_GHOST_CONFIG_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("env-ghost");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".config").join("env-ghost")
}

/// Result of checking one secret without exposing its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretStatus {
    pub name: String,
    pub present: bool,
    /// Length only — enough to spot an empty/truncated value, never
    /// the value itself.
    pub value_len: Option<usize>,
}

/// Verify secrets exist (and are non-empty) without printing values.
/// Unlike [`fetch_secret`], a missing secret is reported, not an error.
pub fn check_secrets(backend: Backend, names: &[String]) -> Result<Vec<SecretStatus>> {
    let mut statuses = Vec::new();
    for name in names {
        validate_name(name)?;
        let status = match fetch_secret(backend, name) {
            Ok(value) => SecretStatus {
                name: name.clone(),
                present: !value.is_empty(),
                value_len: Some(value.len()),
            },
            Err(_) => SecretStatus {
                name: name.clone(),
                present: false,
                value_len: None,
            },
        };
        statuses.push(status);
    }
    Ok(statuses)
}

/// Append one audit record (JSON line: unix timestamp, action, secret
/// *names* only — never values) to `path`, creating parent dirs.
pub fn append_audit(path: &std::path::Path, action: &str, names: &[String]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
    }
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = serde_json::json!({
        "ts_unix": timestamp,
        "action": action,
        "secrets": names,
    });
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open audit log {}", path.display()))?;
    writeln!(file, "{record}")
        .with_context(|| format!("failed to write audit log {}", path.display()))
}

/// Audit-log path from `ENV_GHOST_AUDIT_LOG`, if set.
pub fn audit_log_path() -> Option<PathBuf> {
    std::env::var_os("ENV_GHOST_AUDIT_LOG").map(PathBuf::from)
}

pub fn registry_path() -> PathBuf {
    config_dir().join("registry.json")
}

pub fn load_registry(path: &std::path::Path) -> Result<Registry> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .with_context(|| format!("corrupt registry file {}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Registry::default()),
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

pub fn save_registry(path: &std::path::Path, registry: &Registry) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(path, serde_json::to_string_pretty(registry)? + "\n")
        .with_context(|| format!("failed to write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_secret_names() {
        assert!(validate_name("OPENAI_API_KEY").is_ok());
        assert!(validate_name("_PRIVATE").is_ok());
        assert!(validate_name("1BAD").is_err());
        assert!(validate_name("HAS-DASH").is_err());
        assert!(validate_name("").is_err());
        assert!(validate_name("A B").is_err());
    }

    #[test]
    fn registry_tracks_names_only_sorted_and_deduped() {
        let mut registry = Registry::default();
        registry.add("ZEBRA");
        registry.add("ALPHA");
        registry.add("ALPHA");
        assert_eq!(registry.names, ["ALPHA", "ZEBRA"]);
        assert!(registry.remove("ALPHA"));
        assert!(!registry.remove("ALPHA"));
        assert_eq!(registry.names, ["ZEBRA"]);
    }

    #[test]
    fn registry_round_trips_through_disk() {
        let dir = std::env::temp_dir().join(format!("env-ghost-test-{}", std::process::id()));
        let path = dir.join("registry.json");
        let mut registry = Registry::default();
        registry.add("MY_SECRET");
        save_registry(&path, &registry).unwrap();
        assert_eq!(load_registry(&path).unwrap(), registry);
        // The file must contain the name and nothing value-like.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("MY_SECRET"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_registry_loads_as_empty() {
        let path = std::env::temp_dir().join("env-ghost-definitely-missing-registry.json");
        assert_eq!(load_registry(&path).unwrap(), Registry::default());
    }

    #[test]
    fn check_reports_presence_and_length_only() {
        std::env::set_var("ENV_GHOST_CHECK_PRESENT", "abcd");
        std::env::remove_var("ENV_GHOST_CHECK_MISSING");
        let statuses = check_secrets(
            Backend::Env,
            &[
                "ENV_GHOST_CHECK_PRESENT".into(),
                "ENV_GHOST_CHECK_MISSING".into(),
            ],
        )
        .unwrap();
        assert!(statuses[0].present);
        assert_eq!(statuses[0].value_len, Some(4));
        assert!(!statuses[1].present);
        assert_eq!(statuses[1].value_len, None);
        std::env::remove_var("ENV_GHOST_CHECK_PRESENT");
        assert!(check_secrets(Backend::Env, &["1BAD".into()]).is_err());
    }

    #[test]
    fn audit_log_records_names_never_values() {
        let dir = std::env::temp_dir().join(format!("env-ghost-audit-{}", std::process::id()));
        let path = dir.join("audit.jsonl");
        append_audit(&path, "run", &["API_KEY".into()]).unwrap();
        append_audit(&path, "check", &["API_KEY".into(), "TOKEN".into()]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["action"], "run");
        assert_eq!(first["secrets"][0], "API_KEY");
        assert!(first["ts_unix"].as_u64().unwrap() > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_backend_reads_environment_and_errors_cleanly() {
        std::env::set_var("ENV_GHOST_TEST_SECRET", "shh");
        assert_eq!(
            fetch_secret(Backend::Env, "ENV_GHOST_TEST_SECRET").unwrap(),
            "shh"
        );
        std::env::remove_var("ENV_GHOST_TEST_SECRET");
        let err = fetch_secret(Backend::Env, "ENV_GHOST_TEST_SECRET").unwrap_err();
        assert!(err.to_string().contains("ENV_GHOST_TEST_SECRET"));
    }
}
