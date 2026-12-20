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

/// One parsed `.env` entry. Value is sensitive: never print it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotenvEntry {
    pub name: String,
    pub value: String,
}

/// Parse `.env` contents.
///
/// Supported: blank lines, `#` comments, optional `export ` prefix,
/// `KEY=VALUE`, single-quoted values (literal), double-quoted values
/// (`\n`, `\r`, `\t`, `\\`, `\"`, `\$` escapes), unquoted values with
/// trailing ` # comment` stripped, and multiline single/double-quoted
/// values. Not supported: variable interpolation (`${OTHER}` is kept
/// literal), YAML-style `KEY: value`, and keys with dots/dashes
/// (rejected by [`validate_name`]). Duplicate keys: last wins, matching
/// most dotenv loaders; duplicates are reported via the returned list
/// only once (at the last position's value).
pub fn parse_dotenv(text: &str) -> Result<Vec<DotenvEntry>> {
    let mut entries: Vec<DotenvEntry> = Vec::new();
    let mut lines = text.lines().enumerate().peekable();
    while let Some((idx, raw_line)) = lines.next() {
        let line_no = idx + 1;
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);
        let Some(eq) = line.find('=') else {
            bail!("invalid .env line {line_no}: expected KEY=VALUE");
        };
        let name = line[..eq].trim().to_owned();
        validate_name(&name).with_context(|| format!("invalid .env line {line_no}"))?;
        let mut rest = line[eq + 1..].trim_start().to_owned();
        let value = if let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
            // Possibly multiline quoted value: keep consuming lines
            // until the closing quote appears.
            loop {
                if closing_quote(&rest, quote).is_some() {
                    break;
                }
                match lines.next() {
                    Some((_, next)) => {
                        rest.push('\n');
                        rest.push_str(next);
                    }
                    None => bail!("unterminated quoted value for {name} (line {line_no})"),
                }
            }
            let end = closing_quote(&rest, quote).unwrap();
            let inner = &rest[1..end];
            if quote == '"' {
                unescape_double_quoted(inner)
            } else {
                inner.to_owned()
            }
        } else {
            // Unquoted: strip trailing comment (` #...`).
            let value = match rest.find(" #") {
                Some(pos) => rest[..pos].trim_end(),
                None => rest.trim_end(),
            };
            value.to_owned()
        };
        if let Some(existing) = entries.iter_mut().find(|e| e.name == name) {
            existing.value = value;
        } else {
            entries.push(DotenvEntry { name, value });
        }
    }
    Ok(entries)
}

/// Byte index of the closing quote in `s` (which starts with `quote`),
/// honouring `\"` escapes inside double quotes.
fn closing_quote(s: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if quote == '"' && c == '\\' {
            escaped = true;
            continue;
        }
        if c == quote {
            return Some(i);
        }
    }
    None
}

fn unescape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// Store via the chosen backend. The `env` backend sets the current
/// process environment (CI/tests — values do not persist beyond this
/// process, which is exactly why keychain is the default).
pub fn store_secret_backend(backend: Backend, name: &str, value: &str) -> Result<()> {
    validate_name(name)?;
    match backend {
        Backend::Keychain => store_secret(name, value),
        Backend::Env => {
            std::env::set_var(name, value);
            Ok(())
        }
    }
}

/// Whether a secret already exists in the backend (value not exposed).
pub fn secret_exists(backend: Backend, name: &str) -> bool {
    fetch_secret(backend, name).is_ok()
}

/// Outcome of an import run (names only — never values).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: Vec<String>,
    pub skipped_existing: Vec<String>,
}

/// Import parsed entries into the backend, verifying each by reading
/// it back and comparing. Existing secrets are skipped unless `force`.
/// On any verification failure the whole import errors (callers must
/// not shred the source file in that case).
pub fn import_entries(
    backend: Backend,
    entries: &[DotenvEntry],
    force: bool,
) -> Result<ImportReport> {
    let mut report = ImportReport::default();
    for entry in entries {
        if entry.value.is_empty() {
            bail!("refusing to import empty value for {}", entry.name);
        }
        if !force && secret_exists(backend, &entry.name) {
            report.skipped_existing.push(entry.name.clone());
            continue;
        }
        store_secret_backend(backend, &entry.name, &entry.value)?;
        let read_back = fetch_secret(backend, &entry.name)
            .with_context(|| format!("verification read-back failed for {}", entry.name))?;
        if read_back != entry.value {
            bail!(
                "verification mismatch for {}: stored value does not match .env",
                entry.name
            );
        }
        report.imported.push(entry.name.clone());
    }
    Ok(report)
}

/// Overwrite `path` with zeros, then pseudo-random bytes, fsync, and
/// delete it. Best-effort secure erase: on SSDs/CoW filesystems the
/// old blocks may survive, so this is hygiene, not a guarantee —
/// rotate the secrets if the file may have leaked.
pub fn shred_file(path: &std::path::Path) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let len = std::fs::metadata(path)
        .with_context(|| format!("failed to stat {}", path.display()))?
        .len();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("failed to open {} for shredding", path.display()))?;
    for pass in 0..2 {
        file.seek(SeekFrom::Start(0))?;
        let mut remaining = len;
        // xorshift64 seeded from time+pid for the random pass.
        let mut state = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e3779b97f4a7c15))
            ^ ((std::process::id() as u64) << 32)
            | 1;
        while remaining > 0 {
            let chunk = remaining.min(8192) as usize;
            let mut buf = vec![0u8; chunk];
            if pass == 1 {
                for byte in &mut buf {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *byte = state as u8;
                }
            }
            file.write_all(&buf)?;
            remaining -= chunk as u64;
        }
        file.sync_all()?;
    }
    drop(file);
    std::fs::remove_file(path).with_context(|| format!("failed to delete {}", path.display()))?;
    Ok(())
}

/// Ensure `.gitignore` next to `env_path` ignores the env file's name.
/// Returns true if it added an entry (creating the file if needed).
pub fn ensure_gitignored(env_path: &std::path::Path) -> Result<bool> {
    use std::io::Write;
    let dir = env_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let name = env_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".env".into());
    let gitignore = dir.join(".gitignore");
    let existing = std::fs::read_to_string(&gitignore).unwrap_or_default();
    let covered = existing.lines().any(|l| {
        let l = l.trim();
        l == name || l == format!("/{name}") || l == ".env*" || l == "*.env"
    });
    if covered {
        return Ok(false);
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&gitignore)
        .with_context(|| format!("failed to open {}", gitignore.display()))?;
    if !existing.is_empty() && !existing.ends_with('\n') {
        writeln!(file)?;
    }
    writeln!(file, "{name}")?;
    Ok(true)
}

/// POSIX single-quote escaping for shell export lines.
pub fn shell_escape(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// `export NAME='value'` lines for direnv / `eval`. Values go only
/// to the stdout of the explicit `env-ghost direnv` command.
pub fn direnv_exports(backend: Backend, names: &[String]) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for name in names {
        let value = fetch_secret(backend, name)?;
        lines.push(format!("export {name}={}", shell_escape(&value)));
    }
    Ok(lines)
}

/// Is the OS keychain backend reachable? A missing probe entry means
/// reachable; any other error means the backend is unavailable
/// (headless Linux without Secret Service, locked keychain, ...).
pub fn keychain_reachable() -> Result<()> {
    let entry = keyring::Entry::new(KEYCHAIN_SERVICE, "__env_ghost_probe__")
        .context("failed to access the OS keychain")?;
    match entry.get_password() {
        Ok(_) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(err) => Err(err).context("OS keychain backend unavailable"),
    }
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
    #[test]
    fn parse_dotenv_handles_real_world_shapes() {
        let entries = parse_dotenv(
            "# comment\n\
             export API_KEY=abc123\n\
             QUOTED=\"hello world\" # trailing\n\
             SINGLE='literal $NOT_INTERPOLATED'\n\
             EMPTY_OK=\n\
             SPACED = spaced value   # note\n\
             ESCAPED=\"line1\\nline2\"\n\
             MULTI=\"first\nsecond\"\n\
             API_KEY=overridden\n",
        )
        .unwrap();
        let get = |n: &str| entries.iter().find(|e| e.name == n).unwrap().value.clone();
        assert_eq!(get("API_KEY"), "overridden");
        assert_eq!(get("QUOTED"), "hello world");
        assert_eq!(get("SINGLE"), "literal $NOT_INTERPOLATED");
        assert_eq!(get("EMPTY_OK"), "");
        assert_eq!(get("SPACED"), "spaced value");
        assert_eq!(get("ESCAPED"), "line1\nline2");
        assert_eq!(get("MULTI"), "first\nsecond");
        assert_eq!(entries.len(), 7);
        assert!(parse_dotenv("NO_EQUALS_HERE").is_err());
        assert!(parse_dotenv("1BAD=x").is_err());
        assert!(parse_dotenv("A=\"unterminated").is_err());
    }

    #[test]
    fn import_verifies_and_skips_existing_unless_forced() {
        std::env::remove_var("ENV_GHOST_IMPORT_A");
        std::env::set_var("ENV_GHOST_IMPORT_B", "old");
        let entries = parse_dotenv("ENV_GHOST_IMPORT_A=new-a\nENV_GHOST_IMPORT_B=new-b\n").unwrap();
        let report = import_entries(Backend::Env, &entries, false).unwrap();
        assert_eq!(report.imported, ["ENV_GHOST_IMPORT_A"]);
        assert_eq!(report.skipped_existing, ["ENV_GHOST_IMPORT_B"]);
        assert_eq!(std::env::var("ENV_GHOST_IMPORT_B").unwrap(), "old");
        let report = import_entries(Backend::Env, &entries, true).unwrap();
        assert_eq!(report.imported.len(), 2);
        assert_eq!(std::env::var("ENV_GHOST_IMPORT_B").unwrap(), "new-b");
        std::env::remove_var("ENV_GHOST_IMPORT_A");
        std::env::remove_var("ENV_GHOST_IMPORT_B");
        let empty = parse_dotenv("ENV_GHOST_IMPORT_C=\n").unwrap();
        assert!(import_entries(Backend::Env, &empty, true).is_err());
    }

    #[test]
    fn shred_deletes_and_gitignore_is_ensured() {
        let dir = std::env::temp_dir().join(format!("env-ghost-shred-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let env_path = dir.join(".env");
        std::fs::write(&env_path, "SECRET=shh\n").unwrap();
        assert!(ensure_gitignored(&env_path).unwrap());
        assert!(!ensure_gitignored(&env_path).unwrap());
        assert!(std::fs::read_to_string(dir.join(".gitignore"))
            .unwrap()
            .contains(".env"));
        shred_file(&env_path).unwrap();
        assert!(!env_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_escape_and_direnv_exports() {
        assert_eq!(shell_escape("plain"), "'plain'");
        assert_eq!(shell_escape("a'b"), "'a'\\''b'");
        assert_eq!(shell_escape("$(rm -rf /)"), "'$(rm -rf /)'");
        std::env::set_var("ENV_GHOST_DIRENV_TEST", "s3cr3t'val");
        let lines = direnv_exports(Backend::Env, &["ENV_GHOST_DIRENV_TEST".into()]).unwrap();
        assert_eq!(lines, ["export ENV_GHOST_DIRENV_TEST='s3cr3t'\\''val'"]);
        std::env::remove_var("ENV_GHOST_DIRENV_TEST");
    }
}
