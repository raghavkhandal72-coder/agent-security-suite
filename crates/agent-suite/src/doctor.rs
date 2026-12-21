//! `agent-suite doctor` — one-shot health check for the whole suite:
//! binaries on PATH (+ versions), `policy.toml` validity, `mcp.lock`
//! status, hash-chained audit verification, and OS keychain backend
//! reachability. Table output; exit nonzero when any check FAILs
//! (missing binaries / unreachable keychain are WARN — a partial
//! install or headless box is usable, just degraded).

use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct DoctorOptions {
    pub path: PathBuf,
    pub policy: Option<PathBuf>,
    pub audit_log: Option<PathBuf>,
    pub lock: Option<PathBuf>,
    /// PATH to search for binaries (default: process PATH). Tests
    /// inject a fixture dir.
    pub path_env: Option<String>,
    /// Skip the keychain probe (tests / known-headless CI).
    pub skip_keychain: bool,
}

pub const BINARIES: [&str; 5] = [
    "mcp-lock",
    "pii-shield",
    "env-ghost",
    "slop-guard",
    "agent-suite",
];

fn find_on_path(name: &str, path_env: &str) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_env) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            // PATHEXT-style: cargo/brew ship .exe, shims are .bat/.cmd.
            for ext in ["exe", "bat", "cmd"] {
                let cand = dir.join(format!("{name}.{ext}"));
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn binary_version(path: &Path) -> Option<String> {
    let output = Command::new(path).arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let first = text.lines().next()?.trim().to_owned();
    (!first.is_empty()).then_some(first)
}

pub fn run_doctor(opts: &DoctorOptions) -> Vec<Check> {
    let mut checks = Vec::new();
    let base = if opts.path.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        opts.path.clone()
    };

    // --- binaries ---
    let path_env = opts
        .path_env
        .clone()
        .unwrap_or_else(|| std::env::var("PATH").unwrap_or_default());
    for name in BINARIES {
        match find_on_path(name, &path_env) {
            Some(found) => {
                let version = binary_version(&found).unwrap_or_else(|| "version unknown".into());
                checks.push(Check {
                    name: format!("binary {name}"),
                    status: Status::Ok,
                    detail: format!("{version} ({})", found.display()),
                });
            }
            None => checks.push(Check {
                name: format!("binary {name}"),
                status: Status::Warn,
                detail: "not on PATH — cargo install / brew install it".into(),
            }),
        }
    }

    // --- policy.toml ---
    let policy_path = opts.policy.clone().or_else(|| {
        let p = base.join("policy.toml");
        p.exists().then_some(p)
    });
    let mut policy = suite_policy::Policy::default();
    match &policy_path {
        Some(p) => match suite_policy::Policy::load(p) {
            Ok(loaded) => {
                policy = loaded;
                checks.push(Check {
                    name: "policy.toml".into(),
                    status: Status::Ok,
                    detail: format!("valid ({})", p.display()),
                });
            }
            Err(e) => checks.push(Check {
                name: "policy.toml".into(),
                status: Status::Fail,
                detail: format!("invalid {}: {e:#}", p.display()),
            }),
        },
        None => checks.push(Check {
            name: "policy.toml".into(),
            status: Status::Warn,
            detail: "none found — defaults apply".into(),
        }),
    }

    // --- mcp.lock ---
    let lock_path = opts.lock.clone().or_else(|| {
        let p = base.join("mcp.lock");
        p.exists().then_some(p)
    });
    match &lock_path {
        Some(p) => match std::fs::read_to_string(p)
            .map_err(anyhow::Error::from)
            .and_then(|t| mcp_lock::Lockfile::from_json(&t))
        {
            Ok(lock) => {
                let surfaces = lock.prompts.is_some() && lock.resources.is_some();
                checks.push(Check {
                    name: "mcp.lock".into(),
                    status: if surfaces { Status::Ok } else { Status::Warn },
                    detail: format!(
                        "{} tools pinned{} ({})",
                        lock.tools.len(),
                        if surfaces {
                            ", prompts+resources pinned"
                        } else {
                            ", prompts/resources NOT pinned — re-run `mcp-lock lock`"
                        },
                        p.display()
                    ),
                });
            }
            Err(e) => checks.push(Check {
                name: "mcp.lock".into(),
                status: Status::Fail,
                detail: format!("invalid {}: {e:#}", p.display()),
            }),
        },
        None => checks.push(Check {
            name: "mcp.lock".into(),
            status: Status::Warn,
            detail: "none found — run `mcp-lock lock`".into(),
        }),
    }

    // --- audit chain ---
    let audit_path = suite_policy::resolve_audit_path(opts.audit_log.clone(), &policy)
        .map(|p| if p.is_absolute() { p } else { base.join(p) })
        .or_else(|| {
            let p = base.join("audit.jsonl");
            p.exists().then_some(p)
        });
    match &audit_path {
        Some(p) if p.exists() => match suite_policy::verify_chain(p) {
            Ok(n) => checks.push(Check {
                name: "audit chain".into(),
                status: Status::Ok,
                detail: format!("verified, {n} entries ({})", p.display()),
            }),
            Err(e) => checks.push(Check {
                name: "audit chain".into(),
                status: Status::Fail,
                detail: format!("{e:#} ({})", p.display()),
            }),
        },
        _ => checks.push(Check {
            name: "audit chain".into(),
            status: Status::Warn,
            detail: "no audit log found".into(),
        }),
    }

    // --- keychain ---
    if opts.skip_keychain {
        checks.push(Check {
            name: "keychain".into(),
            status: Status::Warn,
            detail: "probe skipped (--skip-keychain)".into(),
        });
    } else {
        match env_ghost::keychain_reachable() {
            Ok(()) => checks.push(Check {
                name: "keychain".into(),
                status: Status::Ok,
                detail: "OS keychain backend reachable".into(),
            }),
            Err(e) => checks.push(Check {
                name: "keychain".into(),
                status: Status::Warn,
                detail: format!("unreachable: {e:#} (env-ghost keychain backend degraded)"),
            }),
        }
    }
    checks
}

pub fn has_failures(checks: &[Check]) -> bool {
    checks.iter().any(|c| c.status == Status::Fail)
}

pub fn render_table(checks: &[Check]) -> String {
    let width = checks.iter().map(|c| c.name.len()).max().unwrap_or(0);
    let mut out = String::from("agent-suite doctor\n");
    for check in checks {
        out.push_str(&format!(
            "  [{:<4}] {:<width$}  {}\n",
            check.status.label(),
            check.name,
            check.detail,
            width = width
        ));
    }
    let (ok, warn, fail) = checks
        .iter()
        .fold((0, 0, 0), |(o, w, f), c| match c.status {
            Status::Ok => (o + 1, w, f),
            Status::Warn => (o, w + 1, f),
            Status::Fail => (o, w, f + 1),
        });
    out.push_str(&format!(
        "{ok} ok · {warn} warning(s) · {fail} failure(s)\n"
    ));
    if fail == 0 {
        out.push_str("✓ connected — thank you for using agent-security-suite\n");
    } else {
        out.push_str(
            "✗ action needed — fix the FAIL line(s) above, then re-run `agent-suite doctor`\n",
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "agent-suite-doctor-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn healthy_project_passes_with_warnings_only_for_missing_binaries() {
        let dir = fixture("healthy");
        std::fs::write(dir.join("policy.toml"), "[slop_guard]\noffline = true\n").unwrap();
        let lock = mcp_lock::Lockfile::from_tools(
            vec![],
            &[serde_json::json!({"name":"t","description":"x","inputSchema":{"type":"object"}})],
        )
        .unwrap();
        std::fs::write(dir.join("mcp.lock"), lock.to_json().unwrap()).unwrap();
        suite_policy::append_audit(
            &dir.join("audit.jsonl"),
            "slop-guard",
            "check",
            serde_json::json!({}),
        )
        .unwrap();
        let checks = run_doctor(&DoctorOptions {
            path: dir.clone(),
            path_env: Some(String::new()),
            skip_keychain: true,
            ..Default::default()
        });
        assert!(!has_failures(&checks), "{}", render_table(&checks));
        let table = render_table(&checks);
        assert!(table.contains("[OK  ] policy.toml"), "{table}");
        assert!(table.contains("audit chain"), "{table}");
        assert!(table.contains("[WARN] binary mcp-lock"), "{table}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_policy_and_tampered_audit_fail() {
        let dir = fixture("broken");
        std::fs::write(dir.join("policy.toml"), "[slop_guard]\noffline = maybe\n").unwrap();
        std::fs::write(dir.join("mcp.lock"), "{not json").unwrap();
        std::fs::write(dir.join("audit.jsonl"), "{\"ts\":1,\"tool\":\"x\"}\n").unwrap();
        let checks = run_doctor(&DoctorOptions {
            path: dir.clone(),
            path_env: Some(String::new()),
            skip_keychain: true,
            ..Default::default()
        });
        assert!(has_failures(&checks), "{}", render_table(&checks));
        assert!(checks
            .iter()
            .any(|c| c.name == "policy.toml" && c.status == Status::Fail));
        assert!(checks
            .iter()
            .any(|c| c.name == "mcp.lock" && c.status == Status::Fail));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finds_binary_on_injected_path() {
        let dir = fixture("bin");
        #[cfg(windows)]
        let fake = dir.join("mcp-lock.bat");
        #[cfg(not(windows))]
        let fake = dir.join("mcp-lock");
        #[cfg(windows)]
        std::fs::write(&fake, "@echo off\r\necho mcp-lock 0.2.0\r\n").unwrap();
        #[cfg(not(windows))]
        std::fs::write(&fake, "#!/bin/sh\necho 'mcp-lock 0.2.0'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let checks = run_doctor(&DoctorOptions {
            path: dir.clone(),
            path_env: Some(dir.display().to_string()),
            skip_keychain: true,
            ..Default::default()
        });
        let bin = checks.iter().find(|c| c.name == "binary mcp-lock").unwrap();
        assert_eq!(bin.status, Status::Ok, "{}", bin.detail);
        assert!(bin.detail.contains("mcp-lock 0.2.0"), "{}", bin.detail);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
