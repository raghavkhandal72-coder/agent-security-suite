//! `agent-suite tui [PATH]` — human-only dashboard. Restores the
//! terminal on exit and on panic; refuses non-TTY runs clearly.

use std::io::{self, IsTerminal};
use std::path::PathBuf;

use agent_suite::{ensure_tty, load, render, App, LoadOptions};
use anyhow::Result;
use clap::{Parser, Subcommand};
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

#[derive(Parser)]
#[command(
    name = "agent-suite",
    version,
    about = "agent-security-suite dashboard"
)]
struct Cli {
    /// Reverse-Uno Tarpit (opt-in, off by default): read stdin (or
    /// --file); benign input passes through unchanged (exit 0), but
    /// prompt-injection patterns get a bounded maze of synthetic
    /// CANARY-FAKE decoys instead of real content (exit 1). Hard
    /// caps: --rounds clamped to 1..=50, --max-bytes to 1..=65536.
    /// Equivalent to the `tarpit` subcommand.
    #[arg(long)]
    tarpit: bool,
    /// Tarpit input file (default: stdin). Requires --tarpit.
    #[arg(long, requires = "tarpit")]
    file: Option<PathBuf>,
    /// Tarpit decoy rounds when triggered (default 5, hard max 50).
    #[arg(long, requires = "tarpit")]
    rounds: Option<usize>,
    /// Tarpit decoy-payload byte budget (default 8192, hard max 65536).
    #[arg(long, requires = "tarpit")]
    max_bytes: Option<usize>,
    /// Tarpit seed: same seed ⇒ identical canary maze.
    #[arg(long, requires = "tarpit")]
    seed: Option<u64>,
    /// Tarpit: report detection only, emit no decoys.
    #[arg(long, requires = "tarpit")]
    detect_only: bool,
    /// Tarpit: print machine-readable JSON (audit line stays on stderr).
    #[arg(long, requires = "tarpit")]
    json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Open the 2-pane TUI dashboard (findings | policy/lock/audit).
    Tui {
        /// Project directory (or manifest file) to inspect.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// policy.toml path (default: <PATH>/policy.toml if present).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Audit JSONL path (default: policy [audit] or <PATH>/audit.jsonl).
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// mcp.lock path (default: <PATH>/mcp.lock if present).
        #[arg(long)]
        lock: Option<PathBuf>,
    },
    /// Health check: binaries on PATH, policy.toml, mcp.lock,
    /// audit chain, keychain. Exits nonzero on failures.
    /// 30-second demo: inspect a bundled sample project (typosquat
    /// dependency + policy) and print findings. Exit 0.
    Demo,
    Doctor {
        /// Project directory to inspect.
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        audit_log: Option<PathBuf>,
        #[arg(long)]
        lock: Option<PathBuf>,
        /// Skip the OS keychain probe (headless CI).
        #[arg(long)]
        skip_keychain: bool,
        /// Ring/alert on failure: bell,desktop,webhook (opt-in;
        /// webhook URL from AGENT_SUITE_ALERT_WEBHOOK).
        #[arg(long)]
        alert: Option<String>,
        /// Shorthand for --alert bell (terminal ring on failure).
        #[arg(long)]
        sound: bool,
    },
    /// One-command setup: preset policy.toml + .gitignore secret
    /// entries + next-steps checklist. Never overwrites existing
    /// files without --force; never fabricates an mcp.lock.
    Init {
        /// Project directory to set up (created if missing).
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Enforcement preset: strict, balanced (default), relaxed.
        #[arg(long, default_value = "balanced", value_parser = ["strict", "balanced", "relaxed"])]
        preset: String,
        /// Replace an existing policy.toml.
        #[arg(long)]
        force: bool,
        /// Print what would change without writing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// One shareable security-posture report: doctor checks,
    /// mcp.lock, policy.toml, audit chain, slop-guard findings.
    /// Exits nonzero when the posture needs action.
    Report {
        /// Project directory to inspect.
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        audit_log: Option<PathBuf>,
        #[arg(long)]
        lock: Option<PathBuf>,
        /// Skip the OS keychain probe (headless CI).
        #[arg(long)]
        skip_keychain: bool,
        /// Write a self-contained HTML report to this file.
        #[arg(long)]
        html: Option<PathBuf>,
        /// Prior report JSON for score history and changes (repeat up to 12 times).
        #[arg(long, requires = "html", value_name = "REPORT.json")]
        baseline: Vec<PathBuf>,
        /// Print machine-readable JSON instead of the text summary.
        #[arg(long)]
        json: bool,
    },
    /// Reverse-Uno Tarpit: if stdin/file input matches prompt-
    /// injection patterns, emit a bounded maze of synthetic decoys
    /// (CANARY-FAKE markers, example.invalid) instead of a plain
    /// block. Benign input passes through unchanged (exit 0);
    /// triggered input exits 1. Hard caps: rounds 1..=50,
    /// decoy bytes 1..=65536 — never infinite. Use only on systems
    /// you own. (Same as the top-level --tarpit flag.)
    Tarpit {
        /// Input file to inspect (default: read stdin).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Decoy rounds to emit when triggered (default 5, clamped 1..=50).
        #[arg(long, default_value_t = agent_suite::tarpit::DEFAULT_ROUNDS)]
        rounds: usize,
        /// Decoy-payload byte budget (default 8192, clamped 1..=65536).
        #[arg(long, default_value_t = agent_suite::tarpit::DEFAULT_MAX_BYTES)]
        max_bytes: usize,
        /// Seed for deterministic canary markers (same seed, same maze).
        #[arg(long, default_value_t = agent_suite::tarpit::DEFAULT_SEED)]
        seed: u64,
        /// Only report detection; emit no decoys.
        #[arg(long)]
        detect_only: bool,
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// OS-level sandbox (Linux): run a command under a Landlock
    /// filesystem allowlist (+ fresh network namespace with
    /// --deny-net) so it cannot touch /etc/passwd, ~/.ssh, or the
    /// network at kernel level. Fails closed — the command does
    /// not run — when enforcement is unavailable, unless
    /// --best-effort is passed (loud warnings, degraded). Default
    /// allowlist: system dirs read+exec, cwd read+write, /dev
    /// basics; everything else is inaccessible. --deny-path
    /// subtracts from an allowed parent. Non-Linux: dry-run only.
    Sandbox {
        /// Block all network (network namespace + Landlock TCP deny).
        #[arg(long)]
        deny_net: bool,
        /// Path the child must not access (repeatable).
        #[arg(long = "deny-path")]
        deny_paths: Vec<PathBuf>,
        /// Extra path granted read+write (repeatable).
        #[arg(long = "allow-path")]
        allow_paths: Vec<PathBuf>,
        /// Working directory (default: current; granted read+write).
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Do not grant the working directory.
        #[arg(long)]
        no_cwd: bool,
        /// Print the resolved policy + enforcement availability; run nothing.
        #[arg(long)]
        dry_run: bool,
        /// Run degraded with warnings instead of failing closed.
        #[arg(long)]
        best_effort: bool,
        /// Append a hash-chained audit entry to this ledger file.
        #[arg(long = "sign-ledger")]
        sign_ledger: Option<PathBuf>,
        /// Command to run, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Shadow-Run Twin: run the command in an isolated copy of the
    /// workdir (bounded copy, symlinks not followed) and print the
    /// exact blast diff — created/modified/deleted files — plus
    /// captured output. The real workdir is never touched. Network
    /// is cut via network namespace where available and reported
    /// honestly when it is not. (Alias: `agent-suite --shadow …`.)
    Shadow {
        /// Directory to shadow-copy (default: current).
        #[arg(long, default_value = ".")]
        workdir: PathBuf,
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Refuse to copy more than this many files.
        #[arg(long, default_value_t = agent_suite::shadow::DEFAULT_MAX_FILES)]
        max_files: usize,
        /// Refuse to copy more than this many bytes.
        #[arg(long, default_value_t = agent_suite::shadow::DEFAULT_MAX_BYTES)]
        max_bytes: u64,
        /// Kill the shadow command after this many seconds.
        #[arg(long, default_value_t = agent_suite::shadow::DEFAULT_TIMEOUT_SECS)]
        timeout_secs: u64,
        /// Include .git in the shadow copy (skipped by default).
        #[arg(long)]
        include_git: bool,
        /// Clear inherited environment (PATH kept).
        #[arg(long)]
        clear_env: bool,
        /// Keep the shadow copy instead of deleting it.
        #[arg(long)]
        keep: bool,
        /// Exit 1 when the blast diff is non-empty (CI gate).
        #[arg(long)]
        fail_on_change: bool,
        /// Append a hash-chained audit entry to this ledger file.
        #[arg(long = "sign-ledger")]
        sign_ledger: Option<PathBuf>,
        /// Command to shadow-run, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Ephemeral capability leases: time-boxed, scoped, call-counted
    /// permissions (fs:read:src/* for 60s / 5 calls) instead of
    /// permanent access. Token shown once, stored hashed.
    /// (Alias: `agent-suite --lease …`.)
    Lease {
        #[command(subcommand)]
        action: LeaseAction,
    },
    /// Verify the tamper-evident hash-chained audit ledger
    /// (alias of `mcp-lock audit-verify`): editing, deleting, or
    /// reordering any entry makes verification fail. Exit 1 on
    /// tamper or unreadable ledger.
    VerifyLedger {
        /// Ledger JSONL path.
        #[arg(long, default_value = "audit.jsonl")]
        audit_log: PathBuf,
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum LeaseAction {
    /// Issue a lease; the bearer token is printed exactly once.
    Issue {
        /// Granted scope kind:action:resource-glob (repeatable).
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        /// Lifetime in seconds (clamped 1..=86400).
        #[arg(long, default_value_t = agent_suite::lease::DEFAULT_TTL_SECS)]
        ttl_secs: u64,
        /// Maximum successful checks (clamped 1..=10000).
        #[arg(long, default_value_t = agent_suite::lease::DEFAULT_MAX_CALLS)]
        max_calls: u64,
        /// Lease store JSON path (default ./.agent-suite-leases.json
        /// or $AGENT_SUITE_LEASE_STORE).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Print machine-readable JSON (includes the one-time token).
        #[arg(long)]
        json: bool,
        /// Append a hash-chained audit entry to this ledger file.
        #[arg(long = "sign-ledger")]
        sign_ledger: Option<PathBuf>,
    },
    /// Check a lease against a requested scope; success consumes
    /// one call. Exit 1 when denied (expired/exhausted/out-of-scope).
    Check {
        /// Lease id (optional; token is the credential).
        #[arg(long)]
        id: Option<String>,
        /// Bearer token from `lease issue`.
        #[arg(long)]
        token: Option<String>,
        /// Requested scope kind:action:resource.
        #[arg(long, required = true)]
        scope: String,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        /// Append a hash-chained audit entry to this ledger file.
        #[arg(long = "sign-ledger")]
        sign_ledger: Option<PathBuf>,
    },
    /// Revoke a lease immediately.
    Revoke {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        store: Option<PathBuf>,
        /// Append a hash-chained audit entry to this ledger file.
        #[arg(long = "sign-ledger")]
        sign_ledger: Option<PathBuf>,
    },
    /// List leases (ids, scopes, status — never tokens/hashes).
    List {
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// RAII terminal restore: runs on normal exit, early return, and
/// unwind. The panic hook below covers panics in the event loop.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = io::stdout().execute(LeaveAlternateScreen);
    }
}

fn main() -> Result<()> {
    let argv: Vec<String> = std::env::args().collect();
    if let Some(code) = agent_suite::sandbox::netns_probe_main(&argv) {
        std::process::exit(code);
    }
    // Flag aliases: --shadow/--sandbox/--lease == subcommand forms.
    let argv: Vec<String> = argv
        .into_iter()
        .enumerate()
        .map(|(i, a)| {
            if i == 1 {
                match a.as_str() {
                    "--shadow" => "shadow".to_string(),
                    "--sandbox" => "sandbox".to_string(),
                    "--lease" => "lease".to_string(),
                    _ => a,
                }
            } else {
                a
            }
        })
        .collect();
    if argv.get(1).map(|s| s.as_str()) == Some("completions") {
        use clap::CommandFactory;
        let shell: clap_complete::Shell = std::env::args()
            .nth(2)
            .as_deref()
            .unwrap_or("bash")
            .parse()
            .unwrap_or(clap_complete::Shell::Bash);
        clap_complete::generate(
            shell,
            &mut Cli::command(),
            "agent-suite",
            &mut std::io::stdout(),
        );
        return Ok(());
    }
    let cli = Cli::parse_from(argv);
    if cli.tarpit {
        if cli.command.is_some() {
            anyhow::bail!("--tarpit cannot be combined with a subcommand");
        }
        return run_tarpit(
            cli.file,
            agent_suite::tarpit::TarpitOptions {
                rounds: cli.rounds.unwrap_or(agent_suite::tarpit::DEFAULT_ROUNDS),
                max_bytes: cli
                    .max_bytes
                    .unwrap_or(agent_suite::tarpit::DEFAULT_MAX_BYTES),
                seed: cli.seed.unwrap_or(agent_suite::tarpit::DEFAULT_SEED),
                detect_only: cli.detect_only,
            },
            cli.json,
        );
    }
    match cli.command {
        None => {
            use clap::CommandFactory;
            Cli::command().print_help()?;
            println!();
            anyhow::bail!("no subcommand given (try `agent-suite --tarpit` or `agent-suite tui .`)")
        }
        Some(Command::Tui {
            path,
            policy,
            audit_log,
            lock,
        }) => run_tui(LoadOptions {
            path,
            policy,
            audit_log,
            lock,
        }),
        Some(Command::Demo) => run_demo(),
        Some(Command::Doctor {
            path,
            policy,
            audit_log,
            lock,
            skip_keychain,
            alert,
            sound,
        }) => {
            let checks = agent_suite::doctor::run_doctor(&agent_suite::doctor::DoctorOptions {
                path,
                policy,
                audit_log,
                lock,
                path_env: None,
                skip_keychain,
            });
            print!("{}", agent_suite::doctor::render_table(&checks));
            if agent_suite::doctor::has_failures(&checks) {
                let spec = if sound {
                    "bell".to_string()
                } else {
                    alert.clone().unwrap_or_default()
                };
                let cfg = if spec.is_empty() {
                    suite_policy::AlertConfig::from_env()
                } else {
                    suite_policy::AlertConfig::parse(
                        &spec,
                        std::env::var("AGENT_SUITE_ALERT_WEBHOOK").ok(),
                    )
                };
                for line in cfg.notify("doctor-failure", "agent-suite doctor found failures") {
                    eprintln!("agent-suite alert [doctor-failure] {line}");
                }
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Command::Init {
            path,
            preset,
            force,
            dry_run,
        }) => {
            let report = agent_suite::init::run_init(&agent_suite::init::InitOptions {
                path,
                preset: agent_suite::init::Preset::parse(&preset)?,
                force,
                dry_run,
            })?;
            print!("{}", agent_suite::init::render_report(&report));
            Ok(())
        }
        Some(Command::Report {
            path,
            policy,
            audit_log,
            lock,
            skip_keychain,
            html,
            baseline,
            json,
        }) => {
            let report = agent_suite::report::build_report(&agent_suite::report::ReportOptions {
                path,
                policy,
                audit_log,
                lock,
                skip_keychain,
                path_env: None,
            });
            if let Some(file) = &html {
                std::fs::write(
                    file,
                    agent_suite::report::render_dashboard(&report, &baseline)?,
                )?;
                println!("report written to {}", file.display());
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&agent_suite::report::to_json(&report))?
                );
            } else if html.is_none() {
                print!("{}", agent_suite::report::render_text(&report));
            } else {
                println!(
                    "posture score: {}/100 (grade {}){}",
                    report.score,
                    report.grade,
                    if report.needs_action() {
                        " — ACTION NEEDED"
                    } else {
                        ""
                    }
                );
                println!("✓ connected — thank you for using agent-security-suite");
            }
            if report.needs_action() {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Command::Tarpit {
            file,
            rounds,
            max_bytes,
            seed,
            detect_only,
            json,
        }) => run_tarpit(
            file,
            agent_suite::tarpit::TarpitOptions {
                rounds,
                max_bytes,
                seed,
                detect_only,
            },
            json,
        ),
        Some(Command::Sandbox {
            deny_net,
            deny_paths,
            allow_paths,
            cwd,
            no_cwd,
            dry_run,
            best_effort,
            sign_ledger,
            command,
        }) => run_sandbox(
            agent_suite::sandbox::SandboxPolicy {
                deny_net,
                deny_paths,
                allow_paths,
                cwd,
                no_cwd,
                best_effort,
            },
            dry_run,
            sign_ledger,
            command,
        ),
        Some(Command::Shadow {
            workdir,
            json,
            max_files,
            max_bytes,
            timeout_secs,
            include_git,
            clear_env,
            keep,
            fail_on_change,
            sign_ledger,
            command,
        }) => run_shadow_cmd(
            agent_suite::shadow::ShadowOptions {
                workdir,
                max_files,
                max_bytes,
                timeout_secs,
                include_git,
                clear_env,
                keep,
            },
            json,
            fail_on_change,
            sign_ledger,
            command,
        ),
        Some(Command::Lease { action }) => run_lease(action),
        Some(Command::VerifyLedger { audit_log, json }) => run_verify_ledger(audit_log, json),
    }
}

/// Append one hash-chained entry when --sign-ledger was given.
/// Details carry program basenames/counts only, never full command
/// lines or tokens (they may contain secrets).
fn sign_ledger(path: &Option<PathBuf>, event: &str, details: serde_json::Value) -> Result<()> {
    if let Some(path) = path {
        let hash = suite_policy::append_audit(path, "agent-suite", event, details)?;
        eprintln!(
            "agent-suite ledger: signed {event} -> {} (hash {}…)",
            path.display(),
            &hash[..hash.len().min(12)]
        );
    }
    Ok(())
}

fn program_name(command: &[String]) -> String {
    command
        .first()
        .map(|c| {
            std::path::Path::new(c)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| c.clone())
        })
        .unwrap_or_default()
}

fn run_sandbox(
    policy: agent_suite::sandbox::SandboxPolicy,
    dry_run: bool,
    sign: Option<PathBuf>,
    command: Vec<String>,
) -> Result<()> {
    agent_suite::sandbox::validate(&policy, &command)?;
    if dry_run {
        let rules = agent_suite::sandbox::resolve_rules(&policy)?;
        let netns = if policy.deny_net {
            agent_suite::sandbox::probe_net_namespace()
        } else {
            None
        };
        print!(
            "{}",
            agent_suite::sandbox::render_dry_run(
                &policy,
                &rules,
                &command,
                agent_suite::sandbox::landlock_abi(),
                netns,
            )
        );
        return Ok(());
    }
    let outcome = agent_suite::sandbox::run(&policy, &command)?;
    for warning in &outcome.enforcement.warnings {
        eprintln!("agent-suite sandbox WARNING: {warning}");
    }
    eprintln!(
        "agent-suite sandbox: {} (child exit {})",
        outcome.enforcement.summary(),
        outcome.exit_code
    );
    sign_ledger(
        &sign,
        "sandbox_run",
        serde_json::json!({
            "program": program_name(&command),
            "deny_net": policy.deny_net,
            "landlock_abi": outcome.enforcement.landlock_abi,
            "net_namespace": outcome.enforcement.net_namespace,
            "rules": outcome.enforcement.rules_applied,
            "exit_code": outcome.exit_code,
        }),
    )?;
    std::process::exit(outcome.exit_code);
}

fn run_shadow_cmd(
    opts: agent_suite::shadow::ShadowOptions,
    json: bool,
    fail_on_change: bool,
    sign: Option<PathBuf>,
    command: Vec<String>,
) -> Result<()> {
    let report = agent_suite::shadow::run_shadow(&opts, &command)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report.to_json())?);
    } else {
        print!("{}", report.render_text());
    }
    sign_ledger(
        &sign,
        "shadow_run",
        serde_json::json!({
            "program": program_name(&command),
            "created": report.created.len(),
            "modified": report.modified.len(),
            "deleted": report.deleted.len(),
            "network_blocked": report.network_blocked,
            "exit_code": report.exit_code,
            "timed_out": report.timed_out,
        }),
    )?;
    if fail_on_change && report.has_changes() {
        std::process::exit(1);
    }
    Ok(())
}

fn run_lease(action: LeaseAction) -> Result<()> {
    use agent_suite::lease;
    let now = lease::now_secs();
    match action {
        LeaseAction::Issue {
            scopes,
            ttl_secs,
            max_calls,
            store,
            json,
            sign_ledger: sign,
        } => {
            let store = store.unwrap_or_else(lease::default_store_path);
            let issued = lease::issue(&store, &scopes, ttl_secs, max_calls, now)?;
            sign_ledger(
                &sign,
                "lease_issue",
                serde_json::json!({
                    "lease_id": issued.lease.id,
                    "scopes": issued.lease.scopes,
                    "expires_at": issued.lease.expires_at,
                    "max_calls": issued.lease.max_calls,
                }),
            )?;
            if json {
                let mut v = issued.lease.public_json(now);
                v["token"] = serde_json::json!(issued.token);
                v["token_note"] = serde_json::json!("shown once; only its SHA-256 hash is stored");
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!("lease issued: {}", issued.lease.id);
                println!("  scopes:     {}", issued.lease.scopes.join(", "));
                println!(
                    "  expires in: {}s   max calls: {}",
                    issued.lease.expires_at - now,
                    issued.lease.max_calls
                );
                println!("  token (shown once, store it now): {}", issued.token);
            }
            Ok(())
        }
        LeaseAction::Check {
            id,
            token,
            scope,
            store,
            json,
            sign_ledger: sign,
        } => {
            let store = store.unwrap_or_else(lease::default_store_path);
            let outcome = lease::check(&store, id.as_deref(), token.as_deref(), &scope, now)?;
            let (allowed, lease_id, remaining, reason) = match &outcome {
                lease::CheckOutcome::Allowed {
                    lease_id,
                    calls_remaining,
                } => (true, Some(lease_id.clone()), Some(*calls_remaining), None),
                lease::CheckOutcome::Denied { reason } => (false, None, None, Some(reason.clone())),
            };
            sign_ledger(
                &sign,
                if allowed {
                    "lease_check_allowed"
                } else {
                    "lease_check_denied"
                },
                serde_json::json!({
                    "lease_id": lease_id,
                    "scope": scope,
                    "calls_remaining": remaining,
                }),
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "allowed": allowed,
                        "lease_id": lease_id,
                        "calls_remaining": remaining,
                        "reason": reason,
                    }))?
                );
            } else if allowed {
                println!(
                    "allowed (lease {}, {} call(s) remaining)",
                    lease_id.as_deref().unwrap_or("?"),
                    remaining.unwrap_or(0)
                );
            } else {
                println!("denied: {}", reason.as_deref().unwrap_or("denied"));
            }
            if !allowed {
                std::process::exit(1);
            }
            Ok(())
        }
        LeaseAction::Revoke {
            id,
            token,
            store,
            sign_ledger: sign,
        } => {
            let store = store.unwrap_or_else(lease::default_store_path);
            let revoked = lease::revoke(&store, id.as_deref(), token.as_deref())?;
            sign_ledger(
                &sign,
                "lease_revoke",
                serde_json::json!({ "lease_id": revoked }),
            )?;
            println!("lease revoked: {revoked}");
            Ok(())
        }
        LeaseAction::List { store, json } => {
            let store = store.unwrap_or_else(lease::default_store_path);
            let leases = lease::list(&store)?;
            if json {
                let v: Vec<_> = leases.iter().map(|l| l.public_json(now)).collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if leases.is_empty() {
                println!("no leases in {}", store.display());
            } else {
                for l in &leases {
                    println!(
                        "{}  [{}]  scopes={}  calls {}/{}  expires_at {}",
                        l.id,
                        l.status(now),
                        l.scopes.join(","),
                        l.calls_used,
                        l.max_calls,
                        l.expires_at
                    );
                }
            }
            Ok(())
        }
    }
}

fn run_verify_ledger(audit_log: PathBuf, json: bool) -> Result<()> {
    match suite_policy::verify_chain(&audit_log) {
        Ok(count) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ledger": audit_log.display().to_string(),
                        "ok": true,
                        "entries": count,
                    }))?
                );
            } else {
                println!(
                    "ledger OK — {count} entr{} hash-chained, no tampering detected ({})",
                    if count == 1 { "y" } else { "ies" },
                    audit_log.display()
                );
            }
            Ok(())
        }
        Err(e) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ledger": audit_log.display().to_string(),
                        "ok": false,
                        "error": e.to_string(),
                    }))?
                );
            } else {
                println!("ledger verification FAILED: {e:#}");
            }
            std::process::exit(1);
        }
    }
}

/// Shared by `--tarpit` and the `tarpit` subcommand. Benign input
/// passes through to stdout unchanged (exit 0); injection patterns
/// get the bounded decoy maze instead of real content (exit 1).
/// The audit line always goes to stderr so `--json` stdout stays
/// machine-readable.
fn run_tarpit(
    file: Option<PathBuf>,
    opts: agent_suite::tarpit::TarpitOptions,
    json: bool,
) -> Result<()> {
    let input = match &file {
        Some(f) => std::fs::read_to_string(f)?,
        None => {
            use std::io::Read;
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            buf
        }
    };
    let result = agent_suite::tarpit::run_with_options(&input, &opts);
    eprintln!(
        "agent-suite tarpit event: engaged={} rules={:?} rounds={} bytes_served={} seed={}",
        result.detection.triggered,
        result.detection.rules,
        result.rounds.len(),
        result.bytes_served,
        result.seed
    );
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&agent_suite::tarpit::to_json(&result))?
        );
    } else {
        print!("{}", agent_suite::tarpit::render_text(&result));
    }
    if result.detection.triggered {
        std::process::exit(1);
    }
    Ok(())
}

fn run_tui(opts: LoadOptions) -> Result<()> {
    ensure_tty(io::stdin().is_terminal(), io::stdout().is_terminal())?;
    let mut app = App::new(load(&opts));

    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = io::stdout().execute(LeaveAlternateScreen);
        original_hook(info);
    }));

    enable_raw_mode()?;
    io::stdout().execute(EnterAlternateScreen)?;
    let _guard = TerminalGuard;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;

    while !app.should_quit {
        terminal.draw(|frame| render(frame, &app))?;
        if let Event::Key(key) = event::read()? {
            if key.kind == KeyEventKind::Press {
                app.on_key(key);
            }
        }
    }
    Ok(())
}

fn run_demo() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("agent-suite-demo-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("requirements.txt"),
        "requests==2.32.0\nreqeusts==2.32.0\n",
    )?;
    println!("agent-suite demo — sample project with a typosquat dependency\n");
    let dash = load(&LoadOptions {
        path: dir.clone(),
        policy: None,
        audit_log: None,
        lock: None,
    });
    for item in &dash.items {
        println!("[{:?}] {}", item.severity, item.title);
        for (line, removal) in &item.diff {
            println!("  {} {line}", if *removal { "-" } else { "+" });
        }
    }
    println!("\n{}", dash.summary);
    println!("Try it:  agent-suite tui .   |   agent-suite doctor .");
    println!("✓ connected — thank you for using agent-security-suite");
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
