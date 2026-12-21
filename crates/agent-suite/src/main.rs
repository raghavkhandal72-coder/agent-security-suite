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
    if std::env::args().nth(1).as_deref() == Some("completions") {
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
    let cli = Cli::parse();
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
                std::fs::write(file, agent_suite::report::render_html(&report))?;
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
