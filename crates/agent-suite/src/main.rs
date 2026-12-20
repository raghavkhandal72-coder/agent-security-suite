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
    #[command(subcommand)]
    command: Command,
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
    let cli = Cli::parse();
    match cli.command {
        Command::Tui {
            path,
            policy,
            audit_log,
            lock,
        } => run_tui(LoadOptions {
            path,
            policy,
            audit_log,
            lock,
        }),
    }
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
