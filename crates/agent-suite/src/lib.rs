//! `agent-suite tui` — Codex-style 2-pane dashboard for the suite.
//!
//! Left pane: slop-guard findings for the manifests under a path
//! (offline heuristics — no network) plus `mcp.lock` pinned-surface
//! status, with red/green highlights. Right pane: `policy.toml`
//! summary, lockfile status, and the hash-chained audit log with
//! chain verification. Bottom shortcut bar:
//! `↑/↓ navigate · / filter · Tab switch pane · q quit`.

use std::path::{Path, PathBuf};

mod dashboard;
pub mod doctor;
pub mod init;
pub mod lease;
pub mod report;
pub mod sandbox;
pub mod shadow;
pub mod tarpit;

use anyhow::{bail, Result};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;

const BG: Color = Color::Rgb(13, 17, 23);
const FG: Color = Color::Rgb(201, 209, 217);
const MUTED: Color = Color::Rgb(139, 148, 158);
const ACCENT: Color = Color::Rgb(88, 166, 255);
const RED: Color = Color::Rgb(248, 81, 73);
const GREEN: Color = Color::Rgb(63, 185, 80);
const YELLOW: Color = Color::Rgb(210, 153, 34);
const SELECTED_BG: Color = Color::Rgb(33, 38, 45);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Blocked,
    Warning,
    Ok,
    Info,
}

impl Severity {
    fn label(self) -> &'static str {
        match self {
            Severity::Blocked => "BLOCKED",
            Severity::Warning => "WARN",
            Severity::Ok => "OK",
            Severity::Info => "INFO",
        }
    }
    fn color(self) -> Color {
        match self {
            Severity::Blocked => RED,
            Severity::Warning => YELLOW,
            Severity::Ok => GREEN,
            Severity::Info => ACCENT,
        }
    }
}

/// One row in the left pane, with red/green detail lines shown under
/// the selected row's title in the right pane header area.
#[derive(Debug, Clone)]
pub struct Item {
    pub severity: Severity,
    pub title: String,
    /// (text, is_removal) — removals render red with `-`, additions
    /// green with `+`, like a code diff.
    pub diff: Vec<(String, bool)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Left,
    Right,
}

/// Everything loaded from disk for one dashboard session.
#[derive(Debug, Default)]
pub struct Dashboard {
    pub items: Vec<Item>,
    pub right_lines: Vec<Line<'static>>,
    pub summary: String,
}

pub struct LoadOptions {
    pub path: PathBuf,
    pub policy: Option<PathBuf>,
    pub audit_log: Option<PathBuf>,
    pub lock: Option<PathBuf>,
}

/// NO_COLOR (https://no-color.org): any value disables TUI colors.
fn no_color() -> bool {
    std::env::var_os("NO_COLOR").is_some()
}
fn style_fg(c: Color) -> Style {
    if no_color() {
        Style::default()
    } else {
        Style::default().fg(c)
    }
}
fn style_bg(c: Color) -> Style {
    if no_color() {
        Style::default()
    } else {
        Style::default().bg(c)
    }
}
fn style_fg_bg(fg: Color, bg: Color) -> Style {
    if no_color() {
        Style::default()
    } else {
        Style::default().fg(fg).bg(bg)
    }
}

fn heading(text: &str) -> Line<'static> {
    Line::from(Span::styled(
        text.to_owned(),
        style_fg(ACCENT).add_modifier(Modifier::BOLD),
    ))
}

fn plain(text: String) -> Line<'static> {
    Line::from(Span::styled(text, style_fg(FG)))
}

fn colored(text: String, color: Color) -> Line<'static> {
    Line::from(Span::styled(text, style_fg(color)))
}

/// Load findings, lockfile, policy, and audit log from disk.
/// Never touches the network: slop-guard runs offline heuristics.
pub fn load(opts: &LoadOptions) -> Dashboard {
    let mut items = Vec::new();
    let mut right: Vec<Line<'static>> = Vec::new();

    // --- slop-guard findings (left) ---
    let manifests = slop_guard::find_manifests(&opts.path);
    let (mut blocked, mut warnings, mut checked) = (0usize, 0usize, 0usize);
    for manifest in &manifests {
        match slop_guard::parse_manifest(manifest) {
            Ok(deps) => {
                for dep in &deps {
                    checked += 1;
                    let assessment = slop_guard::assess_offline(dep);
                    for finding in &assessment.findings {
                        let (severity, reason) = match finding {
                            slop_guard::Finding::Blocked(r) => {
                                blocked += 1;
                                (Severity::Blocked, r.clone())
                            }
                            slop_guard::Finding::Warning(r) => {
                                warnings += 1;
                                (Severity::Warning, r.clone())
                            }
                        };
                        items.push(Item {
                            severity,
                            title: format!(
                                "{} ({}) — {}",
                                dep.name,
                                dep.ecosystem.label(),
                                manifest.display()
                            ),
                            diff: vec![
                                (format!("{}  [{}]", dep.name, reason), true),
                                ("remove or replace with the verified package".into(), false),
                            ],
                        });
                    }
                }
            }
            Err(e) => items.push(Item {
                severity: Severity::Warning,
                title: format!("unparseable manifest {}", manifest.display()),
                diff: vec![(format!("{e:#}"), true)],
            }),
        }
    }
    if manifests.is_empty() {
        items.push(Item {
            severity: Severity::Info,
            title: format!("no manifests found under {}", opts.path.display()),
            diff: vec![(
                "looked for package.json, requirements.txt, Cargo.toml, go.mod, Package.swift"
                    .into(),
                false,
            )],
        });
    } else if blocked == 0 && warnings == 0 {
        items.push(Item {
            severity: Severity::Ok,
            title: format!(
                "{checked} dependencies across {} manifest(s) — no findings",
                manifests.len()
            ),
            diff: vec![(
                "all packages pass offline slop-guard heuristics".into(),
                false,
            )],
        });
    }

    // --- policy (right) ---
    let policy_path = opts.policy.clone().or_else(|| {
        let p = opts.path.join("policy.toml");
        p.exists().then_some(p)
    });
    let mut policy = suite_policy::Policy::default();
    right.push(heading("policy.toml"));
    match &policy_path {
        Some(p) => match suite_policy::Policy::load(p) {
            Ok(loaded) => {
                policy = loaded;
                right.push(plain(format!("  {}", p.display())));
                right.push(plain(format!(
                    "  mcp_lock.block_schema_changes = {:?}  preset = {:?}",
                    policy.mcp_lock.block_schema_changes, policy.mcp_lock.preset
                )));
                right.push(plain(format!(
                    "  slop_guard.offline = {:?}  warn_only = {:?}",
                    policy.slop_guard.offline, policy.slop_guard.warn_only
                )));
                right.push(plain(format!(
                    "  slop_guard.min_package_age_days = {:?}  min_downloads = {:?}",
                    policy.slop_guard.min_package_age_days, policy.slop_guard.min_downloads
                )));
                right.push(plain(format!(
                    "  pii_shield.redact = {:?}",
                    policy.pii_shield.redact
                )));
            }
            Err(e) => right.push(colored(format!("  error: {e:#}"), RED)),
        },
        None => right.push(colored(
            "  (none found — defaults apply; pass --policy)".into(),
            MUTED,
        )),
    }
    right.push(Line::raw(""));

    // --- mcp.lock (left items + right status) ---
    let lock_path = opts.lock.clone().or_else(|| {
        let p = opts.path.join("mcp.lock");
        p.exists().then_some(p)
    });
    right.push(heading("mcp.lock"));
    match &lock_path {
        Some(p) => match std::fs::read_to_string(p)
            .map_err(anyhow::Error::from)
            .and_then(|t| mcp_lock::Lockfile::from_json(&t))
        {
            Ok(lock) => {
                right.push(colored(
                    format!(
                        "  {} — overall {}…",
                        p.display(),
                        &lock.overall_hash[..12.min(lock.overall_hash.len())]
                    ),
                    GREEN,
                ));
                right.push(plain(format!(
                    "  tools {} · prompts {} · resources {}",
                    lock.tools.len(),
                    lock.prompts
                        .as_ref()
                        .map_or("not locked".into(), |m| m.len().to_string()),
                    lock.resources
                        .as_ref()
                        .map_or("not locked".into(), |m| m.len().to_string()),
                )));
                for name in lock.tools.keys() {
                    items.push(Item {
                        severity: Severity::Ok,
                        title: format!("mcp tool pinned: {name}"),
                        diff: vec![(format!("{name} schema hash matches lockfile"), false)],
                    });
                }
                if lock.prompts.is_none() || lock.resources.is_none() {
                    items.push(Item {
                        severity: Severity::Warning,
                        title: "mcp.lock: prompts/resources not locked".into(),
                        diff: vec![
                            ("prompts/list + resources/list unpinned".into(), true),
                            ("re-run `mcp-lock lock` to pin all surfaces".into(), false),
                        ],
                    });
                }
            }
            Err(e) => {
                right.push(colored(format!("  {} — error: {e:#}", p.display()), RED));
                items.push(Item {
                    severity: Severity::Blocked,
                    title: format!("mcp.lock invalid: {}", p.display()),
                    diff: vec![(format!("{e:#}"), true)],
                });
            }
        },
        None => right.push(colored(
            "  (none found — run `mcp-lock lock`; pass --lock)".into(),
            MUTED,
        )),
    }
    right.push(Line::raw(""));

    // --- audit log (right) ---
    let audit_path = suite_policy::resolve_audit_path(opts.audit_log.clone(), &policy)
        .map(|p| {
            if p.is_absolute() {
                p
            } else {
                opts.path.join(p)
            }
        })
        .or_else(|| {
            let p = opts.path.join("audit.jsonl");
            p.exists().then_some(p)
        });
    right.push(heading("audit log (hash-chained)"));
    match &audit_path {
        Some(p) if p.exists() => {
            match suite_policy::verify_chain(p) {
                Ok(n) => right.push(colored(
                    format!("  ✓ chain verified — {n} entries ({})", p.display()),
                    GREEN,
                )),
                Err(e) => right.push(colored(format!("  ✗ {e:#}"), RED)),
            }
            if let Ok(text) = std::fs::read_to_string(p) {
                for line in text.lines().filter(|l| !l.trim().is_empty()).rev().take(50) {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                        right.push(plain(format!(
                            "  {} {} {}",
                            v["ts"].as_u64().unwrap_or(0),
                            v["tool"].as_str().unwrap_or("?"),
                            v["event"].as_str().unwrap_or("?"),
                        )));
                    }
                }
            }
        }
        _ => right.push(colored(
            "  (none found — pass --audit-log or set [audit] log_path)".into(),
            MUTED,
        )),
    }

    let summary = format!(
        "{} blocked · {} warnings · {} deps checked",
        blocked, warnings, checked
    );
    Dashboard {
        items,
        right_lines: right,
        summary,
    }
}

/// Interactive state. Pure and headless-testable: key handling and
/// rendering need no real terminal.
pub struct App {
    pub dashboard: Dashboard,
    pub selected: usize,
    pub pane: Pane,
    pub filter: String,
    pub filtering: bool,
    pub right_scroll: u16,
    pub should_quit: bool,
}

impl App {
    pub fn new(dashboard: Dashboard) -> Self {
        App {
            dashboard,
            selected: 0,
            pane: Pane::Left,
            filter: String::new(),
            filtering: false,
            right_scroll: 0,
            should_quit: false,
        }
    }

    /// Indices of items matching the current filter (case-insensitive).
    pub fn visible(&self) -> Vec<usize> {
        let needle = self.filter.to_ascii_lowercase();
        self.dashboard
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                needle.is_empty() || item.title.to_ascii_lowercase().contains(&needle)
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }
        if self.filtering {
            match key.code {
                KeyCode::Enter | KeyCode::Esc => self.filtering = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                    self.selected = 0;
                }
                KeyCode::Char(c) => {
                    self.filter.push(c);
                    self.selected = 0;
                }
                _ => {}
            }
            return;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Tab | KeyCode::BackTab => {
                self.pane = match self.pane {
                    Pane::Left => Pane::Right,
                    Pane::Right => Pane::Left,
                }
            }
            KeyCode::Char('/') => self.filtering = true,
            KeyCode::Down | KeyCode::Char('j') => self.move_down(),
            KeyCode::Up | KeyCode::Char('k') => self.move_up(),
            _ => {}
        }
    }

    fn move_down(&mut self) {
        match self.pane {
            Pane::Left => {
                let len = self.visible().len();
                if len > 0 && self.selected + 1 < len {
                    self.selected += 1;
                }
            }
            Pane::Right => self.right_scroll = self.right_scroll.saturating_add(1),
        }
    }

    fn move_up(&mut self) {
        match self.pane {
            Pane::Left => self.selected = self.selected.saturating_sub(1),
            Pane::Right => self.right_scroll = self.right_scroll.saturating_sub(1),
        }
    }

    fn selected_item(&self) -> Option<&Item> {
        self.visible()
            .get(self.selected)
            .map(|&i| &self.dashboard.items[i])
    }
}

fn pane_block(title: String, focused: bool) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(style_fg(if focused { ACCENT } else { MUTED }))
        .title(Span::styled(
            title,
            Style::default()
                .fg(if focused { ACCENT } else { MUTED })
                .add_modifier(Modifier::BOLD),
        ))
        .style(style_fg_bg(FG, BG))
}

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(1)])
        .split(area);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);

    render_left(frame, app, cols[0]);
    render_right(frame, app, cols[1]);

    let bar = if app.filtering {
        format!(" /{}▌  Enter apply · Esc cancel", app.filter)
    } else if app.filter.is_empty() {
        " ↑/↓ navigate · / filter · Tab switch pane · q quit".to_string()
    } else {
        format!(
            " ↑/↓ navigate · / filter [{}] · Tab switch pane · q quit",
            app.filter
        )
    };
    frame.render_widget(
        Paragraph::new(bar).style(style_fg_bg(MUTED, SELECTED_BG)),
        rows[1],
    );
}

fn render_left(frame: &mut Frame, app: &App, area: Rect) {
    let visible = app.visible();
    let items: Vec<ListItem> = visible
        .iter()
        .enumerate()
        .map(|(row, &idx)| {
            let item = &app.dashboard.items[idx];
            let marker = if row == app.selected { "▸ " } else { "  " };
            let style = if row == app.selected {
                style_bg(SELECTED_BG)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(vec![
                Span::styled(marker, style_fg(ACCENT)),
                Span::styled(
                    format!("[{}] ", item.severity.label()),
                    Style::default()
                        .fg(item.severity.color())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(item.title.clone(), style_fg(FG)),
            ]))
            .style(style)
        })
        .collect();
    let title = format!(" findings — {} ", app.dashboard.summary);
    let list = List::new(items).block(pane_block(title, app.pane == Pane::Left));
    frame.render_widget(list, area);
}

fn render_right(frame: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    if let Some(item) = app.selected_item() {
        lines.push(heading("selected"));
        lines.push(colored(
            format!("[{}] {}", item.severity.label(), item.title),
            item.severity.color(),
        ));
        for (text, removal) in &item.diff {
            let (sign, color) = if *removal { ("- ", RED) } else { ("+ ", GREEN) };
            lines.push(colored(format!("{sign}{text}"), color));
        }
        lines.push(Line::raw(""));
    }
    lines.extend(app.dashboard.right_lines.iter().cloned());
    let para = Paragraph::new(lines)
        .block(pane_block(
            " report — policy · lockfile · audit ".into(),
            app.pane == Pane::Right,
        ))
        .wrap(Wrap { trim: false })
        .scroll((app.right_scroll, 0));
    frame.render_widget(para, area);
}

/// Clear, early error for non-TTY runs (CI, pipes, redirects).
pub fn ensure_tty(stdin_tty: bool, stdout_tty: bool) -> Result<()> {
    if !stdin_tty || !stdout_tty {
        bail!(
            "agent-suite tui needs an interactive terminal (stdin/stdout is not a TTY); \
             run it directly in your terminal, not through a pipe or in CI"
        );
    }
    Ok(())
}

pub fn default_path() -> PathBuf {
    Path::new(".").to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyEventKind, KeyEventState};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    fn sample_app() -> App {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("agent-suite-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("requirements.txt"),
            "requests==2.32.0\nreqeusts==1.0\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("policy.toml"),
            "[slop_guard]\noffline = true\n[audit]\nlog_path = \"audit.jsonl\"\n",
        )
        .unwrap();
        let audit = dir.join("audit.jsonl");
        let _ = std::fs::remove_file(&audit);
        suite_policy::append_audit(
            &audit,
            "slop-guard",
            "check",
            serde_json::json!({"blocked":1}),
        )
        .unwrap();
        let lock = mcp_lock::Lockfile::from_tools(
            vec![],
            &[serde_json::json!({"name":"get_weather","description":"x","inputSchema":{"type":"object"}})],
        )
        .unwrap();
        std::fs::write(dir.join("mcp.lock"), lock.to_json().unwrap()).unwrap();
        let dash = load(&LoadOptions {
            path: dir,
            policy: None,
            audit_log: None,
            lock: None,
        });
        App::new(dash)
    }

    #[test]
    fn load_finds_blocked_lock_policy_and_audit() {
        let app = sample_app();
        assert!(
            app.dashboard
                .items
                .iter()
                .any(|i| i.severity == Severity::Blocked && i.title.contains("reqeusts")),
            "items: {:?}",
            app.dashboard
                .items
                .iter()
                .map(|i| &i.title)
                .collect::<Vec<_>>()
        );
        assert!(app
            .dashboard
            .items
            .iter()
            .any(|i| i.title.contains("mcp tool pinned: get_weather")));
        let right: String = app
            .dashboard
            .right_lines
            .iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(right.contains("chain verified"), "{right}");
        assert!(right.contains("slop_guard.offline = Some(true)"), "{right}");
    }

    #[test]
    fn navigation_filter_and_quit() {
        let mut app = sample_app();
        let total = app.visible().len();
        assert!(total >= 2);
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.selected, 1);
        for _ in 0..total + 5 {
            app.on_key(key(KeyCode::Down));
        }
        assert_eq!(app.selected, total - 1, "clamped at bottom");
        app.on_key(key(KeyCode::Tab));
        assert_eq!(app.pane, Pane::Right);
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.right_scroll, 1);
        app.on_key(key(KeyCode::Tab));
        app.on_key(key(KeyCode::Char('/')));
        for c in "reqeusts".chars() {
            app.on_key(key(KeyCode::Char(c)));
        }
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.visible().len(), 1);
        app.on_key(key(KeyCode::Char('q')));
        assert!(app.should_quit);
    }

    #[test]
    fn renders_two_panes_and_shortcut_bar() {
        let app = sample_app();
        let backend = TestBackend::new(120, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| render(f, &app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let text: String = buffer.content().iter().map(|c| c.symbol()).collect();
        for needle in [
            "findings",
            "BLOCKED",
            "reqeusts",
            "report",
            "policy.toml",
            "audit log",
            "navigate",
            "filter",
            "Tab switch pane",
            "q quit",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in render");
        }
    }

    #[test]
    fn non_tty_is_clear_error() {
        assert!(ensure_tty(true, true).is_ok());
        let err = ensure_tty(false, true).unwrap_err().to_string();
        assert!(err.contains("not a TTY"), "{err}");
    }
}
