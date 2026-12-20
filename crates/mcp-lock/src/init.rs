//! `init` — 1-command auto-setup for MCP clients.
//!
//! Finds the client's config file, backs it up, and wraps every MCP
//! server command with this tool so users never hand-edit JSON/TOML:
//!
//! ```text
//! mcp-lock init --client cursor          # wrap all servers in ~/.cursor/mcp.json
//! mcp-lock init --client claude --dry-run
//! ```
//!
//! Idempotent: servers already wrapped (command is this tool) and
//! remote (URL-only) servers are skipped. All other config fields are
//! preserved verbatim.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde_json::{json, Map, Value};

/// MCP clients `init` knows how to configure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Client {
    /// Claude Desktop (`claude_desktop_config.json`, `mcpServers`).
    Claude,
    /// Cursor (`~/.cursor/mcp.json`, `mcpServers`).
    Cursor,
    /// Muse (`~/.codex/config.toml`, `[mcp_servers.*]`).
    Codex,
    /// VS Code (`.vscode/mcp.json` in the current directory, `servers`).
    Vscode,
}

impl Client {
    fn label(self) -> &'static str {
        match self {
            Client::Claude => "claude",
            Client::Cursor => "cursor",
            Client::Codex => "codex",
            Client::Vscode => "vscode",
        }
    }

    /// JSON key holding the server map (Codex uses TOML instead).
    fn json_key(self) -> &'static str {
        match self {
            Client::Vscode => "servers",
            _ => "mcpServers",
        }
    }
}

/// Options for one `init` run.
#[derive(Debug, Clone)]
pub struct InitOptions {
    pub client: Client,
    /// Explicit config path; overrides the per-client default.
    pub config: Option<PathBuf>,
    /// Print what would change without writing or backing up.
    pub dry_run: bool,
    /// Extra args inserted between the tool name and `--`
    /// (mcp-lock: `proxy [--lock <path>]`; mcp-keepalive: none).
    pub wrap_prefix: Vec<String>,
}

/// What an `init` run did (or, with `--dry-run`, would do).
#[derive(Debug, Default)]
pub struct InitReport {
    pub config_path: PathBuf,
    pub wrapped: Vec<String>,
    pub skipped: Vec<String>,
    pub backup_path: Option<PathBuf>,
    pub diff: Vec<String>,
}

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .context("cannot locate home directory (HOME is not set); pass --config <path>")
}

/// Default config location for a client on this OS.
pub fn default_config_path(client: Client) -> Result<PathBuf> {
    Ok(match client {
        Client::Claude => {
            if cfg!(target_os = "macos") {
                home_dir()?.join("Library/Application Support/Claude/claude_desktop_config.json")
            } else if cfg!(target_os = "windows") {
                let appdata = std::env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .context("APPDATA is not set; pass --config <path>")?;
                appdata.join("Claude").join("claude_desktop_config.json")
            } else {
                home_dir()?.join(".config/Claude/claude_desktop_config.json")
            }
        }
        Client::Cursor => home_dir()?.join(".cursor").join("mcp.json"),
        Client::Codex => home_dir()?.join(".codex").join("config.toml"),
        Client::Vscode => PathBuf::from(".vscode").join("mcp.json"),
    })
}

fn is_tool_command(command: &str, tool: &str) -> bool {
    let base = Path::new(command)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(command);
    base == tool || base == format!("{tool}.exe")
}

fn shell_join(parts: &[String]) -> String {
    parts
        .iter()
        .map(|p| {
            if p.chars().any(|c| c.is_whitespace()) {
                format!("{p:?}")
            } else {
                p.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Wrap every server in a parsed JSON config. Returns (wrapped, skipped, diff).
fn wrap_json(
    root: &mut Value,
    client: Client,
    tool: &str,
    prefix: &[String],
) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
    let key = client.json_key();
    let servers = root
        .get_mut(key)
        .and_then(Value::as_object_mut)
        .with_context(|| format!("config has no \"{key}\" object — nothing to wrap"))?;
    let (mut wrapped, mut skipped, mut diff) = (Vec::new(), Vec::new(), Vec::new());
    for (name, server) in servers.iter_mut() {
        let Some(obj) = server.as_object_mut() else {
            skipped.push(format!("{name} (not an object)"));
            continue;
        };
        let Some(command) = obj
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            // Remote (url-based) servers have no local command to wrap.
            skipped.push(format!("{name} (remote/no command)"));
            continue;
        };
        if is_tool_command(&command, tool) {
            skipped.push(format!("{name} (already wrapped)"));
            continue;
        }
        let old_args: Vec<String> = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let mut new_args: Vec<String> = prefix.to_vec();
        new_args.push("--".into());
        new_args.push(command.clone());
        new_args.extend(old_args.iter().cloned());
        let mut old_full = vec![command];
        old_full.extend(old_args);
        let mut new_full = vec![tool.to_string()];
        new_full.extend(new_args.iter().cloned());
        diff.push(format!("- {name}: {}", shell_join(&old_full)));
        diff.push(format!("+ {name}: {}", shell_join(&new_full)));
        obj.insert("command".into(), json!(tool));
        obj.insert("args".into(), json!(new_args));
        wrapped.push(name.clone());
    }
    Ok((wrapped, skipped, diff))
}

/// Parse a TOML basic-string array like `["-y", "pkg"]` (strings only).
fn parse_toml_string_array(text: &str) -> Option<Vec<String>> {
    let inner = text.trim().strip_prefix('[')?.strip_suffix(']')?;
    if inner.trim().is_empty() {
        return Some(Vec::new());
    }
    // Reuse JSON parsing: TOML basic strings/arrays of them are JSON-shaped
    // for the simple cases Codex configs contain.
    serde_json::from_str::<Vec<String>>(&format!("[{inner}]")).ok()
}

fn toml_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("{s:?}"))
}

/// Wrap servers in a Codex `config.toml` by rewriting `command`/`args`
/// lines inside `[mcp_servers.<name>]` sections. Everything else —
/// comments, other sections, env tables — is preserved line-for-line.
fn wrap_codex_toml(
    text: &str,
    tool: &str,
    prefix: &[String],
) -> (String, Vec<String>, Vec<String>, Vec<String>) {
    #[derive(Default)]
    struct Section {
        name: String,
        command_line: Option<usize>,
        command: Option<String>,
        args_line: Option<usize>,
        args: Vec<String>,
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut sections: Vec<Section> = Vec::new();
    let mut current: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if let Some(name) = trimmed
                .strip_prefix("[mcp_servers.")
                .and_then(|s| s.strip_suffix(']'))
                .filter(|n| !n.contains('.') && !n.contains('['))
            {
                sections.push(Section {
                    name: name.trim_matches('"').to_string(),
                    ..Default::default()
                });
                current = Some(sections.len() - 1);
            } else {
                current = None;
            }
            continue;
        }
        if let Some(idx) = current {
            if let Some((k, v)) = trimmed.split_once('=') {
                match k.trim() {
                    "command" => {
                        sections[idx].command_line = Some(i);
                        sections[idx].command = serde_json::from_str::<String>(v.trim()).ok();
                    }
                    "args" => {
                        sections[idx].args_line = Some(i);
                        sections[idx].args = parse_toml_string_array(v.trim()).unwrap_or_default();
                    }
                    _ => {}
                }
            }
        }
    }

    let mut out: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    let (mut wrapped, mut skipped, mut diff) = (Vec::new(), Vec::new(), Vec::new());
    for section in &sections {
        let (Some(cmd_line), Some(command)) = (section.command_line, &section.command) else {
            skipped.push(format!("{} (remote/no command)", section.name));
            continue;
        };
        if is_tool_command(command, tool) {
            skipped.push(format!("{} (already wrapped)", section.name));
            continue;
        }
        let mut new_args: Vec<String> = prefix.to_vec();
        new_args.push("--".into());
        new_args.push(command.clone());
        new_args.extend(section.args.iter().cloned());
        let mut old_full = vec![command.clone()];
        old_full.extend(section.args.iter().cloned());
        let mut new_full = vec![tool.to_string()];
        new_full.extend(new_args.iter().cloned());
        diff.push(format!("- {}: {}", section.name, shell_join(&old_full)));
        diff.push(format!("+ {}: {}", section.name, shell_join(&new_full)));
        out[cmd_line] = format!("command = {}", toml_string(tool));
        let args_toml = format!(
            "args = [{}]",
            new_args
                .iter()
                .map(|a| toml_string(a))
                .collect::<Vec<_>>()
                .join(", ")
        );
        match section.args_line {
            Some(line) => out[line] = args_toml,
            None => out.insert(cmd_line + 1, args_toml),
        }
        wrapped.push(section.name.clone());
    }
    let mut result = out.join("\n");
    if text.ends_with('\n') {
        result.push('\n');
    }
    (result, wrapped, skipped, diff)
}

fn backup_path(path: &Path) -> PathBuf {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".into());
    name.push_str(&format!(".bak-{secs}"));
    path.with_file_name(name)
}

/// Run `init` for `tool` (e.g. "mcp-lock" / "mcp-keepalive").
pub fn run_init(tool: &str, opts: &InitOptions) -> Result<InitReport> {
    let path = match &opts.config {
        Some(p) => p.clone(),
        None => default_config_path(opts.client)?,
    };
    if !path.exists() {
        bail!(
            "{} config not found at {} — create it first or pass --config <path>",
            opts.client.label(),
            path.display()
        );
    }
    let original = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read {}", path.display()))?;

    let (new_text, wrapped, skipped, diff) = if opts.client == Client::Codex {
        wrap_codex_toml(&original, tool, &opts.wrap_prefix)
    } else {
        let mut root: Value = serde_json::from_str(&original)
            .with_context(|| format!("{} is not valid JSON", path.display()))?;
        if !root.is_object() {
            bail!("{}: top level must be a JSON object", path.display());
        }
        let (wrapped, skipped, diff) = wrap_json(&mut root, opts.client, tool, &opts.wrap_prefix)?;
        let text = serde_json::to_string_pretty(&root)? + "\n";
        (text, wrapped, skipped, diff)
    };

    let mut report = InitReport {
        config_path: path.clone(),
        wrapped,
        skipped,
        backup_path: None,
        diff,
    };

    if report.wrapped.is_empty() || opts.dry_run {
        return Ok(report);
    }
    let backup = backup_path(&path);
    std::fs::copy(&path, &backup)
        .with_context(|| format!("failed to back up config to {}", backup.display()))?;
    std::fs::write(&path, new_text)
        .with_context(|| format!("failed to write {}", path.display()))?;
    report.backup_path = Some(backup);
    Ok(report)
}

/// Human-readable summary printed by the CLI.
pub fn render_report(tool: &str, opts: &InitOptions, report: &InitReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{tool} init --client {} ({})\n",
        opts.client.label(),
        report.config_path.display()
    ));
    for line in &report.diff {
        out.push_str(&format!("  {line}\n"));
    }
    for name in &report.skipped {
        out.push_str(&format!("  = skipped {name}\n"));
    }
    if opts.dry_run {
        out.push_str(&format!(
            "dry run: {} server(s) would be wrapped, {} skipped — nothing written\n",
            report.wrapped.len(),
            report.skipped.len()
        ));
    } else if report.wrapped.is_empty() {
        out.push_str("nothing to do: every server is already wrapped (or remote)\n");
    } else {
        out.push_str(&format!(
            "wrapped {} server(s), skipped {}\nbackup: {}\nrestart {} to pick up the change\n",
            report.wrapped.len(),
            report.skipped.len(),
            report
                .backup_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            opts.client.label()
        ));
    }
    out
}

// Keep Map import used when preserve_order is off in some builds.
#[allow(dead_code)]
fn _map_type(_: &Map<String, Value>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_config(name: &str, content: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp-lock-init-test-{}-{}",
            std::process::id(),
            name
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        std::fs::write(&path, content).unwrap();
        path
    }

    fn opts(client: Client, path: &Path, dry_run: bool) -> InitOptions {
        InitOptions {
            client,
            config: Some(path.to_path_buf()),
            dry_run,
            wrap_prefix: vec!["proxy".into()],
        }
    }

    const CLAUDE: &str = r#"{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
      "env": {"KEY": "value"}
    },
    "already": {"command": "mcp-lock", "args": ["--", "python", "s.py"]},
    "remote": {"url": "https://example.com/mcp"}
  },
  "otherSetting": true
}"#;

    #[test]
    fn wraps_claude_servers_preserving_fields() {
        let path = temp_config("claude", CLAUDE);
        let report = run_init("mcp-lock", &opts(Client::Claude, &path, false)).unwrap();
        assert_eq!(report.wrapped, vec!["filesystem"]);
        assert_eq!(report.skipped.len(), 2);
        assert!(report.backup_path.as_ref().unwrap().exists());
        let root: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let fs = &root["mcpServers"]["filesystem"];
        assert_eq!(fs["command"], "mcp-lock");
        let args: Vec<&str> = fs["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        assert_eq!(
            args[args.len() - 4..],
            [
                "npx",
                "-y",
                "@modelcontextprotocol/server-filesystem",
                "/tmp"
            ]
        );
        assert!(args.contains(&"--"));
        assert_eq!(fs["env"]["KEY"], "value");
        assert_eq!(root["otherSetting"], true);
    }

    #[test]
    fn idempotent_second_run_wraps_nothing() {
        let path = temp_config("idem", CLAUDE);
        run_init("mcp-lock", &opts(Client::Cursor, &path, false)).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        let report = run_init("mcp-lock", &opts(Client::Cursor, &path, false)).unwrap();
        assert!(report.wrapped.is_empty());
        assert!(report.backup_path.is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn dry_run_writes_nothing_and_makes_no_backup() {
        let path = temp_config("dry", CLAUDE);
        let report = run_init("mcp-lock", &opts(Client::Claude, &path, true)).unwrap();
        assert_eq!(report.wrapped, vec!["filesystem"]);
        assert!(report.backup_path.is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), CLAUDE);
        let rendered = render_report("mcp-lock", &opts(Client::Claude, &path, true), &report);
        assert!(rendered.contains("dry run"));
        assert!(rendered.contains("+ filesystem:"));
    }

    #[test]
    fn vscode_uses_servers_key() {
        let path = temp_config(
            "vscode",
            r#"{"servers": {"git": {"type": "stdio", "command": "uvx", "args": ["mcp-server-git"]}}}"#,
        );
        let report = run_init("mcp-lock", &opts(Client::Vscode, &path, false)).unwrap();
        assert_eq!(report.wrapped, vec!["git"]);
        let root: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(root["servers"]["git"]["command"], "mcp-lock");
        assert_eq!(root["servers"]["git"]["type"], "stdio");
    }

    #[test]
    fn codex_toml_wraps_and_preserves_rest() {
        let toml = "# my config\nmodel = \"gpt-5\"\n\n[mcp_servers.filesystem]\ncommand = \"npx\"\nargs = [\"-y\", \"@modelcontextprotocol/server-filesystem\", \"/tmp\"]\n\n[mcp_servers.filesystem.env]\nKEY = \"value\"\n\n[mcp_servers.done]\ncommand = \"mcp-lock\"\nargs = [\"--\", \"python\", \"s.py\"]\n";
        let path = temp_config("codex", toml);
        let report = run_init("mcp-lock", &opts(Client::Codex, &path, false)).unwrap();
        assert_eq!(report.wrapped, vec!["filesystem"]);
        assert_eq!(report.skipped.len(), 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("command = \"mcp-lock\""));
        assert!(text.contains("\"npx\""));
        assert!(text.contains("# my config"));
        assert!(text.contains("KEY = \"value\""));
        // Idempotent on TOML too.
        let again = run_init("mcp-lock", &opts(Client::Codex, &path, false)).unwrap();
        assert!(again.wrapped.is_empty());
    }

    #[test]
    fn missing_config_errors_clearly() {
        let path = std::env::temp_dir().join("mcp-lock-init-definitely-missing.json");
        let err = run_init("mcp-lock", &opts(Client::Claude, &path, false)).unwrap_err();
        assert!(err.to_string().contains("not found"));
    }
}
