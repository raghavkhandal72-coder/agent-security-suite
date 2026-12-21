//! `mcp-lock` — lockfile for MCP tool schemas (rug-pull blocker).
//!
//! ```text
//! mcp-lock lock   --output mcp.lock -- npx -y some-mcp-server
//! mcp-lock verify --lock mcp.lock   -- npx -y some-mcp-server
//! mcp-lock proxy  --lock mcp.lock   -- npx -y some-mcp-server
//! ```
//!
//! `proxy` mode is a transparent stdio proxy (it pairs naturally with
//! mcp-keepalive) that verifies every `tools/list`, `prompts/list`,
//! and `resources/list` response against the lockfile and blocks
//! execution on mismatch. Logs go to stderr only; stdout is reserved
//! for MCP protocol traffic.

mod init;

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};

use mcp_lock::{
    check_surface_response, detailed_diff, extract_surface, extract_tools, Lockfile, Preset,
    Surface,
};

/// CLI spelling of [`Preset`].
#[derive(Debug, Clone, Copy, ValueEnum)]
enum PresetArg {
    Strict,
    Balanced,
    Relaxed,
}

impl From<PresetArg> for Preset {
    fn from(arg: PresetArg) -> Self {
        match arg {
            PresetArg::Strict => Preset::Strict,
            PresetArg::Balanced => Preset::Balanced,
            PresetArg::Relaxed => Preset::Relaxed,
        }
    }
}

/// Preset resolution: CLI > policy.toml > lockfile > strict.
fn resolve_preset(
    cli: Option<PresetArg>,
    policy: &Policy,
    lock: Option<&Lockfile>,
) -> Result<Preset> {
    if let Some(cli) = cli {
        return Ok(cli.into());
    }
    if let Some(preset) = &policy.mcp_lock.preset {
        return preset.parse();
    }
    Ok(lock.map_or(Preset::Strict, |l| l.preset()))
}
use suite_policy::{alert_from_env, append_audit_opt, resolve_audit_path, verify_chain, Policy};

#[derive(Debug, Parser)]
#[command(
    name = "mcp-lock",
    version,
    about = "Lock MCP tools/prompts/resources; block silent rug-pulls"
)]
struct Args {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Fetch tools/list + prompts/list + resources/list from the
    /// server and write a lockfile pinning all three surfaces.
    Lock {
        /// Where to write the lockfile.
        #[arg(long, default_value = "mcp.lock")]
        output: PathBuf,
        /// Read tools from a saved tools/list JSON payload instead of
        /// spawning the server (offline / CI use).
        #[arg(long)]
        tools_file: Option<PathBuf>,
        /// Enforcement preset stored in the lockfile:
        /// strict (block any change) | balanced (block structural,
        /// warn description-only) | relaxed (warn all except removed
        /// tools). Default: policy.toml preset, else strict.
        #[arg(long, value_enum)]
        preset: Option<PresetArg>,
        /// Unified policy.toml (its [mcp_lock] preset is used when
        /// --preset is absent).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// The MCP server command, after `--`.
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        server: Vec<String>,
    },
    /// Re-fetch all surfaces and fail if any differs from the lockfile.
    Verify {
        #[arg(long, default_value = "mcp.lock")]
        lock: PathBuf,
        #[arg(long)]
        tools_file: Option<PathBuf>,
        /// Tolerate tools added since locking (changed tools still fail).
        #[arg(long)]
        allow_added: bool,
        /// Tolerate tools removed since locking (changed tools still fail).
        #[arg(long)]
        allow_removed: bool,
        /// Override the enforcement preset for this run
        /// (strict|balanced|relaxed). Default: policy.toml preset,
        /// else the preset stored in the lockfile, else strict.
        #[arg(long, value_enum)]
        preset: Option<PresetArg>,
        /// Unified policy.toml (CLI flags override policy values).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Append a hash-chained audit entry to this JSONL file.
        #[arg(long)]
        audit_log: Option<PathBuf>,
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        server: Vec<String>,
    },
    /// Human-readable field-level diff between two saved tools/list
    /// payloads — review exactly what a server update changed before
    /// re-locking. Exits 2 when anything differs.
    Diff {
        /// Old tools/list payload JSON.
        #[arg(long)]
        old: PathBuf,
        /// New tools/list payload JSON.
        #[arg(long)]
        new: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        audit_log: Option<PathBuf>,
    },
    /// Validate a hash-chained audit log (tamper detection).
    AuditVerify {
        #[arg(long)]
        audit_log: PathBuf,
    },
    /// 1-command auto-setup: wrap every MCP server in a client
    /// config (Claude/Cursor/Codex/VS Code) with `mcp-lock proxy`.
    /// Backs up the config first; idempotent.
    Init {
        /// MCP client whose config to update.
        #[arg(long, value_enum)]
        client: init::Client,
        /// Config file path (default: the client's standard location).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Show what would change without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Lockfile the wrapped proxy should use (default: mcp.lock,
        /// the proxy's own default — run `mcp-lock lock` per server).
        #[arg(long)]
        lock: Option<PathBuf>,
        /// Enforcement preset baked into the wrapped proxy command
        /// (strict|balanced|relaxed). Default: proxy resolves it
        /// from policy/lockfile at runtime.
        #[arg(long, value_enum)]
        preset: Option<PresetArg>,
    },
    /// Transparent stdio proxy that blocks tool-list rug-pulls live.
    Proxy {
        #[arg(long, default_value = "mcp.lock")]
        lock: PathBuf,
        /// Override the enforcement preset (strict|balanced|relaxed).
        /// Default: policy.toml preset, else lockfile preset, else strict.
        #[arg(long, value_enum)]
        preset: Option<PresetArg>,
        /// Unified policy.toml ([mcp_lock] preset).
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        server: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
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
            &mut Args::command(),
            "mcp-lock",
            &mut std::io::stdout(),
        );
        return Ok(());
    }
    let args = Args::parse();
    match args.command {
        Cmd::Lock {
            output,
            tools_file,
            preset,
            policy,
            server,
        } => {
            let policy = Policy::load_opt(policy.as_deref())?;
            let preset = resolve_preset(preset, &policy, None)?;
            let (surface, lock_pr) = load_surface(tools_file.as_deref(), &server).await?;
            let lock = Lockfile::from_surface(server, &surface, lock_pr, Some(preset))?;
            std::fs::write(&output, lock.to_json()?)
                .with_context(|| format!("failed to write {}", output.display()))?;
            eprintln!(
                "mcp-lock: locked {} tool(s), {} prompt(s), {} resource(s) [preset {preset}] -> {} (overall {})",
                lock.tools.len(),
                lock.prompts.as_ref().map_or(0, |m| m.len()),
                lock.resources.as_ref().map_or(0, |m| m.len()),
                output.display(),
                &lock.overall_hash[..12]
            );
            Ok(())
        }
        Cmd::Verify {
            lock,
            tools_file,
            allow_added,
            allow_removed,
            preset,
            policy,
            audit_log,
            server,
        } => {
            let policy = Policy::load_opt(policy.as_deref())?;
            let audit_path = resolve_audit_path(audit_log, &policy);
            let allow_added = allow_added || policy.mcp_lock.allow_added.unwrap_or(false);
            let allow_removed = allow_removed || policy.mcp_lock.allow_removed.unwrap_or(false);
            let block = policy.mcp_lock.block_schema_changes.unwrap_or(true);
            let lock = read_lockfile(&lock)?;
            let preset = resolve_preset(preset, &policy, Some(&lock))?;
            let (surface, _) = load_surface(tools_file.as_deref(), &server).await?;
            let diff = lock
                .diff_surface(&surface)?
                .tolerating(allow_added, allow_removed);
            for warning in &diff.warnings {
                eprintln!("mcp-lock: warning: {warning}");
            }
            let verdict = preset.evaluate(&diff);
            for warning in &verdict.warnings {
                eprintln!("mcp-lock: warning: {warning}");
            }
            if diff.is_empty() {
                append_audit_opt(
                    audit_path.as_deref(),
                    "mcp-lock",
                    "verify_ok",
                    json!({
                        "preset": preset.as_str(),
                        "tools": lock.tools.len(),
                        "prompts": lock.prompts.as_ref().map_or(0, |m| m.len()),
                        "resources": lock.resources.as_ref().map_or(0, |m| m.len()),
                    }),
                )?;
                eprintln!(
                    "mcp-lock: OK — {} tool(s), {} prompt(s), {} resource(s) match the lockfile",
                    lock.tools.len(),
                    lock.prompts.as_ref().map_or(0, |m| m.len()),
                    lock.resources.as_ref().map_or(0, |m| m.len())
                );
                Ok(())
            } else {
                let blocked = !verdict.blocked.is_empty();
                append_audit_opt(
                    audit_path.as_deref(),
                    "mcp-lock",
                    if blocked && block {
                        "verify_blocked"
                    } else {
                        "verify_warned"
                    },
                    json!({
                        "preset": preset.as_str(),
                        "tools": {"added": diff.tools.added, "removed": diff.tools.removed, "changed": diff.tools.changed},
                        "prompts": {"added": diff.prompts.added, "removed": diff.prompts.removed, "changed": diff.prompts.changed},
                        "resources": {"added": diff.resources.added, "removed": diff.resources.removed, "changed": diff.resources.changed},
                    }),
                )?;
                if blocked {
                    eprintln!(
                        "mcp-lock: MCP SURFACE MISMATCH [preset {preset}] — possible rug-pull:\n{}",
                        verdict.blocked
                    );
                    eprintln!("Review it with `mcp-lock diff --old <before.json> --new <after.json>`; if legitimate, re-run `mcp-lock lock` to accept it.");
                    if block {
                        alert_from_env(
                            "mcp-lock-block",
                            "mcp-lock blocked an MCP surface mismatch (possible rug-pull)",
                        );
                        std::process::exit(2);
                    }
                    eprintln!(
                        "mcp-lock: policy block_schema_changes=false — warning only, not blocking"
                    );
                } else {
                    eprintln!(
                        "mcp-lock: surface changed but preset {preset} tolerates it — warning only (re-run `mcp-lock lock` to accept)"
                    );
                }
                Ok(())
            }
        }
        Cmd::AuditVerify { audit_log } => {
            let count = match verify_chain(&audit_log) {
                Ok(n) => n,
                Err(e) => {
                    alert_from_env(
                        "audit-verify-failure",
                        "audit log hash-chain verification failed (possible tampering)",
                    );
                    return Err(e);
                }
            };
            println!(
                "audit log OK — {count} entr{} hash-chained, no tampering detected",
                if count == 1 { "y" } else { "ies" }
            );
            Ok(())
        }
        Cmd::Diff {
            old,
            new,
            policy,
            audit_log,
        } => {
            let policy = Policy::load_opt(policy.as_deref())?;
            let audit_path = resolve_audit_path(audit_log, &policy);
            let old_tools = load_tools(Some(&old), &[]).await?;
            let new_tools = load_tools(Some(&new), &[]).await?;
            let (added, removed, changed) = detailed_diff(&old_tools, &new_tools)?;
            append_audit_opt(
                audit_path.as_deref(),
                "mcp-lock",
                "diff",
                json!({
                    "added": added,
                    "removed": removed,
                    "changed": changed.iter().map(|c| &c.name).collect::<Vec<_>>(),
                }),
            )?;
            if added.is_empty() && removed.is_empty() && changed.is_empty() {
                println!("mcp-lock diff: no tool changes");
                return Ok(());
            }
            for name in &added {
                println!("ADDED    {name}");
            }
            for name in &removed {
                println!("REMOVED  {name}");
            }
            for change in &changed {
                println!("CHANGED  {}", change.name);
                for detail in &change.details {
                    println!("           {detail}");
                }
            }
            std::process::exit(2);
        }
        Cmd::Init {
            client,
            config,
            dry_run,
            lock,
            preset,
        } => {
            let mut wrap_prefix = vec!["proxy".to_string()];
            if let Some(lock) = lock {
                wrap_prefix.push("--lock".into());
                wrap_prefix.push(lock.display().to_string());
            }
            if let Some(preset) = preset {
                wrap_prefix.push("--preset".into());
                wrap_prefix.push(Preset::from(preset).as_str().into());
            }
            let opts = init::InitOptions {
                client,
                config,
                dry_run,
                wrap_prefix,
            };
            let report = init::run_init("mcp-lock", &opts)?;
            print!("{}", init::render_report("mcp-lock", &opts, &report));
            if !dry_run && !report.wrapped.is_empty() {
                eprintln!(
                    "note: wrapped servers verify against mcp.lock by default — \
                     run `mcp-lock lock -- <server command>` once per server first"
                );
            }
            Ok(())
        }
        Cmd::Proxy {
            lock,
            preset,
            policy,
            server,
        } => {
            let policy = Policy::load_opt(policy.as_deref())?;
            let lock = read_lockfile(&lock)?;
            let preset = resolve_preset(preset, &policy, Some(&lock))?;
            if server.is_empty() {
                bail!("proxy mode needs a server command: mcp-lock proxy --lock mcp.lock -- <command...>");
            }
            run_proxy(lock, preset, &server).await
        }
    }
}

fn read_lockfile(path: &PathBuf) -> Result<Lockfile> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read lockfile {}", path.display()))?;
    Lockfile::from_json(&text)
}

/// Load all surfaces from a saved payload or a live server. The bool
/// says whether prompts/resources should be locked (live server, or a
/// payload that actually contains them).
async fn load_surface(
    tools_file: Option<&std::path::Path>,
    server: &[String],
) -> Result<(Surface, bool)> {
    if let Some(path) = tools_file {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let payload: Value = serde_json::from_str(&text)
            .with_context(|| format!("{} is not valid JSON", path.display()))?;
        return extract_surface(&payload);
    }
    if server.is_empty() {
        bail!("no server command given (expected `-- <command...>` or --tools-file)");
    }
    Ok((fetch_surface(server).await?, true))
}

async fn load_tools(tools_file: Option<&std::path::Path>, server: &[String]) -> Result<Vec<Value>> {
    if let Some(path) = tools_file {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let payload: Value = serde_json::from_str(&text)
            .with_context(|| format!("{} is not valid JSON", path.display()))?;
        return extract_tools(&payload);
    }
    if server.is_empty() {
        bail!("no server command given (expected `-- <command...>` or --tools-file)");
    }
    Ok(fetch_surface(server).await?.tools)
}

fn spawn_server(server: &[String]) -> Result<Child> {
    let (program, args) = server.split_first().context("empty server command")?;
    Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn MCP server: {}", server.join(" ")))
}

async fn send_line(child: &mut Child, message: &Value) -> Result<()> {
    let stdin = child.stdin.as_mut().context("server stdin unavailable")?;
    stdin.write_all(format!("{message}\n").as_bytes()).await?;
    stdin.flush().await?;
    Ok(())
}

/// Read lines until the JSON-RPC response with `id` arrives.
async fn await_response(lines: &mut Lines<BufReader<ChildStdout>>, id: i64) -> Result<Value> {
    let deadline = Duration::from_secs(15);
    loop {
        let line = tokio::time::timeout(deadline, lines.next_line())
            .await
            .context("timed out waiting for MCP server response")??
            .context("MCP server closed stdout before responding")?;
        if line.trim().is_empty() {
            continue;
        }
        let message: Value = serde_json::from_str(&line)
            .with_context(|| format!("server emitted non-JSON on stdout: {line}"))?;
        if message.get("method").is_none() && message.get("id") == Some(&json!(id)) {
            return Ok(message);
        }
        // Notifications / server-initiated requests: ignore while fetching.
    }
}

/// Spawn the server, run the MCP handshake, and fetch `tools/list`,
/// `prompts/list`, `resources/list`, and `resources/templates/list`.
/// Surfaces the server does not implement (JSON-RPC method-not-found
/// or absent capability) come back empty rather than failing the lock.
async fn fetch_surface(server: &[String]) -> Result<Surface> {
    let mut child = spawn_server(server)?;
    let stdout = child.stdout.take().context("server stdout unavailable")?;
    let mut lines = BufReader::new(stdout).lines();

    send_line(
        &mut child,
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-lock", "version": env!("CARGO_PKG_VERSION")}
            }
        }),
    )
    .await?;
    let init = await_response(&mut lines, 1).await?;
    if let Some(error) = init.get("error") {
        bail!("MCP server returned an error on initialize: {error}");
    }
    let capabilities = init
        .get("result")
        .and_then(|r| r.get("capabilities"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    send_line(
        &mut child,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await?;

    let mut surface = Surface::default();
    let mut next_id = 2i64;
    // (method, capability key, result key, required?)
    for (method, capability, key, required) in [
        ("tools/list", "tools", "tools", true),
        ("prompts/list", "prompts", "prompts", false),
        ("resources/list", "resources", "resources", false),
        (
            "resources/templates/list",
            "resources",
            "resourceTemplates",
            false,
        ),
    ] {
        if !required && capabilities.get(capability).is_none() {
            continue;
        }
        let id = next_id;
        next_id += 1;
        send_line(
            &mut child,
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": {}}),
        )
        .await?;
        let response = await_response(&mut lines, id).await?;
        if let Some(error) = response.get("error") {
            if required {
                bail!("MCP server returned an error on {method}: {error}");
            }
            eprintln!("mcp-lock: note: {method} unavailable ({error}); locking it as empty");
            continue;
        }
        let items = response
            .get("result")
            .and_then(|r| r.get(key))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        match key {
            "tools" => surface.tools = items,
            "prompts" => surface.prompts = items,
            _ => surface.resources.extend(items),
        }
    }

    let _ = child.kill().await;
    Ok(surface)
}

/// Transparent proxy: client stdin → server stdin, server stdout →
/// client stdout, verifying every list response on the way back.
/// On mismatch the response is replaced with a JSON-RPC error, the
/// upstream is terminated, and the proxy exits non-zero.
async fn run_proxy(lock: Lockfile, preset: Preset, server: &[String]) -> Result<()> {
    let mut child = spawn_server(server)?;
    let mut server_stdin = child.stdin.take().context("server stdin unavailable")?;
    let server_stdout = child.stdout.take().context("server stdout unavailable")?;

    // Client → server pump.
    let pump = tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if server_stdin
                .write_all(format!("{line}\n").as_bytes())
                .await
                .is_err()
            {
                break;
            }
            if server_stdin.flush().await.is_err() {
                break;
            }
        }
        // Client disconnected: closing server stdin lets it exit.
        drop(server_stdin);
    });

    let mut lines = BufReader::new(server_stdout).lines();
    let mut client_stdout = tokio::io::stdout();
    let mut blocked: Option<String> = None;

    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        // Verify list responses (tools/prompts/resources); forward
        // everything else verbatim.
        if let Ok(message) = serde_json::from_str::<Value>(&line) {
            if let Ok(Some(diff)) = check_surface_response(&lock, &message) {
                for warning in &diff.warnings {
                    eprintln!("mcp-lock: warning: {warning}");
                }
                let verdict = preset.evaluate(&diff);
                for warning in &verdict.warnings {
                    eprintln!("mcp-lock: warning: {warning}");
                }
                if !verdict.blocked.is_empty() {
                    let diff = verdict.blocked;
                    let id = message.get("id").cloned().unwrap_or(Value::Null);
                    let error = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32010,
                            "message": format!(
                                "mcp-lock: MCP surface mismatch blocked (possible rug-pull):\n{diff}"
                            )
                        }
                    });
                    client_stdout
                        .write_all(format!("{error}\n").as_bytes())
                        .await?;
                    client_stdout.flush().await?;
                    blocked = Some(diff.to_string());
                    break;
                }
            }
        }
        client_stdout
            .write_all(format!("{line}\n").as_bytes())
            .await?;
        client_stdout.flush().await?;
    }

    pump.abort();
    let _ = child.kill().await;

    if let Some(diff) = blocked {
        eprintln!("mcp-lock: BLOCKED rug-pull and terminated upstream:\n{diff}");
        alert_from_env(
            "mcp-lock-block",
            "mcp-lock blocked a rug-pull and terminated the upstream MCP server",
        );
        std::process::exit(2);
    }
    Ok(())
}
