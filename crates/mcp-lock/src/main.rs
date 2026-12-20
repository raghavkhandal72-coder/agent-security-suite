//! `mcp-lock` — lockfile for MCP tool schemas (rug-pull blocker).
//!
//! ```text
//! mcp-lock lock   --output mcp.lock -- npx -y some-mcp-server
//! mcp-lock verify --lock mcp.lock   -- npx -y some-mcp-server
//! mcp-lock proxy  --lock mcp.lock   -- npx -y some-mcp-server
//! ```
//!
//! `proxy` mode is a transparent stdio proxy (it pairs naturally with
//! mcp-keepalive) that verifies every `tools/list` response against the
//! lockfile and blocks execution on mismatch. Logs go to stderr only;
//! stdout is reserved for MCP protocol traffic.

mod init;

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};

use mcp_lock::{check_tools_response, detailed_diff, extract_tools, Lockfile};
use suite_policy::{append_audit_opt, resolve_audit_path, verify_chain, Policy};

#[derive(Debug, Parser)]
#[command(
    name = "mcp-lock",
    version,
    about = "Lock MCP tool schemas; block silent rug-pulls"
)]
struct Args {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Fetch tools/list from the server and write a lockfile.
    Lock {
        /// Where to write the lockfile.
        #[arg(long, default_value = "mcp.lock")]
        output: PathBuf,
        /// Read tools from a saved tools/list JSON payload instead of
        /// spawning the server (offline / CI use).
        #[arg(long)]
        tools_file: Option<PathBuf>,
        /// The MCP server command, after `--`.
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        server: Vec<String>,
    },
    /// Re-fetch tools/list and fail if it differs from the lockfile.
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
    },
    /// Transparent stdio proxy that blocks tool-list rug-pulls live.
    Proxy {
        #[arg(long, default_value = "mcp.lock")]
        lock: PathBuf,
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
    let args = Args::parse();
    match args.command {
        Cmd::Lock {
            output,
            tools_file,
            server,
        } => {
            let tools = load_tools(tools_file.as_deref(), &server).await?;
            let lock = Lockfile::from_tools(server, &tools)?;
            std::fs::write(&output, lock.to_json()?)
                .with_context(|| format!("failed to write {}", output.display()))?;
            eprintln!(
                "mcp-lock: locked {} tool(s) -> {} (overall {})",
                lock.tools.len(),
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
            let tools = load_tools(tools_file.as_deref(), &server).await?;
            let diff = lock.diff(&tools)?.tolerating(allow_added, allow_removed);
            if diff.is_empty() {
                append_audit_opt(
                    audit_path.as_deref(),
                    "mcp-lock",
                    "verify_ok",
                    json!({"tools": lock.tools.len()}),
                )?;
                eprintln!(
                    "mcp-lock: OK — {} tool(s) match the lockfile",
                    lock.tools.len()
                );
                Ok(())
            } else {
                append_audit_opt(
                    audit_path.as_deref(),
                    "mcp-lock",
                    if block {
                        "verify_blocked"
                    } else {
                        "verify_warned"
                    },
                    json!({
                        "added": diff.added,
                        "removed": diff.removed,
                        "changed": diff.changed,
                    }),
                )?;
                eprintln!("mcp-lock: TOOL SCHEMA MISMATCH — possible rug-pull:\n{diff}");
                eprintln!("Review it with `mcp-lock diff --old <before.json> --new <after.json>`; if legitimate, re-run `mcp-lock lock` to accept it.");
                if block {
                    std::process::exit(2);
                }
                eprintln!(
                    "mcp-lock: policy block_schema_changes=false — warning only, not blocking"
                );
                Ok(())
            }
        }
        Cmd::AuditVerify { audit_log } => {
            let count = verify_chain(&audit_log)?;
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
        } => {
            let mut wrap_prefix = vec!["proxy".to_string()];
            if let Some(lock) = lock {
                wrap_prefix.push("--lock".into());
                wrap_prefix.push(lock.display().to_string());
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
        Cmd::Proxy { lock, server } => {
            let lock = read_lockfile(&lock)?;
            if server.is_empty() {
                bail!("proxy mode needs a server command: mcp-lock proxy --lock mcp.lock -- <command...>");
            }
            run_proxy(lock, &server).await
        }
    }
}

fn read_lockfile(path: &PathBuf) -> Result<Lockfile> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read lockfile {}", path.display()))?;
    Lockfile::from_json(&text)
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
    fetch_tools(server).await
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
            if let Some(error) = message.get("error") {
                bail!("MCP server returned an error: {error}");
            }
            return Ok(message);
        }
        // Notifications / server-initiated requests: ignore while fetching.
    }
}

/// Spawn the server, run the MCP handshake, and fetch `tools/list`.
async fn fetch_tools(server: &[String]) -> Result<Vec<Value>> {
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
    await_response(&mut lines, 1).await?;

    send_line(
        &mut child,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await?;
    send_line(
        &mut child,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    )
    .await?;
    let response = await_response(&mut lines, 2).await?;

    let _ = child.kill().await;
    extract_tools(&response)
}

/// Transparent proxy: client stdin → server stdin, server stdout →
/// client stdout, verifying every tools/list response on the way back.
/// On mismatch the response is replaced with a JSON-RPC error, the
/// upstream is terminated, and the proxy exits non-zero.
async fn run_proxy(lock: Lockfile, server: &[String]) -> Result<()> {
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
        // Verify tool-list responses; forward everything else verbatim.
        if let Ok(message) = serde_json::from_str::<Value>(&line) {
            if let Ok(Some(diff)) = check_tools_response(&lock, &message) {
                if !diff.is_empty() {
                    let id = message.get("id").cloned().unwrap_or(Value::Null);
                    let error = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32010,
                            "message": format!(
                                "mcp-lock: tool schema mismatch blocked (possible rug-pull):\n{diff}"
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
        eprintln!("mcp-lock: BLOCKED tool-list rug-pull and terminated upstream:\n{diff}");
        std::process::exit(2);
    }
    Ok(())
}
