//! `env-ghost` — ephemeral secrets injector. No `.env` on disk.
//!
//! ```text
//! env-ghost set OPENAI_API_KEY          # prompts (no echo), stores in OS keychain
//! env-ghost run --secret OPENAI_API_KEY -- npm start
//! env-ghost list                        # names only, never values
//! env-ghost delete OPENAI_API_KEY
//! ```
//!
//! Secrets are injected only into the child process environment. They
//! are never written to a file and never printed. The child's exit code
//! is propagated exactly.

use std::io::{IsTerminal, Read};
use std::process::Command;

use anyhow::{bail, Context, Result};
use clap::{CommandFactory, Parser, Subcommand};

use std::path::PathBuf;
use std::sync::OnceLock;

use env_ghost::{
    audit_log_path, check_secrets, delete_secret, direnv_exports, ensure_gitignored, fetch_secret,
    import_entries, load_registry, parse_dotenv, registry_path, save_registry, shred_file,
    store_secret, validate_name, Backend,
};
use suite_policy::{append_audit, Policy};

/// Resolved audit path (--audit-log > policy [audit] > ENV_GHOST_AUDIT_LOG).
static AUDIT_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();

#[derive(Debug, Parser)]
#[command(
    name = "env-ghost",
    version,
    about = "Inject keychain secrets into a child process — no .env on disk"
)]
struct Args {
    /// Unified policy.toml (only [audit] log_path applies here).
    #[arg(long, global = true)]
    policy: Option<PathBuf>,
    /// Append hash-chained audit entries (secret names only) to this
    /// JSONL file. Overrides policy and ENV_GHOST_AUDIT_LOG.
    #[arg(long, global = true)]
    audit_log: Option<PathBuf>,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Run a command with secrets injected into its environment.
    Run {
        /// Secret name to inject (repeatable).
        #[arg(long = "secret", required = true)]
        secrets: Vec<String>,
        /// Where to fetch secrets from: keychain (default) or env (CI/tests).
        #[arg(long, default_value = "keychain")]
        backend: Backend,
        /// The command to run, after `--`.
        #[arg(
            required = true,
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        command: Vec<String>,
    },
    /// Store a secret in the OS keychain (prompts without echo on a TTY,
    /// otherwise reads stdin).
    Set { name: String },
    /// Delete a secret from the keychain and the registry.
    Delete { name: String },
    /// Import an existing .env file into the keychain (1-command
    /// migration). Verifies every key by reading it back; values are
    /// never printed. With --shred, securely overwrites and deletes
    /// the .env afterwards and ensures .gitignore covers it.
    Import {
        /// Path to the .env file to import.
        path: PathBuf,
        /// Overwrite + delete the .env after successful verified import.
        #[arg(long)]
        shred: bool,
        /// List keys that would be imported; write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Overwrite secrets that already exist (default: skip them).
        #[arg(long)]
        force: bool,
        /// Where to store secrets: keychain (default) or env (CI/tests;
        /// env values do not persist beyond this process).
        #[arg(long, default_value = "keychain")]
        backend: Backend,
    },
    /// List stored secret names (never values).
    List,
    /// Verify secrets exist without printing values (CI pre-flight).
    /// With no names, checks everything in the registry. Exits 2 if
    /// any are missing or empty.
    Check {
        /// Secret names to check (default: all registered names).
        names: Vec<String>,
        #[arg(long, default_value = "keychain")]
        backend: Backend,
    },
    /// Print shell completions (bash, zsh, fish, elvish, powershell).
    /// e.g. `env-ghost completions zsh > ~/.zfunc/_env-ghost`
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Print `export NAME='value'` lines for direnv. Put
    /// `eval "$(env-ghost direnv)"` in .envrc (see --envrc), or
    /// `eval "$(env-ghost direnv NAME ...)"` for specific secrets.
    /// This is the one explicit command whose stdout carries values;
    /// never redirect it to a file.
    Direnv {
        /// Secret names to export (default: all registered names).
        names: Vec<String>,
        #[arg(long, default_value = "keychain")]
        backend: Backend,
        /// Print a ready-to-paste .envrc snippet instead (no values).
        #[arg(long)]
        envrc: bool,
    },
}

fn main() -> Result<()> {
    let args = Args::parse();
    let policy = Policy::load_opt(args.policy.as_deref())?;
    let audit_path = args
        .audit_log
        .clone()
        .or_else(|| policy.audit.log_path.clone())
        .or_else(audit_log_path);
    let _ = AUDIT_PATH.set(audit_path);
    match args.command {
        Cmd::Run {
            secrets,
            backend,
            command,
        } => run(&secrets, backend, &command),
        Cmd::Set { name } => set(&name),
        Cmd::Delete { name } => delete(&name),
        Cmd::Import {
            path,
            shred,
            dry_run,
            force,
            backend,
        } => import(&path, shred, dry_run, force, backend),
        Cmd::List => list(),
        Cmd::Check { names, backend } => check(&names, backend),
        Cmd::Completions { shell } => {
            clap_complete::generate(
                shell,
                &mut Args::command(),
                "env-ghost",
                &mut std::io::stdout(),
            );
            Ok(())
        }
        Cmd::Direnv {
            names,
            backend,
            envrc,
        } => direnv(&names, backend, envrc),
    }
}

fn audit(action: &str, names: &[String]) {
    if let Some(Some(path)) = AUDIT_PATH.get() {
        // Names only — secret values never enter the audit log.
        let details = serde_json::json!({ "secrets": names });
        if let Err(err) = append_audit(path, "env-ghost", action, details) {
            eprintln!("env-ghost: warning: audit log failed: {err:#}");
        }
    }
}

fn check(names: &[String], backend: Backend) -> Result<()> {
    let names = if names.is_empty() {
        load_registry(&registry_path())?.names
    } else {
        names.to_vec()
    };
    if names.is_empty() {
        bail!("no secrets to check (registry is empty; pass names explicitly)");
    }
    let statuses = check_secrets(backend, &names)?;
    audit("check", &names);
    let mut missing = 0;
    for status in &statuses {
        if status.present {
            println!(
                "OK      {} ({} chars)",
                status.name,
                status.value_len.unwrap_or(0)
            );
        } else {
            missing += 1;
            println!("MISSING {}", status.name);
        }
    }
    if missing > 0 {
        eprintln!(
            "env-ghost: {missing} of {} secret(s) missing",
            statuses.len()
        );
        std::process::exit(2);
    }
    Ok(())
}

fn run(secrets: &[String], backend: Backend, command: &[String]) -> Result<()> {
    // Fetch everything first: fail before spawning if anything is
    // missing, so the child never starts half-configured.
    let mut envs = Vec::new();
    for name in secrets {
        envs.push((name.clone(), fetch_secret(backend, name)?));
    }

    audit("run", secrets);
    let (program, args) = command.split_first().context("no command given")?;
    let mut child = Command::new(program)
        .args(args)
        .envs(envs)
        .spawn()
        .with_context(|| format!("failed to spawn {}", command.join(" ")))?;
    let status = child.wait().context("failed to wait for child process")?;

    // Propagate the child's exit code exactly.
    match status.code() {
        Some(code) => std::process::exit(code),
        None => {
            // Terminated by a signal (Unix).
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(signal) = status.signal() {
                    std::process::exit(128 + signal);
                }
            }
            std::process::exit(1);
        }
    }
}

fn set(name: &str) -> Result<()> {
    validate_name(name)?;
    let value = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(format!("Value for {name} (input hidden): "))
            .context("failed to read secret from terminal")?
    } else {
        let mut input = String::new();
        std::io::stdin()
            .read_to_string(&mut input)
            .context("failed to read secret from stdin")?;
        input.trim_end_matches(['\r', '\n']).to_owned()
    };
    if value.is_empty() {
        bail!("refusing to store an empty secret for {name}");
    }
    store_secret(name, &value)?;
    let path = registry_path();
    let mut registry = load_registry(&path)?;
    registry.add(name);
    save_registry(&path, &registry)?;
    audit("set", std::slice::from_ref(&name.to_owned()));
    eprintln!("env-ghost: stored {name} in the OS keychain");
    Ok(())
}

fn delete(name: &str) -> Result<()> {
    validate_name(name)?;
    let removed_from_keychain = delete_secret(name)?;
    let path = registry_path();
    let mut registry = load_registry(&path)?;
    let removed_from_registry = registry.remove(name);
    save_registry(&path, &registry)?;
    if removed_from_keychain || removed_from_registry {
        audit("delete", std::slice::from_ref(&name.to_owned()));
        eprintln!("env-ghost: deleted {name}");
        Ok(())
    } else {
        bail!("secret `{name}` was not found in the keychain or registry")
    }
}

fn list() -> Result<()> {
    let registry = load_registry(&registry_path())?;
    if registry.names.is_empty() {
        eprintln!("env-ghost: no secrets stored yet (try `env-ghost set NAME`)");
    }
    for name in &registry.names {
        println!("{name}");
    }
    Ok(())
}

fn import(path: &PathBuf, shred: bool, dry_run: bool, force: bool, backend: Backend) -> Result<()> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let entries = parse_dotenv(&text)?;
    if entries.is_empty() {
        bail!("no KEY=VALUE entries found in {}", path.display());
    }
    if dry_run {
        println!(
            "env-ghost import (dry-run): {} key(s) in {} — nothing written:",
            entries.len(),
            path.display()
        );
        for entry in &entries {
            println!("  {}", entry.name);
        }
        if shred {
            println!("  (--shred would overwrite + delete the file after import)");
        }
        return Ok(());
    }
    let report = import_entries(backend, &entries, force)?;
    // Register imported names (names only) so `list`/`check` see them.
    let registry_file = registry_path();
    let mut registry = load_registry(&registry_file)?;
    for name in &report.imported {
        registry.add(name);
    }
    save_registry(&registry_file, &registry)?;
    audit("import", &report.imported);
    for name in &report.imported {
        println!("imported + verified  {name}");
    }
    for name in &report.skipped_existing {
        println!("skipped (exists)     {name}  — re-run with --force to overwrite");
    }
    eprintln!(
        "env-ghost: imported {} of {} key(s) from {}",
        report.imported.len(),
        entries.len(),
        path.display()
    );
    if shred {
        // Only shred when everything in the file is safely stored:
        // imported now, or already present (skipped) in the backend.
        shred_file(path)?;
        eprintln!("env-ghost: shredded {}", path.display());
        if ensure_gitignored(path)? {
            eprintln!("env-ghost: added .env to .gitignore next to it");
        }
    }
    Ok(())
}

fn direnv(names: &[String], backend: Backend, envrc: bool) -> Result<()> {
    if envrc {
        let suffix = if names.is_empty() {
            String::new()
        } else {
            format!(" {}", names.join(" "))
        };
        println!("# .envrc — secrets come from the OS keychain via env-ghost;");
        println!("# no .env file on disk. Run `direnv allow` after adding.");
        println!("eval \"$(env-ghost direnv{suffix})\"");
        return Ok(());
    }
    let names = if names.is_empty() {
        load_registry(&registry_path())?.names
    } else {
        names.to_vec()
    };
    if names.is_empty() {
        bail!("no secrets registered (store one with `env-ghost set NAME`)");
    }
    for line in direnv_exports(backend, &names)? {
        println!("{line}");
    }
    audit("direnv", &names);
    Ok(())
}
