//! `slop-guard` — slopsquatting blocker.
//!
//! ```text
//! slop-guard check [PATH] [--offline] [--allowlist FILE] [--min-age-days 30]
//! ```
//!
//! Scans `package.json` / `requirements.txt` / `Cargo.toml` (a single
//! file, or a directory recursively), flags typosquats of popular
//! packages and suspicious names, and — unless `--offline` — verifies
//! each package exists in its registry, is not brand new, and has some
//! download history. Exits non-zero when anything is blocked, so it can
//! gate CI or a pre-install hook. Network failures degrade to warnings,
//! never to a silent pass of a package that was actually checked and
//! found missing.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::Value;

use slop_guard::{
    assess_offline, audit_cargo_lock, find_manifests, parse_manifest, Assessment, Dependency,
    Ecosystem, Finding,
};
use suite_policy::{append_audit_opt, resolve_audit_path, Policy};

#[derive(Debug, Parser)]
#[command(
    name = "slop-guard",
    version,
    about = "Block AI-hallucinated (slopsquatted) packages before install"
)]
struct Args {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Scan manifests and report suspicious dependencies.
    Check {
        /// Manifest file or directory to scan.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Skip registry lookups (heuristics only).
        #[arg(long)]
        offline: bool,
        /// File with one allowed package per line (`name` or
        /// `ecosystem:name`, `#` comments allowed).
        #[arg(long)]
        allowlist: Option<PathBuf>,
        /// Block packages first published fewer than this many days ago
        /// (default 30, or policy min_package_age_days).
        #[arg(long)]
        min_age_days: Option<u64>,
        /// Warn when total/monthly downloads are below this
        /// (default 100, or policy min_downloads).
        #[arg(long)]
        min_downloads: Option<u64>,
        /// Unified policy.toml (CLI flags override policy values).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Append a hash-chained audit entry to this JSONL file.
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Report blocked packages but exit 0 (or policy warn_only).
        #[arg(long)]
        warn_only: bool,
        /// Output format: human text or machine-readable JSON (CI).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Also audit the full resolved Cargo.lock graph (transitive
        /// crates included) with offline heuristics. Publish-age
        /// policy cannot be verified from a lockfile and is reported
        /// as unverified, never silently passed.
        #[arg(long)]
        transitive: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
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
            &mut Args::command(),
            "slop-guard",
            &mut std::io::stdout(),
        );
        return Ok(());
    }
    let args = Args::parse();
    let Cmd::Check {
        path,
        offline,
        allowlist,
        min_age_days,
        min_downloads,
        policy,
        audit_log,
        warn_only,
        format,
        transitive,
    } = args.command;

    let policy = Policy::load_opt(policy.as_deref())?;
    let audit_path = resolve_audit_path(audit_log, &policy);
    let offline = offline || policy.slop_guard.offline.unwrap_or(false);
    let warn_only = warn_only || policy.slop_guard.warn_only.unwrap_or(false);
    let min_age_days = min_age_days
        .or(policy.slop_guard.min_package_age_days)
        .unwrap_or(30);
    let min_downloads = min_downloads
        .or(policy.slop_guard.min_downloads)
        .unwrap_or(100);
    let allowlist_path = allowlist.or_else(|| policy.slop_guard.allowlist.clone());
    let allowlist = load_allowlist(allowlist_path.as_deref())?;
    let manifests = find_manifests(&path);
    if manifests.is_empty() && !transitive {
        eprintln!(
            "slop-guard: no package.json / requirements.txt / Cargo.toml / go.mod / Package.swift / Package.resolved found under {}",
            path.display()
        );
        std::process::exit(2);
    }

    let mut dependencies = Vec::new();
    for manifest in &manifests {
        dependencies.extend(parse_manifest(manifest)?);
    }
    // De-duplicate identical (ecosystem, name) pairs.
    let mut seen = BTreeSet::new();
    dependencies.retain(|d| {
        seen.insert((
            d.ecosystem,
            d.name.clone(),
            d.origin.clone(),
            d.branch.clone(),
        ))
    });

    let client = if offline {
        None
    } else {
        Some(
            reqwest::blocking::Client::builder()
                .user_agent(concat!("slop-guard/", env!("CARGO_PKG_VERSION")))
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .context("failed to build HTTP client")?,
        )
    };

    let mut assessments: Vec<Assessment> = Vec::new();
    let mut skipped = 0usize;
    for dependency in &dependencies {
        if is_allowlisted(&allowlist, dependency) {
            skipped += 1;
            continue;
        }
        let mut assessment = assess_offline(dependency);
        if let Some(client) = &client {
            check_registry(
                client,
                dependency,
                min_age_days,
                min_downloads,
                &mut assessment,
            );
        }
        assessments.push(assessment);
    }

    match format {
        OutputFormat::Text => report(&assessments, dependencies.len(), skipped, offline),
        OutputFormat::Json => report_json(&assessments, dependencies.len(), skipped, offline),
    }

    let mut transitive_blocked: Vec<String> = Vec::new();
    if transitive {
        transitive_blocked = run_transitive(&path, format)?;
    }

    let mut blocked_names: Vec<String> = assessments
        .iter()
        .filter(|a| a.is_blocked())
        .map(|a| format!("{}:{}", a.dependency.ecosystem.label(), a.dependency.name))
        .collect();
    blocked_names.extend(transitive_blocked);
    append_audit_opt(
        audit_path.as_deref(),
        "slop-guard",
        "check",
        serde_json::json!({
            "checked": dependencies.len(),
            "blocked": blocked_names,
            "allowlisted": skipped,
            "offline": offline,
            "warn_only": warn_only,
        }),
    )?;
    if !blocked_names.is_empty() {
        if warn_only {
            eprintln!("slop-guard: warn-only mode — blocked packages reported, exit 0");
        } else {
            std::process::exit(1);
        }
    }
    Ok(())
}

/// Audit Cargo.lock (at `path`, or `<path>/Cargo.lock`) transitively.
/// Returns blocked `crates:name` entries for exit-code handling.
fn run_transitive(path: &std::path::Path, format: OutputFormat) -> Result<Vec<String>> {
    let lock = if path.file_name().is_some_and(|n| n == "Cargo.lock") {
        path.to_path_buf()
    } else {
        path.join("Cargo.lock")
    };
    if !lock.exists() {
        eprintln!(
            "slop-guard: --transitive given but no Cargo.lock at {}",
            lock.display()
        );
        std::process::exit(2);
    }
    let report = audit_cargo_lock(&lock)?;
    let blocked: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.assessment.is_blocked())
        .map(|f| format!("crates:{}", f.assessment.dependency.name))
        .collect();
    match format {
        OutputFormat::Text => {
            for f in &report.findings {
                for finding in &f.assessment.findings {
                    let (level, message) = match finding {
                        Finding::Blocked(m) => ("BLOCKED", m),
                        Finding::Warning(m) => ("warning", m),
                    };
                    println!(
                        "[{level}] crates:{} {} (depth {}, via {}) — {message}",
                        f.assessment.dependency.name,
                        f.version,
                        f.depth,
                        f.chain.join(" -> ")
                    );
                }
            }
            println!(
                "slop-guard transitive: {} packages ({} direct, {} transitive) — {} blocked;                  publish age unverified offline for {} registry package(s) (Cargo.lock has no dates)",
                report.total_packages,
                report.direct,
                report.transitive,
                blocked.len(),
                report.age_unverified
            );
        }
        OutputFormat::Json => {
            let findings: Vec<Value> = report
                .findings
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "name": f.assessment.dependency.name,
                        "version": f.version,
                        "depth": f.depth,
                        "chain": f.chain,
                        "blocked": f.assessment.is_blocked(),
                        "findings": f.assessment.findings.iter().map(|x| match x {
                            Finding::Blocked(m) => serde_json::json!({"level":"blocked","message":m}),
                            Finding::Warning(m) => serde_json::json!({"level":"warning","message":m}),
                        }).collect::<Vec<_>>(),
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "tool": "slop-guard",
                    "transitive": {
                        "lockfile": lock.display().to_string(),
                        "total_packages": report.total_packages,
                        "direct": report.direct,
                        "transitive": report.transitive,
                        "blocked": blocked.len(),
                        "age_unverified": report.age_unverified,
                        "findings": findings,
                    }
                }))
                .expect("JSON report serializes")
            );
        }
    }
    Ok(blocked)
}

fn load_allowlist(path: Option<&std::path::Path>) -> Result<BTreeSet<String>> {
    let mut allowlist = BTreeSet::new();
    if let Some(path) = path {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read allowlist {}", path.display()))?;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if !line.is_empty() {
                allowlist.insert(line.to_ascii_lowercase());
            }
        }
    }
    Ok(allowlist)
}

fn is_allowlisted(allowlist: &BTreeSet<String>, dependency: &Dependency) -> bool {
    allowlist.contains(&dependency.name.to_ascii_lowercase())
        || allowlist.contains(&format!(
            "{}:{}",
            dependency.ecosystem.label(),
            dependency.name.to_ascii_lowercase()
        ))
}

fn report(assessments: &[Assessment], total: usize, skipped: usize, offline: bool) {
    let blocked: Vec<&Assessment> = assessments.iter().filter(|a| a.is_blocked()).collect();
    let warned: Vec<&Assessment> = assessments
        .iter()
        .filter(|a| !a.is_blocked() && !a.findings.is_empty())
        .collect();

    for assessment in assessments {
        for finding in &assessment.findings {
            let (level, message) = match finding {
                Finding::Blocked(m) => ("BLOCKED", m),
                Finding::Warning(m) => ("warning", m),
            };
            println!(
                "[{level}] {}:{} — {message} (in {})",
                assessment.dependency.ecosystem.label(),
                assessment.dependency.name,
                assessment.dependency.source.display()
            );
        }
    }

    println!(
        "slop-guard: checked {total} dependencies{} — {} blocked, {} warning(s), {skipped} allowlisted",
        if offline { " (offline heuristics)" } else { "" },
        blocked.len(),
        warned.len()
    );
    if !blocked.is_empty() {
        println!(
            "Do not install blocked packages. If one is a legitimate internal package, \
             add it to an --allowlist file."
        );
    }
}

/// Machine-readable report for CI: one JSON object with per-dependency
/// findings and a summary. Exit code semantics are unchanged.
fn report_json(assessments: &[Assessment], total: usize, skipped: usize, offline: bool) {
    let dependencies: Vec<Value> = assessments
        .iter()
        .map(|a| {
            let findings: Vec<Value> = a
                .findings
                .iter()
                .map(|f| match f {
                    Finding::Blocked(m) => {
                        serde_json::json!({"level": "blocked", "message": m})
                    }
                    Finding::Warning(m) => {
                        serde_json::json!({"level": "warning", "message": m})
                    }
                })
                .collect();
            serde_json::json!({
                "ecosystem": a.dependency.ecosystem.label(),
                "name": a.dependency.name,
                "origin": a.dependency.origin,
                "branch": a.dependency.branch,
                "source": a.dependency.source.display().to_string(),
                "blocked": a.is_blocked(),
                "findings": findings,
            })
        })
        .collect();
    let blocked = assessments.iter().filter(|a| a.is_blocked()).count();
    let warned = assessments
        .iter()
        .filter(|a| !a.is_blocked() && !a.findings.is_empty())
        .count();
    let out = serde_json::json!({
        "tool": "slop-guard",
        "offline": offline,
        "summary": {
            "checked": total,
            "blocked": blocked,
            "warnings": warned,
            "allowlisted": skipped,
        },
        "dependencies": dependencies,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).expect("JSON report serializes")
    );
}

// ---------------------------------------------------------------------------
// Registry checks (online mode)
// ---------------------------------------------------------------------------

struct RegistryInfo {
    /// Days since first publication, if known.
    age_days: Option<u64>,
    /// Total (crates.io) or last-month (npm) downloads, if known.
    downloads: Option<u64>,
}

fn check_registry(
    client: &reqwest::blocking::Client,
    dependency: &Dependency,
    min_age_days: u64,
    min_downloads: u64,
    assessment: &mut Assessment,
) {
    if dependency.ecosystem == Ecosystem::Swift {
        // SwiftPM has no central registry; be honest instead of a
        // silent pass.
        assessment.findings.push(Finding::Warning(
            "SwiftPM has no central registry — existence/age unverified; \
             offline typosquat/owner heuristics only"
                .into(),
        ));
        return;
    }
    match fetch_registry_info(client, dependency) {
        Ok(Some(info)) => {
            if let Some(age) = info.age_days {
                if age < min_age_days {
                    assessment.findings.push(Finding::Blocked(format!(
                        "first published {age} day(s) ago (< {min_age_days}) — \
                         hallucinated names are often registered just before an attack"
                    )));
                }
            }
            if let Some(downloads) = info.downloads {
                if downloads < min_downloads {
                    assessment.findings.push(Finding::Warning(format!(
                        "only {downloads} downloads (< {min_downloads})"
                    )));
                }
            }
        }
        Ok(None) => {
            assessment.findings.push(Finding::Blocked(format!(
                "package does not exist on {} — possible AI-hallucinated name",
                dependency.ecosystem.label()
            )));
        }
        Err(err) => {
            assessment.findings.push(Finding::Warning(format!(
                "registry check failed ({err:#}); existence/age unverified"
            )));
        }
    }
}

/// `Ok(None)` means the registry definitively has no such package.
fn fetch_registry_info(
    client: &reqwest::blocking::Client,
    dependency: &Dependency,
) -> Result<Option<RegistryInfo>> {
    let name = &dependency.name;
    match dependency.ecosystem {
        Ecosystem::Npm => {
            let encoded = name.replace('/', "%2F");
            let Some(json) = get_json(client, &format!("https://registry.npmjs.org/{encoded}"))?
            else {
                return Ok(None);
            };
            let created = json
                .get("time")
                .and_then(|t| t.get("created"))
                .and_then(Value::as_str);
            let downloads = get_json(
                client,
                &format!("https://api.npmjs.org/downloads/point/last-month/{encoded}"),
            )
            .ok()
            .flatten()
            .and_then(|j| j.get("downloads").and_then(Value::as_u64));
            Ok(Some(RegistryInfo {
                age_days: created.and_then(age_days_from_iso_date),
                downloads,
            }))
        }
        Ecosystem::PyPi => {
            let Some(json) = get_json(client, &format!("https://pypi.org/pypi/{name}/json"))?
            else {
                return Ok(None);
            };
            // Earliest upload across all releases ≈ first publication.
            let mut earliest: Option<&str> = None;
            if let Some(releases) = json.get("releases").and_then(Value::as_object) {
                for files in releases.values() {
                    if let Some(files) = files.as_array() {
                        for file in files {
                            if let Some(uploaded) = file.get("upload_time").and_then(Value::as_str)
                            {
                                if earliest.map_or(true, |e| uploaded < e) {
                                    earliest = Some(uploaded);
                                }
                            }
                        }
                    }
                }
            }
            Ok(Some(RegistryInfo {
                age_days: earliest.and_then(age_days_from_iso_date),
                downloads: None, // PyPI does not publish download counts here.
            }))
        }
        Ecosystem::Go => {
            // Module proxy: /<module>/@latest returns version + time.
            // Uppercase letters in module paths are !-escaped.
            let escaped: String = name
                .chars()
                .flat_map(|c| {
                    if c.is_ascii_uppercase() {
                        vec!['!', c.to_ascii_lowercase()]
                    } else {
                        vec![c]
                    }
                })
                .collect();
            let Some(json) = get_json(
                client,
                &format!("https://proxy.golang.org/{escaped}/@latest"),
            )?
            else {
                return Ok(None);
            };
            Ok(Some(RegistryInfo {
                age_days: json
                    .get("Time")
                    .and_then(Value::as_str)
                    .and_then(age_days_from_iso_date),
                downloads: None, // The module proxy publishes no counts.
            }))
        }
        Ecosystem::Swift => Ok(Some(RegistryInfo {
            age_days: None,
            downloads: None,
        })),
        Ecosystem::Crates => {
            let Some(json) = get_json(client, &format!("https://crates.io/api/v1/crates/{name}"))?
            else {
                return Ok(None);
            };
            let krate = json.get("crate");
            Ok(Some(RegistryInfo {
                age_days: krate
                    .and_then(|c| c.get("created_at"))
                    .and_then(Value::as_str)
                    .and_then(age_days_from_iso_date),
                downloads: krate
                    .and_then(|c| c.get("downloads"))
                    .and_then(Value::as_u64),
            }))
        }
    }
}

fn get_json(client: &reqwest::blocking::Client, url: &str) -> Result<Option<Value>> {
    let response = client
        .get(url)
        .send()
        .with_context(|| format!("GET {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let response = response
        .error_for_status()
        .with_context(|| format!("GET {url}"))?;
    Ok(Some(
        response.json().with_context(|| format!("parsing {url}"))?,
    ))
}

/// Age in days from an ISO-8601 date/datetime's date part.
fn age_days_from_iso_date(iso: &str) -> Option<u64> {
    let date = iso.get(..10)?;
    let mut parts = date.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    let created_days = days_from_civil(year, month, day);
    let today_days = (SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() / 86_400) as i64;
    u64::try_from(today_days - created_days).ok()
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((month + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_conversion() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10_957);
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
    }

    #[test]
    fn age_from_iso_date() {
        // A date far in the past is old; nonsense is None.
        assert!(age_days_from_iso_date("2010-01-01T00:00:00Z").unwrap() > 3650);
        assert!(age_days_from_iso_date("not-a-date").is_none());
    }
}
