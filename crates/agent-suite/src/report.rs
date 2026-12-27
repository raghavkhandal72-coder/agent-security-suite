//! `agent-suite report` — one shareable security-posture report.
//!
//! Aggregates the doctor checks, `mcp.lock` status, `policy.toml`
//! summary, hash-chained audit verification, and offline slop-guard
//! findings into a single artifact a developer can hand to a
//! teammate, a reviewer, or their future self:
//!
//! ```text
//! agent-suite report .                    # human summary on stdout
//! agent-suite report . --json             # machine-readable JSON
//! agent-suite report . --html report.html # self-contained HTML file
//! ```
//!
//! The HTML is fully self-contained (inline CSS, no scripts, no
//! external assets) and every interpolated value is HTML-escaped —
//! project paths and package names are attacker-influenceable input
//! and must never break out of the markup. Nothing here touches the
//! network: slop-guard runs its offline heuristics only.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::doctor::{run_doctor, Check, DoctorOptions, Status};

#[derive(Debug, Clone, Default)]
pub struct ReportOptions {
    pub path: PathBuf,
    pub policy: Option<PathBuf>,
    pub audit_log: Option<PathBuf>,
    pub lock: Option<PathBuf>,
    pub skip_keychain: bool,
    /// PATH override for the doctor binary probe (tests).
    pub path_env: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: &'static str, // "blocked" | "warning"
    pub package: String,
    pub ecosystem: String,
    pub manifest: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub generated_unix: u64,
    pub project: String,
    /// Heuristic 0–100 posture score (see `score`); a triage aid,
    /// not a certification.
    pub score: u32,
    pub grade: &'static str,
    pub checks: Vec<Check>,
    pub policy_summary: Vec<String>,
    pub lock_summary: String,
    pub audit_summary: String,
    pub manifests: usize,
    pub dependencies_checked: usize,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn blocked(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == "blocked")
            .count()
    }
    pub fn warnings(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == "warning")
            .count()
    }
    pub fn failures(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == Status::Fail)
            .count()
    }
    /// True when the posture needs action (doctor FAIL or a blocked
    /// package) — the CLI exits nonzero then, like `doctor`.
    pub fn needs_action(&self) -> bool {
        self.failures() > 0 || self.blocked() > 0
    }
}

/// Transparent, documented heuristic: start at 100, −20 per doctor
/// FAIL, −3 per doctor WARN (capped −15 total, so a partial install
/// alone cannot zero the score), −10 per blocked package (capped
/// −40), −2 per slop-guard warning (capped −10); floored at 0.
/// Deliberately simple so anyone reading the report can recompute
/// it by hand.
fn score(checks: &[Check], blocked: usize, warnings: usize) -> u32 {
    let fails = checks.iter().filter(|c| c.status == Status::Fail).count() as i64;
    let warns = checks.iter().filter(|c| c.status == Status::Warn).count() as i64;
    let s: i64 = 100
        - 20 * fails
        - (3 * warns).min(15)
        - (10 * blocked as i64).min(40)
        - (2 * warnings as i64).min(10);
    s.clamp(0, 100) as u32
}

fn grade(score: u32) -> &'static str {
    match score {
        90..=100 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
}

pub fn build_report(opts: &ReportOptions) -> Report {
    let base = if opts.path.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        opts.path.clone()
    };
    let checks = run_doctor(&DoctorOptions {
        path: base.clone(),
        policy: opts.policy.clone(),
        audit_log: opts.audit_log.clone(),
        lock: opts.lock.clone(),
        path_env: opts.path_env.clone(),
        skip_keychain: opts.skip_keychain,
    });

    // --- policy summary (values only, never file contents) ---
    let policy_path = opts.policy.clone().or_else(|| {
        let p = base.join("policy.toml");
        p.exists().then_some(p)
    });
    let mut policy = suite_policy::Policy::default();
    let policy_summary = match &policy_path {
        Some(p) => match suite_policy::Policy::load(p) {
            Ok(loaded) => {
                let lines = vec![
                    format!("file: {}", p.display()),
                    format!(
                        "mcp_lock.block_schema_changes = {:?}, preset = {:?}",
                        loaded.mcp_lock.block_schema_changes, loaded.mcp_lock.preset
                    ),
                    format!(
                        "slop_guard.offline = {:?}, warn_only = {:?}, min_package_age_days = {:?}, min_downloads = {:?}",
                        loaded.slop_guard.offline,
                        loaded.slop_guard.warn_only,
                        loaded.slop_guard.min_package_age_days,
                        loaded.slop_guard.min_downloads
                    ),
                    format!("pii_shield.redact = {:?}", loaded.pii_shield.redact),
                ];
                policy = loaded;
                lines
            }
            Err(e) => vec![format!("invalid {}: {e:#}", p.display())],
        },
        None => vec!["none found — defaults apply".into()],
    };

    // --- mcp.lock status ---
    let lock_path = opts.lock.clone().or_else(|| {
        let p = base.join("mcp.lock");
        p.exists().then_some(p)
    });
    let lock_summary = match &lock_path {
        Some(p) => match std::fs::read_to_string(p)
            .map_err(anyhow::Error::from)
            .and_then(|t| mcp_lock::Lockfile::from_json(&t))
        {
            Ok(lock) => format!(
                "{} tools pinned, prompts {}, resources {} ({})",
                lock.tools.len(),
                lock.prompts
                    .as_ref()
                    .map_or("NOT pinned".into(), |m| format!("{} pinned", m.len())),
                lock.resources
                    .as_ref()
                    .map_or("NOT pinned".into(), |m| format!("{} pinned", m.len())),
                p.display()
            ),
            Err(e) => format!("invalid {}: {e:#}", p.display()),
        },
        None => "none found — run `mcp-lock lock`".into(),
    };

    // --- audit chain ---
    let audit_path = suite_policy::resolve_audit_path(opts.audit_log.clone(), &policy)
        .map(|p| if p.is_absolute() { p } else { base.join(p) })
        .or_else(|| {
            let p = base.join("audit.jsonl");
            p.exists().then_some(p)
        });
    let audit_summary = match &audit_path {
        Some(p) if p.exists() => match suite_policy::verify_chain(p) {
            Ok(n) => format!("hash chain verified, {n} entries ({})", p.display()),
            Err(e) => format!("CHAIN BROKEN: {e:#} ({})", p.display()),
        },
        _ => "no audit log found".into(),
    };

    // --- slop-guard findings (offline heuristics only) ---
    let manifests = slop_guard::find_manifests(&base);
    let mut findings = Vec::new();
    let mut checked = 0usize;
    for manifest in &manifests {
        match slop_guard::parse_manifest(manifest) {
            Ok(deps) => {
                for dep in &deps {
                    checked += 1;
                    for finding in &slop_guard::assess_offline(dep).findings {
                        let (severity, reason) = match finding {
                            slop_guard::Finding::Blocked(r) => ("blocked", r.clone()),
                            slop_guard::Finding::Warning(r) => ("warning", r.clone()),
                        };
                        findings.push(Finding {
                            severity,
                            package: dep.name.clone(),
                            ecosystem: dep.ecosystem.label().to_string(),
                            manifest: manifest.display().to_string(),
                            reason,
                        });
                    }
                }
            }
            Err(e) => findings.push(Finding {
                severity: "warning",
                package: "(unparseable manifest)".into(),
                ecosystem: "-".into(),
                manifest: manifest.display().to_string(),
                reason: format!("{e:#}"),
            }),
        }
    }

    // Same package flagged in several manifests is one problem, not
    // many — dedupe so the score and the list stay honest.
    findings.sort_by(|a, b| {
        (a.severity, &a.package, &a.reason).cmp(&(b.severity, &b.package, &b.reason))
    });
    findings.dedup_by(|a, b| {
        a.severity == b.severity && a.package == b.package && a.reason == b.reason
    });
    let blocked = findings.iter().filter(|f| f.severity == "blocked").count();
    let warnings = findings.iter().filter(|f| f.severity == "warning").count();
    let score = score(&checks, blocked, warnings);

    Report {
        generated_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        project: base.display().to_string(),
        score,
        grade: grade(score),
        checks,
        policy_summary,
        lock_summary,
        audit_summary,
        manifests: manifests.len(),
        dependencies_checked: checked,
        findings,
    }
}

pub fn to_json(report: &Report) -> Value {
    json!({
        "tool": "agent-suite report",
        "version": env!("CARGO_PKG_VERSION"),
        "generated_unix": report.generated_unix,
        "project": report.project,
        "posture": {
            "score": report.score,
            "grade": report.grade,
            "needs_action": report.needs_action(),
            "scoring": "100 -20/doctor FAIL -3/doctor WARN (cap -15) -10/blocked package (cap -40) -2/slop warning (cap -10), floored at 0 (heuristic triage aid, not a certification)",
        },
        "doctor_checks": report.checks.iter().map(|c| json!({
            "name": c.name,
            "status": c.status.label(),
            "detail": c.detail,
        })).collect::<Vec<_>>(),
        "policy": report.policy_summary,
        "mcp_lock": report.lock_summary,
        "audit": report.audit_summary,
        "slop_guard": {
            "manifests": report.manifests,
            "dependencies_checked": report.dependencies_checked,
            "blocked": report.blocked(),
            "warnings": report.warnings(),
            "findings": report.findings.iter().map(|f| json!({
                "severity": f.severity,
                "package": f.package,
                "ecosystem": f.ecosystem,
                "manifest": f.manifest,
                "reason": f.reason,
            })).collect::<Vec<_>>(),
        },
    })
}

pub fn render_text(report: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "agent-suite security posture report — {}\n",
        report.project
    ));
    out.push_str(&format!(
        "posture score: {}/100 (grade {}){}\n\n",
        report.score,
        report.grade,
        if report.needs_action() {
            " — ACTION NEEDED"
        } else {
            ""
        }
    ));
    out.push_str(&crate::doctor::render_table(&report.checks));
    out.push_str("\npolicy.toml\n");
    for line in &report.policy_summary {
        out.push_str(&format!("  {line}\n"));
    }
    out.push_str(&format!("\nmcp.lock\n  {}\n", report.lock_summary));
    out.push_str(&format!("\naudit log\n  {}\n", report.audit_summary));
    out.push_str(&format!(
        "\nslop-guard (offline): {} manifest(s), {} dependencies checked, {} blocked, {} warning(s)\n",
        report.manifests,
        report.dependencies_checked,
        report.blocked(),
        report.warnings()
    ));
    for f in &report.findings {
        out.push_str(&format!(
            "  [{}] {} ({}) in {} — {}\n",
            f.severity.to_uppercase(),
            f.package,
            f.ecosystem,
            f.manifest,
            f.reason
        ));
    }
    out.push_str(
        "\nShare it: agent-suite report . --html report.html   ·   machine-readable: --json\n",
    );
    out.push_str("thank you for using agent-security-suite\n");
    out
}

/// Escape every HTML-significant character. Applied to ALL
/// interpolated data — paths, package names, reasons, details.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn render_dashboard(report: &Report, paths: &[PathBuf]) -> anyhow::Result<String> {
    Ok(render(report, &crate::dashboard::history(report, paths)?))
}

pub fn render_html(report: &Report) -> String {
    render(report, "")
}

fn render(report: &Report, history: &str) -> String {
    let e = escape_html;
    let mut checks_rows = String::new();
    for c in &report.checks {
        let class = match c.status {
            Status::Ok => "ok",
            Status::Warn => "warn",
            Status::Fail => "fail",
        };
        checks_rows.push_str(&format!(
            "<tr><td><span class=\"badge {class}\">{}</span></td><td>{}</td><td>{}</td></tr>\n",
            c.status.label(),
            e(&c.name),
            e(&c.detail)
        ));
    }
    let policy_items: String = report
        .policy_summary
        .iter()
        .map(|l| format!("<li><code>{}</code></li>\n", e(l)))
        .collect();
    let findings_rows = if report.findings.is_empty() {
        "<tr><td colspan=\"4\" class=\"ok\">No findings — every checked dependency passes the offline heuristics.</td></tr>\n".to_string()
    } else {
        report
            .findings
            .iter()
            .map(|f| {
                format!(
                    "<tr><td><span class=\"badge {}\">{}</span></td><td><code>{}</code> ({})</td><td>{}</td><td>{}</td></tr>\n",
                    if f.severity == "blocked" { "fail" } else { "warn" },
                    f.severity.to_uppercase(),
                    e(&f.package),
                    e(&f.ecosystem),
                    e(&f.manifest),
                    e(&f.reason)
                )
            })
            .collect()
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security posture report — {project}</title>
<style>{css}</style>
</head>
<body>
<main>
<nav><strong>AGENT SUITE</strong><a href='#checks'>Checks</a><a href='#policy'>Controls</a><a href='#findings'>Dependencies</a></nav>
<header><h1>Security posture report</h1>{action}</header>
<p class="sub"><code>{project}</code> · Generated locally · Unix {generated}</p>
<div class="metrics">
<div>Score · Grade {grade}<b class="score">{score}/100</b></div>
<div>Failed checks<b class="fail">{failed}</b></div>
<div>Blocked packages<b class="fail">{blocked}</b></div>
<div>Package warnings<b class="warn">{warnings}</b></div>
</div>
{history}
<section id="checks"><h2>Doctor checks</h2>
<table><tr><th>Status</th><th>Check</th><th>Detail</th></tr>
{checks_rows}</table></section>
<section id="policy">

<h2>policy.toml</h2>
<ul>
{policy_items}</ul>

<h2>mcp.lock</h2>
<p>{lock}</p>

<h2>Audit log (hash-chained)</h2>
<p>{audit}</p>

</section>
<section id="findings"><h2>Dependency findings</h2>
<p class="sub">{manifests} manifest(s) · {deps} dependencies checked · {blocked} blocked · {warnings} warning(s)</p>
<table><tr><th>Severity</th><th>Package</th><th>Manifest</th><th>Reason</th></tr>
{findings_rows}</table></section>
<details><summary>How scoring works</summary><p>Start at 100. Subtract 20 per failed check, 3 per check warning (up to 15), 10 per blocked package (up to 40) and 2 per package warning (up to 10). The minimum is zero. This is a triage estimate.</p></details>

<footer>
<p>thank you for using <strong>agent-security-suite</strong> 🙏</p>
<p>Part of the AI-agent security ecosystem:
<a href="https://github.com/raghavkhandal72-coder/agent-security-suite">agent-security-suite</a> ·
<a href="https://github.com/raghavkhandal72-coder/mcp-keepalive">mcp-keepalive</a> ·
<a href="https://github.com/raghavkhandal72-coder/pqc-ast">pqc-ast</a> ·
<a href="https://github.com/raghavkhandal72-coder/cybersec-agent-skills">cybersec-agent-skills</a></p>
<p>Generated locally. No telemetry, no network calls were made for this report.</p>
</footer>
</main>
</body>
</html>
"#,
        css = include_str!("dashboard.css"),
        failed = report.failures(),
        project = e(&report.project),
        generated = report.generated_unix,
        score = report.score,
        grade = report.grade,
        action = if report.needs_action() {
            " <span class=\"fail\"><strong>ACTION NEEDED</strong></span>"
        } else {
            ""
        },
        checks_rows = checks_rows,
        policy_items = policy_items,
        lock = e(&report.lock_summary),
        audit = e(&report.audit_summary),
        manifests = report.manifests,
        deps = report.dependencies_checked,
        blocked = report.blocked(),
        warnings = report.warnings(),
        findings_rows = findings_rows,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn fixture(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "agent-suite-report-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_report(dir: &Path) -> Report {
        std::fs::write(
            dir.join("requirements.txt"),
            "requests==2.32.0\nreqeusts==1.0\n",
        )
        .unwrap();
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
        build_report(&ReportOptions {
            path: dir.to_path_buf(),
            skip_keychain: true,
            path_env: Some(String::new()),
            ..Default::default()
        })
    }

    #[test]
    fn dashboard_compares_snapshots_and_escapes_prior_data() {
        let dir = fixture("history");
        let report = sample_report(&dir);
        let file = dir.join("past.json");
        let mut prior = to_json(&report);
        prior["slop_guard"]["findings"][0]["package"] = json!("<script>old</script>");
        prior["posture"]["score"] = json!(100);
        std::fs::write(&file, prior.to_string()).unwrap();
        let html = render_dashboard(&report, std::slice::from_ref(&file)).unwrap();
        assert!(html.contains("New (1)") && html.contains("No longer flagged (1)"));
        assert!(html.contains("&lt;script&gt;old") && !html.contains("<script"));
        assert!(html.contains(&format!("{} vs previous", report.score as i64 - 100)));
        prior["project"] = json!("another project");
        std::fs::write(&file, prior.to_string()).unwrap();
        assert!(render_dashboard(&report, &[file]).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn aggregates_doctor_policy_lock_audit_and_findings() {
        let dir = fixture("agg");
        let report = sample_report(&dir);
        assert_eq!(report.manifests, 1);
        assert_eq!(report.dependencies_checked, 2);
        assert_eq!(report.blocked(), 1, "reqeusts typosquat must block");
        assert!(report.needs_action());
        assert!(
            report.lock_summary.contains("1 tools pinned"),
            "{}",
            report.lock_summary
        );
        assert!(
            report.audit_summary.contains("verified"),
            "{}",
            report.audit_summary
        );
        assert!(report
            .policy_summary
            .iter()
            .any(|l| l.contains("offline = Some(true)")));
        assert!(
            report.score < 100 && report.score > 0,
            "score {}",
            report.score
        );
        let text = render_text(&report);
        assert!(text.contains("posture score"), "{text}");
        assert!(
            text.contains("thank you for using agent-security-suite"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_shape_is_stable() {
        let dir = fixture("json");
        let report = sample_report(&dir);
        let v = to_json(&report);
        assert_eq!(v["tool"], "agent-suite report");
        assert!(v["posture"]["score"].is_u64());
        assert!(v["posture"]["grade"].is_string());
        assert_eq!(v["posture"]["needs_action"], true);
        assert!(v["doctor_checks"].as_array().unwrap().len() >= 8);
        assert_eq!(v["slop_guard"]["blocked"], 1);
        assert_eq!(v["slop_guard"]["findings"][0]["package"], "reqeusts");
        assert!(v["mcp_lock"].as_str().unwrap().contains("pinned"));
        assert!(v["audit"].as_str().unwrap().contains("verified"));
        // Round-trips as valid JSON text.
        let text = serde_json::to_string(&v).unwrap();
        assert!(serde_json::from_str::<Value>(&text).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn html_escapes_all_data_and_is_self_contained() {
        let evil = "<script>alert(\"x\")</script>&'path'";
        let report = Report {
            generated_unix: 1,
            project: evil.into(),
            score: 42,
            grade: "D",
            checks: vec![Check {
                name: evil.into(),
                status: Status::Fail,
                detail: evil.into(),
            }],
            policy_summary: vec![evil.into()],
            lock_summary: evil.into(),
            audit_summary: evil.into(),
            manifests: 1,
            dependencies_checked: 1,
            findings: vec![Finding {
                severity: "blocked",
                package: evil.into(),
                ecosystem: evil.into(),
                manifest: evil.into(),
                reason: evil.into(),
            }],
        };
        let html = render_html(&report);
        assert!(
            !html.contains("<script>alert"),
            "unescaped script leaked:\n{html}"
        );
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(html.contains("&quot;x&quot;"), "{html}");
        assert!(html.contains("&#39;path&#39;"), "{html}");
        // Self-contained: inline CSS only, no external assets/scripts.
        assert!(html.contains("<style>"));
        assert!(!html.contains("<script"), "{html}");
        assert!(!html.contains("<link"), "{html}");
        assert!(!html.contains("src=\"http"), "{html}");
        assert!(html.contains("thank you for using"), "{html}");
        assert!(html.contains("mcp-keepalive"), "{html}");
    }

    #[test]
    fn escape_html_covers_all_significant_chars() {
        assert_eq!(escape_html("&<>\"'"), "&amp;&lt;&gt;&quot;&#39;");
        assert_eq!(escape_html("plain text 123"), "plain text 123");
    }

    #[test]
    fn score_and_grade_are_transparent() {
        let ok = vec![Check {
            name: "a".into(),
            status: Status::Ok,
            detail: String::new(),
        }];
        assert_eq!(score(&ok, 0, 0), 100);
        assert_eq!(grade(100), "A");
        let bad = vec![
            Check {
                name: "a".into(),
                status: Status::Fail,
                detail: String::new(),
            },
            Check {
                name: "b".into(),
                status: Status::Warn,
                detail: String::new(),
            },
        ];
        assert_eq!(score(&bad, 1, 1), 100 - 20 - 3 - 10 - 2);
        assert_eq!(score(&bad, 99, 99), 100 - 20 - 3 - 40 - 10, "caps apply");
        let many_fails: Vec<Check> = (0..9)
            .map(|i| Check {
                name: i.to_string(),
                status: Status::Fail,
                detail: String::new(),
            })
            .collect();
        assert_eq!(score(&many_fails, 99, 99), 0, "floored at 0");
        assert_eq!(grade(0), "F");
    }
}
