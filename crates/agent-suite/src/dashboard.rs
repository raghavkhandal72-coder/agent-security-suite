//! Derive a compact timeline from explicit, offline report snapshots.
use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{ensure, Context, Result};
use serde_json::Value;

use crate::report::{escape_html, to_json, Report};

struct Snapshot {
    time: u64,
    score: u64,
    actions: BTreeSet<String>,
}

impl Snapshot {
    fn parse(value: &Value, project: &str) -> Result<Self> {
        ensure!(
            value["tool"] == "agent-suite report" && value["project"] == project,
            "expected an agent-suite report for {project}"
        );
        let time = value["generated_unix"]
            .as_u64()
            .context("missing timestamp")?;
        let score = value["posture"]["score"]
            .as_u64()
            .filter(|n| *n <= 100)
            .context("invalid score")?;
        let mut actions = BTreeSet::new();
        for check in value["doctor_checks"]
            .as_array()
            .context("missing checks")?
        {
            match check["status"].as_str() {
                Some("FAIL") => {
                    actions.insert(format!(
                        "Check · {}",
                        check["name"].as_str().context("missing name")?
                    ));
                }
                Some("OK" | "WARN") => (),
                _ => anyhow::bail!("invalid status"),
            }
        }
        for item in value["slop_guard"]["findings"]
            .as_array()
            .context("missing findings")?
        {
            match item["severity"].as_str() {
                Some("blocked") => {
                    actions.insert(format!(
                        "Package · {} / {}",
                        item["ecosystem"].as_str().context("missing ecosystem")?,
                        item["package"].as_str().context("missing package")?
                    ));
                }
                Some("warning") => (),
                _ => anyhow::bail!("invalid severity"),
            }
        }
        Ok(Self {
            time,
            score,
            actions,
        })
    }
}

pub fn history(report: &Report, paths: &[PathBuf]) -> Result<String> {
    if paths.is_empty() {
        return Ok(String::new());
    }
    ensure!(paths.len() <= 12, "supply at most 12 previous snapshots");
    let current = Snapshot::parse(&to_json(report), &report.project)?;
    let mut past = Vec::new();
    for path in paths {
        let source = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let snapshot = Snapshot::parse(&serde_json::from_slice(&source)?, &report.project)
            .with_context(|| format!("invalid baseline {}", path.display()))?;
        ensure!(
            snapshot.time <= current.time,
            "baseline timestamp is in the future"
        );
        past.push(snapshot);
    }
    past.sort_by_key(|s| s.time);
    let previous = past.last().context("empty history")?;
    let delta = current.score as i64 - previous.score as i64;
    let bars: String = past
        .iter()
        .chain([&current])
        .map(|s| {
            format!(
                "<div title=\"Unix time {}\"><b>{}</b><i style=\"height:{}%\"></i></div>",
                s.time, s.score, s.score
            )
        })
        .collect();
    let mut html = format!("<section><h2>Score history <small>{delta:+} vs previous</small></h2>
        <div class=\"chart\">{bars}</div><p class=\"sub\">Oldest to current · Compared with Unix {}</p>", previous.time);
    for (label, left, right, class) in [
        ("New", &current.actions, &previous.actions, "fail"),
        (
            "No longer flagged",
            &previous.actions,
            &current.actions,
            "ok",
        ),
    ] {
        let changes: Vec<_> = left.difference(right).collect();
        html.push_str(&format!(
            "<details open><summary class=\"{class}\">{label} ({})</summary><ul>",
            changes.len()
        ));
        for name in changes {
            html.push_str(&format!("<li>{}</li>", escape_html(name)));
        }
        html.push_str("</ul></details>");
    }
    html.push_str("</section>");
    Ok(html)
}
