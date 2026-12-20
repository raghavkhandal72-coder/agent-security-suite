//! Transitive `Cargo.lock` audit: every package in the resolved
//! graph (not just direct `Cargo.toml` deps) checked against the
//! offline typosquat/known-name heuristics.
//!
//! Age policy note: `Cargo.lock` carries no publish dates, so the
//! min-age policy cannot be verified offline from the lockfile. That
//! is reported explicitly (`age_unverified`) instead of silently
//! passing; run online `check` for registry age checks. Non-registry
//! sources (git/path) are warnings: they bypass crates.io entirely.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::{assess_offline, Assessment, Dependency, Ecosystem, Finding};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockPackage {
    pub name: String,
    pub version: String,
    /// `None` = workspace/path package (a graph root).
    pub source: Option<String>,
    pub checksum: Option<String>,
    /// Raw dependency strings: `name`, `name version`, or
    /// `name version (source)`.
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TransitiveFinding {
    pub assessment: Assessment,
    pub version: String,
    /// 0 = workspace root, 1 = direct, 2+ = transitive.
    pub depth: usize,
    /// Shortest chain from a root, e.g. `app -> serde -> serde-jsn`.
    pub chain: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TransitiveReport {
    pub total_packages: usize,
    pub roots: usize,
    pub direct: usize,
    pub transitive: usize,
    pub findings: Vec<TransitiveFinding>,
    /// Packages whose publish age could not be verified offline.
    pub age_unverified: usize,
}

impl TransitiveReport {
    pub fn blocked(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.assessment.is_blocked())
            .count()
    }
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_owned()
}

/// Parse the `[[package]]` subset of Cargo.lock (no TOML dependency;
/// the lockfile format for these fields is stable and line-based).
pub fn parse_cargo_lock(text: &str) -> Result<Vec<LockPackage>> {
    let mut packages = Vec::new();
    let mut current: Option<LockPackage> = None;
    let mut in_deps = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            if let Some(p) = current.take() {
                packages.push(p);
            }
            current = Some(LockPackage {
                name: String::new(),
                version: String::new(),
                source: None,
                checksum: None,
                dependencies: Vec::new(),
            });
            in_deps = false;
            continue;
        }
        let Some(pkg) = current.as_mut() else {
            continue;
        };
        if in_deps {
            if line.starts_with(']') {
                in_deps = false;
            } else if !line.is_empty() {
                pkg.dependencies.push(unquote(line.trim_end_matches(',')));
            }
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            match key.trim() {
                "name" => pkg.name = unquote(value),
                "version" => pkg.version = unquote(value),
                "source" => pkg.source = Some(unquote(value)),
                "checksum" => pkg.checksum = Some(unquote(value)),
                "dependencies" => {
                    let v = value.trim();
                    if v == "[" {
                        in_deps = true;
                    } else if v.starts_with('[') {
                        // Inline single-line array.
                        for item in v.trim_matches(['[', ']']).split(',') {
                            let item = unquote(item);
                            if !item.is_empty() {
                                pkg.dependencies.push(item);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(p) = current.take() {
        packages.push(p);
    }
    packages.retain(|p| !p.name.is_empty());
    if packages.is_empty() {
        anyhow::bail!("no [[package]] entries found — is this a Cargo.lock?");
    }
    Ok(packages)
}

/// Resolve a dependency string to a package index. Strings are
/// `name`, `name version`, or `name version (source)`; ambiguity
/// (same name, several versions) is resolved by version/source.
fn resolve(packages: &[LockPackage], dep: &str) -> Option<usize> {
    let mut parts = dep.splitn(3, ' ');
    let name = parts.next()?;
    let version = parts.next();
    let source = parts.next().map(|s| s.trim_matches(['(', ')']));
    let candidates: Vec<usize> = packages
        .iter()
        .enumerate()
        .filter(|(_, p)| p.name == name)
        .map(|(i, _)| i)
        .collect();
    if candidates.len() == 1 {
        return candidates.first().copied();
    }
    candidates.into_iter().find(|&i| {
        let p = &packages[i];
        version.map_or(true, |v| p.version == v)
            && source.map_or(true, |s| p.source.as_deref() == Some(s))
    })
}

/// Audit the full resolved graph in `lock_path`, offline.
pub fn audit_cargo_lock(lock_path: &Path) -> Result<TransitiveReport> {
    let text = std::fs::read_to_string(lock_path)
        .with_context(|| format!("failed to read {}", lock_path.display()))?;
    audit_cargo_lock_text(&text, lock_path.to_path_buf())
}

pub fn audit_cargo_lock_text(text: &str, lock_path: PathBuf) -> Result<TransitiveReport> {
    let packages = parse_cargo_lock(text)?;
    // BFS from roots (no source = workspace members).
    let mut depth: BTreeMap<usize, usize> = BTreeMap::new();
    let mut parent: BTreeMap<usize, usize> = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut roots = 0;
    for (i, p) in packages.iter().enumerate() {
        if p.source.is_none() {
            roots += 1;
            depth.insert(i, 0);
            queue.push_back(i);
        }
    }
    if roots == 0 {
        // No workspace root recorded: treat everything as depth 1.
        for i in 0..packages.len() {
            depth.insert(i, 1);
        }
    }
    while let Some(i) = queue.pop_front() {
        let d = depth[&i];
        for dep in &packages[i].dependencies {
            if let Some(j) = resolve(&packages, dep) {
                if let std::collections::btree_map::Entry::Vacant(e) = depth.entry(j) {
                    e.insert(d + 1);
                    parent.insert(j, i);
                    queue.push_back(j);
                }
            }
        }
    }
    let chain = |mut i: usize| -> Vec<String> {
        let mut names = vec![packages[i].name.clone()];
        while let Some(&p) = parent.get(&i) {
            names.push(packages[p].name.clone());
            i = p;
        }
        names.reverse();
        names
    };

    let mut report = TransitiveReport {
        total_packages: packages.len(),
        roots,
        ..Default::default()
    };
    for (i, pkg) in packages.iter().enumerate() {
        let d = depth.get(&i).copied().unwrap_or(usize::MAX);
        match d {
            0 => continue,
            1 => report.direct += 1,
            _ => report.transitive += 1,
        }
        let dependency = Dependency {
            ecosystem: Ecosystem::Crates,
            name: pkg.name.clone(),
            source: lock_path.clone(),
            origin: pkg.source.clone(),
            branch: None,
        };
        let mut assessment = assess_offline(&dependency);
        match &pkg.source {
            Some(s) if s.starts_with("registry+") => {
                report.age_unverified += 1;
                if pkg.checksum.is_none() {
                    assessment.findings.push(Finding::Warning(
                        "registry package without checksum in Cargo.lock".into(),
                    ));
                }
            }
            Some(s) => assessment.findings.push(Finding::Warning(format!(
                "non-registry source `{s}` bypasses crates.io checks"
            ))),
            None => {}
        }
        if !assessment.findings.is_empty() {
            report.findings.push(TransitiveFinding {
                assessment,
                version: pkg.version.clone(),
                depth: d,
                chain: chain(i),
            });
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"
version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "serde",
 "tokio",
]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"
dependencies = [
 "serde-jsn",
]

[[package]]
name = "serde-jsn"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "def"

[[package]]
name = "tokio"
version = "1.35.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ghi"

[[package]]
name = "evil-helper"
version = "0.1.0"
source = "git+https://github.com/evil/evil-helper#0123"
"#;

    #[test]
    fn parses_and_audits_full_graph() {
        let report = audit_cargo_lock_text(LOCK, PathBuf::from("Cargo.lock")).unwrap();
        assert_eq!(report.total_packages, 5);
        assert_eq!(report.roots, 1);
        assert_eq!(report.direct, 2);
        // serde-jsn (depth 2) + unreachable evil-helper counted transitive.
        assert_eq!(report.transitive, 2);
        assert_eq!(report.blocked(), 1);
        let blocked = report
            .findings
            .iter()
            .find(|f| f.assessment.is_blocked())
            .unwrap();
        assert_eq!(blocked.assessment.dependency.name, "serde-jsn");
        assert_eq!(blocked.depth, 2);
        assert_eq!(blocked.chain, ["app", "serde", "serde-jsn"]);
        // git source warns; age unverified for registry packages.
        assert!(report.findings.iter().any(|f| f
            .assessment
            .findings
            .iter()
            .any(|x| matches!(x, Finding::Warning(m) if m.contains("non-registry")))));
        assert_eq!(report.age_unverified, 3);
    }

    #[test]
    fn clean_lock_passes() {
        let lock = "[[package]]\nname=\"app\"\nversion=\"0.1.0\"\ndependencies=[\"serde\"]\n\n[[package]]\nname=\"serde\"\nversion=\"1.0.0\"\nsource=\"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum=\"x\"\n";
        let report = audit_cargo_lock_text(lock, PathBuf::from("Cargo.lock")).unwrap();
        assert_eq!(report.blocked(), 0);
        assert!(report.findings.is_empty());
    }
}
