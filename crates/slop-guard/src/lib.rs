//! Core logic for `slop-guard`: manifest parsing and slopsquatting
//! heuristics.
//!
//! Coding agents sometimes hallucinate package names that do not exist;
//! attackers register those names with malicious code ("slopsquatting").
//! This crate extracts dependencies from `package.json`,
//! `requirements.txt`, `Cargo.toml`, and `go.mod`, then flags:
//!
//! - **Typosquats** of well-known packages (Levenshtein distance 1, or 2
//!   for longer names) — e.g. `reqeusts`, `expresss`.
//! - **Suspicious name patterns** (warnings).
//! - In online mode: packages that **do not exist** in the registry,
//!   were **published very recently**, or have **very few downloads**.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ecosystem {
    Npm,
    PyPi,
    Crates,
    Go,
}

impl Ecosystem {
    pub fn label(&self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPi => "pypi",
            Ecosystem::Crates => "crates.io",
            Ecosystem::Go => "go",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub ecosystem: Ecosystem,
    pub name: String,
    /// Manifest file the dependency was found in.
    pub source: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// Must not be installed.
    Blocked(String),
    /// Worth a human look, does not fail the check.
    Warning(String),
}

#[derive(Debug, Clone)]
pub struct Assessment {
    pub dependency: Dependency,
    pub findings: Vec<Finding>,
}

impl Assessment {
    pub fn is_blocked(&self) -> bool {
        self.findings
            .iter()
            .any(|f| matches!(f, Finding::Blocked(_)))
    }
}

// ---------------------------------------------------------------------------
// Manifest discovery & parsing
// ---------------------------------------------------------------------------

/// Find manifest files at `path` (a file, or a directory scanned
/// recursively, skipping `.git`, `target`, and `node_modules`).
pub fn find_manifests(path: &Path) -> Vec<PathBuf> {
    const NAMES: [&str; 4] = ["package.json", "requirements.txt", "Cargo.toml", "go.mod"];
    if path.is_file() {
        return vec![path.to_path_buf()];
    }
    let mut found = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir() {
                let name = entry.file_name();
                if !matches!(name.to_str(), Some(".git" | "target" | "node_modules")) {
                    stack.push(entry_path);
                }
            } else if entry_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| NAMES.contains(&n))
            {
                found.push(entry_path);
            }
        }
    }
    found.sort();
    found
}

/// Parse one manifest file into dependencies, based on its filename.
pub fn parse_manifest(path: &Path) -> Result<Vec<Dependency>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let names = match path.file_name().and_then(|n| n.to_str()) {
        Some("package.json") => parse_package_json(&text)?,
        Some("requirements.txt") => parse_requirements_txt(&text),
        Some("Cargo.toml") => parse_cargo_toml(&text),
        Some("go.mod") => parse_go_mod(&text),
        other => anyhow::bail!("unsupported manifest: {}", other.unwrap_or("<unknown>")),
    };
    let ecosystem = match path.file_name().and_then(|n| n.to_str()) {
        Some("package.json") => Ecosystem::Npm,
        Some("requirements.txt") => Ecosystem::PyPi,
        Some("go.mod") => Ecosystem::Go,
        _ => Ecosystem::Crates,
    };
    Ok(names
        .into_iter()
        .map(|name| Dependency {
            ecosystem,
            name,
            source: path.to_path_buf(),
        })
        .collect())
}

pub fn parse_package_json(text: &str) -> Result<Vec<String>> {
    let value: Value = serde_json::from_str(text).context("package.json is not valid JSON")?;
    let mut names = BTreeSet::new();
    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if let Some(deps) = value.get(section).and_then(Value::as_object) {
            for name in deps.keys() {
                names.insert(name.clone());
            }
        }
    }
    Ok(names.into_iter().collect())
}

pub fn parse_requirements_txt(text: &str) -> Vec<String> {
    let mut names = BTreeSet::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue; // blank, comment, or pip option (-r, -e, --index-url…)
        }
        // Strip extras, version specifiers, environment markers, URLs.
        let name: String = line
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        if !name.is_empty() {
            names.insert(normalize_pypi(&name));
        }
    }
    names.into_iter().collect()
}

/// Minimal Cargo.toml dependency extraction: keys under any
/// `[*dependencies]` table, plus `[dependencies.<name>]` subtables.
/// (Full TOML parsing is unnecessary weight for name extraction.)
pub fn parse_cargo_toml(text: &str) -> Vec<String> {
    let mut names = BTreeSet::new();
    let mut in_deps = false;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            let section = line.trim_matches(|c| c == '[' || c == ']').trim();
            if let Some((_, dep)) = section.split_once("dependencies.") {
                // [dependencies.foo] / [target.'cfg(...)'.dependencies.foo]
                let name = dep.trim().trim_matches('"').trim_matches('\'');
                if !name.is_empty() {
                    names.insert(name.to_owned());
                }
                in_deps = false;
            } else {
                in_deps = section == "dependencies"
                    || section.ends_with(".dependencies")
                    || section == "dev-dependencies"
                    || section == "build-dependencies"
                    || section.ends_with("dev-dependencies")
                    || section.ends_with("build-dependencies");
            }
            continue;
        }
        if in_deps {
            if let Some((key, _)) = line.split_once('=') {
                let name = key.trim().trim_matches('"').trim_matches('\'');
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                {
                    names.insert(name.to_owned());
                }
            }
        }
    }
    names.into_iter().collect()
}

/// Extract module paths from `go.mod`: single-line `require x v1.2.3`
/// and `require ( ... )` blocks. `replace`/`exclude`/`module` lines
/// and `// indirect` comments are handled (indirect deps are still
/// installed, so they are still checked).
pub fn parse_go_mod(text: &str) -> Vec<String> {
    let mut names = BTreeSet::new();
    let mut in_require_block = false;
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if in_require_block {
            if line == ")" {
                in_require_block = false;
                continue;
            }
            if let Some(module) = line.split_whitespace().next() {
                names.insert(module.to_owned());
            }
            continue;
        }
        if line == "require (" {
            in_require_block = true;
        } else if let Some(rest) = line.strip_prefix("require ") {
            if let Some(module) = rest.split_whitespace().next() {
                names.insert(module.to_owned());
            }
        }
    }
    names.into_iter().collect()
}

/// PyPI names are case-insensitive with `-`/`_`/`.` equivalence (PEP 503).
pub fn normalize_pypi(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

// ---------------------------------------------------------------------------
// Heuristics
// ---------------------------------------------------------------------------

/// Classic Levenshtein edit distance.
pub fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

/// If `name` looks like a typosquat of a popular package, return that
/// package's name. Exact popular names are fine; distance 1 always
/// flags, distance 2 flags for names of 8+ characters.
pub fn typosquat_of(ecosystem: Ecosystem, name: &str) -> Option<&'static str> {
    let normalized = match ecosystem {
        Ecosystem::PyPi => normalize_pypi(name),
        // Go modules are paths; squatting targets the final segment
        // (e.g. github.com/spf13/cobraa). Exact popular modules pass.
        Ecosystem::Go => name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase(),
        _ => name.to_ascii_lowercase(),
    };
    let popular = popular_packages(ecosystem);
    if popular.contains(&normalized.as_str()) {
        return None;
    }
    // Scoped npm packages (@scope/name) are judged on the bare name only
    // if the scope itself is not a well-known one; simplest safe rule:
    // skip typosquat checks for scoped names (squatting a scope is a
    // different, registry-controlled problem).
    if normalized.starts_with('@') {
        return None;
    }
    popular
        .iter()
        .filter(|candidate| {
            let distance = levenshtein(&normalized, candidate);
            distance == 1 || (distance == 2 && normalized.len() >= 8)
        })
        .min_by_key(|candidate| levenshtein(&normalized, candidate))
        .copied()
}

/// Warning-level name patterns.
pub fn suspicious_pattern(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    if lower.len() > 40 {
        return Some("unusually long package name".into());
    }
    for marker in ["free-", "-free", "official-", "-official", "real-", "best-"] {
        if lower.contains(marker) {
            return Some(format!("name contains marketing marker `{marker}`"));
        }
    }
    // Digit-for-letter homoglyphs, e.g. `l0dash`, `rea1ct`.
    if lower.chars().any(|c| c.is_ascii_digit())
        && lower.chars().any(|c| c.is_ascii_alphabetic())
        && lower.len() <= 12
        && !lower.chars().next().is_some_and(|c| c.is_ascii_digit())
        && lower
            .chars()
            .filter(|c| c.is_ascii_digit())
            .all(|c| matches!(c, '0' | '1' | '3' | '5'))
    {
        return Some("name mixes digits into letters (possible homoglyph)".into());
    }
    None
}

/// Offline assessment: typosquat + pattern heuristics.
pub fn assess_offline(dependency: &Dependency) -> Assessment {
    let mut findings = Vec::new();
    if let Some(target) = typosquat_of(dependency.ecosystem, &dependency.name) {
        findings.push(Finding::Blocked(format!(
            "possible typosquat of popular {} package `{target}`",
            dependency.ecosystem.label()
        )));
    }
    if let Some(reason) = suspicious_pattern(&dependency.name) {
        findings.push(Finding::Warning(reason));
    }
    Assessment {
        dependency: dependency.clone(),
        findings,
    }
}

/// Well-known packages per ecosystem (typosquat targets). Deliberately
/// a curated shortlist of the most-squatted names, not an exhaustive
/// registry mirror.
pub fn popular_packages(ecosystem: Ecosystem) -> &'static [&'static str] {
    match ecosystem {
        Ecosystem::Npm => &[
            "react",
            "react-dom",
            "express",
            "lodash",
            "axios",
            "chalk",
            "commander",
            "debug",
            "moment",
            "underscore",
            "request",
            "async",
            "uuid",
            "dotenv",
            "cors",
            "body-parser",
            "mongoose",
            "jsonwebtoken",
            "bcrypt",
            "nodemon",
            "typescript",
            "webpack",
            "eslint",
            "prettier",
            "jest",
            "mocha",
            "vue",
            "angular",
            "next",
            "nuxt",
            "svelte",
            "jquery",
            "bootstrap",
            "tailwindcss",
            "socket.io",
            "redis",
            "pg",
            "mysql",
            "mongodb",
            "prisma",
            "zod",
            "yup",
            "ajv",
            "glob",
            "rimraf",
            "mkdirp",
            "semver",
            "minimist",
            "yargs",
            "inquirer",
            "ora",
            "winston",
            "morgan",
            "helmet",
            "passport",
            "multer",
            "sharp",
            "puppeteer",
            "playwright",
            "cypress",
            "vite",
            "rollup",
            "babel",
            "core-js",
            "tslib",
        ],
        Ecosystem::PyPi => &[
            "requests",
            "numpy",
            "pandas",
            "django",
            "flask",
            "fastapi",
            "pytest",
            "setuptools",
            "pip",
            "wheel",
            "urllib3",
            "certifi",
            "idna",
            "charset-normalizer",
            "click",
            "jinja2",
            "werkzeug",
            "sqlalchemy",
            "pydantic",
            "uvicorn",
            "gunicorn",
            "celery",
            "redis",
            "boto3",
            "botocore",
            "awscli",
            "tensorflow",
            "torch",
            "scikit-learn",
            "matplotlib",
            "scipy",
            "pillow",
            "opencv-python",
            "beautifulsoup4",
            "lxml",
            "pyyaml",
            "toml",
            "python-dateutil",
            "pytz",
            "six",
            "typing-extensions",
            "attrs",
            "packaging",
            "cryptography",
            "paramiko",
            "fabric",
            "ansible",
            "docker",
            "kubernetes",
            "openai",
            "anthropic",
            "langchain",
            "transformers",
            "huggingface-hub",
            "tqdm",
            "rich",
            "colorama",
            "loguru",
            "httpx",
            "aiohttp",
            "websockets",
            "grpcio",
            "protobuf",
        ],
        Ecosystem::Crates => &[
            "serde",
            "serde-json",
            "tokio",
            "clap",
            "anyhow",
            "thiserror",
            "regex",
            "rand",
            "chrono",
            "uuid",
            "log",
            "env-logger",
            "tracing",
            "tracing-subscriber",
            "reqwest",
            "hyper",
            "axum",
            "actix-web",
            "rocket",
            "diesel",
            "sqlx",
            "sea-orm",
            "futures",
            "async-trait",
            "itertools",
            "lazy-static",
            "once-cell",
            "parking-lot",
            "crossbeam",
            "rayon",
            "num-traits",
            "libc",
            "syn",
            "quote",
            "proc-macro2",
            "heck",
            "unicode-ident",
            "semver",
            "url",
            "http",
            "bytes",
            "mio",
            "socket2",
            "pin-project-lite",
            "cfg-if",
            "bitflags",
            "smallvec",
            "hashbrown",
            "indexmap",
            "ahash",
            "fnv",
            "memchr",
            "itoa",
            "ryu",
            "base64",
            "hex",
            "sha2",
            "md5",
            "hmac",
            "rand-core",
            "getrandom",
        ],
        // Final path segments of widely-used Go modules.
        Ecosystem::Go => &[
            "cobra",
            "viper",
            "gin",
            "echo",
            "fiber",
            "mux",
            "chi",
            "testify",
            "zap",
            "logrus",
            "gorm",
            "sqlx",
            "redis",
            "kafka-go",
            "grpc",
            "protobuf",
            "uuid",
            "jwt",
            "casbin",
            "prometheus",
            "client-go",
            "controller-runtime",
            "aws-sdk-go",
            "aws-sdk-go-v2",
            "mongo-driver",
            "pgx",
            "ent",
            "wire",
            "mock",
            "pflag",
            "afero",
            "cast",
            "mapstructure",
            "yaml",
            "toml",
            "websocket",
            "validator",
            "cron",
            "sarama",
            "nats.go",
            "go-redis",
            "resty",
            "colly",
            "chromedp",
            "bubbletea",
            "lipgloss",
            "hugo",
            "terraform",
            "kubernetes",
            "docker",
            "containerd",
            "etcd",
            "consul",
            "vault",
            "nomad",
            "packer",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levenshtein_basics() {
        assert_eq!(levenshtein("requests", "requests"), 0);
        assert_eq!(levenshtein("reqeusts", "requests"), 2); // transposition = 2 edits
        assert_eq!(levenshtein("expresss", "express"), 1);
        assert_eq!(levenshtein("", "abc"), 3);
    }

    #[test]
    fn detects_typosquats_and_passes_real_packages() {
        assert_eq!(typosquat_of(Ecosystem::PyPi, "reqeusts"), Some("requests"));
        assert_eq!(typosquat_of(Ecosystem::Npm, "expresss"), Some("express"));
        assert_eq!(
            typosquat_of(Ecosystem::Crates, "serde-jsn"),
            Some("serde-json")
        );
        assert_eq!(typosquat_of(Ecosystem::PyPi, "requests"), None);
        assert_eq!(typosquat_of(Ecosystem::Npm, "express"), None);
        assert_eq!(typosquat_of(Ecosystem::Npm, "@types/node"), None);
        assert_eq!(typosquat_of(Ecosystem::PyPi, "my-internal-lib"), None);
    }

    #[test]
    fn parses_all_manifest_kinds() {
        let npm = parse_package_json(
            r#"{"dependencies":{"express":"^4"},"devDependencies":{"jest":"^29"}}"#,
        )
        .unwrap();
        assert_eq!(npm, ["express", "jest"]);

        let pypi = parse_requirements_txt(
            "# comment\nrequests==2.31.0\nFlask[async]>=3\n-r other.txt\nnumpy ; python_version>'3.8'\n",
        );
        assert_eq!(pypi, ["flask", "numpy", "requests"]);

        let cargo = parse_cargo_toml(
            "[package]\nname=\"x\"\n[dependencies]\nserde={version=\"1\"}\ntokio=\"1\"\n[dev-dependencies]\ncriterion=\"0.5\"\n[dependencies.clap]\nversion=\"4\"\n",
        );
        assert_eq!(cargo, ["clap", "criterion", "serde", "tokio"]);
    }

    #[test]
    fn parses_go_mod_and_flags_segment_typosquats() {
        let deps = parse_go_mod(
            "module example.com/app\n\ngo 1.22\n\nrequire github.com/spf13/cobra v1.8.0\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n\tgithub.com/stretchr/testify v1.8.4 // indirect\n)\n\nreplace example.com/old => ./local\n",
        );
        assert_eq!(
            deps,
            [
                "github.com/gin-gonic/gin",
                "github.com/spf13/cobra",
                "github.com/stretchr/testify"
            ]
        );
        assert_eq!(
            typosquat_of(Ecosystem::Go, "github.com/spf13/cobraa"),
            Some("cobra")
        );
        assert_eq!(typosquat_of(Ecosystem::Go, "github.com/spf13/cobra"), None);
        assert_eq!(
            typosquat_of(Ecosystem::Go, "example.com/my-internal-lib"),
            None
        );
    }

    #[test]
    fn suspicious_patterns_warn() {
        assert!(suspicious_pattern("free-react-download").is_some());
        assert!(suspicious_pattern("l0dash").is_some());
        assert!(suspicious_pattern("serde").is_none());
    }
}
