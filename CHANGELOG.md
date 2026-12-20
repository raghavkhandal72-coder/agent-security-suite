# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Project logo, architecture documentation, worked examples, release /
  CodeQL / OpenSSF Scorecard workflows, `CITATION.cff`, `CODEOWNERS`.

## [0.1.0] - 2026-12-19

### Added
- `mcp-lock` — lock/verify/proxy for MCP `tools/list`; canonical sorted-key
  SHA-256 per tool; proxy blocks mutated tool lists (JSON-RPC `-32010`).
- `pii-shield` — PII/secret redaction engine with stable placeholders,
  `filter`/`restore` pipelines and a local HTTP proxy (`serve`).
- `env-ghost` — inject secrets from the OS keychain into a child process;
  no `.env` file on disk; names-only registry.
- `slop-guard` — blocks typosquatted / AI-hallucinated packages in
  `package.json`, `requirements.txt` and `Cargo.toml`, with registry
  existence/age/download checks and an allowlist.
- 33/33 workspace tests passing; clippy and rustfmt clean; CI on
  Linux/macOS/Windows.

[Unreleased]: https://github.com/raghavkhandal72-coder/agent-security-suite/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/raghavkhandal72-coder/agent-security-suite/releases/tag/v0.1.0
