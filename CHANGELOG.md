# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added (Reverse-Uno Tarpit)
- `agent-suite tarpit [--file F] [--rounds N] [--detect-only]
  [--json]`: bounded deception defence. Prompt-injection patterns in
  stdin/file input trigger a finite maze of synthetic decoy rounds
  (fake `.env`/config fragments, `CANARY-FAKE-…` markers,
  `example.invalid` hosts — never real or echoed secrets, no
  network); rounds clamp to 1..=50 with a decoy byte cap, benign
  input passes through, exit 1 when triggered, event logged to
  stderr. Pattern-based and evadable — a time-wasting layer, not a
  replacement for blocking; use only on your own systems.

### Added (one-command init)
- `agent-suite init [PATH] [--preset strict|balanced|relaxed]
  [--force] [--dry-run]`: generates a commented preset `policy.toml`
  (verified to parse with the shared policy parser), appends only
  missing secret/audit entries to `.gitignore`, and prints a
  next-steps checklist. Existing files are never overwritten without
  `--force`, `.gitignore` is append-only and idempotent, `--dry-run`
  writes nothing, and no `mcp.lock` is fabricated — guidance shows
  how to create a real one.

### Added (posture report)
- `agent-suite report [PATH] [--html <file>] [--json]`: one shareable
  security-posture report aggregating doctor checks, mcp.lock status,
  policy.toml summary, hash-chained audit verification, and offline
  slop-guard findings (deduped per package), with a transparent
  heuristic score/grade. HTML is self-contained (inline CSS, no
  scripts/external assets) and escapes all interpolated data; JSON
  shape is stable for CI. Exit nonzero when action is needed.

### Added (batch A)
- `agent-suite doctor [PATH]`: health check table — suite binaries
  on PATH with versions, policy.toml validity, mcp.lock status
  (incl. prompts/resources pinned), hash-chained audit verification,
  OS keychain reachability. Exit 1 on failures; missing binaries /
  unreachable keychain are warnings.
- env-ghost: `completions <bash|zsh|fish|...>` (clap_complete) and
  direnv integration — `env-ghost direnv [NAME...]` prints
  shell-escaped `export` lines (the one explicit stdout-values
  command), `env-ghost direnv --envrc` prints the .envrc snippet.
- slop-guard: `check --transitive` audits the full resolved
  Cargo.lock graph (direct + transitive, BFS depth + chain) with
  offline typosquat heuristics; non-registry sources warn, missing
  checksums warn, publish-age reported unverified offline (lockfile
  has no dates) instead of silently passing.

- slop-guard pre-commit hook reworked: was `language: system`
  (binary had to be on PATH) with a stale rev note; now
  `language: script` via `scripts/pre-commit-slop-guard.sh`, which
  builds `crates/slop-guard` from the pinned checkout on first run
  (virtual workspace root cannot use pre-commit `language: rust` —
  verified, it errors). `files:` filter now also covers
  `Package.swift`/`Package.resolved`; defaults `--offline`.
  Verified with real `pre-commit try-repo`: typosquat fixture
  blocked, clean fixture passes.

### Added
- mcp-lock policy presets: `--preset strict|balanced|relaxed` on
  `lock`/`verify`/`proxy`/`init` plus `[mcp_lock] preset` in
  `policy.toml` (resolution: CLI > policy > lockfile > strict).
  Strict blocks any surface change incl. description-only edits;
  balanced blocks structural changes (added/removed, schema,
  prompt arguments, resource URI/MIME) and warns on
  description-only edits; relaxed warns on everything except
  removed/renamed tools, which still block. The preset is stored
  in `mcp.lock` under the overall hash (downgrading it in the file
  is tamper-detected), alongside per-entry structural hashes used
  to classify description-only changes; old lockfiles keep
  verifying (strict default, changes treated as structural).
  Preset mutation-matrix unit tests + CLI tests.
- pii-shield: Gemini + Ollama provider formats — auto-detected by
  path/body, structured field redaction with stable placeholders
  (`contents[].parts[].text` / `systemInstruction`, Ollama
  `messages[].content` / `prompt` / `system`), Gemini SSE
  (`candidates[].content.parts[].text`) and Ollama NDJSON streaming
  restore incl. split placeholders. Unknown shapes keep whole-body
  redaction.
- `agent-suite tui [PATH]` — new crate/binary: dark Codex-style
  2-pane TUI (ratatui + crossterm). Left: slop-guard findings
  (offline) + `mcp.lock` pinned-surface status with red/green diff
  lines. Right: `policy.toml` summary, lockfile status, and the
  hash-chained audit log with chain verification. Bottom bar:
  `↑/↓ navigate · / filter · Tab switch pane · q quit`. Terminal
  restored on exit/panic; non-TTY runs error clearly. Headless
  state + TestBackend render tests.
- env-ghost: `import <path> [--shred] [--dry-run] [--force]
  [--backend keychain|env]` 1-command .env migration — full dotenv
  parsing (export prefix, single/double quotes + escapes, comments,
  multiline quoted values; no interpolation), store + read-back
  verification per key (names only in output), existing keys skipped
  unless `--force`, `--shred` overwrites (zeros + random, fsync) and
  deletes the file only after verified import and ensures `.gitignore`
  covers it.
- mcp-lock: prompts/resources locking — `lock`/`verify`/`proxy` now
  pin `prompts/list` and `resources/list` +
  `resources/templates/list` alongside `tools/list`, with
  surface-labelled diffs. Old lockfiles without prompts/resources
  still verify (warn "not locked", never fail) until re-locked.
- slop-guard: GitHub Action PR gate — root composite `action.yml`
  downloads the release binary, verifies it against `SHA256SUMS`,
  runs the check, writes a job summary, and fails on blocked
  packages (`fail-on-block` input). Example `paths:`-filtered
  workflow in `docs/GITHUB_ACTIONS.md`. Not yet Marketplace-listed.
- mcp-lock: `init --client claude|cursor|codex|vscode [--config PATH]
  [--dry-run] [--lock PATH]` 1-command auto-setup — locates the client
  config, backs it up (`<file>.bak-<timestamp>`), wraps every MCP
  server with `mcp-lock proxy --`. Idempotent, preserves other fields,
  prints a diff summary.
- pii-shield: SSE streaming support — `text/event-stream` responses are
  forwarded incrementally (chunked, flushed per event) with placeholders
  restored live, including placeholders split across network chunks or
  delta events (OpenAI `choices[].delta.content`, Anthropic `delta.text`).
- slop-guard: Swift Package Manager support — `Package.swift` +
  `Package.resolved` (v1/v2/v3) parsing, Swift typosquat list,
  canonical-owner check for well-known packages (e.g. `apple/swift-nio`),
  moving-branch pin warnings; local path dependencies skipped.
- Unified `policy.toml` Policy-as-Code (`crates/suite-policy`, minimal
  TOML-subset parser, unknown keys rejected): `[mcp_lock]`
  block_schema_changes/allow_added/allow_removed, `[pii_shield]`
  redact categories + patterns_file, `[slop_guard]`
  min_package_age_days/min_downloads/warn_only/offline/allowlist,
  `[audit] log_path`. Every tool takes `--policy`; CLI flags override.
  Example in `policy.example.toml`.
- Hash-chained tamper-evident audit log shared by all four tools
  (`--audit-log PATH`, JSONL, SHA-256 prev-hash chain; counts/names
  only, never secret values or raw PII) plus
  `mcp-lock audit-verify --audit-log PATH` chain validation.
  `env-ghost` audit entries (incl. `ENV_GHOST_AUDIT_LOG`) are now
  hash-chained too.
- `.pre-commit-hooks.yaml` — slop-guard as a pre-commit hook.
- Threat Model & Non-Goals section in README.
- Test suite grown 44 → 51 tests.
- `mcp-lock diff --old before.json --new after.json` — human-readable
  field-level tool diff (description text, schema properties
  added/removed, type and required-set changes), exit 2 on any change;
  `verify --allow-added` / `--allow-removed` tolerate added/removed
  tools while changed tools always fail.
- `pii-shield`: JWT, PEM private-key block, Google API key, and
  mod-97-valid IBAN detectors; `--patterns-file` (`CATEGORY=regex`
  lines) for `filter`/`serve`; `filter --stats` per-category counts.
- `env-ghost check [NAME...]` — verify secrets exist (presence + length
  only, never values), exit 2 when missing; optional JSON-lines audit
  log via `ENV_GHOST_AUDIT_LOG` (names only) on run/set/delete/check.
- `slop-guard`: `go.mod` support (module-path parsing, final-segment
  typosquat checks, `proxy.golang.org` existence/age in online mode)
  and `--format json` machine-readable report.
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

- cargo-binstall/Docker/Nix/demo/troubleshooting/NO_COLOR.
