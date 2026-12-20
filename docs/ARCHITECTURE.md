# Architecture

## Design principles

1. **Local-first.** Every tool runs on your machine. No account, no cloud
   dependency, no telemetry. The only network calls are the ones you ask
   for: `pii-shield serve` forwarding to *your* upstream, and `slop-guard`
   registry lookups (disable with `--offline`).
2. **Single-purpose binaries.** Four crates, four failure modes. Adopt one
   without the others; each is a standalone binary with scriptable exit
   codes (exit codes are API — CI depends on them).
3. **Fail closed.** A mutated tool list is blocked, a suspicious package
   exits 1, a missing secret stops the child from starting.

## The four tools

```mermaid
flowchart TB
    subgraph Agent["Local AI agent"]
        M[Model client]
    end
    M -->|tools/list| L[mcp-lock proxy]
    L -->|verified only| MCP[MCP server]
    M -->|LLM request| P[pii-shield proxy]
    P -->|redacted| LLM[Cloud LLM]
    LLM -->|placeholders restored locally| P
    E[env-ghost] -->|secret in child env only| APP[Your command]
    G[slop-guard] -->|gate| PKG[package install]
```

| Crate | Boundary it guards | Mechanism |
| --- | --- | --- |
| `mcp-lock` | Agent ⇄ MCP server | Canonical sorted-key SHA-256 lockfile; proxy blocks drift (`-32010`) |
| `pii-shield` | Machine ⇄ cloud LLM | Redact → forward → restore; stable placeholders |
| `env-ghost` | Disk ⇄ process | OS keychain → child env; names-only registry |
| `slop-guard` | Agent suggestion ⇄ installer | Typosquat heuristics + registry existence/age/downloads |

## Threat model

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| MCP rug-pull after approval | Hash lock + live proxy block | Only `tools/list` is locked, not prompts/resources |
| PII/secrets in prompts & logs | Redaction before egress | v1 is non-streaming (no SSE); headers not redacted |
| `.env` read by agent / leaked in repo | Keychain injection, nothing on disk | Child can read its own env — not a sandbox |
| Slopsquatted package install | Heuristics + registry checks + allowlist | Popular-package lists are curated shortlists |

## Tradeoffs

- **Rust, no runtime**: single static-ish binaries, fast startup in hooks
  and proxies; the cost is a compile step (prebuilt release archives +
  `SHA256SUMS` are published on version tags).
- **Heuristics over ML**: deterministic, explainable verdicts with named
  rules; novel attack spellings can slip past until lists/rules update.
- **Interop**: `mcp-lock` hashes match the `hash_tools.py` script in
  [cybersec-agent-skills](https://github.com/raghavkhandal72-coder/cybersec-agent-skills)
  (canonical JSON, verified on the same payload), so Python-side audits and
  Rust-side enforcement agree.

## Verification

51/51 workspace tests (unit + CLI integration per crate), `cargo clippy
--all-targets --workspace -- -D warnings` clean, rustfmt clean, docs build
with `-D warnings`. CI runs on Linux/macOS/Windows; release archives for
Linux x86_64, macOS arm64/x86_64 and Windows are built on `v*` tags.


## Shared policy + audit (`crates/suite-policy`)

All four binaries depend on the internal `suite-policy` crate:
a strict minimal-TOML parser for the unified `policy.toml`
(unknown sections/keys are errors) and the hash-chained audit log.
Each audit entry is one JSON line `{ts, tool, event, details,
prev_hash, hash}`, `hash = SHA256(prev_hash + "\n" + canonical
entry-without-hash)` with sorted-key JSON as the canonical form and a
zero genesis hash. `verify_chain` recomputes every link, so edits,
deletions, and reordering are all detected (`mcp-lock audit-verify`).
Details are restricted to counts/names/package names by construction
at each call site. Precedence everywhere: CLI flag > policy value >
built-in default (env-ghost audit: `--audit-log` > policy >
`ENV_GHOST_AUDIT_LOG`).
