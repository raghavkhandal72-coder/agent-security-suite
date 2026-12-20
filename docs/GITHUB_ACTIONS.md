# slop-guard as a PR gate (GitHub Action)

Local checks only help if people run them. The composite action in
this repo's root [`action.yml`](../action.yml) runs `slop-guard` in CI
and **blocks the PR** when a manifest gains a hallucinated or
typosquatted package — the exact failure mode of an AI agent (or a
junior dev) inventing a dependency name that an attacker has since
registered with malicious code.

> Status: usable today via `uses: raghavkhandal72-coder/agent-security-suite@main`
> (or a release tag). It is **not yet published to the GitHub
> Marketplace** — that listing step is still pending, so don't search
> for it there yet.

## Quickstart: only run when manifests change

Save as `.github/workflows/slop-guard.yml` in your repo:

```yaml
name: slop-guard

on:
  pull_request:
    paths:
      - "**/package.json"
      - "**/requirements.txt"
      - "**/Cargo.toml"
      - "**/Cargo.lock"
      - "**/go.mod"
      - "**/go.sum"
      - "**/Package.swift"
      - "**/Package.resolved"

permissions:
  contents: read

jobs:
  slop-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: raghavkhandal72-coder/agent-security-suite@v0.2.0
        with:
          path: "."
          # fail-on-block: "true"   # default: blocked package fails the PR
          # offline: "false"        # default: registry age/existence checks on
          # allowlist: ".slop-guard-allow.txt"
          # min-age-days: "30"
```

The `paths:` filter means the job only runs when a dependency
manifest actually changes — no CI time burned on docs-only PRs.
Make the job a **required status check** in branch protection to
turn it into a hard merge gate.

## What the action does

1. Downloads the `slop-guard` binary from this repo's GitHub
   Releases (input `version`, default `v0.2.0`, or `latest`) for
   your runner's OS/arch.
2. **Verifies the archive against the release `SHA256SUMS`** before
   executing anything. Releases also carry a GitHub Artifact
   Attestation (SLSA build provenance) you can check with
   `gh attestation verify`.
3. Runs `slop-guard check <path> --format json`, writes the report
   to the job summary, and exits non-zero when a package is blocked
   (unless `fail-on-block: "false"`).

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Manifest file or directory to scan (recursive) |
| `version` | `v0.2.0` | Release tag to download, or `latest` |
| `fail-on-block` | `true` | Fail the job when a package is blocked |
| `offline` | `false` | Heuristics only; skip registry lookups |
| `allowlist` | — | Allowlist file (`name` or `ecosystem:name` per line) |
| `min-age-days` | `30` | Block packages younger than this |
| `policy` | — | Unified `policy.toml` path |
| `github-token` | `github.token` | For release download rate limits |

Outputs: `blocked-count`, `report-json` (path to the JSON report).

## Notes & honest limits

- Online mode queries public npm/PyPI/crates.io/Go-proxy APIs for
  existence, age, and downloads. SwiftPM has no central registry, so
  Swift findings are heuristic-only (typosquat + canonical-owner).
- The popular-package lists are curated shortlists, not registry
  mirrors. Legitimate brand-new or internal packages need an
  allowlist entry — review those additions like code.
- Pin the action to a release tag (as above) rather than `@main`
  for reproducible CI.
