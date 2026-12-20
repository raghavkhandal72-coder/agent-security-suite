# Security Policy

These tools exist to protect secrets and agent workflows, so security
reports about the tools themselves are taken seriously.

## Reporting a vulnerability

Please **do not** open a public issue for security vulnerabilities.
Report privately via GitHub Security Advisories:

**https://github.com/raghavkhandal72-coder/agent-security-suite/security/advisories/new**

Include the tool, version/commit, reproduction steps, and impact. Fixes
will be credited unless you prefer otherwise.

## Especially in scope

- `env-ghost` or `pii-shield` leaking a secret value (logs, errors, disk,
  network to anywhere except the configured upstream).
- `mcp-lock` failing to block a mutated `tools/list` (bypass of the
  canonical hash, proxy forwarding unverified tools).
- `slop-guard` approving a package it should block due to a parsing bug
  (manifest formats it claims to scan).
- Any tool executing code from the files/manifests it scans.

## Out of scope (documented limitations, regular bugs welcome)

- Pattern-based redaction missing an unusual secret format.
- `env-ghost` child processes reading their own environment (not a
  sandbox — documented).
- Typosquats of packages absent from slop-guard's curated lists when
  registry checks are offline.

## Supported versions

Pre-1.0: security fixes land on `main` and in the next release.
