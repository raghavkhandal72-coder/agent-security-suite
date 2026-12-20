# Threat Model

Rust security tools for AI agents (mcp-lock, pii-shield, env-ghost, slop-guard).

## Assets
User codebases, credentials handled by the tool, integrity of reports/lockfiles.

## Adversaries
Malicious repositories/dependencies, prompt-injection via tool outputs,
compromised MCP servers, typosquatted packages, rug-pull schema changes.

## Mitigations
Local-only processing by default, no telemetry, signed releases with SLSA
attestations, checksum verification, least-privilege defaults, honest
documented limitations in README.

## Out of scope
Compromised host/OS, physical access, vulnerabilities in upstream runtimes.
