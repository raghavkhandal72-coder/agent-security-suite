# agent-suite

Codex-style 2-pane terminal dashboard for
[agent-security-suite](https://github.com/raghavkhandal72-coder/agent-security-suite).

```bash
agent-suite tui [PATH] [--policy policy.toml] [--audit-log audit.jsonl] [--lock mcp.lock]
```

Left pane: slop-guard findings for manifests under `PATH` (offline
heuristics) plus `mcp.lock` pinned-surface status, red/green.
Right pane: `policy.toml` summary, lockfile status, and the
hash-chained audit log with chain verification.
Keys: `↑/↓` navigate · `/` filter · `Tab` switch pane · `q` quit.
