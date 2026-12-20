# Troubleshooting & exit codes — agent-security-suite

## Exit codes
| Tool | 0 | 1 | 2 |
|---|---|---|---|
| agent-suite doctor/demo | healthy/demo ok | failures found | usage error |
| mcp-lock verify/proxy | surfaces match preset | blocked change | usage/lockfile error |
| slop-guard check | clean | BLOCKED package | usage error |
| env-ghost run | child exit code propagated | spawn failure | usage error |
| pii-shield | clean shutdown | bind/upstream failure | usage error |

## Common issues
- **doctor WARN missing binary**: install via `cargo install <crate>` or the release bundle; WARN ≠ FAIL.
- **mcp-lock blocks after server update**: review diff, re-run `mcp-lock lock`; presets: `--preset balanced` warns on description-only changes.
- **keychain unavailable (headless Linux)**: use `--backend env` or `doctor --skip-keychain`.
- **Colors**: TUI respects `NO_COLOR=1`; CLI output is plain when piped.
