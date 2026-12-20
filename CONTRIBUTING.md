# Contributing to agent-security-suite

Thanks for helping harden local AI-agent workflows.

## Ground rules

1. **One tool, one job.** Each crate stays single-purpose. New behaviour
   goes in the crate whose failure mode it addresses — or a new crate,
   discussed in an issue first.
2. **Dependency-light.** Prefer std; justify every new dependency in the
   PR description. No telemetry, no accounts, no phone-home — ever. The
   only network calls allowed are to a user-configured upstream
   (`pii-shield`) and public registry APIs (`slop-guard`, skippable with
   `--offline`).
3. **Never print secrets.** `env-ghost` and `pii-shield` must not log,
   echo, or error-message a secret value. Tests should assert this.
4. **Honest limitations.** If a protection is a safety net rather than a
   guarantee, the README says so. Don't oversell in code or docs.
5. **Exit codes are API.** Blocked/failed checks exit non-zero so tools can
   gate CI and hooks; keep that contract stable.

## Development

```sh
cargo fmt --all
cargo clippy --all-targets --workspace -- -D warnings
cargo test --workspace
```

All must pass (CI: Linux/macOS/Windows). Rust 1.75+ (MSRV in `Cargo.toml`).

## Pull requests

- Bug fixes come with a regression test that fails without the fix.
- New detection patterns (pii-shield shapes, slop-guard heuristics) need
  both a positive test and a clean-input test that must not fire.
- Keep PRs focused: one tool per PR where possible.

See the PR template checklist.
