## What & why

<!-- Which tool, what changes, what failure mode it addresses. -->

## Checklist

- [ ] `cargo fmt --all --check` passes
- [ ] `cargo clippy --all-targets --workspace -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] Bug fix includes a regression test (fails without the fix)
- [ ] New detection pattern has a positive test **and** a clean-input test
- [ ] No secret value can reach logs/errors/disk (env-ghost / pii-shield)
- [ ] No new telemetry/accounts/network calls beyond configured upstream / registry APIs
- [ ] New dependencies justified below (or none added)
- [ ] README limitations updated if behaviour/claims changed

## Notes for reviewers

<!-- Dependency justification, exit-code changes, anything surprising. -->
