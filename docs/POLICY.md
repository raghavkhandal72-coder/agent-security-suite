# Stability Policy

- **Semver:** releases follow Semantic Versioning. Breaking CLI/API changes
  bump the major version (pre-1.0: minor).
- **MSRV:** Rust 1.75+ (Rust repos). MSRV bumps are minor releases, noted in
  CHANGELOG. Python repos: Python 3.10+, stdlib only.
- **Deprecation:** deprecated flags/features keep working for at least one
  minor release with a stderr warning before removal.
- **Security fixes:** patched on latest release line; see SECURITY.md.
