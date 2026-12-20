#!/usr/bin/env bash
# pre-commit entry for slop-guard.
#
# The suite root is a virtual Cargo workspace, which pre-commit's
# `language: rust` cannot install ("found a virtual manifest"), so
# this script builds the slop-guard binary from the hook repo
# checkout itself (exact rev the consumer pinned) on first run and
# caches it inside that checkout.
set -euo pipefail

hook_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin_dir="$hook_dir/.pre-commit-bin"
bin="$bin_dir/bin/slop-guard"

if [ ! -x "$bin" ]; then
  if ! command -v cargo >/dev/null 2>&1; then
    echo "slop-guard pre-commit hook: cargo not found on PATH." >&2
    echo "Install Rust (https://rustup.rs) or run: cargo install slopsquat-guard" >&2
    exit 2
  fi
  cargo install --locked --path "$hook_dir/crates/slop-guard" --root "$bin_dir" >&2
fi

exec "$bin" "$@"
