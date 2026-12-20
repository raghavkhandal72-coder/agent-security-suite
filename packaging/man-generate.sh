#!/bin/sh
# Regenerate man/*.1 from each binary's --help (roff, help2man-style).
set -eu
for b in mcp-lock pii-shield env-ghost slop-guard agent-suite; do
  bin="target/release/$b"; [ -x "$bin" ] || bin="$(command -v "$b")"
  { echo ".TH $(echo "$b" | tr a-z A-Z) 1"; echo ".SH NAME"; echo "$b";
    echo ".SH SYNOPSIS"; "$bin" --help | sed 's/^/.br\n/' ; } > "man/$b.1"
done
