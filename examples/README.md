# Examples — one runnable recipe per tool

All outputs below are real, captured from these binaries. Sample files live
in this directory: [`tools.json`](tools.json), [`mcp.lock`](mcp.lock),
[`pii-sample.txt`](pii-sample.txt), [`requirements.txt`](requirements.txt),
[`allowlist.txt`](allowlist.txt).

## 1. mcp-lock — pin a server's tools, catch a rug-pull

```console
$ mcp-lock lock --tools-file examples/tools.json --output examples/mcp.lock
mcp-lock: locked 2 tool(s) -> examples/mcp.lock (overall 675ed1e647c3)

$ mcp-lock verify --tools-file examples/tools.json --lock examples/mcp.lock
mcp-lock: OK — 2 tool(s) match the lockfile
```

The resulting [`mcp.lock`](mcp.lock) (canonical sorted-key SHA-256 per tool):

```json
{
  "version": 1,
  "server_command": [],
  "tools": {
    "get_weather": "5201702d6188f43a8a855b104e76a223ba605b608068b9b43fbb35b42043764c",
    "search_docs": "9eb37ffcc7b6819a7d8589ddec1a32cfbc277e287e575fb55f3c5d21cdb4541d"
  },
  "overall_hash": "675ed1e647c30d47524547763e32fc1d47a0bfb4b744b0c0c68fa4023fbf14d4"
}
```

Against a live server, drop `--tools-file` and pass the server command after
`--`; `mcp-lock proxy -- <server…>` enforces the lock live and blocks a
mutated `tools/list` with JSON-RPC error `-32010`.

## 2. pii-shield — redact before anything leaves the machine

```console
$ cat examples/pii-sample.txt
Mail raghav@example.com, key sk-live-EXAMPLEKEY1234567890, card 4242 4242 4242 4242

$ pii-shield filter < examples/pii-sample.txt
Mail <EMAIL_1>, key <SECRET_1>, card <CARD_1>
```

Placeholders are stable within a run; `--map-out map.json` writes the
placeholder map so `pii-shield restore` can put values back locally. Secrets
are recorded as `<redacted>` in the map, never in clear.

## 3. env-ghost — secrets without a `.env` file

```console
$ env-ghost set DEMO_TOKEN          # prompts without echo; stored in OS keychain
$ env-ghost list                    # names only, never values
$ env-ghost run --secret DEMO_TOKEN -- sh -c 'test -n "$DEMO_TOKEN" && echo injected'
injected
```

The value exists only in the child process environment — nothing on disk in
the repo an agent can read. (`--backend env` exists for CI/tests.)

## 4. slop-guard — block hallucinated packages

```console
$ cat examples/requirements.txt
requests==2.32.3
reqeusts==1.0

$ slop-guard check --offline examples/requirements.txt
[BLOCKED] pypi:reqeusts — possible typosquat of popular pypi package `requests` (in examples/requirements.txt)
slop-guard: checked 2 dependencies (offline heuristics) — 1 blocked, 0 warning(s), 0 allowlisted
# exit code 1 — wire this into CI / pre-install hooks
```

Legitimate internal packages go in an allowlist
([`allowlist.txt`](allowlist.txt): one `ecosystem:name` per line, `#`
comments allowed):

```console
$ slop-guard check --offline --allowlist examples/allowlist.txt examples/requirements.txt
slop-guard: checked 2 dependencies (offline heuristics) — 0 blocked, 0 warning(s), 1 allowlisted
```

Without `--offline`, slop-guard also checks registry existence, package age
and download counts (npm / PyPI / crates.io / Go module proxy).

Go modules and the JSON report (real output, trimmed):

```console
$ slop-guard check --offline --format json examples/go.mod
{
  "dependencies": [
    { "blocked": false, "ecosystem": "go", "findings": [],
      "name": "github.com/gin-gonic/gin", "source": "examples/go.mod" },
    { "blocked": true, "ecosystem": "go",
      "findings": [{ "level": "blocked",
        "message": "possible typosquat of popular go package `cobra`" }],
      "name": "github.com/spf13/cobraa", "source": "examples/go.mod" }
  ],
  "offline": true,
  "summary": { "allowlisted": 0, "blocked": 1, "checked": 2, "warnings": 0 },
  "tool": "slop-guard"
}
# exit code 1
```

More recipes: `mcp-lock diff --old old.json --new new.json` shows
field-level tool changes before re-locking; `pii-shield filter
--patterns-file examples/patterns.txt --stats` redacts internal ids
with named placeholders; `env-ghost check` verifies secrets exist
without printing them.
