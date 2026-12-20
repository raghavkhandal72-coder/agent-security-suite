# syntax=docker/dockerfile:1
# Multi-stage build. NOTE: not build-tested in the dev sandbox (no
# docker daemon there); verify with `docker build .` before publishing.
FROM rust:1-slim AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked --workspace

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 app
COPY --from=builder /src/target/release/agent-suite /usr/local/bin/agent-suite
COPY --from=builder /src/target/release/mcp-lock /usr/local/bin/mcp-lock
COPY --from=builder /src/target/release/pii-shield /usr/local/bin/pii-shield
COPY --from=builder /src/target/release/env-ghost /usr/local/bin/env-ghost
COPY --from=builder /src/target/release/slop-guard /usr/local/bin/slop-guard
USER app
WORKDIR /home/app
ENTRYPOINT ["agent-suite"]
CMD ["--help"]
