//! `pii-shield` — local proxy that redacts PII/secrets from LLM
//! requests and restores them in responses.
//!
//! ```text
//! pii-shield serve --listen 127.0.0.1:8787 --upstream https://api.openai.com
//! # then point your client at http://127.0.0.1:8787/v1/...
//!
//! echo "mail a@example.com" | pii-shield filter --map-out map.json
//! pii-shield restore --map map.json < response.txt
//! ```
//!
//! Streaming (SSE) responses are forwarded incrementally with
//! placeholders restored live, including placeholders split across
//! chunks or delta events. Request bodies are buffered. Only bodies
//! are redacted; headers (e.g.
//! your Authorization key) are forwarded untouched, as the upstream
//! needs them. Chunked request bodies are rejected.

use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use pii_shield::{
    redact_request_body, restore, NdjsonRestorer, PlaceholderMap, Redactor, SseRestorer,
};
use suite_policy::{append_audit_opt, counts_json, resolve_audit_path, Policy};

#[derive(Debug, Parser)]
#[command(
    name = "pii-shield",
    version,
    about = "Redact PII and secrets before they reach a cloud LLM"
)]
struct Args {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Run the local HTTP proxy.
    Serve {
        /// Address to listen on (keep this on loopback).
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,
        /// Upstream API base URL, e.g. https://api.openai.com
        #[arg(long)]
        upstream: String,
        /// Extra redaction regex (repeatable).
        #[arg(long = "custom-regex")]
        custom_regex: Vec<String>,
        /// File of extra patterns, one per line (`CATEGORY=regex` or
        /// bare regex; `#` comments allowed).
        #[arg(long)]
        patterns_file: Option<PathBuf>,
        /// Unified policy.toml (CLI flags override policy values).
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Redact stdin to stdout (pipeline use).
    Filter {
        #[arg(long = "custom-regex")]
        custom_regex: Vec<String>,
        #[arg(long)]
        patterns_file: Option<PathBuf>,
        /// Print per-category redaction counts to stderr.
        #[arg(long)]
        stats: bool,
        /// Also write the placeholder map JSON to this file.
        #[arg(long)]
        map_out: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Append a hash-chained audit entry (counts only, never raw PII).
        #[arg(long)]
        audit_log: Option<PathBuf>,
    },
    /// Restore placeholders in stdin using a map written by `filter`.
    Restore {
        #[arg(long)]
        map: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("completions") {
        use clap::CommandFactory;
        let shell: clap_complete::Shell = std::env::args()
            .nth(2)
            .as_deref()
            .unwrap_or("bash")
            .parse()
            .unwrap_or(clap_complete::Shell::Bash);
        clap_complete::generate(
            shell,
            &mut Args::command(),
            "pii-shield",
            &mut std::io::stdout(),
        );
        return Ok(());
    }
    let args = Args::parse();
    match args.command {
        Cmd::Filter {
            custom_regex,
            patterns_file,
            stats,
            map_out,
            policy,
            audit_log,
        } => {
            let policy = Policy::load_opt(policy.as_deref())?;
            let audit_path = resolve_audit_path(audit_log, &policy);
            let patterns_file = patterns_file.or_else(|| policy.pii_shield.patterns_file.clone());
            let mut redactor =
                Redactor::new(&custom_regex)?.only_categories(&policy.pii_shield.redact);
            if let Some(path) = &patterns_file {
                redactor = redactor.with_patterns_file(path)?;
            }
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input)?;
            let redacted = redactor.redact(&input);
            append_audit_opt(
                audit_path.as_deref(),
                "pii-shield",
                "filter",
                serde_json::json!({
                    "redacted_total": redacted.map.len(),
                    "counts": counts_json(&redacted.counts_by_category()),
                }),
            )?;
            print!("{}", redacted.text);
            if stats {
                let counts: Vec<String> = redacted
                    .counts_by_category()
                    .iter()
                    .map(|(cat, n)| format!("{cat}={n}"))
                    .collect();
                eprintln!(
                    "pii-shield: redacted {} value(s){}",
                    redacted.map.len(),
                    if counts.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", counts.join(", "))
                    }
                );
            }
            if let Some(path) = map_out {
                std::fs::write(&path, serde_json::to_string_pretty(&redacted.map)?)
                    .with_context(|| format!("failed to write {}", path.display()))?;
            }
            Ok(())
        }
        Cmd::Restore { map } => {
            let text = std::fs::read_to_string(&map)
                .with_context(|| format!("failed to read {}", map.display()))?;
            let map: PlaceholderMap =
                serde_json::from_str(&text).context("map file is not a placeholder-map JSON")?;
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input)?;
            print!("{}", restore(&input, &map));
            Ok(())
        }
        Cmd::Serve {
            listen,
            upstream,
            custom_regex,
            patterns_file,
            policy,
        } => {
            let policy = Policy::load_opt(policy.as_deref())?;
            let patterns_file = patterns_file.or_else(|| policy.pii_shield.patterns_file.clone());
            serve(
                &listen,
                upstream.trim_end_matches('/').to_owned(),
                &custom_regex,
                patterns_file.as_deref(),
                &policy.pii_shield.redact,
            )
            .await
        }
    }
}

struct ProxyState {
    redactor: Redactor,
    upstream: String,
    client: reqwest::Client,
}

async fn serve(
    listen: &str,
    upstream: String,
    custom_regex: &[String],
    patterns_file: Option<&std::path::Path>,
    redact_categories: &[String],
) -> Result<()> {
    let mut redactor = Redactor::new(custom_regex)?.only_categories(redact_categories);
    if let Some(path) = patterns_file {
        redactor = redactor.with_patterns_file(path)?;
    }
    let state = Arc::new(ProxyState {
        redactor,
        upstream,
        client: reqwest::Client::new(),
    });
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("failed to listen on {listen}"))?;
    eprintln!(
        "pii-shield: listening on http://{listen} -> {} (bodies redacted, SSE streaming restored live)",
        state.upstream
    );
    loop {
        let (socket, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(err) = handle_connection(socket, &state).await {
                eprintln!("pii-shield: connection error: {err:#}");
            }
        });
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Read one HTTP/1.1 request with a Content-Length body.
async fn read_request(socket: &mut TcpStream) -> Result<Option<HttpRequest>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = socket.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None); // Client went away.
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 1024 * 1024 {
            bail!("request headers too large");
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.lines();
    let request_line = lines.next().context("empty request")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("missing method")?.to_owned();
    let path = parts.next().context("missing path")?.to_owned();

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let (name, value) = (name.trim().to_owned(), value.trim().to_owned());
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().context("invalid content-length")?;
            }
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                bail!("chunked request bodies are not supported in pii-shield v1");
            }
            headers.push((name, value));
        }
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = socket.read(&mut chunk).await?;
        if n == 0 {
            bail!("connection closed mid-body");
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn handle_connection(mut socket: TcpStream, state: &ProxyState) -> Result<()> {
    let Some(request) = read_request(&mut socket).await? else {
        return Ok(());
    };

    // Redact the body (JSON or text). Headers pass through untouched —
    // the upstream needs the real Authorization header.
    let body_text = String::from_utf8_lossy(&request.body);
    // Structured per-provider redaction (OpenAI/Anthropic/Gemini/
    // Ollama text fields); unknown shapes fall back to whole-body.
    let (redacted_text, redacted_map, provider) =
        redact_request_body(&state.redactor, &request.path, &body_text);
    if !redacted_map.is_empty() {
        eprintln!(
            "pii-shield: {} {} ({provider:?}) — redacted {} value(s)",
            request.method,
            request.path,
            redacted_map.len()
        );
    }

    let url = format!("{}{}", state.upstream, request.path);
    let method: reqwest::Method = request
        .method
        .parse()
        .with_context(|| format!("invalid HTTP method {}", request.method))?;
    let mut builder = state.client.request(method, &url);
    for (name, value) in &request.headers {
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "host" | "content-length" | "connection" | "accept-encoding"
        ) {
            continue;
        }
        builder = builder.header(name, value);
    }

    let response = builder.body(redacted_text).send().await;
    // Streaming (SSE or Ollama NDJSON): forward incrementally,
    // restoring placeholders live.
    if let Ok(resp) = &response {
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_sse = content_type.contains("text/event-stream");
        let is_ndjson = content_type.contains("ndjson");
        if is_sse || is_ndjson {
            let mut resp = response.expect("checked Ok");
            let status = resp.status().as_u16();
            let reason = reqwest::StatusCode::from_u16(status)
                .ok()
                .and_then(|s| s.canonical_reason())
                .unwrap_or("Status");
            let stream_ct = if is_sse {
                "text/event-stream"
            } else {
                "application/x-ndjson"
            };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: {stream_ct}\r\ncache-control: no-cache\r\nx-accel-buffering: no\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
            );
            socket.write_all(head.as_bytes()).await?;
            socket.flush().await?;
            let mut restorer = StreamKind::new(is_sse, redacted_map.clone());
            // Hold back a trailing incomplete UTF-8 sequence so a
            // multi-byte char split across chunks is not mangled.
            let mut utf8_tail: Vec<u8> = Vec::new();
            while let Some(chunk) = resp.chunk().await? {
                utf8_tail.extend_from_slice(&chunk);
                let valid = match std::str::from_utf8(&utf8_tail) {
                    Ok(_) => utf8_tail.len(),
                    Err(e) => e.valid_up_to(),
                };
                let text: Vec<u8> = utf8_tail.drain(..valid).collect();
                let out = restorer.push(&String::from_utf8_lossy(&text));
                write_chunk(&mut socket, &out).await?;
            }
            let tail = String::from_utf8_lossy(&utf8_tail).into_owned();
            let mut out = restorer.push(&tail);
            out.push_str(&restorer.finish());
            write_chunk(&mut socket, &out).await?;
            socket.write_all(b"0\r\n\r\n").await?;
            socket.flush().await?;
            return Ok(());
        }
    }
    let (status, content_type, body) = match response {
        Ok(resp) => {
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_owned();
            let text = resp.text().await.unwrap_or_default();
            (status.as_u16(), content_type, restore(&text, &redacted_map))
        }
        Err(err) => (
            502,
            "application/json".to_owned(),
            serde_json::json!({"error": format!("pii-shield upstream error: {err}")}).to_string(),
        ),
    };

    let reason = reqwest::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Status");
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(head.as_bytes()).await?;
    socket.write_all(body.as_bytes()).await?;
    socket.flush().await?;
    Ok(())
}

enum StreamKind {
    Sse(SseRestorer),
    Ndjson(NdjsonRestorer),
}

impl StreamKind {
    fn new(is_sse: bool, map: PlaceholderMap) -> Self {
        if is_sse {
            Self::Sse(SseRestorer::new(map))
        } else {
            Self::Ndjson(NdjsonRestorer::new(map))
        }
    }
    fn push(&mut self, chunk: &str) -> String {
        match self {
            Self::Sse(r) => r.push(chunk),
            Self::Ndjson(r) => r.push(chunk),
        }
    }
    fn finish(&mut self) -> String {
        match self {
            Self::Sse(r) => r.finish(),
            Self::Ndjson(r) => r.finish(),
        }
    }
}

/// Write one HTTP chunked-encoding chunk and flush immediately, so
/// SSE events reach the client as they arrive.
async fn write_chunk(socket: &mut TcpStream, data: &str) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    socket
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    socket.write_all(data.as_bytes()).await?;
    socket.write_all(b"\r\n").await?;
    socket.flush().await?;
    Ok(())
}
