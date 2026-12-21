//! End-to-end filter → restore pipeline through the real binary.

use std::io::Write;
use std::process::{Command, Stdio};

fn run(args: &[&str], stdin: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pii-shield"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn filter_then_restore_round_trips() {
    let dir = std::env::temp_dir().join(format!("pii-shield-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let map = dir.join("map.json");

    let original =
        "send the report to jane.doe@example.com using key sk-proj-abcdefghijklmnopqrstuvwxyz0123";
    let redacted = run(&["filter", "--map-out", map.to_str().unwrap()], original);
    assert!(!redacted.contains("jane.doe@example.com"));
    assert!(!redacted.contains("sk-proj-"));
    assert!(redacted.contains("<EMAIL_1>"));
    assert!(redacted.contains("<SECRET_1>"));

    // Simulate the model echoing placeholders back.
    let restored = run(&["restore", "--map", map.to_str().unwrap()], &redacted);
    assert_eq!(restored, original);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn filter_stats_and_patterns_file() {
    let dir = std::env::temp_dir().join(format!("pii-shield-cli2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let patterns = dir.join("patterns.txt");
    std::fs::write(&patterns, "EMPLOYEE_ID=EMP-\\d{5}\n").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pii-shield"))
        .args([
            "filter",
            "--stats",
            "--patterns-file",
            patterns.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"EMP-12345 mail a@example.com")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "<EMPLOYEE_ID_1> mail <EMAIL_1>"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("EMPLOYEE_ID=1"), "{stderr}");
    assert!(stderr.contains("EMAIL=1"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn policy_redact_categories_and_audit_counts_only() {
    let dir = std::env::temp_dir().join(format!(
        "pii-shield-policy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let policy = dir.join("policy.toml");
    let audit = dir.join("audit.jsonl");
    // Only SECRET category: the email must pass through untouched.
    std::fs::write(&policy, "[pii_shield]\nredact = [\"SECRET\"]\n").unwrap();
    let out = run(
        &[
            "filter",
            "--policy",
            policy.to_str().unwrap(),
            "--audit-log",
            audit.to_str().unwrap(),
        ],
        &format!(
            "mail jane@example.com key {}",
            concat!("sk-", "proj-", "abcdef1234567890XYZ")
        ),
    );
    assert!(out.contains("jane@example.com"), "email kept: {out}");
    assert!(out.contains("<SECRET_1>"), "secret redacted: {out}");
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("\"SECRET\":1"), "audit counts: {log}");
    assert!(!log.contains("jane@example.com"), "no raw PII in audit");
    assert!(!log.contains("sk-proj"), "no raw secret in audit");
}

#[test]
fn serve_streams_sse_with_live_restore() {
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    // Mock upstream: SSE, placeholder split across delta events,
    // with a delay so we can prove the client gets event 1 before
    // the upstream has finished (streaming, not buffered).
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_thread = std::thread::spawn(move || {
        let (mut sock, _) = upstream.accept().unwrap();
        // Read request headers + body (content-length).
        let mut reader = BufReader::new(sock.try_clone().unwrap());
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = v.trim().parse().unwrap();
            }
        }
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).unwrap();
        let body = String::from_utf8_lossy(&body).into_owned();
        assert!(body.contains("<EMAIL_1>"), "upstream saw redacted: {body}");
        assert!(!body.contains("jane@example.com"), "no raw PII upstream");

        let ev = |content: &str| {
            format!(
                "data: {{\"choices\":[{{\"delta\":{{\"content\":{}}}}}]}}",
                serde_json::to_string(content).unwrap()
            )
        };
        let send = |sock: &mut std::net::TcpStream, data: &str| {
            // Chunked transfer encoding, one chunk per event.
            write!(sock, "{:x}\r\n{data}\r\n", data.len()).unwrap();
            sock.flush().unwrap();
        };
        write!(
            sock,
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n"
        )
        .unwrap();
        send(&mut sock, &format!("{}\n\n", ev("Hello ")));
        std::thread::sleep(Duration::from_millis(2000));
        send(&mut sock, &format!("{}\n\n", ev("mail <EMA")));
        send(&mut sock, &format!("{}\n\n", ev("IL_1> done")));
        send(&mut sock, "data: [DONE]\n\n");
        write!(sock, "0\r\n\r\n").unwrap();
        sock.flush().unwrap();
    });

    // Free port for pii-shield.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = probe.local_addr().unwrap();
    drop(probe);
    let mut child = Command::new(env!("CARGO_BIN_EXE_pii-shield"))
        .args([
            "serve",
            "--listen",
            &listen.to_string(),
            "--upstream",
            &format!("http://{upstream_addr}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait for the proxy to accept.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut client = loop {
        match std::net::TcpStream::connect(listen) {
            Ok(s) => break s,
            Err(_) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(e) => panic!("pii-shield did not start listening: {e}"),
        }
    };
    let payload = r#"{"model":"x","stream":true,"messages":[{"role":"user","content":"mail jane@example.com"}]}"#;
    write!(
        client,
        "POST /v1/chat/completions HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
        payload.len()
    )
    .unwrap();
    client.flush().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();

    let start = Instant::now();
    let mut received = String::new();
    let mut first_event_at = None;
    let mut buf = [0u8; 4096];
    loop {
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                received.push_str(&String::from_utf8_lossy(&buf[..n]));
                if first_event_at.is_none() && received.contains("Hello") {
                    first_event_at = Some(start.elapsed());
                }
            }
            Err(e) => panic!("read failed: {e}; received so far: {received}"),
        }
    }
    let total = start.elapsed();
    child.kill().unwrap();
    child.wait().unwrap();
    upstream_thread.join().unwrap();

    // Streaming proof: "Hello" arrived well before the upstream's
    // 600ms pause ended / the full body completed.
    let first = first_event_at.expect("first event received");
    assert!(
        first + Duration::from_millis(800) < total,
        "first event at {first:?}, total {total:?} — not streaming?"
    );
    assert!(received.contains("text/event-stream"), "{received}");
    assert!(
        received.contains("jane@example.com"),
        "restored: {received}"
    );
    assert!(
        !received.contains("<EMAIL_1>"),
        "no placeholder leaks: {received}"
    );
    assert!(
        !received.contains("<EMA"),
        "no split placeholder: {received}"
    );
    assert!(received.contains("[DONE]"), "{received}");
}

/// Generic mock-upstream proxy test: asserts upstream body is
/// redacted, returns `response_head` + chunked `chunks`, and
/// returns everything the client received.
fn proxy_round_trip(path: &str, payload: &str, response_head: &str, chunks: &[&str]) -> String {
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::time::Duration;
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let head = response_head.to_owned();
    let chunks: Vec<String> = chunks.iter().map(|c| c.to_string()).collect();
    let thread = std::thread::spawn(move || {
        let (mut sock, _) = upstream.accept().unwrap();
        let mut reader = BufReader::new(sock.try_clone().unwrap());
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = v.trim().parse().unwrap();
            }
        }
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).unwrap();
        let body = String::from_utf8_lossy(&body).into_owned();
        assert!(body.contains("<EMAIL_1>"), "upstream redacted: {body}");
        assert!(!body.contains("jane@example.com"), "no raw PII: {body}");
        write!(sock, "{head}").unwrap();
        for chunk in &chunks {
            write!(sock, "{:x}\r\n{chunk}\r\n", chunk.len()).unwrap();
            sock.flush().unwrap();
        }
        write!(sock, "0\r\n\r\n").unwrap();
        sock.flush().unwrap();
    });
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = probe.local_addr().unwrap();
    drop(probe);
    let mut child = Command::new(env!("CARGO_BIN_EXE_pii-shield"))
        .args([
            "serve",
            "--listen",
            &listen.to_string(),
            "--upstream",
            &format!("http://{upstream_addr}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut client = loop {
        match std::net::TcpStream::connect(listen) {
            Ok(s) => break s,
            Err(_) => std::thread::sleep(Duration::from_millis(25)),
        }
    };
    write!(
        client,
        "POST {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
        payload.len()
    )
    .unwrap();
    client.flush().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut received = String::new();
    let mut buf = [0u8; 4096];
    loop {
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => received.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(e) => panic!("read failed: {e}; received: {received}"),
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    thread.join().unwrap();
    received
}

#[test]
fn serve_gemini_sse_restore() {
    let ev = |text: &str| {
        format!(
            "data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"text\":{}}}]}}}}]}}\n\n",
            serde_json::to_string(text).unwrap()
        )
    };
    let received = proxy_round_trip(
        "/v1beta/models/gemini-2.0-flash:streamGenerateContent?alt=sse",
        r#"{"contents":[{"role":"user","parts":[{"text":"mail jane@example.com"}]}]}"#,
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
        &[&ev("mail <EMA"), &ev("IL_1> done")],
    );
    assert!(received.contains("jane@example.com"), "{received}");
    assert!(!received.contains("<EMAIL_1>"), "{received}");
    assert!(!received.contains("<EMA"), "{received}");
}

#[test]
fn serve_ollama_ndjson_restore() {
    let received = proxy_round_trip(
        "/api/chat",
        r#"{"model":"llama3","messages":[{"role":"user","content":"mail jane@example.com"}]}"#,
        "HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\ntransfer-encoding: chunked\r\n\r\n",
        &[
            "{\"message\":{\"role\":\"assistant\",\"content\":\"mail <EMA\"},\"done\":false}\n",
            "{\"message\":{\"role\":\"assistant\",\"content\":\"IL_1>\"},\"done\":true}\n",
        ],
    );
    assert!(received.contains("application/x-ndjson"), "{received}");
    assert!(received.contains("jane@example.com"), "{received}");
    assert!(!received.contains("<EMAIL_1>"), "{received}");
}

#[test]
fn serve_ollama_generate_non_streaming_restore() {
    let body = r#"{"model":"llama3","response":"mail <EMAIL_1>","done":true}"#;
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    // Non-chunked upstream: reqwest handles it; our helper still
    // writes it as one chunk, so declare chunked instead.
    let head = head.replace(
        &format!("content-length: {}", body.len()),
        "transfer-encoding: chunked",
    );
    let received = proxy_round_trip(
        "/api/generate",
        r#"{"model":"llama3","prompt":"mail jane@example.com","stream":false}"#,
        &head,
        &[body],
    );
    assert!(received.contains("jane@example.com"), "{received}");
    assert!(!received.contains("<EMAIL_1>"), "{received}");
}
