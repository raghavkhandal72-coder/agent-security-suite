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
