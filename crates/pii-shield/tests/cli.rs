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
