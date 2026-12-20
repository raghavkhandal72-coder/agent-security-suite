//! End-to-end tests using the `env` backend (no real keychain needed).

use std::process::Command;

fn python() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

#[test]
fn run_injects_secret_into_child_only() {
    let output = Command::new(env!("CARGO_BIN_EXE_env-ghost"))
        .args([
            "run",
            "--backend",
            "env",
            "--secret",
            "ENV_GHOST_TEST_TOKEN",
            "--",
            python(),
            "-c",
            "import os,sys; sys.exit(0 if os.environ.get('ENV_GHOST_TEST_TOKEN')=='s3cr3t-value' else 3)",
        ])
        .env("ENV_GHOST_TEST_TOKEN", "s3cr3t-value")
        .output()
        .unwrap();
    assert!(output.status.success(), "status: {}", output.status);
    // The secret value must never be printed by env-ghost itself.
    assert!(!String::from_utf8_lossy(&output.stdout).contains("s3cr3t-value"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("s3cr3t-value"));
}

#[test]
fn run_propagates_child_exit_code() {
    let output = Command::new(env!("CARGO_BIN_EXE_env-ghost"))
        .args([
            "run",
            "--backend",
            "env",
            "--secret",
            "ENV_GHOST_TEST_TOKEN",
            "--",
            python(),
            "-c",
            "import sys; sys.exit(7)",
        ])
        .env("ENV_GHOST_TEST_TOKEN", "x")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(7));
}

#[test]
fn run_fails_cleanly_when_secret_missing() {
    let output = Command::new(env!("CARGO_BIN_EXE_env-ghost"))
        .args([
            "run",
            "--backend",
            "env",
            "--secret",
            "ENV_GHOST_DEFINITELY_MISSING",
            "--",
            python(),
            "-c",
            "print('should not run')",
        ])
        .env_remove("ENV_GHOST_DEFINITELY_MISSING")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("should not run"));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("ENV_GHOST_DEFINITELY_MISSING"),
        "stderr should name the missing secret"
    );
}

#[test]
fn list_reads_names_only_registry() {
    let dir = std::env::temp_dir().join(format!("env-ghost-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("registry.json"),
        r#"{"names":["ALPHA_KEY","BETA_KEY"]}"#,
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_env-ghost"))
        .arg("list")
        .env("ENV_GHOST_CONFIG_DIR", &dir)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ALPHA_KEY"));
    assert!(stdout.contains("BETA_KEY"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_verifies_without_printing_values() {
    let output = Command::new(env!("CARGO_BIN_EXE_env-ghost"))
        .args([
            "check",
            "--backend",
            "env",
            "ENV_GHOST_TEST_TOKEN",
            "ENV_GHOST_DEFINITELY_MISSING",
        ])
        .env("ENV_GHOST_TEST_TOKEN", "s3cr3t-value")
        .env_remove("ENV_GHOST_DEFINITELY_MISSING")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("OK      ENV_GHOST_TEST_TOKEN (12 chars)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("MISSING ENV_GHOST_DEFINITELY_MISSING"),
        "{stdout}"
    );
    assert!(!stdout.contains("s3cr3t-value"));
}
