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

#[test]
fn import_dry_run_shred_and_gitignore() {
    let dir = std::env::temp_dir().join(format!(
        "env-ghost-import-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let env_file = dir.join(".env");
    std::fs::write(
        &env_file,
        "# keys\nexport ENV_GHOST_IMP_ONE=first-value\nENV_GHOST_IMP_TWO=\"quoted value\"\n",
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_env-ghost");

    // Dry-run: lists names, writes nothing, never prints values.
    let output = Command::new(bin)
        .args(["import", "--dry-run", "--backend", "env"])
        .arg(&env_file)
        .env("ENV_GHOST_CONFIG_DIR", &dir)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ENV_GHOST_IMP_ONE"), "{stdout}");
    assert!(!stdout.contains("first-value"), "{stdout}");
    assert!(env_file.exists());

    // Real import + shred (env backend): file gone, .gitignore added,
    // registry has names only.
    let output = Command::new(bin)
        .args(["import", "--shred", "--backend", "env"])
        .arg(&env_file)
        .env("ENV_GHOST_CONFIG_DIR", &dir)
        .env_remove("ENV_GHOST_IMP_ONE")
        .env_remove("ENV_GHOST_IMP_TWO")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!env_file.exists(), ".env should be shredded");
    assert!(std::fs::read_to_string(dir.join(".gitignore"))
        .unwrap()
        .contains(".env"));
    let registry = std::fs::read_to_string(dir.join("registry.json")).unwrap();
    assert!(registry.contains("ENV_GHOST_IMP_ONE"));
    assert!(!registry.contains("first-value"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn completions_for_bash_zsh_fish() {
    for shell in ["bash", "zsh", "fish"] {
        let output = Command::new(env!("CARGO_BIN_EXE_env-ghost"))
            .args(["completions", shell])
            .output()
            .unwrap();
        assert!(output.status.success(), "{shell}: {}", output.status);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("env-ghost"),
            "{shell} completions: {stdout:.200}"
        );
        assert!(
            stdout.contains("direnv"),
            "{shell} completions missing direnv"
        );
    }
}

#[test]
fn direnv_exports_and_envrc_snippet() {
    let output = Command::new(env!("CARGO_BIN_EXE_env-ghost"))
        .args(["direnv", "--backend", "env", "ENV_GHOST_DIRENV_CLI"])
        .env("ENV_GHOST_DIRENV_CLI", "v'1")
        .output()
        .unwrap();
    assert!(output.status.success(), "status: {}", output.status);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        r"export ENV_GHOST_DIRENV_CLI='v'\''1'"
    );
    let snippet = Command::new(env!("CARGO_BIN_EXE_env-ghost"))
        .args(["direnv", "--envrc"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&snippet.stdout);
    assert!(stdout.contains("eval \"$(env-ghost direnv)\""), "{stdout}");
}
