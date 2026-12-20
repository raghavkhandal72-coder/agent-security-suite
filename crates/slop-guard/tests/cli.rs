//! Offline end-to-end checks against fixture manifests.

use std::path::PathBuf;
use std::process::Command;

fn fixture_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "slop-guard-test-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn check(dir: &PathBuf, extra: &[&str]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_slop-guard"))
        .arg("check")
        .arg(dir)
        .arg("--offline")
        .args(extra)
        .output()
        .unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

#[test]
fn clean_manifests_pass() {
    let dir = fixture_dir("clean");
    std::fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"express":"^4.18.0","react":"^18.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(dir.join("requirements.txt"), "requests==2.31.0\nflask>=3\n").unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname=\"x\"\n[dependencies]\nserde=\"1\"\ntokio=\"1\"\n",
    )
    .unwrap();

    let (ok, stdout) = check(&dir, &[]);
    assert!(ok, "stdout: {stdout}");
    assert!(stdout.contains("0 blocked"), "stdout: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn typosquats_are_blocked() {
    let dir = fixture_dir("squat");
    std::fs::write(dir.join("requirements.txt"), "reqeusts==2.31.0\n").unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"expresss":"^1.0.0"}}"#,
    )
    .unwrap();

    let (ok, stdout) = check(&dir, &[]);
    assert!(!ok, "typosquats must fail the check; stdout: {stdout}");
    assert!(stdout.contains("reqeusts"), "stdout: {stdout}");
    assert!(stdout.contains("expresss"), "stdout: {stdout}");
    assert!(stdout.contains("BLOCKED"), "stdout: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn allowlist_suppresses_internal_packages() {
    let dir = fixture_dir("allow");
    std::fs::write(dir.join("requirements.txt"), "reqeusts==1.0.0\n").unwrap();
    let allowlist = dir.join("allow.txt");
    std::fs::write(&allowlist, "# internal fork\npypi:reqeusts\n").unwrap();

    let (ok, stdout) = check(&dir, &["--allowlist", allowlist.to_str().unwrap()]);
    assert!(ok, "stdout: {stdout}");
    assert!(stdout.contains("1 allowlisted"), "stdout: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}
