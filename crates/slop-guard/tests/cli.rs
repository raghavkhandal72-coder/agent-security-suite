//! Offline end-to-end checks against fixture manifests.

use std::path::PathBuf;
use std::process::Command;

fn fixture_dir(name: &str) -> PathBuf {
    // Atomic counter avoids parallel-test directory collisions on
    // platforms with a coarse SystemTime clock (macOS CI).
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "slop-guard-test-{name}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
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

#[test]
fn go_mod_scanned_and_json_format_works() {
    let dir = fixture_dir("gomod");
    std::fs::write(
        dir.join("go.mod"),
        "module example.com/app\n\nrequire (\n\tgithub.com/spf13/cobraa v1.0.0\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_slop-guard"))
        .arg("check")
        .arg(&dir)
        .args(["--offline", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("stdout is JSON");
    assert_eq!(report["summary"]["checked"], 2);
    assert_eq!(report["summary"]["blocked"], 1);
    let blocked: Vec<&serde_json::Value> = report["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["blocked"] == true)
        .collect();
    assert_eq!(blocked[0]["ecosystem"], "go");
    assert_eq!(blocked[0]["name"], "github.com/spf13/cobraa");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn policy_warn_only_and_audit_log() {
    let dir = fixture_dir("policy");
    // "expres" is a typosquat of express → blocked offline.
    std::fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"expres":"^4.18.0"}}"#,
    )
    .unwrap();
    let policy = dir.join("policy.toml");
    let audit = dir.join("audit.jsonl");
    std::fs::write(
        &policy,
        "[slop_guard]\nwarn_only = true\nmin_package_age_days = 45\n",
    )
    .unwrap();

    // Without policy: blocked, exit non-zero.
    let (ok, _) = check(&dir, &[]);
    assert!(!ok);

    // With warn-only policy: reported but exit 0; audit entry written.
    let (ok, stdout) = check(
        &dir,
        &[
            "--policy",
            policy.to_str().unwrap(),
            "--audit-log",
            audit.to_str().unwrap(),
        ],
    );
    assert!(ok, "warn-only policy should exit 0: {stdout}");
    assert!(stdout.contains("BLOCKED"));
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("npm:expres"), "audit log: {log}");
    assert!(log.contains("\"warn_only\":true"));
}

#[test]
fn swift_package_manager_scanned() {
    let dir = fixture_dir("swift");
    std::fs::write(
        dir.join("Package.swift"),
        r#"// swift-tools-version:5.9
        let package = Package(name: "App", dependencies: [
            .package(url: "https://github.com/Alamofire/Alamofire", from: "5.8.0"),
            .package(url: "https://github.com/evil/Alamofir", from: "1.0.0"),
            .package(url: "https://github.com/not-apple/swift-nio", from: "2.0.0"),
            .package(url: "https://github.com/vapor/vapor", branch: "main"),
            .package(path: "../LocalKit"),
        ])"#,
    )
    .unwrap();
    let (ok, stdout) = check(&dir, &["--format", "json"]);
    assert!(!ok, "typosquat + wrong owner must block: {stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is JSON");
    assert_eq!(report["summary"]["checked"], 4);
    assert_eq!(report["summary"]["blocked"], 2);
    assert!(stdout.contains("\"ecosystem\": \"swift\"") || stdout.contains("swift"));
    assert!(stdout.contains("branch"), "branch warning: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn transitive_cargo_lock_audit_blocks_deep_typosquat() {
    let dir = fixture_dir("transitive");
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname=\"app\"\nversion=\"0.1.0\"\n[dependencies]\nserde=\"1\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"serde\",\n]\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\ndependencies = [\n \"serde-jsn\",\n]\n\n[[package]]\nname = \"serde-jsn\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"def\"\n",
    )
    .unwrap();
    let (ok, stdout) = check(&dir, &["--transitive"]);
    assert!(!ok, "stdout: {stdout}");
    assert!(stdout.contains("serde-jsn"), "stdout: {stdout}");
    assert!(
        stdout.contains("app -> serde -> serde-jsn"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("age unverified"), "stdout: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}
