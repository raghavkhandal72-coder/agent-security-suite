//! CLI integration tests for sandbox / shadow / lease /
//! verify-ledger. Enforcement assertions run only when the kernel
//! mechanism is actually available (Landlock ABI >= 1 on Linux);
//! elsewhere the fail-closed behaviour is asserted instead — never
//! a silent pass claiming a kernel lock that was not applied.

use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-suite")
}

fn run(args: &[&str], cwd: &PathBuf) -> Output {
    Command::new(bin())
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("spawn agent-suite")
}

fn temp_dir(name: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "agent-suite-cli-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn sandbox_dry_run_prints_policy_and_runs_nothing() {
    let dir = temp_dir("dry-run");
    // Portable deny target inside cwd (exists, so subtraction
    // applies on every platform; /etc/passwd does not exist on
    // Windows and rooted paths resolve differently there).
    std::fs::write(dir.join("secret.txt"), "dry-run-secret-marker").unwrap();
    let out = run(
        &[
            "sandbox",
            "--dry-run",
            "--deny-net",
            "--deny-path",
            "secret.txt",
            "--",
            "cat",
            "secret.txt",
        ],
        &dir,
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("dry run"), "{text}");
    assert!(text.contains("DENIED"), "{text}");
    assert!(text.contains("landlock allowlist"), "{text}");
    // The command itself did not run: no secret contents leaked,
    // and the denied file is not under any allowlist rule line.
    assert!(!text.contains("dry-run-secret-marker"), "{text}");
    assert!(
        !text
            .lines()
            .any(|l| l.contains("secret.txt") && l.contains('[')),
        "denied path leaked into allowlist: {text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn sandbox_enforcement_or_fail_closed() {
    let dir = temp_dir("enforce");
    std::fs::write(dir.join("ok.txt"), "cwd-data").unwrap();
    let landlock = agent_suite::sandbox::landlock_abi();

    // /etc/passwd must be blocked when enforcement is active;
    // without Landlock the command must refuse to run at all.
    let out = run(&["sandbox", "--", "cat", "/etc/passwd"], &dir);
    assert!(!out.status.success(), "passwd read must not succeed");
    assert!(!stdout(&out).contains("root:"), "passwd contents leaked");
    if landlock.is_some() {
        assert!(
            stderr(&out).contains("landlock ABI"),
            "enforcement summary missing: {}",
            stderr(&out)
        );
        // cwd stays readable under the allowlist.
        let ok = run(&["sandbox", "--", "cat", "ok.txt"], &dir);
        assert!(ok.status.success(), "stderr: {}", stderr(&ok));
        assert!(stdout(&ok).contains("cwd-data"));
        // Deny-path subtraction: secret inside cwd is blocked,
        // sibling stays readable.
        std::fs::write(dir.join("secret.txt"), "topsecret").unwrap();
        let denied = run(
            &[
                "sandbox",
                "--deny-path",
                "secret.txt",
                "--",
                "cat",
                "secret.txt",
            ],
            &dir,
        );
        assert!(!denied.status.success());
        assert!(!stdout(&denied).contains("topsecret"));
        let sibling = run(
            &[
                "sandbox",
                "--deny-path",
                "secret.txt",
                "--",
                "cat",
                "ok.txt",
            ],
            &dir,
        );
        assert!(sibling.status.success(), "stderr: {}", stderr(&sibling));
    } else {
        assert!(
            stderr(&out).contains("refusing to run"),
            "must fail closed without Landlock: {}",
            stderr(&out)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn shadow_cli_blast_diff_json_and_alias() {
    let dir = temp_dir("shadow");
    std::fs::write(dir.join("delete-me.txt"), "gone").unwrap();
    std::fs::write(dir.join("edit.txt"), "before").unwrap();
    // --shadow flag alias form.
    let out = run(
        &[
            "--shadow",
            "--json",
            "--",
            "sh",
            "-c",
            "rm delete-me.txt; echo after > edit.txt; echo new > created.txt",
        ],
        &dir,
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("pure JSON stdout");
    assert_eq!(v["blast_diff"]["created"][0]["path"], "created.txt");
    assert_eq!(v["blast_diff"]["modified"][0]["path"], "edit.txt");
    assert_eq!(v["blast_diff"]["deleted"][0]["path"], "delete-me.txt");
    assert_eq!(v["real_workdir_touched"], false);
    // network_blocked is reported either way, never omitted.
    assert!(v["network_blocked"].is_boolean());
    // Real workdir untouched.
    assert_eq!(
        std::fs::read_to_string(dir.join("delete-me.txt")).unwrap(),
        "gone"
    );
    assert!(!dir.join("created.txt").exists());

    // --fail-on-change gates on a non-empty blast diff.
    let gated = run(
        &[
            "shadow",
            "--fail-on-change",
            "--",
            "sh",
            "-c",
            "echo x > y.txt",
        ],
        &dir,
    );
    assert_eq!(gated.status.code(), Some(1));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lease_cli_issue_check_revoke_list() {
    let dir = temp_dir("lease");
    let store = dir.join("leases.json");
    let store_arg = store.to_string_lossy().into_owned();
    let out = run(
        &[
            "lease",
            "issue",
            "--scope",
            "fs:read:src/*",
            "--ttl-secs",
            "60",
            "--max-calls",
            "1",
            "--store",
            &store_arg,
            "--json",
        ],
        &dir,
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let token = v["token"].as_str().unwrap().to_string();
    let id = v["id"].as_str().unwrap().to_string();
    // Store never contains the token.
    assert!(!std::fs::read_to_string(&store).unwrap().contains(&token));

    let ok = run(
        &[
            "lease",
            "check",
            "--token",
            &token,
            "--scope",
            "fs:read:src/main.rs",
            "--store",
            &store_arg,
        ],
        &dir,
    );
    assert!(ok.status.success(), "{}", stdout(&ok));
    // Budget of 1 spent: next check denied.
    let denied = run(
        &[
            "lease",
            "check",
            "--token",
            &token,
            "--scope",
            "fs:read:src/main.rs",
            "--store",
            &store_arg,
        ],
        &dir,
    );
    assert_eq!(denied.status.code(), Some(1));

    let list = run(&["lease", "list", "--store", &store_arg], &dir);
    assert!(stdout(&list).contains(&id));
    assert!(!stdout(&list).contains(&token));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn sign_ledger_and_verify_ledger_detect_tamper() {
    let dir = temp_dir("ledger");
    std::fs::write(dir.join("f.txt"), "x").unwrap();
    let ledger = dir.join("audit.jsonl");
    let ledger_arg = ledger.to_string_lossy().into_owned();
    let out = run(
        &[
            "shadow",
            "--sign-ledger",
            &ledger_arg,
            "--",
            "sh",
            "-c",
            "echo y > g.txt",
        ],
        &dir,
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(ledger.exists());

    let ok = run(&["verify-ledger", "--audit-log", &ledger_arg], &dir);
    assert!(ok.status.success(), "{}", stdout(&ok));
    assert!(stdout(&ok).contains("no tampering"));

    // Edit history: verification must fail.
    let text = std::fs::read_to_string(&ledger).unwrap();
    std::fs::write(&ledger, text.replace("shadow_run", "shadow_hacked")).unwrap();
    let bad = run(&["verify-ledger", "--audit-log", &ledger_arg], &dir);
    assert_eq!(bad.status.code(), Some(1));
    assert!(stdout(&bad).contains("FAILED"));
    let _ = std::fs::remove_dir_all(&dir);
}
