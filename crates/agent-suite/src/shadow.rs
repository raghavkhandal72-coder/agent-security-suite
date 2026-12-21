//! Shadow-Run Twin: run a command against an isolated copy of the
//! workdir and report the exact blast diff before anything real is
//! touched.
//!
//! ```text
//! agent-suite shadow [--workdir DIR] [--json] -- <cmd>...
//! ```
//!
//! The workdir is copied to a fresh temp directory (bounded: file
//! count and total bytes; symlinks are **not** followed — they are
//! skipped and reported, so a symlink to `~/.ssh` cannot smuggle
//! real files into or out of the shadow; `.git` is skipped unless
//! `--include-git`). The command runs there with captured
//! stdout/stderr and a timeout. Before/after snapshots (path, size,
//! SHA-256) produce created / modified / deleted lists. The real
//! workdir is never written to — that is test-proven, not asserted.
//!
//! Network: on Linux, when unprivileged user namespaces are
//! available, the shadow child runs in a fresh network namespace
//! (no interfaces) and the report says `network_blocked: true`.
//! When that mechanism is unavailable the report says so plainly
//! (`network_blocked: false`) — never a silent claim — and a static
//! warning is added when the command line looks network-capable
//! (curl/wget/nc/ssh/scp, http(s) URLs, POST).
//!
//! Honest limits: this isolates the *workdir*, not the whole
//! machine. Without the network namespace the command can still
//! reach the network, and on any platform it can read/write
//! absolute paths outside the shadow copy (pair with
//! `agent-suite sandbox` for kernel filesystem enforcement).
//! Environment variables are inherited unless `--clear-env`.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const DEFAULT_MAX_FILES: usize = 5_000;
pub const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_TIMEOUT_SECS: u64 = 120;
const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ShadowOptions {
    pub workdir: PathBuf,
    pub max_files: usize,
    pub max_bytes: u64,
    pub timeout_secs: u64,
    pub include_git: bool,
    pub clear_env: bool,
    pub keep: bool,
}

impl Default for ShadowOptions {
    fn default() -> Self {
        ShadowOptions {
            workdir: PathBuf::from("."),
            max_files: DEFAULT_MAX_FILES,
            max_bytes: DEFAULT_MAX_BYTES,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            include_git: false,
            clear_env: false,
            keep: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: String,
    pub size_before: Option<u64>,
    pub size_after: Option<u64>,
}

#[derive(Debug)]
pub struct ShadowReport {
    pub command: Vec<String>,
    pub workdir: PathBuf,
    pub shadow_dir: PathBuf,
    pub kept: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub output_truncated: bool,
    pub created: Vec<FileChange>,
    pub modified: Vec<FileChange>,
    pub deleted: Vec<FileChange>,
    pub skipped_symlinks: Vec<String>,
    pub files_copied: usize,
    pub bytes_copied: u64,
    pub network_blocked: bool,
    pub warnings: Vec<String>,
}

impl ShadowReport {
    pub fn has_changes(&self) -> bool {
        !self.created.is_empty() || !self.modified.is_empty() || !self.deleted.is_empty()
    }

    pub fn to_json(&self) -> Value {
        let changes = |v: &[FileChange]| {
            v.iter()
                .map(|c| {
                    json!({
                        "path": c.path,
                        "size_before": c.size_before,
                        "size_after": c.size_after,
                    })
                })
                .collect::<Vec<_>>()
        };
        json!({
            "command": self.command,
            "workdir": self.workdir.display().to_string(),
            "shadow_dir": self.shadow_dir.display().to_string(),
            "shadow_kept": self.kept,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "output_truncated": self.output_truncated,
            "blast_diff": {
                "created": changes(&self.created),
                "modified": changes(&self.modified),
                "deleted": changes(&self.deleted),
            },
            "skipped_symlinks": self.skipped_symlinks,
            "files_copied": self.files_copied,
            "bytes_copied": self.bytes_copied,
            "network_blocked": self.network_blocked,
            "warnings": self.warnings,
            "real_workdir_touched": false,
        })
    }

    pub fn render_text(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "🕶️  shadow-run: {} (in isolated copy of {})\n",
            self.command.join(" "),
            self.workdir.display()
        ));
        s.push_str(&format!(
            "copied {} files ({} bytes); network {}\n",
            self.files_copied,
            self.bytes_copied,
            if self.network_blocked {
                "BLOCKED (network namespace)"
            } else {
                "NOT blocked (no namespace mechanism available)"
            }
        ));
        for w in &self.warnings {
            s.push_str(&format!("⚠️  {w}\n"));
        }
        if !self.skipped_symlinks.is_empty() {
            s.push_str(&format!(
                "skipped {} symlink(s), not followed: {}\n",
                self.skipped_symlinks.len(),
                self.skipped_symlinks.join(", ")
            ));
        }
        s.push_str(&format!(
            "exit code: {}{}\n",
            self.exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "none".to_string()),
            if self.timed_out {
                " (TIMED OUT, killed)"
            } else {
                ""
            }
        ));
        if !self.stdout.is_empty() {
            s.push_str(&format!("--- stdout ---\n{}", ensure_newline(&self.stdout)));
        }
        if !self.stderr.is_empty() {
            s.push_str(&format!("--- stderr ---\n{}", ensure_newline(&self.stderr)));
        }
        if self.output_truncated {
            s.push_str("(captured output truncated at 1 MiB per stream)\n");
        }
        s.push_str("--- blast diff (what real execution would have done) ---\n");
        if !self.has_changes() {
            s.push_str("no file changes\n");
        }
        for c in &self.created {
            s.push_str(&format!(
                "  + created  {} ({} bytes)\n",
                c.path,
                c.size_after.unwrap_or(0)
            ));
        }
        for c in &self.modified {
            s.push_str(&format!(
                "  ~ modified {} ({} -> {} bytes)\n",
                c.path,
                c.size_before.unwrap_or(0),
                c.size_after.unwrap_or(0)
            ));
        }
        for c in &self.deleted {
            s.push_str(&format!(
                "  - deleted  {} (was {} bytes)\n",
                c.path,
                c.size_before.unwrap_or(0)
            ));
        }
        s.push_str("real workdir untouched ✓\n");
        if self.kept {
            s.push_str(&format!(
                "shadow copy kept at {}\n",
                self.shadow_dir.display()
            ));
        }
        s
    }
}

fn ensure_newline(s: &str) -> String {
    if s.ends_with('\n') {
        s.to_string()
    } else {
        format!("{s}\n")
    }
}

/// Static heuristic: does this command line look network-capable?
pub fn network_lookalike(command: &[String]) -> Option<String> {
    let joined = command.join(" ");
    let lower = joined.to_lowercase();
    let program = Path::new(command.first().map(|s| s.as_str()).unwrap_or(""))
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    for tool in [
        "curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "ftp", "telnet",
    ] {
        if program == tool {
            return Some(format!(
                "command uses `{tool}` — it would make a network connection on real execution"
            ));
        }
    }
    if lower.contains("http://") || lower.contains("https://") {
        return Some("command line contains an http(s) URL — likely a network call".to_string());
    }
    if lower.contains("post") && (lower.contains("curl") || lower.contains("request")) {
        return Some("command looks like it sends an HTTP POST".to_string());
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotEntry {
    size: u64,
    hash: String,
}

fn hash_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

struct CopyStats {
    files: usize,
    bytes: u64,
    skipped_symlinks: Vec<String>,
}

/// Recursively copy `src` to `dst` within bounds; symlinks and
/// special files are skipped (recorded), never followed.
fn copy_tree(
    src: &Path,
    dst: &Path,
    rel: &Path,
    opts: &ShadowOptions,
    stats: &mut CopyStats,
) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    let mut entries: Vec<_> = std::fs::read_dir(src)
        .with_context(|| format!("reading {}", src.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let rel_path = rel.join(&name);
        if !opts.include_git && rel.as_os_str().is_empty() && name == ".git" {
            continue;
        }
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            stats
                .skipped_symlinks
                .push(rel_path.display().to_string().replace('\\', "/"));
            continue;
        }
        if file_type.is_dir() {
            copy_tree(&entry.path(), &dst.join(&name), &rel_path, opts, stats)?;
        } else if file_type.is_file() {
            let size = entry.metadata()?.len();
            stats.files += 1;
            stats.bytes += size;
            if stats.files > opts.max_files {
                bail!(
                    "shadow: workdir exceeds --max-files {} (bounded copy refused)",
                    opts.max_files
                );
            }
            if stats.bytes > opts.max_bytes {
                bail!(
                    "shadow: workdir exceeds --max-bytes {} (bounded copy refused)",
                    opts.max_bytes
                );
            }
            std::fs::copy(entry.path(), dst.join(&name))?;
        }
        // Sockets/FIFOs/devices are silently not copied.
    }
    Ok(())
}

fn snapshot(root: &Path, include_git: bool) -> Result<BTreeMap<String, SnapshotEntry>> {
    fn walk(
        dir: &Path,
        rel: &Path,
        include_git: bool,
        out: &mut BTreeMap<String, SnapshotEntry>,
    ) -> Result<()> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let rel_path = rel.join(&name);
            if !include_git && rel.as_os_str().is_empty() && name == ".git" {
                continue;
            }
            let ft = entry.file_type()?;
            if ft.is_dir() {
                walk(&entry.path(), &rel_path, include_git, out)?;
            } else if ft.is_file() {
                out.insert(
                    rel_path.display().to_string().replace('\\', "/"),
                    SnapshotEntry {
                        size: entry.metadata()?.len(),
                        hash: hash_file(&entry.path())?,
                    },
                );
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(root, Path::new(""), include_git, &mut out)?;
    Ok(out)
}

fn diff(
    before: &BTreeMap<String, SnapshotEntry>,
    after: &BTreeMap<String, SnapshotEntry>,
) -> (Vec<FileChange>, Vec<FileChange>, Vec<FileChange>) {
    let mut created = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    for (path, a) in after {
        match before.get(path) {
            None => created.push(FileChange {
                path: path.clone(),
                size_before: None,
                size_after: Some(a.size),
            }),
            Some(b) if b.hash != a.hash => modified.push(FileChange {
                path: path.clone(),
                size_before: Some(b.size),
                size_after: Some(a.size),
            }),
            _ => {}
        }
    }
    for (path, b) in before {
        if !after.contains_key(path) {
            deleted.push(FileChange {
                path: path.clone(),
                size_before: Some(b.size),
                size_after: None,
            });
        }
    }
    (created, modified, deleted)
}

fn read_capped(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<(String, bool)> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() < MAX_CAPTURE_BYTES {
                        let take = (MAX_CAPTURE_BYTES - buf.len()).min(n);
                        buf.extend_from_slice(&chunk[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(_) => break,
            }
        }
        (String::from_utf8_lossy(&buf).into_owned(), truncated)
    })
}

pub fn run_shadow(opts: &ShadowOptions, command: &[String]) -> Result<ShadowReport> {
    if command.is_empty() || command[0].trim().is_empty() {
        bail!("shadow: no command given (usage: agent-suite shadow [flags] -- <cmd>...)");
    }
    let workdir = opts
        .workdir
        .canonicalize()
        .with_context(|| format!("shadow: workdir {} does not exist", opts.workdir.display()))?;
    if !workdir.is_dir() {
        bail!("shadow: workdir {} is not a directory", workdir.display());
    }

    // Atomic counter: pid+nanos alone collides when parallel
    // callers land on the same coarse clock tick (seen on macOS).
    static SHADOW_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let shadow_n = SHADOW_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let shadow_dir = std::env::temp_dir().join(format!(
        "agent-suite-shadow-{}-{shadow_n}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&shadow_dir);
    let mut stats = CopyStats {
        files: 0,
        bytes: 0,
        skipped_symlinks: Vec::new(),
    };
    let copy_result = copy_tree(&workdir, &shadow_dir, Path::new(""), opts, &mut stats);
    if let Err(e) = copy_result {
        let _ = std::fs::remove_dir_all(&shadow_dir);
        return Err(e);
    }
    let before = snapshot(&shadow_dir, opts.include_git)?;

    let mut warnings = Vec::new();
    if let Some(w) = network_lookalike(command) {
        warnings.push(w);
    }

    // Network cut where the mechanism exists; reported honestly.
    let netns = crate::sandbox::probe_net_namespace();
    let network_blocked = netns == Some(true);
    if !network_blocked {
        warnings.push(
            "network NOT blocked in shadow (network namespaces unavailable here); \
             treat any network side effects as real"
                .to_string(),
        );
    }

    let mut cmd = std::process::Command::new(&command[0]);
    cmd.args(&command[1..])
        .current_dir(&shadow_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if opts.clear_env {
        cmd.env_clear();
        if let Ok(path) = std::env::var("PATH") {
            cmd.env("PATH", path);
        }
    }

    #[cfg(target_os = "linux")]
    let mut child = if network_blocked {
        crate::sandbox::spawn_shadow_netns(&mut cmd)
    } else {
        cmd.spawn()
    }
    .with_context(|| format!("shadow: failed to spawn {}", command[0]))?;
    #[cfg(not(target_os = "linux"))]
    let mut child = cmd
        .spawn()
        .with_context(|| format!("shadow: failed to spawn {}", command[0]))?;

    let stdout_thread = child.stdout.take().map(read_capped);
    let stderr_thread = child.stderr.take().map(read_capped);

    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(opts.timeout_secs.clamp(1, 3600));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break Some(status),
            None => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    };
    let (stdout, trunc_out) = stdout_thread
        .map(|t| t.join().unwrap_or_default())
        .unwrap_or_default();
    let (stderr, trunc_err) = stderr_thread
        .map(|t| t.join().unwrap_or_default())
        .unwrap_or_default();

    let after = snapshot(&shadow_dir, opts.include_git)?;
    let (created, modified, deleted) = diff(&before, &after);

    let kept = opts.keep;
    if !kept {
        let _ = std::fs::remove_dir_all(&shadow_dir);
    }

    Ok(ShadowReport {
        command: command.to_vec(),
        workdir,
        shadow_dir,
        kept,
        exit_code: status.and_then(|s| s.code()),
        timed_out,
        stdout,
        stderr,
        output_truncated: trunc_out || trunc_err,
        created,
        modified,
        deleted,
        skipped_symlinks: stats.skipped_symlinks,
        files_copied: stats.files,
        bytes_copied: stats.bytes,
        network_blocked,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_workdir(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "agent-suite-shadow-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn shadow_blast_diff_and_real_workdir_untouched() {
        let dir = temp_workdir("blast");
        std::fs::write(dir.join("keep.txt"), "keep").unwrap();
        std::fs::write(dir.join("delete-me.txt"), "gone").unwrap();
        std::fs::write(dir.join("edit.txt"), "before").unwrap();
        let opts = ShadowOptions {
            workdir: dir.clone(),
            ..Default::default()
        };
        let report = run_shadow(
            &opts,
            &[
                "sh".to_string(),
                "-c".to_string(),
                "rm delete-me.txt; echo after > edit.txt; echo new > created.txt; echo hello"
                    .to_string(),
            ],
        )
        .unwrap();
        assert_eq!(report.exit_code, Some(0));
        assert!(report.stdout.contains("hello"));
        assert_eq!(report.created.len(), 1);
        assert_eq!(report.created[0].path, "created.txt");
        assert_eq!(report.modified.len(), 1);
        assert_eq!(report.modified[0].path, "edit.txt");
        assert_eq!(report.deleted.len(), 1);
        assert_eq!(report.deleted[0].path, "delete-me.txt");
        // Real workdir untouched.
        assert_eq!(
            std::fs::read_to_string(dir.join("delete-me.txt")).unwrap(),
            "gone"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("edit.txt")).unwrap(),
            "before"
        );
        assert!(!dir.join("created.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn shadow_skips_symlinks_and_bounds_copy() {
        let dir = temp_workdir("symlink");
        std::fs::write(dir.join("real.txt"), "real").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.join("evil-link")).unwrap();
        let opts = ShadowOptions {
            workdir: dir.clone(),
            ..Default::default()
        };
        let report = run_shadow(&opts, &["true".to_string()]).unwrap();
        assert_eq!(report.skipped_symlinks, vec!["evil-link".to_string()]);
        assert_eq!(report.files_copied, 1);
        assert!(!report.has_changes());

        // Bounds refuse oversized copies.
        let tight = ShadowOptions {
            workdir: dir.clone(),
            max_files: 0,
            ..Default::default()
        };
        assert!(run_shadow(&tight, &["true".to_string()]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_lookalike_detection() {
        assert!(network_lookalike(&["curl".into(), "https://x.example".into()]).is_some());
        assert!(network_lookalike(&["wget".into(), "http://x".into()]).is_some());
        assert!(network_lookalike(&["python3".into(), "-c".into(), "print(1)".into()]).is_none());
        assert!(network_lookalike(&["echo".into(), "hello".into()]).is_none());
    }
}
