//! OS-level sandbox for agent-spawned processes (Linux-first).
//!
//! Enforcement is real kernel enforcement, not a policy printout:
//!
//! * **Filesystem** — Landlock LSM (syscalls 444/445/446, no extra
//!   dependencies): the child gets an allowlist of paths; everything
//!   else — `/etc/passwd`, `~/.ssh`, other projects — is inaccessible
//!   at kernel level, including for grandchildren it spawns.
//! * **Network** (`--deny-net`) — a fresh user+network namespace
//!   (`unshare(CLONE_NEWUSER|CLONE_NEWNET)`, uid/gid mapped back to
//!   the caller) so the child has no interfaces at all, plus
//!   Landlock's TCP bind/connect denial on ABI >= 4 as a second wall.
//! * `PR_SET_NO_NEW_PRIVS` is always set, so setuid binaries cannot
//!   regain privileges inside the sandbox.
//!
//! Fail-closed contract: if Landlock is unavailable, or `--deny-net`
//! was requested but namespaces are unavailable, the command is
//! **not run at all** unless the caller explicitly passes
//! `--best-effort`, in which case the degradation is reported loudly
//! on stderr. This module never claims a kernel lock it did not get.
//!
//! Landlock is an *allowlist*: `--deny-path` is implemented by
//! expanding an allowed parent directory into per-entry rules that
//! skip the denied subtree. A denied path that does not exist yet
//! but sits under an allowed parent cannot be subtracted that way,
//! so that combination is rejected instead of silently unenforced.
//!
//! Honest limits: Linux only (other platforms fail closed, dry-run
//! still works); Landlock governs filesystem + TCP, it is not a
//! seccomp syscall filter; CPU/memory limits are out of scope; a
//! path granted read+write can still be abused by the child — grant
//! narrowly.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

/// What a resolved Landlock rule grants on its path subtree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Read + execute (system directories: /usr, /bin, ...).
    ReadExec,
    /// Read + write + execute (cwd, explicit --allow-path).
    ReadWrite,
    /// Read + write on a device file (/dev/null, ...).
    Device,
}

impl Access {
    pub fn label(self) -> &'static str {
        match self {
            Access::ReadExec => "read+exec",
            Access::ReadWrite => "read+write+exec",
            Access::Device => "device read+write",
        }
    }
}

/// One resolved allowlist rule handed to the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub path: PathBuf,
    pub access: Access,
}

#[derive(Debug, Clone, Default)]
pub struct SandboxPolicy {
    pub deny_net: bool,
    pub deny_paths: Vec<PathBuf>,
    pub allow_paths: Vec<PathBuf>,
    /// Working directory for the child; also granted read+write
    /// unless `no_cwd` is set.
    pub cwd: Option<PathBuf>,
    pub no_cwd: bool,
    /// Run degraded (with loud warnings) instead of failing closed
    /// when kernel enforcement is unavailable.
    pub best_effort: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Enforcement {
    /// Landlock ABI version actually applied, if any.
    pub landlock_abi: Option<i64>,
    /// True when the child ran in a fresh network namespace.
    pub net_namespace: bool,
    /// True when Landlock TCP bind/connect denial was applied.
    pub landlock_tcp_deny: bool,
    pub rules_applied: usize,
    /// Degradations the user must know about (best-effort mode).
    pub warnings: Vec<String>,
}

impl Enforcement {
    pub fn summary(&self) -> String {
        let fs = match self.landlock_abi {
            Some(abi) => format!("landlock ABI {abi}, {} path rules", self.rules_applied),
            None => "NO filesystem enforcement".to_string(),
        };
        let net = if self.net_namespace {
            "network namespace (no interfaces)".to_string()
        } else if self.landlock_tcp_deny {
            "landlock TCP deny only (UDP/DNS not blocked)".to_string()
        } else {
            "network not restricted".to_string()
        };
        format!("{fs}; {net}")
    }
}

#[derive(Debug)]
pub struct SandboxOutcome {
    pub exit_code: i32,
    pub enforcement: Enforcement,
}

const MAX_RULES: usize = 4096;
const SYSTEM_DIRS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64"];
const DEVICE_FILES: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/urandom",
    "/dev/random",
    "/dev/tty",
];

fn canonical(path: &Path) -> Result<PathBuf> {
    path.canonicalize().with_context(|| {
        format!(
            "path does not exist or is not accessible: {}",
            path.display()
        )
    })
}

fn is_within(path: &Path, parent: &Path) -> bool {
    path != parent && path.starts_with(parent)
}

/// Canonical form of a path that may not exist yet: canonicalize the
/// deepest existing ancestor, then re-append the nonexistent suffix.
///
/// Rules are stored canonicalized, so a merely lexical absolute deny
/// path never prefix-matches them where canonicalization changes the
/// spelling — macOS temp dirs (`/var/...` vs `/private/var/...`) and
/// Windows (`C:\...` vs the `\\?\C:\...` verbatim prefix). That made
/// the nonexistent-deny check below silently pass on those platforms
/// while rejecting on Linux. Resolving through the existing ancestor
/// puts both sides in the same canonical space on every platform.
/// `.`/`..` in the suffix are folded lexically, which is sound there:
/// a component that does not exist cannot be a symlink redirecting
/// `..` somewhere else.
fn canonicalize_maybe_nonexistent(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    for ancestor in absolute.ancestors() {
        if let Ok(mut resolved) = ancestor.canonicalize() {
            let suffix = absolute.strip_prefix(ancestor).unwrap_or(Path::new(""));
            for component in suffix.components() {
                match component {
                    std::path::Component::Normal(part) => resolved.push(part),
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        resolved.pop();
                    }
                    // Prefix/RootDir cannot appear in a suffix stripped
                    // from an absolute path; ignore defensively.
                    _ => {}
                }
            }
            return Ok(resolved);
        }
    }
    // No ancestor canonicalized (not even the root) — fall back to the
    // lexical form rather than failing policy resolution outright.
    Ok(absolute)
}

/// Expand `rule` into per-entry rules that skip `deny` (which must be
/// strictly inside `rule.path`). Recursion follows the denied path
/// down one directory level at a time.
fn expand_excluding(rule: &Rule, deny: &Path, out: &mut Vec<Rule>) -> Result<()> {
    let entries = std::fs::read_dir(&rule.path).with_context(|| {
        format!(
            "cannot expand {} to subtract {}",
            rule.path.display(),
            deny.display()
        )
    })?;
    for entry in entries {
        let entry = entry?;
        let raw = entry.path();
        // Compare canonical forms so symlinked spellings of the
        // denied path are still subtracted.
        let canon = raw.canonicalize().unwrap_or_else(|_| raw.clone());
        if canon == deny {
            continue;
        }
        if is_within(deny, &canon) && canon.is_dir() {
            expand_excluding(
                &Rule {
                    path: canon,
                    access: rule.access,
                },
                deny,
                out,
            )?;
        } else {
            out.push(Rule {
                path: canon,
                access: rule.access,
            });
        }
        if out.len() > MAX_RULES {
            bail!(
                "sandbox policy expands to more than {MAX_RULES} Landlock rules; narrow --allow-path/--deny-path"
            );
        }
    }
    Ok(())
}

/// Resolve a policy into the concrete Landlock allowlist, applying
/// deny-path subtraction. Pure filesystem inspection — runs the same
/// on every platform, which is what `--dry-run` prints.
pub fn resolve_rules(policy: &SandboxPolicy) -> Result<Vec<Rule>> {
    let mut rules: Vec<Rule> = Vec::new();
    let push_unique = |rules: &mut Vec<Rule>, path: PathBuf, access: Access| {
        if !rules.iter().any(|r| r.path == path) {
            rules.push(Rule { path, access });
        }
    };
    for dir in SYSTEM_DIRS {
        let p = Path::new(dir);
        if p.exists() {
            if let Ok(c) = canonical(p) {
                push_unique(&mut rules, c, Access::ReadExec);
            }
        }
    }
    for dev in DEVICE_FILES {
        let p = Path::new(dev);
        if p.exists() {
            push_unique(&mut rules, p.to_path_buf(), Access::Device);
        }
    }
    if !policy.no_cwd {
        let cwd = match &policy.cwd {
            Some(c) => canonical(c)?,
            None => canonical(&std::env::current_dir()?)?,
        };
        push_unique(&mut rules, cwd, Access::ReadWrite);
    }
    for allow in &policy.allow_paths {
        let c = canonical(allow).with_context(|| format!("--allow-path {}", allow.display()))?;
        push_unique(&mut rules, c, Access::ReadWrite);
    }

    // Deny subtraction.
    for deny_raw in &policy.deny_paths {
        let deny_exists = deny_raw.exists();
        let deny = if deny_exists {
            canonical(deny_raw)?
        } else {
            // Canonical-parent form for the within-checks below, so a
            // future path under an allowed (canonicalized) rule is
            // recognized on macOS/Windows too, not just Linux.
            canonicalize_maybe_nonexistent(deny_raw)?
        };
        let mut next: Vec<Rule> = Vec::new();
        for rule in rules.drain(..) {
            if rule.path == deny || is_within(&rule.path, &deny) {
                // Deny wins over an allow at or under the denied path.
                continue;
            }
            if is_within(&deny, &rule.path) {
                if !deny_exists {
                    bail!(
                        "--deny-path {} does not exist yet but sits under allowed {}; \
                         Landlock allowlists cannot subtract a future path — \
                         create it first, narrow the allow, or drop the deny",
                        deny.display(),
                        rule.path.display()
                    );
                }
                expand_excluding(&rule, &deny, &mut next)?;
            } else {
                next.push(rule);
            }
        }
        rules = next;
        if rules.len() > MAX_RULES {
            bail!("sandbox policy expands to more than {MAX_RULES} Landlock rules");
        }
    }
    Ok(rules)
}

/// Human-readable policy + enforcement-availability report (dry-run).
pub fn render_dry_run(
    policy: &SandboxPolicy,
    rules: &[Rule],
    command: &[String],
    landlock_abi: Option<i64>,
    netns_available: Option<bool>,
) -> String {
    let mut s = String::new();
    s.push_str("agent-suite sandbox — dry run (nothing executed)\n");
    s.push_str(&format!("command: {}\n", command.join(" ")));
    s.push_str(&format!(
        "network: {}\n",
        if policy.deny_net {
            "DENIED (fresh network namespace + Landlock TCP deny)"
        } else {
            "not restricted (pass --deny-net to block)"
        }
    ));
    for deny in &policy.deny_paths {
        s.push_str(&format!("deny-path: {}\n", deny.display()));
    }
    s.push_str(&format!("landlock allowlist ({} rules):\n", rules.len()));
    for rule in rules {
        s.push_str(&format!(
            "  {}  [{}]\n",
            rule.path.display(),
            rule.access.label()
        ));
    }
    s.push_str("everything not listed above is inaccessible to the child (kernel-enforced)\n");
    match landlock_abi {
        Some(abi) => s.push_str(&format!("landlock: available (ABI {abi})\n")),
        None => s.push_str(
            "landlock: UNAVAILABLE on this kernel/platform — a real run would fail closed \
             (refuse to execute) unless --best-effort is passed\n",
        ),
    }
    if policy.deny_net {
        match netns_available {
            Some(true) => s.push_str("network namespace: available\n"),
            Some(false) => s.push_str(
                "network namespace: UNAVAILABLE (unprivileged user namespaces disabled?) — \
                 a real run would fail closed unless --best-effort is passed\n",
            ),
            None => s.push_str("network namespace: not probed\n"),
        }
    }
    s
}

/// Validate the parts of a policy that do not need the kernel.
pub fn validate(policy: &SandboxPolicy, command: &[String]) -> Result<()> {
    if command.is_empty() || command[0].trim().is_empty() {
        bail!("sandbox: no command given (usage: agent-suite sandbox [flags] -- <cmd>...)");
    }
    for allow in &policy.allow_paths {
        if allow.as_os_str().is_empty() {
            bail!("sandbox: --allow-path must not be empty");
        }
    }
    for deny in &policy.deny_paths {
        if deny.as_os_str().is_empty() {
            bail!("sandbox: --deny-path must not be empty");
        }
        if deny == Path::new("/") {
            bail!("sandbox: --deny-path / would deny everything including the command itself");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Linux kernel enforcement
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::path::Path;

    use super::{Access, Rule};

    // Landlock syscall numbers (asm-generic; i386 differs).
    #[cfg(target_arch = "x86")]
    const SYS_LANDLOCK_CREATE_RULESET: i64 = 443;
    #[cfg(not(target_arch = "x86"))]
    const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
    const SYS_LANDLOCK_ADD_RULE: i64 = SYS_LANDLOCK_CREATE_RULESET + 1;
    const SYS_LANDLOCK_RESTRICT_SELF: i64 = SYS_LANDLOCK_CREATE_RULESET + 2;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    const LANDLOCK_RULE_PATH_BENEATH: i32 = 1;

    // landlock_access_fs bits.
    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13; // ABI >= 2
    const FS_TRUNCATE: u64 = 1 << 14; // ABI >= 3
    const FS_IOCTL_DEV: u64 = 1 << 15; // ABI >= 5

    // landlock_access_net bits (ABI >= 4).
    const NET_BIND_TCP: u64 = 1 << 0;
    const NET_CONNECT_TCP: u64 = 1 << 1;

    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    const CLONE_NEWUSER: i32 = 0x1000_0000;
    const CLONE_NEWNET: i32 = 0x4000_0000;
    const O_PATH: i32 = 0o10000000;
    const O_CLOEXEC: i32 = 0o2000000;
    const O_WRONLY: i32 = 1;

    extern "C" {
        fn syscall(num: i64, ...) -> i64;
        fn prctl(option: i32, ...) -> i32;
        fn unshare(flags: i32) -> i32;
        fn open(path: *const std::ffi::c_char, flags: i32, ...) -> i32;
        fn close(fd: i32) -> i32;
        fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
        fn getuid() -> u32;
        fn getgid() -> u32;
    }

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    #[repr(C)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    fn last_err(what: &str) -> std::io::Error {
        let e = std::io::Error::last_os_error();
        std::io::Error::new(e.kind(), format!("{what}: {e}"))
    }

    /// Landlock ABI version, or None when the LSM is unavailable.
    pub fn landlock_abi() -> Option<i64> {
        let r = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<RulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if r >= 1 {
            Some(r)
        } else {
            None
        }
    }

    fn handled_fs_mask(abi: i64) -> u64 {
        let mut mask = FS_EXECUTE
            | FS_WRITE_FILE
            | FS_READ_FILE
            | FS_READ_DIR
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_CHAR
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_BLOCK
            | FS_MAKE_SYM;
        if abi >= 2 {
            mask |= FS_REFER;
        }
        if abi >= 3 {
            mask |= FS_TRUNCATE;
        }
        if abi >= 5 {
            mask |= FS_IOCTL_DEV;
        }
        mask
    }

    fn access_mask(access: Access, abi: i64, is_dir: bool) -> u64 {
        let mut mask = match access {
            Access::ReadExec => FS_READ_FILE | FS_READ_DIR | FS_EXECUTE,
            Access::ReadWrite => {
                FS_READ_FILE
                    | FS_READ_DIR
                    | FS_EXECUTE
                    | FS_WRITE_FILE
                    | FS_REMOVE_DIR
                    | FS_REMOVE_FILE
                    | FS_MAKE_CHAR
                    | FS_MAKE_DIR
                    | FS_MAKE_REG
                    | FS_MAKE_SOCK
                    | FS_MAKE_FIFO
                    | FS_MAKE_BLOCK
                    | FS_MAKE_SYM
                    | FS_REFER
                    | FS_TRUNCATE
                    | FS_IOCTL_DEV
            }
            Access::Device => FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV,
        };
        mask &= handled_fs_mask(abi);
        if !is_dir {
            // Landlock rejects directory-only rights on plain files.
            mask &= FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;
        }
        mask
    }

    fn write_file(path: &str, contents: &str) -> std::io::Result<()> {
        let cpath = CString::new(path).unwrap();
        let fd = unsafe { open(cpath.as_ptr(), O_WRONLY) };
        if fd < 0 {
            return Err(last_err(&format!("open {path}")));
        }
        let bytes = contents.as_bytes();
        let n = unsafe { write(fd, bytes.as_ptr() as *const std::ffi::c_void, bytes.len()) };
        unsafe { close(fd) };
        if n < 0 || n as usize != bytes.len() {
            return Err(last_err(&format!("write {path}")));
        }
        Ok(())
    }

    /// Enter a fresh user+network namespace, mapping the caller's
    /// uid/gid to root inside so file ownership checks still pass.
    /// The new network namespace has no usable interfaces.
    pub fn apply_net_namespace() -> std::io::Result<()> {
        let (uid, gid) = unsafe { (getuid(), getgid()) };
        if unsafe { unshare(CLONE_NEWUSER | CLONE_NEWNET) } != 0 {
            return Err(last_err("unshare(CLONE_NEWUSER|CLONE_NEWNET)"));
        }
        // Order matters: setgroups=deny before gid_map.
        write_file("/proc/self/setgroups", "deny")?;
        write_file("/proc/self/gid_map", &format!("0 {gid} 1"))?;
        write_file("/proc/self/uid_map", &format!("0 {uid} 1"))?;
        Ok(())
    }

    /// Apply the Landlock allowlist to the current process. Called
    /// from `pre_exec`, i.e. in the child between fork and exec.
    pub fn apply_landlock(rules: &[Rule], abi: i64, deny_tcp: bool) -> std::io::Result<()> {
        let attr = RulesetAttr {
            handled_access_fs: handled_fs_mask(abi),
            handled_access_net: if deny_tcp && abi >= 4 {
                NET_BIND_TCP | NET_CONNECT_TCP
            } else {
                0
            },
            scoped: 0,
        };
        let attr_size = if abi >= 6 {
            24usize
        } else if abi >= 4 {
            16usize
        } else {
            8usize
        };
        let ruleset_fd = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const RulesetAttr,
                attr_size,
                0u32,
            )
        };
        if ruleset_fd < 0 {
            return Err(last_err("landlock_create_ruleset"));
        }
        let ruleset_fd = ruleset_fd as i32;
        let result = (|| -> std::io::Result<()> {
            for rule in rules {
                let cpath = CString::new(rule.path.as_os_str().as_bytes()).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path")
                })?;
                let fd = unsafe { open(cpath.as_ptr(), O_PATH | O_CLOEXEC) };
                if fd < 0 {
                    return Err(last_err(&format!("open {}", rule.path.display())));
                }
                let is_dir = rule.path.is_dir();
                let beneath = PathBeneathAttr {
                    allowed_access: access_mask(rule.access, abi, is_dir),
                    parent_fd: fd,
                };
                let r = unsafe {
                    syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset_fd,
                        LANDLOCK_RULE_PATH_BENEATH,
                        &beneath as *const PathBeneathAttr,
                        0u32,
                    )
                };
                unsafe { close(fd) };
                if r != 0 {
                    return Err(last_err(&format!(
                        "landlock_add_rule {}",
                        rule.path.display()
                    )));
                }
            }
            if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) } != 0 {
                return Err(last_err("prctl(PR_SET_NO_NEW_PRIVS)"));
            }
            let r = unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
            if r != 0 {
                return Err(last_err("landlock_restrict_self"));
            }
            Ok(())
        })();
        unsafe { close(ruleset_fd) };
        result
    }

    /// Spawn `command` with the requested kernel restrictions.
    pub fn spawn_sandboxed(
        command: &[String],
        cwd: Option<&Path>,
        rules: &[Rule],
        abi: Option<i64>,
        deny_net: bool,
        use_netns: bool,
    ) -> std::io::Result<std::process::Child> {
        let mut cmd = std::process::Command::new(&command[0]);
        cmd.args(&command[1..]);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let rules = rules.to_vec();
        unsafe {
            cmd.pre_exec(move || {
                if deny_net && use_netns {
                    apply_net_namespace()?;
                }
                if let Some(abi) = abi {
                    apply_landlock(&rules, abi, deny_net)?;
                } else if prctl(PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) != 0 {
                    return Err(last_err("prctl(PR_SET_NO_NEW_PRIVS)"));
                }
                Ok(())
            });
        }
        cmd.spawn()
    }

    /// Spawn with only a network namespace (shadow-run network cut).
    pub fn spawn_netns_only(
        cmd: &mut std::process::Command,
    ) -> std::io::Result<std::process::Child> {
        unsafe {
            cmd.pre_exec(|| {
                apply_net_namespace()?;
                if prctl(PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) != 0 {
                    return Err(last_err("prctl(PR_SET_NO_NEW_PRIVS)"));
                }
                Ok(())
            });
        }
        cmd.spawn()
    }
}

#[cfg(target_os = "linux")]
pub fn landlock_abi() -> Option<i64> {
    linux::landlock_abi()
}

#[cfg(not(target_os = "linux"))]
pub fn landlock_abi() -> Option<i64> {
    None
}

/// Probe whether unprivileged user+network namespaces work, by
/// re-running this binary with a hidden probe argument (the probe
/// process unshares itself and exits; the parent is untouched).
/// Returns None when the probe cannot run (e.g. library/test
/// context where current_exe is not the agent-suite binary).
pub fn probe_net_namespace() -> Option<bool> {
    #[cfg(not(target_os = "linux"))]
    {
        return Some(false);
    }
    #[cfg(target_os = "linux")]
    {
        let exe = std::env::current_exe().ok()?;
        let stem = exe.file_stem()?.to_str()?;
        if stem != "agent-suite" {
            return None;
        }
        let status = std::process::Command::new(exe)
            .arg("__netns-probe")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .ok()?;
        Some(status.success())
    }
}

/// Spawn a prepared command inside a fresh network namespace only
/// (used by shadow-run; caller must have probed availability).
#[cfg(target_os = "linux")]
pub fn spawn_shadow_netns(cmd: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    linux::spawn_netns_only(cmd)
}

/// Hidden-probe entry point used by `probe_net_namespace`.
/// Returns Some(exit_code) when argv requests the probe.
pub fn netns_probe_main(args: &[String]) -> Option<i32> {
    if args.get(1).map(|s| s.as_str()) != Some("__netns-probe") {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        Some(match linux::apply_net_namespace() {
            Ok(()) => 0,
            Err(_) => 1,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Some(1)
    }
}

/// Run `command` under the sandbox policy, inheriting stdio.
/// Fails closed (command never runs) when requested enforcement is
/// unavailable and `policy.best_effort` is false.
pub fn run(policy: &SandboxPolicy, command: &[String]) -> Result<SandboxOutcome> {
    validate(policy, command)?;
    let rules = resolve_rules(policy)?;
    let abi = landlock_abi();
    let mut enforcement = Enforcement {
        rules_applied: if abi.is_some() { rules.len() } else { 0 },
        ..Default::default()
    };

    if abi.is_none() {
        if !policy.best_effort {
            bail!(
                "sandbox: Landlock filesystem enforcement is unavailable on this \
                 kernel/platform — refusing to run the command unsandboxed. \
                 Use --dry-run to inspect the policy, or --best-effort to run \
                 degraded with explicit warnings."
            );
        }
        enforcement
            .warnings
            .push("Landlock unavailable: NO filesystem enforcement (best-effort)".to_string());
    } else {
        enforcement.landlock_abi = abi;
    }

    let mut use_netns = false;
    if policy.deny_net {
        match probe_net_namespace() {
            Some(true) => {
                use_netns = true;
                enforcement.net_namespace = true;
            }
            _ => {
                if !policy.best_effort {
                    bail!(
                        "sandbox: --deny-net requested but network namespaces are \
                         unavailable (unprivileged user namespaces disabled?) — \
                         refusing to run with network access. Use --best-effort \
                         to fall back to Landlock TCP-only denial."
                    );
                }
                enforcement.warnings.push(
                    "network namespace unavailable: only Landlock TCP bind/connect \
                     is denied; UDP/DNS are NOT blocked (best-effort)"
                        .to_string(),
                );
            }
        }
        enforcement.landlock_tcp_deny = matches!(abi, Some(a) if a >= 4);
    }

    let cwd = match &policy.cwd {
        Some(c) => Some(canonical(c)?),
        None => None,
    };

    #[cfg(target_os = "linux")]
    let mut child = linux::spawn_sandboxed(
        command,
        cwd.as_deref(),
        &rules,
        abi,
        policy.deny_net,
        use_netns,
    )
    .with_context(|| format!("sandbox: failed to spawn {}", command[0]))?;
    #[cfg(not(target_os = "linux"))]
    let mut child = {
        // Only reachable in best-effort mode (abi is None off Linux).
        let _ = use_netns;
        let mut cmd = std::process::Command::new(&command[0]);
        cmd.args(&command[1..]);
        if let Some(dir) = &cwd {
            cmd.current_dir(dir);
        }
        cmd.spawn()
            .with_context(|| format!("sandbox: failed to spawn {}", command[0]))?
    };

    let status = child.wait().context("sandbox: waiting for child")?;
    let exit_code = status.code().unwrap_or_else(|| {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            status.signal().map(|s| 128 + s).unwrap_or(1)
        }
        #[cfg(not(unix))]
        {
            1
        }
    });
    Ok(SandboxOutcome {
        exit_code,
        enforcement,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "agent-suite-sandbox-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validate_rejects_empty_command_and_root_deny() {
        let p = SandboxPolicy::default();
        assert!(validate(&p, &[]).is_err());
        assert!(validate(&p, &["  ".to_string()]).is_err());
        let p = SandboxPolicy {
            deny_paths: vec![PathBuf::from("/")],
            ..Default::default()
        };
        assert!(validate(&p, &["true".to_string()]).is_err());
    }

    #[test]
    fn resolve_rules_defaults_exclude_etc_passwd() {
        let dir = temp_dir("defaults");
        let policy = SandboxPolicy {
            cwd: Some(dir.clone()),
            ..Default::default()
        };
        let rules = resolve_rules(&policy).unwrap();
        assert!(rules.iter().any(|r| r.path == dir.canonicalize().unwrap()));
        assert!(
            !rules
                .iter()
                .any(|r| Path::new("/etc/passwd").starts_with(&r.path)),
            "/etc/passwd must not be under any default rule: {rules:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deny_path_subtracts_from_allowed_parent() {
        let dir = temp_dir("subtract");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("keep.txt"), "k").unwrap();
        std::fs::write(dir.join("sub/secret.txt"), "s").unwrap();
        std::fs::write(dir.join("sub/other.txt"), "o").unwrap();
        let policy = SandboxPolicy {
            cwd: Some(dir.clone()),
            no_cwd: false,
            deny_paths: vec![dir.join("sub/secret.txt")],
            ..Default::default()
        };
        // cwd rule is the parent; deny inside it forces expansion.
        let rules = resolve_rules(&policy).unwrap();
        let secret = dir.join("sub/secret.txt").canonicalize().unwrap();
        assert!(
            !rules.iter().any(|r| secret.starts_with(&r.path)),
            "secret must not be covered by any rule: {rules:?}"
        );
        let keep = dir.join("keep.txt").canonicalize().unwrap();
        assert!(rules.iter().any(|r| keep.starts_with(&r.path)));
        let other = dir.join("sub/other.txt").canonicalize().unwrap();
        assert!(rules.iter().any(|r| other.starts_with(&r.path)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deny_nonexistent_under_allowed_parent_is_rejected() {
        let dir = temp_dir("future-deny");
        let policy = SandboxPolicy {
            cwd: Some(dir.clone()),
            deny_paths: vec![dir.join("not-created-yet.txt")],
            ..Default::default()
        };
        let err = resolve_rules(&policy).unwrap_err().to_string();
        assert!(err.contains("cannot subtract"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deny_nonexistent_nested_under_allowed_parent_is_rejected() {
        // Neither intermediate directory exists: resolution must walk
        // up to the allowed parent itself and still recognize the deny
        // as sitting under it (the macOS /private and Windows \\?\
        // canonical-prefix cases).
        let dir = temp_dir("future-deny-nested");
        let policy = SandboxPolicy {
            cwd: Some(dir.clone()),
            deny_paths: vec![dir.join("no/such/dir/secret.txt")],
            ..Default::default()
        };
        let err = resolve_rules(&policy).unwrap_err().to_string();
        assert!(err.contains("cannot subtract"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nonexistent_path_resolves_under_canonical_parent() {
        let dir = temp_dir("canon-parent");
        let resolved = canonicalize_maybe_nonexistent(&dir.join("a/../future.txt")).unwrap();
        assert_eq!(resolved, dir.canonicalize().unwrap().join("future.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deny_nonexistent_outside_allowed_is_accepted() {
        // A future deny path that is not under any allow rule needs no
        // subtraction, so it must not be rejected.
        let dir = temp_dir("future-deny-outside");
        let other = temp_dir("future-deny-other");
        let policy = SandboxPolicy {
            cwd: Some(dir.clone()),
            deny_paths: vec![other.join("not-created-yet.txt")],
            ..Default::default()
        };
        assert!(resolve_rules(&policy).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn allow_missing_path_is_rejected() {
        let policy = SandboxPolicy {
            allow_paths: vec![PathBuf::from("/definitely/not/here-xyz")],
            ..Default::default()
        };
        assert!(resolve_rules(&policy).is_err());
    }

    #[test]
    fn dry_run_reports_policy_and_availability() {
        let dir = temp_dir("dry");
        let policy = SandboxPolicy {
            deny_net: true,
            cwd: Some(dir.clone()),
            deny_paths: vec![PathBuf::from("/etc/passwd")],
            ..Default::default()
        };
        let rules = resolve_rules(&policy).unwrap();
        let text = render_dry_run(
            &policy,
            &rules,
            &["cat".to_string(), "/etc/passwd".to_string()],
            None,
            Some(false),
        );
        assert!(text.contains("dry run"));
        assert!(text.contains("DENIED"));
        assert!(text.contains("UNAVAILABLE"));
        assert!(text.contains("fail closed"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
