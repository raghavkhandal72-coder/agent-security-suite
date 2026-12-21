//! Opt-in alerting: ring/alert the human when a guardrail fires.
//!
//! Disabled by default — a security tool must never make noise (or
//! network calls) the user did not ask for. Enable per channel:
//!
//! ```text
//! AGENT_SUITE_ALERT=bell,desktop,webhook
//! AGENT_SUITE_ALERT_WEBHOOK=https://hooks.example.com/...
//! ```
//!
//! - `bell`: terminal bell (`\a`) on stderr — the classic "ring".
//! - `desktop`: best-effort OS notification (`notify-send` on Linux,
//!   `osascript` on macOS, PowerShell toast on Windows).
//! - `webhook`: POSTs `{"event":...,"message":...}` JSON via `curl`
//!   if present (keeps this crate dependency-light; no curl = skipped,
//!   reported in the returned summary, never an error that masks the
//!   original security event).
//!
//! Alert messages must never contain secrets/PII — callers pass only
//! event names and counts.

use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AlertConfig {
    pub bell: bool,
    pub desktop: bool,
    pub webhook: Option<String>,
}

impl AlertConfig {
    /// Parse `AGENT_SUITE_ALERT` (comma list) + webhook URL env.
    pub fn from_env() -> Self {
        Self::parse(
            &std::env::var("AGENT_SUITE_ALERT").unwrap_or_default(),
            std::env::var("AGENT_SUITE_ALERT_WEBHOOK").ok(),
        )
    }

    pub fn parse(spec: &str, webhook: Option<String>) -> Self {
        let mut cfg = AlertConfig {
            webhook: webhook.filter(|u| !u.trim().is_empty()),
            ..Default::default()
        };
        for part in spec.split(',').map(str::trim) {
            match part {
                "bell" | "sound" | "ring" => cfg.bell = true,
                "desktop" | "notify" => cfg.desktop = true,
                "webhook" => {}
                "all" => {
                    cfg.bell = true;
                    cfg.desktop = true;
                }
                "" => {}
                _ => {}
            }
        }
        if !spec
            .split(',')
            .any(|p| matches!(p.trim(), "webhook" | "all"))
        {
            cfg.webhook = None;
        }
        cfg
    }

    pub fn enabled(&self) -> bool {
        self.bell || self.desktop || self.webhook.is_some()
    }

    /// Fire all enabled channels. Best-effort: returns one line per
    /// channel attempted; failures are noted, never propagated.
    pub fn notify(&self, event: &str, message: &str) -> Vec<String> {
        let mut out = Vec::new();
        if self.bell {
            let _ = write!(std::io::stderr(), "\x07");
            let _ = std::io::stderr().flush();
            out.push("bell: rung".into());
        }
        if self.desktop {
            out.push(format!("desktop: {}", desktop_notify(event, message)));
        }
        if let Some(url) = &self.webhook {
            out.push(format!("webhook: {}", webhook_post(url, event, message)));
        }
        out
    }
}

/// Convenience: notify using env config; no-op when not opted in.
pub fn alert_from_env(event: &str, message: &str) {
    let cfg = AlertConfig::from_env();
    if cfg.enabled() {
        for line in cfg.notify(event, message) {
            eprintln!("agent-suite alert [{event}] {line}");
        }
    }
}

fn desktop_notify(event: &str, message: &str) -> String {
    let title = format!("agent-security-suite: {event}");
    let (prog, args): (&str, Vec<String>) = if cfg!(target_os = "macos") {
        (
            "osascript",
            vec![
                "-e".into(),
                format!("display notification {:?} with title {:?}", message, title),
            ],
        )
    } else if cfg!(windows) {
        (
            "powershell",
            vec![
                "-NoProfile".into(),
                "-Command".into(),
                format!(
                    "[void][System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms'); \
                     $n=New-Object System.Windows.Forms.NotifyIcon; $n.Icon=[System.Drawing.SystemIcons]::Warning; \
                     $n.Visible=$true; $n.ShowBalloonTip(5000,{:?},{:?},'Warning')",
                    title, message
                ),
            ],
        )
    } else {
        ("notify-send", vec![title, message.into()])
    };
    match Command::new(prog)
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(s) if s.success() => "sent".into(),
        Ok(s) => format!("{prog} exited {s}"),
        Err(e) => format!("{prog} unavailable ({e})"),
    }
}

fn webhook_post(url: &str, event: &str, message: &str) -> String {
    let payload = serde_json::json!({"event": event, "message": message}).to_string();
    match Command::new("curl")
        .args([
            "-fsS",
            "-m",
            "5",
            "-X",
            "POST",
            "-H",
            "content-type: application/json",
            "-d",
            &payload,
            url,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(s) if s.success() => "posted".into(),
        Ok(s) => format!("curl exited {s}"),
        Err(e) => format!("curl unavailable ({e})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_by_default_and_parses_opt_in() {
        assert!(!AlertConfig::parse("", None).enabled());
        assert!(!AlertConfig::parse("", Some("https://x".into())).enabled());
        let cfg = AlertConfig::parse("bell, webhook", Some("https://hooks.example".into()));
        assert!(cfg.bell && cfg.webhook.is_some() && !cfg.desktop);
        let cfg = AlertConfig::parse("ring,notify", None);
        assert!(cfg.bell && cfg.desktop);
        assert!(AlertConfig::parse("all", None).enabled());
        assert!(!AlertConfig::parse("bogus", None).enabled());
    }

    #[test]
    fn notify_noop_when_disabled() {
        assert!(AlertConfig::default().notify("test", "hi").is_empty());
    }
}
