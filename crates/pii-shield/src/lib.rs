//! Redaction engine for `pii-shield`.
//!
//! Secrets and PII in outbound LLM requests are replaced with stable
//! placeholders (`<SECRET_1>`, `<EMAIL_1>`, …) before the request leaves
//! the machine, and placeholders in the model's response are restored to
//! the original values locally. The same original value always maps to
//! the same placeholder within one request, so the model can still
//! reason about identity ("send it to <EMAIL_1>") without seeing data.
//!
//! This is pattern-based redaction, not a guarantee: it catches common
//! credential shapes, emails, phone numbers, and Luhn-valid card
//! numbers, plus caller-supplied custom regexes. It cannot catch every
//! secret format or free-form sensitive text.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use regex::{Captures, Regex};

/// Placeholder → original value, for one redacted request.
pub type PlaceholderMap = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redaction {
    pub text: String,
    pub map: PlaceholderMap,
}

impl Redaction {
    /// Distinct values redacted per category (`EMAIL: 2, SECRET: 1`),
    /// for `--stats` reporting. Counts placeholders, never values.
    pub fn counts_by_category(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for placeholder in self.map.keys() {
            let category = placeholder
                .trim_start_matches('<')
                .rsplit_once('_')
                .map(|(cat, _)| cat)
                .unwrap_or(placeholder);
            *counts.entry(category.to_owned()).or_insert(0) += 1;
        }
        counts
    }
}

struct Pattern {
    category: &'static str,
    regex: Regex,
    /// When true, only capture group 1 is replaced (e.g. the token in
    /// `Bearer <token>`), preserving the surrounding text.
    group_only: bool,
    /// Extra validator for a candidate match (e.g. Luhn for cards).
    validate: Option<fn(&str) -> bool>,
}

pub struct Redactor {
    patterns: Vec<Pattern>,
    /// (placeholder category, regex) — `CUSTOM` unless the pattern
    /// file named it, e.g. `EMPLOYEE_ID=EMP-\d{5}`.
    custom: Vec<(String, Regex)>,
}

impl Redactor {
    /// Build a redactor with the built-in patterns plus optional custom
    /// regexes (matched values become `<CUSTOM_n>`).
    pub fn new(custom_regexes: &[String]) -> Result<Self> {
        let mut custom = Vec::new();
        for pattern in custom_regexes {
            custom.push((
                "CUSTOM".to_owned(),
                Regex::new(pattern).with_context(|| format!("invalid custom regex: {pattern}"))?,
            ));
        }
        Ok(Self {
            patterns: builtin_patterns(),
            custom,
        })
    }

    /// Keep only the named built-in categories (policy `redact = [...]`).
    /// Custom patterns are always kept. Empty list = keep everything.
    pub fn only_categories(mut self, categories: &[String]) -> Self {
        if !categories.is_empty() {
            self.patterns.retain(|p| {
                categories
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(p.category))
            });
        }
        self
    }

    /// Add patterns from a patterns file: one per line, either a bare
    /// regex (→ `<CUSTOM_n>`) or `CATEGORY=regex` (→ `<CATEGORY_n>`,
    /// category upper-cased, `[A-Z0-9_]`). `#` comments and blank
    /// lines are ignored.
    pub fn with_patterns_file(mut self, path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read patterns file {}", path.display()))?;
        for (lineno, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (category, pattern) = match line.split_once('=') {
                Some((name, rest))
                    if !name.is_empty()
                        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
                {
                    (name.to_ascii_uppercase(), rest)
                }
                _ => ("CUSTOM".to_owned(), line),
            };
            let regex = Regex::new(pattern).with_context(|| {
                format!("invalid regex in {} line {}", path.display(), lineno + 1)
            })?;
            self.custom.push((category, regex));
        }
        Ok(self)
    }

    pub fn redact(&self, input: &str) -> Redaction {
        let mut state = State::default();
        let mut text = input.to_owned();

        for pattern in &self.patterns {
            text = pattern
                .regex
                .replace_all(&text, |caps: &Captures<'_>| {
                    let whole = caps.get(0).expect("match").as_str();
                    if let Some(validate) = pattern.validate {
                        if !validate(whole) {
                            return whole.to_owned();
                        }
                    }
                    if pattern.group_only {
                        let secret = caps.get(1).expect("capture group 1").as_str();
                        let placeholder = state.placeholder(pattern.category, secret);
                        whole.replacen(secret, &placeholder, 1)
                    } else {
                        state.placeholder(pattern.category, whole)
                    }
                })
                .into_owned();
        }

        for (category, regex) in &self.custom {
            text = regex
                .replace_all(&text, |caps: &Captures<'_>| {
                    let whole = caps.get(0).expect("match").as_str();
                    // Never re-redact our own placeholders.
                    if whole.starts_with('<') && whole.ends_with('>') {
                        return whole.to_owned();
                    }
                    state.placeholder(category, whole)
                })
                .into_owned();
        }

        Redaction {
            text,
            map: state.map,
        }
    }
}

#[derive(Default)]
struct State {
    map: PlaceholderMap,
    /// (category, original) → placeholder, for stability.
    seen: BTreeMap<(String, String), String>,
    counters: BTreeMap<String, usize>,
}

impl State {
    fn placeholder(&mut self, category: &str, original: &str) -> String {
        let key = (category.to_owned(), original.to_owned());
        if let Some(existing) = self.seen.get(&key) {
            return existing.clone();
        }
        let counter = self.counters.entry(category.to_owned()).or_insert(0);
        *counter += 1;
        let placeholder = format!("<{category}_{counter}>");
        self.map.insert(placeholder.clone(), original.to_owned());
        self.seen.insert(key, placeholder.clone());
        placeholder
    }
}

/// Restore placeholders in `text` using a map from [`Redactor::redact`].
/// Longest placeholders first so `<SECRET_10>` is not clobbered by
/// `<SECRET_1>` prefix replacement.
pub fn restore(text: &str, map: &PlaceholderMap) -> String {
    let mut placeholders: Vec<&String> = map.keys().collect();
    placeholders.sort_by_key(|p| std::cmp::Reverse(p.len()));
    let mut out = text.to_owned();
    for placeholder in placeholders {
        out = out.replace(placeholder.as_str(), &map[placeholder]);
    }
    out
}

fn builtin_patterns() -> Vec<Pattern> {
    let p = |category, regex: &str| Pattern {
        category,
        regex: Regex::new(regex).expect("built-in regex must compile"),
        group_only: false,
        validate: None,
    };
    vec![
        // --- Secrets first: they must win over generic patterns. ---
        // OpenAI / Anthropic style keys: sk-..., sk-proj-..., sk-ant-...
        p("SECRET", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}\b"),
        // GitHub tokens.
        p("SECRET", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        p("SECRET", r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        // AWS access key ids.
        p("SECRET", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        // Slack tokens.
        p("SECRET", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        // PEM private-key blocks (whole block, any key type).
        p(
            "SECRET",
            r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        ),
        // JWTs: three base64url segments, header/payload start eyJ.
        p(
            "SECRET",
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        ),
        // Google API keys.
        p("SECRET", r"\bAIza[0-9A-Za-z_-]{35}\b"),
        // IBANs, gated by ISO 13616 mod-97. Compact or space-grouped.
        Pattern {
            category: "IBAN",
            regex: Regex::new(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
                .expect("built-in regex must compile"),
            group_only: false,
            validate: Some(is_valid_iban),
        },
        // Generic Bearer tokens (keep the word Bearer, hide the token).
        Pattern {
            category: "SECRET",
            regex: Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{10,})")
                .expect("built-in regex must compile"),
            group_only: true,
            validate: None,
        },
        // --- PII ---
        p(
            "EMAIL",
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        ),
        // Credit-card-ish digit runs, gated by the Luhn check so order
        // numbers and ids are left alone.
        Pattern {
            category: "CARD",
            regex: Regex::new(r"\b(?:\d[ -]?){12,18}\d\b").expect("built-in regex must compile"),
            group_only: false,
            validate: Some(is_luhn_valid_card),
        },
        // Phone-ish: international or separated national formats.
        p(
            "PHONE",
            r"(?:\+\d{1,3}[\s-]?)?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}\b",
        ),
        p("PHONE", r"\+\d{1,3}[\s-]\d{4,5}[\s-]\d{5,6}\b"),
    ]
}

/// True if `candidate` is 13–19 digits and passes the Luhn checksum.
pub fn is_luhn_valid_card(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| {
            if i % 2 == 1 {
                let doubled = d * 2;
                if doubled > 9 {
                    doubled - 9
                } else {
                    doubled
                }
            } else {
                *d
            }
        })
        .sum();
    sum % 10 == 0
}

/// True if `candidate` is a structurally valid IBAN: 15–34 chars,
/// country + check digits, ISO 13616 mod-97 == 1.
pub fn is_valid_iban(candidate: &str) -> bool {
    let compact: String = candidate.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&compact.len())
        || !compact[..2].chars().all(|c| c.is_ascii_uppercase())
        || !compact[2..4].chars().all(|c| c.is_ascii_digit())
        || !compact.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return false;
    }
    // Rearrange: move first 4 chars to the end, letters -> 10..35.
    let rearranged = format!("{}{}", &compact[4..], &compact[..4]);
    let mut remainder: u32 = 0;
    for c in rearranged.chars() {
        let value = match c {
            '0'..='9' => c as u32 - '0' as u32,
            'A'..='Z' => c as u32 - 'A' as u32 + 10,
            _ => return false,
        };
        remainder = if value >= 10 {
            (remainder * 100 + value) % 97
        } else {
            (remainder * 10 + value) % 97
        };
    }
    remainder == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor() -> Redactor {
        Redactor::new(&[]).unwrap()
    }

    #[test]
    fn redacts_common_secret_shapes() {
        let input = "key sk-proj-abcdefghijklmnopqrstuvwxyz0123456789 and \
                     ghp_abcdefghijklmnopqrstuvwxyz0123456789 and \
                     AKIAIOSFODNN7EXAMPLE and Authorization: Bearer abcdef1234567890token";
        let out = redactor().redact(input);
        assert!(!out.text.contains("sk-proj-"));
        assert!(!out.text.contains("ghp_"));
        assert!(!out.text.contains("AKIA"));
        assert!(!out.text.contains("abcdef1234567890token"));
        assert!(out.text.contains("Bearer <SECRET_"));
        assert_eq!(out.map.len(), 4);
    }

    #[test]
    fn placeholders_are_stable_within_a_request() {
        let out = redactor().redact("mail a@example.com, cc a@example.com, b@example.com");
        assert_eq!(out.text, "mail <EMAIL_1>, cc <EMAIL_1>, <EMAIL_2>");
    }

    #[test]
    fn restore_round_trips() {
        let input = "email a@example.com about card 4242 4242 4242 4242";
        let redacted = redactor().redact(input);
        assert!(redacted.text.contains("<EMAIL_1>"));
        assert!(redacted.text.contains("<CARD_1>"));
        assert_eq!(restore(&redacted.text, &redacted.map), input);
    }

    #[test]
    fn luhn_gate_rejects_non_cards() {
        assert!(is_luhn_valid_card("4242 4242 4242 4242"));
        assert!(!is_luhn_valid_card("4242 4242 4242 4241"));
        assert!(!is_luhn_valid_card("1234 5678"));
        let out = redactor().redact("order 1234 5678 9012 3456 shipped");
        assert!(out.text.contains("1234 5678 9012 3456"));
    }

    #[test]
    fn redacts_phone_numbers() {
        let out = redactor().redact("call +1 415-555-0132 or (212) 555-0147");
        assert!(!out.text.contains("415-555-0132"));
        assert!(!out.text.contains("555-0147"));
        assert!(out.text.contains("<PHONE_1>"));
    }

    #[test]
    fn custom_regexes_become_custom_placeholders() {
        let redactor = Redactor::new(&[r"EMP-\d{5}".to_owned()]).unwrap();
        let out = redactor.redact("employee EMP-12345 approved it");
        assert_eq!(out.text, "employee <CUSTOM_1> approved it");
        assert!(Redactor::new(&["[".to_owned()]).is_err());
    }

    #[test]
    fn redacts_jwt_pem_google_and_iban() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7\n-----END RSA PRIVATE KEY-----";
        let google = format!("AIza{}", "A".repeat(35));
        // Canonical valid example IBAN (mod-97 == 1).
        let iban = "DE89 3704 0044 0532 0130 00";
        let out = redactor().redact(&format!("jwt {jwt}\n{pem}\ng {google}\niban {iban}"));
        assert!(!out.text.contains("eyJhbGci"), "{}", out.text);
        assert!(!out.text.contains("PRIVATE KEY"), "{}", out.text);
        assert!(!out.text.contains("AIza"), "{}", out.text);
        assert!(out.text.contains("<IBAN_1>"), "{}", out.text);
        assert_eq!(out.counts_by_category()["SECRET"], 3);
        assert_eq!(out.counts_by_category()["IBAN"], 1);
        // Invalid IBAN (bad check digits) is left alone.
        assert!(!is_valid_iban("DE00 3704 0044 0532 0130 00"));
        assert!(is_valid_iban(iban));
        let clean = redactor().redact("ref DE00 3704 0044 0532 0130 00 end");
        assert!(clean.text.contains("DE00"), "{}", clean.text);
    }

    #[test]
    fn patterns_file_names_categories() {
        let dir = std::env::temp_dir().join(format!("pii-patterns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("patterns.txt");
        std::fs::write(
            &path,
            "# internal ids\nEMPLOYEE_ID=EMP-\\d{5}\nTICKET-\\d+\n",
        )
        .unwrap();
        let redactor = Redactor::new(&[])
            .unwrap()
            .with_patterns_file(&path)
            .unwrap();
        let out = redactor.redact("EMP-12345 opened TICKET-42");
        assert_eq!(out.text, "<EMPLOYEE_ID_1> opened <CUSTOM_1>");
        assert_eq!(out.counts_by_category()["EMPLOYEE_ID"], 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_text_is_unchanged() {
        let out = redactor().redact("the quick brown fox jumps over 42 lazy dogs");
        assert_eq!(out.text, "the quick brown fox jumps over 42 lazy dogs");
        assert!(out.map.is_empty());
    }
}
