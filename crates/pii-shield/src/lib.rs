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
        let mut session = self.session();
        let text = session.redact(input);
        Redaction {
            text,
            map: session.state.map,
        }
    }

    /// Start a multi-field redaction session: placeholders stay
    /// stable across every field redacted through it (used for
    /// structured provider request bodies).
    pub fn session(&self) -> RedactSession<'_> {
        RedactSession {
            redactor: self,
            state: State::default(),
        }
    }

    fn redact_with(&self, input: &str, state: &mut State) -> String {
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

        text
    }
}

/// See [`Redactor::session`].
pub struct RedactSession<'a> {
    redactor: &'a Redactor,
    state: State,
}

impl RedactSession<'_> {
    pub fn redact(&mut self, input: &str) -> String {
        self.redactor.redact_with(input, &mut self.state)
    }

    pub fn into_map(self) -> PlaceholderMap {
        self.state.map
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

/// Longest suffix of `text` that is a *proper* prefix of some
/// placeholder in `map` (e.g. `<EMA` for `<EMAIL_1>`), if any. Such a
/// suffix must be held back during streaming: the rest of the
/// placeholder may arrive in the next chunk.
fn partial_placeholder_suffix<'a>(text: &'a str, map: &PlaceholderMap) -> &'a str {
    let mut best = "";
    for placeholder in map.keys() {
        // Proper prefixes only: a complete placeholder can be emitted.
        for end in 1..placeholder.len() {
            let prefix = &placeholder[..end];
            if prefix.len() > best.len() && text.ends_with(prefix) {
                best = &text[text.len() - prefix.len()..];
            }
        }
    }
    best
}

/// Incremental placeholder restorer for streamed text.
///
/// Feed chunks as they arrive with [`StreamRestorer::push`]; each call
/// returns the longest prefix that is safe to emit (placeholders
/// restored), holding back only a tail that could be the start of a
/// placeholder split across chunks. [`StreamRestorer::finish`]
/// flushes whatever remains at end of stream. Nothing else is
/// buffered, so output latency tracks the upstream.
#[derive(Debug)]
pub struct StreamRestorer {
    map: PlaceholderMap,
    held: String,
}

impl StreamRestorer {
    pub fn new(map: PlaceholderMap) -> Self {
        Self {
            map,
            held: String::new(),
        }
    }

    pub fn push(&mut self, chunk: &str) -> String {
        self.held.push_str(chunk);
        let hold = partial_placeholder_suffix(&self.held, &self.map).len();
        let emit_len = self.held.len() - hold;
        let emit: String = self.held.drain(..emit_len).collect();
        restore(&emit, &self.map)
    }

    pub fn finish(&mut self) -> String {
        let rest = std::mem::take(&mut self.held);
        restore(&rest, &self.map)
    }
}

/// Which JSON path a streamed text fragment was found at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FragmentKind {
    /// OpenAI-style `choices[0].delta.content`.
    OpenAiDelta,
    /// Anthropic-style `delta.text`.
    AnthropicDelta,
    /// Gemini-style `candidates[0].content.parts[i].text`.
    GeminiPart(usize),
    /// Ollama `/api/chat` NDJSON `message.content`.
    OllamaChat,
    /// Ollama `/api/generate` NDJSON `response`.
    OllamaGenerate,
}

fn get_fragment(value: &serde_json::Value) -> Option<(FragmentKind, String)> {
    if let Some(content) = value
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("delta"))
        .and_then(|d| d.get("content"))
        .and_then(|c| c.as_str())
    {
        return Some((FragmentKind::OpenAiDelta, content.to_owned()));
    }
    if let Some(text) = value
        .get("delta")
        .and_then(|d| d.get("text"))
        .and_then(|t| t.as_str())
    {
        return Some((FragmentKind::AnthropicDelta, text.to_owned()));
    }
    if let Some(parts) = value
        .get("candidates")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(|p| p.as_array())
    {
        for (i, part) in parts.iter().enumerate() {
            if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
                return Some((FragmentKind::GeminiPart(i), text.to_owned()));
            }
        }
    }
    if let Some(content) = value
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
    {
        return Some((FragmentKind::OllamaChat, content.to_owned()));
    }
    if let Some(response) = value.get("response").and_then(|r| r.as_str()) {
        return Some((FragmentKind::OllamaGenerate, response.to_owned()));
    }
    None
}

fn set_fragment(value: &mut serde_json::Value, kind: FragmentKind, text: &str) {
    let slot = match kind {
        FragmentKind::OpenAiDelta => value
            .get_mut("choices")
            .and_then(|c| c.get_mut(0))
            .and_then(|c| c.get_mut("delta"))
            .and_then(|d| d.get_mut("content")),
        FragmentKind::AnthropicDelta => value.get_mut("delta").and_then(|d| d.get_mut("text")),
        FragmentKind::GeminiPart(i) => value
            .get_mut("candidates")
            .and_then(|c| c.get_mut(0))
            .and_then(|c| c.get_mut("content"))
            .and_then(|c| c.get_mut("parts"))
            .and_then(|p| p.get_mut(i))
            .and_then(|part| part.get_mut("text")),
        FragmentKind::OllamaChat => value.get_mut("message").and_then(|m| m.get_mut("content")),
        FragmentKind::OllamaGenerate => value.get_mut("response"),
    };
    if let Some(slot) = slot {
        *slot = serde_json::Value::String(text.to_owned());
    }
}

/// Incremental restorer for `text/event-stream` (SSE) responses, as
/// emitted by OpenAI/Anthropic streaming APIs.
///
/// Events are forwarded as soon as they are complete — the whole body
/// is never buffered. Two split cases are handled:
///
/// * a placeholder (or an SSE line/event) split across network
///   chunks: incomplete events are held until their terminating
///   blank line arrives;
/// * a placeholder split across *events* (model token boundaries,
///   e.g. one delta ends `<EMA` and the next starts `IL_1>`): the
///   trailing partial fragment is held and merged into the next
///   delta event, then restored, so clients only ever see whole
///   placeholders replaced by original values.
///
/// Events whose JSON has no recognised text fragment, and non-JSON
/// `data:` payloads, are restored as raw text. `[DONE]` and other
/// control events pass through (after flushing any held fragment).
#[derive(Debug)]
pub struct SseRestorer {
    map: PlaceholderMap,
    /// Bytes of an SSE event not yet terminated by a blank line.
    pending: String,
    /// A delta event held because its fragment ends mid-placeholder:
    /// (event name, latest JSON, accumulated fragment, kind).
    held: Option<(Option<String>, serde_json::Value, String, FragmentKind)>,
}

impl SseRestorer {
    pub fn new(map: PlaceholderMap) -> Self {
        Self {
            map,
            pending: String::new(),
            held: None,
        }
    }

    /// Feed one network chunk; returns SSE text safe to send now.
    pub fn push(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        let mut out = String::new();
        while let Some(event) = self.next_event() {
            out.push_str(&self.handle_event(&event));
        }
        out
    }

    /// Flush at end of stream: any held fragment and any
    /// unterminated trailing event.
    pub fn finish(&mut self) -> String {
        let mut out = self.flush_held();
        if !self.pending.trim().is_empty() {
            let event = std::mem::take(&mut self.pending);
            out.push_str(&self.handle_event(&event));
            out.push_str(&self.flush_held());
        }
        out
    }

    /// Pop one complete SSE event (blank-line terminated), without
    /// the terminator. Handles `\n\n` and `\r\n\r\n`.
    fn next_event(&mut self) -> Option<String> {
        let lf = self.pending.find("\n\n").map(|i| (i, i + 2));
        let crlf = self.pending.find("\r\n\r\n").map(|i| (i, i + 4));
        let (end, skip) = match (lf, crlf) {
            (Some(a), Some(b)) => {
                if a.0 <= b.0 {
                    a
                } else {
                    b
                }
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return None,
        };
        let event: String = self.pending.drain(..skip).collect();
        Some(event[..end].to_owned())
    }

    fn render(event_name: &Option<String>, data: &str) -> String {
        match event_name {
            Some(name) => format!("event: {name}\ndata: {data}\n\n"),
            None => format!("data: {data}\n\n"),
        }
    }

    fn flush_held(&mut self) -> String {
        match self.held.take() {
            Some((name, mut json, fragment, kind)) => {
                let restored = restore(&fragment, &self.map);
                set_fragment(&mut json, kind, &restored);
                Self::render(&name, &json.to_string())
            }
            None => String::new(),
        }
    }

    fn handle_event(&mut self, event: &str) -> String {
        let mut event_name = None;
        let mut data_lines: Vec<&str> = Vec::new();
        let mut other_lines: Vec<&str> = Vec::new();
        for line in event.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
            } else if let Some(rest) = line.strip_prefix("event:") {
                event_name = Some(rest.trim().to_owned());
            } else if !line.trim().is_empty() {
                other_lines.push(line);
            }
        }
        if data_lines.is_empty() {
            // Comment / keep-alive / id-only event: pass through.
            let mut out = self.flush_held();
            out.push_str(event);
            out.push_str("\n\n");
            return out;
        }
        let data = data_lines.join("\n");
        if data.trim() == "[DONE]" {
            let mut out = self.flush_held();
            out.push_str(&Self::render(&event_name, "[DONE]"));
            return out;
        }
        let Ok(mut json) = serde_json::from_str::<serde_json::Value>(&data) else {
            let mut out = self.flush_held();
            out.push_str(&Self::render(&event_name, &restore(&data, &self.map)));
            return out;
        };
        let Some((kind, fragment)) = get_fragment(&json) else {
            // JSON without a text delta (usage, message_start, …):
            // restore any placeholders in the raw payload.
            let mut out = self.flush_held();
            out.push_str(&Self::render(&event_name, &restore(&data, &self.map)));
            return out;
        };
        // Merge with a fragment held from previous delta(s).
        let combined = match self.held.take() {
            Some((_, _, held_fragment, _)) => format!("{held_fragment}{fragment}"),
            None => fragment,
        };
        if !partial_placeholder_suffix(&combined, &self.map).is_empty() {
            // Ends mid-placeholder: hold until the next delta
            // completes it (or finish() flushes).
            self.held = Some((event_name, json, combined, kind));
            return String::new();
        }
        let restored = restore(&combined, &self.map);
        set_fragment(&mut json, kind, &restored);
        let mut out = String::new();
        for line in other_lines {
            out.push_str(line);
            out.push('\n');
        }
        out.push_str(&Self::render(&event_name, &json.to_string()));
        out
    }
}

/// LLM API shape detected from request path / body, used to redact
/// only the text fields (never e.g. Gemini `inlineData` base64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    OpenAi,
    Anthropic,
    Gemini,
    Ollama,
    Unknown,
}

pub fn detect_provider(path: &str, body: &serde_json::Value) -> Provider {
    let path = path.split('?').next().unwrap_or(path);
    if path.contains(":generateContent")
        || path.contains(":streamGenerateContent")
        || body.get("contents").is_some()
    {
        return Provider::Gemini;
    }
    if path.starts_with("/api/chat")
        || path.starts_with("/api/generate")
        || (body.get("prompt").is_some() && body.get("model").is_some())
    {
        return Provider::Ollama;
    }
    if path.contains("/messages") || body.get("system").is_some() && body.get("messages").is_some()
    {
        return Provider::Anthropic;
    }
    if body.get("messages").is_some() {
        return Provider::OpenAi;
    }
    Provider::Unknown
}

fn redact_str(session: &mut RedactSession<'_>, value: &mut serde_json::Value) {
    if let Some(s) = value.as_str() {
        let redacted = session.redact(s);
        *value = serde_json::Value::String(redacted);
    }
}

fn redact_parts(session: &mut RedactSession<'_>, parts: &mut serde_json::Value) {
    if let Some(parts) = parts.as_array_mut() {
        for part in parts {
            if let Some(text) = part.get_mut("text") {
                redact_str(session, text);
            }
        }
    }
}

/// Redact a request body. Known provider shapes (OpenAI, Anthropic,
/// Gemini `contents[].parts[].text`, Ollama `messages[].content` /
/// `prompt`) are redacted field-by-field with stable placeholders;
/// anything else falls back to whole-body text redaction.
pub fn redact_request_body(
    redactor: &Redactor,
    path: &str,
    body: &str,
) -> (String, PlaceholderMap, Provider) {
    let Ok(mut json) = serde_json::from_str::<serde_json::Value>(body) else {
        let r = redactor.redact(body);
        return (r.text, r.map, Provider::Unknown);
    };
    let provider = detect_provider(path, &json);
    if provider == Provider::Unknown {
        let r = redactor.redact(body);
        return (r.text, r.map, provider);
    }
    let mut session = redactor.session();
    match provider {
        Provider::Gemini => {
            if let Some(contents) = json.get_mut("contents").and_then(|c| c.as_array_mut()) {
                for content in contents {
                    if let Some(parts) = content.get_mut("parts") {
                        redact_parts(&mut session, parts);
                    }
                }
            }
            if let Some(parts) = json
                .get_mut("systemInstruction")
                .and_then(|s| s.get_mut("parts"))
            {
                redact_parts(&mut session, parts);
            }
        }
        Provider::Ollama => {
            if let Some(messages) = json.get_mut("messages").and_then(|m| m.as_array_mut()) {
                for message in messages {
                    if let Some(content) = message.get_mut("content") {
                        redact_str(&mut session, content);
                    }
                }
            }
            for field in ["prompt", "system"] {
                if let Some(v) = json.get_mut(field) {
                    redact_str(&mut session, v);
                }
            }
        }
        Provider::OpenAi | Provider::Anthropic => {
            if let Some(system) = json.get_mut("system") {
                redact_str(&mut session, system);
            }
            if let Some(messages) = json.get_mut("messages").and_then(|m| m.as_array_mut()) {
                for message in messages {
                    match message.get_mut("content") {
                        Some(content) if content.is_string() => redact_str(&mut session, content),
                        Some(content) => redact_parts(&mut session, content),
                        None => {}
                    }
                }
            }
        }
        Provider::Unknown => unreachable!(),
    }
    (json.to_string(), session.into_map(), provider)
}

/// Incremental restorer for Ollama NDJSON streaming
/// (`application/x-ndjson`): one JSON object per line,
/// `message.content` (`/api/chat`) or `response` (`/api/generate`).
/// Same split-placeholder handling as [`SseRestorer`]: a fragment
/// ending mid-placeholder is held and merged into the next line.
#[derive(Debug)]
pub struct NdjsonRestorer {
    map: PlaceholderMap,
    pending: String,
    held: Option<(serde_json::Value, String, FragmentKind)>,
}

impl NdjsonRestorer {
    pub fn new(map: PlaceholderMap) -> Self {
        Self {
            map,
            pending: String::new(),
            held: None,
        }
    }

    pub fn push(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        let mut out = String::new();
        while let Some(pos) = self.pending.find('\n') {
            let line: String = self.pending.drain(..=pos).collect();
            out.push_str(&self.handle_line(line.trim_end_matches(['\n', '\r'])));
        }
        out
    }

    pub fn finish(&mut self) -> String {
        let mut out = String::new();
        if !self.pending.trim().is_empty() {
            let line = std::mem::take(&mut self.pending);
            out.push_str(&self.handle_line(line.trim()));
        }
        out.push_str(&self.flush_held());
        out
    }

    fn flush_held(&mut self) -> String {
        match self.held.take() {
            Some((mut json, fragment, kind)) => {
                let restored = restore(&fragment, &self.map);
                set_fragment(&mut json, kind, &restored);
                format!("{json}\n")
            }
            None => String::new(),
        }
    }

    fn handle_line(&mut self, line: &str) -> String {
        if line.trim().is_empty() {
            return String::new();
        }
        let Ok(mut json) = serde_json::from_str::<serde_json::Value>(line) else {
            let mut out = self.flush_held();
            out.push_str(&restore(line, &self.map));
            out.push('\n');
            return out;
        };
        let Some((kind, fragment)) = get_fragment(&json) else {
            let mut out = self.flush_held();
            out.push_str(&restore(line, &self.map));
            out.push('\n');
            return out;
        };
        let combined = match self.held.take() {
            Some((_, held_fragment, _)) => format!("{held_fragment}{fragment}"),
            None => fragment,
        };
        if !partial_placeholder_suffix(&combined, &self.map).is_empty() {
            self.held = Some((json, combined, kind));
            return String::new();
        }
        let restored = restore(&combined, &self.map);
        set_fragment(&mut json, kind, &restored);
        format!("{json}\n")
    }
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
    fn sample_map() -> PlaceholderMap {
        BTreeMap::from([
            ("<EMAIL_1>".to_owned(), "jane@example.com".to_owned()),
            ("<SECRET_1>".to_owned(), "sk-live-123".to_owned()),
            ("<SECRET_10>".to_owned(), "sk-live-999".to_owned()),
        ])
    }

    #[test]
    fn stream_restorer_every_split_position() {
        let full = "mail <EMAIL_1> key <SECRET_10> and <SECRET_1> done <not-a-placeholder>";
        let expected = restore(full, &sample_map());
        for split in 0..=full.len() {
            if !full.is_char_boundary(split) {
                continue;
            }
            let mut r = StreamRestorer::new(sample_map());
            let mut out = r.push(&full[..split]);
            out.push_str(&r.push(&full[split..]));
            out.push_str(&r.finish());
            assert_eq!(out, expected, "split at {split}");
        }
        // Byte-at-a-time too.
        let mut r = StreamRestorer::new(sample_map());
        let mut out = String::new();
        for ch in full.chars() {
            out.push_str(&r.push(&ch.to_string()));
        }
        out.push_str(&r.finish());
        assert_eq!(out, expected);
    }

    #[test]
    fn stream_restorer_emits_before_placeholder_completes() {
        let mut r = StreamRestorer::new(sample_map());
        // Safe prefix is emitted immediately; only `<EMA` is held.
        assert_eq!(r.push("hello <EMA"), "hello ");
        assert_eq!(r.push("IL_1>!"), "jane@example.com!");
        assert_eq!(r.finish(), "");
        // A `<` that cannot start a placeholder is not held forever.
        let mut r = StreamRestorer::new(sample_map());
        assert_eq!(r.push("a < b"), "a < b");
    }

    fn sse_delta(content: &str) -> String {
        format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":{}}}}}]}}",
            serde_json::to_string(content).unwrap()
        )
    }

    #[test]
    fn sse_restorer_split_across_events_and_chunks() {
        let stream = format!(
            "{}\n\n{}\n\n{}\n\ndata: [DONE]\n\n",
            sse_delta("mail <EMA"),
            sse_delta("IL_1> key <SECRET_1>"),
            sse_delta(" bye")
        );
        // Every chunk split position must give the same restored SSE.
        let mut reference = None;
        for split in 0..=stream.len() {
            let mut r = SseRestorer::new(sample_map());
            let mut out = r.push(&stream[..split]);
            out.push_str(&r.push(&stream[split..]));
            out.push_str(&r.finish());
            assert!(out.contains("jane@example.com"), "split {split}: {out}");
            assert!(out.contains("sk-live-123"), "split {split}: {out}");
            assert!(!out.contains("<EMAIL_1>"), "split {split}: {out}");
            assert!(out.contains("[DONE]"), "split {split}: {out}");
            match &reference {
                None => reference = Some(out),
                Some(expected) => assert_eq!(&out, expected, "split {split}"),
            }
        }
    }

    #[test]
    fn sse_restorer_anthropic_and_passthrough() {
        let stream = "event: message_start\ndata: {\"type\":\"message_start\"}\n\n\
                      event: content_block_delta\ndata: {\"delta\":{\"type\":\"text_delta\",\"text\":\"hi <SEC\"}}\n\n\
                      event: content_block_delta\ndata: {\"delta\":{\"type\":\"text_delta\",\"text\":\"RET_1>\"}}\n\n\
                      : keep-alive\n\n\
                      event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        let mut r = SseRestorer::new(sample_map());
        let out = r.push(stream) + &r.finish();
        assert!(out.contains("message_start"), "{out}");
        assert!(out.contains("hi sk-live-123"), "{out}");
        assert!(out.contains("keep-alive"), "{out}");
        assert!(out.contains("message_stop"), "{out}");
        assert!(!out.contains("<SECRET_1>"), "{out}");
    }

    #[test]
    fn sse_restorer_holds_only_partial_event() {
        let mut r = SseRestorer::new(sample_map());
        // Complete event is emitted immediately, before more arrives.
        let out = r.push(&format!("{}\n\n", sse_delta("hello ")));
        assert!(out.contains("hello "), "{out}");
        // Partial event (no blank line yet) emits nothing.
        assert_eq!(
            r.push("data: {\"choices\":[{\"delta\":{\"content\":\"<EMA"),
            ""
        );
        let out = r.push("\"}}]}\n\n");
        assert_eq!(out, ""); // fragment ends mid-placeholder: held
        let out = r.push(&format!("{}\n\n", sse_delta("IL_1>")));
        assert!(out.contains("jane@example.com"), "{out}");
    }
    #[test]
    fn gemini_request_redaction_and_sse_restore() {
        let body = r#"{"contents":[{"role":"user","parts":[{"text":"mail jane@example.com"},{"inlineData":{"mimeType":"image/png","data":"aGVsbG8="}}]}],"systemInstruction":{"parts":[{"text":"cc jane@example.com"}]}}"#;
        let (out, map, provider) = redact_request_body(
            &redactor(),
            "/v1beta/models/gemini-2.0-flash:streamGenerateContent?alt=sse",
            body,
        );
        assert_eq!(provider, Provider::Gemini);
        assert!(!out.contains("jane@example.com"), "{out}");
        assert!(out.contains("<EMAIL_1>"), "{out}");
        assert!(out.contains("aGVsbG8="), "inlineData untouched: {out}");
        assert_eq!(map.len(), 1, "stable placeholder across fields");
        // SSE restore, placeholder split across events.
        let ev = |text: &str| {
            format!(
                "data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"text\":{}}}]}}}}]}}\n\n",
                serde_json::to_string(text).unwrap()
            )
        };
        let stream = format!("{}{}", ev("mail <EMA"), ev("IL_1> done"));
        let mut r = SseRestorer::new(map);
        let out = r.push(&stream) + &r.finish();
        assert!(out.contains("jane@example.com"), "{out}");
        assert!(!out.contains("<EMAIL_1>"), "{out}");
    }

    #[test]
    fn ollama_request_redaction_and_ndjson_restore() {
        let (out, map, provider) = redact_request_body(
            &redactor(),
            "/api/chat",
            r#"{"model":"llama3","messages":[{"role":"user","content":"mail jane@example.com"}]}"#,
        );
        assert_eq!(provider, Provider::Ollama);
        assert!(out.contains("<EMAIL_1>") && !out.contains("jane@"), "{out}");
        let (out2, _, _) = redact_request_body(
            &redactor(),
            "/api/generate",
            r#"{"model":"llama3","prompt":"mail jane@example.com","system":"be brief"}"#,
        );
        assert!(out2.contains("<EMAIL_1>"), "{out2}");
        // NDJSON chat stream, split placeholder, every chunk split.
        let stream = "{\"message\":{\"role\":\"assistant\",\"content\":\"mail <EMA\"},\"done\":false}\n{\"message\":{\"role\":\"assistant\",\"content\":\"IL_1>\"},\"done\":true}\n";
        for split in 0..=stream.len() {
            let mut r = NdjsonRestorer::new(map.clone());
            let out = r.push(&stream[..split]) + &r.push(&stream[split..]) + &r.finish();
            assert!(out.contains("jane@example.com"), "split {split}: {out}");
            assert!(!out.contains("<EMAIL_1>"), "split {split}: {out}");
        }
        // NDJSON generate shape.
        let mut r = NdjsonRestorer::new(map);
        let out = r.push("{\"response\":\"hi <EMAIL_1>\",\"done\":false}\n") + &r.finish();
        assert!(out.contains("hi jane@example.com"), "{out}");
    }

    #[test]
    fn provider_detection_shapes() {
        let j = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
        assert_eq!(
            detect_provider("/v1/chat/completions", &j(r#"{"messages":[]}"#)),
            Provider::OpenAi
        );
        assert_eq!(
            detect_provider("/v1/messages", &j(r#"{"messages":[]}"#)),
            Provider::Anthropic
        );
        assert_eq!(
            detect_provider("/x", &j(r#"{"contents":[]}"#)),
            Provider::Gemini
        );
        assert_eq!(
            detect_provider("/api/generate", &j(r#"{}"#)),
            Provider::Ollama
        );
        assert_eq!(detect_provider("/x", &j(r#"{"foo":1}"#)), Provider::Unknown);
    }
}
