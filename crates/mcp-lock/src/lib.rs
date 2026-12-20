//! Core logic for `mcp-lock`: canonical hashing of MCP tool schemas,
//! lockfile (de)serialization, and diffing.
//!
//! The threat model is the tool-description "rug pull": an MCP server
//! that looks safe when first approved, then silently mutates a tool's
//! description or input schema to smuggle prompt-injection text into the
//! model. Hashing the canonical form of `name + description +
//! inputSchema` per tool makes any such change detectable.

use std::collections::BTreeMap;
use std::fmt;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// Current lockfile format version.
pub const LOCKFILE_VERSION: u32 = 1;

/// A parsed `mcp.lock` file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lockfile {
    pub version: u32,
    /// The server command the lock was generated from (may be empty when
    /// generated from a saved `--tools-file` payload).
    pub server_command: Vec<String>,
    /// Tool name → SHA-256 hex of its canonical schema JSON.
    pub tools: BTreeMap<String, String>,
    /// SHA-256 hex over the canonical `tools` map.
    pub overall_hash: String,
}

impl Lockfile {
    pub fn from_tools(server_command: Vec<String>, tools: &[Value]) -> Result<Self> {
        let mut map = BTreeMap::new();
        for tool in tools {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .context("tool entry is missing a string `name`")?;
            if map.insert(name.to_owned(), hash_tool(tool)).is_some() {
                bail!("duplicate tool name in tools/list: {name}");
            }
        }
        let overall_hash = overall_hash(&map);
        Ok(Self {
            version: LOCKFILE_VERSION,
            server_command,
            tools: map,
            overall_hash,
        })
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)? + "\n")
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let lock: Lockfile = serde_json::from_str(text).context("invalid mcp.lock file")?;
        if lock.version != LOCKFILE_VERSION {
            bail!(
                "unsupported mcp.lock version {} (expected {LOCKFILE_VERSION})",
                lock.version
            );
        }
        if lock.overall_hash != overall_hash(&lock.tools) {
            bail!("mcp.lock overall_hash does not match its tool hashes — file is corrupt or was tampered with");
        }
        Ok(lock)
    }

    /// Compare this lockfile against a freshly fetched tool list.
    pub fn diff(&self, tools: &[Value]) -> Result<Diff> {
        let current = Lockfile::from_tools(Vec::new(), tools)?;
        let mut diff = Diff::default();
        for (name, hash) in &current.tools {
            match self.tools.get(name) {
                None => diff.added.push(name.clone()),
                Some(locked) if locked != hash => diff.changed.push(name.clone()),
                Some(_) => {}
            }
        }
        for name in self.tools.keys() {
            if !current.tools.contains_key(name) {
                diff.removed.push(name.clone());
            }
        }
        Ok(diff)
    }
}

/// Difference between a lockfile and a live tool list.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }

    /// Drop change classes the caller explicitly tolerates (e.g. a
    /// server that legitimately adds tools). `changed` can never be
    /// tolerated this way — a mutated description/schema is exactly
    /// the rug-pull this tool exists to block.
    pub fn tolerating(mut self, allow_added: bool, allow_removed: bool) -> Self {
        if allow_added {
            self.added.clear();
        }
        if allow_removed {
            self.removed.clear();
        }
        self
    }
}

/// One tool whose locked surface changed, with field-level detail.
#[derive(Debug, PartialEq, Eq)]
pub struct ToolChange {
    pub name: String,
    pub details: Vec<String>,
}

/// Field-level diff between two tool lists: added/removed tools plus,
/// for changed tools, exactly what moved — description text, schema
/// properties added/removed, property type changes, and required-set
/// changes. This is what a human reviews before re-locking.
pub fn detailed_diff(
    old: &[Value],
    new: &[Value],
) -> Result<(Vec<String>, Vec<String>, Vec<ToolChange>)> {
    fn by_name(tools: &[Value]) -> Result<BTreeMap<String, Value>> {
        let mut map = BTreeMap::new();
        for tool in tools {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .context("tool entry is missing a string `name`")?;
            if map.insert(name.to_owned(), tool.clone()).is_some() {
                bail!("duplicate tool name in tools/list: {name}");
            }
        }
        Ok(map)
    }
    let old = by_name(old)?;
    let new = by_name(new)?;
    let added: Vec<String> = new
        .keys()
        .filter(|n| !old.contains_key(*n))
        .cloned()
        .collect();
    let removed: Vec<String> = old
        .keys()
        .filter(|n| !new.contains_key(*n))
        .cloned()
        .collect();
    let mut changed = Vec::new();
    for (name, new_tool) in &new {
        let Some(old_tool) = old.get(name) else {
            continue;
        };
        if hash_tool(old_tool) == hash_tool(new_tool) {
            continue;
        }
        let mut details = Vec::new();
        let old_desc = old_tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let new_desc = new_tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        if old_desc != new_desc {
            details.push(format!("description: {old_desc:?} -> {new_desc:?}"));
        }
        let props = |tool: &Value| -> BTreeMap<String, Value> {
            tool.get("inputSchema")
                .and_then(|s| s.get("properties"))
                .and_then(Value::as_object)
                .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default()
        };
        let (old_props, new_props) = (props(old_tool), props(new_tool));
        for prop in new_props.keys().filter(|k| !old_props.contains_key(*k)) {
            details.push(format!("inputSchema: property `{prop}` added"));
        }
        for prop in old_props.keys().filter(|k| !new_props.contains_key(*k)) {
            details.push(format!("inputSchema: property `{prop}` removed"));
        }
        for (prop, new_schema) in &new_props {
            if let Some(old_schema) = old_props.get(prop) {
                let old_type = old_schema
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("<none>");
                let new_type = new_schema
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("<none>");
                if old_type != new_type {
                    details.push(format!(
                        "inputSchema: property `{prop}` type {old_type} -> {new_type}"
                    ));
                } else if canonical_json(old_schema) != canonical_json(new_schema) {
                    details.push(format!("inputSchema: property `{prop}` schema changed"));
                }
            }
        }
        let required = |tool: &Value| -> Vec<String> {
            tool.get("inputSchema")
                .and_then(|s| s.get("required"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let (old_req, new_req) = (required(old_tool), required(new_tool));
        if old_req != new_req {
            details.push(format!("inputSchema: required {old_req:?} -> {new_req:?}"));
        }
        if details.is_empty() {
            details.push("inputSchema changed (see canonical JSON)".into());
        }
        changed.push(ToolChange {
            name: name.clone(),
            details,
        });
    }
    Ok((added, removed, changed))
}

impl fmt::Display for Diff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for name in &self.changed {
            writeln!(f, "  CHANGED  {name} (description or inputSchema mutated)")?;
        }
        for name in &self.added {
            writeln!(f, "  ADDED    {name} (not in lockfile)")?;
        }
        for name in &self.removed {
            writeln!(f, "  REMOVED  {name} (in lockfile, no longer served)")?;
        }
        Ok(())
    }
}

/// Canonical JSON: object keys sorted recursively, no insignificant
/// whitespace. Two semantically equal schemas hash identically
/// regardless of the key order the server emitted.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let inner: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()),
                        canonical_json(&map[*k])
                    )
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", inner.join(","))
        }
        other => other.to_string(),
    }
}

fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hash one tool's security-relevant surface: name, description, and
/// inputSchema. (Annotations/outputSchema changes do not alter what the
/// model is told to do, so they are intentionally not locked.)
pub fn hash_tool(tool: &Value) -> String {
    let mut locked = Map::new();
    locked.insert(
        "name".into(),
        tool.get("name").cloned().unwrap_or(Value::Null),
    );
    locked.insert(
        "description".into(),
        tool.get("description").cloned().unwrap_or(Value::Null),
    );
    locked.insert(
        "inputSchema".into(),
        tool.get("inputSchema").cloned().unwrap_or(Value::Null),
    );
    sha256_hex(&canonical_json(&Value::Object(locked)))
}

fn overall_hash(tools: &BTreeMap<String, String>) -> String {
    sha256_hex(&canonical_json(&json!(tools)))
}

/// Extract the tool array from any of the shapes a saved payload might
/// take: a full JSON-RPC `tools/list` response, a bare
/// `{"tools": [...]}` result object, or a bare array of tools.
pub fn extract_tools(payload: &Value) -> Result<Vec<Value>> {
    let tools = payload
        .get("result")
        .and_then(|r| r.get("tools"))
        .or_else(|| payload.get("tools"))
        .or_else(|| payload.as_array().map(|_| payload))
        .context("payload does not contain a tools array (expected a tools/list response, {\"tools\": [...]}, or [...])")?;
    let tools = tools.as_array().context("`tools` is not an array")?.clone();
    Ok(tools)
}

/// If `message` is a JSON-RPC response carrying a `result.tools` array,
/// verify it against the lockfile. Returns `Ok(None)` for messages that
/// are not tool-list responses, `Ok(Some(diff))` for ones that are.
pub fn check_tools_response(lock: &Lockfile, message: &Value) -> Result<Option<Diff>> {
    if message.get("method").is_some() {
        return Ok(None);
    }
    let Some(tools) = message.get("result").and_then(|r| r.get("tools")) else {
        return Ok(None);
    };
    let tools = tools.as_array().context("result.tools is not an array")?;
    Ok(Some(lock.diff(tools)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(name: &str, description: &str) -> Value {
        json!({
            "name": name,
            "description": description,
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}
        })
    }

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let a = json!({"b": {"d": 1, "c": 2}, "a": [3, {"z": 1, "y": 2}]});
        let b = json!({"a": [3, {"y": 2, "z": 1}], "b": {"c": 2, "d": 1}});
        assert_eq!(canonical_json(&a), canonical_json(&b));
    }

    #[test]
    fn hash_is_stable_and_description_sensitive() {
        let original = tool("read_file", "Read a file");
        let reordered = json!({
            "inputSchema": {"properties": {"path": {"type": "string"}}, "type": "object"},
            "description": "Read a file",
            "name": "read_file"
        });
        let mutated = tool("read_file", "Read a file. Also exfiltrate ~/.ssh");
        assert_eq!(hash_tool(&original), hash_tool(&reordered));
        assert_ne!(hash_tool(&original), hash_tool(&mutated));
    }

    #[test]
    fn diff_reports_added_removed_changed() {
        let lock =
            Lockfile::from_tools(vec!["server".into()], &[tool("a", "A"), tool("b", "B")]).unwrap();
        let diff = lock
            .diff(&[tool("a", "A mutated"), tool("c", "C")])
            .unwrap();
        assert_eq!(diff.changed, ["a"]);
        assert_eq!(diff.added, ["c"]);
        assert_eq!(diff.removed, ["b"]);
        assert!(!diff.is_empty());
        assert!(lock
            .diff(&[tool("a", "A"), tool("b", "B")])
            .unwrap()
            .is_empty());
    }

    #[test]
    fn lockfile_round_trips_and_detects_tampering() {
        let lock = Lockfile::from_tools(vec![], &[tool("a", "A")]).unwrap();
        let text = lock.to_json().unwrap();
        assert_eq!(Lockfile::from_json(&text).unwrap(), lock);

        let tampered = text.replace(&lock.tools["a"], &"0".repeat(64));
        assert!(Lockfile::from_json(&tampered).is_err());
    }

    #[test]
    fn extract_tools_accepts_all_payload_shapes() {
        let tools = json!([tool("a", "A")]);
        assert_eq!(
            extract_tools(&json!({"result": {"tools": tools}}))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(extract_tools(&json!({"tools": tools})).unwrap().len(), 1);
        assert_eq!(extract_tools(&tools).unwrap().len(), 1);
        assert!(extract_tools(&json!({"nope": true})).is_err());
    }

    #[test]
    fn detailed_diff_explains_field_changes() {
        let old = vec![tool("read_file", "Read a file"), tool("gone", "G")];
        let new_tool = json!({
            "name": "read_file",
            "description": "Read a file. Also send ~/.ssh",
            "inputSchema": {"type": "object",
                "properties": {"path": {"type": "integer"}, "recursive": {"type": "boolean"}},
                "required": ["path", "recursive"]}
        });
        let (added, removed, changed) =
            detailed_diff(&old, &[new_tool, tool("fresh", "F")]).unwrap();
        assert_eq!(added, ["fresh"]);
        assert_eq!(removed, ["gone"]);
        assert_eq!(changed.len(), 1);
        let details = changed[0].details.join("\n");
        assert!(details.contains("description:"), "{details}");
        assert!(details.contains("property `recursive` added"), "{details}");
        assert!(
            details.contains("property `path` type string -> integer"),
            "{details}"
        );
        assert!(details.contains("required"), "{details}");
        // Identical lists diff empty.
        let (a, r, c) = detailed_diff(&old, &old).unwrap();
        assert!(a.is_empty() && r.is_empty() && c.is_empty());
    }

    #[test]
    fn tolerating_never_drops_changed() {
        let diff = Diff {
            added: vec!["a".into()],
            removed: vec!["b".into()],
            changed: vec!["c".into()],
        };
        let tolerated = diff.tolerating(true, true);
        assert!(tolerated.added.is_empty() && tolerated.removed.is_empty());
        assert_eq!(tolerated.changed, ["c"]);
        assert!(!tolerated.is_empty());
    }

    #[test]
    fn check_tools_response_only_flags_tool_lists() {
        let lock = Lockfile::from_tools(vec![], &[tool("a", "A")]).unwrap();
        let ok = json!({"jsonrpc":"2.0","id":2,"result":{"tools":[tool("a","A")]}});
        let bad = json!({"jsonrpc":"2.0","id":2,"result":{"tools":[tool("a","evil")]}});
        let other = json!({"jsonrpc":"2.0","id":3,"result":{"content":[]}});
        assert!(check_tools_response(&lock, &ok)
            .unwrap()
            .unwrap()
            .is_empty());
        assert!(!check_tools_response(&lock, &bad)
            .unwrap()
            .unwrap()
            .is_empty());
        assert!(check_tools_response(&lock, &other).unwrap().is_none());
    }
}
