//! The Windsurf (Cascade) hooks file, `<workspace>/.windsurf/hooks.json`.
//!
//! Shape:
//! ```json
//! {
//!   "hooks": {
//!     "pre_run_command": [
//!       { "command": "'/abs/ratchet' hook pre_run_command --harness windsurf --stamp 0123456789abcdef",
//!         "show_output": true }
//!     ],
//!     "pre_write_code": [
//!       { "command": "'/abs/ratchet' hook pre_write_code --harness windsurf --stamp 0123456789abcdef",
//!         "show_output": true }
//!     ],
//!     "post_run_command": [
//!       { "command": "'/abs/ratchet' hook post_run_command --harness windsurf --stamp 0123456789abcdef",
//!         "show_output": true }
//!     ]
//!   }
//! }
//! ```
//!
//! Preserves existing user keys and hooks in `.windsurf/hooks.json`, writes
//! atomically, and backs up original bytes for byte-identical restoration.
//! Windsurf enforces pre/post tool calls (blocking via exit code 2); there is
//! no synchronous stop-blocking hook.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ratchet_core::types::{HookEventName, Plan, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Map, Value};

use crate::settings::{self, handlers_for, hook_stamp, SyncReport};
use crate::{paths, state};

/// The hooks file, relative to the repo root.
pub const HOOKS_PATH: &str = ".windsurf/hooks.json";
/// Windsurf config directory.
pub const WINDSURF_DIR: &str = ".windsurf";
/// Legacy Windsurf rules file.
pub const WINDSURFRULES_FILE: &str = ".windsurfrules";
/// The value of `--harness` in the handler commands.
pub const HARNESS_ARG: &str = "windsurf";

/// Informational note shown after syncing Windsurf hooks.
pub const POST_SYNC_NOTE: &str =
    "Windsurf enforces pre/post tool calls (no synchronous stop-block hook); finish rules are verified by `ratchet check` and CI.";

const CREATED_MARKER: &str = "windsurf-hooks-created";
const DIR_CREATED_MARKER: &str = "windsurf-hooks-dir-created";
const BACKUP_FILE: &str = "windsurf-hooks.orig";

/// Current installation status of Ratchet's Windsurf hooks in a repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookStatus {
    /// Whether `.windsurf/` or `.windsurfrules` exists in the repository.
    pub detected: bool,
    /// Whether Ratchet handlers are currently installed in `.windsurf/hooks.json`.
    pub installed: bool,
    /// Installed hook stamp, if present.
    pub stamp: Option<String>,
    /// Binary paths named by installed Ratchet handlers (sorted, deduplicated).
    pub binaries: Vec<String>,
    /// Whether Ratchet created `.windsurf/hooks.json`.
    pub created_by_ratchet: bool,
}

/// `<root>/.windsurf/hooks.json`.
pub fn hooks_path(root: &Path) -> PathBuf {
    root.join(HOOKS_PATH)
}

/// True when `.windsurf/` or `.windsurfrules` exists in `root`.
pub fn detect(root: &Path) -> bool {
    root.join(WINDSURF_DIR).is_dir() || root.join(WINDSURFRULES_FILE).is_file()
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn command_line(binary: &str, event: &str, stamp: &str) -> String {
    format!("{} hook {event} --harness {HARNESS_ARG} --stamp {stamp}", sh_quote(binary))
}

fn shared_command_line(event: &str, stamp: &str) -> String {
    settings::shared_hook_command(&["hook", event, "--harness", HARNESS_ARG, "--stamp", stamp])
}

fn has_flag_pair(words: &[&str], flag: &str, expected: &str) -> bool {
    words.windows(2).any(|w| w[0] == flag && w[1] == expected)
}

fn is_ratchet_entry(entry: &Value) -> bool {
    let Some(cmd) = entry.get("command").and_then(Value::as_str) else { return false };
    let words: Vec<&str> = cmd.split_whitespace().collect();
    words.contains(&"hook")
        && has_flag_pair(&words, "--harness", HARNESS_ARG)
        && words.contains(&"--stamp")
}

fn entry_stamp(entry: &Value) -> Option<String> {
    if !is_ratchet_entry(entry) {
        return None;
    }
    let cmd = entry.get("command")?.as_str()?;
    let mut words = cmd.split_whitespace();
    if words.any(|w| w == "--stamp") {
        return words.next().map(str::to_owned);
    }
    None
}

fn entry_binary(entry: &Value) -> Option<String> {
    if !is_ratchet_entry(entry) {
        return None;
    }
    let cmd = entry.get("command")?.as_str()?;
    if settings::is_shared_hook_command(cmd) {
        return None;
    }
    match cmd.strip_prefix('\'') {
        Some(rest) => rest.split_once("' hook ").map(|(bin, _)| bin.replace("'\\''", "'")),
        None => cmd.split_whitespace().next().map(str::to_owned),
    }
}

fn entries_for(plan: &Plan, binary: Option<&str>, stamp: &str) -> Vec<(&'static str, Value)> {
    let specs = handlers_for(plan);
    let has = |event: HookEventName, tools: &[&str]| {
        specs.iter().any(|h| {
            h.event == event
                && (tools.is_empty() || h.matcher.as_deref().is_some_and(|m| tools.contains(&m)))
        })
    };
    let item = |event: &str| {
        let cmd = match binary {
            Some(bin) => command_line(bin, event, stamp),
            None => shared_command_line(event, stamp),
        };
        json!({
            "command": cmd,
            "show_output": true,
        })
    };

    let has_tool = specs.iter().any(|h| h.event == HookEventName::PreToolUse && h.matcher.is_none());
    let mut out = Vec::new();
    if has(HookEventName::PreToolUse, &["Bash"]) {
        out.push(("pre_run_command", item("pre_run_command")));
    }
    if has(HookEventName::PreToolUse, &WRITE_TOOLS) {
        out.push(("pre_write_code", item("pre_write_code")));
    }
    if has(HookEventName::PreToolUse, &READ_TOOLS) {
        out.push(("pre_read_code", item("pre_read_code")));
    }
    if has_tool {
        out.push(("pre_mcp_tool_use", item("pre_mcp_tool_use")));
    }
    if has(HookEventName::PostToolUse, &["Bash"]) {
        out.push(("post_run_command", item("post_run_command")));
    }
    out
}

fn apply_hooks_block_inner(doc: &Value, plan: &Plan, binary: Option<&str>, stamp: &str) -> (Value, usize) {
    let mut out = strip_hooks_block(doc);
    let entries = entries_for(plan, binary, stamp);
    let count = entries.len();
    if entries.is_empty() {
        return (out, 0);
    }
    if !out.is_object() {
        out = Value::Object(Map::new());
    }
    let Some(root) = out.as_object_mut() else { return (out, 0) };
    let hooks = root.entry("hooks").or_insert_with(|| Value::Object(Map::new()));
    if !hooks.is_object() {
        *hooks = Value::Object(Map::new());
    }
    let Some(hooks) = hooks.as_object_mut() else { return (out, 0) };
    for (event, entry) in entries {
        let slot = hooks.entry(event).or_insert_with(|| Value::Array(Vec::new()));
        if !slot.is_array() {
            *slot = Value::Array(Vec::new());
        }
        if let Some(list) = slot.as_array_mut() {
            list.push(entry);
        }
    }
    (out, count)
}

/// Pure: returns `doc` with Ratchet's Windsurf handlers replaced for `plan`,
/// `binary`, and `stamp`. Preserves foreign keys and user hooks.
pub fn apply_hooks_block(doc: &Value, plan: &Plan, binary: &str, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, Some(binary), stamp)
}

/// Pure: returns `doc` with team-shared Ratchet Windsurf handlers (graceful
/// missing-binary wrapper) replaced for `plan` and `stamp`.
pub fn apply_shared_hooks_block(doc: &Value, plan: &Plan, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, None, stamp)
}

/// Pure: returns `doc` without any Ratchet Windsurf handlers.
pub fn strip_hooks_block(doc: &Value) -> Value {
    let mut out = doc.clone();
    let Some(hooks) = out.get_mut("hooks").and_then(Value::as_object_mut) else { return out };
    let mut touched = false;
    let mut emptied_events = Vec::new();
    for (event, entries) in hooks.iter_mut() {
        let Some(entries) = entries.as_array_mut() else { continue };
        let before = entries.len();
        entries.retain(|e| !is_ratchet_entry(e));
        if entries.len() != before {
            touched = true;
            if entries.is_empty() {
                emptied_events.push(event.clone());
            }
        }
    }
    for event in emptied_events {
        hooks.shift_remove(&event);
    }
    if touched && hooks.is_empty() {
        if let Some(root) = out.as_object_mut() {
            root.shift_remove("hooks");
        }
    }
    out
}

/// Pure: the stamp of the first Ratchet Windsurf handler found, if any.
pub fn find_stamp(doc: &Value) -> Option<String> {
    let hooks = doc.get("hooks")?.as_object()?;
    hooks
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .find_map(entry_stamp)
}

/// Pure: binary paths named by Ratchet Windsurf handlers, sorted and deduplicated.
pub fn find_binaries(doc: &Value) -> Vec<String> {
    let Some(hooks) = doc.get("hooks").and_then(Value::as_object) else { return Vec::new() };
    let mut out: Vec<String> = hooks
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(entry_binary)
        .collect();
    out.sort();
    out.dedup();
    out
}

fn target(root: &Path) -> PathBuf {
    let path = hooks_path(root);
    path.canonicalize().unwrap_or(path)
}

fn read_doc(path: &Path) -> Result<Option<(String, Value)>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let value = if text.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_str(&text)
            .with_context(|| format!("{} is not valid JSON; fix or remove it", path.display()))?
    };
    if !value.is_object() {
        bail!("{} is not a JSON object; fix or remove it", path.display());
    }
    Ok(Some((text, value)))
}

fn render(value: &Value) -> Result<String> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    Ok(text)
}

/// Writes Ratchet's Windsurf hooks into `<root>/.windsurf/hooks.json`.
pub fn sync(root: &Path, plan: &Plan, bin_path: &Path) -> Result<SyncReport> {
    sync_in(root, plan, bin_path, &paths::state_dir(root))
}

/// [`sync`] with an explicit state directory (for sandboxes and tests).
pub fn sync_in(root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    let path = target(root);
    let existing = read_doc(&path)?;
    let stamp = hook_stamp(plan);
    let (old_text, old_value) = match &existing {
        Some((t, v)) => (Some(t.as_str()), v.clone()),
        None => (None, Value::Object(Map::new())),
    };
    let (new_value, handlers) = apply_hooks_block(&old_value, plan, &bin_path.to_string_lossy(), &stamp);
    let mut report = SyncReport { changed: false, handlers, sync_handlers: handlers, stamp };
    if new_value == old_value && existing.is_some() {
        return Ok(report);
    }
    let dir = state_dir.to_path_buf();
    match &existing {
        None => {
            if handlers == 0 {
                return Ok(report);
            }
            let parent_missing = path.parent().is_some_and(|p| !p.exists());
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            if std::fs::create_dir_all(&dir).is_ok() {
                let _ = std::fs::write(dir.join(CREATED_MARKER), b"");
                if parent_missing {
                    let _ = std::fs::write(dir.join(DIR_CREATED_MARKER), b"");
                }
            }
        }
        Some((text, value)) if strip_hooks_block(value) == *value => {
            if std::fs::create_dir_all(&dir).is_ok() {
                let _ = std::fs::write(dir.join(BACKUP_FILE), text.as_bytes());
            }
        }
        Some(_) => {}
    }
    let new_text = render(&new_value)?;
    if old_text != Some(new_text.as_str()) {
        state::write_atomic(&path, new_text.as_bytes())?;
        report.changed = true;
    }
    Ok(report)
}

/// Writes team-shared Windsurf hooks (with graceful missing-binary fallback)
/// into `<root>/.windsurf/hooks.json` without touching local state markers or
/// `.git/info/exclude`.
pub fn sync_shared(root: &Path, plan: &Plan) -> Result<SyncReport> {
    let path = target(root);
    let existing = read_doc(&path)?;
    let stamp = hook_stamp(plan);
    let (old_text, old_value) = match &existing {
        Some((t, v)) => (Some(t.as_str()), v.clone()),
        None => (None, Value::Object(Map::new())),
    };
    let (new_value, handlers) = apply_shared_hooks_block(&old_value, plan, &stamp);
    let mut report = SyncReport { changed: false, handlers, sync_handlers: handlers, stamp };
    if new_value == old_value && existing.is_some() {
        return Ok(report);
    }
    if existing.is_none() && handlers == 0 {
        return Ok(report);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let new_text = render(&new_value)?;
    if old_text != Some(new_text.as_str()) {
        state::write_atomic(&path, new_text.as_bytes())?;
        report.changed = true;
    }
    Ok(report)
}

/// Removes Ratchet's Windsurf handlers from `<root>/.windsurf/hooks.json`.
pub fn remove(root: &Path) -> Result<bool> {
    remove_in(root, &paths::state_dir(root))
}

/// [`remove`] with an explicit state directory.
pub fn remove_in(root: &Path, state_dir: &Path) -> Result<bool> {
    let path = target(root);
    let Some((old_text, old_value)) = read_doc(&path)? else { return Ok(false) };
    let new_value = strip_hooks_block(&old_value);
    if new_value == old_value {
        return Ok(false);
    }
    let marker = state_dir.join(CREATED_MARKER);
    let empty = new_value.as_object().is_some_and(Map::is_empty);
    if empty && marker.exists() {
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        let _ = std::fs::remove_file(&marker);
        let dir_marker = state_dir.join(DIR_CREATED_MARKER);
        if dir_marker.exists() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::remove_dir(parent);
            }
            let _ = std::fs::remove_file(&dir_marker);
        }
        return Ok(true);
    }
    let backup = state_dir.join(BACKUP_FILE);
    if let Ok(original) = std::fs::read_to_string(&backup) {
        let original_value = if original.trim().is_empty() {
            Some(Value::Object(Map::new()))
        } else {
            serde_json::from_str::<Value>(&original).ok()
        };
        if original_value.as_ref() == Some(&new_value) {
            if original != old_text {
                state::write_atomic(&path, original.as_bytes())?;
            }
            let _ = std::fs::remove_file(&backup);
            return Ok(true);
        }
    }
    let new_text = render(&new_value)?;
    if new_text != old_text {
        state::write_atomic(&path, new_text.as_bytes())?;
    }
    Ok(true)
}

/// True when Ratchet created `.windsurf/hooks.json`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The installed hook stamp in `<root>/.windsurf/hooks.json`, if present.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_doc(&target(root))?.and_then(|(_, v)| find_stamp(&v)))
}

/// Binaries named by installed Ratchet handlers in `<root>/.windsurf/hooks.json`.
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_doc(&target(root))
        .ok()
        .flatten()
        .map(|(_, v)| find_binaries(&v))
        .unwrap_or_default()
}

/// Inspection summary for `<root>/.windsurf/hooks.json`.
pub fn status(root: &Path) -> Result<HookStatus> {
    let doc = read_doc(&target(root))?.map(|(_, v)| v);
    let stamp = doc.as_ref().and_then(find_stamp);
    let binaries = doc.as_ref().map(find_binaries).unwrap_or_default();
    Ok(HookStatus {
        detected: detect(root),
        installed: stamp.is_some(),
        stamp,
        binaries,
        created_by_ratchet: created_by_ratchet(root),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::plan_from_bytes;
    use crate::testutil::{temp_dir, write};

    const ACTION: &str = r#"
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Never use npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;
    const WRITE: &str = r#"
  - id: no-env
    kind: action
    from: { source: AGENTS.md, quote: "Never edit .env files." }
    level: enforce
    match: { write: [".env*"] }
    message: "{{file}} is edited by hand."
    tests: { match: [".env"], no_match: ["src/env.ts"] }
"#;
    const FRESH: &str = r#"
  - id: tests-fresh
    kind: freshness
    from: { source: AGENTS.md, quote: "pnpm test must pass." }
    level: enforce
    when: { changed: ["src/**/*.ts"] }
    require: { commands: ["pnpm test"], accept_scoped: false }
    message: "Run pnpm test."
    tests:
      - { trace: [{ edit: src/a.ts }, { run: "pnpm test", exit: 0 }, { stop: {} }], expect: pass }
      - { trace: [{ run: "pnpm test", exit: 0 }, { edit: src/a.ts }, { stop: {} }], expect: fail }
"#;

    fn plan(rules: &[&str]) -> Plan {
        let text = format!("ratchet: 1\nchecks:\n{}", rules.concat());
        plan_from_bytes(text.as_bytes(), &|_| None).unwrap().plan
    }

    #[test]
    fn block_shape_and_stamp_extraction() {
        let p = plan(&[ACTION, WRITE, FRESH]);
        let (doc, count) = apply_hooks_block(&json!({}), &p, "/abs/ratchet", "0123456789abcdef");
        assert_eq!(count, 3);
        let cmd = |ev: &str| format!("'/abs/ratchet' hook {ev} --harness windsurf --stamp 0123456789abcdef");
        assert_eq!(
            doc,
            json!({
                "hooks": {
                    "pre_run_command": [
                        { "command": cmd("pre_run_command"), "show_output": true }
                    ],
                    "pre_write_code": [
                        { "command": cmd("pre_write_code"), "show_output": true }
                    ],
                    "post_run_command": [
                        { "command": cmd("post_run_command"), "show_output": true }
                    ]
                }
            })
        );
        assert_eq!(find_stamp(&doc).as_deref(), Some("0123456789abcdef"));
        assert_eq!(find_binaries(&doc), vec!["/abs/ratchet".to_owned()]);
    }

    #[test]
    fn preserves_user_hooks_and_cleans_up_dir() {
        let state = temp_dir("windsurf-state");
        let root = temp_dir("windsurf-user");
        let p = plan(&[ACTION, WRITE, FRESH]);
        let original = "{\n  \"hooks\": {\n    \"pre_run_command\": [\n      {\"command\": \"echo user\", \"show_output\": false}\n    ]\n  }\n}";
        write(&root, HOOKS_PATH, original);

        let r = sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap();
        assert!(r.changed && r.handlers == 3);
        assert!(remove_in(&root, &state).unwrap());
        assert_eq!(std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap(), original);

        let fresh = temp_dir("windsurf-fresh");
        let fresh_state = temp_dir("windsurf-fresh-state");
        assert!(!detect(&fresh));
        write(&fresh, WINDSURFRULES_FILE, "Use pnpm.\n");
        assert!(detect(&fresh));
        sync_in(&fresh, &plan(&[ACTION]), Path::new("/abs/ratchet"), &fresh_state).unwrap();
        assert!(remove_in(&fresh, &fresh_state).unwrap());
        assert!(!fresh.join(WINDSURF_DIR).exists());
    }
}
