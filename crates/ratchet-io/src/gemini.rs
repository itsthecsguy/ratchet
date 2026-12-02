//! The Gemini CLI hooks configuration in `<workspace>/.gemini/settings.json`.
//!
//! Shape:
//! ```json
//! {
//!   "hooks": {
//!     "SessionStart": [
//!       { "matcher": "*",
//!         "hooks": [
//!           { "name": "ratchet-session-start",
//!             "type": "command",
//!             "command": "'/abs/ratchet' hook SessionStart --harness gemini --stamp 0123456789abcdef",
//!             "timeout": 5000 }
//!         ] }
//!     ],
//!     "BeforeTool": [
//!       { "matcher": "run_shell_command",
//!         "hooks": [
//!           { "name": "ratchet-before-shell",
//!             "type": "command",
//!             "command": "'/abs/ratchet' hook BeforeTool --harness gemini --stamp 0123456789abcdef",
//!             "timeout": 5000 }
//!         ] }
//!     ],
//!     "AfterTool": [
//!       { "matcher": "run_shell_command",
//!         "hooks": [
//!           { "name": "ratchet-after-shell",
//!             "type": "command",
//!             "command": "'/abs/ratchet' hook AfterTool --harness gemini --stamp 0123456789abcdef",
//!             "timeout": 5000 }
//!         ] }
//!     ],
//!     "AfterAgent": [
//!       { "matcher": "*",
//!         "hooks": [
//!           { "name": "ratchet-after-agent",
//!             "type": "command",
//!             "command": "'/abs/ratchet' hook AfterAgent --harness gemini --stamp 0123456789abcdef",
//!             "timeout": 15000 }
//!         ] }
//!     ]
//!   }
//! }
//! ```
//!
//! Preserves all existing user keys and hook entries in `.gemini/settings.json`,
//! writes atomically, and keeps an `.orig` backup in the state directory for
//! byte-identical restoration on `remove`.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ratchet_core::types::{HookEventName, Plan, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Map, Value};

use crate::settings::{self, handlers_for, hook_stamp, SyncReport};
use crate::{paths, state};

/// The settings file, relative to the repo root.
pub const HOOKS_PATH: &str = ".gemini/settings.json";
/// Gemini CLI project directory.
pub const GEMINI_DIR: &str = ".gemini";
/// Root Gemini guidance file.
pub const GEMINI_MD: &str = "GEMINI.md";
/// The value of `--harness` in the handler commands.
pub const HARNESS_ARG: &str = "gemini";

/// Tool matcher for shell commands in Gemini CLI.
pub const SHELL_MATCHER: &str = "run_shell_command";
/// Tool matcher for file writes in Gemini CLI.
pub const WRITE_MATCHER: &str = "write_file|replace";
/// Tool matcher for file reads in Gemini CLI.
pub const READ_MATCHER: &str = "read_file|read_many_files|Read|view_file";

/// Gemini CLI hook timeouts are specified in milliseconds.
const START_TIMEOUT_MS: u32 = 5_000;
const TOOL_TIMEOUT_MS: u32 = 5_000;
const STOP_TIMEOUT_MS: u32 = 15_000;

const CREATED_MARKER: &str = "gemini-hooks-created";
const DIR_CREATED_MARKER: &str = "gemini-hooks-dir-created";
const BACKUP_FILE: &str = "gemini-hooks.orig";

/// Current installation status of Ratchet's Gemini CLI hooks in a repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookStatus {
    /// Whether `.gemini/` or `GEMINI.md` exists in the repository.
    pub detected: bool,
    /// Whether Ratchet handlers are currently installed in `.gemini/settings.json`.
    pub installed: bool,
    /// Installed hook stamp, if present.
    pub stamp: Option<String>,
    /// Binary paths named by installed Ratchet handlers (sorted, deduplicated).
    pub binaries: Vec<String>,
    /// Whether Ratchet created `.gemini/settings.json`.
    pub created_by_ratchet: bool,
}

/// `<root>/.gemini/settings.json`.
pub fn hooks_path(root: &Path) -> PathBuf {
    root.join(HOOKS_PATH)
}

/// True when `.gemini/` or `GEMINI.md` exists in `root`.
pub fn detect(root: &Path) -> bool {
    root.join(GEMINI_DIR).is_dir() || root.join(GEMINI_MD).is_file()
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

fn is_ratchet_handler(handler: &Value) -> bool {
    if handler.get("type").and_then(Value::as_str) != Some("command") {
        return false;
    }
    let Some(cmd) = handler.get("command").and_then(Value::as_str) else { return false };
    let words: Vec<&str> = cmd.split_whitespace().collect();
    words.contains(&"hook")
        && has_flag_pair(&words, "--harness", HARNESS_ARG)
        && words.contains(&"--stamp")
}

fn handler_stamp(handler: &Value) -> Option<String> {
    if !is_ratchet_handler(handler) {
        return None;
    }
    let cmd = handler.get("command")?.as_str()?;
    let mut words = cmd.split_whitespace();
    if words.any(|w| w == "--stamp") {
        return words.next().map(str::to_owned);
    }
    None
}

fn handler_binary(handler: &Value) -> Option<String> {
    if !is_ratchet_handler(handler) {
        return None;
    }
    let cmd = handler.get("command")?.as_str()?;
    if settings::is_shared_hook_command(cmd) {
        return None;
    }
    match cmd.strip_prefix('\'') {
        Some(rest) => rest.split_once("' hook ").map(|(bin, _)| bin.replace("'\\''", "'")),
        None => cmd.split_whitespace().next().map(str::to_owned),
    }
}

fn entries_for(plan: &Plan, binary: Option<&str>, stamp: &str, force_session_start: bool) -> (Vec<(&'static str, Value)>, usize) {
    let specs = handlers_for(plan);
    let has = |event: HookEventName, tools: &[&str]| {
        specs.iter().any(|h| {
            h.event == event
                && (tools.is_empty() || h.matcher.as_deref().is_some_and(|m| tools.contains(&m)))
        })
    };
    let handler = |name: &str, event: &str, timeout: u32| {
        let cmd = match binary {
            Some(bin) => command_line(bin, event, stamp),
            None => shared_command_line(event, stamp),
        };
        json!({
            "name": name,
            "type": "command",
            "command": cmd,
            "timeout": timeout,
        })
    };

    let mut out = Vec::new();
    let mut count = 0usize;

    if force_session_start || has(HookEventName::SessionStart, &[]) {
        out.push((
            "SessionStart",
            json!({
                "matcher": "*",
                "hooks": [handler("ratchet-session-start", "SessionStart", START_TIMEOUT_MS)],
            }),
        ));
        count += 1;
    }
    let has_tool = specs.iter().any(|h| h.event == HookEventName::PreToolUse && h.matcher.is_none());
    if has_tool {
        out.push((
            "BeforeTool",
            json!({
                "matcher": "*",
                "hooks": [handler("ratchet-before-tool", "BeforeTool", TOOL_TIMEOUT_MS)],
            }),
        ));
        count += 1;
    } else {
        if has(HookEventName::PreToolUse, &["Bash"]) {
            out.push((
                "BeforeTool",
                json!({
                    "matcher": SHELL_MATCHER,
                    "hooks": [handler("ratchet-before-shell", "BeforeTool", TOOL_TIMEOUT_MS)],
                }),
            ));
            count += 1;
        }
        if has(HookEventName::PreToolUse, &WRITE_TOOLS) {
            out.push((
                "BeforeTool",
                json!({
                    "matcher": WRITE_MATCHER,
                    "hooks": [handler("ratchet-before-write", "BeforeTool", TOOL_TIMEOUT_MS)],
                }),
            ));
            count += 1;
        }
        if has(HookEventName::PreToolUse, &READ_TOOLS) {
            out.push((
                "BeforeTool",
                json!({
                    "matcher": READ_MATCHER,
                    "hooks": [handler("ratchet-before-read", "BeforeTool", TOOL_TIMEOUT_MS)],
                }),
            ));
            count += 1;
        }
    }
    if has(HookEventName::PostToolUse, &["Bash"]) {
        out.push((
            "AfterTool",
            json!({
                "matcher": SHELL_MATCHER,
                "hooks": [handler("ratchet-after-shell", "AfterTool", TOOL_TIMEOUT_MS)],
            }),
        ));
        count += 1;
    }
    if has(HookEventName::Stop, &[]) {
        out.push((
            "AfterAgent",
            json!({
                "matcher": "*",
                "hooks": [handler("ratchet-after-agent", "AfterAgent", STOP_TIMEOUT_MS)],
            }),
        ));
        count += 1;
    }
    (out, count)
}

fn apply_hooks_block_inner(
    doc: &Value,
    plan: &Plan,
    binary: Option<&str>,
    stamp: &str,
    force_session_start: bool,
) -> (Value, usize) {
    let mut out = strip_hooks_block(doc);
    let (entries, count) = entries_for(plan, binary, stamp, force_session_start);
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

/// Pure: returns `doc` with Ratchet's Gemini CLI handlers replaced for `plan`,
/// `binary`, and `stamp`. Preserves all foreign keys and user handlers.
pub fn apply_hooks_block(doc: &Value, plan: &Plan, binary: &str, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, Some(binary), stamp, false)
}

/// Pure: returns `doc` with team-shared Ratchet Gemini CLI handlers (graceful
/// missing-binary wrapper) replaced for `plan` and `stamp`.
pub fn apply_shared_hooks_block(doc: &Value, plan: &Plan, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, None, stamp, false)
}

/// Pure: returns `doc` without any Ratchet Gemini CLI handlers.
pub fn strip_hooks_block(doc: &Value) -> Value {
    let mut out = doc.clone();
    let Some(hooks) = out.get_mut("hooks").and_then(Value::as_object_mut) else { return out };
    let mut touched = false;
    let mut emptied_events = Vec::new();
    for (event, entries) in hooks.iter_mut() {
        let Some(entries) = entries.as_array_mut() else { continue };
        let mut event_touched = false;
        entries.retain_mut(|entry| {
            let Some(list) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = list.len();
            list.retain(|h| !is_ratchet_handler(h));
            if list.len() == before {
                return true;
            }
            event_touched = true;
            !list.is_empty()
        });
        if event_touched {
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

/// Pure: the stamp of the first Ratchet Gemini CLI handler found, if any.
pub fn find_stamp(doc: &Value) -> Option<String> {
    let hooks = doc.get("hooks")?.as_object()?;
    hooks
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|entry| entry.get("hooks")?.as_array())
        .flatten()
        .find_map(handler_stamp)
}

/// Pure: binary paths named by Ratchet Gemini CLI handlers, sorted and deduplicated.
pub fn find_binaries(doc: &Value) -> Vec<String> {
    let Some(hooks) = doc.get("hooks").and_then(Value::as_object) else { return Vec::new() };
    let mut out: Vec<String> = hooks
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|entry| entry.get("hooks").and_then(Value::as_array))
        .flatten()
        .filter_map(handler_binary)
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

fn sync_inner(
    root: &Path,
    plan: &Plan,
    bin_path: &Path,
    state_dir: &Path,
    force_session_start: bool,
) -> Result<SyncReport> {
    let path = target(root);
    let existing = read_doc(&path)?;
    let stamp = hook_stamp(plan);
    let (old_text, old_value) = match &existing {
        Some((t, v)) => (Some(t.as_str()), v.clone()),
        None => (None, Value::Object(Map::new())),
    };
    let bin = bin_path.to_string_lossy();
    let (new_value, handlers) =
        apply_hooks_block_inner(&old_value, plan, Some(&bin), &stamp, force_session_start);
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

/// Writes Ratchet's Gemini CLI hooks into `<root>/.gemini/settings.json`.
pub fn sync(root: &Path, plan: &Plan, bin_path: &Path) -> Result<SyncReport> {
    sync_in(root, plan, bin_path, &paths::state_dir(root))
}

/// [`sync`] with an explicit state directory (for sandboxes and tests).
pub fn sync_in(root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    sync_inner(root, plan, bin_path, state_dir, false)
}

/// [`sync_in`] guaranteeing a `SessionStart` hook for sandbox verification.
pub fn sync_for_sandbox(root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    sync_inner(root, plan, bin_path, state_dir, true)
}

/// Writes team-shared Gemini CLI hooks (with graceful missing-binary fallback)
/// into `<root>/.gemini/settings.json` without touching local state markers or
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

/// Removes Ratchet's Gemini CLI handlers from `<root>/.gemini/settings.json`.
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

/// True when Ratchet created `.gemini/settings.json`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The installed hook stamp in `<root>/.gemini/settings.json`, if present.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_doc(&target(root))?.and_then(|(_, v)| find_stamp(&v)))
}

/// Binaries named by installed Ratchet handlers in `<root>/.gemini/settings.json`.
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_doc(&target(root))
        .ok()
        .flatten()
        .map(|(_, v)| find_binaries(&v))
        .unwrap_or_default()
}

/// Inspection summary for `<root>/.gemini/settings.json`.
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
    from: { source: GEMINI.md, quote: "Never use npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;
    const WRITE: &str = r#"
  - id: no-env
    kind: action
    from: { source: GEMINI.md, quote: "Never edit .env files." }
    level: enforce
    match: { write: [".env*"] }
    message: "{{file}} is edited by hand."
    tests: { match: [".env"], no_match: ["src/env.ts"] }
"#;
    const FRESH: &str = r#"
  - id: tests-fresh
    kind: freshness
    from: { source: GEMINI.md, quote: "pnpm test must pass." }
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
    fn block_shape_and_extraction() {
        let p = plan(&[ACTION, WRITE, FRESH]);
        let (doc, count) = apply_hooks_block(&json!({}), &p, "/abs/ratchet", "0123456789abcdef");
        assert_eq!(count, 5);
        let cmd = |ev: &str| format!("'/abs/ratchet' hook {ev} --harness gemini --stamp 0123456789abcdef");
        assert_eq!(
            doc,
            json!({
                "hooks": {
                    "SessionStart": [
                        { "matcher": "*", "hooks": [{ "name": "ratchet-session-start", "type": "command", "command": cmd("SessionStart"), "timeout": 5000 }] }
                    ],
                    "BeforeTool": [
                        { "matcher": "run_shell_command", "hooks": [{ "name": "ratchet-before-shell", "type": "command", "command": cmd("BeforeTool"), "timeout": 5000 }] },
                        { "matcher": "write_file|replace", "hooks": [{ "name": "ratchet-before-write", "type": "command", "command": cmd("BeforeTool"), "timeout": 5000 }] }
                    ],
                    "AfterTool": [
                        { "matcher": "run_shell_command", "hooks": [{ "name": "ratchet-after-shell", "type": "command", "command": cmd("AfterTool"), "timeout": 5000 }] }
                    ],
                    "AfterAgent": [
                        { "matcher": "*", "hooks": [{ "name": "ratchet-after-agent", "type": "command", "command": cmd("AfterAgent"), "timeout": 15000 }] }
                    ]
                }
            })
        );
        assert_eq!(find_stamp(&doc).as_deref(), Some("0123456789abcdef"));
        assert_eq!(find_binaries(&doc), vec!["/abs/ratchet".to_owned()]);
    }

    #[test]
    fn preserves_user_settings_and_restores_original_bytes() {
        let state = temp_dir("gemini-state");
        let root = temp_dir("gemini-user");
        let p = plan(&[ACTION, FRESH]);
        let original = "{\n    \"theme\": \"dark\",\n    \"hooks\": {\n        \"BeforeTool\": [\n            {\"matcher\": \"run_shell_command\", \"hooks\": [{\"name\": \"mine\", \"type\": \"command\", \"command\": \"echo user\"}]}\n        ]\n    }\n}";
        write(&root, HOOKS_PATH, original);

        assert!(detect(&root));
        let r = sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap();
        assert!(r.changed && r.handlers == 4);
        assert_eq!(stamp(&root).unwrap().as_deref(), Some(hook_stamp(&p).as_str()));
        let text = std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap();
        assert!(text.contains("\"theme\": \"dark\"") && text.contains("echo user"));
        assert!(!sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap().changed);

        assert!(remove_in(&root, &state).unwrap());
        assert!(!remove_in(&root, &state).unwrap());
        assert_eq!(std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap(), original);
        assert_eq!(stamp(&root).unwrap(), None);
    }

    #[test]
    fn creates_and_cleans_up_dir_and_sandbox_forces_session_start() {
        let state = temp_dir("gemini-clean-state");
        let root = temp_dir("gemini-fresh");
        let p = plan(&[ACTION]);
        assert!(!detect(&root));

        let r = sync_for_sandbox(&root, &p, Path::new("/home/o'neil/my bin/ratchet"), &state).unwrap();
        assert!(r.changed && r.handlers == 2);
        assert!(detect(&root));
        let st = status(&root).unwrap();
        assert!(st.installed);
        assert_eq!(st.binaries, vec!["/home/o'neil/my bin/ratchet".to_owned()]);

        assert!(remove_in(&root, &state).unwrap());
        assert!(!root.join(GEMINI_DIR).exists());
    }
}
