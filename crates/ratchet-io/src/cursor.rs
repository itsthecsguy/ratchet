//! The Cursor hooks file, `<workspace>/.cursor/hooks.json`.
//!
//! Shape:
//! ```json
//! {
//!   "version": 1,
//!   "hooks": {
//!     "sessionStart": [
//!       { "command": "'/abs/ratchet' hook SessionStart --harness cursor --stamp 0123456789abcdef",
//!         "timeout": 5,
//!         "failClosed": false }
//!     ],
//!     "beforeShellExecution": [
//!       { "command": "'/abs/ratchet' hook PreToolUse --harness cursor --stamp 0123456789abcdef",
//!         "timeout": 5,
//!         "failClosed": false }
//!     ],
//!     "preToolUse": [
//!       { "command": "'/abs/ratchet' hook PreToolUse --harness cursor --stamp 0123456789abcdef",
//!         "matcher": "Write|Edit|StrReplace|Delete|MultiEdit|NotebookEdit",
//!         "timeout": 5,
//!         "failClosed": false }
//!     ],
//!     "postToolUse": [
//!       { "command": "'/abs/ratchet' hook PostToolUse --harness cursor --stamp 0123456789abcdef",
//!         "matcher": "Shell",
//!         "timeout": 5,
//!         "failClosed": false }
//!     ],
//!     "postToolUseFailure": [
//!       { "command": "'/abs/ratchet' hook PostToolUseFailure --harness cursor --stamp 0123456789abcdef",
//!         "matcher": "Shell",
//!         "timeout": 5,
//!         "failClosed": false }
//!     ],
//!     "stop": [
//!       { "command": "'/abs/ratchet' hook Stop --harness cursor --stamp 0123456789abcdef",
//!         "timeout": 15,
//!         "failClosed": false }
//!     ]
//!   }
//! }
//! ```
//!
//! Every Ratchet entry sets `"failClosed": false` so timeouts or crashes
//! never block the user. Foreign keys and user hooks in the same file are
//! preserved, and the user's original bytes are backed up in the state
//! directory for byte-identical restoration on `remove`.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ratchet_core::types::{HookEventName, Plan, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Map, Value};

use crate::settings::{self, handlers_for, hook_stamp, SyncReport};
use crate::{paths, state};

/// The hooks file, relative to the repo root.
pub const HOOKS_PATH: &str = ".cursor/hooks.json";
/// Cursor config directory.
pub const CURSOR_DIR: &str = ".cursor";
/// Legacy Cursor rules file.
pub const CURSORRULES_FILE: &str = ".cursorrules";
/// The value of `--harness` in the handler commands.
pub const HARNESS_ARG: &str = "cursor";

/// Tool matcher for write tools on `preToolUse` (prevents double-firing on shell commands).
pub const WRITE_MATCHER: &str = "Write|Edit|StrReplace|Delete|MultiEdit|NotebookEdit";
/// Tool matcher for read tools on `preToolUse`.
pub const READ_MATCHER: &str = "Read|read_file|view_file|View";
/// Tool matcher for shell evidence on `postToolUse` / `postToolUseFailure`.
pub const SHELL_MATCHER: &str = "Shell";

const START_TIMEOUT_SECS: u32 = 5;
const TOOL_TIMEOUT_SECS: u32 = 5;
const STOP_TIMEOUT_SECS: u32 = 15;

const CREATED_MARKER: &str = "cursor-hooks-created";
const DIR_CREATED_MARKER: &str = "cursor-hooks-dir-created";
const BACKUP_FILE: &str = "cursor-hooks.orig";

/// Current installation status of Ratchet's Cursor hooks in a repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookStatus {
    /// Whether `.cursor/` or `.cursorrules` exists in the repository.
    pub detected: bool,
    /// Whether Ratchet handlers are currently installed in `.cursor/hooks.json`.
    pub installed: bool,
    /// Installed hook stamp, if present.
    pub stamp: Option<String>,
    /// Binary paths named by installed Ratchet handlers (sorted, deduplicated).
    pub binaries: Vec<String>,
    /// Whether Ratchet created `.cursor/hooks.json`.
    pub created_by_ratchet: bool,
}

/// `<root>/.cursor/hooks.json`.
pub fn hooks_path(root: &Path) -> PathBuf {
    root.join(HOOKS_PATH)
}

/// True when `.cursor/` or `.cursorrules` exists in `root`.
pub fn detect(root: &Path) -> bool {
    root.join(CURSOR_DIR).is_dir() || root.join(CURSORRULES_FILE).is_file()
}

/// POSIX single-quoting: safe for any path under `sh -c`.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn command_line(binary: &str, event: HookEventName, stamp: &str) -> String {
    format!("{} hook {} --harness {HARNESS_ARG} --stamp {stamp}", sh_quote(binary), event.as_str())
}

fn shared_command_line(event: HookEventName, stamp: &str) -> String {
    settings::shared_hook_command(&["hook", event.as_str(), "--harness", HARNESS_ARG, "--stamp", stamp])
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

/// Pure: builds the `(cursor_event, hook_entry)` pairs for `plan`.
fn entries_for(plan: &Plan, binary: Option<&str>, stamp: &str, force_session_start: bool) -> Vec<(&'static str, Value)> {
    let specs = handlers_for(plan);
    let has = |event: HookEventName, tools: &[&str]| {
        specs.iter().any(|h| {
            h.event == event
                && (tools.is_empty() || h.matcher.as_deref().is_some_and(|m| tools.contains(&m)))
        })
    };
    let fail_closed = plan.has_fail_closed();
    let item = |event: HookEventName, timeout: u32, matcher: Option<&str>| {
        let mut map = Map::new();
        let cmd = match binary {
            Some(bin) => command_line(bin, event, stamp),
            None => shared_command_line(event, stamp),
        };
        map.insert("command".into(), json!(cmd));
        if let Some(m) = matcher {
            map.insert("matcher".into(), json!(m));
        }
        map.insert("timeout".into(), json!(timeout));
        map.insert("failClosed".into(), json!(fail_closed));
        Value::Object(map)
    };

    let has_tool = specs.iter().any(|h| h.event == HookEventName::PreToolUse && h.matcher.is_none());
    let mut out = Vec::new();
    if force_session_start || has(HookEventName::SessionStart, &[]) {
        out.push(("sessionStart", item(HookEventName::SessionStart, START_TIMEOUT_SECS, None)));
    }
    if has(HookEventName::PreToolUse, &["Bash"]) {
        out.push(("beforeShellExecution", item(HookEventName::PreToolUse, TOOL_TIMEOUT_SECS, None)));
    }
    if has_tool {
        out.push(("preToolUse", item(HookEventName::PreToolUse, TOOL_TIMEOUT_SECS, None)));
    } else {
        if has(HookEventName::PreToolUse, &WRITE_TOOLS) {
            out.push(("preToolUse", item(HookEventName::PreToolUse, TOOL_TIMEOUT_SECS, Some(WRITE_MATCHER))));
        }
        if has(HookEventName::PreToolUse, &READ_TOOLS) {
            out.push(("preToolUse", item(HookEventName::PreToolUse, TOOL_TIMEOUT_SECS, Some(READ_MATCHER))));
        }
    }
    if has(HookEventName::PostToolUse, &["Bash"]) {
        out.push(("postToolUse", item(HookEventName::PostToolUse, TOOL_TIMEOUT_SECS, Some(SHELL_MATCHER))));
        out.push((
            "postToolUseFailure",
            item(HookEventName::PostToolUseFailure, TOOL_TIMEOUT_SECS, Some(SHELL_MATCHER)),
        ));
    }
    if has(HookEventName::Stop, &[]) {
        out.push(("stop", item(HookEventName::Stop, STOP_TIMEOUT_SECS, None)));
    }
    out
}

fn apply_hooks_block_inner(
    doc: &Value,
    plan: &Plan,
    binary: Option<&str>,
    stamp: &str,
    force_session_start: bool,
) -> (Value, usize) {
    let mut out = strip_hooks_block(doc);
    let entries = entries_for(plan, binary, stamp, force_session_start);
    let count = entries.len();
    if entries.is_empty() {
        return (out, 0);
    }
    if !out.is_object() {
        out = Value::Object(Map::new());
    }
    let Some(root) = out.as_object_mut() else { return (out, 0) };
    root.entry("version").or_insert_with(|| json!(1));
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

/// Pure: returns `doc` with Ratchet's Cursor handlers replaced for `plan`,
/// `binary`, and `stamp`. Ensures `"version": 1` when installing handlers,
/// while preserving foreign keys and user hooks.
pub fn apply_hooks_block(doc: &Value, plan: &Plan, binary: &str, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, Some(binary), stamp, false)
}

/// Pure: returns `doc` with team-shared Ratchet Cursor handlers (graceful
/// missing-binary wrapper) replaced for `plan` and `stamp`.
pub fn apply_shared_hooks_block(doc: &Value, plan: &Plan, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, None, stamp, false)
}

/// Pure: returns `doc` without any Ratchet Cursor handlers.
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

/// Pure: the stamp of the first Ratchet Cursor handler found, if any.
pub fn find_stamp(doc: &Value) -> Option<String> {
    let hooks = doc.get("hooks")?.as_object()?;
    hooks
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .find_map(entry_stamp)
}

/// Pure: binary paths named by Ratchet Cursor handlers, sorted and deduplicated.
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

/// True when `value` contains nothing left besides at most `"version": 1`
/// (which Ratchet itself adds when creating `.cursor/hooks.json`).
fn is_effectively_empty(value: &Value) -> bool {
    let Some(map) = value.as_object() else { return false };
    map.is_empty() || (map.len() == 1 && map.get("version") == Some(&json!(1)))
}

/// Writes Ratchet's Cursor hooks block for `plan` into `<root>/.cursor/hooks.json`.
pub fn sync(root: &Path, plan: &Plan, bin_path: &Path) -> Result<SyncReport> {
    sync_in(root, plan, bin_path, &paths::state_dir(root))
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

/// [`sync`] with an explicit state directory (for sandboxes and tests).
pub fn sync_in(root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    sync_inner(root, plan, bin_path, state_dir, false)
}

/// [`sync_in`] guaranteeing a synchronous `sessionStart` hook even when `plan`
/// only has action or prose rules (for model-test sandbox verification).
pub fn sync_for_sandbox(root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    sync_inner(root, plan, bin_path, state_dir, true)
}

/// Writes team-shared Cursor hooks (with graceful missing-binary fallback)
/// into `<root>/.cursor/hooks.json` without touching local state markers or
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

/// Removes Ratchet's Cursor handlers from `<root>/.cursor/hooks.json`.
/// Restores backed-up original bytes when nothing else changed, or deletes
/// the file (and `.cursor/`) when Ratchet created it and nothing else remains.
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
    if is_effectively_empty(&new_value) && marker.exists() {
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
        let stripped_without_added_version = || {
            let mut v = new_value.clone();
            if original_value.as_ref().and_then(|o| o.get("version")).is_none() {
                if let Some(map) = v.as_object_mut() {
                    map.shift_remove("version");
                }
            }
            v
        };
        if original_value.as_ref() == Some(&new_value)
            || original_value.as_ref() == Some(&stripped_without_added_version())
        {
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

/// True when Ratchet created `.cursor/hooks.json`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The installed hook stamp in `<root>/.cursor/hooks.json`, if present.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_doc(&target(root))?.and_then(|(_, v)| find_stamp(&v)))
}

/// Binaries named by installed Ratchet handlers in `<root>/.cursor/hooks.json`.
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_doc(&target(root))
        .ok()
        .flatten()
        .map(|(_, v)| find_binaries(&v))
        .unwrap_or_default()
}

/// Inspection summary for `<root>/.cursor/hooks.json`.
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
    fn block_shape_sets_version_matchers_session_start_and_post_tool_use() {
        let p = plan(&[ACTION, WRITE, FRESH]);
        let (doc, count) = apply_hooks_block(&json!({}), &p, "/abs/ratchet", "0123456789abcdef");
        assert_eq!(count, 6);
        let cmd = |ev: &str| format!("'/abs/ratchet' hook {ev} --harness cursor --stamp 0123456789abcdef");
        assert_eq!(
            doc,
            json!({
                "version": 1,
                "hooks": {
                    "sessionStart": [
                        { "command": cmd("SessionStart"), "timeout": 5, "failClosed": false }
                    ],
                    "beforeShellExecution": [
                        { "command": cmd("PreToolUse"), "timeout": 5, "failClosed": false }
                    ],
                    "preToolUse": [
                        {
                            "command": cmd("PreToolUse"),
                            "matcher": WRITE_MATCHER,
                            "timeout": 5,
                            "failClosed": false
                        }
                    ],
                    "postToolUse": [
                        {
                            "command": cmd("PostToolUse"),
                            "matcher": SHELL_MATCHER,
                            "timeout": 5,
                            "failClosed": false
                        }
                    ],
                    "postToolUseFailure": [
                        {
                            "command": cmd("PostToolUseFailure"),
                            "matcher": SHELL_MATCHER,
                            "timeout": 5,
                            "failClosed": false
                        }
                    ],
                    "stop": [
                        { "command": cmd("Stop"), "timeout": 15, "failClosed": false }
                    ]
                }
            })
        );
        assert_eq!(find_stamp(&doc).as_deref(), Some("0123456789abcdef"));
        assert_eq!(find_binaries(&doc), vec!["/abs/ratchet".to_owned()]);
    }

    #[test]
    fn sync_for_sandbox_always_installs_session_start() {
        let state = temp_dir("cursor-sb-state");
        let root = temp_dir("cursor-sb");
        let p = plan(&[ACTION]);
        let r = sync_for_sandbox(&root, &p, Path::new("/abs/ratchet"), &state).unwrap();
        assert!(r.changed);
        assert_eq!(r.handlers, 2);
        let text = std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        assert!(val["hooks"]["sessionStart"].is_array());
        assert!(val["hooks"]["beforeShellExecution"].is_array());
    }

    #[test]
    fn detects_cursor_dir_or_cursorrules() {
        let r1 = temp_dir("cursor-det-empty");
        assert!(!detect(&r1));
        write(&r1, ".cursorrules", "Always use pnpm.\n");
        assert!(detect(&r1));

        let r2 = temp_dir("cursor-det-dir");
        std::fs::create_dir_all(r2.join(".cursor")).unwrap();
        assert!(detect(&r2));
    }

    #[test]
    fn preserves_user_hooks_and_restores_original_bytes() {
        let state = temp_dir("cursor-user-state");
        let root = temp_dir("cursor-user");
        let p = plan(&[ACTION, WRITE, FRESH]);
        let original = "{\n  \"version\": 1,\n  \"hooks\": {\n    \"beforeShellExecution\": [\n      {\"command\": \"my-audit-hook\", \"timeout\": 3}\n    ]\n  }\n}";
        write(&root, HOOKS_PATH, original);

        let r = sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap();
        assert!(r.changed && r.handlers == 6);
        assert_eq!(stamp(&root).unwrap().as_deref(), Some(hook_stamp(&p).as_str()));
        let text = std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap();
        assert!(text.contains("my-audit-hook") && text.contains("--harness cursor"));
        assert!(!sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap().changed);

        assert!(remove_in(&root, &state).unwrap());
        assert!(!remove_in(&root, &state).unwrap());
        assert_eq!(std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap(), original);
        assert_eq!(stamp(&root).unwrap(), None);
    }

    #[test]
    fn creates_and_cleans_up_dir_and_reports_status() {
        let state = temp_dir("cursor-clean-state");
        let root = temp_dir("cursor-fresh");
        let p = plan(&[ACTION]);
        assert!(!detect(&root));
        let st0 = status(&root).unwrap();
        assert!(!st0.detected && !st0.installed && st0.stamp.is_none());

        let r = sync_in(&root, &p, Path::new("/home/o'neil/my bin/ratchet"), &state).unwrap();
        assert!(r.changed && r.handlers == 1);
        assert!(detect(&root));
        let st1 = status(&root).unwrap();
        assert!(st1.detected && st1.installed);
        assert_eq!(st1.stamp.as_deref(), Some(hook_stamp(&p).as_str()));
        assert_eq!(st1.binaries, vec!["/home/o'neil/my bin/ratchet".to_owned()]);

        assert!(remove_in(&root, &state).unwrap());
        assert!(!root.join(CURSOR_DIR).exists());

        // `.cursor/rules/` existed: directory stays, hooks.json goes.
        let shared = temp_dir("cursor-shared");
        write(&shared, ".cursor/rules/style.mdc", "Use pnpm.\n");
        let s2 = temp_dir("cursor-shared-state");
        sync_in(&shared, &p, Path::new("/abs/ratchet"), &s2).unwrap();
        assert!(remove_in(&shared, &s2).unwrap());
        assert!(!shared.join(HOOKS_PATH).exists() && shared.join(".cursor/rules/style.mdc").exists());

        // Invalid JSON is rejected and untouched.
        let bad_root = temp_dir("cursor-bad");
        write(&bad_root, HOOKS_PATH, "[1, 2]");
        assert!(stamp(&bad_root).is_err());
        assert!(sync_in(&bad_root, &p, Path::new("/abs/ratchet"), &s2).is_err());
        assert_eq!(std::fs::read_to_string(bad_root.join(HOOKS_PATH)).unwrap(), "[1, 2]");
    }
}
