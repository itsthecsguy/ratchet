//! The GitHub Copilot CLI hooks file, `<workspace>/.github/hooks/ratchet.json`.
//!
//! Shape:
//! ```json
//! {
//!   "version": 1,
//!   "hooks": {
//!     "sessionStart": [
//!       { "type": "command",
//!         "bash": "'/abs/ratchet' hook sessionStart --harness copilot --stamp 0123456789abcdef",
//!         "timeoutSec": 5 }
//!     ],
//!     "preToolUse": [
//!       { "type": "command",
//!         "bash": "'/abs/ratchet' hook preToolUse --harness copilot --stamp 0123456789abcdef",
//!         "timeoutSec": 5 }
//!     ],
//!     "postToolUse": [
//!       { "type": "command",
//!         "bash": "'/abs/ratchet' hook postToolUse --harness copilot --stamp 0123456789abcdef",
//!         "timeoutSec": 5 }
//!     ],
//!     "agentStop": [
//!       { "type": "command",
//!         "bash": "'/abs/ratchet' hook agentStop --harness copilot --stamp 0123456789abcdef",
//!         "timeoutSec": 15 }
//!     ]
//!   }
//! }
//! ```
//!
//! Preserves existing user keys/entries in `.github/hooks/ratchet.json`, writes
//! atomically, and keeps an `.orig` backup in the state directory for
//! byte-identical restoration on `remove`.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ratchet_core::types::{HookEventName, Plan};
use serde_json::{json, Map, Value};

use crate::settings::{handlers_for, hook_stamp, SyncReport};
use crate::{paths, state};

/// The hooks file, relative to the repo root.
pub const HOOKS_PATH: &str = ".github/hooks/ratchet.json";
/// Copilot hooks directory.
pub const HOOKS_DIR: &str = ".github/hooks";
/// Copilot repository instructions file.
pub const COPILOT_INSTRUCTIONS_FILE: &str = ".github/copilot-instructions.md";
/// Copilot scoped instructions directory.
pub const INSTRUCTIONS_DIR: &str = ".github/instructions";
/// The value of `--harness` in the handler commands.
pub const HARNESS_ARG: &str = "copilot";

const START_TIMEOUT_SECS: u32 = 5;
const TOOL_TIMEOUT_SECS: u32 = 5;
const STOP_TIMEOUT_SECS: u32 = 15;

const CREATED_MARKER: &str = "copilot-hooks-created";
const DIR_CREATED_MARKER: &str = "copilot-hooks-dir-created";
const GITHUB_DIR_CREATED_MARKER: &str = "copilot-github-dir-created";
const BACKUP_FILE: &str = "copilot-hooks.orig";

/// Current installation status of Ratchet's Copilot CLI hooks in a repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookStatus {
    /// Whether Copilot repo markers exist in the repository.
    pub detected: bool,
    /// Whether Ratchet handlers are currently installed in `.github/hooks/ratchet.json`.
    pub installed: bool,
    /// Installed hook stamp, if present.
    pub stamp: Option<String>,
    /// Binary paths named by installed Ratchet handlers (sorted, deduplicated).
    pub binaries: Vec<String>,
    /// Whether Ratchet created `.github/hooks/ratchet.json`.
    pub created_by_ratchet: bool,
}

/// `<root>/.github/hooks/ratchet.json`.
pub fn hooks_path(root: &Path) -> PathBuf {
    root.join(HOOKS_PATH)
}

/// True when `.github/copilot-instructions.md`, `.github/instructions/`, or `.github/hooks/` exists.
pub fn detect(root: &Path) -> bool {
    root.join(COPILOT_INSTRUCTIONS_FILE).is_file()
        || root.join(INSTRUCTIONS_DIR).is_dir()
        || root.join(HOOKS_DIR).is_dir()
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn command_line(binary: &str, event: &str, stamp: &str) -> String {
    format!("{} hook {event} --harness {HARNESS_ARG} --stamp {stamp}", sh_quote(binary))
}

fn has_flag_pair(words: &[&str], flag: &str, expected: &str) -> bool {
    words.windows(2).any(|w| w[0] == flag && w[1] == expected)
}

fn entry_cmd(entry: &Value) -> Option<&str> {
    entry
        .get("bash")
        .or_else(|| entry.get("command"))
        .and_then(Value::as_str)
}

fn is_ratchet_entry(entry: &Value) -> bool {
    if entry.get("type").and_then(Value::as_str) != Some("command") {
        return false;
    }
    let Some(cmd) = entry_cmd(entry) else { return false };
    let words: Vec<&str> = cmd.split_whitespace().collect();
    words.contains(&"hook")
        && has_flag_pair(&words, "--harness", HARNESS_ARG)
        && words.contains(&"--stamp")
}

fn entry_stamp(entry: &Value) -> Option<String> {
    if !is_ratchet_entry(entry) {
        return None;
    }
    let cmd = entry_cmd(entry)?;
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
    let cmd = entry_cmd(entry)?;
    match cmd.strip_prefix('\'') {
        Some(rest) => rest.split_once("' hook ").map(|(bin, _)| bin.replace("'\\''", "'")),
        None => cmd.split_whitespace().next().map(str::to_owned),
    }
}

fn entries_for(plan: &Plan, binary: &str, stamp: &str, force_session_start: bool) -> Vec<(&'static str, Value)> {
    let specs = handlers_for(plan);
    let has = |event: HookEventName, tools: &[&str]| {
        specs.iter().any(|h| {
            h.event == event
                && (tools.is_empty() || h.matcher.as_deref().is_some_and(|m| tools.contains(&m)))
        })
    };
    let item = |event: &str, timeout: u32| {
        json!({
            "type": "command",
            "bash": command_line(binary, event, stamp),
            "timeoutSec": timeout,
        })
    };

    let mut out = Vec::new();
    if force_session_start || has(HookEventName::SessionStart, &[]) {
        out.push(("sessionStart", item("sessionStart", START_TIMEOUT_SECS)));
    }
    if specs.iter().any(|h| h.event == HookEventName::PreToolUse) {
        out.push(("preToolUse", item("preToolUse", TOOL_TIMEOUT_SECS)));
    }
    if has(HookEventName::PostToolUse, &["Bash"]) {
        out.push(("postToolUse", item("postToolUse", TOOL_TIMEOUT_SECS)));
    }
    if has(HookEventName::Stop, &[]) {
        out.push(("agentStop", item("agentStop", STOP_TIMEOUT_SECS)));
    }
    out
}

fn apply_hooks_block_inner(
    doc: &Value,
    plan: &Plan,
    binary: &str,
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

/// Pure: returns `doc` with Ratchet's Copilot handlers replaced for `plan`,
/// `binary`, and `stamp`. Ensures `"version": 1` when installing handlers.
pub fn apply_hooks_block(doc: &Value, plan: &Plan, binary: &str, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, binary, stamp, false)
}

/// Pure: returns `doc` without any Ratchet Copilot handlers.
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

/// Pure: the stamp of the first Ratchet Copilot handler found, if any.
pub fn find_stamp(doc: &Value) -> Option<String> {
    let hooks = doc.get("hooks")?.as_object()?;
    hooks
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .find_map(entry_stamp)
}

/// Pure: binary paths named by Ratchet Copilot handlers, sorted and deduplicated.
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

fn is_effectively_empty(value: &Value) -> bool {
    let Some(map) = value.as_object() else { return false };
    map.is_empty() || (map.len() == 1 && map.get("version") == Some(&json!(1)))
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
    let (new_value, handlers) =
        apply_hooks_block_inner(&old_value, plan, &bin_path.to_string_lossy(), &stamp, force_session_start);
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
            let github_missing = !root.join(".github").exists();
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
                if github_missing {
                    let _ = std::fs::write(dir.join(GITHUB_DIR_CREATED_MARKER), b"");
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

/// Writes Ratchet's Copilot hooks into `<root>/.github/hooks/ratchet.json`.
pub fn sync(root: &Path, plan: &Plan, bin_path: &Path) -> Result<SyncReport> {
    sync_in(root, plan, bin_path, &paths::state_dir(root))
}

/// [`sync`] with an explicit state directory (for sandboxes and tests).
pub fn sync_in(root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    sync_inner(root, plan, bin_path, state_dir, false)
}

/// [`sync_in`] guaranteeing a `sessionStart` hook for sandbox verification.
pub fn sync_for_sandbox(root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    sync_inner(root, plan, bin_path, state_dir, true)
}

/// Removes Ratchet's Copilot handlers from `<root>/.github/hooks/ratchet.json`.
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
        let github_marker = state_dir.join(GITHUB_DIR_CREATED_MARKER);
        if github_marker.exists() {
            let _ = std::fs::remove_dir(root.join(".github"));
            let _ = std::fs::remove_file(&github_marker);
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

/// True when Ratchet created `.github/hooks/ratchet.json`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The installed hook stamp in `<root>/.github/hooks/ratchet.json`, if present.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_doc(&target(root))?.and_then(|(_, v)| find_stamp(&v)))
}

/// Binaries named by installed Ratchet handlers in `<root>/.github/hooks/ratchet.json`.
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_doc(&target(root))
        .ok()
        .flatten()
        .map(|(_, v)| find_binaries(&v))
        .unwrap_or_default()
}

/// Inspection summary for `<root>/.github/hooks/ratchet.json`.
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
    fn block_shape_sets_version_and_bash_entries() {
        let p = plan(&[ACTION, WRITE, FRESH]);
        let (doc, count) = apply_hooks_block(&json!({}), &p, "/abs/ratchet", "0123456789abcdef");
        assert_eq!(count, 4);
        let cmd = |ev: &str| format!("'/abs/ratchet' hook {ev} --harness copilot --stamp 0123456789abcdef");
        assert_eq!(
            doc,
            json!({
                "version": 1,
                "hooks": {
                    "sessionStart": [
                        { "type": "command", "bash": cmd("sessionStart"), "timeoutSec": 5 }
                    ],
                    "preToolUse": [
                        { "type": "command", "bash": cmd("preToolUse"), "timeoutSec": 5 }
                    ],
                    "postToolUse": [
                        { "type": "command", "bash": cmd("postToolUse"), "timeoutSec": 5 }
                    ],
                    "agentStop": [
                        { "type": "command", "bash": cmd("agentStop"), "timeoutSec": 15 }
                    ]
                }
            })
        );
        assert_eq!(find_stamp(&doc).as_deref(), Some("0123456789abcdef"));
        assert_eq!(find_binaries(&doc), vec!["/abs/ratchet".to_owned()]);
    }

    #[test]
    fn preserves_user_entries_and_cleans_up_created_dirs() {
        let state = temp_dir("copilot-state");
        let root = temp_dir("copilot-user");
        let p = plan(&[ACTION, FRESH]);
        let original = "{\n  \"version\": 1,\n  \"hooks\": {\n    \"preToolUse\": [\n      {\"type\": \"command\", \"bash\": \"echo user\", \"timeoutSec\": 3}\n    ]\n  }\n}";
        write(&root, HOOKS_PATH, original);

        let r = sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap();
        assert!(r.changed && r.handlers == 4);
        assert!(remove_in(&root, &state).unwrap());
        assert_eq!(std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap(), original);

        // Fresh repo: cleans up `.github/hooks/ratchet.json`, `.github/hooks`, and `.github`.
        let fresh = temp_dir("copilot-fresh");
        let fresh_state = temp_dir("copilot-fresh-state");
        assert!(!detect(&fresh));
        let r2 = sync_for_sandbox(&fresh, &plan(&[ACTION]), Path::new("/abs/ratchet"), &fresh_state).unwrap();
        assert!(r2.changed && r2.handlers == 2);
        assert!(detect(&fresh));
        assert!(remove_in(&fresh, &fresh_state).unwrap());
        assert!(!fresh.join(".github").exists());
    }
}
