//! The Codex CLI hooks file, `<workspace>/.codex/hooks.json`.
//!
//! The file uses a `{"hooks": { "<Event>": [ { "matcher"?: "...", "hooks": [ { "type": "command", "command": "...", "timeout": N } ] } ] }}`
//! object owned by the user; Ratchet edits only its own handlers and keeps
//! every other key and handler as it found them.
//!
//! A handler is recognised as Ratchet's when `type == "command"` and its
//! `command` string invokes `hook <Event> ... --harness codex --stamp <stamp>`.
//!
//! The first time Ratchet changes an existing file it keeps a copy of the
//! original bytes in the state directory; removing the block restores those
//! bytes when nothing else changed. When Ratchet created `.codex/hooks.json`
//! (and `.codex/`), removing deletes them when empty.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ratchet_core::types::{HookEventName, Plan, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Map, Value};

use crate::settings::{self, handlers_for, hook_stamp, SyncReport};
use crate::{paths, state};

/// The hooks file, relative to the repo root.
pub const HOOKS_PATH: &str = ".codex/hooks.json";
/// The directory whose presence means "this repo is used with Codex CLI".
pub const CODEX_DIR: &str = ".codex";
/// The value of `--harness` in the handler commands.
pub const HARNESS_ARG: &str = "codex";

/// Tool matcher for shell commands in Codex CLI.
pub const SHELL_MATCHER: &str = "Bash";
/// Tool matcher for file writes in Codex CLI.
pub const WRITE_MATCHER: &str = "Write|Edit|MultiEdit|NotebookEdit|apply_patch";
/// Tool matcher for file reads in Codex CLI.
pub const READ_MATCHER: &str = "Read|read_file|view_file|View";

const TOOL_TIMEOUT_SECS: u32 = 5;
const START_TIMEOUT_SECS: u32 = 5;
const STOP_TIMEOUT_SECS: u32 = 15;

const CREATED_MARKER: &str = "codex-hooks-created";
const DIR_CREATED_MARKER: &str = "codex-hooks-dir-created";
const BACKUP_FILE: &str = "codex-hooks.orig";

/// Current installation status of Ratchet's Codex CLI hooks in a repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookStatus {
    /// Whether `.codex/` exists in the repository.
    pub detected: bool,
    /// Whether Ratchet handlers are currently installed in `.codex/hooks.json`.
    pub installed: bool,
    /// Installed hook stamp, if present.
    pub stamp: Option<String>,
    /// Binary paths named by installed Ratchet handlers (sorted, deduplicated).
    pub binaries: Vec<String>,
    /// Whether Ratchet created `.codex/hooks.json`.
    pub created_by_ratchet: bool,
}

/// `<root>/.codex/hooks.json`.
pub fn hooks_path(root: &Path) -> PathBuf {
    root.join(HOOKS_PATH)
}

/// True when `.codex/` exists in `root`.
pub fn detect(root: &Path) -> bool {
    root.join(CODEX_DIR).is_dir()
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

fn is_ratchet_handler(handler: &Value) -> bool {
    if handler.get("type").and_then(Value::as_str) != Some("command") {
        return false;
    }
    if let Some(cmd) = handler.get("command").and_then(Value::as_str) {
        let words: Vec<&str> = cmd.split_whitespace().collect();
        if words.contains(&"hook")
            && has_flag_pair(&words, "--harness", HARNESS_ARG)
            && words.contains(&"--stamp")
        {
            return true;
        }
    }
    if let Some(args) = handler.get("args").and_then(Value::as_array) {
        let strs: Vec<&str> = args.iter().filter_map(Value::as_str).collect();
        if strs.first().copied() == Some("hook")
            && has_flag_pair(&strs, "--harness", HARNESS_ARG)
            && strs.contains(&"--stamp")
        {
            return true;
        }
    }
    false
}

fn handler_stamp(handler: &Value) -> Option<String> {
    if !is_ratchet_handler(handler) {
        return None;
    }
    if let Some(cmd) = handler.get("command").and_then(Value::as_str) {
        let mut words = cmd.split_whitespace();
        if words.any(|w| w == "--stamp") {
            return words.next().map(str::to_owned);
        }
    }
    if let Some(args) = handler.get("args").and_then(Value::as_array) {
        let at = args.iter().position(|a| a.as_str() == Some("--stamp"))?;
        return args.get(at + 1).and_then(Value::as_str).map(str::to_owned);
    }
    None
}

fn handler_binary(handler: &Value) -> Option<String> {
    if !is_ratchet_handler(handler) {
        return None;
    }
    let cmd = handler.get("command").and_then(Value::as_str)?;
    if settings::is_shared_hook_command(cmd) {
        return None;
    }
    if handler.get("args").is_some() {
        return Some(cmd.to_owned());
    }
    match cmd.strip_prefix('\'') {
        Some(rest) => rest.split_once("' hook ").map(|(bin, _)| bin.replace("'\\''", "'")),
        None => cmd.split_whitespace().next().map(str::to_owned),
    }
}

/// Pure: builds the `(event, entry)` pairs Ratchet needs for `plan`, plus
/// total handler count.
fn entries_for(plan: &Plan, binary: Option<&str>, stamp: &str) -> (Vec<(&'static str, Value)>, usize) {
    let specs = handlers_for(plan);
    let has = |event: HookEventName, tools: &[&str]| {
        specs.iter().any(|h| {
            h.event == event
                && (tools.is_empty() || h.matcher.as_deref().is_some_and(|m| tools.contains(&m)))
        })
    };
    let handler = |event: HookEventName, timeout: u32| {
        let cmd = match binary {
            Some(bin) => command_line(bin, event, stamp),
            None => shared_command_line(event, stamp),
        };
        json!({
            "type": "command",
            "command": cmd,
            "timeout": timeout,
        })
    };

    let mut out = Vec::new();
    let mut count = 0usize;

    if has(HookEventName::SessionStart, &[]) {
        out.push(("SessionStart", json!({ "hooks": [handler(HookEventName::SessionStart, START_TIMEOUT_SECS)] })));
        count += 1;
    }
    let has_tool = specs.iter().any(|h| h.event == HookEventName::PreToolUse && h.matcher.is_none());
    if has_tool {
        out.push((
            "PreToolUse",
            json!({
                "hooks": [handler(HookEventName::PreToolUse, TOOL_TIMEOUT_SECS)],
            }),
        ));
        count += 1;
    } else {
        if has(HookEventName::PreToolUse, &["Bash"]) {
            out.push((
                "PreToolUse",
                json!({
                    "matcher": SHELL_MATCHER,
                    "hooks": [handler(HookEventName::PreToolUse, TOOL_TIMEOUT_SECS)],
                }),
            ));
            count += 1;
        }
        if has(HookEventName::PreToolUse, &WRITE_TOOLS) {
            out.push((
                "PreToolUse",
                json!({
                    "matcher": WRITE_MATCHER,
                    "hooks": [handler(HookEventName::PreToolUse, TOOL_TIMEOUT_SECS)],
                }),
            ));
            count += 1;
        }
        if has(HookEventName::PreToolUse, &READ_TOOLS) {
            out.push((
                "PreToolUse",
                json!({
                    "matcher": READ_MATCHER,
                    "hooks": [handler(HookEventName::PreToolUse, TOOL_TIMEOUT_SECS)],
                }),
            ));
            count += 1;
        }
    }
    if has(HookEventName::PostToolUse, &["Bash"]) {
        out.push((
            "PostToolUse",
            json!({
                "matcher": SHELL_MATCHER,
                "hooks": [handler(HookEventName::PostToolUse, TOOL_TIMEOUT_SECS)],
            }),
        ));
        count += 1;
    }
    if has(HookEventName::Stop, &[]) {
        out.push(("Stop", json!({ "hooks": [handler(HookEventName::Stop, STOP_TIMEOUT_SECS)] })));
        count += 1;
    }
    (out, count)
}

fn apply_hooks_block_inner(doc: &Value, plan: &Plan, binary: Option<&str>, stamp: &str) -> (Value, usize) {
    let mut out = strip_hooks_block(doc);
    let (entries, count) = entries_for(plan, binary, stamp);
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

/// Pure: returns `doc` with Ratchet's Codex handlers replaced for `plan`,
/// `binary`, and `stamp`. Preserves all foreign keys and user handlers.
pub fn apply_hooks_block(doc: &Value, plan: &Plan, binary: &str, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, Some(binary), stamp)
}

/// Pure: returns `doc` with team-shared Ratchet Codex handlers (graceful
/// missing-binary wrapper) replaced for `plan` and `stamp`.
pub fn apply_shared_hooks_block(doc: &Value, plan: &Plan, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, None, stamp)
}

/// Pure: returns `doc` without any Ratchet Codex handlers.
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

/// Pure: the stamp of the first Ratchet Codex handler found, if any.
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

/// Pure: binary paths named by Ratchet Codex handlers, sorted and deduplicated.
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

/// Writes Ratchet's Codex CLI hooks block for `plan` into `<root>/.codex/hooks.json`.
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

/// Writes team-shared Codex CLI hooks (with graceful missing-binary fallback)
/// into `<root>/.codex/hooks.json` without touching local state markers or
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

/// Removes Ratchet's Codex CLI handlers from `<root>/.codex/hooks.json`.
/// Restores backed-up original bytes when nothing else changed, or deletes
/// the file (and `.codex/`) when Ratchet created it and nothing else remains.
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

/// True when Ratchet created `.codex/hooks.json`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The installed hook stamp in `<root>/.codex/hooks.json`, if present.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_doc(&target(root))?.and_then(|(_, v)| find_stamp(&v)))
}

/// Binaries named by installed Ratchet handlers in `<root>/.codex/hooks.json`.
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_doc(&target(root))
        .ok()
        .flatten()
        .map(|(_, v)| find_binaries(&v))
        .unwrap_or_default()
}

/// Inspection summary for `<root>/.codex/hooks.json`.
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
        assert_eq!(count, 5);
        let cmd = |ev: &str| format!("'/abs/ratchet' hook {ev} --harness codex --stamp 0123456789abcdef");
        assert_eq!(
            doc,
            json!({
                "hooks": {
                    "SessionStart": [
                        { "hooks": [{ "type": "command", "command": cmd("SessionStart"), "timeout": 5 }] }
                    ],
                    "PreToolUse": [
                        { "matcher": "Bash",
                          "hooks": [{ "type": "command", "command": cmd("PreToolUse"), "timeout": 5 }] },
                        { "matcher": WRITE_MATCHER,
                          "hooks": [{ "type": "command", "command": cmd("PreToolUse"), "timeout": 5 }] }
                    ],
                    "PostToolUse": [
                        { "matcher": "Bash",
                          "hooks": [{ "type": "command", "command": cmd("PostToolUse"), "timeout": 5 }] }
                    ],
                    "Stop": [
                        { "hooks": [{ "type": "command", "command": cmd("Stop"), "timeout": 15 }] }
                    ]
                }
            })
        );
        assert_eq!(find_stamp(&doc).as_deref(), Some("0123456789abcdef"));
        assert_eq!(find_binaries(&doc), vec!["/abs/ratchet".to_owned()]);
    }

    #[test]
    fn preserves_user_hooks_and_restores_original_bytes() {
        let state = temp_dir("codex-state");
        let root = temp_dir("codex-user");
        let p = plan(&[ACTION, FRESH]);
        let original = "{\n    \"custom\": true,\n    \"hooks\": {\n        \"PreToolUse\": [\n            {\"matcher\": \"Bash\", \"hooks\": [{\"type\": \"command\", \"command\": \"echo user\"}]}\n        ]\n    }\n}";
        write(&root, HOOKS_PATH, original);

        assert!(detect(&root));
        let r = sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap();
        assert!(r.changed && r.handlers == 4);
        assert_eq!(stamp(&root).unwrap().as_deref(), Some(hook_stamp(&p).as_str()));
        let text = std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap();
        assert!(text.contains("echo user") && text.contains("--harness codex"));

        // Idempotent second sync.
        assert!(!sync_in(&root, &p, Path::new("/abs/ratchet"), &state).unwrap().changed);

        // Remove restores byte-identical original.
        assert!(remove_in(&root, &state).unwrap());
        assert!(!remove_in(&root, &state).unwrap());
        assert_eq!(std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap(), original);
        assert_eq!(stamp(&root).unwrap(), None);
    }

    #[test]
    fn creates_and_cleans_up_dir_and_reports_status() {
        let state = temp_dir("codex-clean-state");
        let root = temp_dir("codex-fresh");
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
        assert!(!root.join(CODEX_DIR).exists());

        // Existing `.codex/` with another file: directory stays, hooks.json goes.
        let shared = temp_dir("codex-shared");
        write(&shared, ".codex/config.toml", "model = \"o3\"\n");
        let s2 = temp_dir("codex-shared-state");
        sync_in(&shared, &p, Path::new("/abs/ratchet"), &s2).unwrap();
        assert!(remove_in(&shared, &s2).unwrap());
        assert!(!shared.join(HOOKS_PATH).exists() && shared.join(".codex/config.toml").exists());

        // Invalid JSON is rejected and untouched.
        let bad_root = temp_dir("codex-bad");
        write(&bad_root, HOOKS_PATH, "{ not json");
        assert!(stamp(&bad_root).is_err());
        assert!(sync_in(&bad_root, &p, Path::new("/abs/ratchet"), &s2).is_err());
        assert_eq!(std::fs::read_to_string(bad_root.join(HOOKS_PATH)).unwrap(), "{ not json");
    }
}
