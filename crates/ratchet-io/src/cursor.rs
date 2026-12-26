//! The Cursor hooks file, `<workspace>/.cursor/hooks.json`.
//!
//! Shape:
//! ```json
//! {
//!   "version": 1,
//!   "hooks": {
//!     "sessionStart": [
//!       { "command": "exec '/abs/ratchet' hook SessionStart --harness cursor --stamp 0123456789abcdef",
//!         "timeout": 5,
//!         "failClosed": false }
//!     ],
//!     "beforeShellExecution": [
//!       { "command": "exec '/abs/ratchet' hook PreToolUse --harness cursor --stamp 0123456789abcdef",
//!         "timeout": 5,
//!         "failClosed": false }
//!     ],
//!     "preToolUse": [
//!       { "command": "exec '/abs/ratchet' hook PreToolUse --harness cursor --stamp 0123456789abcdef",
//!         "matcher": "Write|Edit|StrReplace|Delete|MultiEdit|NotebookEdit",
//!         "timeout": 5,
//!         "failClosed": false }
//!     ],
//!     "postToolUse": [
//!       { "command": "exec '/abs/ratchet' hook PostToolUse --harness cursor --stamp 0123456789abcdef",
//!         "matcher": "Shell",
//!         "timeout": 5,
//!         "failClosed": false }
//!     ],
//!     "postToolUseFailure": [
//!       { "command": "exec '/abs/ratchet' hook PostToolUseFailure --harness cursor --stamp 0123456789abcdef",
//!         "matcher": "Shell",
//!         "timeout": 5,
//!         "failClosed": false }
//!     ],
//!     "stop": [
//!       { "command": "exec '/abs/ratchet' hook Stop --harness cursor --stamp 0123456789abcdef",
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
//!
//! Outside Windows the commands start with `exec`; `command_line` says why.

use std::path::{Path, PathBuf};

use anyhow::Result;
use ratchet_core::types::{HookEventName, Plan, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Map, Value};

use crate::harness::json_store::{
    extract_binary_from_command, extract_stamp_from_command, find_flat_binaries, find_flat_stamp,
    format_hook_command, format_shared_command, insert_event_entries, is_ratchet_command,
    read_json_object, remove_json_file, strip_flat_entries, sync_json_file, shared_json_file_differs, sync_shared_json_file,
    target_path, FileMarkers,
};
use crate::paths;
use crate::settings::{handlers_for, hook_stamp, SyncReport};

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

const MARKERS: FileMarkers = FileMarkers {
    created: CREATED_MARKER,
    dir_created: DIR_CREATED_MARKER,
    ancestor_dir: None,
    backup: BACKUP_FILE,
    strip_added_version_1: true,
};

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

/// The local hook command. Cursor evaluates it in a bash or zsh that first
/// restores the state of the user's shell and afterwards writes that state
/// out again: functions, variables and options, through a dozen processes,
/// which takes longer than the hook. With `exec` the shell becomes Ratchet
/// and there is nothing left to write out; Cursor then keeps the state it
/// has. Exit status and output are those of the plain command, also for a
/// binary that is missing (127) or cannot be run (126). Windows has no such
/// `exec`, and the committed `--shared` form may be read there.
fn command_line(binary: &str, event: HookEventName, stamp: &str) -> String {
    let command = format_hook_command(binary, event.as_str(), HARNESS_ARG, stamp);
    if cfg!(windows) { command } else { format!("exec {command}") }
}

fn shared_command_line(event: HookEventName, stamp: &str) -> String {
    format_shared_command(event.as_str(), HARNESS_ARG, stamp)
}

fn is_ratchet_entry(entry: &Value) -> bool {
    entry
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|cmd| is_ratchet_command(cmd, HARNESS_ARG))
}

fn entry_stamp(entry: &Value) -> Option<String> {
    if !is_ratchet_entry(entry) {
        return None;
    }
    extract_stamp_from_command(entry.get("command")?.as_str()?)
}

fn entry_binary(entry: &Value) -> Option<String> {
    if !is_ratchet_entry(entry) {
        return None;
    }
    extract_binary_from_command(entry.get("command")?.as_str()?)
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
    let stripped = strip_hooks_block(doc);
    let entries = entries_for(plan, binary, stamp, force_session_start);
    let count = entries.len();
    (insert_event_entries(stripped, entries, true), count)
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
    strip_flat_entries(doc, is_ratchet_entry)
}

/// Pure: the stamp of the first Ratchet Cursor handler found, if any.
pub fn find_stamp(doc: &Value) -> Option<String> {
    find_flat_stamp(doc, entry_stamp)
}

/// Pure: binary paths named by Ratchet Cursor handlers, sorted and deduplicated.
pub fn find_binaries(doc: &Value) -> Vec<String> {
    find_flat_binaries(doc, entry_binary)
}

fn target(root: &Path) -> PathBuf {
    target_path(hooks_path(root))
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
    let stamp = hook_stamp(plan);
    let bin = bin_path.to_string_lossy();
    sync_json_file(
        root,
        HOOKS_PATH,
        state_dir,
        &MARKERS,
        stamp.clone(),
        |old| {
            let (new_val, count) =
                apply_hooks_block_inner(old, plan, Some(&bin), &stamp, force_session_start);
            (new_val, count, count)
        },
        |v| strip_hooks_block(v) == *v,
    )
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
    let stamp = hook_stamp(plan);
    sync_shared_json_file(root, HOOKS_PATH, stamp.clone(), |old| {
        let (new_val, count) = apply_shared_hooks_block(old, plan, &stamp);
        (new_val, count, count)
    })
}

/// Whether [`sync_shared`] would change the committed file. Writes nothing.
pub fn shared_differs(root: &Path, plan: &Plan) -> Result<bool> {
    let stamp = hook_stamp(plan);
    shared_json_file_differs(root, HOOKS_PATH, |old| {
        let (new_val, count) = apply_shared_hooks_block(old, plan, &stamp);
        (new_val, count, count)
    })
}

/// Removes Ratchet's Cursor handlers from `<root>/.cursor/hooks.json`.
/// Restores backed-up original bytes when nothing else changed, or deletes
/// the file (and `.cursor/`) when Ratchet created it and nothing else remains.
pub fn remove(root: &Path) -> Result<bool> {
    remove_in(root, &paths::state_dir(root))
}

/// [`remove`] with an explicit state directory.
pub fn remove_in(root: &Path, state_dir: &Path) -> Result<bool> {
    remove_json_file(root, HOOKS_PATH, state_dir, &MARKERS, strip_hooks_block)
}

/// True when Ratchet created `.cursor/hooks.json`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The installed hook stamp in `<root>/.cursor/hooks.json`, if present.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_json_object(&target(root))?.and_then(|(_, v)| find_stamp(&v)))
}

/// Binaries named by installed Ratchet handlers in `<root>/.cursor/hooks.json`.
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_json_object(&target(root))
        .ok()
        .flatten()
        .map(|(_, v)| find_binaries(&v))
        .unwrap_or_default()
}

/// Inspection summary for `<root>/.cursor/hooks.json`.
pub fn status(root: &Path) -> Result<HookStatus> {
    let doc = read_json_object(&target(root))?.map(|(_, v)| v);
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
        let bin = if cfg!(windows) { "\"/abs/ratchet\"" } else { "exec '/abs/ratchet'" };
        let cmd = |ev: &str| format!("{bin} hook {ev} --harness cursor --stamp 0123456789abcdef");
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

    /// The block of 0.8.0 and older, with the plain command, is recognized,
    /// brought up to date and taken out like the one written now.
    #[test]
    fn a_block_of_an_older_version_is_recognized_updated_and_removed() {
        let state = temp_dir("cursor-older-state");
        let root = temp_dir("cursor-older");
        let p = plan(&[ACTION, WRITE, FRESH]);
        let original = "{\n  \"version\": 1,\n  \"hooks\": {\n    \"stop\": [\n      {\"command\": \"exec my-audit-hook\"}\n    ]\n  }\n}";
        write(&root, HOOKS_PATH, original);
        let bin = temp_dir("cursor-older-bin").join("o'neil ratchet");
        std::fs::write(&bin, "").unwrap();
        sync_in(&root, &p, &bin, &state).unwrap();
        let current = std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap();
        let older = current.replace("exec '", "'");
        assert_eq!(older == current, cfg!(windows), "{current}");

        let adapter = crate::harness::adapter(crate::harness::HarnessId::Cursor);
        let refresh = || crate::harness::refresh_local_hooks(adapter, &root, &p, &bin, &state, &hook_stamp(&p));
        for text in [&older, &current] {
            write(&root, HOOKS_PATH, text);
            assert_eq!(stamp(&root).unwrap().as_deref(), Some(hook_stamp(&p).as_str()));
            assert_eq!(installed_binaries(&root), [bin.to_string_lossy()]);
            assert_eq!(refresh(), *text != current);
            assert_eq!(std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap(), current);
        }
        for text in [&older, &current] {
            write(&root, HOOKS_PATH, original);
            sync_in(&root, &p, &bin, &state).unwrap();
            write(&root, HOOKS_PATH, text);
            assert!(remove_in(&root, &state).unwrap());
            assert_eq!(std::fs::read_to_string(root.join(HOOKS_PATH)).unwrap(), original);
        }
    }

    /// The committed form is read on every system and stays as it is.
    #[test]
    fn the_shared_command_does_not_start_with_exec() {
        let (doc, count) = apply_shared_hooks_block(&json!({}), &plan(&[ACTION]), "0123456789abcdef");
        assert_eq!(count, 1);
        let command = doc["hooks"]["beforeShellExecution"][0]["command"].as_str().unwrap();
        assert_eq!(command, format_shared_command("PreToolUse", HARNESS_ARG, "0123456789abcdef"));
        assert!(command.starts_with(crate::settings::SHARED_HOOK_PREFIX));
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
