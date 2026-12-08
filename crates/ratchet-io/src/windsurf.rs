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

use std::path::{Path, PathBuf};

use anyhow::Result;
use ratchet_core::types::{HookEventName, Plan, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};

use crate::harness::json_store::{
    extract_binary_from_command, extract_stamp_from_command, find_flat_binaries, find_flat_stamp,
    format_hook_command, format_shared_command, insert_event_entries, is_ratchet_command,
    read_json_object, remove_json_file, strip_flat_entries, sync_json_file, shared_json_file_differs, sync_shared_json_file,
    target_path, FileMarkers,
};
use crate::paths;
use crate::settings::{handlers_for, hook_stamp, SyncReport};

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

const MARKERS: FileMarkers = FileMarkers {
    created: CREATED_MARKER,
    dir_created: DIR_CREATED_MARKER,
    ancestor_dir: None,
    backup: BACKUP_FILE,
    strip_added_version_1: false,
};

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

fn command_line(binary: &str, event: &str, stamp: &str) -> String {
    format_hook_command(binary, event, HARNESS_ARG, stamp)
}

fn shared_command_line(event: &str, stamp: &str) -> String {
    format_shared_command(event, HARNESS_ARG, stamp)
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
    let stripped = strip_hooks_block(doc);
    let entries = entries_for(plan, binary, stamp);
    let count = entries.len();
    (insert_event_entries(stripped, entries, false), count)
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
    strip_flat_entries(doc, is_ratchet_entry)
}

/// Pure: the stamp of the first Ratchet Windsurf handler found, if any.
pub fn find_stamp(doc: &Value) -> Option<String> {
    find_flat_stamp(doc, entry_stamp)
}

/// Pure: binary paths named by Ratchet Windsurf handlers, sorted and deduplicated.
pub fn find_binaries(doc: &Value) -> Vec<String> {
    find_flat_binaries(doc, entry_binary)
}

fn target(root: &Path) -> PathBuf {
    target_path(hooks_path(root))
}

/// Writes Ratchet's Windsurf hooks into `<root>/.windsurf/hooks.json`.
pub fn sync(root: &Path, plan: &Plan, bin_path: &Path) -> Result<SyncReport> {
    sync_in(root, plan, bin_path, &paths::state_dir(root))
}

/// [`sync`] with an explicit state directory (for sandboxes and tests).
pub fn sync_in(root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    let stamp = hook_stamp(plan);
    let bin = bin_path.to_string_lossy();
    sync_json_file(
        root,
        HOOKS_PATH,
        state_dir,
        &MARKERS,
        stamp.clone(),
        |old| {
            let (new_val, count) = apply_hooks_block(old, plan, &bin, &stamp);
            (new_val, count, count)
        },
        |v| strip_hooks_block(v) == *v,
    )
}

/// Writes team-shared Windsurf hooks (with graceful missing-binary fallback)
/// into `<root>/.windsurf/hooks.json` without touching local state markers or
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

/// Removes Ratchet's Windsurf handlers from `<root>/.windsurf/hooks.json`.
pub fn remove(root: &Path) -> Result<bool> {
    remove_in(root, &paths::state_dir(root))
}

/// [`remove`] with an explicit state directory.
pub fn remove_in(root: &Path, state_dir: &Path) -> Result<bool> {
    remove_json_file(root, HOOKS_PATH, state_dir, &MARKERS, strip_hooks_block)
}

/// True when Ratchet created `.windsurf/hooks.json`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The installed hook stamp in `<root>/.windsurf/hooks.json`, if present.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_json_object(&target(root))?.and_then(|(_, v)| find_stamp(&v)))
}

/// Binaries named by installed Ratchet handlers in `<root>/.windsurf/hooks.json`.
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_json_object(&target(root))
        .ok()
        .flatten()
        .map(|(_, v)| find_binaries(&v))
        .unwrap_or_default()
}

/// Inspection summary for `<root>/.windsurf/hooks.json`.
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
    fn block_shape_and_stamp_extraction() {
        let p = plan(&[ACTION, WRITE, FRESH]);
        let (doc, count) = apply_hooks_block(&json!({}), &p, "/abs/ratchet", "0123456789abcdef");
        assert_eq!(count, 3);
        let bin = if cfg!(windows) { "\"/abs/ratchet\"" } else { "'/abs/ratchet'" };
        let cmd = |ev: &str| format!("{bin} hook {ev} --harness windsurf --stamp 0123456789abcdef");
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
