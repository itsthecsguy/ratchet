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

use std::path::{Path, PathBuf};

use anyhow::Result;
use ratchet_core::types::{HookEventName, Plan};
use serde_json::{json, Value};

use crate::harness::json_store::{
    extract_binary_from_command, extract_stamp_from_command, find_flat_binaries, find_flat_stamp,
    format_hook_command, insert_event_entries, is_ratchet_command, read_json_object,
    remove_json_file, strip_flat_entries, sync_json_file, target_path, FileMarkers,
};
use crate::paths;
use crate::settings::{handlers_for, hook_stamp, SyncReport};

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

const MARKERS: FileMarkers = FileMarkers {
    created: CREATED_MARKER,
    dir_created: DIR_CREATED_MARKER,
    ancestor_dir: Some((GITHUB_DIR_CREATED_MARKER, ".github")),
    backup: BACKUP_FILE,
    strip_added_version_1: true,
};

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

fn command_line(binary: &str, event: &str, stamp: &str) -> String {
    format_hook_command(binary, event, HARNESS_ARG, stamp)
}

fn entry_cmd(entry: &Value) -> Option<&str> {
    entry
        .get("bash")
        .or_else(|| entry.get("command"))
        .and_then(Value::as_str)
}

fn is_ratchet_entry(entry: &Value) -> bool {
    entry.get("type").and_then(Value::as_str) == Some("command")
        && entry_cmd(entry).is_some_and(|cmd| is_ratchet_command(cmd, HARNESS_ARG))
}

fn entry_stamp(entry: &Value) -> Option<String> {
    if !is_ratchet_entry(entry) {
        return None;
    }
    extract_stamp_from_command(entry_cmd(entry)?)
}

fn entry_binary(entry: &Value) -> Option<String> {
    if !is_ratchet_entry(entry) {
        return None;
    }
    extract_binary_from_command(entry_cmd(entry)?)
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
    let stripped = strip_hooks_block(doc);
    let entries = entries_for(plan, binary, stamp, force_session_start);
    let count = entries.len();
    (insert_event_entries(stripped, entries, true), count)
}

/// Pure: returns `doc` with Ratchet's Copilot handlers replaced for `plan`,
/// `binary`, and `stamp`. Ensures `"version": 1` when installing handlers.
pub fn apply_hooks_block(doc: &Value, plan: &Plan, binary: &str, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, binary, stamp, false)
}

/// Pure: returns `doc` without any Ratchet Copilot handlers.
pub fn strip_hooks_block(doc: &Value) -> Value {
    strip_flat_entries(doc, is_ratchet_entry)
}

/// Pure: the stamp of the first Ratchet Copilot handler found, if any.
pub fn find_stamp(doc: &Value) -> Option<String> {
    find_flat_stamp(doc, entry_stamp)
}

/// Pure: binary paths named by Ratchet Copilot handlers, sorted and deduplicated.
pub fn find_binaries(doc: &Value) -> Vec<String> {
    find_flat_binaries(doc, entry_binary)
}

fn target(root: &Path) -> PathBuf {
    target_path(hooks_path(root))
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
                apply_hooks_block_inner(old, plan, &bin, &stamp, force_session_start);
            (new_val, count, count)
        },
        |v| strip_hooks_block(v) == *v,
    )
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
    remove_json_file(root, HOOKS_PATH, state_dir, &MARKERS, strip_hooks_block)
}

/// True when Ratchet created `.github/hooks/ratchet.json`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The installed hook stamp in `<root>/.github/hooks/ratchet.json`, if present.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_json_object(&target(root))?.and_then(|(_, v)| find_stamp(&v)))
}

/// Binaries named by installed Ratchet handlers in `<root>/.github/hooks/ratchet.json`.
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_json_object(&target(root))
        .ok()
        .flatten()
        .map(|(_, v)| find_binaries(&v))
        .unwrap_or_default()
}

/// Inspection summary for `<root>/.github/hooks/ratchet.json`.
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
    fn block_shape_sets_version_and_bash_entries() {
        let p = plan(&[ACTION, WRITE, FRESH]);
        let (doc, count) = apply_hooks_block(&json!({}), &p, "/abs/ratchet", "0123456789abcdef");
        assert_eq!(count, 4);
        let bin = if cfg!(windows) { "\"/abs/ratchet\"" } else { "'/abs/ratchet'" };
        let cmd = |ev: &str| format!("{bin} hook {ev} --harness copilot --stamp 0123456789abcdef");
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
