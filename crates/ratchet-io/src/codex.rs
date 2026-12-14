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

use std::path::{Path, PathBuf};

use anyhow::Result;
use ratchet_core::types::{HookEventName, Kind, Level, Plan, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};

use crate::harness::json_store::{
    extract_binary_from_command, extract_stamp_from_command, find_nested_binaries,
    find_nested_stamp, format_hook_command, format_shared_command, has_flag_pair,
    insert_event_entries, is_ratchet_command, read_json_object, remove_json_file,
    strip_nested_handlers, sync_json_file, shared_json_file_differs, sync_shared_json_file, target_path, FileMarkers,
};
use crate::paths;
use crate::settings::{self, handlers_for, hook_stamp, SyncReport};

/// The hooks file, relative to the repo root.
pub const HOOKS_PATH: &str = ".codex/hooks.json";
/// The directory whose presence means "this repo is used with Codex CLI".
pub const CODEX_DIR: &str = ".codex";
/// The value of `--harness` in the handler commands.
pub const HARNESS_ARG: &str = "codex";

/// Informational note shown after syncing Codex CLI hooks.
pub const POST_SYNC_NOTE: &str =
    "in Codex CLI, approve repo hooks via /hooks on first run.";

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

const MARKERS: FileMarkers = FileMarkers {
    created: CREATED_MARKER,
    dir_created: DIR_CREATED_MARKER,
    ancestor_dir: None,
    backup: BACKUP_FILE,
    strip_added_version_1: false,
};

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

fn command_line(binary: &str, event: HookEventName, stamp: &str) -> String {
    format_hook_command(binary, event.as_str(), HARNESS_ARG, stamp)
}

fn shared_command_line(event: HookEventName, stamp: &str) -> String {
    format_shared_command(event.as_str(), HARNESS_ARG, stamp)
}

fn is_ratchet_handler(handler: &Value) -> bool {
    if handler.get("type").and_then(Value::as_str) != Some("command") {
        return false;
    }
    if let Some(cmd) = handler.get("command").and_then(Value::as_str) {
        if is_ratchet_command(cmd, HARNESS_ARG) {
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
        if let Some(stamp) = extract_stamp_from_command(cmd) {
            return Some(stamp);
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
    extract_binary_from_command(cmd)
}

/// Pure: builds the `(event, entry)` pairs Ratchet needs for `plan`, plus
/// total handler count.
fn entries_for(
    plan: &Plan,
    binary: Option<&str>,
    stamp: &str,
    force_session_start: bool,
) -> (Vec<(&'static str, Value)>, usize) {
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

    // `capture_exit: yes` rewrites a test call in `PreToolUse`, so the shell
    // handler is needed even without a command rule.
    let captures_exit = plan
        .rules_of(Kind::Freshness)
        .any(|rule| rule.level != Level::Shadow && rule.freshness().is_some_and(|spec| spec.capture_exit));

    let mut out = Vec::new();
    let mut count = 0usize;

    if force_session_start || has(HookEventName::SessionStart, &[]) {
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
        if has(HookEventName::PreToolUse, &["Bash"]) || captures_exit {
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

fn apply_hooks_block_inner(
    doc: &Value,
    plan: &Plan,
    binary: Option<&str>,
    stamp: &str,
    force_session_start: bool,
) -> (Value, usize) {
    let stripped = strip_hooks_block(doc);
    let (entries, count) = entries_for(plan, binary, stamp, force_session_start);
    (insert_event_entries(stripped, entries, false), count)
}

/// Pure: returns `doc` with Ratchet's Codex handlers replaced for `plan`,
/// `binary`, and `stamp`. Preserves all foreign keys and user handlers.
pub fn apply_hooks_block(doc: &Value, plan: &Plan, binary: &str, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, Some(binary), stamp, false)
}

/// Pure: returns `doc` with team-shared Ratchet Codex handlers (graceful
/// missing-binary wrapper) replaced for `plan` and `stamp`.
pub fn apply_shared_hooks_block(doc: &Value, plan: &Plan, stamp: &str) -> (Value, usize) {
    apply_hooks_block_inner(doc, plan, None, stamp, false)
}

/// Pure: returns `doc` without any Ratchet Codex handlers.
pub fn strip_hooks_block(doc: &Value) -> Value {
    strip_nested_handlers(doc, is_ratchet_handler)
}

/// Pure: the stamp of the first Ratchet Codex handler found, if any.
pub fn find_stamp(doc: &Value) -> Option<String> {
    find_nested_stamp(doc, handler_stamp)
}

/// Pure: binary paths named by Ratchet Codex handlers, sorted and deduplicated.
pub fn find_binaries(doc: &Value) -> Vec<String> {
    find_nested_binaries(doc, handler_binary)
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
                apply_hooks_block_inner(old, plan, Some(&bin), &stamp, force_session_start);
            (new_val, count, count)
        },
        |v| strip_hooks_block(v) == *v,
    )
}

/// Writes Ratchet's Codex CLI hooks block for `plan` into `<root>/.codex/hooks.json`.
pub fn sync(root: &Path, plan: &Plan, bin_path: &Path) -> Result<SyncReport> {
    sync_in(root, plan, bin_path, &paths::state_dir(root))
}

/// [`sync`] with an explicit state directory (for sandboxes and tests).
pub fn sync_in(root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    sync_inner(root, plan, bin_path, state_dir, false)
}

/// [`sync_in`] guaranteeing a `SessionStart` hook for sandbox verification.
pub fn sync_for_sandbox(
    root: &Path,
    plan: &Plan,
    bin_path: &Path,
    state_dir: &Path,
) -> Result<SyncReport> {
    sync_inner(root, plan, bin_path, state_dir, true)
}

/// Writes team-shared Codex CLI hooks (with graceful missing-binary fallback)
/// into `<root>/.codex/hooks.json` without touching local state markers or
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

/// Removes Ratchet's Codex CLI handlers from `<root>/.codex/hooks.json`.
/// Restores backed-up original bytes when nothing else changed, or deletes
/// the file (and `.codex/`) when Ratchet created it and nothing else remains.
pub fn remove(root: &Path) -> Result<bool> {
    remove_in(root, &paths::state_dir(root))
}

/// [`remove`] with an explicit state directory.
pub fn remove_in(root: &Path, state_dir: &Path) -> Result<bool> {
    remove_json_file(root, HOOKS_PATH, state_dir, &MARKERS, strip_hooks_block)
}

/// True when Ratchet created `.codex/hooks.json`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The installed hook stamp in `<root>/.codex/hooks.json`, if present.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_json_object(&target(root))?.and_then(|(_, v)| find_stamp(&v)))
}

/// Binaries named by installed Ratchet handlers in `<root>/.codex/hooks.json`.
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_json_object(&target(root))
        .ok()
        .flatten()
        .map(|(_, v)| find_binaries(&v))
        .unwrap_or_default()
}

/// Inspection summary for `<root>/.codex/hooks.json`.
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
        assert_eq!(count, 5);
        let bin = if cfg!(windows) { "\"/abs/ratchet\"" } else { "'/abs/ratchet'" };
        let cmd = |ev: &str| format!("{bin} hook {ev} --harness codex --stamp 0123456789abcdef");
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

    /// A `warn` finish rule with `capture_exit: yes` and no command rule
    /// still gets the shell `PreToolUse` handler, which rewrites its test
    /// calls (an `enforce` one has it already).
    #[test]
    fn a_capture_exit_rule_registers_the_shell_pre_tool_handler() {
        let pre_matchers = |p: &Plan| {
            let (doc, _) = apply_hooks_block(&json!({}), p, "/abs/ratchet", "0123456789abcdef");
            doc["hooks"]["PreToolUse"]
                .as_array()
                .map(|entries| entries.iter().map(|e| e["matcher"].as_str().unwrap_or("").to_owned()).collect::<Vec<_>>())
                .unwrap_or_default()
        };
        let warn = FRESH.replace("level: enforce", "level: warn");
        assert!(pre_matchers(&plan(&[&warn])).is_empty());
        let capture = warn.replace("accept_scoped: false }", "accept_scoped: false, capture_exit: true }");
        assert_eq!(pre_matchers(&plan(&[&capture])), [SHELL_MATCHER]);
        let shadow = capture.replace("level: warn", "level: shadow");
        assert!(pre_matchers(&plan(&[&shadow])).is_empty());
        // The new handler makes hooks written without it stale.
        assert_ne!(hook_stamp(&plan(&[&warn])), hook_stamp(&plan(&[&capture])));
        assert_eq!(hook_stamp(&plan(&[&FRESH.replace("level: enforce", "level: shadow")])), hook_stamp(&plan(&[&shadow])));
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
