//! The Antigravity CLI (`agy`) hooks file, `<workspace>/.agents/hooks.json`.
//!
//! The file is a map of hook NAME to events (no `{"hooks": ...}` wrapper).
//! Ratchet owns exactly one top-level key, `ratchet`; every other key and
//! the rest of the file are left as found:
//!
//! ```json
//! {
//!   "ratchet": {
//!     "SessionStart": [ { "command": "'/abs/ratchet' hook SessionStart --harness antigravity --stamp 0123456789abcdef", "timeout": 5 } ],
//!     "PreToolUse": [
//!       { "matcher": "run_command",
//!         "hooks": [ { "type": "command", "command": "'/abs/ratchet' hook PreToolUse --harness antigravity --stamp 0123456789abcdef", "timeout": 5 } ] } ],
//!     "PostToolUse": [ { "matcher": "run_command", "hooks": [ { "...": "same shape" } ] } ],
//!     "Stop": [ { "command": "'/abs/ratchet' hook Stop --harness antigravity --stamp 0123456789abcdef", "timeout": 15 } ]
//!   }
//! }
//! ```
//!
//! Differences from the Claude Code block (`settings.rs`):
//! - `matcher` is a full-match regex on the tool name and there is no
//!   argument filter, so the shell gate runs on every `run_command`;
//! - the command is a shell string run by `sh -c` with the working directory
//!   `<workspace>/.agents`, so the binary path is absolute and quoted;
//! - there is no async flag: shadow rules are observed by the same sync
//!   handler, which prints nothing for them.
//!
//! An event is registered only when a rule needs it, with the same rule as
//! the Claude block (`settings::handlers_for`).

use std::path::{Path, PathBuf};

use anyhow::Result;
use ratchet_core::types::{HookEventName, Level, Plan, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Map, Value};

use crate::harness::json_store::{
    extract_binary_from_command, extract_stamp_from_command, file_has_shared_hooks, format_hook_command,
    format_shared_command, read_json_object, remove_json_file, shared_json_file_differs, sync_json_file,
    sync_shared_json_file,
    target_path, FileMarkers,
};
use crate::paths;
use crate::settings::{handlers_for, hook_stamp, SyncReport};

/// The hooks file, relative to the repo root.
pub const HOOKS_FILE: &str = ".agents/hooks.json";
/// The directory whose presence means "this repo is used with Antigravity".
pub const AGENTS_DIR: &str = ".agents";
/// The top-level key Ratchet owns.
pub const HOOK_NAME: &str = "ratchet";
/// The shell tool.
pub const SHELL_TOOL: &str = "run_command";
/// Tools that write to a path. The first two were seen live (agy 1.5.18,
/// argument `Path`); the others are documented (`TargetFile` /
/// `AbsolutePath`).
pub const FILE_TOOLS: [&str; 6] =
    ["write_file", "edit_file", "write_to_file", "replace_file_content", "multi_replace_file_content", "sed_file"];
/// Tools that read a file path in Antigravity.
pub const READ_FILE_TOOLS: [&str; 4] = ["read_file", "view_file", "view_file_outline", "view_code_item"];
/// The value of `--harness` in the handler commands.
pub const HARNESS_ARG: &str = "antigravity";

/// Harness timeouts in seconds. A PreToolUse timeout BLOCKS the call in
/// this harness, so it is generous; the binary's own watchdog ends the
/// process (silently, exit 0) long before.
const TOOL_TIMEOUT_SECS: u32 = 5;
const START_TIMEOUT_SECS: u32 = 5;
const POST_INVOCATION_TIMEOUT_SECS: u32 = 5;
const STOP_TIMEOUT_SECS: u32 = 15;

const CREATED_MARKER: &str = "agy-hooks-created";
const DIR_CREATED_MARKER: &str = "agy-hooks-dir-created";
const BACKUP_FILE: &str = "agy-hooks.orig";

const MARKERS: FileMarkers = FileMarkers {
    created: CREATED_MARKER,
    dir_created: DIR_CREATED_MARKER,
    ancestor_dir: None,
    backup: BACKUP_FILE,
    strip_added_version_1: false,
};

pub fn hooks_path(root: &Path) -> PathBuf {
    root.join(HOOKS_FILE)
}

/// `.agents/` exists: plain `ratchet sync` / `init` also write this file.
pub fn detected(root: &Path) -> bool {
    root.join(AGENTS_DIR).is_dir()
}

/// `binary` is the local binary path, or `None` for the team-shared wrapper
/// that resolves `ratchet` from `PATH` and exits 0 silently when it is missing.
fn command_line_named(binary: Option<&str>, event: &str, stamp: &str) -> String {
    match binary {
        Some(bin) => format_hook_command(bin, event, HARNESS_ARG, stamp),
        None => format_shared_command(event, HARNESS_ARG, stamp),
    }
}

fn command_line(binary: Option<&str>, event: HookEventName, stamp: &str) -> String {
    command_line_named(binary, event.as_str(), stamp)
}

/// Pure: the value of the `ratchet` key for `plan`, or `None` when no rule
/// needs a hook. Returns the entry and its handler count.
///
/// Registers a `PostInvocation` hook whenever `plan` has at least one supported
/// `Level::Warn` rule so Antigravity can deliver queued warning messages via
/// `injectSteps` `user_markdown`.
pub fn hooks_entry(plan: &Plan, binary: &str, stamp: &str) -> Option<(Value, usize)> {
    hooks_entry_inner(plan, Some(binary), stamp, false)
}

/// Pure: the team-shared value of the `ratchet` key (graceful missing-binary
/// wrapper) for `plan`, or `None` when no rule needs a hook.
pub fn shared_hooks_entry(plan: &Plan, stamp: &str) -> Option<(Value, usize)> {
    hooks_entry_inner(plan, None, stamp, false)
}

fn hooks_entry_inner(
    plan: &Plan,
    binary: Option<&str>,
    stamp: &str,
    force_session_start: bool,
) -> Option<(Value, usize)> {
    let specs = handlers_for(plan);
    let has = |event: HookEventName, tools: &[&str]| {
        specs.iter().any(|h| {
            h.event == event && (tools.is_empty() || h.matcher.as_deref().is_some_and(|m| tools.contains(&m)))
        })
    };
    let flat = |event: HookEventName, timeout: u32| {
        json!([{ "command": command_line(binary, event, stamp), "timeout": timeout }])
    };
    let group = |event: HookEventName, matcher: String| {
        json!({
            "matcher": matcher,
            "hooks": [{ "type": "command", "command": command_line(binary, event, stamp), "timeout": TOOL_TIMEOUT_SECS }],
        })
    };

    let mut entry = Map::new();
    let mut count = 0usize;
    if force_session_start || has(HookEventName::SessionStart, &[]) {
        entry.insert("SessionStart".into(), flat(HookEventName::SessionStart, START_TIMEOUT_SECS));
        count += 1;
    }
    let has_tool = specs.iter().any(|h| h.event == HookEventName::PreToolUse && h.matcher.is_none());
    let mut pre = Vec::new();
    if has_tool {
        pre.push(group(HookEventName::PreToolUse, ".*".to_owned()));
    } else {
        if has(HookEventName::PreToolUse, &["Bash"]) {
            pre.push(group(HookEventName::PreToolUse, SHELL_TOOL.to_owned()));
        }
        if has(HookEventName::PreToolUse, &WRITE_TOOLS) {
            pre.push(group(HookEventName::PreToolUse, FILE_TOOLS.join("|")));
        }
        if has(HookEventName::PreToolUse, &READ_TOOLS) {
            pre.push(group(HookEventName::PreToolUse, READ_FILE_TOOLS.join("|")));
        }
    }
    if !pre.is_empty() {
        count += pre.len();
        entry.insert("PreToolUse".into(), Value::Array(pre));
    }
    if has(HookEventName::PostToolUse, &["Bash"]) {
        entry.insert("PostToolUse".into(), json!([group(HookEventName::PostToolUse, SHELL_TOOL.to_owned())]));
        count += 1;
    }
    if plan.rules.iter().any(|r| r.is_supported() && matches!(r.level, Level::Warn | Level::Ask)) {
        entry.insert(
            "PostInvocation".into(),
            json!([{ "command": command_line_named(binary, "PostInvocation", stamp), "timeout": POST_INVOCATION_TIMEOUT_SECS }]),
        );
        count += 1;
    }
    if has(HookEventName::Stop, &[]) {
        entry.insert("Stop".into(), flat(HookEventName::Stop, STOP_TIMEOUT_SECS));
        count += 1;
    }
    (count > 0).then(|| (Value::Object(entry), count))
}

/// Pure: `doc` with the `ratchet` key set to `entry` (kept in place when it
/// already exists, appended otherwise) or removed for `None`.
pub fn apply_entry(doc: &Value, entry: Option<Value>) -> Value {
    let mut out = if doc.is_object() { doc.clone() } else { Value::Object(Map::new()) };
    if let Some(map) = out.as_object_mut() {
        match entry {
            Some(entry) => {
                map.insert(HOOK_NAME.to_owned(), entry);
            }
            None => {
                // `shift_remove`: the other keys keep their order.
                map.shift_remove(HOOK_NAME);
            }
        }
    }
    out
}

fn collect_commands<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::Object(map) => {
            if let Some(command) = map.get("command").and_then(Value::as_str) {
                out.push(command);
            }
            map.values().for_each(|v| collect_commands(v, out));
        }
        Value::Array(items) => items.iter().for_each(|v| collect_commands(v, out)),
        _ => {}
    }
}

/// Pure: the stamp of the first handler under the `ratchet` key.
pub fn find_stamp(doc: &Value) -> Option<String> {
    let mut commands = Vec::new();
    collect_commands(doc.get(HOOK_NAME)?, &mut commands);
    commands.iter().find_map(|c| extract_stamp_from_command(c))
}

/// Pure: the binary named by each handler under the `ratchet` key (the
/// first shell word, unquoted), sorted and deduplicated. Team-shared
/// wrapper commands resolve `ratchet` from `PATH` and are omitted.
pub fn find_binaries(doc: &Value) -> Vec<String> {
    let mut commands = Vec::new();
    if let Some(entry) = doc.get(HOOK_NAME) {
        collect_commands(entry, &mut commands);
    }
    let mut out: Vec<String> = commands
        .iter()
        .filter_map(|c| extract_binary_from_command(c))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn target(root: &Path) -> PathBuf {
    target_path(hooks_path(root))
}

fn sync_inner(
    root: &Path,
    plan: &Plan,
    binary: &Path,
    state_dir: &Path,
    force_session_start: bool,
) -> Result<SyncReport> {
    let stamp = hook_stamp(plan);
    let bin = binary.to_string_lossy();
    let entry = hooks_entry_inner(plan, Some(&bin), &stamp, force_session_start);
    let handlers = entry.as_ref().map_or(0, |(_, n)| *n);
    let entry_val = entry.map(|(v, _)| v);
    sync_json_file(
        root,
        HOOKS_FILE,
        state_dir,
        &MARKERS,
        stamp,
        |old| (apply_entry(old, entry_val), handlers, handlers),
        |v| v.get(HOOK_NAME).is_none(),
    )
}

/// Writes the `ratchet` key for `plan` into `<root>/.agents/hooks.json`
/// (created if missing; written by atomic rename only when the content
/// changes). Errors, without writing, when the file is not a JSON object.
/// `sync_handlers` equals `handlers`: this harness waits for every hook.
pub fn sync_hooks(root: &Path, plan: &Plan, binary: &Path) -> Result<SyncReport> {
    sync_hooks_in(root, plan, binary, &paths::state_dir(root))
}

/// [`sync_hooks`] with the state directory given by the caller instead of
/// taken from the environment (the model-test sandbox).
pub fn sync_hooks_in(root: &Path, plan: &Plan, binary: &Path, state_dir: &Path) -> Result<SyncReport> {
    sync_inner(root, plan, binary, state_dir, false)
}

/// [`sync_hooks_in`] guaranteeing a synchronous `SessionStart` hook (for
/// model-test sandbox verification).
pub fn sync_for_sandbox(root: &Path, plan: &Plan, binary: &Path, state_dir: &Path) -> Result<SyncReport> {
    sync_inner(root, plan, binary, state_dir, true)
}

/// Writes team-shared Antigravity hooks (with graceful missing-binary fallback)
/// into `<root>/.agents/hooks.json` without touching local state markers or
/// `.git/info/exclude`. Foreign top-level keys are preserved.
pub fn sync_shared(root: &Path, plan: &Plan) -> Result<SyncReport> {
    let stamp = hook_stamp(plan);
    let entry = shared_hooks_entry(plan, &stamp);
    let handlers = entry.as_ref().map_or(0, |(_, n)| *n);
    let entry_val = entry.map(|(v, _)| v);
    sync_shared_json_file(root, HOOKS_FILE, stamp, |old| (apply_entry(old, entry_val), handlers, handlers))
}

/// Whether [`sync_shared`] would change the committed file. Writes nothing.
pub fn shared_differs(root: &Path, plan: &Plan) -> Result<bool> {
    let stamp = hook_stamp(plan);
    let entry = shared_hooks_entry(plan, &stamp);
    let handlers = entry.as_ref().map_or(0, |(_, n)| *n);
    let entry_val = entry.map(|(v, _)| v);
    shared_json_file_differs(root, HOOKS_FILE, |old| (apply_entry(old, entry_val), handlers, handlers))
}

/// True when `<root>/.agents/hooks.json` currently has team-shared Ratchet hooks.
pub fn has_shared_hooks(root: &Path) -> bool {
    file_has_shared_hooks(&hooks_path(root))
}

/// Removes the `ratchet` key (`ratchet off`, `uninstall`). Deletes the file
/// (and `.agents/`) only when Ratchet created it and nothing else is left.
/// Returns whether anything changed.
pub fn remove_hooks(root: &Path) -> Result<bool> {
    remove_hooks_in(root, &paths::state_dir(root))
}

/// [`remove_hooks`] with an explicit state directory.
pub fn remove_hooks_in(root: &Path, state_dir: &Path) -> Result<bool> {
    remove_json_file(root, HOOKS_FILE, state_dir, &MARKERS, |old| {
        if old.get(HOOK_NAME).is_none() {
            old.clone()
        } else {
            apply_entry(old, None)
        }
    })
}

/// Ratchet created the hooks file (it did not exist before the first sync),
/// so it is machine-local and may be hidden from `git status`.
pub fn created_by_ratchet(root: &Path) -> bool {
    paths::state_dir(root).join(CREATED_MARKER).exists()
}

/// The stamp currently in the hooks file, if the `ratchet` key is present.
pub fn installed_stamp(root: &Path) -> Result<Option<String>> {
    Ok(read_json_object(&target(root))?.and_then(|(_, v)| find_stamp(&v)))
}

/// The binaries the installed handlers name (for `ratchet doctor`).
pub fn installed_binaries(root: &Path) -> Vec<String> {
    read_json_object(&target(root)).ok().flatten().map(|(_, v)| find_binaries(&v)).unwrap_or_default()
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
    level: LEVEL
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

    fn events(entry: &Value) -> Vec<&str> {
        entry.as_object().unwrap().keys().map(String::as_str).collect()
    }

    #[test]
    fn entry_has_the_verified_shape() {
        let (entry, count) =
            hooks_entry(&plan(&[&ACTION.replace("LEVEL", "enforce"), WRITE, FRESH]), "/abs/ratchet", "0123456789abcdef").unwrap();
        assert_eq!(count, 5);
        let bin = if cfg!(windows) { "\"/abs/ratchet\"" } else { "'/abs/ratchet'" };
        let cmd = |event: &str| format!("{bin} hook {event} --harness antigravity --stamp 0123456789abcdef");
        assert_eq!(
            entry,
            json!({
                "SessionStart": [ { "command": cmd("SessionStart"), "timeout": 5 } ],
                "PreToolUse": [
                    { "matcher": "run_command",
                      "hooks": [ { "type": "command", "command": cmd("PreToolUse"), "timeout": 5 } ] },
                    { "matcher": "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|sed_file",
                      "hooks": [ { "type": "command", "command": cmd("PreToolUse"), "timeout": 5 } ] }
                ],
                "PostToolUse": [
                    { "matcher": "run_command",
                      "hooks": [ { "type": "command", "command": cmd("PostToolUse"), "timeout": 5 } ] }
                ],
                "Stop": [ { "command": cmd("Stop"), "timeout": 15 } ]
            })
        );
        let doc = json!({ "ratchet": entry });
        assert_eq!(find_stamp(&doc).as_deref(), Some("0123456789abcdef"));
        assert_eq!(find_binaries(&doc), vec!["/abs/ratchet".to_owned()]);
    }

    #[test]
    fn events_are_registered_only_when_a_rule_needs_them() {
        assert!(hooks_entry(&Plan::default(), "/r", "s").is_none());
        // A shadow command rule is observed too: there is no async flag.
        let (shadow, _) = hooks_entry(&plan(&[&ACTION.replace("LEVEL", "shadow")]), "/r", "s").unwrap();
        assert_eq!(events(&shadow), ["PreToolUse"]);
        assert_eq!(shadow["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(shadow["PreToolUse"][0]["matcher"], "run_command");
        // An enforced write-only plan also hooks `run_command` to block agent self-approval (`ratchet approve`).
        let (write_only, _) = hooks_entry(&plan(&[WRITE]), "/r", "s").unwrap();
        assert_eq!(events(&write_only), ["PreToolUse"]);
        assert_eq!(write_only["PreToolUse"][0]["matcher"], "run_command");
        assert!(write_only["PreToolUse"][1]["matcher"].as_str().unwrap().starts_with("write_file|"));
        // A shadow write-only plan does not need the `run_command` guard.
        let (write_shadow, _) = hooks_entry(&plan(&[&WRITE.replace("enforce", "shadow")]), "/r", "s").unwrap();
        assert_eq!(events(&write_shadow), ["PreToolUse"]);
        assert!(write_shadow["PreToolUse"][0]["matcher"].as_str().unwrap().starts_with("write_file|"));
        // An enforced finish-only plan hooks `run_command` too, and nothing
        // else before a tool call: the agent must not mute the rule that is
        // holding it (`ratchet wrong`, `off`, `demote`).
        let (fresh, _) = hooks_entry(&plan(&[FRESH]), "/r", "s").unwrap();
        assert_eq!(events(&fresh), ["SessionStart", "PreToolUse", "PostToolUse", "Stop"]);
        assert_eq!(fresh["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(fresh["PreToolUse"][0]["matcher"], "run_command");
        // At shadow nothing can block, so there is nothing to guard.
        let (fresh_shadow, _) = hooks_entry(&plan(&[&FRESH.replace("enforce", "shadow")]), "/r", "s").unwrap();
        assert_eq!(events(&fresh_shadow), ["SessionStart", "PostToolUse", "Stop"]);
    }

    #[test]
    fn a_path_with_spaces_or_quotes_is_quoted_for_sh() {
        let (entry, _) = hooks_entry(&plan(&[&ACTION.replace("LEVEL", "warn")]), "/home/o'neil/my bin/ratchet", "s").unwrap();
        let command = entry["PreToolUse"][0]["hooks"][0]["command"].as_str().unwrap();
        let expected = if cfg!(windows) {
            "\"/home/o'neil/my bin/ratchet\" hook PreToolUse --harness antigravity --stamp s"
        } else {
            "'/home/o'\\''neil/my bin/ratchet' hook PreToolUse --harness antigravity --stamp s"
        };
        assert_eq!(command, expected);
        assert_eq!(find_binaries(&json!({ "ratchet": entry })), vec!["/home/o'neil/my bin/ratchet".to_owned()]);
    }

    #[test]
    fn only_the_ratchet_key_is_touched() {
        let foreign = json!({
            "zeta": { "Stop": [ { "command": "notify-send done" } ] },
            "alpha": { "PreToolUse": [ { "matcher": "run_command", "hooks": [ { "command": "my-lint --stamp x" } ] } ] }
        });
        assert_eq!(find_stamp(&foreign), None);
        let applied = apply_entry(&foreign, Some(json!({ "Stop": [] })));
        let keys: Vec<&str> = applied.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["zeta", "alpha", "ratchet"]);
        assert_eq!(applied["zeta"], foreign["zeta"]);
        assert_eq!(applied["alpha"], foreign["alpha"]);
        // Replacing keeps the position; removing gives back the original.
        let replaced = apply_entry(&applied, Some(json!({ "Stop": [1] })));
        assert_eq!(replaced["ratchet"], json!({ "Stop": [1] }));
        assert_eq!(apply_entry(&replaced, None), foreign);
    }

    #[test]
    fn file_round_trip_is_byte_identical_and_cleans_up_what_it_created() {
        std::env::set_var("RATCHET_STATE_DIR", temp_dir("agy-state"));
        let p = plan(&[&ACTION.replace("LEVEL", "enforce"), FRESH]);

        // A user's file: other hooks survive, and `off` restores the bytes.
        let root = temp_dir("agy-file");
        let original = "{\n    \"mine\": {\"Stop\": [{\"command\": \"true\"}]}\n}";
        write(&root, HOOKS_FILE, original);
        let report = sync_hooks(&root, &p, Path::new("/abs/ratchet")).unwrap();
        assert!(report.changed && report.handlers == 4);
        let expected_stamp = hook_stamp(&p);
        assert_eq!(report.stamp, expected_stamp);
        assert_eq!(installed_stamp(&root).unwrap().as_deref(), Some(expected_stamp.as_str()));
        assert_eq!(installed_binaries(&root), vec!["/abs/ratchet".to_owned()]);
        let text = std::fs::read_to_string(root.join(HOOKS_FILE)).unwrap();
        assert!(text.contains("\"mine\"") && text.find("\"mine\"") < text.find("\"ratchet\""));
        assert!(!sync_hooks(&root, &p, Path::new("/abs/ratchet")).unwrap().changed);
        assert!(remove_hooks(&root).unwrap());
        assert!(!remove_hooks(&root).unwrap());
        assert_eq!(std::fs::read_to_string(root.join(HOOKS_FILE)).unwrap(), original);

        // No `.agents/`: both the file and the directory are Ratchet's.
        let fresh = temp_dir("agy-fresh");
        assert!(!detected(&fresh));
        assert!(sync_hooks(&fresh, &p, Path::new("/abs/ratchet")).unwrap().changed);
        assert!(detected(&fresh));
        assert!(remove_hooks(&fresh).unwrap());
        assert!(!fresh.join(AGENTS_DIR).exists());

        // `.agents/` existed with other content: only the file goes.
        let shared = temp_dir("agy-shared");
        write(&shared, ".agents/rules/style.md", "x");
        sync_hooks(&shared, &p, Path::new("/abs/ratchet")).unwrap();
        assert!(remove_hooks(&shared).unwrap());
        assert!(!shared.join(HOOKS_FILE).exists() && shared.join(".agents/rules/style.md").exists());

        // An empty plan writes nothing, and removes a stale key.
        let empty = temp_dir("agy-empty");
        assert!(!sync_hooks(&empty, &Plan::default(), Path::new("/abs/ratchet")).unwrap().changed);
        assert!(!empty.join(AGENTS_DIR).exists());
    }

    #[test]
    fn an_invalid_file_is_an_error_and_untouched() {
        let root = temp_dir("agy-invalid");
        for bad in ["{ not json", "[1]"] {
            write(&root, HOOKS_FILE, bad);
            assert!(installed_stamp(&root).is_err());
            assert!(remove_hooks(&root).is_err());
            assert!(sync_hooks(&root, &plan(&[WRITE]), Path::new("/abs/ratchet")).is_err());
            assert_eq!(std::fs::read_to_string(root.join(HOOKS_FILE)).unwrap(), bad);
        }
    }

    #[test]
    fn warn_plan_registers_post_invocation_hook() {
        let p_warn = plan(&[&ACTION.replace("LEVEL", "warn")]);
        let (entry, count) = hooks_entry(&p_warn, "/abs/ratchet", "0123456789abcdef").unwrap();
        assert_eq!(count, 2);
        assert_eq!(events(&entry), ["PreToolUse", "PostInvocation"]);
        let bin = if cfg!(windows) { "\"/abs/ratchet\"" } else { "'/abs/ratchet'" };
        assert_eq!(
            entry["PostInvocation"],
            json!([{ "command": format!("{bin} hook PostInvocation --harness antigravity --stamp 0123456789abcdef"), "timeout": 5 }])
        );

        let p_enforce = plan(&[&ACTION.replace("LEVEL", "enforce")]);
        let (entry_enforce, count_enforce) = hooks_entry(&p_enforce, "/abs/ratchet", "0123456789abcdef").unwrap();
        assert_eq!(count_enforce, 1);
        assert_eq!(events(&entry_enforce), ["PreToolUse"]);
    }

    #[test]
    fn shared_hooks_preserve_foreign_keys_and_omit_hardcoded_binaries() {
        let p = plan(&[&ACTION.replace("LEVEL", "warn"), WRITE, FRESH]);
        let root = temp_dir("agy-shared-unit");
        write(&root, HOOKS_FILE, r#"{"mine":{"Stop":[{"command":"true"}]}}"#);

        let rep1 = sync_shared(&root, &p).unwrap();
        assert!(rep1.changed);
        assert_eq!(rep1.handlers, 6);
        assert_eq!(installed_stamp(&root).unwrap().as_deref(), Some(rep1.stamp.as_str()));
        assert!(installed_binaries(&root).is_empty(), "shared hooks must not report hardcoded binaries");
        assert!(has_shared_hooks(&root));
        assert!(!created_by_ratchet(&root), "shared sync must not write local state markers");

        let raw = std::fs::read_to_string(root.join(HOOKS_FILE)).unwrap();
        assert!(raw.contains("\"mine\""));
        assert!(raw.contains("PostInvocation"));
        let doc: Value = serde_json::from_str(&raw).unwrap();
        let mut cmds = Vec::new();
        collect_commands(&doc[HOOK_NAME], &mut cmds);
        assert_eq!(cmds.len(), 6);
        assert!(cmds.iter().all(|c| crate::settings::is_shared_hook_command(c)), "{cmds:?}");

        let rep2 = sync_shared(&root, &p).unwrap();
        assert!(!rep2.changed, "second shared sync must be idempotent");
    }
}
