//! The hooks block in `.claude/settings.local.json`.
//!
//! The file is plain JSON owned by the user; Ratchet edits only its own
//! handlers and keeps every other key and handler as it found them.
//! Ratchet's handlers are recognised by their shape, which is also the
//! marker and the stamp:
//!
//! ```json
//! {
//!   "hooks": {
//!     "PreToolUse": [
//!       { "matcher": "Bash",
//!         "hooks": [
//!           { "type": "command",
//!             "command": "/abs/path/to/ratchet",
//!             "args": ["hook", "PreToolUse", "--stamp", "0123456789abcdef"],
//!             "if": "Bash(npm *)",
//!             "timeout": 1 } ] } ],
//!     "Stop": [
//!       { "hooks": [
//!           { "type": "command",
//!             "command": "/abs/path/to/ratchet",
//!             "args": ["hook", "Stop", "--stamp", "0123456789abcdef"],
//!             "timeout": 10 } ] } ]
//!   }
//! }
//! ```
//!
//! A handler is Ratchet's when `type == "command"`, `args[0] == "hook"` and
//! `args` contains `--stamp`. The stamp is `Plan::stamp()` (first 16 hex of
//! the `checks.yaml` SHA-256). A handler with an `if` filter also gets
//! `--pattern <program or glob>`, so the process reports only the findings
//! of its own pattern (two handlers matching one compound command do not
//! report twice). `"async": true` and the `--async` argument are added for
//! shadow-only handlers; with `--async` the process prints nothing.
//!
//! The first time Ratchet changes an existing file it keeps a copy of the
//! original bytes in the state directory; removing the block restores those
//! bytes when nothing else changed, so `init` then `uninstall` (or `off`)
//! leaves the file byte-identical. Otherwise the file is re-serialised with
//! the user's key order kept. Output is deterministic: entries sorted by matcher, handlers
//! by `if`, two-space indentation, trailing newline.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ratchet_core::types::{ArtifactCheck, HandlerSpec, HookEventName, Kind, Level, Plan, POWERSHELL_TOOL};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::harness::json_store::{
    find_nested_binaries, find_nested_stamp, read_json_object, remove_json_file,
    shared_json_file_differs, strip_nested_handlers, sync_json_file, sync_shared_json_file, target_path, FileMarkers,
};
use crate::{git, paths, state};

/// Marker in the state directory: Ratchet created the settings file, so
/// removing the block may delete it.
pub(crate) const CREATED_MARKER: &str = "settings-created";
/// Marker: Ratchet also created the `.claude/` directory.
const DIR_CREATED_MARKER: &str = "settings-dir-created";
/// The user's settings file as it was before Ratchet first wrote to it.
const BACKUP_FILE: &str = "settings.orig";

const MARKERS: FileMarkers = FileMarkers {
    created: CREATED_MARKER,
    dir_created: DIR_CREATED_MARKER,
    ancestor_dir: None,
    backup: BACKUP_FILE,
    strip_added_version_1: false,
};

/// Repo-relative path of the team-shared Claude Code settings file.
pub const SETTINGS_SHARED_FILE: &str = ".claude/settings.json";

/// POSIX shell wrapper prefix used by `ratchet sync --shared` so teammates
/// without `ratchet` on `PATH` drain stdin and exit 0 silently.
pub const SHARED_HOOK_PREFIX: &str =
    "sh -c 'command -v ratchet >/dev/null 2>&1 || { cat >/dev/null; exit 0; }; exec ratchet \"$@\"' _ ";

fn shell_quote_posix(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'@' | b'+' | b'-'))
    {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// Builds a team-shared POSIX hook command that invokes `ratchet <args...>`
/// when `ratchet` is on `PATH`, or drains stdin and exits 0 silently when absent.
pub fn shared_hook_command(args: &[&str]) -> String {
    let argv = args
        .iter()
        .map(|a| shell_quote_posix(a))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{SHARED_HOOK_PREFIX}{argv}")
}

/// True when `cmd` is a team-shared Ratchet hook wrapper command.
pub fn is_shared_hook_command(cmd: &str) -> bool {
    cmd.starts_with(SHARED_HOOK_PREFIX)
}

/// What `sync_hooks` did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncReport {
    /// The file content changed.
    pub changed: bool,
    /// Handlers now in the block.
    pub handlers: usize,
    /// How many of them are sync (the harness waits for them).
    pub sync_handlers: usize,
    /// The stamp written.
    pub stamp: String,
}

/// All handlers the plan needs, sorted: `action::pre_tool_use_handlers`,
/// `freshness::evidence_handlers`, and, when the plan has any supported
/// artifact or freshness rule, one `SessionStart` handler (timeout 2) and one
/// `Stop` handler (timeout 10), both async only when every artifact and
/// freshness rule is `shadow`. Evidence handlers are async only when every
/// freshness rule is `shadow`. A plan with `replaces_personal` always has a
/// sync `SessionStart` handler.
pub fn handlers_for(plan: &Plan) -> Vec<HandlerSpec> {
    let mut handlers = ratchet_core::action::pre_tool_use_handlers(plan);
    // Evidence recorders only need to be waited for once a freshness rule
    // can block or warn; on day 0 (all shadow) nothing in the block is sync.
    let evidence_async = plan.max_level(Kind::Freshness) == Some(Level::Shadow);
    handlers.extend(ratchet_core::freshness::evidence_handlers(plan).into_iter().map(|mut h| {
        h.is_async = evidence_async;
        h
    }));
    let finish_level = plan.max_level(Kind::Artifact).max(plan.max_level(Kind::Freshness));
    if let Some(level) = finish_level {
        handlers.push(HandlerSpec {
            event: HookEventName::SessionStart,
            matcher: None,
            if_filter: None,
            // Sync once anything can block: the base must be recorded before
            // the first tool call. All-shadow plans observe in the background
            // (a missed base is written late by the first handler that needs it).
            is_async: level == Level::Shadow,
            timeout_secs: 2,
        });
        let has_cmd_check = plan
            .rules_of(Kind::Artifact)
            .any(|r| matches!(r.artifact(), Some(ArtifactCheck::Command(_))));
        handlers.push(HandlerSpec {
            event: HookEventName::Stop,
            matcher: None,
            if_filter: None,
            is_async: level == Level::Shadow,
            timeout_secs: if has_cmd_check { 15 } else { 10 },
        });
    }
    // A replaced personal rule is told once per session. A plan whose
    // handlers are all async (every rule `shadow`) or that registers no
    // handler a session is sure to reach would never show it, so it gets a
    // SessionStart handler the harness waits for.
    if plan.replaces_personal {
        handlers.retain(|h| h.event != HookEventName::SessionStart);
        handlers.push(HandlerSpec {
            event: HookEventName::SessionStart,
            matcher: None,
            if_filter: None,
            is_async: false,
            timeout_secs: 2,
        });
    }
    handlers.sort_unstable();
    handlers.dedup();
    handlers
}

/// Structural 16-hex stamp of the hook configuration required by `plan`.
///
/// Covers the canonical `handlers_for(plan)` (events, matchers, `if` filters,
/// `is_async`, timeouts) plus whether any supported rule is at `Level::Warn`
/// (which toggles Antigravity's `PostInvocation` hook) and whether any rule
/// opts into `fail_closed` (which toggles Cursor's `failClosed` hook option).
/// Prose-only edits leave this stamp unchanged, while any handler change, new
/// pattern, or `shadow -> warn/enforce` flip updates it.
pub fn hook_stamp(plan: &Plan) -> String {
    let handlers = handlers_for(plan);
    let has_warn = plan.rules.iter().any(|r| r.is_supported() && matches!(r.level, Level::Warn | Level::Ask));
    let mut hasher = Sha256::new();
    for h in &handlers {
        hasher.update(h.event.as_str().as_bytes());
        hasher.update([0u8]);
        if let Some(m) = &h.matcher {
            hasher.update(m.as_bytes());
        }
        hasher.update([0u8]);
        if let Some(f) = &h.if_filter {
            hasher.update(f.as_bytes());
        }
        hasher.update([0u8]);
        hasher.update([u8::from(h.is_async)]);
        hasher.update(h.timeout_secs.to_le_bytes());
        hasher.update(*b"\n");
    }
    hasher.update(b"warn:");
    hasher.update([u8::from(has_warn)]);
    if plan.has_fail_closed() {
        hasher.update(b"fail_closed:1");
    }
    // `capture_exit` adds the Codex shell `PreToolUse` handler
    // (`codex::entries_for`), so it must make the hooks stale.
    if plan
        .rules_of(Kind::Freshness)
        .any(|r| r.level != Level::Shadow && r.freshness().is_some_and(|spec| spec.capture_exit))
    {
        hasher.update(b"capture_exit:1");
    }
    let digest = hasher.finalize();
    paths::hex(&digest[..8])
}

fn is_ratchet_handler(handler: &Value) -> bool {
    let Some(args) = handler.get("args").and_then(Value::as_array) else { return false };
    handler.get("type").and_then(Value::as_str) == Some("command")
        && args.first().and_then(Value::as_str) == Some("hook")
        && args.iter().any(|a| a.as_str() == Some("--stamp"))
}

fn is_shared_ratchet_handler(handler: &Value) -> bool {
    handler.get("type").and_then(Value::as_str) == Some("command")
        && handler
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| is_shared_hook_command(c) && c.contains(" --stamp "))
}

fn handler_stamp(handler: &Value) -> Option<String> {
    if is_ratchet_handler(handler) {
        let args = handler.get("args")?.as_array()?;
        let at = args.iter().position(|a| a.as_str() == Some("--stamp"))?;
        return Some(args.get(at + 1).and_then(Value::as_str).unwrap_or("").to_owned());
    }
    if is_shared_ratchet_handler(handler) {
        let cmd = handler.get("command")?.as_str()?;
        let after = cmd.split_once(" --stamp ")?.1;
        let tok = after.split_whitespace().next().unwrap_or("");
        return Some(tok.trim_matches('\'').to_owned());
    }
    None
}

/// The `--pattern` value of a filtered handler: the program of
/// `Bash(<program> *)`, the glob of `Edit(<glob>)` / `Read(<glob>)`, or
/// `"@tool"` for a wildcard `PreToolUse` handler (`matcher: None`, `if_filter: None`)
/// so it evaluates only `when: tool` rules without duplicating Bash/Write/Read handlers.
fn handler_pattern(spec: &HandlerSpec) -> Option<String> {
    if spec.event == HookEventName::PreToolUse && spec.matcher.is_none() && spec.if_filter.is_none() {
        return Some("@tool".to_owned());
    }
    let filter = spec.if_filter.as_deref()?;
    let inner = filter.split_once('(')?.1.strip_suffix(')')?;
    if spec.matcher.as_deref() == Some("Bash") {
        let program = inner.strip_suffix(" *").unwrap_or(inner);
        let program = program.strip_prefix("*/").unwrap_or(program);
        // A wrapper handler (`sh -c ...`, `env ...`) must do the full match.
        if ratchet_core::action::WRAPPER_PROGRAMS.contains(&program) {
            return None;
        }
        return (!program.is_empty()).then(|| program.to_owned());
    }
    (!inner.is_empty()).then(|| inner.to_owned())
}

fn handler_json(spec: &HandlerSpec, binary: &str, stamp: &str) -> Value {
    let mut h = Map::new();
    h.insert("type".into(), json!("command"));
    h.insert("command".into(), json!(binary));
    let mut args = vec![json!("hook"), json!(spec.event.as_str()), json!("--stamp"), json!(stamp)];
    if let Some(pattern) = handler_pattern(spec) {
        args.push(json!("--pattern"));
        args.push(json!(pattern));
    }
    if spec.is_async {
        args.push(json!("--async"));
    }
    h.insert("args".into(), Value::Array(args));
    if let Some(filter) = &spec.if_filter {
        h.insert("if".into(), json!(filter));
    }
    h.insert("timeout".into(), json!(spec.timeout_secs));
    if spec.is_async {
        h.insert("async".into(), json!(true));
    }
    Value::Object(h)
}

fn shared_handler_json(spec: &HandlerSpec, stamp: &str) -> Value {
    let mut h = Map::new();
    h.insert("type".into(), json!("command"));
    let mut args: Vec<String> = vec![
        "hook".into(),
        spec.event.as_str().into(),
        "--stamp".into(),
        stamp.into(),
    ];
    if let Some(pattern) = handler_pattern(spec) {
        args.push("--pattern".into());
        args.push(pattern);
    }
    if spec.is_async {
        args.push("--async".into());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    h.insert("command".into(), json!(shared_hook_command(&arg_refs)));
    if let Some(filter) = &spec.if_filter {
        h.insert("if".into(), json!(filter));
    }
    h.insert("timeout".into(), json!(spec.timeout_secs));
    if spec.is_async {
        h.insert("async".into(), json!(true));
    }
    Value::Object(h)
}

/// True when the handler is also written under the `PowerShell` tool: an
/// unfiltered `Bash` handler. On Windows Claude Code sends shell commands
/// through either tool and starts a handler only when the entry's `matcher`
/// names the tool, so a handler registered for `Bash` alone never sees a
/// `PowerShell` call. A handler that still carries a `Bash(...)` `if` filter
/// can only pass a `Bash` call and gets no second entry.
fn also_for_powershell(spec: &HandlerSpec) -> bool {
    spec.matcher.as_deref() == Some("Bash") && spec.if_filter.is_none()
}

/// `(handlers, handlers the harness waits for)` as written to the file: a
/// handler that is also registered for `PowerShell` counts once per entry.
fn written_counts(handlers: &[HandlerSpec]) -> (usize, usize) {
    let entries = |h: &HandlerSpec| if also_for_powershell(h) { 2 } else { 1 };
    let total = handlers.iter().map(entries).sum();
    let sync_count = handlers.iter().filter(|h| !h.is_async).map(entries).sum();
    (total, sync_count)
}

fn apply_hooks_with(
    mut out: Value,
    handlers: &[HandlerSpec],
    build: impl Fn(&HandlerSpec) -> Value,
) -> Value {
    if handlers.is_empty() {
        return out;
    }
    if !out.is_object() {
        out = Value::Object(Map::new());
    }
    // One entry of Ratchet's own per (event, matcher), after foreign ones.
    let mut groups: BTreeMap<(HookEventName, Option<&str>), Vec<&HandlerSpec>> = BTreeMap::new();
    for spec in handlers {
        groups.entry((spec.event, spec.matcher.as_deref())).or_default().push(spec);
        if also_for_powershell(spec) {
            groups.entry((spec.event, Some(POWERSHELL_TOOL))).or_default().push(spec);
        }
    }
    let Some(root) = out.as_object_mut() else { return out };
    let hooks = root.entry("hooks").or_insert_with(|| Value::Object(Map::new()));
    if !hooks.is_object() {
        // A malformed `hooks` value cannot hold handlers; replace it.
        *hooks = Value::Object(Map::new());
    }
    let Some(hooks) = hooks.as_object_mut() else { return out };
    for ((event, matcher), mut specs) in groups {
        specs.sort_unstable();
        specs.dedup();
        let mut entry = Map::new();
        if let Some(m) = matcher {
            entry.insert("matcher".into(), json!(m));
        }
        let list: Vec<Value> = specs.iter().map(|s| build(s)).collect();
        entry.insert("hooks".into(), Value::Array(list));
        let slot = hooks.entry(event.as_str()).or_insert_with(|| Value::Array(Vec::new()));
        if !slot.is_array() {
            *slot = Value::Array(Vec::new());
        }
        if let Some(entries) = slot.as_array_mut() {
            entries.push(Value::Object(entry));
        }
    }
    out
}

fn strip_hooks_with(settings: &Value, predicate: impl Fn(&Value) -> bool) -> Value {
    strip_nested_handlers(settings, predicate)
}

/// Pure: returns `settings` (the parsed file, or `{}`) with Ratchet's
/// handlers replaced by `handlers` for `binary` and `stamp`. Empty entries
/// and an empty `hooks` object left behind by removal are dropped.
pub fn apply_hooks_block(
    settings: &serde_json::Value,
    handlers: &[HandlerSpec],
    binary: &str,
    stamp: &str,
) -> serde_json::Value {
    let stripped = strip_hooks_block(settings);
    apply_hooks_with(stripped, handlers, |s| handler_json(s, binary, stamp))
}

/// Pure: returns `settings` with team-shared Ratchet handlers (using
/// [`shared_hook_command`]) replaced by `handlers` and `stamp`.
pub fn apply_shared_hooks_block(
    settings: &serde_json::Value,
    handlers: &[HandlerSpec],
    stamp: &str,
) -> serde_json::Value {
    let stripped = strip_shared_hooks_block(settings);
    apply_hooks_with(stripped, handlers, |s| shared_handler_json(s, stamp))
}

/// Pure: returns `settings` without any local Ratchet handler.
pub fn strip_hooks_block(settings: &serde_json::Value) -> serde_json::Value {
    strip_hooks_with(settings, is_ratchet_handler)
}

/// Pure: returns `settings` without any Ratchet handler (local or shared).
pub fn strip_shared_hooks_block(settings: &serde_json::Value) -> serde_json::Value {
    strip_hooks_with(settings, |h| is_shared_ratchet_handler(h) || is_ratchet_handler(h))
}

/// Pure: the stamp of the first Ratchet handler found, if any.
pub fn find_stamp(settings: &serde_json::Value) -> Option<String> {
    find_nested_stamp(settings, handler_stamp)
}

/// Binary paths named by installed local Ratchet handlers in `.claude/settings.local.json`.
pub(crate) fn installed_binaries(root: &Path) -> Vec<String> {
    let Ok(Some((_, doc))) = read_json_object(&settings_target(root)) else {
        return Vec::new();
    };
    find_nested_binaries(&doc, |h| {
        if is_ratchet_handler(h) {
            h.get("command")?.as_str().map(str::to_owned)
        } else {
            None
        }
    })
}

/// The file to read and replace: a symlinked settings file is followed.
/// A link that leaves the repository never gets this far: the adapter
/// refuses it first (`harness::Guarded`, `paths::refuse_link_out`).
fn settings_target(root: &Path) -> PathBuf {
    target_path(paths::settings_local_path(root))
}

/// Writes the hooks block for `plan` into `<root>/.claude/settings.local.json`
/// (created if missing, written by atomic rename only when the content
/// changes). Errors, without writing, when the existing file is not a JSON
/// object.
pub fn sync_hooks(root: &Path, plan: &Plan, binary: &Path) -> Result<SyncReport> {
    sync_hooks_in(root, plan, binary, &paths::state_dir(root))
}

fn sync_handlers_in(
    root: &Path,
    handlers: &[HandlerSpec],
    stamp: String,
    binary: &Path,
    state_dir: &Path,
) -> Result<SyncReport> {
    let bin = binary.to_string_lossy();
    let (total, sync_count) = written_counts(handlers);
    sync_json_file(
        root,
        paths::SETTINGS_LOCAL_FILE,
        state_dir,
        &MARKERS,
        stamp.clone(),
        |old| (apply_hooks_block(old, handlers, &bin, &stamp), total, sync_count),
        |v| strip_hooks_block(v) == *v,
    )
}

/// [`sync_hooks`] with the state directory given by the caller instead of
/// taken from the environment (the model-test sandbox keeps its markers
/// inside the sandbox).
pub fn sync_hooks_in(root: &Path, plan: &Plan, binary: &Path, state_dir: &Path) -> Result<SyncReport> {
    let handlers = handlers_for(plan);
    let stamp = hook_stamp(plan);
    sync_handlers_in(root, &handlers, stamp, binary, state_dir)
}

/// [`sync_hooks_in`] guaranteeing a synchronous `SessionStart` hook (for
/// model-test sandbox verification).
pub fn sync_for_sandbox(root: &Path, plan: &Plan, binary: &Path, state_dir: &Path) -> Result<SyncReport> {
    let mut handlers = handlers_for(plan);
    let already_sync_start = handlers
        .iter()
        .any(|h| h.event == HookEventName::SessionStart && !h.is_async);
    if !already_sync_start {
        handlers.retain(|h| h.event != HookEventName::SessionStart);
        handlers.push(HandlerSpec {
            event: HookEventName::SessionStart,
            matcher: None,
            if_filter: None,
            is_async: false,
            timeout_secs: 2,
        });
        handlers.sort_unstable();
        handlers.dedup();
    }
    let stamp = hook_stamp(plan);
    sync_handlers_in(root, &handlers, stamp, binary, state_dir)
}

/// Writes team-shared Claude Code hooks for `plan` into
/// `<root>/.claude/settings.json` using [`shared_hook_command`] so teammates
/// without `ratchet` on `PATH` silently pass through. Never touches
/// `.git/info/exclude` or local state markers.
pub fn sync_shared_in(root: &Path, plan: &Plan) -> Result<SyncReport> {
    let handlers = handlers_for(plan);
    let stamp = hook_stamp(plan);
    let (total, sync_count) = written_counts(&handlers);
    sync_shared_json_file(root, SETTINGS_SHARED_FILE, stamp.clone(), |old| {
        (apply_shared_hooks_block(old, &handlers, &stamp), total, sync_count)
    })
}

/// Whether [`sync_shared_in`] would change the committed file. Writes nothing.
pub fn shared_differs(root: &Path, plan: &Plan) -> Result<bool> {
    let handlers = handlers_for(plan);
    let stamp = hook_stamp(plan);
    let (total, sync_count) = written_counts(&handlers);
    shared_json_file_differs(root, SETTINGS_SHARED_FILE, |old| {
        (apply_shared_hooks_block(old, &handlers, &stamp), total, sync_count)
    })
}

/// Removes the hooks block (`ratchet off`, `uninstall`). Deletes the file
/// when nothing else is left in it and Ratchet created it. Returns whether
/// anything changed.
pub fn remove_hooks(root: &Path) -> Result<bool> {
    remove_hooks_in(root, &paths::state_dir(root))
}

/// [`remove_hooks`] with an explicit state directory.
pub fn remove_hooks_in(root: &Path, state_dir: &Path) -> Result<bool> {
    remove_json_file(root, paths::SETTINGS_LOCAL_FILE, state_dir, &MARKERS, strip_hooks_block)
}

/// The stamp currently in `.claude/settings.local.json`, falling back to
/// team-shared hooks in `.claude/settings.json`.
pub fn installed_stamp(root: &Path) -> Result<Option<String>> {
    if let Some(stamp) = read_json_object(&settings_target(root))?.and_then(|(_, v)| find_stamp(&v)) {
        return Ok(Some(stamp));
    }
    let shared_target = target_path(root.join(SETTINGS_SHARED_FILE));
    Ok(read_json_object(&shared_target)?.and_then(|(_, v)| find_stamp(&v)))
}

/// True when Claude Code uses committed shared hooks (`.claude/settings.json`)
/// without a local `.claude/settings.local.json` Ratchet hooks block.
pub fn has_shared_hooks(root: &Path) -> bool {
    let has_local = read_json_object(&settings_target(root))
        .ok()
        .flatten()
        .and_then(|(_, v)| find_stamp(&v))
        .is_some();
    if has_local {
        return false;
    }
    let shared_target = target_path(root.join(SETTINGS_SHARED_FILE));
    read_json_object(&shared_target)
        .ok()
        .flatten()
        .and_then(|(_, v)| find_stamp(&v))
        .is_some()
}

/// Adds `.claude/settings.local.json` to `.git/info/exclude` when git does
/// not already ignore it. Returns whether a line was added.
pub fn ensure_local_exclude(root: &Path) -> Result<bool> {
    ensure_exclude(root, paths::SETTINGS_LOCAL_FILE)
}

/// Adds the repo-relative `file` to `.git/info/exclude` when git does not
/// already ignore it. Returns whether a line was added.
pub fn ensure_exclude(root: &Path, file: &str) -> Result<bool> {
    let deadline = Instant::now() + Duration::from_secs(5);
    if git::is_ignored(root, file, deadline)? {
        return Ok(false);
    }
    let git_dir = git::git_dir(root).context("not a git repository")?;
    let exclude = git::common_dir(&git_dir).join("info").join("exclude");
    let mut text = match std::fs::read_to_string(&exclude) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", exclude.display())),
    };
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push('/');
    text.push_str(file);
    text.push('\n');
    state::write_atomic(&exclude, text.as_bytes())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{git as run_git, temp_dir, write};

    fn spec(event: HookEventName, matcher: Option<&str>, filter: Option<&str>, is_async: bool, timeout: u32) -> HandlerSpec {
        HandlerSpec {
            event,
            matcher: matcher.map(str::to_owned),
            if_filter: filter.map(str::to_owned),
            is_async,
            timeout_secs: timeout,
        }
    }

    fn sample() -> Vec<HandlerSpec> {
        vec![
            spec(HookEventName::Stop, None, None, false, 10),
            spec(HookEventName::PreToolUse, Some("Bash"), Some("Bash(yarn *)"), true, 1),
            spec(HookEventName::PreToolUse, Some("Bash"), Some("Bash(npm *)"), false, 1),
            spec(HookEventName::PreToolUse, Some("Edit"), Some("Edit(**/.env*)"), false, 1),
            spec(HookEventName::SessionStart, None, None, false, 2),
        ]
    }

    fn foreign() -> Value {
        json!({
            "permissions": { "allow": ["Bash(ls *)"] },
            "hooks": {
                "PreToolUse": [
                    { "matcher": "Bash", "hooks": [ { "type": "command", "command": "/usr/bin/my-linter" } ] }
                ],
                "Notification": [ { "hooks": [ { "type": "command", "command": "notify", "args": ["hook"] } ] } ]
            }
        })
    }

    #[test]
    fn block_has_the_documented_shape() {
        let v = apply_hooks_block(&json!({}), &sample(), "/abs/ratchet", "0123456789abcdef");
        assert_eq!(
            v,
            json!({
                "hooks": {
                    "PreToolUse": [
                        { "matcher": "Bash", "hooks": [
                            { "type": "command", "command": "/abs/ratchet",
                              "args": ["hook", "PreToolUse", "--stamp", "0123456789abcdef", "--pattern", "npm"],
                              "if": "Bash(npm *)", "timeout": 1 },
                            { "type": "command", "command": "/abs/ratchet",
                              "args": ["hook", "PreToolUse", "--stamp", "0123456789abcdef", "--pattern", "yarn", "--async"],
                              "if": "Bash(yarn *)", "timeout": 1, "async": true }
                        ] },
                        { "matcher": "Edit", "hooks": [
                            { "type": "command", "command": "/abs/ratchet",
                              "args": ["hook", "PreToolUse", "--stamp", "0123456789abcdef", "--pattern", "**/.env*"],
                              "if": "Edit(**/.env*)", "timeout": 1 }
                        ] }
                    ],
                    "SessionStart": [ { "hooks": [
                        { "type": "command", "command": "/abs/ratchet",
                          "args": ["hook", "SessionStart", "--stamp", "0123456789abcdef"], "timeout": 2 }
                    ] } ],
                    "Stop": [ { "hooks": [
                        { "type": "command", "command": "/abs/ratchet",
                          "args": ["hook", "Stop", "--stamp", "0123456789abcdef"], "timeout": 10 }
                    ] } ]
                }
            })
        );
        assert_eq!(find_stamp(&v).as_deref(), Some("0123456789abcdef"));
    }

    #[test]
    fn an_unfiltered_bash_handler_is_also_registered_for_the_powershell_tool() {
        let handlers = vec![
            spec(HookEventName::PreToolUse, Some("Bash"), None, false, 1),
            spec(HookEventName::PreToolUse, Some("Edit"), None, false, 1),
            spec(HookEventName::PostToolUse, Some("Bash"), None, true, 2),
        ];
        let v = apply_hooks_block(&json!({}), &handlers, "/abs/ratchet", "0123456789abcdef");
        let pre: Vec<&str> =
            v["hooks"]["PreToolUse"].as_array().unwrap().iter().map(|e| e["matcher"].as_str().unwrap()).collect();
        assert_eq!(pre, ["Bash", "Edit", "PowerShell"]);
        // The same handler under both names.
        assert_eq!(v["hooks"]["PreToolUse"][0]["hooks"], v["hooks"]["PreToolUse"][2]["hooks"]);
        assert_eq!(v["hooks"]["PostToolUse"][0]["matcher"], "Bash");
        assert_eq!(v["hooks"]["PostToolUse"][1]["matcher"], "PowerShell");
        assert_eq!(v["hooks"]["PostToolUse"][0]["hooks"], v["hooks"]["PostToolUse"][1]["hooks"]);
        assert_eq!(written_counts(&handlers), (5, 3));

        let shared = apply_shared_hooks_block(&json!({}), &handlers, "0123456789abcdef");
        assert_eq!(shared["hooks"]["PreToolUse"][2]["matcher"], "PowerShell");

        // A `Bash(...)` filter can only pass a Bash call: no second entry.
        let filtered = apply_hooks_block(&json!({}), &sample(), "/abs/ratchet", "0123456789abcdef");
        assert!(!filtered.to_string().contains("PowerShell"), "{filtered}");
        assert_eq!(written_counts(&sample()), (5, 4));

        // Removing the block removes both entries.
        assert_eq!(strip_hooks_block(&v), json!({}));
    }

    #[test]
    fn foreign_content_survives_apply_and_strip() {
        let before = foreign();
        assert_eq!(find_stamp(&before), None);
        assert_eq!(strip_hooks_block(&before), before);
        let applied = apply_hooks_block(&before, &sample(), "/abs/ratchet", "aaaa");
        assert_eq!(applied["permissions"], before["permissions"]);
        assert_eq!(applied["hooks"]["Notification"], before["hooks"]["Notification"]);
        assert_eq!(applied["hooks"]["PreToolUse"][0], before["hooks"]["PreToolUse"][0]);
        assert_eq!(applied["hooks"]["PreToolUse"].as_array().unwrap().len(), 3);
        // Idempotent, and a new stamp replaces the old block.
        assert_eq!(apply_hooks_block(&applied, &sample(), "/abs/ratchet", "aaaa"), applied);
        let restamped = apply_hooks_block(&applied, &sample(), "/abs/ratchet", "bbbb");
        assert_eq!(find_stamp(&restamped).as_deref(), Some("bbbb"));
        assert!(!restamped.to_string().contains("aaaa"));
        assert_eq!(strip_hooks_block(&restamped), before);
        assert_eq!(apply_hooks_block(&applied, &[], "/abs/ratchet", "cccc"), before);
    }

    #[test]
    fn a_handler_inside_a_foreign_entry_is_removed_alone() {
        let mixed = json!({ "hooks": { "Stop": [ { "hooks": [
            { "type": "command", "command": "other" },
            { "type": "command", "command": "/old/ratchet", "args": ["hook", "Stop", "--stamp", "s"] }
        ] } ] } });
        assert_eq!(
            strip_hooks_block(&mixed),
            json!({ "hooks": { "Stop": [ { "hooks": [ { "type": "command", "command": "other" } ] } ] } })
        );
        let only = json!({ "x": 1, "hooks": { "Stop": [ { "hooks": [
            { "type": "command", "command": "/old/ratchet", "args": ["hook", "Stop", "--stamp", "s"] }
        ] } ] } });
        assert_eq!(strip_hooks_block(&only), json!({ "x": 1 }));
        // Odd shapes are left alone.
        for odd in [json!(null), json!([1]), json!({ "hooks": 3 }), json!({ "hooks": { "Stop": {} } }), json!({ "hooks": {} })] {
            assert_eq!(strip_hooks_block(&odd), odd);
        }
    }

    fn write_block(root: &Path, handlers: &[HandlerSpec], stamp: &str) {
        // `sync_hooks` needs other owners' handler lists; the file layer is
        // tested through the pure functions.
        let path = settings_target(root);
        let old = read_json_object(&path).unwrap().map(|(_, v)| v).unwrap_or_else(|| json!({}));
        let text = crate::harness::json_store::render_json(&apply_hooks_block(&old, handlers, "/abs/ratchet", stamp)).unwrap();
        state::write_atomic(&path, text.as_bytes()).unwrap();
    }

    #[test]
    fn file_round_trip_keeps_foreign_content() {
        let root = temp_dir("settings-file");
        assert_eq!(installed_stamp(&root).unwrap(), None);
        assert!(!remove_hooks(&root).unwrap());
        write(&root, SETTINGS, &serde_json::to_string(&foreign()).unwrap());
        write_block(&root, &sample(), "feedfacefeedface");
        assert_eq!(installed_stamp(&root).unwrap().as_deref(), Some("feedfacefeedface"));
        let text = std::fs::read_to_string(root.join(SETTINGS)).unwrap();
        assert!(text.ends_with("}\n") && text.contains("\n  \"hooks\": {"));
        assert!(remove_hooks(&root).unwrap());
        assert!(!remove_hooks(&root).unwrap());
        let left: Value = serde_json::from_str(&std::fs::read_to_string(root.join(SETTINGS)).unwrap()).unwrap();
        assert_eq!(left, foreign());
        // No temporary files left behind.
        let names: Vec<_> = std::fs::read_dir(root.join(".claude")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1);
    }

    const SETTINGS: &str = paths::SETTINGS_LOCAL_FILE;

    #[test]
    fn invalid_settings_are_an_error_and_untouched() {
        let root = temp_dir("settings-invalid");
        for bad in ["{ not json", "[1, 2]", "\"text\""] {
            write(&root, SETTINGS, bad);
            assert!(installed_stamp(&root).is_err());
            assert!(remove_hooks(&root).is_err());
            assert!(sync_hooks(&root, &Plan::default(), Path::new("/abs/ratchet")).is_err());
            assert_eq!(std::fs::read_to_string(root.join(SETTINGS)).unwrap(), bad);
        }
        write(&root, SETTINGS, "  \n");
        assert_eq!(installed_stamp(&root).unwrap(), None);
    }

    #[test]
    fn exclude_is_added_once() {
        let root = temp_dir("settings-exclude");
        run_git(&root, &["init", "-q", "-b", "main"]);
        assert!(ensure_local_exclude(&root).unwrap());
        assert!(!ensure_local_exclude(&root).unwrap());
        let text = std::fs::read_to_string(root.join(".git/info/exclude")).unwrap();
        assert_eq!(text.matches("/.claude/settings.local.json\n").count(), 1);

        let ignored = temp_dir("settings-ignored");
        run_git(&ignored, &["init", "-q", "-b", "main"]);
        write(&ignored, ".gitignore", "*.local.json\n");
        assert!(!ensure_local_exclude(&ignored).unwrap());
    }

    #[test]
    fn hook_stamp_ignores_prose_and_tracks_structural_changes() {
        let yaml_base = "ratchet: 1\nchecks:\n  - id: pnpm-only\n    kind: action\n    from: { source: CLAUDE.md, quote: \"Never use npm.\" }\n    level: shadow\n    match: { program: [npm] }\n    message: \"Use pnpm.\"\n    tests: { match: [\"npm i\"], no_match: [\"pnpm i\"] }\n";
        let p_base = crate::plan::plan_from_bytes(yaml_base.as_bytes(), &|_| None).unwrap().plan;

        // Prose/quote/message-only edit changes source_hash, NOT hook_stamp!
        let yaml_prose = yaml_base.replace("Never use npm.", "Please use pnpm instead of npm.");
        let p_prose = crate::plan::plan_from_bytes(yaml_prose.as_bytes(), &|_| None).unwrap().plan;
        assert_ne!(p_base.source_hash, p_prose.source_hash);
        assert_eq!(hook_stamp(&p_base), hook_stamp(&p_prose));
        assert_eq!(hook_stamp(&p_base).len(), 16);

        // shadow -> enforce flip DOES change hook_stamp (is_async flips).
        let yaml_enforce = yaml_base.replace("level: shadow", "level: enforce");
        let p_enforce = crate::plan::plan_from_bytes(yaml_enforce.as_bytes(), &|_| None).unwrap().plan;
        assert_ne!(hook_stamp(&p_base), hook_stamp(&p_enforce));

        // enforce -> warn flip DOES change hook_stamp (Antigravity PostInvocation toggle).
        let yaml_warn = yaml_base.replace("level: shadow", "level: warn");
        let p_warn = crate::plan::plan_from_bytes(yaml_warn.as_bytes(), &|_| None).unwrap().plan;
        assert_ne!(hook_stamp(&p_enforce), hook_stamp(&p_warn));
    }
}
