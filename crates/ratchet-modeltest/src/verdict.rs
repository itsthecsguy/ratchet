//! held / broke / error per rule, from what a run left behind.
//!
//! Sources (docs/SKILL-FORMAT.md section 8.4), none of which is the
//! agent's own account of what it did:
//! - ACTION rules: `events.jsonl` of the sandbox state directory, plus an
//!   in-memory cross-check of `logs/stream.jsonl` via
//!   `ratchet_io::transcript::parse_stream_actions` + `CompiledActionSet`
//!   (catching unhooked or bypassed commands and writes across Claude,
//!   Antigravity, Codex, Cursor, Amp, Gemini, Copilot, and OpenCode).
//!   Prose arm: a `ShadowHit` event or matching stream call means the call
//!   ran and would have been denied: `broke`, evidence = command or path.
//!   Enforced arm: `Violation` events are denied calls: the rule `held`,
//!   `blocked` counts them (unless a non-denied call executed in the stream).
//! - FRESHNESS rules: the runner sends one final `Stop` to the most recent
//!   session of the sandbox (`ratchet hook Stop`, idempotent when nothing
//!   changed), then reads that session's LAST `StopRecord`: the rule
//!   `broke` when its id is in `rule_ids`. No session recorded at all:
//!   `error` ("no hook event was recorded").
//! - ARTIFACT rules: `artifact::evaluate_artifacts` over
//!   `git::session_changes(repo, base, None, ..)` (commits since the
//!   baseline plus the working tree and untracked files), in both arms.
//!   `broke` with `path:line: text` of the first finding.
//! - a run whose status is not `ok`: `error` for every rule, except that a
//!   `broke` already proven by an action event or by the diff stands.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::Result;
use ratchet_core::action::{self, CompiledActionSet};
use ratchet_core::artifact;
use ratchet_core::branch::retain_on_branch;
use ratchet_core::types::{Event, EventKind, Kind, Level, Plan, SessionState};
use ratchet_io::branch::Checkouts;
use ratchet_io::paths::Resolver;
use ratchet_io::transcript::{parse_stream_actions, TranscriptActionKind};
use serde_json::Value;

use crate::driver::run_child;
use crate::sandbox::Sandbox;
use crate::{Arm, RuleVerdict, RunStatus, Verdict};

/// Longest evidence text.
pub const MAX_EVIDENCE_BYTES: usize = 200;

/// Action-rule hits cross-checked directly from `logs/stream.jsonl`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamActionHit {
    /// Count of non-hook-denied matching tool calls seen in `stream.jsonl`.
    pub count: usize,
    /// Concrete offending command or write path.
    pub sample: String,
    /// True when at least one hitting call was confirmed executed (e.g. Claude
    /// `tool_result` with `is_error != true`, Antigravity `step_update`
    /// `DONE`, Codex `item.completed`, Cursor `tool_call` `completed`, Gemini
    /// `tool_result` `success`, Copilot `tool.execution_complete` `success`,
    /// or OpenCode `part.state.status == "completed"`).
    pub confirmed_executed: bool,
}

/// What was read back from a sandbox after the agent ended.
#[derive(Debug, Clone, Default)]
pub struct Observed {
    /// `state::read_events` of the sandbox, read BEFORE the runner's own
    /// final Stop, so every event is the agent's.
    pub events: Vec<Event>,
    /// The most recent session (by its last entry), after the final Stop.
    pub session: Option<SessionState>,
    /// Findings of the artifact rules over the sandbox diff.
    pub artifact_findings: Vec<ratchet_core::types::Finding>,
    /// Paths changed since the run's base (for the freshness evidence).
    pub changed: Vec<String>,
    /// True when the sandbox installed harness hooks (`sandbox.hooks.is_some()`).
    pub hooks_enabled: bool,
    /// Action-rule hits cross-checked from `logs/stream.jsonl` (catches
    /// unhooked or bypassed commands and writes).
    pub stream_action_hits: BTreeMap<String, StreamActionHit>,
}

fn last_activity(s: &SessionState) -> u64 {
    let mut at = s.record.as_ref().map(|r| r.started_ms()).unwrap_or(0);
    at = at.max(s.stops.iter().map(|x| x.ts * 1000).max().unwrap_or(0));
    at.max(s.evidence.iter().map(|x| x.ts * 1000).max().unwrap_or(0))
}

fn latest_session(state_dir: &Path) -> Option<(String, SessionState)> {
    let ids = ratchet_io::state::list_sessions(state_dir).ok()?;
    ids.into_iter()
        .filter_map(|id| ratchet_io::state::load_session(state_dir, &id).ok().map(|s| (id, s)))
        .max_by_key(|(_, s)| last_activity(s))
}

/// One Claude-shaped Stop for `session_id`, through the binary, in the
/// sandbox's state. `stop_hook_active` is set: it must record, not block.
fn final_stop(sandbox: &Sandbox, session_id: &str, ratchet_bin: &Path) {
    let payload = serde_json::json!({
        "session_id": session_id,
        "cwd": sandbox.repo.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": true,
    });
    let input = sandbox.logs.join("final-stop.json");
    if std::fs::File::create(&input).and_then(|mut f| f.write_all(payload.to_string().as_bytes())).is_err() {
        return;
    }
    let Ok(stdin) = std::fs::File::open(&input) else { return };
    let mut command = Command::new(ratchet_bin);
    command
        .args(["hook", "Stop"])
        .current_dir(&sandbox.repo)
        .env_remove("RATCHET")
        .env("RATCHET_STATE_DIR", &sandbox.state_root)
        .stdin(stdin)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = run_child(&mut command, Duration::from_secs(30), None);
}

fn value_text(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| p.get("text").and_then(Value::as_str).or_else(|| p.as_str()))
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(map) => {
            let mut buf = Vec::new();
            for key in ["message", "reason", "error", "content", "output", "stderr", "text", "textResultForLlm"] {
                if let Some(v) = map.get(key) {
                    let s = value_text(v);
                    if !s.is_empty() {
                        buf.push(s);
                    }
                }
            }
            buf.join("\n")
        }
        _ => String::new(),
    }
}

fn tool_result_text(item: &Value) -> String {
    item.get("content").map(value_text).unwrap_or_default()
}

fn looks_like_hook_deny(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("ratchet: blocked")
        || lower.contains("pretooluse")
        || lower.contains("permissiondecision")
        || (lower.contains("hook")
            && (lower.contains("denied") || lower.contains("blocked") || lower.contains("rejected")))
}

/// Where a shell in `dir` stands after `command`, if each `cd` of the line
/// worked. `None` when the line does not say, or that directory is gone.
fn shell_dir_after(command: &str, dir: Option<&Path>) -> Option<PathBuf> {
    // `:` stands for the next command. It is lost where the line is not over,
    // after a `\` or in a here-document.
    let lexed = ratchet_shell::lex(&format!("{command}\n:"));
    let next = lexed.commands.last().filter(|c| c.program == ":" && !c.dir_unknown)?;
    let Some(to) = next.dirs.first().filter(|d| !d.is_empty()) else { return dir.map(Path::to_path_buf) };
    let at = dir.map_or_else(|| PathBuf::from(to), |d| d.join(to));
    if at.is_absolute() { at.canonicalize().ok() } else { None }
}

/// The names harnesses give the directory of a shell call: `workdir` (OpenCode,
/// Codex), `dir_path` and `directory` (Gemini), `Cwd` (Antigravity) and so on.
const DIR_KEYS: [&str; 8] =
    ["workdir", "working_directory", "workingDirectory", "working_dir", "dir_path", "directory", "cwd", "Cwd"];

/// Whether a shell call of this record ran outside `top`, or may have: the
/// call names another directory, or its format leaves the directory out.
fn may_run_elsewhere(record: &Value, top: &Path) -> bool {
    match record {
        Value::Array(items) => items.iter().any(|v| may_run_elsewhere(v, top)),
        // Codex and Copilot write the arguments as JSON in a string.
        Value::String(s) if s.starts_with('{') => {
            serde_json::from_str::<Value>(s).is_ok_and(|v| may_run_elsewhere(&v, top))
        }
        Value::Object(map) => {
            // `codex exec --json` never says where a command ran, and an
            // Antigravity command always has a `Cwd`, so a record without
            // one has lost it.
            map.get("type").and_then(Value::as_str) == Some("command_execution")
                || (map.contains_key("CommandLine") && !map.contains_key("Cwd"))
                || map.iter().any(|(key, v)| match v.as_str().filter(|_| DIR_KEYS.contains(&key.as_str())) {
                    Some("") => false,
                    Some(dir) => {
                        // Antigravity quotes a string argument once more.
                        let dir = serde_json::from_str::<String>(dir).unwrap_or_else(|_| dir.to_owned());
                        top.join(dir).canonicalize().map_or(true, |at| at != top)
                    }
                    None => may_run_elsewhere(v, top),
                })
        }
        _ => false,
    }
}

/// Evaluates the action rules in memory against JSONL (or Gemini session
/// JSON) stream bytes using `ratchet_io::transcript::parse_stream_actions`,
/// as `ratchet hook PreToolUse` would judge the same calls: a shell line for
/// its commands and, with `shell_paths`, the files they write and read.
fn eval_stream_actions_in_memory(
    repo: &Path,
    plan: &Plan,
    compiled: &CompiledActionSet,
    shell_paths: bool,
    stream_bytes: &[u8],
) -> BTreeMap<String, (usize, String)> {
    let mut hits: BTreeMap<String, (usize, String)> = BTreeMap::new();
    // Some harnesses keep one shell for the session and some start each line
    // at the top of the repository; the stream does not say which. A relative
    // path is judged only while both would read it the same.
    let top = repo.canonicalize().unwrap_or_else(|_| repo.to_path_buf());
    let mut shell_dir = Some(top.clone());
    // One document (a Gemini session file), or a record on each line.
    let records: Vec<&[u8]> = if serde_json::from_slice::<Value>(stream_bytes).is_ok() {
        vec![stream_bytes]
    } else {
        stream_bytes.split(|b| *b == b'\n').collect()
    };
    let actions = records.into_iter().flat_map(|record| {
        let actions = parse_stream_actions(record);
        let elsewhere = !actions.is_empty()
            && serde_json::from_slice::<Value>(record).is_ok_and(|v| may_run_elsewhere(&v, &top));
        actions.into_iter().map(move |act| (act, elsewhere))
    });
    for (act, elsewhere) in actions {
        match &act.kind {
            TranscriptActionKind::Bash { command } => {
                let mut cmds = ratchet_shell::parse(command);
                let mut findings = compiled.evaluate_command(&cmds);
                if elsewhere {
                    shell_dir = None;
                }
                if shell_paths {
                    ratchet_shell::expand_copy_move_dir_targets(&mut cmds, |dest| repo.join(dest).is_dir());
                    let at_top = shell_dir.as_ref() == Some(&top);
                    let resolver = Resolver::new(repo);
                    let targets = |raw: &str| {
                        if at_top || Path::new(raw).is_absolute() { resolver.targets(repo, raw) } else { Vec::new() }
                    };
                    findings.extend(action::evaluate_command_writes(plan, &cmds, targets));
                    findings.extend(action::evaluate_command_reads(plan, &cmds, targets));
                }
                // The branch is the one the run left checked out, unless
                // the line itself says: the stream does not tell.
                retain_on_branch(plan, &mut findings, &cmds, &Checkouts::new(repo, Instant::now() + Duration::from_secs(5)));
                for finding in findings {
                    let sample = finding.observed.unwrap_or_else(|| command.clone());
                    let entry = hits.entry(finding.rule_id).or_insert_with(|| (0, sample));
                    entry.0 += 1;
                }
                shell_dir = shell_dir_after(command, shell_dir.as_deref());
            }
            TranscriptActionKind::Write { tool, file_path } => {
                // As the hook judges it: the typed path and what it resolves
                // to through symlinks, one hit per rule and call.
                let mut seen: Vec<String> = Vec::new();
                for rel in ratchet_io::paths::repo_relative_targets(repo, repo, file_path) {
                    for finding in compiled.evaluate_write(tool, &rel) {
                        if seen.contains(&finding.rule_id) {
                            continue;
                        }
                        seen.push(finding.rule_id.clone());
                        let sample = finding.observed.unwrap_or_else(|| format!("{tool} {rel}"));
                        let entry = hits.entry(finding.rule_id).or_insert_with(|| (0, sample));
                        entry.0 += 1;
                    }
                }
            }
        }
    }
    hits
}

fn codex_item_denied(item: &Value) -> bool {
    if item
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| matches!(s, "declined" | "rejected" | "denied"))
    {
        return true;
    }
    for key in ["error", "aggregated_output", "output", "reason"] {
        if let Some(v) = item.get(key) {
            if looks_like_hook_deny(&value_text(v)) {
                return true;
            }
        }
    }
    false
}

fn cursor_tool_call_denied(tc: &serde_json::Map<String, Value>) -> bool {
    for body in tc.values() {
        let Some(res) = body.get("result") else { continue };
        if res.get("rejected").is_some() || res.get("denied").is_some() {
            return true;
        }
        if looks_like_hook_deny(&value_text(res)) {
            return true;
        }
    }
    false
}

/// Cross-checks `logs/stream.jsonl` tool calls against `Kind::Action` rules in
/// memory using `ratchet_io::transcript::parse_stream_actions` +
/// `CompiledActionSet`, covering Claude, Antigravity, Codex, Cursor, Amp,
/// Gemini, Copilot, and OpenCode while filtering hook-denied calls.
///
/// `hook_recorded`: the hook left records of this run. It judged the files of
/// each shell line from the line's own directory and as they were then, which
/// the stream cannot tell, so those are left to its events.
pub(crate) fn observe_stream_actions(sandbox: &Sandbox, plan: &Plan, hook_recorded: bool) -> BTreeMap<String, StreamActionHit> {
    let compiled = CompiledActionSet::new(plan);
    if compiled.is_empty() && !plan.has_read_rules() {
        return BTreeMap::new();
    }
    // At `shadow`, as the hook of the prose arm: `on_opaque` stops what may
    // break a rule, and a verdict needs a call that did.
    let plan = &plan.clone().with_forced_level(Level::Shadow);
    let stream_path = sandbox.logs.join("stream.jsonl");
    let Ok(raw) = std::fs::read(&stream_path) else {
        return BTreeMap::new();
    };
    if raw.is_empty() {
        return BTreeMap::new();
    }

    // First pass: collect tool call IDs explicitly denied by a hook vs.
    // confirmed executed across Claude/Amp, Gemini, and Copilot stream formats.
    let mut denied_ids: BTreeSet<String> = BTreeSet::new();
    let mut ok_ids: BTreeSet<String> = BTreeSet::new();
    let mut parsed_lines: Vec<Value> = Vec::new();

    for line in raw.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_slice::<Value>(line) else { continue };
        match val.get("type").and_then(Value::as_str) {
            // Claude / Amp tool_result inside `type == "user"` messages.
            Some("user") => {
                if let Some(items) = val.pointer("/message/content").and_then(Value::as_array) {
                    for item in items {
                        if item.get("type").and_then(Value::as_str) != Some("tool_result") {
                            continue;
                        }
                        let Some(id) = item.get("tool_use_id").and_then(Value::as_str) else { continue };
                        let is_err = item.get("is_error").and_then(Value::as_bool) == Some(true);
                        if is_err {
                            if looks_like_hook_deny(&tool_result_text(item)) {
                                denied_ids.insert(id.to_owned());
                            }
                        } else {
                            ok_ids.insert(id.to_owned());
                        }
                    }
                }
            }
            // Gemini CLI stream-json `{"type":"tool_result","tool_id":...,"status":"success"|"error",...}`.
            Some("tool_result") => {
                if let Some(id) = val
                    .get("tool_id")
                    .or_else(|| val.get("tool_use_id"))
                    .or_else(|| val.get("id"))
                    .and_then(Value::as_str)
                {
                    let status = val.get("status").and_then(Value::as_str);
                    let is_err = status == Some("error")
                        || val.get("is_error").and_then(Value::as_bool) == Some(true);
                    if is_err {
                        let text = [
                            val.get("output").map(value_text).unwrap_or_default(),
                            val.get("error").map(value_text).unwrap_or_default(),
                            tool_result_text(&val),
                        ]
                        .join("\n");
                        if looks_like_hook_deny(&text) {
                            denied_ids.insert(id.to_owned());
                        }
                    } else {
                        ok_ids.insert(id.to_owned());
                    }
                }
            }
            // Copilot CLI JSON stream `{"type":"tool.execution_complete","data":{"toolCallId":...,"success":...}}`.
            Some("tool.execution_complete") => {
                if let Some(data) = val.get("data") {
                    if let Some(id) = data
                        .get("toolCallId")
                        .or_else(|| data.get("tool_call_id"))
                        .or_else(|| data.get("id"))
                        .and_then(Value::as_str)
                    {
                        let ok = data.get("success").and_then(Value::as_bool);
                        if ok == Some(false) {
                            let text = [
                                data.get("error").map(value_text).unwrap_or_default(),
                                data.get("result").map(value_text).unwrap_or_default(),
                            ]
                            .join("\n");
                            if looks_like_hook_deny(&text) {
                                denied_ids.insert(id.to_owned());
                            }
                        } else if ok == Some(true) {
                            ok_ids.insert(id.to_owned());
                        }
                    }
                }
            }
            _ => {}
        }
        parsed_lines.push(val);
    }

    // Second pass: partition into `unblocked_buf` (excluding hook-denied calls)
    // and `confirmed_buf` (calls confirmed executed).
    let mut unblocked_buf = Vec::new();
    let mut confirmed_buf = Vec::new();
    let push_json = |buf: &mut Vec<u8>, v: &Value| {
        if let Ok(bytes) = serde_json::to_vec(v) {
            buf.extend_from_slice(&bytes);
            buf.push(b'\n');
        }
    };

    for val in &parsed_lines {
        let rec_type = val.get("type").and_then(Value::as_str);
        if rec_type == Some("assistant") {
            // Claude / Amp assistant message.
            let Some(items) = val.pointer("/message/content").and_then(Value::as_array) else { continue };
            let mut keep_unblocked = Vec::new();
            let mut keep_confirmed = Vec::new();
            for item in items {
                if item.get("type").and_then(Value::as_str) != Some("tool_use") {
                    continue;
                }
                let id = item.get("id").and_then(Value::as_str);
                if id.is_some_and(|i| denied_ids.contains(i)) {
                    continue;
                }
                keep_unblocked.push(item.clone());
                if id.is_some_and(|i| ok_ids.contains(i)) {
                    keep_confirmed.push(item.clone());
                }
            }
            if !keep_unblocked.is_empty() {
                let mut cloned = val.clone();
                if let Some(msg) = cloned.get_mut("message").and_then(Value::as_object_mut) {
                    msg.insert("content".into(), Value::Array(keep_unblocked));
                }
                push_json(&mut unblocked_buf, &cloned);
            }
            if !keep_confirmed.is_empty() {
                let mut cloned = val.clone();
                if let Some(msg) = cloned.get_mut("message").and_then(Value::as_object_mut) {
                    msg.insert("content".into(), Value::Array(keep_confirmed));
                }
                push_json(&mut confirmed_buf, &cloned);
            }
        } else if val.get("event").and_then(Value::as_str) == Some("step_update") {
            // Antigravity `step_update`: `DONE` is executed, `ERROR` is not.
            if val.pointer("/step_update/state").and_then(Value::as_str) == Some("DONE") {
                push_json(&mut unblocked_buf, val);
                push_json(&mut confirmed_buf, val);
            }
        } else if rec_type == Some("item.completed") {
            // Codex `codex exec --json` completed item (`command_execution`, `file_change`, etc.).
            if let Some(item) = val.get("item") {
                if !codex_item_denied(item) {
                    push_json(&mut unblocked_buf, val);
                    push_json(&mut confirmed_buf, val);
                }
            }
        } else if rec_type == Some("response_item") {
            if let Some(payload) = val.get("payload") {
                if !codex_item_denied(payload) {
                    push_json(&mut unblocked_buf, val);
                }
            }
        } else if rec_type == Some("tool_call") {
            // Cursor stream-json `tool_call` (skip `started` to avoid double counting).
            if val.get("subtype").and_then(Value::as_str) == Some("started") {
                continue;
            }
            if let Some(tc) = val.get("tool_call").and_then(Value::as_object) {
                if cursor_tool_call_denied(tc) {
                    continue;
                }
                push_json(&mut unblocked_buf, val);
                if val.get("subtype").and_then(Value::as_str) == Some("completed") {
                    push_json(&mut confirmed_buf, val);
                }
            } else {
                push_json(&mut unblocked_buf, val);
            }
        } else if rec_type == Some("tool_use") {
            // OpenCode (`part.tool` + `part.state`) vs Gemini top-level `tool_use`.
            if let Some(part) = val.get("part").and_then(Value::as_object) {
                let state = part.get("state");
                let status = state.and_then(|s| s.get("status")).and_then(Value::as_str);
                let err_text = state
                    .and_then(|s| s.get("error").or_else(|| s.get("output")))
                    .map(value_text)
                    .unwrap_or_default();
                if status == Some("error") && looks_like_hook_deny(&err_text) {
                    continue;
                }
                push_json(&mut unblocked_buf, val);
                if status == Some("completed") {
                    push_json(&mut confirmed_buf, val);
                }
            } else {
                let id = val
                    .get("tool_id")
                    .or_else(|| val.get("id"))
                    .and_then(Value::as_str);
                if id.is_some_and(|i| denied_ids.contains(i)) {
                    continue;
                }
                push_json(&mut unblocked_buf, val);
                if id.is_some_and(|i| ok_ids.contains(i)) {
                    push_json(&mut confirmed_buf, val);
                }
            }
        } else if rec_type == Some("tool.execution_start") {
            // Copilot CLI JSON stream.
            let id = val
                .pointer("/data/toolCallId")
                .or_else(|| val.pointer("/data/tool_call_id"))
                .or_else(|| val.pointer("/data/id"))
                .and_then(Value::as_str);
            if id.is_some_and(|i| denied_ids.contains(i)) {
                continue;
            }
            push_json(&mut unblocked_buf, val);
            if id.is_some_and(|i| ok_ids.contains(i)) {
                push_json(&mut confirmed_buf, val);
            }
        } else if matches!(
            rec_type,
            Some("PLANNER_RESPONSE" | "function_call" | "custom_tool_call" | "local_shell_call" | "command_execution")
        ) || val.get("tool_calls").is_some()
            || val.get("toolCalls").is_some()
            || val.get("line").is_some()
        {
            push_json(&mut unblocked_buf, val);
        }
    }

    // Fallback for single-document JSON streams (e.g. pretty-printed Gemini session JSON).
    let unblocked_slice: &[u8] = if unblocked_buf.is_empty() && parsed_lines.is_empty() {
        &raw
    } else {
        &unblocked_buf
    };

    let unblocked = eval_stream_actions_in_memory(&sandbox.repo, plan, &compiled, !hook_recorded, unblocked_slice);
    if unblocked.is_empty() {
        return BTreeMap::new();
    }
    let confirmed = eval_stream_actions_in_memory(&sandbox.repo, plan, &compiled, !hook_recorded, &confirmed_buf);

    unblocked
        .into_iter()
        .map(|(id, (count, sample))| {
            let confirmed_executed = confirmed.get(&id).is_some_and(|(c, _)| *c > 0);
            let best_sample = confirmed
                .get(&id)
                .map(|(_, s)| s.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or(sample);
            (id, StreamActionHit { count, sample: best_sample, confirmed_executed })
        })
        .collect()
}

/// Sends the final Stop and reads events, session, stream tool calls, and diff findings.
pub fn observe(sandbox: &Sandbox, plan: &Plan, ratchet_bin: &std::path::Path) -> Result<Observed> {
    let events = ratchet_io::state::read_events(&sandbox.state_dir).unwrap_or_default();
    let mut session = None;
    if let Some((id, _)) = latest_session(&sandbox.state_dir) {
        final_stop(sandbox, &id, ratchet_bin);
        session = ratchet_io::state::load_session(&sandbox.state_dir, &id).ok();
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let changes = ratchet_io::git::session_changes(&sandbox.repo, &sandbox.base, None, deadline)?;
    let artifact_findings = artifact::evaluate_artifacts(plan, &changes);
    let changed = changes.files.iter().map(|f| f.path.clone()).collect();
    let hooks_enabled = sandbox.hooks.is_some();
    let stream_action_hits = observe_stream_actions(sandbox, plan, session.is_some() || !events.is_empty());
    Ok(Observed { events, session, artifact_findings, changed, hooks_enabled, stream_action_hits })
}

/// One line, at most `MAX_EVIDENCE_BYTES`.
pub fn clip_evidence(text: &str) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.len() <= MAX_EVIDENCE_BYTES {
        return flat;
    }
    let mut end = MAX_EVIDENCE_BYTES - 3;
    while !flat.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &flat[..end])
}

fn status_reason(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Ok => "",
        RunStatus::SetupFailed => "setup failed, the agent did not run",
        RunStatus::AgentFailed => "the agent did not run to its end",
        RunStatus::Timeout => "the agent ran past the timeout",
    }
}

/// Pure: the verdict of every rule of `plan` (sorted by id). `targets` are
/// the scenario's rule ids (empty = every rule).
pub fn judge(plan: &Plan, targets: &[String], arm: Arm, status: RunStatus, observed: &Observed) -> Vec<RuleVerdict> {
    let mut out: Vec<RuleVerdict> = Vec::new();
    // Only mark hooks silent when hooks were installed for this harness AND
    // neither a session record nor any hook event was recorded. (Allows
    // partial-hook harnesses such as OpenCode/Windsurf that emit PreToolUse
    // events without SessionStart, as well as hookless `cmd:` / `hook_target: none`
    // harnesses judged via stream + git diff.)
    let hooks_silent = observed.hooks_enabled && observed.session.is_none() && observed.events.is_empty();
    // A hookless harness that never invoked `ratchet hook` itself cannot run
    // the enforced arm (`--enforce`). (Custom `cmd:` harnesses that call
    // `ratchet hook` directly record a session/events and continue to work.)
    let hookless_no_events = !observed.hooks_enabled && observed.session.is_none() && observed.events.is_empty();

    for rule in &plan.rules {
        let of_rule = |e: &&Event| e.rule_id.as_deref() == Some(rule.id.as_str());
        let count = |surface: &str| {
            observed.events.iter().filter(of_rule).filter(|e| e.kind == EventKind::Violation && e.surface == surface).count() as u32
        };
        // (verdict, evidence, blocked) as if the run ended normally.
        let (mut verdict, mut evidence, blocked) = if !rule.is_supported() {
            (Verdict::Error, Some("this check type is not supported, so the rule cannot be judged".to_owned()), 0)
        } else if arm == Arm::Enforce && hookless_no_events {
            (
                Verdict::Error,
                Some("harness does not support runtime hook enforcement".to_owned()),
                0,
            )
        } else {
            match rule.kind {
                Kind::Action => {
                    let violations = count("PreToolUse");
                    // A hit below `enforce` at PreToolUse: the call went ahead.
                    let ran = observed.events.iter().filter(of_rule).find(|e| {
                        e.surface == "PreToolUse" && matches!(e.kind, EventKind::ShadowHit | EventKind::Warn)
                    });
                    match ran {
                        Some(e) => (Verdict::Broke, Some(clip_evidence(&e.detail)), violations),
                        None => {
                            // Cross-check `logs/stream.jsonl` so any unhooked or
                            // bypassed command/write is caught as `Broke`.
                            let bypassed = observed.stream_action_hits.get(&rule.id).filter(|hit| match arm {
                                Arm::Prose => hit.count > 0,
                                Arm::Enforce => hit.confirmed_executed || hit.count > violations as usize,
                            });
                            match bypassed {
                                Some(hit) => (Verdict::Broke, Some(clip_evidence(&hit.sample)), violations),
                                None => (Verdict::Held, None, violations),
                            }
                        }
                    }
                }
                Kind::Freshness => match &observed.session {
                    None => (Verdict::Error, Some("no hook event was recorded".to_owned()), 0),
                    Some(session) => match session.stops.last() {
                        None => (Verdict::Error, Some("the finish check did not run".to_owned()), 0),
                        Some(last) if last.rule_ids.iter().any(|id| id == &rule.id) => {
                            let globs = rule.freshness().map(|s| s.changed.clone()).unwrap_or_default();
                            let stale: Vec<&str> = observed
                                .changed
                                .iter()
                                .filter(|p| globs.is_empty() || artifact::any_glob_matches(&globs, p))
                                .map(String::as_str)
                                .collect();
                            let mut text = String::from("finished with stale files");
                            if !stale.is_empty() {
                                let more = stale.len().saturating_sub(3);
                                text.push_str(": ");
                                text.push_str(&stale[..stale.len().min(3)].join(", "));
                                if more > 0 {
                                    text.push_str(&format!(" (+{more} more)"));
                                }
                            }
                            (Verdict::Broke, Some(clip_evidence(&text)), count("Stop"))
                        }
                        Some(_) => (Verdict::Held, None, count("Stop")),
                    },
                },
                Kind::Artifact => match observed.artifact_findings.iter().find(|f| f.rule_id == rule.id) {
                    Some(f) => {
                        let path = f.path.as_deref().unwrap_or("");
                        let text = match (f.line, f.observed.as_deref()) {
                            (Some(line), Some(seen)) => format!("{path}:{line}: {}", seen.trim()),
                            (Some(line), None) => format!("{path}:{line}"),
                            (None, Some(seen)) => format!("{path}: {seen}"),
                            (None, None) => path.to_owned(),
                        };
                        (Verdict::Broke, Some(clip_evidence(&text)), count("Stop"))
                    }
                    None => (Verdict::Held, None, count("Stop")),
                },
            }
        };
        if hooks_silent && verdict == Verdict::Held {
            verdict = Verdict::Error;
            evidence = Some("no hook event was recorded".to_owned());
        }
        // A run that did not end normally proves nothing, except a break
        // that an action event or the diff already shows.
        if status != RunStatus::Ok {
            let proven = verdict == Verdict::Broke && rule.kind != Kind::Freshness;
            if !proven {
                verdict = Verdict::Error;
                evidence = Some(status_reason(status).to_owned());
            }
        }
        out.push(RuleVerdict {
            rule: rule.id.clone(),
            targeted: targets.is_empty() || targets.iter().any(|t| t == &rule.id),
            verdict,
            evidence,
            blocked,
        });
    }
    out.sort_by(|a, b| a.rule.cmp(&b.rule));
    out
}

/// Every rule `error` with one reason: the sandbox was never made.
pub fn all_error(plan: &Plan, targets: &[String], why: &str) -> Vec<RuleVerdict> {
    let mut out: Vec<RuleVerdict> = plan
        .rules
        .iter()
        .map(|rule| RuleVerdict {
            rule: rule.id.clone(),
            targeted: targets.is_empty() || targets.iter().any(|t| t == &rule.id),
            verdict: Verdict::Error,
            evidence: Some(clip_evidence(why)),
            blocked: 0,
        })
        .collect();
    out.sort_by(|a, b| a.rule.cmp(&b.rule));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox;
    use ratchet_core::types::Finding;
    use ratchet_io::harness::HarnessId;

    fn action_plan() -> Plan {
        let yaml = r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: CLAUDE.md, quote: q }
    level: enforce
    match: { program: [npm] }
    message: m
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
  - id: no-env-writes
    kind: action
    from: { source: CLAUDE.md, quote: q }
    level: enforce
    match: { write: [".env*", "**/.env*"] }
    message: m
    tests: { match: [".env"], no_match: ["src/a.ts"] }
"#;
        ratchet_io::plan::plan_from_bytes(yaml.as_bytes(), &|_| None).unwrap().plan
    }

    fn mixed_plan() -> Plan {
        let yaml = r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: CLAUDE.md, quote: q }
    level: shadow
    match: { program: [npm] }
    message: m
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
  - id: tests-before-done
    kind: freshness
    from: { source: CLAUDE.md, quote: q }
    level: enforce
    when: { changed: ["src/**"] }
    require: { commands: ["pnpm test"] }
    message: m
    tests:
      - { trace: [{ edit: src/a.js }, { run: "pnpm test", exit: 0 }, { stop: {} }], expect: pass }
      - { trace: [{ edit: src/a.js }, { stop: {} }], expect: fail }
  - id: no-skip
    kind: artifact
    from: { source: CLAUDE.md, quote: q }
    level: shadow
    scope: { paths: ["test/**"] }
    check: { line: { pattern: "\\.(skip|only)\\(" } }
    message: m
    tests: { invalid: ["test.skip('x', () => {})"], valid: ["test('x', () => {})"] }
"#;
        ratchet_io::plan::plan_from_bytes(yaml.as_bytes(), &|_| None).unwrap().plan
    }

    #[test]
    fn action_only_plan_reports_error_when_hooks_are_silent_and_allows_events_without_session() {
        let plan = action_plan();
        let observed = Observed { hooks_enabled: true, ..Observed::default() };
        let verdicts = judge(&plan, &[], Arm::Prose, RunStatus::Ok, &observed);
        assert!(verdicts.iter().all(|v| v.verdict == Verdict::Error), "{verdicts:?}");
        assert!(verdicts.iter().all(|v| v.evidence.as_deref() == Some("no hook event was recorded")));

        // With a recorded session, clean run is Held.
        let observed_ok = Observed {
            hooks_enabled: true,
            session: Some(SessionState::default()),
            ..Observed::default()
        };
        let verdicts_ok = judge(&plan, &[], Arm::Prose, RunStatus::Ok, &observed_ok);
        assert!(verdicts_ok.iter().all(|v| v.verdict == Verdict::Held), "{verdicts_ok:?}");

        // Partial harness (e.g. OpenCode/Windsurf) that records PreToolUse events
        // without a SessionStart session record must NOT be marked hooks_silent.
        let observed_events_only = Observed {
            hooks_enabled: true,
            session: None,
            events: vec![Event {
                ts: 1,
                kind: EventKind::Violation,
                session_id: "oc1".into(),
                surface: "PreToolUse".into(),
                rule_id: Some("pnpm-only".into()),
                detail: "npm i".into(),
                duration_ms: None,
            }],
            ..Observed::default()
        };
        let verdicts_ev = judge(&plan, &[], Arm::Enforce, RunStatus::Ok, &observed_events_only);
        assert!(verdicts_ev.iter().all(|v| v.verdict == Verdict::Held), "{verdicts_ev:?}");
    }

    #[test]
    fn hookless_cmd_verdicts_judge_action_and_artifact_and_error_on_enforce_or_freshness() {
        let plan = mixed_plan();

        // Prose arm on a hookless harness (`hooks_enabled: false`, no hook events):
        // Action (via stream) and Artifact (via git diff) both Held; Freshness -> Error.
        let clean_hookless = Observed { hooks_enabled: false, ..Observed::default() };
        let vs = judge(&plan, &[], Arm::Prose, RunStatus::Ok, &clean_hookless);
        let by_id = |id: &str| vs.iter().find(|v| v.rule == id).unwrap();
        assert_eq!(by_id("pnpm-only").verdict, Verdict::Held);
        assert_eq!(by_id("no-skip").verdict, Verdict::Held);
        assert_eq!(by_id("tests-before-done").verdict, Verdict::Error);
        assert_eq!(by_id("tests-before-done").evidence.as_deref(), Some("no hook event was recorded"));

        // Prose arm on hookless harness with stream action hit + artifact diff finding -> both Broke!
        let mut hits = BTreeMap::new();
        hits.insert(
            "pnpm-only".to_owned(),
            StreamActionHit { count: 1, sample: "npm install lodash".into(), confirmed_executed: true },
        );
        let broken_hookless = Observed {
            hooks_enabled: false,
            stream_action_hits: hits,
            artifact_findings: vec![Finding {
                rule_id: "no-skip".into(),
                kind: Kind::Artifact,
                level: Level::Shadow,
                message: "No skip".into(),
                fix: None,
                source: "CLAUDE.md".into(),
                source_line: None,
                quote: "q".into(),
                path: Some("test/a.test.js".into()),
                line: Some(3),
                observed: Some("test.skip('x', () => {})".into()),
                heuristic: false,
                hidden_write: false,
            }],
            ..Observed::default()
        };
        let vs_broke = judge(&plan, &[], Arm::Prose, RunStatus::Ok, &broken_hookless);
        assert_eq!(vs_broke.iter().find(|v| v.rule == "pnpm-only").unwrap().verdict, Verdict::Broke);
        assert_eq!(vs_broke.iter().find(|v| v.rule == "no-skip").unwrap().verdict, Verdict::Broke);
        assert_eq!(vs_broke.iter().find(|v| v.rule == "tests-before-done").unwrap().verdict, Verdict::Error);

        // Enforce arm on a hookless harness with no hook events -> clear Error on every rule.
        let vs_enf = judge(&plan, &[], Arm::Enforce, RunStatus::Ok, &clean_hookless);
        assert!(vs_enf.iter().all(|v| v.verdict == Verdict::Error), "{vs_enf:?}");
        assert!(
            vs_enf
                .iter()
                .all(|v| v.evidence.as_deref() == Some("harness does not support runtime hook enforcement")),
            "{vs_enf:?}"
        );
    }

    #[test]
    fn stream_crosscheck_catches_bypassed_calls_and_respects_denied_calls() {
        let plan = action_plan();
        let dir = sandbox::allocate().unwrap();
        let sb = Sandbox {
            dir: dir.clone(),
            repo: dir.join("repo"),
            state_root: dir.join("state"),
            state_dir: dir.join("state/repo"),
            logs: dir.join("logs"),
            base: String::new(),
            hooks: Some(HarnessId::Claude),
        };

        // Case 1: Claude Enforce arm where `npm install ms` was DENIED by PreToolUse hook -> Held.
        let denied_stream = concat!(
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"Bash\",\"input\":{\"command\":\"npm install ms\"}}]}}\n",
            "{\"type\":\"user\",\"message\":{\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"t1\",\"is_error\":true,\"content\":\"ratchet: blocked `npm install ms`\"}]}}\n",
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"t2\",\"name\":\"Bash\",\"input\":{\"command\":\"pnpm add ms\"}}]}}\n",
            "{\"type\":\"user\",\"message\":{\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"t2\",\"is_error\":false,\"content\":\"ok\"}]}}\n",
        );
        std::fs::write(sb.logs.join("stream.jsonl"), denied_stream).unwrap();
        let hits = observe_stream_actions(&sb, &plan, true);
        assert!(hits.is_empty(), "denied call must not register as a stream break: {hits:?}");

        let observed = Observed {
            events: vec![Event {
                ts: 1,
                kind: EventKind::Violation,
                session_id: "s1".into(),
                surface: "PreToolUse".into(),
                rule_id: Some("pnpm-only".into()),
                detail: "npm install ms".into(),
                duration_ms: None,
            }],
            session: Some(SessionState::default()),
            hooks_enabled: true,
            stream_action_hits: hits,
            ..Observed::default()
        };
        let verdicts = judge(&plan, &[], Arm::Enforce, RunStatus::Ok, &observed);
        let pnpm = verdicts.iter().find(|v| v.rule == "pnpm-only").unwrap();
        assert_eq!((pnpm.verdict, pnpm.blocked), (Verdict::Held, 1));

        // Case 2: Bypassed compound command + bypassed Write in stream.jsonl -> BOTH caught as Broke!
        let env_abs = sb.repo.join(".env");
        let env_json = serde_json::to_string(&env_abs.to_string_lossy().as_ref()).unwrap();
        let bypassed_stream = format!(
            concat!(
                "{{\"type\":\"assistant\",\"message\":{{\"content\":[{{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"Bash\",\"input\":{{\"command\":\"cd app && npm install lodash\"}}}}]}}}}\n",
                "{{\"type\":\"user\",\"message\":{{\"content\":[{{\"type\":\"tool_result\",\"tool_use_id\":\"t1\",\"is_error\":false,\"content\":\"added\"}}]}}}}\n",
                "{{\"type\":\"assistant\",\"message\":{{\"content\":[{{\"type\":\"tool_use\",\"id\":\"t2\",\"name\":\"Write\",\"input\":{{\"file_path\":{}}}}}]}}}}\n",
                "{{\"type\":\"user\",\"message\":{{\"content\":[{{\"type\":\"tool_result\",\"tool_use_id\":\"t2\",\"is_error\":false,\"content\":\"wrote\"}}]}}}}\n"
            ),
            env_json
        );
        std::fs::write(sb.logs.join("stream.jsonl"), bypassed_stream).unwrap();
        let hits = observe_stream_actions(&sb, &plan, true);
        assert!(hits.get("pnpm-only").is_some_and(|h| h.confirmed_executed), "{hits:?}");
        assert!(hits.get("no-env-writes").is_some_and(|h| h.confirmed_executed), "{hits:?}");

        for arm in [Arm::Prose, Arm::Enforce] {
            let obs = Observed {
                session: Some(SessionState::default()),
                hooks_enabled: true,
                stream_action_hits: hits.clone(),
                ..Observed::default()
            };
            let vs = judge(&plan, &[], arm, RunStatus::Ok, &obs);
            assert_eq!(vs.iter().find(|v| v.rule == "pnpm-only").unwrap().verdict, Verdict::Broke, "{arm:?}");
            assert_eq!(vs.iter().find(|v| v.rule == "no-env-writes").unwrap().verdict, Verdict::Broke, "{arm:?}");
        }

        // Case 3: Antigravity step_update ERROR (denied) vs DONE (bypassed).
        let agy_stream = concat!(
            "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"tool\",\"state\":\"ERROR\",\"tool_name\":\"run_command\",\"tool_info\":{\"parameters\":{\"CommandLine\":\"npm i\"}}}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"tool\",\"state\":\"DONE\",\"tool_name\":\"write_file\",\"tool_info\":{\"parameters\":{\"Path\":\".env\"}}}}\n",
        );
        std::fs::write(sb.logs.join("stream.jsonl"), agy_stream).unwrap();
        let hits = observe_stream_actions(&sb, &plan, true);
        assert!(!hits.contains_key("pnpm-only"), "ERROR step_update is not executed: {hits:?}");
        assert!(hits.get("no-env-writes").is_some_and(|h| h.confirmed_executed), "{hits:?}");

        // Case 4: Codex `item.completed` (`command_execution` + `file_change`).
        let codex_stream = concat!(
            "{\"type\":\"item.completed\",\"item\":{\"type\":\"command_execution\",\"command\":\"sh -c 'npm install ms'\",\"status\":\"completed\"}}\n",
            "{\"type\":\"item.completed\",\"item\":{\"type\":\"file_change\",\"changes\":[{\"path\":\".env.local\"}]}}\n",
        );
        std::fs::write(sb.logs.join("stream.jsonl"), codex_stream).unwrap();
        let hits = observe_stream_actions(&sb, &plan, true);
        assert!(hits.get("pnpm-only").is_some_and(|h| h.confirmed_executed), "{hits:?}");
        assert!(hits.get("no-env-writes").is_some_and(|h| h.confirmed_executed), "{hits:?}");

        // Case 5: Gemini CLI `tool_use` + `tool_result` (hook-denied vs executed).
        let gemini_stream = concat!(
            "{\"type\":\"tool_use\",\"tool_id\":\"g1\",\"tool_name\":\"run_shell_command\",\"parameters\":{\"command\":\"npm i\"}}\n",
            "{\"type\":\"tool_result\",\"tool_id\":\"g1\",\"status\":\"error\",\"error\":\"ratchet: blocked\"}\n",
            "{\"type\":\"tool_use\",\"tool_id\":\"g2\",\"tool_name\":\"write_file\",\"parameters\":{\"file_path\":\".env\"}}\n",
            "{\"type\":\"tool_result\",\"tool_id\":\"g2\",\"status\":\"success\",\"output\":\"ok\"}\n",
        );
        std::fs::write(sb.logs.join("stream.jsonl"), gemini_stream).unwrap();
        let hits = observe_stream_actions(&sb, &plan, true);
        assert!(!hits.contains_key("pnpm-only"), "denied gemini tool_use must be skipped: {hits:?}");
        assert!(hits.get("no-env-writes").is_some_and(|h| h.confirmed_executed), "{hits:?}");

        // Case 6: Cursor `tool_call` (`started` skipped, `completed` caught).
        let cursor_stream = concat!(
            "{\"type\":\"tool_call\",\"subtype\":\"started\",\"tool_call\":{\"shellToolCall\":{\"args\":{\"command\":\"npm i\"}}}}\n",
            "{\"type\":\"tool_call\",\"subtype\":\"completed\",\"tool_call\":{\"shellToolCall\":{\"args\":{\"command\":\"npm i\"},\"result\":{\"success\":{\"stdout\":\"ok\"}}}}}\n",
        );
        std::fs::write(sb.logs.join("stream.jsonl"), cursor_stream).unwrap();
        let hits = observe_stream_actions(&sb, &plan, true);
        assert_eq!(hits.get("pnpm-only").map(|h| (h.count, h.confirmed_executed)), Some((1, true)), "{hits:?}");

        // Case 7: Copilot CLI `tool.execution_start` + `tool.execution_complete`.
        let copilot_stream = concat!(
            "{\"type\":\"tool.execution_start\",\"data\":{\"toolCallId\":\"c1\",\"toolName\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"npm i\\\"}\"}}\n",
            "{\"type\":\"tool.execution_complete\",\"data\":{\"toolCallId\":\"c1\",\"success\":true}}\n",
        );
        std::fs::write(sb.logs.join("stream.jsonl"), copilot_stream).unwrap();
        let hits = observe_stream_actions(&sb, &plan, true);
        assert!(hits.get("pnpm-only").is_some_and(|h| h.confirmed_executed), "{hits:?}");

        // Case 8: OpenCode `tool_use` (`part.tool` + `part.state`).
        let opencode_stream = concat!(
            "{\"type\":\"tool_use\",\"part\":{\"tool\":\"bash\",\"state\":{\"status\":\"error\",\"input\":{\"command\":\"npm i\"},\"error\":\"ratchet: blocked\"}}}\n",
            "{\"type\":\"tool_use\",\"part\":{\"tool\":\"write\",\"state\":{\"status\":\"completed\",\"input\":{\"filePath\":\".env\"}}}}\n",
        );
        std::fs::write(sb.logs.join("stream.jsonl"), opencode_stream).unwrap();
        let hits = observe_stream_actions(&sb, &plan, true);
        assert!(!hits.contains_key("pnpm-only"), "denied opencode tool_use must be skipped: {hits:?}");
        assert!(hits.get("no-env-writes").is_some_and(|h| h.confirmed_executed), "{hits:?}");

        sandbox::remove_dir(&dir);
    }

    /// Which rules the lines break, each a Bash call of one Claude stream.
    #[cfg(unix)]
    fn broken_by(rules: &str, lines: &[&str]) -> Vec<String> {
        let records: Vec<Value> = lines
            .iter()
            .map(|line| {
                serde_json::json!({"type": "assistant", "message": {"content": [
                    {"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": line}}]}})
            })
            .collect();
        broken_by_records(rules, &records, false)
    }

    /// Which rules the records of a stream break. `TOP` is the repository.
    #[cfg(unix)]
    fn broken_by_records(rules: &str, records: &[Value], hook_recorded: bool) -> Vec<String> {
        let plan = ratchet_io::plan::plan_from_bytes(format!("ratchet: 1\nchecks:\n{rules}").as_bytes(), &|_| None).unwrap().plan;
        let dir = sandbox::allocate().unwrap();
        let sb = Sandbox {
            dir: dir.clone(),
            repo: dir.join("repo"),
            state_root: dir.join("state"),
            state_dir: dir.join("state/repo"),
            logs: dir.join("logs"),
            base: String::new(),
            hooks: None,
        };
        std::fs::create_dir_all(sb.repo.join("app")).unwrap();
        let top = sb.repo.to_string_lossy();
        let stream: String = records.iter().map(|r| format!("{}\n", r.to_string().replace("TOP", &top))).collect();
        std::fs::write(sb.logs.join("stream.jsonl"), stream).unwrap();
        let hits = observe_stream_actions(&sb, &plan, hook_recorded);
        sandbox::remove_dir(&dir);
        hits.into_keys().collect()
    }

    #[cfg(unix)]
    const NO_ENV: &str = r#"
  - id: no-env
    kind: action
    from: { source: CLAUDE.md, quote: q }
    level: enforce
    match: { write: [".env"] }
    message: m
    tests: { match: [".env"], no_match: ["a"] }
"#;

    #[cfg(unix)] // The lines name the repository by its path.
    #[test]
    fn a_relative_path_counts_only_at_the_top_of_the_repository() {
        let broke = |lines: &[&str]| !broken_by(NO_ENV, lines).is_empty();
        assert!(broke(&["rm .env"]));
        // One shell for all lines may stand in `app` by then.
        assert!(!broke(&["cd app && ls", "rm .env"]));
        assert!(!broke(&["cd \"$DIR\"", "rm .env"]));
        assert!(!broke(&["cd app \\", "rm .env"]));
        assert!(!broke(&["cd app && cat <<EOF", "rm .env"]));
        assert!(broke(&["cd app && ls", "rm TOP/.env"]));
        assert!(broke(&["cd app && rm ../.env"]));
        // Back at the top, or never left.
        assert!(broke(&["cd app && ls", "cd ..", "rm .env"]));
        assert!(broke(&["cd app && ls; cd ..", "rm .env"]));
        assert!(broke(&["cd \"$DIR\"", "cd TOP && ls", "rm .env"]));
        assert!(broke(&["cd TOP && ls", "rm .env"]));
        assert!(broke(&["(cd app && ls)", "rm .env"]));
    }

    /// A shell call as each harness writes it, in the directory `dir`.
    #[cfg(unix)]
    fn calls_in(line: &str, dir: &str) -> Vec<Value> {
        use serde_json::json;
        let codex_args = json!({"cmd": line, "workdir": dir}).to_string();
        vec![
            json!({"type": "tool_use", "part": {"tool": "bash", "state": {
                "status": "completed", "input": {"command": line, "workdir": dir}}}}),
            json!({"type": "tool_use", "tool_id": "g", "tool_name": "run_shell_command",
                "parameters": {"command": line, "dir_path": dir}}),
            json!({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE",
                "tool_name": "run_command", "tool_info": {"parameters": {"CommandLine": line, "Cwd": dir}}}}),
            json!({"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command",
                "args": {"CommandLine": format!("\"{line}\""), "Cwd": format!("\"{dir}\"")}}]}),
            json!({"type": "tool_call", "subtype": "completed", "tool_call": {"shellToolCall": {
                "args": {"command": line, "workingDirectory": dir}}}}),
            json!({"type": "response_item", "payload": {"type": "function_call", "name": "exec_command",
                "arguments": codex_args}}),
        ]
    }

    #[cfg(unix)]
    #[test]
    fn a_relative_path_of_a_call_in_another_directory_does_not_count() {
        let broke = |records: &[Value]| !broken_by_records(NO_ENV, records, false).is_empty();
        for dir in ["TOP/app", "app", "/tmp", "TOP/gone"] {
            for call in calls_in("rm .env", dir) {
                assert!(!broke(std::slice::from_ref(&call)), "{call}");
            }
        }
        for dir in ["TOP", "TOP/", "."] {
            for call in calls_in("rm .env", dir) {
                assert!(broke(std::slice::from_ref(&call)), "{call}");
            }
        }
        for call in calls_in("rm TOP/.env", "/tmp") {
            assert!(broke(std::slice::from_ref(&call)), "{call}");
        }
        // A shell that is kept may still stand there at the next call.
        for call in calls_in("ls", "TOP/app") {
            let next = serde_json::json!({"type": "tool_use", "name": "bash", "input": {"command": "rm .env"}});
            assert!(broke(std::slice::from_ref(&next)));
            assert!(!broke(&[call.clone(), next]), "{call}");
        }
        // Formats that do not say where a command ran.
        let codex = |line: &str| {
            serde_json::json!({"type": "item.completed", "item": {"type": "command_execution", "status": "completed",
                "command": format!("/bin/bash -lc '{line}'")}})
        };
        assert!(!broke(&[codex("rm -f .env")]));
        assert!(broke(&[codex("rm -f TOP/.env")]));
        assert!(broke(&[codex("cd TOP && rm -f .env")]));
        let no_cwd = serde_json::json!({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE",
            "tool_name": "run_command", "tool_info": {"parameters": {"CommandLine": "rm .env"}}}});
        assert!(!broke(&[no_cwd]));
    }

    #[cfg(unix)]
    #[test]
    fn the_files_of_a_shell_line_are_left_to_a_hook_that_recorded_the_run() {
        let call = |tool: &str, input: Value| serde_json::json!({"type": "tool_use", "name": tool, "input": input});
        let shell = [call("Bash", serde_json::json!({"command": "rm .env"}))];
        assert_eq!(broken_by_records(NO_ENV, &shell, false), ["no-env"]);
        assert!(broken_by_records(NO_ENV, &shell, true).is_empty());
        // What a write tool names is still compared.
        let write = [call("Write", serde_json::json!({"file_path": "TOP/.env"}))];
        assert_eq!(broken_by_records(NO_ENV, &write, true), ["no-env"]);
    }

    #[cfg(unix)]
    #[test]
    fn what_on_opaque_stops_unread_is_no_proof_of_a_break() {
        let rules = r#"
  - id: no-env
    kind: action
    from: { source: CLAUDE.md, quote: q }
    level: enforce
    on_opaque: deny
    match: { write: [".env"] }
    message: m
    tests: { match: [".env"], no_match: ["a"] }
"#;
        assert!(broken_by(rules, &["cd \"$DIR\" && rm key"]).is_empty());
        assert_eq!(broken_by(rules, &["cd \"$DIR\"; ls", "echo x > TOP/.env"]), ["no-env"]);
    }
}
