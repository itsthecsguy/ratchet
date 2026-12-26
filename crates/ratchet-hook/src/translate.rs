//! Shared adapter pipeline and JSON translation helpers for all non-Claude harnesses.
//!
//! Each non-Claude adapter implements [`HookTranslator`] and delegates its entry
//! point to [`run_adapter_entry`], which parses `stdin` **once** into a
//! [`serde_json::Value`], translates directly into typed [`HookEvent`] structs
//! without serializing back to Claude JSON or re-parsing, dispatches via
//! [`crate::runtime::handle_parsed_entry`] (or [`crate::runtime::handle_parsed_batch_entry`]
//! for multi-file Codex `apply_patch`), and translates the resulting Claude
//! [`HookOutput`] into the harness's wire contract.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use ratchet_core::types::{
    HookEvent, HookEventName, HookOutput, HookToolInput, PostToolUseFailureInput, PostToolUseInput,
    PreToolUseInput, SessionStartInput, StopInput, READ_TOOLS, WRITE_TOOLS,
};
use serde_json::{json, Value};

use crate::runtime::{fail_closed_on_corrupt, handle_parsed_batch_entry, handle_parsed_entry};
use crate::{Harness, Options};

/// Typed result of translating a harness payload into a Ratchet hook event.
pub(crate) struct TranslatedEvent {
    pub event_name: HookEventName,
    pub event: HookEvent,
    /// Optional raw `tool_input` JSON for `PreToolUse` (`when: write` lazy
    /// `content_pattern` or `when: tool` raw args). `None` for Bash/Read.
    pub extra_tool_input: Option<Value>,
    /// Pre-extracted write content (e.g. Codex `apply_patch` added lines).
    pub write_content: Option<String>,
    /// Optional `tool_response` JSON value for `PostToolUse` (read lazily only
    /// when a freshness rule matches, avoiding `RawValue` serialization).
    pub post_response: Option<Value>,
}

/// Common per-event envelope fields extracted from a harness payload.
#[derive(Clone)]
pub(crate) struct EventMeta {
    pub session_id: String,
    pub cwd: String,
    pub transcript_path: Option<String>,
    pub tool_use_id: Option<String>,
}

impl EventMeta {
    pub(crate) fn session_start(self) -> TranslatedEvent {
        TranslatedEvent {
            event_name: HookEventName::SessionStart,
            event: HookEvent::SessionStart(SessionStartInput {
                session_id: self.session_id,
                transcript_path: self.transcript_path,
                cwd: self.cwd,
                hook_event_name: HookEventName::SessionStart.as_str().to_owned(),
                ..Default::default()
            }),
            extra_tool_input: None,
            write_content: None,
            post_response: None,
        }
    }

    pub(crate) fn pre_tool(self, norm: NormalizedTool) -> TranslatedEvent {
        TranslatedEvent {
            event_name: HookEventName::PreToolUse,
            event: HookEvent::PreToolUse(PreToolUseInput {
                session_id: self.session_id,
                transcript_path: self.transcript_path,
                cwd: self.cwd,
                hook_event_name: HookEventName::PreToolUse.as_str().to_owned(),
                tool_name: norm.tool_name,
                tool_input: norm.tool_input,
                tool_use_id: self.tool_use_id,
                ..Default::default()
            }),
            extra_tool_input: norm.extra_tool_input,
            write_content: None,
            post_response: None,
        }
    }

    pub(crate) fn pre_tool_write(self, file_path: String, write_content: Option<String>) -> TranslatedEvent {
        TranslatedEvent {
            event_name: HookEventName::PreToolUse,
            event: HookEvent::PreToolUse(PreToolUseInput {
                session_id: self.session_id,
                transcript_path: self.transcript_path,
                cwd: self.cwd,
                hook_event_name: HookEventName::PreToolUse.as_str().to_owned(),
                tool_name: "Write".to_owned(),
                tool_input: HookToolInput { file_path: Some(file_path), ..Default::default() },
                tool_use_id: self.tool_use_id,
                ..Default::default()
            }),
            extra_tool_input: None,
            write_content,
            post_response: None,
        }
    }

    pub(crate) fn post_tool(self, norm: NormalizedTool, post_response: Option<Value>) -> TranslatedEvent {
        TranslatedEvent {
            event_name: HookEventName::PostToolUse,
            event: HookEvent::PostToolUse(PostToolUseInput {
                session_id: self.session_id,
                transcript_path: self.transcript_path,
                cwd: self.cwd,
                hook_event_name: HookEventName::PostToolUse.as_str().to_owned(),
                tool_name: norm.tool_name,
                tool_input: norm.tool_input,
                tool_response: None,
                tool_use_id: self.tool_use_id,
                ..Default::default()
            }),
            extra_tool_input: None,
            write_content: None,
            post_response,
        }
    }

    pub(crate) fn post_tool_failure(self, norm: NormalizedTool, error: Option<String>) -> TranslatedEvent {
        TranslatedEvent {
            event_name: HookEventName::PostToolUseFailure,
            event: HookEvent::PostToolUseFailure(PostToolUseFailureInput {
                session_id: self.session_id,
                transcript_path: self.transcript_path,
                cwd: self.cwd,
                hook_event_name: HookEventName::PostToolUseFailure.as_str().to_owned(),
                tool_name: norm.tool_name,
                tool_input: norm.tool_input,
                tool_use_id: self.tool_use_id,
                error,
                ..Default::default()
            }),
            extra_tool_input: None,
            write_content: None,
            post_response: None,
        }
    }

    pub(crate) fn stop(self, stop_hook_active: bool, last_assistant_message: Option<String>) -> TranslatedEvent {
        TranslatedEvent {
            event_name: HookEventName::Stop,
            event: HookEvent::Stop(StopInput {
                session_id: self.session_id,
                transcript_path: self.transcript_path,
                cwd: self.cwd,
                hook_event_name: HookEventName::Stop.as_str().to_owned(),
                stop_hook_active,
                last_assistant_message,
                ..Default::default()
            }),
            extra_tool_input: None,
            write_content: None,
            post_response: None,
        }
    }
}

/// Output of translating a harness payload: either a single event or a batch
/// of `PreToolUse` events evaluated against one loaded plan (Codex `apply_patch`).
pub(crate) enum Translation {
    Single(Box<TranslatedEvent>),
    Batch(Vec<TranslatedEvent>),
}

impl Translation {
    pub(crate) fn single(event: TranslatedEvent) -> Self {
        Self::Single(Box::new(event))
    }
}

/// Per-harness adapter contract driven by [`run_adapter_entry`].
pub(crate) trait HookTranslator {
    fn harness(&self) -> Harness;

    /// Translates a parsed JSON object payload into typed event(s).
    /// Returns `None` for unsupported tools or short-circuited events.
    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation>;

    /// Translates a Claude-shaped [`HookOutput`] into this harness's wire format.
    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput;

    /// Fail-open output when `stdin` is not a valid JSON object (and not fail-closed).
    fn corrupt_fallback(&self, event: HookEventName) -> HookOutput {
        self.fail_open_fallback(event)
    }

    /// Fail-open output when `translate_value` returns `None` or panics.
    fn fail_open_fallback(&self, _event: HookEventName) -> HookOutput {
        HookOutput::silent()
    }

    /// True when `--async`/`quiet` must be forced off (Antigravity).
    fn force_sync(&self) -> bool {
        false
    }

    /// Optional hook run after dispatch with the raw Claude output (used by
    /// Antigravity to queue `systemMessage` lines for `PostInvocation`).
    fn after_dispatch(
        &self,
        _event: HookEventName,
        _translated: &TranslatedEvent,
        _claude_output: &HookOutput,
    ) {
    }
}

/// Shared entry pipeline for all 8 non-Claude harness adapters.
/// Parses `stdin` **once** into [`Value`], translates directly into typed
/// [`HookEvent`]s, dispatches directly without round-tripping through Claude JSON,
/// and converts the output back to the harness's contract.
pub(crate) fn run_adapter_entry<T: HookTranslator>(
    translator: &T,
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    let harness = translator.harness();
    let parsed_val = serde_json::from_slice::<Value>(stdin).ok().filter(Value::is_object);
    let Some(mut payload) = parsed_val else {
        if !options.quiet {
            if let Some(out) = fail_closed_on_corrupt(event, harness, stdin, "corrupt hook payload") {
                return out;
            }
        }
        return translator.corrupt_fallback(event);
    };
    let translation = catch_unwind(AssertUnwindSafe(|| translator.translate_value(event, &mut payload)))
        .ok()
        .flatten();
    let Some(translation) = translation else {
        return translator.fail_open_fallback(event);
    };
    let inner = Options {
        stamp: options.stamp.clone(),
        pattern: None,
        quiet: if translator.force_sync() { false } else { options.quiet },
        harness,
    };
    let claude_output = match translation {
        Translation::Single(translated) => {
            let out = handle_parsed_entry(
                translated.event_name,
                &translated,
                &inner,
                arm_watchdog,
                started,
            );
            let _ = catch_unwind(AssertUnwindSafe(|| {
                translator.after_dispatch(event, &translated, &out);
            }));
            out
        }
        Translation::Batch(batch) => {
            if batch.is_empty() {
                return translator.fail_open_fallback(event);
            }
            if batch.len() == 1 {
                let translated = &batch[0];
                let out = handle_parsed_entry(
                    translated.event_name,
                    translated,
                    &inner,
                    arm_watchdog,
                    started,
                );
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    translator.after_dispatch(event, translated, &out);
                }));
                out
            } else {
                handle_parsed_batch_entry(&batch, &inner, arm_watchdog, started)
            }
        }
    };
    catch_unwind(AssertUnwindSafe(|| translator.translate_output(event, &claude_output)))
        .unwrap_or_else(|_| translator.fail_open_fallback(event))
}

/// Legacy public `translate_input` helper shared across all 8 adapters so their
/// public `translate_input(event, stdin) -> Option<(HookEventName, Vec<u8>)>`
/// stays 100% consistent with `translate_value`.
pub(crate) fn translate_input_bytes<T: HookTranslator>(
    translator: &T,
    event: HookEventName,
    stdin: &[u8],
) -> Option<(HookEventName, Vec<u8>)> {
    let mut payload: Value = serde_json::from_slice(stdin).ok()?;
    if !payload.is_object() {
        return None;
    }
    let translated = match translator.translate_value(event, &mut payload)? {
        Translation::Single(ev) => *ev,
        Translation::Batch(mut batch) => {
            if batch.is_empty() {
                return None;
            }
            batch.swap_remove(0)
        }
    };
    translated_to_claude_json(&translated)
}

/// Serializes a [`TranslatedEvent`] back into Claude-shaped JSON bytes (used
/// only by the public `translate_input` API and unit tests, never on the hot path).
pub(crate) fn translated_to_claude_json(translated: &TranslatedEvent) -> Option<(HookEventName, Vec<u8>)> {
    let inner = translated.event_name;
    let out = match &translated.event {
        HookEvent::SessionStart(i) => json!({
            "session_id": i.session_id,
            "cwd": i.cwd,
            "transcript_path": i.transcript_path,
            "hook_event_name": inner.as_str(),
        }),
        HookEvent::PreToolUse(i) => {
            let mut tool_input = build_claude_tool_input(&i.tool_name, &i.tool_input, translated.extra_tool_input.as_ref());
            if let Some(ref content) = translated.write_content {
                if let Some(obj) = tool_input.as_object_mut() {
                    obj.insert("content".to_owned(), json!(content));
                }
            }
            json!({
                "session_id": i.session_id,
                "cwd": i.cwd,
                "transcript_path": i.transcript_path,
                "tool_name": i.tool_name,
                "tool_input": tool_input,
                "tool_use_id": i.tool_use_id,
                "hook_event_name": inner.as_str(),
            })
        }
        HookEvent::PostToolUse(i) => {
            let mut obj = json!({
                "session_id": i.session_id,
                "cwd": i.cwd,
                "transcript_path": i.transcript_path,
                "tool_name": i.tool_name,
                "tool_input": build_claude_tool_input(&i.tool_name, &i.tool_input, None),
                "tool_use_id": i.tool_use_id,
                "hook_event_name": inner.as_str(),
            });
            if let Some(ref resp) = translated.post_response {
                obj["tool_response"] = resp.clone();
            }
            obj
        }
        HookEvent::PostToolUseFailure(i) => {
            let mut obj = json!({
                "session_id": i.session_id,
                "cwd": i.cwd,
                "transcript_path": i.transcript_path,
                "tool_name": i.tool_name,
                "tool_input": build_claude_tool_input(&i.tool_name, &i.tool_input, None),
                "tool_use_id": i.tool_use_id,
                "hook_event_name": inner.as_str(),
            });
            if let Some(ref err) = i.error {
                obj["error"] = json!(err);
            }
            obj
        }
        HookEvent::Stop(i) => {
            let mut obj = json!({
                "session_id": i.session_id,
                "cwd": i.cwd,
                "transcript_path": i.transcript_path,
                "stop_hook_active": i.stop_hook_active,
                "hook_event_name": inner.as_str(),
            });
            if let Some(ref msg) = i.last_assistant_message {
                obj["last_assistant_message"] = json!(msg);
            }
            obj
        }
    };
    serde_json::to_vec(&out).ok().map(|bytes| (inner, bytes))
}

fn build_claude_tool_input(tool_name: &str, ti: &HookToolInput, extra: Option<&Value>) -> Value {
    if tool_name == "Bash" {
        let mut obj = json!({ "command": ti.command });
        if let Some(bg) = ti.run_in_background {
            obj["run_in_background"] = json!(bg);
        }
        return obj;
    }
    if WRITE_TOOLS.contains(&tool_name) {
        let mut obj = json!({ "file_path": ti.file_path });
        if let Some(src) = extra {
            copy_write_content(&mut obj, src);
        }
        return obj;
    }
    if READ_TOOLS.contains(&tool_name) {
        return json!({ "file_path": ti.file_path });
    }
    match extra {
        Some(v) if v.is_object() => v.clone(),
        _ => json!({}),
    }
}

/// Strips `-`, `_`, `.` and ASCII-lowercases a harness event name for matching.
pub(crate) fn normalize_event_name(event: &str) -> String {
    event
        .chars()
        .filter(|c| *c != '-' && *c != '_' && *c != '.')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Returns `Some(owned)` if `value[key]` is a non-empty JSON string.
pub(crate) fn non_empty_str(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned)
}

/// Returns the first non-empty string found under `keys` in `value`.
pub(crate) fn first_non_empty_str(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| non_empty_str(value, k))
}

/// Interprets an error field from a harness payload; returns `None` for null,
/// false, blank string, or empty object.
pub(crate) fn non_empty_error(value: &Value) -> Option<String> {
    match value {
        Value::Null | Value::Bool(false) => None,
        Value::String(s) if s.trim().is_empty() => None,
        Value::String(s) => Some(s.clone()),
        Value::Object(m) if m.is_empty() => None,
        other => Some(other.to_string()),
    }
}

/// Extracts a trimmed non-empty `systemMessage` string from a Claude `HookOutput`.
pub(crate) fn extract_system_message(output: &HookOutput) -> Option<String> {
    if output.exit_code != 0 || output.stdout.is_empty() {
        return None;
    }
    let value: Value = serde_json::from_str(&output.stdout).ok()?;
    let msg = value.get("systemMessage")?.as_str()?.trim();
    (!msg.is_empty()).then(|| msg.to_owned())
}

/// Parsed decision from a Claude-shaped `PreToolUse` [`HookOutput`].
pub(crate) enum PreToolDecision {
    Deny(String),
    Ask(String),
    Warn(String),
    Allow,
}

/// Parses a Claude-shaped `PreToolUse` [`HookOutput`] once into a typed decision.
pub(crate) fn parse_claude_pre_tool_output(output: &HookOutput) -> PreToolDecision {
    if output.stdout.is_empty() {
        return PreToolDecision::Allow;
    }
    let Ok(value) = serde_json::from_str::<Value>(&output.stdout) else {
        return PreToolDecision::Allow;
    };
    let specific = &value["hookSpecificOutput"];
    if let Some(perm) = specific["permissionDecision"].as_str() {
        if let Some(reason) = specific["permissionDecisionReason"]
            .as_str()
            .filter(|r| !r.trim().is_empty())
        {
            match perm {
                "deny" => return PreToolDecision::Deny(reason.to_owned()),
                "ask" => return PreToolDecision::Ask(reason.to_owned()),
                _ => {}
            }
        }
    }
    if let Some(msg) = value
        .get("systemMessage")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return PreToolDecision::Warn(msg.to_owned());
    }
    PreToolDecision::Allow
}

/// Emits a JSON `Value` on stdout with exit code 0.
pub(crate) fn json_output(val: Value) -> HookOutput {
    HookOutput { exit_code: 0, stdout: val.to_string(), stderr: String::new() }
}

/// Emits `{ "<key>": "<val>" }` on stdout with exit code 0.
pub(crate) fn allow_json(key: &str, val: &str) -> HookOutput {
    json_output(json!({ key: val }))
}

/// Emits `{}` on stdout with exit code 0.
pub(crate) fn empty_json() -> HookOutput {
    HookOutput { exit_code: 0, stdout: "{}".to_owned(), stderr: String::new() }
}

/// Extracts the first non-empty path string from `tool_input` using `keys` in order.
pub(crate) fn extract_write_path(tool_input: &Value, keys: &[&str]) -> Option<String> {
    first_non_empty_str(tool_input, keys)
}

/// Extracts an integer exit code (`exit_code`, `exitCode`, or `exit`) from a single JSON value.
pub(crate) fn value_exit_code(value: &Value) -> Option<i64> {
    value
        .get("exit_code")
        .or_else(|| value.get("exitCode"))
        .or_else(|| value.get("exit"))
        .and_then(Value::as_i64)
}

/// Extracts an integer exit code from top-level `payload` or any of its nested objects.
pub(crate) fn extract_exit_code(payload: &Value, nested_keys: &[&str]) -> Option<i64> {
    value_exit_code(payload).or_else(|| {
        nested_keys
            .iter()
            .find_map(|k| payload.get(*k).and_then(value_exit_code))
    })
}

/// Takes a tool-input field from `payload` by checking `keys` in order, parsing
/// JSON-encoded strings into `Value` without cloning inline objects.
pub(crate) fn take_tool_input_field(payload: &mut Value, keys: &[&str]) -> Value {
    let Some(map) = payload.as_object_mut() else {
        return Value::Null;
    };
    for &key in keys {
        if let Some(val) = map.shift_remove(key) {
            return match val {
                // Text that is no JSON is the input itself (a patch).
                Value::String(s) => serde_json::from_str::<Value>(&s).unwrap_or(Value::String(s)),
                other => other,
            };
        }
    }
    Value::Null
}

/// Moves a response field (`tool_response`, `output`, `result`, etc.) out of
/// `payload` without cloning large stdout strings. Objects are returned as-is;
/// strings are wrapped in `{"stdout": s}`.
pub(crate) fn take_post_response(payload: &mut Value, keys: &[&str]) -> Option<Value> {
    let map = payload.as_object_mut()?;
    for &key in keys {
        if let Some(val) = map.shift_remove(key) {
            return match val {
                Value::Object(m) => Some(Value::Object(m)),
                Value::String(s) => Some(json!({ "stdout": s })),
                _ => None,
            };
        }
    }
    None
}

/// Declarative per-harness tool classification table for [`normalize_tool`].
pub(crate) struct ToolMap<'a> {
    pub shell_tools: &'a [&'a str],
    pub extra_write_tools: &'a [&'a str],
    pub extra_read_tools: &'a [&'a str],
    pub write_path_keys: &'a [&'a str],
    pub command_keys: &'a [&'a str],
    pub include_run_in_background: bool,
}

/// Result of normalizing a harness tool call into Claude-compatible fields.
pub(crate) struct NormalizedTool {
    pub tool_name: String,
    pub tool_input: HookToolInput,
    /// Raw `tool_input` JSON retained only for `Write` (lazy `content_pattern`)
    /// and non-Bash/Write/Read `Tool` (`when: tool`). `None` for Bash/Read.
    pub extra_tool_input: Option<Value>,
}

impl NormalizedTool {
    pub(crate) fn bash(command: String, run_in_background: Option<bool>) -> Self {
        Self {
            tool_name: "Bash".to_owned(),
            tool_input: HookToolInput { command: Some(command), run_in_background, ..Default::default() },
            extra_tool_input: None,
        }
    }

    pub(crate) fn write(tool_name: &str, file_path: String, extra: Option<Value>) -> Self {
        Self {
            tool_name: tool_name.to_owned(),
            tool_input: HookToolInput { file_path: Some(file_path), ..Default::default() },
            extra_tool_input: extra,
        }
    }

    pub(crate) fn read(file_path: String) -> Self {
        Self {
            tool_name: "Read".to_owned(),
            tool_input: HookToolInput { file_path: Some(file_path), ..Default::default() },
            extra_tool_input: None,
        }
    }

    pub(crate) fn other(tool_name: String, tool_input: Value) -> Self {
        let extra = if tool_input.is_object() { tool_input } else { json!({}) };
        Self {
            tool_name,
            tool_input: HookToolInput::default(),
            extra_tool_input: Some(extra),
        }
    }
}

/// Normalizes a `(tool_name, tool_input)` pair into a typed [`NormalizedTool`],
/// taking `tool_input` by value to avoid cloning large write/tool arguments.
pub(crate) fn normalize_tool(
    tool_name: &str,
    tool_input: Value,
    map: &ToolMap<'_>,
) -> Option<NormalizedTool> {
    if map.shell_tools.contains(&tool_name) {
        let command = first_non_empty_str(&tool_input, map.command_keys)?;
        let bg = map
            .include_run_in_background
            .then(|| tool_input.get("run_in_background").and_then(Value::as_bool))
            .flatten();
        return Some(NormalizedTool::bash(command, bg));
    }
    if let Some(&canonical) = WRITE_TOOLS.iter().find(|&&t| t == tool_name) {
        let file_path = extract_write_path(&tool_input, map.write_path_keys)?;
        return Some(NormalizedTool::write(canonical, file_path, Some(tool_input)));
    }
    if map.extra_write_tools.contains(&tool_name) {
        let file_path = extract_write_path(&tool_input, map.write_path_keys)?;
        return Some(NormalizedTool::write("Write", file_path, Some(tool_input)));
    }
    if READ_TOOLS.contains(&tool_name) || map.extra_read_tools.contains(&tool_name) {
        let file_path = extract_write_path(&tool_input, map.write_path_keys)?;
        return Some(NormalizedTool::read(file_path));
    }
    (!tool_name.is_empty()).then(|| NormalizedTool::other(tool_name.to_owned(), tool_input))
}

/// Tools whose input is a patch in the `apply_patch` format, where an adapter
/// lists them as write tools.
const PATCH_TOOLS: [&str; 2] = ["apply_patch", "patch"];
/// Where the input of a patch tool may hold the patch: Codex's `command`,
/// OpenCode's and Amp's `patchText`.
const PATCH_TEXT_KEYS: [&str; 4] = ["command", "patch", "input", "patchText"];

/// Translates a `PreToolUse` call: one event, or one per file for a patch.
pub(crate) fn pre_tool_translation(
    meta: EventMeta,
    tool_name: &str,
    tool_input: Value,
    map: &ToolMap<'_>,
) -> Option<Translation> {
    if PATCH_TOOLS.contains(&tool_name) && map.extra_write_tools.contains(&tool_name) {
        let own_path = extract_write_path(&tool_input, map.write_path_keys);
        let writes = patch_writes(&tool_input, map.write_path_keys);
        // Only the path the input names itself: no patch, a write as any other.
        if writes.iter().any(|(path, added)| added.is_some() || own_path.as_ref() != Some(path)) {
            return Some(patch_batch(&meta, writes));
        }
    }
    Some(Translation::single(meta.pre_tool(normalize_tool(tool_name, tool_input, map)?)))
}

/// One write event for each file of `patch_writes`.
pub(crate) fn patch_batch(meta: &EventMeta, writes: Vec<(String, Option<String>)>) -> Translation {
    Translation::Batch(writes.into_iter().map(|(path, added)| meta.clone().pre_tool_write(path, added)).collect())
}

/// The files the input of a patch tool writes, in order and without
/// repeats, each with the lines the patch adds to it: the path the input
/// names itself (`path_keys`), if any, then the paths
/// `ratchet_shell::apply_patch_paths` finds in the patch. The lines after a
/// `*** Move to:` are added to the old path and the new one.
///
/// A header with a blank before it is a header where a file's section
/// starts, and an unchanged line of the file inside one. It is read both
/// ways: up to the next header without a blank, the lines after it are added
/// to its file and to all that were named before it.
pub(crate) fn patch_writes(tool_input: &Value, path_keys: &[&str]) -> Vec<(String, Option<String>)> {
    let mut writes: Vec<(String, Option<String>)> = Vec::new();
    let mut at: BTreeMap<String, usize> = BTreeMap::new();
    // The files the next lines are added to.
    let mut open: BTreeSet<usize> = BTreeSet::new();
    if let Some(path) = extract_write_path(tool_input, path_keys) {
        at.insert(path.clone(), 0);
        writes.push((path, None));
        open.insert(0);
    }
    let texts = std::iter::once(tool_input.as_str())
        .chain(PATCH_TEXT_KEYS.iter().map(|key| tool_input.get(*key).and_then(Value::as_str)))
        .flatten();
    for line in texts.flat_map(str::lines) {
        if let Some(added) = line.strip_prefix('+') {
            for &i in &open {
                match &mut writes[i].1 {
                    Some(text) => {
                        text.push('\n');
                        text.push_str(added);
                    }
                    none => *none = Some(added.to_owned()),
                }
            }
            continue;
        }
        let header = line.trim_start();
        if !header.starts_with("*** ") {
            continue;
        }
        let Some(path) = ratchet_shell::apply_patch_paths(header).pop() else { continue };
        let i = *at.entry(path).or_insert_with_key(|path| {
            writes.push((path.clone(), None));
            writes.len() - 1
        });
        // Only this one surely ends the section before it.
        if header.len() == line.len() && !header.starts_with("*** Move to:") {
            open.clear();
        }
        open.insert(i);
    }
    writes
}

/// Lazily extracts write/edit content directly from a harness's `tool_input`
/// JSON `Value` (called only when `plan.has_write_content_rules()` is true).
pub(crate) fn extract_write_content_from_value(src: &Value) -> Option<String> {
    if let Some(s) = first_non_empty_str(src, &["content", "Content", "CodeContent", "code"]) {
        return Some(s);
    }
    if let Some(s) = first_non_empty_str(src, &NEW_TEXT_KEYS) {
        return Some(s);
    }
    if let Some(s) = non_empty_str(src, "new_source") {
        return Some(s);
    }
    let joined: Vec<String> = edits_of(src)?.iter().filter_map(|e| first_non_empty_str(e, &NEW_TEXT_KEYS)).collect();
    (!joined.is_empty()).then(|| joined.join("\n"))
}

/// What the harnesses call the new text of an edit.
const NEW_TEXT_KEYS: [&str; 6] = ["new_string", "newString", "new_str", "newText", "ReplacementContent", "Replacement"];

/// The edits of a call that makes several: `edits`, or Antigravity's
/// `ReplacementChunks`.
fn edits_of(src: &Value) -> Option<&Vec<Value>> {
    ["edits", "ReplacementChunks"].iter().find_map(|key| src.get(*key).and_then(Value::as_array))
}

/// Copies write-content fields (`content`, `new_string`, `new_source`, `edits`)
/// from a harness's `tool_input` JSON into a Claude-shaped `tool_input` object.
pub(crate) fn copy_write_content(dst: &mut Value, src: &Value) {
    let Some(dst_obj) = dst.as_object_mut() else { return };
    for (src_key, dst_key) in [
        ("content", "content"),
        ("Content", "content"),
        ("CodeContent", "content"),
        ("code", "content"),
        ("new_source", "new_source"),
    ]
    .into_iter()
    .chain(NEW_TEXT_KEYS.map(|key| (key, "new_string")))
    {
        if !dst_obj.contains_key(dst_key) {
            if let Some(s) = src.get(src_key).and_then(Value::as_str) {
                if !s.is_empty() {
                    dst_obj.insert(dst_key.to_owned(), Value::String(s.to_owned()));
                }
            }
        }
    }
    if !dst_obj.contains_key("edits") {
        if let Some(edits) = edits_of(src) {
            let mut edits = edits.clone();
            for edit in &mut edits {
                let text = first_non_empty_str(edit, &NEW_TEXT_KEYS);
                if let (Some(edit), Some(text)) = (edit.as_object_mut(), text) {
                    edit.insert("new_string".to_owned(), Value::String(text));
                }
            }
            dst_obj.insert("edits".to_owned(), Value::Array(edits));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn added_lines_go_to_the_file_they_are_added_to() {
        let writes = |input: Value| {
            let writes = patch_writes(&input, &["path"]).into_iter();
            writes.map(|(path, added)| format!("{path}: {}", added.unwrap_or_else(|| "-".to_owned()))).collect::<Vec<_>>()
        };
        let patch = "*** Begin Patch\r\n*** Update File: a\r\n*** Move to: b\r\n@@\r\n-0\r\n+1\r\n+++2\r\n*** Delete File: c\r\n*** Add File: d\r\n+*** Add File: e\r\n*** Update File: a\r\n+3\r\n*** End Patch";
        let expected = ["a: 1\n++2\n3", "b: 1\n++2", "c: -", "d: *** Add File: e"];
        for input in [json!({ "command": patch }), json!({ "patchText": patch }), json!(patch)] {
            assert_eq!(writes(input), expected);
        }
        // An indented header: a header, or an unchanged line of the file.
        assert_eq!(writes(json!({ "patch": "*** Update File: a\n *** Update File: b\n+1\n *** Add File: c\n+2\n*** Add File: d\n+3" })), ["a: 1\n2", "b: 1\n2", "c: 2", "d: 3"]);
        assert_eq!(writes(json!(" *** Update File: a\n*** Move to: b\n+1\n *** Move to: c\n+2\n*** Delete File: d")), ["a: 1\n2", "b: 1\n2", "c: 2", "d: -"]);
        // The path the input names itself.
        assert_eq!(writes(json!({ "path": "a", "patch": "@@\n+1" })), ["a: 1"]);
        assert!(writes(json!({ "patch": "@@\n+1" })).is_empty());
    }
}
