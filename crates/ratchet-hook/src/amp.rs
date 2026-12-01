//! The Amp adapter: `ratchet hook <Event> --harness amp`.
//!
//! Invoked by `.amp/plugins/ratchet.ts` delegating Amp Plugin API events:
//! - `session.start`: `{thread: {id}, cwd}`
//! - `tool.call`: `{thread: {id}, toolUseID, tool, input, cwd}`
//!   (`shell_command`/`Bash` -> `input.command`; `edit_file`/`create_file`/`write_file` -> `input.path`/`input.file_path`)
//! - `tool.result`: `{thread: {id}, toolUseID, tool, input, output|result, status?, error?, exitCode?, cwd}`
//! - `agent.end`: `{thread: {id}, status, cwd, continuationCount?, message?}`
//!   (short-circuits when `status != "done"`, e.g. `"cancelled"` or `"error"`)
//!
//! Out (ALWAYS exit 0 + JSON):
//! - `tool.call` Deny -> `{"action":"reject-and-continue","message":"..."}`
//! - `tool.call` Warn -> `{"action":"allow","systemMessage":"..."}`
//! - `tool.call` Allow / unsupported / errors -> `{"action":"allow"}`
//! - `agent.end` Block -> `{"action":"continue","userMessage":"..."}`
//! - `agent.end` Warn -> `{"systemMessage":"..."}`
//! - `agent.end` Allow / non-`done` -> `{}`
//! - `session.start` / `tool.result` -> `{}` (or `{"systemMessage":"..."}` on `session.start`).

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};

use crate::{copy_write_content, fail_closed_on_corrupt, handle_claude_entry, Harness, Options};

pub const HARNESS_ARG: &str = "amp";

const SHELL_TOOLS: [&str; 5] = ["shell_command", "Bash", "bash", "shell", "run_command"];
const EXTRA_WRITE_TOOLS: [&str; 5] = ["edit_file", "create_file", "write_file", "delete_file", "apply_patch"];
const EXTRA_READ_TOOLS: [&str; 2] = ["read", "view"];

fn normalize_event_name(event: &str) -> String {
    event
        .chars()
        .filter(|c| *c != '-' && *c != '_' && *c != '.')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Parses either an Amp plugin event name (`session.start`, `tool.call`,
/// `tool.result`, `agent.end`) or a standard Ratchet hook event name.
pub fn parse_event(event: &str) -> Option<HookEventName> {
    match normalize_event_name(event).as_str() {
        "sessionstart" => Some(HookEventName::SessionStart),
        "toolcall" | "pretooluse" => Some(HookEventName::PreToolUse),
        "toolresult" | "posttooluse" => Some(HookEventName::PostToolUse),
        "posttoolusefailure" => Some(HookEventName::PostToolUseFailure),
        "agentend" | "stop" => Some(HookEventName::Stop),
        _ => HookEventName::parse(event),
    }
}

fn tool_allow_json() -> HookOutput {
    HookOutput {
        exit_code: 0,
        stdout: json!({ "action": "allow" }).to_string(),
        stderr: String::new(),
    }
}

fn empty_json() -> HookOutput {
    HookOutput {
        exit_code: 0,
        stdout: "{}".to_owned(),
        stderr: String::new(),
    }
}

fn fail_open_for(event: HookEventName) -> HookOutput {
    match event {
        HookEventName::PreToolUse => tool_allow_json(),
        _ => empty_json(),
    }
}

/// Handles one Amp hook event from raw stdin bytes without exiting.
pub fn handle(event: HookEventName, stdin: &[u8], options: &Options) -> HookOutput {
    handle_entry(event, stdin, options, false, Instant::now())
}

pub(crate) fn handle_entry(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    if serde_json::from_slice::<Value>(stdin).ok().is_none_or(|v| !v.is_object()) {
        if let Some(out) = fail_closed_on_corrupt(event, Harness::Amp, stdin, "corrupt hook payload") {
            return out;
        }
        return fail_open_for(event);
    }
    let translated = catch_unwind(AssertUnwindSafe(|| translate_input(event, stdin))).ok().flatten();
    let Some((inner_event, payload)) = translated else {
        return fail_open_for(event);
    };
    let inner = Options {
        stamp: options.stamp.clone(),
        pattern: None,
        quiet: options.quiet,
        harness: Harness::Amp,
    };
    let output = handle_claude_entry(inner_event, &payload, &inner, arm_watchdog, started);
    catch_unwind(AssertUnwindSafe(|| translate_output(event, &output))).unwrap_or_else(|_| fail_open_for(event))
}

fn non_empty_str(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned)
}

fn non_empty_error(value: &Value) -> Option<String> {
    match value {
        Value::Null | Value::Bool(false) => None,
        Value::String(s) if s.trim().is_empty() => None,
        Value::String(s) => Some(s.clone()),
        Value::Object(m) if m.is_empty() => None,
        other => Some(other.to_string()),
    }
}

fn parse_tool_input(payload: &Value) -> Value {
    let raw = payload
        .get("input")
        .or_else(|| payload.get("tool_input"))
        .or_else(|| payload.get("toolInput"));
    match raw {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s).unwrap_or(Value::Null),
        Some(other) => other.clone(),
        None => Value::Null,
    }
}

fn extract_session_id(payload: &Value) -> String {
    payload
        .get("thread")
        .and_then(|t| non_empty_str(t, "id"))
        .or_else(|| non_empty_str(payload, "thread_id"))
        .or_else(|| non_empty_str(payload, "threadId"))
        .or_else(|| non_empty_str(payload, "session_id"))
        .or_else(|| non_empty_str(payload, "sessionId"))
        .unwrap_or_default()
}

fn extract_write_path(tool_input: &Value) -> Option<String> {
    ["path", "file_path", "filePath", "notebook_path", "target_file"]
        .iter()
        .find_map(|k| non_empty_str(tool_input, k))
}

fn normalize_tool(tool_name: &str, tool_input: &Value) -> Option<(String, Value)> {
    if SHELL_TOOLS.contains(&tool_name) {
        let command = non_empty_str(tool_input, "command").or_else(|| non_empty_str(tool_input, "cmd"))?;
        return Some(("Bash".to_owned(), json!({ "command": command })));
    }
    if let Some(&canonical) = WRITE_TOOLS.iter().find(|&&t| t == tool_name) {
        let file_path = extract_write_path(tool_input)?;
        let mut input = json!({ "file_path": file_path });
        copy_write_content(&mut input, tool_input);
        return Some((canonical.to_owned(), input));
    }
    if EXTRA_WRITE_TOOLS.contains(&tool_name) {
        let file_path = extract_write_path(tool_input)?;
        let mut input = json!({ "file_path": file_path });
        copy_write_content(&mut input, tool_input);
        return Some(("Write".to_owned(), input));
    }
    if READ_TOOLS.contains(&tool_name) || EXTRA_READ_TOOLS.contains(&tool_name) {
        let file_path = extract_write_path(tool_input)?;
        return Some(("Read".to_owned(), json!({ "file_path": file_path })));
    }
    if !tool_name.is_empty() {
        let input = if tool_input.is_object() { tool_input.clone() } else { json!({}) };
        return Some((tool_name.to_owned(), input));
    }
    None
}

fn extract_exit_code(payload: &Value) -> Option<i64> {
    payload
        .get("exitCode")
        .or_else(|| payload.get("exit_code"))
        .and_then(Value::as_i64)
        .or_else(|| {
            let resp = payload
                .get("output")
                .or_else(|| payload.get("result"))
                .or_else(|| payload.get("tool_response"))?;
            resp.get("exitCode").or_else(|| resp.get("exit_code")).and_then(Value::as_i64)
        })
}

/// Translates an Amp JSON hook payload into Claude-shaped event bytes.
/// Returns `None` for invalid JSON, unsupported tools, or `agent.end` when
/// `status != "done"`.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    let payload: Value = serde_json::from_slice(stdin).ok()?;
    let object = payload.as_object()?;

    let session_id = extract_session_id(&payload);
    let cwd = non_empty_str(&payload, "cwd")
        .or_else(|| non_empty_str(&payload, "workspace"))
        .or_else(|| non_empty_str(&payload, "workspaceDir"))
        .unwrap_or_default();

    let mut out = json!({
        "session_id": session_id,
        "cwd": cwd,
        "transcript_path": non_empty_str(&payload, "transcript_path"),
    });

    let tool_use_id = non_empty_str(&payload, "toolUseID")
        .or_else(|| non_empty_str(&payload, "toolUseId"))
        .or_else(|| non_empty_str(&payload, "tool_use_id"));

    let inner = match event {
        HookEventName::SessionStart => HookEventName::SessionStart,
        HookEventName::PreToolUse => {
            let tool_name = non_empty_str(&payload, "tool")
                .or_else(|| non_empty_str(&payload, "tool_name"))
                .or_else(|| non_empty_str(&payload, "toolName"))?;
            let tool_input = parse_tool_input(&payload);
            let (tool, input) = normalize_tool(&tool_name, &tool_input)?;
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(tool_use_id);
            HookEventName::PreToolUse
        }
        HookEventName::PostToolUse => {
            let tool_name = non_empty_str(&payload, "tool")
                .or_else(|| non_empty_str(&payload, "tool_name"))
                .or_else(|| non_empty_str(&payload, "toolName"))?;
            if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                return None;
            }
            let tool_input = parse_tool_input(&payload);
            let command = non_empty_str(&tool_input, "command")
                .or_else(|| non_empty_str(&tool_input, "cmd"))
                .or_else(|| non_empty_str(&payload, "command"))?;
            out["tool_name"] = json!("Bash");
            out["tool_input"] = json!({ "command": command });
            out["tool_use_id"] = json!(tool_use_id);

            let status_failed = non_empty_str(&payload, "status").is_some_and(|s| {
                matches!(s.as_str(), "error" | "failed" | "rejected" | "cancelled" | "canceled")
            });
            let is_error = object
                .get("isError")
                .or_else(|| object.get("is_error"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let failed_err = object
                .get("error")
                .and_then(non_empty_error)
                .or_else(|| {
                    extract_exit_code(&payload)
                        .filter(|&c| c != 0)
                        .map(|c| format!("Exit code {c}"))
                })
                .or_else(|| (status_failed || is_error).then(|| "tool result error".to_owned()));

            if let Some(err) = failed_err {
                out["error"] = json!(err);
                HookEventName::PostToolUseFailure
            } else {
                let resp = object
                    .get("output")
                    .or_else(|| object.get("result"))
                    .or_else(|| object.get("tool_response"));
                match resp {
                    Some(Value::Object(m)) => out["tool_response"] = Value::Object(m.clone()),
                    Some(Value::String(s)) => out["tool_response"] = json!({ "stdout": s }),
                    _ => {}
                }
                HookEventName::PostToolUse
            }
        }
        HookEventName::PostToolUseFailure => {
            let tool_name = non_empty_str(&payload, "tool")
                .or_else(|| non_empty_str(&payload, "tool_name"))
                .or_else(|| non_empty_str(&payload, "toolName"))?;
            if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                return None;
            }
            let tool_input = parse_tool_input(&payload);
            let command = non_empty_str(&tool_input, "command")
                .or_else(|| non_empty_str(&tool_input, "cmd"))
                .or_else(|| non_empty_str(&payload, "command"))?;
            out["tool_name"] = json!("Bash");
            out["tool_input"] = json!({ "command": command });
            out["tool_use_id"] = json!(tool_use_id);
            if let Some(err) = object.get("error").and_then(non_empty_error) {
                out["error"] = json!(err);
            }
            HookEventName::PostToolUseFailure
        }
        HookEventName::Stop => {
            // Short-circuit `agent.end` if `status` is present and not `"done"`
            // (e.g. `"cancelled"`, `"error"`).
            if let Some(status) = non_empty_str(&payload, "status") {
                if status != "done" {
                    return None;
                }
            }
            let active = object.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false)
                || object
                    .get("continuationCount")
                    .or_else(|| object.get("continuation_count"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    > 0;
            out["stop_hook_active"] = json!(active);
            if let Some(msg) = non_empty_str(&payload, "last_assistant_message")
                .or_else(|| non_empty_str(&payload, "message"))
                .or_else(|| non_empty_str(&payload, "finalMessage"))
            {
                out["last_assistant_message"] = json!(msg);
            }
            HookEventName::Stop
        }
    };
    out["hook_event_name"] = json!(inner.as_str());
    serde_json::to_vec(&out).ok().map(|bytes| (inner, bytes))
}

fn extract_system_message(output: &HookOutput) -> Option<String> {
    if output.exit_code != 0 || output.stdout.is_empty() {
        return None;
    }
    let value: Value = serde_json::from_str(&output.stdout).ok()?;
    let msg = value.get("systemMessage")?.as_str()?.trim();
    (!msg.is_empty()).then(|| msg.to_owned())
}

/// Translates a Claude-shaped `HookOutput` into the Amp plugin contract (always exit 0):
/// - `tool.call` Deny -> `{"action":"reject-and-continue","message":"..."}`
/// - `tool.call` Warn -> `{"action":"allow","systemMessage":"..."}`
/// - `tool.call` Allow -> `{"action":"allow"}`
/// - `agent.end` Block -> `{"action":"continue","userMessage":"..."}`
/// - `agent.end` Allow -> `{}`
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    let emit = |val: Value| HookOutput { exit_code: 0, stdout: val.to_string(), stderr: String::new() };
    match event {
        HookEventName::PreToolUse => {
            if let Ok(value) = serde_json::from_str::<Value>(&output.stdout) {
                let specific = &value["hookSpecificOutput"];
                if matches!(specific["permissionDecision"].as_str(), Some("deny" | "ask")) {
                    if let Some(reason) = specific["permissionDecisionReason"]
                        .as_str()
                        .filter(|r| !r.trim().is_empty())
                    {
                        return emit(json!({
                            "action": "reject-and-continue",
                            "message": reason,
                        }));
                    }
                }
                if let Some(msg) = value
                    .get("systemMessage")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return emit(json!({
                        "action": "allow",
                        "systemMessage": msg,
                    }));
                }
            }
            tool_allow_json()
        }
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return emit(json!({
                    "action": "continue",
                    "userMessage": output.stderr,
                }));
            }
            if let Some(msg) = extract_system_message(output) {
                return emit(json!({ "systemMessage": msg }));
            }
            empty_json()
        }
        HookEventName::SessionStart => match extract_system_message(output) {
            Some(msg) => emit(json!({ "systemMessage": msg })),
            None => empty_json(),
        },
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => empty_json(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_amp_and_standard_event_names() {
        assert_eq!(parse_event("session.start"), Some(HookEventName::SessionStart));
        assert_eq!(parse_event("tool.call"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("tool.result"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("agent.end"), Some(HookEventName::Stop));
        assert_eq!(parse_event("PreToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("unknown.event"), None);
    }

    #[test]
    fn translates_amp_tool_calls_results_and_agent_end_status_filter() {
        let shell = json!({
            "thread": { "id": "T-123" },
            "toolUseID": "tu-1",
            "tool": "shell_command",
            "input": { "command": "npm install" },
            "cwd": "/repo"
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&shell).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "T-123");
        assert_eq!(p["tool_use_id"], "tu-1");
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["tool_input"]["command"], "npm install");

        for (tool, key) in [
            ("edit_file", "path"),
            ("create_file", "path"),
            ("write_file", "file_path"),
        ] {
            let write = json!({
                "thread": { "id": "T-123" },
                "tool": tool,
                "input": { key: "/repo/.env" },
                "cwd": "/repo"
            });
            let (ev, bytes) =
                translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&write).unwrap()).unwrap();
            assert_eq!(ev, HookEventName::PreToolUse);
            let p: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(p["tool_name"], "Write");
            assert_eq!(p["tool_input"]["file_path"], "/repo/.env");
        }

        let res_fail = json!({
            "thread": { "id": "T-123" },
            "tool": "shell_command",
            "input": { "command": "pnpm test" },
            "status": "error",
            "cwd": "/repo"
        });
        let (ev, _) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&res_fail).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);

        // `agent.end` short-circuits whenever `status != "done"`.
        for status in ["cancelled", "error", "aborted"] {
            let end = json!({
                "thread": { "id": "T-123" },
                "status": status,
                "cwd": "/repo"
            });
            assert!(
                translate_input(HookEventName::Stop, &serde_json::to_vec(&end).unwrap()).is_none(),
                "status {status} must short-circuit"
            );
            let out = handle(HookEventName::Stop, &serde_json::to_vec(&end).unwrap(), &Options::default());
            assert_eq!(out.exit_code, 0);
            assert_eq!(serde_json::from_str::<Value>(&out.stdout).unwrap(), json!({}));
        }

        let done = json!({
            "thread": { "id": "T-123" },
            "status": "done",
            "continuationCount": 1,
            "cwd": "/repo"
        });
        let (ev, bytes) = translate_input(HookEventName::Stop, &serde_json::to_vec(&done).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::Stop);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["stop_hook_active"], true);
    }

    #[test]
    fn translates_amp_outputs() {
        let denied = translate_output(HookEventName::PreToolUse, &HookOutput::deny("Use pnpm."));
        assert_eq!(denied.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&denied.stdout).unwrap(),
            json!({ "action": "reject-and-continue", "message": "Use pnpm." })
        );

        let allowed = translate_output(HookEventName::PreToolUse, &HookOutput::silent());
        assert_eq!(allowed.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&allowed.stdout).unwrap(),
            json!({ "action": "allow" })
        );

        let blocked = translate_output(HookEventName::Stop, &HookOutput::stop_block("Run pnpm test."));
        assert_eq!(blocked.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&blocked.stdout).unwrap(),
            json!({ "action": "continue", "userMessage": "Run pnpm test." })
        );

        let stop_ok = translate_output(HookEventName::Stop, &HookOutput::silent());
        assert_eq!(stop_ok.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&stop_ok.stdout).unwrap(), json!({}));
    }
}
