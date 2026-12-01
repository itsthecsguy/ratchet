//! The GitHub Copilot CLI adapter: `ratchet hook <Event> --harness copilot`.
//!
//! In: Accepts BOTH native camelCase payloads (`{sessionId, cwd, toolName,
//! toolArgs, toolResult}`) AND Claude snake_case payloads (`{session_id, cwd,
//! tool_name, tool_input, tool_response}`). `toolArgs` may be either a
//! JSON-encoded string or a JSON object; both are parsed seamlessly.
//!
//! Out (**CRITICAL**: ALWAYS exit 0 — non-zero exit fails CLOSED in Copilot!):
//! - `preToolUse` Deny -> exit 0 + `{"permissionDecision":"deny","permissionDecisionReason":"..."}`
//! - `preToolUse` Warn -> exit 0 + `{"systemMessage":"..."}`
//! - `preToolUse` Allow / unsupported / errors -> exit 0, empty stdout
//! - `agentStop` Block -> exit 0 + `{"decision":"block","reason":"..."}`
//! - `agentStop` Warn -> exit 0 + `{"systemMessage":"..."}`
//! - `agentStop` Allow / errors -> exit 0, empty stdout
//! - `sessionStart` / `postToolUse` / `postToolUseFailure` -> exit 0.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};

use crate::{copy_write_content, fail_closed_on_corrupt, handle_claude_entry, Harness, Options};

pub const HARNESS_ARG: &str = "copilot";

const SHELL_TOOLS: [&str; 11] = [
    "bash",
    "Bash",
    "shell",
    "Shell",
    "shell_command",
    "run_shell_command",
    "run_command",
    "exec_command",
    "powershell",
    "pwsh",
    "sh",
];

const EXTRA_WRITE_TOOLS: [&str; 12] = [
    "edit",
    "write",
    "create",
    "create_file",
    "edit_file",
    "write_file",
    "replace",
    "replace_string_in_file",
    "insert_edit_into_file",
    "delete",
    "delete_file",
    "apply_patch",
];

const EXTRA_READ_TOOLS: [&str; 2] = ["view", "read"];

fn normalize_event_name(event: &str) -> String {
    event
        .chars()
        .filter(|c| *c != '-' && *c != '_' && *c != '.')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Parses either a GitHub Copilot CLI native event name (`sessionStart`,
/// `preToolUse`, `postToolUse`, `postToolUseFailure`, `agentStop`,
/// `subagentStop`) or a standard Claude/Ratchet event name.
pub fn parse_event(event: &str) -> Option<HookEventName> {
    match normalize_event_name(event).as_str() {
        "sessionstart" => Some(HookEventName::SessionStart),
        "pretooluse" => Some(HookEventName::PreToolUse),
        "posttooluse" => Some(HookEventName::PostToolUse),
        "posttoolusefailure" => Some(HookEventName::PostToolUseFailure),
        "agentstop" | "subagentstop" | "stop" => Some(HookEventName::Stop),
        _ => HookEventName::parse(event),
    }
}

/// Handles one GitHub Copilot CLI event from raw stdin bytes without exiting.
/// ALWAYS returns exit 0 (fail-open; non-zero fails closed in Copilot).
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
        if let Some(out) = fail_closed_on_corrupt(event, Harness::Copilot, stdin, "corrupt hook payload") {
            return out;
        }
        return HookOutput::silent();
    }
    let translated = catch_unwind(AssertUnwindSafe(|| translate_input(event, stdin))).ok().flatten();
    let Some((inner_event, payload)) = translated else {
        return HookOutput::silent();
    };
    let inner = Options {
        stamp: options.stamp.clone(),
        pattern: None,
        quiet: options.quiet,
        harness: Harness::Copilot,
    };
    let output = handle_claude_entry(inner_event, &payload, &inner, arm_watchdog, started);
    catch_unwind(AssertUnwindSafe(|| translate_output(event, &output))).unwrap_or_default()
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

/// Parses `toolArgs` (camelCase) or `tool_input` (snake_case), accepting both
/// a JSON-encoded string and an inline JSON object.
fn parse_tool_args(payload: &Value) -> Value {
    let raw = payload
        .get("toolArgs")
        .or_else(|| payload.get("tool_input"))
        .or_else(|| payload.get("toolInput"));
    match raw {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s).unwrap_or(Value::Null),
        Some(other) => other.clone(),
        None => Value::Null,
    }
}

fn extract_write_path(args: &Value) -> Option<String> {
    ["file_path", "filePath", "path", "notebook_path", "target_file"]
        .iter()
        .find_map(|k| non_empty_str(args, k))
}

fn normalize_tool(tool_name: &str, args: &Value) -> Option<(String, Value)> {
    if SHELL_TOOLS.contains(&tool_name) {
        let command = non_empty_str(args, "command")
            .or_else(|| non_empty_str(args, "cmd"))
            .or_else(|| non_empty_str(args, "script"))?;
        let mut input = json!({ "command": command });
        if let Some(bg) = args.get("run_in_background").and_then(Value::as_bool) {
            input["run_in_background"] = json!(bg);
        }
        return Some(("Bash".to_owned(), input));
    }
    if let Some(&canonical) = WRITE_TOOLS.iter().find(|&&t| t == tool_name) {
        let file_path = extract_write_path(args)?;
        let mut input = json!({ "file_path": file_path });
        copy_write_content(&mut input, args);
        return Some((canonical.to_owned(), input));
    }
    if EXTRA_WRITE_TOOLS.contains(&tool_name) {
        let file_path = extract_write_path(args)?;
        let mut input = json!({ "file_path": file_path });
        copy_write_content(&mut input, args);
        return Some(("Write".to_owned(), input));
    }
    if READ_TOOLS.contains(&tool_name) || EXTRA_READ_TOOLS.contains(&tool_name) {
        let file_path = extract_write_path(args)?;
        return Some(("Read".to_owned(), json!({ "file_path": file_path })));
    }
    if !tool_name.is_empty() {
        let input = if args.is_object() { args.clone() } else { json!({}) };
        return Some((tool_name.to_owned(), input));
    }
    None
}

fn extract_exit_code(payload: &Value, resp: Option<&Value>) -> Option<i64> {
    payload
        .get("exitCode")
        .or_else(|| payload.get("exit_code"))
        .and_then(Value::as_i64)
        .or_else(|| {
            let r = resp?;
            r.get("exitCode").or_else(|| r.get("exit_code")).and_then(Value::as_i64)
        })
}

/// Translates a GitHub Copilot CLI JSON hook payload (camelCase or snake_case)
/// into Claude-shaped event bytes.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    let payload: Value = serde_json::from_slice(stdin).ok()?;
    let object = payload.as_object()?;

    let session_id = non_empty_str(&payload, "sessionId")
        .or_else(|| non_empty_str(&payload, "session_id"))
        .or_else(|| non_empty_str(&payload, "conversationId"))
        .or_else(|| non_empty_str(&payload, "conversation_id"))
        .unwrap_or_default();
    let cwd = non_empty_str(&payload, "cwd")
        .or_else(|| non_empty_str(&payload, "workingDirectory"))
        .or_else(|| non_empty_str(&payload, "workspaceRoot"))
        .unwrap_or_default();
    let transcript_path = non_empty_str(&payload, "transcriptPath")
        .or_else(|| non_empty_str(&payload, "transcript_path"));
    let tool_use_id = non_empty_str(&payload, "toolUseId")
        .or_else(|| non_empty_str(&payload, "toolUseID"))
        .or_else(|| non_empty_str(&payload, "tool_use_id"))
        .or_else(|| non_empty_str(&payload, "invocationId"));

    let mut out = json!({
        "session_id": session_id,
        "cwd": cwd,
        "transcript_path": transcript_path,
    });

    let inner = match event {
        HookEventName::SessionStart => HookEventName::SessionStart,
        HookEventName::PreToolUse => {
            let tool_name = non_empty_str(&payload, "toolName")
                .or_else(|| non_empty_str(&payload, "tool_name"))?;
            let args = parse_tool_args(&payload);
            let (tool, input) = normalize_tool(&tool_name, &args)?;
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(tool_use_id);
            HookEventName::PreToolUse
        }
        HookEventName::PostToolUse => {
            let tool_name = non_empty_str(&payload, "toolName")
                .or_else(|| non_empty_str(&payload, "tool_name"))?;
            if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                return None;
            }
            let args = parse_tool_args(&payload);
            let (tool, input) = normalize_tool(&tool_name, &args)?;
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(tool_use_id);

            let resp = object.get("toolResult").or_else(|| object.get("tool_response"));
            let result_type_failed = resp
                .and_then(|r| non_empty_str(r, "resultType"))
                .is_some_and(|rt| matches!(rt.as_str(), "failure" | "error" | "denied"));
            let is_error = object
                .get("isError")
                .or_else(|| object.get("is_error"))
                .or_else(|| resp.and_then(|r| r.get("isError").or_else(|| r.get("is_error"))))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let failed_err = object
                .get("error")
                .and_then(non_empty_error)
                .or_else(|| resp.and_then(|r| r.get("error")).and_then(non_empty_error))
                .or_else(|| {
                    extract_exit_code(&payload, resp)
                        .filter(|&c| c != 0)
                        .map(|c| format!("Exit code {c}"))
                })
                .or_else(|| (result_type_failed || is_error).then(|| "tool failed".to_owned()));

            if let Some(err) = failed_err {
                out["error"] = json!(err);
                HookEventName::PostToolUseFailure
            } else {
                match resp {
                    Some(Value::Object(map)) => {
                        if map.contains_key("stdout") {
                            out["tool_response"] = Value::Object(map.clone());
                        } else if let Some(text) = map.get("textResultForLlm").and_then(Value::as_str) {
                            out["tool_response"] = json!({ "stdout": text });
                        } else {
                            out["tool_response"] = Value::Object(map.clone());
                        }
                    }
                    Some(Value::String(s)) => out["tool_response"] = json!({ "stdout": s }),
                    _ => {}
                }
                HookEventName::PostToolUse
            }
        }
        HookEventName::PostToolUseFailure => {
            let tool_name = non_empty_str(&payload, "toolName")
                .or_else(|| non_empty_str(&payload, "tool_name"))?;
            if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                return None;
            }
            let args = parse_tool_args(&payload);
            let (tool, input) = normalize_tool(&tool_name, &args)?;
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(tool_use_id);
            if let Some(err) = object.get("error").and_then(non_empty_error) {
                out["error"] = json!(err);
            }
            HookEventName::PostToolUseFailure
        }
        HookEventName::Stop => {
            if let Some(reason) = non_empty_str(&payload, "stopReason")
                .or_else(|| non_empty_str(&payload, "status"))
            {
                if matches!(reason.as_str(), "aborted" | "cancelled" | "canceled" | "error" | "user_abort") {
                    return None;
                }
            }
            let active = object
                .get("stop_hook_active")
                .or_else(|| object.get("stopHookActive"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || object
                    .get("continuationCount")
                    .or_else(|| object.get("continuation_count"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    > 0;
            out["stop_hook_active"] = json!(active);
            if let Some(msg) = non_empty_str(&payload, "last_assistant_message")
                .or_else(|| non_empty_str(&payload, "lastAssistantMessage"))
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

/// Translates a Claude-shaped `HookOutput` into the GitHub Copilot CLI output
/// contract. ALWAYS returns `exit_code == 0` (non-zero fails closed in Copilot).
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
                            "permissionDecision": "deny",
                            "permissionDecisionReason": reason,
                        }));
                    }
                }
                if let Some(msg) = value
                    .get("systemMessage")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return emit(json!({ "systemMessage": msg }));
                }
            }
            HookOutput::silent()
        }
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return emit(json!({
                    "decision": "block",
                    "reason": output.stderr,
                }));
            }
            if let Some(msg) = extract_system_message(output) {
                return emit(json!({ "systemMessage": msg }));
            }
            HookOutput::silent()
        }
        HookEventName::SessionStart => match extract_system_message(output) {
            Some(msg) => emit(json!({ "systemMessage": msg })),
            None => HookOutput::silent(),
        },
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => HookOutput::silent(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_copilot_and_claude_event_names() {
        assert_eq!(parse_event("sessionStart"), Some(HookEventName::SessionStart));
        assert_eq!(parse_event("preToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("postToolUse"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("postToolUseFailure"), Some(HookEventName::PostToolUseFailure));
        assert_eq!(parse_event("agentStop"), Some(HookEventName::Stop));
        assert_eq!(parse_event("SessionStart"), Some(HookEventName::SessionStart));
        assert_eq!(parse_event("Stop"), Some(HookEventName::Stop));
        assert_eq!(parse_event("other"), None);
    }

    #[test]
    fn accepts_camel_case_snake_case_and_string_or_object_tool_args() {
        // Native camelCase with JSON-encoded string `toolArgs`.
        let native_str = json!({
            "sessionId": "cp-1",
            "cwd": "/repo",
            "toolName": "bash",
            "toolArgs": "{\"command\":\"npm install zod\"}"
        });
        let (ev, bytes) =
            translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&native_str).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "cp-1");
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["tool_input"]["command"], "npm install zod");

        // Native camelCase with inline object `toolArgs`.
        let native_obj = json!({
            "sessionId": "cp-1",
            "cwd": "/repo",
            "toolName": "edit",
            "toolArgs": { "path": "/repo/.env" }
        });
        let (ev, bytes) =
            translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&native_obj).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_name"], "Write");
        assert_eq!(p["tool_input"]["file_path"], "/repo/.env");

        // Claude snake_case payload.
        let snake = json!({
            "session_id": "cp-2",
            "cwd": "/repo",
            "tool_name": "Bash",
            "tool_input": { "command": "pnpm test" }
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&snake).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "cp-2");
        assert_eq!(p["tool_name"], "Bash");

        // Native postToolUse with `toolResult.resultType == "failure"`.
        let post_fail = json!({
            "sessionId": "cp-1",
            "cwd": "/repo",
            "toolName": "bash",
            "toolArgs": "{\"command\":\"pnpm test\"}",
            "toolResult": { "resultType": "failure", "textResultForLlm": "1 failed" }
        });
        let (ev, _) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&post_fail).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);

        // Native postToolUse with `toolResult.resultType == "success"`.
        let post_ok = json!({
            "sessionId": "cp-1",
            "cwd": "/repo",
            "toolName": "bash",
            "toolArgs": { "command": "pnpm test" },
            "toolResult": { "resultType": "success", "textResultForLlm": "all ok" }
        });
        let (ev, bytes) =
            translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&post_ok).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_response"]["stdout"], "all ok");
    }

    #[test]
    fn always_exits_zero_and_translates_deny_and_stop_block() {
        let denied = translate_output(HookEventName::PreToolUse, &HookOutput::deny("Use pnpm."));
        assert_eq!(denied.exit_code, 0);
        assert!(denied.stderr.is_empty());
        assert_eq!(
            serde_json::from_str::<Value>(&denied.stdout).unwrap(),
            json!({
                "permissionDecision": "deny",
                "permissionDecisionReason": "Use pnpm."
            })
        );

        let allowed = translate_output(HookEventName::PreToolUse, &HookOutput::silent());
        assert_eq!(allowed.exit_code, 0);
        assert!(allowed.stdout.is_empty());

        let blocked = translate_output(HookEventName::Stop, &HookOutput::stop_block("Run pnpm test."));
        assert_eq!(blocked.exit_code, 0);
        assert!(blocked.stderr.is_empty());
        assert_eq!(
            serde_json::from_str::<Value>(&blocked.stdout).unwrap(),
            json!({
                "decision": "block",
                "reason": "Run pnpm test."
            })
        );

        // Fail-open on malformed JSON MUST exit 0 (never fail closed).
        let bad = handle(HookEventName::PreToolUse, b"{invalid", &Options::default());
        assert_eq!(bad.exit_code, 0);
    }
}
