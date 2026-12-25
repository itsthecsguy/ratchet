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

use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

use crate::translate::{
    extract_exit_code, extract_system_message, first_non_empty_str, json_output, non_empty_error,
    non_empty_str, normalize_event_name, normalize_tool, parse_claude_pre_tool_output,
    pre_tool_translation, run_adapter_entry, take_tool_input_field, translate_input_bytes, EventMeta, HookTranslator,
    PreToolDecision, ToolMap, Translation,
};
use crate::{Harness, Options};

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
const WRITE_PATH_KEYS: [&str; 5] = ["file_path", "filePath", "path", "notebook_path", "target_file"];
const COMMAND_KEYS: [&str; 3] = ["command", "cmd", "script"];

const TOOL_MAP: ToolMap<'static> = ToolMap {
    shell_tools: &SHELL_TOOLS,
    extra_write_tools: &EXTRA_WRITE_TOOLS,
    extra_read_tools: &EXTRA_READ_TOOLS,
    write_path_keys: &WRITE_PATH_KEYS,
    command_keys: &COMMAND_KEYS,
    include_run_in_background: true,
};

struct CopilotTranslator;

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
    run_adapter_entry(&CopilotTranslator, event, stdin, options, arm_watchdog, started)
}

fn take_copilot_response(payload: &mut Value) -> Option<Value> {
    let map = payload.as_object_mut()?;
    let val = map.shift_remove("toolResult").or_else(|| map.shift_remove("tool_response"))?;
    match val {
        Value::Object(mut m) => {
            if !m.contains_key("stdout") {
                if let Some(Value::String(text)) = m.shift_remove("textResultForLlm") {
                    return Some(json!({ "stdout": text }));
                }
            }
            Some(Value::Object(m))
        }
        Value::String(s) => Some(json!({ "stdout": s })),
        _ => None,
    }
}

impl HookTranslator for CopilotTranslator {
    fn harness(&self) -> Harness {
        Harness::Copilot
    }

    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation> {
        let meta = EventMeta {
            session_id: first_non_empty_str(
                payload,
                &["sessionId", "session_id", "conversationId", "conversation_id"],
            )
            .unwrap_or_default(),
            cwd: first_non_empty_str(payload, &["cwd", "workingDirectory", "workspaceRoot"])
                .unwrap_or_default(),
            transcript_path: first_non_empty_str(payload, &["transcriptPath", "transcript_path"]),
            tool_use_id: first_non_empty_str(
                payload,
                &["toolUseId", "toolUseID", "tool_use_id", "invocationId"],
            ),
        };

        let translated = match event {
            HookEventName::SessionStart => meta.session_start(),
            HookEventName::PreToolUse => {
                let tool_name = first_non_empty_str(payload, &["toolName", "tool_name"])?;
                let args = take_tool_input_field(payload, &["toolArgs", "tool_input", "toolInput"]);
                return pre_tool_translation(meta, &tool_name, args, &TOOL_MAP);
            }
            HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
                let tool_name = first_non_empty_str(payload, &["toolName", "tool_name"])?;
                if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                    return None;
                }
                let args = take_tool_input_field(payload, &["toolArgs", "tool_input", "toolInput"]);
                let norm = normalize_tool(&tool_name, args, &TOOL_MAP)?;
                if event == HookEventName::PostToolUseFailure {
                    meta.post_tool_failure(norm, payload.get("error").and_then(non_empty_error))
                } else {
                    let resp = payload.get("toolResult").or_else(|| payload.get("tool_response"));
                    let result_type_failed = resp
                        .and_then(|r| non_empty_str(r, "resultType"))
                        .is_some_and(|rt| matches!(rt.as_str(), "failure" | "error" | "denied"));
                    let is_error = payload
                        .get("isError")
                        .or_else(|| payload.get("is_error"))
                        .or_else(|| resp.and_then(|r| r.get("isError").or_else(|| r.get("is_error"))))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let failed_err = payload
                        .get("error")
                        .and_then(non_empty_error)
                        .or_else(|| resp.and_then(|r| r.get("error")).and_then(non_empty_error))
                        .or_else(|| {
                            extract_exit_code(payload, &["toolResult", "tool_response"])
                                .filter(|&c| c != 0)
                                .map(|c| format!("Exit code {c}"))
                        })
                        .or_else(|| (result_type_failed || is_error).then(|| "tool failed".to_owned()));
                    match failed_err {
                        Some(err) => meta.post_tool_failure(norm, Some(err)),
                        None => meta.post_tool(norm, take_copilot_response(payload)),
                    }
                }
            }
            HookEventName::Stop => {
                if first_non_empty_str(payload, &["stopReason", "status"]).is_some_and(|r| {
                    matches!(r.as_str(), "aborted" | "cancelled" | "canceled" | "error" | "user_abort")
                }) {
                    return None;
                }
                let active = payload
                    .get("stop_hook_active")
                    .or_else(|| payload.get("stopHookActive"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || payload
                        .get("continuationCount")
                        .or_else(|| payload.get("continuation_count"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        > 0;
                let msg = first_non_empty_str(payload, &["last_assistant_message", "lastAssistantMessage"]);
                meta.stop(active, msg)
            }
        };
        Some(Translation::single(translated))
    }

    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput {
        translate_output(event, output)
    }
}

/// Translates a GitHub Copilot CLI JSON hook payload (camelCase or snake_case)
/// into Claude-shaped event bytes.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_bytes(&CopilotTranslator, event, stdin)
}

/// Translates a Claude-shaped `HookOutput` into the GitHub Copilot CLI output
/// contract. ALWAYS returns `exit_code == 0` (non-zero fails closed in Copilot).
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    match event {
        HookEventName::PreToolUse => match parse_claude_pre_tool_output(output) {
            PreToolDecision::Deny(reason) | PreToolDecision::Ask(reason) => json_output(json!({
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            })),
            PreToolDecision::Warn(msg) => json_output(json!({ "systemMessage": msg })),
            PreToolDecision::Allow => HookOutput::silent(),
        },
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return json_output(json!({
                    "decision": "block",
                    "reason": output.stderr,
                }));
            }
            if let Some(msg) = extract_system_message(output) {
                return json_output(json!({ "systemMessage": msg }));
            }
            HookOutput::silent()
        }
        HookEventName::SessionStart => match extract_system_message(output) {
            Some(msg) => json_output(json!({ "systemMessage": msg })),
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
