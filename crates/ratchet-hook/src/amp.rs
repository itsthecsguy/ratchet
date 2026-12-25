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

use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

use crate::translate::{
    allow_json, empty_json, extract_exit_code, extract_system_message, first_non_empty_str,
    json_output, non_empty_error, non_empty_str, normalize_event_name,
    parse_claude_pre_tool_output, pre_tool_translation, run_adapter_entry, take_post_response, take_tool_input_field,
    translate_input_bytes, EventMeta, HookTranslator, NormalizedTool, PreToolDecision, ToolMap,
    Translation,
};
use crate::{Harness, Options};

pub const HARNESS_ARG: &str = "amp";

const SHELL_TOOLS: [&str; 5] = ["shell_command", "Bash", "bash", "shell", "run_command"];
const EXTRA_WRITE_TOOLS: [&str; 5] = ["edit_file", "create_file", "write_file", "delete_file", "apply_patch"];
const EXTRA_READ_TOOLS: [&str; 2] = ["read", "view"];
const WRITE_PATH_KEYS: [&str; 5] = ["path", "file_path", "filePath", "notebook_path", "target_file"];
const COMMAND_KEYS: [&str; 2] = ["command", "cmd"];

const TOOL_MAP: ToolMap<'static> = ToolMap {
    shell_tools: &SHELL_TOOLS,
    extra_write_tools: &EXTRA_WRITE_TOOLS,
    extra_read_tools: &EXTRA_READ_TOOLS,
    write_path_keys: &WRITE_PATH_KEYS,
    command_keys: &COMMAND_KEYS,
    include_run_in_background: false,
};

struct AmpTranslator;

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
    run_adapter_entry(&AmpTranslator, event, stdin, options, arm_watchdog, started)
}

fn extract_session_id(payload: &Value) -> String {
    payload
        .get("thread")
        .and_then(|t| non_empty_str(t, "id"))
        .or_else(|| first_non_empty_str(payload, &["thread_id", "threadId", "session_id", "sessionId"]))
        .unwrap_or_default()
}

impl HookTranslator for AmpTranslator {
    fn harness(&self) -> Harness {
        Harness::Amp
    }

    fn fail_open_fallback(&self, event: HookEventName) -> HookOutput {
        match event {
            HookEventName::PreToolUse => allow_json("action", "allow"),
            _ => empty_json(),
        }
    }

    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation> {
        let meta = EventMeta {
            session_id: extract_session_id(payload),
            cwd: first_non_empty_str(payload, &["cwd", "workspace", "workspaceDir"]).unwrap_or_default(),
            transcript_path: non_empty_str(payload, "transcript_path"),
            tool_use_id: first_non_empty_str(payload, &["toolUseID", "toolUseId", "tool_use_id"]),
        };

        let translated = match event {
            HookEventName::SessionStart => meta.session_start(),
            HookEventName::PreToolUse => {
                let tool_name = first_non_empty_str(payload, &["tool", "tool_name", "toolName"])?;
                let tool_input = take_tool_input_field(payload, &["input", "tool_input", "toolInput"]);
                return pre_tool_translation(meta, &tool_name, tool_input, &TOOL_MAP);
            }
            HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
                let tool_name = first_non_empty_str(payload, &["tool", "tool_name", "toolName"])?;
                if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                    return None;
                }
                let tool_input = take_tool_input_field(payload, &["input", "tool_input", "toolInput"]);
                let command = first_non_empty_str(&tool_input, &COMMAND_KEYS)
                    .or_else(|| non_empty_str(payload, "command"))?;
                let norm = NormalizedTool::bash(command, None);
                if event == HookEventName::PostToolUseFailure {
                    meta.post_tool_failure(norm, payload.get("error").and_then(non_empty_error))
                } else {
                    let status_failed = non_empty_str(payload, "status").is_some_and(|s| {
                        matches!(s.as_str(), "error" | "failed" | "rejected" | "cancelled" | "canceled")
                    });
                    let is_error = payload
                        .get("isError")
                        .or_else(|| payload.get("is_error"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let failed_err = payload
                        .get("error")
                        .and_then(non_empty_error)
                        .or_else(|| {
                            extract_exit_code(payload, &["output", "result", "tool_response"])
                                .filter(|&c| c != 0)
                                .map(|c| format!("Exit code {c}"))
                        })
                        .or_else(|| (status_failed || is_error).then(|| "tool result error".to_owned()));
                    match failed_err {
                        Some(err) => meta.post_tool_failure(norm, Some(err)),
                        None => {
                            let resp = take_post_response(payload, &["output", "result", "tool_response"]);
                            meta.post_tool(norm, resp)
                        }
                    }
                }
            }
            HookEventName::Stop => {
                // Short-circuit `agent.end` if `status` is present and not `"done"`.
                if non_empty_str(payload, "status").is_some_and(|s| s != "done") {
                    return None;
                }
                let active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false)
                    || payload
                        .get("continuationCount")
                        .or_else(|| payload.get("continuation_count"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        > 0;
                let msg = first_non_empty_str(payload, &["last_assistant_message", "message", "finalMessage"]);
                meta.stop(active, msg)
            }
        };
        Some(Translation::single(translated))
    }

    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput {
        translate_output(event, output)
    }
}

/// Translates an Amp JSON hook payload into Claude-shaped event bytes.
/// Returns `None` for invalid JSON, unsupported tools, or `agent.end` when
/// `status != "done"`.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_bytes(&AmpTranslator, event, stdin)
}

/// Translates a Claude-shaped `HookOutput` into the Amp plugin contract (always exit 0):
/// - `tool.call` Deny -> `{"action":"reject-and-continue","message":"..."}`
/// - `tool.call` Warn -> `{"action":"allow","systemMessage":"..."}`
/// - `tool.call` Allow -> `{"action":"allow"}`
/// - `agent.end` Block -> `{"action":"continue","userMessage":"..."}`
/// - `agent.end` Allow -> `{}`
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    match event {
        HookEventName::PreToolUse => match parse_claude_pre_tool_output(output) {
            PreToolDecision::Deny(reason) | PreToolDecision::Ask(reason) => json_output(json!({
                "action": "reject-and-continue",
                "message": reason,
            })),
            PreToolDecision::Warn(msg) => json_output(json!({
                "action": "allow",
                "systemMessage": msg,
            })),
            PreToolDecision::Allow => allow_json("action", "allow"),
        },
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return json_output(json!({
                    "action": "continue",
                    "userMessage": output.stderr,
                }));
            }
            if let Some(msg) = extract_system_message(output) {
                return json_output(json!({ "systemMessage": msg }));
            }
            empty_json()
        }
        HookEventName::SessionStart => match extract_system_message(output) {
            Some(msg) => json_output(json!({ "systemMessage": msg })),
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
