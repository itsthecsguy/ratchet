//! The Gemini CLI adapter: `ratchet hook <Event> --harness gemini`.
//!
//! In: JSON payloads from Gemini CLI hooks (`.gemini/settings.json`):
//! - `SessionStart`: `{session_id, transcript_path, cwd, hook_event_name}`
//! - `BeforeTool`: `{session_id, cwd, tool_name, tool_input, ...}`
//!   (`run_shell_command` -> `tool_input.command`; `write_file`/`replace` -> `tool_input.file_path`)
//! - `AfterTool`: `{session_id, cwd, tool_name, tool_input, tool_response, error?, ...}`
//! - `AfterAgent`: `{session_id, cwd, prompt_response?, stop_hook_active?, ...}`
//!
//! Out (ALWAYS exit 0 + strict JSON on stdout; never plain text):
//! - `BeforeTool` Deny -> `{"decision":"deny","reason":"..."}`
//! - `BeforeTool` Warn -> `{"decision":"allow","systemMessage":"..."}`
//! - `BeforeTool` Allow / unsupported / errors -> `{}`
//! - `AfterAgent` Block -> `{"decision":"deny","reason":"..."}`
//! - `AfterAgent` Warn -> `{"decision":"allow","systemMessage":"..."}`
//! - `AfterAgent` Allow -> `{}`
//! - `SessionStart` -> `{"systemMessage":"..."}` or `{}`
//! - `AfterTool` -> `{}`.

use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

use crate::translate::{
    empty_json, extract_exit_code, extract_system_message, first_non_empty_str, json_output,
    non_empty_error, non_empty_str, normalize_event_name, normalize_tool,
    parse_claude_pre_tool_output, run_adapter_entry, take_post_response, translate_input_bytes,
    EventMeta, HookTranslator, PreToolDecision, ToolMap, Translation,
};
use crate::{Harness, Options};

pub const HARNESS_ARG: &str = "gemini";

const SHELL_TOOLS: [&str; 4] = ["run_shell_command", "Bash", "shell", "shell_command"];
const EXTRA_WRITE_TOOLS: [&str; 5] = ["write_file", "replace", "edit_file", "create_file", "delete_file"];
const EXTRA_READ_TOOLS: [&str; 2] = ["read_many_files", "read"];
const WRITE_PATH_KEYS: [&str; 4] = ["file_path", "path", "target_file", "notebook_path"];
const COMMAND_KEYS: [&str; 2] = ["command", "cmd"];

const TOOL_MAP: ToolMap<'static> = ToolMap {
    shell_tools: &SHELL_TOOLS,
    extra_write_tools: &EXTRA_WRITE_TOOLS,
    extra_read_tools: &EXTRA_READ_TOOLS,
    write_path_keys: &WRITE_PATH_KEYS,
    command_keys: &COMMAND_KEYS,
    include_run_in_background: false,
};

struct GeminiTranslator;

/// Parses either a Gemini CLI native hook event name (`SessionStart`,
/// `BeforeTool`, `AfterTool`, `AfterAgent`) or a standard Ratchet hook event
/// name.
pub fn parse_event(event: &str) -> Option<HookEventName> {
    match normalize_event_name(event).as_str() {
        "sessionstart" => Some(HookEventName::SessionStart),
        "beforetool" | "pretooluse" => Some(HookEventName::PreToolUse),
        "aftertool" | "posttooluse" => Some(HookEventName::PostToolUse),
        "posttoolusefailure" => Some(HookEventName::PostToolUseFailure),
        "afteragent" | "stop" => Some(HookEventName::Stop),
        _ => HookEventName::parse(event),
    }
}

/// Handles one Gemini CLI hook event from raw stdin bytes without exiting.
/// Always emits valid JSON on stdout with exit 0 (fail-open `{}`).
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
    run_adapter_entry(&GeminiTranslator, event, stdin, options, arm_watchdog, started)
}

impl HookTranslator for GeminiTranslator {
    fn harness(&self) -> Harness {
        Harness::Gemini
    }

    fn fail_open_fallback(&self, _event: HookEventName) -> HookOutput {
        empty_json()
    }

    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation> {
        let meta = EventMeta {
            session_id: first_non_empty_str(payload, &["session_id", "sessionId"]).unwrap_or_default(),
            cwd: non_empty_str(payload, "cwd").unwrap_or_default(),
            transcript_path: non_empty_str(payload, "transcript_path"),
            tool_use_id: non_empty_str(payload, "tool_use_id"),
        };

        let translated = match event {
            HookEventName::SessionStart => meta.session_start(),
            HookEventName::PreToolUse => {
                let tool_name = non_empty_str(payload, "tool_name")?;
                let tool_input = payload.as_object_mut()?.shift_remove("tool_input").unwrap_or(Value::Null);
                meta.pre_tool(normalize_tool(&tool_name, tool_input, &TOOL_MAP)?)
            }
            HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
                let tool_name = non_empty_str(payload, "tool_name")?;
                if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                    return None;
                }
                let tool_input = payload.as_object_mut()?.shift_remove("tool_input").unwrap_or(Value::Null);
                let norm = normalize_tool(&tool_name, tool_input, &TOOL_MAP)?;
                if event == HookEventName::PostToolUseFailure {
                    meta.post_tool_failure(norm, payload.get("error").and_then(non_empty_error))
                } else {
                    let resp = payload.get("tool_response");
                    let failed_err = payload
                        .get("error")
                        .and_then(non_empty_error)
                        .or_else(|| resp.and_then(|r| r.get("error")).and_then(non_empty_error))
                        .or_else(|| {
                            extract_exit_code(payload, &["tool_response"])
                                .filter(|&c| c != 0)
                                .map(|c| format!("Exit code {c}"))
                        })
                        .or_else(|| {
                            resp.and_then(|r| r.get("success"))
                                .and_then(Value::as_bool)
                                .filter(|ok| !ok)
                                .map(|_| "tool failed".to_owned())
                        });
                    match failed_err {
                        Some(err) => meta.post_tool_failure(norm, Some(err)),
                        None => meta.post_tool(norm, take_post_response(payload, &["tool_response"])),
                    }
                }
            }
            HookEventName::Stop => {
                let active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
                let msg = first_non_empty_str(payload, &["prompt_response", "last_assistant_message"]);
                meta.stop(active, msg)
            }
        };
        Some(Translation::single(translated))
    }

    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput {
        translate_output(event, output)
    }
}

/// Translates a Gemini CLI JSON hook payload into Claude-shaped event bytes.
/// Returns `None` for invalid JSON or unsupported tools (fail open to `{}`).
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_bytes(&GeminiTranslator, event, stdin)
}

/// Translates a Claude-shaped `HookOutput` into the Gemini CLI strict JSON
/// contract (always exit 0; empty/allow emits `{}`).
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    match event {
        HookEventName::PreToolUse => match parse_claude_pre_tool_output(output) {
            PreToolDecision::Deny(reason) | PreToolDecision::Ask(reason) => {
                json_output(json!({ "decision": "deny", "reason": reason }))
            }
            PreToolDecision::Warn(msg) => {
                json_output(json!({ "decision": "allow", "systemMessage": msg }))
            }
            PreToolDecision::Allow => empty_json(),
        },
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return json_output(json!({ "decision": "deny", "reason": output.stderr }));
            }
            if let Some(msg) = extract_system_message(output) {
                return json_output(json!({ "decision": "allow", "systemMessage": msg }));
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
    fn parses_gemini_and_standard_event_names() {
        assert_eq!(parse_event("SessionStart"), Some(HookEventName::SessionStart));
        assert_eq!(parse_event("BeforeTool"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("before_tool"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("AfterTool"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("AfterAgent"), Some(HookEventName::Stop));
        assert_eq!(parse_event("PreToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("Stop"), Some(HookEventName::Stop));
        assert_eq!(parse_event("Unknown"), None);
    }

    #[test]
    fn translates_gemini_shell_write_after_tool_and_after_agent() {
        let shell = json!({
            "session_id": "g1",
            "cwd": "/repo",
            "hook_event_name": "BeforeTool",
            "tool_name": "run_shell_command",
            "tool_input": { "command": "npm install zod" }
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&shell).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "g1");
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["tool_input"]["command"], "npm install zod");

        for tool in ["write_file", "replace"] {
            let write = json!({
                "session_id": "g1",
                "cwd": "/repo",
                "tool_name": tool,
                "tool_input": { "file_path": "/repo/.env" }
            });
            let (ev, bytes) =
                translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&write).unwrap()).unwrap();
            assert_eq!(ev, HookEventName::PreToolUse);
            let p: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(p["tool_name"], "Write");
            assert_eq!(p["tool_input"]["file_path"], "/repo/.env");
        }

        let after_ok = json!({
            "session_id": "g1",
            "cwd": "/repo",
            "tool_name": "run_shell_command",
            "tool_input": { "command": "pnpm test" },
            "tool_response": { "stdout": "ok", "exit_code": 0 }
        });
        let (ev, bytes) =
            translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&after_ok).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_response"]["stdout"], "ok");

        let after_fail = json!({
            "session_id": "g1",
            "cwd": "/repo",
            "tool_name": "run_shell_command",
            "tool_input": { "command": "pnpm test" },
            "tool_response": { "exit_code": 1, "stderr": "boom" }
        });
        let (ev, _) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&after_fail).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);

        let after_agent = json!({
            "session_id": "g1",
            "cwd": "/repo",
            "prompt_response": "All done.",
            "stop_hook_active": true
        });
        let (ev, bytes) =
            translate_input(HookEventName::Stop, &serde_json::to_vec(&after_agent).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::Stop);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["stop_hook_active"], true);
        assert_eq!(p["last_assistant_message"], "All done.");
    }

    #[test]
    fn translates_outputs_to_strict_json_exit_zero() {
        let denied = translate_output(HookEventName::PreToolUse, &HookOutput::deny("Use pnpm."));
        assert_eq!(denied.exit_code, 0);
        assert!(denied.stderr.is_empty());
        assert_eq!(
            serde_json::from_str::<Value>(&denied.stdout).unwrap(),
            json!({ "decision": "deny", "reason": "Use pnpm." })
        );

        let warned = translate_output(
            HookEventName::PreToolUse,
            &HookOutput::system_message(&["ratchet: [warn] Use pnpm.".into()]),
        );
        assert_eq!(warned.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&warned.stdout).unwrap(),
            json!({ "decision": "allow", "systemMessage": "ratchet: [warn] Use pnpm." })
        );

        let allowed = translate_output(HookEventName::PreToolUse, &HookOutput::silent());
        assert_eq!(allowed.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&allowed.stdout).unwrap(), json!({}));

        let blocked = translate_output(HookEventName::Stop, &HookOutput::stop_block("Run pnpm test."));
        assert_eq!(blocked.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&blocked.stdout).unwrap(),
            json!({ "decision": "deny", "reason": "Run pnpm test." })
        );

        let stop_ok = translate_output(HookEventName::Stop, &HookOutput::silent());
        assert_eq!(stop_ok.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&stop_ok.stdout).unwrap(), json!({}));

        // Invalid JSON fails open to strict `{}` with exit 0.
        let bad = handle(HookEventName::PreToolUse, b"not json", &Options::default());
        assert_eq!(bad.exit_code, 0);
        assert_eq!(bad.stdout, "{}");
    }
}
