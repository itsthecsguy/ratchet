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

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};

use crate::{copy_write_content, fail_closed_on_corrupt, handle_claude_entry, Harness, Options};

pub const HARNESS_ARG: &str = "gemini";

const SHELL_TOOLS: [&str; 4] = ["run_shell_command", "Bash", "shell", "shell_command"];
const EXTRA_WRITE_TOOLS: [&str; 5] = ["write_file", "replace", "edit_file", "create_file", "delete_file"];
const EXTRA_READ_TOOLS: [&str; 2] = ["read_many_files", "read"];

fn normalize_event_name(event: &str) -> String {
    event
        .chars()
        .filter(|c| *c != '-' && *c != '_' && *c != '.')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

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

fn empty_json() -> HookOutput {
    HookOutput {
        exit_code: 0,
        stdout: "{}".to_owned(),
        stderr: String::new(),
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
    if serde_json::from_slice::<Value>(stdin).ok().is_none_or(|v| !v.is_object()) {
        if let Some(out) = fail_closed_on_corrupt(event, Harness::Gemini, stdin, "corrupt hook payload") {
            return out;
        }
        return empty_json();
    }
    let translated = catch_unwind(AssertUnwindSafe(|| translate_input(event, stdin))).ok().flatten();
    let Some((inner_event, payload)) = translated else {
        return empty_json();
    };
    let inner = Options {
        stamp: options.stamp.clone(),
        pattern: None,
        quiet: options.quiet,
        harness: Harness::Gemini,
    };
    let output = handle_claude_entry(inner_event, &payload, &inner, arm_watchdog, started);
    catch_unwind(AssertUnwindSafe(|| translate_output(event, &output))).unwrap_or_else(|_| empty_json())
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

fn extract_write_path(tool_input: &Value) -> Option<String> {
    ["file_path", "path", "target_file", "notebook_path"]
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

fn response_exit_code(payload: &Value) -> Option<i64> {
    payload
        .get("exit_code")
        .or_else(|| payload.get("exitCode"))
        .and_then(Value::as_i64)
        .or_else(|| {
            let resp = payload.get("tool_response")?;
            resp.get("exit_code").or_else(|| resp.get("exitCode")).and_then(Value::as_i64)
        })
}

/// Translates a Gemini CLI JSON hook payload into Claude-shaped event bytes.
/// Returns `None` for invalid JSON or unsupported tools (fail open to `{}`).
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    let payload: Value = serde_json::from_slice(stdin).ok()?;
    let object = payload.as_object()?;

    let session_id = non_empty_str(&payload, "session_id")
        .or_else(|| non_empty_str(&payload, "sessionId"))
        .unwrap_or_default();
    let cwd = non_empty_str(&payload, "cwd").unwrap_or_default();

    let mut out = json!({
        "session_id": session_id,
        "cwd": cwd,
        "transcript_path": non_empty_str(&payload, "transcript_path"),
    });

    let inner = match event {
        HookEventName::SessionStart => HookEventName::SessionStart,
        HookEventName::PreToolUse => {
            let tool_name = non_empty_str(&payload, "tool_name")?;
            let tool_input = object.get("tool_input").unwrap_or(&Value::Null);
            let (tool, input) = normalize_tool(&tool_name, tool_input)?;
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(non_empty_str(&payload, "tool_use_id"));
            HookEventName::PreToolUse
        }
        HookEventName::PostToolUse => {
            let tool_name = non_empty_str(&payload, "tool_name")?;
            if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                return None;
            }
            let tool_input = object.get("tool_input").unwrap_or(&Value::Null);
            let (tool, input) = normalize_tool(&tool_name, tool_input)?;
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(non_empty_str(&payload, "tool_use_id"));

            let resp = object.get("tool_response");
            let failed_err = object
                .get("error")
                .and_then(non_empty_error)
                .or_else(|| resp.and_then(|r| r.get("error")).and_then(non_empty_error))
                .or_else(|| {
                    response_exit_code(&payload)
                        .filter(|&c| c != 0)
                        .map(|c| format!("Exit code {c}"))
                })
                .or_else(|| {
                    resp.and_then(|r| r.get("success"))
                        .and_then(Value::as_bool)
                        .filter(|ok| !ok)
                        .map(|_| "tool failed".to_owned())
                });

            if let Some(err) = failed_err {
                out["error"] = json!(err);
                HookEventName::PostToolUseFailure
            } else {
                match resp {
                    Some(Value::Object(map)) => out["tool_response"] = Value::Object(map.clone()),
                    Some(Value::String(s)) => out["tool_response"] = json!({ "stdout": s }),
                    _ => {}
                }
                HookEventName::PostToolUse
            }
        }
        HookEventName::PostToolUseFailure => {
            let tool_name = non_empty_str(&payload, "tool_name")?;
            if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                return None;
            }
            let tool_input = object.get("tool_input").unwrap_or(&Value::Null);
            let (tool, input) = normalize_tool(&tool_name, tool_input)?;
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(non_empty_str(&payload, "tool_use_id"));
            if let Some(err) = object.get("error").and_then(non_empty_error) {
                out["error"] = json!(err);
            }
            HookEventName::PostToolUseFailure
        }
        HookEventName::Stop => {
            let active = object.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
            out["stop_hook_active"] = json!(active);
            if let Some(msg) = non_empty_str(&payload, "prompt_response")
                .or_else(|| non_empty_str(&payload, "last_assistant_message"))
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

/// Translates a Claude-shaped `HookOutput` into the Gemini CLI strict JSON
/// contract (always exit 0; empty/allow emits `{}`).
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
                        return emit(json!({ "decision": "deny", "reason": reason }));
                    }
                }
                if let Some(msg) = value
                    .get("systemMessage")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return emit(json!({ "decision": "allow", "systemMessage": msg }));
                }
            }
            empty_json()
        }
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return emit(json!({ "decision": "deny", "reason": output.stderr }));
            }
            if let Some(msg) = extract_system_message(output) {
                return emit(json!({ "decision": "allow", "systemMessage": msg }));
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
