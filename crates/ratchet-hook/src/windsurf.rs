//! The Windsurf (Cascade) adapter: `ratchet hook <Event> --harness windsurf`.
//!
//! In: JSON payloads from `.windsurf/hooks.json`:
//! `{agent_action_name, trajectory_id, execution_id, timestamp, tool_info}`:
//! - `pre_run_command`: `tool_info.{command_line, cwd}`
//! - `pre_write_code`: `tool_info.{file_path, edits}`
//! - `post_run_command`: `tool_info.{command_line, cwd, exit_code?, output?}`
//! - `post_write_code` / `post_cascade_response`: observational only.
//!
//! Out:
//! - `pre_run_command` / `pre_write_code` Deny -> **exit code 2** with reason on **stderr** (empty stdout);
//! - Warn -> exit code 0 with warning on stdout;
//! - Allow / fail-open / `post_run_command` / `post_cascade_response` -> exit code 0 (silent).

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

use crate::{copy_write_content, fail_closed_on_corrupt, handle_claude_entry, Harness, Options};

pub const HARNESS_ARG: &str = "windsurf";

fn normalize_event_name(event: &str) -> String {
    event
        .chars()
        .filter(|c| *c != '-' && *c != '_' && *c != '.')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Parses either a Windsurf Cascade hook event name (`pre_run_command`,
/// `pre_write_code`, `pre_read_code`, `pre_mcp_tool_use`, `post_run_command`,
/// `post_write_code`, `post_cascade_response`) or a standard Ratchet hook event name.
pub fn parse_event(event: &str) -> Option<HookEventName> {
    match normalize_event_name(event).as_str() {
        "sessionstart" => Some(HookEventName::SessionStart),
        "preruncommand" | "prewritecode" | "prereadcode" | "premcptooluse" | "pretooluse" => {
            Some(HookEventName::PreToolUse)
        }
        "postruncommand" | "postwritecode" | "posttooluse" => Some(HookEventName::PostToolUse),
        "posttoolusefailure" => Some(HookEventName::PostToolUseFailure),
        "postcascaderesponse" | "stop" => Some(HookEventName::Stop),
        _ => HookEventName::parse(event),
    }
}

/// Handles one Windsurf Cascade event from raw stdin bytes without exiting.
/// Blocks strictly via exit code 2 + stderr; allows / fails open via exit 0.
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
        if let Some(out) = fail_closed_on_corrupt(event, Harness::Windsurf, stdin, "corrupt hook payload") {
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
        harness: Harness::Windsurf,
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

fn extract_exit_code(payload: &Value, info: &Value) -> Option<i64> {
    info.get("exit_code")
        .or_else(|| info.get("exitCode"))
        .or_else(|| payload.get("exit_code"))
        .or_else(|| payload.get("exitCode"))
        .and_then(Value::as_i64)
}

/// Translates a Windsurf Cascade JSON hook payload into Claude-shaped event
/// bytes. Returns `None` for invalid JSON or unsupported actions (fail open).
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    let payload: Value = serde_json::from_slice(stdin).ok()?;
    let object = payload.as_object()?;
    let info = object
        .get("tool_info")
        .or_else(|| object.get("tool_input"))
        .unwrap_or(&Value::Null);

    let session_id = non_empty_str(&payload, "trajectory_id")
        .or_else(|| non_empty_str(&payload, "session_id"))
        .or_else(|| non_empty_str(&payload, "conversation_id"))
        .unwrap_or_default();
    let cwd = non_empty_str(info, "cwd")
        .or_else(|| non_empty_str(&payload, "cwd"))
        .unwrap_or_default();
    let tool_use_id = non_empty_str(&payload, "execution_id")
        .or_else(|| non_empty_str(&payload, "tool_use_id"));
    let action = non_empty_str(&payload, "agent_action_name")
        .map(|s| normalize_event_name(&s))
        .unwrap_or_default();

    let mut out = json!({
        "session_id": session_id,
        "cwd": cwd,
        "transcript_path": non_empty_str(&payload, "transcript_path"),
    });

    let inner = match event {
        HookEventName::SessionStart => HookEventName::SessionStart,
        HookEventName::PreToolUse => {
            if action == "prereadcode" {
                let file_path = non_empty_str(info, "file_path")
                    .or_else(|| non_empty_str(info, "path"))
                    .or_else(|| non_empty_str(info, "target_file"))
                    .or_else(|| non_empty_str(&payload, "file_path"))?;
                out["tool_name"] = json!("Read");
                out["tool_input"] = json!({ "file_path": file_path });
            } else if action == "premcptooluse" {
                let tool_name = non_empty_str(info, "mcp_tool_name")
                    .or_else(|| non_empty_str(info, "tool_name"))
                    .or_else(|| non_empty_str(&payload, "tool_name"))?;
                let args = info
                    .get("mcp_tool_arguments")
                    .or_else(|| info.get("arguments"))
                    .cloned()
                    .unwrap_or_else(|| if info.is_object() { info.clone() } else { json!({}) });
                out["tool_name"] = json!(tool_name);
                out["tool_input"] = if args.is_object() { args } else { json!({}) };
            } else if action == "preruncommand"
                || (action != "prewritecode"
                    && (non_empty_str(info, "command_line").is_some()
                        || non_empty_str(info, "command").is_some()))
            {
                let command = non_empty_str(info, "command_line")
                    .or_else(|| non_empty_str(info, "command"))
                    .or_else(|| non_empty_str(&payload, "command_line"))
                    .or_else(|| non_empty_str(&payload, "command"))?;
                out["tool_name"] = json!("Bash");
                out["tool_input"] = json!({ "command": command });
            } else if action == "prewritecode"
                || non_empty_str(info, "file_path").is_some()
                || non_empty_str(info, "path").is_some()
            {
                let file_path = non_empty_str(info, "file_path")
                    .or_else(|| non_empty_str(info, "path"))
                    .or_else(|| non_empty_str(info, "target_file"))
                    .or_else(|| non_empty_str(&payload, "file_path"))?;
                let mut input = json!({ "file_path": file_path });
                copy_write_content(&mut input, info);
                out["tool_name"] = json!("Write");
                out["tool_input"] = input;
            } else {
                let tool_name =
                    non_empty_str(info, "tool_name").or_else(|| non_empty_str(&payload, "tool_name"))?;
                out["tool_name"] = json!(tool_name);
                out["tool_input"] = if info.is_object() { info.clone() } else { json!({}) };
            }
            out["tool_use_id"] = json!(tool_use_id);
            HookEventName::PreToolUse
        }
        HookEventName::PostToolUse => {
            if action == "postwritecode" {
                return None;
            }
            let command = non_empty_str(info, "command_line")
                .or_else(|| non_empty_str(info, "command"))
                .or_else(|| non_empty_str(&payload, "command_line"))
                .or_else(|| non_empty_str(&payload, "command"))?;
            out["tool_name"] = json!("Bash");
            out["tool_input"] = json!({ "command": command });
            out["tool_use_id"] = json!(tool_use_id);

            let failed_err = info
                .get("error")
                .and_then(non_empty_error)
                .or_else(|| object.get("error").and_then(non_empty_error))
                .or_else(|| {
                    extract_exit_code(&payload, info)
                        .filter(|&c| c != 0)
                        .map(|c| format!("Exit code {c}"))
                });
            if let Some(err) = failed_err {
                out["error"] = json!(err);
                HookEventName::PostToolUseFailure
            } else {
                if let Some(output) = info
                    .get("output")
                    .or_else(|| info.get("stdout"))
                    .or_else(|| object.get("output"))
                    .and_then(Value::as_str)
                {
                    out["tool_response"] = json!({ "stdout": output });
                }
                HookEventName::PostToolUse
            }
        }
        HookEventName::PostToolUseFailure => {
            let command = non_empty_str(info, "command_line")
                .or_else(|| non_empty_str(info, "command"))?;
            out["tool_name"] = json!("Bash");
            out["tool_input"] = json!({ "command": command });
            out["tool_use_id"] = json!(tool_use_id);
            if let Some(err) = info
                .get("error")
                .and_then(non_empty_error)
                .or_else(|| object.get("error").and_then(non_empty_error))
            {
                out["error"] = json!(err);
            }
            HookEventName::PostToolUseFailure
        }
        HookEventName::Stop => {
            // `post_cascade_response` is async/observational only: never block.
            out["stop_hook_active"] = json!(true);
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

/// Translates a Claude-shaped `HookOutput` into the Windsurf Cascade contract:
/// - `PreToolUse` Deny -> **exit code 2** with reason on **stderr**;
/// - `PreToolUse` Warn -> exit code 0 with message on stdout;
/// - Allow / `PostToolUse` / `Stop` -> exit code 0 (silent).
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    match event {
        HookEventName::PreToolUse => {
            if let Ok(value) = serde_json::from_str::<Value>(&output.stdout) {
                let specific = &value["hookSpecificOutput"];
                if matches!(specific["permissionDecision"].as_str(), Some("deny" | "ask")) {
                    if let Some(reason) = specific["permissionDecisionReason"]
                        .as_str()
                        .filter(|r| !r.trim().is_empty())
                    {
                        return HookOutput {
                            exit_code: 2,
                            stdout: String::new(),
                            stderr: reason.to_owned(),
                        };
                    }
                }
                if let Some(msg) = value
                    .get("systemMessage")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return HookOutput {
                        exit_code: 0,
                        stdout: msg.to_owned(),
                        stderr: String::new(),
                    };
                }
            }
            HookOutput::silent()
        }
        HookEventName::SessionStart => match extract_system_message(output) {
            Some(msg) => HookOutput { exit_code: 0, stdout: msg, stderr: String::new() },
            None => HookOutput::silent(),
        },
        // Windsurf has no synchronous blocking Stop hook; post events are silent exit 0.
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure | HookEventName::Stop => {
            HookOutput::silent()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windsurf_and_standard_event_names() {
        assert_eq!(parse_event("pre_run_command"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("pre_write_code"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("post_run_command"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("post_write_code"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("post_cascade_response"), Some(HookEventName::Stop));
        assert_eq!(parse_event("PreToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("unknown_event"), None);
    }

    #[test]
    fn translates_windsurf_pre_and_post_payloads() {
        let pre_cmd = json!({
            "agent_action_name": "pre_run_command",
            "trajectory_id": "traj-1",
            "execution_id": "exec-1",
            "timestamp": "2026-11-27T00:00:00Z",
            "tool_info": {
                "command_line": "npm install zod",
                "cwd": "/repo"
            }
        });
        let (ev, bytes) =
            translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&pre_cmd).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "traj-1");
        assert_eq!(p["tool_use_id"], "exec-1");
        assert_eq!(p["cwd"], "/repo");
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["tool_input"]["command"], "npm install zod");

        let pre_write = json!({
            "agent_action_name": "pre_write_code",
            "trajectory_id": "traj-1",
            "execution_id": "exec-2",
            "tool_info": {
                "file_path": "/repo/.env",
                "edits": [{ "old_string": "a", "new_string": "b" }]
            }
        });
        let (ev, bytes) =
            translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&pre_write).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_name"], "Write");
        assert_eq!(p["tool_input"]["file_path"], "/repo/.env");

        let post_cmd_ok = json!({
            "agent_action_name": "post_run_command",
            "trajectory_id": "traj-1",
            "tool_info": {
                "command_line": "pnpm test",
                "cwd": "/repo",
                "exit_code": 0,
                "output": "PASS"
            }
        });
        let (ev, bytes) =
            translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&post_cmd_ok).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_response"]["stdout"], "PASS");

        let post_cmd_fail = json!({
            "agent_action_name": "post_run_command",
            "trajectory_id": "traj-1",
            "tool_info": {
                "command_line": "pnpm test",
                "cwd": "/repo",
                "exit_code": 1
            }
        });
        let (ev, _) =
            translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&post_cmd_fail).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);

        let post_write = json!({
            "agent_action_name": "post_write_code",
            "trajectory_id": "traj-1",
            "tool_info": { "file_path": "/repo/src/a.ts" }
        });
        assert!(translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&post_write).unwrap()).is_none());
    }

    #[test]
    fn blocks_strictly_via_exit_code_2_with_stderr_and_allows_via_exit_0() {
        let denied = translate_output(HookEventName::PreToolUse, &HookOutput::deny("Use pnpm."));
        assert_eq!(denied.exit_code, 2);
        assert!(denied.stdout.is_empty());
        assert_eq!(denied.stderr, "Use pnpm.");

        let warned = translate_output(
            HookEventName::PreToolUse,
            &HookOutput::system_message(&["ratchet: warn".into()]),
        );
        assert_eq!(warned.exit_code, 0);
        assert_eq!(warned.stdout, "ratchet: warn");
        assert!(warned.stderr.is_empty());

        let allowed = translate_output(HookEventName::PreToolUse, &HookOutput::silent());
        assert_eq!(allowed, HookOutput::silent());

        // Stop is observational in Windsurf: never exits 2.
        let stop = translate_output(HookEventName::Stop, &HookOutput::stop_block("Run tests."));
        assert_eq!(stop, HookOutput::silent());

        // Malformed JSON fails open via exit 0.
        let bad = handle(HookEventName::PreToolUse, b"not json", &Options::default());
        assert_eq!(bad, HookOutput::silent());
    }
}
