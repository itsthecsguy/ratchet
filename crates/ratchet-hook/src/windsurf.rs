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

use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

use crate::translate::{
    extract_system_message, extract_write_path, first_non_empty_str, non_empty_error,
    non_empty_str, normalize_event_name, parse_claude_pre_tool_output, run_adapter_entry,
    translate_input_bytes, value_exit_code, EventMeta, HookTranslator, NormalizedTool,
    PreToolDecision, Translation,
};
use crate::{Harness, Options};

pub const HARNESS_ARG: &str = "windsurf";

const WRITE_PATH_KEYS: [&str; 3] = ["file_path", "path", "target_file"];

struct WindsurfTranslator;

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
    run_adapter_entry(&WindsurfTranslator, event, stdin, options, arm_watchdog, started)
}

fn take_windsurf_output(payload: &mut Value, info: &mut Value) -> Option<Value> {
    if let Some(m) = info.as_object_mut() {
        for key in ["output", "stdout"] {
            if let Some(Value::String(s)) = m.shift_remove(key) {
                return Some(json!({ "stdout": s }));
            }
        }
    }
    if let Some(Value::String(s)) = payload.as_object_mut()?.shift_remove("output") {
        return Some(json!({ "stdout": s }));
    }
    None
}

impl HookTranslator for WindsurfTranslator {
    fn harness(&self) -> Harness {
        Harness::Windsurf
    }

    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation> {
        let mut info = payload
            .as_object_mut()?
            .shift_remove("tool_info")
            .or_else(|| payload.as_object_mut().and_then(|m| m.shift_remove("tool_input")))
            .unwrap_or(Value::Null);

        let meta = EventMeta {
            session_id: first_non_empty_str(payload, &["trajectory_id", "session_id", "conversation_id"])
                .unwrap_or_default(),
            cwd: non_empty_str(&info, "cwd")
                .or_else(|| non_empty_str(payload, "cwd"))
                .unwrap_or_default(),
            transcript_path: non_empty_str(payload, "transcript_path"),
            tool_use_id: first_non_empty_str(payload, &["execution_id", "tool_use_id"]),
        };
        let action = non_empty_str(payload, "agent_action_name")
            .map(|s| normalize_event_name(&s))
            .unwrap_or_default();

        let translated = match event {
            HookEventName::SessionStart => meta.session_start(),
            HookEventName::PreToolUse => {
                let norm = if action == "prereadcode" {
                    let path = extract_write_path(&info, &WRITE_PATH_KEYS)
                        .or_else(|| non_empty_str(payload, "file_path"))?;
                    NormalizedTool::read(path)
                } else if action == "premcptooluse" {
                    let tool_name = first_non_empty_str(&info, &["mcp_tool_name", "tool_name"])
                        .or_else(|| non_empty_str(payload, "tool_name"))?;
                    let args = info
                        .as_object_mut()
                        .and_then(|m| {
                            m.shift_remove("mcp_tool_arguments")
                                .or_else(|| m.shift_remove("arguments"))
                        })
                        .unwrap_or(info);
                    NormalizedTool::other(tool_name, args)
                } else if action == "preruncommand"
                    || (action != "prewritecode"
                        && first_non_empty_str(&info, &["command_line", "command"]).is_some())
                {
                    let cmd = first_non_empty_str(&info, &["command_line", "command"])
                        .or_else(|| first_non_empty_str(payload, &["command_line", "command"]))?;
                    NormalizedTool::bash(cmd, None)
                } else if action == "prewritecode"
                    || first_non_empty_str(&info, &["file_path", "path"]).is_some()
                {
                    let path = extract_write_path(&info, &WRITE_PATH_KEYS)
                        .or_else(|| non_empty_str(payload, "file_path"))?;
                    NormalizedTool::write("Write", path, Some(info))
                } else {
                    let tool_name = non_empty_str(&info, "tool_name")
                        .or_else(|| non_empty_str(payload, "tool_name"))?;
                    NormalizedTool::other(tool_name, info)
                };
                meta.pre_tool(norm)
            }
            HookEventName::PostToolUse => {
                if action == "postwritecode" {
                    return None;
                }
                let cmd = first_non_empty_str(&info, &["command_line", "command"])
                    .or_else(|| first_non_empty_str(payload, &["command_line", "command"]))?;
                let norm = NormalizedTool::bash(cmd, None);
                let failed_err = info
                    .get("error")
                    .and_then(non_empty_error)
                    .or_else(|| payload.get("error").and_then(non_empty_error))
                    .or_else(|| {
                        value_exit_code(&info)
                            .or_else(|| value_exit_code(payload))
                            .filter(|&c| c != 0)
                            .map(|c| format!("Exit code {c}"))
                    });
                match failed_err {
                    Some(err) => meta.post_tool_failure(norm, Some(err)),
                    None => {
                        let resp = take_windsurf_output(payload, &mut info);
                        meta.post_tool(norm, resp)
                    }
                }
            }
            HookEventName::PostToolUseFailure => {
                let cmd = first_non_empty_str(&info, &["command_line", "command"])?;
                let err = info
                    .get("error")
                    .and_then(non_empty_error)
                    .or_else(|| payload.get("error").and_then(non_empty_error));
                meta.post_tool_failure(NormalizedTool::bash(cmd, None), err)
            }
            // `post_cascade_response` is async/observational only: never block.
            HookEventName::Stop => meta.stop(true, None),
        };
        Some(Translation::single(translated))
    }

    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput {
        translate_output(event, output)
    }
}

/// Translates a Windsurf Cascade JSON hook payload into Claude-shaped event
/// bytes. Returns `None` for invalid JSON or unsupported actions (fail open).
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_bytes(&WindsurfTranslator, event, stdin)
}

/// Translates a Claude-shaped `HookOutput` into the Windsurf Cascade contract:
/// - `PreToolUse` Deny -> **exit code 2** with reason on **stderr**;
/// - `PreToolUse` Warn -> exit code 0 with message on stdout;
/// - Allow / `PostToolUse` / `Stop` -> exit code 0 (silent).
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    match event {
        HookEventName::PreToolUse => match parse_claude_pre_tool_output(output) {
            PreToolDecision::Deny(reason) | PreToolDecision::Ask(reason) => HookOutput {
                exit_code: 2,
                stdout: String::new(),
                stderr: reason,
            },
            PreToolDecision::Warn(msg) => HookOutput {
                exit_code: 0,
                stdout: msg,
                stderr: String::new(),
            },
            PreToolDecision::Allow => HookOutput::silent(),
        },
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
