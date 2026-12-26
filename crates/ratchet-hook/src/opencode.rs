//! The OpenCode adapter: `ratchet hook <Event> --harness opencode`.
//!
//! Invoked by `.opencode/plugins/ratchet.ts` delegating OpenCode plugin hooks:
//! - `tool.execute.before`: `{sessionID, callID?, cwd, tool, args}`
//!   (`bash` -> `args.command`; `write`/`edit` -> `args.filePath`/`args.path`;
//!   `patch`/`apply_patch` -> every file `args.patchText` names)
//! - `tool.execute.after`: `{sessionID, callID?, cwd, tool, args, output?, error?, metadata?}`
//! - `session.created` / `session.start`: `{sessionID, cwd}`
//!
//! Out (ALWAYS exit 0 + JSON consumed by `.opencode/plugins/ratchet.ts`):
//! - `tool.execute.before` Deny -> `{"decision":"deny","reason":"..."}`
//! - `tool.execute.before` Warn -> `{"decision":"allow","systemMessage":"..."}`
//! - `tool.execute.before` Allow / unsupported / errors -> `{"decision":"allow"}`
//! - `tool.execute.after` / `session.start` -> `{}` (or `{"systemMessage":"..."}` on session start).

use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

use crate::translate::{
    allow_json, empty_json, extract_exit_code, extract_system_message, first_non_empty_str,
    json_output, non_empty_error, non_empty_str, normalize_event_name, normalize_tool,
    parse_claude_pre_tool_output, pre_tool_translation, run_adapter_entry, take_post_response, take_tool_input_field,
    translate_input_bytes, EventMeta, HookTranslator, PreToolDecision, ToolMap, Translation,
};
use crate::{Harness, Options};

pub const HARNESS_ARG: &str = "opencode";

const SHELL_TOOLS: [&str; 5] = ["bash", "Bash", "shell", "sh", "run_command"];
const EXTRA_WRITE_TOOLS: [&str; 9] = [
    "write",
    "edit",
    "patch",
    "multiedit",
    "write_file",
    "edit_file",
    "create_file",
    "delete_file",
    "apply_patch",
];
const EXTRA_READ_TOOLS: [&str; 2] = ["read", "view"];
const WRITE_PATH_KEYS: [&str; 5] = ["filePath", "file_path", "path", "notebook_path", "target_file"];
const COMMAND_KEYS: [&str; 2] = ["command", "cmd"];

const TOOL_MAP: ToolMap<'static> = ToolMap {
    shell_tools: &SHELL_TOOLS,
    extra_write_tools: &EXTRA_WRITE_TOOLS,
    extra_read_tools: &EXTRA_READ_TOOLS,
    write_path_keys: &WRITE_PATH_KEYS,
    command_keys: &COMMAND_KEYS,
    include_run_in_background: false,
};

struct OpenCodeTranslator;

/// Parses either an OpenCode plugin hook name (`tool.execute.before`,
/// `tool.execute.after`, `session.created`, `session.start`, `session.idle`)
/// or a standard Ratchet hook event name.
pub fn parse_event(event: &str) -> Option<HookEventName> {
    match normalize_event_name(event).as_str() {
        "sessioncreated" | "sessionstart" => Some(HookEventName::SessionStart),
        "toolexecutebefore" | "pretooluse" => Some(HookEventName::PreToolUse),
        "toolexecuteafter" | "posttooluse" => Some(HookEventName::PostToolUse),
        "posttoolusefailure" => Some(HookEventName::PostToolUseFailure),
        "sessionidle" | "stop" => Some(HookEventName::Stop),
        _ => HookEventName::parse(event),
    }
}

/// Handles one OpenCode plugin event from raw stdin bytes without exiting.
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
    run_adapter_entry(&OpenCodeTranslator, event, stdin, options, arm_watchdog, started)
}

impl HookTranslator for OpenCodeTranslator {
    fn harness(&self) -> Harness {
        Harness::OpenCode
    }

    fn fail_open_fallback(&self, event: HookEventName) -> HookOutput {
        match event {
            HookEventName::PreToolUse => allow_json("decision", "allow"),
            _ => empty_json(),
        }
    }

    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation> {
        let meta = EventMeta {
            session_id: first_non_empty_str(payload, &["sessionID", "session_id", "sessionId"])
                .unwrap_or_default(),
            cwd: first_non_empty_str(payload, &["cwd", "directory", "worktree"]).unwrap_or_default(),
            transcript_path: non_empty_str(payload, "transcript_path"),
            tool_use_id: first_non_empty_str(payload, &["callID", "call_id", "tool_use_id", "toolUseId"]),
        };

        let translated = match event {
            HookEventName::SessionStart => meta.session_start(),
            HookEventName::PreToolUse => {
                let tool_name = first_non_empty_str(payload, &["tool", "tool_name", "toolName"])?;
                let args = take_tool_input_field(payload, &["args", "tool_input", "toolInput"]);
                return pre_tool_translation(meta, &tool_name, args, &TOOL_MAP);
            }
            HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
                let tool_name = first_non_empty_str(payload, &["tool", "tool_name", "toolName"])?;
                if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                    return None;
                }
                let args = take_tool_input_field(payload, &["args", "tool_input", "toolInput"]);
                let norm = normalize_tool(&tool_name, args, &TOOL_MAP)?;
                if event == HookEventName::PostToolUseFailure {
                    meta.post_tool_failure(norm, payload.get("error").and_then(non_empty_error))
                } else {
                    let is_error = payload
                        .get("isError")
                        .or_else(|| payload.get("is_error"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let failed_err = payload
                        .get("error")
                        .and_then(non_empty_error)
                        .or_else(|| {
                            extract_exit_code(payload, &["metadata"])
                                .filter(|&c| c != 0)
                                .map(|c| format!("Exit code {c}"))
                        })
                        .or_else(|| is_error.then(|| "tool failed".to_owned()));
                    match failed_err {
                        Some(err) => meta.post_tool_failure(norm, Some(err)),
                        None => meta.post_tool(norm, take_post_response(payload, &["output", "tool_response"])),
                    }
                }
            }
            HookEventName::Stop => {
                let active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
                meta.stop(active, None)
            }
        };
        Some(Translation::single(translated))
    }

    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput {
        translate_output(event, output)
    }
}

/// Translates an OpenCode JSON hook payload into Claude-shaped event bytes.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_bytes(&OpenCodeTranslator, event, stdin)
}

/// Translates a Claude-shaped `HookOutput` into the JSON contract consumed by
/// `.opencode/plugins/ratchet.ts` (always exit 0):
/// - `tool.execute.before` Deny -> `{"decision":"deny","reason":"..."}`
/// - `tool.execute.before` Warn -> `{"decision":"allow","systemMessage":"..."}`
/// - `tool.execute.before` Allow -> `{"decision":"allow"}`
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    match event {
        HookEventName::PreToolUse => match parse_claude_pre_tool_output(output) {
            PreToolDecision::Deny(reason) | PreToolDecision::Ask(reason) => {
                json_output(json!({ "decision": "deny", "reason": reason }))
            }
            PreToolDecision::Warn(msg) => {
                json_output(json!({ "decision": "allow", "systemMessage": msg }))
            }
            PreToolDecision::Allow => allow_json("decision", "allow"),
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
    fn parses_opencode_and_standard_event_names() {
        assert_eq!(parse_event("tool.execute.before"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("tool.execute.after"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("session.created"), Some(HookEventName::SessionStart));
        assert_eq!(parse_event("session.idle"), Some(HookEventName::Stop));
        assert_eq!(parse_event("PreToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("bogus"), None);
    }

    #[test]
    fn translates_opencode_bash_write_edit_and_after_payloads() {
        let bash = json!({
            "sessionID": "oc-1",
            "callID": "call-1",
            "cwd": "/repo",
            "tool": "bash",
            "args": { "command": "npm install" }
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&bash).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "oc-1");
        assert_eq!(p["tool_use_id"], "call-1");
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["tool_input"]["command"], "npm install");

        let edit = json!({
            "sessionID": "oc-1",
            "directory": "/repo",
            "tool": "edit",
            "args": { "filePath": "/repo/.env" }
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&edit).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["cwd"], "/repo");
        assert_eq!(p["tool_name"], "Write");
        assert_eq!(p["tool_input"]["file_path"], "/repo/.env");

        let write = json!({
            "sessionID": "oc-1",
            "cwd": "/repo",
            "tool": "write",
            "args": { "path": "/repo/pnpm-lock.yaml" }
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&write).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_name"], "Write");
        assert_eq!(p["tool_input"]["file_path"], "/repo/pnpm-lock.yaml");

        let after_fail = json!({
            "sessionID": "oc-1",
            "cwd": "/repo",
            "tool": "bash",
            "args": { "command": "pnpm test" },
            "metadata": { "exit": 1 }
        });
        let (ev, _) =
            translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&after_fail).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);

        let after_ok = json!({
            "sessionID": "oc-1",
            "cwd": "/repo",
            "tool": "bash",
            "args": { "command": "pnpm test" },
            "output": "PASS",
            "metadata": { "exit": 0 }
        });
        let (ev, bytes) =
            translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&after_ok).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_response"]["stdout"], "PASS");
    }

    #[test]
    fn translates_opencode_outputs() {
        let denied = translate_output(HookEventName::PreToolUse, &HookOutput::deny("Use pnpm."));
        assert_eq!(denied.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&denied.stdout).unwrap(),
            json!({ "decision": "deny", "reason": "Use pnpm." })
        );

        let warned = translate_output(
            HookEventName::PreToolUse,
            &HookOutput::system_message(&["ratchet: warn".into()]),
        );
        assert_eq!(warned.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&warned.stdout).unwrap(),
            json!({ "decision": "allow", "systemMessage": "ratchet: warn" })
        );

        let allowed = translate_output(HookEventName::PreToolUse, &HookOutput::silent());
        assert_eq!(allowed.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&allowed.stdout).unwrap(),
            json!({ "decision": "allow" })
        );

        let bad = handle(HookEventName::PreToolUse, b"invalid", &Options::default());
        assert_eq!(bad.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&bad.stdout).unwrap(), json!({ "decision": "allow" }));
    }
}
