//! The OpenCode adapter: `ratchet hook <Event> --harness opencode`.
//!
//! Invoked by `.opencode/plugins/ratchet.ts` delegating OpenCode plugin hooks:
//! - `tool.execute.before`: `{sessionID, callID?, cwd, tool, args}`
//!   (`bash` -> `args.command`; `write`/`edit` -> `args.filePath`/`args.path`)
//! - `tool.execute.after`: `{sessionID, callID?, cwd, tool, args, output?, error?, metadata?}`
//! - `session.created` / `session.start`: `{sessionID, cwd}`
//!
//! Out (ALWAYS exit 0 + JSON consumed by `.opencode/plugins/ratchet.ts`):
//! - `tool.execute.before` Deny -> `{"decision":"deny","reason":"..."}`
//! - `tool.execute.before` Warn -> `{"decision":"allow","systemMessage":"..."}`
//! - `tool.execute.before` Allow / unsupported / errors -> `{"decision":"allow"}`
//! - `tool.execute.after` / `session.start` -> `{}` (or `{"systemMessage":"..."}` on session start).

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};

use crate::{copy_write_content, fail_closed_on_corrupt, handle_claude_entry, Harness, Options};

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

fn normalize_event_name(event: &str) -> String {
    event
        .chars()
        .filter(|c| *c != '-' && *c != '_' && *c != '.')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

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

fn allow_json() -> HookOutput {
    HookOutput {
        exit_code: 0,
        stdout: json!({ "decision": "allow" }).to_string(),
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
        HookEventName::PreToolUse => allow_json(),
        _ => empty_json(),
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
    if serde_json::from_slice::<Value>(stdin).ok().is_none_or(|v| !v.is_object()) {
        if let Some(out) = fail_closed_on_corrupt(event, Harness::OpenCode, stdin, "corrupt hook payload") {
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
        harness: Harness::OpenCode,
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

fn parse_args(payload: &Value) -> Value {
    let raw = payload
        .get("args")
        .or_else(|| payload.get("tool_input"))
        .or_else(|| payload.get("toolInput"));
    match raw {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s).unwrap_or(Value::Null),
        Some(other) => other.clone(),
        None => Value::Null,
    }
}

fn extract_write_path(args: &Value) -> Option<String> {
    ["filePath", "file_path", "path", "notebook_path", "target_file"]
        .iter()
        .find_map(|k| non_empty_str(args, k))
}

fn normalize_tool(tool_name: &str, args: &Value) -> Option<(String, Value)> {
    if SHELL_TOOLS.contains(&tool_name) {
        let command = non_empty_str(args, "command").or_else(|| non_empty_str(args, "cmd"))?;
        return Some(("Bash".to_owned(), json!({ "command": command })));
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

fn extract_exit_code(payload: &Value) -> Option<i64> {
    payload
        .get("exitCode")
        .or_else(|| payload.get("exit_code"))
        .or_else(|| payload.get("exit"))
        .and_then(Value::as_i64)
        .or_else(|| {
            let meta = payload.get("metadata")?;
            meta.get("exit")
                .or_else(|| meta.get("exitCode"))
                .or_else(|| meta.get("exit_code"))
                .and_then(Value::as_i64)
        })
}

/// Translates an OpenCode JSON hook payload into Claude-shaped event bytes.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    let payload: Value = serde_json::from_slice(stdin).ok()?;
    let object = payload.as_object()?;

    let session_id = non_empty_str(&payload, "sessionID")
        .or_else(|| non_empty_str(&payload, "session_id"))
        .or_else(|| non_empty_str(&payload, "sessionId"))
        .unwrap_or_default();
    let cwd = non_empty_str(&payload, "cwd")
        .or_else(|| non_empty_str(&payload, "directory"))
        .or_else(|| non_empty_str(&payload, "worktree"))
        .unwrap_or_default();
    let tool_use_id = non_empty_str(&payload, "callID")
        .or_else(|| non_empty_str(&payload, "call_id"))
        .or_else(|| non_empty_str(&payload, "tool_use_id"))
        .or_else(|| non_empty_str(&payload, "toolUseId"));

    let mut out = json!({
        "session_id": session_id,
        "cwd": cwd,
        "transcript_path": non_empty_str(&payload, "transcript_path"),
    });

    let inner = match event {
        HookEventName::SessionStart => HookEventName::SessionStart,
        HookEventName::PreToolUse => {
            let tool_name = non_empty_str(&payload, "tool")
                .or_else(|| non_empty_str(&payload, "tool_name"))
                .or_else(|| non_empty_str(&payload, "toolName"))?;
            let args = parse_args(&payload);
            let (tool, input) = normalize_tool(&tool_name, &args)?;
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
            let args = parse_args(&payload);
            let (tool, input) = normalize_tool(&tool_name, &args)?;
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(tool_use_id);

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
                .or_else(|| is_error.then(|| "tool failed".to_owned()));

            if let Some(err) = failed_err {
                out["error"] = json!(err);
                HookEventName::PostToolUseFailure
            } else {
                match object.get("output").or_else(|| object.get("tool_response")) {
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
            let args = parse_args(&payload);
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
            out["stop_hook_active"] = json!(
                object.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false)
            );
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

/// Translates a Claude-shaped `HookOutput` into the JSON contract consumed by
/// `.opencode/plugins/ratchet.ts` (always exit 0):
/// - `tool.execute.before` Deny -> `{"decision":"deny","reason":"..."}`
/// - `tool.execute.before` Warn -> `{"decision":"allow","systemMessage":"..."}`
/// - `tool.execute.before` Allow -> `{"decision":"allow"}`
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
            allow_json()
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
