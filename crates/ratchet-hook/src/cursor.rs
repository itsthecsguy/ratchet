//! The Cursor adapter: `ratchet hook <Event> --harness cursor`.
//!
//! In: JSON payloads from Cursor hooks:
//! - `sessionStart`:
//!   `{cwd, conversation_id | session_id, workspace_roots?, ...}`
//! - `beforeShellExecution` / `afterShellExecution`:
//!   `{command, cwd, conversation_id, ...}` (plus `output`, `exit_code?` on after;
//!   `afterShellExecution` only records passing evidence when `exit_code == Some(0)`)
//! - `preToolUse`:
//!   `{tool_name, tool_input, file_path?, cwd, conversation_id, ...}`
//! - `postToolUse` / `postToolUseFailure`:
//!   `{tool_name, tool_input, tool_output | tool_response, error?, cwd, conversation_id, ...}`
//! - `stop`:
//!   `{cwd, conversation_id, status?, loop_count?, ...}`
//!
//! Out (always exit 0):
//! - `PreToolUse` / `beforeShellExecution`:
//!   - `Deny` -> `{"permission":"deny","user_message":"...","agent_message":"..."}`
//!   - `Warn` -> `{"permission":"allow","user_message":"..."}`
//!   - `Allow` -> `{"permission":"allow"}`
//! - `Stop`:
//!   - Block -> `{"followup_message":"..."}`
//!   - Warn/notice -> `{"user_message":"..."}`
//!   - Allow -> `{}`
//! - `SessionStart` / `PostToolUse` / `PostToolUseFailure` -> silent (or `{"user_message":"..."}` on SessionStart notice).

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput, READ_TOOLS, WRITE_TOOLS};
use serde_json::{json, Value};

use crate::{copy_write_content, fail_closed_on_corrupt, handle_claude_entry, Harness, Options};

pub use ratchet_io::cursor::HARNESS_ARG;

const SHELL_TOOLS: [&str; 5] = ["Bash", "Shell", "shell", "run_terminal_cmd", "run_terminal_command"];
const EXTRA_WRITE_TOOLS: [&str; 6] = [
    "write_file",
    "edit_file",
    "StrReplace",
    "Delete",
    "create_file",
    "replace_in_file",
];
const EXTRA_READ_TOOLS: [&str; 2] = ["read_file_content", "read"];

fn normalize_event_name(event: &str) -> String {
    event
        .chars()
        .filter(|c| *c != '-' && *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Parses either a standard Ratchet hook event name (`SessionStart`,
/// `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `Stop`) or a native
/// Cursor hook event name (`sessionStart`, `beforeShellExecution`,
/// `afterShellExecution`, `preToolUse`, `postToolUse`, `postToolUseFailure`,
/// `stop`).
pub fn parse_event(event: &str) -> Option<HookEventName> {
    match normalize_event_name(event).as_str() {
        "sessionstart" => Some(HookEventName::SessionStart),
        "beforeshellexecution" | "pretooluse" => Some(HookEventName::PreToolUse),
        "aftershellexecution" | "posttooluse" => Some(HookEventName::PostToolUse),
        "posttoolusefailure" => Some(HookEventName::PostToolUseFailure),
        "stop" => Some(HookEventName::Stop),
        _ => HookEventName::parse(event),
    }
}

/// Handles one Cursor hook event from raw stdin bytes without exiting.
pub fn handle(event: HookEventName, stdin: &[u8], options: &Options) -> HookOutput {
    handle_entry(event, stdin, options, false, Instant::now())
}

fn allow_json() -> HookOutput {
    HookOutput {
        exit_code: 0,
        stdout: json!({ "permission": "allow" }).to_string(),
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

pub(crate) fn handle_entry(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    let parsed_json = serde_json::from_slice::<Value>(stdin).ok().filter(Value::is_object);
    let Some(payload_val) = parsed_json else {
        if let Some(out) = fail_closed_on_corrupt(event, Harness::Cursor, stdin, "corrupt hook payload") {
            return out;
        }
        return HookOutput::silent();
    };
    let translated = catch_unwind(AssertUnwindSafe(|| translate_value(event, &payload_val))).ok().flatten();
    let Some((inner_event, payload)) = translated else {
        return match event {
            HookEventName::PreToolUse => allow_json(),
            HookEventName::Stop => empty_json(),
            _ => HookOutput::silent(),
        };
    };
    let inner = Options {
        stamp: options.stamp.clone(),
        pattern: None,
        quiet: options.quiet,
        harness: Harness::Cursor,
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

fn extract_cwd(payload: &Value) -> String {
    non_empty_str(payload, "cwd")
        .or_else(|| {
            payload
                .get("workspace_roots")
                .and_then(Value::as_array)
                .and_then(|arr| arr.iter().find_map(|v| v.as_str().filter(|s| !s.is_empty())))
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

fn extract_write_path(payload: &Value, tool_input: &Value) -> Option<String> {
    ["file_path", "notebook_path", "path", "target_file"]
        .iter()
        .find_map(|k| non_empty_str(tool_input, k))
        .or_else(|| non_empty_str(payload, "file_path"))
}

fn extract_exit_code(payload: &Value) -> Option<i64> {
    payload
        .get("exit_code")
        .or_else(|| payload.get("exitCode"))
        .and_then(Value::as_i64)
        .or_else(|| {
            let resp = payload.get("tool_response").or_else(|| payload.get("tool_output"))?;
            resp.get("exit_code").or_else(|| resp.get("exitCode")).and_then(Value::as_i64)
        })
}

fn is_after_shell_payload(payload: &Value) -> bool {
    if let Some(name) = non_empty_str(payload, "hook_event_name") {
        let norm = normalize_event_name(&name);
        if norm == "aftershellexecution" {
            return true;
        }
        if norm == "posttooluse" {
            return false;
        }
    }
    // Native `afterShellExecution` carries top-level `command` without `tool_name`.
    non_empty_str(payload, "command").is_some() && non_empty_str(payload, "tool_name").is_none()
}

fn attach_tool_response(out: &mut Value, payload: &Value) {
    if let Some(output) = payload.get("output").and_then(Value::as_str) {
        out["tool_response"] = json!({ "stdout": output });
    } else if let Some(resp) = payload.get("tool_response").or_else(|| payload.get("tool_output")) {
        match resp {
            Value::Object(m) => out["tool_response"] = Value::Object(m.clone()),
            Value::String(s) => out["tool_response"] = json!({ "stdout": s }),
            _ => {}
        }
    }
}

/// Translates a Cursor JSON hook payload into Claude-shaped event bytes.
/// Returns `None` for invalid JSON, unsupported tools, `afterShellExecution`
/// lacking an explicit `exit_code`, or aborted/errored stops.
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    let payload: Value = serde_json::from_slice(stdin).ok()?;
    translate_value(event, &payload)
}

fn translate_value(event: HookEventName, payload: &Value) -> Option<(HookEventName, Vec<u8>)> {
    let object = payload.as_object()?;
    let session_id = non_empty_str(payload, "conversation_id")
        .or_else(|| non_empty_str(payload, "session_id"))
        .or_else(|| non_empty_str(payload, "generation_id"))
        .unwrap_or_default();
    let cwd = extract_cwd(payload);

    let mut out = json!({
        "session_id": session_id,
        "cwd": cwd,
        "transcript_path": non_empty_str(payload, "transcript_path"),
    });

    let inner = match event {
        HookEventName::SessionStart => HookEventName::SessionStart,
        HookEventName::PreToolUse => {
            let tool_input = object.get("tool_input").unwrap_or(&Value::Null);
            if let Some(command) = non_empty_str(payload, "command") {
                // `beforeShellExecution`: `{command, cwd, conversation_id}`
                out["tool_name"] = json!("Bash");
                out["tool_input"] = json!({ "command": command });
            } else if let Some(tool_name) = non_empty_str(payload, "tool_name") {
                // `preToolUse`: `{tool_name, tool_input, file_path, cwd, conversation_id}`
                if SHELL_TOOLS.contains(&tool_name.as_str()) {
                    let command = non_empty_str(tool_input, "command")
                        .or_else(|| non_empty_str(tool_input, "cmd"))?;
                    out["tool_name"] = json!("Bash");
                    out["tool_input"] = json!({ "command": command });
                } else if let Some(&canonical) = WRITE_TOOLS.iter().find(|&&t| t == tool_name) {
                    let path = extract_write_path(payload, tool_input)?;
                    let mut input = json!({ "file_path": path });
                    copy_write_content(&mut input, tool_input);
                    out["tool_name"] = json!(canonical);
                    out["tool_input"] = input;
                } else if EXTRA_WRITE_TOOLS.contains(&tool_name.as_str()) {
                    let path = extract_write_path(payload, tool_input)?;
                    let mut input = json!({ "file_path": path });
                    copy_write_content(&mut input, tool_input);
                    out["tool_name"] = json!("Write");
                    out["tool_input"] = input;
                } else if READ_TOOLS.contains(&tool_name.as_str()) || EXTRA_READ_TOOLS.contains(&tool_name.as_str()) {
                    let path = extract_write_path(payload, tool_input)?;
                    out["tool_name"] = json!("Read");
                    out["tool_input"] = json!({ "file_path": path });
                } else {
                    out["tool_name"] = json!(tool_name);
                    out["tool_input"] = if tool_input.is_object() { tool_input.clone() } else { json!({}) };
                }
            } else {
                let path = non_empty_str(payload, "file_path")?;
                out["tool_name"] = json!("Write");
                out["tool_input"] = json!({ "file_path": path });
            }
            out["tool_use_id"] = json!(non_empty_str(payload, "tool_use_id"));
            HookEventName::PreToolUse
        }
        HookEventName::PostToolUse => {
            let tool_input = object.get("tool_input").unwrap_or(&Value::Null);
            let after_shell = is_after_shell_payload(payload);
            let command = non_empty_str(payload, "command").or_else(|| {
                let tn = non_empty_str(payload, "tool_name")?;
                if SHELL_TOOLS.contains(&tn.as_str()) {
                    non_empty_str(tool_input, "command").or_else(|| non_empty_str(tool_input, "cmd"))
                } else {
                    None
                }
            })?;
            out["tool_name"] = json!("Bash");
            out["tool_input"] = json!({ "command": command });
            out["tool_use_id"] = json!(non_empty_str(payload, "tool_use_id"));

            let exit_code = extract_exit_code(payload);
            let failed_err = object
                .get("error")
                .or_else(|| object.get("error_message"))
                .and_then(non_empty_error)
                .or_else(|| exit_code.filter(|&c| c != 0).map(|c| format!("Exit code {c}")));

            if let Some(err) = failed_err {
                out["error"] = json!(err);
                HookEventName::PostToolUseFailure
            } else if after_shell {
                // Cursor's `afterShellExecution` does not guarantee `exit_code`;
                // only treat it as passing evidence when `exit_code == Some(0)`.
                if exit_code != Some(0) {
                    return None;
                }
                attach_tool_response(&mut out, payload);
                HookEventName::PostToolUse
            } else {
                // `postToolUse` only fires when the tool succeeded.
                attach_tool_response(&mut out, payload);
                HookEventName::PostToolUse
            }
        }
        HookEventName::PostToolUseFailure => {
            let tool_input = object.get("tool_input").unwrap_or(&Value::Null);
            if let Some(tn) = non_empty_str(payload, "tool_name") {
                if !SHELL_TOOLS.contains(&tn.as_str()) {
                    return None;
                }
            }
            let command = non_empty_str(payload, "command")
                .or_else(|| non_empty_str(tool_input, "command"))
                .or_else(|| non_empty_str(tool_input, "cmd"))?;
            out["tool_name"] = json!("Bash");
            out["tool_input"] = json!({ "command": command });
            out["tool_use_id"] = json!(non_empty_str(payload, "tool_use_id"));
            let err = object
                .get("error")
                .or_else(|| object.get("error_message"))
                .or_else(|| object.get("failure_reason"))
                .and_then(non_empty_error)
                .or_else(|| extract_exit_code(payload).filter(|&c| c != 0).map(|c| format!("Exit code {c}")));
            if let Some(err) = err {
                out["error"] = json!(err);
            }
            HookEventName::PostToolUseFailure
        }
        HookEventName::Stop => {
            // Never force-continue aborted or errored sessions.
            if let Some(status) = non_empty_str(payload, "status") {
                if matches!(status.as_str(), "aborted" | "error" | "canceled" | "cancelled") {
                    return None;
                }
            }
            let active = object.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false)
                || object.get("loop_count").and_then(Value::as_u64).unwrap_or(0) > 0;
            out["stop_hook_active"] = json!(active);
            if let Some(msg) = non_empty_str(payload, "last_assistant_message") {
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

/// Translates a Claude-shaped `HookOutput` into the Cursor output contract:
/// - `PreToolUse` Deny -> `{"permission":"deny","user_message":"...","agent_message":"..."}`
/// - `PreToolUse` Warn -> `{"permission":"allow","user_message":"..."}`
/// - `PreToolUse` Allow -> `{"permission":"allow"}`
/// - `Stop` Block -> `{"followup_message":"..."}`
/// - `Stop` Warn -> `{"user_message":"..."}`
/// - `Stop` Allow -> `{}`
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    let emit = |val: Value| HookOutput { exit_code: 0, stdout: val.to_string(), stderr: String::new() };
    match event {
        HookEventName::PreToolUse => {
            if let Ok(value) = serde_json::from_str::<Value>(&output.stdout) {
                let specific = &value["hookSpecificOutput"];
                if specific["permissionDecision"] == "deny" || specific["permissionDecision"] == "ask" {
                    let perm = specific["permissionDecision"].as_str().unwrap_or("deny");
                    if let Some(reason) = specific["permissionDecisionReason"]
                        .as_str()
                        .filter(|r| !r.trim().is_empty())
                    {
                        return emit(json!({
                            "permission": perm,
                            "user_message": reason,
                            "agent_message": reason,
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
                        "permission": "allow",
                        "user_message": msg,
                    }));
                }
            }
            emit(json!({ "permission": "allow" }))
        }
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return emit(json!({
                    "followup_message": output.stderr,
                }));
            }
            if let Some(msg) = extract_system_message(output) {
                return emit(json!({
                    "user_message": msg,
                }));
            }
            empty_json()
        }
        HookEventName::SessionStart => match extract_system_message(output) {
            Some(msg) => emit(json!({
                "user_message": msg,
            })),
            None => HookOutput::silent(),
        },
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => HookOutput::silent(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_freshness_repo(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ratchet-cursor-unit-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        };
        git(&["init", "-q"]);
        std::fs::write(dir.join("src/a.ts"), "export const a = 1;\n").unwrap();
        std::fs::create_dir_all(dir.join(".ratchet")).unwrap();
        std::fs::write(
            dir.join(".ratchet/checks.yaml"),
            "ratchet: 1\nchecks:\n  - id: tests-fresh\n    kind: freshness\n    from: { source: AGENTS.md, quote: run tests }\n    level: enforce\n    when: { changed: [\"src/**\"] }\n    require: { commands: [\"pnpm test\"] }\n    message: \"Run pnpm test for {{stale_files}}.\"\n    tests:\n      - { trace: [{ edit: src/a.ts }, { run: pnpm test, exit: 0 }, { stop: {} }], expect: pass }\n      - { trace: [{ edit: src/a.ts }, { stop: {} }], expect: fail }\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        dir
    }

    #[test]
    fn parses_cursor_and_standard_event_names() {
        assert_eq!(parse_event("sessionStart"), Some(HookEventName::SessionStart));
        assert_eq!(parse_event("beforeShellExecution"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("afterShellExecution"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("preToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("postToolUse"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("postToolUseFailure"), Some(HookEventName::PostToolUseFailure));
        assert_eq!(parse_event("stop"), Some(HookEventName::Stop));
        assert_eq!(parse_event("PreToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("SessionStart"), Some(HookEventName::SessionStart));
        assert_eq!(parse_event("unknownEvent"), None);
    }

    #[test]
    fn translates_deny_warn_allow_and_stop_output() {
        let denied = translate_output(HookEventName::PreToolUse, &HookOutput::deny("Use pnpm."));
        assert_eq!(denied.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&denied.stdout).unwrap(),
            json!({
                "permission": "deny",
                "user_message": "Use pnpm.",
                "agent_message": "Use pnpm."
            })
        );

        let warned = translate_output(
            HookEventName::PreToolUse,
            &HookOutput::system_message(&["ratchet: [no-yarn] Use pnpm. Not blocking.".into()]),
        );
        assert_eq!(warned.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&warned.stdout).unwrap(),
            json!({
                "permission": "allow",
                "user_message": "ratchet: [no-yarn] Use pnpm. Not blocking."
            })
        );

        let allowed = translate_output(HookEventName::PreToolUse, &HookOutput::silent());
        assert_eq!(allowed.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&allowed.stdout).unwrap(),
            json!({ "permission": "allow" })
        );

        // Stop block emits ONLY followup_message (no extraneous permission field).
        let blocked = translate_output(HookEventName::Stop, &HookOutput::stop_block("Run pnpm test."));
        assert_eq!(blocked.exit_code, 0);
        assert_eq!(
            serde_json::from_str::<Value>(&blocked.stdout).unwrap(),
            json!({ "followup_message": "Run pnpm test." })
        );

        // Stop allow emits `{}` (no extraneous permission field).
        let stop_allow = translate_output(HookEventName::Stop, &HookOutput::silent());
        assert_eq!(stop_allow.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&stop_allow.stdout).unwrap(), json!({}));
    }

    #[test]
    fn translates_session_start_post_tool_use_and_failure() {
        let start = json!({
            "conversation_id": "conv-1",
            "workspace_roots": ["/repo"]
        });
        let (ev, bytes) = translate_input(HookEventName::SessionStart, &serde_json::to_vec(&start).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::SessionStart);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "conv-1");
        assert_eq!(p["cwd"], "/repo");

        let post = json!({
            "hook_event_name": "postToolUse",
            "conversation_id": "conv-1",
            "cwd": "/repo",
            "tool_name": "Shell",
            "tool_input": { "command": "pnpm test" },
            "tool_output": "all tests passed"
        });
        let (ev, bytes) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&post).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["tool_input"]["command"], "pnpm test");
        assert_eq!(p["tool_response"]["stdout"], "all tests passed");

        let post_fail = json!({
            "hook_event_name": "postToolUseFailure",
            "conversation_id": "conv-1",
            "cwd": "/repo",
            "tool_name": "Shell",
            "tool_input": { "command": "pnpm test" },
            "error_message": "Exit code 1"
        });
        let (ev, bytes) =
            translate_input(HookEventName::PostToolUseFailure, &serde_json::to_vec(&post_fail).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["error"], "Exit code 1");

        // Non-shell postToolUseFailure is ignored.
        let write_fail = json!({
            "conversation_id": "conv-1",
            "cwd": "/repo",
            "tool_name": "Write",
            "tool_input": { "file_path": "/repo/a.ts" },
            "error": "permission denied"
        });
        assert!(translate_input(HookEventName::PostToolUseFailure, &serde_json::to_vec(&write_fail).unwrap()).is_none());
    }

    #[test]
    fn after_shell_execution_requires_explicit_exit_code_zero() {
        // Missing exit_code must NOT record passing evidence.
        let no_code = json!({
            "command": "pnpm test",
            "output": "FAIL src/a.test.ts",
            "duration": 120,
            "cwd": "/repo",
            "conversation_id": "conv-1"
        });
        assert!(translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&no_code).unwrap()).is_none());

        // Explicit exit_code: 0 records passing evidence.
        let ok_code = json!({
            "command": "pnpm test",
            "output": "PASS",
            "exit_code": 0,
            "cwd": "/repo",
            "conversation_id": "conv-1"
        });
        let (ev, _) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&ok_code).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUse);

        // Non-zero exit_code records failure.
        let fail_code = json!({
            "command": "pnpm test",
            "output": "FAIL",
            "exit_code": 1,
            "cwd": "/repo",
            "conversation_id": "conv-1"
        });
        let (ev, _) = translate_input(HookEventName::PostToolUse, &serde_json::to_vec(&fail_code).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PostToolUseFailure);
    }

    #[test]
    fn after_shell_without_exit_code_does_not_satisfy_freshness_on_stop() {
        let dir = temp_freshness_repo("after-shell-no-exit");
        let opts = Options { harness: Harness::Cursor, ..Options::default() };

        let start = json!({ "conversation_id": "cur-no-exit", "cwd": dir });
        assert_eq!(handle(HookEventName::SessionStart, &serde_json::to_vec(&start).unwrap(), &opts), HookOutput::silent());

        std::thread::sleep(std::time::Duration::from_millis(60));
        std::fs::write(dir.join("src/a.ts"), "export const a = 2;\n").unwrap();

        // afterShellExecution without exit_code must NOT mark tests as passing.
        let after_no_exit = json!({
            "command": "pnpm test",
            "output": "1 failed",
            "cwd": dir,
            "conversation_id": "cur-no-exit"
        });
        assert_eq!(
            handle(HookEventName::PostToolUse, &serde_json::to_vec(&after_no_exit).unwrap(), &opts),
            HookOutput::silent()
        );

        let stop = json!({ "cwd": dir, "conversation_id": "cur-no-exit" });
        let blocked = handle(HookEventName::Stop, &serde_json::to_vec(&stop).unwrap(), &opts);
        assert_eq!(blocked.exit_code, 0);
        let bv: Value = serde_json::from_str(&blocked.stdout).unwrap();
        assert!(bv.get("permission").is_none(), "stop must not emit permission: {bv}");
        assert!(bv["followup_message"].as_str().unwrap().contains("pnpm test"), "{bv}");

        // Now a postToolUse (or explicit exit_code: 0) satisfies freshness -> stop emits `{}`.
        let post_ok = json!({
            "hook_event_name": "postToolUse",
            "tool_name": "Shell",
            "tool_input": { "command": "pnpm test" },
            "tool_output": "ok",
            "cwd": dir,
            "conversation_id": "cur-no-exit"
        });
        handle(HookEventName::PostToolUse, &serde_json::to_vec(&post_ok).unwrap(), &opts);
        let allowed = handle(HookEventName::Stop, &serde_json::to_vec(&stop).unwrap(), &opts);
        assert_eq!(allowed.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&allowed.stdout).unwrap(), json!({}));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn translates_cursor_shell_write_and_stop_payloads() {
        let shell = json!({
            "command": "npm install",
            "cwd": "/repo",
            "conversation_id": "conv-1"
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&shell).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["session_id"], "conv-1");
        assert_eq!(p["tool_name"], "Bash");
        assert_eq!(p["tool_input"]["command"], "npm install");

        let write = json!({
            "tool_name": "Write",
            "tool_input": { "file_path": "/repo/.env" },
            "file_path": "/repo/.env",
            "cwd": "/repo",
            "conversation_id": "conv-1"
        });
        let (ev, bytes) = translate_input(HookEventName::PreToolUse, &serde_json::to_vec(&write).unwrap()).unwrap();
        assert_eq!(ev, HookEventName::PreToolUse);
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(p["tool_name"], "Write");
        assert_eq!(p["tool_input"]["file_path"], "/repo/.env");

        let aborted = json!({ "cwd": "/repo", "conversation_id": "conv-1", "status": "aborted" });
        assert!(translate_input(HookEventName::Stop, &serde_json::to_vec(&aborted).unwrap()).is_none());
        let aborted_out = handle(
            HookEventName::Stop,
            &serde_json::to_vec(&aborted).unwrap(),
            &Options { harness: Harness::Cursor, ..Options::default() },
        );
        assert_eq!(aborted_out.exit_code, 0);
        assert_eq!(serde_json::from_str::<Value>(&aborted_out.stdout).unwrap(), json!({}));
    }
}
