//! The Antigravity CLI (`agy`) adapter: `ratchet hook <Event> --harness
//! antigravity`. Contracts probed live on agy 1.5.18.
//!
//! In: camelCase JSON. Every event has `conversationId` (the session id),
//! `cwd`, `workspacePaths`, `transcriptPath`, `artifactDirectoryPath`.
//! Tool events add `stepIdx` and `toolCall: {id, name, args}`; the shell
//! tool is `run_command` (`args.CommandLine`), the file tools carry the path
//! in `Path`, `TargetFile` or `AbsolutePath`. PostToolUse carries no output
//! and no exit status: both are read from
//! `<artifactDirectoryPath>/.system_generated/steps/<stepIdx>/output.txt`
//! (the exit line of its header, and the end of its body as the `stdout`
//! of the Claude-shaped `tool_response`), unless `error` is already non-empty.
//! Stop has `executionNum`, which is above 0 when a stop hook already
//! blocked in this turn (`continuationActive` is always false in 1.5.18), and
//! `terminationReason` (`"NO_TOOL_CALL"` for a normal finish; anything else
//! such as `"USER_CANCELED"` or `"ERROR"` short-circuits to silence).
//!
//! Out (always exit 0):
//! - PreToolUse: nothing = allow; `{"decision":"deny","reason":"..."}` =
//!   deny. Anything else (`{}`, other JSON, non-JSON, a non-zero exit, a
//!   timeout) BLOCKS the call: this harness fails closed, so every other
//!   outcome here is empty stdout;
//! - Stop: `{"decision":"continue","reason":"..."}` blocks the finish;
//! - PostInvocation: drains `<state_dir>/sessions/<id>.agy-warn` and returns
//!   `{"injectSteps":[{"systemMessage":{"systemMessage":"","metadata":{"user_markdown":"..."}}}]}`
//!   (or `{}` when empty);
//! - PostToolUse, SessionStart: nothing.
//!
//! Any `systemMessage` produced by PreToolUse/Stop/SessionStart (warn lines,
//! fail-open labels, config errors, stale-hook notices) is queued into
//! `<state_dir>/sessions/<id>.agy-warn` for `PostInvocation` to render inline
//! to the user with zero model tokens.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ratchet_core::testoutput;
use ratchet_core::types::{HookEventName, HookOutput, READ_TOOLS};
use ratchet_io::antigravity::{FILE_TOOLS, READ_FILE_TOOLS, SHELL_TOOL};
use ratchet_io::paths;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{copy_write_content, fail_closed_on_corrupt, handle_claude_entry, Harness, Options};

pub use ratchet_io::antigravity::HARNESS_ARG;

/// At most this much of a step's `output.txt` is read.
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
/// Maximum queued warning bytes read by `PostInvocation`.
const MAX_WARN_QUEUE_BYTES: usize = 64 * 1024;

/// True for `PostInvocation`, `post-invocation`, `post_invocation`, etc.
pub fn is_post_invocation(event: &str) -> bool {
    let norm: String = event
        .chars()
        .filter(|c| *c != '-' && *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    norm == "postinvocation"
}

/// Sanitizes a session/conversation id identically to `ratchet_io::state`.
fn file_id(session_id: &str) -> String {
    let mut id: String = session_id
        .chars()
        .take(128)
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    if id.is_empty() {
        id.push('_');
    }
    id
}

/// `<state_dir>/sessions/<id>.agy-warn`.
pub fn warn_queue_path(state_dir: &Path, session_id: &str) -> PathBuf {
    state_dir.join("sessions").join(format!("{}.agy-warn", file_id(session_id)))
}

fn queue_warn_message(cwd: &str, session_id: &str, message: &str) {
    let msg = message.trim();
    if msg.is_empty() || session_id.is_empty() {
        return;
    }
    let cwd_path = if cwd.is_empty() {
        match std::env::current_dir() {
            Ok(p) => p,
            Err(_) => return,
        }
    } else {
        PathBuf::from(cwd)
    };
    let Some(root) = paths::repo_root(&cwd_path) else { return };
    let state_dir = paths::state_dir(&root);
    let path = warn_queue_path(&state_dir, session_id);
    let open = || OpenOptions::new().append(true).create(true).open(&path);
    let mut file = match open() {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if std::fs::create_dir_all(parent).is_err() {
                    return;
                }
            }
            match open() {
                Ok(f) => f,
                Err(_) => return,
            }
        }
        Err(_) => return,
    };
    let mut line = String::with_capacity(msg.len() + 1);
    line.push_str(msg);
    line.push('\n');
    let _ = file.write_all(line.as_bytes());
}

fn extract_system_message(output: &HookOutput) -> Option<String> {
    if output.exit_code != 0 || output.stdout.is_empty() {
        return None;
    }
    let value: Value = serde_json::from_str(&output.stdout).ok()?;
    let msg = value.get("systemMessage")?.as_str()?.trim();
    (!msg.is_empty()).then(|| msg.to_owned())
}

/// Handles one Antigravity event from raw stdin bytes without exiting.
/// Anything that cannot be translated is silence (exit 0, nothing printed).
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
        if let Some(out) = fail_closed_on_corrupt(event, Harness::Antigravity, stdin, "corrupt hook payload") {
            return out;
        }
        return HookOutput::silent();
    }
    let translated = catch_unwind(AssertUnwindSafe(|| translate_input_with_meta(event, stdin))).ok().flatten();
    let Some((inner_event, payload, cwd, session_id)) = translated else { return HookOutput::silent() };
    // One sync handler per event serves every rule: no `--pattern`, and
    // `--async` does not exist here. Keep `harness: Harness::Antigravity` so
    // stale-hook auto-resync targets `.agents/hooks.json`.
    let inner = Options { stamp: options.stamp.clone(), pattern: None, quiet: false, harness: Harness::Antigravity };
    let output = handle_claude_entry(inner_event, &payload, &inner, arm_watchdog, started);
    if matches!(event, HookEventName::PreToolUse | HookEventName::Stop | HookEventName::SessionStart) {
        if let Some(msg) = extract_system_message(&output) {
            let _ = catch_unwind(AssertUnwindSafe(|| queue_warn_message(&cwd, &session_id, &msg)));
        }
    }
    catch_unwind(AssertUnwindSafe(|| translate_output(event, &output))).unwrap_or_default()
}

#[derive(Debug, Default, Deserialize)]
struct PostInvocationInput {
    #[serde(default, rename = "conversationId")]
    conversation_id: String,
    #[serde(default)]
    cwd: String,
    #[serde(default, rename = "workspacePaths")]
    workspace_paths: Vec<String>,
}

fn empty_json_output() -> HookOutput {
    HookOutput { exit_code: 0, stdout: "{}".to_owned(), stderr: String::new() }
}

/// Handles Antigravity's `PostInvocation` event: fast-path `stat` + atomic
/// rename-drain of `<state_dir>/sessions/<id>.agy-warn`, returning
/// `{"injectSteps":[{"systemMessage":{"systemMessage":"","metadata":{"user_markdown":"..."}}}]}`
/// (or `{}` when empty). Fails open to `HookOutput::silent()` on invalid JSON.
pub fn handle_post_invocation(stdin: &[u8]) -> HookOutput {
    catch_unwind(AssertUnwindSafe(|| run_post_invocation(stdin))).unwrap_or_default()
}

fn run_post_invocation(stdin: &[u8]) -> HookOutput {
    let Ok(input) = serde_json::from_slice::<PostInvocationInput>(stdin) else {
        return HookOutput::silent();
    };
    if input.conversation_id.is_empty() {
        return empty_json_output();
    }
    let cwd = if !input.cwd.is_empty() {
        PathBuf::from(&input.cwd)
    } else if let Some(first) = input.workspace_paths.iter().find(|p| !p.is_empty()) {
        PathBuf::from(first)
    } else {
        match std::env::current_dir() {
            Ok(p) => p,
            Err(_) => return empty_json_output(),
        }
    };
    let Some(root) = paths::repo_root(&cwd) else { return empty_json_output() };
    let state_dir = paths::state_dir(&root);
    let queue_path = warn_queue_path(&state_dir, &input.conversation_id);
    // Fast path: one stat when there are no queued warnings.
    if std::fs::symlink_metadata(&queue_path).is_err() {
        return empty_json_output();
    }
    static DRAIN_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = DRAIN_SEQ.fetch_add(1, Ordering::Relaxed);
    let drain_path = state_dir.join("sessions").join(format!(
        "{}.agy-warn.drain-{}-{seq}",
        file_id(&input.conversation_id),
        std::process::id()
    ));
    if std::fs::rename(&queue_path, &drain_path).is_err() {
        return empty_json_output();
    }
    let mut raw = Vec::new();
    let read_ok = std::fs::File::open(&drain_path)
        .and_then(|f| f.take(MAX_WARN_QUEUE_BYTES as u64).read_to_end(&mut raw))
        .is_ok();
    let _ = std::fs::remove_file(&drain_path);
    if !read_ok {
        return empty_json_output();
    }
    let markdown = String::from_utf8_lossy(&raw).trim().to_owned();
    if markdown.is_empty() {
        return empty_json_output();
    }
    let out = json!({
        "injectSteps": [{
            "systemMessage": {
                "systemMessage": "",
                "metadata": {
                    "user_markdown": markdown,
                }
            }
        }]
    });
    HookOutput { exit_code: 0, stdout: out.to_string(), stderr: String::new() }
}

/// The Claude-shaped event and payload for an Antigravity payload. `None`
/// for anything Ratchet has no rule surface for (unknown tool, missing
/// field, not JSON, or non-normal Stop `terminationReason`).
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_with_meta(event, stdin).map(|(ev, bytes, _, _)| (ev, bytes))
}

fn translate_input_with_meta(
    event: HookEventName,
    stdin: &[u8],
) -> Option<(HookEventName, Vec<u8>, String, String)> {
    let payload: Value = serde_json::from_slice(stdin).ok()?;
    let object = payload.as_object()?;
    let text = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned);

    let cwd = text(&payload, "cwd")
        .or_else(|| object.get("workspacePaths")?.as_array()?.iter().find_map(|p| p.as_str().map(str::to_owned)))
        .unwrap_or_default();
    let session_id = text(&payload, "conversationId").unwrap_or_default();
    let mut out = json!({
        "session_id": session_id,
        "cwd": cwd,
        "transcript_path": text(&payload, "transcriptPath"),
    });
    let call = object.get("toolCall");
    let name = call.and_then(|c| text(c, "name")).unwrap_or_default();
    let args = call.and_then(|c| c.get("args")).cloned().unwrap_or(Value::Null);
    let tool_input = |name: &str| -> Option<(String, Value)> {
        if name == SHELL_TOOL {
            return Some(("Bash".to_owned(), json!({ "command": text(&args, "CommandLine")? })));
        }
        if FILE_TOOLS.contains(&name) {
            let path = ["Path", "TargetFile", "AbsolutePath", "file_path", "path"]
                .iter()
                .find_map(|key| text(&args, key))?;
            let mut input = json!({ "file_path": path });
            copy_write_content(&mut input, &args);
            return Some(("Write".to_owned(), input));
        }
        if READ_FILE_TOOLS.contains(&name) || READ_TOOLS.contains(&name) {
            let path = ["Path", "AbsolutePath", "TargetFile", "file_path", "path"]
                .iter()
                .find_map(|key| text(&args, key))?;
            return Some(("Read".to_owned(), json!({ "file_path": path })));
        }
        if !name.is_empty() {
            let input = if args.is_object() { args.clone() } else { json!({}) };
            return Some((name.to_owned(), input));
        }
        None
    };

    let inner = match event {
        HookEventName::SessionStart => HookEventName::SessionStart,
        HookEventName::PreToolUse => {
            let (tool, input) = tool_input(&name)?;
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(call.and_then(|c| text(c, "id")));
            HookEventName::PreToolUse
        }
        HookEventName::PostToolUse => {
            if name != SHELL_TOOL {
                return None;
            }
            let (tool, input) = tool_input(&name)?;
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(call.and_then(|c| text(c, "id")));
            // Fast failure signal: a non-empty `error` field proves the call
            // failed without opening `output.txt`.
            let fast_error = object.get("error").and_then(|v| match v {
                Value::Null | Value::Bool(false) => None,
                Value::String(s) if s.trim().is_empty() => None,
                Value::String(s) => Some(s.clone()),
                Value::Object(m) if m.is_empty() => None,
                other => Some(other.to_string()),
            });
            if let Some(err) = fast_error {
                out["error"] = json!(err);
                HookEventName::PostToolUseFailure
            } else {
                let result = text(&payload, "artifactDirectoryPath")
                    .zip(object.get("stepIdx").and_then(Value::as_u64))
                    .and_then(|(dir, step)| step_result(Path::new(&dir), step));
                let outcome = result.as_ref().map(|(code, _)| *code == 0);
                // Evidence of a pass needs a known exit status of 0. A failed
                // run and an unknown outcome (no file, no exit line: a command
                // still running in the background) both prove nothing.
                if outcome == Some(true) {
                    // The body decides for a piped or masked test run.
                    let body = result.map(|(_, body)| body).unwrap_or_default();
                    out["tool_response"] = json!({ "stdout": body });
                    HookEventName::PostToolUse
                } else {
                    out["error"] = json!(if outcome.is_none() { "outcome unknown" } else { "non-zero exit" });
                    HookEventName::PostToolUseFailure
                }
            }
        }
        HookEventName::Stop => {
            // Never force-continue a user cancel, error, or budget/invocation cap.
            if let Some(reason) = text(&payload, "terminationReason") {
                if reason != "NO_TOOL_CALL" {
                    return None;
                }
            }
            let again = object.get("executionNum").and_then(Value::as_u64).unwrap_or(0) > 0
                || object.get("continuationActive").and_then(Value::as_bool) == Some(true);
            out["stop_hook_active"] = json!(again);
            HookEventName::Stop
        }
        // Not an event of this harness.
        HookEventName::PostToolUseFailure => return None,
    };
    out["hook_event_name"] = json!(inner.as_str());
    serde_json::to_vec(&out).ok().map(|bytes| (inner, bytes, cwd, session_id))
}

fn output_path(artifact_dir: &Path, step: u64) -> std::path::PathBuf {
    artifact_dir.join(".system_generated").join("steps").join(step.to_string()).join("output.txt")
}

/// Whether the shell command of step `step` exited 0, from the step's
/// `output.txt`. `None` when the file or its exit line is missing.
pub fn command_succeeded(artifact_dir: &Path, step: u64) -> Option<bool> {
    step_result(artifact_dir, step).map(|(code, _)| code == 0)
}

/// The exit code of step `step` and the end of the command's own output
/// (at most `testoutput::MAX_OUTPUT_BYTES`), from the step's `output.txt`.
/// `None` when the file or its exit line is missing.
pub fn step_result(artifact_dir: &Path, step: u64) -> Option<(i32, String)> {
    let mut file = std::fs::File::open(output_path(artifact_dir, step)).ok()?;
    let mut head = Vec::new();
    std::io::Read::by_ref(&mut file).take(MAX_OUTPUT_BYTES).read_to_end(&mut head).ok()?;
    let head = String::from_utf8_lossy(&head);
    let code = exit_code(&head)?;
    let body = head.split_once("Command output:").map(|(_, body)| body).unwrap_or("");
    let len = file.metadata().ok()?.len();
    if len <= MAX_OUTPUT_BYTES {
        return Some((code, testoutput::tail(body).to_owned()));
    }
    // A long output: the summary is at the end of the file, past the part
    // read for the header.
    let cap = testoutput::MAX_OUTPUT_BYTES as u64;
    file.seek(SeekFrom::Start(len - cap)).ok()?;
    let mut end = Vec::new();
    file.take(cap).read_to_end(&mut end).ok()?;
    Some((code, String::from_utf8_lossy(&end).into_owned()))
}

/// The `N` of the harness line `Command exited with code N.`
///
/// The file is a header (`Created At:`, `Completed At:`, the exit line),
/// a blank line, `Command output:` and then the command's own output. Only
/// the header is read: a test that prints the same sentence cannot turn a
/// failure into a pass.
pub fn exit_code(output: &str) -> Option<i32> {
    output.lines().map(str::trim).take_while(|line| *line != "Command output:").find_map(|line| {
        line.strip_prefix("Command exited with code ")?.trim_end_matches('.').trim().parse().ok()
    })
}

/// The Antigravity form of a Claude-shaped outcome for `event`.
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    let print = |value: Value| HookOutput { exit_code: 0, stdout: value.to_string(), stderr: String::new() };
    match event {
        HookEventName::PreToolUse => {
            let Ok(value) = serde_json::from_str::<Value>(&output.stdout) else { return HookOutput::silent() };
            let specific = &value["hookSpecificOutput"];
            match specific["permissionDecisionReason"].as_str() {
                // An empty reason would still deny; never send one.
                Some(reason)
                    if matches!(specific["permissionDecision"].as_str(), Some("deny" | "ask"))
                        && !reason.trim().is_empty() =>
                {
                    print(json!({ "decision": "deny", "reason": reason }))
                }
                // A `systemMessage` (warn line, label): no channel for it.
                _ => HookOutput::silent(),
            }
        }
        HookEventName::Stop if output.exit_code == 2 && !output.stderr.trim().is_empty() => {
            print(json!({ "decision": "continue", "reason": output.stderr }))
        }
        _ => HookOutput::silent(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn stop_blocks_again_on_execution_num_after_failing_test() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ratchet-agy-unit-{}-{n}", std::process::id()));
        let artifacts = dir.join("artifacts");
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
            "ratchet: 1\nchecks:\n  - id: tests-fresh\n    kind: freshness\n    from: { source: SKILL.md, quote: run tests }\n    level: enforce\n    when: { changed: [\"src/**\"] }\n    require: { commands: [\"pnpm test\"] }\n    message: \"Files changed after the last passing `pnpm test` ({{stale_files}}).\"\n    tests:\n      - { trace: [{ edit: src/a.ts }, { run: pnpm test, exit: 0 }, { stop: {} }], expect: pass }\n      - { trace: [{ edit: src/a.ts }, { stop: {} }], expect: fail }\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        let opts = Options { harness: Harness::Antigravity, ..Options::default() };
        let start = json!({ "conversationId": "c1", "cwd": dir });
        handle(HookEventName::SessionStart, start.to_string().as_bytes(), &opts);

        std::fs::write(dir.join("src/a.ts"), "export const a = 2;\n").unwrap();

        let record_fail = |step: u64| {
            let out_file = output_path(&artifacts, step);
            std::fs::create_dir_all(out_file.parent().unwrap()).unwrap();
            std::fs::write(&out_file, "Created At: t\nCompleted At: t\nCommand exited with code 1.\n\nCommand output:\nfail 1\n").unwrap();
            let post = json!({
                "conversationId": "c1",
                "cwd": dir,
                "artifactDirectoryPath": artifacts,
                "stepIdx": step,
                "toolCall": { "id": format!("t{step}"), "name": SHELL_TOOL, "args": { "CommandLine": "pnpm test" } }
            });
            handle(HookEventName::PostToolUse, post.to_string().as_bytes(), &opts);
        };
        let stop_agy = |exec_num: u64| {
            let ev = json!({ "conversationId": "c1", "cwd": dir, "executionNum": exec_num });
            handle(HookEventName::Stop, ev.to_string().as_bytes(), &opts)
        };

        // Stop #1 blocks.
        let s1 = stop_agy(0);
        assert!(s1.stdout.contains("\"decision\":\"continue\""), "{s1:?}");

        // Failing test run, then Stop #2 with executionNum=1 blocks again with tailored message.
        record_fail(1);
        let s2 = stop_agy(1);
        assert!(s2.stdout.contains("\"decision\":\"continue\""), "{s2:?}");
        assert!(s2.stdout.contains("the last `pnpm test` run failed"), "{s2:?}");

        // Immediate Stop with executionNum=2 without new test run allows (loop protection).
        let s3 = stop_agy(2);
        assert!(s3.stdout.is_empty(), "{s3:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
