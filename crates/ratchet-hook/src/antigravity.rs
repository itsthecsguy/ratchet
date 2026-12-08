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

use crate::translate::{
    empty_json, extract_system_message, extract_write_path, json_output, non_empty_error,
    non_empty_str, normalize_event_name, parse_claude_pre_tool_output, run_adapter_entry,
    translate_input_bytes, EventMeta, HookTranslator, NormalizedTool, PreToolDecision,
    TranslatedEvent, Translation,
};
use crate::{Harness, Options};

pub use ratchet_io::antigravity::HARNESS_ARG;

/// At most this much of a step's `output.txt` is read.
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;
/// Maximum queued warning bytes read by `PostInvocation`.
const MAX_WARN_QUEUE_BYTES: usize = 64 * 1024;

const WRITE_PATH_KEYS: [&str; 5] = ["Path", "TargetFile", "AbsolutePath", "file_path", "path"];
const READ_PATH_KEYS: [&str; 5] = ["Path", "AbsolutePath", "TargetFile", "file_path", "path"];

struct AntigravityTranslator;

/// True for `PostInvocation`, `post-invocation`, `post_invocation`, etc.
pub fn is_post_invocation(event: &str) -> bool {
    normalize_event_name(event) == "postinvocation"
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
    run_adapter_entry(&AntigravityTranslator, event, stdin, options, arm_watchdog, started)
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
        return empty_json();
    }
    let cwd = if !input.cwd.is_empty() {
        PathBuf::from(&input.cwd)
    } else if let Some(first) = input.workspace_paths.iter().find(|p| !p.is_empty()) {
        PathBuf::from(first)
    } else {
        match std::env::current_dir() {
            Ok(p) => p,
            Err(_) => return empty_json(),
        }
    };
    let Some(root) = paths::repo_root(&cwd) else { return empty_json() };
    let state_dir = paths::state_dir(&root);
    let queue_path = warn_queue_path(&state_dir, &input.conversation_id);
    // Fast path: one stat when there are no queued warnings.
    if std::fs::symlink_metadata(&queue_path).is_err() {
        return empty_json();
    }
    static DRAIN_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = DRAIN_SEQ.fetch_add(1, Ordering::Relaxed);
    let drain_path = state_dir.join("sessions").join(format!(
        "{}.agy-warn.drain-{}-{seq}",
        file_id(&input.conversation_id),
        std::process::id()
    ));
    if std::fs::rename(&queue_path, &drain_path).is_err() {
        return empty_json();
    }
    let mut raw = Vec::new();
    let read_ok = std::fs::File::open(&drain_path)
        .and_then(|f| f.take(MAX_WARN_QUEUE_BYTES as u64).read_to_end(&mut raw))
        .is_ok();
    let _ = std::fs::remove_file(&drain_path);
    if !read_ok {
        return empty_json();
    }
    let markdown = String::from_utf8_lossy(&raw).trim().to_owned();
    if markdown.is_empty() {
        return empty_json();
    }
    json_output(json!({
        "injectSteps": [{
            "systemMessage": {
                "systemMessage": "",
                "metadata": {
                    "user_markdown": markdown,
                }
            }
        }]
    }))
}

fn normalize_agy_tool(name: &str, args: Value) -> Option<NormalizedTool> {
    if name == SHELL_TOOL {
        return Some(NormalizedTool::bash(non_empty_str(&args, "CommandLine")?, None));
    }
    if FILE_TOOLS.contains(&name) {
        return Some(NormalizedTool::write("Write", extract_write_path(&args, &WRITE_PATH_KEYS)?, Some(args)));
    }
    if READ_FILE_TOOLS.contains(&name) || READ_TOOLS.contains(&name) {
        return Some(NormalizedTool::read(extract_write_path(&args, &READ_PATH_KEYS)?));
    }
    (!name.is_empty()).then(|| NormalizedTool::other(name.to_owned(), args))
}

impl HookTranslator for AntigravityTranslator {
    fn harness(&self) -> Harness {
        Harness::Antigravity
    }

    fn force_sync(&self) -> bool {
        // One sync handler per event serves every rule: no `--pattern`, and
        // `--async` does not exist here.
        true
    }

    fn after_dispatch(
        &self,
        event: HookEventName,
        translated: &TranslatedEvent,
        claude_output: &HookOutput,
    ) {
        if matches!(event, HookEventName::PreToolUse | HookEventName::Stop | HookEventName::SessionStart) {
            if let Some(msg) = extract_system_message(claude_output) {
                queue_warn_message(translated.event.cwd(), translated.event.session_id(), &msg);
            }
        }
    }

    fn translate_value(&self, event: HookEventName, payload: &mut Value) -> Option<Translation> {
        let cwd = non_empty_str(payload, "cwd")
            .or_else(|| {
                payload
                    .get("workspacePaths")?
                    .as_array()?
                    .iter()
                    .find_map(|p| p.as_str().map(str::to_owned))
            })
            .unwrap_or_default();
        let mut meta = EventMeta {
            session_id: non_empty_str(payload, "conversationId").unwrap_or_default(),
            cwd,
            transcript_path: non_empty_str(payload, "transcriptPath"),
            tool_use_id: None,
        };

        let translated = match event {
            HookEventName::SessionStart => meta.session_start(),
            HookEventName::PreToolUse | HookEventName::PostToolUse => {
                let mut call = payload.as_object_mut()?.shift_remove("toolCall").unwrap_or(Value::Null);
                let name = non_empty_str(&call, "name").unwrap_or_default();
                if event == HookEventName::PostToolUse && name != SHELL_TOOL {
                    return None;
                }
                meta.tool_use_id = non_empty_str(&call, "id");
                let args = call.as_object_mut().and_then(|m| m.shift_remove("args")).unwrap_or(Value::Null);
                let norm = normalize_agy_tool(&name, args)?;
                if event == HookEventName::PreToolUse {
                    meta.pre_tool(norm)
                } else if let Some(err) = payload.get("error").and_then(non_empty_error) {
                    // Fast failure signal: a non-empty `error` field proves the call
                    // failed without opening `output.txt`.
                    meta.post_tool_failure(norm, Some(err))
                } else {
                    let result = non_empty_str(payload, "artifactDirectoryPath")
                        .zip(payload.get("stepIdx").and_then(Value::as_u64))
                        .and_then(|(dir, step)| step_result(Path::new(&dir), step));
                    let outcome = result.as_ref().map(|(code, _)| *code == 0);
                    // Evidence of a pass needs a known exit status of 0.
                    if outcome == Some(true) {
                        let body = result.map(|(_, body)| body).unwrap_or_default();
                        meta.post_tool(norm, Some(json!({ "stdout": body })))
                    } else {
                        let err = if outcome.is_none() { "outcome unknown" } else { "non-zero exit" };
                        meta.post_tool_failure(norm, Some(err.to_owned()))
                    }
                }
            }
            HookEventName::Stop => {
                // Never force-continue a user cancel, error, or budget/invocation cap.
                if non_empty_str(payload, "terminationReason").is_some_and(|r| r != "NO_TOOL_CALL") {
                    return None;
                }
                let again = payload.get("executionNum").and_then(Value::as_u64).unwrap_or(0) > 0
                    || payload.get("continuationActive").and_then(Value::as_bool) == Some(true);
                meta.stop(again, None)
            }
            // Not an event of this harness.
            HookEventName::PostToolUseFailure => return None,
        };
        Some(Translation::single(translated))
    }

    fn translate_output(&self, event: HookEventName, output: &HookOutput) -> HookOutput {
        translate_output(event, output)
    }
}

/// The Claude-shaped event and payload for an Antigravity payload. `None`
/// for anything Ratchet has no rule surface for (unknown tool, missing
/// field, not JSON, or non-normal Stop `terminationReason`).
pub fn translate_input(event: HookEventName, stdin: &[u8]) -> Option<(HookEventName, Vec<u8>)> {
    translate_input_bytes(&AntigravityTranslator, event, stdin)
}

fn output_path(artifact_dir: &Path, step: u64) -> PathBuf {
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
    match event {
        HookEventName::PreToolUse => match parse_claude_pre_tool_output(output) {
            PreToolDecision::Deny(reason) | PreToolDecision::Ask(reason) => {
                json_output(json!({ "decision": "deny", "reason": reason }))
            }
            // A `systemMessage` (warn line, label): delivered via `PostInvocation` queue.
            PreToolDecision::Warn(_) | PreToolDecision::Allow => HookOutput::silent(),
        },
        HookEventName::Stop if output.exit_code == 2 && !output.stderr.trim().is_empty() => {
            json_output(json!({ "decision": "continue", "reason": output.stderr }))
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
    fn stop_keeps_blocking_until_the_current_changes_pass() {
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

        let record_test = |step: u64, exit: u8| {
            let out_file = output_path(&artifacts, step);
            std::fs::create_dir_all(out_file.parent().unwrap()).unwrap();
            std::fs::write(
                &out_file,
                format!("Created At: t\nCompleted At: t\nCommand exited with code {exit}.\n\nCommand output:\n"),
            ).unwrap();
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
        record_test(1, 1);
        let s2 = stop_agy(1);
        assert!(s2.stdout.contains("\"decision\":\"continue\""), "{s2:?}");
        assert!(s2.stdout.contains("the last `pnpm test` run failed"), "{s2:?}");

        // Retrying Stop alone cannot clear the enforced test rule.
        for execution in 2..6 {
            let again = stop_agy(execution);
            assert!(again.stdout.contains("\"decision\":\"continue\""), "{again:?}");
        }
        record_test(2, 0);
        let clean = stop_agy(6);
        assert!(clean.stdout.is_empty(), "{clean:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
