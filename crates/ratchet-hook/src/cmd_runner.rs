//! Bounded command execution for `ArtifactCheck::Command` rules at `Stop`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
#[cfg(unix)]
use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ratchet_core::types::{ArtifactCheck, ChangeSet, EventKind, Finding, HookEventName, Kind, Level};
use ratchet_core::{artifact, render};
use ratchet_io::state;

use crate::runtime::{cmd_slow_threshold, log_event, Ctx};

/// Default timeout (seconds) for `ArtifactCheck::Command` at `Stop`.
pub(crate) const DEFAULT_CMD_CHECK_TIMEOUT_SECS: u32 = 10;
/// Hard upper timeout cap (seconds) for `ArtifactCheck::Command` at `Stop`.
pub(crate) const MAX_CMD_CHECK_TIMEOUT_SECS: u32 = 10;
/// Maximum bytes captured per stream (`stdout` / `stderr`) for command checks.
const MAX_CMD_CAPTURE_BYTES: usize = 4096;
/// Maximum bytes of diagnostic output snippet attached to a Stop finding.
const MAX_CMD_SNIPPET_BYTES: usize = 200;

enum CmdCheckOutcome {
    Passed,
    Failed { code: Option<i32>, snippet: String },
    TimedOut(u32),
    SpawnError(String),
}

fn spawn_bounded_reader<R: Read + Send + 'static>(mut reader: R) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut captured = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if captured.len() < MAX_CMD_CAPTURE_BYTES {
                        let take = (MAX_CMD_CAPTURE_BYTES - captured.len()).min(n);
                        captured.extend_from_slice(&chunk[..take]);
                    }
                }
            }
        }
        let _ = tx.send(captured);
    });
    rx
}

fn format_cmd_snippet(stdout: &[u8], stderr: &[u8]) -> String {
    let pick = |raw: &[u8]| -> Option<String> {
        let s = String::from_utf8_lossy(raw);
        let clean = render::sanitize(s.trim());
        (!clean.is_empty()).then(|| render::truncate_bytes(&clean, MAX_CMD_SNIPPET_BYTES))
    };
    pick(stderr).or_else(|| pick(stdout)).unwrap_or_default()
}

/// Ends a command check that ran out of time, and what it started: killing
/// the shell alone would leave `npm` or `tsc` running after the hook has
/// answered. On Unix the shell leads a process group of its own (see
/// `run_bounded_command`), so the hook is not in it, and a `kill` run by
/// another shell reaches all of it; on Windows `taskkill` ends the tree.
/// The child is not waited for yet, so its id is still its own.
fn kill_with_children(child: &mut Child) {
    #[cfg(unix)]
    let mut kill = {
        let mut c = Command::new("sh");
        c.args(["-c", "kill -s KILL -- \"-$1\"", "sh", &child.id().to_string()]);
        c
    };
    #[cfg(not(unix))]
    let mut kill = {
        let mut c = Command::new("taskkill");
        c.args(["/T", "/F", "/PID", &child.id().to_string()]);
        c
    };
    let _ = kill.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    let _ = child.kill();
    let _ = child.wait();
}

/// Ends a command check when the hook itself is killed while it waits, which
/// a signal to the hook's process group does not do: the check has a group of
/// its own. A small shell in that group reads from a pipe the hook holds. A
/// line says the check has ended by itself, and what it left running stays;
/// a pipe that closes without one says the hook is gone. While that shell
/// lives, the group's id cannot be given to other processes.
#[cfg(unix)]
struct Guard(Option<std::process::ChildStdin>);

#[cfg(unix)]
impl Guard {
    fn of(check: &Child) -> Self {
        const SCRIPT: &str = "trap '' HUP INT TERM; read -r x || kill -s KILL -- \"-$1\"";
        let mut cmd = Command::new("sh");
        cmd.args(["-c", SCRIPT, "sh", &check.id().to_string()]);
        std::os::unix::process::CommandExt::process_group(&mut cmd, i32::try_from(check.id()).unwrap_or(0));
        let shell = cmd.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
        Self(shell.ok().and_then(|mut shell| shell.stdin.take()))
    }

    fn dismiss(self) {
        if let Some(mut pipe) = self.0 {
            let _ = pipe.write_all(b"\n");
        }
    }
}

fn run_bounded_command(root: &Path, command: &str, timeout_secs: u32) -> CmdCheckOutcome {
    #[cfg(unix)]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.arg("-c").arg(command);
        std::os::unix::process::CommandExt::process_group(&mut c, 0);
        c
    };
    #[cfg(not(unix))]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", command]);
        c
    };
    let mut child = match cmd
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return CmdCheckOutcome::SpawnError(e.to_string()),
    };
    #[cfg(unix)]
    let guard = Guard::of(&child);
    let out_rx = child.stdout.take().map(spawn_bounded_reader);
    let err_rx = child.stderr.take().map(spawn_bounded_reader);
    let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_secs));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Ok(None) => {
                kill_with_children(&mut child);
                return CmdCheckOutcome::TimedOut(timeout_secs);
            }
            Err(e) => {
                kill_with_children(&mut child);
                return CmdCheckOutcome::SpawnError(e.to_string());
            }
        }
    };
    #[cfg(unix)]
    guard.dismiss();
    if status.success() {
        return CmdCheckOutcome::Passed;
    }
    let drain_wait = Duration::from_millis(50);
    let stdout = out_rx.and_then(|rx| rx.recv_timeout(drain_wait).ok()).unwrap_or_default();
    let stderr = err_rx.and_then(|rx| rx.recv_timeout(drain_wait).ok()).unwrap_or_default();
    CmdCheckOutcome::Failed { code: status.code(), snippet: format_cmd_snippet(&stdout, &stderr) }
}

/// Runs the command checks whose scope has a change, one after the other.
/// Returns the findings, and the ids of the rules in `shown` whose command
/// was not run again.
///
/// `shown` holds the rules that were open at the last Stop, on the same
/// changes and the same HEAD, and whose warning the user has seen in this session. For those a
/// `warn` or `ask` command has nothing left to tell: its line comes once per
/// session, and its hit is logged once per state of the tree. That is why it
/// is left out, not that its answer could not have changed. So an `enforce`
/// check is never left out here, nor any check while a rule of the plan is
/// `fail_closed`: there a command that cannot finish blocks.
pub(crate) fn evaluate_artifact_commands(
    ctx: &Ctx<'_>,
    session_id: &str,
    changes: &ChangeSet,
    shown: &BTreeSet<&str>,
) -> (Vec<Finding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut not_repeated = Vec::new();
    let plan_fail_closed = ctx.plan.has_fail_closed();
    for rule in ctx.plan.rules_of(Kind::Artifact) {
        let Some(ArtifactCheck::Command(check)) = rule.artifact() else { continue };
        // Respect rule scope when configured.
        if !rule.scope.paths.is_empty()
            && !changes.files.iter().any(|f| artifact::scope_matches(&rule.scope, &f.path))
        {
            continue;
        }
        if rule.scope.paths.is_empty()
            && !rule.scope.exclude.is_empty()
            && !changes.files.is_empty()
            && !changes.files.iter().any(|f| artifact::scope_matches(&rule.scope, &f.path))
        {
            continue;
        }
        if matches!(rule.level, Level::Warn | Level::Ask)
            && !rule.fail_closed
            && !plan_fail_closed
            && shown.contains(rule.id.as_str())
        {
            not_repeated.push(rule.id.clone());
            continue;
        }
        let timeout_secs = check
            .timeout_secs
            .unwrap_or(DEFAULT_CMD_CHECK_TIMEOUT_SECS)
            .clamp(1, MAX_CMD_CHECK_TIMEOUT_SECS);
        let cmd_started = Instant::now();
        let outcome = run_bounded_command(ctx.root, &check.command, timeout_secs);
        let cmd_elapsed = cmd_started.elapsed();
        ctx.add_cmd_elapsed(cmd_elapsed);
        if matches!(outcome, CmdCheckOutcome::Passed | CmdCheckOutcome::Failed { .. }) {
            if let Some(thresh) = cmd_slow_threshold(timeout_secs) {
                if cmd_elapsed >= thresh {
                    let ms = u64::try_from(cmd_elapsed.as_millis()).unwrap_or(u64::MAX);
                    state::record_slow_hook(
                        ctx.state_dir,
                        session_id,
                        HookEventName::Stop.as_str(),
                        Some(&rule.id),
                        ms,
                        &format!("command check took {ms} ms (timeout {timeout_secs}s): {}", check.command),
                    );
                }
            }
        }
        let mut vars: BTreeMap<&str, String> = BTreeMap::new();
        vars.insert("command", check.command.clone());
        match outcome {
            CmdCheckOutcome::Passed => {}
            CmdCheckOutcome::Failed { code, snippet } => {
                if let Some(c) = code {
                    vars.insert("exit_code", c.to_string());
                }
                if !snippet.is_empty() {
                    vars.insert("output", snippet.clone());
                }
                let mut msg = render::render_template(&rule.message, &vars);
                if !snippet.is_empty() && !msg.contains(&snippet) {
                    if msg.ends_with('.') || msg.ends_with('!') || msg.ends_with('?') {
                        msg.push(' ');
                    } else {
                        msg.push_str(": ");
                    }
                    msg.push_str(&snippet);
                } else if snippet.is_empty() {
                    if let Some(c) = code {
                        let tag = format!("(exit {c})");
                        if !msg.contains(&tag) {
                            msg.push(' ');
                            msg.push_str(&tag);
                        }
                    }
                }
                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    kind: Kind::Artifact,
                    level: rule.level,
                    message: msg,
                    fix: rule.fix.as_deref().map(|f| render::render_template(f, &vars)),
                    source: rule.from.source.clone(),
                    source_line: rule.from.line,
                    quote: rule.from.quote.clone(),
                    path: None,
                    line: None,
                    observed: Some(check.command.clone()),
                    heuristic: false,
                    hidden_write: false,
                });
            }
            CmdCheckOutcome::TimedOut(secs) => {
                let detail = format!("command check `{}` timed out after {secs}s", check.command);
                if (rule.fail_closed || plan_fail_closed) && rule.level > Level::Shadow {
                    let base = render::render_template(&rule.message, &vars);
                    findings.push(Finding {
                        rule_id: rule.id.clone(),
                        kind: Kind::Artifact,
                        level: rule.level.max(Level::Enforce),
                        message: format!("{base} (fail-closed: timed out after {secs}s)"),
                        fix: rule.fix.as_deref().map(|f| render::render_template(f, &vars)),
                        source: rule.from.source.clone(),
                        source_line: rule.from.line,
                        quote: rule.from.quote.clone(),
                        path: None,
                        line: None,
                        observed: Some(check.command.clone()),
                        heuristic: false,
                        hidden_write: false,
                    });
                } else {
                    log_event(ctx, EventKind::Deferral, session_id, HookEventName::Stop, Some(&rule.id), detail);
                }
            }
            CmdCheckOutcome::SpawnError(err) => {
                let detail = format!("command check `{}` failed to start: {err}", check.command);
                if (rule.fail_closed || plan_fail_closed) && rule.level > Level::Shadow {
                    let base = render::render_template(&rule.message, &vars);
                    findings.push(Finding {
                        rule_id: rule.id.clone(),
                        kind: Kind::Artifact,
                        level: rule.level.max(Level::Enforce),
                        message: format!("{base} (fail-closed: failed to run command: {err})"),
                        fix: rule.fix.as_deref().map(|f| render::render_template(f, &vars)),
                        source: rule.from.source.clone(),
                        source_line: rule.from.line,
                        quote: rule.from.quote.clone(),
                        path: None,
                        line: None,
                        observed: Some(check.command.clone()),
                        heuristic: false,
                        hidden_write: false,
                    });
                } else {
                    log_event(ctx, EventKind::Deferral, session_id, HookEventName::Stop, Some(&rule.id), detail);
                }
            }
        }
    }
    (findings, not_repeated)
}
