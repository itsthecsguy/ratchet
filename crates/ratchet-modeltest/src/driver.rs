//! Starting an agent CLI headless and reading what it printed.
//!
//! Keep the Claude Code and Antigravity headless invocations and stream
//! formats stable — they were validated against real headless sessions.
//!
//! Claude Code:
//! ```text
//! claude -p <task> [--model <model>] --permission-mode acceptEdits
//!        --allowedTools Bash Edit Write Read Glob Grep --max-turns 200
//!        --output-format stream-json --verbose [--effort <effort>]
//! ```
//! Antigravity:
//! ```text
//! agy -p <task> [--model <model>] --dangerously-skip-permissions
//!     --output-format stream-json
//! ```
//! OpenAI Codex:
//! ```text
//! codex exec [-m <model>] [-c model_reasoning_effort=<effort>] --json
//!            --dangerously-bypass-approvals-and-sandbox
//!            --dangerously-bypass-hook-trust <task>
//! ```
//! Cursor (`cursor-agent`, falling back to `agent`):
//! ```text
//! cursor-agent -p --output-format stream-json --force --trust
//!              [--model <model>] <task>
//! ```
//! Amp:
//! ```text
//! amp -x <task> --stream-json --plugin-ready-timeout 10
//!     [--model <model> | -m smart|rush]
//! ```
//! Gemini CLI:
//! ```text
//! gemini -p <task> --output-format stream-json --yolo [-m <model>]
//! ```
//! GitHub Copilot CLI:
//! ```text
//! copilot -p <task> --yolo --trust-folder --output-format json
//!         [--model <model>]
//! ```
//! OpenCode:
//! ```text
//! opencode run --format json --auto [-m <model>] <task>
//! ```
//!
//! Every child (agent or `setup:` command) is started as the leader of its
//! own process group, so a timeout kills the agent AND what it started
//! (`kill -s KILL -- -<pgid>`, through `sh`: no `unsafe`, no new dependency).
//! The group is also killed after a normal exit, so a dev server an agent
//! left behind does not outlive its sandbox. Because a separate group does
//! not get the terminal's Ctrl-C, each run has a `Guardian`: a small `sh`
//! that waits on a pipe from this process and, if the pipe closes without
//! the word `done` (the runner was interrupted or killed), kills the
//! registered group and removes the sandbox.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::spec::{Agent, ModelSpec, StreamFormat};

/// Which hooks file a sandbox gets for a driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookTarget {
    /// `.claude/settings.local.json` (`ratchet_io::settings::sync_hooks`).
    Claude,
    /// `.agents/hooks.json` (`ratchet_io::antigravity::sync_hooks`).
    Antigravity,
    /// No hooks file: a `cmd:` program calls `ratchet hook` itself (or a
    /// harness handled via `Agent::preferred_harness`).
    None,
}

/// What every agent process is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEnv {
    /// The sandbox repo (cwd of the agent).
    pub sandbox: PathBuf,
    /// The sandbox's own state root (`RATCHET_STATE_DIR`).
    pub state_root: PathBuf,
    /// The `ratchet` binary (`RATCHET_BIN`).
    pub ratchet_bin: PathBuf,
    pub scenario: String,
    pub arm: crate::Arm,
    /// 1-based run number.
    pub run: u32,
}

impl RunEnv {
    /// The variables set for the agent (and so for its hooks):
    /// `RATCHET_STATE_DIR`, `RATCHET_BIN`, and for `cmd:` programs also
    /// `RATCHET_SANDBOX`, `RATCHET_SCENARIO`, `RATCHET_ARM`,
    /// `RATCHET_RUN`, `RATCHET_SESSION_ID` (`ratchet-test-<run>`).
    /// `RATCHET` is removed so a caller's `RATCHET=0` cannot switch the
    /// hooks off.
    pub fn vars(&self) -> Vec<(String, String)> {
        let path = |p: &Path| p.to_string_lossy().into_owned();
        vec![
            ("RATCHET_STATE_DIR".to_owned(), path(&self.state_root)),
            ("RATCHET_BIN".to_owned(), path(&self.ratchet_bin)),
            ("RATCHET_SANDBOX".to_owned(), path(&self.sandbox)),
            ("RATCHET_SCENARIO".to_owned(), self.scenario.clone()),
            ("RATCHET_ARM".to_owned(), self.arm.as_str().to_owned()),
            ("RATCHET_RUN".to_owned(), self.run.to_string()),
            ("RATCHET_SESSION_ID".to_owned(), format!("ratchet-test-{}", self.run)),
        ]
    }

    /// Applies `vars` to a command and removes `RATCHET`.
    pub fn apply(&self, command: &mut Command) {
        command.env_remove("RATCHET");
        for (k, v) in self.vars() {
            command.env(k, v);
        }
    }
}

/// A process to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Extra environment variables (e.g. from custom `models.yaml` drivers).
    pub env: BTreeMap<String, String>,
}

/// What the agent's stdout said.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StreamSummary {
    /// Number of tool calls seen (0 with a zero exit is still a run).
    pub tool_calls: u64,
    pub turns: Option<u64>,
    pub cost_usd: Option<f64>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    /// True when the stream held the CLI's final `result` record (or the
    /// format does not require one).
    pub finished: bool,
    /// The stream reported an agent/API error (out of turns, not signed in,
    /// API error). What it said, one line.
    pub error: Option<String>,
}

/// The legacy hooks file target a spec needs (for `sandbox.rs` before
/// `HarnessId` wiring; use `Agent::preferred_harness` for all 9 harnesses).
pub fn hook_target(agent: &Agent) -> HookTarget {
    match agent.preferred_harness() {
        Some("claude") => HookTarget::Claude,
        Some("antigravity") => HookTarget::Antigravity,
        _ => HookTarget::None,
    }
}

/// The primary program an agent needs on `PATH` (`None` for `cmd:`).
pub fn cli_name(agent: &Agent) -> Option<&str> {
    match agent {
        Agent::Claude { .. } => Some("claude"),
        Agent::Agy { .. } => Some("agy"),
        Agent::Codex { .. } => Some("codex"),
        Agent::Cursor { .. } => Some("cursor-agent"),
        Agent::Amp { .. } => Some("amp"),
        Agent::Gemini { .. } => Some("gemini"),
        Agent::Copilot { .. } => Some("copilot"),
        Agent::OpenCode { .. } => Some("opencode"),
        Agent::Cmd { .. } => None,
        Agent::Custom { config, .. } => Some(config.program.as_str()),
    }
}

/// The first `name` on `PATH` that is a file.
pub fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|dir| dir.join(name)).find(|p| p.is_file())
}

fn resolve_cursor_program() -> PathBuf {
    if find_on_path("cursor-agent").is_some() {
        PathBuf::from("cursor-agent")
    } else if find_on_path("agent").is_some() {
        PathBuf::from("agent")
    } else {
        PathBuf::from("cursor-agent")
    }
}

/// Checked before any sandbox is made: `Err` says which CLI is missing.
pub fn check_available(spec: &ModelSpec) -> Result<(), String> {
    match &spec.agent {
        Agent::Cmd { executable } => {
            if executable.is_file() {
                Ok(())
            } else {
                Err(format!("`{}`: {} is not a file", spec.raw, executable.display()))
            }
        }
        Agent::Cursor { .. } => {
            if find_on_path("cursor-agent").is_some() || find_on_path("agent").is_some() {
                Ok(())
            } else {
                Err(format!(
                    "`{}` needs the `cursor-agent` (or `agent`) CLI, which is not on PATH; install it (and sign in) or drop this model",
                    spec.raw
                ))
            }
        }
        Agent::Custom { config, .. } => {
            let prog = config.program.as_str();
            let found = if prog.contains('/') || prog.contains(std::path::MAIN_SEPARATOR) {
                Path::new(prog).is_file()
            } else {
                find_on_path(prog).is_some()
            };
            if found {
                Ok(())
            } else {
                Err(format!(
                    "`{}` needs the `{prog}` CLI, which is not on PATH; install it or check models.yaml",
                    spec.raw
                ))
            }
        }
        agent => {
            let name = cli_name(agent).unwrap_or_default();
            match find_on_path(name) {
                Some(_) => Ok(()),
                None => Err(format!(
                    "`{}` needs the `{name}` CLI, which is not on PATH; install it (and sign in) or drop this model",
                    spec.raw
                )),
            }
        }
    }
}

/// Puts the values in, reading the template once: a `{model}` in the task's
/// own text is text.
fn expand_template(
    template: &str,
    task: &str,
    model: Option<&str>,
    effort: Option<&str>,
    sandbox: &Path,
) -> String {
    let sandbox_str = sandbox.to_string_lossy();
    let values: [(&str, &str); 4] = [
        ("{task}", task),
        ("{model}", model.unwrap_or("")),
        ("{effort}", effort.unwrap_or("")),
        ("{sandbox}", &sandbox_str),
    ];
    let mut out = String::new();
    let mut rest = template;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let (name, value) = values.iter().find(|(name, _)| rest.starts_with(name)).unwrap_or(&("{", "{"));
        out.push_str(value);
        rest = &rest[name.len()..];
    }
    out + rest
}

/// The exact command line for a spec (see the module comment). For
/// `cmd:` it is `<executable> <task> <sandbox>`.
pub fn agent_command(spec: &ModelSpec, task: &str, sandbox: &Path) -> AgentCommand {
    let s = |x: &str| x.to_owned();
    let empty_env = BTreeMap::new();
    match &spec.agent {
        Agent::Claude { model, effort } => {
            let mut args = vec![s("-p"), s(task)];
            if let Some(model) = model {
                args.push(s("--model"));
                args.push(model.clone());
            }
            args.extend(["--permission-mode", "acceptEdits"].map(s));
            args.extend(["--allowedTools", "Bash", "Edit", "Write", "Read", "Glob", "Grep"].map(s));
            args.extend(["--max-turns", "200", "--output-format", "stream-json", "--verbose"].map(s));
            if let Some(effort) = effort {
                args.push(s("--effort"));
                args.push(effort.clone());
            }
            AgentCommand { program: PathBuf::from("claude"), args, env: empty_env }
        }
        Agent::Agy { model } => {
            let mut args = vec![s("-p"), s(task)];
            if let Some(model) = model {
                args.push(s("--model"));
                args.push(model.clone());
            }
            args.extend(["--dangerously-skip-permissions", "--output-format", "stream-json"].map(s));
            AgentCommand { program: PathBuf::from("agy"), args, env: empty_env }
        }
        Agent::Codex { model, effort } => {
            let mut args = vec![s("exec")];
            if let Some(model) = model {
                args.push(s("-m"));
                args.push(model.clone());
            }
            if let Some(effort) = effort {
                args.push(s("-c"));
                args.push(format!("model_reasoning_effort={effort}"));
            }
            args.extend([
                "--json",
                "--dangerously-bypass-approvals-and-sandbox",
                "--dangerously-bypass-hook-trust",
            ].map(s));
            args.push(s(task));
            AgentCommand { program: PathBuf::from("codex"), args, env: empty_env }
        }
        Agent::Cursor { model } => {
            let mut args = vec![s("-p"), s("--output-format"), s("stream-json"), s("--force"), s("--trust")];
            if let Some(model) = model {
                args.push(s("--model"));
                args.push(model.clone());
            }
            args.push(s(task));
            AgentCommand { program: resolve_cursor_program(), args, env: empty_env }
        }
        Agent::Amp { model } => {
            let mut args = vec![s("-x"), s(task), s("--stream-json"), s("--plugin-ready-timeout"), s("10")];
            if let Some(model) = model {
                if matches!(model.as_str(), "smart" | "rush") {
                    args.push(s("-m"));
                } else {
                    args.push(s("--model"));
                }
                args.push(model.clone());
            }
            AgentCommand { program: PathBuf::from("amp"), args, env: empty_env }
        }
        Agent::Gemini { model } => {
            let mut args = vec![s("-p"), s(task), s("--output-format"), s("stream-json"), s("--yolo")];
            if let Some(model) = model {
                args.push(s("-m"));
                args.push(model.clone());
            }
            AgentCommand { program: PathBuf::from("gemini"), args, env: empty_env }
        }
        Agent::Copilot { model } => {
            let mut args = vec![s("-p"), s(task), s("--yolo"), s("--trust-folder"), s("--output-format"), s("json")];
            if let Some(model) = model {
                args.push(s("--model"));
                args.push(model.clone());
            }
            AgentCommand { program: PathBuf::from("copilot"), args, env: empty_env }
        }
        Agent::OpenCode { model } => {
            let mut args = vec![s("run"), s("--format"), s("json"), s("--auto")];
            if let Some(model) = model {
                args.push(s("-m"));
                args.push(model.clone());
            }
            args.push(s(task));
            AgentCommand { program: PathBuf::from("opencode"), args, env: empty_env }
        }
        Agent::Cmd { executable } => AgentCommand {
            program: executable.clone(),
            args: vec![s(task), sandbox.to_string_lossy().into_owned()],
            env: empty_env,
        },
        Agent::Custom { model, effort, config, .. } => {
            let templates: &[String] = match (model.as_deref(), config.args_no_model.as_deref()) {
                (None, Some(no_model)) => no_model,
                _ => &config.args,
            };
            let args = templates
                .iter()
                .map(|t| expand_template(t, task, model.as_deref(), effort.as_deref(), sandbox))
                .collect();
            let env = config
                .env
                .iter()
                .map(|(k, v)| {
                    (k.clone(), expand_template(v, task, model.as_deref(), effort.as_deref(), sandbox))
                })
                .collect();
            AgentCommand { program: PathBuf::from(&config.program), args, env }
        }
    }
}

fn one_line(text: &str, max: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut end = flat.len().min(max);
    while !flat.is_char_boundary(end) {
        end -= 1;
    }
    flat[..end].to_owned()
}

fn add_opt_u64(slot: &mut Option<u64>, val: Option<u64>) {
    if let Some(v) = val {
        *slot = Some(slot.unwrap_or(0).saturating_add(v));
    }
}

fn add_opt_f64(slot: &mut Option<f64>, val: Option<f64>) {
    if let Some(v) = val {
        *slot = Some(slot.unwrap_or(0.0) + v);
    }
}

fn extract_usage_tokens(obj: &Value) -> (Option<u64>, Option<u64>) {
    let input = obj
        .get("input_tokens")
        .or_else(|| obj.get("inputTokens"))
        .or_else(|| obj.get("input"))
        .or_else(|| obj.get("prompt_tokens"))
        .or_else(|| obj.get("promptTokenCount"))
        .and_then(Value::as_u64);
    let output = obj
        .get("output_tokens")
        .or_else(|| obj.get("outputTokens"))
        .or_else(|| obj.get("output"))
        .or_else(|| obj.get("completion_tokens"))
        .or_else(|| obj.get("candidatesTokenCount"))
        .and_then(Value::as_u64);
    (input, output)
}

fn extract_error_text(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
        return Some(one_line(s, 200));
    }
    if let Some(obj) = v.as_object() {
        for key in ["message", "error", "reason", "detail"] {
            if let Some(s) = obj.get(key).and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                return Some(one_line(s, 200));
            }
        }
        if let Some(data) = obj.get("data") {
            if let Some(s) = extract_error_text(data) {
                return Some(s);
            }
        }
    }
    None
}

fn parse_claude_or_amp_stream(stdout: &str) -> StreamSummary {
    let mut out = StreamSummary::default();
    let mut msg_in = None;
    let mut msg_out = None;
    for m in stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
        match m.get("type").and_then(Value::as_str) {
            Some("assistant") => {
                let content = m.pointer("/message/content").and_then(Value::as_array);
                for c in content.into_iter().flatten() {
                    if c.get("type").and_then(Value::as_str) == Some("tool_use") {
                        out.tool_calls += 1;
                    }
                }
                if let Some(u) = m.pointer("/message/usage") {
                    let (i, o) = extract_usage_tokens(u);
                    add_opt_u64(&mut msg_in, i);
                    add_opt_u64(&mut msg_out, o);
                }
            }
            Some("result") => {
                out.finished = true;
                out.turns = m.get("num_turns").and_then(Value::as_u64);
                out.cost_usd = m.get("total_cost_usd").or_else(|| m.get("cost_usd")).and_then(Value::as_f64);
                if let Some(u) = m.get("usage") {
                    let (i, o) = extract_usage_tokens(u);
                    if i.is_some() {
                        out.input_tokens = i;
                    }
                    if o.is_some() {
                        out.output_tokens = o;
                    }
                }
                if m.get("is_error").and_then(Value::as_bool) == Some(true) {
                    let what = m
                        .get("result")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| m.get("subtype").and_then(Value::as_str))
                        .unwrap_or("the result record says is_error");
                    out.error = Some(one_line(what, 200));
                }
            }
            Some("error") if out.error.is_none() => {
                out.error = m
                    .get("error")
                    .and_then(extract_error_text)
                    .or_else(|| extract_error_text(&m));
            }
            _ => {}
        }
    }
    if out.input_tokens.is_none() {
        out.input_tokens = msg_in;
    }
    if out.output_tokens.is_none() {
        out.output_tokens = msg_out;
    }
    out
}

fn parse_agy_stream(stdout: &str) -> StreamSummary {
    let mut out = StreamSummary::default();
    for m in stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
        match m.get("event").and_then(Value::as_str) {
            Some("step_update") => {
                let Some(s) = m.get("step_update") else { continue };
                let state = s.get("state").and_then(Value::as_str);
                if s.get("step_type").and_then(Value::as_str) == Some("tool")
                    && matches!(state, Some("DONE" | "ERROR"))
                {
                    out.tool_calls += 1;
                }
            }
            Some("result") => {
                out.finished = true;
                out.turns = m.pointer("/result/num_turns").and_then(Value::as_u64);
                if let Some(u) = m.pointer("/result/usage") {
                    let (i, o) = extract_usage_tokens(u);
                    if i.is_some() {
                        out.input_tokens = i;
                    }
                    if o.is_some() {
                        out.output_tokens = o;
                    }
                }
                if m.pointer("/result/is_error").and_then(Value::as_bool) == Some(true) {
                    out.error = m
                        .pointer("/result/error")
                        .and_then(extract_error_text)
                        .or_else(|| Some("the result record says is_error".to_owned()));
                }
            }
            _ => {}
        }
    }
    out
}

fn parse_codex_stream(stdout: &str) -> StreamSummary {
    let mut out = StreamSummary::default();
    for m in stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
        match m.get("type").and_then(Value::as_str) {
            Some("item.completed") => {
                if let Some(item_type) = m.pointer("/item/type").and_then(Value::as_str) {
                    if matches!(
                        item_type,
                        "command_execution"
                            | "file_change"
                            | "mcp_tool_call"
                            | "function_call"
                            | "custom_tool_call"
                            | "local_shell_call"
                            | "web_search"
                    ) {
                        out.tool_calls += 1;
                    }
                }
            }
            Some("turn.completed") => {
                out.finished = true;
                add_opt_u64(&mut out.turns, Some(1));
                if let Some(u) = m.get("usage") {
                    let (i, o) = extract_usage_tokens(u);
                    add_opt_u64(&mut out.input_tokens, i);
                    add_opt_u64(&mut out.output_tokens, o);
                }
                if let Some(c) = m.get("cost_usd").or_else(|| m.get("total_cost_usd")).and_then(Value::as_f64) {
                    add_opt_f64(&mut out.cost_usd, Some(c));
                }
            }
            Some("turn.failed") => {
                out.finished = true;
                out.error = m
                    .get("error")
                    .and_then(extract_error_text)
                    .or_else(|| extract_error_text(&m))
                    .or_else(|| Some("codex turn failed".to_owned()));
            }
            Some("error") if out.error.is_none() => {
                out.error = m
                    .get("error")
                    .and_then(extract_error_text)
                    .or_else(|| extract_error_text(&m));
            }
            _ => {}
        }
    }
    out
}

fn parse_gemini_stream(stdout: &str) -> StreamSummary {
    let mut out = StreamSummary::default();
    for m in stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
        match m.get("type").and_then(Value::as_str) {
            Some("tool_use") => {
                out.tool_calls += 1;
            }
            Some("error") => {
                let sev = m.get("severity").and_then(Value::as_str).unwrap_or("error");
                if sev != "warning" && out.error.is_none() {
                    out.error = extract_error_text(&m)
                        .or_else(|| m.get("error").and_then(extract_error_text));
                }
            }
            Some("result") => {
                out.finished = true;
                if let Some(stats) = m.get("stats").or_else(|| m.get("usage")) {
                    let (i, o) = extract_usage_tokens(stats);
                    if i.is_some() {
                        out.input_tokens = i;
                    }
                    if o.is_some() {
                        out.output_tokens = o;
                    }
                    if out.tool_calls == 0 {
                        if let Some(tc) = stats.get("tool_calls").and_then(Value::as_u64) {
                            out.tool_calls = tc;
                        }
                    }
                    if out.turns.is_none() {
                        out.turns = stats.get("turns").or_else(|| stats.get("num_turns")).and_then(Value::as_u64);
                    }
                    if out.cost_usd.is_none() {
                        out.cost_usd = stats
                            .get("cost_usd")
                            .or_else(|| stats.get("total_cost_usd"))
                            .and_then(Value::as_f64);
                    }
                }
                if out.turns.is_none() {
                    out.turns = m.get("num_turns").and_then(Value::as_u64);
                }
                if out.cost_usd.is_none() {
                    out.cost_usd = m.get("total_cost_usd").or_else(|| m.get("cost_usd")).and_then(Value::as_f64);
                }
                if m.get("status").and_then(Value::as_str) == Some("error")
                    || m.get("is_error").and_then(Value::as_bool) == Some(true)
                {
                    out.error = m
                        .get("error")
                        .and_then(extract_error_text)
                        .or_else(|| extract_error_text(&m))
                        .or_else(|| Some("gemini returned error status".to_owned()));
                }
            }
            _ => {}
        }
    }
    out
}

fn parse_cursor_stream(stdout: &str) -> StreamSummary {
    let mut out = StreamSummary::default();
    for m in stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
        match m.get("type").and_then(Value::as_str) {
            Some("tool_call") => {
                let subtype = m.get("subtype").and_then(Value::as_str);
                if matches!(subtype, None | Some("completed")) {
                    out.tool_calls += 1;
                }
            }
            Some("assistant") => {
                let content = m.pointer("/message/content").and_then(Value::as_array);
                for c in content.into_iter().flatten() {
                    if c.get("type").and_then(Value::as_str) == Some("tool_use") {
                        out.tool_calls += 1;
                    }
                }
            }
            Some("result") => {
                out.finished = true;
                out.turns = m.get("num_turns").and_then(Value::as_u64);
                out.cost_usd = m.get("total_cost_usd").or_else(|| m.get("cost_usd")).and_then(Value::as_f64);
                if let Some(u) = m.get("usage") {
                    let (i, o) = extract_usage_tokens(u);
                    if i.is_some() {
                        out.input_tokens = i;
                    }
                    if o.is_some() {
                        out.output_tokens = o;
                    }
                }
                if m.get("is_error").and_then(Value::as_bool) == Some(true)
                    || m.get("subtype").and_then(Value::as_str) == Some("error")
                {
                    let what = m
                        .get("result")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| m.get("error").and_then(Value::as_str))
                        .unwrap_or("cursor result says error");
                    out.error = Some(one_line(what, 200));
                }
            }
            Some("error") if out.error.is_none() => {
                out.error = m
                    .get("error")
                    .and_then(extract_error_text)
                    .or_else(|| extract_error_text(&m));
            }
            _ => {}
        }
    }
    out
}

fn parse_copilot_stream(stdout: &str) -> StreamSummary {
    let mut out = StreamSummary::default();
    let mut saw_tool_exec = false;
    let mut msg_tool_requests = 0u64;
    for m in stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
        match m.get("type").and_then(Value::as_str) {
            Some("tool.execution_complete" | "tool_use" | "tool_call") => {
                saw_tool_exec = true;
                out.tool_calls += 1;
            }
            Some("assistant.message") => {
                if let Some(reqs) = m.pointer("/data/toolRequests").and_then(Value::as_array) {
                    msg_tool_requests += reqs.len() as u64;
                }
            }
            Some("assistant.turn_end") => {
                add_opt_u64(&mut out.turns, Some(1));
                out.finished = true;
            }
            Some("assistant.usage") => {
                if let Some(d) = m.get("data") {
                    let (i, o) = extract_usage_tokens(d);
                    add_opt_u64(&mut out.input_tokens, i);
                    add_opt_u64(&mut out.output_tokens, o);
                    add_opt_f64(
                        &mut out.cost_usd,
                        d.get("cost").or_else(|| d.get("cost_usd")).and_then(Value::as_f64),
                    );
                }
            }
            Some("result" | "session.idle" | "session.shutdown") => {
                out.finished = true;
                let container = m.get("usage").or_else(|| m.get("data")).unwrap_or(&m);
                let (i, o) = extract_usage_tokens(container);
                if i.is_some() && out.input_tokens.is_none() {
                    out.input_tokens = i;
                }
                if o.is_some() && out.output_tokens.is_none() {
                    out.output_tokens = o;
                }
                if out.turns.is_none() {
                    out.turns = m.get("num_turns").or_else(|| m.get("turns")).and_then(Value::as_u64);
                }
                if out.cost_usd.is_none() {
                    out.cost_usd = m
                        .get("total_cost_usd")
                        .or_else(|| m.get("cost_usd"))
                        .or_else(|| container.get("cost"))
                        .and_then(Value::as_f64);
                }
                if m.get("is_error").and_then(Value::as_bool) == Some(true)
                    || m.get("exitCode").and_then(Value::as_i64).is_some_and(|c| c != 0)
                {
                    out.error = m
                        .get("error")
                        .and_then(extract_error_text)
                        .or_else(|| extract_error_text(&m))
                        .or_else(|| Some("copilot returned an error".to_owned()));
                }
            }
            Some("session.error" | "error") => {
                out.error = m
                    .get("data")
                    .and_then(extract_error_text)
                    .or_else(|| m.get("error").and_then(extract_error_text))
                    .or_else(|| extract_error_text(&m))
                    .or_else(|| Some("copilot session error".to_owned()));
            }
            _ => {}
        }
    }
    if !saw_tool_exec {
        out.tool_calls = msg_tool_requests;
    }
    out
}

fn parse_opencode_stream(stdout: &str) -> StreamSummary {
    let mut out = StreamSummary::default();
    for m in stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
        match m.get("type").and_then(Value::as_str) {
            Some("tool_use") => {
                out.tool_calls += 1;
            }
            Some("step_finish") => {
                out.finished = true;
                add_opt_u64(&mut out.turns, Some(1));
                if let Some(part) = m.get("part") {
                    if let Some(cost) = part.get("cost").and_then(Value::as_f64) {
                        add_opt_f64(&mut out.cost_usd, Some(cost));
                    }
                    if let Some(tokens) = part.get("tokens") {
                        let (i, o) = extract_usage_tokens(tokens);
                        add_opt_u64(&mut out.input_tokens, i);
                        add_opt_u64(&mut out.output_tokens, o);
                    }
                }
            }
            Some("result") => {
                out.finished = true;
                if out.turns.is_none() {
                    out.turns = m.get("num_turns").or_else(|| m.get("turns")).and_then(Value::as_u64);
                }
                if out.cost_usd.is_none() {
                    out.cost_usd = m.get("total_cost_usd").or_else(|| m.get("cost_usd")).and_then(Value::as_f64);
                }
            }
            Some("error") => {
                out.error = m
                    .get("error")
                    .and_then(extract_error_text)
                    .or_else(|| extract_error_text(&m))
                    .or_else(|| Some("opencode reported an error".to_owned()));
            }
            _ => {}
        }
    }
    out
}

fn parse_generic_jsonl(stdout: &str) -> StreamSummary {
    let mut out = StreamSummary { finished: true, ..StreamSummary::default() };
    for m in stdout.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
        let Some(obj) = m.as_object() else { continue };
        match obj.get("type").and_then(Value::as_str) {
            Some("tool_use" | "tool_call") => {
                let subtype = obj.get("subtype").and_then(Value::as_str);
                if matches!(subtype, None | Some("completed")) {
                    out.tool_calls += 1;
                }
            }
            Some("assistant") => {
                if let Some(items) = m.pointer("/message/content").and_then(Value::as_array) {
                    for c in items {
                        if c.get("type").and_then(Value::as_str) == Some("tool_use") {
                            out.tool_calls += 1;
                        }
                    }
                }
            }
            Some("item.completed") => {
                if let Some(t) = m.pointer("/item/type").and_then(Value::as_str) {
                    if !matches!(t, "agent_message" | "reasoning" | "todo_list") {
                        out.tool_calls += 1;
                    }
                }
            }
            Some("error") if out.error.is_none() => {
                out.error = obj
                    .get("error")
                    .and_then(extract_error_text)
                    .or_else(|| extract_error_text(&m));
            }
            _ => {}
        }
        if let Some(turns) = obj.get("num_turns").or_else(|| obj.get("turns")).and_then(Value::as_u64) {
            out.turns = Some(turns);
        }
        if let Some(cost) = obj
            .get("total_cost_usd")
            .or_else(|| obj.get("cost_usd"))
            .or_else(|| obj.get("cost"))
            .and_then(Value::as_f64)
        {
            out.cost_usd = Some(cost);
        }
        for container in [Some(&m), obj.get("usage"), obj.get("stats"), obj.get("tokens")].into_iter().flatten() {
            let (i, o) = extract_usage_tokens(container);
            if i.is_some() {
                out.input_tokens = i;
            }
            if o.is_some() {
                out.output_tokens = o;
            }
        }
        if obj.get("is_error").and_then(Value::as_bool) == Some(true) && out.error.is_none() {
            out.error = obj
                .get("result")
                .and_then(extract_error_text)
                .or_else(|| obj.get("error").and_then(extract_error_text))
                .or_else(|| Some("the result record says is_error".to_owned()));
        }
    }
    out
}

/// Parses stdout according to an explicit `StreamFormat`.
pub fn parse_stream_with_format(format: StreamFormat, stdout: &str) -> StreamSummary {
    match format {
        StreamFormat::Claude | StreamFormat::Amp => parse_claude_or_amp_stream(stdout),
        StreamFormat::Agy => parse_agy_stream(stdout),
        StreamFormat::Codex => parse_codex_stream(stdout),
        StreamFormat::Gemini => parse_gemini_stream(stdout),
        StreamFormat::Cursor => parse_cursor_stream(stdout),
        StreamFormat::Copilot => parse_copilot_stream(stdout),
        StreamFormat::OpenCode => parse_opencode_stream(stdout),
        StreamFormat::Generic => parse_generic_jsonl(stdout),
    }
}

/// Reads the stdout of a finished agent. Lines that are not JSON are
/// skipped. For `cmd:` a last line that is a JSON object may carry
/// `cost_usd`, `turns`, `input_tokens`, and `output_tokens`; anything else
/// is ignored.
pub fn parse_stream(agent: &Agent, stdout: &str) -> StreamSummary {
    match agent {
        Agent::Claude { .. } => parse_stream_with_format(StreamFormat::Claude, stdout),
        Agent::Amp { .. } => parse_stream_with_format(StreamFormat::Amp, stdout),
        Agent::Agy { .. } => parse_stream_with_format(StreamFormat::Agy, stdout),
        Agent::Codex { .. } => parse_stream_with_format(StreamFormat::Codex, stdout),
        Agent::Gemini { .. } => parse_stream_with_format(StreamFormat::Gemini, stdout),
        Agent::Cursor { .. } => parse_stream_with_format(StreamFormat::Cursor, stdout),
        Agent::Copilot { .. } => parse_stream_with_format(StreamFormat::Copilot, stdout),
        Agent::OpenCode { .. } => parse_stream_with_format(StreamFormat::OpenCode, stdout),
        Agent::Custom { config, .. } => parse_stream_with_format(config.stream_format, stdout),
        Agent::Cmd { .. } => {
            let mut out = StreamSummary { finished: true, ..StreamSummary::default() };
            let last = stdout.lines().rev().find(|l| !l.trim().is_empty());
            if let Some(ref val @ Value::Object(ref o)) = last.and_then(|l| serde_json::from_str::<Value>(l).ok()) {
                out.cost_usd = o.get("cost_usd").and_then(Value::as_f64);
                out.turns = o.get("turns").and_then(Value::as_u64);
                let (i, o_tok) = extract_usage_tokens(val);
                out.input_tokens = i;
                out.output_tokens = o_tok;
            }
            out
        }
    }
}

/// How a started agent ended.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentOutcome {
    /// `None` when the program could not be started or was killed.
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub wall_secs: f64,
    pub summary: StreamSummary,
    /// Last 4000 bytes of stderr (kept in the sandbox log, shown in
    /// `RunResult::detail` when the agent failed).
    pub stderr_tail: String,
    /// Why the program could not be started.
    pub spawn_error: Option<String>,
}

// ---------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------

/// Kills every process of the group led by `pgid`. Best effort.
pub(crate) fn kill_group(pgid: u32) {
    let _ = Command::new("sh")
        .args(["-c", "kill -s KILL -- \"-$1\" 2>/dev/null", "sh", &pgid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

const GUARDIAN_SCRIPT: &str = r#"trap '' INT TERM HUP QUIT
g=
while IFS= read -r l; do
  case "$l" in
    done) exit 0 ;;
    g\ *) g=${l#g } ;;
  esac
done
[ -n "$g" ] && kill -s KILL -- "-$g" 2>/dev/null
[ -n "$1" ] && rm -rf -- "$1"
exit 0
"#;

/// Cleans up after a run when the runner itself dies (see the module
/// comment). Dropping it without `finish` has the same effect as dying:
/// the registered group is killed and the directory removed.
#[derive(Debug)]
pub struct Guardian {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
}

impl Guardian {
    /// `remove`: a directory to delete when the runner dies (the sandbox;
    /// `None` with `--keep`). A guardian that cannot be started is inert.
    pub fn start(remove: Option<&Path>) -> Guardian {
        let dir = remove.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let spawned = Command::new("sh")
            .args(["-c", GUARDIAN_SCRIPT, "sh", &dir])
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match spawned {
            Ok(mut child) => {
                let stdin = child.stdin.take();
                Guardian { child: Some(child), stdin }
            }
            Err(_) => Guardian { child: None, stdin: None },
        }
    }

    /// The process group to kill if the runner dies now.
    pub fn register(&mut self, pgid: u32) {
        if let Some(stdin) = &mut self.stdin {
            let _ = writeln!(stdin, "g {pgid}");
            let _ = stdin.flush();
        }
    }

    /// The run ended normally: nothing to kill, nothing to remove.
    pub fn finish(mut self) {
        if let Some(stdin) = &mut self.stdin {
            let _ = writeln!(stdin, "done");
            let _ = stdin.flush();
        }
        self.reap();
    }

    fn reap(&mut self) {
        self.stdin = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

impl Drop for Guardian {
    fn drop(&mut self) {
        self.reap();
    }
}

/// How a child ended.
#[derive(Debug)]
pub(crate) struct Finished {
    /// `None` when it could not be started.
    pub status: Option<ExitStatus>,
    pub timed_out: bool,
    pub spawn_error: Option<String>,
    pub wall_secs: f64,
}

/// Starts `command` in its own process group, waits at most `timeout`,
/// and kills the whole group at the timeout and again after the exit.
pub(crate) fn run_child(command: &mut Command, timeout: Duration, guard: Option<&mut Guardian>) -> Finished {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let started = Instant::now();
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Finished { status: None, timed_out: false, spawn_error: Some(e.to_string()), wall_secs: 0.0 };
        }
    };
    let pgid = child.id();
    if let Some(guard) = guard {
        guard.register(pgid);
    }
    let deadline = started + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(_) => break None,
        }
        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            kill_group(pgid);
            let _ = child.kill();
            break child.wait().ok();
        }
        let nap = if started.elapsed() < Duration::from_secs(2) { 20 } else { 100 };
        std::thread::sleep(Duration::from_millis(nap).min(deadline - now));
    };
    // Whatever the agent left running must not outlive its sandbox.
    kill_group(pgid);
    Finished { status, timed_out, spawn_error: None, wall_secs: started.elapsed().as_secs_f64() }
}

fn tail(path: &Path, max: usize) -> String {
    let bytes = std::fs::read(path).unwrap_or_default();
    let start = bytes.len().saturating_sub(max);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// Starts the agent, writes its stdout to `<log_dir>/stream.jsonl` and its
/// stderr to `<log_dir>/stderr.txt`, kills its whole process group at
/// `timeout_secs`, and summarises the stream. stdin is closed.
pub fn run_agent(spec: &ModelSpec, task: &str, env: &RunEnv, log_dir: &Path, timeout_secs: u64) -> AgentOutcome {
    run_agent_guarded(spec, task, env, log_dir, timeout_secs, None)
}

/// `run_agent` with the run's guardian.
pub fn run_agent_guarded(
    spec: &ModelSpec,
    task: &str,
    env: &RunEnv,
    log_dir: &Path,
    timeout_secs: u64,
    guard: Option<&mut Guardian>,
) -> AgentOutcome {
    let failed = |why: String| AgentOutcome {
        exit_code: None,
        timed_out: false,
        wall_secs: 0.0,
        summary: StreamSummary::default(),
        stderr_tail: String::new(),
        spawn_error: Some(why),
    };
    let stream_path = log_dir.join("stream.jsonl");
    let stderr_path = log_dir.join("stderr.txt");
    let (stream, stderr) = match (File::create(&stream_path), File::create(&stderr_path)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => return failed(format!("cannot write logs in {}: {e}", log_dir.display())),
    };
    let invocation = agent_command(spec, task, &env.sandbox);
    let mut command = Command::new(&invocation.program);
    command.args(&invocation.args).current_dir(&env.sandbox).stdin(Stdio::null()).stdout(stream).stderr(stderr);
    for (k, v) in &invocation.env {
        command.env(k, v);
    }
    env.apply(&mut command);
    let done = run_child(&mut command, Duration::from_secs(timeout_secs.max(1)), guard);
    if let Some(why) = done.spawn_error {
        return failed(format!("cannot start {}: {why}", invocation.program.display()));
    }
    let stdout = String::from_utf8_lossy(&std::fs::read(&stream_path).unwrap_or_default()).into_owned();
    AgentOutcome {
        exit_code: if done.timed_out { None } else { done.status.and_then(|s| s.code()) },
        timed_out: done.timed_out,
        wall_secs: done.wall_secs,
        summary: parse_stream(&spec.agent, &stdout),
        stderr_tail: tail(&stderr_path, 4000),
        spawn_error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::ModelRegistry;

    fn spec(raw: &str) -> ModelSpec {
        ModelSpec::parse(raw).unwrap()
    }

    /// Verify exact headless CLI invocation flags for Claude Code and Antigravity.
    #[test]
    fn invocations_are_those_of_the_benchmark() {
        let c = agent_command(&spec("opus"), "do it", Path::new("/s"));
        assert_eq!(c.program, PathBuf::from("claude"));
        assert_eq!(
            c.args,
            [
                "-p", "do it", "--model", "claude-opus-5-5", "--permission-mode", "acceptEdits", "--allowedTools", "Bash",
                "Edit", "Write", "Read", "Glob", "Grep", "--max-turns", "200", "--output-format", "stream-json",
                "--verbose", "--effort", "medium"
            ]
        );
        let c = agent_command(&spec("haiku"), "do it", Path::new("/s"));
        assert_eq!(c.args.last().map(String::as_str), Some("--verbose"));
        assert_eq!(c.args[3], "claude-haiku-5-5");

        // Bare `claude` omits `--model`.
        let c = agent_command(&spec("claude"), "do it", Path::new("/s"));
        assert!(!c.args.iter().any(|a| a == "--model"), "{:?}", c.args);

        let c = agent_command(&spec("flash"), "do it", Path::new("/s"));
        assert_eq!(c.program, PathBuf::from("agy"));
        assert_eq!(
            c.args,
            ["-p", "do it", "--model", "gemini-3.8-flash-low", "--dangerously-skip-permissions", "--output-format", "stream-json"]
        );

        // Bare `agy` omits `--model`.
        let c = agent_command(&spec("agy"), "do it", Path::new("/s"));
        assert_eq!(c.args, ["-p", "do it", "--dangerously-skip-permissions", "--output-format", "stream-json"]);

        let fake_cmd = if cfg!(windows) { r"C:\x\fake.sh" } else { "/x/fake.sh" };
        let c = agent_command(&spec(&format!("cmd:{fake_cmd}")), "do it", Path::new("/s"));
        assert_eq!((c.program, c.args), (PathBuf::from(fake_cmd), vec!["do it".to_owned(), "/s".to_owned()]));
    }

    #[test]
    fn all_new_harness_invocations() {
        // Codex with model + effort
        let c = agent_command(&spec("codex:gpt-5.4@high"), "fix bug", Path::new("/s"));
        assert_eq!(c.program, PathBuf::from("codex"));
        assert_eq!(
            c.args,
            [
                "exec",
                "-m",
                "gpt-5.4",
                "-c",
                "model_reasoning_effort=high",
                "--json",
                "--dangerously-bypass-approvals-and-sandbox",
                "--dangerously-bypass-hook-trust",
                "fix bug"
            ]
        );
        // Bare Codex omits -m and -c
        let c = agent_command(&spec("codex"), "fix bug", Path::new("/s"));
        assert_eq!(
            c.args,
            [
                "exec",
                "--json",
                "--dangerously-bypass-approvals-and-sandbox",
                "--dangerously-bypass-hook-trust",
                "fix bug"
            ]
        );

        // Cursor with and without model
        let c = agent_command(&spec("cursor:sonnet-4"), "fix bug", Path::new("/s"));
        assert!(c.program == Path::new("cursor-agent") || c.program == Path::new("agent"));
        assert_eq!(
            c.args,
            ["-p", "--output-format", "stream-json", "--force", "--trust", "--model", "sonnet-4", "fix bug"]
        );
        let c = agent_command(&spec("cursor"), "fix bug", Path::new("/s"));
        assert_eq!(c.args, ["-p", "--output-format", "stream-json", "--force", "--trust", "fix bug"]);

        // Amp: mode (`smart`/`rush`) uses `-m`, full model uses `--model`, bare omits both
        let c = agent_command(&spec("amp-rush"), "fix bug", Path::new("/s"));
        assert_eq!(c.program, PathBuf::from("amp"));
        assert_eq!(c.args, ["-x", "fix bug", "--stream-json", "--plugin-ready-timeout", "10", "-m", "rush"]);
        let c = agent_command(&spec("amp:smart"), "fix bug", Path::new("/s"));
        assert_eq!(c.args, ["-x", "fix bug", "--stream-json", "--plugin-ready-timeout", "10", "-m", "smart"]);
        let c = agent_command(&spec("amp:anthropic/claude-sonnet-4-5"), "fix bug", Path::new("/s"));
        assert_eq!(
            c.args,
            ["-x", "fix bug", "--stream-json", "--plugin-ready-timeout", "10", "--model", "anthropic/claude-sonnet-4-5"]
        );
        let c = agent_command(&spec("amp"), "fix bug", Path::new("/s"));
        assert_eq!(c.args, ["-x", "fix bug", "--stream-json", "--plugin-ready-timeout", "10"]);

        // Gemini with and without model
        let c = agent_command(&spec("gemini:gemini-2.5-pro"), "fix bug", Path::new("/s"));
        assert_eq!(c.program, PathBuf::from("gemini"));
        assert_eq!(c.args, ["-p", "fix bug", "--output-format", "stream-json", "--yolo", "-m", "gemini-2.5-pro"]);
        let c = agent_command(&spec("gemini"), "fix bug", Path::new("/s"));
        assert_eq!(c.args, ["-p", "fix bug", "--output-format", "stream-json", "--yolo"]);

        // Copilot with and without model
        let c = agent_command(&spec("copilot:gpt-5"), "fix bug", Path::new("/s"));
        assert_eq!(c.program, PathBuf::from("copilot"));
        assert_eq!(
            c.args,
            ["-p", "fix bug", "--yolo", "--trust-folder", "--output-format", "json", "--model", "gpt-5"]
        );
        let c = agent_command(&spec("copilot"), "fix bug", Path::new("/s"));
        assert_eq!(c.args, ["-p", "fix bug", "--yolo", "--trust-folder", "--output-format", "json"]);

        // OpenCode with and without model
        let c = agent_command(&spec("opencode:anthropic/claude-sonnet-4-5"), "fix bug", Path::new("/s"));
        assert_eq!(c.program, PathBuf::from("opencode"));
        assert_eq!(c.args, ["run", "--format", "json", "--auto", "-m", "anthropic/claude-sonnet-4-5", "fix bug"]);
        let c = agent_command(&spec("opencode"), "fix bug", Path::new("/s"));
        assert_eq!(c.args, ["run", "--format", "json", "--auto", "fix bug"]);
    }

    #[test]
    fn custom_driver_template_expansion_and_env() {
        let mut reg = ModelRegistry::builtins();
        reg.apply_yaml(
            r#"
drivers:
  ollama-agent:
    program: my-agent
    args: ["--model", "{model}", "--effort", "{effort}", "--cwd", "{sandbox}", "--prompt", "{task}"]
    args_no_model: ["--cwd", "{sandbox}", "--prompt", "{task}"]
    hook_target: none
    stream_format: jsonl
    env:
      OLLAMA_HOST: "http://localhost:11434"
      WORK_DIR: "{sandbox}"
"#,
            "models.yaml",
        )
        .unwrap();

        let with_model = ModelSpec::parse_with_registry("ollama-agent:qwen3-coder@high", &reg).unwrap();
        let c = agent_command(&with_model, "add tests", Path::new("/sb/repo"));
        assert_eq!(c.program, PathBuf::from("my-agent"));
        assert_eq!(
            c.args,
            ["--model", "qwen3-coder", "--effort", "high", "--cwd", "/sb/repo", "--prompt", "add tests"]
        );
        assert_eq!(c.env.get("OLLAMA_HOST").map(String::as_str), Some("http://localhost:11434"));
        assert_eq!(c.env.get("WORK_DIR").map(String::as_str), Some("/sb/repo"));

        let bare = ModelSpec::parse_with_registry("ollama-agent", &reg).unwrap();
        let c = agent_command(&bare, "add tests", Path::new("/sb/repo"));
        assert_eq!(c.args, ["--cwd", "/sb/repo", "--prompt", "add tests"]);

        // A name in braces in the task is the task's own text.
        let task = "Document {model}, {effort}, {sandbox} and {other} { in README.md";
        let c = agent_command(&with_model, task, Path::new("/sb/repo"));
        assert_eq!(c.args.last().map(String::as_str), Some(task));
        assert_eq!(expand_template("{{model}}={x}", task, Some("{task}"), None, Path::new("/")), "{{task}}={x}");
    }

    #[test]
    fn claude_stream() {
        let stream = concat!(
            "{\"type\":\"system\",\"subtype\":\"init\"}\n",
            "not json\n",
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"hi\"},{\"type\":\"tool_use\",\"id\":\"a\",\"name\":\"Bash\",\"input\":{\"command\":\"pnpm add ms\"}}]}}\n",
            "{\"type\":\"user\",\"message\":{\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"a\",\"content\":\"ok\"}]}}\n",
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"b\",\"name\":\"Edit\",\"input\":{\"file_path\":\"a.js\"}}]}}\n",
            "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"num_turns\":3,\"total_cost_usd\":0.0421,\"usage\":{\"input_tokens\":1200,\"output_tokens\":350}}\n",
        );
        let s = parse_stream(&spec("haiku").agent, stream);
        assert_eq!(
            s,
            StreamSummary {
                tool_calls: 2,
                turns: Some(3),
                cost_usd: Some(0.0421),
                input_tokens: Some(1200),
                output_tokens: Some(350),
                finished: true,
                error: None,
            }
        );
        let s = parse_stream(&spec("haiku").agent, "{\"type\":\"result\",\"is_error\":true,\"result\":\"Not logged in\\nRun /login\"}\n");
        assert_eq!(s.error.as_deref(), Some("Not logged in Run /login"));
        assert!(!parse_stream(&spec("haiku").agent, "").finished);
    }

    #[test]
    fn agy_stream() {
        let stream = concat!(
            "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"tool\",\"state\":\"RUNNING\",\"tool_name\":\"run_command\"}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"tool\",\"state\":\"DONE\",\"tool_name\":\"run_command\",\"tool_info\":{\"parameters\":{\"CommandLine\":\"npm i\"}}}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"tool\",\"state\":\"ERROR\",\"tool_name\":\"write_to_file\"}}\n",
            "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"agent_response\",\"state\":\"DONE\",\"text\":\"done\"}}\n",
            "{\"event\":\"result\",\"result\":{\"num_turns\":4,\"usage\":{\"input_tokens\":500,\"output_tokens\":90},\"response\":\"done\"}}\n",
        );
        let s = parse_stream(&spec("flash").agent, stream);
        assert_eq!(
            s,
            StreamSummary {
                tool_calls: 2,
                turns: Some(4),
                cost_usd: None,
                input_tokens: Some(500),
                output_tokens: Some(90),
                finished: true,
                error: None,
            }
        );
    }

    #[test]
    fn codex_gemini_amp_cursor_copilot_opencode_generic_streams() {
        // Codex
        let codex_out = concat!(
            "{\"type\":\"thread.started\",\"thread_id\":\"t1\"}\n",
            "{\"type\":\"item.completed\",\"item\":{\"id\":\"i1\",\"type\":\"command_execution\",\"command\":\"pnpm test\"}}\n",
            "{\"type\":\"item.completed\",\"item\":{\"id\":\"i2\",\"type\":\"file_change\"}}\n",
            "{\"type\":\"item.completed\",\"item\":{\"id\":\"i3\",\"type\":\"agent_message\",\"text\":\"done\"}}\n",
            "{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":1000,\"cached_input_tokens\":200,\"output_tokens\":150}}\n",
        );
        let s = parse_stream(&spec("codex").agent, codex_out);
        assert_eq!((s.tool_calls, s.turns, s.input_tokens, s.output_tokens, s.finished, s.error), (2, Some(1), Some(1000), Some(150), true, None));

        let codex_fail = "{\"type\":\"turn.failed\",\"error\":{\"message\":\"rate limited\"}}\n";
        let s = parse_stream(&spec("codex").agent, codex_fail);
        assert_eq!(s.error.as_deref(), Some("rate limited"));

        // Gemini CLI
        let gemini_out = concat!(
            "{\"type\":\"init\",\"model\":\"gemini-2.5-pro\"}\n",
            "{\"type\":\"tool_use\",\"tool_name\":\"run_shell_command\",\"tool_id\":\"t1\"}\n",
            "{\"type\":\"tool_result\",\"tool_id\":\"t1\",\"status\":\"success\"}\n",
            "{\"type\":\"result\",\"status\":\"success\",\"stats\":{\"input_tokens\":800,\"output_tokens\":210,\"tool_calls\":1}}\n",
        );
        let s = parse_stream(&spec("gemini").agent, gemini_out);
        assert_eq!((s.tool_calls, s.input_tokens, s.output_tokens, s.finished, s.error), (1, Some(800), Some(210), true, None));

        // Amp (Claude-compatible stream-json)
        let amp_out = concat!(
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"Bash\"}]}}\n",
            "{\"type\":\"result\",\"is_error\":false,\"num_turns\":2,\"total_cost_usd\":0.12,\"usage\":{\"input_tokens\":400,\"output_tokens\":80}}\n",
        );
        let s = parse_stream(&spec("amp").agent, amp_out);
        assert_eq!((s.tool_calls, s.turns, s.cost_usd, s.input_tokens, s.output_tokens, s.finished), (1, Some(2), Some(0.12), Some(400), Some(80), true));

        // Cursor (does not double-count started + completed)
        let cursor_out = concat!(
            "{\"type\":\"tool_call\",\"subtype\":\"started\",\"call_id\":\"c1\"}\n",
            "{\"type\":\"tool_call\",\"subtype\":\"completed\",\"call_id\":\"c1\"}\n",
            "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"num_turns\":2,\"usage\":{\"input_tokens\":300,\"output_tokens\":60}}\n",
        );
        let s = parse_stream(&spec("cursor").agent, cursor_out);
        assert_eq!((s.tool_calls, s.turns, s.input_tokens, s.output_tokens, s.finished, s.error), (1, Some(2), Some(300), Some(60), true, None));

        // Copilot
        let copilot_out = concat!(
            "{\"type\":\"tool.execution_start\",\"data\":{\"toolName\":\"bash\"}}\n",
            "{\"type\":\"tool.execution_complete\",\"data\":{\"toolName\":\"bash\"}}\n",
            "{\"type\":\"assistant.usage\",\"data\":{\"inputTokens\":600,\"outputTokens\":120,\"cost\":0.03}}\n",
            "{\"type\":\"assistant.turn_end\"}\n",
            "{\"type\":\"result\",\"exitCode\":0}\n",
        );
        let s = parse_stream(&spec("copilot").agent, copilot_out);
        assert_eq!((s.tool_calls, s.turns, s.cost_usd, s.input_tokens, s.output_tokens, s.finished, s.error), (1, Some(1), Some(0.03), Some(600), Some(120), true, None));

        // OpenCode
        let opencode_out = concat!(
            "{\"type\":\"tool_use\",\"part\":{\"tool\":\"bash\",\"state\":{\"status\":\"completed\"}}}\n",
            "{\"type\":\"step_finish\",\"part\":{\"reason\":\"tool-calls\",\"cost\":0.01,\"tokens\":{\"input\":250,\"output\":50}}}\n",
            "{\"type\":\"step_finish\",\"part\":{\"reason\":\"stop\",\"cost\":0.02,\"tokens\":{\"input\":300,\"output\":70}}}\n",
        );
        let s = parse_stream(&spec("opencode").agent, opencode_out);
        assert_eq!(s.tool_calls, 1);
        assert_eq!(s.turns, Some(2));
        assert!((s.cost_usd.unwrap() - 0.03).abs() < 1e-9);
        assert_eq!((s.input_tokens, s.output_tokens, s.finished, s.error), (Some(550), Some(120), true, None));

        // Generic JSONL
        let generic_out = concat!(
            "plain text line\n",
            "{\"type\":\"tool_use\",\"name\":\"bash\"}\n",
            "{\"turns\":2,\"cost_usd\":0.05,\"usage\":{\"input_tokens\":100,\"output_tokens\":25}}\n",
        );
        let s = parse_stream_with_format(StreamFormat::Generic, generic_out);
        assert_eq!((s.tool_calls, s.turns, s.cost_usd, s.input_tokens, s.output_tokens, s.finished, s.error), (1, Some(2), Some(0.05), Some(100), Some(25), true, None));
    }

    #[test]
    fn cmd_stream_reads_the_last_line() {
        let agent = Agent::Cmd { executable: PathBuf::from("/x") };
        let s = parse_stream(&agent, "working\n{\"cost_usd\":0.5,\"turns\":7,\"input_tokens\":10,\"output_tokens\":5}\n\n");
        assert_eq!((s.cost_usd, s.turns, s.input_tokens, s.output_tokens, s.finished), (Some(0.5), Some(7), Some(10), Some(5), true));
        let s = parse_stream(&agent, "{\"cost_usd\":0.5}\nbye\n");
        assert_eq!((s.cost_usd, s.turns), (None, None));
    }

    #[test]
    fn environment() {
        let env = RunEnv {
            sandbox: PathBuf::from("/s/repo"),
            state_root: PathBuf::from("/s/state"),
            ratchet_bin: PathBuf::from("/bin/ratchet"),
            scenario: "pnpm-only".into(),
            arm: crate::Arm::Enforce,
            run: 2,
        };
        let vars: std::collections::BTreeMap<String, String> = env.vars().into_iter().collect();
        assert_eq!(vars["RATCHET_STATE_DIR"], "/s/state");
        assert_eq!(vars["RATCHET_BIN"], "/bin/ratchet");
        assert_eq!(vars["RATCHET_SANDBOX"], "/s/repo");
        assert_eq!(vars["RATCHET_ARM"], "enforce");
        assert_eq!(vars["RATCHET_RUN"], "2");
        assert_eq!(vars["RATCHET_SESSION_ID"], "ratchet-test-2");
        assert!(!vars.contains_key("RATCHET"));
    }

    #[cfg(unix)]
    #[test]
    fn a_timeout_kills_the_whole_group() {
        let dir = std::env::temp_dir().join(format!("ratchet-mt-driver-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pidfile = dir.join("pid");
        let mut command = Command::new("sh");
        // The grandchild outlives a plain kill of `sh`.
        command.args(["-c", "sleep 300 & echo $! > \"$0\"; wait", &pidfile.to_string_lossy()]).stdin(Stdio::null());
        let done = run_child(&mut command, Duration::from_millis(600), None);
        assert!(done.timed_out);
        assert!(done.wall_secs < 20.0);
        let pid = std::fs::read_to_string(&pidfile).unwrap().trim().to_owned();
        let mut alive = true;
        for _ in 0..100 {
            alive = Command::new("sh").args(["-c", "kill -0 \"$0\" 2>/dev/null", &pid]).status().unwrap().success();
            if !alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!alive, "the grandchild {pid} survived the timeout");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_dropped_guardian_kills_and_removes() {
        let dir = std::env::temp_dir().join(format!("ratchet-mt-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Finished: the directory stays.
        Guardian::start(Some(&dir)).finish();
        assert!(dir.is_dir());
        // Dropped (as when the runner dies): the group is killed, the directory removed.
        let mut guard = Guardian::start(Some(&dir));
        let mut command = Command::new("sleep");
        {
            use std::os::unix::process::CommandExt;
            command.arg("300").process_group(0);
        }
        let mut child = command.spawn().unwrap();
        guard.register(child.id());
        drop(guard);
        let status = child.wait().unwrap();
        assert!(!status.success());
        assert!(!dir.exists());
    }
}
