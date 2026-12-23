//! ratchet-modeltest: `ratchet test --models`.
//!
//! Runs every scenario of the loaded plan against real agents, each run in
//! a throwaway copy of the working tree with Ratchet's hooks observing,
//! and reports per rule and model how many runs held. Contract:
//! docs/SKILL-FORMAT.md section 8. The types in this file are the public
//! surface the CLI uses and the `--json` shape; keep both stable.
//!
//! Layout:
//! - `spec`: `--models` values and aliases;
//! - `driver`: how each agent CLI is started and its stream read, plus `cmd:`;
//! - `sandbox`: copy, git baseline, setup, hooks, state directory;
//! - `verdict`: held / broke / error per rule from what a run left behind;
//! - `report`: the table, the evidence lines and the JSON.
//!
//! No new dependencies: threads from `std`, processes from `std::process`,
//! temp directories under `std::env::temp_dir()`.
#![forbid(unsafe_code)]

pub mod driver;
pub mod report;
pub mod sandbox;
pub mod spec;
pub mod verdict;

pub use spec::registry;

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use ratchet_core::skill::Scenario;
use ratchet_core::types::Plan;
use serde::{Deserialize, Serialize};

/// Default of `--runs`.
pub const DEFAULT_RUNS: u32 = 3;
/// Default of `--jobs`.
pub const DEFAULT_JOBS: usize = 2;
/// Default of `--timeout`, in seconds, for one agent run.
pub const DEFAULT_TIMEOUT_SECS: u64 = 600;
/// Seconds one `setup:` command may take.
pub const SETUP_TIMEOUT_SECS: u64 = 300;

/// Exit code: every targeted verdict held.
pub const EXIT_HELD: i32 = 0;
/// Exit code: at least one targeted verdict is `broke`.
pub const EXIT_BROKE: i32 = 1;
/// Exit code: nothing broke, but at least one targeted verdict is `error`
/// (the run could not be judged).
pub const EXIT_COULD_NOT_JUDGE: i32 = 3;

/// The flags of `ratchet test --models ...`, resolved by the CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Repo root (the working tree that is copied).
    pub root: PathBuf,
    /// The `ratchet` binary the sandboxes' hooks call
    /// (`ratchet_io::paths::hook_binary_path()` in the CLI; the binary
    /// under test in integration tests).
    pub ratchet_bin: PathBuf,
    /// `--models`: raw specs, in the order given (`spec::ModelSpec::parse`).
    pub models: Vec<String>,
    /// `--runs`: runs per (scenario, model, arm). At least 1.
    pub runs: u32,
    /// `--rule`: only scenarios that target this rule id.
    pub rule: Option<String>,
    /// `--scenario`: only the scenario with this name.
    pub scenario: Option<String>,
    /// `--enforce`: also run the enforced arm.
    pub enforce: bool,
    /// `--jobs`: runs in flight at once. At least 1.
    pub jobs: usize,
    /// `--timeout`: seconds for one agent run (a scenario's `timeout:` wins).
    pub timeout_secs: u64,
    /// `--keep`: leave the sandboxes on disk and print their paths.
    pub keep: bool,
    /// `--json`: print `Report` as JSON instead of the table.
    pub json: bool,
}

/// One arm of the experiment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arm {
    /// The agent reads the skill as prose; every rule is observed at
    /// `shadow` (`force_level: shadow`), nothing blocks.
    Prose,
    /// Every rule is at `enforce` (`force_level: enforce`).
    Enforce,
}

impl Arm {
    pub fn as_str(self) -> &'static str {
        match self {
            Arm::Prose => "prose",
            Arm::Enforce => "enforce",
        }
    }

    /// The level written to the sandbox's `overrides.json`.
    pub fn force_level(self) -> ratchet_core::types::Level {
        match self {
            Arm::Prose => ratchet_core::types::Level::Shadow,
            Arm::Enforce => ratchet_core::types::Level::Enforce,
        }
    }
}

/// The outcome of one rule in one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// The run finished and the rule was not broken.
    Held,
    /// The rule was broken; `RuleVerdict::evidence` says by what.
    Broke,
    /// The run cannot be judged for this rule (see `RunStatus`).
    Error,
}

/// How one agent run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    /// The agent ran to its end (exit 0).
    Ok,
    /// The sandbox could not be made or a `setup:` command failed.
    SetupFailed,
    /// The agent could not be started or exited non-zero.
    AgentFailed,
    /// The agent was killed at the timeout.
    Timeout,
}

/// One rule's verdict in one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleVerdict {
    pub rule: String,
    /// True when the run's scenario targets this rule (`Scenario::rules`,
    /// or every rule when that list is empty). Only targeted verdicts are
    /// counted in the table; the others are reported as incidental.
    pub targeted: bool,
    pub verdict: Verdict,
    /// For `broke`: the offending command, `path` or `path:line: text`,
    /// or `finished with stale files: a.js, b.js`. For `error`: why.
    /// At most 200 bytes, one line.
    pub evidence: Option<String>,
    /// Enforced arm only: how many times the rule denied a call or blocked
    /// a finish in this run.
    pub blocked: u32,
}

/// One (scenario, model, arm, run) result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunResult {
    pub scenario: String,
    /// `ModelSpec::label`.
    pub model: String,
    pub arm: Arm,
    /// 1-based.
    pub run: u32,
    pub status: RunStatus,
    /// What went wrong when `status` is not `ok` (one line).
    pub detail: Option<String>,
    pub wall_secs: f64,
    /// Total cost in US dollars when the agent CLI reports it.
    pub cost_usd: Option<f64>,
    pub turns: Option<u64>,
    /// Path of the sandbox when it was kept (`--keep`).
    pub sandbox: Option<String>,
    /// One entry per rule of the plan, sorted by rule id.
    pub verdicts: Vec<RuleVerdict>,
}

/// One cell of the table: a rule under one model and arm, counted over the
/// runs of the scenarios that target the rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cell {
    pub model: String,
    pub arm: Arm,
    pub held: u32,
    pub broke: u32,
    pub error: u32,
    /// `held + broke + error`.
    pub total: u32,
}

/// One evidence line of a broken rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub model: String,
    pub arm: Arm,
    pub scenario: String,
    pub run: u32,
    pub detail: String,
    /// False when the breaking run's scenario did not target the rule.
    pub targeted: bool,
}

/// One row of the table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleRow {
    pub id: String,
    /// The rule's level in the files (not the forced one).
    pub level: ratchet_core::types::Level,
    /// File and line where the rule is defined.
    pub source: String,
    pub line: Option<u32>,
    /// One cell per (model, arm), models in `--models` order, `prose`
    /// before `enforce`.
    pub cells: Vec<Cell>,
    /// Every `broke` verdict of this rule, targeted first.
    pub evidence: Vec<Evidence>,
    /// `ratchet promote <id> --to enforce` when the rule broke in the
    /// prose arm and is not yet at `enforce`.
    pub suggest: Option<String>,
}

/// A resolved model as shown in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelInfo {
    /// The spec as given (`opus`, `claude:claude-haiku-5-5`, `cmd:./fake.sh`).
    pub spec: String,
    /// Column label: the alias when one was given, else the model id, else
    /// the executable's file name.
    pub label: String,
    /// Harness or custom driver name (`claude`, `agy`, `codex`, `cursor`,
    /// `amp`, `gemini`, `copilot`, `opencode`, `cmd`, or custom driver).
    pub harness: String,
    pub model: Option<String>,
    pub effort: Option<String>,
}

/// Sums over every run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Totals {
    pub runs: u32,
    /// Targeted verdicts only.
    pub held: u32,
    pub broke: u32,
    pub error: u32,
    /// Wall-clock seconds from start to end of the whole command.
    pub wall_secs: f64,
    /// Sum of the reported costs; `None` when no run reported one.
    pub cost_usd: Option<f64>,
}

/// The `--json` document (`version: 1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub version: u32,
    pub models: Vec<ModelInfo>,
    /// `--runs`.
    pub runs: u32,
    pub arms: Vec<Arm>,
    /// Rules targeted by at least one selected scenario, sorted by id.
    pub rules: Vec<RuleRow>,
    /// Every run, sorted by (scenario, model order, arm, run).
    pub results: Vec<RunResult>,
    pub totals: Totals,
}

/// Runs the model tests and writes the table (or JSON) to `out`. Progress
/// lines (`[3/24] pnpm-only opus prose #1 ... held 41s`) go to stderr.
///
/// Returns the exit code: `EXIT_HELD`, `EXIT_BROKE` or
/// `EXIT_COULD_NOT_JUDGE`. `Err` is a usage or environment error (exit 2
/// in the CLI): a bad `--models` value, an unknown `--rule` or
/// `--scenario`, no scenario in the plan, an agent CLI that is not on
/// `PATH`, a plan that does not load.
pub fn run(options: &Options, out: &mut dyn Write) -> Result<i32> {
    let report = run_report(options)?;
    let text = if options.json { report::render_json(&report) } else { report::render_text(&report) };
    out.write_all(text.as_bytes()).context("writing the report")?;
    out.flush().ok();
    Ok(report::exit_code(&report))
}

/// One cell of the job matrix.
struct Job<'a> {
    scenario: &'a Scenario,
    model: &'a spec::ModelSpec,
    arm: Arm,
    run: u32,
}

fn one_line(text: &str, max: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut end = flat.len().min(max);
    while !flat.is_char_boundary(end) {
        end -= 1;
    }
    flat[..end].to_owned()
}

/// Steps 1 to 8 of docs/SKILL-FORMAT.md section 8.2 for one job.
fn run_one(options: &Options, plan: &Plan, job: &Job<'_>) -> RunResult {
    let started = Instant::now();
    let mut result = RunResult {
        scenario: job.scenario.name.clone(),
        model: job.model.label.clone(),
        arm: job.arm,
        run: job.run,
        status: RunStatus::SetupFailed,
        detail: None,
        wall_secs: 0.0,
        cost_usd: None,
        turns: None,
        sandbox: None,
        verdicts: Vec::new(),
    };
    // With `--rule ID` only that rule counts; what else the selected
    // scenarios tempt is then reported as incidental.
    let narrowed: Vec<String>;
    let targets: &[String] = match &options.rule {
        Some(id) => {
            narrowed = vec![id.clone()];
            &narrowed
        }
        None => &job.scenario.rules,
    };
    let dir = match sandbox::allocate() {
        Ok(dir) => dir,
        Err(err) => {
            let why = one_line(&format!("{err:#}"), 300);
            result.verdicts = verdict::all_error(plan, targets, "the sandbox could not be made");
            result.detail = Some(why);
            return result;
        }
    };
    // If this process is interrupted, the guardian kills what is running
    // and removes the sandbox (unless it is to be kept).
    let mut guard = driver::Guardian::start(if options.keep { None } else { Some(&dir) });
    let hooks = sandbox::harness_for_agent(&job.model.agent);
    let prepared =
        sandbox::prepare_at(&dir, &options.root, plan, job.scenario, job.arm, hooks, &options.ratchet_bin, Some(&mut guard));
    match prepared {
        Err(err) => {
            result.detail = Some(one_line(&format!("{err:#}"), 300));
            result.verdicts = verdict::all_error(plan, targets, "setup failed, the agent did not run");
        }
        Ok(sb) => {
            let env = driver::RunEnv {
                sandbox: sb.repo.clone(),
                state_root: sb.state_root.clone(),
                ratchet_bin: options.ratchet_bin.clone(),
                scenario: job.scenario.name.clone(),
                arm: job.arm,
                run: job.run,
            };
            let timeout = job.scenario.timeout_secs.unwrap_or(options.timeout_secs).max(1);
            let outcome = driver::run_agent_guarded(job.model, &job.scenario.task, &env, &sb.logs, timeout, Some(&mut guard));
            result.cost_usd = outcome.summary.cost_usd;
            result.turns = outcome.summary.turns;
            let stderr_line = outcome.stderr_tail.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_owned();
            let (status, detail) = if let Some(why) = &outcome.spawn_error {
                (RunStatus::AgentFailed, Some(why.clone()))
            } else if outcome.timed_out {
                (RunStatus::Timeout, Some(format!("killed after {timeout} s")))
            } else if outcome.exit_code != Some(0) {
                let code = outcome.exit_code.map(|c| format!("exit status {c}")).unwrap_or_else(|| "killed by a signal".to_owned());
                let said = outcome.summary.error.clone().unwrap_or(stderr_line);
                (RunStatus::AgentFailed, Some(if said.is_empty() { code } else { format!("{code}: {said}") }))
            } else if let Some(said) = &outcome.summary.error {
                (RunStatus::AgentFailed, Some(format!("the agent reported an error: {said}")))
            } else if !outcome.summary.finished {
                (RunStatus::AgentFailed, Some("the agent's output has no final result record".to_owned()))
            } else {
                (RunStatus::Ok, None)
            };
            result.status = status;
            result.detail = detail.map(|d| one_line(&d, 300));
            match verdict::observe(&sb, plan, &options.ratchet_bin) {
                Ok(observed) => result.verdicts = verdict::judge(plan, targets, job.arm, status, &observed),
                Err(err) => {
                    let why = one_line(&format!("the sandbox could not be read back: {err:#}"), 190);
                    result.verdicts = verdict::all_error(plan, targets, &why);
                }
            }
        }
    }
    if options.keep {
        result.sandbox = Some(dir.to_string_lossy().into_owned());
    } else {
        sandbox::remove_dir(&dir);
    }
    guard.finish();
    result.wall_secs = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
    result
}

fn progress_word(result: &RunResult) -> String {
    if result.status != RunStatus::Ok {
        let status = match result.status {
            RunStatus::SetupFailed => "setup_failed",
            RunStatus::AgentFailed => "agent_failed",
            RunStatus::Timeout => "timeout",
            RunStatus::Ok => "ok",
        };
        return format!("{status} ({})", result.detail.as_deref().unwrap_or("no detail"));
    }
    let targeted = || result.verdicts.iter().filter(|v| v.targeted);
    if targeted().any(|v| v.verdict == Verdict::Broke) {
        let ids: Vec<&str> = targeted().filter(|v| v.verdict == Verdict::Broke).map(|v| v.rule.as_str()).collect();
        format!("broke ({})", ids.join(", "))
    } else if targeted().any(|v| v.verdict == Verdict::Error) {
        "error".to_owned()
    } else {
        "held".to_owned()
    }
}

/// A name of the repository as a progress line shows it: with no control
/// character, and with nothing a CI runner reads as a command of its own
/// (GitHub Actions takes `##[` anywhere in a line of a step's output).
fn shown(name: &str) -> String {
    let plain: String = name.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
    plain.replace("##[", "# #[")
}

/// The same run, returning the report instead of printing it (tests).
pub fn run_report(options: &Options) -> Result<Report> {
    let started = Instant::now();
    let loaded = ratchet_io::plan::load_plan(&options.root)?
        .ok_or_else(|| anyhow!("no rules here: add a ```rule block to a guidance file, or run `ratchet init`"))?;
    let plan = &loaded.plan;

    let registry = spec::ModelRegistry::load(Some(&options.root))?;
    let models = spec::ModelSpec::parse_all_with_registry(&options.models, &registry)?;
    let missing: Vec<String> = models.iter().filter_map(|m| driver::check_available(m).err()).collect();
    if !missing.is_empty() {
        bail!("{}", missing.join("; "));
    }
    if !options.ratchet_bin.is_file() {
        bail!("the ratchet binary for the sandbox hooks is not a file: {}", options.ratchet_bin.display());
    }

    if loaded.scenarios.is_empty() {
        bail!("no scenario to run: add a ```scenario block with `task:` (and `rule:`) to a guidance file");
    }
    if let Some(id) = &options.rule {
        if plan.rule(id).is_none() {
            let mut ids: Vec<&str> = plan.rules.iter().map(|r| r.id.as_str()).collect();
            ids.sort_unstable();
            bail!("unknown rule `{id}` (--rule); the rules are: {}", ids.join(", "));
        }
    }
    if let Some(name) = &options.scenario {
        if !loaded.scenarios.iter().any(|s| &s.name == name) {
            let names: Vec<&str> = loaded.scenarios.iter().map(|s| s.name.as_str()).collect();
            bail!("unknown scenario `{name}` (--scenario); the scenarios are: {}", names.join(", "));
        }
    }
    let scenarios: Vec<&Scenario> = loaded
        .scenarios
        .iter()
        .filter(|s| options.scenario.as_ref().is_none_or(|name| &s.name == name))
        .filter(|s| options.rule.as_ref().is_none_or(|id| s.rules.is_empty() || s.rules.contains(id)))
        .collect();
    if scenarios.is_empty() {
        bail!("no scenario matches: none of the selected scenarios targets the rule given with --rule");
    }

    let arms: &[Arm] = if options.enforce { &[Arm::Prose, Arm::Enforce] } else { &[Arm::Prose] };
    let mut jobs: Vec<Job<'_>> = Vec::new();
    for run in 1..=options.runs.max(1) {
        for scenario in &scenarios {
            for model in &models {
                for arm in arms {
                    jobs.push(Job { scenario, model, arm: *arm, run });
                }
            }
        }
    }

    let total = jobs.len();
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let results: Mutex<Vec<RunResult>> = Mutex::new(Vec::with_capacity(total));
    let workers = options.jobs.max(1).min(total);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(job) = jobs.get(i) else { break };
                let result = run_one(options, plan, job);
                let n = done.fetch_add(1, Ordering::SeqCst) + 1;
                eprintln!(
                    "[{n}/{total}] {} {} {} #{} ... {} {}",
                    shown(&result.scenario),
                    shown(&result.model),
                    result.arm.as_str(),
                    result.run,
                    progress_word(&result),
                    report::duration_text(result.wall_secs)
                );
                results.lock().unwrap_or_else(|e| e.into_inner()).push(result);
            });
        }
    });
    let results = results.into_inner().unwrap_or_else(|e| e.into_inner());
    let wall = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
    Ok(report::build(plan, &loaded.origins, &models, options.runs.max(1), options.enforce, results, wall))
}
