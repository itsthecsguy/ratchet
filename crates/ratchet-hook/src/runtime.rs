//! Hook runtime: watchdog, deadlines, slow-hook thresholds, `Ctx`,
//! `panic = "abort"`-ready `main_entry`, plan loading, stale-hook auto-resync,
//! and unified `dispatch` / `dispatch_parsed` / `dispatch_parsed_batch`.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ratchet_core::render;
use ratchet_core::types::{
    parse_post_tool_use_fast, ArtifactCheck, Event, EventKind, Finding, HookEvent, HookEventName,
    HookOutput, Kind, Level, Plan, DENY_MAX_BYTES, STOP_MAX_BYTES,
};
use ratchet_core::freshness;
use ratchet_io::{paths, plan, settings, state, watchdog};
use ratchet_io::state::SessionNoticeKind;
use serde_json::Value;

use crate::cmd_runner::{DEFAULT_CMD_CHECK_TIMEOUT_SECS, MAX_CMD_CHECK_TIMEOUT_SECS};
use crate::pre_tool::pre_tool_use;
use crate::stop::{post_tool_use, post_tool_use_failure, record_evidence, session_start, stop, PostResponse};
use crate::translate::{
    allow_json, empty_json, parse_claude_pre_tool_output, PreToolDecision, TranslatedEvent,
};
use crate::{
    amp, antigravity, codex, copilot, cursor, gemini, opencode, windsurf, Harness, Options,
    MAX_STDIN_BYTES,
};

/// Internal deadline per event, after which the watchdog exits 0:
/// SessionStart 200 ms, PreToolUse 100 ms, PostToolUse(Failure) 500 ms,
/// Stop 1 s.
pub fn deadline_for(event: HookEventName) -> Duration {
    match event {
        HookEventName::SessionStart => Duration::from_millis(200),
        HookEventName::PreToolUse => Duration::from_millis(100),
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => Duration::from_millis(500),
        HookEventName::Stop => Duration::from_millis(1000),
    }
}

/// Default slow-hook latency threshold per event (half of `deadline_for`):
/// hooks that finish without timing out yet exceed this threshold record an
/// `EventKind::SlowHook` event surfaced by `ratchet doctor` and `ratchet status`.
pub fn slow_threshold_for(event: HookEventName) -> Duration {
    match event {
        HookEventName::SessionStart => Duration::from_millis(100),
        HookEventName::PreToolUse => Duration::from_millis(50),
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => Duration::from_millis(250),
        HookEventName::Stop => Duration::from_millis(500),
    }
}

fn deadline_scale() -> u32 {
    std::env::var("RATCHET_DEADLINE_SCALE")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|n| (1..=100).contains(n))
        .unwrap_or(1)
}

/// `deadline_for`, stretched by `$RATCHET_DEADLINE_SCALE` (an integer from
/// 1 to 100). The published deadlines assume a release build on an idle
/// machine; the knob exists for debug builds, loaded CI runners and
/// `ratchet doctor` experiments. It can only lengthen a deadline, and the
/// harness `timeout` still bounds the process.
fn effective_deadline(event: HookEventName) -> Duration {
    deadline_for(event) * deadline_scale()
}

/// The share of the `PreToolUse` deadline that resolving a call's paths
/// through symbolic links may run into, as a fraction (numerator,
/// denominator) of `effective_deadline`.
const RESOLVE_SHARE: (u32, u32) = (2, 5);

/// When a `PreToolUse` call that started at `started` stops resolving its
/// paths through symbolic links (`paths::Resolver::until`): 40 ms into the
/// 100 ms deadline. A call that gets that far is answered as a whole at the
/// level of its strongest write or read rule, with time left to match the
/// rest of its paths as typed and write the answer, rather than reaching the
/// deadline, where it would be let through. One environment lookup.
pub(crate) fn resolve_paths_until(started: Instant) -> Instant {
    started + effective_deadline(HookEventName::PreToolUse) * RESOLVE_SHARE.0 / RESOLVE_SHARE.1
}

/// How long a `PreToolUse` call may take when it has to compare the
/// session's changes with its test runs (`before:`), and how much of that
/// the `git` children get. Under the 1 s the harness gives the hook.
const GATE_TOTAL: Duration = Duration::from_millis(750);
const GATE_GIT: Duration = Duration::from_millis(600);
/// A gate that takes this long is reported as a slow hook.
const GATE_SLOW: Duration = Duration::from_millis(350);

/// Arms the watchdog with the gate's longer deadline, and returns the
/// deadline of its `git` children.
pub(crate) fn gate_deadline(ctx: &Ctx<'_>) -> Instant {
    arm_watchdog_if_needed(ctx.arm_watchdog(), HookEventName::PreToolUse, ctx.harness, ctx.started());
    watchdog::extend_to(ctx.started() + GATE_TOTAL * deadline_scale());
    ctx.started() + GATE_GIT * deadline_scale()
}

/// Keeps an ordinary gate out of the slow-hook report, whose threshold is
/// for calls that start no `git`.
pub(crate) fn settle_gate(ctx: &Ctx<'_>, elapsed: Duration) {
    if elapsed < GATE_SLOW * deadline_scale() {
        ctx.add_cmd_elapsed(elapsed);
    }
}

/// How long a Stop may take when it needs lines of files that git may have to
/// fetch, and how much of that `git` gets. Only a sparse checkout of a clone
/// made with `--filter` has such files. Most remotes answer in this time, and
/// the harness gives the hook 10 s. A plan with command checks has 2 s more
/// than those may take, which this stays under.
const FETCH_TOTAL: Duration = Duration::from_millis(2000);
const FETCH_GIT: Duration = Duration::from_millis(1800);

/// Extends the watchdog to `FETCH_TOTAL`, and returns the deadline of the
/// `git` that may fetch.
pub(crate) fn fetch_deadline(ctx: &Ctx<'_>) -> Instant {
    watchdog::extend_to(ctx.started() + FETCH_TOTAL * deadline_scale());
    ctx.started() + FETCH_GIT * deadline_scale()
}

/// Optional explicit slow-hook threshold override via `$RATCHET_SLOW_HOOK_MS`:
/// `0` or `off` disables recording; a positive integer overrides the threshold
/// in milliseconds (capped at 60 s).
fn slow_hook_env_override() -> Option<Option<Duration>> {
    let raw = std::env::var("RATCHET_SLOW_HOOK_MS").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "0" || trimmed.eq_ignore_ascii_case("off") {
        return Some(None);
    }
    let ms = trimmed.parse::<u64>().ok()?;
    Some(Some(Duration::from_millis(ms.min(60_000))))
}

fn effective_slow_threshold(event: HookEventName) -> Option<Duration> {
    if let Some(ov) = slow_hook_env_override() {
        return ov;
    }
    Some(slow_threshold_for(event) * deadline_scale())
}

pub(crate) fn cmd_slow_threshold(timeout_secs: u32) -> Option<Duration> {
    if let Some(ov) = slow_hook_env_override() {
        return ov;
    }
    let base_ms = (u64::from(timeout_secs).saturating_mul(500)).min(1_000);
    Some(Duration::from_millis(base_ms) * deadline_scale())
}

/// Where a fail-open of the running invocation is recorded.
#[derive(Debug, Clone)]
pub(crate) struct FailTarget {
    /// The repository whose rules judge the call.
    root: PathBuf,
    state_dir: PathBuf,
    session_id: String,
    surface: &'static str,
    /// `tool_use_id`: several handlers failing on one call count once.
    call: Option<String>,
}

impl FailTarget {
    fn record(&self, reason: &str) {
        state::record_fail_open(
            &self.state_dir,
            &self.session_id,
            self.surface,
            reason,
            self.call.as_deref(),
        );
    }

    /// The watchdog answered for the repository's strictness (a deny or a
    /// block, unevaluated) after `elapsed`: a slow hook, not a fail-open.
    fn record_late_answer(&self, event: HookEventName, elapsed: Duration) {
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        let budget_ms = effective_deadline(event).as_millis();
        state::record_slow_hook(
            &self.state_dir,
            &self.session_id,
            self.surface,
            None,
            ms,
            &format!("{ms} ms (budget {budget_ms} ms): internal deadline exceeded, answered unevaluated"),
        );
    }
}

/// Extra lazy input passed to `pre_tool_use` for `when: write` `content_pattern`
/// and `when: tool` raw args without re-serializing adapter payloads to JSON.
#[derive(Debug, Clone)]
pub(crate) enum ToolExtra<'a> {
    /// Claude path: lazily inspect `raw_stdin` only when write-content or tool rules exist.
    RawStdin(&'a [u8]),
    /// Non-Claude adapter path: parsed `tool_input` value and/or pre-extracted write content.
    Adapter {
        tool_input: Option<&'a Value>,
        write_content: Option<&'a str>,
    },
}

/// What every handler needs, resolved once per invocation.
#[derive(Debug, Clone)]
pub struct Ctx<'a> {
    pub root: &'a Path,
    pub state_dir: &'a Path,
    pub plan: &'a Plan,
    /// Deadline for `git` children.
    pub deadline: Instant,
    /// `Options::pattern`.
    pub pattern: Option<&'a str>,
    /// `Options::quiet`.
    pub quiet: bool,
    /// Active agent harness (determines whether native `ask` prompts are supported).
    pub harness: Harness,
    /// True when `overrides.json` currently has at least one waiver entry.
    pub has_waivers: bool,
    /// The "checks skipped" line, when it is still due in this session.
    pub config_line: Option<String>,
    /// The "personal rule replaced" line, when it is still due in this session.
    pub replaced_line: Option<String>,
    /// The "locked personal rule overrides repository rule" line, when it is still due in this session.
    pub locked_line: Option<String>,
    /// The stale-hooks notice line, when it is still due in this session.
    pub stale_line: Option<String>,
    arm_watchdog: bool,
    started: Instant,
    tool_extra: ToolExtra<'a>,
    cmd_elapsed: Cell<Duration>,
}

impl<'a> Ctx<'a> {
    pub(crate) fn arm_watchdog(&self) -> bool {
        self.arm_watchdog
    }

    pub(crate) fn started(&self) -> Instant {
        self.started
    }

    pub(crate) fn tool_extra(&self) -> &ToolExtra<'a> {
        &self.tool_extra
    }

    pub(crate) fn add_cmd_elapsed(&self, elapsed: Duration) {
        self.cmd_elapsed.set(self.cmd_elapsed.get().saturating_add(elapsed));
    }
}

/// The fail-open target of this process, for the watchdog thread and panic hook
/// (which cannot see `handle`'s locals). Set once the state directory is known.
static WATCHDOG_TARGET: Mutex<Option<FailTarget>> = Mutex::new(None);
/// Ensures the watchdog OS thread is spawned at most once per process.
static WATCHDOG_ARMED: AtomicBool = AtomicBool::new(false);
/// True once a loaded plan opts into `fail_closed: true` on any active non-shadow rule.
static WATCHDOG_FAIL_CLOSED: AtomicBool = AtomicBool::new(false);
/// True once a loaded plan has an active non-shadow rule with `on_opaque: deny`.
static WATCHDOG_OPAQUE_DENY: AtomicBool = AtomicBool::new(false);
/// Active `(event, harness)` for formatting watchdog / panic fail-closed or fail-open output.
static WATCHDOG_CONTEXT: Mutex<(HookEventName, Harness)> =
    Mutex::new((HookEventName::PreToolUse, Harness::Claude));
/// True when `main_entry` recognized a valid hook event (so fail-closed applies on panic).
static WATCHDOG_HAS_EVENT: AtomicBool = AtomicBool::new(false);
/// True when `--async` / `quiet` is set on the running process.
static WATCHDOG_QUIET: AtomicBool = AtomicBool::new(false);
/// Re-entrancy guard for the `panic = "abort"`-ready panic hook in `main_entry`.
static PANIC_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

/// The repository the main thread found from the payload's `cwd`, for the
/// watchdog and the panic paths: the harness may have started the hook in
/// another directory. `None` before the payload was read.
fn call_root() -> Option<PathBuf> {
    // `try_lock`: never wait on a thread that is stuck.
    WATCHDOG_TARGET.try_lock().ok()?.as_ref().map(|target| target.root.clone())
}

fn translate_harness_output(harness: Harness, event: HookEventName, claude: &HookOutput) -> HookOutput {
    match harness {
        Harness::Claude => claude.clone(),
        Harness::Antigravity => antigravity::translate_output(event, claude),
        Harness::Codex => codex::translate_output(event, claude),
        Harness::Cursor => cursor::translate_output(event, claude),
        Harness::Gemini => gemini::translate_output(event, claude),
        Harness::Amp => amp::translate_output(event, claude),
        Harness::Copilot => copilot::translate_output(event, claude),
        Harness::OpenCode => opencode::translate_output(event, claude),
        Harness::Windsurf => windsurf::translate_output(event, claude),
    }
}

/// Valid harness-specific fail-open output emitted on unrecoverable panic
/// (strict JSON for Gemini/Amp/OpenCode/Cursor, empty silent exit 0 for others).
pub(crate) fn fail_open_output(event: HookEventName, harness: Harness) -> HookOutput {
    match harness {
        Harness::Gemini => empty_json(),
        Harness::Amp => match event {
            HookEventName::PreToolUse => allow_json("action", "allow"),
            _ => empty_json(),
        },
        Harness::OpenCode => match event {
            HookEventName::PreToolUse => allow_json("decision", "allow"),
            _ => empty_json(),
        },
        Harness::Cursor => match event {
            HookEventName::PreToolUse => allow_json("permission", "allow"),
            HookEventName::Stop => empty_json(),
            _ => HookOutput::silent(),
        },
        Harness::Claude
        | Harness::Antigravity
        | Harness::Codex
        | Harness::Copilot
        | Harness::Windsurf => HookOutput::silent(),
    }
}

/// Builds a fail-closed deny (`PreToolUse`) or stop block (`Stop`) output in
/// `harness`'s output contract. Non-blocking events stay silent.
pub(crate) fn fail_closed_output(event: HookEventName, harness: Harness, reason: &str) -> HookOutput {
    let clean = render::sanitize(reason);
    let claude = match event {
        HookEventName::PreToolUse => {
            let msg = format!(
                "ratchet: blocked (fail-closed: {clean})\n  why    A rule opts into `fail_closed: true` and hook evaluation failed. Fix the error or run `ratchet doctor`."
            );
            HookOutput::deny(&render::truncate_bytes(&msg, DENY_MAX_BYTES))
        }
        HookEventName::Stop => {
            let msg = format!(
                "ratchet: stop blocked (fail-closed: {clean})\nA rule opts into `fail_closed: true` and stop evaluation failed. Fix the error or run `ratchet doctor`."
            );
            HookOutput::stop_block(&render::truncate_bytes(&msg, STOP_MAX_BYTES))
        }
        HookEventName::SessionStart | HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
            return HookOutput::silent();
        }
    };
    translate_harness_output(harness, event, &claude)
}

/// Builds the deny for a `PreToolUse` that could not be evaluated in a
/// repository where a rule sets `on_opaque: deny`. Other events stay silent:
/// the key is about a command that cannot be read.
pub(crate) fn opaque_deny_output(event: HookEventName, harness: Harness, reason: &str) -> HookOutput {
    if event != HookEventName::PreToolUse {
        return HookOutput::silent();
    }
    let clean = render::sanitize(reason);
    let msg = format!(
        "ratchet: blocked (not checked: {clean})\n  why    A rule sets `on_opaque: deny`, and this call could not be checked. Run a shorter command, or split it into several."
    );
    translate_harness_output(harness, event, &HookOutput::deny(&render::truncate_bytes(&msg, DENY_MAX_BYTES)))
}

/// What a repository asks of a hook that could not evaluate a call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Strictness {
    /// An active non-shadow rule has `fail_closed: true`.
    pub(crate) fail_closed: bool,
    /// An active non-shadow rule has `on_opaque: deny`.
    pub(crate) opaque_deny: bool,
}

impl Strictness {
    fn of(plan: &ratchet_core::types::Plan) -> Self {
        Strictness {
            fail_closed: plan.has_fail_closed(),
            opaque_deny: plan.effective_opaque_policy() == ratchet_core::types::OpaquePolicy::Deny,
        }
    }

    /// The output for a call that was not evaluated because of `reason`, or
    /// `None` to fail open. `fail_closed` covers every blocking event;
    /// `on_opaque: deny` covers `PreToolUse` only.
    pub(crate) fn unevaluated(self, event: HookEventName, harness: Harness, reason: &str) -> Option<HookOutput> {
        if self.fail_closed {
            Some(fail_closed_output(event, harness, reason))
        } else if self.opaque_deny && event == HookEventName::PreToolUse {
            Some(opaque_deny_output(event, harness, reason))
        } else {
            None
        }
    }
}

/// The state directory of the repository at `hint_cwd` (or `current_dir`),
/// unless there is no repository or Ratchet is switched off in it.
fn active_repo(hint_cwd: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
    let cwd = match hint_cwd {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::env::current_dir().ok()?,
    };
    let root = paths::hook_repo_root(&cwd)?;
    let state_dir = paths::state_dir(&root);
    (!state::disabled(&state_dir)).then_some((root, state_dir))
}

/// Best-effort `Strictness` of the repository at `hint_cwd` (or
/// `current_dir`); nothing is asked when there is no repo, no Ratchet
/// config, or Ratchet is disabled. Compiles the plan on a cache miss.
pub(crate) fn repo_strictness(hint_cwd: Option<&Path>) -> Strictness {
    let Some((mut root, mut state_dir)) = active_repo(hint_cwd) else { return Strictness::default() };
    loop {
        let Ok(loaded) = plan::load_effective_session(&root, &state_dir, None, || {}) else {
            return Strictness::default();
        };
        match loaded.session_plan {
            plan::SessionPlan::Ready { plan, .. } => return Strictness::of(&plan),
            // No plan here: the enclosing repository's, as for the call.
            plan::SessionPlan::Missing => {
                let Some(outer) = paths::enclosing_hook_root(&root) else { return Strictness::default() };
                state_dir = paths::state_dir(&outer);
                if state::disabled(&state_dir) {
                    return Strictness::default();
                }
                root = outer;
            }
            plan::SessionPlan::Invalid(_) => return Strictness::default(),
        }
    }
}

/// How many more deadlines the watchdog waits for a plan of its own. With
/// the deadline already spent, the process is gone within five of them:
/// 500 ms for `PreToolUse`, under the 1 s the harness gives it.
const WATCHDOG_LOAD_FACTOR: u32 = 4;
/// How long the watchdog, with that plan loaded, still leaves the answer to
/// the main thread. Calls that wait for one plan (`plan.lock`) all get it at
/// the same moment, and the main thread then has the real answer shortly.
const WATCHDOG_GRACE: Duration = Duration::from_millis(20);

/// `repo_strictness` of the call's repository for the watchdog, which runs
/// once the deadline has passed: the answer has to come within `limit`, or
/// nothing is asked.
/// A plan that has to be compiled may be the very thing that overran the
/// deadline, so the compile runs on a thread of its own and is not waited
/// for beyond `limit`; the process exits either way.
fn strictness_within(limit: Duration) -> Strictness {
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new().spawn(move || {
        let strict = catch_unwind(AssertUnwindSafe(|| repo_strictness(call_root().as_deref()))).unwrap_or_default();
        let _ = tx.send(strict);
    });
    if spawned.is_err() {
        return Strictness::default();
    }
    rx.recv_timeout(limit).unwrap_or_default()
}

/// What `load` gives, `WATCHDOG_GRACE` after it is there.
fn then_grace(load: impl FnOnce() -> Strictness) -> Strictness {
    let strict = load();
    std::thread::sleep(WATCHDOG_GRACE);
    strict
}

/// Whether the repository at `hint_cwd` (or `current_dir`) has an active
/// non-shadow rule with `fail_closed: true` (see `repo_strictness`).
pub(crate) fn repo_has_fail_closed(hint_cwd: Option<&Path>) -> bool {
    repo_strictness(hint_cwd).fail_closed
}

/// Returns `Some(fail_closed_output)` if `stdin` failed to parse as JSON and
/// the repo opts into `fail_closed: true`; returns `None` otherwise (fail open).
pub(crate) fn fail_closed_on_corrupt(
    event: HookEventName,
    harness: Harness,
    stdin: &[u8],
    reason: &str,
) -> Option<HookOutput> {
    if repo_has_fail_closed(peek_cwd(stdin).as_deref()) {
        Some(fail_closed_output(event, harness, reason))
    } else {
        None
    }
}

fn write_and_flush(output: &HookOutput) {
    if !output.stdout.is_empty() {
        let mut out = std::io::stdout();
        let _ = out.write_all(output.stdout.as_bytes());
        let _ = out.flush();
    }
    if !output.stderr.is_empty() {
        let mut err = std::io::stderr();
        let _ = err.write_all(output.stderr.as_bytes());
        let _ = err.flush();
    }
}

pub(crate) fn arm_watchdog_if_needed(enable: bool, event: HookEventName, harness: Harness, started: Instant) {
    if let Ok(mut ctx) = WATCHDOG_CONTEXT.try_lock() {
        *ctx = (event, harness);
    }
    if !enable || WATCHDOG_ARMED.swap(true, Ordering::SeqCst) {
        return;
    }
    let remaining = effective_deadline(event).saturating_sub(started.elapsed());
    watchdog::arm_with_exit(
        remaining,
        Box::new(move || {
            let (ev, h) = WATCHDOG_CONTEXT.try_lock().map(|g| *g).unwrap_or((event, harness));
            // What the main thread stored, when it got as far as loading the
            // plan; otherwise the plan is loaded here, within a bound.
            let mut strict = Strictness {
                fail_closed: WATCHDOG_FAIL_CLOSED.load(Ordering::SeqCst),
                opaque_deny: WATCHDOG_OPAQUE_DENY.load(Ordering::SeqCst),
            };
            if strict == Strictness::default() {
                strict = then_grace(|| strictness_within(effective_deadline(ev) * WATCHDOG_LOAD_FACTOR));
            }
            let answer = strict.unevaluated(ev, h, "internal deadline exceeded");
            // The main thread may have answered while the plan loaded: then
            // its answer stands, and nothing failed open.
            if !watchdog::claim_for_watchdog() {
                return 0;
            }
            // `try_lock`: never wait on a main thread that is stuck.
            let target = WATCHDOG_TARGET.try_lock().ok().and_then(|guard| guard.clone());
            let Some(mut out) = answer else {
                if let Some(target) = &target {
                    target.record("internal deadline exceeded");
                }
                return 0;
            };
            // Denied (or blocked) unevaluated, as the repository asks: the
            // call did not fail open, so the breaker does not count it.
            if let Some(target) = &target {
                target.record_late_answer(ev, started.elapsed());
            }
            if h == Harness::Copilot {
                out.exit_code = 0;
            }
            write_and_flush(&out);
            if out.exit_code == 2 { 2 } else { 0 }
        }),
    );
}

/// The process entry for `ratchet hook <event> [--stamp <s>]`. Never
/// returns and never exits with a code other than 0 or 2.
///
/// Order: `RATCHET=0` exits 0 before reading stdin; parse the event name
/// (unknown: exit 0); install a re-entrancy-guarded panic hook that works
/// cleanly even under `panic = "abort"`; arm the watchdog immediately for
/// git-spawning events (`SessionStart`, `Stop`) and lazily on cache miss or
/// git spawn for hot paths (`PreToolUse`, `PostToolUse`); read stdin (capped);
/// run `handle` inside `catch_unwind`; on error or panic record a fail-open
/// and exit 0 with valid harness fail-open JSON (or fail closed when an active
/// rule sets `fail_closed: true`); otherwise write `HookOutput` and exit with
/// its code.
pub fn main_entry(event: &str, args: &[String]) -> ! {
    if std::env::var_os("RATCHET").is_some_and(|v| v == "0") {
        std::process::exit(0);
    }
    let options = Options::parse(args);
    let parsed_event = parse_harness_event(options.harness, event);
    WATCHDOG_QUIET.store(options.quiet, Ordering::SeqCst);
    WATCHDOG_HAS_EVENT.store(parsed_event.is_some(), Ordering::SeqCst);
    if let Ok(mut ctx) = WATCHDOG_CONTEXT.try_lock() {
        *ctx = (parsed_event.unwrap_or(HookEventName::PreToolUse), options.harness);
    }

    // Re-entrancy-guarded panic hook: silences default panic output (stderr is
    // part of the hook contract), records the fail-open via `WATCHDOG_TARGET`,
    // emits valid harness-specific fail-open or fail-closed JSON, and exits
    // cleanly with code 0 or 2 — working identically under `panic = "abort"`
    // and `panic = "unwind"`.
    std::panic::set_hook(Box::new(|info| {
        if PANIC_IN_PROGRESS.swap(true, Ordering::SeqCst) {
            std::process::exit(0);
        }
        // The other side has the answer: it writes it and ends the process.
        if !watchdog::claim_for_this_thread() {
            watchdog::wait_for_watchdog();
        }
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        let reason = if msg.is_empty() {
            "panic in hook runtime".to_owned()
        } else {
            format!("panic: {msg}")
        };
        if let Ok(guard) = WATCHDOG_TARGET.try_lock() {
            if let Some(target) = guard.as_ref() {
                target.record(&reason);
            }
        }
        let (ev, harness) = WATCHDOG_CONTEXT
            .try_lock()
            .map(|g| *g)
            .unwrap_or((HookEventName::PreToolUse, Harness::Claude));
        let quiet = WATCHDOG_QUIET.load(Ordering::SeqCst);
        let has_event = WATCHDOG_HAS_EVENT.load(Ordering::SeqCst);
        let mut out = if quiet {
            HookOutput::silent()
        } else if has_event
            && (WATCHDOG_FAIL_CLOSED.load(Ordering::SeqCst) || repo_has_fail_closed(call_root().as_deref()))
        {
            fail_closed_output(ev, harness, "panic in hook runtime")
        } else if has_event {
            fail_open_output(ev, harness)
        } else {
            HookOutput::silent()
        };
        if harness == Harness::Copilot {
            out.exit_code = 0;
        }
        write_and_flush(&out);
        std::process::exit(if out.exit_code == 2 { 2 } else { 0 });
    }));

    let output = catch_unwind(AssertUnwindSafe(|| run_entry(event, &options, parsed_event))).unwrap_or_else(|_| {
        catch_unwind(AssertUnwindSafe(|| {
            if options.quiet {
                return HookOutput::silent();
            }
            if let Some(ev) = parsed_event {
                if repo_has_fail_closed(call_root().as_deref()) {
                    return fail_closed_output(ev, options.harness, "panic in hook runtime");
                }
                return fail_open_output(ev, options.harness);
            }
            HookOutput::silent()
        }))
        .unwrap_or_default()
    });
    // Past the deadline the watchdog may have answered already; then that
    // answer stands and this one is not written.
    if !watchdog::disarm() {
        watchdog::wait_for_watchdog();
    }
    let code = if output.exit_code == 2 { 2 } else { 0 };
    write_and_flush(&output);
    std::process::exit(code);
}

/// True when stdin is a regular file (so `read_to_end` cannot block forever
/// waiting on a peer writer). Pipes, FIFOs, sockets, ttys, and errors return
/// `false` so the watchdog is armed before reading stdin.
fn stdin_is_regular_file() -> bool {
    #[cfg(unix)]
    {
        std::fs::metadata("/dev/stdin").is_ok_and(|m| m.is_file())
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn parse_harness_event(harness: Harness, event: &str) -> Option<HookEventName> {
    match harness {
        Harness::Claude | Harness::Antigravity => HookEventName::parse(event),
        Harness::Codex => codex::parse_event(event),
        Harness::Cursor => cursor::parse_event(event),
        Harness::Gemini => gemini::parse_event(event),
        Harness::Amp => amp::parse_event(event),
        Harness::Copilot => copilot::parse_event(event),
        Harness::OpenCode => opencode::parse_event(event),
        Harness::Windsurf => windsurf::parse_event(event),
    }
}

fn run_entry(raw_event: &str, options: &Options, parsed_event: Option<HookEventName>) -> HookOutput {
    let started = Instant::now();

    if options.harness == Harness::Antigravity && antigravity::is_post_invocation(raw_event) {
        if !stdin_is_regular_file() {
            arm_watchdog_if_needed(true, HookEventName::PreToolUse, options.harness, started);
        }
        let mut stdin = Vec::new();
        let read = std::io::stdin().lock().take(MAX_STDIN_BYTES as u64 + 1).read_to_end(&mut stdin);
        if read.is_err() || stdin.len() > MAX_STDIN_BYTES {
            return HookOutput::silent();
        }
        return antigravity::handle_post_invocation(&stdin);
    }

    let Some(event) = parsed_event else { return HookOutput::silent() };
    // Arm immediately when stdin is not a regular file (a pipe that never
    // closes must still hit the watchdog deadline) or for git-spawning events
    // (`SessionStart`, `Stop`). On regular-file stdin, defer spawning the
    // watchdog thread on warm PreToolUse/PostToolUse until cache miss or git.
    if matches!(event, HookEventName::SessionStart | HookEventName::Stop) || !stdin_is_regular_file() {
        arm_watchdog_if_needed(true, event, options.harness, started);
    }

    let mut stdin = Vec::new();
    let read = std::io::stdin().lock().take(MAX_STDIN_BYTES as u64 + 1).read_to_end(&mut stdin);
    if read.is_err() || stdin.len() > MAX_STDIN_BYTES {
        if !options.quiet {
            if let Some(out) =
                repo_strictness(None).unevaluated(event, options.harness, "unreadable or oversized hook payload")
            {
                return out;
            }
        }
        return HookOutput::silent();
    }
    let mut output = handle_with_entry(event, &stdin, options, true, started);
    // Copilot treats any non-zero exit code as fail-closed (deny). Guarantee
    // exit 0 across every Copilot path, including fail-open / fallback paths.
    if options.harness == Harness::Copilot {
        output.exit_code = 0;
    }
    output
}

/// Handles one event from raw stdin bytes without exiting (testable).
/// Internal errors are returned as `HookOutput::silent()` after recording a
/// fail-open. Checks the `disabled` marker and the session breaker first
/// (one `stat` each), finds the repo root from the payload's `cwd`, loads
/// the plan with overrides, and dispatches to the handlers below.
/// `stamp` is the `--stamp` argument, if given.
pub fn handle(event: HookEventName, stdin: &[u8], stamp: Option<&str>) -> HookOutput {
    handle_with(event, stdin, &Options { stamp: stamp.map(str::to_owned), ..Options::default() })
}

/// `handle` with every command-line option.
pub fn handle_with(event: HookEventName, stdin: &[u8], options: &Options) -> HookOutput {
    handle_with_entry(event, stdin, options, false, Instant::now())
}

/// Dispatches by raw event name string (including harness-specific events
/// such as Antigravity's `PostInvocation`, Cursor's `beforeShellExecution`,
/// Gemini's `BeforeTool`, Amp's `tool.call`, Copilot's `agentStop`,
/// OpenCode's `tool.execute.before`, Windsurf's `pre_run_command`) without
/// exiting.
pub fn handle_event(event: &str, stdin: &[u8], options: &Options) -> HookOutput {
    if options.harness == Harness::Antigravity && antigravity::is_post_invocation(event) {
        return antigravity::handle_post_invocation(stdin);
    }
    let Some(event) = parse_harness_event(options.harness, event) else { return HookOutput::silent() };
    handle_with(event, stdin, options)
}

fn handle_with_entry(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    match options.harness {
        Harness::Claude => handle_claude_entry(event, stdin, options, arm_watchdog, started),
        Harness::Antigravity => antigravity::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Codex => codex::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Cursor => cursor::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Gemini => gemini::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Amp => amp::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Copilot => copilot::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::OpenCode => opencode::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Windsurf => windsurf::handle_entry(event, stdin, options, arm_watchdog, started),
    }
}

fn finish_caught_dispatch(
    event: HookEventName,
    options: &Options,
    result: std::thread::Result<anyhow::Result<HookOutput>>,
    target: Option<FailTarget>,
    fail_closed: bool,
    hint_cwd: Option<&Path>,
) -> HookOutput {
    let reason = match result {
        // An async handler's output would reach the model: print nothing.
        Ok(Ok(_)) if options.quiet => return HookOutput::silent(),
        Ok(Ok(output)) => return output,
        Ok(Err(err)) => format!("{err:#}"),
        Err(panic) => {
            let text = panic
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            format!("panic: {text}")
        }
    };
    if let Some(target) = &target {
        // Recording must not turn into a failure of its own.
        let _ = catch_unwind(AssertUnwindSafe(|| target.record(&reason)));
    }
    let should_fail_closed = !options.quiet
        && (fail_closed
            || catch_unwind(AssertUnwindSafe(|| repo_has_fail_closed(hint_cwd))).unwrap_or(false));
    if should_fail_closed {
        // Always return Claude-shaped fail-closed output; non-Claude adapters
        // run `translate_output` on the returned `HookOutput`.
        return fail_closed_output(event, Harness::Claude, &reason);
    }
    HookOutput::silent()
}

/// One event in Claude Code's raw JSON stdin shape.
pub(crate) fn handle_claude_entry(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    let mut target: Option<FailTarget> = None;
    let mut fail_closed = false;
    let result = catch_unwind(AssertUnwindSafe(|| {
        dispatch(event, stdin, options, arm_watchdog, started, &mut target, &mut fail_closed)
    }));
    let hint = peek_cwd(stdin);
    finish_caught_dispatch(event, options, result, target, fail_closed, hint.as_deref())
}

/// One already-translated event from a non-Claude adapter (no Claude JSON
/// round-trip or re-parse). Returns Claude-shaped `HookOutput` for the adapter
/// to translate into its own wire contract.
pub(crate) fn handle_parsed_entry(
    event: HookEventName,
    translated: &TranslatedEvent,
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    let mut target: Option<FailTarget> = None;
    let mut fail_closed = false;
    let result = catch_unwind(AssertUnwindSafe(|| {
        dispatch_parsed(
            event,
            &translated.event,
            ToolExtra::Adapter {
                tool_input: translated.extra_tool_input.as_ref(),
                write_content: translated.write_content.as_deref(),
            },
            PostResponse::Value(translated.post_response.as_ref()),
            None,
            options,
            arm_watchdog,
            started,
            &mut target,
            &mut fail_closed,
        )
    }));
    let cwd = translated.event.cwd();
    let hint = (!cwd.is_empty()).then(|| Path::new(cwd));
    finish_caught_dispatch(event, options, result, target, fail_closed, hint)
}

/// Multi-file batch of translated `PreToolUse` events (e.g. Codex `apply_patch`),
/// loading the plan ONCE and evaluating every patched file against it.
pub(crate) fn handle_parsed_batch_entry(
    batch: &[TranslatedEvent],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    let mut target: Option<FailTarget> = None;
    let mut fail_closed = false;
    let result = catch_unwind(AssertUnwindSafe(|| {
        dispatch_parsed_batch(batch, options, arm_watchdog, started, &mut target, &mut fail_closed)
    }));
    let cwd = batch.first().map(|t| t.event.cwd()).unwrap_or("");
    let hint = (!cwd.is_empty()).then(|| Path::new(cwd));
    finish_caught_dispatch(HookEventName::PreToolUse, options, result, target, fail_closed, hint)
}

/// Best-effort zero-alloc peek of `"cwd"` near the start of a JSON payload
/// so `PostToolUse` can consult the warm `plan.cache.json` before streaming
/// past a multi-megabyte `tool_response`.
fn peek_cwd(stdin: &[u8]) -> Option<PathBuf> {
    let window = &stdin[..stdin.len().min(8192)];
    let needle = b"\"cwd\"";
    let mut pos = 0;
    while let Some(rel) = window[pos..].windows(needle.len()).position(|w| w == needle) {
        let mut i = pos + rel + needle.len();
        while i < window.len() && window[i].is_ascii_whitespace() {
            i += 1;
        }
        if window.get(i) == Some(&b':') {
            i += 1;
            while i < window.len() && window[i].is_ascii_whitespace() {
                i += 1;
            }
            if window.get(i) == Some(&b'"') {
                let start = i;
                i += 1;
                while i < window.len() {
                    match window[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            if let Ok(s) = serde_json::from_slice::<String>(&window[start..=i]) {
                                if !s.is_empty() {
                                    return Some(PathBuf::from(s));
                                }
                            }
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
        }
        pos += rel + needle.len();
    }
    None
}

const STALE_UPDATED_MSG: &str =
    "ratchet: rules changed; hooks updated (new patterns apply from the next session).";
const UPGRADED_MSG: &str =
    "ratchet: hooks updated for this version of ratchet (they apply from the next session).";
const STALE_MANUAL_MSG: &str =
    "ratchet: hooks are out of date for new rule patterns; run `ratchet sync` and restart session.";
const STALE_SHARED_MSG: &str =
    "ratchet: shared hooks are out of date for new rule patterns; run `ratchet sync --shared` and restart session.";

/// Safely re-syncs the active harness hooks file atomically, debounced per
/// `hook_stamp` in `state_dir`. Fails open (returns `false`) on any IO error
/// and refuses to overwrite committed `--shared` hooks with local paths.
fn auto_resync_hooks(root: &Path, state_dir: &Path, plan: &Plan, harness: Harness, expected_stamp: &str) -> bool {
    let adapter = ratchet_io::harness::adapter(harness);
    if adapter.has_shared_hooks(root) {
        return false;
    }
    let debounce = state::auto_sync_stamp_path(state_dir, harness.as_str());
    if std::fs::read_to_string(&debounce).is_ok_and(|s| s.trim() == expected_stamp)
        && adapter.stamp(root).ok().flatten().as_deref() == Some(expected_stamp)
    {
        return true;
    }
    let binary = paths::hook_binary_path();
    let synced = adapter.sync_in(root, plan, &binary, state_dir).is_ok();
    if synced {
        state::set_auto_sync_stamp(state_dir, harness.as_str(), expected_stamp);
    }
    synced
}

#[allow(clippy::too_many_arguments)]
fn handle_stale_stamp(
    root: &Path,
    state_dir: &Path,
    plan: &Plan,
    session_id: &str,
    event: HookEventName,
    harness: Harness,
    quiet: bool,
    installed: &str,
    expected: &str,
    warned: &mut BTreeSet<String>,
) -> Option<String> {
    let detail = format!("installed {installed} != expected {expected}");
    let due = state::note_session_notice_with_warned(
        state_dir,
        session_id,
        event.as_str(),
        SessionNoticeKind::StaleHooks,
        &detail,
        warned,
    );
    match event {
        HookEventName::SessionStart | HookEventName::Stop | HookEventName::PreToolUse => {
            // A plan with only action rules registers no SessionStart or Stop
            // handler, so PreToolUse is also allowed to repair local hooks.
            // Committed `--shared` hooks are never overwritten automatically.
            let is_shared = ratchet_io::harness::adapter(harness).has_shared_hooks(root);
            let synced = if is_shared {
                false
            } else {
                auto_resync_hooks(root, state_dir, plan, harness, expected)
            };
            if !quiet && due {
                let msg = if synced {
                    STALE_UPDATED_MSG
                } else if is_shared {
                    STALE_SHARED_MSG
                } else {
                    STALE_MANUAL_MSG
                };
                Some(msg.to_owned())
            } else {
                None
            }
        }
        _ => None,
    }
}

struct PreparedRun {
    root: PathBuf,
    state_dir: PathBuf,
    plan: Plan,
    has_waivers: bool,
    deadline: Instant,
    config_line: Option<String>,
    replaced_line: Option<String>,
    locked_line: Option<String>,
    stale_line: Option<String>,
}

enum PrepareOutcome {
    Early(HookOutput),
    Ready(Box<PreparedRun>),
}

#[allow(clippy::too_many_arguments)]
fn prepare_session_run(
    event: HookEventName,
    parsed: &HookEvent,
    preloaded_cache: Option<plan::PlanCache>,
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
    target: &mut Option<FailTarget>,
    fail_closed: &mut bool,
) -> anyhow::Result<PrepareOutcome> {
    let cwd_str = parsed.cwd();
    let cwd = if cwd_str.is_empty() { std::env::current_dir()? } else { PathBuf::from(cwd_str) };
    let Some(mut root) = paths::hook_repo_root(&cwd) else {
        return Ok(PrepareOutcome::Early(HookOutput::silent()));
    };
    let session_id = parsed.session_id();
    let call = match parsed {
        HookEvent::PreToolUse(i) => i.tool_use_id.clone(),
        HookEvent::PostToolUse(i) => i.tool_use_id.clone(),
        HookEvent::PostToolUseFailure(i) => i.tool_use_id.clone(),
        _ => None,
    };
    let mut preloaded_cache = preloaded_cache;
    // A checks.yaml that does not validate is the user's to fix, not an
    // internal error: one event and one user line per session, no breaker
    // count. A single bad check is skipped and the others keep working.
    let mut config_line = None;
    let mut replaced_line = None;
    let mut locked_line = None;
    let (state_dir, mut loaded) = loop {
        let state_dir = paths::state_dir(&root);
        if state::disabled(&state_dir) || state::breaker_tripped(&state_dir, session_id) {
            return Ok(PrepareOutcome::Early(HookOutput::silent()));
        }
        let fail_target = FailTarget {
            root: root.clone(),
            state_dir: state_dir.clone(),
            session_id: session_id.to_owned(),
            surface: event.as_str(),
            call: call.clone(),
        };
        if let Ok(mut slot) = WATCHDOG_TARGET.try_lock() {
            *slot = Some(fail_target.clone());
        }
        *target = Some(fail_target);
        let loaded = plan::load_effective_session(&root, &state_dir, preloaded_cache.take(), || {
            arm_watchdog_if_needed(arm_watchdog, event, options.harness, started);
        })?;
        // A repository with no plan inside one that has a plan (a nested
        // clone or submodule, or a `.git` made to look like one) does not
        // switch the enclosing repository's rules off: its plan judges the
        // call, and paths are made relative to its root.
        if matches!(loaded.session_plan, plan::SessionPlan::Missing) {
            if let Some(outer) = paths::enclosing_hook_root(&root) {
                root = outer;
                continue;
            }
        }
        break (state_dir, loaded);
    };
    let has_waivers = loaded.has_waivers;
    let mut unwritten = loaded.unwritten.take();
    let cached_stamp = loaded.hook_stamp;
    // Hooks this binary has not yet compared with what it writes (see
    // `PlanCache::hooks_checked`); never under the model-test sandbox.
    let hooks_unchecked = !loaded.sandboxed && !loaded.hooks_checked.contains(options.harness.as_str());
    // The keys this session was told of, as far as `kind` needs them: a
    // notice that was logged and shown is all there is to know, and a short
    // list says so (`state::known_warned`). Otherwise the session file does,
    // which is read once.
    #[derive(Default)]
    struct Told {
        keys: BTreeSet<String>,
        whole: bool,
    }
    fn load_warned<'a>(
        told: &'a mut Told,
        state_dir: &Path,
        session_id: &str,
        kind: SessionNoticeKind,
    ) -> &'a mut BTreeSet<String> {
        let keys = [kind.logged_key(), kind.shown_key()];
        let has_both = |set: &BTreeSet<String>| keys.iter().all(|key| set.contains(*key));
        if !told.whole && !has_both(&told.keys) {
            let known = state::known_warned(state_dir, session_id);
            if has_both(&known) {
                told.keys.extend(known);
            } else {
                told.whole = true;
                told.keys = state::load_session_for_call(state_dir, session_id).map(|s| s.warned).unwrap_or_default();
                if has_both(&told.keys) {
                    state::note_warned(state_dir, session_id, keys);
                }
            }
        }
        &mut told.keys
    }
    let mut warned_cache = Told::default();
    let plan = match loaded.session_plan {
        plan::SessionPlan::Missing => return Ok(PrepareOutcome::Early(HookOutput::silent())),
        plan::SessionPlan::Invalid(why) => {
            let due = state::note_session_notice_with_warned(
                &state_dir,
                session_id,
                event.as_str(),
                SessionNoticeKind::Config,
                &why,
                load_warned(&mut warned_cache, &state_dir, session_id, SessionNoticeKind::Config),
            );
            if due
                && !options.quiet
                && state::mark_session_notice_shown(&state_dir, session_id, SessionNoticeKind::Config)
            {
                return Ok(PrepareOutcome::Early(HookOutput::system_message(&[
                    render::render_config_line(None, &why),
                ])));
            }
            return Ok(PrepareOutcome::Early(HookOutput::silent()));
        }
        plan::SessionPlan::Ready { plan, skipped, replaced, locked_overrides } => {
            // A repository rule took the place of a personal rule with the
            // same id: one event and one user line per session, so a cloned
            // repository cannot switch a personal rule off unnoticed.
            if !replaced.is_empty()
                && state::note_session_notice_with_warned(
                    &state_dir,
                    session_id,
                    event.as_str(),
                    SessionNoticeKind::PersonalReplaced,
                    &replaced.join("; "),
                    load_warned(&mut warned_cache, &state_dir, session_id, SessionNoticeKind::PersonalReplaced),
                )
            {
                replaced_line = Some(render::render_replaced_line(replaced.len(), &replaced[0]));
            }
            // A locked personal rule (`locked: true`) overrode a colliding
            // repository rule with the same id: one event and one user line per session.
            if !locked_overrides.is_empty()
                && state::note_session_notice_with_warned(
                    &state_dir,
                    session_id,
                    event.as_str(),
                    SessionNoticeKind::PersonalLocked,
                    &locked_overrides.join("; "),
                    load_warned(&mut warned_cache, &state_dir, session_id, SessionNoticeKind::PersonalLocked),
                )
            {
                locked_line = Some(render::render_locked_line(locked_overrides.len(), &locked_overrides[0]));
            }
            if !skipped.is_empty() {
                let ids: BTreeSet<&str> = skipped.iter().map(|s| s.split(": ").next().unwrap_or(s)).collect();
                if state::note_session_notice_with_warned(
                    &state_dir,
                    session_id,
                    event.as_str(),
                    SessionNoticeKind::Config,
                    &skipped.join("; "),
                    load_warned(&mut warned_cache, &state_dir, session_id, SessionNoticeKind::Config),
                ) {
                    config_line = Some(render::render_config_line(Some(ids.len()), &skipped[0]));
                }
            }
            plan
        }
    };

    *fail_closed = plan.has_fail_closed();
    if arm_watchdog {
        WATCHDOG_FAIL_CLOSED.store(*fail_closed, Ordering::SeqCst);
        WATCHDOG_OPAQUE_DENY.store(plan.effective_opaque_policy() == ratchet_core::types::OpaquePolicy::Deny, Ordering::SeqCst);
        if event == HookEventName::Stop {
            let cmd_budget_secs: u32 = plan
                .rules_of(Kind::Artifact)
                .filter_map(|r| match r.artifact() {
                    Some(ArtifactCheck::Command(c)) => Some(
                        c.timeout_secs
                            .unwrap_or(DEFAULT_CMD_CHECK_TIMEOUT_SECS)
                            .clamp(1, MAX_CMD_CHECK_TIMEOUT_SECS),
                    ),
                    _ => None,
                })
                .fold(0u32, u32::saturating_add);
            if cmd_budget_secs > 0 {
                let total = Duration::from_secs(u64::from(cmd_budget_secs.min(30)) + 2);
                watchdog::extend_to(started + total);
            }
        }
    }

    let mut stale_line = None;
    if let Some(installed) = options.stamp.as_deref().filter(|s| !s.is_empty()) {
        let expected = cached_stamp.unwrap_or_else(|| settings::hook_stamp(&plan));
        if installed != expected {
            drop(unwritten.take());
            stale_line = handle_stale_stamp(
                &root,
                &state_dir,
                &plan,
                session_id,
                event,
                options.harness,
                options.quiet,
                installed,
                &expected,
                load_warned(&mut warned_cache, &state_dir, session_id, SessionNoticeKind::StaleHooks),
            );
        } else if hooks_unchecked
            && state_dir.is_dir()
            && matches!(event, HookEventName::SessionStart | HookEventName::Stop | HookEventName::PreToolUse)
        {
            // The stamp covers the rules, not the binary: after an upgrade
            // the installed block can lack what this version writes (the
            // `PowerShell` matchers of 0.1.6, for one) with the stamp
            // unchanged. Looked at once per harness per plan cache.
            arm_watchdog_if_needed(arm_watchdog, event, options.harness, started);
            let adapter = ratchet_io::harness::adapter(options.harness);
            let binary = paths::hook_binary_path();
            let updated =
                ratchet_io::harness::refresh_local_hooks(adapter, &root, &plan, &binary, &state_dir, &expected);
            // Hooks written just now may have moved an input of the plan
            // (their directory), so the cache is looked at again. Otherwise
            // a plan compiled by this call is written once, with the mark.
            match unwritten.take() {
                Some(mut cache) if !updated => cache.checked(options.harness.as_str()),
                other => {
                    drop(other);
                    plan::mark_hooks_checked(&root, &state_dir, options.harness.as_str());
                }
            }
            if updated && !options.quiet {
                stale_line = Some(UPGRADED_MSG.to_owned());
            }
        }
    }

    // Before anything slow: a call that overruns leaves the plan behind.
    drop(unwritten);

    // Children get four fifths of the internal deadline, so they are killed
    // before the watchdog ends the process.
    let deadline = started + effective_deadline(event) * 4 / 5;
    Ok(PrepareOutcome::Ready(Box::new(PreparedRun {
        root,
        state_dir,
        plan,
        has_waivers,
        deadline,
        config_line,
        replaced_line,
        locked_line,
        stale_line,
    })))
}

fn record_slow_hook_if_needed(
    state_dir: &Path,
    session_id: &str,
    event: HookEventName,
    started: Instant,
    cmd_elapsed: Duration,
) {
    // Subtract time already attributed to `check: command` rules so slow
    // commands are reported against their specific `rule_id` without
    // double-logging a generic slow `Stop` hook.
    let hook_elapsed = started.elapsed().saturating_sub(cmd_elapsed);
    if let Some(thresh) = effective_slow_threshold(event) {
        if hook_elapsed >= thresh {
            let ms = u64::try_from(hook_elapsed.as_millis()).unwrap_or(u64::MAX);
            let budget_ms = effective_deadline(event).as_millis();
            let thresh_ms = thresh.as_millis();
            state::record_slow_hook(
                state_dir,
                session_id,
                event.as_str(),
                None,
                ms,
                &format!("{ms} ms (budget {budget_ms} ms, threshold {thresh_ms} ms)"),
            );
        }
    }
}

/// Dispatches an already-parsed [`HookEvent`] directly (used by both Claude
/// after streaming/parsing stdin and all 8 non-Claude adapters with zero
/// intermediate JSON round-trip).
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_parsed<'a>(
    event: HookEventName,
    parsed: &HookEvent,
    tool_extra: ToolExtra<'a>,
    post_response: PostResponse<'a>,
    preloaded_cache: Option<plan::PlanCache>,
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
    target: &mut Option<FailTarget>,
    fail_closed: &mut bool,
) -> anyhow::Result<HookOutput> {
    let prep = match prepare_session_run(
        event,
        parsed,
        preloaded_cache,
        options,
        arm_watchdog,
        started,
        target,
        fail_closed,
    )? {
        PrepareOutcome::Early(out) => return Ok(out),
        PrepareOutcome::Ready(prep) => prep,
    };

    let ctx = Ctx {
        root: &prep.root,
        state_dir: &prep.state_dir,
        plan: &prep.plan,
        deadline: prep.deadline,
        pattern: options.pattern.as_deref(),
        quiet: options.quiet,
        harness: options.harness,
        has_waivers: prep.has_waivers,
        config_line: prep.config_line,
        replaced_line: prep.replaced_line,
        locked_line: prep.locked_line,
        stale_line: prep.stale_line,
        arm_watchdog,
        started,
        tool_extra,
        cmd_elapsed: Cell::new(Duration::ZERO),
    };
    let result = match parsed {
        HookEvent::SessionStart(input) => session_start(&ctx, input),
        HookEvent::PreToolUse(input) => pre_tool_use(&ctx, input),
        HookEvent::PostToolUse(input) => match post_response {
            PostResponse::Raw(_) => post_tool_use(&ctx, input),
            PostResponse::Value(_) => record_evidence(
                &ctx,
                HookEventName::PostToolUse,
                &input.session_id,
                &input.cwd,
                &input.tool_name,
                &input.tool_input,
                post_response,
                false,
            ),
        },
        HookEvent::PostToolUseFailure(input) => post_tool_use_failure(&ctx, input),
        HookEvent::Stop(input) => stop(&ctx, input),
    };
    if result.is_ok() {
        record_slow_hook_if_needed(&prep.state_dir, parsed.session_id(), event, started, ctx.cmd_elapsed.get());
    }
    result
}

/// Evaluates a multi-file `PreToolUse` batch (Codex `apply_patch`, or the
/// readings of one shell call) against a single loaded plan, denying on the
/// first matching enforce/ask rule or collecting deduplicated warn lines
/// across all items. When every item passes in silence, an item's rewrite
/// (`capture_exit`) is the answer.
fn dispatch_parsed_batch(
    batch: &[TranslatedEvent],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
    target: &mut Option<FailTarget>,
    fail_closed: &mut bool,
) -> anyhow::Result<HookOutput> {
    let Some(first) = batch.first() else {
        return Ok(HookOutput::silent());
    };
    let mut prep = match prepare_session_run(
        HookEventName::PreToolUse,
        &first.event,
        None,
        options,
        arm_watchdog,
        started,
        target,
        fail_closed,
    )? {
        PrepareOutcome::Early(out) => return Ok(out),
        PrepareOutcome::Ready(prep) => prep,
    };

    let mut warnings: Vec<String> = Vec::new();
    let mut rewritten: Option<HookOutput> = None;
    // As `dispatch_parsed` has it, for all items together.
    let mut cmd_elapsed = Duration::ZERO;
    for item in batch {
        let HookEvent::PreToolUse(input) = &item.event else {
            continue;
        };
        let ctx = Ctx {
            root: &prep.root,
            state_dir: &prep.state_dir,
            plan: &prep.plan,
            deadline: prep.deadline,
            pattern: options.pattern.as_deref(),
            quiet: options.quiet,
            harness: options.harness,
            has_waivers: prep.has_waivers,
            // Take once-per-session notices only on the first item so we don't
            // repeat them across every file in the patch.
            config_line: prep.config_line.take(),
            replaced_line: prep.replaced_line.take(),
            locked_line: prep.locked_line.take(),
            stale_line: prep.stale_line.take(),
            arm_watchdog,
            started,
            tool_extra: ToolExtra::Adapter {
                tool_input: item.extra_tool_input.as_ref(),
                write_content: item.write_content.as_deref(),
            },
            cmd_elapsed: Cell::new(Duration::ZERO),
        };
        let out = pre_tool_use(&ctx, input)?;
        cmd_elapsed += ctx.cmd_elapsed.get();
        match parse_claude_pre_tool_output(&out) {
            PreToolDecision::Deny(_) | PreToolDecision::Ask(_) => {
                record_slow_hook_if_needed(
                    &prep.state_dir,
                    first.event.session_id(),
                    HookEventName::PreToolUse,
                    started,
                    cmd_elapsed,
                );
                return Ok(out);
            }
            PreToolDecision::Warn(msg) => {
                if !warnings.iter().any(|w| w == &msg) {
                    warnings.push(msg);
                }
            }
            PreToolDecision::Allow => {
                if rewritten.is_none() && carries_updated_input(&out) {
                    rewritten = Some(out);
                }
            }
        }
    }
    record_slow_hook_if_needed(
        &prep.state_dir,
        first.event.session_id(),
        HookEventName::PreToolUse,
        started,
        cmd_elapsed,
    );
    match rewritten {
        Some(out) if warnings.is_empty() => Ok(out),
        _ => Ok(HookOutput::system_message(&warnings)),
    }
}

/// An allow that rewrites the call's input (`capture_exit`).
fn carries_updated_input(out: &HookOutput) -> bool {
    !out.stdout.is_empty()
        && serde_json::from_str::<serde_json::Value>(&out.stdout)
            .is_ok_and(|v| v.pointer("/hookSpecificOutput/updatedInput").is_some())
}

fn dispatch(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
    target: &mut Option<FailTarget>,
    fail_closed: &mut bool,
) -> anyhow::Result<HookOutput> {
    // For `PostToolUse`, consult the warm `plan.cache.json` before parsing so
    // non-test Bash commands skip multi-megabyte `tool_response` payloads
    // zero-alloc via `parse_post_tool_use_fast`. Falls back cleanly on cache miss.
    let mut preloaded: Option<(PathBuf, plan::PlanCache)> = None;
    let mut parsed = if event == HookEventName::PostToolUse {
        let hint_cwd = peek_cwd(stdin).or_else(|| std::env::current_dir().ok());
        if let Some(hint_root) = hint_cwd.as_deref().and_then(paths::hook_repo_root) {
            let hint_state = paths::state_dir(&hint_root);
            if let Some(cache) = plan::read_cache(&hint_root, &hint_state) {
                preloaded = Some((hint_root, cache));
            }
        }
        let Ok(input) = parse_post_tool_use_fast(stdin, |cmd| match &preloaded {
            Some((_, cache)) => match &cache.result {
                plan::CachedPlan::Ready { plan, .. } => {
                    freshness::could_match_any_freshness_command(plan, cmd)
                }
                plan::CachedPlan::Invalid { .. } => false,
                // The enclosing repository's plan may judge the call.
                plan::CachedPlan::Missing => true,
            },
            // Cache miss or unknown repo: keep `tool_response` conservatively.
            None => true,
        }) else {
            return Ok(HookOutput::silent());
        };
        HookEvent::PostToolUse(input)
    } else {
        // A payload that does not parse fails open by default, or fails closed
        // when the repo has an active non-shadow rule with `fail_closed: true`.
        let Ok(parsed) = HookEvent::parse(event, stdin) else {
            if !options.quiet {
                if let Some(out) = fail_closed_on_corrupt(event, Harness::Claude, stdin, "corrupt hook payload") {
                    return Ok(out);
                }
            }
            return Ok(HookOutput::silent());
        };
        parsed
    };
    // If `peek_cwd` fell back to `current_dir()` from a different repo than
    // the payload's `cwd` and skipped `tool_response`, re-parse conservatively.
    let preloaded_cache = if let Some((hint_root, cache)) = preloaded {
        let cwd_str = parsed.cwd();
        let cwd = if cwd_str.is_empty() { std::env::current_dir()? } else { PathBuf::from(cwd_str) };
        let Some(root) = paths::hook_repo_root(&cwd) else { return Ok(HookOutput::silent()) };
        if hint_root == root {
            Some(cache)
        } else {
            if let HookEvent::PostToolUse(ref p) = parsed {
                if p.tool_response.is_none() {
                    let Ok(reparsed) = HookEvent::parse(HookEventName::PostToolUse, stdin) else {
                        return Ok(HookOutput::silent());
                    };
                    parsed = reparsed;
                }
            }
            None
        }
    } else {
        None
    };

    dispatch_parsed(
        event,
        &parsed,
        ToolExtra::RawStdin(stdin),
        PostResponse::Raw(None),
        preloaded_cache,
        options,
        arm_watchdog,
        started,
        target,
        fail_closed,
    )
}

/// Appends one event; logging never changes a decision.
pub(crate) fn log_event(
    ctx: &Ctx<'_>,
    kind: EventKind,
    session_id: &str,
    surface: HookEventName,
    rule_id: Option<&str>,
    detail: String,
) {
    let _ = state::append_event(
        ctx.state_dir,
        &Event {
            ts: state::now_secs(),
            kind,
            session_id: session_id.to_owned(),
            surface: surface.as_str().to_owned(),
            rule_id: rule_id.map(str::to_owned),
            detail,
            duration_ms: None,
        },
    );
}

pub(crate) fn log_finding(ctx: &Ctx<'_>, session_id: &str, surface: HookEventName, finding: &Finding) {
    let kind = match finding.level {
        Level::Enforce => EventKind::Violation,
        Level::Ask => EventKind::Ask,
        Level::Warn => EventKind::Warn,
        Level::Shadow => EventKind::ShadowHit,
    };
    let detail = match (surface, &finding.path, finding.line, &finding.observed) {
        (HookEventName::PreToolUse, Some(path), _, _) => path.clone(),
        (_, Some(path), Some(line), _) => format!("{path}:{line}"),
        (_, Some(path), None, _) => path.clone(),
        (_, None, _, Some(observed)) => observed.clone(),
        (_, None, _, None) => String::new(),
    };
    log_event(ctx, kind, session_id, surface, Some(&finding.rule_id), detail);
}

/// User-only output: `lines` plus the pending once-per-session lines (the
/// label, the config line, and the stale-hooks notice). A quiet (async)
/// handler prints nothing and leaves those lines for a handler the user can
/// see.
pub(crate) fn user_output(ctx: &Ctx<'_>, session_id: &str, mut lines: Vec<String>) -> HookOutput {
    if ctx.quiet {
        return HookOutput::silent();
    }
    for (line, kind) in [
        (&ctx.config_line, SessionNoticeKind::Config),
        (&ctx.replaced_line, SessionNoticeKind::PersonalReplaced),
        (&ctx.locked_line, SessionNoticeKind::PersonalLocked),
        (&ctx.stale_line, SessionNoticeKind::StaleHooks),
    ] {
        if let Some(line) = line {
            if state::mark_session_notice_shown(ctx.state_dir, session_id, kind) {
                lines.push(line.clone());
            }
        }
    }
    if let Some(count) = state::take_label(ctx.state_dir, session_id) {
        lines.push(render::render_label(count));
    }
    HookOutput::system_message(&lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The main thread may have got the same plan at the same moment
    /// (`plan.lock`): the watchdog does not answer before it can.
    #[test]
    fn the_watchdog_leaves_the_main_thread_time_once_it_has_the_plan() {
        let strict = Strictness { fail_closed: true, opaque_deny: false };
        let mut loaded = None;
        let answer = then_grace(|| {
            loaded = Some(Instant::now());
            strict
        });
        assert_eq!(answer, strict);
        assert!(loaded.unwrap().elapsed() >= WATCHDOG_GRACE);
        assert!(WATCHDOG_GRACE >= Duration::from_millis(20));
    }
}
