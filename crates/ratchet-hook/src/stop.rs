//! Lifecycle handlers: `session_start`, `post_tool_use`,
//! `post_tool_use_failure`, and `stop`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use ratchet_core::stop::{decide_stop_with_retries, StopContext};
use ratchet_core::types::{
    ArtifactCheck, ChangeSet, EventKind, FileStatus, Finding, HookEventName, HookOutput, HookToolInput, Kind, Level,
    PostToolUseFailureInput, PostToolUseInput, Rule, SessionEntry, SessionRecord, SessionStartInput, SessionState,
    SimpleCommand, StopInput, StopOutcome, StopRecord, ToolCall, STOP_MAX_BYTES,
};
use ratchet_core::{artifact, freshness, render};
use ratchet_io::{git, state};
use serde::Deserialize;
use serde_json::Value;

use crate::cmd_runner::evaluate_artifact_commands;
use crate::runtime::{arm_watchdog_if_needed, log_event, log_finding, user_output, Ctx};

/// Key an adapter sets to `true` on the translated `tool_response` when the
/// harness reported neither an error nor an exit status for a shell call.
/// `record_evidence` then lets the output decide instead of assuming a pass.
pub(crate) const EXIT_STATUS_UNKNOWN: &str = "ratchet_exit_status_unknown";

/// Keys the Codex adapter sets on the translated `tool_response` when the
/// last line of a shell call's output is the `capture_exit` marker of that
/// session, call and command: the status on it, and the marker's digest.
/// `record_evidence` takes the status only while the plan has a
/// `capture_exit` rule and only for a call this session's `PreToolUse`
/// rewrote (`capture_key`); otherwise the call is decided as without it.
pub(crate) const CAPTURED_EXIT_STATUS: &str = "ratchet_captured_exit_status";
pub(crate) const CAPTURED_EXIT_MARKER: &str = "ratchet_captured_exit_marker";

/// The `warned` key `capture_exit` records for a call it rewrote.
pub(crate) fn capture_key(marker_digest: &str) -> String {
    format!("capture-exit:{marker_digest}")
}

/// Source of a `PostToolUse` response payload.
pub(crate) enum PostResponse<'a> {
    /// Claude path: unparsed `RawValue` JSON slice (deserialized lazily).
    Raw(Option<&'a serde_json::value::RawValue>),
    /// Non-Claude adapter path: already-parsed `Value` (never re-serialized).
    Value(Option<&'a Value>),
}

/// The session record, writing a late one (hooks installed mid-session)
/// when the session file has none. Returns `(record, just_read_head)` so
/// `stop()` does not call `git::head` a second time.
fn ensure_record(
    ctx: &Ctx<'_>,
    session_id: &str,
    session: &mut SessionState,
) -> anyhow::Result<(SessionRecord, bool)> {
    if let Some(record) = &session.record {
        return Ok((record.clone(), false));
    }
    let record = SessionRecord {
        session_id: session_id.to_owned(),
        base: git::head(ctx.root, ctx.deadline)?.unwrap_or_default(),
        started_at: state::now_secs(),
        started_at_ms: state::now_millis(),
        late: true,
    };
    state::append_session(ctx.state_dir, session_id, &SessionEntry::Base(record.clone()))?;
    session.record = Some(record.clone());
    Ok((record, true))
}

/// Records the session base (`git rev-parse HEAD`, one child) as a
/// `SessionEntry::Base` unless the session file already has one (resume,
/// compact). Prints nothing, except a pending once-per-session user line.
pub fn session_start(ctx: &Ctx<'_>, input: &SessionStartInput) -> anyhow::Result<HookOutput> {
    let session_id = &input.session_id;
    if state::load_session_for_call(ctx.state_dir, session_id)?.record.is_some() {
        return Ok(user_output(ctx, session_id, Vec::new()));
    }
    arm_watchdog_if_needed(ctx.arm_watchdog(), HookEventName::SessionStart, ctx.harness, ctx.started());
    // The clock is read before git runs: a file saved while this handler
    // works belongs to the session.
    let (started_at, started_at_ms) = (state::now_secs(), state::now_millis());
    let record = SessionRecord {
        session_id: session_id.clone(),
        base: git::head(ctx.root, ctx.deadline)?.unwrap_or_default(),
        started_at,
        started_at_ms,
        late: false,
    };
    state::append_session(ctx.state_dir, session_id, &SessionEntry::Base(record))?;
    Ok(user_output(ctx, session_id, Vec::new()))
}

/// Full Bash `tool_response`, deserialized ONLY for masked test runs.
#[derive(Debug, Default, Deserialize)]
struct BashToolResponse {
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    interrupted: bool,
}

/// Zero-alloc `interrupted` extractor for unmasked test runs (skips `stdout`/`stderr`).
#[derive(Debug, Default, Deserialize)]
struct BashInterruptedOnly {
    #[serde(default)]
    interrupted: bool,
}

/// Evidence for one finished Bash call, when it ran a test command of a
/// freshness rule. `tool_response` is inspected lazily ONLY when
/// `classify_test_run` matches (and `stdout`/`stderr` are read ONLY when
/// `run.masked` is true).
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_evidence(
    ctx: &Ctx<'_>,
    event: HookEventName,
    session_id: &str,
    cwd: &str,
    tool_name: &str,
    tool_input: &HookToolInput,
    response: PostResponse<'_>,
    failure: bool,
) -> anyhow::Result<HookOutput> {
    let ToolCall::Bash { command } = ToolCall::from_hook_input(tool_name, tool_input) else {
        return Ok(HookOutput::silent());
    };
    // A background launch reports success before the command has finished.
    if tool_input.run_in_background == Some(true) {
        return Ok(HookOutput::silent());
    }
    // Fast pre-parse filter: avoid shell parsing and response parsing unless
    // the command could match at least one freshness rule.
    if !freshness::could_match_any_freshness_command(ctx.plan, &command) {
        return Ok(HookOutput::silent());
    }
    let families: Vec<String> = ctx
        .plan
        .rules_of(Kind::Freshness)
        .filter_map(|r| r.freshness())
        .flat_map(|f| f.commands.iter().cloned())
        .collect();
    if families.is_empty() {
        return Ok(HookOutput::silent());
    }
    // `cargo() { :; }; cargo test` runs a function, not the tests.
    if freshness::redefines_family_program(&command, &families) {
        return Ok(HookOutput::silent());
    }
    let mut commands = ratchet_shell::parse(&command);
    // A run behind `cd` counts in full only where the line starts or at
    // the repository root.
    let start = if cwd.is_empty() { ctx.root } else { std::path::Path::new(cwd) };
    ratchet_io::paths::settle_run_dirs(ctx.root, start, &mut commands);
    let Some(primary_run) = freshness::classify_test_run(&commands, &families) else {
        return Ok(HookOutput::silent());
    };

    // About to spawn git: arm the deferred watchdog now.
    arm_watchdog_if_needed(ctx.arm_watchdog(), event, ctx.harness, ctx.started());

    // No exit status came with this call (see `EXIT_STATUS_UNKNOWN`): the
    // output is all there is, so it is read as for a masked run.
    let exit_unknown = !failure
        && matches!(&response, PostResponse::Value(Some(val))
            if val.get(EXIT_STATUS_UNKNOWN).and_then(Value::as_bool) == Some(true));
    // A status the `capture_exit` wrapper printed, and its marker's digest:
    // a candidate until the session shows the call was rewritten.
    let candidate = match &response {
        PostResponse::Value(Some(val)) if !failure => val
            .get(CAPTURED_EXIT_STATUS)
            .and_then(Value::as_i64)
            .zip(val.get(CAPTURED_EXIT_MARKER).and_then(Value::as_str).map(str::to_owned)),
        _ => None,
    };

    let needs_streams = !failure
        && (exit_unknown
            || candidate.is_some()
            || primary_run.masked
            || ctx.plan.rules_of(Kind::Freshness).any(|r| {
                r.freshness()
                    .and_then(|spec| freshness::classify_test_run(&commands, &spec.commands))
                    .is_some_and(|run| run.masked && !run.may_not_run)
            }));

    let (success, stdout, stderr) = if failure {
        (false, String::new(), String::new())
    } else if needs_streams {
        match response {
            PostResponse::Raw(raw_response) => {
                let parsed = raw_response
                    .and_then(|raw| serde_json::from_str::<BashToolResponse>(raw.get()).ok())
                    .unwrap_or_default();
                (!parsed.interrupted, parsed.stdout, parsed.stderr)
            }
            PostResponse::Value(Some(val)) => {
                let interrupted = val.get("interrupted").and_then(Value::as_bool).unwrap_or(false);
                // A harness without an exit status may name its text `output`.
                let out = val
                    .get("stdout")
                    .and_then(Value::as_str)
                    .or_else(|| val.get("output").and_then(Value::as_str).filter(|_| exit_unknown))
                    .unwrap_or("")
                    .to_owned();
                let err = val.get("stderr").and_then(Value::as_str).unwrap_or("").to_owned();
                (!interrupted, out, err)
            }
            PostResponse::Value(None) => (true, String::new(), String::new()),
        }
    } else {
        // Unmasked test run: skip stdout/stderr zero-alloc; only check `interrupted`.
        let interrupted = match response {
            PostResponse::Raw(raw_response) => raw_response
                .and_then(|raw| serde_json::from_str::<BashInterruptedOnly>(raw.get()).ok())
                .is_some_and(|r| r.interrupted),
            PostResponse::Value(Some(val)) => {
                val.get("interrupted").and_then(Value::as_bool).unwrap_or(false)
            }
            PostResponse::Value(None) => false,
        };
        (!interrupted, String::new(), String::new())
    };
    let streams: [&str; 2] = [stdout.as_str(), stderr.as_str()];
    let stream_slice: &[&str] = if needs_streams { &streams } else { &[] };

    let mut session = state::load_session_for_call(ctx.state_dir, session_id)?;
    let (record, _) = ensure_record(ctx, session_id, &mut session)?;
    let changes = git::session_changes_with(ctx.root, &record.base, Some(record.started_ms()), &|_| false, Some(ctx.state_dir), ctx.deadline)?;
    let captured = candidate
        .filter(|(_, digest)| {
            ctx.plan
                .rules_of(Kind::Freshness)
                .filter(|rule| rule.level != Level::Shadow)
                .filter_map(|rule| rule.freshness())
                .any(|spec| spec.capture_exit)
                && session.warned.contains(&capture_key(digest))
        })
        .map(|(status, _)| status);
    let evidence = match captured {
        Some(status) => {
            // The marker line is the wrapper's, not the run's.
            let streams = [crate::codex::split_last_line(&stdout).0, stderr.as_str()];
            freshness::evidence_with_captured_exit(ctx.plan, &commands, success && status == 0, &streams, &changes, state::now_secs())
        }
        None if exit_unknown => {
            freshness::evidence_with_unknown_exit(ctx.plan, &commands, success, stream_slice, &changes, state::now_secs())
        }
        None => freshness::evidence_with_output(ctx.plan, &commands, success, stream_slice, &changes, state::now_secs()),
    };
    if let Some(evidence) = evidence {
        state::append_session(ctx.state_dir, session_id, &SessionEntry::Evidence(evidence))?;
    }
    Ok(HookOutput::silent())
}

/// Evidence after a successful Bash call: when the command contains a test
/// command of a freshness rule, appends one `SessionEntry::Evidence`
/// (`success: true`; for a piped or masked run, what `tool_response.stdout`
/// and `stderr` show). Never blocks, prints nothing.
pub fn post_tool_use(ctx: &Ctx<'_>, input: &PostToolUseInput) -> anyhow::Result<HookOutput> {
    record_evidence(
        ctx,
        HookEventName::PostToolUse,
        &input.session_id,
        &input.cwd,
        &input.tool_name,
        &input.tool_input,
        PostResponse::Raw(input.tool_response.as_deref()),
        false,
    )
}

/// Evidence after a failed Bash call (`success: false`). Never blocks,
/// prints nothing.
pub fn post_tool_use_failure(
    ctx: &Ctx<'_>,
    input: &PostToolUseFailureInput,
) -> anyhow::Result<HookOutput> {
    record_evidence(
        ctx,
        HookEventName::PostToolUseFailure,
        &input.session_id,
        &input.cwd,
        &input.tool_name,
        &input.tool_input,
        PostResponse::Raw(None),
        true,
    )
}

/// User lines of one Stop, with the `warned` keys that mark them shown.
/// The keys are written only when the lines are (not with a block, whose
/// reason goes to the model), so a line held back by a block comes back.
#[derive(Default)]
struct Notices {
    lines: Vec<String>,
    keys: Vec<String>,
}

impl Notices {
    fn show(self, ctx: &Ctx<'_>, session_id: &str) -> HookOutput {
        for key in self.keys {
            let _ = state::append_session(ctx.state_dir, session_id, &SessionEntry::Warned { key });
        }
        user_output(ctx, session_id, self.lines)
    }
}

/// One deferral line per session and reason; the event is recorded with it.
#[allow(clippy::too_many_arguments)]
fn defer_once(
    ctx: &Ctx<'_>,
    session_id: &str,
    session: &SessionState,
    reason_key: &str,
    what: &str,
    reason: &str,
    ci: bool,
    notices: &mut Notices,
) {
    let key = format!("deferral:{reason_key}");
    if session.warned.contains(&key) {
        return;
    }
    // The event is logged once, whether or not the line can be shown now.
    let logged = format!("deferral-logged:{reason_key}");
    if !session.warned.contains(&logged)
        && state::append_session(ctx.state_dir, session_id, &SessionEntry::Warned { key: logged }).is_ok()
    {
        log_event(ctx, EventKind::Deferral, session_id, HookEventName::Stop, None, format!("{what}: {reason}"));
    }
    // An async handler cannot show the line; a later sync handler shows
    // (and records) it.
    if !ctx.quiet {
        notices.lines.push(render::render_deferral_line(what, reason, ci));
        notices.keys.push(key);
    }
}

/// The new session base, recorded, when `base` is no longer in HEAD's
/// history because the branch moved to other commits.
fn rebaseline(ctx: &Ctx<'_>, session_id: &str, base: &str, deadline: Instant) -> anyhow::Result<Option<String>> {
    if base.is_empty() {
        return Ok(None);
    }
    let head = git::head(ctx.root, deadline)?.unwrap_or_default();
    if head.is_empty()
        || base == head
        || git::is_ancestor(ctx.root, base, &head, deadline)?
        || git::rewritten_from(ctx.root, base, &head, deadline)?
    {
        return Ok(None);
    }
    state::append_session(
        ctx.state_dir,
        session_id,
        &SessionEntry::Rebase { base: head.clone(), ts: state::now_secs() },
    )?;
    Ok(Some(head))
}

/// Findings of the finish rules that a command of this call has to wait for
/// (`freshness::gated_commands`): the session's changes against its test
/// runs, as Stop judges them. It starts `git`, so the call gets the longer
/// `runtime::gate_deadline`; only a line with such a command pays for it.
///
/// When the changes cannot be read in time the command is let through with
/// a deferral in the log, since Stop still asks; a `fail_closed` rule turns
/// that into a deny.
pub(crate) fn gated_findings(
    ctx: &Ctx<'_>,
    session_id: &str,
    gated: &[(&Rule, usize)],
    commands: &[SimpleCommand],
) -> anyhow::Result<Vec<Finding>> {
    let asked = Instant::now();
    let deadline = crate::runtime::gate_deadline(ctx);
    let judged: anyhow::Result<Vec<Finding>> = (|| {
        let mut session = state::load_session(ctx.state_dir, session_id)?;
        let (record, just_read_head) = ensure_record(ctx, session_id, &mut session)?;
        let judge = |base: &str| -> anyhow::Result<Vec<Finding>> {
            let changes = git::session_changes_with(ctx.root, base, Some(record.started_ms()), &|_| false, Some(ctx.state_dir), deadline)?;
            Ok(freshness::evaluate_gated(gated, commands, &changes, &session.evidence))
        };
        // The runs so far were recorded against this base, so a run after a
        // rebase counts here, before the base moves.
        let found = judge(&record.base)?;
        if found.is_empty() || just_read_head {
            return Ok(found);
        }
        match rebaseline(ctx, session_id, &record.base, deadline)? {
            Some(head) => judge(&head),
            None => Ok(found),
        }
    })();
    crate::runtime::settle_gate(ctx, asked.elapsed());
    match judged {
        Err(e) if gated.iter().any(|(rule, _)| rule.fail_closed) => Err(e),
        Err(e) => {
            let (rule, index) = gated[0];
            let detail = format!("`{}` not held back: {e:#}", render::sanitize(&commands[index].text));
            log_event(ctx, EventKind::Deferral, session_id, HookEventName::PreToolUse, Some(&rule.id), detail);
            Ok(Vec::new())
        }
        found => found,
    }
}

/// The findings of the artifact rules in `judged`, commands aside, and why
/// they are not final, if they are not. `judged` is `changes`, or the files of
/// the session among them.
///
/// git is asked for more lines where a rule reads those of a file that is not
/// checked out, and where a line of an added file is a finding and the file
/// may have been moved: then only some of its lines are new. Only then, as it
/// may have to fetch files for the answer. Without one, all that was found
/// before stands, except that a line which may be an old one does not block.
fn artifact_findings(
    ctx: &Ctx<'_>,
    changes: &ChangeSet,
    judged: &ChangeSet,
    want_lines: git::WantLines<'_>,
    asked_before: bool,
) -> anyhow::Result<(Vec<Finding>, Option<String>)> {
    let mut found = artifact::evaluate_artifacts(ctx.plan, judged);
    let added = |path: &str| judged.files.iter().any(|f| f.status == FileStatus::Added && f.path == path);
    let may_be_old = |f: &Finding| changes.untold_moves > 0 && f.line.is_some() && f.path.as_deref().is_some_and(added);
    if !changes.lines_left_out && !found.iter().any(may_be_old) {
        return Ok((found, None));
    }
    let mut told = changes.clone();
    let deadline = if asked_before { ctx.deadline } else { crate::runtime::fetch_deadline(ctx) };
    match git::tell_lines(ctx.root, &mut told, want_lines, deadline) {
        Ok(()) => {
            if judged.files.len() < changes.files.len() {
                told.files.retain(|f| !f.pre_session);
            }
            Ok((artifact::evaluate_artifacts(ctx.plan, &told), None))
        }
        Err(e) if ctx.plan.has_fail_closed() => Err(e),
        Err(e) => {
            for f in found.iter_mut().filter(|f| may_be_old(f)) {
                f.level = f.level.min(Level::Warn);
                f.heuristic = true;
            }
            Ok((found, Some(format!("{e:#}"))))
        }
    }
}

/// The finish check: ensures a session record (writing a late one if
/// missing), computes the session changes, skips when the digest equals the
/// last Stop's and nothing blocked, evaluates artifact and freshness rules,
/// applies `stop::decide_stop`, records events and one `SessionEntry::Stop`
/// (plus `Warned` entries), and returns the block (exit 2, stderr), the
/// user lines (`systemMessage`), or silence. More than
/// `MAX_CHANGED_FILES_AT_STOP` changed files of the session's own: artifact
/// rules are skipped with one line; freshness rules are still decided.
pub fn stop(ctx: &Ctx<'_>, input: &StopInput) -> anyhow::Result<HookOutput> {
    arm_watchdog_if_needed(ctx.arm_watchdog(), HookEventName::Stop, ctx.harness, ctx.started());
    let session_id = &input.session_id;
    let mut session = state::load_session(ctx.state_dir, session_id)?;
    let (record, just_read_head) = ensure_record(ctx, session_id, &mut session)?;
    let mut notices = Notices::default();

    // Artifact rules are what `ratchet check --ci` evaluates later; a
    // deferral line names CI only when the plan has some.
    let ci_checks = ctx.plan.rules_of(Kind::Artifact).any(|r| r.level != Level::Shadow);

    // Re-baseline when the session base is no longer in HEAD's history
    // because the branch moved to other commits (rebase onto upstream,
    // pull, branch switch): the agent is not blamed for that range. When
    // HEAD's reflog shows the session rewrote its own commits instead
    // (`git commit --amend`, `git reset --soft` and a new commit), its
    // changes are still measured from the base, so the rewrite hides
    // nothing. When the reflog cannot tell, the base moves, as in 0.3.0.
    let mut base = record.base.clone();
    if !just_read_head {
        if let Some(head) = rebaseline(ctx, session_id, &base, ctx.deadline)? {
            base = head;
            defer_once(
                ctx,
                session_id,
                &session,
                "rebase",
                "commits before the branch moved",
                "the session base is no longer in the history",
                ci_checks,
                &mut notices,
            );
        }
    }

    // The changed lines are read by the rules with a line pattern only.
    let line_scopes: Vec<artifact::ScopeMatcher> = ctx
        .plan
        .rules_of(Kind::Artifact)
        .filter(|r| matches!(r.artifact(), Some(ArtifactCheck::Line(_))))
        .map(|r| artifact::ScopeMatcher::from_scope(&r.scope))
        .collect();
    let want_lines = |path: &str| line_scopes.iter().any(|scope| scope.matches(path));
    let changes = git::session_changes_with(ctx.root, &base, Some(record.started_ms()), &want_lines, Some(ctx.state_dir), ctx.deadline)?;
    // Freshness rules need only paths and change hashes, so they are
    // decided over any number of files. Artifact rules read lines and run
    // commands: over `MAX_CHANGED_FILES_AT_STOP` files they look at the
    // session's own files (work older than the session only ever warns),
    // and past the cap on those too they are skipped with one line.
    // A moved file is one change, also where it could not be told.
    let cap = ratchet_core::types::MAX_CHANGED_FILES_AT_STOP;
    let within_cap = |files: usize| files.saturating_sub(changes.untold_moves) <= cap;
    let session_files;
    let artifact_changes = if within_cap(changes.files.len()) {
        Some(&changes)
    } else {
        session_files = ChangeSet {
            base: changes.base.clone(),
            head: changes.head.clone(),
            files: changes.files.iter().filter(|f| !f.pre_session).cloned().collect(),
            untold_moves: changes.untold_moves,
            lines_left_out: changes.lines_left_out,
        };
        within_cap(session_files.files.len()).then_some(&session_files)
    };
    if artifact_changes.is_none() && ctx.plan.rules_of(Kind::Artifact).next().is_some() {
        defer_once(
            ctx,
            session_id,
            &session,
            "too-many-files",
            "artifact rules",
            &format!("more than {cap} changed files"),
            ci_checks,
            &mut notices,
        );
    }

    let digest = freshness::scope_digest(&changes, &[], &[]);
    let same_digest = session.last_stop_digest() == Some(digest.as_str());
    if same_digest {
        // Nothing changed since the last Stop. If that Stop left nothing
        // open (no warn or enforce finding), its result stands.
        let open = session.stops.last().is_some_and(|last| {
            last.blocked
                || last.rule_ids.iter().any(|id| ctx.plan.rule(id).is_some_and(|r| r.level != Level::Shadow))
        });
        if !open {
            return Ok(notices.show(ctx, session_id));
        }
    }

    let mut findings = Vec::new();
    let mut is_final = true;
    if let Some(artifact_changes) = artifact_changes {
        // The long wait for a fetch is for once in a session.
        let asked_before = session.warned.contains("deferral-logged:lines-to-fetch");
        let (found, open) = artifact_findings(ctx, &changes, artifact_changes, &want_lines, asked_before)?;
        findings.extend(found);
        if let Some(reason) = open {
            is_final = false;
            let what = "lines of files that git could not fetch";
            defer_once(ctx, session_id, &session, "lines-to-fetch", what, &reason, ci_checks, &mut notices);
        }
        findings.extend(evaluate_artifact_commands(ctx, session_id, artifact_changes));
    }
    findings.extend(freshness::evaluate_freshness(ctx.plan, &changes, &session.evidence));
    ratchet_core::types::sort_findings(&mut findings);

    // The block key of a rule comes from the changes in ITS scope: an edit
    // to README.md must not make an old tests-fresh finding block again.
    let mut rule_digests: BTreeMap<String, String> = BTreeMap::new();
    for finding in findings.iter().filter(|f| f.level == Level::Enforce) {
        if rule_digests.contains_key(&finding.rule_id) {
            continue;
        }
        let Some(rule) = ctx.plan.rule(&finding.rule_id) else { continue };
        let scoped = match rule.freshness() {
            Some(spec) => freshness::scope_digest(&changes, &spec.changed, &[]),
            None => freshness::scope_digest(&changes, &rule.scope.paths, &rule.scope.exclude),
        };
        rule_digests.insert(finding.rule_id.clone(), scoped);
    }

    // Count how many times each `(rule, scope_digest)` key has already blocked
    // in this session, and detect freshness keys that recorded new failing test
    // evidence since the last stop so we block up to `MAX_BLOCKS_PER_KEY` times
    // instead of letting the agent finish red on the 2nd stop.
    let mut block_counts: BTreeMap<String, usize> = BTreeMap::new();
    for s in session.stops.iter().filter(|s| s.blocked) {
        for key in &s.block_keys {
            *block_counts.entry(key.clone()).or_insert(0) += 1;
        }
    }
    let mut retry_keys: BTreeSet<String> = BTreeSet::new();
    let mut fail_evidence_markers: Vec<String> = Vec::new();
    if !ctx.quiet {
        for finding in findings.iter().filter(|f| f.level == Level::Enforce && f.kind == Kind::Freshness) {
            let scoped = rule_digests.get(&finding.rule_id).map(String::as_str).unwrap_or(digest.as_str());
            let key = format!("{}@{scoped}", finding.rule_id);
            let latest_for_scope = session
                .evidence
                .iter()
                .rev()
                .find(|e| e.digests.get(&finding.rule_id).map(String::as_str) == Some(scoped));
            if latest_for_scope.is_some_and(|e| !e.success) {
                let fail_count = session
                    .evidence
                    .iter()
                    .filter(|e| !e.success && e.digests.get(&finding.rule_id).map(String::as_str) == Some(scoped))
                    .count();
                let marker = format!("stop-fail-evidence:{key}:{fail_count}");
                if !session.warned.contains(&marker) {
                    retry_keys.insert(key);
                    fail_evidence_markers.push(marker);
                }
            }
        }
    }

    // `max_blocks: N` lets a finish rule block again for the same content.
    // An async handler cannot block, so it gets no limits.
    let mut max_blocks: BTreeMap<String, u8> = BTreeMap::new();
    if !ctx.quiet {
        for finding in findings.iter().filter(|f| f.level == Level::Enforce && f.kind == Kind::Freshness) {
            let limit = ctx.plan.rule(&finding.rule_id).and_then(|r| r.freshness()).map_or(1, |spec| spec.block_limit());
            if limit > 1 {
                max_blocks.insert(finding.rule_id.clone(), limit);
            }
        }
    }

    // The blocks of each `max_blocks` rule in the chain of continued Stops
    // this one belongs to: the records back to the last Stop that was not
    // continued by a block, that one included. Read only for a rule with
    // the key, from the session already loaded (O(Stops in the session)).
    let mut chain_blocks: BTreeMap<String, usize> = BTreeMap::new();
    if input.stop_hook_active && !max_blocks.is_empty() {
        for s in session.stops.iter().rev() {
            if s.blocked {
                for key in &s.block_keys {
                    let id = key.rsplit_once('@').map_or(key.as_str(), |(id, _)| id);
                    *chain_blocks.entry(id.to_owned()).or_insert(0) += 1;
                }
            }
            if !s.continued {
                break;
            }
        }
    }

    let mut decision = decide_stop_with_retries(
        &findings,
        &StopContext {
            // An async handler cannot block; it only observes.
            stop_hook_active: input.stop_hook_active || ctx.quiet,
            digest: &digest,
            rule_digests: &rule_digests,
            blocked_keys: &session.blocked_keys,
            warned: &session.warned,
            last_assistant_message: input.last_assistant_message.as_deref(),
            max_blocks: &max_blocks,
            chain_blocks: &chain_blocks,
        },
        &block_counts,
        &retry_keys,
    );
    let blocked = matches!(decision.outcome, StopOutcome::Block { .. });

    // Hits are recorded once per digest, plus the findings of a block.
    for finding in &findings {
        if !same_digest || (blocked && finding.level == Level::Enforce) {
            log_finding(ctx, session_id, HookEventName::Stop, finding);
        }
    }

    let rule_ids: BTreeSet<String> = findings.iter().map(|f| f.rule_id.clone()).collect();
    // The record carries the block key. If it cannot be written, the same
    // findings could block again, so the error fails open instead.
    state::append_session(
        ctx.state_dir,
        session_id,
        &SessionEntry::Stop(StopRecord {
            ts: state::now_secs(),
            // Without a digest the next Stop looks again, changes or not.
            digest: if is_final { digest.clone() } else { String::new() },
            rule_ids: rule_ids.into_iter().collect(),
            blocked,
            block_key: decision.block_key.clone(),
            block_keys: decision.block_keys.clone(),
            continued: input.stop_hook_active,
        }),
    )?;
    if blocked {
        for marker in fail_evidence_markers {
            let _ = state::append_session(ctx.state_dir, session_id, &SessionEntry::Warned { key: marker });
        }
    }
    if ctx.quiet {
        // Nothing is shown from an async handler, so nothing is used up.
        decision.newly_warned.clear();
        decision.user_lines.clear();
    }
    state::note_healthy(ctx.state_dir, &state::load_overrides(ctx.state_dir));

    match decision.outcome {
        // A block goes to the model on stderr; user lines cannot ride along,
        // so warn lines are not marked as shown and come back next time.
        StopOutcome::Block { message } => Ok(HookOutput::stop_block(&render::truncate_bytes(&message, STOP_MAX_BYTES))),
        StopOutcome::Allow => {
            for id in &decision.newly_warned {
                let _ = state::append_session(ctx.state_dir, session_id, &SessionEntry::Warned { key: id.clone() });
            }
            notices.lines.extend(decision.user_lines);
            Ok(notices.show(ctx, session_id))
        }
    }
}
