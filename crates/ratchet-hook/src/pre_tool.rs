//! `PreToolUse` evaluation: Bash commands, shell writes/reads, Write/Edit/Read
//! file tools, arbitrary `when: tool` rules, waivers, repeat-deny escalation,
//! and self-correction tracking.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;

use ratchet_core::types::{
    Decision, EventKind, Finding, HookEventName, HookOutput, Kind, Level, OpaquePolicy,
    PreToolUseInput, SessionEntry, SessionState, SimpleCommand, ToolCall, DENY_MAX_BYTES, POWERSHELL_TOOL,
    SEARCH_TOOLS,
};
use ratchet_core::branch::retain_on_branch;
use ratchet_core::{action, freshness, render};
use ratchet_io::branch::Checkouts;
use ratchet_io::{paths, state};
use serde::Deserialize;

use crate::runtime::{log_event, log_finding, user_output, Ctx, ToolExtra};
use crate::supports_native_ask;
use crate::tamper;

/// How many symlink aliases of a call's paths are tried against the
/// approvals on record (each try reads them). An approval recorded under a
/// later alias is not looked for: the call stays denied.
const MAX_ALIAS_TRIES: usize = 64;
use crate::translate::extract_write_content_from_value;

/// Builds an escalated denial reason on 2nd+ repeat attempt of the same
/// `(rule_id, subject)` in the same session, keeping the output within
/// `DENY_MAX_BYTES` and prominently surfacing the concrete `fix:` action.
fn escalate_deny_reason(
    finding: &Finding,
    tool_kind: &str,
    attempt: u32,
    base_reason: &str,
) -> String {
    let noun = match tool_kind {
        "write" => "write",
        "read" => "read",
        "tool" => "tool call",
        _ => "command",
    };
    let header = format!(
        "Blocked again (attempt #{attempt}) by {}. Do not retry this {noun}.",
        finding.rule_id
    );
    let fix = finding.fix.as_deref().map(render::sanitize).filter(|f| !f.is_empty());
    let combined = match &fix {
        Some(f) => format!("{header}\nfix: {f}\n{base_reason}"),
        None => format!("{header}\n{base_reason}"),
    };
    if combined.len() <= DENY_MAX_BYTES {
        return combined;
    }
    let mut compact = String::with_capacity(DENY_MAX_BYTES);
    compact.push_str(&header);
    match &fix {
        Some(f) => {
            compact.push_str("\nfix: ");
            compact.push_str(f);
        }
        None => {
            compact.push_str("\n  why    ");
            compact.push_str(&render::sanitize(&finding.message));
        }
    }
    compact.push_str("\nratchet: blocked by ");
    compact.push_str(&finding.rule_id);
    compact.push_str("\n  wrong? tell the user; they can run `ratchet approve` once or `ratchet wrong ");
    compact.push_str(&finding.rule_id);
    compact.push_str("`. Do not run it yourself.");
    render::truncate_bytes(&compact, DENY_MAX_BYTES)
}

fn is_gated_level(level: Level) -> bool {
    matches!(level, Level::Enforce | Level::Ask)
}

fn is_enforce_level(level: Level) -> bool {
    level == Level::Enforce
}

fn is_ask_level(level: Level) -> bool {
    level == Level::Ask
}

/// Ordered, deduplicated findings matching `predicate` for one `PreToolUse`
/// call (matching `action::decide_command_action`'s primary finding selection).
///
/// Takes a function pointer (`fn(Level) -> bool`) instead of `impl Fn` to avoid
/// monomorphizing the sort four times, and uses `sort_unstable_by` because
/// `(position, sort_key)` defines a total order before deduplication.
fn ordered_level_findings<'a>(
    findings: &'a [Finding],
    commands: &[SimpleCommand],
    predicate: fn(Level) -> bool,
) -> Vec<&'a Finding> {
    let position = |f: &Finding| {
        f.observed
            .as_deref()
            .and_then(|o| commands.iter().position(|c| c.text == o))
            .unwrap_or(usize::MAX)
    };
    let mut selected: Vec<&Finding> = findings.iter().filter(|f| predicate(f.level)).collect();
    selected.sort_unstable_by(|a, b| (position(a), a.sort_key()).cmp(&(position(b), b.sort_key())));
    selected.dedup_by(|b, a| a.rule_id == b.rule_id && a.observed == b.observed && a.path == b.path);
    selected
}

/// Zero-alloc borrow of the raw `tool_input` JSON slice directly from `raw_stdin`.
/// Called ONLY when `plan.has_tool_rules()` is true.
#[derive(Deserialize)]
struct RawToolInputOnly<'a> {
    #[serde(borrow, default)]
    tool_input: Option<&'a serde_json::value::RawValue>,
}

fn extract_raw_tool_input<'a>(extra: &'a ToolExtra<'a>) -> Cow<'a, str> {
    match extra {
        ToolExtra::RawStdin(raw_stdin) => {
            if raw_stdin.is_empty() {
                return Cow::Borrowed("{}");
            }
            let slice = serde_json::from_slice::<RawToolInputOnly<'_>>(raw_stdin)
                .ok()
                .and_then(|p| p.tool_input.map(serde_json::value::RawValue::get));
            Cow::Borrowed(slice.unwrap_or("{}"))
        }
        ToolExtra::Adapter { tool_input, .. } => match tool_input {
            Some(val) => Cow::Owned(serde_json::to_string(val).unwrap_or_else(|_| "{}".to_owned())),
            None => Cow::Borrowed("{}"),
        },
    }
}

/// Lazy extractor for write/edit payload content. Called ONLY when
/// `plan.has_write_content_rules()` is true (zero-alloc when false).
#[derive(Default, Deserialize)]
struct WriteContentPayload {
    #[serde(default)]
    tool_input: WriteContentInput,
}

#[derive(Default, Deserialize)]
struct WriteContentInput {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    new_string: Option<String>,
    #[serde(default)]
    new_source: Option<String>,
    #[serde(default)]
    edits: Vec<WriteEditItem>,
}

#[derive(Default, Deserialize)]
struct WriteEditItem {
    #[serde(default)]
    new_string: Option<String>,
}

fn extract_write_content(extra: &ToolExtra<'_>) -> Option<String> {
    match extra {
        ToolExtra::RawStdin(raw_stdin) => {
            if raw_stdin.is_empty() {
                return None;
            }
            let parsed = serde_json::from_slice::<WriteContentPayload>(raw_stdin).ok()?;
            let inp = parsed.tool_input;
            if let Some(c) = inp.content {
                return Some(c);
            }
            if let Some(s) = inp.new_string {
                return Some(s);
            }
            if let Some(s) = inp.new_source {
                return Some(s);
            }
            if !inp.edits.is_empty() {
                let joined: Vec<String> = inp.edits.into_iter().filter_map(|e| e.new_string).collect();
                if !joined.is_empty() {
                    return Some(joined.join("\n"));
                }
            }
            None
        }
        ToolExtra::Adapter { tool_input, write_content } => {
            if let Some(c) = write_content {
                return Some((*c).to_owned());
            }
            tool_input.and_then(extract_write_content_from_value)
        }
    }
}

/// Lexes a Bash command or relativises a write/read path, or evaluates tool rules,
/// records violations / warns / shadow hits in `events.jsonl`, and returns the
/// deny, the ask prompt, the warn `systemMessage` (once per session per rule,
/// plus the pending label), or silence. Unknown tools and shapes are allowed.
/// No children, no writes on a pass. Under Codex, a test call of a
/// `capture_exit` rule that passes with nothing to say is rewritten
/// (`codex::capture_exit`).
pub fn pre_tool_use(ctx: &Ctx<'_>, input: &PreToolUseInput) -> anyhow::Result<HookOutput> {
    ratchet_io::test_delay("RATCHET_TEST_PRE_TOOL_DELAY_MS");
    let mut flagged = false;
    let output = evaluate_pre_tool_use(ctx, input, &mut flagged)?;
    // A call a rule had something to say about (a warning shown earlier in
    // the session included) is never rewritten.
    if flagged {
        return Ok(output);
    }
    Ok(crate::codex::capture_exit(ctx, input, output))
}

/// `flagged` is set when a rule above `shadow` matched the call, whether or
/// not anything is shown for it.
fn evaluate_pre_tool_use(ctx: &Ctx<'_>, input: &PreToolUseInput, flagged: &mut bool) -> anyhow::Result<HookOutput> {
    let session_id = &input.session_id;
    let mut tool_call = ToolCall::from_hook_input(&input.tool_name, &input.tool_input);
    // Only Claude Code's `Grep` is read for its `path` (`SEARCH_TOOLS`): a
    // tool of that name in another harness stays a tool call.
    if ctx.harness != crate::Harness::Claude
        && matches!(&tool_call, ToolCall::Read { tool, .. } if SEARCH_TOOLS.contains(&tool.as_str()))
    {
        tool_call = ToolCall::Tool { tool: input.tool_name.clone() };
    }
    // A wildcard `--pattern @tool` handler (Claude Code `when: tool`) only
    // evaluates `ToolCall::Tool` so Bash/Write/Read handlers never double-fire.
    if ctx.pattern == Some("@tool") {
        match tool_call {
            ToolCall::Tool { .. } => {}
            // `PowerShell` is a shell call for its own handler. For this one
            // it stays a tool, so a `when: tool` rule that names it (say, to
            // turn the tool off) fires as it did before its commands were read.
            ToolCall::Bash { .. } if input.tool_name == POWERSHELL_TOOL => {
                tool_call = ToolCall::Tool { tool: input.tool_name.clone() };
            }
            // A `Grep` with a `path` is a read for its own handler, and a
            // tool here, as it was before its path was read.
            ToolCall::Read { .. } if SEARCH_TOOLS.contains(&input.tool_name.as_str()) => {
                tool_call = ToolCall::Tool { tool: input.tool_name.clone() };
            }
            _ => return Ok(HookOutput::silent()),
        }
    } else if ctx.pattern.is_none()
        && ctx.harness == crate::Harness::Claude
        && matches!(tool_call, ToolCall::Tool { .. })
        && SEARCH_TOOLS.contains(&input.tool_name.as_str())
    {
        // Claude Code's `Grep` handler is there for reads. A search with no
        // `path` is a tool call, which the `@tool` handler answers for.
        return Ok(HookOutput::silent());
    }
    let tool_kind = match &tool_call {
        ToolCall::Bash { .. } => "bash",
        ToolCall::Write { .. } => "write",
        ToolCall::Read { .. } => {
            if !ctx.plan.has_read_rules() {
                return Ok(HookOutput::silent());
            }
            "read"
        }
        ToolCall::Tool { .. } => {
            if !ctx.plan.has_tool_rules() {
                return Ok(HookOutput::silent());
            }
            "tool"
        }
        // An unknown tool or shape is allowed. It is not recorded as a
        // fail-open: a coalesced handler sees every call of a tool, and
        // counting those would trip the breaker on a healthy session.
        ToolCall::Other { .. } => {
            return Ok(HookOutput::silent());
        }
    };
    // Every repo-relative path alias a Write, Read, or Bash call names (as
    // typed and as resolved through symlinks) when symlink resolution yields
    // more than one in-repo target. Empty when no symlinks are involved.
    let mut path_aliases: Vec<String> = Vec::new();
    // Where the call's paths land through symbolic links, resolved once per
    // path and within one budget for the whole call: a number of filesystem
    // calls, and a share of the deadline (`runtime::resolve_paths_until`).
    let resolver = paths::Resolver::new(ctx.root).until(crate::runtime::resolve_paths_until(ctx.started()));
    let (findings, commands): (Vec<Finding>, Vec<SimpleCommand>) = match tool_call {
        ToolCall::Bash { command } => {
            let lexed = ratchet_shell::lex(&command);
            // Unconditionally prevent an agent from self-approving or disabling Ratchet guardrails.
            if ctx.pattern.is_none() || ctx.pattern == Some("ratchet") {
                if let Some(denied) = tamper::denial(&lexed, &command) {
                    return Ok(HookOutput::deny(&denied.reason()));
                }
            }
            // A handler started for `Bash(<program> *)` answers for that
            // program's commands only; the handlers of the other programs
            // in a compound command answer for theirs, so no finding is
            // reported (or logged) twice.
            let mut commands: Vec<SimpleCommand> = match ctx.pattern {
                Some(program) => lexed.commands.iter().filter(|c| c.program == program).cloned().collect(),
                None => lexed.commands.clone(),
            };
            let mut findings = action::evaluate_command(ctx.plan, &commands);
            // Gap 1: evaluate shell-based file writes (`> .env`, `tee`, `sed -i`, `cp`, `mv`, `rm`, etc.)
            // against unconditional `when: write` rules, as typed and as
            // resolved through symlinks (`echo x > alias` where `alias -> .env`).
            // Also expand `cp`/`mv` into existing directories (including symlinked
            // directories) without a trailing `/` (`cp foo.txt secrets` -> `secrets/foo.txt`).
            let cwd = if input.cwd.is_empty() { ctx.root } else { Path::new(&input.cwd) };
            ratchet_shell::expand_copy_move_dir_targets(&mut commands, |dest| {
                std::fs::metadata(cwd.join(dest)).is_ok_and(|m| m.is_dir())
            });
            let bash_aliases: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
            let record_aliases = |targets: &[String]| {
                if targets.len() > 1 {
                    let mut aliases = bash_aliases.borrow_mut();
                    for t in targets {
                        if !aliases.contains(t) {
                            aliases.push(t.clone());
                        }
                    }
                }
            };
            // Every target is resolved within the call's budget; past it
            // the rest are judged as typed, and the call as a whole below.
            let write_findings = action::evaluate_command_writes(ctx.plan, &commands, |raw| {
                let targets = resolver.targets(cwd, raw);
                record_aliases(&targets);
                targets
            });
            if !write_findings.is_empty() {
                findings.extend(write_findings);
                ratchet_core::types::sort_findings(&mut findings);
            }
            // Shell reads (`cat .env`, `grep KEY .env`, `source .env`,
            // `cmd < .env`) against `when: read` rules. Only when the plan
            // has one.
            if ctx.plan.has_read_rules() {
                let read_findings = action::evaluate_command_reads(ctx.plan, &commands, |raw| {
                    let targets = resolver.targets(cwd, raw);
                    record_aliases(&targets);
                    targets
                });
                if !read_findings.is_empty() {
                    findings.extend(read_findings);
                    ratchet_core::types::sort_findings(&mut findings);
                }
            }
            // Paths past the resolver's budget (its filesystem calls or its
            // time) were judged as typed only: one may be a link to a
            // protected file.
            if resolver.gave_up() {
                findings.extend(action::unresolved_paths_finding(ctx.plan, &command));
                ratchet_core::types::sort_findings(&mut findings);
            }
            path_aliases = bash_aliases.into_inner();
            // A rule that sets `on_opaque` itself is also asked about a
            // command behind a program the lexer does not follow.
            if ctx.pattern.is_none() {
                let behind = action::evaluate_behind_unknown_scripts(
                    ctx.plan,
                    &commands,
                    &ratchet_shell::reads_through,
                    &|word| ratchet_shell::normalize_program(word).into_owned(),
                    &|script| {
                        let lexed = ratchet_shell::lex(script);
                        action::ScriptRead { complete: !lexed.is_opaque(), commands: lexed.commands }
                    },
                );
                if !behind.is_empty() {
                    findings.extend(behind);
                    ratchet_core::types::sort_findings(&mut findings);
                }
            }
            // `on_branch` rules: only what acts on such a branch, judged over
            // the whole line, since it may switch first. Reads no file when
            // no finding is of such a rule.
            let checkouts = Checkouts::new(cwd, ctx.deadline);
            retain_on_branch(ctx.plan, &mut findings, &lexed.commands, &checkouts);
            // Finish rules that also come before a command (`before: git commit`).
            if ctx.pattern.is_none() {
                let gated = freshness::gated_commands(ctx.plan, &lexed.commands, &|cmd| checkouts.may_act_in(ctx.root, cmd));
                if !gated.is_empty() {
                    let stale = crate::stop::gated_findings(ctx, session_id, &gated, &lexed.commands)?;
                    if !stale.is_empty() {
                        findings.extend(stale);
                        ratchet_core::types::sort_findings(&mut findings);
                    }
                }
            }
            // Gap 2: opt-in `on_opaque` policy (`allow` | `ask` | `deny`).
            if lexed.is_opaque() && ctx.pattern.is_none() {
                let reasons: Vec<String> = lexed.opaque.iter().map(|o| format!("{o:?}")).collect();
                let reasons_str = reasons.join(", ");
                match ctx.plan.effective_opaque_policy() {
                    OpaquePolicy::Allow => {
                        // Only when some rule reads commands: the human-only
                        // guard also runs in plans that have none, and there
                        // nothing was missed.
                        let reads_commands = ctx
                            .plan
                            .rules_of(Kind::Action)
                            .any(|r| r.action().is_some_and(|a| !a.matcher.is_tool_match()));
                        if reads_commands && !findings.iter().any(|f| matches!(f.level, Level::Enforce | Level::Ask)) {
                            log_event(
                                ctx,
                                EventKind::Deferral,
                                session_id,
                                HookEventName::PreToolUse,
                                None,
                                format!("opaque command ({reasons_str})"),
                            );
                        }
                    }
                    OpaquePolicy::Ask => {
                        findings.push(action::opaque_finding(Level::Ask, &command, &reasons_str));
                        ratchet_core::types::sort_findings(&mut findings);
                    }
                    OpaquePolicy::Deny => {
                        findings.push(action::opaque_finding(Level::Enforce, &command, &reasons_str));
                        ratchet_core::types::sort_findings(&mut findings);
                    }
                }
            }
            (findings, commands)
        }
        ToolCall::Write { tool, file_path } => {
            let cwd = if input.cwd.is_empty() { ctx.root } else { Path::new(&input.cwd) };
            let mut findings = Vec::new();
            let mut seen_rules = BTreeSet::new();
            let write_targets = resolver.targets(cwd, &file_path);
            if write_targets.len() > 1 {
                path_aliases = write_targets.clone();
            }
            // Gap 6: pre-write content scan ONLY when the plan has `content_pattern` rules.
            let content = if ctx.plan.has_write_content_rules() {
                extract_write_content(ctx.tool_extra())
            } else {
                None
            };
            // Past the resolver's budget the path was judged as typed.
            if resolver.gave_up() {
                findings.extend(action::unresolved_path_finding(ctx.plan, &file_path));
            }
            for rel in &write_targets {
                let rel = rel.as_str();
                let mut target_findings = action::evaluate_write(ctx.plan, &tool, rel);
                if let Some(content) = &content {
                    target_findings.extend(action::evaluate_write_content(ctx.plan, &tool, rel, content));
                }
                // One handler per glob: the first matching glob of a
                // rule owns its finding.
                if let Some(glob) = ctx.pattern {
                    target_findings.retain(|f| {
                        ctx.plan.rule(&f.rule_id).and_then(|r| action::first_write_glob(r, rel)) == Some(glob)
                    });
                }
                for f in target_findings {
                    if seen_rules.insert(f.rule_id.clone()) {
                        findings.push(f);
                    }
                }
            }
            ratchet_core::types::sort_findings(&mut findings);
            (findings, Vec::new())
        }
        ToolCall::Read { tool, file_path } => {
            let cwd = if input.cwd.is_empty() { ctx.root } else { Path::new(&input.cwd) };
            // A read through a symlink names the link: judge the file it
            // resolves to as well.
            let mut findings = Vec::new();
            let mut seen_rules = BTreeSet::new();
            let read_targets = resolver.targets(cwd, &file_path);
            if read_targets.len() > 1 {
                path_aliases = read_targets.clone();
            }
            if resolver.gave_up() {
                findings.extend(action::unresolved_path_finding(ctx.plan, &file_path));
            }
            for rel in &read_targets {
                let mut target_findings = action::evaluate_read(ctx.plan, &tool, rel);
                if let Some(glob) = ctx.pattern {
                    target_findings.retain(|f| {
                        ctx.plan.rule(&f.rule_id).and_then(|r| action::first_read_glob(r, rel)) == Some(glob)
                    });
                }
                for f in target_findings {
                    if seen_rules.insert(f.rule_id.clone()) {
                        findings.push(f);
                    }
                }
            }
            ratchet_core::types::sort_findings(&mut findings);
            (findings, Vec::new())
        }
        ToolCall::Tool { tool } => {
            let raw_args = extract_raw_tool_input(ctx.tool_extra());
            let findings = action::evaluate_tool(ctx.plan, &tool, &raw_args);
            (findings, Vec::new())
        }
        ToolCall::Other { .. } => unreachable!(),
    };
    *flagged = findings.iter().any(|f| f.level != Level::Shadow);
    if findings.is_empty() {
        if !ctx.quiet {
            let _ = state::record_self_correction_if_pending(ctx.state_dir, session_id, tool_kind);
        }
        return Ok(user_output(ctx, session_id, Vec::new()));
    }

    // Check one-shot human waivers (`ratchet approve`) ONLY when waivers exist
    // and at least one Enforce/Ask finding would block or prompt.
    let mut findings = findings;
    let mut approval_lines: Vec<String> = Vec::new();
    let has_gated = findings.iter().any(|f| is_gated_level(f.level));
    if ctx.has_waivers && has_gated {
        let gated = ordered_level_findings(&findings, &commands, is_gated_level);
        let needed: Vec<(&str, &str, &str)> = gated
            .iter()
            .map(|f| {
                let (subject, kind) = action::approval_key(ctx.plan, f, tool_kind);
                (f.rule_id.as_str(), subject, kind)
            })
            .collect();
        let now = state::now_secs();
        let tool_use_id = input.tool_use_id.as_deref();
        let mut approved = state::consume_waiver_batch(ctx.state_dir, &needed, tool_use_id, now);
        if !approved && !path_aliases.is_empty() {
            // A write or read denied under its resolved path (`secrets/new.json`
            // or `.env`) may have been approved under the symlink alias the agent
            // typed (`cfg/new.json` or `src/alias.txt`), or the other way round.
            // An approval stands in for a finding only when both name the same
            // file AND carry the same approval kind (`read` vs `write` remain
            // strictly separate).
            // Each name resolved once, and at most `MAX_ALIAS_TRIES` aliases
            // tried, so a line with many aliased paths stays inside the
            // deadline; an approval under a later alias is not looked for.
            let aliases: Vec<(&str, Option<std::path::PathBuf>)> = path_aliases
                .iter()
                .take(MAX_ALIAS_TRIES)
                .map(|a| (a.as_str(), resolver.resolve_rel(a)))
                .collect();
            let subjects: Vec<Option<std::path::PathBuf>> = needed
                .iter()
                .map(|&(_, subject, kind)| (kind == "write" || kind == "read").then(|| resolver.resolve_rel(subject)).flatten())
                .collect();
            let same = |i: usize, alias: &(&str, Option<std::path::PathBuf>)| {
                let (_, subject, kind) = needed[i];
                (kind == "write" || kind == "read")
                    && (subject == alias.0
                        || subjects[i].as_ref().is_some_and(|p| alias.1.as_ref().is_some_and(|q| p.as_os_str() == q.as_os_str())))
            };
            for alias in &aliases {
                let by_alias: Vec<(&str, &str, &str)> = needed
                    .iter()
                    .enumerate()
                    .map(|(i, &(rule, subject, kind))| (rule, if same(i, alias) { alias.0 } else { subject }, kind))
                    .collect();
                if by_alias != needed && state::consume_waiver_batch(ctx.state_dir, &by_alias, tool_use_id, now) {
                    approved = true;
                    break;
                }
            }
            if !approved && needed.len() > 1 {
                let all_aliased: Vec<(&str, &str, &str)> = needed
                    .iter()
                    .enumerate()
                    .map(|(i, &(rule, subject, kind))| {
                        let replacement = aliases.iter().find(|a| a.0 != subject && same(i, a)).map(|a| a.0);
                        (rule, replacement.unwrap_or(subject), kind)
                    })
                    .collect();
                if all_aliased != needed && state::consume_waiver_batch(ctx.state_dir, &all_aliased, tool_use_id, now) {
                    approved = true;
                }
            }
        }
        if approved {
            let mut session_for_clear = if !ctx.quiet && state::has_pending_deny(ctx.state_dir, session_id) {
                state::load_session_for_call(ctx.state_dir, session_id).ok()
            } else {
                None
            };
            for (rule_id, subject, _) in &needed {
                log_event(
                    ctx,
                    EventKind::Approved,
                    session_id,
                    HookEventName::PreToolUse,
                    Some(rule_id),
                    (*subject).to_owned(),
                );
                if let Some(sess) = session_for_clear.as_mut() {
                    let norm = ratchet_core::types::normalize_deny_subject(subject);
                    sess.clear_pending_on_approval(rule_id, &norm);
                    let _ = state::append_session(
                        ctx.state_dir,
                        session_id,
                        &SessionEntry::Approved {
                            rule_id: (*rule_id).to_owned(),
                            subject: norm,
                            tool_kind: tool_kind.to_owned(),
                            ts: now,
                        },
                    );
                }
            }
            if let Some(sess) = &session_for_clear {
                state::clear_pending_deny_if_empty(ctx.state_dir, session_id, sess);
            }
            if let Some(&(rule_id, subject, _)) = needed.first() {
                approval_lines.push(format!(
                    "ratchet: allowed once via approval ({rule_id}): `{}`",
                    render::sanitize(subject)
                ));
            }
            findings.retain(|f| !is_gated_level(f.level));
        }
    }

    if findings.is_empty() {
        return Ok(user_output(ctx, session_id, approval_lines));
    }

    let has_warn = findings.iter().any(|f| f.level == Level::Warn);
    let has_enforce = findings.iter().any(|f| f.level == Level::Enforce);
    // Load the session file at most once, and only when needed (a warn line,
    // an enforce deny repeat check, or a pending deny awaiting self-correction).
    let pending = || !ctx.quiet && approval_lines.is_empty() && state::has_pending_deny(ctx.state_dir, session_id);
    // Nothing but warn lines, and only their ids to look up: a short list
    // says which were shown (`state::known_warned`).
    let only_warn = has_warn && !findings.iter().any(|f| is_gated_level(f.level)) && !pending();
    let warn_ids: BTreeSet<&str> =
        findings.iter().filter(|f| only_warn && f.level == Level::Warn).map(|f| f.rule_id.as_str()).collect();
    let known = if only_warn { state::known_warned(ctx.state_dir, session_id) } else { BTreeSet::new() };
    let mut session = if only_warn && warn_ids.iter().all(|id| known.contains(*id)) {
        SessionState { warned: known, ..SessionState::default() }
    } else if (has_warn || has_enforce || pending()) && state::session_exists(ctx.state_dir, session_id) {
        let session = state::load_session_for_call(ctx.state_dir, session_id).unwrap_or_default();
        state::note_warned(ctx.state_dir, session_id, warn_ids.into_iter().filter(|id| session.warned.contains(*id)));
        session
    } else {
        SessionState::default()
    };
    let decision = action::decide_command_action(&findings, &session.warned, &commands);
    for finding in &findings {
        log_finding(ctx, session_id, HookEventName::PreToolUse, finding);
    }
    if !ctx.quiet && matches!(decision, Decision::Deny { .. } | Decision::Ask { .. }) {
        let gated = ordered_level_findings(&findings, &commands, is_gated_level);
        let items: Vec<(&str, &str, &str)> = gated
            .iter()
            .map(|f| {
                let (subject, kind) = action::approval_key(ctx.plan, f, tool_kind);
                (f.rule_id.as_str(), subject, kind)
            })
            .collect();
        if let Some(last_logged) = findings.iter().rev().find(|f| is_gated_level(f.level)) {
            let last_detail = last_logged.path.as_deref().or(last_logged.observed.as_deref()).unwrap_or("");
            let _ = state::record_last_blocked(
                ctx.state_dir,
                session_id,
                input.tool_use_id.as_deref(),
                state::now_secs(),
                Some(&last_logged.rule_id),
                last_detail,
                &items,
            );
        }
    }
    Ok(match decision {
        Decision::Deny { reason } => {
            let mut final_reason = reason;
            if !ctx.quiet {
                let enforce = ordered_level_findings(&findings, &commands, is_enforce_level);
                let ts = state::now_secs();
                let mut primary_attempt = 1u32;
                for (idx, f) in enforce.iter().enumerate() {
                    let subject = f.path.as_deref().or(f.observed.as_deref()).unwrap_or("");
                    let norm = ratchet_core::types::normalize_deny_subject(subject);
                    let attempt = session.record_deny(&f.rule_id, &norm, tool_kind);
                    let _ = state::append_session(
                        ctx.state_dir,
                        session_id,
                        &SessionEntry::Deny {
                            rule_id: f.rule_id.clone(),
                            subject: norm,
                            tool_kind: tool_kind.to_owned(),
                            ts,
                        },
                    );
                    if idx == 0 {
                        primary_attempt = attempt;
                    }
                }
                if primary_attempt >= 2 {
                    if let Some(primary) = enforce.first() {
                        final_reason = escalate_deny_reason(primary, tool_kind, primary_attempt, &final_reason);
                    }
                }
            }
            HookOutput::deny(&render::truncate_bytes(&final_reason, DENY_MAX_BYTES))
        }
        Decision::Ask { reason } => {
            if supports_native_ask(ctx.harness) {
                HookOutput::ask(&render::truncate_bytes(&reason, DENY_MAX_BYTES))
            } else {
                let ask = ordered_level_findings(&findings, &commands, is_ask_level);
                let fallback = render::render_ask_fallback_all(&ask);
                HookOutput::deny(&render::truncate_bytes(&fallback, DENY_MAX_BYTES))
            }
        }
        // Not shown, so not used up: a handler the user sees warns later.
        Decision::Warn { .. } if ctx.quiet => HookOutput::silent(),
        Decision::Warn { mut lines } => {
            let newly: BTreeSet<&str> = findings
                .iter()
                .filter(|f| f.level == Level::Warn && !session.warned.contains(&f.rule_id))
                .map(|f| f.rule_id.as_str())
                .collect();
            for id in newly {
                let _ = state::append_session(ctx.state_dir, session_id, &SessionEntry::Warned { key: id.to_owned() });
            }
            if approval_lines.is_empty() && session.has_pending_correction(tool_kind) {
                session.mark_self_corrected(tool_kind);
                let _ = state::append_session(
                    ctx.state_dir,
                    session_id,
                    &SessionEntry::SelfCorrected { tool_kind: tool_kind.to_owned(), ts: state::now_secs() },
                );
                state::clear_pending_deny_if_empty(ctx.state_dir, session_id, &session);
            }
            approval_lines.append(&mut lines);
            user_output(ctx, session_id, approval_lines)
        }
        Decision::Allow => {
            if !ctx.quiet && approval_lines.is_empty() && session.has_pending_correction(tool_kind) {
                session.mark_self_corrected(tool_kind);
                let _ = state::append_session(
                    ctx.state_dir,
                    session_id,
                    &SessionEntry::SelfCorrected { tool_kind: tool_kind.to_owned(), ts: state::now_secs() },
                );
                state::clear_pending_deny_if_empty(ctx.state_dir, session_id, &session);
            }
            user_output(ctx, session_id, approval_lines)
        }
    })
}
