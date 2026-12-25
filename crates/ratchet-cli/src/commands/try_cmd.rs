//! `ratchet try`: dry-run a shell command, file write/read, or tool call.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use ratchet_core::types::{Finding, Kind, Level, OpaquePolicy, Plan, SimpleCommand};
use ratchet_core::{action, branch, freshness};
use ratchet_io::branch::Checkouts;
use ratchet_io::{paths, state};

use crate::commands::shared::{find_root, load, origin_label, personal_badge, plural};
use crate::style::{self, outln};

pub(crate) fn join_try_command(parts: &[String]) -> String {
    if parts.len() == 1 {
        return parts[0].clone();
    }
    parts.iter().map(|arg| shell_word(arg)).collect::<Vec<_>>().join(" ")
}

/// `arg` as the shell line has to spell it to mean `arg` again. A word that
/// is nothing but an operator (`&&`, `|`, `2>&1`) stays one, so that
/// `ratchet try a '&&' b` is two commands.
fn shell_word(arg: &str) -> String {
    let special = |c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '\\' | '$' | '`' | ';' | '#' | '|' | '&' | '<' | '>' | '(' | ')');
    if (!arg.is_empty() && !arg.contains(special)) || is_operator(arg) {
        return arg.to_owned();
    }
    // `NAME=value` before a command is an assignment only while its name is
    // not quoted.
    let value_at = arg.find('=').map_or(0, |at| at + 1);
    let is_name = |name: &str| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let (name, value) = arg.split_at(if arg[..value_at].strip_suffix('=').is_some_and(is_name) { value_at } else { 0 });
    format!("{name}'{}'", value.replace('\'', "'\\''"))
}

/// Is `word` a control operator or a redirection without its file: `||`,
/// `>>`, `2>`, `2>&1`?
fn is_operator(word: &str) -> bool {
    let after_fd = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let without_target = after_fd.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-');
    let operator = if without_target.ends_with(">&") || without_target.ends_with("<&") { without_target } else { after_fd };
    !operator.is_empty()
        && operator.chars().all(|c| matches!(c, '|' | '&' | '<' | '>' | '(' | ')'))
        && (after_fd.len() == word.len() || after_fd.starts_with(['<', '>']))
}

pub(crate) struct TryOptions<'a> {
    pub write: Option<&'a str>,
    pub content: Option<&'a str>,
    pub read: Option<&'a str>,
    pub tool: Option<&'a str>,
    pub args: Option<&'a str>,
    pub json: bool,
    pub command: &'a [String],
}

pub(crate) fn normalize_cli_path(root: &Path, cwd: &Path, raw: &str) -> String {
    paths::repo_relative(root, cwd, raw)
        .unwrap_or_else(|| raw.trim_start_matches("./").replace('\\', "/"))
}

/// The repo-relative paths a `--write` / `--read` argument names, as the
/// hook would see a tool call made from `cwd`: as typed, then as resolved
/// through symlinks. Never empty: a path outside the repository is kept as
/// written. True with them when the path leads through more links than
/// one hook call resolves, as the hook would find.
fn cli_path_targets(root: &Path, cwd: &Path, raw: &str) -> (Vec<String>, bool) {
    let resolver = paths::Resolver::new(root);
    let targets = resolver.targets(cwd, raw);
    let targets = if targets.is_empty() { vec![normalize_cli_path(root, cwd, raw)] } else { targets };
    (targets, resolver.gave_up())
}

/// Everything the `PreToolUse` hook would find in one shell line: command
/// rules, shell write targets against write rules, shell reads against read
/// rules, and the `on_opaque` policy. `ratchet try` prints it; `ratchet
/// approve <command>` approves exactly what it names.
pub(crate) fn shell_line_findings(
    plan: &Plan,
    compiled: &action::CompiledActionSet,
    root: &Path,
    cwd: &Path,
    cmd_str: &str,
) -> (Vec<Finding>, ratchet_shell::Lexed, Vec<String>) {
    let mut lexed = ratchet_shell::lex(cmd_str);
    ratchet_shell::expand_copy_move_dir_targets(&mut lexed.commands, |d| {
        let p = Path::new(d);
        if p.is_absolute() {
            p.is_dir()
        } else {
            cwd.join(p).is_dir()
        }
    });
    let mut findings = compiled.evaluate_command(&lexed.commands);
    let path_aliases = std::cell::RefCell::new(Vec::new());
    let collect = |targets: Vec<String>| -> Vec<String> {
        let mut aliases = path_aliases.borrow_mut();
        for t in &targets {
            if !aliases.contains(t) {
                aliases.push(t.clone());
            }
        }
        targets
    };
    // As the hook: one resolver for the line, with the hook's budget of
    // filesystem calls, for every target. The hook also stops at a share of
    // its deadline; that depends on the machine, and is not done here, so
    // what this names (and `approve` approves) is the same on every run.
    let resolver = paths::Resolver::new(root);
    findings.extend(action::evaluate_command_writes(plan, &lexed.commands, |raw| collect(resolver.targets(cwd, raw))));
    if plan.has_read_rules() {
        findings.extend(action::evaluate_command_reads(plan, &lexed.commands, |raw| {
            collect(resolver.targets(cwd, raw))
        }));
    }
    if resolver.gave_up() {
        findings.extend(action::unresolved_paths_finding(plan, cmd_str));
    }
    findings.extend(action::evaluate_behind_unknown_scripts(
        plan,
        &lexed.commands,
        &ratchet_shell::reads_through,
        &|word| ratchet_shell::normalize_program(word).into_owned(),
        &|script| {
            let lexed = ratchet_shell::lex(script);
            action::ScriptRead { complete: !lexed.is_opaque(), commands: lexed.commands }
        },
    ));
    branch::retain_on_branch(plan, &mut findings, &lexed.commands, &Checkouts::new(cwd, branch_deadline()));
    if lexed.is_opaque() {
        let opaque_level = match plan.effective_opaque_policy() {
            OpaquePolicy::Allow => None,
            OpaquePolicy::Ask => Some(Level::Ask),
            OpaquePolicy::Deny => Some(Level::Enforce),
        };
        if let Some(level) = opaque_level {
            let reasons: Vec<String> = lexed.opaque.iter().map(|o| format!("{o:?}")).collect();
            findings.push(action::opaque_finding(level, cmd_str, &reasons.join(", ")));
        }
    }
    ratchet_core::types::sort_findings(&mut findings);
    (findings, lexed, path_aliases.into_inner())
}

/// For the one repository format where the branch is asked of `git`.
fn branch_deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// A command of the line that a finish rule holds back (`before:`) while the
/// session has changes its tests have not passed on. Outside a session that
/// cannot be judged, so it is told, not decided.
pub(crate) struct Held {
    pub(crate) rule_id: String,
    pub(crate) level: Level,
    /// The command, as an approval names it.
    pub(crate) command: String,
    /// The test command it waits for.
    family: String,
}

pub(crate) fn held_commands(plan: &Plan, root: &Path, cwd: &Path, commands: &[SimpleCommand]) -> Vec<Held> {
    let checkouts = Checkouts::new(cwd, branch_deadline());
    freshness::gated_commands(plan, commands, &|cmd| checkouts.may_act_in(root, cmd))
        .into_iter()
        .map(|(rule, index)| Held {
            rule_id: rule.id.clone(),
            level: rule.level,
            command: commands[index].text.clone(),
            family: rule.freshness().and_then(|spec| spec.commands.first()).cloned().unwrap_or_default(),
        })
        .collect()
}

/// `ratchet try` on a line the hook's human-only guard blocks: the deny the
/// hook gives, whatever the rules say. Exit 1, as for an enforced rule.
fn print_human_only(cmd_str: &str, denied: &ratchet_hook::HumanOnlyDenial, json: bool) -> Result<i32> {
    const ID: &str = "human-only";
    if json {
        let doc = serde_json::json!({
            "version": 1,
            "mode": "command",
            "input": cmd_str,
            "decision": "deny",
            "findings": [{
                "rule_id": ID,
                "level": "enforce",
                "configured_level": "enforce",
                "origin": null,
                "locked": false,
                "overridden": false,
                "waived": false,
                "message": denied.why,
                "fix": null,
                "observed": denied.command,
                "source": "ratchet",
                "line": null,
            }],
            "freshness": [],
            "held": [],
        });
        crate::style::out_json(&doc)?;
    } else {
        outln!(
            "  {}  {}  {}",
            style::level_padded(Level::Enforce, 7),
            style::styled_pad(ID, ID.len(), style::bold),
            denied.why,
        );
        outln!(
            "{} (dry-run — would block tool call; command not executed; the human-only guard blocks `{}`, whatever the rules say)",
            style::err("deny"),
            ratchet_core::render::sanitize(&denied.command),
        );
    }
    Ok(1)
}

pub(crate) fn try_cmd(opts: TryOptions<'_>) -> Result<i32> {
    if opts.write.is_none() && opts.read.is_none() && opts.tool.is_none() && opts.command.is_empty() {
        bail!("specify a shell command, `--write <PATH>`, `--read <PATH>`, or `--tool <NAME>`");
    }
    let root = find_root()?;
    let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
    if opts.write.is_none() && opts.read.is_none() && opts.tool.is_none() {
        // The hook answers these before any rule, waiver or override.
        let cmd_str = join_try_command(opts.command);
        if let Some(denied) = ratchet_hook::human_only_denial(&cmd_str) {
            return print_human_only(&cmd_str, &denied, opts.json);
        }
    }
    let loaded = load(&root)?;
    let state_dir = paths::state_dir(&root);
    let overrides = state::load_overrides(&state_dir);
    let compiled = action::CompiledActionSet::new(&loaded.plan);

    let mut held: Vec<Held> = Vec::new();
    let (mode, input_str, findings, freshness_matches, path_aliases) = if let Some(raw_path) = opts.write {
        let (targets, gave_up) = cli_path_targets(&root, &cwd, raw_path);
        let rel = targets[0].clone();
        let mut findings: Vec<Finding> = Vec::new();
        if gave_up {
            findings.extend(action::unresolved_path_finding(&loaded.plan, raw_path));
        }
        for target in &targets {
            let mut found = compiled.evaluate_write("Write", target);
            if let Some(text) = opts.content {
                found.extend(action::evaluate_write_content(&loaded.plan, "Write", target, text));
            }
            for f in found {
                if !findings.iter().any(|have| have.rule_id == f.rule_id) {
                    findings.push(f);
                }
            }
        }
        ratchet_core::types::sort_findings(&mut findings);
        ("write", rel, findings, Vec::new(), targets)
    } else if let Some(raw_path) = opts.read {
        let (targets, gave_up) = cli_path_targets(&root, &cwd, raw_path);
        let rel = targets[0].clone();
        let mut findings: Vec<Finding> = Vec::new();
        if gave_up {
            findings.extend(action::unresolved_path_finding(&loaded.plan, raw_path));
        }
        for target in &targets {
            for f in action::evaluate_read(&loaded.plan, "Read", target) {
                if !findings.iter().any(|have| have.rule_id == f.rule_id) {
                    findings.push(f);
                }
            }
        }
        ratchet_core::types::sort_findings(&mut findings);
        ("read", rel, findings, Vec::new(), targets)
    } else if let Some(tool_name) = opts.tool {
        let raw_args = opts.args.unwrap_or("{}");
        let findings = action::evaluate_tool(&loaded.plan, tool_name, raw_args);
        ("tool", tool_name.to_owned(), findings, Vec::new(), Vec::new())
    } else {
        let cmd_str = join_try_command(opts.command);
        let (findings, lexed, path_aliases) = shell_line_findings(&loaded.plan, &compiled, &root, &cwd, &cmd_str);

        held = held_commands(&loaded.plan, &root, &cwd, &lexed.commands);

        let mut fresh = Vec::new();
        // As the hook records evidence: a run behind `cd` elsewhere is
        // narrowed, and a line that redefines the program is no run.
        let mut run_commands = lexed.commands.clone();
        ratchet_io::paths::settle_run_dirs(&root, &cwd, &mut run_commands);
        for rule in loaded.plan.rules_of(Kind::Freshness) {
            let Some(spec) = rule.freshness() else { continue };
            if freshness::redefines_family_program(&cmd_str, &spec.commands) {
                continue;
            }
            if let Some(run) = freshness::classify_test_run(&run_commands, &spec.commands) {
                let classification = if run.may_not_run {
                    "conditional test run (may not run)"
                } else if run.piped {
                    "piped test run (exit status masked; judged from output)"
                } else if run.masked {
                    "masked test run (exit status masked)"
                } else if run.scoped {
                    if spec.accept_scoped {
                        "scoped test run (accepted)"
                    } else {
                        "scoped test run (not a full run)"
                    }
                } else {
                    "full test run"
                };
                let counts_as_evidence = !run.masked && (!run.scoped || spec.accept_scoped);
                fresh.push((rule.id.clone(), run, classification, counts_as_evidence));
            }
        }
        ("command", cmd_str, findings, fresh, path_aliases)
    };

    let effective_level = |f: &Finding| -> Level {
        if overrides.wrong.contains(&f.rule_id) {
            Level::Shadow
        } else {
            f.level
        }
    };

    let now = state::now_secs();
    let tool_kind = match mode {
        "write" => "write",
        "read" => "read",
        "tool" => "tool",
        _ => "bash",
    };
    let is_waived = |f: &Finding| -> bool {
        let (subject, f_kind) = action::approval_key(&loaded.plan, f, tool_kind);
        let subject = if subject.is_empty() { input_str.as_str() } else { subject };
        if overrides.waivers.iter().any(|w| w.matches(&f.rule_id, subject, f_kind, now)) {
            return true;
        }
        if matches!(f_kind, "write" | "read") {
            for alias in &path_aliases {
                if paths::same_write_target(&root, subject, alias)
                    && overrides.waivers.iter().any(|w| w.matches(&f.rule_id, alias, f_kind, now))
                {
                    return true;
                }
            }
        }
        false
    };

    let enforce_count = findings.iter().filter(|f| effective_level(f) == Level::Enforce).count();
    let ask_count = findings.iter().filter(|f| effective_level(f) == Level::Ask).count();
    let warn_count = findings.iter().filter(|f| effective_level(f) == Level::Warn).count();
    let shadow_count = findings.iter().filter(|f| effective_level(f) == Level::Shadow).count();
    let unwaived_enforce = findings
        .iter()
        .filter(|f| effective_level(f) == Level::Enforce && !is_waived(f))
        .count();
    let unwaived_ask = findings
        .iter()
        .filter(|f| effective_level(f) == Level::Ask && !is_waived(f))
        .count();
    let decision = if unwaived_enforce > 0 {
        "deny"
    } else if unwaived_ask > 0 {
        "ask"
    } else if warn_count > 0 {
        "warn"
    } else if enforce_count > 0 || ask_count > 0 {
        "allow"
    } else if shadow_count > 0 {
        "shadow"
    } else {
        "allow"
    };

    if opts.json {
        let findings_json: Vec<serde_json::Value> = findings
            .iter()
            .map(|f| {
                let origin = origin_label(loaded.origins.get(&f.rule_id));
                let locked = loaded.plan.rule(&f.rule_id).is_some_and(|r| r.locked);
                serde_json::json!({
                    "rule_id": f.rule_id,
                    "level": effective_level(f).as_str(),
                    "configured_level": f.level.as_str(),
                    "origin": origin,
                    "locked": locked,
                    "overridden": overrides.wrong.contains(&f.rule_id),
                    "waived": is_waived(f),
                    "message": f.message,
                    "fix": f.fix,
                    "observed": f.observed,
                    "source": f.source,
                    "line": f.line,
                })
            })
            .collect();
        let freshness_json: Vec<serde_json::Value> = freshness_matches
            .iter()
            .map(|(rule_id, run, classification, counts)| {
                serde_json::json!({
                    "rule_id": rule_id,
                    "family": run.family,
                    "command": run.command,
                    "scoped": run.scoped,
                    "masked": run.masked,
                    "piped": run.piped,
                    "may_not_run": run.may_not_run,
                    "counts_as_evidence": counts,
                    "classification": classification,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "mode": mode,
            "input": input_str,
            "decision": decision,
            "findings": findings_json,
            "freshness": freshness_json,
            "held": held
                .iter()
                .map(|h| {
                    serde_json::json!({
                        "rule_id": h.rule_id,
                        "level": if overrides.wrong.contains(&h.rule_id) { Level::Shadow } else { h.level }.as_str(),
                        "command": h.command,
                        "until": h.family,
                    })
                })
                .collect::<Vec<_>>(),
        });
        crate::style::out_json(&doc)?;
    } else {
        let (target_noun, not_run) = match mode {
            "write" => ("file write", "file not modified"),
            "read" => ("file read", "file not read"),
            "tool" => ("tool call", "tool not invoked"),
            _ => ("tool call", "command not executed"),
        };
        if findings.is_empty() {
            outln!("{} (no rules matched) [dry-run — {not_run}]", style::ok("allow"));
        } else {
            let id_w = findings.iter().map(|f| f.rule_id.len()).max().unwrap_or(0);
            for f in &findings {
                let eff = effective_level(f);
                let locked = loaded.plan.rule(&f.rule_id).is_some_and(|r| r.locked);
                let badge = personal_badge(loaded.origins.get(&f.rule_id), locked);
                let badge_part = if badge.is_empty() {
                    String::new()
                } else {
                    format!(" {}", style::cyan(badge))
                };
                let note = if overrides.wrong.contains(&f.rule_id) {
                    " (disputed locally -> shadow)"
                } else if matches!(eff, Level::Enforce | Level::Ask) && is_waived(f) {
                    " (approved once via ratchet approve)"
                } else {
                    ""
                };
                outln!(
                    "  {}  {}  {}{badge_part}{note}",
                    style::level_padded(eff, 7),
                    style::styled_pad(&f.rule_id, id_w, style::bold),
                    f.message,
                );
                if let Some(fix) = &f.fix {
                    outln!("    {} {fix}", style::cyan("fix:"));
                }
            }
            let action_phrase = match decision {
                "deny" => format!("would block {target_noun}"),
                "ask" => format!("would prompt for approval on {target_noun}"),
                "warn" => format!("would warn on {target_noun}"),
                "shadow" => "would log silently in shadow".to_string(),
                "allow" => "allowed once via ratchet approve".to_string(),
                _ => "not executed".to_string(),
            };
            let decision_styled = match decision {
                "deny" => style::err(decision),
                "ask" | "warn" => style::warn(decision),
                "allow" => style::ok(decision),
                _ => style::dim(decision),
            };
            let ask_part = if ask_count > 0 { format!(" · {ask_count} ask") } else { String::new() };
            outln!(
                "{decision_styled} (dry-run — {action_phrase}; {not_run}; {} matched: {} enforce{ask_part} · {} warn · {} shadow)",
                plural(findings.len(), "rule", "rules"),
                enforce_count,
                warn_count,
                shadow_count,
            );
        }
        for (rule_id, run, classification, _) in &freshness_matches {
            outln!(
                "{} recognized as {classification} for {rule_id} (`{}`)",
                style::green("freshness:"),
                run.family
            );
        }
        for h in &held {
            let level = if overrides.wrong.contains(&h.rule_id) { Level::Shadow } else { h.level };
            outln!(
                "{} {} ({}): in a session, `{}` waits until `{}` has passed on the session's changes",
                style::green("before:"),
                h.rule_id,
                level.as_str(),
                ratchet_core::render::sanitize(&h.command),
                ratchet_core::render::sanitize(&h.family),
            );
        }
    }

    Ok(if unwaived_enforce > 0 { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_is_spelled_so_that_the_shell_reads_it_back() {
        for (word, spelled) in [
            ("npm", "npm"),
            ("*.rs", "*.rs"),
            ("", "''"),
            ("a b", "'a b'"),
            ("it's", "'it'\\''s'"),
            ("#12", "'#12'"),
            ("#", "'#'"),
            ("a|b", "'a|b'"),
            ("1|2", "'1|2'"),
            (">.env", "'>.env'"),
            (";", "';'"),
            ("A=x&y", "A='x&y'"),
            ("--a=x&y", "'--a=x&y'"),
            ("a b=c", "'a b=c'"),
            ("=&", "'=&'"),
        ] {
            assert_eq!(shell_word(word), spelled);
        }
        for operator in ["&&", "||", "|", "|&", "&", ">", ">>", "2>", "2>&1", ">&2", "2>&-", "&>", "<", "<<<", "(", ")"] {
            assert_eq!(shell_word(operator), operator);
        }
    }
}
