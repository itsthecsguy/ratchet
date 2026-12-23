//! `ratchet show <id>`: one rule, whole: where it is, what it matches, what
//! it says, its examples and what it has done on this machine.

use std::path::Path;

use anyhow::Result;
use ratchet_core::render::sanitize;
use ratchet_core::skill::RuleOrigin;
use ratchet_core::types::{
    ActionMatch, ArtifactCheck, Event, Expect, Fixtures, Level, OpaquePolicy, Rule, RuleSpec, TraceStep,
};
use ratchet_io::{paths, state};

use crate::commands::shared::{
    event_kind_label, find_root, format_utc_ts, load, origin_label_or_sidecar, personal_badge, short_source, unknown_rule,
};
use crate::commands::status::aggregate_events;
use crate::style::{self, outln};

/// How many of a rule's latest events are listed.
const RECENT_EVENTS: usize = 5;

/// Where the rule is written: the file, and the line when it is known.
fn location(root: &Path, id: &str, origin: Option<&RuleOrigin>) -> (String, Option<u32>) {
    match origin {
        Some(RuleOrigin::Block { file, line } | RuleOrigin::User { file, line }) => (file.clone(), Some(*line)),
        _ => (paths::CHECKS_FILE.to_owned(), checks_file_line(root, id)),
    }
}

/// The 1-based line of `id: <id>` in checks.yaml.
fn checks_file_line(root: &Path, id: &str) -> Option<u32> {
    let text = std::fs::read_to_string(paths::checks_path(root)).ok()?;
    let at = text.lines().position(|line| {
        let entry = line.trim_start().trim_start_matches("- ").trim_start();
        entry.strip_prefix("id:").is_some_and(|value| {
            let value = value.split(" #").next().unwrap_or("").trim();
            value.trim_matches(['"', '\'']) == id
        })
    })?;
    u32::try_from(at + 1).ok()
}

fn action_when(m: &ActionMatch) -> &'static str {
    if m.is_path_write() {
        "a file is about to be written"
    } else if m.is_path_read() {
        "a file is about to be read"
    } else if m.is_tool_match() {
        "a tool is about to be called"
    } else {
        "a shell command is about to run"
    }
}

/// When the rule is asked, and what has to hold for it to answer: one
/// `(name, value)` per condition, named as in a rule block or checks.yaml.
fn conditions(rule: &Rule) -> (&'static str, Vec<(&'static str, String)>) {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    let mut list = |name, values: &[String]| {
        if !values.is_empty() {
            out.push((name, values.join(", ")));
        }
    };
    let when = match &rule.spec {
        RuleSpec::Action(a) => {
            let m = &a.matcher;
            list("program", &m.program);
            list("subcommand", &m.subcommand);
            list("flags", &m.flags);
            list("unless", &m.unless);
            list("on_branch", &m.on_branch);
            list("pattern", m.pattern.as_slice());
            list("write", &m.write);
            list("read", &m.read);
            list("tool", &m.tool);
            list("content", m.content_pattern.as_slice());
            action_when(m)
        }
        RuleSpec::Artifact(check) => {
            match check {
                ArtifactCheck::Line(line) => list("line", std::slice::from_ref(&line.pattern)),
                ArtifactCheck::Diff(diff) => {
                    let mut kinds = Vec::new();
                    if diff.modified_or_deleted {
                        kinds.push("modified or deleted".to_owned());
                    }
                    if diff.added {
                        kinds.push("added".to_owned());
                    }
                    list("file is", &kinds);
                }
                ArtifactCheck::Command(c) => list("command", std::slice::from_ref(&c.command)),
                ArtifactCheck::Unsupported { check_type } => list("check", std::slice::from_ref(check_type)),
            }
            "the agent finishes, and in `ratchet check`"
        }
        RuleSpec::Freshness(f) => {
            list("require", &f.commands);
            list("after", &f.changed);
            list("before", &f.before);
            if f.before.is_empty() {
                "the agent finishes"
            } else {
                "the agent finishes, or runs a command of `before`"
            }
        }
    };
    // A freshness rule's scope repeats `after`.
    if rule.freshness().is_none() {
        list("paths", &rule.scope.paths);
    }
    list("exclude", &rule.scope.exclude);
    (when, out)
}

/// The examples the rule must catch, and the ones it must let through.
fn examples(tests: &Fixtures) -> (Vec<String>, Vec<String>) {
    match tests {
        Fixtures::None => (Vec::new(), Vec::new()),
        Fixtures::Action { matching, no_match } => (matching.clone(), no_match.clone()),
        Fixtures::Snippets { invalid, valid } => (invalid.clone(), valid.clone()),
        Fixtures::Diff(cases) => split(cases.iter().map(|c| {
            let parts: Vec<String> = [("modified", &c.modified), ("deleted", &c.deleted), ("added", &c.added)]
                .iter()
                .filter(|(_, files)| !files.is_empty())
                .map(|(what, files)| format!("{what} {}", files.join(", ")))
                .collect();
            (c.expect, parts.join("; "))
        })),
        Fixtures::Trace(cases) => split(cases.iter().map(|c| {
            let steps: Vec<String> = c
                .trace
                .iter()
                .map(|step| match step {
                    TraceStep::Edit { path } => format!("edit {path}"),
                    TraceStep::Run { command, exit: 0 } => format!("run {command}"),
                    TraceStep::Run { command, exit } => format!("run {command} (exit {exit})"),
                    TraceStep::Stop => "stop".to_owned(),
                })
                .collect();
            (c.expect, steps.join(" -> "))
        })),
    }
}

fn split(cases: impl Iterator<Item = (Expect, String)>) -> (Vec<String>, Vec<String>) {
    let (mut bad, mut ok) = (Vec::new(), Vec::new());
    for (expect, text) in cases {
        match expect {
            Expect::Fail => bad.push(text),
            Expect::Pass => ok.push(text),
        }
    }
    (bad, ok)
}

fn effect(level: Level) -> &'static str {
    match level {
        Level::Shadow => "recorded, never shown",
        Level::Warn => "shown, never blocks",
        Level::Ask => "asks you first",
        Level::Enforce => "blocks",
    }
}

pub(crate) fn show(id: &str, json: bool) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    let rule = loaded.plan.rule(id).ok_or_else(|| unknown_rule(&loaded.plan, id))?;
    let origin = loaded.origins.get(id);
    let (file, line) = location(&root, id, origin);
    let (when, conditions) = conditions(rule);
    let (bad, ok) = examples(&rule.tests);
    let scenarios: Vec<&str> =
        loaded.scenarios.iter().filter(|s| s.rules.iter().any(|r| r == id)).map(|s| s.name.as_str()).collect();

    let state_dir = paths::state_dir(&root);
    let muted = state::load_overrides(&state_dir).wrong.contains(id);
    let events: Vec<Event> = state::read_events(&state_dir)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.rule_id.as_deref() == Some(id))
        .collect();
    let hits = aggregate_events(&events).hits.remove(id).unwrap_or_default();
    let recent: Vec<&Event> = events.iter().rev().take(RECENT_EVENTS).collect();

    if json {
        let suggest = rule.action().map(|a| &a.suggest).filter(|s| !s.is_empty());
        return crate::style::out_json(&serde_json::json!({
            "version": 1,
            "id": rule.id,
            "level": rule.level.as_str(),
            "max_level": rule.max_level.map(Level::as_str),
            "kind": rule.kind.as_str(),
            "origin": origin_label_or_sidecar(origin),
            "locked": rule.locked,
            "supported": rule.is_supported(),
            "wrong_override": muted,
            "file": file,
            "line": line,
            "source": { "file": rule.from.source, "line": rule.from.line, "quote": rule.from.quote },
            "conditions": conditions
                .iter()
                .map(|(name, value)| serde_json::json!({ "name": name, "value": value }))
                .collect::<Vec<_>>(),
            "message": rule.message,
            "fix": rule.fix,
            "suggest": suggest,
            "demote_reason": rule.demote_reason,
            "fail_closed": rule.fail_closed,
            "on_opaque": rule.on_opaque.as_str(),
            "examples": { "bad": bad, "ok": ok },
            "scenarios": scenarios,
            "hits": {
                "blocked": hits.blocked,
                "asked": hits.asked,
                "approved": hits.approved,
                "warned": hits.warned,
                "would_block": hits.would_block,
                "disputed": hits.disputed,
            },
            "recent": recent
                .iter()
                .map(|e| serde_json::json!({ "ts": e.ts, "kind": event_kind_label(e.kind), "detail": e.detail }))
                .collect::<Vec<_>>(),
        }))
        .map(|()| 0)
        .map_err(Into::into);
    }

    // The text quotes the rule, which a pull request can write.
    crate::style::guard_report_in_actions();
    let badge = personal_badge(origin, rule.locked);
    let badge = if badge.is_empty() { String::new() } else { format!("  {}", style::cyan(badge)) };
    outln!(
        "{}  {} ({}){badge}",
        style::bold(&rule.id),
        style::level_padded(rule.level, 0),
        effect(rule.level),
    );
    let field = |name: &str, value: &str| outln!("  {}  {}", style::styled_pad(name, 10, style::dim), sanitize(value));
    field("defined", &short_source(&file, line));
    if !rule.from.quote.is_empty() {
        let from = short_source(&rule.from.source, rule.from.line);
        field("from", &format!("\"{}\" ({from})", rule.from.quote));
    }
    if muted {
        field("muted", &format!("shadow on this machine (`ratchet wrong`); `ratchet promote {id}` withdraws it"));
    }
    if !rule.is_supported() {
        field("note", "this build does not evaluate this check, so it never runs");
    }
    field("when", when);
    for (name, value) in &conditions {
        field(name, value);
    }
    field("says", &rule.message);
    if let Some(fix) = &rule.fix {
        field("fix", fix);
    }
    if let Some(action) = rule.action() {
        for (program, template) in &action.suggest {
            field("instead", &if program == "*" { template.clone() } else { format!("{program}: {template}") });
        }
    }
    if rule.on_opaque != OpaquePolicy::Allow {
        field("on_opaque", rule.on_opaque.as_str());
    }
    if rule.fail_closed {
        field("fail_closed", "true");
    }
    if let Some(cap) = rule.max_level {
        field("max_level", cap.as_str());
    }
    if let Some(reason) = &rule.demote_reason {
        field("demoted", reason);
    }
    for text in &bad {
        field("bad", text);
    }
    for text in &ok {
        field("ok", text);
    }
    if bad.is_empty() && ok.is_empty() {
        field("examples", "none; add a `bad:` and an `ok:` line so `ratchet lint` can test it");
    }
    if !scenarios.is_empty() {
        field("scenarios", &scenarios.join(", "));
    }
    let counts: Vec<String> = [
        (hits.blocked, "blocked"),
        (hits.asked, "asked"),
        (hits.approved, "approved"),
        (hits.warned, "warned"),
        (hits.would_block, "would-block"),
        (hits.disputed, "disputed"),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, what)| format!("{n} {what}"))
    .collect();
    field("hits", &if counts.is_empty() { "none on this machine".to_owned() } else { counts.join(" · ") });
    for e in &recent {
        let detail: String = e.detail.chars().take(100).collect();
        outln!("    {}  {:9}  {}", style::dim(&format_utc_ts(e.ts)), event_kind_label(e.kind), sanitize(&detail));
    }
    Ok(0)
}
