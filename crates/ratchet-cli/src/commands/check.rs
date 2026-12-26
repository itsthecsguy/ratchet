//! `ratchet check`: evaluate artifact rules over CI range, staged changes, or worktree.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use ratchet_core::artifact::CompiledArtifactSet;
use ratchet_core::types::{ArtifactCheck, ChangeSet, Finding, Kind, Level, Plan, Rule};
use ratchet_core::{artifact, render};
use ratchet_io::{git, paths, plan as plan_io};
use ratchet_syntax::weaken;

use crate::commands::fixtures::{run_fixtures, FixtureOutcome};
use crate::commands::shared::{common_git_dir, find_root, load, plural};
use crate::lint::baseline::{Baseline, BASELINE_FILE};
use crate::lint::gh_escape;
use crate::style::{self, outln};

const EXIT_CLEAN: i32 = 0;
const EXIT_FINDINGS: i32 = 1;
pub(crate) const EXIT_COULD_NOT_EVALUATE: i32 = 3;

pub(crate) fn check(ci: bool, staged: bool, json: bool, base: Option<&str>, head: Option<&str>) -> i32 {
    match check_inner(ci, staged, json, base, head) {
        Ok(code) => code,
        Err(e) => {
            style::errln!("ratchet check: could not evaluate: {e:#}");
            EXIT_COULD_NOT_EVALUATE
        }
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn is_zero_sha(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b == b'0')
}

/// Candidate base revisions, most specific first.
/// The variables a CI system names the target branch of a change in.
const TARGET_BRANCH_VARS: [&str; 3] =
    ["GITHUB_BASE_REF", "CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "BUILDKITE_PULL_REQUEST_BASE_BRANCH"];

/// The target branch of the change this CI job is for.
pub(crate) fn target_branch() -> Option<String> {
    TARGET_BRANCH_VARS.iter().find_map(|var| env_nonempty(var))
}

/// Whether a rule of `plan` runs a command of its own in `check --ci`.
pub(crate) fn runs_commands(plan: &Plan) -> bool {
    plan.rules_of(Kind::Artifact).any(|r| matches!(r.artifact(), Some(ArtifactCheck::Command(_))))
}

/// `runs_commands` for the rules at `rev`. So it is when they cannot be read.
pub(crate) fn may_run_commands(root: &Path, rev: &str, deadline: Instant) -> bool {
    let plan = Commit::new(root, rev, deadline).and_then(|commit| commit.load_plan());
    plan.map_or(true, |loaded| loaded.is_some_and(|l| runs_commands(&l.plan)))
}

/// Where the rules of the base are read when the merge-base has none: the
/// revision the merge-base was found from, then the target branch of the
/// change. The first is not always a tip. GitLab names the merge-base
/// itself (`CI_MERGE_REQUEST_DIFF_BASE_SHA`), and beside it the branch.
/// An explicit `--base` is the only place looked at.
fn tip_candidates(resolved: &str, explicit: Option<&str>) -> Vec<String> {
    let mut out = vec![resolved.to_owned()];
    if explicit.is_none() {
        for var in TARGET_BRANCH_VARS {
            if let Some(branch) = env_nonempty(var) {
                for tip in [format!("origin/{branch}"), branch] {
                    if !out.contains(&tip) {
                        out.push(tip);
                    }
                }
            }
        }
    }
    out
}

fn base_candidates(explicit: Option<&str>) -> Vec<String> {
    if let Some(b) = explicit {
        return vec![b.to_string()];
    }
    let mut out = Vec::new();
    if let Some(sha) = env_nonempty("CI_MERGE_REQUEST_DIFF_BASE_SHA") {
        out.push(sha);
    }
    for var in TARGET_BRANCH_VARS {
        if let Some(branch) = env_nonempty(var) {
            out.push(format!("origin/{branch}"));
            out.push(branch);
        }
    }
    for var in ["GITHUB_EVENT_BEFORE", "CI_COMMIT_BEFORE_SHA"] {
        if let Some(sha) = env_nonempty(var).filter(|s| !is_zero_sha(s.trim())) {
            out.push(sha);
        }
    }
    out.extend(["origin/HEAD", "origin/main", "origin/master", "main", "master"].map(String::from));
    out
}

fn short_rev(rev: &str) -> &str {
    if rev.len() >= 40 && rev.chars().all(|c| c.is_ascii_hexdigit()) {
        &rev[..12]
    } else {
        rev
    }
}

fn finding_to_json(f: &Finding) -> serde_json::Value {
    serde_json::json!({
        "rule_id": f.rule_id,
        "level": f.level.as_str(),
        "path": f.path,
        "line": f.line,
        "message": f.message,
        "observed": f.observed,
    })
}

fn finding_place(f: &Finding) -> String {
    match (&f.path, f.line) {
        (Some(p), Some(l)) => format!("{p}:{l}"),
        (Some(p), None) => p.clone(),
        _ => "-".to_string(),
    }
}

fn print_findings(findings: &[Finding], annotate: bool) {
    let id_w = findings.iter().map(|f| f.rule_id.len()).max().unwrap_or(0);
    let place_w = findings.iter().map(|f| finding_place(f).chars().count()).max().unwrap_or(0);
    for f in findings {
        let place = finding_place(f);
        let message = f.message.replace('\n', " ");
        outln!(
            "  {}  {}  {}  {}",
            style::level_padded(f.level, 7),
            style::styled_pad(&f.rule_id, id_w, style::bold),
            style::styled_pad(&place, place_w, style::dim),
            message,
        );
        if annotate {
            let command = match f.level {
                Level::Enforce => "error",
                Level::Ask | Level::Warn => "warning",
                Level::Shadow => "notice",
            };
            let mut props = Vec::new();
            if let Some(p) = &f.path {
                props.push(format!("file={}", gh_escape(p, true)));
            }
            if let Some(l) = f.line {
                props.push(format!("line={l}"));
            }
            props.push(format!("title={}", gh_escape(&format!("ratchet {} ({})", f.rule_id, f.level.as_str()), true)));
            style::annotation(&format!("::{command} {}::{}", props.join(","), gh_escape(&f.message, false)));
        }
    }
}

const DEFAULT_CMD_CHECK_TIMEOUT_SECS: u32 = 30;
const MAX_CMD_CHECK_TIMEOUT_SECS: u32 = 300;
const MAX_CMD_CHECK_OUTPUT: usize = 4096;
const MAX_CMD_SNIPPET_BYTES: usize = 240;

fn read_bounded(reader: &mut dyn Read, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < max {
                    let take = n.min(max - out.len());
                    out.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    out
}

fn format_cmd_snippet(stdout: &[u8], stderr: &[u8]) -> String {
    let pick = |raw: &[u8]| -> String {
        let text = String::from_utf8_lossy(raw);
        let clean = render::sanitize(&text);
        clean.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let err = pick(stderr);
    let out = pick(stdout);
    let combined = match (err.is_empty(), out.is_empty()) {
        (false, false) => format!("{err} | {out}"),
        (false, true) => err,
        (true, false) => out,
        (true, true) => return String::new(),
    };
    render::truncate_bytes(&combined, MAX_CMD_SNIPPET_BYTES)
}

/// Runs the `check: { command: ... }` rules, each for as long as its own
/// `timeout_secs` allows: the time the git calls of a check get does not
/// count here.
fn evaluate_command_checks(root: &Path, plan: &Plan, changes: &ChangeSet) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in plan.rules_of(Kind::Artifact) {
        let Some(ArtifactCheck::Command(check)) = rule.artifact() else { continue };
        let in_scope = if rule.scope.paths.is_empty() && rule.scope.exclude.is_empty() {
            true
        } else {
            changes.files.iter().any(|f| artifact::scope_matches(&rule.scope, &f.path))
        };
        if !in_scope {
            continue;
        }
        let timeout_secs = check.timeout_secs.unwrap_or(DEFAULT_CMD_CHECK_TIMEOUT_SECS).clamp(1, MAX_CMD_CHECK_TIMEOUT_SECS);
        let cmd_deadline = Instant::now() + Duration::from_secs(u64::from(timeout_secs));
        let mut cmd = if cfg!(windows) {
            let mut c = std::process::Command::new("cmd");
            c.arg("/C").arg(&check.command);
            c
        } else {
            let mut c = std::process::Command::new("sh");
            c.arg("-c").arg(&check.command);
            c
        };
        cmd.current_dir(root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                findings.push(command_check_finding(
                    rule,
                    format!("failed to run `{}`: {e}", check.command),
                    format!("{} (spawn error: {e})", check.command),
                ));
                continue;
            }
        };
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        if let Some(mut r) = child.stdout.take() {
            std::thread::spawn(move || {
                let _ = out_tx.send(read_bounded(&mut r, MAX_CMD_CHECK_OUTPUT));
            });
        } else {
            let _ = out_tx.send(Vec::new());
        }
        let (err_tx, err_rx) = std::sync::mpsc::channel();
        if let Some(mut r) = child.stderr.take() {
            std::thread::spawn(move || {
                let _ = err_tx.send(read_bounded(&mut r, MAX_CMD_CHECK_OUTPUT));
            });
        } else {
            let _ = err_tx.send(Vec::new());
        }

        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() < cmd_deadline => std::thread::sleep(Duration::from_millis(5)),
                Ok(None) => {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let drain_budget = Duration::from_millis(50);
        let stdout = out_rx.recv_timeout(drain_budget).unwrap_or_default();
        let stderr = err_rx.recv_timeout(drain_budget).unwrap_or_default();
        let snippet = format_cmd_snippet(&stdout, &stderr);

        if timed_out {
            let detail = if snippet.is_empty() {
                format!("timed out after {timeout_secs}s")
            } else {
                format!("timed out after {timeout_secs}s: {snippet}")
            };
            findings.push(command_check_finding(
                rule,
                detail.clone(),
                format!("{} ({detail})", check.command),
            ));
            continue;
        }
        let Some(status) = status else {
            findings.push(command_check_finding(
                rule,
                format!("failed while waiting for `{}`", check.command),
                format!("{} (wait error)", check.command),
            ));
            continue;
        };
        if status.success() {
            continue;
        }
        let exit_label = match status.code() {
            Some(code) => format!("exit {code}"),
            None => "killed by signal".to_string(),
        };
        let detail = if snippet.is_empty() {
            exit_label
        } else {
            format!("{exit_label}: {snippet}")
        };
        findings.push(command_check_finding(
            rule,
            detail.clone(),
            format!("{} ({detail})", check.command),
        ));
    }
    findings
}

fn command_check_finding(rule: &Rule, detail: String, observed: String) -> Finding {
    let base = rule.message.trim();
    let message = if base.is_empty() {
        detail
    } else {
        format!("{base} ({detail})")
    };
    Finding {
        rule_id: rule.id.clone(),
        kind: Kind::Artifact,
        level: rule.level,
        message,
        fix: rule.fix.clone(),
        source: rule.from.source.clone(),
        source_line: rule.from.line,
        quote: rule.from.quote.clone(),
        path: None,
        line: None,
        observed: Some(observed),
        heuristic: false,
        hidden_write: false,
    }
}

/// What the lint baseline at the head commit records that the one at the
/// base commit did not: `(what, declared)`. Recording a warning instead of
/// fixing it weakens `ratchet lint --strict` the way lowering a level
/// weakens a rule, so an entry added without a reason fails the check. A
/// baseline that is new in the range is reported for review, not failed:
/// that is how a repository starts using one.
fn baseline_weakenings(base: Option<&str>, head: Option<&str>) -> Vec<(String, bool)> {
    let Some(head) = head else { return Vec::new() };
    let head = match Baseline::parse(head) {
        Ok(baseline) => baseline,
        Err(e) => return vec![(format!("at the head commit cannot be read: {e:#}"), false)],
    };
    let Some(base) = base.and_then(|text| Baseline::parse(text).ok()) else {
        return if head.is_empty() {
            Vec::new()
        } else {
            vec![(format!("is added, recording {}", plural(head.len(), "warning", "warnings")), true)]
        };
    };
    head.added_since(&base)
        .into_iter()
        .map(|entry| {
            let more = if entry.count == 1 { String::new() } else { format!(" ({} times)", entry.count) };
            match &entry.reason {
                Some(reason) => (format!("records a new {} in {}{more}: {} (reason: {reason})", entry.code, entry.file, entry.message), true),
                None => (format!("records a new {} in {}{more}: {}", entry.code, entry.file, entry.message), false),
            }
        })
        .collect()
}

/// Prints the baseline weakenings, adds them to the JSON list and returns
/// how many are undeclared.
fn report_baseline_weakenings(items: &[(String, bool)], json: bool, annotate: bool, out: &mut Vec<serde_json::Value>) -> usize {
    let mut undeclared = 0;
    for (what, declared) in items {
        out.push(serde_json::json!({ "rule_id": null, "file": BASELINE_FILE, "what": what, "declared": declared }));
        if !declared {
            undeclared += 1;
        }
        if json {
            continue;
        }
        if *declared {
            outln!("  {} lint baseline {what} (for human review)", style::warn("no-weaken:"));
            if annotate {
                style::annotation(&format!("::notice file={BASELINE_FILE},title=ratchet lint baseline::{}", gh_escape(what, false)));
            }
        } else {
            outln!(
                "  {} lint baseline {what} without a recorded reason (fix the warning, or `ratchet baseline --reason \"...\"`)",
                style::err("no-weaken:")
            );
            if annotate {
                style::annotation(&format!(
                    "::error file={BASELINE_FILE},title=ratchet no-weaken::{}",
                    gh_escape(&format!("lint baseline {what} without a recorded reason"), false)
                ));
            }
        }
    }
    undeclared
}

/// A commit whose rules are read, with the list of its files: a file that is
/// in the list and cannot be read is an error, not a file that is not there.
struct Commit<'a> {
    root: &'a Path,
    rev: &'a str,
    tree: Vec<git::TreeFile>,
    deadline: Instant,
}

impl<'a> Commit<'a> {
    fn new(root: &'a Path, rev: &'a str, deadline: Instant) -> Result<Self> {
        Ok(Self { root, rev, tree: git::list_tree(root, rev, &[], deadline)?, deadline })
    }

    fn read(&self, path: &str) -> Result<Option<String>> {
        Ok(git::show_listed(self.root, &self.tree, path, self.deadline)?.and_then(|b| String::from_utf8(b).ok()))
    }

    fn load_plan(&self) -> Result<Option<plan_io::Loaded>> {
        // The text a rule quotes, by whatever path the rule gives. Without
        // it there is a note; the rule stays as it is.
        let read_source = |path: &str| {
            git::show_file(self.root, self.rev, path, self.deadline).ok().flatten().and_then(|b| String::from_utf8(b).ok())
        };
        plan_io::load_plan_at(self.root, self.rev, &self.tree, &read_source, self.deadline)
    }
}

fn check_inner(ci: bool, staged: bool, json: bool, base: Option<&str>, head: Option<&str>) -> Result<i32> {
    let root = find_root()?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let annotate = ci && !json && style::in_github_actions();
    if !json {
        // The report names files and quotes lines of the change under check.
        style::guard_report_in_actions();
    }

    if staged {
        return check_staged(&root, json, deadline);
    }
    if !ci {
        return check_worktree(&root, base, json, deadline);
    }

    let head = head.unwrap_or("HEAD");
    let mut merge_base = None;
    let mut tried = Vec::new();
    for candidate in base_candidates(base) {
        match git::merge_base(&root, &candidate, head, deadline) {
            Ok(mb) if !mb.trim().is_empty() => {
                merge_base = Some((candidate, mb.trim().to_string()));
                break;
            }
            _ => tried.push(candidate),
        }
    }
    let Some((base_name, mb)) = merge_base else {
        let shallow_hint = if common_git_dir(&root).join("shallow").exists() {
            " (this is a shallow clone: set `fetch-depth: 0` in actions/checkout)"
        } else {
            " (in CI shallow clones, set `fetch-depth: 0` in actions/checkout)"
        };
        bail!("no base revision found (tried {}); pass --base <rev>{shallow_hint}", tried.join(", "));
    };
    // The commit before a push may be older than a shallow clone goes back.
    // Where no other candidate is older than the commit under check, there is
    // no range to look at: that is an error, not a clean result.
    if let Some(before) = env_nonempty("GITHUB_EVENT_BEFORE").filter(|before| tried.contains(before)) {
        if git::is_shallow_repo(&root) && git::is_ancestor(&root, head, &mb, deadline)? {
            bail!(
                "{} (GITHUB_EVENT_BEFORE) is not in this shallow clone, and {base_name} is the commit under check: set `fetch-depth: 0` in actions/checkout, or run `ratchet ci fetch` first",
                short_rev(before.trim())
            );
        }
    }

    let base_commit = Commit::new(&root, &mb, deadline).context("the rules at the base commit")?;
    let base_loaded = base_commit.load_plan().context("the rules at the base commit")?;
    let head_commit = Commit::new(&root, head, deadline).context("the rules at the head commit")?;
    let head_loaded = head_commit.load_plan();
    // After the plans: loading one fetches what a partial clone lacks of
    // `.ratchet`, and this would fetch each file by itself.
    let baseline_at_base = base_commit.read(BASELINE_FILE).context("the lint baseline at the base commit")?;
    let baseline_at_head = head_commit.read(BASELINE_FILE).context("the lint baseline at the head commit")?;
    let baseline_items = baseline_weakenings(baseline_at_base.as_deref(), baseline_at_head.as_deref());

    // A branch cut before the base had rules has none at its merge-base.
    // The rules it is held to are then the ones the base has now: taking
    // them from the head would let the range under check choose its own.
    let mut tip_loaded = None;
    if base_loaded.is_none() {
        for tip in tip_candidates(&base_name, base) {
            // A branch this clone does not have is no place to read rules.
            let known = tip == base_name
                || git::merge_base(&root, &tip, head, deadline).is_ok_and(|mb| !mb.trim().is_empty());
            if !known {
                continue;
            }
            let loaded = Commit::new(&root, &tip, deadline)
                .and_then(|commit| commit.load_plan())
                .with_context(|| format!("the rules at the tip of {tip}"))?;
            if let Some(loaded) = loaded {
                tip_loaded = Some((tip, loaded));
                break;
            }
        }
    }

    let (plan, base_origins, rules_from, warnings, head_for_weaken) = match (base_loaded, tip_loaded, head_loaded) {
        (Some(loaded), _, head_loaded) => {
            (loaded.plan, loaded.origins, "base commit".to_owned(), loaded.warnings, Some(head_loaded))
        }
        // Nothing is weakened here: the range starts where there were no
        // rules, and a merge brings in the base's own.
        (None, Some((tip, loaded)), _) => (
            loaded.plan,
            loaded.origins,
            format!("tip of {tip}: this range starts before the rules"),
            loaded.warnings,
            None,
        ),
        (None, None, Ok(Some(loaded))) => (
            loaded.plan,
            loaded.origins,
            "head commit: the rules are new in this range".to_owned(),
            loaded.warnings,
            None,
        ),
        (None, None, Err(e)) => return Err(e.context("the rules at the head commit")),
        (None, None, Ok(None)) => {
            // No rules, but the lint baseline is still held to no-weaken.
            let mut weakenings_json = Vec::new();
            if !json && baseline_items.is_empty() {
                outln!(
                    "ratchet check: no rules ({} or rule blocks) at {} or {}; nothing to check.",
                    paths::CHECKS_FILE,
                    short_rev(&mb),
                    head
                );
            } else if !json {
                outln!("{} {}..{} · no rules at either commit", style::bold("ratchet check:"), short_rev(&mb), short_rev(head));
            }
            let undeclared = report_baseline_weakenings(&baseline_items, json, annotate, &mut weakenings_json);
            if json {
                crate::style::out_json(&serde_json::json!({
                        "version": 1,
                        "mode": "ci",
                        "base": mb,
                        "head": head,
                        "findings": [],
                        "weakenings": weakenings_json,
                        "summary": { "enforce": 0, "warn": 0, "shadow": 0, "undeclared_weakenings": undeclared },
                    }))?;
            } else if !baseline_items.is_empty() {
                outln!("Result: 0 findings enforce · 0 warn · 0 shadow · {}", plural(undeclared, "undeclared weakening", "undeclared weakenings"));
            }
            return Ok(if undeclared > 0 { EXIT_FINDINGS } else { EXIT_CLEAN });
        }
    };

    let rules = CompiledArtifactSet::new(&plan);
    let changes = git::range_changes(&root, &mb, head, &rules, deadline)?;
    if !json {
        outln!(
            "{} {}..{} (base {}) · {} from the {} · {} changed",
            style::bold("ratchet check:"),
            short_rev(&mb),
            short_rev(head),
            base_name,
            plural(plan.rules_of(Kind::Artifact).count(), "artifact rule", "artifact rules"),
            rules_from,
            plural(changes.files.len(), "file", "files"),
        );
        for w in &warnings {
            outln!("  note: {}", ratchet_core::render::sanitize(&w.to_string()));
        }
    }

    let mut findings = rules.evaluate_changes(&changes);
    findings.extend(evaluate_command_checks(&root, &plan, &changes));
    ratchet_core::types::sort_findings(&mut findings);
    if !json {
        print_findings(&findings, annotate);
    }
    let enforce = findings.iter().filter(|f| f.level == Level::Enforce).count();
    let warn = findings.iter().filter(|f| matches!(f.level, Level::Warn | Level::Ask)).count();
    let shadow = findings.iter().filter(|f| f.level == Level::Shadow).count();

    let unevaluated: Vec<&str> = plan
        .rules
        .iter()
        .filter(|r| r.kind == Kind::Artifact && !r.is_supported() && r.level == Level::Enforce)
        .map(|r| r.id.as_str())
        .collect();

    let mut weakenings_json = Vec::new();
    let mut undeclared = report_baseline_weakenings(&baseline_items, json, annotate, &mut weakenings_json);
    if let Some(head_loaded) = head_for_weaken {
        let (head_plan, head_origins) = match head_loaded {
            Ok(None) => (None, BTreeMap::new()),
            Ok(Some(loaded)) => (Some(loaded.plan), loaded.origins),
            Err(e) => {
                if !json {
                    outln!("  {} the rules at the head commit do not load: {e:#}", style::err("no-weaken:"));
                    if annotate {
                        style::annotation(&format!(
                            "::error file={},title=ratchet no-weaken::the rules at the head commit do not load",
                            paths::CHECKS_FILE
                        ));
                    }
                }
                weakenings_json.push(serde_json::json!({
                    "rule_id": null,
                    "file": paths::CHECKS_FILE,
                    "what": format!("the rules at the head commit do not load: {e:#}"),
                    "declared": false,
                }));
                undeclared += 1;
                (Some(plan.clone()), BTreeMap::new())
            }
        };
        let origin_file = |rule_id: &str| -> &str {
            head_origins
                .get(rule_id)
                .or_else(|| base_origins.get(rule_id))
                .map_or(paths::CHECKS_FILE, |o| o.file())
        };
        let mut weakenings = weaken::weakenings(&plan, head_plan.as_ref());
        if let Some(head_plan) = &head_plan {
            for was in plan.rules.iter().filter(|r| r.level == Level::Enforce) {
                let Some(now) = head_plan.rule(&was.id) else { continue };
                if std::mem::discriminant(&now.spec) != std::mem::discriminant(&was.spec)
                    || (now.spec == was.spec && now.scope == was.scope)
                {
                    continue;
                }
                let mut probe = now.clone();
                probe.tests = was.tests.clone();
                if let FixtureOutcome::Ran { failures, .. } = run_fixtures(&probe) {
                    if let Some(lost) = failures.iter().find(|f| f.ends_with("expected a hit")) {
                        let what = lost.trim_end_matches(": expected a hit");
                        weakenings.push(weaken::Weakening {
                            rule_id: was.id.clone(),
                            what: format!("no longer catches a fixture it caught at the base commit ({what})"),
                            declared: now.demote_reason.is_some(),
                        });
                    }
                }
            }
            weakenings.sort_unstable();
        }
        for w in weakenings {
            let file = origin_file(&w.rule_id);
            weakenings_json.push(serde_json::json!({
                "rule_id": w.rule_id,
                "file": file,
                "what": w.what,
                "declared": w.declared,
            }));
            if w.declared {
                if !json {
                    outln!(
                        "  {} {} {} (declared with a reason; for human review)",
                        style::warn("no-weaken:"),
                        w.rule_id,
                        w.what
                    );
                    if annotate {
                        style::annotation(&format!(
                            "::notice file={},title=ratchet declared weakening::{}",
                            gh_escape(file, true),
                            gh_escape(&format!("{} {}", w.rule_id, w.what), false)
                        ));
                    }
                }
            } else {
                undeclared += 1;
                if !json {
                    outln!(
                        "  {} {} {} without a recorded reason (use `ratchet demote {} --reason \"...\"`)",
                        style::err("no-weaken:"),
                        w.rule_id,
                        w.what,
                        w.rule_id
                    );
                    if annotate {
                        style::annotation(&format!(
                            "::error file={},title=ratchet no-weaken::{}",
                            gh_escape(file, true),
                            gh_escape(&format!("{} {} without a recorded reason", w.rule_id, w.what), false)
                        ));
                    }
                }
            }
        }
    }

    if json {
        let doc = serde_json::json!({
            "version": 1,
            "mode": "ci",
            "base": mb,
            "head": head,
            "files_changed": changes.files.len(),
            "findings": findings.iter().map(finding_to_json).collect::<Vec<_>>(),
            "weakenings": weakenings_json,
            "summary": {
                "enforce": enforce,
                "warn": warn,
                "shadow": shadow,
                "undeclared_weakenings": undeclared,
            },
        });
        crate::style::out_json(&doc)?;
    } else {
        let enforce_s = plural(enforce, "finding", "findings");
        let enforce_part = if enforce > 0 { style::err(&format!("{enforce_s} enforce")) } else { format!("{enforce_s} enforce") };
        let weaken_s = plural(undeclared, "undeclared weakening", "undeclared weakenings");
        let weaken_part = if undeclared > 0 { style::err(&weaken_s) } else { weaken_s };
        outln!("Result: {enforce_part} · {warn} warn · {shadow} shadow · {weaken_part}");
    }
    if enforce > 0 || undeclared > 0 {
        return Ok(EXIT_FINDINGS);
    }
    if !unevaluated.is_empty() {
        style::errln!(
            "ratchet check: could not evaluate enforce rule(s) {}: their check type is not built in this version",
            unevaluated.join(", ")
        );
        return Ok(EXIT_COULD_NOT_EVALUATE);
    }
    Ok(EXIT_CLEAN)
}

/// `ratchet check --staged`: staged changes only (for git pre-commit hooks).
fn check_staged(root: &Path, json: bool, deadline: Instant) -> Result<i32> {
    let Some(loaded) = plan_io::load_plan(root)? else {
        if json {
            let doc = serde_json::json!({
                "version": 1,
                "mode": "staged",
                "files_changed": 0,
                "findings": [],
                "summary": { "enforce": 0, "warn": 0, "shadow": 0 },
            });
            crate::style::out_json(&doc)?;
        } else {
            outln!("ratchet check: no rules; nothing to check.");
        }
        return Ok(EXIT_CLEAN);
    };
    let rules = CompiledArtifactSet::new(&loaded.plan);
    let changes = git::staged_changes(root, &rules, deadline)?;
    let mut findings = rules.evaluate_changes(&changes);
    findings.extend(evaluate_command_checks(root, &loaded.plan, &changes));
    ratchet_core::types::sort_findings(&mut findings);
    let enforce = findings.iter().filter(|f| f.level == Level::Enforce).count();
    let warn = findings.iter().filter(|f| matches!(f.level, Level::Warn | Level::Ask)).count();
    let shadow = findings.iter().filter(|f| f.level == Level::Shadow).count();
    if json {
        let doc = serde_json::json!({
            "version": 1,
            "mode": "staged",
            "files_changed": changes.files.len(),
            "findings": findings.iter().map(finding_to_json).collect::<Vec<_>>(),
            "summary": { "enforce": enforce, "warn": warn, "shadow": shadow },
        });
        crate::style::out_json(&doc)?;
    } else {
        outln!(
            "{} staged changes · {} · {} staged",
            style::bold("ratchet check:"),
            plural(loaded.plan.rules_of(Kind::Artifact).count(), "artifact rule", "artifact rules"),
            plural(changes.files.len(), "file", "files"),
        );
        print_findings(&findings, false);
        let enforce_s = plural(enforce, "finding", "findings");
        let enforce_part = if enforce > 0 { style::err(&format!("{enforce_s} enforce")) } else { format!("{enforce_s} enforce") };
        outln!("Result: {enforce_part} · {warn} warn · {shadow} shadow");
    }
    Ok(if enforce > 0 { EXIT_FINDINGS } else { EXIT_CLEAN })
}

/// `ratchet check` without `--ci` or `--staged`: the working tree (and untracked files)
/// against `--base` (default `HEAD`), with the rules in the working tree.
fn check_worktree(root: &Path, base: Option<&str>, json: bool, deadline: Instant) -> Result<i32> {
    let loaded = load(root)?;
    let base = match base {
        Some(b) => b.to_string(),
        None => git::head(root, deadline)?.unwrap_or_default(),
    };
    let changes = git::session_changes(root, &base, None, deadline)?;
    let mut findings = artifact::evaluate_artifacts(&loaded.plan, &changes);
    findings.extend(evaluate_command_checks(root, &loaded.plan, &changes));
    ratchet_core::types::sort_findings(&mut findings);
    let enforce = findings.iter().filter(|f| f.level == Level::Enforce).count();
    let warn = findings.iter().filter(|f| matches!(f.level, Level::Warn | Level::Ask)).count();
    let shadow = findings.iter().filter(|f| f.level == Level::Shadow).count();
    if json {
        let doc = serde_json::json!({
            "version": 1,
            "mode": "worktree",
            "base": if base.is_empty() { None } else { Some(&base) },
            "files_changed": changes.files.len(),
            "findings": findings.iter().map(finding_to_json).collect::<Vec<_>>(),
            "summary": { "enforce": enforce, "warn": warn, "shadow": shadow },
        });
        crate::style::out_json(&doc)?;
    } else {
        outln!(
            "{} working tree against {} · {} · {} changed",
            style::bold("ratchet check:"),
            if base.is_empty() { "the empty tree" } else { short_rev(&base) },
            plural(loaded.plan.rules_of(Kind::Artifact).count(), "artifact rule", "artifact rules"),
            plural(changes.files.len(), "file", "files"),
        );
        print_findings(&findings, false);
        let enforce_s = plural(enforce, "finding", "findings");
        let enforce_part = if enforce > 0 { style::err(&format!("{enforce_s} enforce")) } else { format!("{enforce_s} enforce") };
        outln!("Result: {enforce_part} · {warn} warn · {shadow} shadow");
    }
    Ok(if enforce > 0 { EXIT_FINDINGS } else { EXIT_CLEAN })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_candidates_prefer_the_explicit_revision() {
        assert_eq!(base_candidates(Some("abc")), ["abc"]);
        let inferred = base_candidates(None);
        assert!(inferred.ends_with(&[
            "origin/HEAD".to_string(),
            "origin/main".into(),
            "origin/master".into(),
            "main".into(),
            "master".into()
        ]));
    }

    /// Each command rule has its own time: what the ones before it used does
    /// not shorten it, and the limit in the message is the one that ran out.
    #[cfg(unix)]
    #[test]
    fn a_command_rule_has_the_time_it_is_given() {
        let rule = |id: &str, run: &str, secs: u32| {
            format!(
                "  - id: {id}\n    kind: artifact\n    from: {{ source: \"pack:x\", quote: \"x\" }}\n    level: warn\n    \
                 check: {{ command: {{ run: \"{run}\", timeout_secs: {secs} }} }}\n    message: \"m\"\n"
            )
        };
        let text = format!(
            "ratchet: 1\nchecks:\n{}{}{}",
            rule("a", "sleep 30", 1),
            rule("b", "sleep 0.1", 30),
            rule("c", "sleep 30", 2)
        );
        let plan = ratchet_syntax::checks::parse_checks(text.as_bytes()).unwrap().plan;
        let started = Instant::now();
        let findings = evaluate_command_checks(&std::env::temp_dir(), &plan, &ChangeSet::default());
        let said: Vec<&str> = findings.iter().map(|f| f.message.as_str()).collect();
        assert_eq!(said, ["m (timed out after 1s)", "m (timed out after 2s)"]);
        assert!(started.elapsed() >= Duration::from_secs(3), "{:?}", started.elapsed());
    }

    #[test]
    fn github_escaping() {
        assert_eq!(gh_escape("a,b:c\n50%", true), "a%2Cb%3Ac%0A50%25");
        assert_eq!(gh_escape("a,b:c", false), "a,b:c");
    }

    #[test]
    fn short_rev_only_shortens_full_hashes() {
        assert_eq!(short_rev("0123456789abcdef0123456789abcdef01234567"), "0123456789ab");
        assert_eq!(short_rev("origin/main"), "origin/main");
    }
}
