//! Shared helpers used across CLI subcommand modules.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use ratchet_core::skill::RuleOrigin;
use ratchet_core::types::{Event, EventKind, Level, Plan, Rule};
use ratchet_io::{backtest, paths, plan as plan_io, skills, state};
use ratchet_syntax::{checks, skill};

use crate::catalogue::{self, LeftAsProse, Proposal};
use crate::commands::fixtures::{run_fixtures, FixtureOutcome};
use crate::detect;
use crate::style::{self, outln};

/// Session files older than this are pruned by CLI commands.
pub(crate) const SESSION_MAX_AGE_DAYS: u64 = 14;
/// Left-as-prose comments written into `checks.yaml`.
pub(crate) const MAX_PROSE_COMMENTS: usize = 30;

/// How long `ratchet init` and `ratchet setup` read git history for.
const ONBOARDING_GIT_SECS: u64 = 5;

/// What `ratchet init` and `ratchet setup` look at to say what the rules
/// would have caught.
pub(crate) fn onboarding_backtest(root: &Path, rules: &[Rule]) -> backtest::BacktestReport {
    let opts = backtest::BacktestOptions { timeout: Duration::from_secs(ONBOARDING_GIT_SECS), ..Default::default() };
    backtest::run_backtest(root, rules, &opts)
}

/// Said where `onboarding_backtest` did not get to the end: without it the
/// counts read as if there were no more history.
pub(crate) fn stopped_early_note(report: &backtest::BacktestReport) -> Option<String> {
    report.commits_out_of_time.then(|| {
        format!(
            "Note: stopped after {}: reading the history took longer than {ONBOARDING_GIT_SECS} seconds. `ratchet audit` reads for longer.",
            plural(report.commits_scanned, "commit", "commits"),
        )
    })
}

pub(crate) fn find_root() -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    paths::repo_root(&cwd).ok_or_else(|| {
        anyhow!("not inside a git repository (no .git found above {})", cwd.display())
    })
}

pub(crate) fn load(root: &Path) -> Result<plan_io::Loaded> {
    plan_io::load_plan(root)?.ok_or_else(|| {
        anyhow!(
            "no rules here: no {} and no ```rule block in CLAUDE.md, AGENTS.md, GEMINI.md, \
             .claude/rules/*.md, .agents/rules/*.md, .agent/rules/*.md or a SKILL.md; \
             run `ratchet init` first, or add a rule block",
            paths::CHECKS_FILE
        )
    })
}

pub(crate) fn parse_level(s: &str) -> Result<Level> {
    Level::parse(s).ok_or_else(|| anyhow!("unknown level `{s}` (shadow, warn, ask, enforce)"))
}

/// The most ids `unknown_rule` lists.
const MAX_LISTED_IDS: usize = 20;

/// The rule id that was probably meant: the nearest one in spelling, or the
/// only one that `id` is a part of (`pnpm` for `pnpm-only`).
pub(crate) fn meant_rule<'a>(plan: &'a Plan, id: &str) -> Option<&'a str> {
    if let Some(near) = crate::lint::nearest(id, plan.rules.iter().map(|r| &r.id)) {
        return Some(near);
    }
    if id.chars().count() < 3 {
        return None;
    }
    let mut holding = plan.rules.iter().filter(|r| r.id.contains(id));
    match (holding.next(), holding.next()) {
        (Some(only), None) => Some(&only.id),
        _ => None,
    }
}

pub(crate) fn unknown_rule(plan: &Plan, id: &str) -> anyhow::Error {
    if let Some(near) = meant_rule(plan, id) {
        return anyhow!("no check named `{id}`. Did you mean `{near}`? (`ratchet status --all` lists every check)");
    }
    let mut ids: Vec<&str> = plan.rules.iter().map(|r| r.id.as_str()).collect();
    ids.sort_unstable();
    let more = ids.len().saturating_sub(MAX_LISTED_IDS);
    ids.truncate(MAX_LISTED_IDS);
    let more = if more > 0 { format!(" and {more} more (`ratchet status --all`)") } else { String::new() };
    anyhow!("no check named `{id}`. Known checks: {}{more}", ids.join(", "))
}

pub(crate) fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

pub(crate) fn short_source(source: &str, line: Option<u32>) -> String {
    match line {
        Some(n) => format!("{source}:{n}"),
        None => source.to_string(),
    }
}

pub(crate) fn print_warnings(warnings: &[checks::Diagnostic]) {
    for w in warnings {
        outln!("{} {}", style::yellow("note:"), ratchet_core::render::sanitize(&w.to_string()));
    }
}

pub(crate) fn origin_label(origin: Option<&RuleOrigin>) -> Option<&'static str> {
    match origin {
        Some(RuleOrigin::Sidecar) => Some("sidecar"),
        Some(RuleOrigin::Block { .. }) => Some("inline"),
        Some(RuleOrigin::User { .. }) => Some("personal"),
        None => None,
    }
}

pub(crate) fn origin_label_or_sidecar(origin: Option<&RuleOrigin>) -> &'static str {
    origin_label(origin).unwrap_or("sidecar")
}

pub(crate) fn personal_badge(origin: Option<&RuleOrigin>, locked: bool) -> &'static str {
    if origin.is_some_and(RuleOrigin::is_user) {
        if locked {
            "[personal, locked]"
        } else {
            "[personal]"
        }
    } else if locked {
        "[locked]"
    } else {
        ""
    }
}

pub(crate) fn parse_duration_secs(spec: &str) -> Result<u64> {
    let s = spec.trim();
    if s.len() < 2 {
        bail!("invalid duration `{spec}` (expected e.g. 30m, 24h, 7d, 2w)");
    }
    let (num, unit) = s.split_at(s.char_indices().next_back().map_or(0, |(at, _)| at));
    let n: u64 = num
        .parse()
        .map_err(|_| anyhow!("invalid duration `{spec}` (expected e.g. 30m, 24h, 7d, 2w)"))?;
    let mult: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => bail!("invalid duration unit `{unit}` in `{spec}` (use s, m, h, d, or w)"),
    };
    n.checked_mul(mult).ok_or_else(|| anyhow!("duration `{spec}` is too large"))
}

pub(crate) fn format_utc_ts(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    // Howard Hinnant's civil-from-days algorithm (UTC). `secs` is not
    // negative, so `z` is not either, and the era needs no rounding down.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}Z")
}

pub(crate) fn event_kind_label(kind: EventKind) -> &'static str {
    match kind {
        EventKind::Violation => "violation",
        EventKind::Ask => "ask",
        EventKind::Warn => "warn",
        EventKind::ShadowHit => "shadow",
        EventKind::Approved => "approved",
        EventKind::Dispute => "dispute",
        EventKind::FailOpen => "fail-open",
        EventKind::Deferral => "deferral",
        EventKind::SlowHook => "slow-hook",
    }
}

pub(crate) fn parse_event_kind(s: &str) -> Result<EventKind> {
    match s.trim().to_ascii_lowercase().as_str() {
        "violation" => Ok(EventKind::Violation),
        "ask" => Ok(EventKind::Ask),
        "warn" => Ok(EventKind::Warn),
        "shadow" | "shadow-hit" | "shadow_hit" => Ok(EventKind::ShadowHit),
        "approved" => Ok(EventKind::Approved),
        "dispute" => Ok(EventKind::Dispute),
        "fail-open" | "fail_open" => Ok(EventKind::FailOpen),
        "deferral" => Ok(EventKind::Deferral),
        "slow-hook" | "slow_hook" => Ok(EventKind::SlowHook),
        _ => bail!(
            "unknown event kind `{s}` (expected one of: violation, ask, warn, shadow, approved, dispute, fail-open, deferral, slow-hook)"
        ),
    }
}

/// Applies `requested` as the starting level for each rule while respecting
/// `max_level` (e.g., hedged rules capped at `warn`) and fixture-polarity rules
/// (rules without both `ok` and `bad` fixtures stay in `shadow` so generated
/// configs always validate cleanly).
pub(crate) fn effective_starting_level(rule: &Rule, requested: Level) -> Level {
    let cap = if !rule.is_supported() || !rule.tests.has_both_polarities() {
        Level::Shadow
    } else {
        rule.max_level.unwrap_or(Level::Enforce)
    };
    requested.min(cap)
}

pub(crate) fn apply_starting_level(rules: &mut [Rule], requested: Level) {
    for rule in rules {
        rule.level = effective_starting_level(rule, requested);
    }
}

pub(crate) fn next_starting_level(level: Level) -> Level {
    match level {
        Level::Enforce => Level::Ask,
        Level::Ask => Level::Warn,
        Level::Warn => Level::Shadow,
        Level::Shadow => Level::Enforce,
    }
}

pub(crate) fn format_level_counts(rules: &[Rule], fallback: Level) -> String {
    let enforce = rules.iter().filter(|r| r.level == Level::Enforce).count();
    let ask = rules.iter().filter(|r| r.level == Level::Ask).count();
    let warn = rules.iter().filter(|r| r.level == Level::Warn).count();
    let shadow = rules.iter().filter(|r| r.level == Level::Shadow).count();
    let mut parts = Vec::new();
    if enforce > 0 {
        parts.push(format!("{enforce} enforce"));
    }
    if ask > 0 {
        parts.push(format!("{ask} ask"));
    }
    if warn > 0 {
        parts.push(format!("{warn} warn"));
    }
    if shadow > 0 {
        parts.push(format!("{shadow} shadow"));
    }
    match parts.len() {
        0 => fallback.as_str().to_string(),
        1 => {
            if enforce > 0 {
                "enforce".to_string()
            } else if ask > 0 {
                "ask".to_string()
            } else if warn > 0 {
                "warn".to_string()
            } else {
                "shadow".to_string()
            }
        }
        _ => parts.join(", "),
    }
}

pub(crate) fn level_guidance_line(level: Level) -> &'static str {
    match level {
        Level::Enforce => "Enforcing by default. Downgrade any rule: `ratchet demote <id> --to warn|shadow --reason \"...\"` (or `ratchet wrong <id>` to mute locally).",
        Level::Ask => "Installed at ask (prompts interactively on Claude Code & Cursor; falls back to deny + `ratchet approve` elsewhere).",
        Level::Warn => "Installed at warn. Enforce anytime with `ratchet promote <id> --to enforce`, or silence with `ratchet demote <id> --to shadow --reason \"...\"`.",
        Level::Shadow => "Installed at shadow (observing silently). Run `ratchet status` to review hits and `ratchet promote <id> --to warn|ask|enforce` when ready.",
    }
}

/// Fast toolchain probe that skips the full-repo `find_migration_dirs` walk
/// unless `need_migrations` is true (saving a 20k-entry walk on large repos).
pub(crate) fn detect_toolchain_fast(root: &Path, need_migrations: bool) -> detect::Toolchain {
    if need_migrations {
        return detect::detect_toolchain(root);
    }
    let read_small = |path: &Path| -> Option<String> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
            return None;
        }
        fs::read_to_string(path).ok()
    };
    let makefile_has_test = |dir: &Path| -> bool {
        for makefile in ["Makefile", "makefile", "GNUmakefile"] {
            if let Some(text) = read_small(&dir.join(makefile)) {
                if text.lines().any(|l| {
                    let t = l.trim_start();
                    if t.starts_with('#') || l.starts_with('\t') {
                        return false;
                    }
                    let Some((head, after)) = t.split_once(':') else { return false };
                    if after.starts_with('=') || head.contains('=') {
                        return false;
                    }
                    head.split_whitespace().any(|w| w == "test")
                }) {
                    return true;
                }
            }
        }
        false
    };
    let probe = |dir: &Path, rel_prefix: &str| -> detect::Toolchain {
        let exists = |p: &str| dir.join(p).is_file();
        let rel = |p: &str| if rel_prefix.is_empty() { p.to_string() } else { format!("{rel_prefix}/{p}") };
        let mut package_manager = None;
        let mut lockfile = None;
        for (file, pm) in detect::LOCKFILES {
            if exists(file) {
                package_manager = Some(pm.to_string());
                lockfile = Some(rel(file));
                break;
            }
        }
        let package_json = read_small(&dir.join("package.json"))
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        detect::settle_js_lockfiles(&exists, &rel, package_json.as_ref(), &mut package_manager, &mut lockfile);
        let js_conflict = lockfile.is_some() && package_manager.is_none();
        if package_manager.is_none() && !js_conflict {
            if let Some(pm) = package_json
                .as_ref()
                .and_then(|v| v.get("packageManager"))
                .and_then(|v| v.as_str())
                .and_then(|s| s.split('@').next())
            {
                if ["pnpm", "yarn", "bun", "npm"].contains(&pm) {
                    package_manager = Some(pm.to_string());
                }
            }
        }
        if package_manager.is_none() && !js_conflict && exists("Cargo.toml") {
            package_manager = Some("cargo".to_string());
        }
        let has_gradle = exists("build.gradle") || exists("build.gradle.kts");
        let has_maven = exists("pom.xml");
        let language = if package_json.is_some() {
            detect::Language::Node
        } else if exists("Cargo.toml") {
            detect::Language::Rust
        } else if exists("pyproject.toml") || exists("setup.py") || exists("requirements.txt") {
            detect::Language::Python
        } else if exists("go.mod") {
            detect::Language::Go
        } else if has_maven || has_gradle {
            detect::Language::Java
        } else {
            detect::Language::Unknown
        };
        let mut test_command = None;
        let mut test_runner = None;
        if let Some(script) = package_json
            .as_ref()
            .and_then(|v| v.get("scripts"))
            .and_then(|s| s.get("test"))
            .and_then(|t| t.as_str())
        {
            if !script.trim().is_empty() && !script.contains("no test specified") {
                let pm = package_manager
                    .as_deref()
                    .filter(|pm| matches!(*pm, "pnpm" | "yarn" | "bun" | "npm"))
                    .unwrap_or("npm");
                test_command = Some(format!("{pm} test"));
                test_runner = detect::test_script_runner(script);
            }
        }
        if test_command.is_none() && exists("Cargo.toml") {
            test_command = Some("cargo test".to_string());
        }
        if test_command.is_none() && exists("pyproject.toml") {
            test_command = Some(match package_manager.as_deref() {
                Some("uv") => "uv run pytest".to_string(),
                Some("poetry") => "poetry run pytest".to_string(),
                _ => "pytest".to_string(),
            });
        }
        if test_command.is_none() && exists("go.mod") {
            test_command = Some("go test ./...".to_string());
        }
        if test_command.is_none() && has_gradle {
            test_command = Some(if exists("gradlew") { "./gradlew test" } else { "gradle test" }.to_string());
        }
        if test_command.is_none() && has_maven {
            test_command = Some(if exists("mvnw") { "./mvnw test" } else { "mvn test" }.to_string());
        }
        if test_command.is_none() && makefile_has_test(dir) {
            test_command = Some("make test".to_string());
        }
        detect::Toolchain {
            package_manager,
            lockfile,
            test_command,
            test_runner,
            language,
            migration_dirs: Vec::new(),
        }
    };

    let mut tc = probe(root, "");
    if tc.language == detect::Language::Unknown {
        const SKIP: [&str; 14] = [
            ".git", ".hg", ".svn", "node_modules", "target", "dist", "build", "out", "vendor",
            ".venv", "venv", "__pycache__", ".next", ".ratchet",
        ];
        let collect_children = |parent: &Path, prefix: &str, out: &mut Vec<(PathBuf, String)>| {
            let Ok(read) = fs::read_dir(parent) else { return };
            let mut names: Vec<String> = read
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().map(|t| t.is_dir() && !t.is_symlink()).unwrap_or(false))
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| !n.starts_with('.') && !SKIP.contains(&n.as_str()))
                .collect();
            names.sort_unstable();
            for name in names {
                let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                out.push((parent.join(&name), rel));
            }
        };
        let mut level1 = Vec::new();
        collect_children(root, "", &mut level1);
        let mut subdirs = level1.clone();
        for (p, rel) in &level1 {
            collect_children(p, rel, &mut subdirs);
        }
        for (dir, rel) in subdirs {
            let sub = probe(&dir, &rel);
            if sub.language != detect::Language::Unknown {
                tc.language = sub.language;
                if tc.package_manager.is_none() {
                    tc.package_manager = sub.package_manager;
                }
                if tc.lockfile.is_none() {
                    tc.lockfile = sub.lockfile;
                }
                if tc.test_command.is_none() {
                    tc.test_command = sub.test_command;
                    tc.test_runner = sub.test_runner;
                }
                break;
            }
        }
    }
    tc
}

/// Auto-proposes toolchain-relevant starter packs when no prose sentences matched.
/// `left` is the prose the guidance left: a sentence that says to run another
/// test runner than `tc.test_command` keeps the `tests-before-done` pack out,
/// as it kept its own rule out. So does one that asks for what a rule of a
/// pack forbids.
pub(crate) fn starter_pack_fallback(tc: &detect::Toolchain, left: &[LeftAsProse]) -> Vec<Proposal> {
    let mut pack_names: Vec<&'static str> = vec!["git-hygiene"];
    if tc
        .package_manager
        .as_deref()
        .is_some_and(|pm| matches!(pm, "pnpm" | "yarn" | "bun" | "npm" | "uv" | "poetry"))
    {
        pack_names.push("package-manager");
    }
    if tc.test_command.is_some() && !catalogue::names_another_test_runner(left) {
        pack_names.push("tests-before-done");
    }
    match tc.language {
        detect::Language::Node => pack_names.push("ts-hygiene"),
        detect::Language::Python => pack_names.push("py-hygiene"),
        detect::Language::Rust => pack_names.push("rust-hygiene"),
        detect::Language::Go => pack_names.push("go-hygiene"),
        detect::Language::Java | detect::Language::Unknown => {}
    }

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for pack in pack_names {
        let Some(rules) = catalogue::build_starter_pack(pack, tc) else { continue };
        for rule in rules {
            if !seen.insert(rule.id.clone()) || catalogue::asks_against(left, &rule.id) {
                continue;
            }
            if matches!(run_fixtures(&rule), FixtureOutcome::Ran { ref failures, .. } if !failures.is_empty()) {
                continue;
            }
            out.push(Proposal { pack, rule, hedged: false });
        }
    }
    out
}

/// A rule about one path, one branch or one habit of its repository. A guide
/// that gives only such rules has said nothing about hooks, lockfiles or
/// tests, so the starter packs are still due.
fn is_narrow(p: &Proposal) -> bool {
    p.pack == "generated-files"
        || p.rule.id == "sign-off-commits"
        || ["ask-before-", "no-commit-on-", "no-push-to-", "no-push-on-"].iter().any(|start| p.rule.id.starts_with(start))
}

/// The starter packs for a fresh repository whose guidance gave no rule, or
/// only narrow ones (`is_narrow`), added after what it gave. True when every
/// proposal is from a pack.
pub(crate) fn add_starter_packs(kept: &mut Vec<Proposal>, tc: &detect::Toolchain, left: &[LeftAsProse]) -> bool {
    if !kept.iter().all(is_narrow) {
        return false;
    }
    let of_its_own = kept.len();
    for p in starter_pack_fallback(tc, left) {
        if !kept.iter().any(|have| have.rule.id == p.rule.id) {
            kept.push(p);
        }
    }
    of_its_own == 0 && !kept.is_empty()
}

pub(crate) fn prose_comments(left: &[LeftAsProse]) -> Vec<String> {
    let mut out: Vec<String> = left
        .iter()
        .take(MAX_PROSE_COMMENTS)
        .map(|l| format!("\"{}\" -> {} ({}:{})", l.text.replace('\n', " "), l.reason, l.source, l.line))
        .collect();
    if left.len() > MAX_PROSE_COMMENTS {
        out.push(format!("... and {} more sentences", left.len() - MAX_PROSE_COMMENTS));
    }
    out
}

pub(crate) type InlineWriteOutcome = (Vec<(String, usize)>, Vec<Rule>);

/// Inserts proposed rules inline as ```` ```rule ```` blocks into their source
/// markdown files. Returns `(files_written, fallback_rules)` where any rule
/// whose source is not a scanned guidance file (or failed safe insertion) is
/// returned in `fallback_rules`.
pub(crate) fn write_inline_proposals(root: &Path, rules: &[Rule]) -> Result<InlineWriteOutcome> {
    let mut by_file: BTreeMap<String, Vec<&Rule>> = BTreeMap::new();
    let mut fallback: Vec<Rule> = Vec::new();
    for r in rules {
        if skills::is_guidance_path(&r.from.source) && root.join(&r.from.source).is_file() {
            by_file.entry(r.from.source.clone()).or_default().push(r);
        } else {
            fallback.push(r.clone());
        }
    }

    let mut written: Vec<(String, usize)> = Vec::new();
    for (rel, file_rules) in by_file {
        let abs = root.join(&rel);
        let text = fs::read_to_string(&abs).with_context(|| format!("cannot read {}", abs.display()))?;
        let parsed = skill::parse_skill_file(&rel, &text);
        let mut insertions: Vec<(u32, String)> = Vec::with_capacity(file_rules.len());
        for r in &file_rules {
            let line = r.from.line.unwrap_or(1);
            let sec_idx = parsed
                .sections
                .iter()
                .position(|s| s.start_line <= line && line <= s.end_line)
                .unwrap_or_else(|| parsed.sections.len().saturating_sub(1));
            let heading_slug = parsed.heading_of(sec_idx).map(|h| h.slug.as_str());
            let block = skill::render_rule_block(r, heading_slug);
            insertions.push((line, block));
        }
        match skill::insert_rule_blocks(&text, &insertions) {
            Ok(updated) => {
                state::write_through_link(&abs, updated.as_bytes())
                    .with_context(|| format!("cannot write {}", abs.display()))?;
                written.push((rel, file_rules.len()));
            }
            Err(err) => {
                outln!(
                    "note: could not insert inline rule blocks into {rel} ({err}); falling back to {}.",
                    paths::CHECKS_FILE
                );
                for r in file_rules {
                    fallback.push(r.clone());
                }
            }
        }
    }
    Ok((written, fallback))
}

/// `old`, the text of a checks.yaml with the rules `had`, with `added` put
/// after its last rule and nothing else changed: the comments and the layout
/// someone gave the file stay.
///
/// `None` where that does not give a file of `had` followed by `added`: the
/// list is written as `[ ... ]`, it is empty, or the like.
fn with_rules_added(old: &str, had: &[Rule], added: &[Rule]) -> Option<String> {
    let indent = |line: &str| line.len() - line.trim_start_matches(' ').len();
    let is_comment = |line: &str| line.trim_start().starts_with('#');
    let is_content = |line: &str| !line.trim().is_empty() && !is_comment(line);

    let lines: Vec<&str> = old.split_inclusive('\n').collect();
    let list = lines.iter().position(|l| l.starts_with("checks:"))? + 1;
    let first = list + lines[list..].iter().position(|l| is_content(l))?;
    let item_indent = indent(lines[first]);
    let is_item = |line: &str| line[indent(line)..].starts_with('-');
    if !is_item(lines[first]) {
        return None;
    }
    let ends_list = |line: &str| is_content(line) && indent(line) <= item_indent && !(indent(line) == item_indent && is_item(line));
    let end = lines[first..].iter().position(|l| ends_list(l)).map_or(lines.len(), |n| first + n);
    let mut at = first + lines[first..end].iter().rposition(|l| is_content(l))? + 1;
    // A comment right below the last rule and as deep as its keys is its own.
    while at < end && is_comment(lines[at]) && indent(lines[at]) > item_indent {
        at += 1;
    }

    let eol = if old.contains("\r\n") { "\r\n" } else { "\n" };
    let rendered = checks::render_checks(added, &[]);
    let (_, items) = rendered.split_once("checks:\n")?;
    let mut text = lines[..at].concat();
    if !text.ends_with('\n') {
        text.push_str(eol);
    }
    text.push_str(eol);
    for line in items.lines() {
        if let Some(line) = line.strip_prefix("  ") {
            text.push_str(&" ".repeat(item_indent));
            text.push_str(line);
        }
        text.push_str(eol);
    }
    text.push_str(&lines[at..].concat());

    let rules_of = |text: &str| Some(checks::parse_checks(text.as_bytes()).ok()?.plan.rules);
    let want = [had, rules_of(&rendered)?.as_slice()].concat();
    (rules_of(&text)? == want).then_some(text)
}

/// `rel`, or `rel.2`, `rel.3` and so on: the first that nothing in the
/// repository at `root` is called, so that a copy never takes the place of
/// another one.
fn free_name(root: &Path, rel: &str) -> String {
    let mut name = rel.to_owned();
    let mut n = 2;
    while fs::symlink_metadata(root.join(&name)).is_ok() {
        name = format!("{rel}.{n}");
        n += 1;
    }
    name
}

/// Merges `new_rules` into `.ratchet/checks.yaml` (the rules it has stay, and
/// so do its comments), validating before atomic write. `comments` are for a
/// new file.
pub(crate) fn write_or_merge_checks_yaml(root: &Path, new_rules: &[Rule], comments: &[String]) -> Result<usize> {
    let checks_file = paths::checks_path(root);
    let old = if checks_file.exists() {
        Some(fs::read_to_string(&checks_file).with_context(|| format!("cannot read {}", checks_file.display()))?)
    } else {
        None
    };
    let had: Vec<Rule> = match &old {
        Some(text) => {
            checks::parse_checks(text.as_bytes())
                .map_err(|errs| {
                    anyhow!(
                        "{} does not parse: {}",
                        paths::CHECKS_FILE,
                        errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ")
                    )
                })?
                .plan
                .rules
        }
        None => Vec::new(),
    };
    let mut seen: BTreeSet<&str> = had.iter().map(|r| r.id.as_str()).collect();
    let added: Vec<Rule> = new_rules.iter().filter(|r| seen.insert(&r.id)).cloned().collect();
    if added.is_empty() {
        return Ok(0);
    }
    paths::refuse_link_out(root, paths::CHECKS_FILE)?;
    let text = match old.as_deref().and_then(|old| with_rules_added(old, &had, &added)) {
        Some(text) => text,
        None => {
            let text = checks::render_checks(&[had, added.clone()].concat(), comments);
            if let Err(errors) = checks::parse_checks(text.as_bytes()) {
                let list: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
                bail!("internal error: the generated checks.yaml does not validate ({}); nothing written", list.join("; "));
            }
            // Written anew: its comments would be gone without a word.
            if let Some(old) = old.filter(|old| old.contains('#')) {
                let kept = free_name(root, &format!("{}.bak", paths::CHECKS_FILE));
                state::write_atomic(&root.join(&kept), old.as_bytes()).with_context(|| format!("cannot write {kept}"))?;
                outln!(
                    "{} {} was written anew, without the comments it may have had. {kept} is the file as it was.",
                    style::yellow("note:"),
                    paths::CHECKS_FILE
                );
            }
            text
        }
    };
    if let Some(dir) = checks_file.parent() {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    state::write_through_link(&checks_file, text.as_bytes())
        .with_context(|| format!("cannot write {}", checks_file.display()))?;
    Ok(added.len())
}

/// The recorded events, for a report that has more to say than them. A file
/// that cannot be read is told: the report would read as if nothing had ever
/// happened here.
pub(crate) fn events_or_note(state_dir: &Path) -> Vec<Event> {
    state::read_events(state_dir).unwrap_or_else(|e| {
        style::errln!("ratchet: the recorded events in {} cannot be read, so none are counted: {e:#}", state_dir.display());
        Vec::new()
    })
}

/// Lines `ensure_exclude` may have added for `file`.
pub(crate) fn is_exclude_line(line: &str, file: &str) -> bool {
    let t = line.trim();
    t == file || t.strip_prefix('/') == Some(file)
}

/// The shared git directory (the main one for a linked worktree).
pub(crate) fn common_git_dir(root: &Path) -> PathBuf {
    let dot_git = root.join(".git");
    let git_dir = match fs::read_to_string(&dot_git) {
        // A linked worktree or submodule: `.git` is a file `gitdir: <path>`.
        Ok(text) => match text.trim().strip_prefix("gitdir:") {
            Some(p) => root.join(p.trim()),
            None => dot_git,
        },
        Err(_) => dot_git,
    };
    match fs::read_to_string(git_dir.join("commondir")) {
        Ok(text) => git_dir.join(text.trim()),
        Err(_) => git_dir,
    }
}

pub(crate) fn remove_exclude_line(root: &Path, file: &str) -> bool {
    let path = common_git_dir(root).join("info").join("exclude");
    let Ok(text) = fs::read_to_string(&path) else { return false };
    if !text.lines().any(|l| is_exclude_line(l, file)) {
        return false;
    }
    let mut kept: String = text
        .lines()
        .filter(|l| !is_exclude_line(l, file))
        .map(|l| format!("{l}\n"))
        .collect();
    if !text.ends_with('\n') && kept.ends_with('\n') {
        kept.pop();
    }
    state::write_atomic(&path, kept.as_bytes()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{Language, Toolchain};
    use ratchet_io::harness::HarnessId;

    #[test]
    fn exclude_lines_are_recognised() {
        let file = HarnessId::Claude.hooks_rel_path();
        assert!(is_exclude_line(".claude/settings.local.json", file));
        assert!(is_exclude_line("/.claude/settings.local.json  ", file));
        assert!(!is_exclude_line("# .claude/settings.local.json", file));
        assert!(!is_exclude_line(".claude/settings.json", file));
        assert!(is_exclude_line("/.agents/hooks.json", HarnessId::Antigravity.hooks_rel_path()));
        assert!(!is_exclude_line("/.agents/hooks.json", file));
    }

    #[test]
    fn starter_pack_fallback_proposes_valid_rules() {
        let tc = Toolchain {
            package_manager: Some("pnpm".into()),
            lockfile: Some("pnpm-lock.yaml".into()),
            test_command: Some("pnpm test".into()),
            test_runner: None,
            language: Language::Node,
            migration_dirs: vec![],
        };
        let props = starter_pack_fallback(&tc, &[]);
        assert!(props.iter().any(|p| p.rule.id == "no-verify"), "{props:?}");
        assert!(props.iter().any(|p| p.rule.id == "pnpm-only"), "{props:?}");
        assert!(props.iter().any(|p| p.rule.id == "tests-fresh"), "{props:?}");
        assert!(props.iter().any(|p| p.rule.id == "no-skipped-tests"), "{props:?}");
    }

    /// init's own probe reads two disagreeing lockfiles as `detect` does,
    /// and the starter packs then enforce no package manager.
    #[test]
    fn two_lockfiles_of_different_managers_propose_no_package_manager_rule() {
        let root = std::env::temp_dir().join(format!("ratchet-shared-two-lockfiles-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("package.json"), "{\"name\":\"app\",\"scripts\":{\"dev\":\"vite\"}}").unwrap();
        fs::write(root.join("bun.lockb"), "").unwrap();
        fs::write(root.join("package-lock.json"), "{}").unwrap();
        let tc = detect_toolchain_fast(&root, false);
        assert_eq!(tc, crate::detect::detect_toolchain_fast(&root));
        assert_eq!(tc.package_manager, None);
        let ids: Vec<String> = starter_pack_fallback(&tc, &[]).into_iter().map(|p| p.rule.id).collect();
        assert!(!ids.iter().any(|id| id.ends_with("-only")), "{ids:?}");
        let pack: Vec<String> = catalogue::build_starter_pack("package-manager", &tc).unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(pack, ["no-lockfile-edits"]);
        let _ = fs::remove_dir_all(root);
    }

    /// A guide that says to run `phpunit` gets no tests-fresh for the
    /// detected `npm test`, neither from its sentence nor from the starter
    /// packs init falls back to.
    #[test]
    fn a_guide_that_names_another_test_runner_gets_no_tests_fresh_from_the_starter_packs() {
        let tc = Toolchain {
            package_manager: Some("npm".into()),
            lockfile: Some("package-lock.json".into()),
            test_command: Some("npm test".into()),
            test_runner: None,
            language: Language::Node,
            migration_dirs: vec![],
        };
        let fallback = |guide: &str| {
            let proposed = catalogue::propose(&ratchet_syntax::guidance::split_sentences("AGENTS.md", guide), &tc);
            assert!(proposed.proposals.is_empty(), "{guide}: {:?}", proposed.proposals);
            starter_pack_fallback(&tc, &proposed.left_as_prose).into_iter().map(|p| p.rule.id).collect::<Vec<_>>()
        };
        let ids = fallback("# Plugin\n\n## Testing\n\nRun tests from the plugin root: `phpunit`.\n");
        assert!(!ids.iter().any(|id| id == "tests-fresh"), "{ids:?}");
        assert!(ids.iter().any(|id| id == "no-verify"), "{ids:?}");
        // A guide that names no runner keeps the pack's rule.
        let ids = fallback("# Plugin\n\nKeep functions small.\n");
        assert!(ids.iter().any(|id| id == "tests-fresh"), "{ids:?}");
    }

    /// A guide whose one rule is about a branch or a path still gets the
    /// packs; one that speaks of the tools does not.
    #[test]
    fn narrow_rules_do_not_keep_the_starter_packs_out() {
        let tc = Toolchain {
            package_manager: Some("pnpm".into()),
            lockfile: Some("pnpm-lock.yaml".into()),
            test_command: Some("pnpm test".into()),
            test_runner: None,
            language: Language::Node,
            migration_dirs: vec![],
        };
        let ids = |guide: &str| {
            let proposed = catalogue::propose(&ratchet_syntax::guidance::split_sentences("AGENTS.md", guide), &tc);
            let mut kept = proposed.proposals;
            let all = add_starter_packs(&mut kept, &tc, &proposed.left_as_prose);
            (all, kept.into_iter().map(|p| p.rule.id).collect::<Vec<_>>())
        };
        for (sentence, first) in [
            ("Never commit without explicit permission.", "ask-before-commit"),
            ("Never push to `main`.", "no-push-to-main"),
            ("Never edit `src/generated/`.", "no-edit-src-generated"),
        ] {
            let (all, ids) = ids(&format!("# Guide\n\n- {sentence}\n"));
            assert!(!all);
            assert_eq!(ids[0], first);
            for id in ["no-verify", "no-force-push", "pnpm-only", "tests-fresh"] {
                assert!(ids.iter().any(|have| have == id), "{sentence}: {ids:?}");
            }
        }
        let (all, only) = ids("# Guide\n\n- Never run npm.\n- Never push to `main`.\n");
        assert!(!all && !only.iter().any(|id| id == "no-verify"), "{only:?}");
        assert!(ids("# Guide\n\nKeep functions small.\n").0);
    }

    /// Rules go below the last one whatever the indentation of the list, the
    /// line ends and what comes after it; a file they cannot be put into is
    /// left to be written anew.
    #[test]
    fn rules_are_put_below_the_last_one() {
        let rules = |text: &str| checks::parse_checks(text.as_bytes()).unwrap_or_else(|e| panic!("{e:?}\n{text}")).plan.rules;
        let tc = Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: None,
            test_runner: None,
            language: Language::Unknown,
            migration_dirs: vec![],
        };
        let added = catalogue::build_starter_pack("secrets", &tc).unwrap();
        let item = "- id: a\n  kind: artifact\n  from: { source: \"pack:x\", quote: \"x\" }\n  level: warn\n  \
                    check: { line: { pattern: \"x\" } }\n  tests: { invalid: [\"x\"], valid: [\"y\"] }\n  message: |\n    m\n    # no comment\n";
        let indented = |n: usize| item.lines().map(|l| format!("{}{l}\n", " ".repeat(n))).collect::<String>();
        for (before, after) in [
            (format!("ratchet: 1\nchecks:\n{}", indented(2)), ""),
            (format!("ratchet: 1\nchecks:\n{item}"), "\n# after\n"),
            (format!("# top\nchecks: # c\n\n{}      # of a\n", indented(4)), "\n    # not of a\nratchet: 1 # last\n"),
            (format!("---\nratchet: 1\nchecks:\n{}\n{}", indented(2), indented(2).replace("id: a", "id: b")), ""),
        ] {
            for crlf in [false, true] {
                let of = |text: &str| if crlf { text.replace('\n', "\r\n") } else { text.to_owned() };
                let (before, after) = (of(&before), of(after));
                let old = format!("{before}{after}");
                let had = rules(&old);
                let new = with_rules_added(&old, &had, &added).unwrap_or_else(|| panic!("{old}"));
                assert!(new.starts_with(&before) && new.ends_with(&after), "{new}");
                assert_eq!(rules(&new).len(), had.len() + added.len());
                assert_eq!(new.contains("\r\n"), crlf);
                assert!(!crlf || !new.replace("\r\n", "").contains('\n'), "{new:?}");
            }
        }
        // The last line has no end.
        let old = format!("ratchet: 1\nchecks:\n{}", item.replace("|\n    m\n    # no comment\n", "m"));
        let old = old.as_str();
        assert!(with_rules_added(old, &rules(old), &added).unwrap().starts_with(&format!("{old}\n")));
        for old in [
            "ratchet: 1\nchecks: []\n",
            "ratchet: 1\nchecks: [ { id: a, kind: artifact, from: { source: \"pack:x\", quote: x }, level: shadow, check: { line: { pattern: x } }, message: m } ]\n",
            "{ ratchet: 1, checks: [] }\n",
        ] {
            assert_eq!(with_rules_added(old, &rules(old), &added), None, "{old}");
        }
    }

    #[test]
    fn duration_utc_and_event_kind_helpers() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("24h").unwrap(), 86_400);
        assert_eq!(parse_duration_secs("7d").unwrap(), 7 * 86_400);
        assert_eq!(parse_duration_secs("2w").unwrap(), 14 * 86_400);
        assert!(parse_duration_secs("7x").is_err());
        assert!(parse_duration_secs("d").is_err());
        for odd in ["7é", "é", "7日", "日7", " é ", ""] {
            let err = parse_duration_secs(odd).unwrap_err().to_string();
            assert!(err.contains("invalid duration"), "{odd}: {err}");
        }
        assert_eq!(format_utc_ts(0), "1970-01-01 00:00:00Z");
        assert_eq!(format_utc_ts(1_700_000_000), "2023-11-14 22:13:20Z");
        // The last second of an era, the first of the next, a leap day,
        // and the largest value there is.
        assert_eq!(format_utc_ts(951_782_399), "2000-02-28 23:59:59Z");
        assert_eq!(format_utc_ts(951_782_400), "2000-02-29 00:00:00Z");
        assert_eq!(format_utc_ts(951_868_800), "2000-03-01 00:00:00Z");
        assert_eq!(format_utc_ts(13_569_465_600), "2400-01-01 00:00:00Z");
        assert_eq!(format_utc_ts(13_574_563_200), "2400-02-29 00:00:00Z");
        assert!(format_utc_ts(u64::MAX).ends_with("Z"));
        assert_eq!(parse_event_kind("slow-hook").unwrap(), EventKind::SlowHook);
        assert_eq!(parse_event_kind("fail-open").unwrap(), EventKind::FailOpen);
        assert_eq!(parse_event_kind("shadow").unwrap(), EventKind::ShadowHit);
        assert!(parse_event_kind("bogus").is_err());
    }
}
