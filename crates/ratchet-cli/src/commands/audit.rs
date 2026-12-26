//! `ratchet audit`: scan git commits and local agent sessions against rules.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use ratchet_core::types::{Level, Rule};
use ratchet_io::{backtest, paths, plan as plan_io, skills};
use ratchet_syntax::guidance;

use crate::catalogue;
use crate::commands::fixtures::{run_fixtures, FixtureOutcome};
use crate::commands::shared::{detect_toolchain_fast, find_root, plural};
use crate::commands::status::{collect_recovery_summary, RecoverySummary};
use crate::detect;
use crate::style::{self, outln};

/// Single-pass guidance discovery and reading for `audit()` using
/// `skills::discover` (which covers all 9 harnesses via `classify_guidance`).
pub(crate) fn discover_audit_guidance(root: &Path) -> Vec<(String, String)> {
    read_audit_guidance(root).0
}

/// The guidance files and whether these are all: false when one is too large
/// to look for sentences in, or could not be read.
fn read_audit_guidance(root: &Path) -> (Vec<(String, String)>, bool) {
    let Ok(disc) = skills::discover(root) else {
        return (Vec::new(), false);
    };
    let found = disc.files.len();
    let mut texts = Vec::with_capacity(disc.files.len());
    for rel in disc.files {
        let p = root.join(&rel);
        let small = fs::metadata(&p)
            .map(|m| m.is_file() && m.len() <= detect::MAX_GUIDANCE_BYTES)
            .unwrap_or(false);
        if small {
            if let Ok(text) = fs::read_to_string(&p) {
                texts.push((rel, text));
            }
        }
    }
    let all = texts.len() == found;
    (texts, all)
}

/// Can `text` hold a rule or scenario block? True for the word after a fence
/// character and any space, so for some text that is no block too: the parser
/// decides, and this only spares it the files that hold none.
fn may_hold_a_block(text: &str) -> bool {
    ["rule", "scenario"]
        .iter()
        .any(|word| text.match_indices(word).any(|(at, _)| text[..at].trim_end().ends_with(['`', '~'])))
}

/// How long `ratchet audit` reads git history for.
const AUDIT_GIT_SECS: u64 = 15;

pub(crate) fn audit(commits: usize, no_sessions: bool, json: bool) -> Result<i32> {
    let root = find_root()?;
    let (guidance_texts, all_read) = read_audit_guidance(&root);
    // Loading looks for the guidance files once more and compiles each. Most
    // repositories audited have no rules yet.
    let maybe_configured = !all_read
        || paths::checks_path(&root).parent().is_none_or(|dir| dir.symlink_metadata().is_ok())
        || guidance_texts.iter().any(|(_, text)| may_hold_a_block(text));
    let existing = if maybe_configured { plan_io::load_repo_plan(&root)? } else { None };

    let mut rules: Vec<Rule> = Vec::new();
    let mut existing_levels: BTreeMap<String, Level> = BTreeMap::new();
    // The audit judges the repository's coverage: personal rules are excluded.
    if let Some(loaded) = existing {
        for r in loaded.plan.rules {
            existing_levels.insert(r.id.clone(), r.level);
            rules.push(r);
        }
    }
    let configured = paths::checks_path(&root).is_file() || !existing_levels.is_empty();

    let mut sentences = Vec::new();
    for (rel, text) in &guidance_texts {
        sentences.extend(guidance::split_sentences(rel, text));
    }
    if !sentences.is_empty() {
        let need_migrations = sentences
            .iter()
            .any(|s| s.normative && (s.text.to_ascii_lowercase().contains("migrat") || s.text.contains("マイグレーション")));
        let tc = detect_toolchain_fast(&root, need_migrations);
        let proposed = catalogue::propose(&sentences, &tc);
        let mut seen_ids: BTreeSet<String> = rules.iter().map(|r| r.id.clone()).collect();
        for p in proposed.proposals {
            if matches!(run_fixtures(&p.rule), FixtureOutcome::Ran { ref failures, .. } if !failures.is_empty()) {
                continue;
            }
            if seen_ids.insert(p.rule.id.clone()) {
                rules.push(p.rule);
            }
        }
    }

    let report = backtest::run_backtest(
        &root,
        &rules,
        &backtest::BacktestOptions {
            max_commits: commits,
            scan_sessions: !no_sessions,
            transcript_dirs: None,
            timeout: Duration::from_secs(AUDIT_GIT_SECS),
        },
    );

    let mut hit_rules: Vec<(&Rule, &backtest::RuleBacktestHits)> = rules
        .iter()
        .filter_map(|r| report.hits_for(&r.id).map(|h| (r, h)))
        .collect();
    hit_rules.sort_unstable_by(|(ra, ha), (rb, hb)| hb.count.cmp(&ha.count).then_with(|| ra.id.cmp(&rb.id)));

    // A transcript does not say which branch was checked out.
    let not_judged: Vec<&str> =
        rules.iter().filter(|r| !ratchet_core::branch::branches_of(r).is_empty()).map(|r| r.id.as_str()).collect();

    let state_dir = paths::state_dir(&root);
    let recovery = if no_sessions {
        RecoverySummary::default()
    } else {
        collect_recovery_summary(&state_dir, None)
    };

    if json {
        let rules_json: Vec<serde_json::Value> = hit_rules
            .iter()
            .map(|(r, h)| {
                serde_json::json!({
                    "id": r.id,
                    "kind": r.kind.as_str(),
                    "level": existing_levels.get(&r.id).map(|l| l.as_str()),
                    "configured": existing_levels.contains_key(&r.id),
                    "count": h.count,
                    "source": h.source.as_str(),
                    "examples": h.examples,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "configured": configured,
            "rules_checked": rules.len(),
            "commits_requested": commits,
            "commits_scanned": report.commits_scanned,
            "commits_too_large": report.commits_too_large,
            "commits_out_of_time": report.commits_out_of_time,
            "shallow_repo": report.shallow_repo,
            "sessions_scanned": report.sessions_scanned,
            "actions_scanned": report.actions_scanned,
            "total_hits": report.total_hits(),
            "rules_not_judged": not_judged,
            "recovery": {
                "sessions": recovery.sessions,
                "blocks_evaluated": recovery.blocks_evaluated(),
                "self_corrected": recovery.self_corrected,
                "direct_self_corrected": recovery.direct_self_corrected,
                "self_correction_rate": recovery.self_correction_rate(),
                "direct_self_correction_rate": recovery.direct_self_correction_rate(),
                "repeat_blocks": recovery.repeat_blocks,
                "approved": recovery.approved_denies,
                "unresolved_blocks": recovery.unresolved_blocks,
            },
            "hits": rules_json,
        });
        crate::style::out_json(&doc)?;
        return Ok(0);
    }

    let total_hits = report.total_hits();
    let hits_phrase = plural(total_hits, "historical violation", "historical violations");
    let hits_styled = if total_hits > 0 { style::warn(&hits_phrase) } else { style::ok(&hits_phrase) };
    if no_sessions {
        outln!(
            "{} {} across {}: {hits_styled} found.",
            style::bold("Audited"),
            plural(rules.len(), "rule", "rules"),
            plural(report.commits_scanned, "commit", "commits"),
        );
    } else {
        outln!(
            "{} {} across {} and {} ({}): {hits_styled} found.",
            style::bold("Audited"),
            plural(rules.len(), "rule", "rules"),
            plural(report.commits_scanned, "commit", "commits"),
            plural(report.sessions_scanned, "local session", "local sessions"),
            plural(report.actions_scanned, "action", "actions"),
        );
        if let Some(line) = recovery.format_line(0) {
            outln!("{line}");
        }
    }
    if !not_judged.is_empty() {
        outln!(
            "Not judged: {} (`on_branch`), since the history does not say which branch was checked out.",
            not_judged.join(", "),
        );
    }
    if report.commits_too_large > 0 {
        outln!(
            "Note: {} not read: the patch of one alone is larger than {} MiB.",
            plural(report.commits_too_large, "commit was", "commits were"),
            ratchet_io::git::MAX_COMMIT_PATCH_MIB,
        );
    }
    if report.commits_out_of_time {
        outln!(
            "Note: stopped after {} of the {commits} asked for: reading the history took longer than {AUDIT_GIT_SECS} seconds.",
            plural(report.commits_scanned, "commit", "commits"),
        );
    }
    if report.shallow_repo {
        outln!("Note: shallow git clone detected; commit history could not be scanned (run `git fetch --unshallow` for commit backtest).");
    }

    if rules.is_empty() {
        outln!("No existing rules or matching guidance sentences found. Run `ratchet add --list` to add a starter pack.");
        return Ok(0);
    }

    if hit_rules.is_empty() {
        if report.commits_out_of_time {
            outln!("No historical violations found in the part that was read.");
        } else {
            outln!("{}", style::ok("No historical violations found."));
        }
        if !configured {
            outln!(
                "{} run `ratchet init` to install the {} proposed checks (enforced by default; pass `--level ask|warn|shadow` to start softer).",
                style::cyan("Next:"),
                rules.len(),
            );
        }
        return Ok(0);
    }

    let id_w = hit_rules.iter().map(|(r, _)| r.id.len()).max().unwrap_or(0);
    for (r, h) in &hit_rules {
        let status_styled = match existing_levels.get(&r.id) {
            Some(l) => style::level_padded(*l, 8),
            None => style::styled_pad("proposed", 8, style::cyan),
        };
        outln!(
            "  {}  {}  {}  {}",
            style::styled_pad(&r.id, id_w, style::bold),
            status_styled,
            style::styled_pad(&plural(h.count, "hit", "hits"), 9, style::yellow),
            style::dim(h.source.as_str()),
        );
        for ex in h.examples.iter().take(3) {
            outln!("    {}", style::dim(&format!("{}: {}", ex.where_str, ex.sample)));
        }
    }

    // As far as `ratchet promote` takes a rule.
    let highest = |r: &Rule| r.max_level.unwrap_or(Level::Enforce);
    if !configured {
        let top = &hit_rules[0].0.id;
        outln!(
            "{} run `ratchet init` (or `ratchet setup`) to install and enforce these checks (including `{top}`).",
            style::cyan("Next:"),
        );
    } else if let Some((r, _)) = hit_rules
        .iter()
        .find(|(r, _)| existing_levels.get(&r.id).is_some_and(|l| *l < highest(r)))
    {
        let target = highest(r).as_str();
        outln!("{} `ratchet promote {} --to {target}`.", style::cyan("Next:"), r.id);
    } else if let Some((r, _)) = hit_rules.iter().find(|(r, _)| !existing_levels.contains_key(&r.id)) {
        outln!(
            "{} `{}` is not installed yet; run `ratchet add --list` or add a ```rule block.",
            style::cyan("Next:"),
            r.id,
        );
    }
    Ok(0)
}
