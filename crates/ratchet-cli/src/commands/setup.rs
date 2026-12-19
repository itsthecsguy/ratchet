//! `ratchet setup`: turnkey one-command onboarding.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, IsTerminal, Write};
use std::time::Duration;

use anyhow::Result;
use ratchet_core::types::{Level, Rule};
use ratchet_io::{backtest, paths, plan as plan_io};
use ratchet_syntax::guidance;

use crate::catalogue::{self, Proposal};
use crate::commands::ci::{ci_init_in, git_hook_install};
use crate::commands::fixtures::{run_fixtures, FixtureOutcome};
use crate::commands::harness::{resolve_targets, sync_now, DetectedHarnesses};
use crate::commands::init::{describe_write_targets, WriteTargetOpts};
use crate::commands::shared::{
    apply_starting_level, detect_toolchain_fast, effective_starting_level, find_root, format_level_counts,
    level_guidance_line, load, parse_level, plural, prose_comments, short_source, starter_pack_fallback,
    write_inline_proposals, write_or_merge_checks_yaml,
};
use crate::detect;
use crate::style::{self, out, outln};

pub(crate) struct SetupOptions<'a> {
    pub level: Option<&'a str>,
    pub inline: bool,
    pub git_hook: bool,
    pub ci: bool,
    pub harness: Option<&'a str>,
    pub yes: bool,
    pub dry_run: bool,
}

fn print_setup_preview(
    kept: &[Proposal],
    starting_level: Level,
    inline: bool,
    git_hook: bool,
    ci: bool,
    det: &DetectedHarnesses,
    from_starter_packs: bool,
) {
    if !kept.is_empty() {
        let origin_note = if from_starter_packs { " (from toolchain starter packs)" } else { "" };
        outln!(
            "{}",
            style::bold(&format!(
                "Proposed rules ({}{origin_note}):",
                plural(kept.len(), "rule", "rules"),
            ))
        );
        let id_w = kept.iter().map(|p| p.rule.id.len()).max().unwrap_or(2).max(2);
        for p in kept {
            let eff = effective_starting_level(&p.rule, starting_level);
            outln!(
                "  {}  {:9}  {}  {}",
                style::styled_pad(&p.rule.id, id_w, style::bold),
                p.rule.kind.as_str(),
                style::level_padded(eff, 7),
                style::dim(&short_source(&p.rule.from.source, p.rule.from.line)),
            );
        }
    }
    let targets = describe_write_targets(
        kept,
        &WriteTargetOpts {
            selected: None,
            level: starting_level,
            inline,
            no_hooks: false,
            git_hook,
            ci,
            harnesses: det,
        },
    );
    if !targets.is_empty() {
        outln!("Writes: {}", targets.join(" · "));
    }
}

pub(crate) fn setup(opts: SetupOptions<'_>) -> Result<i32> {
    let root = find_root()?;
    let det = resolve_targets(&root, opts.harness)?;
    let checks_file = paths::checks_path(&root);
    // Load repository-only rules so personal rules (including `locked: true`
    // personal rules with the same id) neither make the repository configured
    // nor hide an existing repository rule id.
    let configured = plan_io::load_repo_plan(&root)?;
    let existing_ids: BTreeSet<String> = configured
        .as_ref()
        .map(|l| l.plan.rules.iter().map(|r| r.id.clone()).collect())
        .unwrap_or_default();
    let repo_configured = checks_file.exists() || !existing_ids.is_empty();

    // 1. Discover guidance, sentences, and toolchain.
    let files = detect::find_guidance(&root);
    let mut sentences = Vec::new();
    for f in &files {
        if let Ok(text) = fs::read_to_string(root.join(&f.path)) {
            sentences.extend(guidance::split_sentences(&f.path, &text));
        }
    }
    let need_migrations = sentences
        .iter()
        .any(|s| s.normative && (s.text.to_ascii_lowercase().contains("migrat") || s.text.contains("マイグレーション")));
    let tc = detect_toolchain_fast(&root, need_migrations);

    // 2. Propose rules (or toolchain starter packs on fresh repos).
    let proposed = catalogue::propose(&sentences, &tc);
    let mut kept = Vec::new();
    for p in proposed.proposals {
        if existing_ids.contains(&p.rule.id) {
            continue;
        }
        if matches!(run_fixtures(&p.rule), FixtureOutcome::Ran { ref failures, .. } if !failures.is_empty()) {
            continue;
        }
        kept.push(p);
    }
    let left = proposed.left_as_prose;
    let mut from_starter_packs = false;
    if !repo_configured && kept.is_empty() {
        kept = starter_pack_fallback(&tc, &left);
        from_starter_packs = !kept.is_empty();
    }

    // 3. Quick bounded audit across existing + proposed rules.
    // The repository's rules only: personal rules are not installed into the repo.
    let mut audit_rules: Vec<Rule> = configured
        .as_ref()
        .map(|l| l.plan.rules.clone())
        .unwrap_or_default();
    audit_rules.extend(kept.iter().map(|p| p.rule.clone()));

    let bt = if audit_rules.is_empty() {
        None
    } else {
        Some(backtest::run_backtest(
            &root,
            &audit_rules,
            &backtest::BacktestOptions {
                max_commits: backtest::DEFAULT_MAX_COMMITS,
                scan_sessions: true,
                transcript_dirs: None,
                timeout: Duration::from_secs(5),
            },
        ))
    };

    let mut tc_parts = Vec::new();
    if let Some(pm) = &tc.package_manager {
        tc_parts.push(pm.clone());
    }
    if let Some(cmd) = &tc.test_command {
        tc_parts.push(format!("`{cmd}`"));
    }
    outln!(
        "{} {} · {} · harnesses: {}",
        style::bold("Detected:"),
        plural(files.len(), "guidance file", "guidance files"),
        if tc_parts.is_empty() { "generic".to_string() } else { tc_parts.join(" · ") },
        det.describe(),
    );
    if let Some(bt) = &bt {
        outln!(
            "{} {} across {} and {}.",
            style::bold("Audit:"),
            plural(bt.total_hits(), "historical hit", "historical hits"),
            plural(bt.commits_scanned, "commit", "commits"),
            plural(bt.sessions_scanned, "session", "sessions"),
        );
    }

    let harness_list = det.names().join(", ");

    let mut starting_level = match opts.level {
        Some(s) => parse_level(s)?,
        None => Level::Enforce,
    };

    if opts.dry_run || !opts.yes {
        print_setup_preview(&kept, starting_level, opts.inline, opts.git_hook, opts.ci, &det, from_starter_packs);
    }

    if opts.dry_run {
        let mut fixtures_passed = 0usize;
        for r in &audit_rules {
            if let FixtureOutcome::Ran { total, failures } = run_fixtures(r) {
                if failures.is_empty() {
                    fixtures_passed += total;
                }
            }
        }
        outln!(
            "Dry run: would install {} ({}, {} total), {} passed, sync hooks for {}{}{}.",
            plural(kept.len(), "new rule", "new rules"),
            starting_level.as_str(),
            plural(audit_rules.len(), "rule", "rules"),
            plural(fixtures_passed, "fixture", "fixtures"),
            harness_list,
            if opts.git_hook { ", install git pre-commit hook" } else { "" },
            if opts.ci { ", generate CI workflow" } else { "" },
        );
        return Ok(0);
    }

    if !opts.yes {
        let stdin = std::io::stdin();
        if !stdin.is_terminal() {
            outln!(
                "Not a terminal: nothing written. Re-run with --yes to run setup non-interactively ({}) or pass --level ask|warn|shadow.",
                starting_level.as_str()
            );
            return Ok(1);
        }
        outln!(
            "Install {} ({}) and sync hooks for {}?",
            plural(kept.len(), "new rule", "new rules"),
            starting_level.as_str(),
            harness_list,
        );
        out!("  [Enter] {}  [a] ask  [w] warn  [s] shadow  [n] abort > ", starting_level.as_str());
        std::io::stdout().flush().ok();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            outln!();
            return Ok(1);
        }
        let ans = line.trim().to_ascii_lowercase();
        match ans.as_str() {
            "" | "y" | "yes" => {}
            "e" | "enforce" => starting_level = Level::Enforce,
            "a" | "ask" => starting_level = Level::Ask,
            "w" | "warn" => starting_level = Level::Warn,
            "s" | "shadow" => starting_level = Level::Shadow,
            _ => {
                outln!("Aborted; nothing written.");
                return Ok(1);
            }
        }
    }

    // 4. Write new rules (inline or checks.yaml).
    let mut new_rules: Vec<Rule> = kept.iter().map(|p| p.rule.clone()).collect();
    apply_starting_level(&mut new_rules, starting_level);
    let level_label = format_level_counts(&new_rules, starting_level);
    if !new_rules.is_empty() {
        if opts.inline {
            let (written_files, fallback_rules) = write_inline_proposals(&root, &new_rules)?;
            for (rel, count) in &written_files {
                outln!("Inserted {} inline into {rel} ({level_label}).", plural(*count, "rule", "rules"));
            }
            if !fallback_rules.is_empty() {
                let comments = if !repo_configured && !from_starter_packs {
                    prose_comments(&left)
                } else {
                    Vec::new()
                };
                let added = write_or_merge_checks_yaml(&root, &fallback_rules, &comments)?;
                if added > 0 {
                    let fb_label = format_level_counts(&fallback_rules, starting_level);
                    outln!("Wrote {} to {} ({fb_label}).", plural(added, "rule", "rules"), paths::CHECKS_FILE);
                }
            }
        } else {
            let comments = if !repo_configured && !from_starter_packs {
                prose_comments(&left)
            } else {
                Vec::new()
            };
            let added = write_or_merge_checks_yaml(&root, &new_rules, &comments)?;
            if added > 0 {
                outln!("Wrote {} to {} ({level_label}).", plural(added, "rule", "rules"), paths::CHECKS_FILE);
            }
        }
    } else if configured.is_none() && plan_io::load_plan(&root)?.is_none() {
        outln!("No rules discovered; nothing installed.");
        return Ok(0);
    }

    // 5. Sync hooks for all detected/selected harnesses.
    let loaded = load(&root)?;
    sync_now(&root, &loaded.plan, &det.targets(), None, false)?;

    // 6. Optional git pre-commit hook and CI workflow.
    if opts.git_hook {
        git_hook_install(&root, false)?;
    }
    if opts.ci {
        ci_init_in(&root, false, false, true)?;
    }

    // 7. Fixture self-test across all installed rules.
    let mut fixtures_passed = 0usize;
    let mut fixtures_failed = 0usize;
    for rule in &loaded.plan.rules {
        match run_fixtures(rule) {
            FixtureOutcome::Ran { total, failures } if failures.is_empty() => {
                fixtures_passed += total;
            }
            FixtureOutcome::Ran { total, failures } => {
                fixtures_passed += total.saturating_sub(failures.len());
                fixtures_failed += failures.len();
                for f in failures {
                    outln!("{}  {}  {f}", style::err("FAIL"), rule.id);
                }
            }
            FixtureOutcome::None | FixtureOutcome::Skipped(_) => {}
        }
    }

    let mut extras = Vec::new();
    if opts.git_hook {
        extras.push("git pre-commit hook installed");
    }
    if opts.ci {
        extras.push("CI workflow ready");
    }
    let extra_suffix = if extras.is_empty() {
        String::new()
    } else {
        format!(", {}", extras.join(", "))
    };
    outln!(
        "{} {} installed ({}), {} passed, hooks synced for {}{extra_suffix}.",
        style::ok("Setup complete:"),
        plural(loaded.plan.rules.len(), "rule", "rules"),
        format_level_counts(&loaded.plan.rules, starting_level),
        plural(fixtures_passed, "fixture", "fixtures"),
        harness_list,
    );
    outln!("{}", style::dim(level_guidance_line(starting_level)));
    Ok(if fixtures_failed == 0 { 0 } else { 1 })
}
