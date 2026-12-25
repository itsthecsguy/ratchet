//! `ratchet init`: discover guidance, propose checks, backtest, and sync hooks.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

use anyhow::Result;
use ratchet_core::types::{Level, Rule};
use ratchet_io::harness::HarnessId;
use ratchet_io::{backtest, paths, plan as plan_io, skills};
use ratchet_syntax::guidance;

use crate::catalogue::{self, LeftAsProse, Proposal};
use crate::commands::ci::{ci_init_in, git_hook_install, CI_WORKFLOW_FILE};
use crate::commands::fixtures::{run_fixtures, FixtureOutcome};
use crate::commands::harness::{resolve_targets, sync_now, DetectedHarnesses};
use crate::commands::shared::{
    apply_starting_level, detect_toolchain_fast, find_root, format_level_counts, level_guidance_line, load,
    next_starting_level, onboarding_backtest, parse_level, plural, prose_comments, short_source, add_starter_packs,
    stopped_early_note, write_inline_proposals, write_or_merge_checks_yaml,
};
use crate::detect;
use crate::style::{self, out, outln};

/// Rows of the init screen.
const MAX_SCREEN_ROWS: usize = 20;

pub(crate) struct InitOptions<'a> {
    pub yes: bool,
    pub level: Option<&'a str>,
    pub inline: bool,
    pub dry_run: bool,
    pub merge: bool,
    pub no_hooks: bool,
    pub harness: Option<&'a str>,
    pub bin: Option<&'a Path>,
    pub git_hook: bool,
    pub ci: bool,
}

/// Parses 1-based toggle expressions like `"1,3"` or `"2-4"` into 0-based indices.
fn parse_toggle_indices(input: &str, max: usize) -> Option<Vec<usize>> {
    if max == 0 {
        return None;
    }
    let mut indices = BTreeSet::new();
    for token in input.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = token.split_once('-') {
            let start: usize = a.parse().ok()?;
            let end: usize = b.parse().ok()?;
            if start == 0 || end == 0 || start > end || end > max {
                return None;
            }
            for n in start..=end {
                indices.insert(n - 1);
            }
        } else {
            let n: usize = token.parse().ok()?;
            if n == 0 || n > max {
                return None;
            }
            indices.insert(n - 1);
        }
    }
    if indices.is_empty() {
        None
    } else {
        Some(indices.into_iter().collect())
    }
}

pub(crate) struct ScreenOpts<'a> {
    pub selected: &'a [bool],
    pub level: Level,
    pub inline: bool,
    pub no_hooks: bool,
    pub git_hook: bool,
    pub ci: bool,
    pub harnesses: &'a DetectedHarnesses,
    pub from_starter_packs: bool,
    checks_exist: bool,
    dry_run: bool,
}

pub(crate) struct WriteTargetOpts<'a> {
    pub selected: Option<&'a [bool]>,
    pub level: Level,
    pub inline: bool,
    pub no_hooks: bool,
    pub git_hook: bool,
    pub ci: bool,
    pub harnesses: &'a DetectedHarnesses,
    /// `.ratchet/checks.yaml` is there and gets the rules added.
    pub checks_exist: bool,
}

/// Describes the files that will be written by `init` or `setup`.
pub(crate) fn describe_write_targets(proposals: &[Proposal], opts: &WriteTargetOpts<'_>) -> Vec<String> {
    let mut targets_desc: Vec<String> = Vec::new();
    let any_rules = proposals
        .iter()
        .enumerate()
        .any(|(idx, _)| opts.selected.is_none_or(|s| s.get(idx).copied().unwrap_or(true)));
    if any_rules {
        if opts.inline {
            let mut inline_files: BTreeSet<&str> = BTreeSet::new();
            let mut has_fallback = false;
            for (idx, p) in proposals.iter().enumerate() {
                if opts.selected.is_some_and(|s| !s.get(idx).copied().unwrap_or(true)) {
                    continue;
                }
                if skills::is_guidance_path(&p.rule.from.source) {
                    inline_files.insert(&p.rule.from.source);
                } else {
                    has_fallback = true;
                }
            }
            if !inline_files.is_empty() {
                let list: Vec<&str> = inline_files.into_iter().collect();
                targets_desc.push(format!("inline ```rule blocks in {}", list.join(", ")));
            }
            if has_fallback {
                targets_desc.push(format!("{} (fallback)", paths::CHECKS_FILE));
            }
        } else {
            let state = if opts.checks_exist { "updated" } else { "new" };
            targets_desc.push(format!("{} ({state}, commit this)", paths::CHECKS_FILE));
        }
    }
    if !opts.no_hooks {
        let hook_files: Vec<&'static str> = opts
            .harnesses
            .targets()
            .into_iter()
            .map(HarnessId::hooks_rel_path)
            .collect();
        if !hook_files.is_empty() {
            let hook_note = if opts.level == Level::Shadow {
                "local, background observers"
            } else {
                "local, pre-tool enforcement hooks"
            };
            targets_desc.push(format!("{} ({hook_note})", hook_files.join(" · ")));
        }
    }
    if opts.git_hook {
        targets_desc.push("git pre-commit hook".to_string());
    }
    if opts.ci {
        targets_desc.push(format!("{} (CI)", CI_WORKFLOW_FILE));
    }
    targets_desc
}

/// The one-screen summary. Deterministic for the same tree and binary.
pub(crate) fn render_screen(
    files: &[detect::GuidanceFile],
    tc: &detect::Toolchain,
    proposals: &[Proposal],
    left: &[LeftAsProse],
    opts: &ScreenOpts<'_>,
    backtest_report: Option<&backtest::BacktestReport>,
) -> String {
    let mut out = String::new();
    let mut head = format!(
        "Read {} ({})",
        plural(files.len(), "guidance file", "guidance files"),
        if files.is_empty() { "none found".to_string() } else { detect::describe_guidance(files) }
    );
    if let Some(pm) = &tc.package_manager {
        head.push_str(&format!(" · {pm}"));
    }
    if let Some(cmd) = &tc.test_command {
        head.push_str(&format!(" · `{cmd}`"));
    }
    out.push_str(&style::bold(&head));
    out.push('\n');
    if !opts.no_hooks {
        out.push_str(&format!("Harnesses: {}\n", opts.harnesses.describe()));
    }
    out.push('\n');
    let selected_count = proposals
        .iter()
        .enumerate()
        .filter(|(i, _)| opts.selected.get(*i).copied().unwrap_or(true))
        .count();
    let any_deselected = selected_count < proposals.len();
    let from_packs = proposals.iter().filter(|p| p.rule.from.source.starts_with("pack:")).count();
    let origin_note = if opts.from_starter_packs {
        " from toolchain starter packs".to_string()
    } else if from_packs > 0 {
        format!(" ({from_packs} from toolchain starter packs)")
    } else {
        String::new()
    };
    let level_banner = match opts.level {
        Level::Enforce => "ENFORCE by default (blocks violations with fix hints; downgrade anytime with --level warn|shadow or `ratchet demote`)",
        Level::Ask => "ASK (prompts for one-shot approval on Claude Code & Cursor; falls back to deny + `ratchet approve` elsewhere)",
        Level::Warn => "WARN (warns the agent with fix hints without blocking)",
        Level::Shadow => "SHADOW (observed in the background, never shown, never blocking)",
    };
    out.push_str(&format!(
        " {} proposed{origin_note}, {}\n",
        plural(proposals.len(), "check", "checks"),
        style::accent(level_banner),
    ));
    let show_history = backtest_report.is_some_and(|bt| bt.total_hits() > 0);
    if !proposals.is_empty() {
        let id_w = proposals.iter().take(MAX_SCREEN_ROWS).map(|p| p.rule.id.len()).max().unwrap_or(2).max(2);
        let mark_hdr = if any_deselected { "    " } else { "" };
        if show_history {
            let hdr = format!("   {:>2}  {mark_hdr}{:id_w$}   {:9}   {:17}   {:10}   source", "#", "id", "kind", "pack", "history");
            out.push_str(&style::dim(&hdr));
            out.push('\n');
        } else {
            let hdr = format!("   {:>2}  {mark_hdr}{:id_w$}   {:9}   {:17}   source", "#", "id", "kind", "pack");
            out.push_str(&style::dim(&hdr));
            out.push('\n');
        }
        for (idx, p) in proposals.iter().take(MAX_SCREEN_ROWS).enumerate() {
            let r = &p.rule;
            let checked = opts.selected.get(idx).copied().unwrap_or(true);
            let mark = if any_deselected {
                if checked { "[x] " } else { "[ ] " }
            } else {
                ""
            };
            let hist_col = if show_history {
                let h = backtest_report.and_then(|bt| bt.hits_for(&r.id));
                match h {
                    Some(hits) => format!("{}   ", style::styled_pad(&plural(hits.count, "hit", "hits"), 10, style::yellow)),
                    // History does not say which branch was checked out.
                    None if !ratchet_core::branch::branches_of(r).is_empty() => {
                        format!("{}   ", style::styled_pad("not known", 10, style::dim))
                    }
                    None => format!("{}   ", style::styled_pad("0 hits", 10, style::dim)),
                }
            } else {
                String::new()
            };
            let example_note = if show_history {
                backtest_report
                    .and_then(|bt| bt.hits_for(&r.id))
                    .map(|h| {
                        let sample_part = h
                            .examples
                            .first()
                            .map(|ex| {
                                let sample: String = ex.sample.chars().take(50).collect();
                                format!(" (e.g. {}: {})", ex.where_str, sample)
                            })
                            .unwrap_or_default();
                        let hit_hint = if opts.level == Level::Enforce {
                            "caught in history"
                        } else {
                            "ready to promote"
                        };
                        format!("  {}", style::cyan(&format!("-> {hit_hint}{sample_part}")))
                    })
                    .unwrap_or_default()
            } else {
                String::new()
            };
            out.push_str(&format!(
                "   {:>2}  {mark}{}   {:9}   {:17}   {}{}{}{}\n",
                idx + 1,
                style::styled_pad(&r.id, id_w, style::bold),
                r.kind.as_str(),
                p.pack,
                hist_col,
                style::dim(&short_source(&r.from.source, r.from.line)),
                if p.hedged {
                    "  (hedged: at most warn)"
                } else if r.max_level == Some(Level::Ask) {
                    "  (asks you first)"
                } else {
                    ""
                },
                example_note,
            ));
        }
        if proposals.len() > MAX_SCREEN_ROWS {
            out.push_str(&format!("   ... {} more\n", proposals.len() - MAX_SCREEN_ROWS));
        }
    }
    if let Some(bt) = backtest_report {
        if bt.total_hits() > 0 {
            out.push_str(&format!(
                " Backtest: {} across {} and {}\n",
                style::yellow(&plural(bt.total_hits(), "historical hit", "historical hits")),
                plural(bt.commits_scanned, "commit", "commits"),
                plural(bt.sessions_scanned, "session", "sessions"),
            ));
        }
        if let Some(note) = stopped_early_note(bt) {
            out.push_str(&format!(" {note}\n"));
        }
        if bt.shallow_repo {
            out.push_str(
                " Note: shallow git clone detected; commit history could not be scanned (run `git fetch --unshallow` for commit backtest).\n",
            );
        }
    }
    if !left.is_empty() || !opts.from_starter_packs {
        let key = if opts.dry_run { "" } else { " (p)" };
        out.push_str(&format!(" {} left as prose{key}\n", plural(left.len(), "sentence", "sentences")));
        if opts.dry_run {
            out.push_str(&render_prose_preview(left));
        }
    }
    out.push('\n');
    if selected_count == 0 {
        out.push_str(" Writes: nothing (no checks selected)\n");
    } else {
        let targets_desc = describe_write_targets(
            proposals,
            &WriteTargetOpts {
                selected: Some(opts.selected),
                level: opts.level,
                inline: opts.inline,
                no_hooks: opts.no_hooks,
                git_hook: opts.git_hook,
                ci: opts.ci,
                harnesses: opts.harnesses,
                checks_exist: opts.checks_exist,
            },
        );
        out.push_str(&format!(" Writes: {}\n", targets_desc.join(" · ")));
    }
    out
}

fn render_prose(left: &[LeftAsProse]) -> String {
    let mut out = String::new();
    for l in left {
        out.push_str(&format!("   {}:{}  {}\n      -> {}\n", l.source, l.line, l.text, l.reason));
    }
    out
}

/// `render_prose` for `--dry-run`, which has no `p` to press: the sentences
/// with a reason first, then some of those no template knows.
fn render_prose_preview(left: &[LeftAsProse]) -> String {
    const SHOWN: usize = 8;
    let (unknown, with_reason): (Vec<_>, Vec<_>) = left.iter().partition(|l| l.reason == catalogue::NO_TEMPLATE);
    let mut out = String::new();
    for (title, list, reasons) in [("Not made into a rule", with_reason, true), ("No built-in rule for", unknown, false)] {
        if list.is_empty() {
            continue;
        }
        out.push_str(&format!("   {title}:\n"));
        for l in list.iter().take(SHOWN) {
            let mut text: String = l.text.chars().take(100).collect();
            if text.len() < l.text.len() {
                text.push_str("...");
            }
            out.push_str(&format!("     {}  {text}\n", style::dim(&short_source(&l.source, Some(l.line)))));
            if reasons {
                out.push_str(&format!("       -> {}\n", l.reason));
            }
        }
        if list.len() > SHOWN {
            out.push_str(&format!("     ... and {} more\n", list.len() - SHOWN));
        }
    }
    out
}

pub(crate) fn init(opts: InitOptions<'_>) -> Result<i32> {
    let root = find_root()?;
    let det = resolve_targets(&root, opts.harness)?;
    let checks_file = paths::checks_path(&root);

    // Second machine, repo already configured: skip proposals unless `--merge`.
    // Load repository-only rules so personal rules (including `locked: true`
    // personal rules with the same id) neither make the repo configured nor
    // hide an existing repository rule id.
    let repo_loaded = plan_io::load_repo_plan(&root)?;
    let repo_ids: BTreeSet<String> = repo_loaded
        .as_ref()
        .map(|l| l.plan.rules.iter().map(|r| r.id.clone()).collect())
        .unwrap_or_default();
    let repo_configured = checks_file.exists() || !repo_ids.is_empty();
    if repo_configured && !opts.merge {
        let found = if checks_file.exists() {
            paths::CHECKS_FILE.to_string()
        } else {
            let files: BTreeSet<&str> = repo_loaded
                .as_ref()
                .into_iter()
                .flat_map(|l| l.origins.values())
                .map(|o| o.file())
                .collect();
            format!("rule blocks in {}", files.into_iter().collect::<Vec<_>>().join(", "))
        };
        outln!("Found {} ({}); proposals skipped.", found, plural(repo_ids.len(), "check", "checks"));
        if opts.dry_run {
            outln!("Dry run: no files written.");
            return Ok(0);
        }
        if !opts.no_hooks {
            let effective = load(&root)?;
            outln!("Harnesses: {}", det.describe());
            sync_now(&root, &effective.plan, &det.targets(), opts.bin, false)?;
        }
        if opts.git_hook {
            git_hook_install(&root, false)?;
        }
        if opts.ci {
            ci_init_in(&root, false, false, true)?;
        }
        return Ok(0);
    }

    let existing_ids = repo_ids;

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
    let mut proposed = catalogue::propose(&sentences, &tc);

    // A template whose own fixtures do not hold is a bug: never write it.
    let mut kept = Vec::new();
    for p in proposed.proposals {
        if existing_ids.contains(&p.rule.id) {
            continue;
        }
        match run_fixtures(&p.rule) {
            FixtureOutcome::Ran { failures, .. } if !failures.is_empty() => proposed.left_as_prose.push(LeftAsProse {
                source: p.rule.from.source.clone(),
                line: p.rule.from.line.unwrap_or(0),
                text: p.rule.from.quote.clone(),
                reason: format!("template `{}` failed its own fixtures in this build", p.rule.id),
            }),
            _ => kept.push(p),
        }
    }
    let mut left = catalogue::unread(&sentences, &tc, &kept);
    left.append(&mut proposed.left_as_prose);

    if repo_configured && kept.is_empty() {
        outln!(
            "No new checks found to merge ({} already configured).",
            plural(existing_ids.len(), "check", "checks")
        );
        if opts.dry_run {
            outln!("Dry run: no files written.");
            return Ok(0);
        }
        if !opts.no_hooks {
            let effective = load(&root)?;
            outln!("Harnesses: {}", det.describe());
            sync_now(&root, &effective.plan, &det.targets(), opts.bin, false)?;
        }
        if opts.git_hook {
            git_hook_install(&root, false)?;
        }
        if opts.ci {
            ci_init_in(&root, false, false, true)?;
        }
        return Ok(0);
    }

    // Zero-friction fallback on fresh repos with no matching prose rules.
    let mut from_starter_packs = false;
    if !repo_configured {
        from_starter_packs = add_starter_packs(&mut kept, &tc, &left);
    }

    let bt = if kept.is_empty() {
        None
    } else {
        let proposed_rules: Vec<Rule> = kept.iter().map(|p| p.rule.clone()).collect();
        Some(onboarding_backtest(&root, &proposed_rules))
    };

    let mut selected = vec![true; kept.len()];
    let mut inline = opts.inline;
    let mut starting_level = match opts.level {
        Some(s) => parse_level(s)?,
        None => Level::Enforce,
    };

    let make_screen = |sel: &[bool], inl: bool, lvl: Level| {
        render_screen(
            &files,
            &tc,
            &kept,
            &left,
            &ScreenOpts {
                selected: sel,
                level: lvl,
                inline: inl,
                no_hooks: opts.no_hooks,
                git_hook: opts.git_hook,
                ci: opts.ci,
                harnesses: &det,
                from_starter_packs,
                checks_exist: checks_file.exists(),
                dry_run: opts.dry_run,
            },
            bt.as_ref(),
        )
    };

    out!("{}", make_screen(&selected, inline, starting_level));
    if kept.is_empty() {
        outln!(
            " Nothing written. Add normative sentences (\"Never run npm\") to a guidance file, or write {} by hand.",
            paths::CHECKS_FILE
        );
        // Nothing of the repository's own, but any personal rules still need their hooks.
        if !opts.dry_run && !opts.no_hooks {
            if let Some(loaded) = plan_io::load_plan(&root)? {
                outln!("Harnesses: {}", det.describe());
                sync_now(&root, &loaded.plan, &det.targets(), opts.bin, false)?;
            }
        }
        return Ok(0);
    }

    if opts.dry_run {
        outln!("Dry run: no files written.");
        return Ok(0);
    }

    if !opts.yes {
        let stdin = std::io::stdin();
        if !stdin.is_terminal() {
            outln!(
                " Not a terminal: nothing written. Re-run with --yes to accept all ({}) or --level ask|warn|shadow to downgrade.",
                starting_level.as_str()
            );
            return Ok(1);
        }
        loop {
            let n_sel = selected.iter().filter(|&&b| b).count();
            let accept_label = if n_sel == kept.len() {
                format!("accept all ({})", starting_level.as_str())
            } else {
                format!("accept {n_sel}/{} ({})", kept.len(), starting_level.as_str())
            };
            let inline_label = if inline { "checks.yaml" } else { "inline blocks" };
            let next_lvl = next_starting_level(starting_level).as_str();
            out!(" [Enter] {accept_label}  [1,3] toggle  [l] level->{next_lvl}  [i] {inline_label}  [p] prose  [q] quit > ");
            std::io::stdout().flush().ok();
            let mut line = String::new();
            if stdin.lock().read_line(&mut line)? == 0 {
                outln!();
                return Ok(1);
            }
            let input = line.trim();
            match input {
                "" | "y" | "yes" => break,
                "l" => {
                    starting_level = next_starting_level(starting_level);
                    out!("\n{}", make_screen(&selected, inline, starting_level));
                }
                "i" => {
                    inline = !inline;
                    out!("\n{}", make_screen(&selected, inline, starting_level));
                }
                "p" => out!("{}", render_prose(&left)),
                "q" | "n" | "no" => {
                    outln!(" Nothing written.");
                    return Ok(1);
                }
                other => {
                    if let Some(indices) = parse_toggle_indices(other, kept.len()) {
                        for idx in indices {
                            selected[idx] = !selected[idx];
                        }
                        out!("\n{}", make_screen(&selected, inline, starting_level));
                    } else {
                        outln!(" Unknown option `{other}`. Use Enter, numbers like 1,3, l, i, p, or q.");
                    }
                }
            }
        }
    }

    let mut rules: Vec<Rule> = kept
        .iter()
        .enumerate()
        .filter(|(i, _)| selected[*i])
        .map(|(_, p)| p.rule.clone())
        .collect();
    if rules.is_empty() {
        outln!(" No checks selected; nothing written.");
        return Ok(1);
    }
    apply_starting_level(&mut rules, starting_level);
    let level_label = format_level_counts(&rules, starting_level);

    outln!();
    if inline {
        let (written_files, fallback_rules) = write_inline_proposals(&root, &rules)?;
        for (rel, count) in &written_files {
            outln!("Inserted {} inline into {rel} ({level_label}).", plural(*count, "check", "checks"));
        }
        if !fallback_rules.is_empty() {
            let comments = if !repo_configured { prose_comments(&left) } else { Vec::new() };
            let added = write_or_merge_checks_yaml(&root, &fallback_rules, &comments)?;
            if added > 0 {
                let fb_label = format_level_counts(&fallback_rules, starting_level);
                outln!(
                    "Note: {} could not be placed inline (source is not a scanned markdown guidance file); wrote to {} ({fb_label}).",
                    plural(added, "check", "checks"),
                    paths::CHECKS_FILE,
                );
            }
        }
    } else if repo_configured {
        let added = write_or_merge_checks_yaml(&root, &rules, &[])?;
        outln!(
            "Merged {} into {} ({level_label}). Commit this file.",
            plural(added, "new check", "new checks"),
            paths::CHECKS_FILE,
        );
    } else {
        let comments = prose_comments(&left);
        write_or_merge_checks_yaml(&root, &rules, &comments)?;
        outln!(
            "Wrote {} ({}, {level_label}). Commit this file.",
            paths::CHECKS_FILE,
            plural(rules.len(), "check", "checks")
        );
    }

    if !opts.no_hooks {
        let loaded = load(&root)?;
        sync_now(&root, &loaded.plan, &det.targets(), opts.bin, false)?;
    }
    if opts.git_hook {
        git_hook_install(&root, false)?;
    }
    if opts.ci {
        ci_init_in(&root, false, false, true)?;
    }
    outln!("{}", style::dim(level_guidance_line(starting_level)));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{GuidanceFile, GuidanceKind, Language, Toolchain};
    use std::collections::BTreeMap;

    #[test]
    fn init_screen_is_stable() {
        let files = vec![GuidanceFile { path: ".claude/skills/ts/SKILL.md".into(), kind: GuidanceKind::Skill }];
        let tc = Toolchain {
            package_manager: Some("pnpm".into()),
            lockfile: Some("pnpm-lock.yaml".into()),
            test_command: Some("pnpm test".into()),
            test_runner: None,
            language: Language::Node,
            migration_dirs: vec![],
        };
        let sentences = vec![
            guidance::Sentence {
                source: ".claude/skills/ts/SKILL.md".into(),
                line: 7,
                text: "Never run npm, npx or yarn.".into(),
                heading: None,
                introduced_by: None,
                normative: true,
                hedged: false,
                advice: false,
            },
            guidance::Sentence {
                source: ".claude/skills/ts/SKILL.md".into(),
                line: 9,
                text: "Name classes after the domain, never the framework.".into(),
                heading: None,
                introduced_by: None,
                normative: true,
                hedged: false,
                advice: false,
            },
        ];
        let p = catalogue::propose(&sentences, &tc);
        let selected = vec![true; p.proposals.len()];
        let claude_det = DetectedHarnesses {
            reasons: BTreeMap::from([(HarnessId::Claude, vec![".claude/"])]),
        };
        let screen = render_screen(
            &files,
            &tc,
            &p.proposals,
            &p.left_as_prose,
            &ScreenOpts {
                selected: &selected,
                level: Level::Enforce,
                inline: false,
                no_hooks: false,
                git_hook: false,
                ci: false,
                harnesses: &claude_det,
                from_starter_packs: false,
                checks_exist: false,
                dry_run: false,
            },
            None,
        );
        let expected = "\
Read 1 guidance file (1 skill) · pnpm · `pnpm test`
Harnesses: claude (.claude/)

 2 checks proposed, ENFORCE by default (blocks violations with fix hints; downgrade anytime with --level warn|shadow or `ratchet demote`)
    #  id                   kind        pack                source
    1  pnpm-only            action      package-manager     .claude/skills/ts/SKILL.md:7
    2  no-second-lockfile   artifact    package-manager     .claude/skills/ts/SKILL.md:7
 1 sentence left as prose (p)

 Writes: .ratchet/checks.yaml (new, commit this) · .claude/settings.local.json (local, pre-tool enforcement hooks)
";
        assert_eq!(screen, expected);
        assert_eq!(
            prose_comments(&p.left_as_prose),
            ["\"Name classes after the domain, never the framework.\" -> no matching check template (.claude/skills/ts/SKILL.md:9)"]
        );

        let agy_det = DetectedHarnesses {
            reasons: BTreeMap::from([(HarnessId::Antigravity, vec![".agents/"])]),
        };
        let agy_screen = render_screen(
            &files,
            &tc,
            &p.proposals,
            &p.left_as_prose,
            &ScreenOpts {
                selected: &selected,
                level: Level::Shadow,
                inline: false,
                no_hooks: false,
                git_hook: false,
                ci: false,
                harnesses: &agy_det,
                from_starter_packs: false,
                checks_exist: true,
                dry_run: false,
            },
            None,
        );
        assert!(agy_screen.contains(".agents/hooks.json"));
        assert!(agy_screen.contains(" Writes: .ratchet/checks.yaml (updated, commit this) "), "{agy_screen}");
        assert!(agy_screen.contains("SHADOW (observed in the background"));
        assert!(!agy_screen.contains(".claude/settings.local.json"));
    }

    #[test]
    fn toggle_indices_parse_ranges_and_lists() {
        assert_eq!(parse_toggle_indices("1", 5), Some(vec![0]));
        assert_eq!(parse_toggle_indices("1,3", 5), Some(vec![0, 2]));
        assert_eq!(parse_toggle_indices("2-4", 5), Some(vec![1, 2, 3]));
        assert_eq!(parse_toggle_indices("0", 5), None);
        assert_eq!(parse_toggle_indices("6", 5), None);
        assert_eq!(parse_toggle_indices("bad", 5), None);
    }
}
