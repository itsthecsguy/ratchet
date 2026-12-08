//! `ratchet baseline`: record the warnings `ratchet lint --strict` reports
//! today, so lint fails only on a new one.

use anyhow::{Context, Result};
use ratchet_io::{paths, state};

use crate::commands::shared::{find_root, plural};
use crate::lint::baseline::{Baseline, BASELINE_FILE};
use crate::lint::{self, DiskFacts, LintOptions};
use crate::style::{self, outln};

/// Writes, updates or (`prune`) only shrinks `.ratchet/lint-baseline.json`.
///
/// The warnings are those of the whole repository under `--strict`, which
/// raises every warning lint has. Without `prune`, an entry the old
/// baseline did not have is added, with `reason` when one is given;
/// `ratchet check --ci` reports an added entry as a weakening unless it has
/// a reason.
pub(crate) fn baseline_cmd(prune: bool, reason: Option<&str>, json: bool) -> Result<i32> {
    let root = find_root()?;
    let input = lint::collect(&LintOptions { strict: true, no_baseline: true, ..LintOptions::default() })?;
    let report = lint::lint(&input, &DiskFacts, true);
    let place = |d: &ratchet_core::skill::Diagnostic| {
        // A warning about a rule in checks.yaml is reported against that
        // file, which is not one of the guidance files.
        if d.file == paths::CHECKS_FILE && input.sidecars.contains_key(&root) {
            return Some(paths::CHECKS_FILE.to_owned());
        }
        input.files.iter().find(|f| f.file.path == d.file && f.root.as_deref() == Some(root.as_path())).and_then(|f| f.rel.clone())
    };
    let current = Baseline::of_warnings(&report, place);
    let old = Baseline::load(&root)?;
    let before = old.clone().unwrap_or_default();

    let next = if prune { before.pruned_to(&current) } else { before.updated_to(&current, reason) };
    let added: usize = next.added_since(&before).iter().map(|e| e.count).sum();
    let removed: usize = before.added_since(&next).iter().map(|e| e.count).sum();

    paths::refuse_link_out(&root, BASELINE_FILE)?;
    let path = root.join(BASELINE_FILE);
    let wrote = if next.is_empty() {
        if old.is_some() {
            std::fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?;
        }
        false
    } else if old.as_ref() != Some(&next) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
        }
        state::write_atomic(&path, next.render().as_bytes()).with_context(|| format!("cannot write {}", path.display()))?;
        true
    } else {
        false
    };

    if json {
        outln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "version": 1,
                "file": BASELINE_FILE,
                "recorded": next.len(),
                "added": added,
                "removed": removed,
                "errors": report.summary.errors,
                "written": wrote,
            }))?
        );
        return Ok(0);
    }

    match (&old, next.is_empty()) {
        (None, true) if prune => outln!("No {BASELINE_FILE} to prune."),
        (None, true) => outln!("No warnings to record: `ratchet lint --strict` is clean."),
        (Some(_), true) => outln!("Every recorded warning is fixed; removed {BASELINE_FILE}."),
        (None, false) => {
            outln!("Recorded {} in {BASELINE_FILE}. Commit this file.", plural(next.len(), "warning", "warnings"));
            outln!("`ratchet lint --strict` now fails only on a warning that is not in it.");
        }
        (Some(_), false) if added == 0 && removed == 0 => {
            outln!("{BASELINE_FILE} is up to date: {} recorded.", plural(next.len(), "warning", "warnings"));
        }
        (Some(_), false) => {
            outln!(
                "Updated {BASELINE_FILE}: {} recorded ({added} added, {removed} removed).",
                plural(next.len(), "warning", "warnings")
            );
            if added > 0 && reason.is_none() {
                outln!(
                    "  {} `ratchet check --ci` reports an added entry as a weakening; fix the warning, or record why with --reason \"...\".",
                    style::warn("note:")
                );
            }
        }
    }
    if prune && current.added_since(&before).iter().any(|e| e.count > 0) {
        let new: usize = current.added_since(&before).iter().map(|e| e.count).sum();
        outln!("  {} not recorded: --prune only removes. Run `ratchet lint` to see {}.", plural(new, "new warning is", "new warnings are"), if new == 1 { "it" } else { "them" });
    }
    if report.summary.errors > 0 {
        outln!("  {} not recorded: a baseline holds warnings only.", plural(report.summary.errors, "error is", "errors are"));
    }
    Ok(0)
}
