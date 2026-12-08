//! `ratchet sync`, `ratchet off`, `ratchet on`, and `ratchet uninstall`.

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use ratchet_core::types::Plan;
use ratchet_io::harness::{self, HarnessId};
use ratchet_io::{githook, paths, plan as plan_io, state};

use crate::commands::harness::{resolve_targets, sync_now, sync_preserving_mode, targets, Manifest};
use crate::commands::shared::{find_root, load, plural, print_warnings, remove_exclude_line};
use crate::style::{self, outln};

fn sync_shared(root: &Path, plan: &Plan, harness_spec: Option<&str>) -> Result<i32> {
    let state_dir = paths::state_dir(root);
    if state::load_overrides(&state_dir).disabled {
        outln!("Ratchet is off on this machine; shared hooks block not written. Run `ratchet on` to restore it.");
        return Ok(1);
    }
    let det = resolve_targets(root, harness_spec)?;
    let selected = det.targets();
    let mut synced = 0usize;
    let mut skipped: Vec<HarnessId> = Vec::new();

    for &id in &selected {
        let adapter = harness::adapter(id);
        let Some(shared_path) = adapter.shared_hooks_rel_path() else {
            skipped.push(id);
            continue;
        };
        let Some(report) = adapter.sync_shared(root, plan)? else {
            skipped.push(id);
            continue;
        };
        synced += 1;
        state::set_auto_sync_stamp(&state_dir, id.as_str(), &report.stamp);
        let verb = if report.changed { "written" } else { "unchanged" };
        outln!(
            "Shared {} hooks {verb}: {} in {shared_path} (commit to share with your team), stamp {}.",
            id.display_name(),
            plural(report.handlers, "handler", "handlers"),
            report.stamp,
        );
        if let Some(note) = adapter.post_sync_note() {
            outln!("{} {note}", style::cyan("Note:"));
        }
    }

    if !skipped.is_empty() {
        let names = skipped.iter().map(|id| id.as_str()).collect::<Vec<_>>().join(", ");
        if synced == 0 && harness_spec.is_some() {
            bail!(
                "--shared does not support {names}; supported harnesses: claude, antigravity, cursor, codex, windsurf, gemini"
            );
        }
        outln!(
            "{} skipped {names} for --shared (team-shared hooks are supported for: claude, antigravity, cursor, codex, windsurf, gemini).",
            style::cyan("Note:"),
        );
    }

    if cfg!(windows) && synced > 0 {
        outln!(
            "{} shared hooks use a POSIX `sh` wrapper; Windows teammates need Git Bash or WSL `sh` on PATH (or use local `ratchet sync`).",
            style::cyan("Note:"),
        );
    }

    let _ = plan_io::warm_cache(root, &state_dir);
    Ok(0)
}

pub(crate) fn sync(harness: Option<&str>, bin: Option<&Path>, shared: bool) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    print_warnings(&loaded.warnings);
    if shared {
        return sync_shared(&root, &loaded.plan, harness);
    }
    let det = resolve_targets(&root, harness)?;
    outln!("Harnesses: {}", det.describe());
    Ok(if sync_now(&root, &loaded.plan, &det.targets(), bin, false)? { 0 } else { 1 })
}

pub(crate) fn off() -> Result<i32> {
    let root = find_root()?;
    let state_dir = paths::state_dir(&root);
    let mut removed = false;
    let mut shared_kept = false;
    for &adapter in harness::all() {
        // Never mutate git-tracked `--shared` hook files on `ratchet off`:
        // setting `overrides.disabled = true` disables all hooks locally.
        if adapter.has_shared_hooks(&root) {
            shared_kept = true;
        } else if adapter.remove_in(&root, &state_dir)? {
            removed = true;
        }
        state::clear_auto_sync_stamp(&state_dir, adapter.id().as_str());
    }
    state::update_overrides(&state_dir, |overrides| {
        overrides.disabled = true;
    })?;
    let detail = match (removed, shared_kept) {
        (true, false) => "hooks block removed",
        (false, true) => "shared hooks left intact; disabled locally",
        (true, true) => "local hooks block removed; shared hooks disabled locally",
        (false, false) => "no hooks block was installed",
    };
    outln!("Ratchet is off on this machine ({detail}). checks.yaml and CI are unaffected. `ratchet on` restores it.");
    Ok(0)
}

pub(crate) fn on() -> Result<i32> {
    let root = find_root()?;
    let state_dir = paths::state_dir(&root);
    state::update_overrides(&state_dir, |overrides| {
        overrides.disabled = false;
        overrides.tripped_sessions = 0;
    })?;
    let loaded = load(&root)?;
    sync_preserving_mode(&root, &loaded.plan, &targets(&root, None)?, false)?;
    outln!("Ratchet is on. New hook patterns apply from the next session.");
    Ok(0)
}

pub(crate) fn uninstall(keep_rules: bool) -> Result<i32> {
    let root = find_root()?;
    let state_dir = paths::state_dir(&root);
    let manifest = Manifest::load(&state_dir);
    let mut done = Vec::new();
    for &adapter in harness::all() {
        if adapter.remove_in(&root, &state_dir)? {
            let msg = if adapter.id() == HarnessId::Claude {
                format!("hooks block removed from {}", adapter.hooks_rel_path())
            } else {
                format!("{} hooks removed from {}", adapter.id().display_name(), adapter.hooks_rel_path())
            };
            done.push(msg);
        }
        state::clear_auto_sync_stamp(&state_dir, adapter.id().as_str());
    }
    if manifest.git_hook_installed
        && githook::uninstall_pre_commit(&root, manifest.git_hook_created)?
    {
        done.push("git pre-commit hook block removed".to_string());
    }
    let mut lines = 0;
    for &adapter in harness::all() {
        if manifest.has_exclude(adapter.id()) && remove_exclude_line(&root, adapter.hooks_rel_path()) {
            lines += 1;
        }
    }
    if lines > 0 {
        done.push(format!("{} removed from .git/info/exclude", plural(lines, "line", "lines")));
    }
    if state_dir.exists() {
        state::remove_state(&state_dir)?;
        done.push(format!("state removed ({})", state_dir.display()));
    }
    let checks_file = paths::checks_path(&root);
    if !keep_rules && checks_file.exists() {
        fs::remove_file(&checks_file).with_context(|| format!("cannot remove {}", checks_file.display()))?;
        if let Some(dir) = checks_file.parent() {
            let _ = fs::remove_dir(dir); // only when empty
        }
        done.push(format!("{} removed (an ordinary diff to commit)", paths::CHECKS_FILE));
    }
    if done.is_empty() {
        outln!("Nothing to uninstall.");
    } else {
        outln!("Uninstalled: {}.", done.join("; "));
    }
    Ok(0)
}
