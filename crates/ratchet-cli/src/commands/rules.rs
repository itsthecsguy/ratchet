//! `ratchet promote`, `ratchet demote`, and `ratchet wrong`.

use std::path::Path;

use anyhow::{bail, Context, Result};
use ratchet_core::skill::RuleOrigin;
use ratchet_core::types::{Event, EventKind, Level, Plan};
use ratchet_io::{paths, plan as plan_io, state};

use crate::commands::fixtures::{run_fixtures, FixtureOutcome};
use crate::commands::harness::{sync_preserving_mode, targets};
use crate::commands::shared::{find_root, load, parse_level, plural, print_warnings, short_source, unknown_rule};
use crate::commands::status::{aggregate_events, suggested_promotions};
use crate::style::outln;

/// Edits the `level:` of `id` where the rule is defined (checks.yaml or a
/// rule block) and returns the reloaded plan and the edited file.
fn write_level(root: &Path, id: &str, level: Level, reason: Option<&str>) -> Result<(Plan, String)> {
    let file = plan_io::set_rule_level(root, id, level, reason)?;
    Ok((load(root)?.plan, file))
}

pub(crate) fn promote(id: &str, to: Option<&str>) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    print_warnings(&loaded.warnings);
    let rule = loaded.plan.rule(id).ok_or_else(|| unknown_rule(&loaded.plan, id))?;
    let target = match to {
        Some(s) => parse_level(s)?,
        None => rule.level.stricter(),
    };
    let state_dir = paths::state_dir(&root);

    // Withdrawing a local `ratchet wrong` dispute on a rule already at `target`
    // (including `enforce` rules where `rule.level.stricter() == rule.level`).
    if target == rule.level
        && state::load_overrides(&state_dir).wrong.contains(id)
        && state::update_overrides(&state_dir, |o| o.wrong.remove(id))?
    {
        outln!(
            "{id}: local `ratchet wrong` dispute withdrawn (back to {} on this machine).",
            rule.level.as_str()
        );
        return Ok(0);
    }

    // A check made from a hedged sentence ("try to avoid ...") is capped.
    if let Some(cap) = rule.max_level.filter(|cap| target > *cap) {
        bail!(
            "`{id}` cannot go above {cap} (`max_level: {cap}` in {file}): its sentence allows exceptions: \"{quote}\" ({source}). \
             Make the sentence firm and remove the `max_level` line to promote it further.",
            cap = cap.as_str(),
            file = loaded.origins.get(id).map_or(paths::CHECKS_FILE, |o| o.file()),
            quote = rule.from.quote,
            source = short_source(&rule.from.source, rule.from.line),
        );
    }
    if target <= rule.level {
        bail!("`{id}` is already at {}; `ratchet demote {id} --reason \"...\"` lowers a level", rule.level.as_str());
    }
    // A check that speaks or blocks must be tested.
    match run_fixtures(rule) {
        FixtureOutcome::Ran { failures, .. } if failures.is_empty() => {}
        FixtureOutcome::Ran { failures, .. } => {
            bail!("`{id}` fails its own fixtures and stays at {}: {}", rule.level.as_str(), failures.join("; "))
        }
        FixtureOutcome::None => bail!("`{id}` has no examples; add a matching and a non-matching one (`bad:` / `ok:` in its rule block, `tests:` in checks.yaml) before promoting"),
        FixtureOutcome::Skipped(why) => bail!("`{id}` cannot be promoted: {why}"),
    }
    let from = rule.level;
    let is_personal = loaded.origins.get(id).is_some_and(RuleOrigin::is_user);
    let (plan, file) = write_level(&root, id, target, None)?;

    // Promoting is also how a local `ratchet wrong` is withdrawn.
    if state::load_overrides(&state_dir).wrong.contains(id) {
        let _ = state::update_overrides(&state_dir, |o| o.wrong.remove(id))?;
    }
    let scope_note = if is_personal {
        "personal guidance file"
    } else {
        "an ordinary diff to commit"
    };
    outln!("{id}: {} -> {} in {} ({scope_note}).", from.as_str(), target.as_str(), file);
    sync_preserving_mode(&root, &plan, &targets(&root, None)?, false)?;
    outln!("Level changes on an already-hooked pattern apply on the next call; new patterns from the next session.");
    Ok(0)
}

pub(crate) fn promote_suggested(to: Option<&str>) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    print_warnings(&loaded.warnings);
    let requested = match to {
        Some(s) => Some(parse_level(s)?),
        None => None,
    };
    let state_dir = paths::state_dir(&root);
    let overrides = state::load_overrides(&state_dir);
    let events = state::read_events(&state_dir)
        .with_context(|| format!("cannot read the recorded events in {}", state_dir.display()))?;
    let hits = aggregate_events(&events).hits;
    let candidates = suggested_promotions(&loaded.plan, &hits, &overrides, requested);
    if candidates.is_empty() {
        outln!("No checks qualify for suggested promotion (need recorded hits and 0 disputes).");
        return Ok(0);
    }

    let mut latest_plan = loaded.plan.clone();
    let mut promoted_ids = Vec::new();
    for (id, from, target, _) in &candidates {
        let is_personal = loaded.origins.get(id).is_some_and(RuleOrigin::is_user);
        let (plan, file) = write_level(&root, id, *target, None)?;
        latest_plan = plan;
        promoted_ids.push(id.clone());
        let scope_note = if is_personal {
            "personal guidance file"
        } else {
            "an ordinary diff to commit"
        };
        outln!("{id}: {} -> {} in {} ({scope_note}).", from.as_str(), target.as_str(), file);
    }
    if promoted_ids.iter().any(|id| overrides.wrong.contains(id)) {
        state::update_overrides(&state_dir, |o| {
            for id in &promoted_ids {
                o.wrong.remove(id);
            }
        })?;
    }
    sync_preserving_mode(&root, &latest_plan, &targets(&root, None)?, false)?;
    outln!("Promoted {}.", plural(candidates.len(), "suggested check", "suggested checks"));
    Ok(0)
}

pub(crate) fn demote(id: &str, reason: &str, to: Option<&str>) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    print_warnings(&loaded.warnings);
    let rule = loaded.plan.rule(id).ok_or_else(|| unknown_rule(&loaded.plan, id))?;
    let reason = reason.trim();
    if reason.is_empty() {
        bail!("--reason must not be empty: it is what lets the no-weaken check pass");
    }
    let target = match to {
        Some(s) => parse_level(s)?,
        None => rule.level.weaker(),
    };
    if target >= rule.level {
        if to.is_some() {
            bail!(
                "`{id}` is at {}; `--to {}` is not lower (demote lowers a level; `ratchet promote {id}` raises one)",
                rule.level.as_str(),
                target.as_str()
            );
        }
        bail!("`{id}` is at {}; nothing lower to demote to (use `ratchet promote` to raise)", rule.level.as_str());
    }
    let from = rule.level;
    let (plan, file) = write_level(&root, id, target, Some(reason))?;
    outln!("{id}: {} -> {} in {}, reason recorded.", from.as_str(), target.as_str(), file);
    sync_preserving_mode(&root, &plan, &targets(&root, None)?, false)?;
    Ok(0)
}

pub(crate) fn wrong(id: &str) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    let rule = loaded.plan.rule(id).ok_or_else(|| unknown_rule(&loaded.plan, id))?;
    let state_dir = paths::state_dir(&root);
    let new = state::update_overrides(&state_dir, |o| o.wrong.insert(id.to_string()))?;
    state::append_event(
        &state_dir,
        &Event {
            ts: state::now_secs(),
            kind: EventKind::Dispute,
            session_id: String::new(),
            surface: "wrong".to_string(),
            rule_id: Some(id.to_string()),
            detail: format!("was {}", rule.level.as_str()),
            duration_ms: None,
        },
    )?;
    let origin = loaded.origins.get(id);
    let is_personal = origin.is_some_and(RuleOrigin::is_user);
    outln!(
        "{id} is {} shadow on this machine (it was {} in {}). Dispute recorded.",
        if new { "now" } else { "already" },
        rule.level.as_str(),
        origin.map_or("checks.yaml", |o| if matches!(o, RuleOrigin::Sidecar) { "checks.yaml" } else { o.file() })
    );
    if is_personal {
        outln!("This is a personal rule. To lower it permanently: `ratchet demote {id} --reason \"...\"`. To withdraw: `ratchet promote {id}`.");
    } else {
        outln!("CI still runs it. For the team: `ratchet demote {id} --reason \"...\"`. To withdraw: `ratchet promote {id}`.");
    }
    Ok(0)
}
