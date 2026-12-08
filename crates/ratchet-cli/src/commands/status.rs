//! `ratchet status`: rules, levels, ROI summary, hook sync state, and suggestions.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use ratchet_core::types::{Event, EventKind, Level, Plan};
use ratchet_io::harness::{self, HarnessId};
use ratchet_io::{paths, settings, state};

use crate::commands::fixtures::{run_fixtures, FixtureOutcome};
use crate::commands::harness::{detect_harnesses, resync_if_stale, Manifest};
use crate::commands::shared::{
    find_root, load, origin_label_or_sidecar, parse_duration_secs, personal_badge, plural, print_warnings,
    SESSION_MAX_AGE_DAYS,
};
use crate::style::{self, outln};

#[derive(Default, Clone)]
pub(crate) struct Hits {
    pub blocked: usize,
    pub asked: usize,
    pub approved: usize,
    pub warned: usize,
    pub would_block: usize,
    pub disputed: usize,
    pub last: Option<String>,
}

pub(crate) struct HarnessStatus {
    pub id: HarnessId,
    pub state: &'static str,
    pub shared: bool,
    pub stamp: Option<String>,
    pub file: &'static str,
    pub text_line: String,
    pub styled_line: String,
}

pub(crate) fn collect_harness_states(root: &Path, plan: &Plan, disabled: bool) -> Vec<HarnessStatus> {
    let expected = settings::hook_stamp(plan);
    let state_dir = paths::state_dir(root);
    let manifest = Manifest::load(&state_dir);
    let det = detect_harnesses(root);
    let mut out = Vec::new();

    for &adapter in harness::all() {
        let id = adapter.id();
        let stamp_res = adapter.stamp(root);
        let wanted = det.contains(id)
            || manifest.has_harness(id)
            || (id != HarnessId::Claude && !adapter.detect_in_repo(root).is_empty());
        if !wanted && matches!(stamp_res, Ok(None)) {
            continue;
        }
        let label = if id == HarnessId::Claude {
            "hooks".to_string()
        } else {
            format!("{} hooks", id.as_str())
        };
        let is_shared = adapter.has_shared_hooks(root);
        let file = if is_shared {
            adapter.shared_hooks_rel_path().unwrap_or(adapter.hooks_rel_path())
        } else {
            adapter.hooks_rel_path()
        };

        if disabled {
            let stamp = stamp_res.ok().flatten();
            let plain = format!("{label}: off on this machine (`ratchet on` restores them)");
            let styled = format!("{label}: {}", style::warn("off on this machine (`ratchet on` restores them)"));
            out.push(HarnessStatus {
                id,
                state: "off",
                shared: is_shared,
                stamp,
                file,
                text_line: plain,
                styled_line: styled,
            });
            continue;
        }

        let (state_str, stamp_opt, plain, styled) = match stamp_res {
            // Same rules, but not the block this version writes.
            Ok(Some(s))
                if s == expected && is_shared && matches!(adapter.shared_hooks_differ(root, plan), Ok(Some(true))) =>
            {
                let note = "written by another version of ratchet; `ratchet sync --shared` updates it";
                (
                    "in_sync",
                    Some(s.clone()),
                    format!("{label}: in sync (shared, stamp {s}); {note}"),
                    format!("{label}: {} (shared, stamp {s}); {}", style::green("in sync"), style::warn(note)),
                )
            }
            Ok(Some(s)) if s == expected && is_shared => (
                "in_sync",
                Some(s.clone()),
                format!("{label}: in sync (shared, stamp {s})"),
                format!("{label}: {} (shared, stamp {s})", style::green("in sync")),
            ),
            Ok(Some(s)) if s == expected => (
                "in_sync",
                Some(s.clone()),
                format!("{label}: in sync (stamp {s})"),
                format!("{label}: {} (stamp {s})", style::green("in sync")),
            ),
            Ok(Some(s)) if is_shared => (
                "out_of_date",
                Some(s.clone()),
                format!("{label}: out of date (shared, stamp {s}, rules {expected}); run `ratchet sync --shared`"),
                format!(
                    "{label}: {} (shared, stamp {s}, rules {expected}); run `ratchet sync --shared`",
                    style::warn("out of date")
                ),
            ),
            Ok(Some(s)) => (
                "out_of_date",
                Some(s.clone()),
                format!("{label}: out of date (stamp {s}, rules {expected}); run `ratchet sync`"),
                format!(
                    "{label}: {} (stamp {s}, rules {expected}); run `ratchet sync`",
                    style::warn("out of date")
                ),
            ),
            Ok(None) if id == HarnessId::Claude => (
                "not_installed",
                None,
                "hooks: not installed on this machine; run `ratchet sync`".to_string(),
                format!("hooks: {}; run `ratchet sync`", style::warn("not installed on this machine")),
            ),
            Ok(None) => (
                "not_installed",
                None,
                format!("{label}: not installed; run `ratchet sync --harness {}`", id.as_str()),
                format!("{label}: {}; run `ratchet sync --harness {}`", style::warn("not installed"), id.as_str()),
            ),
            Err(e) => (
                "error",
                None,
                format!("{label}: {} cannot be read ({e})", adapter.hooks_rel_path()),
                format!("{label}: {} ({e})", style::err(&format!("{} cannot be read", adapter.hooks_rel_path()))),
            ),
        };
        out.push(HarnessStatus {
            id,
            state: state_str,
            shared: is_shared,
            stamp: stamp_opt,
            file,
            text_line: plain,
            styled_line: styled,
        });
    }

    out
}

fn hook_state_lines(harnesses: &[HarnessStatus], disabled: bool, colored: bool) -> String {
    if disabled {
        let plain = "hooks: off on this machine (`ratchet on` restores them)";
        return if colored {
            format!("hooks: {}", style::warn("off on this machine (`ratchet on` restores them)"))
        } else {
            plain.to_string()
        };
    }
    harnesses
        .iter()
        .map(|h| if colored { h.styled_line.as_str() } else { h.text_line.as_str() })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) struct EventSummary {
    pub hits: BTreeMap<String, Hits>,
    pub fail_open: usize,
    pub deferrals: usize,
    pub slow_hooks: usize,
    pub max_slow_hook_ms: Option<u64>,
}

pub(crate) fn aggregate_events(events: &[Event]) -> EventSummary {
    let mut hits: BTreeMap<String, Hits> = BTreeMap::new();
    let (mut fail_open, mut deferrals, mut slow_hooks) = (0usize, 0usize, 0usize);
    let mut max_slow_hook_ms: Option<u64> = None;
    for e in events {
        match e.kind {
            EventKind::FailOpen => fail_open += 1,
            EventKind::Deferral => deferrals += 1,
            EventKind::SlowHook => {
                slow_hooks += 1;
                if let Some(ms) = e.duration_ms {
                    max_slow_hook_ms = Some(max_slow_hook_ms.map_or(ms, |cur| cur.max(ms)));
                }
            }
            _ => {}
        }
        if matches!(e.kind, EventKind::FailOpen | EventKind::Deferral | EventKind::SlowHook) {
            continue;
        }
        let Some(id) = &e.rule_id else { continue };
        let h = hits.entry(id.clone()).or_default();
        match e.kind {
            EventKind::Violation => h.blocked += 1,
            EventKind::Ask => h.asked += 1,
            EventKind::Approved => h.approved += 1,
            EventKind::Warn => h.warned += 1,
            EventKind::ShadowHit => h.would_block += 1,
            EventKind::Dispute => h.disputed += 1,
            EventKind::FailOpen | EventKind::Deferral | EventKind::SlowHook => {}
        }
        if e.kind != EventKind::Dispute && !e.detail.is_empty() {
            h.last = Some(e.detail.clone());
        }
    }
    EventSummary { hits, fail_open, deferrals, slow_hooks, max_slow_hook_ms }
}

/// Shadow/warn rules with hits and 0 disputes that pass their fixtures and can be promoted.
/// Returns `(rule_id, current_level, target_level, hit_count)`.
pub(crate) fn suggested_promotions(
    plan: &Plan,
    hits: &BTreeMap<String, Hits>,
    overrides: &ratchet_core::types::Overrides,
    requested_to: Option<Level>,
) -> Vec<(String, Level, Level, usize)> {
    let mut out = Vec::new();
    for rule in &plan.rules {
        if rule.level >= Level::Enforce || !rule.is_supported() || overrides.wrong.contains(&rule.id) {
            continue;
        }
        let Some(h) = hits.get(&rule.id) else { continue };
        let qualifying_hits = h.would_block + h.warned;
        if qualifying_hits == 0 || h.disputed > 0 {
            continue;
        }
        let desired = requested_to.unwrap_or(Level::Enforce);
        let target = match rule.max_level {
            Some(cap) if desired > cap => cap,
            _ => desired,
        };
        if target <= rule.level {
            continue;
        }
        if !matches!(run_fixtures(rule), FixtureOutcome::Ran { ref failures, .. } if failures.is_empty()) {
            continue;
        }
        out.push((rule.id.clone(), rule.level, target, qualifying_hits));
    }
    out
}

/// Rules with high dispute rates (or currently overridden via `ratchet wrong`) that may need demotion.
fn suggested_demotions(
    plan: &Plan,
    hits: &BTreeMap<String, Hits>,
    overrides: &ratchet_core::types::Overrides,
) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for rule in &plan.rules {
        if rule.level <= Level::Shadow {
            continue;
        }
        let h = hits.get(&rule.id).cloned().unwrap_or_default();
        let high_dispute = h.disputed > 0
            && (overrides.wrong.contains(&rule.id)
                || h.disputed >= 2
                || h.disputed * 2 >= (h.blocked + h.asked + h.warned + h.disputed));
        if high_dispute {
            out.push((rule.id.clone(), h.disputed));
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RecoverySummary {
    pub sessions: usize,
    pub self_corrected: u64,
    pub direct_self_corrected: u64,
    pub unresolved_blocks: u64,
    pub repeat_blocks: u64,
    pub approved_denies: u64,
}

impl RecoverySummary {
    pub(crate) fn blocks_evaluated(&self) -> u64 {
        self.self_corrected.saturating_add(self.unresolved_blocks)
    }

    fn round3(num: u64, den: u64) -> Option<f64> {
        if den == 0 {
            return None;
        }
        Some(((num as f64 / den as f64) * 1000.0).round() / 1000.0)
    }

    pub(crate) fn self_correction_rate(&self) -> Option<f64> {
        Self::round3(self.self_corrected, self.blocks_evaluated())
    }

    pub(crate) fn direct_self_correction_rate(&self) -> Option<f64> {
        Self::round3(self.direct_self_corrected, self.blocks_evaluated())
    }

    pub(crate) fn format_line(&self, approved_once: usize) -> Option<String> {
        let evaluated = self.blocks_evaluated();
        if evaluated == 0 && self.self_corrected == 0 && self.repeat_blocks == 0 && approved_once == 0 {
            return None;
        }
        let mut parts = Vec::new();
        if let Some(pct) = (self.self_corrected * 100 + evaluated / 2).checked_div(evaluated) {
            parts.push(format!(
                "{} self-corrected ({pct}% of {evaluated}; {} direct)",
                self.self_corrected, self.direct_self_corrected
            ));
        } else if self.self_corrected > 0 {
            parts.push(format!("{} self-corrected", self.self_corrected));
        }
        if self.repeat_blocks > 0 {
            parts.push(format!(
                "{} escalated",
                plural(self.repeat_blocks as usize, "repeat block", "repeat blocks")
            ));
        }
        if approved_once > 0 {
            parts.push(format!("{approved_once} approved once"));
        }
        Some(format!("Recovery: {}", parts.join(" · ")))
    }
}

pub(crate) fn collect_recovery_summary(state_dir: &Path, min_ts: Option<u64>) -> RecoverySummary {
    let session_ids = state::list_sessions(state_dir).unwrap_or_default();
    let mut out = RecoverySummary { sessions: session_ids.len(), ..Default::default() };
    for id in &session_ids {
        if let Ok(sess) = state::load_session_since(state_dir, id, min_ts) {
            out.self_corrected = out.self_corrected.saturating_add(sess.self_corrected);
            out.direct_self_corrected = out.direct_self_corrected.saturating_add(sess.direct_self_corrected);
            out.unresolved_blocks = out.unresolved_blocks.saturating_add(sess.unresolved_blocks());
            out.repeat_blocks = out.repeat_blocks.saturating_add(sess.repeat_blocks);
            out.approved_denies = out.approved_denies.saturating_add(sess.approved_denies);
        }
    }
    out
}

pub(crate) fn status(json: bool, show_all: bool, since: Option<&str>) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    let plan = &loaded.plan;
    let state_dir = paths::state_dir(&root);
    let overrides = state::load_overrides(&state_dir);
    if !overrides.disabled {
        resync_if_stale(&root, plan, json)?;
    }
    let _ = state::prune_sessions(&state_dir, SESSION_MAX_AGE_DAYS);
    let all_events = state::read_events(&state_dir).unwrap_or_default();
    let cutoff = match since {
        Some(spec) => {
            let secs = parse_duration_secs(spec)?;
            Some(state::now_secs().saturating_sub(secs))
        }
        None => None,
    };
    let events: Vec<Event> = match cutoff {
        Some(min_ts) => all_events.into_iter().filter(|e| e.ts >= min_ts).collect(),
        None => all_events,
    };
    let recovery = collect_recovery_summary(&state_dir, cutoff);
    let sessions = recovery.sessions;
    let self_corrected = recovery.self_corrected;
    let repeat_blocks = recovery.repeat_blocks;

    let EventSummary { hits, fail_open, deferrals, slow_hooks, max_slow_hook_ms } = aggregate_events(&events);
    let prevented: usize = hits.values().map(|h| h.blocked).sum();
    let asked: usize = hits.values().map(|h| h.asked).sum();
    let approved_once: usize = hits.values().map(|h| h.approved).sum();
    let shadow_hits: usize = hits.values().map(|h| h.would_block).sum();
    let warns: usize = hits.values().map(|h| h.warned).sum();
    let disputes: usize = hits.values().map(|h| h.disputed).sum();
    let now = state::now_secs();
    let active_waivers: Vec<_> = overrides.waivers.iter().filter(|w| w.is_active(now)).collect();
    let promote_suggestions = suggested_promotions(plan, &hits, &overrides, None);
    let demote_suggestions = suggested_demotions(plan, &hits, &overrides);
    let count = |l: Level| plan.rules.iter().filter(|r| r.level == l).count();
    let harness_states = collect_harness_states(&root, plan, overrides.disabled);
    // Guidance files `.ratchet/ignore` leaves out give the plan no rules:
    // say so here, where someone looks when a rule has stopped firing.
    let left_out = ratchet_io::skills::discover(&root).map(|found| found.ignored).unwrap_or_default();

    if json {
        let rules_json: Vec<serde_json::Value> = plan
            .rules
            .iter()
            .map(|rule| {
                let h = hits.get(&rule.id).cloned().unwrap_or_default();
                serde_json::json!({
                    "id": rule.id,
                    "level": rule.level.as_str(),
                    "kind": rule.kind.as_str(),
                    "origin": origin_label_or_sidecar(loaded.origins.get(&rule.id)),
                    "locked": rule.locked,
                    "blocked": h.blocked,
                    "asked": h.asked,
                    "approved": h.approved,
                    "warned": h.warned,
                    "would_block": h.would_block,
                    "disputed": h.disputed,
                    "last": h.last,
                    "wrong_override": overrides.wrong.contains(&rule.id),
                    "supported": rule.is_supported(),
                })
            })
            .collect();
        let harnesses_json: Vec<serde_json::Value> = harness_states
            .iter()
            .map(|h| {
                serde_json::json!({
                    "id": h.id.as_str(),
                    "state": h.state,
                    "shared": h.shared,
                    "stamp": h.stamp,
                    "file": h.file,
                })
            })
            .collect();
        let promote_json: Vec<serde_json::Value> = promote_suggestions
            .iter()
            .map(|(id, from, target, count)| {
                serde_json::json!({
                    "id": id,
                    "from": from.as_str(),
                    "to": target.as_str(),
                    "hits": count,
                    "command": format!("ratchet promote {id} --to {}", target.as_str()),
                })
            })
            .collect();
        let demote_json: Vec<serde_json::Value> = demote_suggestions
            .iter()
            .map(|(id, disputed)| {
                serde_json::json!({
                    "id": id,
                    "disputes": disputed,
                    "command": format!("ratchet demote {id} --reason \"...\""),
                })
            })
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "since": since,
            "roi": {
                "prevented": prevented,
                "asked": asked,
                "approved": approved_once,
                "shadow_hits": shadow_hits,
                "warns": warns,
                "disputes": disputes,
                "sessions": sessions,
                "self_corrected": self_corrected,
                "direct_self_corrected": recovery.direct_self_corrected,
                "blocks_evaluated": recovery.blocks_evaluated(),
                "unresolved_blocks": recovery.unresolved_blocks,
                "self_correction_rate": recovery.self_correction_rate(),
                "direct_self_correction_rate": recovery.direct_self_correction_rate(),
                "repeat_blocks": repeat_blocks,
                "fail_open": fail_open,
                "deferrals": deferrals,
                "slow_hooks": slow_hooks,
                "max_slow_hook_ms": max_slow_hook_ms,
            },
            "summary": {
                "total": plan.rules.len(),
                "shadow": count(Level::Shadow),
                "warn": count(Level::Warn),
                "ask": count(Level::Ask),
                "enforce": count(Level::Enforce),
            },
            "active_waivers": active_waivers.len(),
            "ignored": left_out,
            "hooks": hook_state_lines(&harness_states, overrides.disabled, false),
            "harnesses": harnesses_json,
            "rules": rules_json,
            "suggestions": {
                "promote": promote_json,
                "demote": demote_json,
            },
            // The `note:` lines the text output prints (a replaced or broken personal rule).
            "notes": loaded.warnings.iter().map(|w| w.to_string()).collect::<Vec<_>>(),
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(0);
    }

    let window_suffix = since.map(|s| format!(" (last {s})")).unwrap_or_default();
    outln!(
        "{}",
        style::bold(&format!(
            "{} prevented · {} · {} · {}{window_suffix}",
            plural(prevented, "agent mistake", "agent mistakes"),
            plural(shadow_hits, "shadow hit", "shadow hits"),
            plural(disputes, "dispute", "disputes"),
            plural(sessions, "session", "sessions"),
        ))
    );
    if let Some(line) = recovery.format_line(approved_once) {
        outln!("{line}");
    }
    let ask_count = count(Level::Ask);
    let ask_part = if ask_count > 0 { format!(" · {ask_count} ask") } else { String::new() };
    outln!(
        "{} · {} shadow · {} warn{ask_part} · {} enforce",
        plural(plan.rules.len(), "check", "checks"),
        count(Level::Shadow),
        count(Level::Warn),
        count(Level::Enforce),
    );
    if !left_out.is_empty() {
        let shown: Vec<&str> = left_out.iter().take(3).map(String::as_str).collect();
        let more = if left_out.len() > shown.len() { format!(" and {} more", left_out.len() - shown.len()) } else { String::new() };
        outln!(
            "{} left out by {}: {}{more}",
            plural(left_out.len(), "guidance file", "guidance files"),
            ratchet_io::skills::IGNORE_FILE,
            ratchet_core::render::sanitize(&shown.join(", ")),
        );
    }
    outln!("{}", hook_state_lines(&harness_states, overrides.disabled, true));
    if slow_hooks > 0 {
        let max_part = max_slow_hook_ms.map(|ms| format!(" (max {ms} ms)")).unwrap_or_default();
        outln!(
            "{} {} recorded{max_part}; run `ratchet doctor` for details",
            style::warn("Slow hooks:"),
            plural(slow_hooks, "slow hook", "slow hooks"),
        );
    }
    if !active_waivers.is_empty() {
        outln!(
            "Pending one-shot approvals: {} (run `ratchet approve --list` or `--clear`)",
            active_waivers.len()
        );
    }

    let id_w = plan.rules.iter().map(|r| r.id.len()).max().unwrap_or(0);
    let mut quiet = 0usize;
    for rule in &plan.rules {
        let h = hits.get(&rule.id).cloned().unwrap_or_default();
        let overridden = overrides.wrong.contains(&rule.id);
        let unsupported = !rule.is_supported();
        let total = h.blocked + h.asked + h.approved + h.warned + h.would_block + h.disputed;
        if !show_all && total == 0 && !overridden && !unsupported && rule.level == Level::Shadow {
            quiet += 1;
            continue;
        }
        let mut parts = Vec::new();
        if h.blocked > 0 {
            parts.push(format!("{} blocked", h.blocked));
        }
        if h.asked > 0 {
            parts.push(format!("{} asked", h.asked));
        }
        if h.approved > 0 {
            parts.push(format!("{} approved", h.approved));
        }
        if h.warned > 0 {
            parts.push(format!("{} warned", h.warned));
        }
        if h.would_block > 0 {
            parts.push(format!("{} would-block", h.would_block));
        }
        if h.disputed > 0 {
            parts.push(format!("{} disputed", h.disputed));
        }
        if parts.is_empty() {
            parts.push("0 hits".to_string());
        }
        let mut line = format!(
            "  {}  {}  {:9}  {}",
            style::styled_pad(&rule.id, id_w, style::bold),
            style::level_padded(rule.level, 7),
            rule.kind.as_str(),
            parts.join(" · "),
        );
        let badge = personal_badge(loaded.origins.get(&rule.id), rule.locked);
        if !badge.is_empty() {
            line.push_str(&format!("  {}", style::cyan(badge)));
        }
        if let Some(last) = &h.last {
            let short: String = last.chars().take(60).collect();
            line.push_str(&format!("   {}", style::dim(&format!("last: {}", short.replace('\n', " ")))));
        }
        if overridden {
            line.push_str(&format!("   {}", style::yellow("(shadow on this machine: ratchet wrong)")));
        }
        if unsupported {
            line.push_str(&format!("   {}", style::dim("(not evaluated by this build)")));
        }
        outln!("{line}");
    }
    if quiet > 0 {
        outln!(
            "  {}",
            style::dim(&format!("{:id_w$}  shadow   0 hits (pass --all to list)", plural(quiet, "check", "checks")))
        );
    }
    if fail_open + deferrals > 0 {
        outln!("{}", style::warn(&format!("{fail_open} fail-open · {deferrals} deferred (see `ratchet doctor`)")));
    }
    for (id, _, target, count) in &promote_suggestions {
        outln!(
            "{} ratchet promote {id} --to {}  ({}, 0 disputes)",
            style::green("Suggested:"),
            target.as_str(),
            plural(*count, "hit", "hits"),
        );
    }
    if promote_suggestions.len() > 1 {
        outln!("  (run `ratchet promote --suggested` to promote all {})", promote_suggestions.len());
    }
    for (id, disputed) in &demote_suggestions {
        outln!(
            "{} ratchet demote {id} --reason \"...\"  ({})",
            style::warn("Disputed:"),
            plural(*disputed, "dispute", "disputes"),
        );
    }
    print_warnings(&loaded.warnings);
    Ok(0)
}
