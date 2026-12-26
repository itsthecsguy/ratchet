//! `ratchet doctor`: installation diagnostics and `--fix` repair.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use ratchet_core::skill::RuleOrigin;
use ratchet_core::types::{Event, EventKind, Overrides, Plan};
use ratchet_io::harness::{self, HarnessId};
use ratchet_io::{paths, plan as plan_io, settings, state};

use crate::commands::fixtures::{run_fixtures, FixtureOutcome};
use crate::commands::harness::{detect_harnesses, same_binary_path, sync_now, Manifest};
use crate::commands::shared::{find_root, format_utc_ts, plural};
use crate::style::{self, outln};

fn managed_settings_candidates() -> Vec<PathBuf> {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut paths = vec![
        PathBuf::from("/etc/claude-code/managed-settings.json"),
        PathBuf::from("/Library/Application Support/ClaudeCode/managed-settings.json"),
    ];
    #[cfg(windows)]
    {
        let program_data = std::env::var_os("ProgramData")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        paths.push(program_data.join("ClaudeCode").join("managed-settings.json"));
    }
    paths
}

fn managed_settings_note() -> Option<String> {
    for path in managed_settings_candidates() {
        let Ok(text) = fs::read_to_string(&path) else { continue };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        for key in ["disableAllHooks", "allowManagedHooksOnly"] {
            if value.get(key).and_then(|v| v.as_bool()) == Some(true) {
                return Some(format!(
                    "{} sets {key}: local hooks are suppressed; only CI checks apply",
                    path.display()
                ));
            }
        }
    }
    None
}

struct DoctorReport {
    json: bool,
    problems: usize,
    warnings: usize,
    checks: Vec<serde_json::Value>,
    notes: Vec<String>,
    fixes_applied: Vec<String>,
}

impl DoctorReport {
    fn new(json: bool) -> Self {
        Self {
            json,
            problems: 0,
            warnings: 0,
            checks: Vec::new(),
            notes: Vec::new(),
            fixes_applied: Vec::new(),
        }
    }

    fn record(&mut self, status: &'static str, text: String) {
        if status == "error" {
            self.problems += 1;
        } else if status == "warn" {
            self.warnings += 1;
        }
        self.checks.push(serde_json::json!({ "status": status, "message": text }));
        if !self.json {
            let prefix = match status {
                "ok" => style::ok("ok "),
                "warn" => style::warn("wn "),
                _ => style::err("!! "),
            };
            outln!("{prefix} {text}");
        }
    }

    fn note(&mut self, text: String) {
        self.notes.push(text.clone());
        if !self.json {
            outln!("    {}", style::dim(&text));
        }
    }
}

fn apply_doctor_fixes(
    root: &Path,
    state_dir: &Path,
    binary: &Path,
    cache_fresh_before: bool,
    overrides: &mut Overrides,
    loaded_plan: &Result<Option<plan_io::Loaded>>,
    fixes_applied: &mut Vec<String>,
) {
    if overrides.tripped_sessions > 0
        && state::update_overrides(state_dir, |o| {
            o.tripped_sessions = 0;
        })
        .is_ok()
    {
        overrides.tripped_sessions = 0;
        fixes_applied.push("cleared tripped circuit breaker (tripped_sessions -> 0)".to_string());
    }

    let Ok(Some(loaded)) = loaded_plan else {
        return;
    };
    let plan = &loaded.plan;
    let expected = settings::hook_stamp(plan);
    let det = detect_harnesses(root);
    let mut manifest = Manifest::load(state_dir);
    let mut manifest_changed = false;

    for &adapter in harness::all() {
        let id = adapter.id();
        if adapter.has_shared_hooks(root) {
            continue;
        }
        let hooks_file = harness::hooks_path(id, root);
        if hooks_file.is_file() && (id == HarnessId::Claude || adapter.created_by_ratchet(root)) {
            if let Ok(true) = settings::ensure_exclude(root, adapter.hooks_rel_path()) {
                if manifest.exclude_harnesses.insert(id) {
                    manifest_changed = true;
                }
                fixes_applied.push(format!(
                    "repaired .git/info/exclude for {}",
                    adapter.hooks_rel_path()
                ));
            }
        }
    }
    if manifest_changed {
        manifest.save(state_dir);
    }

    if !overrides.disabled {
        let bin_stale = |cmds: &[String]| {
            cmds.is_empty()
                || cmds.iter().any(|c| {
                    let p = Path::new(c);
                    !p.is_file()
                        || !same_binary_path(p, binary)
                        || (paths::is_ephemeral_binary(p) && !paths::is_ephemeral_binary(binary))
                })
        };
        let mut sync_targets = BTreeSet::new();
        let mut shared_sync_targets = BTreeSet::new();
        for &adapter in harness::all() {
            let id = adapter.id();
            let is_shared = adapter.has_shared_hooks(root);
            if !det.contains(id) && !is_shared {
                continue;
            }
            if is_shared {
                if adapter.stamp(root).ok().flatten().as_deref() != Some(expected.as_str())
                    || matches!(adapter.shared_hooks_differ(root, plan), Ok(Some(true)))
                {
                    shared_sync_targets.insert(id);
                }
                continue;
            }
            let cmds = adapter.installed_binaries(root);
            let needs_sync = adapter.stamp(root).ok().flatten().as_deref() != Some(expected.as_str())
                || bin_stale(&cmds);
            if needs_sync {
                sync_targets.insert(id);
            } else if harness::refresh_local_hooks(adapter, root, plan, binary, state_dir, &expected) {
                fixes_applied.push(format!("updated {} hooks for this version of ratchet", id.as_str()));
            }
        }
        if !sync_targets.is_empty() && sync_now(root, plan, &sync_targets, None, true).is_ok() {
            fixes_applied.push("re-synced harness hooks".to_string());
        }
        for id in &shared_sync_targets {
            if matches!(id.sync_shared(root, plan), Ok(Some(rep)) if rep.changed) {
                fixes_applied.push(format!("re-synced shared {} hooks", id.as_str()));
            }
        }
    }

    if !cache_fresh_before && plan_io::warm_cache(root, state_dir).is_ok() {
        fixes_applied.push("rebuilt plan.cache.json".to_string());
    }
}

#[allow(clippy::too_many_arguments)]
fn check_plan_and_harnesses(
    report: &mut DoctorReport,
    root: &Path,
    state_dir: &Path,
    binary: &Path,
    plan: &Plan,
    overrides: &Overrides,
    fix: bool,
    cache_existed_before: bool,
    cache_fresh_before: bool,
    cache_of_another: bool,
) {
    let expected = settings::hook_stamp(plan);
    let det = detect_harnesses(root);
    let manifest = Manifest::load(state_dir);
    let mut hooks_installed = false;

    if overrides.disabled {
        report.record(
            "error",
            "Ratchet is off on this machine (`ratchet off` or the circuit breaker); `ratchet on` restores it"
                .to_string(),
        );
    }

    for &adapter in harness::all() {
        let id = adapter.id();
        let stamp = adapter.stamp(root);
        if matches!(stamp, Ok(Some(_))) {
            hooks_installed = true;
        }
        let wanted = det.contains(id)
            || manifest.has_harness(id)
            || (id != HarnessId::Claude && !adapter.detect_in_repo(root).is_empty());

        if !overrides.disabled && (wanted || !matches!(stamp, Ok(None))) {
            let prefix = if id == HarnessId::Claude {
                "hooks block".to_string()
            } else {
                format!("{} hooks", id.as_str())
            };
            let is_shared = adapter.has_shared_hooks(root);
            let hooks_file_label = if is_shared {
                adapter.shared_hooks_rel_path().unwrap_or(adapter.hooks_rel_path())
            } else {
                adapter.hooks_rel_path()
            };
            match &stamp {
                Ok(Some(s)) if *s == expected => {
                    if is_shared {
                        report.record("ok", format!("{prefix} in sync (shared, stamp {s}, {hooks_file_label})"));
                        // Same rules, but not the block this version writes:
                        // a teammate's hooks lack whatever was added since.
                        if matches!(adapter.shared_hooks_differ(root, plan), Ok(Some(true))) {
                            report.record(
                                "warn",
                                format!(
                                    "{prefix} in {hooks_file_label} were written by another version of ratchet; run `ratchet sync --shared` and commit the result"
                                ),
                            );
                        }
                    } else if id == HarnessId::Claude {
                        report.record("ok", format!("hooks block in sync (stamp {s})"));
                    } else {
                        report.record("ok", format!("{prefix} in sync (stamp {s}, {})", adapter.hooks_rel_path()));
                    }
                }
                Ok(Some(s)) if is_shared => report.record(
                    "error",
                    format!(
                        "{prefix} out of date (shared, stamp {s}, rules {expected}); run `ratchet sync --shared` or `ratchet doctor --fix`"
                    ),
                ),
                Ok(Some(s)) => report.record(
                    "error",
                    format!(
                        "{prefix} out of date (stamp {s}, rules {expected}); run `ratchet sync` or `ratchet doctor --fix`"
                    ),
                ),
                Ok(None) if id == HarnessId::Claude => report.record(
                    "error",
                    format!("no hooks block in {}; run `ratchet sync` or `ratchet doctor --fix`", adapter.hooks_rel_path()),
                ),
                Ok(None) => report.record(
                    "error",
                    format!("no {prefix} in {}; run `ratchet sync --harness {}`", adapter.hooks_rel_path(), id.as_str()),
                ),
                Err(e) => report.record("error", format!("{} cannot be read: {e:#}", adapter.hooks_rel_path())),
            }
            for command in adapter.installed_binaries(root) {
                let cmd_path = Path::new(&command);
                let exists = cmd_path.is_file();
                let verb = if id == HarnessId::Claude { "names" } else { "name" };
                report.record(if exists { "ok" } else { "error" }, format!("{prefix} {verb} {command}"));
                if exists && paths::is_ephemeral_binary(cmd_path) {
                    report.record("warn", format!("{prefix} binary {command} is in an ephemeral path (target/ or /tmp/)"));
                }
                if exists && !same_binary_path(cmd_path, binary) {
                    report.record(
                        "warn",
                        format!("{prefix} binary {command} differs from current binary {}", binary.display()),
                    );
                }
            }
        }
    }

    // Claude-specific check: `disableAllHooks: true` in `.claude/settings.local.json`.
    if let Ok(text) = fs::read_to_string(paths::settings_local_path(root)) {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            if value.get("disableAllHooks").and_then(|v| v.as_bool()) == Some(true) {
                report.record("error", format!("{} sets disableAllHooks", paths::SETTINGS_LOCAL_FILE));
            }
        }
    }

    // Plan cache health.
    let fresh_now = || plan_io::read_cache(root, state_dir).is_some();
    // After an upgrade `load_plan` has replaced the cache of the version before.
    let rebuilt = cache_of_another && fresh_now();
    let cache_ok = rebuilt || if fix { fresh_now() } else { cache_fresh_before || !hooks_installed };
    if hooks_installed || cache_existed_before {
        report.record(
            if cache_ok { "ok" } else { "error" },
            if rebuilt {
                "plan cache rebuilt: another version or build of Ratchet wrote the last one".to_string()
            } else if cache_ok {
                "plan cache is fresh".to_string()
            } else {
                "plan.cache.json was missing or corrupt; run `ratchet doctor --fix`".to_string()
            },
        );
    }

    let failing: Vec<&str> = plan
        .rules
        .iter()
        .filter(|r| matches!(run_fixtures(r), FixtureOutcome::Ran { ref failures, .. } if !failures.is_empty()))
        .map(|r| r.id.as_str())
        .collect();
    report.record(
        if failing.is_empty() { "ok" } else { "error" },
        if failing.is_empty() {
            "all fixtures pass".to_string()
        } else {
            format!("fixtures fail: {} (`ratchet test`)", failing.join(", "))
        },
    );
}

pub(crate) fn doctor(fix: bool, json: bool) -> Result<i32> {
    let mut report = DoctorReport::new(json);

    if !json {
        outln!("{}", style::bold(&format!("ratchet {}", env!("CARGO_PKG_VERSION"))));
    }
    let root = match find_root() {
        Ok(root) => root,
        Err(e) => {
            report.record("error", e.to_string());
            if json {
                let doc = serde_json::json!({
                    "version": 1,
                    "ratchet_version": env!("CARGO_PKG_VERSION"),
                    "ok": false,
                    "problems": report.problems,
                    "warnings": report.warnings,
                    "fixes_applied": report.fixes_applied,
                    "checks": report.checks,
                    "notes": report.notes,
                    "slow_hooks": {
                        "count": 0,
                        "max_ms": null,
                        "recent": [],
                    },
                    "state_dir": null,
                });
                crate::style::out_json(&doc)?;
            }
            return Ok(1);
        }
    };
    report.record("ok", format!("repo root {}", root.display()));

    if std::env::var("RATCHET").as_deref() == Ok("0") {
        report.record("error", "RATCHET=0 is set in this shell: hooks started from it exit at once".to_string());
    }

    let binary = paths::hook_binary_path();
    report.record(if binary.is_file() { "ok" } else { "error" }, format!("hook binary {}", binary.display()));
    if binary.is_file() && paths::is_ephemeral_binary(&binary) {
        report.record(
            "warn",
            format!(
                "hook binary {} is in an ephemeral path (target/ or /tmp/); install to a stable PATH location or pass --bin <PATH>",
                binary.display()
            ),
        );
    }

    let state_dir = paths::state_dir(&root);
    // Check cache freshness BEFORE `load_plan` refreshes it.
    let cache_path = plan_io::cache_path(&state_dir);
    let cache_existed_before = cache_path.exists();
    let cache_fresh_before = plan_io::read_cache(&root, &state_dir).is_some();
    let cache_of_another = plan_io::cache_of_another_binary(&state_dir);

    let mut overrides = state::load_overrides(&state_dir);
    let loaded_plan = plan_io::load_plan(&root);

    if fix {
        apply_doctor_fixes(
            &root,
            &state_dir,
            &binary,
            cache_fresh_before,
            &mut overrides,
            &loaded_plan,
            &mut report.fixes_applied,
        );
    }

    let plan = match loaded_plan {
        Ok(Some(loaded)) => {
            // The repository's own rule blocks; personal rules are not among them.
            let blocks = loaded.origins.values().filter(|o| matches!(o, RuleOrigin::Block { .. })).count();
            let what = match (paths::checks_path(&root).exists(), blocks) {
                (true, 0) => format!("{} parses", paths::CHECKS_FILE),
                (false, 0) => format!("no {} and no rule block; personal rules parse", paths::CHECKS_FILE),
                (true, n) => format!("{} and {} parse", paths::CHECKS_FILE, plural(n, "rule block", "rule blocks")),
                (false, n) => format!("{} (no {})", plural(n, "rule block parses", "rule blocks parse"), paths::CHECKS_FILE),
            };
            report.record("ok", format!("{what} ({})", plural(loaded.plan.rules.len(), "check", "checks")));
            for w in &loaded.warnings {
                report.note(format!("note: {}", ratchet_core::render::sanitize(&w.to_string())));
            }
            Some(loaded.plan)
        }
        Ok(None) => {
            report.record(
                "error",
                format!("{} not found and no ```rule block in a guidance file; run `ratchet init`", paths::CHECKS_FILE),
            );
            None
        }
        Err(e) => {
            report.record("error", format!("the rules do not load: {e:#}"));
            None
        }
    };

    if let Some(plan) = &plan {
        check_plan_and_harnesses(
            &mut report,
            &root,
            &state_dir,
            &binary,
            plan,
            &overrides,
            fix,
            cache_existed_before,
            cache_fresh_before,
            cache_of_another,
        );
    }

    if let Some(m_note) = managed_settings_note() {
        report.record("error", m_note);
    }
    if !overrides.wrong.is_empty() {
        let ids: Vec<&str> = overrides.wrong.iter().map(String::as_str).collect();
        report.note(format!("local overrides (ratchet wrong): {}", ids.join(", ")));
    }
    let active_waivers = overrides.waivers.iter().filter(|w| w.is_active(state::now_secs())).count();
    if active_waivers > 0 {
        report.note(format!("active one-shot approvals (ratchet approve): {active_waivers}"));
    }
    report.record(
        if overrides.tripped_sessions == 0 { "ok" } else { "error" },
        format!("circuit breaker: tripped in {} consecutive session(s)", overrides.tripped_sessions),
    );
    if !report.fixes_applied.is_empty() {
        let summary = report.fixes_applied.join("; ");
        report.note(format!("fixes applied: {summary}"));
    }
    report.note(format!("state directory {}", state_dir.display()));

    let (events, events_read) = match state::read_events(&state_dir) {
        Ok(events) => (events, true),
        Err(e) => {
            report.record("warn", format!("the recorded events cannot be read: {e:#}"));
            (Vec::new(), false)
        }
    };
    let recent: Vec<&Event> = events
        .iter()
        .filter(|e| matches!(e.kind, EventKind::FailOpen | EventKind::Deferral))
        .rev()
        .take(20)
        .collect();
    if recent.is_empty() {
        if events_read {
            report.note("no fail-open or deferral events recorded".to_string());
        }
    } else {
        report.note(format!("last {} fail-open and deferral events (newest first):", recent.len()));
        for e in recent {
            let kind = if e.kind == EventKind::FailOpen { "fail-open" } else { "deferral" };
            let detail: String = e.detail.chars().take(100).collect();
            report.note(format!(
                "  {} {kind:9} {:18} {}",
                format_utc_ts(e.ts),
                e.surface,
                detail.replace('\n', " ")
            ));
        }
    }

    let slow_events: Vec<&Event> = events.iter().filter(|e| e.kind == EventKind::SlowHook).collect();
    let max_slow_ms = slow_events.iter().filter_map(|e| e.duration_ms).max();
    if slow_events.is_empty() {
        if events_read {
            report.note("no slow-hook events recorded".to_string());
        }
    } else {
        let slowest = slow_events
            .iter()
            .max_by_key(|e| e.duration_ms.unwrap_or(0))
            .copied();
        let slowest_summary = match slowest {
            Some(e) => {
                let ms_part = e.duration_ms.map(|m| format!("{m} ms on ")).unwrap_or_default();
                let rule_part = e.rule_id.as_deref().map(|r| format!(" ({r})")).unwrap_or_default();
                format!("max {ms_part}{}{rule_part}", e.surface)
            }
            None => String::new(),
        };
        report.record(
            "warn",
            format!(
                "{} recorded ({slowest_summary}); inspect with `ratchet log --kind slow-hook`, check plan cache or slow `check: command` rules, or tune `RATCHET_SLOW_HOOK_MS`",
                plural(slow_events.len(), "slow hook", "slow hooks"),
            ),
        );
        let recent_slow: Vec<&Event> = slow_events.iter().rev().take(10).copied().collect();
        report.note(format!("last {} slow-hook events (newest first):", recent_slow.len()));
        for e in &recent_slow {
            let ms_label = e.duration_ms.map(|m| format!("{m}ms")).unwrap_or_else(|| "-".to_string());
            let rule_label = e.rule_id.as_deref().map(|r| format!("[{r}] ")).unwrap_or_default();
            let detail: String = e.detail.chars().take(100).collect();
            report.note(format!(
                "  {} slow-hook {:12} {:7} {rule_label}{}",
                format_utc_ts(e.ts),
                e.surface,
                ms_label,
                detail.replace('\n', " ")
            ));
        }
    }

    if json {
        let recent_slow_json: Vec<serde_json::Value> = slow_events
            .iter()
            .rev()
            .take(10)
            .map(|e| {
                serde_json::json!({
                    "ts": e.ts,
                    "time": format_utc_ts(e.ts),
                    "surface": e.surface,
                    "rule_id": e.rule_id,
                    "duration_ms": e.duration_ms,
                    "detail": e.detail,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "ratchet_version": env!("CARGO_PKG_VERSION"),
            "ok": report.problems == 0,
            "problems": report.problems,
            "warnings": report.warnings,
            "fixes_applied": report.fixes_applied,
            "checks": report.checks,
            "notes": report.notes,
            "slow_hooks": {
                "count": slow_events.len(),
                "max_ms": max_slow_ms,
                "recent": recent_slow_json,
            },
            "state_dir": state_dir.display().to_string(),
        });
        crate::style::out_json(&doc)?;
    }
    Ok(if report.problems == 0 { 0 } else { 1 })
}
