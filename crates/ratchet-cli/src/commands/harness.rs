//! Harness detection, manifest persistence, and mode-preserving hook sync.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use ratchet_core::types::Plan;
use ratchet_io::harness::{self, HarnessId};
use ratchet_io::{paths, plan as plan_io, settings, state};
use serde::{Deserialize, Serialize};

use crate::commands::shared::{plural, SESSION_MAX_AGE_DAYS};
use crate::style::{self, outln};

fn manifest_path(state_dir: &Path) -> PathBuf {
    state_dir.join("manifest.json")
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Persistent per-repo install facts in `<state_dir>/manifest.json` so
/// `on`, `promote`, `doctor`, and `uninstall` track exactly what Ratchet
/// installed across all 9 harnesses, while staying backwards-compatible with
/// pre-universal `manifest.json` files that stored boolean per-harness keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Manifest {
    #[serde(default)]
    pub harnesses: BTreeSet<HarnessId>,
    #[serde(default)]
    pub exclude_harnesses: BTreeSet<HarnessId>,
    // Legacy boolean fields read for backwards compatibility with older manifests.
    #[serde(default, skip_serializing_if = "is_false")]
    claude: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    antigravity: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    codex: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    cursor: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    exclude_line_added: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    antigravity_exclude_line_added: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    codex_exclude_line_added: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    cursor_exclude_line_added: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub git_hook_installed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub git_hook_created: bool,
}

impl Manifest {
    pub(crate) fn from_json(text: &str) -> Self {
        let mut m: Manifest = serde_json::from_str(text).unwrap_or_default();
        if m.harnesses.is_empty() {
            if m.claude {
                m.harnesses.insert(HarnessId::Claude);
            }
            if m.antigravity {
                m.harnesses.insert(HarnessId::Antigravity);
            }
            if m.codex {
                m.harnesses.insert(HarnessId::Codex);
            }
            if m.cursor {
                m.harnesses.insert(HarnessId::Cursor);
            }
        }
        if m.exclude_harnesses.is_empty() {
            if m.exclude_line_added {
                m.exclude_harnesses.insert(HarnessId::Claude);
            }
            if m.antigravity_exclude_line_added {
                m.exclude_harnesses.insert(HarnessId::Antigravity);
            }
            if m.codex_exclude_line_added {
                m.exclude_harnesses.insert(HarnessId::Codex);
            }
            if m.cursor_exclude_line_added {
                m.exclude_harnesses.insert(HarnessId::Cursor);
            }
        }
        // Normalize away legacy bools once hydrated so re-writes use the unified sets.
        m.claude = false;
        m.antigravity = false;
        m.codex = false;
        m.cursor = false;
        m.exclude_line_added = false;
        m.antigravity_exclude_line_added = false;
        m.codex_exclude_line_added = false;
        m.cursor_exclude_line_added = false;
        m
    }

    pub(crate) fn load(state_dir: &Path) -> Self {
        fs::read_to_string(manifest_path(state_dir))
            .ok()
            .map(|t| Self::from_json(&t))
            .unwrap_or_default()
    }

    pub(crate) fn save(&self, state_dir: &Path) {
        let _ = fs::create_dir_all(state_dir);
        if let Ok(mut text) = serde_json::to_string_pretty(self) {
            text.push('\n');
            let _ = state::write_atomic(&manifest_path(state_dir), text.as_bytes());
        }
    }

    pub(crate) fn has_harness(&self, id: HarnessId) -> bool {
        self.harnesses.contains(&id)
    }

    pub(crate) fn has_exclude(&self, id: HarnessId) -> bool {
        self.exclude_harnesses.contains(&id)
    }
}

/// Detected (or explicitly selected) harnesses mapped to why each was chosen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DetectedHarnesses {
    pub reasons: BTreeMap<HarnessId, Vec<&'static str>>,
}

impl DetectedHarnesses {
    pub(crate) fn targets(&self) -> BTreeSet<HarnessId> {
        self.reasons.keys().copied().collect()
    }

    pub(crate) fn contains(&self, id: HarnessId) -> bool {
        self.reasons.contains_key(&id)
    }

    pub(crate) fn names(&self) -> Vec<&'static str> {
        self.reasons.keys().map(|id| id.as_str()).collect()
    }

    pub(crate) fn describe(&self) -> String {
        if self.reasons.is_empty() {
            return "none".to_string();
        }
        self.reasons
            .iter()
            .map(|(id, reasons)| {
                if reasons.is_empty() {
                    id.as_str().to_string()
                } else {
                    format!("{} ({})", id.as_str(), reasons.join(", "))
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Formats repo directory markers with a trailing `/` for readable output.
fn display_repo_marker(marker: &'static str) -> &'static str {
    match marker {
        ".claude" => ".claude/",
        ".agents" => ".agents/",
        ".agent" => ".agent/",
        ".codex" => ".codex/",
        ".cursor" => ".cursor/",
        ".gemini" => ".gemini/",
        ".amp" => ".amp/",
        ".github/instructions" => ".github/instructions/",
        ".github/hooks" => ".github/hooks/",
        ".opencode" => ".opencode/",
        ".windsurf" => ".windsurf/",
        other => other,
    }
}

fn path_binary_reason(bin: &str) -> &'static str {
    match bin {
        "claude" => "claude on PATH",
        "agy" => "agy on PATH",
        "codex" => "codex on PATH",
        "cursor" => "cursor on PATH",
        "cursor-agent" => "cursor-agent on PATH",
        "gemini" => "gemini on PATH",
        "amp" => "amp on PATH",
        "copilot" => "copilot on PATH",
        "opencode" => "opencode on PATH",
        "windsurf" => "windsurf on PATH",
        _ => "on PATH",
    }
}

fn is_executable_file(candidate: &Path) -> bool {
    let Ok(meta) = fs::metadata(candidate) else { return false };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Parses Windows `PATHEXT` (e.g. `.COM;.EXE;.BAT;.CMD`), falling back to
/// `[".exe", ".cmd", ".bat"]` when unset or empty.
#[cfg(any(windows, test))]
fn windows_pathext(raw: Option<&OsStr>) -> Vec<String> {
    let mut exts: Vec<String> = raw
        .and_then(|s| s.to_str())
        .map(|s| {
            s.split(';')
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(|e| if e.starts_with('.') { e.to_ascii_lowercase() } else { format!(".{}", e.to_ascii_lowercase()) })
                .collect()
        })
        .unwrap_or_default();
    if exts.is_empty() {
        exts = vec![".exe".to_string(), ".cmd".to_string(), ".bat".to_string()];
    }
    exts
}

/// Pure filesystem check for an executable `name` on `PATH` (zero subprocesses).
/// On Windows, also checks `PATHEXT` extensions (`.exe`, `.cmd`, `.bat`, ...).
pub(crate) fn binary_on_path_in(name: &str, path_env: Option<&OsStr>) -> bool {
    let Some(paths) = path_env else { return false };
    #[cfg(windows)]
    let exts = windows_pathext(std::env::var_os("PATHEXT").as_deref());
    for dir in std::env::split_paths(paths) {
        if is_executable_file(&dir.join(name)) {
            return true;
        }
        #[cfg(windows)]
        if Path::new(name).extension().is_none() {
            for ext in &exts {
                if is_executable_file(&dir.join(format!("{name}{ext}"))) {
                    return true;
                }
            }
        }
    }
    false
}

/// 3-tier smart harness auto-detection across all 9 adapters (pure filesystem
/// + `PATH` scan, zero subprocesses):
/// 1. Existing hooks / `manifest.json` (preserves prior user selection).
/// 2. Repo markers via `HarnessAdapter::detect_in_repo`.
/// 3. `PATH` binary fallback via `HarnessAdapter::path_binaries`, defaulting
///    cleanly to Claude when none is present.
pub(crate) fn detect_harnesses_with_path(root: &Path, path_env: Option<&OsStr>) -> DetectedHarnesses {
    let state_dir = paths::state_dir(root);
    let manifest = Manifest::load(&state_dir);

    let mut installed = BTreeMap::new();
    for &adapter in harness::all() {
        let id = adapter.id();
        if manifest.has_harness(id) || adapter.stamp(root).ok().flatten().is_some() {
            installed.insert(id, vec!["installed"]);
        }
    }
    if !installed.is_empty() {
        return DetectedHarnesses { reasons: installed };
    }

    let mut markers = BTreeMap::new();
    for &adapter in harness::all() {
        let found: Vec<&'static str> = adapter
            .detect_in_repo(root)
            .into_iter()
            .map(display_repo_marker)
            .collect();
        if !found.is_empty() {
            markers.insert(adapter.id(), found);
        }
    }
    if !markers.is_empty() {
        return DetectedHarnesses { reasons: markers };
    }

    let mut on_path = BTreeMap::new();
    for &adapter in harness::all() {
        if let Some(bin) = adapter
            .path_binaries()
            .iter()
            .copied()
            .find(|bin| binary_on_path_in(bin, path_env))
        {
            on_path.insert(adapter.id(), vec![path_binary_reason(bin)]);
        }
    }
    if !on_path.is_empty() {
        return DetectedHarnesses { reasons: on_path };
    }

    let mut fallback = BTreeMap::new();
    fallback.insert(HarnessId::Claude, vec!["default"]);
    DetectedHarnesses { reasons: fallback }
}

pub(crate) fn detect_harnesses(root: &Path) -> DetectedHarnesses {
    detect_harnesses_with_path(root, std::env::var_os("PATH").as_deref())
}

/// `--harness <id|all|id1,id2,...>`, or 3-tier auto-detection when omitted.
pub(crate) fn resolve_targets(root: &Path, harness_spec: Option<&str>) -> Result<DetectedHarnesses> {
    let Some(spec) = harness_spec else {
        return Ok(detect_harnesses(root));
    };
    let ids = HarnessId::parse_list(spec)?;
    let mut reasons = BTreeMap::new();
    for id in ids {
        reasons.insert(id, vec!["--harness"]);
    }
    Ok(DetectedHarnesses { reasons })
}

pub(crate) fn targets(root: &Path, harness_spec: Option<&str>) -> Result<BTreeSet<HarnessId>> {
    Ok(resolve_targets(root, harness_spec)?.targets())
}

pub(crate) fn resolve_hook_binary(bin_override: Option<&Path>) -> PathBuf {
    match bin_override {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => std::env::current_dir().map(|d| d.join(p)).unwrap_or_else(|_| p.to_path_buf()),
        None => paths::hook_binary_path(),
    }
}

pub(crate) fn same_binary_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ac), Ok(bc)) = (a.canonicalize(), b.canonicalize()) {
        if ac == bc {
            return true;
        }
    }
    false
}

/// Writes local hooks for the current plan across all selected harnesses.
/// Returns false (and says why, unless `quiet`) when Ratchet is switched off.
pub(crate) fn sync_now(
    root: &Path,
    plan: &Plan,
    selected: &BTreeSet<HarnessId>,
    bin_override: Option<&Path>,
    quiet: bool,
) -> Result<bool> {
    let state_dir = paths::state_dir(root);
    if state::load_overrides(&state_dir).disabled {
        if !quiet {
            outln!("Ratchet is off on this machine; hooks block not written. Run `ratchet on` to restore it.");
        }
        return Ok(false);
    }
    let binary = resolve_hook_binary(bin_override);
    let current = paths::hook_binary_path();
    let mut manifest = Manifest::load(&state_dir);
    let mut manifest_changed = false;

    for &id in selected {
        let adapter = harness::adapter(id);
        let report = adapter.sync_in(root, plan, &binary, &state_dir)?;
        // Keep the auto-sync debounce marker aligned with what was just synced
        // so manual `ratchet sync` can never leave a poisoned older stamp.
        state::set_auto_sync_stamp(&state_dir, id.as_str(), &report.stamp);
        if manifest.harnesses.insert(id) {
            manifest_changed = true;
        }
        // `.claude/settings.local.json` is always local; for other harnesses,
        // only exclude files Ratchet created (user-owned files stay theirs).
        let should_exclude = id == HarnessId::Claude || adapter.created_by_ratchet(root);
        if should_exclude
            && settings::ensure_exclude(root, adapter.hooks_rel_path())?
            && manifest.exclude_harnesses.insert(id)
        {
            manifest_changed = true;
        }
        if !quiet {
            let verb = if report.changed { "written" } else { "unchanged" };
            if id == HarnessId::Claude {
                let waiting = if report.sync_handlers == 0 {
                    "none can block or delay a call".to_string()
                } else {
                    format!("{} the harness waits for", report.sync_handlers)
                };
                outln!(
                    "Hooks block {verb}: {} in {} ({waiting}), stamp {}.",
                    plural(report.handlers, "handler", "handlers"),
                    adapter.hooks_rel_path(),
                    report.stamp,
                );
            } else {
                outln!(
                    "{} hooks {verb}: {} in {}, stamp {}.",
                    id.display_name(),
                    plural(report.handlers, "handler", "handlers"),
                    adapter.hooks_rel_path(),
                    report.stamp,
                );
            }
            if let Some(note) = adapter.post_sync_note() {
                outln!("{} {note}", style::cyan("Note:"));
            }
        }
    }
    if manifest_changed {
        manifest.save(&state_dir);
    }
    let _ = state::prune_sessions(&state_dir, SESSION_MAX_AGE_DAYS);
    // Hooks are installed: compile the plan now, so their first call reads
    // the cache instead of parsing (docs/SKILL-FORMAT.md section 6).
    let _ = plan_io::warm_cache(root, &state_dir);
    if !quiet {
        if !binary.is_file() {
            outln!(
                "{} the hook binary {} does not exist; hooks will do nothing.",
                style::warn("Warning:"),
                binary.display()
            );
        } else if paths::is_ephemeral_binary(&binary) {
            outln!(
                "{} hook binary {} is in an ephemeral path (target/ or /tmp/); install to a stable PATH location or pass --bin <PATH>.",
                style::warn("Warning:"),
                binary.display()
            );
        }
        if bin_override.is_some() && !same_binary_path(&binary, &current) {
            outln!(
                "{} hook binary {} differs from the currently invoked binary {}.",
                style::warn("Warning:"),
                binary.display(),
                current.display()
            );
        }
    }
    Ok(true)
}

/// Re-syncs `selected` harnesses while preserving committed `--shared` mode on
/// any harness where `adapter.has_shared_hooks(root)` is true (never overwriting
/// shared hooks with local binary paths or creating `.claude/settings.local.json`).
pub(crate) fn sync_preserving_mode(
    root: &Path,
    plan: &Plan,
    selected: &BTreeSet<HarnessId>,
    quiet: bool,
) -> Result<bool> {
    let state_dir = paths::state_dir(root);
    if state::load_overrides(&state_dir).disabled {
        if !quiet {
            outln!("Ratchet is off on this machine; hooks block not written. Run `ratchet on` to restore it.");
        }
        return Ok(false);
    }

    let mut local_targets = BTreeSet::new();
    let mut shared_targets = BTreeSet::new();
    for &id in selected {
        if harness::adapter(id).has_shared_hooks(root) {
            shared_targets.insert(id);
        } else {
            local_targets.insert(id);
        }
    }

    if !local_targets.is_empty() {
        sync_now(root, plan, &local_targets, None, quiet)?;
    }

    if !shared_targets.is_empty() {
        let binary = paths::hook_binary_path();
        for &id in &shared_targets {
            let adapter = harness::adapter(id);
            let Some(report) = adapter.resync_preserving_mode(root, plan, &binary, &state_dir)? else {
                continue;
            };
            state::set_auto_sync_stamp(&state_dir, id.as_str(), &report.stamp);
            if !quiet {
                let verb = if report.changed { "written" } else { "unchanged" };
                let shared_path = adapter.shared_hooks_rel_path().unwrap_or(adapter.hooks_rel_path());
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
        }
        if local_targets.is_empty() {
            let _ = state::prune_sessions(&state_dir, SESSION_MAX_AGE_DAYS);
            let _ = plan_io::warm_cache(root, &state_dir);
        }
    }
    Ok(true)
}

/// Re-syncs every installed harness whose structural stamp differs from
/// `settings::hook_stamp(plan)`, preserving committed `--shared` mode, and
/// brings local hooks that an older version of this binary wrote up to date
/// (`harness::refresh_local_hooks`).
pub(crate) fn resync_if_stale(root: &Path, plan: &Plan, quiet: bool) -> Result<()> {
    let expected = settings::hook_stamp(plan);
    let state_dir = paths::state_dir(root);
    let binary = paths::hook_binary_path();
    let mut stale = BTreeSet::new();
    for &adapter in harness::all() {
        let Some(stamp) = adapter.stamp(root)? else { continue };
        if stamp != expected {
            stale.insert(adapter.id());
        } else if harness::refresh_local_hooks(adapter, root, plan, &binary, &state_dir, &expected) && !quiet {
            outln!(
                "{} hooks updated for this version of ratchet (they apply from the next session).",
                adapter.id().display_name()
            );
        }
    }
    if !stale.is_empty() {
        sync_preserving_mode(root, plan, &stale, quiet)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_pathext_parses_and_defaults() {
        assert_eq!(
            windows_pathext(Some(OsStr::new(".COM;.EXE;.BAT;.CMD"))),
            vec![".com", ".exe", ".bat", ".cmd"]
        );
        assert_eq!(
            windows_pathext(Some(OsStr::new("EXE;CMD"))),
            vec![".exe", ".cmd"]
        );
        assert_eq!(windows_pathext(None), vec![".exe", ".cmd", ".bat"]);
        assert_eq!(windows_pathext(Some(OsStr::new(""))), vec![".exe", ".cmd", ".bat"]);
    }

    #[test]
    fn harness_detection_and_legacy_manifest() {
        let dir = std::env::temp_dir().join(format!("ratchet-harness-detect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".agents")).unwrap();
        let det = detect_harnesses_with_path(&dir, None);
        assert_eq!(det.targets(), BTreeSet::from([HarnessId::Antigravity]));
        assert_eq!(det.reasons.get(&HarnessId::Antigravity), Some(&vec![".agents/"]));

        let dir2 = std::env::temp_dir().join(format!("ratchet-harness-gemini-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir2);
        fs::create_dir_all(&dir2).unwrap();
        fs::write(dir2.join("GEMINI.md"), "# rules\n").unwrap();
        let det2 = detect_harnesses_with_path(&dir2, None);
        assert_eq!(det2.targets(), BTreeSet::from([HarnessId::Gemini]));
        assert_eq!(det2.reasons.get(&HarnessId::Gemini), Some(&vec!["GEMINI.md"]));

        let dir3 = std::env::temp_dir().join(format!("ratchet-harness-both-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir3);
        fs::create_dir_all(&dir3).unwrap();
        fs::write(dir3.join("CLAUDE.md"), "# rules\n").unwrap();
        fs::write(dir3.join("GEMINI.md"), "# rules\n").unwrap();
        fs::create_dir_all(dir3.join(".amp")).unwrap();
        fs::write(dir3.join(".windsurfrules"), "rules\n").unwrap();
        let det3 = detect_harnesses_with_path(&dir3, None);
        assert_eq!(
            det3.targets(),
            BTreeSet::from([HarnessId::Claude, HarnessId::Gemini, HarnessId::Amp, HarnessId::Windsurf])
        );

        let dir4 = std::env::temp_dir().join(format!("ratchet-harness-codex-cursor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir4);
        fs::create_dir_all(dir4.join(".codex")).unwrap();
        fs::write(dir4.join(".cursorrules"), "Use pnpm.\n").unwrap();
        let det4 = detect_harnesses_with_path(&dir4, None);
        assert_eq!(det4.targets(), BTreeSet::from([HarnessId::Codex, HarnessId::Cursor]));
        assert_eq!(det4.reasons.get(&HarnessId::Codex), Some(&vec![".codex/"]));
        assert_eq!(det4.reasons.get(&HarnessId::Cursor), Some(&vec![".cursorrules"]));

        let combo = resolve_targets(&dir4, Some("claude,cursor,amp,opencode")).unwrap();
        assert_eq!(
            combo.targets(),
            BTreeSet::from([HarnessId::Claude, HarnessId::Cursor, HarnessId::Amp, HarnessId::OpenCode])
        );
        let all_t = resolve_targets(&dir4, Some("all")).unwrap();
        assert_eq!(all_t.targets().len(), 9);
        for id in HarnessId::ALL {
            assert!(all_t.contains(id), "missing {id}");
        }
        assert!(resolve_targets(&dir4, Some("claude,bogus")).is_err());

        let legacy = Manifest::from_json(r#"{"claude": true, "codex": true, "exclude_line_added": true}"#);
        assert_eq!(legacy.harnesses, BTreeSet::from([HarnessId::Claude, HarnessId::Codex]));
        assert_eq!(legacy.exclude_harnesses, BTreeSet::from([HarnessId::Claude]));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
        let _ = fs::remove_dir_all(&dir3);
        let _ = fs::remove_dir_all(&dir4);
    }
}
