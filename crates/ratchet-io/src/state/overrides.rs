//! Per-machine overrides (`overrides.json`), exclusive `overrides.lock`
//! coordination, and atomic one-shot waivers (`ratchet approve`).

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use ratchet_core::types::{normalize_deny_subject, Overrides, Waiver};

use super::io::{now_secs, write_atomic, write_atomic_nosync};

pub(super) const OVERRIDES_FILE: &str = "overrides.json";
const DISABLED_FILE: &str = "disabled";
const OVERRIDES_LOCK_FILE: &str = "overrides.lock";
const MAX_RECENT_WAIVER_CALLS: usize = 8;
const LOCK_STALE_SECS: u64 = 5;
const LOCK_WAIT_LIMIT: Duration = Duration::from_secs(2);

/// Removes the lock file when it goes out of scope.
pub(super) struct LockGuard(pub(super) PathBuf);

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Runs `f` while holding an exclusive atomic lockfile (`O_CREAT | O_EXCL`) on
/// `<state_dir>/overrides.lock`, preventing concurrent `PreToolUse` hooks or CLI
/// commands from racing on `overrides.json` read-modify-write updates while
/// preserving MSRV 1.82 and `#![forbid(unsafe_code)]`.
fn with_overrides_lock<T>(state_dir: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
    fs::create_dir_all(state_dir).with_context(|| format!("creating {}", state_dir.display()))?;
    let lock_path = state_dir.join(OVERRIDES_LOCK_FILE);
    let start = std::time::Instant::now();
    loop {
        match OpenOptions::new().write(true).create_new(true).open(&lock_path) {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                // Close the handle before arming `LockGuard` so `fs::remove_file`
                // on Drop never deletes an open file handle on Windows.
                drop(file);
                let _guard = LockGuard(lock_path);
                return f();
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                // Reap a stale lock left behind by a crashed/killed process.
                if let Ok(meta) = fs::metadata(&lock_path) {
                    if let Ok(modified) = meta.modified() {
                        if SystemTime::now()
                            .duration_since(modified)
                            .is_ok_and(|age| age >= Duration::from_secs(LOCK_STALE_SECS))
                        {
                            let _ = fs::remove_file(&lock_path);
                            continue;
                        }
                    }
                }
                if start.elapsed() >= LOCK_WAIT_LIMIT {
                    bail!("timed out waiting for {}", lock_path.display());
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => {
                return Err(e).with_context(|| format!("creating lock {}", lock_path.display()));
            }
        }
    }
}

/// Reads `overrides.json`. Missing or corrupt gives the default.
pub fn load_overrides(state_dir: &Path) -> Overrides {
    fs::read(state_dir.join(OVERRIDES_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// `overrides.json` as it is written.
fn overrides_bytes(overrides: &Overrides) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(overrides)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Internal unlocked writer called only while holding `overrides.lock`.
fn save_overrides_unlocked(state_dir: &Path, overrides: &Overrides) -> Result<()> {
    write_atomic(&state_dir.join(OVERRIDES_FILE), &overrides_bytes(overrides)?)?;
    let marker = state_dir.join(DISABLED_FILE);
    if overrides.disabled {
        fs::write(&marker, b"")?;
    } else if let Err(e) = fs::remove_file(&marker) {
        if e.kind() != ErrorKind::NotFound {
            return Err(e.into());
        }
    }
    Ok(())
}

/// Writes `overrides.json` by atomic rename under `overrides.lock`. The
/// `disabled` marker file that hooks test with one `stat` follows
/// `Overrides::disabled`. Prefer [`update_overrides`] for read-modify-write
/// updates so concurrent hook/CLI writes cannot be lost.
pub fn save_overrides(state_dir: &Path, overrides: &Overrides) -> Result<()> {
    with_overrides_lock(state_dir, || save_overrides_unlocked(state_dir, overrides))
}

/// One `stat`: true when Ratchet is switched off on this machine until
/// `ratchet on` (three consecutive tripped sessions).
pub fn disabled(state_dir: &Path) -> bool {
    state_dir.join(DISABLED_FILE).symlink_metadata().is_ok()
}

/// Atomically reads, mutates, and writes `overrides.json` while holding the
/// exclusive `overrides.lock` lockfile so concurrent hooks and CLI commands
/// never lose updates.
pub fn update_overrides<T>(state_dir: &Path, f: impl FnOnce(&mut Overrides) -> T) -> Result<T> {
    with_overrides_lock(state_dir, || {
        let mut overrides = load_overrides(state_dir);
        let out = f(&mut overrides);
        save_overrides_unlocked(state_dir, &overrides)?;
        Ok(out)
    })
}

/// Adds or refreshes a one-shot waiver (`ratchet approve`), pruning expired or
/// exhausted waivers first under an exclusive lock.
pub fn add_waiver(state_dir: &Path, mut waiver: Waiver) -> Result<()> {
    waiver.subject = normalize_deny_subject(&waiver.subject);
    with_overrides_lock(state_dir, || {
        let now = now_secs();
        let mut overrides = load_overrides(state_dir);
        overrides.waivers.retain(|w| {
            w.is_active(now)
                && !(w.rule_id == waiver.rule_id
                    && w.subject == waiver.subject
                    && w.tool_kind == waiver.tool_kind)
        });
        overrides.waivers.push(waiver);
        save_overrides_unlocked(state_dir, &overrides)
    })
}

/// Lists active (unexpired, remaining > 0) waivers at `now`.
pub fn active_waivers(state_dir: &Path, now: u64) -> Vec<Waiver> {
    load_overrides(state_dir)
        .waivers
        .into_iter()
        .filter(|w| w.is_active(now))
        .collect()
}

/// Removes all waivers from `overrides.json` under an exclusive lock and returns
/// how many active ones were cleared.
pub fn clear_waivers(state_dir: &Path) -> Result<usize> {
    with_overrides_lock(state_dir, || {
        let now = now_secs();
        let mut overrides = load_overrides(state_dir);
        let active = overrides.waivers.iter().filter(|w| w.is_active(now)).count();
        if overrides.waivers.is_empty() && overrides.recent_waiver_calls.is_empty() {
            return Ok(0);
        }
        overrides.waivers.clear();
        overrides.recent_waiver_calls.clear();
        save_overrides_unlocked(state_dir, &overrides)?;
        Ok(active)
    })
}

fn waiver_matches_subject(w: &Waiver, rule_id: &str, subject: &str, tool_kind: &str, now: u64) -> bool {
    if w.matches(rule_id, subject, tool_kind, now) {
        return true;
    }
    if let Some(stripped) = subject.strip_prefix("opaque:").or_else(|| subject.strip_prefix("tool:")) {
        return w.matches(rule_id, stripped, tool_kind, now);
    }
    false
}

/// What the approvals in `overrides` say about a call: `None` when a finding
/// of `needed` is not covered; `Some(false)` when all of them were approved for
/// this very `tid` before; `Some(true)` when they are covered by waivers whose
/// uses are now taken in `overrides`, to be written.
fn charge_waivers(overrides: &mut Overrides, needed: &[(&str, &str, &str)], tid: Option<&str>, now: u64) -> Option<bool> {
    overrides.waivers.retain(|w| w.is_active(now));

    // Fast check: if every finding was already approved for this exact `tool_use_id`
    // (e.g. a sibling filtered Write handler for the same tool call), allow without
    // consuming another use.
    if let Some(id) = tid {
        let all_already_approved = needed.iter().all(|&(_, subject, _)| {
            let key = format!("{id}:{}", normalize_deny_subject(subject));
            overrides.recent_waiver_calls.iter().any(|k| k == &key)
        });
        if all_already_approved {
            return Some(false);
        }
    }

    let mut sim_remaining: Vec<u32> = overrides.waivers.iter().map(|w| w.remaining).collect();
    // Track `(waiver_idx, norm_subject)` already charged in this single tool call
    // so 2 rules matching the same subject only consume 1 use of a wildcard waiver.
    let mut charged: Vec<(usize, String)> = Vec::new();
    for &(rule_id, subject, tool_kind) in needed {
        let norm = normalize_deny_subject(subject);
        // Already covered by a waiver we are consuming for this exact subject in this call?
        let already_charged = charged.iter().any(|(idx, s)| {
            *s == norm && waiver_matches_subject(&overrides.waivers[*idx], rule_id, subject, tool_kind, now)
        });
        if already_charged {
            continue;
        }
        let idx = overrides.waivers.iter().enumerate().position(|(idx, w)| {
            sim_remaining[idx] > 0 && waiver_matches_subject(w, rule_id, subject, tool_kind, now)
        })?;
        sim_remaining[idx] -= 1;
        charged.push((idx, norm));
    }

    for (idx, norm) in &charged {
        overrides.waivers[*idx].remaining = overrides.waivers[*idx].remaining.saturating_sub(1);
        if let Some(id) = tid {
            let key = format!("{id}:{norm}");
            if !overrides.recent_waiver_calls.iter().any(|k| k == &key) {
                overrides.recent_waiver_calls.push(key);
            }
        }
    }
    while overrides.recent_waiver_calls.len() > MAX_RECENT_WAIVER_CALLS {
        overrides.recent_waiver_calls.remove(0);
    }
    overrides.waivers.retain(|w| w.is_active(now));
    Some(true)
}

/// Atomically (under an exclusive OS file lock) checks and consumes waivers for
/// every `(rule_id, subject, tool_kind)` finding in `needed`.
///
/// - Multiple rules matching the **same** normalized subject within one tool call
///   consume only **1 use** from a matching wildcard waiver.
/// - Distinct blocked subjects in a compound call each require a separate use.
/// - Parallel filtered hook handlers for the **same** `tool_use_id` share the
///   single approval via `recent_waiver_calls`, while a second concurrent call
///   with a different (or absent) `tool_use_id` is strictly denied once `remaining`
///   hits 0.
/// - If any required finding is uncovered, returns `false` and consumes nothing.
///
/// Runs inside the deadline of a hook, so it takes the lock only to take a use,
/// and does not wait for the disk while it holds it: after a power cut a used
/// approval may be back until it expires.
pub fn consume_waiver_batch(
    state_dir: &Path,
    needed: &[(&str, &str, &str)],
    tool_use_id: Option<&str>,
    now: u64,
) -> bool {
    if needed.is_empty() {
        return false;
    }
    let tid = tool_use_id.filter(|s| !s.is_empty());
    // The file is only ever replaced whole, so it can be read without the
    // lock. A use that is there now can be gone under the lock, where it is
    // looked at again; one that is not there now was not given.
    match charge_waivers(&mut load_overrides(state_dir), needed, tid, now) {
        None => return false,
        Some(false) => return true,
        Some(true) => {}
    }
    with_overrides_lock(state_dir, || {
        let mut overrides = load_overrides(state_dir);
        let covered = charge_waivers(&mut overrides, needed, tid, now);
        if covered == Some(true) {
            write_atomic_nosync(&state_dir.join(OVERRIDES_FILE), &overrides_bytes(&overrides)?)?;
        }
        Ok(covered.is_some())
    })
    .unwrap_or(false)
}
