//! The state directory: event log, session records, overrides, breaker.
//!
//! Layout under `paths::state_dir(root)`:
//!
//! ```text
//! events.jsonl                 one `Event` per line
//! overrides.json               one `Overrides` object
//! sessions/<session-id>.jsonl  `SessionEntry` lines: base, evidence, stop, warned
//! sessions/<session-id>.fail   one byte appended per internal error (breaker)
//! sessions/<session-id>.open   one line per fail-open not yet labelled
//! manifest.json                what `init`/`sync` wrote, for `uninstall`
//! ```
//!
//! Appends are single `O_APPEND` writes of at most `MAX_APPEND_BYTES`; no
//! locks; a torn or unparseable line is ignored when reading. Session ids
//! are sanitised to `[A-Za-z0-9_-]` for file names.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use ratchet_core::types::{
    normalize_deny_subject, Event, EventKind, Overrides, SessionEntry, SessionState, Waiver,
    BREAKER_DISABLE_SESSIONS, BREAKER_THRESHOLD, MAX_APPEND_BYTES,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const EVENTS_FILE: &str = "events.jsonl";
const EVENTS_ROTATED_FILE: &str = "events.jsonl.1";
const OVERRIDES_FILE: &str = "overrides.json";
const LAST_BLOCKED_FILE: &str = "last-blocked.json";
const DISABLED_FILE: &str = "disabled";
const SESSIONS_DIR: &str = "sessions";
/// Log files larger than this are not read (they are append-only and tiny
/// in practice; this only bounds memory on a damaged file).
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
/// When `events.jsonl` reaches this size, prune its oldest half atomically
/// (or rotate to `events.jsonl.1` if already past `MAX_LOG_BYTES`) so
/// `read_events` / `ratchet status` never silently empty at 64 MiB.
const EVENTS_ROTATE_BYTES: u64 = 48 * 1024 * 1024;

/// Milliseconds since the Unix epoch.
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A session id as a file name: `[A-Za-z0-9_-]`, at most 128 bytes.
fn file_id(session_id: &str) -> String {
    let mut id: String = session_id
        .chars()
        .take(128)
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    if id.is_empty() {
        id.push('_');
    }
    id
}

fn session_file(state_dir: &Path, session_id: &str, ext: &str) -> PathBuf {
    state_dir.join(SESSIONS_DIR).join(format!("{}.{ext}", file_id(session_id)))
}

/// One `O_APPEND` write of `bytes`, creating the file and, only when
/// needed, its directory.
fn append_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_APPEND_BYTES {
        bail!("record of {} bytes exceeds the append limit", bytes.len());
    }
    let open = || OpenOptions::new().append(true).create(true).open(path);
    let mut file = match open() {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            open()?
        }
        Err(e) => return Err(e.into()),
    };
    file.write_all(bytes)?;
    Ok(())
}

fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Parses every complete, valid line; a torn or foreign line is skipped.
fn read_lines<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    let bytes = match fs::metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
        Ok(m) if m.len() > MAX_LOG_BYTES => bail!("{} is too large to read", path.display()),
        Ok(_) => match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        },
    };
    Ok(bytes
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(|l| serde_json::from_slice(l).ok())
        .collect())
}

/// Writes `bytes` to `path` through a temporary file and a rename, keeping
/// the permissions of an existing file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("path has no parent directory")?;
    fs::create_dir_all(parent)?;
    let name = path.file_name().context("path has no file name")?.to_string_lossy();
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let result = (|| -> Result<()> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        if let Ok(meta) = fs::metadata(path) {
            let _ = fs::set_permissions(&tmp, meta.permissions());
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.with_context(|| format!("writing {}", path.display()))
}

/// Keeps `events.jsonl` below `max_bytes`: if it is already larger than
/// `MAX_LOG_BYTES`, rotates it to `events.jsonl.1`; otherwise prunes the oldest
/// half of complete lines atomically so recent history is preserved.
fn maybe_rotate_events(state_dir: &Path, rotate_at: u64) {
    let path = state_dir.join(EVENTS_FILE);
    let Ok(meta) = fs::metadata(&path) else { return };
    if meta.len() < rotate_at {
        return;
    }
    if meta.len() > MAX_LOG_BYTES {
        let _ = fs::rename(&path, state_dir.join(EVENTS_ROTATED_FILE));
        return;
    }
    let Ok(bytes) = fs::read(&path) else {
        let _ = fs::rename(&path, state_dir.join(EVENTS_ROTATED_FILE));
        return;
    };
    let half = bytes.len() / 2;
    let cut_at = match bytes[half..].iter().position(|b| *b == b'\n') {
        Some(rel) => half + rel + 1,
        None => {
            // Single oversized line or no newline in second half: rotate away.
            let _ = fs::rename(&path, state_dir.join(EVENTS_ROTATED_FILE));
            return;
        }
    };
    let kept = &bytes[cut_at..];
    if write_atomic(&path, kept).is_err() {
        let _ = fs::rename(&path, state_dir.join(EVENTS_ROTATED_FILE));
    }
}

/// Appends one event to `events.jsonl`, creating the directory if needed.
/// Rotates or prunes the oldest half when approaching `MAX_LOG_BYTES`.
pub fn append_event(state_dir: &Path, event: &Event) -> Result<()> {
    let mut line = serde_json::to_vec(event)?;
    if line.len() + 1 > MAX_APPEND_BYTES {
        // Only `detail` is unbounded; cut it until the line fits.
        let mut event = event.clone();
        let mut keep = event.detail.len();
        while line.len() + 1 > MAX_APPEND_BYTES && keep > 0 {
            keep = keep.min(MAX_APPEND_BYTES) / 2;
            event.detail = cut(&event.detail, keep).to_owned();
            line = serde_json::to_vec(&event)?;
        }
    }
    line.push(b'\n');
    let path = state_dir.join(EVENTS_FILE);
    append_bytes(&path, &line)?;
    maybe_rotate_events(state_dir, EVENTS_ROTATE_BYTES);
    Ok(())
}

/// Reads every parseable event, oldest first. A missing file is empty.
pub fn read_events(state_dir: &Path) -> Result<Vec<Event>> {
    read_lines(&state_dir.join(EVENTS_FILE))
}

/// Appends one entry to `sessions/<session-id>.jsonl`.
pub fn append_session(state_dir: &Path, session_id: &str, entry: &SessionEntry) -> Result<()> {
    let mut line = serde_json::to_vec(entry)?;
    if line.len() + 1 > MAX_APPEND_BYTES {
        match entry {
            SessionEntry::Evidence(ev) => {
                let mut ev = ev.clone();
                ev.command = cut(&ev.command, 512).to_owned();
                line = serde_json::to_vec(&SessionEntry::Evidence(ev))?;
            }
            SessionEntry::Deny { rule_id, subject, tool_kind, ts } => {
                let compact = SessionEntry::Deny {
                    rule_id: cut(rule_id, 64).to_owned(),
                    subject: normalize_deny_subject(subject),
                    tool_kind: cut(tool_kind, 16).to_owned(),
                    ts: *ts,
                };
                line = serde_json::to_vec(&compact)?;
            }
            _ => {}
        }
    }
    line.push(b'\n');
    append_bytes(&session_file(state_dir, session_id, "jsonl"), &line)?;
    if matches!(entry, SessionEntry::Deny { .. }) {
        let marker = session_file(state_dir, session_id, "pending");
        let _ = fs::write(marker, b"");
    }
    Ok(())
}

/// One `stat`: true when `sessions/<session-id>.jsonl` already exists.
pub fn session_exists(state_dir: &Path, session_id: &str) -> bool {
    session_file(state_dir, session_id, "jsonl").symlink_metadata().is_ok()
}

/// One `stat`: true when the session may have a pending denied tool call
/// awaiting self-correction (`sessions/<session-id>.pending`).
pub fn has_pending_deny(state_dir: &Path, session_id: &str) -> bool {
    session_file(state_dir, session_id, "pending").symlink_metadata().is_ok()
}

/// Removes the pending-deny marker once no tool kinds have pending denies.
pub fn clear_pending_deny_if_empty(state_dir: &Path, session_id: &str, session: &SessionState) {
    if !session.has_pending_correction("") {
        let _ = fs::remove_file(session_file(state_dir, session_id, "pending"));
    }
}

/// Loads and folds a session file (`SessionState::from_entries`). A missing
/// file gives the default state (no record).
pub fn load_session(state_dir: &Path, session_id: &str) -> Result<SessionState> {
    load_session_since(state_dir, session_id, None)
}

/// Loads and folds a session file, optionally filtering recovery entries
/// (`Deny`, `SelfCorrected`, `Approved`) to `ts >= min_ts`.
pub fn load_session_since(
    state_dir: &Path,
    session_id: &str,
    min_ts: Option<u64>,
) -> Result<SessionState> {
    let entries: Vec<SessionEntry> = read_lines(&session_file(state_dir, session_id, "jsonl"))?;
    let Some(cutoff) = min_ts else {
        return Ok(SessionState::from_entries(entries));
    };
    let filtered = entries.into_iter().filter(|e| match e {
        SessionEntry::Deny { ts, .. }
        | SessionEntry::SelfCorrected { ts, .. }
        | SessionEntry::Approved { ts, .. } => *ts >= cutoff,
        _ => true,
    });
    Ok(SessionState::from_entries(filtered))
}

/// Records one PreToolUse enforce deny in `sessions/<session-id>.jsonl` and
/// returns the new 1-based attempt count for `(rule_id, subject)` (`1` on
/// first deny, `2+` on retries in the same session).
pub fn record_session_deny(
    state_dir: &Path,
    session_id: &str,
    rule_id: &str,
    subject: &str,
    tool_kind: &str,
) -> Result<u32> {
    let mut session = if session_exists(state_dir, session_id) {
        load_session(state_dir, session_id)?
    } else {
        SessionState::default()
    };
    let normalized = normalize_deny_subject(subject);
    let attempt = session.record_deny(rule_id, &normalized, tool_kind);
    append_session(
        state_dir,
        session_id,
        &SessionEntry::Deny {
            rule_id: rule_id.to_owned(),
            subject: normalized,
            tool_kind: tool_kind.to_owned(),
            ts: now_secs(),
        },
    )?;
    Ok(attempt)
}

/// If the session has pending denied rules for `tool_kind` (`"bash"` or
/// `"write"`), appends one `SessionEntry::SelfCorrected` entry and returns the
/// number of distinct rules marked as self-corrected. Costs one `stat` when no
/// session file exists (never creates state on a clean pass).
pub fn record_self_correction_if_pending(
    state_dir: &Path,
    session_id: &str,
    tool_kind: &str,
) -> Result<u64> {
    if !has_pending_deny(state_dir, session_id) {
        return Ok(0);
    }
    let mut session = load_session(state_dir, session_id)?;
    if !session.has_pending_correction(tool_kind) {
        clear_pending_deny_if_empty(state_dir, session_id, &session);
        return Ok(0);
    }
    let delta = session.mark_self_corrected(tool_kind);
    if delta > 0 {
        append_session(
            state_dir,
            session_id,
            &SessionEntry::SelfCorrected { tool_kind: tool_kind.to_owned(), ts: now_secs() },
        )?;
    }
    clear_pending_deny_if_empty(state_dir, session_id, &session);
    Ok(delta)
}

fn session_entries(state_dir: &Path) -> Result<Vec<fs::DirEntry>> {
    match fs::read_dir(state_dir.join(SESSIONS_DIR)) {
        Ok(rd) => Ok(rd.filter_map(|e| e.ok()).collect()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Session ids that have a file, sorted.
pub fn list_sessions(state_dir: &Path) -> Result<Vec<String>> {
    let mut ids: Vec<String> = session_entries(state_dir)?
        .iter()
        .filter_map(|e| e.file_name().to_str()?.strip_suffix(".jsonl").map(str::to_owned))
        .collect();
    ids.sort();
    Ok(ids)
}

/// Deletes session files older than `max_age_days` (14 by default callers).
/// Returns how many were removed.
pub fn prune_sessions(state_dir: &Path, max_age_days: u64) -> Result<usize> {
    let max_age = Duration::from_secs(max_age_days.saturating_mul(86_400));
    let now = SystemTime::now();
    let mut removed = 0;
    for entry in session_entries(state_dir)? {
        let Ok(modified) = entry.metadata().and_then(|m| m.modified()) else { continue };
        let old = now.duration_since(modified).map(|age| age > max_age).unwrap_or(false);
        if old && fs::remove_file(entry.path()).is_ok() && entry.path().extension().is_some_and(|e| e == "jsonl") {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Reads `overrides.json`. Missing or corrupt gives the default.
pub fn load_overrides(state_dir: &Path) -> Overrides {
    fs::read(state_dir.join(OVERRIDES_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Writes `overrides.json` by atomic rename. The `disabled` marker file
/// that hooks test with one `stat` follows `Overrides::disabled`.
pub fn save_overrides(state_dir: &Path, overrides: &Overrides) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(overrides)?;
    bytes.push(b'\n');
    write_atomic(&state_dir.join(OVERRIDES_FILE), &bytes)?;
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

/// One `stat`: true when Ratchet is switched off on this machine until
/// `ratchet on` (three consecutive tripped sessions).
pub fn disabled(state_dir: &Path) -> bool {
    state_dir.join(DISABLED_FILE).symlink_metadata().is_ok()
}

/// One `stat`: true when this session's breaker has tripped
/// (`sessions/<id>.fail` holds at least `BREAKER_THRESHOLD` bytes).
pub fn breaker_tripped(state_dir: &Path, session_id: &str) -> bool {
    fs::metadata(session_file(state_dir, session_id, "fail"))
        .map(|m| m.len() >= u64::from(BREAKER_THRESHOLD))
        .unwrap_or(false)
}

/// Records one internal error or deadline overrun for the session: appends a
/// byte to `sessions/<id>.fail`, a `FailOpen` event to `events.jsonl` and a
/// line to `sessions/<id>.open`. When this trips the breaker it bumps
/// `Overrides::tripped_sessions` and sets `disabled` at
/// `BREAKER_DISABLE_SESSIONS`. Never fails (errors are swallowed).
///
/// `dedup` names the tool call (`tool_use_id`): when several handlers run
/// for one call (two `if` patterns matching a compound command) and all
/// fail, the call is counted once.
pub fn record_fail_open(state_dir: &Path, session_id: &str, surface: &str, reason: &str, dedup: Option<&str>) {
    if let Some(key) = dedup.filter(|k| !k.is_empty()) {
        let marker = session_file(state_dir, session_id, &format!("call-{}", file_id(key)));
        let create = || OpenOptions::new().write(true).create_new(true).open(&marker);
        match create() {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => return,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if let Some(parent) = marker.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if matches!(create(), Err(e) if e.kind() == ErrorKind::AlreadyExists) {
                    return;
                }
            }
            Err(_) => {}
        }
    }
    let reason = cut(reason, 300).replace(['\n', '\r'], " ");
    let fail = session_file(state_dir, session_id, "fail");
    let _ = append_bytes(&fail, b"x");
    let _ = append_event(
        state_dir,
        &Event {
            ts: now_secs(),
            kind: EventKind::FailOpen,
            session_id: session_id.to_owned(),
            surface: surface.to_owned(),
            rule_id: None,
            detail: reason.clone(),
            duration_ms: None,
        },
    );
    let _ = append_bytes(
        &session_file(state_dir, session_id, "open"),
        format!("{surface}: {reason}\n").as_bytes(),
    );
    let tripped_now = fs::metadata(&fail)
        .map(|m| m.len() == u64::from(BREAKER_THRESHOLD))
        .unwrap_or(false);
    if tripped_now {
        let mut overrides = load_overrides(state_dir);
        overrides.tripped_sessions = overrides.tripped_sessions.saturating_add(1);
        if overrides.tripped_sessions >= BREAKER_DISABLE_SESSIONS {
            overrides.disabled = true;
        }
        let _ = save_overrides(state_dir, &overrides);
    }
}

/// Notes once per session that `checks.yaml` is invalid, or has checks that
/// were skipped: one `Deferral` event, no breaker byte, never `disabled`.
/// Returns true when the user line for it has not been shown yet in this
/// session (`mark_config_shown` records that it has).
pub fn note_config_problem(state_dir: &Path, session_id: &str, surface: &str, detail: &str) -> bool {
    let warned = load_session(state_dir, session_id).map(|s| s.warned).unwrap_or_default();
    if !warned.contains("config-logged") {
        let _ = append_event(
            state_dir,
            &Event {
                ts: now_secs(),
                kind: EventKind::Deferral,
                session_id: session_id.to_owned(),
                surface: surface.to_owned(),
                rule_id: None,
                detail: format!("rules: {}", cut(detail, 300).replace(['\n', '\r'], " ")),
                duration_ms: None,
            },
        );
        let _ = append_session(state_dir, session_id, &SessionEntry::Warned { key: "config-logged".to_owned() });
    }
    !warned.contains("config")
}

/// Records that the config line was shown; false when that cannot be
/// written (the caller then does not show it, so it cannot repeat forever).
pub fn mark_config_shown(state_dir: &Path, session_id: &str) -> bool {
    append_session(state_dir, session_id, &SessionEntry::Warned { key: "config".to_owned() }).is_ok()
}

/// Session keys of the replaced-rule note. `/` is not valid in a rule id,
/// so they cannot collide with the id of a warned rule.
const REPLACED_LOGGED: &str = "personal-replaced/logged";
const REPLACED_SHOWN: &str = "personal-replaced/shown";

/// A repository rule replaced a personal rule with the same id (`detail`:
/// `Loaded::replaced`, joined). Logs one event per session and returns
/// whether the user line is still due in this session.
pub fn note_replaced_rules(state_dir: &Path, session_id: &str, surface: &str, detail: &str) -> bool {
    let warned = load_session(state_dir, session_id).map(|s| s.warned).unwrap_or_default();
    if !warned.contains(REPLACED_LOGGED) {
        let _ = append_event(
            state_dir,
            &Event {
                ts: now_secs(),
                kind: EventKind::Deferral,
                session_id: session_id.to_owned(),
                surface: surface.to_owned(),
                rule_id: None,
                detail: format!("personal-rule-replaced: {}", cut(detail, 300).replace(['\n', '\r'], " ")),
                duration_ms: None,
            },
        );
        let _ = append_session(state_dir, session_id, &SessionEntry::Warned { key: REPLACED_LOGGED.to_owned() });
    }
    !warned.contains(REPLACED_SHOWN)
}

/// Records that the replaced-rule line was shown; false when that cannot
/// be written (the caller then does not show it, so it cannot repeat forever).
pub fn mark_replaced_shown(state_dir: &Path, session_id: &str) -> bool {
    append_session(state_dir, session_id, &SessionEntry::Warned { key: REPLACED_SHOWN.to_owned() }).is_ok()
}

/// Records a hook or `check: command` rule that completed without timing out
/// but exceeded the slow-hook latency threshold. Never fails the caller.
pub fn record_slow_hook(
    state_dir: &Path,
    session_id: &str,
    surface: &str,
    rule_id: Option<&str>,
    duration_ms: u64,
    detail: &str,
) {
    let clean = cut(detail, 300).replace(['\n', '\r'], " ");
    let _ = append_event(
        state_dir,
        &Event {
            ts: now_secs(),
            kind: EventKind::SlowHook,
            session_id: session_id.to_owned(),
            surface: surface.to_owned(),
            rule_id: rule_id.map(str::to_owned),
            detail: clean,
            duration_ms: Some(duration_ms),
        },
    );
}

/// Called after an invocation that worked: a session that is not tripped
/// ends the run of consecutive tripped sessions. Costs nothing unless a
/// breaker tripped before (the caller passes the overrides it loaded).
pub fn note_healthy(state_dir: &Path, overrides: &Overrides) {
    if overrides.tripped_sessions > 0 && !overrides.disabled {
        let mut reset = overrides.clone();
        reset.tripped_sessions = 0;
        let _ = save_overrides(state_dir, &reset);
    }
}

/// Takes the pending label for the session: the number of fail-open events
/// not yet shown, or `None` (one `stat` in the clean case). The marker is
/// removed, and the label is shown at most once per session (a `Warned`
/// entry with key `label`).
pub fn take_label(state_dir: &Path, session_id: &str) -> Option<usize> {
    let open = session_file(state_dir, session_id, "open");
    fs::symlink_metadata(&open).ok()?;
    let count = fs::read(&open).map(|b| b.iter().filter(|c| **c == b'\n').count()).unwrap_or(0);
    let _ = fs::remove_file(&open);
    if count == 0 {
        return None;
    }
    let shown = load_session(state_dir, session_id).map(|s| s.warned.contains("label")).unwrap_or(true);
    if shown {
        return None;
    }
    append_session(state_dir, session_id, &SessionEntry::Warned { key: "label".to_owned() }).ok()?;
    Some(count)
}

const OVERRIDES_LOCK_FILE: &str = "overrides.lock";
const MAX_RECENT_WAIVER_CALLS: usize = 8;
const LOCK_STALE_SECS: u64 = 5;
const LOCK_WAIT_LIMIT: Duration = Duration::from_secs(2);

struct LockGuard(PathBuf);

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

/// Atomically reads, mutates, and writes `overrides.json` while holding the
/// exclusive `overrides.lock` lockfile so concurrent hooks and CLI commands
/// never lose updates.
pub fn update_overrides<T>(state_dir: &Path, f: impl FnOnce(&mut Overrides) -> T) -> Result<T> {
    with_overrides_lock(state_dir, || {
        let mut overrides = load_overrides(state_dir);
        let out = f(&mut overrides);
        save_overrides(state_dir, &overrides)?;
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
        save_overrides(state_dir, &overrides)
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
        save_overrides(state_dir, &overrides)?;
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
    with_overrides_lock(state_dir, || {
        let mut overrides = load_overrides(state_dir);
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
                return Ok(true);
            }
        }

        if overrides.waivers.is_empty() {
            return Ok(false);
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
            let pos = overrides.waivers.iter().enumerate().position(|(idx, w)| {
                sim_remaining[idx] > 0 && waiver_matches_subject(w, rule_id, subject, tool_kind, now)
            });
            let Some(idx) = pos else {
                return Ok(false);
            };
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
        save_overrides(state_dir, &overrides)?;
        Ok(true)
    })
    .unwrap_or(false)
}

/// One distinct `(subject, tool_kind)` target blocked by a single `PreToolUse`
/// call (e.g. both `(".env", "read")` and `(".env", "write")` for `sed -i`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedTarget {
    /// Specific rule id when only one rule blocked this `(subject, tool_kind)`,
    /// or `None` when multiple rules blocked it in the same call.
    pub rule_id: Option<String>,
    /// Normalized blocked subject (command text or repo-relative path).
    pub subject: String,
    /// Approval kind (`"bash"`, `"write"`, `"read"`, `"tool"`), or `""` when unknown.
    pub tool_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LastBlockedRecord {
    ts: u64,
    session_id: String,
    #[serde(default)]
    tool_use_id: Option<String>,
    #[serde(default)]
    last_rule: Option<String>,
    last_detail: String,
    rules: Vec<String>,
    targets: Vec<BlockedTarget>,
}

/// Records the exact `(rule_id, subject, tool_kind)` tuples blocked by a single
/// `PreToolUse` call so bare `ratchet approve` waives every kind that fired on
/// that call (such as both `read` and `write` for `sed -i 's/a/b/' .env`)
/// without ever bleeding into a separate adjacent call of another kind.
///
/// When `tool_use_id` matches an existing record for the same session (sibling
/// filtered handlers for one tool call), new items are merged into it.
pub fn record_last_blocked(
    state_dir: &Path,
    session_id: &str,
    tool_use_id: Option<&str>,
    ts: u64,
    last_rule: Option<&str>,
    last_detail: &str,
    items: &[(&str, &str, &str)],
) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let tid = tool_use_id.filter(|s| !s.is_empty()).map(str::to_owned);
    let path = state_dir.join(LAST_BLOCKED_FILE);

    let mut rules: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // `(subject, tool_kind, rule_ids, already_multiple)` in first-seen order.
    let mut grouped: Vec<(String, String, std::collections::BTreeSet<String>, bool)> = Vec::new();

    if let Some(ref cur_tid) = tid {
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(prev) = serde_json::from_slice::<LastBlockedRecord>(&bytes) {
                if prev.session_id == session_id && prev.tool_use_id.as_deref() == Some(cur_tid.as_str()) {
                    for r in prev.rules {
                        rules.insert(r);
                    }
                    for t in prev.targets {
                        let mut set = std::collections::BTreeSet::new();
                        let multi = match t.rule_id {
                            Some(r) => {
                                set.insert(r);
                                false
                            }
                            None => true,
                        };
                        grouped.push((t.subject, t.tool_kind, set, multi));
                    }
                }
            }
        }
    }

    for &(rule_id, subject, tool_kind) in items {
        let norm = normalize_deny_subject(subject);
        if norm.is_empty() {
            continue;
        }
        if !rule_id.is_empty() {
            rules.insert(rule_id.to_owned());
        }
        if let Some((_, _, set, _)) = grouped.iter_mut().find(|(s, k, _, _)| s == &norm && k == tool_kind) {
            if !rule_id.is_empty() {
                set.insert(rule_id.to_owned());
            }
        } else {
            let mut set = std::collections::BTreeSet::new();
            if !rule_id.is_empty() {
                set.insert(rule_id.to_owned());
            }
            grouped.push((norm, tool_kind.to_owned(), set, false));
        }
    }

    if grouped.is_empty() {
        return Ok(());
    }

    let targets: Vec<BlockedTarget> = grouped
        .into_iter()
        .map(|(subject, tool_kind, set, multi)| BlockedTarget {
            rule_id: if multi || set.len() > 1 { None } else { set.into_iter().next() },
            subject,
            tool_kind,
        })
        .collect();

    let rec = LastBlockedRecord {
        ts,
        session_id: session_id.to_owned(),
        tool_use_id: tid,
        last_rule: last_rule.map(str::to_owned),
        last_detail: last_detail.to_owned(),
        rules: rules.into_iter().collect(),
        targets,
    };
    let bytes = serde_json::to_vec(&rec)?;
    write_atomic(&path, &bytes)
}

/// Returns `(rule_id, detail)` of the most recent blocked or approval-required
/// `PreToolUse` event in `events.jsonl`. When multiple rules blocked the exact
/// same `(session_id, detail)` at the same time (within 1s), returns `rule_id: None`
/// so `ratchet approve` waives all rules blocking that exact subject once.
pub fn last_blocked_pre_tool_use(state_dir: &Path) -> Result<Option<(Option<String>, String)>> {
    Ok(last_blocked_call(state_dir)?.map(|last| (last.rule_id, last.detail)))
}

/// The most recently blocked tool call, as `ratchet approve` needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastBlocked {
    /// The rule that blocked it, or `None` when several did.
    pub rule_id: Option<String>,
    /// What was blocked: the command text or the repo-relative path.
    pub detail: String,
    /// Every rule that blocked it, sorted.
    pub rules: Vec<String>,
    /// The rule of the most recent event alone. Another call blocked for the
    /// same subject within the same second (a write, then a read of one
    /// file) adds its rules to `rules`; this one says which call came last.
    pub last_rule: Option<String>,
    /// Distinct `(subject, tool_kind)` targets blocked on that exact single
    /// `PreToolUse` call (e.g. both `read` and `write` for `sed -i`), populated
    /// from `last-blocked.json` when it matches the latest event. Empty on
    /// legacy `events.jsonl`-only fallback.
    pub targets: Vec<BlockedTarget>,
}

/// The most recent `PreToolUse` violation or ask, with every rule (and exact
/// per-call `(subject, tool_kind)` targets when recorded) that blocked it.
pub fn last_blocked_call(state_dir: &Path) -> Result<Option<LastBlocked>> {
    let events = read_events(state_dir)?;
    let Some(last) = events.iter().rev().find(|e| {
        e.surface == "PreToolUse"
            && matches!(e.kind, EventKind::Violation | EventKind::Ask)
            && !e.detail.trim().is_empty()
    }) else {
        return Ok(None);
    };
    let last_norm = normalize_deny_subject(&last.detail);
    if let Ok(bytes) = fs::read(state_dir.join(LAST_BLOCKED_FILE)) {
        if let Ok(rec) = serde_json::from_slice::<LastBlockedRecord>(&bytes) {
            if !rec.targets.is_empty()
                && rec.session_id == last.session_id
                && rec.last_rule == last.rule_id
                && normalize_deny_subject(&rec.last_detail) == last_norm
                && last.ts.abs_diff(rec.ts) <= 1
            {
                let rule_id = if rec.rules.len() > 1 {
                    None
                } else {
                    rec.rules.first().cloned().or_else(|| last.rule_id.clone())
                };
                let detail = rec.targets.first().map(|t| t.subject.clone()).unwrap_or_else(|| last.detail.clone());
                return Ok(Some(LastBlocked {
                    rule_id,
                    detail,
                    rules: rec.rules,
                    last_rule: rec.last_rule.or_else(|| last.rule_id.clone()),
                    targets: rec.targets,
                }));
            }
        }
    }
    let distinct_rules: std::collections::BTreeSet<&str> = events
        .iter()
        .rev()
        .take_while(|e| last.ts.saturating_sub(e.ts) <= 1)
        .filter(|e| {
            e.surface == "PreToolUse"
                && matches!(e.kind, EventKind::Violation | EventKind::Ask)
                && e.session_id == last.session_id
                && normalize_deny_subject(&e.detail) == last_norm
        })
        .filter_map(|e| e.rule_id.as_deref())
        .collect();
    let rule_id = if distinct_rules.len() > 1 { None } else { last.rule_id.clone() };
    Ok(Some(LastBlocked {
        rule_id,
        detail: last.detail.clone(),
        rules: distinct_rules.into_iter().map(str::to_owned).collect(),
        last_rule: last.rule_id.clone(),
        targets: Vec::new(),
    }))
}

/// Path to the per-harness hook auto-resync debounce stamp file.
pub fn auto_sync_stamp_path(state_dir: &Path, harness: &str) -> PathBuf {
    state_dir.join(format!("auto-sync-{harness}.stamp"))
}

/// Updates the per-harness auto-resync debounce stamp (best effort).
pub fn set_auto_sync_stamp(state_dir: &Path, harness: &str, stamp: &str) {
    let _ = write_atomic(&auto_sync_stamp_path(state_dir, harness), stamp.as_bytes());
}

/// Removes the per-harness auto-resync debounce stamp (best effort).
pub fn clear_auto_sync_stamp(state_dir: &Path, harness: &str) {
    let _ = fs::remove_file(auto_sync_stamp_path(state_dir, harness));
}

/// Removes the whole state directory (`ratchet uninstall`).
pub fn remove_state(state_dir: &Path) -> Result<()> {
    match fs::remove_dir_all(state_dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", state_dir.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::temp_dir;
    use ratchet_core::types::{SessionRecord, StopRecord, TestEvidence};

    fn event(detail: &str) -> Event {
        Event {
            ts: 1,
            kind: EventKind::Violation,
            session_id: "s".into(),
            surface: "PreToolUse".into(),
            rule_id: Some("pnpm-only".into()),
            detail: detail.into(),
            duration_ms: None,
        }
    }

    #[test]
    fn events_round_trip_and_survive_a_torn_line() {
        let dir = temp_dir("state-events").join("nested/state");
        assert!(read_events(&dir).unwrap().is_empty());
        append_event(&dir, &event("npm i")).unwrap();
        append_event(&dir, &event("npm ci")).unwrap();
        // A torn last line and a foreign line in the middle.
        let path = dir.join(EVENTS_FILE);
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("not json\n{\"ts\":3,\"kind\":\"viol");
        fs::write(&path, text).unwrap();
        let events = read_events(&dir).unwrap();
        assert_eq!(events, vec![event("npm i"), event("npm ci")]);
        // The next append starts on the torn line; later ones are intact.
        append_event(&dir, &event("a")).unwrap();
        append_event(&dir, &event("b")).unwrap();
        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[2], event("b"));
    }

    #[test]
    fn long_details_are_cut_to_the_append_limit() {
        let dir = temp_dir("state-long");
        append_event(&dir, &event(&"é\"\\".repeat(20_000))).unwrap();
        let text = fs::read_to_string(dir.join(EVENTS_FILE)).unwrap();
        assert!(text.len() <= MAX_APPEND_BYTES);
        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 1);
        assert!(!events[0].detail.is_empty());
    }

    #[test]
    fn session_file_folds_and_ids_are_sanitised() {
        let dir = temp_dir("state-session");
        let id = "../../etc/x y";
        assert_eq!(load_session(&dir, id).unwrap(), SessionState::default());
        let record = SessionRecord { session_id: id.into(), base: "abc".into(), started_at: 5, started_at_ms: 0, late: false };
        append_session(&dir, id, &SessionEntry::Base(record.clone())).unwrap();
        append_session(&dir, id, &SessionEntry::Base(SessionRecord { base: "zzz".into(), ..record.clone() })).unwrap();
        let evidence = TestEvidence { ts: 6, command: "pnpm test".into(), family: "pnpm test".into(), success: true, ..Default::default() };
        append_session(&dir, id, &SessionEntry::Evidence(evidence.clone())).unwrap();
        append_session(&dir, id, &SessionEntry::Warned { key: "r1".into() }).unwrap();
        append_session(
            &dir,
            id,
            &SessionEntry::Stop(StopRecord { ts: 7, digest: "d".into(), rule_ids: vec![], blocked: true, block_key: Some("k".into()), block_keys: vec![] }),
        )
        .unwrap();
        let state = load_session(&dir, id).unwrap();
        assert_eq!(state.record, Some(record));
        assert_eq!(state.evidence, vec![evidence]);
        assert!(state.warned.contains("r1") && state.blocked_keys.contains("k"));
        assert_eq!(list_sessions(&dir).unwrap(), vec!["______etc_x_y".to_owned()]);
        assert!(dir.join("sessions/______etc_x_y.jsonl").is_file());

        // Corrupt content is skipped, not an error.
        fs::write(session_file(&dir, "bad", "jsonl"), b"\xff\xfe\n{}\n[1,2]\n{\"type\":\"nope\"}\n").unwrap();
        assert_eq!(load_session(&dir, "bad").unwrap(), SessionState::default());

        // An oversized evidence command is cut, not dropped.
        let long = TestEvidence { command: "x".repeat(10_000), ..Default::default() };
        append_session(&dir, "long", &SessionEntry::Evidence(long)).unwrap();
        assert_eq!(load_session(&dir, "long").unwrap().evidence[0].command.len(), 512);
    }

    #[test]
    fn prune_removes_only_old_files() {
        let dir = temp_dir("state-prune");
        append_session(&dir, "s1", &SessionEntry::Warned { key: "a".into() }).unwrap();
        assert_eq!(prune_sessions(&dir, 14).unwrap(), 0);
        assert_eq!(list_sessions(&dir).unwrap().len(), 1);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(prune_sessions(&dir, 0).unwrap(), 1);
        assert!(list_sessions(&dir).unwrap().is_empty());
        assert_eq!(prune_sessions(&temp_dir("state-prune-missing"), 0).unwrap(), 0);
    }

    #[test]
    fn overrides_round_trip_and_tolerate_corruption() {
        let dir = temp_dir("state-overrides");
        assert_eq!(load_overrides(&dir), Overrides::default());
        let mut o = Overrides::default();
        o.wrong.insert("pnpm-only".into());
        o.disabled = true;
        save_overrides(&dir, &o).unwrap();
        assert_eq!(load_overrides(&dir), o);
        assert!(disabled(&dir));
        o.disabled = false;
        save_overrides(&dir, &o).unwrap();
        assert!(!disabled(&dir));
        fs::write(dir.join(OVERRIDES_FILE), b"{ not json").unwrap();
        assert_eq!(load_overrides(&dir), Overrides::default());
    }

    #[test]
    fn breaker_trips_at_three_and_disables_after_three_sessions() {
        let dir = temp_dir("state-breaker");
        assert!(!breaker_tripped(&dir, "s1"));
        record_fail_open(&dir, "s1", "Stop", "git: deadline\nexceeded", None);
        record_fail_open(&dir, "s1", "Stop", "again", None);
        assert!(!breaker_tripped(&dir, "s1"));
        record_fail_open(&dir, "s1", "PreToolUse", "third", None);
        assert!(breaker_tripped(&dir, "s1"));
        assert!(!breaker_tripped(&dir, "s2"));
        assert_eq!(load_overrides(&dir).tripped_sessions, 1);
        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.kind == EventKind::FailOpen));
        assert_eq!(events[0].detail, "git: deadline exceeded");

        // The label is taken once per session.
        assert_eq!(take_label(&dir, "s1"), Some(3));
        assert_eq!(take_label(&dir, "s1"), None);
        record_fail_open(&dir, "s1", "Stop", "fourth", None);
        assert_eq!(take_label(&dir, "s1"), None);
        assert_eq!(take_label(&dir, "clean"), None);

        // A healthy session resets the run; three in a row disable.
        note_healthy(&dir, &load_overrides(&dir));
        assert_eq!(load_overrides(&dir).tripped_sessions, 0);
        for s in ["a", "b", "c"] {
            assert!(!disabled(&dir));
            for _ in 0..3 {
                record_fail_open(&dir, s, "Stop", "x", None);
            }
        }
        assert!(disabled(&dir) && load_overrides(&dir).disabled);

        remove_state(&dir).unwrap();
        remove_state(&dir).unwrap();
        assert!(!dir.exists());
    }

    /// Review finding: two handlers failing on one tool call counted twice
    /// toward the breaker; an invalid checks.yaml counted at all.
    #[test]
    fn one_call_counts_once_and_config_problems_never_trip() {
        let dir = temp_dir("state-dedup");
        record_fail_open(&dir, "s", "PreToolUse", "x", Some("toolu_1"));
        record_fail_open(&dir, "s", "PreToolUse", "x", Some("toolu_1"));
        record_fail_open(&dir, "s", "PreToolUse", "x", Some("toolu_2"));
        assert!(!breaker_tripped(&dir, "s"));
        assert_eq!(read_events(&dir).unwrap().len(), 2);
        record_fail_open(&dir, "s", "PreToolUse", "x", Some("toolu_3"));
        assert!(breaker_tripped(&dir, "s"));

        let dir = temp_dir("state-config");
        // The line stays due until a handler that can show it marks it.
        for _ in 0..10 {
            assert!(note_config_problem(&dir, "c", "PreToolUse", "invalid YAML"));
        }
        assert!(mark_config_shown(&dir, "c"));
        assert!(!note_config_problem(&dir, "c", "Stop", "invalid YAML"));
        assert!(note_config_problem(&dir, "c2", "Stop", "invalid YAML"));
        assert!(!breaker_tripped(&dir, "c") && !disabled(&dir));
        assert_eq!(load_overrides(&dir), Overrides::default());
        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.kind == EventKind::Deferral && e.detail == "rules: invalid YAML"));
    }

    #[test]
    fn events_rotate_when_approaching_limit() {
        let dir = temp_dir("state-rotate");
        for i in 0..30 {
            let mut ev = event(&format!("detail-{i:03}-{}", "x".repeat(40)));
            ev.ts = i as u64 + 1;
            append_event(&dir, &ev).unwrap();
        }
        let before = read_events(&dir).unwrap();
        assert_eq!(before.len(), 30);
        let size_before = fs::metadata(dir.join(EVENTS_FILE)).unwrap().len();
        assert!(size_before > 1024);

        // Prune oldest half when over threshold.
        maybe_rotate_events(&dir, 1024);
        let after = read_events(&dir).unwrap();
        let size_after = fs::metadata(dir.join(EVENTS_FILE)).unwrap().len();
        assert!(size_after < size_before, "size should shrink: {size_after} < {size_before}");
        assert!(!after.is_empty() && after.len() < before.len(), "kept newest half: {}", after.len());
        // The newest event is preserved intact.
        assert_eq!(after.last(), before.last());
        // Monotonic timestamps preserved.
        assert!(after.windows(2).all(|w| w[0].ts < w[1].ts));
    }

    #[test]
    fn unwritable_state_never_panics() {
        // A file where the directory should be.
        let base = temp_dir("state-unwritable");
        let dir = base.join("file");
        fs::write(&dir, b"x").unwrap();
        record_fail_open(&dir, "s", "Stop", "x", None);
        assert!(append_event(&dir, &event("x")).is_err());
        assert!(!breaker_tripped(&dir, "s"));
        assert_eq!(take_label(&dir, "s"), None);
        assert_eq!(load_overrides(&dir), Overrides::default());
    }

    #[test]
    fn session_deny_repeat_cap_and_self_correction() {
        use ratchet_core::types::MAX_RECENT_DENIES;

        let dir = temp_dir("state-antiloop").join("state");
        // Clean pass on nonexistent session: 0 self-corrections and no state created.
        assert!(!session_exists(&dir, "s1"));
        assert_eq!(record_self_correction_if_pending(&dir, "s1", "bash").unwrap(), 0);
        assert!(!dir.exists(), "clean pass must not create state dir");

        // 1st deny: attempt #1, repeat_blocks = 0.
        assert_eq!(record_session_deny(&dir, "s1", "pnpm-only", "npm   install  lodash", "bash").unwrap(), 1);
        let s = load_session(&dir, "s1").unwrap();
        assert_eq!(s.repeat_blocks, 0);
        assert_eq!(s.self_corrected, 0);
        assert_eq!(s.recent_denies.len(), 1);
        assert_eq!(s.recent_denies[0].subject, "npm install lodash");
        assert_eq!(s.deny_count("pnpm-only", "npm install lodash"), 1);

        // 2nd & 3rd identical deny (whitespace-normalized): attempt #2/#3, repeat_blocks increments.
        assert_eq!(record_session_deny(&dir, "s1", "pnpm-only", "npm install lodash", "bash").unwrap(), 2);
        assert_eq!(record_session_deny(&dir, "s1", "pnpm-only", "npm  install lodash", "bash").unwrap(), 3);
        let s = load_session(&dir, "s1").unwrap();
        assert_eq!(s.repeat_blocks, 2);
        assert_eq!(s.deny_count("pnpm-only", "npm install lodash"), 3);

        // Different tool kind ("write") must NOT self-correct a pending "bash" deny.
        assert_eq!(record_self_correction_if_pending(&dir, "s1", "write").unwrap(), 0);
        assert_eq!(load_session(&dir, "s1").unwrap().self_corrected, 0);

        // Allowed "bash" call self-corrects pending "bash" rule ONCE.
        assert_eq!(record_self_correction_if_pending(&dir, "s1", "bash").unwrap(), 1);
        assert_eq!(record_self_correction_if_pending(&dir, "s1", "bash").unwrap(), 0);
        let s = load_session(&dir, "s1").unwrap();
        assert_eq!(s.self_corrected, 1);
        assert_eq!(s.repeat_blocks, 2);
        assert!(!s.has_pending_correction("bash"));

        // Old/minimal SessionState JSON without new fields deserializes cleanly via #[serde(default)].
        let legacy: SessionState = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.repeat_blocks, 0);
        assert_eq!(legacy.self_corrected, 0);
        assert!(legacy.recent_denies.is_empty());

        // recent_denies is strictly capped at MAX_RECENT_DENIES (32).
        for i in 0..(MAX_RECENT_DENIES + 10) {
            record_session_deny(&dir, "cap", "pnpm-only", &format!("npm install pkg-{i}"), "bash").unwrap();
        }
        let capped = load_session(&dir, "cap").unwrap();
        assert_eq!(capped.recent_denies.len(), MAX_RECENT_DENIES);
        assert_eq!(capped.deny_count("pnpm-only", "npm install pkg-0"), 0, "oldest evicted");
        assert_eq!(
            capped.deny_count("pnpm-only", &format!("npm install pkg-{}", MAX_RECENT_DENIES + 9)),
            1
        );
    }

    #[test]
    fn waiver_batch_matches_opaque_and_tool_prefixes_and_clears_read_pending() {
        let dir = temp_dir("state-opaque-waiver").join("state");
        let now = now_secs();
        add_waiver(
            &dir,
            Waiver {
                rule_id: None,
                subject: "eval \"$CMD\"".into(),
                tool_kind: "bash".into(),
                created_at: now,
                expires_at: now + 120,
                remaining: 1,
            },
        )
        .unwrap();
        assert!(consume_waiver_batch(
            &dir,
            &[("opaque-command", "opaque:eval \"$CMD\"", "bash")],
            Some("tu-opaque-1"),
            now
        ));
        assert!(!consume_waiver_batch(
            &dir,
            &[("opaque-command", "opaque:eval \"$CMD\"", "bash")],
            Some("tu-opaque-2"),
            now
        ));

        // Read pending deny clears only when a read call succeeds.
        assert_eq!(record_session_deny(&dir, "s-read", "no-read-env", ".env", "read").unwrap(), 1);
        assert!(has_pending_deny(&dir, "s-read"));
        assert_eq!(record_self_correction_if_pending(&dir, "s-read", "bash").unwrap(), 0);
        assert!(has_pending_deny(&dir, "s-read"));
        assert_eq!(record_self_correction_if_pending(&dir, "s-read", "read").unwrap(), 1);
        assert!(!has_pending_deny(&dir, "s-read"));
    }

    #[test]
    fn last_blocked_call_tracks_dual_read_write_and_isolates_adjacent_calls() {
        let dir = temp_dir("state-last-blocked").join("state");
        let ts = 1_700_000_000;

        // Single call (`sed -i 's/a/b/' .env`) triggers BOTH read and write rules.
        append_event(
            &dir,
            &Event {
                ts,
                kind: EventKind::Violation,
                session_id: "s1".into(),
                surface: "PreToolUse".into(),
                rule_id: Some("no-read-env".into()),
                detail: ".env".into(),
                duration_ms: None,
            },
        )
        .unwrap();
        append_event(
            &dir,
            &Event {
                ts,
                kind: EventKind::Violation,
                session_id: "s1".into(),
                surface: "PreToolUse".into(),
                rule_id: Some("no-write-env".into()),
                detail: ".env".into(),
                duration_ms: None,
            },
        )
        .unwrap();
        record_last_blocked(
            &dir,
            "s1",
            Some("tu-sed"),
            ts,
            Some("no-write-env"),
            ".env",
            &[("no-read-env", ".env", "read"), ("no-write-env", ".env", "write")],
        )
        .unwrap();

        let last = last_blocked_call(&dir).unwrap().unwrap();
        assert_eq!(last.rule_id, None);
        assert_eq!(last.detail, ".env");
        assert_eq!(last.rules, vec!["no-read-env".to_string(), "no-write-env".to_string()]);
        assert_eq!(
            last.targets,
            vec![
                BlockedTarget { rule_id: Some("no-read-env".into()), subject: ".env".into(), tool_kind: "read".into() },
                BlockedTarget { rule_id: Some("no-write-env".into()), subject: ".env".into(), tool_kind: "write".into() },
            ]
        );

        // Parallel sibling handler for the SAME `tool_use_id` merges its rule in.
        record_last_blocked(
            &dir,
            "s1",
            Some("tu-sed"),
            ts,
            Some("no-write-env"),
            ".env",
            &[("no-write-env-2", ".env", "write")],
        )
        .unwrap();
        let merged = last_blocked_call(&dir).unwrap().unwrap();
        assert_eq!(
            merged.targets,
            vec![
                BlockedTarget { rule_id: Some("no-read-env".into()), subject: ".env".into(), tool_kind: "read".into() },
                BlockedTarget { rule_id: None, subject: ".env".into(), tool_kind: "write".into() },
            ]
        );

        // A separate adjacent call within the SAME second (Read .env after Write .env)
        // overwrites `last-blocked.json` so read and write never bleed together.
        append_event(
            &dir,
            &Event {
                ts,
                kind: EventKind::Violation,
                session_id: "s1".into(),
                surface: "PreToolUse".into(),
                rule_id: Some("no-read-env".into()),
                detail: ".env".into(),
                duration_ms: None,
            },
        )
        .unwrap();
        record_last_blocked(
            &dir,
            "s1",
            Some("tu-read-only"),
            ts,
            Some("no-read-env"),
            ".env",
            &[("no-read-env", ".env", "read")],
        )
        .unwrap();
        let only_read = last_blocked_call(&dir).unwrap().unwrap();
        assert_eq!(only_read.rule_id.as_deref(), Some("no-read-env"));
        assert_eq!(
            only_read.targets,
            vec![BlockedTarget { rule_id: Some("no-read-env".into()), subject: ".env".into(), tool_kind: "read".into() }]
        );

        // Legacy fallback when a newer violation is appended directly to `events.jsonl`.
        append_event(
            &dir,
            &Event {
                ts: ts + 5,
                kind: EventKind::Violation,
                session_id: "s1".into(),
                surface: "PreToolUse".into(),
                rule_id: Some("pnpm-only".into()),
                detail: "npm install".into(),
                duration_ms: None,
            },
        )
        .unwrap();
        let legacy = last_blocked_call(&dir).unwrap().unwrap();
        assert_eq!(legacy.rule_id.as_deref(), Some("pnpm-only"));
        assert_eq!(legacy.detail, "npm install");
        assert!(legacy.targets.is_empty());
    }

    #[test]
    fn slow_hook_events_round_trip_with_optional_duration_ms() {
        let dir = temp_dir("state-slow-hook");
        // Standard events omit `duration_ms` on the wire.
        append_event(&dir, &event("npm i")).unwrap();
        let raw_before = fs::read_to_string(dir.join(EVENTS_FILE)).unwrap();
        assert!(!raw_before.contains("duration_ms"), "non-slow event should omit duration_ms: {raw_before}");

        // Slow-hook events carry `kind: "slow_hook"` and structured `duration_ms`.
        record_slow_hook(&dir, "s1", "PreToolUse", None, 73, "73 ms (budget 100 ms, threshold 50 ms)");
        record_slow_hook(&dir, "s1", "Stop", Some("slow-cmd"), 1420, "command check took 1420 ms");

        let events = read_events(&dir).unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].duration_ms, None);
        assert_eq!(events[1].kind, EventKind::SlowHook);
        assert_eq!(events[1].surface, "PreToolUse");
        assert_eq!(events[1].rule_id, None);
        assert_eq!(events[1].duration_ms, Some(73));
        assert_eq!(events[2].kind, EventKind::SlowHook);
        assert_eq!(events[2].surface, "Stop");
        assert_eq!(events[2].rule_id.as_deref(), Some("slow-cmd"));
        assert_eq!(events[2].duration_ms, Some(1420));
    }
}
