//! Session JSONL records (`sessions/<id>.jsonl`), deny/self-correction
//! tracking, pruning, and unified once-per-session deferral notices.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use ratchet_core::types::{
    normalize_deny_subject, Event, EventKind, SessionEntry, SessionState, MAX_APPEND_BYTES,
};
use serde::Deserialize;

use super::events::append_event;
use super::io::{append_bytes, cut, now_secs, read_log, session_file, SESSIONS_DIR};
use crate::git::text_lines;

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

/// The tag of a line as `append_session` writes it (`{"type":"<tag>"`), or
/// nothing.
fn entry_tag(line: &[u8]) -> &[u8] {
    let rest = line.strip_prefix(b"{\"type\":\"").unwrap_or_default();
    rest.iter().position(|b| *b == b'"').map_or(b"", |end| &rest[..end])
}

/// Reads one line straight into the type behind its tag: serde copies all of
/// a line into a buffer of its own before it reads an internally tagged enum,
/// and a long session has thousands of lines. A line with another tag, or
/// one that is not what its tag says, is read as the enum.
fn parse_entry(line: &[u8]) -> Option<SessionEntry> {
    #[derive(Deserialize)]
    struct Warned {
        key: String,
    }
    #[derive(Deserialize)]
    struct Deny {
        rule_id: String,
        subject: String,
        #[serde(default)]
        tool_kind: String,
        #[serde(default)]
        ts: u64,
    }
    #[derive(Deserialize)]
    struct SelfCorrected {
        #[serde(default)]
        tool_kind: String,
        #[serde(default)]
        ts: u64,
    }
    fn read<'a, T: Deserialize<'a>>(line: &'a [u8]) -> Option<T> {
        serde_json::from_slice(line).ok()
    }
    let direct = match entry_tag(line) {
        b"evidence" => read(line).map(SessionEntry::Evidence),
        b"stop" => read(line).map(SessionEntry::Stop),
        b"warned" => read(line).map(|Warned { key }| SessionEntry::Warned { key }),
        b"deny" => read(line)
            .map(|Deny { rule_id, subject, tool_kind, ts }| SessionEntry::Deny { rule_id, subject, tool_kind, ts }),
        b"self_corrected" => {
            read(line).map(|SelfCorrected { tool_kind, ts }| SessionEntry::SelfCorrected { tool_kind, ts })
        }
        _ => None,
    };
    direct.or_else(|| read(line))
}

/// `load_session` for one tool call, without the test runs and the Stops,
/// which are most of a long session: `evidence`, `stops` and `blocked_keys`
/// stay empty. Only for a caller that looks at none of them.
pub fn load_session_for_call(state_dir: &Path, session_id: &str) -> Result<SessionState> {
    let bytes = read_log(&session_file(state_dir, session_id, "jsonl"))?;
    let lines = text_lines(&bytes).filter(|line| !matches!(entry_tag(line), b"evidence" | b"stop"));
    Ok(SessionState::from_entries(lines.filter_map(parse_entry)))
}

/// The `SessionEntry::Warned` keys known to be in the session file, from
/// `sessions/<session-id>.warned`, one on a line. A key gets there only once
/// it was read from the session file, so one that is found saves reading that
/// file, which grows with every test run; one that is not says nothing. The
/// list of a session whose file is gone is removed: it starts over.
pub fn known_warned(state_dir: &Path, session_id: &str) -> BTreeSet<String> {
    let path = session_file(state_dir, session_id, "warned");
    let Ok(text) = fs::read_to_string(&path) else { return BTreeSet::new() };
    if !session_exists(state_dir, session_id) {
        let _ = fs::remove_file(&path);
        return BTreeSet::new();
    }
    // What follows the last newline is a key cut short.
    text.rsplit_once('\n').map(|(whole, _)| whole.lines().map(str::to_owned).collect()).unwrap_or_default()
}

/// Adds keys that were read from the session file to `known_warned`. Best
/// effort: without them the session file is read again.
pub fn note_warned<'a>(state_dir: &Path, session_id: &str, keys: impl IntoIterator<Item = &'a str>) {
    let mut text = String::new();
    for key in keys.into_iter().filter(|key| !key.contains(['\n', '\r'])) {
        text.push_str(key);
        text.push('\n');
    }
    if !text.is_empty() {
        let _ = append_bytes(&session_file(state_dir, session_id, "warned"), text.as_bytes());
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
    let bytes = read_log(&session_file(state_dir, session_id, "jsonl"))?;
    let entries = text_lines(&bytes).filter_map(parse_entry);
    let Some(cutoff) = min_ts else {
        return Ok(SessionState::from_entries(entries));
    };
    let filtered = entries.filter(|e| match e {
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
        load_session_for_call(state_dir, session_id)?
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
    let mut session = load_session_for_call(state_dir, session_id)?;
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
    ids.sort_unstable();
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

// ---------------------------------------------------------------------------
// Unified once-per-session deferral notices
// ---------------------------------------------------------------------------

/// Once-per-session deferral notices tracked in `sessions/<id>.jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionNoticeKind {
    /// Invalid or partially skipped `checks.yaml` / guidance rules.
    Config,
    /// One or more personal rules were replaced by repository rules.
    PersonalReplaced,
    /// One or more locked personal rules overrode repository rules.
    PersonalLocked,
    /// Installed harness hooks are stale compared to the current plan stamp.
    StaleHooks,
}

impl SessionNoticeKind {
    /// `SessionEntry::Warned` key recording that the `Deferral` event was logged.
    pub const fn logged_key(self) -> &'static str {
        match self {
            SessionNoticeKind::Config => "config-logged",
            SessionNoticeKind::PersonalReplaced => "personal-replaced/logged",
            SessionNoticeKind::PersonalLocked => "personal-locked/logged",
            SessionNoticeKind::StaleHooks => "stale-hooks-logged",
        }
    }

    /// `SessionEntry::Warned` key recording that the user-visible notice was shown.
    pub const fn shown_key(self) -> &'static str {
        match self {
            SessionNoticeKind::Config => "config",
            SessionNoticeKind::PersonalReplaced => "personal-replaced/shown",
            SessionNoticeKind::PersonalLocked => "personal-locked/shown",
            SessionNoticeKind::StaleHooks => "stale-hooks",
        }
    }

    /// Prefix prepended to the `Deferral` event `detail` field.
    pub const fn event_prefix(self) -> &'static str {
        match self {
            SessionNoticeKind::Config => "rules: ",
            SessionNoticeKind::PersonalReplaced => "personal-rule-replaced: ",
            SessionNoticeKind::PersonalLocked => "personal-rule-locked: ",
            SessionNoticeKind::StaleHooks => "stale-hooks: ",
        }
    }
}

/// Logs one `Deferral` event per session for `kind` using an already-loaded
/// `warned` set (mutating `warned` in place when logged so multiple notices in
/// one hook call share a single `load_session_for_call` read). Returns `true` when the
/// user-visible line has not yet been shown in this session.
pub fn note_session_notice_with_warned(
    state_dir: &Path,
    session_id: &str,
    surface: &str,
    kind: SessionNoticeKind,
    detail: &str,
    warned: &mut BTreeSet<String>,
) -> bool {
    let logged_key = kind.logged_key();
    if !warned.contains(logged_key) {
        let clean = cut(detail, 300).replace(['\n', '\r'], " ");
        let _ = append_event(
            state_dir,
            &Event {
                ts: now_secs(),
                kind: EventKind::Deferral,
                session_id: session_id.to_owned(),
                surface: surface.to_owned(),
                rule_id: None,
                detail: format!("{}{clean}", kind.event_prefix()),
                duration_ms: None,
            },
        );
        let _ = append_session(
            state_dir,
            session_id,
            &SessionEntry::Warned { key: logged_key.to_owned() },
        );
        warned.insert(logged_key.to_owned());
    }
    !warned.contains(kind.shown_key())
}

/// Logs one `Deferral` event per session for `kind` (never counts toward the
/// breaker) and returns `true` when the user-visible notice has not been shown
/// yet in this session (`mark_session_notice_shown` marks it shown).
pub fn note_session_notice_once(
    state_dir: &Path,
    session_id: &str,
    surface: &str,
    kind: SessionNoticeKind,
    detail: &str,
) -> bool {
    let mut warned = load_session_for_call(state_dir, session_id).map(|s| s.warned).unwrap_or_default();
    note_session_notice_with_warned(state_dir, session_id, surface, kind, detail, &mut warned)
}

/// Marks the user-visible notice for `kind` as shown in this session; returns
/// `false` when that cannot be written (the caller then suppresses the line so
/// it cannot repeat forever).
pub fn mark_session_notice_shown(state_dir: &Path, session_id: &str, kind: SessionNoticeKind) -> bool {
    append_session(
        state_dir,
        session_id,
        &SessionEntry::Warned { key: kind.shown_key().to_owned() },
    )
    .is_ok()
}
