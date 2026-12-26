//! Circuit breaker (`sessions/<id>.fail`, `sessions/<id>.open`), healthy
//! session reset, fail-open label consumption, and convenience wrappers for
//! config/replaced-rule notices.

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;

use ratchet_core::types::{
    Event, EventKind, Overrides, SessionEntry, BREAKER_DISABLE_SESSIONS, BREAKER_THRESHOLD,
};

use super::events::append_event;
use super::io::{append_bytes, cut, file_id, now_secs, session_file};
use super::overrides::update_overrides;
use super::session::{
    append_session, load_session_for_call, mark_session_notice_shown, note_session_notice_once,
    SessionNoticeKind,
};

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
        let _ = update_overrides(state_dir, |overrides| {
            overrides.tripped_sessions = overrides.tripped_sessions.saturating_add(1);
            if overrides.tripped_sessions >= BREAKER_DISABLE_SESSIONS {
                overrides.disabled = true;
            }
        });
    }
}

/// Notes once per session that `checks.yaml` is invalid, or has checks that
/// were skipped: one `Deferral` event, no breaker byte, never `disabled`.
/// Returns true when the user line for it has not been shown yet in this
/// session (`mark_config_shown` records that it has).
pub fn note_config_problem(state_dir: &Path, session_id: &str, surface: &str, detail: &str) -> bool {
    note_session_notice_once(state_dir, session_id, surface, SessionNoticeKind::Config, detail)
}

/// Records that the config line was shown; false when that cannot be
/// written (the caller then does not show it, so it cannot repeat forever).
pub fn mark_config_shown(state_dir: &Path, session_id: &str) -> bool {
    mark_session_notice_shown(state_dir, session_id, SessionNoticeKind::Config)
}

/// A repository rule replaced a personal rule with the same id (`detail`:
/// `Loaded::replaced`, joined). Logs one event per session and returns
/// whether the user line is still due in this session.
pub fn note_replaced_rules(state_dir: &Path, session_id: &str, surface: &str, detail: &str) -> bool {
    note_session_notice_once(state_dir, session_id, surface, SessionNoticeKind::PersonalReplaced, detail)
}

/// Records that the replaced-rule line was shown; false when that cannot
/// be written (the caller then does not show it, so it cannot repeat forever).
pub fn mark_replaced_shown(state_dir: &Path, session_id: &str) -> bool {
    mark_session_notice_shown(state_dir, session_id, SessionNoticeKind::PersonalReplaced)
}

/// Called after an invocation that worked: a session that is not tripped
/// ends the run of consecutive tripped sessions. Costs nothing unless a
/// breaker tripped before (the caller passes the overrides it loaded).
pub fn note_healthy(state_dir: &Path, overrides: &Overrides) {
    if overrides.tripped_sessions > 0 && !overrides.disabled {
        let _ = update_overrides(state_dir, |current| {
            if current.tripped_sessions > 0 && !current.disabled {
                current.tripped_sessions = 0;
            }
        });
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
    let shown = load_session_for_call(state_dir, session_id).map(|s| s.warned.contains("label")).unwrap_or(true);
    if shown {
        return None;
    }
    append_session(state_dir, session_id, &SessionEntry::Warned { key: "label".to_owned() }).ok()?;
    Some(count)
}
