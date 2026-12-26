//! Event log (`events.jsonl`), rotation, slow-hook recording, and
//! `last-blocked.json` correlation for `ratchet approve`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::ops::ControlFlow;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use ratchet_core::types::{normalize_deny_subject, Event, EventKind, MAX_APPEND_BYTES};
use serde::{Deserialize, Serialize};

use crate::git::take_lock;

use super::io::{
    append_bytes, cut, now_secs, read_lines, read_lines_back, write_atomic_checked, write_atomic_nosync,
    BACK_BLOCK_BYTES, MAX_LOG_BYTES,
};
use super::overrides::LockGuard;

pub(super) const EVENTS_FILE: &str = "events.jsonl";
const EVENTS_ROTATED_FILE: &str = "events.jsonl.1";
/// Held by the one hook that prunes or rotates the log.
pub(super) const EVENTS_LOCK_FILE: &str = "events.lock";
/// The age at which that lock counts as left behind, as by a hook that was
/// ended at its deadline.
pub(super) const EVENTS_LOCK_STALE_SECS: u64 = 10;
/// How long nothing more may come to a log that was replaced before the hook
/// that pruned it goes on.
const LATE_QUIET_MILLIS: u32 = 5;
const LAST_BLOCKED_FILE: &str = "last-blocked.json";
/// When `events.jsonl` reaches this size, prune its oldest half atomically
/// (or rotate to `events.jsonl.1` if already past `MAX_LOG_BYTES`) so
/// `read_events` / `ratchet status` never silently empty at 64 MiB.
const EVENTS_ROTATE_BYTES: u64 = 48 * 1024 * 1024;

/// Keeps `events.jsonl` below `max_bytes`: if it is already larger than
/// `MAX_LOG_BYTES`, rotates it to `events.jsonl.1`; otherwise prunes the oldest
/// half of complete lines atomically so recent history is preserved. One hook
/// at a time does that; the others go on appending and do not wait for it.
pub(super) fn maybe_rotate_events(state_dir: &Path, rotate_at: u64) {
    let path = state_dir.join(EVENTS_FILE);
    let len = || fs::metadata(&path).map_or(0, |meta| meta.len());
    if len() < rotate_at {
        return;
    }
    let lock = state_dir.join(EVENTS_LOCK_FILE);
    if !take_lock(&lock, EVENTS_LOCK_STALE_SECS) {
        return;
    }
    let _guard = LockGuard(lock);
    // Again: another hook may have pruned it just before the lock was taken.
    let len = len();
    if len < rotate_at {
        return;
    }
    if len > MAX_LOG_BYTES {
        let _ = fs::rename(&path, state_dir.join(EVENTS_ROTATED_FILE));
        return;
    }
    if prune_events(&path, true, || ()).or_else(|_| prune_events(&path, false, || ())).is_err() {
        let _ = fs::rename(&path, state_dir.join(EVENTS_ROTATED_FILE));
    }
}

/// Replaces the log by its newer half. The other hooks do not wait for that,
/// and what they append meanwhile is not lost: it is taken over into the new
/// file until that takes the log's place, and what still went to the old one
/// then is appended after it. When the log has been replaced meanwhile, after
/// the lock was taken for one left behind, that file stays.
///
/// `meanwhile` is called before the last look at the log and after it, for a
/// test. With `keep_open` false the log is closed before it is replaced, for a
/// Windows volume that cannot replace an open file: lines written in that
/// instant are not taken over.
pub(super) fn prune_events(path: &Path, keep_open: bool, mut meanwhile: impl FnMut()) -> Result<()> {
    let mut log = fs::File::open(path)?;
    let mut bytes = Vec::new();
    log.read_to_end(&mut bytes)?;
    let half = bytes.len() / 2;
    let from = half + 1 + memchr::memchr(b'\n', &bytes[half..]).context("no line ends in the newer half")?;
    // Another hook may be in the middle of its append: whole lines only.
    let to = 1 + memchr::memrchr(b'\n', &bytes).context("no line ends")?;
    let mut late = LateLines { log: Some(log), begun: bytes[to..].to_vec() };
    let mut replaced = false;
    write_atomic_checked(path, &bytes[from..to], |new| {
        meanwhile();
        for _ in 0..4 {
            new.write_all(&late.read()?)?;
        }
        if !keep_open {
            late.log = None;
        }
        meanwhile();
        replaced = fs::metadata(path)?.len() >= bytes.len() as u64;
        Ok(replaced)
    })?;
    if !replaced || !keep_open {
        return Ok(());
    }
    // A hook that opened the log before it was replaced writes to the old file.
    // On a busy machine that can take a few milliseconds.
    let mut quiet = 0;
    for _ in 0..20 {
        let Ok(lines) = late.read() else { break };
        if !lines.is_empty() {
            append_whole_lines(path, &lines);
            quiet = 0;
        } else if quiet == LATE_QUIET_MILLIS {
            break;
        } else {
            quiet += 1;
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    Ok(())
}

/// Appends `lines` as other hooks do, with up to `MAX_APPEND_BYTES` at a time.
fn append_whole_lines(path: &Path, mut lines: &[u8]) {
    while !lines.is_empty() {
        let most = &lines[..lines.len().min(MAX_APPEND_BYTES)];
        // A line that is too long for one append is not one of an event.
        let end = memchr::memrchr(b'\n', most).or_else(|| memchr::memchr(b'\n', lines)).map_or(lines.len(), |at| at + 1);
        let _ = append_bytes(path, &lines[..end]);
        lines = &lines[end..];
    }
}

/// What is written to a log after its first read.
struct LateLines {
    log: Option<fs::File>,
    /// The part of a line that has been read.
    begun: Vec<u8>,
}

impl LateLines {
    /// The lines that have been finished since the last time.
    fn read(&mut self) -> Result<Vec<u8>> {
        let Some(log) = &mut self.log else { return Ok(Vec::new()) };
        let mut lines = std::mem::take(&mut self.begun);
        log.read_to_end(&mut lines)?;
        self.begun = lines.split_off(memchr::memrchr(b'\n', &lines).map_or(0, |newline| newline + 1));
        Ok(lines)
    }
}

/// Appends one event to `events.jsonl`, creating the directory if needed.
/// Rotates or prunes the oldest half when approaching `MAX_LOG_BYTES`.
pub fn append_event(state_dir: &Path, event: &Event) -> Result<()> {
    append_lines(state_dir, &event_line(event)?, EVENTS_ROTATE_BYTES)
}

/// `append_event` for each of `events`, with as many whole lines in one
/// append as `MAX_APPEND_BYTES` allows. The file is opened for every append and
/// its size looked at after it, as for a single event, so that no file is held
/// open while another process replaces it. An append that fails does not keep
/// the ones after it from being tried; the first error is returned.
pub fn append_events(state_dir: &Path, events: impl IntoIterator<Item = Event>) -> Result<()> {
    append_events_rotating(state_dir, events, EVENTS_ROTATE_BYTES)
}

pub(super) fn append_events_rotating(
    state_dir: &Path,
    events: impl IntoIterator<Item = Event>,
    rotate_at: u64,
) -> Result<()> {
    let mut result = Ok(());
    let mut lines: Vec<u8> = Vec::new();
    for event in events {
        let line = match event_line(&event) {
            Ok(line) => line,
            Err(e) => {
                result = result.and(Err(e));
                continue;
            }
        };
        if !lines.is_empty() && lines.len() + line.len() > MAX_APPEND_BYTES {
            result = result.and(append_lines(state_dir, &lines, rotate_at));
            lines.clear();
        }
        lines.extend_from_slice(&line);
    }
    if !lines.is_empty() {
        result = result.and(append_lines(state_dir, &lines, rotate_at));
    }
    result
}

/// One append of whole lines, and the check of the size after it.
fn append_lines(state_dir: &Path, lines: &[u8], rotate_at: u64) -> Result<()> {
    append_bytes(&state_dir.join(EVENTS_FILE), lines)?;
    maybe_rotate_events(state_dir, rotate_at);
    Ok(())
}

/// The line of `event` with its newline, cut to `MAX_APPEND_BYTES`.
fn event_line(event: &Event) -> Result<Vec<u8>> {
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
    Ok(line)
}

/// Reads every parseable event, oldest first. A missing file is empty.
pub fn read_events(state_dir: &Path) -> Result<Vec<Event>> {
    read_lines(&state_dir.join(EVENTS_FILE))
}

/// Gives `each` the events `read_events` returns, newest first, until it
/// breaks: only that much of the end of the log is read. Events recorded
/// before `since` (Unix seconds) are left out. The first of them does not end
/// the walk, since a clock that was set back leaves newer ones above it.
pub fn read_events_back(state_dir: &Path, since: u64, mut each: impl FnMut(Event) -> ControlFlow<()>) -> Result<()> {
    read_lines_back(&state_dir.join(EVENTS_FILE), BACK_BLOCK_BYTES, |line| {
        if leading_ts(line).is_some_and(|ts| ts < since) {
            return ControlFlow::Continue(());
        }
        match serde_json::from_slice::<Event>(line) {
            Ok(event) if event.ts >= since => each(event),
            _ => ControlFlow::Continue(()),
        }
    })
}

/// The time of a line that begins as `append_event` writes it, without
/// parsing the rest.
fn leading_ts(line: &[u8]) -> Option<u64> {
    let rest = line.strip_prefix(b"{\"ts\":")?;
    let digits = &rest[..rest.iter().position(|b| *b == b',')?];
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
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

    let mut rules: BTreeSet<String> = BTreeSet::new();
    // `(subject, tool_kind, rule_ids, already_multiple)` in first-seen order.
    let mut grouped: Vec<(String, String, BTreeSet<String>, bool)> = Vec::new();

    if let Some(ref cur_tid) = tid {
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(prev) = serde_json::from_slice::<LastBlockedRecord>(&bytes) {
                if prev.session_id == session_id && prev.tool_use_id.as_deref() == Some(cur_tid.as_str()) {
                    for r in prev.rules {
                        rules.insert(r);
                    }
                    for t in prev.targets {
                        let mut set = BTreeSet::new();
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
            let mut set = BTreeSet::new();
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
    // Ephemeral correlation hint: `last_blocked_call` falls back to `events.jsonl`.
    write_atomic_nosync(&path, &bytes)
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
    let blocked = |e: &Event| {
        e.surface == "PreToolUse"
            && matches!(e.kind, EventKind::Violation | EventKind::Ask)
            && !e.detail.trim().is_empty()
    };
    // Newest first, down to the first event that is too old to belong to the
    // blocked call: nothing below reads further than that.
    let mut events: Vec<Event> = Vec::new();
    let mut last_ts = None;
    read_events_back(state_dir, 0, |event| {
        if last_ts.is_none() && blocked(&event) {
            last_ts = Some(event.ts);
        }
        let past = last_ts.is_some_and(|ts| ts.saturating_sub(event.ts) > 1);
        events.push(event);
        if past { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    })?;
    let Some(last) = events.iter().find(|e| blocked(e)) else {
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
    let distinct_rules: BTreeSet<&str> = events
        .iter()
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
