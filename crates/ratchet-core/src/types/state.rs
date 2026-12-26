//! Persistent state record types (written and read by `ratchet-io`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::rule::Level;
use super::{MAX_DENY_SUBJECT_BYTES, MAX_RECENT_DENIES};

/// The session base, written by `SessionStart` (or late, by the first other
/// invocation).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: String,
    /// Commit HEAD pointed to when the session started. Empty when the repo
    /// has no commits.
    pub base: String,
    /// Unix seconds.
    pub started_at: u64,
    /// Unix milliseconds of the same instant (0 in records written by an
    /// older build: `started_ms()` then falls back to `started_at`).
    #[serde(default)]
    pub started_at_ms: u64,
    /// True when written after the session had already started: everything
    /// older is pre-session work.
    #[serde(default)]
    pub late: bool,
}

impl SessionRecord {
    /// Session start in Unix milliseconds.
    pub fn started_ms(&self) -> u64 {
        if self.started_at_ms > 0 {
            self.started_at_ms
        } else {
            self.started_at.saturating_mul(1000)
        }
    }
}

/// A record that a detected test command ran.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TestEvidence {
    /// Unix seconds.
    pub ts: u64,
    /// The test command as run (normalised simple-command text).
    pub command: String,
    /// The family head it matched, e.g. `pnpm test`.
    pub family: String,
    /// Exit status was success (`PostToolUse` fired, not `...Failure`).
    pub success: bool,
    /// A narrowed run (filter flag or path operand).
    pub scoped: bool,
    /// The exit status of the command line does not prove this run passed
    /// (non-last pipeline member without pipefail, `|| true`, `; true`,
    /// conditional, ...): proves nothing.
    pub masked: bool,
    /// The masked run was hidden by a pipe (used for the message only).
    #[serde(default)]
    pub piped: bool,
    /// The result was inferred from output: the exit status of this masked
    /// run was not seen, and its captured output showed a passing summary
    /// with no failure marker (`testoutput::recognise`). Such a run counts.
    #[serde(default)]
    pub inferred_from_output: bool,
    /// The harness reported no exit status for the call (a Codex
    /// `PostToolUse` that carries output text only). The run is `masked`
    /// like a piped one, so only its output can prove a pass; this flag
    /// picks the message.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exit_unknown: bool,
    /// HEAD at the time of the run.
    pub head: String,
    /// Freshness rule id -> digest of that rule's in-scope changes at the
    /// time of the run (`freshness::scope_digest`; empty string when nothing
    /// in scope had changed).
    pub digests: BTreeMap<String, String>,
}

impl TestEvidence {
    /// Counts as passing evidence for a rule with this `accept_scoped`.
    pub fn proves(&self, accept_scoped: bool) -> bool {
        self.success && (!self.masked || self.inferred_from_output) && (accept_scoped || !self.scoped)
    }
}

/// One Stop evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StopRecord {
    pub ts: u64,
    /// Digest of all changes (`freshness::scope_digest` with no globs).
    pub digest: String,
    /// Rule ids with findings, sorted.
    pub rule_ids: Vec<String>,
    pub blocked: bool,
    /// `StopDecision::block_key` when blocked.
    #[serde(default)]
    pub block_key: Option<String>,
    /// `StopDecision::block_keys` when blocked: one key per blocking rule
    /// (rule id and the digest of that rule's in-scope changes).
    #[serde(default)]
    pub block_keys: Vec<String>,
    /// `stop_hook_active` was set: the turn went on because a Stop hook
    /// blocked. The records back to the last one without it are one chain
    /// of continued Stops, in which a rule with `max_blocks: N` blocks at
    /// most N times.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub continued: bool,
    /// HEAD at the time of the Stop. `digest` does not move with a commit of
    /// the session's own changes, so this tells that one was made. Empty
    /// before the first commit, and in records of 0.8.0 and older.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub head: String,
}

/// Normalizes a deny subject (command text or repo-relative path) into a
/// compact, deterministic key for repeat-deny tracking.
pub fn normalize_deny_subject(subject: &str) -> String {
    let collapsed: String = subject.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut s = collapsed.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    if s.len() <= MAX_DENY_SUBJECT_BYTES {
        return s.to_owned();
    }
    let mut end = MAX_DENY_SUBJECT_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Compact per-`(rule_id, subject)` deny counter kept in `SessionState`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecentDeny {
    pub rule_id: String,
    pub subject: String,
    /// Tool kind (`"bash"` or `"write"`).
    #[serde(default)]
    pub tool_kind: String,
    pub count: u32,
    /// True until a subsequent allowed tool call of the same `tool_kind`
    /// marks this rule as self-corrected.
    #[serde(default)]
    pub pending_correction: bool,
    /// True once this pending deny was repeated before a clean retry.
    #[serde(default)]
    pub repeated_while_pending: bool,
}

/// One line of `sessions/<session-id>.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionEntry {
    Base(SessionRecord),
    Evidence(TestEvidence),
    Stop(StopRecord),
    /// A warn line (or once-per-session user line) was shown for this key:
    /// a rule id, or `label`, or `deferral:<reason>`.
    Warned { key: String },
    /// The session base was moved (rebase, reset, pull).
    Rebase { base: String, ts: u64 },
    /// A PreToolUse enforce deny recorded for anti-retry-loop escalation and
    /// self-correction telemetry.
    Deny {
        rule_id: String,
        subject: String,
        #[serde(default)]
        tool_kind: String,
        #[serde(default)]
        ts: u64,
    },
    /// Marks pending denied rules of `tool_kind` as self-corrected after a
    /// subsequent allowed tool call of the same kind.
    SelfCorrected {
        #[serde(default)]
        tool_kind: String,
        #[serde(default)]
        ts: u64,
    },
    /// Clears `pending_correction` for `(rule_id, subject)` when allowed via a
    /// human `ratchet approve` waiver, without falsely crediting `self_corrected`.
    Approved {
        rule_id: String,
        subject: String,
        #[serde(default)]
        tool_kind: String,
        #[serde(default)]
        ts: u64,
    },
}

/// A session file folded into its current state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionState {
    #[serde(default)]
    pub record: Option<SessionRecord>,
    #[serde(default)]
    pub evidence: Vec<TestEvidence>,
    #[serde(default)]
    pub stops: Vec<StopRecord>,
    #[serde(default)]
    pub warned: BTreeSet<String>,
    #[serde(default)]
    pub blocked_keys: BTreeSet<String>,
    /// Bounded (at most `MAX_RECENT_DENIES`) recent `(rule_id, subject)` deny
    /// entries tracking repeat attempts and pending self-corrections.
    #[serde(default)]
    pub recent_denies: Vec<RecentDeny>,
    /// Count of times an agent retried an already-denied `(rule_id, subject)`
    /// in this session.
    #[serde(default)]
    pub repeat_blocks: u64,
    /// Count of pending denied rules followed by an allowed tool call of the
    /// same kind in this session (counted once per pending deny).
    #[serde(default)]
    pub self_corrected: u64,
    /// Count of pending denied rules followed directly by an allowed tool call
    /// of the same kind with zero repeat blocks in between.
    #[serde(default)]
    pub direct_self_corrected: u64,
    /// Count of pending denied rules cleared by human `ratchet approve` waivers.
    #[serde(default)]
    pub approved_denies: u64,
}

impl SessionState {
    /// Folds entries in file order. The first `Base` wins; `Rebase` moves
    /// its `base`.
    pub fn from_entries(entries: impl IntoIterator<Item = SessionEntry>) -> SessionState {
        let mut s = SessionState::default();
        for e in entries {
            match e {
                SessionEntry::Base(r) => {
                    if s.record.is_none() {
                        s.record = Some(r);
                    }
                }
                SessionEntry::Evidence(ev) => s.evidence.push(ev),
                SessionEntry::Stop(st) => {
                    if let Some(k) = &st.block_key {
                        s.blocked_keys.insert(k.clone());
                    }
                    s.blocked_keys.extend(st.block_keys.iter().cloned());
                    s.stops.push(st);
                }
                SessionEntry::Warned { key } => {
                    s.warned.insert(key);
                }
                SessionEntry::Rebase { base, .. } => {
                    if let Some(r) = &mut s.record {
                        r.base = base;
                    }
                }
                SessionEntry::Deny { rule_id, subject, tool_kind, .. } => {
                    s.record_deny(&rule_id, &subject, &tool_kind);
                }
                SessionEntry::SelfCorrected { tool_kind, .. } => {
                    s.mark_self_corrected(&tool_kind);
                }
                SessionEntry::Approved { rule_id, subject, .. } => {
                    s.clear_pending_on_approval(&rule_id, &subject);
                }
            }
        }
        s
    }

    /// Records a deny for `(rule_id, subject)` and returns the new 1-based
    /// attempt count (`1` on first deny, `2+` on retries). Caps `recent_denies`
    /// at `MAX_RECENT_DENIES` (evicting the oldest entry).
    pub fn record_deny(&mut self, rule_id: &str, subject: &str, tool_kind: &str) -> u32 {
        let norm = normalize_deny_subject(subject);
        if let Some(pos) = self
            .recent_denies
            .iter()
            .position(|d| d.rule_id == rule_id && d.subject == norm)
        {
            let mut entry = self.recent_denies.remove(pos);
            entry.count = entry.count.saturating_add(1);
            if entry.pending_correction {
                entry.repeated_while_pending = true;
            } else {
                entry.pending_correction = true;
                entry.repeated_while_pending = false;
            }
            if !tool_kind.is_empty() {
                entry.tool_kind = tool_kind.to_owned();
            }
            let count = entry.count;
            self.recent_denies.push(entry);
            self.repeat_blocks = self.repeat_blocks.saturating_add(1);
            return count;
        }
        self.recent_denies.push(RecentDeny {
            rule_id: rule_id.to_owned(),
            subject: norm,
            tool_kind: tool_kind.to_owned(),
            count: 1,
            pending_correction: true,
            repeated_while_pending: false,
        });
        if self.recent_denies.len() > MAX_RECENT_DENIES {
            self.recent_denies.remove(0);
        }
        1
    }

    /// Current recorded deny count for `(rule_id, subject)` in this session.
    pub fn deny_count(&self, rule_id: &str, subject: &str) -> u32 {
        let norm = normalize_deny_subject(subject);
        self.recent_denies
            .iter()
            .find(|d| d.rule_id == rule_id && d.subject == norm)
            .map(|d| d.count)
            .unwrap_or(0)
    }

    /// True when at least one denied rule of `tool_kind` is awaiting self-correction.
    pub fn has_pending_correction(&self, tool_kind: &str) -> bool {
        self.recent_denies.iter().any(|d| {
            d.pending_correction
                && (tool_kind.is_empty() || d.tool_kind.is_empty() || d.tool_kind == tool_kind)
        })
    }

    /// Marks pending denied rules matching `tool_kind` as self-corrected once,
    /// incrementing `self_corrected` by the number of distinct rules cleared
    /// and `direct_self_corrected` for those with zero repeat blocks while pending.
    pub fn mark_self_corrected(&mut self, tool_kind: &str) -> u64 {
        let mut cleared: BTreeMap<String, bool> = BTreeMap::new();
        for entry in &mut self.recent_denies {
            if entry.pending_correction
                && (tool_kind.is_empty() || entry.tool_kind.is_empty() || entry.tool_kind == tool_kind)
            {
                entry.pending_correction = false;
                let repeated = entry.repeated_while_pending;
                entry.repeated_while_pending = false;
                let slot = cleared.entry(entry.rule_id.clone()).or_insert(false);
                *slot |= repeated;
            }
        }
        let delta = cleared.len() as u64;
        let direct = cleared.values().filter(|&&repeated| !repeated).count() as u64;
        self.self_corrected = self.self_corrected.saturating_add(delta);
        self.direct_self_corrected = self.direct_self_corrected.saturating_add(direct);
        delta
    }

    /// Clears `pending_correction` for a previously denied `(rule_id, subject)`
    /// that the human explicitly approved via `ratchet approve`, without
    /// incrementing `self_corrected`.
    pub fn clear_pending_on_approval(&mut self, rule_id: &str, subject: &str) {
        let norm = normalize_deny_subject(subject);
        let mut cleared = false;
        for entry in &mut self.recent_denies {
            if entry.pending_correction && entry.rule_id == rule_id && entry.subject == norm {
                entry.pending_correction = false;
                entry.repeated_while_pending = false;
                cleared = true;
            }
        }
        if cleared {
            self.approved_denies = self.approved_denies.saturating_add(1);
        }
    }

    /// Distinct rules currently denied in this session without a subsequent
    /// clean retry or human approval.
    pub fn unresolved_blocks(&self) -> u64 {
        let mut pending: BTreeSet<&str> = BTreeSet::new();
        for entry in &self.recent_denies {
            if entry.pending_correction {
                pending.insert(entry.rule_id.as_str());
            }
        }
        pending.len() as u64
    }

    /// Digest recorded by the latest Stop, if any.
    pub fn last_stop_digest(&self) -> Option<&str> {
        self.stops.last().map(|s| s.digest.as_str())
    }
}

/// Kind of a line in `events.jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// An `enforce` deny or Stop block finding.
    Violation,
    /// An `ask` prompt (or binary-harness fallback deny requiring `ratchet approve`).
    Ask,
    /// A `warn` finding.
    Warn,
    /// A `shadow` finding ("would-block").
    ShadowHit,
    /// A blocked/asked call allowed once via `ratchet approve`.
    Approved,
    /// Ratchet could not decide; the call or finish proceeded.
    FailOpen,
    /// A check was left to pre-push and CI.
    Deferral,
    /// `ratchet wrong <id>`.
    Dispute,
    /// A hook or `check: command` rule completed without timing out, but
    /// exceeded the slow-hook latency threshold.
    SlowHook,
}

/// One line of `events.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Unix seconds.
    pub ts: u64,
    pub kind: EventKind,
    #[serde(default)]
    pub session_id: String,
    /// Hook event name or CLI command that produced it.
    #[serde(default)]
    pub surface: String,
    #[serde(default)]
    pub rule_id: Option<String>,
    /// Observed command, `path:line`, or the failure reason. Truncated so
    /// the whole line stays within `MAX_APPEND_BYTES`.
    #[serde(default)]
    pub detail: String,
    /// Elapsed milliseconds recorded for latency events (`EventKind::SlowHook`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// One-shot human approval (`ratchet approve`) allowing a single blocked
/// command or write path to pass without weakening or disabling the rule.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Waiver {
    /// Optional rule id (`None` matches any rule blocking this exact subject).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Normalized command text or repo-relative path (`normalize_deny_subject`).
    pub subject: String,
    /// Tool kind (`"bash"`, `"write"`, or empty for either).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_kind: String,
    /// Unix timestamp (seconds) when granted.
    pub created_at: u64,
    /// Unix timestamp (seconds) when this waiver expires.
    pub expires_at: u64,
    /// Remaining uses (default 1; pruned when 0).
    pub remaining: u32,
}

impl Waiver {
    /// True when this waiver is live at `now` and matches `(rule_id, subject, tool_kind)`.
    pub fn matches(&self, rule_id: &str, subject: &str, tool_kind: &str, now: u64) -> bool {
        if self.remaining == 0 || self.expires_at < now {
            return false;
        }
        if let Some(expected_rule) = self.rule_id.as_deref() {
            if expected_rule != rule_id {
                return false;
            }
        }
        if !self.tool_kind.is_empty() && !tool_kind.is_empty() && self.tool_kind != tool_kind {
            return false;
        }
        self.subject == normalize_deny_subject(subject)
    }

    /// True while unexpired and with at least one remaining use.
    pub fn is_active(&self, now: u64) -> bool {
        self.remaining > 0 && self.expires_at >= now
    }
}

/// `overrides.json`: machine-local switches.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Overrides {
    /// Rule ids set to `shadow` on this machine by `ratchet wrong`.
    #[serde(default)]
    pub wrong: BTreeSet<String>,
    /// Consecutive sessions in which the breaker tripped.
    #[serde(default)]
    pub tripped_sessions: u32,
    /// Ratchet stays off until `ratchet on`.
    #[serde(default)]
    pub disabled: bool,
    /// Every rule is treated as this level by the session hooks of this
    /// state directory, whatever the files say (`Plan::with_forced_level`).
    /// Written only by `ratchet test --models` into a sandbox's own state
    /// directory: `shadow` is the prose-only arm (observe, never block),
    /// `enforce` the enforced arm. Never read by `ratchet check --ci`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_level: Option<Level>,
    /// Active one-shot waivers created by `ratchet approve`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waivers: Vec<Waiver>,
    /// Bounded (at most 8) recent `"{tool_use_id}:{subject}"` keys that already
    /// consumed a waiver, so parallel filtered handlers for the SAME single tool
    /// call share its approval without allowing a separate concurrent call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_waiver_calls: Vec<String>,
}
