//! Finding and decision types.

use serde::{Deserialize, Serialize};

use super::rule::{Kind, Level};

/// One rule hit, fully rendered. Produced by core evaluation only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub kind: Kind,
    /// Effective level (after the pre-session cap).
    pub level: Level,
    /// Rendered rule message (template variables filled, data escaped).
    pub message: String,
    /// Rendered fix, if the rule has `fix:` or a matching `suggest:` entry.
    #[serde(default)]
    pub fix: Option<String>,
    /// `from.source`.
    pub source: String,
    /// `from.line`.
    #[serde(default)]
    pub source_line: Option<u32>,
    /// `from.quote`.
    pub quote: String,
    /// Repo-relative path the finding is about (artifact, path write).
    #[serde(default)]
    pub path: Option<String>,
    /// 1-based line (line rules).
    #[serde(default)]
    pub line: Option<u32>,
    /// What was observed: the simple command text for action rules, the
    /// matched line text for line rules.
    #[serde(default)]
    pub observed: Option<String>,
    /// True for `heuristic` determinism class results (pre-session cap).
    #[serde(default)]
    pub heuristic: bool,
    /// The command in `observed` writes `path` and does not show it: a
    /// redirect (`echo x > path`), a variable, a file put into a folder, a
    /// name far into a long command. Messages then show both.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden_write: bool,
}

impl Finding {
    /// The total order on findings: level (enforce first), rule id, path,
    /// line, observed text.
    pub fn sort_key(&self) -> (std::cmp::Reverse<Level>, &str, &str, u32, &str) {
        (
            std::cmp::Reverse(self.level),
            self.rule_id.as_str(),
            self.path.as_deref().unwrap_or(""),
            self.line.unwrap_or(0),
            self.observed.as_deref().unwrap_or(""),
        )
    }
}

/// Sorts by the total order and removes exact duplicates.
pub fn sort_findings(findings: &mut Vec<Finding>) {
    findings.sort_unstable_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    findings.dedup();
}

/// Outcome of a `PreToolUse` evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// No output.
    Allow,
    /// The call runs; each line goes to the user (`systemMessage`).
    Warn { lines: Vec<String> },
    /// The call requires one-shot human confirmation (`permissionDecision: "ask"`
    /// on harnesses that support it, or deny + `ratchet approve` fallback).
    Ask { reason: String },
    /// The call is denied; `reason` goes to the model (<= 600 bytes).
    Deny { reason: String },
}

/// Outcome of a `Stop` evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopOutcome {
    /// The turn may end.
    Allow,
    /// The finish is blocked; `message` goes to the model (<= 1500 bytes).
    Block { message: String },
}

/// Full result of the Stop decision (see `stop::decide_stop`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopDecision {
    pub outcome: StopOutcome,
    /// User-only lines (warn lines, question line, "still open" line).
    pub user_lines: Vec<String>,
    /// Rule ids warned for the first time this session (persist them).
    pub newly_warned: Vec<String>,
    /// Set when blocking: persist it so the same findings never block twice.
    pub block_key: Option<String>,
    /// Set when blocking: one key per blocking rule. A later Stop blocks
    /// only when a rule has a key that is not recorded yet.
    pub block_keys: Vec<String>,
}
