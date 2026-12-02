//! Shared types. FROZEN after the skeleton step: owners may only ADD here,
//! and must say so in their report.
//!
//! Everything in this file is plain data plus trivial, total helpers. No IO,
//! no clocks, no environment.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Limits and constants
// ---------------------------------------------------------------------------

/// Schema version this binary understands (`ratchet: 1`).
pub const SCHEMA_VERSION: u32 = 1;
/// `checks.yaml` size cap in bytes (256 KiB).
pub const MAX_CHECKS_BYTES: usize = 256 * 1024;
/// A deny reason is at most this many bytes.
pub const DENY_MAX_BYTES: usize = 600;
/// A Stop block message is at most this many bytes.
pub const STOP_MAX_BYTES: usize = 1500;
/// A block message carries at most this many findings, then "and N more".
pub const MAX_FINDINGS_PER_MESSAGE: usize = 5;
/// Internal errors or overruns in one session that trip the circuit breaker.
pub const BREAKER_THRESHOLD: u32 = 3;
/// Consecutive tripped sessions that write the `disabled` marker.
pub const BREAKER_DISABLE_SESSIONS: u32 = 3;
/// Stop is skipped (deferred to CI) above this many changed files.
pub const MAX_CHANGED_FILES_AT_STOP: usize = 200;
/// One state append is at most this many bytes (single O_APPEND write).
pub const MAX_APPEND_BYTES: usize = 4096;
/// Maximum number of `(rule_id, subject)` deny entries tracked per session.
pub const MAX_RECENT_DENIES: usize = 32;
/// Maximum byte length of a normalized deny subject stored in session state.
pub const MAX_DENY_SUBJECT_BYTES: usize = 160;
/// Default lifetime (in seconds) of a one-shot `ratchet approve` waiver (2 minutes).
pub const DEFAULT_WAIVER_TTL_SECS: u64 = 120;
/// Maximum allowed lifetime (in seconds) of a `ratchet approve` waiver (24 hours).
pub const MAX_WAIVER_TTL_SECS: u64 = 86_400;

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// What a violation does. Ordered: `Shadow < Warn < Ask < Enforce`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Observed and recorded, never shown, never blocking.
    Shadow,
    /// One user-visible line, never blocks.
    Warn,
    /// Prompts the user for one-shot approval on harnesses with native `ask`
    /// (Claude Code, Cursor); falls back to deny + `ratchet approve` elsewhere.
    Ask,
    /// Denies the call, blocks the finish, fails CI.
    Enforce,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Shadow => "shadow",
            Level::Warn => "warn",
            Level::Ask => "ask",
            Level::Enforce => "enforce",
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        match s {
            "shadow" => Some(Level::Shadow),
            "warn" => Some(Level::Warn),
            "ask" => Some(Level::Ask),
            "enforce" => Some(Level::Enforce),
            _ => None,
        }
    }

    /// The next stricter default level (`shadow -> warn -> enforce`; `ask -> enforce`).
    pub fn stricter(self) -> Level {
        match self {
            Level::Shadow => Level::Warn,
            Level::Warn | Level::Ask | Level::Enforce => Level::Enforce,
        }
    }

    /// The next weaker default level (`enforce -> warn -> shadow`; `ask -> warn`).
    pub fn weaker(self) -> Level {
        match self {
            Level::Enforce | Level::Ask => Level::Warn,
            Level::Warn | Level::Shadow => Level::Shadow,
        }
    }
}

/// What happens when a Bash command line cannot be fully parsed (opaque).
/// Ordered: `Allow < Ask < Deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OpaquePolicy {
    /// Allow the command and record a deferral (default).
    #[default]
    Allow,
    /// Prompt the user for one-shot confirmation.
    Ask,
    /// Deny the opaque command.
    Deny,
}

impl OpaquePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            OpaquePolicy::Allow => "allow",
            OpaquePolicy::Ask => "ask",
            OpaquePolicy::Deny => "deny",
        }
    }

    pub fn parse(s: &str) -> Option<OpaquePolicy> {
        match s {
            "allow" => Some(OpaquePolicy::Allow),
            "ask" => Some(OpaquePolicy::Ask),
            "deny" => Some(OpaquePolicy::Deny),
            _ => None,
        }
    }
}

/// Rule kind (`kind:` in checks.yaml).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Action,
    Artifact,
    Freshness,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Action => "action",
            Kind::Artifact => "artifact",
            Kind::Freshness => "freshness",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "action" => Some(Kind::Action),
            "artifact" => Some(Kind::Artifact),
            "freshness" => Some(Kind::Freshness),
            _ => None,
        }
    }
}

/// `from: { source, quote }`: the prose a rule came from.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Provenance {
    /// Repo-relative path of the guidance file.
    pub source: String,
    /// Verbatim substring of `source`. A verdict never depends on it.
    pub quote: String,
    /// 1-based line of the quote in `source`. Not in YAML: filled by
    /// `ratchet_syntax::checks::verify_quotes` when the source is readable.
    #[serde(default)]
    pub line: Option<u32>,
}

/// `scope: { paths, exclude }`. Globs are repo-root relative; `*` never
/// crosses `/` (globset with `literal_separator(true)`). Empty `paths`
/// means "every path".
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Scope {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// `match:` of an action rule.
///
/// A rule is a PATH-WRITE rule when `write` is non-empty: it matches the
/// write tools (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`) whose
/// repo-relative target path matches any `write` glob. `program`,
/// `subcommand`, `flags` and `pattern` must then be empty.
///
/// Otherwise it is a COMMAND rule, matched against each simple command of a
/// Bash call. All non-empty fields must hold for the same simple command:
/// - `program`: the command's basename is one of these;
/// - `subcommand`: the first non-flag argument is one of these;
/// - `flags`: at least one is present anywhere in the arguments
///   (`--no-verify`; a single-letter flag such as `-n` also matches inside a
///   cluster such as `-anm`; `--flag=value` matches `--flag`);
/// - `pattern`: this regex matches `SimpleCommand::text`. A match that
///   starts inside an argument containing whitespace (quoted prose such as
///   a commit message) does not count, and a rule with only `pattern`
///   ignores `echo` and `printf` commands.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActionMatch {
    #[serde(default)]
    pub program: Vec<String>,
    #[serde(default)]
    pub subcommand: Vec<String>,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub write: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_pattern: Option<String>,
}

impl ActionMatch {
    pub fn is_path_write(&self) -> bool {
        !self.write.is_empty()
    }

    pub fn is_path_read(&self) -> bool {
        !self.read.is_empty()
    }

    pub fn is_tool_match(&self) -> bool {
        !self.tool.is_empty()
    }
}

/// Spec of an action rule: `match:` plus `suggest:`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActionSpec {
    #[serde(rename = "match")]
    pub matcher: ActionMatch,
    /// Program name -> fix template (`{{args}}`, `{{program}}`). The key `*`
    /// applies to any program.
    #[serde(default)]
    pub suggest: BTreeMap<String, String>,
}

/// `check: { line: { pattern } }`: a regex applied to each changed (added)
/// line of each in-scope changed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineCheck {
    pub pattern: String,
}

/// `existed_at:` of a diff check. Only `base` exists in this slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExistedAt {
    Base,
}

/// `check: { diff: { modified_or_deleted, added, existed_at } }`.
///
/// - `modified_or_deleted: true`: an in-scope file that existed at the base
///   and is modified, deleted or renamed away is a finding ("append-only").
/// - `added: true`: an in-scope file that is added or untracked is a finding
///   ("second lockfile" style).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiffCheck {
    #[serde(default)]
    pub modified_or_deleted: bool,
    #[serde(default)]
    pub added: bool,
    #[serde(default)]
    pub existed_at: Option<ExistedAt>,
}

/// `check: { command: ... }`: an external command executed at finish / CI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandCheck {
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
}

/// `check:` of an artifact rule. Exactly one check type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactCheck {
    Line(LineCheck),
    Diff(DiffCheck),
    Command(CommandCheck),
    /// A check type this binary does not evaluate (`ast`). The
    /// rule is parsed, listed and skipped with a label; never an error.
    Unsupported { check_type: String },
}

/// Spec of a freshness rule: `when: { changed }` and `require: { ... }`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FreshnessSpec {
    /// `when.changed`: globs of the in-scope files.
    pub changed: Vec<String>,
    /// `require.commands`: the test-command family heads, e.g. `pnpm test`.
    pub commands: Vec<String>,
    /// `require.accept_scoped`: whether a narrowed run counts.
    #[serde(default)]
    pub accept_scoped: bool,
}

/// Kind-specific part of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSpec {
    Action(ActionSpec),
    Artifact(ArtifactCheck),
    Freshness(FreshnessSpec),
}

/// Expected result of a fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    Pass,
    Fail,
}

/// One diff fixture: `{ base: [..], modified: [..], deleted: [..], added: [..], expect }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffFixture {
    #[serde(default)]
    pub base: Vec<String>,
    #[serde(default)]
    pub modified: Vec<String>,
    #[serde(default)]
    pub deleted: Vec<String>,
    #[serde(default)]
    pub added: Vec<String>,
    pub expect: Expect,
}

/// One step of a freshness trace fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TraceStep {
    /// `{ edit: path }`
    Edit { path: String },
    /// `{ run: "pnpm test", exit: 0 }`
    Run { command: String, exit: i32 },
    /// `{ stop: {} }`
    Stop,
}

/// One freshness fixture: `{ trace: [...], expect }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceFixture {
    pub trace: Vec<TraceStep>,
    pub expect: Expect,
}

/// `tests:` of a rule. The YAML shape decides the variant.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fixtures {
    #[default]
    None,
    /// Action: `{ match: [cmd..], no_match: [cmd..] }`. For path-write rules
    /// the strings are repo-relative paths.
    Action { matching: Vec<String>, no_match: Vec<String> },
    /// Artifact line: `{ invalid: [snippet..], valid: [snippet..] }`.
    Snippets { invalid: Vec<String>, valid: Vec<String> },
    /// Artifact diff: a list of `DiffFixture`.
    Diff(Vec<DiffFixture>),
    /// Freshness: a list of `TraceFixture`.
    Trace(Vec<TraceFixture>),
}

impl Fixtures {
    /// True when there is at least one fixture expected to hit and one
    /// expected not to. `warn` and `enforce` require this.
    pub fn has_both_polarities(&self) -> bool {
        match self {
            Fixtures::None => false,
            Fixtures::Action { matching, no_match } => !matching.is_empty() && !no_match.is_empty(),
            Fixtures::Snippets { invalid, valid } => !invalid.is_empty() && !valid.is_empty(),
            Fixtures::Diff(v) => {
                v.iter().any(|f| f.expect == Expect::Fail) && v.iter().any(|f| f.expect == Expect::Pass)
            }
            Fixtures::Trace(v) => {
                v.iter().any(|f| f.expect == Expect::Fail) && v.iter().any(|f| f.expect == Expect::Pass)
            }
        }
    }
}

/// One check from `checks.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub kind: Kind,
    pub level: Level,
    pub from: Provenance,
    /// `scope:`; for freshness rules mirrors `when.changed`; empty for action
    /// command rules.
    #[serde(default)]
    pub scope: Scope,
    /// Message template. Variables: `{{program}}`, `{{args}}`, `{{command}}`,
    /// `{{file}}`, `{{line}}`, `{{stale_files}}`.
    pub message: String,
    /// Optional fix template (`fix:`), same variables.
    #[serde(default)]
    pub fix: Option<String>,
    pub spec: RuleSpec,
    #[serde(default)]
    pub tests: Fixtures,
    /// `reason:` recorded by `ratchet demote`; lets no-weaken pass.
    #[serde(default)]
    pub demote_reason: Option<String>,
    /// `max_level:` the highest level this check may have. `init` writes
    /// `warn` for a check that came from a hedged sentence ("try to",
    /// "prefer"); validation and `ratchet promote` refuse anything above.
    #[serde(default)]
    pub max_level: Option<Level>,
    /// Opt-in fail-closed behavior on hook/parser errors (default: false).
    #[serde(default)]
    pub fail_closed: bool,
    /// Opt-in policy when a shell command is opaque (default: `allow`).
    #[serde(default)]
    pub on_opaque: OpaquePolicy,
    /// Opt-in locked personal rule: overrides a colliding repository rule with
    /// the same id (default: false).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub locked: bool,
}

impl Rule {
    pub fn action(&self) -> Option<&ActionSpec> {
        match &self.spec {
            RuleSpec::Action(a) => Some(a),
            _ => None,
        }
    }

    pub fn artifact(&self) -> Option<&ArtifactCheck> {
        match &self.spec {
            RuleSpec::Artifact(a) => Some(a),
            _ => None,
        }
    }

    pub fn freshness(&self) -> Option<&FreshnessSpec> {
        match &self.spec {
            RuleSpec::Freshness(f) => Some(f),
            _ => None,
        }
    }

    /// False for check types this binary parses but does not evaluate.
    pub fn is_supported(&self) -> bool {
        !matches!(&self.spec, RuleSpec::Artifact(ArtifactCheck::Unsupported { .. }))
    }
}

/// The compiled form of `checks.yaml`. Rules keep file order; ids are unique.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Plan {
    /// `ratchet:` schema version.
    pub version: u32,
    pub rules: Vec<Rule>,
    /// Lowercase hex SHA-256 of the `checks.yaml` bytes. The hooks block
    /// stamp is its first 16 characters.
    pub source_hash: String,
    /// A repository rule took the place of a personal (user-wide) rule
    /// with the same id. The hooks block then keeps a `SessionStart`
    /// handler the harness waits for, so the session is told even when
    /// every rule left is `shadow` and no other handler may speak.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replaces_personal: bool,
}

impl Plan {
    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// Rules of one kind that this binary evaluates, in file order.
    pub fn rules_of(&self, kind: Kind) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(move |r| r.kind == kind && r.is_supported())
    }

    /// Highest level among supported rules of `kind`, if any.
    pub fn max_level(&self, kind: Kind) -> Option<Level> {
        self.rules_of(kind).map(|r| r.level).max()
    }

    /// First 16 hex characters of `source_hash`.
    pub fn stamp(&self) -> &str {
        let n = self.source_hash.len().min(16);
        &self.source_hash[..n]
    }

    /// Applies `ratchet wrong` overrides: each listed rule becomes `shadow`
    /// on this machine. Used in session only, never in CI.
    pub fn with_overrides(mut self, wrong: &BTreeSet<String>) -> Plan {
        for r in &mut self.rules {
            if wrong.contains(&r.id) {
                r.level = Level::Shadow;
            }
        }
        self
    }

    /// Sets every rule to `level`, ignoring `max_level` and fixtures
    /// (`Overrides::force_level`). Used in session only, inside a
    /// `ratchet test --models` sandbox; never in CI.
    pub fn with_forced_level(mut self, level: Level) -> Plan {
        for r in &mut self.rules {
            r.level = level;
        }
        self
    }

    /// True when any non-shadow supported rule opts into `fail_closed: true`.
    pub fn has_fail_closed(&self) -> bool {
        self.rules.iter().any(|r| r.is_supported() && r.level > Level::Shadow && r.fail_closed)
    }

    /// Strictest `on_opaque` policy across non-shadow supported rules (`Allow < Ask < Deny`).
    pub fn effective_opaque_policy(&self) -> OpaquePolicy {
        self.rules
            .iter()
            .filter(|r| r.is_supported() && r.level > Level::Shadow)
            .map(|r| r.on_opaque)
            .max()
            .unwrap_or(OpaquePolicy::Allow)
    }

    /// True when any supported action rule has a `when: write` `content_pattern`.
    pub fn has_write_content_rules(&self) -> bool {
        self.rules_of(Kind::Action)
            .filter_map(Rule::action)
            .any(|s| s.matcher.is_path_write() && s.matcher.content_pattern.is_some())
    }

    /// True when any supported action rule targets path reads (`when: read`).
    pub fn has_read_rules(&self) -> bool {
        self.rules_of(Kind::Action).filter_map(Rule::action).any(|s| s.matcher.is_path_read())
    }

    /// True when any supported action rule targets MCP/tool calls (`when: tool`).
    pub fn has_tool_rules(&self) -> bool {
        self.rules_of(Kind::Action).filter_map(Rule::action).any(|s| s.matcher.is_tool_match())
    }
}

// ---------------------------------------------------------------------------
// Shell commands (produced by ratchet-shell, consumed by core)
// ---------------------------------------------------------------------------

/// Control operator that follows a simple command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operator {
    /// `&&`
    And,
    /// `||`
    Or,
    /// `;` or newline
    Seq,
    /// `|` or `|&`
    Pipe,
    /// `&`
    Background,
}

/// One simple command found in a command line, after unwrapping.
///
/// `ratchet_shell::parse` returns these in source order. `sh -c '...'`,
/// `bash -c`, and known launchers (`env`, `sudo`, `nohup`, `time`, `xargs`,
/// `command`, `exec`, `timeout N`) contribute the commands they wrap; the
/// wrapper itself is also listed.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SimpleCommand {
    /// Basename of the program word (`/usr/bin/npm` -> `npm`).
    pub program: String,
    /// The program word as written, unquoted.
    pub program_raw: String,
    /// Words after the program, unquoted, redirections removed.
    pub args: Vec<String>,
    /// Leading `VAR=value` assignments.
    pub env: Vec<(String, String)>,
    /// `program` and `args` joined by single spaces (the normalised text that
    /// `ActionMatch::pattern` and messages use).
    pub text: String,
    /// 0 at top level; +1 for each `sh -c` / subshell / substitution level.
    pub depth: u8,
    /// True when the command is a member of a pipeline with more than one
    /// command (its output is piped or it reads a pipe).
    pub piped: bool,
    /// True when this command's failure would not necessarily fail the whole
    /// command line: followed by `||` (unless what follows is `exit N` or
    /// `return N` with a non-zero status), by `;`/newline and another command,
    /// by `&`, negated with `!`, a non-last pipeline member (unless
    /// `set -o pipefail` came before it in the same script), or nested in a
    /// substitution. A command joined to the end only by `&&` is not masked.
    pub status_masked: bool,
    /// Operator directly after this command, if any.
    pub operator_after: Option<Operator>,
    /// True when the command line can exit 0 without this command having
    /// run: it is on the right of `||`, inside an `if`/`while`/`for`/`case`
    /// body or a function definition, or started by `xargs`, `watch` or
    /// `find -exec`.
    #[serde(default)]
    pub conditional: bool,
    /// Output redirection target paths and known file-mutating command
    /// destinations extracted by `ratchet-shell`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_targets: Vec<String>,
    /// Input redirection source paths (`cmd < file`) extracted by
    /// `ratchet-shell`. Files a command names as arguments are derived from
    /// `program` and `args` on demand (`action::shell_read_targets`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_files: Vec<String>,
}

/// A tool call reduced to what action rules look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolCall {
    /// `Bash`: `tool_input.command`.
    Bash { command: String },
    /// `Write`, `Edit`, `MultiEdit` (`tool_input.file_path`) or
    /// `NotebookEdit` (`tool_input.notebook_path`). `file_path` is as given
    /// by the harness (usually absolute); the hook makes it repo-relative
    /// before matching.
    Write { tool: String, file_path: String },
    /// `Read`, `View`, `read_file`, `view_file` (`tool_input.file_path` or `path`).
    Read { tool: String, file_path: String },
    /// Non-built-in / MCP tool call matched by `when: tool` rules.
    Tool { tool: String },
    /// An empty tool name or a built-in tool with an unrecognised payload shape.
    Other { tool: String },
}

/// Tools treated as writes to a path.
pub const WRITE_TOOLS: [&str; 4] = ["Edit", "MultiEdit", "NotebookEdit", "Write"];
/// Tools treated as reads of a path.
pub const READ_TOOLS: [&str; 4] = ["Read", "View", "read_file", "view_file"];

/// Minimal typed view of `tool_input` on `PreToolUse`, `PostToolUse`, and
/// `PostToolUseFailure` payloads. Serde skips large fields such as `Write`
/// `content` or `Edit` `old_string`/`new_string` without allocating.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HookToolInput {
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub notebook_path: Option<String>,
    #[serde(default)]
    pub run_in_background: Option<bool>,
}

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

impl ToolCall {
    /// Classifies a `tool_name` / `tool_input` pair from a JSON `Value`.
    pub fn from_payload(tool_name: &str, tool_input: &serde_json::Value) -> ToolCall {
        let field = |k: &str| tool_input.get(k).and_then(|v| v.as_str()).map(str::to_owned);
        match tool_name {
            "Bash" => match field("command") {
                Some(command) => ToolCall::Bash { command },
                None => ToolCall::Other { tool: tool_name.to_owned() },
            },
            t if WRITE_TOOLS.contains(&t) => match field("file_path").or_else(|| field("notebook_path")) {
                Some(file_path) => ToolCall::Write { tool: t.to_owned(), file_path },
                None => ToolCall::Other { tool: tool_name.to_owned() },
            },
            t if READ_TOOLS.contains(&t) => match field("file_path").or_else(|| field("path")) {
                Some(file_path) => ToolCall::Read { tool: t.to_owned(), file_path },
                None => ToolCall::Other { tool: tool_name.to_owned() },
            },
            "" => ToolCall::Other { tool: String::new() },
            other => ToolCall::Tool { tool: other.to_owned() },
        }
    }

    /// Classifies a `tool_name` / typed `HookToolInput` pair from a hook payload.
    pub fn from_hook_input(tool_name: &str, tool_input: &HookToolInput) -> ToolCall {
        match tool_name {
            "Bash" => match &tool_input.command {
                Some(command) => ToolCall::Bash { command: command.clone() },
                None => ToolCall::Other { tool: tool_name.to_owned() },
            },
            t if WRITE_TOOLS.contains(&t) => {
                match tool_input.file_path.as_ref().or(tool_input.notebook_path.as_ref()) {
                    Some(file_path) => ToolCall::Write { tool: t.to_owned(), file_path: file_path.clone() },
                    None => ToolCall::Other { tool: tool_name.to_owned() },
                }
            }
            t if READ_TOOLS.contains(&t) => match tool_input.file_path.as_ref().or(tool_input.path.as_ref()) {
                Some(file_path) => ToolCall::Read { tool: t.to_owned(), file_path: file_path.clone() },
                None => ToolCall::Other { tool: tool_name.to_owned() },
            },
            "" => ToolCall::Other { tool: String::new() },
            other => ToolCall::Tool { tool: other.to_owned() },
        }
    }
}

// ---------------------------------------------------------------------------
// Changes (produced by ratchet-io from git, consumed by core)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileStatus {
    Added,
    Modified,
    Deleted,
    /// Renamed; `old_path` is set. The old path counts as "deleted" for diff
    /// rules.
    Renamed,
    /// Not tracked and not ignored. Counts as added; every line is changed.
    Untracked,
}

impl FileStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            FileStatus::Added => "added",
            FileStatus::Modified => "modified",
            FileStatus::Deleted => "deleted",
            FileStatus::Renamed => "renamed",
            FileStatus::Untracked => "untracked",
        }
    }
}

/// One changed (added or modified) line in the new version of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedLine {
    /// 1-based line number in the new file.
    pub line: u32,
    /// Line text without the trailing newline (`\r` stripped).
    pub text: String,
}

/// One changed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    /// Repo-relative path with `/` separators (new path for renames).
    pub path: String,
    pub status: FileStatus,
    #[serde(default)]
    pub old_path: Option<String>,
    /// Added/modified lines. Empty for deleted and binary files.
    #[serde(default)]
    pub lines: Vec<ChangedLine>,
    /// Lowercase hex SHA-256 identifying this file's change: of its diff
    /// section for tracked files, of its content for untracked files.
    pub change_hash: String,
    /// True when the file's mtime is older than the session start: findings
    /// in it are capped at `warn`. Always false in CI.
    #[serde(default)]
    pub pre_session: bool,
    #[serde(default)]
    pub binary: bool,
}

/// Changed lines of the worktree against a base (session), or of a
/// base..head range (CI). Files are sorted by `path`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChangeSet {
    /// Base commit id.
    pub base: String,
    /// HEAD commit id at the time of the diff.
    pub head: String,
    pub files: Vec<FileChange>,
}

// ---------------------------------------------------------------------------
// Findings and decisions
// ---------------------------------------------------------------------------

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
    findings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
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

// ---------------------------------------------------------------------------
// Hook payloads (Claude Code, verified against code.claude.com/docs/en/hooks)
// ---------------------------------------------------------------------------

/// The hook events Ratchet registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HookEventName {
    SessionStart,
    PreToolUse,
    PostToolUse,
    PostToolUseFailure,
    Stop,
}

impl HookEventName {
    pub const ALL: [HookEventName; 5] = [
        HookEventName::SessionStart,
        HookEventName::PreToolUse,
        HookEventName::PostToolUse,
        HookEventName::PostToolUseFailure,
        HookEventName::Stop,
    ];

    /// The name used in settings and in `hook_event_name`.
    pub fn as_str(self) -> &'static str {
        match self {
            HookEventName::SessionStart => "SessionStart",
            HookEventName::PreToolUse => "PreToolUse",
            HookEventName::PostToolUse => "PostToolUse",
            HookEventName::PostToolUseFailure => "PostToolUseFailure",
            HookEventName::Stop => "Stop",
        }
    }

    /// Accepts `PreToolUse`, `pre-tool-use`, `pre_tool_use`, `pretooluse`.
    pub fn parse(s: &str) -> Option<HookEventName> {
        let norm: String = s
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        HookEventName::ALL
            .into_iter()
            .find(|e| e.as_str().to_ascii_lowercase() == norm)
    }
}

/// Fields every hook event receives on stdin.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HookCommon {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
}

/// `SessionStart` stdin. `source` is `startup`, `resume`, `clear`,
/// `compact` or `fork`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionStartInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

/// `PreToolUse` stdin.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PreToolUseInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: String,
    /// Bash: `{command, run_in_background}`.
    /// Write/Edit: `{file_path}` (large `content`/`old_string`/`new_string`
    /// fields are skipped zero-alloc by serde).
    #[serde(default, deserialize_with = "null_as_default")]
    pub tool_input: HookToolInput,
    #[serde(default)]
    pub tool_use_id: Option<String>,
}

/// `PostToolUse` stdin. Fires only when the tool succeeded. For Bash,
/// `tool_response` is `{stdout, stderr, interrupted, isImage}`; there is no
/// documented exit-code field, so success is inferred from the event.
///
/// `tool_response` is kept as an unparsed `RawValue` so non-matching
/// `PostToolUse` calls avoid parsing megabytes of stdout.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PostToolUseInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub tool_input: HookToolInput,
    #[serde(default)]
    pub tool_response: Option<Box<serde_json::value::RawValue>>,
    #[serde(default)]
    pub tool_use_id: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

impl PartialEq for PostToolUseInput {
    fn eq(&self, other: &Self) -> bool {
        self.session_id == other.session_id
            && self.transcript_path == other.transcript_path
            && self.cwd == other.cwd
            && self.permission_mode == other.permission_mode
            && self.hook_event_name == other.hook_event_name
            && self.tool_name == other.tool_name
            && self.tool_input == other.tool_input
            && self.tool_response.as_deref().map(serde_json::value::RawValue::get)
                == other.tool_response.as_deref().map(serde_json::value::RawValue::get)
            && self.tool_use_id == other.tool_use_id
            && self.duration_ms == other.duration_ms
    }
}

/// Streams a `PostToolUse` JSON payload and skips allocating `tool_response`
/// (via `serde::de::IgnoredAny`) whenever `tool_input.command` was already
/// seen earlier in the object and `may_need_response(cmd)` returns `false`.
///
/// Whenever `tool_input` has not been seen yet (e.g. `tool_response` precedes
/// `tool_input`), `tool_input.command` is `None`, or `may_need_response(cmd)`
/// returns `true`, `tool_response` is deserialized as `Option<Box<RawValue>>`
/// identically to `serde_json::from_slice::<PostToolUseInput>`.
pub fn parse_post_tool_use_fast(
    bytes: &[u8],
    may_need_response: impl FnOnce(&str) -> bool,
) -> Result<PostToolUseInput, serde_json::Error> {
    use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, Visitor};

    enum Field {
        SessionId,
        TranscriptPath,
        Cwd,
        PermissionMode,
        HookEventName,
        ToolName,
        ToolInput,
        ToolResponse,
        ToolUseId,
        DurationMs,
        Ignore,
    }

    struct FieldVisitor;

    impl<'de> Visitor<'de> for FieldVisitor {
        type Value = Field;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a PostToolUseInput field name")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Field, E> {
            Ok(match value {
                "session_id" => Field::SessionId,
                "transcript_path" => Field::TranscriptPath,
                "cwd" => Field::Cwd,
                "permission_mode" => Field::PermissionMode,
                "hook_event_name" => Field::HookEventName,
                "tool_name" => Field::ToolName,
                "tool_input" => Field::ToolInput,
                "tool_response" => Field::ToolResponse,
                "tool_use_id" => Field::ToolUseId,
                "duration_ms" => Field::DurationMs,
                _ => Field::Ignore,
            })
        }
    }

    impl<'de> Deserialize<'de> for Field {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_identifier(FieldVisitor)
        }
    }

    struct FastSeed<F> {
        may_need_response: Option<F>,
    }

    impl<'de, F: FnOnce(&str) -> bool> DeserializeSeed<'de> for FastSeed<F> {
        type Value = PostToolUseInput;

        fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_map(self)
        }
    }

    impl<'de, F: FnOnce(&str) -> bool> Visitor<'de> for FastSeed<F> {
        type Value = PostToolUseInput;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a PostToolUseInput JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = PostToolUseInput::default();
            let mut need_response: Option<bool> = None;

            while let Some(key) = map.next_key::<Field>()? {
                match key {
                    Field::SessionId => out.session_id = map.next_value()?,
                    Field::TranscriptPath => out.transcript_path = map.next_value()?,
                    Field::Cwd => out.cwd = map.next_value()?,
                    Field::PermissionMode => out.permission_mode = map.next_value()?,
                    Field::HookEventName => out.hook_event_name = map.next_value()?,
                    Field::ToolName => out.tool_name = map.next_value()?,
                    Field::ToolInput => {
                        out.tool_input = map.next_value::<Option<HookToolInput>>()?.unwrap_or_default();
                    }
                    Field::ToolResponse => {
                        let keep = match out.tool_input.command.as_deref() {
                            Some(cmd) => *need_response.get_or_insert_with(|| {
                                self.may_need_response.take().is_none_or(|f| f(cmd))
                            }),
                            None => true,
                        };
                        if keep {
                            out.tool_response = map.next_value()?;
                        } else {
                            let _ = map.next_value::<IgnoredAny>()?;
                            out.tool_response = None;
                        }
                    }
                    Field::ToolUseId => out.tool_use_id = map.next_value()?,
                    Field::DurationMs => out.duration_ms = map.next_value()?,
                    Field::Ignore => {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(out)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let seed = FastSeed { may_need_response: Some(may_need_response) };
    let val = seed.deserialize(&mut de)?;
    de.end()?;
    Ok(val)
}

/// `PostToolUseFailure` stdin. For Bash, `error` starts with
/// `Exit code N`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PostToolUseFailureInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub tool_input: HookToolInput,
    #[serde(default)]
    pub tool_use_id: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub is_interrupt: Option<bool>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

/// `Stop` stdin.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StopInput {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub permission_mode: Option<String>,
    #[serde(default)]
    pub hook_event_name: String,
    /// True when Claude Code is already continuing because of a stop hook.
    #[serde(default)]
    pub stop_hook_active: bool,
    /// Final assistant text of the turn.
    #[serde(default)]
    pub last_assistant_message: Option<String>,
}

/// A parsed hook payload.
#[derive(Debug, Clone, PartialEq)]
pub enum HookEvent {
    SessionStart(SessionStartInput),
    PreToolUse(PreToolUseInput),
    PostToolUse(PostToolUseInput),
    PostToolUseFailure(PostToolUseFailureInput),
    Stop(StopInput),
}

impl HookEvent {
    /// Parses stdin bytes for the event named on the command line. Unknown
    /// fields are ignored; a missing field takes its default.
    pub fn parse(event: HookEventName, stdin: &[u8]) -> Result<HookEvent, serde_json::Error> {
        Ok(match event {
            HookEventName::SessionStart => HookEvent::SessionStart(serde_json::from_slice(stdin)?),
            HookEventName::PreToolUse => HookEvent::PreToolUse(serde_json::from_slice(stdin)?),
            HookEventName::PostToolUse => HookEvent::PostToolUse(serde_json::from_slice(stdin)?),
            HookEventName::PostToolUseFailure => {
                HookEvent::PostToolUseFailure(serde_json::from_slice(stdin)?)
            }
            HookEventName::Stop => HookEvent::Stop(serde_json::from_slice(stdin)?),
        })
    }

    pub fn session_id(&self) -> &str {
        match self {
            HookEvent::SessionStart(i) => &i.session_id,
            HookEvent::PreToolUse(i) => &i.session_id,
            HookEvent::PostToolUse(i) => &i.session_id,
            HookEvent::PostToolUseFailure(i) => &i.session_id,
            HookEvent::Stop(i) => &i.session_id,
        }
    }

    pub fn cwd(&self) -> &str {
        match self {
            HookEvent::SessionStart(i) => &i.cwd,
            HookEvent::PreToolUse(i) => &i.cwd,
            HookEvent::PostToolUse(i) => &i.cwd,
            HookEvent::PostToolUseFailure(i) => &i.cwd,
            HookEvent::Stop(i) => &i.cwd,
        }
    }
}

/// What the hook process writes and how it exits. The only exit codes are 0
/// and 2 (Stop block).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HookOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl HookOutput {
    /// Exit 0, nothing printed: a pass, and every internal error.
    pub fn silent() -> HookOutput {
        HookOutput::default()
    }

    /// PreToolUse deny: JSON on stdout, exit 0.
    pub fn deny(reason: &str) -> HookOutput {
        let v = serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        });
        HookOutput { exit_code: 0, stdout: v.to_string(), stderr: String::new() }
    }

    /// PreToolUse ask: prompts the user interactively on harnesses that
    /// support `permissionDecision: "ask"`, JSON on stdout, exit 0.
    pub fn ask(reason: &str) -> HookOutput {
        let v = serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": reason,
            }
        });
        HookOutput { exit_code: 0, stdout: v.to_string(), stderr: String::new() }
    }

    /// User-only lines: `{"systemMessage": "..."}` on stdout, exit 0. Shown
    /// to the user, costs no model tokens. Empty input gives `silent()`.
    pub fn system_message(lines: &[String]) -> HookOutput {
        if lines.is_empty() {
            return HookOutput::silent();
        }
        let v = serde_json::json!({ "systemMessage": lines.join("\n") });
        HookOutput { exit_code: 0, stdout: v.to_string(), stderr: String::new() }
    }

    /// Stop block: the message on stderr, exit 2.
    pub fn stop_block(message: &str) -> HookOutput {
        HookOutput { exit_code: 2, stdout: String::new(), stderr: message.to_owned() }
    }
}

/// One handler of the hooks block, before it is written as JSON.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HandlerSpec {
    pub event: HookEventName,
    /// Entry `matcher`: an exact tool name for tool events, `None` otherwise.
    pub matcher: Option<String>,
    /// Handler `if` in permission-rule syntax, e.g. `Bash(npm *)`. One rule
    /// only; `None` means every call of the tool. `pre_tool_use_handlers`
    /// no longer emits one: a filter is matched against the input as the
    /// agent typed it, which a wrapped command or an aliased path defeats.
    /// Hooks blocks written by older versions may still carry it.
    pub if_filter: Option<String>,
    /// `async: true`: only shadow rules are served by this handler.
    pub is_async: bool,
    /// Harness `timeout` in seconds.
    pub timeout_secs: u32,
}

// ---------------------------------------------------------------------------
// State records (written and read by ratchet-io)
// ---------------------------------------------------------------------------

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_order_and_names() {
        assert!(Level::Shadow < Level::Warn && Level::Warn < Level::Ask && Level::Ask < Level::Enforce);
        assert_eq!(Level::parse("ask"), Some(Level::Ask));
        assert_eq!(Level::parse("enforce"), Some(Level::Enforce));
        assert_eq!(Level::Enforce.weaker(), Level::Warn);
        assert_eq!(Level::Ask.weaker(), Level::Warn);
        assert_eq!(Level::Ask.stricter(), Level::Enforce);
        assert_eq!(Level::Shadow.stricter(), Level::Warn);
    }

    #[test]
    fn waiver_matching_checks_subject_rule_tool_and_expiry() {
        let w = Waiver {
            rule_id: Some("pnpm-only".into()),
            subject: normalize_deny_subject("npm   install  lodash"),
            tool_kind: "bash".into(),
            created_at: 100,
            expires_at: 220,
            remaining: 1,
        };
        assert!(w.matches("pnpm-only", "npm install lodash", "bash", 150));
        assert!(!w.matches("other-rule", "npm install lodash", "bash", 150));
        assert!(!w.matches("pnpm-only", "npm install express", "bash", 150));
        assert!(!w.matches("pnpm-only", "npm install lodash", "write", 150));
        assert!(!w.matches("pnpm-only", "npm install lodash", "bash", 221));
    }

    #[test]
    fn event_names_parse() {
        assert_eq!(HookEventName::parse("pre-tool-use"), Some(HookEventName::PreToolUse));
        assert_eq!(
            HookEventName::parse("PostToolUseFailure"),
            Some(HookEventName::PostToolUseFailure)
        );
        assert_eq!(HookEventName::parse("nope"), None);
    }

    #[test]
    fn payloads_parse() {
        let pre = br#"{"session_id":"s","cwd":"/r","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm i","description":"install"},"tool_use_id":"t","extra":1}"#;
        let ev = HookEvent::parse(HookEventName::PreToolUse, pre).unwrap();
        assert_eq!((ev.session_id(), ev.cwd()), ("s", "/r"));
        match ev {
            HookEvent::PreToolUse(i) => {
                assert_eq!(i.session_id, "s");
                assert_eq!(
                    ToolCall::from_hook_input(&i.tool_name, &i.tool_input),
                    ToolCall::Bash { command: "npm i".into() }
                );
            }
            _ => panic!(),
        }
        // Write payload with large `content` skips content zero-alloc and captures `file_path`.
        let write_payload = format!(
            r#"{{"session_id":"s","cwd":"/r","tool_name":"Write","tool_input":{{"file_path":"/r/.env","content":"{}"}}}}"#,
            "x".repeat(64 * 1024)
        );
        match HookEvent::parse(HookEventName::PreToolUse, write_payload.as_bytes()).unwrap() {
            HookEvent::PreToolUse(i) => {
                assert_eq!(
                    ToolCall::from_hook_input(&i.tool_name, &i.tool_input),
                    ToolCall::Write { tool: "Write".into(), file_path: "/r/.env".into() }
                );
            }
            _ => panic!(),
        }
        // PostToolUse keeps tool_response as RawValue without parsing it.
        let post = br#"{"session_id":"s","cwd":"/r","tool_name":"Bash","tool_input":{"command":"ls","run_in_background":true},"tool_response":{"stdout":"huge","interrupted":false}}"#;
        match HookEvent::parse(HookEventName::PostToolUse, post).unwrap() {
            HookEvent::PostToolUse(i) => {
                assert_eq!(i.tool_input.run_in_background, Some(true));
                assert!(i.tool_response.as_deref().unwrap().get().contains("\"huge\""));
            }
            _ => panic!(),
        }
        let stop = br#"{"session_id":"s","cwd":"/r","hook_event_name":"Stop","stop_hook_active":true,"last_assistant_message":"ok?"}"#;
        match HookEvent::parse(HookEventName::Stop, stop).unwrap() {
            HookEvent::Stop(i) => assert!(i.stop_hook_active),
            _ => panic!(),
        }
        // Legacy Value-based classifier remains available.
        assert_eq!(
            ToolCall::from_payload("Bash", &serde_json::json!({ "command": "pnpm i" })),
            ToolCall::Bash { command: "pnpm i".into() }
        );
    }

    #[test]
    fn parse_post_tool_use_fast_skips_or_keeps_response() {
        let big = r#"a\n\"b"#.repeat(64 * 1024);
        let payload = format!(
            r#"{{"session_id":"s1","transcript_path":"/t","cwd":"/r","permission_mode":"default","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{{"command":"ls -la","run_in_background":false}},"tool_response":{{"stdout":"{big}","stderr":"","interrupted":false,"nested":[1,true,null,{{"k":"v"}}]}},"tool_use_id":"u1","duration_ms":42,"unknown_extra":{{"skip":123}}}}"#
        );
        let full: PostToolUseInput = serde_json::from_slice(payload.as_bytes()).unwrap();

        // Predicate returns false -> tool_response skipped zero-alloc (None), all other fields match.
        let mut saw_cmd = String::new();
        let skipped = parse_post_tool_use_fast(payload.as_bytes(), |cmd| {
            saw_cmd = cmd.to_owned();
            false
        })
        .unwrap();
        assert_eq!(saw_cmd, "ls -la");
        assert!(skipped.tool_response.is_none());
        assert_eq!(skipped.session_id, full.session_id);
        assert_eq!(skipped.transcript_path, full.transcript_path);
        assert_eq!(skipped.cwd, full.cwd);
        assert_eq!(skipped.permission_mode, full.permission_mode);
        assert_eq!(skipped.hook_event_name, full.hook_event_name);
        assert_eq!(skipped.tool_name, full.tool_name);
        assert_eq!(skipped.tool_input, full.tool_input);
        assert_eq!(skipped.tool_use_id, full.tool_use_id);
        assert_eq!(skipped.duration_ms, full.duration_ms);

        // Predicate returns true -> tool_response preserved identically.
        let kept = parse_post_tool_use_fast(payload.as_bytes(), |_| true).unwrap();
        assert_eq!(kept, full);

        // tool_response appearing BEFORE tool_input -> safely preserved even when predicate would say false.
        let reversed = br#"{"session_id":"s2","tool_response":{"stdout":"pass 9"},"tool_input":{"command":"ls"},"cwd":"/r"}"#;
        let rev_parsed = parse_post_tool_use_fast(reversed, |_| false).unwrap();
        assert_eq!(rev_parsed.tool_input.command.as_deref(), Some("ls"));
        assert!(rev_parsed.tool_response.as_deref().unwrap().get().contains("pass 9"));

        // null tool_input and null tool_response match derived behavior.
        let nulls = br#"{"session_id":"s3","tool_input":null,"tool_response":null}"#;
        let null_parsed = parse_post_tool_use_fast(nulls, |_| false).unwrap();
        assert_eq!(null_parsed, serde_json::from_slice::<PostToolUseInput>(nulls).unwrap());

        // Malformed JSON inside skipped tool_response or trailing tokens still error.
        let bad_resp = br#"{"tool_input":{"command":"ls"},"tool_response":{broken}}"#;
        assert!(parse_post_tool_use_fast(bad_resp, |_| false).is_err());
        let trailing = br#"{"tool_input":{"command":"ls"}} trailing"#;
        assert!(parse_post_tool_use_fast(trailing, |_| false).is_err());
    }

    #[test]
    fn deny_output_shape() {
        let o = HookOutput::deny("no");
        assert_eq!(o.exit_code, 0);
        let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(v["hookSpecificOutput"]["permissionDecisionReason"], "no");
        let a = HookOutput::ask("confirm?");
        let av: serde_json::Value = serde_json::from_str(&a.stdout).unwrap();
        assert_eq!(av["hookSpecificOutput"]["permissionDecision"], "ask");
        assert_eq!(av["hookSpecificOutput"]["permissionDecisionReason"], "confirm?");
        assert_eq!(HookOutput::stop_block("m").exit_code, 2);
        assert_eq!(HookOutput::system_message(&[]), HookOutput::silent());
    }

    #[test]
    fn session_state_folds() {
        let s = SessionState::from_entries([
            SessionEntry::Base(SessionRecord { session_id: "s".into(), base: "a".into(), started_at: 1, started_at_ms: 0, late: false }),
            SessionEntry::Warned { key: "r1".into() },
            SessionEntry::Stop(StopRecord { ts: 2, digest: "d".into(), rule_ids: vec![], blocked: true, block_key: Some("k".into()), block_keys: vec!["k2".into()] }),
            SessionEntry::Rebase { base: "b".into(), ts: 3 },
        ]);
        assert_eq!(s.record.unwrap().base, "b");
        assert!(s.warned.contains("r1") && s.blocked_keys.contains("k") && s.blocked_keys.contains("k2"));
        assert_eq!(s.stops.len(), 1);
    }

    #[test]
    fn opaque_policy_fail_closed_and_new_tool_calls() {
        assert!(OpaquePolicy::Allow < OpaquePolicy::Ask && OpaquePolicy::Ask < OpaquePolicy::Deny);
        assert_eq!(OpaquePolicy::parse("deny"), Some(OpaquePolicy::Deny));
        assert_eq!(OpaquePolicy::parse("bogus"), None);

        let base_rule = |id: &str, level: Level, fail_closed: bool, on_opaque: OpaquePolicy, spec: RuleSpec| Rule {
            id: id.into(),
            kind: match &spec {
                RuleSpec::Action(_) => Kind::Action,
                RuleSpec::Artifact(_) => Kind::Artifact,
                RuleSpec::Freshness(_) => Kind::Freshness,
            },
            level,
            from: Provenance::default(),
            scope: Scope::default(),
            message: "m".into(),
            fix: None,
            spec,
            tests: Fixtures::None,
            demote_reason: None,
            max_level: None,
            fail_closed,
            on_opaque,
            locked: false,
        };

        // Shadow rules do not activate fail_closed or effective_opaque_policy.
        let shadow_only = Plan {
            version: 1,
            replaces_personal: false,
            rules: vec![base_rule(
                "r1",
                Level::Shadow,
                true,
                OpaquePolicy::Deny,
                RuleSpec::Action(ActionSpec::default()),
            )],
            source_hash: String::new(),
        };
        assert!(!shadow_only.has_fail_closed());
        assert_eq!(shadow_only.effective_opaque_policy(), OpaquePolicy::Allow);

        // Strictest non-shadow rule wins; CommandCheck is supported.
        let active = Plan {
            version: 1,
            replaces_personal: false,
            rules: vec![
                base_rule(
                    "r1",
                    Level::Warn,
                    false,
                    OpaquePolicy::Ask,
                    RuleSpec::Action(ActionSpec {
                        matcher: ActionMatch {
                            write: vec!["src/**".into()],
                            content_pattern: Some("AKIA".into()),
                            ..ActionMatch::default()
                        },
                        suggest: BTreeMap::new(),
                    }),
                ),
                base_rule(
                    "r2",
                    Level::Enforce,
                    true,
                    OpaquePolicy::Deny,
                    RuleSpec::Artifact(ArtifactCheck::Command(CommandCheck {
                        command: "cargo clippy".into(),
                        timeout_secs: Some(30),
                    })),
                ),
            ],
            source_hash: String::new(),
        };
        assert!(active.has_fail_closed());
        assert_eq!(active.effective_opaque_policy(), OpaquePolicy::Deny);
        assert!(active.has_write_content_rules());
        assert!(active.rules[1].is_supported());

        // ToolCall::Read and ToolCall::Tool classification.
        let read_input = HookToolInput { file_path: Some("/repo/.env".into()), ..HookToolInput::default() };
        assert_eq!(
            ToolCall::from_hook_input("Read", &read_input),
            ToolCall::Read { tool: "Read".into(), file_path: "/repo/.env".into() }
        );
        let path_read = HookToolInput { path: Some("/repo/secrets.txt".into()), ..HookToolInput::default() };
        assert_eq!(
            ToolCall::from_hook_input("read_file", &path_read),
            ToolCall::Read { tool: "read_file".into(), file_path: "/repo/secrets.txt".into() }
        );
        assert_eq!(
            ToolCall::from_hook_input("mcp__prod__drop_db", &HookToolInput::default()),
            ToolCall::Tool { tool: "mcp__prod__drop_db".into() }
        );
        assert_eq!(
            ToolCall::from_payload("view_file", &serde_json::json!({ "path": ".env" })),
            ToolCall::Read { tool: "view_file".into(), file_path: ".env".into() }
        );
        assert_eq!(
            ToolCall::from_payload("mcp__prod__query", &serde_json::json!({ "sql": "DROP TABLE" })),
            ToolCall::Tool { tool: "mcp__prod__query".into() }
        );
    }
}
