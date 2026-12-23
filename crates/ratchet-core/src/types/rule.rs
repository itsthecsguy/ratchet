//! Rule, spec, fixture, and plan types.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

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
/// crosses `/` (literal separator). Empty `paths` means "every path".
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
///   cluster such as `-anm`; `--flag=value` matches `--flag`; for `rm`,
///   `git clean` and `git rm`, a cluster such as `-fd` matches its letters
///   in any order, apart, among others and by their long names: `-df`,
///   `-f -d`, `-fdx`, `--force -d`);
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
    /// Command rules: a command that carries one of these flags is not
    /// matched. "Always sign off commits" is `git commit` unless `-s`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unless: Vec<String>,
    /// Command rules: branch patterns. The rule applies only to a command
    /// that acts on such a branch (`crate::branch`); an example is matched
    /// as if it did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_branch: Vec<String>,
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
    /// `require.capture_exit`: under Codex on Unix, a shell call that runs
    /// one of `commands` is rewritten so that its exit status is printed on
    /// a final marker line, which `PostToolUse` reads.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub capture_exit: bool,
    /// `require.max_blocks`: how many times the rule may block Stop for
    /// unchanged scoped content in a session (1 to 5); `None` is 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_blocks: Option<u8>,
    /// `require.before`: commands (`git commit`, `git push`) the rule also
    /// stops while it has no fresh passing run: `PROGRAM [WORD]...
    /// [FLAG]...` each, as `gh pr create`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<String>,
}

/// Values `max_blocks` may take.
pub const MAX_BLOCKS_RANGE: std::ops::RangeInclusive<u8> = 1..=5;

impl FreshnessSpec {
    /// `max_blocks`, defaulting to 1.
    pub fn block_limit(&self) -> u8 {
        self.max_blocks.unwrap_or(1)
    }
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

    /// True when a freshness rule names commands it must come `before`.
    pub fn has_before_rules(&self) -> bool {
        self.rules_of(Kind::Freshness).filter_map(Rule::freshness).any(|s| !s.before.is_empty())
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
