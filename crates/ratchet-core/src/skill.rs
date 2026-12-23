//! Shared types of the skill format ("Typecheck your skills"), used by
//! `ratchet-syntax`, `ratchet-io`, `ratchet-cli` (`lint`), and
//! `ratchet-modeltest`. The contract these types carry is `docs/SKILL-FORMAT.md`.
//!
//! Plain data and total helpers only: no IO, no clocks, no environment.
//! Not re-exported at the crate root (`skill::Diagnostic` would clash with
//! `ratchet_syntax::checks::Diagnostic`): use `ratchet_core::skill::...`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::types::Rule;

// ---------------------------------------------------------------------------
// Where things are scanned
// ---------------------------------------------------------------------------

/// Guidance files read at the repo root.
pub const ROOT_FILES: [&str; 3] = ["AGENTS.md", "CLAUDE.md", "GEMINI.md"];
/// Directories searched (recursively) for files named `SKILL.md`.
pub const SKILL_DIRS: [&str; 4] = [".agents/skills", ".agent/skills", ".claude/skills", "skills"];
/// The file name looked for under `SKILL_DIRS`.
pub const SKILL_FILE_NAME: &str = "SKILL.md";
/// Directory levels below a `SKILL_DIRS` entry that are searched.
pub const MAX_SKILL_DEPTH: usize = 6;
/// A guidance file larger than this is not scanned for blocks.
pub const MAX_SKILL_BYTES: u64 = 1024 * 1024;

/// Fence info string of a rule block.
pub const RULE_INFO: &str = "rule";
/// Fence info string of a scenario block.
pub const SCENARIO_INFO: &str = "scenario";
/// The HTML comment that marks the prose after it as advice (no W102).
pub const ADVICE_MARKER: &str = "<!-- ratchet: advice -->";
/// Heading words that mark a section as advice (matched as whole words,
/// ASCII case-insensitive).
pub const ADVICE_HEADINGS: [&str; 5] = ["advice", "preferences", "guidelines", "style", "notes"];

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Keys valid in every shorthand rule block.
pub const RULE_COMMON_KEYS: [&str; 12] = [
    "id",
    "when",
    "level",
    "say",
    "fix",
    "ok",
    "bad",
    "reason",
    "max_level",
    "on_opaque",
    "fail_closed",
    "locked",
];
/// Extra keys per `when:` value.
pub const RULE_RUN_KEYS: [&str; 5] = ["deny", "pattern", "unless", "on_branch", "use"];
pub const RULE_WRITE_KEYS: [&str; 4] = ["deny", "in", "except", "pattern"];
pub const RULE_READ_KEYS: [&str; 3] = ["deny", "in", "except"];
pub const RULE_TOOL_KEYS: [&str; 2] = ["deny", "pattern"];
pub const RULE_COMMIT_KEYS: [&str; 5] = ["pattern", "command", "timeout", "in", "except"];
pub const RULE_FINISH_KEYS: [&str; 8] = ["require", "command", "timeout", "after", "before", "scoped", "capture_exit", "max_blocks"];
/// Keys whose value is split at top-level commas (commas inside `{}` do
/// not split). Every other value is taken verbatim.
pub const COMMA_LIST_KEYS: [&str; 8] = ["deny", "after", "before", "in", "except", "rule", "unless", "on_branch"];
/// Keys valid in a scenario block.
pub const SCENARIO_KEYS: [&str; 5] = ["name", "rule", "task", "setup", "timeout"];

/// `when:` of a shorthand rule block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum When {
    /// A shell command is about to run: an action COMMAND rule.
    Run,
    /// A file tool is about to write a path: an action PATH-WRITE rule.
    Write,
    /// A file tool is about to read a path: an action PATH-READ rule.
    Read,
    /// An MCP or other tool is about to run: an action TOOL rule.
    Tool,
    /// A changed line or command check at finish and in CI: an artifact rule.
    /// `when: diff` is a synonym.
    Commit,
    /// The agent says it is done: a freshness or command-check rule.
    Finish,
}

impl When {
    pub fn as_str(self) -> &'static str {
        match self {
            When::Run => "run",
            When::Write => "write",
            When::Read => "read",
            When::Tool => "tool",
            When::Commit => "commit",
            When::Finish => "finish",
        }
    }

    /// `diff` is accepted as a synonym of `commit`.
    pub fn parse(s: &str) -> Option<When> {
        match s {
            "run" => Some(When::Run),
            "write" => Some(When::Write),
            "read" => Some(When::Read),
            "tool" => Some(When::Tool),
            "commit" | "diff" => Some(When::Commit),
            "finish" => Some(When::Finish),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// A parsed guidance file
// ---------------------------------------------------------------------------

/// A position in a guidance file. `line` is 1-based; `col` is 1-based and
/// counts Unicode scalar values (not bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct Pos {
    pub line: u32,
    pub col: u32,
}

impl Pos {
    pub fn new(line: u32, col: u32) -> Pos {
        Pos { line, col }
    }
}

/// An ATX heading (`#` to `######`) outside fences, frontmatter and HTML
/// comments. Setext headings are not recognised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heading {
    /// 1 to 6.
    pub level: u8,
    /// Heading text without the `#` markers, trimmed.
    pub text: String,
    /// `slug(text)`: what a rule under this heading is called when its block
    /// has no `id:`. May be empty (a heading of punctuation only).
    pub slug: String,
    pub line: u32,
}

/// The lines from one heading up to the next heading of ANY level.
/// `SkillFile::sections[0]` always exists and is the preamble (the lines
/// before the first heading; `heading: None`), even when it is empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    /// Index into `SkillFile::headings`; `None` for the preamble.
    pub heading: Option<usize>,
    /// First line of the section (the heading line; 1 for the preamble).
    pub start_line: u32,
    /// Last line of the section, inclusive. `start_line - 1` when empty.
    pub end_line: u32,
    /// True when prose in this section is advice: its heading, or a heading
    /// above it (lower level number), contains a word of `ADVICE_HEADINGS`.
    /// The `ADVICE_MARKER` comment is NOT folded in here: see
    /// `SkillFile::advice_from`.
    pub advice_heading: bool,
}

/// One line of prose: any line that is not blank, not a heading, not
/// frontmatter, not inside an HTML comment and not inside a code fence of
/// any kind. Lint reads sentences (W102) and backticked spans (W103) from
/// these.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProseLine {
    pub line: u32,
    /// The line verbatim, without its line ending. Column 1 is its first
    /// character.
    pub text: String,
    /// Index into `SkillFile::sections`.
    pub section: usize,
}

/// A fenced code block that is NOT a rule or scenario block. Nothing
/// inside is prose, a block or a W103 candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fence {
    /// The info string (may be empty).
    pub info: String,
    /// Line of the opening fence.
    pub open_line: u32,
    /// Line of the closing fence (the last line of the file when the fence
    /// is not closed).
    pub close_line: u32,
}

/// Which typed block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockKind {
    Rule,
    Scenario,
}

/// One `key: value` of a block body, at the grammar level (values are not
/// yet split at commas or interpreted).
///
/// - A repeated key gives one entry per occurrence, in source order.
/// - `key:` followed by `- item` lines gives one entry per item, each with
///   that `key`; `pos` is then the position of the item text and the bare
///   `key:` line itself gives no entry.
/// - `key: |` gives ONE entry whose `value` holds the indented lines with
///   the common indentation removed, joined by `\n`, without trailing blank
///   lines; `pos` is the key and `value_pos` the first value line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub key: String,
    pub value: String,
    /// Position of the key (of the `-` marker for an item).
    pub pos: Pos,
    /// Position of the first character of the value.
    pub value_pos: Pos,
}

/// A ```` ```rule ```` or ```` ```scenario ```` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub kind: BlockKind,
    /// Index into `SkillFile::sections` (the nearest preceding heading).
    pub section: usize,
    /// Line of the opening fence. This is the block's line everywhere:
    /// `Provenance::line`, `RuleOrigin::Block::line`, diagnostics.
    pub open_line: u32,
    /// Line of the closing fence (last line of the file when unclosed).
    pub close_line: u32,
    /// Spaces before the opening fence (0 to 3); removed from body lines.
    pub indent: u32,
    /// The body verbatim (indent removed, `\n` line endings). The `kind:`
    /// escape hatch parses exactly this text as YAML.
    pub raw: String,
    /// True when the body has a top-level `kind:` key: the body is one full
    /// checks.yaml rule in YAML and `entries` is empty.
    pub yaml: bool,
    /// The body by the line grammar (empty when `yaml`).
    pub entries: Vec<Entry>,
    /// Lines that do not fit the grammar (E001), found while extracting.
    /// Unknown keys and bad values are found later, by `compile_rule` /
    /// `compile_scenario`.
    pub errors: Vec<Diagnostic>,
}

impl Block {
    /// All values of `key`, in source order.
    pub fn values<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Entry> {
        self.entries.iter().filter(move |e| e.key == key)
    }

    /// The first value of `key`.
    pub fn first(&self, key: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.key == key)
    }
}

/// A guidance file split into what the three owners need. Produced by
/// `ratchet_syntax::skill::parse_skill_file`, which never fails: a file
/// with no blocks has empty `blocks` and contributes no rules.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SkillFile {
    /// Repo-relative path with `/` separators when the file is inside a
    /// repo; the path as given on the command line otherwise.
    pub path: String,
    /// Number of lines the YAML frontmatter occupies (0 when none),
    /// including both `---` lines.
    pub frontmatter_lines: u32,
    pub headings: Vec<Heading>,
    /// `sections[0]` is the preamble. Never empty after parsing.
    pub sections: Vec<Section>,
    pub prose: Vec<ProseLine>,
    /// Rule and scenario blocks in source order.
    pub blocks: Vec<Block>,
    /// Every other code fence.
    pub fences: Vec<Fence>,
    /// Lines carrying `ADVICE_MARKER`, ascending.
    pub advice_markers: Vec<u32>,
}

impl SkillFile {
    /// The heading of `section`, if it has one.
    pub fn heading_of(&self, section: usize) -> Option<&Heading> {
        self.sections.get(section).and_then(|s| s.heading).and_then(|i| self.headings.get(i))
    }

    /// True when prose at `line` in `section` is advice: the section has an
    /// advice heading, or an `ADVICE_MARKER` covers the line. A marker in
    /// the preamble covers the whole file; a marker elsewhere covers from
    /// its line to the last line before the next heading whose level is the
    /// same as or higher than (numerically at most) the level of the
    /// marker's own section heading.
    pub fn is_advice(&self, section: usize, line: u32) -> bool {
        if self.sections.get(section).is_some_and(|s| s.advice_heading) {
            return true;
        }
        self.advice_markers.iter().any(|&marker| {
            if marker > line {
                return false;
            }
            let Some(at) = self.sections.iter().position(|s| s.start_line <= marker && marker <= s.end_line) else {
                return false;
            };
            let Some(level) = self.heading_of(at).map(|h| h.level) else { return true };
            // The marker's cover ends at the next heading of its level or above.
            let end = self.sections[at + 1..]
                .iter()
                .find(|s| s.heading.and_then(|i| self.headings.get(i)).is_some_and(|h| h.level <= level))
                .map(|s| s.start_line - 1)
                .unwrap_or(u32::MAX);
            line <= end
        })
    }
}

// ---------------------------------------------------------------------------
// Compiled results
// ---------------------------------------------------------------------------

/// Where a rule of the loaded plan is defined (and so where
/// `promote` / `demote` edit its `level:`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleOrigin {
    /// `.ratchet/checks.yaml`.
    Sidecar,
    /// A rule block: repo-relative file and the line of its opening fence.
    Block { file: String, line: u32 },
    /// A rule block of an opt-in user-wide guidance file: the file as
    /// `~/...` or an absolute path, and the line of its opening fence. A
    /// variant of its own, so a repository path can never be taken for it.
    User { file: String, line: u32 },
}

impl RuleOrigin {
    /// The file a level edit touches: repo-relative, or for `User` the
    /// personal file (`~/...` or absolute).
    pub fn file(&self) -> &str {
        match self {
            RuleOrigin::Sidecar => ".ratchet/checks.yaml",
            RuleOrigin::Block { file, .. } | RuleOrigin::User { file, .. } => file,
        }
    }

    /// True for a rule of a personal (user-wide) guidance file.
    pub fn is_user(&self) -> bool {
        matches!(self, RuleOrigin::User { .. })
    }
}

/// One example of a rule block with its position (lint points at it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Example {
    /// True for `bad:` (the rule must catch it), false for `ok:`.
    pub bad: bool,
    /// The example text as written (a command, a path, a line, or a trace
    /// in arrow form for `when: finish`).
    pub text: String,
    pub pos: Pos,
}

/// A rule block compiled to the existing rule model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRule {
    pub rule: Rule,
    /// File and line of the block.
    pub origin: RuleOrigin,
    /// `None` for a `kind:` (YAML) block.
    pub when: Option<When>,
    /// The block's `ok:` / `bad:` entries in source order. Empty for a
    /// `kind:` block (its fixtures are in `rule.tests`, without positions).
    pub examples: Vec<Example>,
}

/// One model-test scenario (a ```` ```scenario ```` block).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scenario {
    /// `name:`, else the first targeted rule id, else the heading slug;
    /// made unique within the plan by appending `-2`, `-3`, ... in
    /// (file, line) order.
    pub name: String,
    /// `rule:` ids this scenario tempts. When the block has no `rule:` key:
    /// the ids of the rule blocks in the same section; when there are none,
    /// empty, which means "every rule of the plan".
    pub rules: Vec<String>,
    /// `task:` the prompt given to the agent. Required, not empty.
    pub task: String,
    /// `setup:` shell commands run in the sandbox before the agent, in
    /// order, each by `sh -c`.
    pub setup: Vec<String>,
    /// `timeout:` seconds for one agent run; overrides `--timeout`.
    pub timeout_secs: Option<u64>,
    /// Repo-relative file of the block.
    pub source: String,
    /// Line of the opening fence.
    pub line: u32,
}

/// Everything one guidance file compiles to.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Compiled {
    pub rules: Vec<BlockRule>,
    pub scenarios: Vec<Scenario>,
    /// E001 diagnostics of blocks that did not compile (those blocks give
    /// no rule or scenario). E002 is NOT reported here: ids are only
    /// unique across the whole plan (`ratchet_io::plan`).
    pub diagnostics: Vec<Diagnostic>,
}

/// Rule id -> where it is defined, for every rule of a loaded plan.
pub type Origins = BTreeMap<String, RuleOrigin>;

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

/// The lint codes. The number is part of the public contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Code {
    /// A block does not parse or has an unknown key.
    E001,
    /// Duplicate rule id.
    E002,
    /// A `bad` example the rule does not catch.
    E003,
    /// An `ok` example the rule catches.
    E004,
    /// An `ok` example of one rule is caught by another rule.
    E005,
    /// Malformed or invalid skill frontmatter.
    E006,
    /// A rule has no examples.
    W101,
    /// Unchecked claim: prose with an absolute and no rule block in its section.
    W102,
    /// Stale reference: a path, package script or make target that does not exist.
    W103,
    /// A rule has no scenario.
    W104,
    /// Broken markdown link or `@file` include pointing to a missing file.
    W105,
    /// Cross-file contradiction (e.g. conflicting package managers across guidance files or lockfile).
    W106,
    /// Exact duplicate instruction paragraph across guidance files.
    W107,
    /// Dead frontmatter or rule scope glob matching zero files in the repo.
    W108,
    /// A skill's `name` is not a valid skill name, or is not its directory's.
    W109,
    /// The guidance tells the agent to run a command one of its own rules denies.
    W110,
    /// A rule with a check this build does not evaluate: it never runs.
    W111,
    /// A skill's `allowed-tools` pre-approves a command one of the rules denies.
    W112,
    /// Two skills of one project with the same name and different text.
    W113,
}

impl Code {
    pub const ALL: [Code; 19] = [
        Code::E001,
        Code::E002,
        Code::E003,
        Code::E004,
        Code::E005,
        Code::E006,
        Code::W101,
        Code::W102,
        Code::W103,
        Code::W104,
        Code::W105,
        Code::W106,
        Code::W107,
        Code::W108,
        Code::W109,
        Code::W110,
        Code::W111,
        Code::W112,
        Code::W113,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Code::E001 => "E001",
            Code::E002 => "E002",
            Code::E003 => "E003",
            Code::E004 => "E004",
            Code::E005 => "E005",
            Code::E006 => "E006",
            Code::W101 => "W101",
            Code::W102 => "W102",
            Code::W103 => "W103",
            Code::W104 => "W104",
            Code::W105 => "W105",
            Code::W106 => "W106",
            Code::W107 => "W107",
            Code::W108 => "W108",
            Code::W109 => "W109",
            Code::W110 => "W110",
            Code::W111 => "W111",
            Code::W112 => "W112",
            Code::W113 => "W113",
        }
    }

    /// `E...` codes are errors, `W...` codes are warnings.
    pub fn severity(self) -> Severity {
        match self {
            Code::E001 | Code::E002 | Code::E003 | Code::E004 | Code::E005 | Code::E006 => Severity::Error,
            Code::W101
            | Code::W102
            | Code::W103
            | Code::W104
            | Code::W105
            | Code::W106
            | Code::W107
            | Code::W108
            | Code::W109
            | Code::W110
            | Code::W111
            | Code::W112
            | Code::W113 => Severity::Warning,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warning,
    Error,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

/// One finding of the format parser or of `ratchet lint`.
///
/// Rendered as `file:line:col: error[E003]: message` and, when `hint` is
/// set, a second line `  hint: ...`. Field order is the sort order: file,
/// line, column, code.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Diagnostic {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub code: Code,
    /// One line, no trailing period needed, no file position inside.
    pub message: String,
    /// One short line telling the author what to change.
    pub hint: Option<String>,
    /// The rule concerned, when there is one.
    pub rule_id: Option<String>,
}

impl Diagnostic {
    pub fn new(code: Code, file: &str, pos: Pos, message: impl Into<String>) -> Diagnostic {
        Diagnostic {
            file: file.to_owned(),
            line: pos.line,
            col: pos.col,
            code,
            message: message.into(),
            hint: None,
            rule_id: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Diagnostic {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_rule(mut self, rule_id: &str) -> Diagnostic {
        self.rule_id = Some(rule_id.to_owned());
        self
    }

    pub fn severity(&self) -> Severity {
        self.code.severity()
    }

    /// `file:line:col: error[E003]: message`, without the hint line.
    pub fn headline(&self) -> String {
        format!(
            "{}:{}:{}: {}[{}]: {}",
            self.file,
            self.line,
            self.col,
            self.severity().as_str(),
            self.code.as_str(),
            self.message
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn heading(level: u8, text: &str, line: u32) -> Heading {
        Heading { level, text: text.to_owned(), slug: text.to_lowercase(), line }
    }

    fn section(heading: Option<usize>, start_line: u32, end_line: u32, advice_heading: bool) -> Section {
        Section { heading, start_line, end_line, advice_heading }
    }

    #[test]
    fn when_and_codes_round_trip() {
        for w in [When::Run, When::Write, When::Read, When::Tool, When::Commit, When::Finish] {
            assert_eq!(When::parse(w.as_str()), Some(w));
        }
        assert_eq!(When::parse("diff"), Some(When::Commit));
        assert_eq!(When::parse("stop"), None);
        for code in Code::ALL {
            let error = code.as_str().starts_with('E');
            assert_eq!(code.severity() == Severity::Error, error, "{code:?}");
        }
    }

    #[test]
    fn headline_is_compiler_style() {
        let d = Diagnostic::new(Code::E003, "CLAUDE.md", Pos::new(12, 7), "`bad` example is not caught")
            .with_hint("widen `deny`")
            .with_rule("pnpm-only");
        assert_eq!(d.headline(), "CLAUDE.md:12:7: error[E003]: `bad` example is not caught");
        assert_eq!(d.severity(), Severity::Error);
    }

    #[test]
    fn advice_marker_cover() {
        // 1 preamble, 2 "# A", 5 "## B", 8 "## C", 11 "# D"
        let file = SkillFile {
            headings: vec![heading(1, "A", 2), heading(2, "B", 5), heading(2, "C", 8), heading(1, "Notes", 11)],
            sections: vec![
                section(None, 1, 1, false),
                section(Some(0), 2, 4, false),
                section(Some(1), 5, 7, false),
                section(Some(2), 8, 10, false),
                section(Some(3), 11, 12, true),
            ],
            advice_markers: vec![6],
            ..SkillFile::default()
        };
        assert!(!file.is_advice(1, 3), "before the marker");
        assert!(!file.is_advice(2, 5), "same section, above the marker");
        assert!(file.is_advice(2, 7));
        assert!(!file.is_advice(3, 9), "the next heading of the same level ends the cover");
        assert!(file.is_advice(4, 12), "advice heading");

        let whole = SkillFile { advice_markers: vec![1], ..file.clone() };
        assert!(whole.is_advice(1, 3) && whole.is_advice(3, 9), "a preamble marker covers the file");

        let nested = SkillFile { advice_markers: vec![3], ..file };
        assert!(nested.is_advice(2, 6) && nested.is_advice(3, 9), "subsections are covered");
        assert!(!nested.is_advice(4, 12) || nested.sections[4].advice_heading);
    }
}
