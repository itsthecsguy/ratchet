//! Cross-file & repo-marker toolchain contradictions (W106) and duplicate paragraphs (W107).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use ratchet_core::skill::{Code, Diagnostic, Pos, ProseLine, SKILL_FILE_NAME};
use ratchet_syntax::guidance;
use regex::{Regex, RegexBuilder};

use super::facts::RepoFacts;
use super::prose::{col_at, describes_repo, is_specimen};
use super::{is_always_loaded, Group, LintFile};

// ---------------------------------------------------------------------------
// W106: cross-file and repo-marker toolchain contradictions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ToolDomain {
    JsPackageManager,
    PyPackageManager,
    PyTestRunner,
    PyLinter,
    JsLinter,
    JsTestRunner,
}

impl ToolDomain {
    const ALL: [ToolDomain; 6] = [
        ToolDomain::JsPackageManager,
        ToolDomain::PyPackageManager,
        ToolDomain::PyTestRunner,
        ToolDomain::PyLinter,
        ToolDomain::JsLinter,
        ToolDomain::JsTestRunner,
    ];

    fn label(self) -> &'static str {
        match self {
            ToolDomain::JsPackageManager => "package manager",
            ToolDomain::PyPackageManager => "Python package manager",
            ToolDomain::PyTestRunner => "Python test runner",
            ToolDomain::PyLinter => "Python linter",
            ToolDomain::JsLinter => "JS linter",
            ToolDomain::JsTestRunner => "JS test runner",
        }
    }

    fn marker_kind(self) -> &'static str {
        match self {
            ToolDomain::JsPackageManager | ToolDomain::PyPackageManager => "lockfile",
            ToolDomain::PyTestRunner | ToolDomain::PyLinter | ToolDomain::JsLinter | ToolDomain::JsTestRunner => "config",
        }
    }

    fn markers(self) -> &'static [(&'static str, &'static str)] {
        match self {
            ToolDomain::JsPackageManager => &[
                ("pnpm-lock.yaml", "pnpm"),
                ("yarn.lock", "yarn"),
                ("bun.lockb", "bun"),
                ("bun.lock", "bun"),
                ("package-lock.json", "npm"),
            ],
            ToolDomain::PyPackageManager => &[
                ("uv.lock", "uv"),
                ("poetry.lock", "poetry"),
                ("Pipfile.lock", "pipenv"),
            ],
            ToolDomain::PyTestRunner => &[
                ("pytest.ini", "pytest"),
                (".pytest.ini", "pytest"),
                ("conftest.py", "pytest"),
            ],
            ToolDomain::PyLinter => &[
                ("ruff.toml", "ruff"),
                (".ruff.toml", "ruff"),
                (".flake8", "flake8"),
            ],
            ToolDomain::JsLinter => &[
                ("biome.json", "biome"),
                ("biome.jsonc", "biome"),
                ("eslint.config.js", "eslint"),
                ("eslint.config.mjs", "eslint"),
                ("eslint.config.cjs", "eslint"),
                ("eslint.config.ts", "eslint"),
                (".eslintrc", "eslint"),
                (".eslintrc.js", "eslint"),
                (".eslintrc.cjs", "eslint"),
                (".eslintrc.json", "eslint"),
                (".eslintrc.yml", "eslint"),
                (".eslintrc.yaml", "eslint"),
            ],
            ToolDomain::JsTestRunner => &[
                ("vitest.config.ts", "vitest"),
                ("vitest.config.js", "vitest"),
                ("vitest.config.mts", "vitest"),
                ("vitest.config.mjs", "vitest"),
                ("jest.config.ts", "jest"),
                ("jest.config.js", "jest"),
                ("jest.config.cjs", "jest"),
                ("jest.config.mjs", "jest"),
                ("jest.config.json", "jest"),
            ],
        }
    }
}

fn canonical_tool(raw: &str) -> Option<(ToolDomain, &'static str)> {
    match raw.to_ascii_lowercase().as_str() {
        "pnpm" => Some((ToolDomain::JsPackageManager, "pnpm")),
        "yarn" => Some((ToolDomain::JsPackageManager, "yarn")),
        "bun" => Some((ToolDomain::JsPackageManager, "bun")),
        "npm" => Some((ToolDomain::JsPackageManager, "npm")),
        "uv" => Some((ToolDomain::PyPackageManager, "uv")),
        "poetry" => Some((ToolDomain::PyPackageManager, "poetry")),
        "pipenv" => Some((ToolDomain::PyPackageManager, "pipenv")),
        "pip" => Some((ToolDomain::PyPackageManager, "pip")),
        "pytest" => Some((ToolDomain::PyTestRunner, "pytest")),
        "unittest" => Some((ToolDomain::PyTestRunner, "unittest")),
        "ruff" => Some((ToolDomain::PyLinter, "ruff")),
        "flake8" => Some((ToolDomain::PyLinter, "flake8")),
        "biome" => Some((ToolDomain::JsLinter, "biome")),
        "eslint" => Some((ToolDomain::JsLinter, "eslint")),
        "vitest" => Some((ToolDomain::JsTestRunner, "vitest")),
        "jest" => Some((ToolDomain::JsTestRunner, "jest")),
        _ => None,
    }
}

/// Fast ASCII SIMD pre-filter: skips 99%+ of prose lines with zero allocations.
fn tool_mention_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(
            r"(?i)\b(?:pnpm|yarn|bun|npm|uv|poetry|pipenv|pip|pytest|unittest|ruff|flake8|biome|eslint|vitest|jest)\b",
        )
        .unicode(false)
        .build()
        .expect("valid tool mention regex")
    })
}

/// Shared 16-tool alternation factored once per stance regex (instead of 3× across delimiters).
const TOOL_ALT: &str = "pnpm|yarn|bun|npm|uv|poetry|pipenv|pip|pytest|unittest|ruff|flake8|biome|eslint|vitest|jest";

/// Explicit prohibitions: "never use X", "do not run X", "don't use X",
/// "must not use X", "should not use X", "avoid using X". Editors write the
/// apostrophe as U+2019.
fn neg_stance_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(&format!(
            r"(?i)\b(?:(?:never|do\s+not|don(?:'|\u{{2019}})t|must\s+not|mustn(?:'|\u{{2019}})t|should\s+not|shouldn(?:'|\u{{2019}})t)\s+(?:ever\s+)?(?:use|run)|avoid\s+(?:using|running))\s+(?P<delim>`|\*\*)?(?P<tool>{TOOL_ALT})"
        ))
        .unicode(false)
        .build()
        .expect("valid negative stance regex")
    })
}

/// Positive prescriptive verbs: "use X", "prefer X" (strictly filtered by
/// clause-lead, negation, condition, quotation, and boundary guards).
fn pos_stance_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(&format!(
            r"(?i)\b(?P<verb>use|prefer)\s+(?P<delim>`|\*\*)?(?P<tool>{TOOL_ALT})"
        ))
        .unicode(false)
        .build()
        .expect("valid positive stance regex")
    })
}

/// Validates matching closing delimiter (backticks or bold) when an opening
/// delimiter matched; returns `(tool_match, is_bare, match_end)`.
fn match_stance_delim<'a>(s: &str, caps: &regex::Captures<'a>) -> Option<(regex::Match<'a>, bool, usize)> {
    let tool_m = caps.name("tool")?;
    match caps.name("delim").map(|m| m.as_str()) {
        Some("`") => s[tool_m.end()..].starts_with('`').then_some((tool_m, false, tool_m.end() + 1)),
        Some("**") => s[tool_m.end()..].starts_with("**").then_some((tool_m, false, tool_m.end() + 2)),
        _ => Some((tool_m, true, tool_m.end())),
    }
}

/// Comparative continuation right after `prefer <tool>`: `over`, `to`, `instead of`, `rather than`.
fn prefer_over_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(r"(?i)^\s+(?:over|to|instead\s+of|rather\s+than)\b")
            .unicode(false)
            .build()
            .expect("valid prefer-over regex")
    })
}

const STANCE_CONDITIONS: &[&str] = &[
    "if", "when", "whenever", "unless", "whether", "while", "although", "though",
    "because", "since", "where", "until", "before", "after", "assuming", "suppose",
    "that", "which", "who",
];

const STANCE_NEGATIONS: &[&str] = &[
    "never", "not", "don't", "doesn't", "didn't", "mustn't", "shouldn't",
    "can't", "cannot", "won't", "avoid", "stop", "without", "no",
];

const STANCE_HEDGES: &[&str] = &[
    "to", "can", "could", "may", "might", "would", "will", "used", "want", "need",
    "like", "try", "some", "legacy", "old", "previously", "formerly", "optionally",
];

const STANCE_PRESCRIPTIVE_LEADS: &[&str] = &[
    "always", "must", "should", "shall", "please", "strictly", "exclusively", "only",
];

/// Words that open a clause saying where or when the rest of the sentence
/// holds: "For the docs site, use yarn."
const SCOPE_LEADS: &[&str] = &[
    "if", "unless", "whether", "when", "whenever", "while", "where", "for", "in", "inside", "within", "under", "on",
    "at", "from", "during",
];

/// Words of a clause that limits nothing: "In this repository", "For
/// installing packages". One word that is not here, and the clause is taken
/// to name a place.
const UNSCOPED_WORDS: &[&str] = &[
    "a", "an", "the", "this", "our", "your", "all", "any", "every", "each", "whole", "entire", "new", "and", "or",
    "of", "to", "you", "we", "need", "want", "repo", "repository", "project", "codebase", "monorepo", "workspace",
    "code", "everything", "package", "packages", "dependency", "dependencies", "module", "modules", "library",
    "libraries", "manager", "management", "install", "installs", "installing", "installation", "add", "adding",
    "update", "updating", "upgrade", "upgrading", "remove", "removing", "manage", "managing", "run", "running",
    "work", "working", "develop", "developing", "development", "build", "builds", "building", "script", "scripts",
    "command", "commands", "task", "tasks", "test", "tests", "testing", "unit", "lint", "linting", "javascript",
    "typescript", "js", "ts", "node", "python", "general", "consistency", "simplicity", "speed", "now", "times", "doubt",
    "cases", "circumstances", "platforms", "environments", "root", "anything", "node.js", "nodejs",
    "javascript/typescript", "typescript/javascript", "js/ts", "ts/js",
];

/// Clauses that limit nothing, though one of their words alone would.
const UNSCOPED_CLAUSES: &[&str] = &[
    "in short", "in brief", "in summary", "in other words", "in practice", "in any case", "in every case",
    "for reference", "for performance", "for reproducibility",
];

const STANCE_ILLUSTRATIVE: &[&str] = &["e.g.", "for example", "for instance", "such as", "example:"];

/// Strict trailing boundary for bare tool tokens: rejects `pipenv` as `pip`,
/// `uvicorn` as `uv`, `pytest-cov` as `pytest`, `jest.mock` as `jest`,
/// `eslint/rule` as `eslint`.
fn bare_tool_boundary_ok(text: &str, end: usize) -> bool {
    let rest = &text[end..];
    let Some(next) = rest.chars().next() else {
        return true;
    };
    if next.is_ascii_alphanumeric() || matches!(next, '_' | '-' | '/') {
        return false;
    }
    if next == '.' {
        return !rest[1..].chars().next().is_some_and(|c| c.is_ascii_alphanumeric());
    }
    true
}

fn in_quotes(before: &str) -> bool {
    before.chars().filter(|c| matches!(c, '"' | '\u{201c}' | '\u{201d}')).count() % 2 == 1
}

/// Substring of `sentence[..at]` after the last clause delimiter.
pub(super) fn stance_clause_before(sentence: &str, at: usize) -> &str {
    let before = &sentence[..at];
    let start = before
        .rfind([',', ';', ':', '(', ')', '.', '!', '?', '\u{2014}', '\u{2013}'])
        .map(|i| i + before[i..].chars().next().map_or(1, char::len_utf8));
    let start = match (start, before.rfind(" - ")) {
        (Some(a), Some(b)) => a.max(b + 3),
        (Some(a), None) => a,
        (None, Some(b)) => b + 3,
        (None, None) => 0,
    };
    &before[start..]
}

/// Substring of `sentence[at..]` up to the next clause delimiter.
fn stance_clause_after(sentence: &str, at: usize) -> &str {
    let after = &sentence[at..];
    let end = after.find([',', ';', ':', '(', ')', '.', '!', '?', '\u{2014}', '\u{2013}']).unwrap_or(after.len());
    &after[..end]
}

/// The clauses of a sentence that end before a stance, back to the last `;`.
/// The stances are asked about from left to right, so each clause is read
/// once, however many tools a line names.
struct ClausesBefore<'a> {
    sentence: &'a str,
    /// Where the first clause not read yet starts.
    from: usize,
    /// One of them leaves its negation open.
    negated: bool,
    /// One of them names a scope.
    scoped: bool,
}

impl<'a> ClausesBefore<'a> {
    fn new(sentence: &'a str) -> Self {
        ClausesBefore { sentence, from: 0, negated: false, scoped: false }
    }

    /// Reads the clauses that end before `at`, without the unfinished one
    /// `at` is in.
    fn read_to(&mut self, at: usize) {
        while let Some((len, delimiter)) = clause_end(&self.sentence[self.from..at]) {
            let clause = &self.sentence[self.from..self.from + len];
            self.from += len + delimiter.len();
            if delimiter == ";" {
                (self.negated, self.scoped) = (false, false);
                continue;
            }
            let clause = clause.replace('\u{2019}', "'").to_ascii_lowercase();
            let clause = strip_list_and_emphasis(&clause).trim();
            self.negated |= leaves_negation_open(clause);
            self.scoped |= names_a_scope(clause);
        }
    }
}

/// The length of the first clause of `text` and the delimiter that ends it.
fn clause_end(text: &str) -> Option<(usize, &str)> {
    text.char_indices().find_map(|(at, c)| match c {
        ',' | ';' | ':' | '(' | ')' | '\u{2014}' | '\u{2013}' => Some((at, &text[at..at + c.len_utf8()])),
        ' ' if text[at..].starts_with(" - ") => Some((at, &text[at..at + 3])),
        _ => None,
    })
}

/// "Never, under any circumstances, use npm": the clause ends in the
/// negation, which belongs to the verb after the insertion. "Don't guess,
/// use npm" has its own verb.
fn leaves_negation_open(clause: &str) -> bool {
    let clause = clause.strip_suffix(" ever").unwrap_or(clause);
    clause.split_whitespace().next_back().is_some_and(|w| STANCE_NEGATIONS.contains(&w)) || clause.ends_with("no circumstances")
}

/// "For the docs site", "Only in `docs/`", and the label "`docs/`": what
/// the sentence says holds there and not in the whole repository.
fn names_a_scope(clause: &str) -> bool {
    if clause.starts_with('`') && clause.ends_with('`') && clause.contains('/') {
        return true;
    }
    if UNSCOPED_CLAUSES.contains(&clause) {
        return false;
    }
    let mut words = clause.split_whitespace().skip_while(|w| matches!(*w, "only" | "but" | "and"));
    words.next().is_some_and(|w| SCOPE_LEADS.contains(&w))
        && words.any(|w| !UNSCOPED_WORDS.contains(&w.trim_matches(['*', '_', '"', '\''])) && !SCOPE_LEADS.contains(&w))
}

/// Is a stance limited to a part of the repository by the path in `after`,
/// the text it is followed by ("Use npm in `docs/`")?
fn path_follows(after: &str) -> bool {
    after.trim_start().split_once(' ').is_some_and(|(lead, rest)| {
        SCOPE_LEADS.iter().any(|scope| lead.eq_ignore_ascii_case(scope))
            && rest.strip_prefix('`').and_then(|r| r.split('`').next()).is_some_and(|path| path.contains('/'))
    })
}

/// The words of the clause before a stance, in lower case.
fn stance_lead_words(clause_lower: &str) -> Vec<&str> {
    clause_lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '\'').filter(|w| !w.is_empty()).collect()
}

fn strip_list_and_emphasis(raw: &str) -> &str {
    let mut s = raw.trim_start();
    for marker in ["- ", "* ", "+ "] {
        if let Some(rest) = s.strip_prefix(marker) {
            s = rest.trim_start();
            break;
        }
    }
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    if (1..=9).contains(&digits) {
        if let Some(rest) = s[digits..].strip_prefix(". ").or_else(|| s[digits..].strip_prefix(") ")) {
            s = rest.trim_start();
        }
    }
    s.trim_matches(['*', '_', ' '])
}

#[derive(Default)]
struct DomainStance {
    /// Positive preference: `(tool, line, col)` e.g. "Always use pnpm".
    preferred: Option<(&'static str, u32, u32)>,
    /// Explicit bans: `(tool, line, col)` e.g. "Never use npm".
    banned: Vec<(&'static str, u32, u32)>,
}

#[derive(Default)]
pub(super) struct ToolchainStances {
    by_domain: BTreeMap<ToolDomain, DomainStance>,
}

pub(super) fn has_any_domain_marker(root: &Path, facts: &dyn RepoFacts) -> bool {
    ToolDomain::ALL.iter().any(|&domain| unique_domain_marker(root, domain, facts).is_some())
}

pub(super) fn extract_toolchain_stances_from_prose(
    path: &str,
    prose: &[ProseLine],
    include_neg: bool,
) -> ToolchainStances {
    let mut out = ToolchainStances::default();
    let mention_re = tool_mention_re();

    for line in prose {
        if !mention_re.is_match(&line.text) {
            continue;
        }
        let neg_re = include_neg.then(neg_stance_re);
        let pos_re = pos_stance_re();
        let over_re = prefer_over_re();
        let mut from = 0;
        for sentence in guidance::split_sentences(path, &line.text) {
            let Some(found) = line.text[from..].find(&sentence.text) else { continue };
            let start = from + found;
            from = start + sentence.text.len();

            let s = sentence.text.as_str();
            if s.trim_end().ends_with('?') || !mention_re.is_match(s) {
                continue;
            }

            // 1. Explicit negative stances (`banned`) — only needed for cross-file comparisons.
            if let Some(neg_re) = neg_re {
                let mut before = ClausesBefore::new(s);
                for caps in neg_re.captures_iter(s) {
                    let full = caps.get(0).unwrap();
                    let Some((tool_m, is_bare, match_end)) = match_stance_delim(s, &caps) else { continue };
                    if is_bare && !bare_tool_boundary_ok(s, tool_m.end()) {
                        continue;
                    }
                    if in_quotes(&s[..full.start()]) {
                        continue;
                    }
                    let prefix_lower = s[..full.start()].to_ascii_lowercase();
                    if STANCE_ILLUSTRATIVE.iter().any(|p| prefix_lower.contains(p)) {
                        continue;
                    }
                    before.read_to(full.start());
                    if before.scoped || path_follows(&s[match_end..]) {
                        continue;
                    }
                    let before_lower = strip_list_and_emphasis(stance_clause_before(s, full.start())).to_ascii_lowercase();
                    let before_words = stance_lead_words(&before_lower);
                    if before_words.iter().any(|w| STANCE_CONDITIONS.contains(w)) {
                        continue;
                    }
                    let Some((domain, tool)) = canonical_tool(tool_m.as_str()) else { continue };
                    let col = col_at(&line.text, start + tool_m.start());
                    out.by_domain.entry(domain).or_default().banned.push((tool, line.line, col));
                }
            }

            // 2. Clear prescriptive positive stances (`preferred`).
            let sent_lead = strip_list_and_emphasis(s).to_ascii_lowercase();
            if sent_lead.starts_with("if ")
                || sent_lead.starts_with("unless ")
                || sent_lead.starts_with("whether ")
            {
                continue;
            }
            let mut before = ClausesBefore::new(s);
            for caps in pos_re.captures_iter(s) {
                let full = caps.get(0).unwrap();
                let verb = caps.name("verb").map(|m| m.as_str()).unwrap_or("");
                let Some((tool_m, is_bare, match_end)) = match_stance_delim(s, &caps) else { continue };
                if is_bare && !bare_tool_boundary_ok(s, tool_m.end()) {
                    continue;
                }
                if in_quotes(&s[..full.start()]) {
                    continue;
                }
                let prefix_lower = s[..full.start()].to_ascii_lowercase();
                if STANCE_ILLUSTRATIVE.iter().any(|p| prefix_lower.contains(p)) {
                    continue;
                }
                before.read_to(full.start());
                if before.negated || before.scoped || path_follows(&s[match_end..]) {
                    continue;
                }
                let before_lower =
                    strip_list_and_emphasis(stance_clause_before(s, full.start())).to_ascii_lowercase().replace('\u{2019}', "'");
                let before_words = stance_lead_words(&before_lower);
                if before_words.iter().any(|w| STANCE_NEGATIONS.contains(w) || STANCE_CONDITIONS.contains(w)) {
                    continue;
                }

                let prescriptive = if before_words.is_empty() {
                    true
                } else if before_words.iter().any(|w| STANCE_HEDGES.contains(w)) {
                    false
                } else {
                    let last = *before_words.last().unwrap();
                    STANCE_PRESCRIPTIVE_LEADS.contains(&last)
                        || (before_words.len() == 1
                            && matches!(last, "and" | "instead" | "otherwise" | "therefore" | "thus" | "then"))
                        || (verb.eq_ignore_ascii_case("prefer")
                            && over_re.is_match(&s[match_end..])
                            && matches!(before_words.as_slice(), ["we"] | ["you"] | ["agents"] | ["claude"] | ["codex"]))
                };
                if !prescriptive {
                    continue;
                }

                let Some((domain, tool)) = canonical_tool(tool_m.as_str()) else { continue };
                // Biome is commonly used purely as a formatter alongside ESLint as linter.
                if tool == "biome" {
                    let after_lower = stance_clause_after(s, match_end).to_ascii_lowercase();
                    if after_lower.contains("format") && !after_lower.contains("lint") {
                        continue;
                    }
                }
                let col = col_at(&line.text, start + tool_m.start());
                let entry = out.by_domain.entry(domain).or_default();
                if entry.preferred.is_none() {
                    entry.preferred = Some((tool, line.line, col));
                }
            }
        }
    }
    out
}

/// Returns `(marker_file, implied_tool)` for `domain` at repo `root` only when
/// markers for exactly one tool in `domain` exist (zero false positives in
/// hybrid or mid-migration repos).
fn unique_domain_marker(root: &Path, domain: ToolDomain, facts: &dyn RepoFacts) -> Option<(&'static str, &'static str)> {
    let mut found: Option<(&'static str, &'static str)> = None;
    for &(file, tool) in domain.markers() {
        if facts.path_exists(root, file) {
            match found {
                None => found = Some((file, tool)),
                Some((_, prev_tool)) if prev_tool == tool => {}
                Some(_) => return None,
            }
        }
    }
    found
}

/// W106: cross-file and repo-marker contradictions in toolchain guidance
/// (JS & Python package managers, Python test/lint tools, JS test/lint tools).
pub(super) fn check_cross_file_contradictions(
    group: &Group<'_>,
    facts: &dyn RepoFacts,
    stances_by_ptr: &BTreeMap<usize, &ToolchainStances>,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let root = group.files.first().and_then(|f| f.root.as_deref());

    let active_files: Vec<(&LintFile, &ToolchainStances)> = group
        .files
        .iter()
        .copied()
        .filter(|lf| {
            let rel = lf.rel.as_deref().unwrap_or(lf.file.path.as_str());
            !is_specimen(rel) && describes_repo(rel)
        })
        .filter_map(|lf| stances_by_ptr.get(&(lf as *const LintFile as usize)).map(|&s| (lf, s)))
        .collect();

    for domain in ToolDomain::ALL {
        let domain_stances: Vec<(&LintFile, &DomainStance)> = active_files
            .iter()
            .filter_map(|&(lf, all)| all.by_domain.get(&domain).map(|ds| (lf, ds)))
            .collect();
        if domain_stances.is_empty() {
            continue;
        }
        let all_preferred: Vec<(&str, &'static str, u32)> = domain_stances
            .iter()
            .filter_map(|(lf, ds)| ds.preferred.map(|(tool, line, _)| (lf.file.path.as_str(), tool, line)))
            .collect();
        let repo_marker = if !all_preferred.is_empty() {
            root.and_then(|r| unique_domain_marker(r, domain, facts))
        } else {
            None
        };

        let mut first_preferred: Option<(&str, &'static str, u32)> = None;
        for &(lf, stance) in &domain_stances {
            if let Some((tool, line, col)) = stance.preferred {
                if let Some((marker, marker_tool)) = repo_marker {
                    if tool != marker_tool {
                        out.push(
                            Diagnostic::new(
                                Code::W106,
                                &lf.file.path,
                                Pos::new(line, col),
                                format!("contradiction: `{}` says to use `{tool}`, but `{marker}` implies `{marker_tool}`", lf.file.path),
                            )
                            .with_hint(format!(
                                "update `{}` to use `{marker_tool}` or remove the stale {} `{marker}`",
                                lf.file.path,
                                domain.marker_kind()
                            )),
                        );
                    }
                }
                match first_preferred {
                    None => first_preferred = Some((lf.file.path.as_str(), tool, line)),
                    Some((other_file, other_tool, other_line)) if other_tool != tool => {
                        out.push(
                            Diagnostic::new(
                                Code::W106,
                                &lf.file.path,
                                Pos::new(line, col),
                                format!("contradiction: `{}` says to use `{tool}`, but `{other_file}:{other_line}` says `{other_tool}`", lf.file.path),
                            )
                            .with_hint(format!(
                                "align {} guidance across `{other_file}` and `{}`",
                                domain.label(),
                                lf.file.path
                            )),
                        );
                    }
                    _ => {}
                }
            }
            for &(banned_tool, line, col) in &stance.banned {
                if let Some(&(other_file, _, other_line)) = all_preferred
                    .iter()
                    .find(|&&(f, tool, _)| tool == banned_tool && f != lf.file.path)
                {
                    out.push(
                        Diagnostic::new(
                            Code::W106,
                            &lf.file.path,
                            Pos::new(line, col),
                            format!("contradiction: `{}` forbids `{banned_tool}`, but `{other_file}:{other_line}` says to use it", lf.file.path),
                        )
                        .with_hint(format!(
                            "reconcile {} guidance between `{other_file}` and `{}`",
                            domain.label(),
                            lf.file.path
                        )),
                    );
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// W107: exact duplicate instruction paragraphs across guidance files
// ---------------------------------------------------------------------------

/// Minimum normalized length and word count for a paragraph to be flagged as
/// an exact cross-file duplicate (avoids flagging trivial boilerplate).
const MIN_DUP_PARAGRAPH_CHARS: usize = 60;
const MIN_DUP_PARAGRAPH_WORDS: usize = 10;

/// Extracts `(first_line, normalized_text)` paragraphs from precomputed prose lines.
pub(super) fn prose_paragraphs_from_prose(prose: &[ProseLine]) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let mut start_line: u32 = 0;
    let mut prev_line: u32 = 0;
    let mut prev_section: usize = usize::MAX;

    let flush = |start: u32, lines: &mut Vec<&str>, out: &mut Vec<(u32, String)>| {
        if lines.is_empty() {
            return;
        }
        let approx_len: usize = lines.iter().map(|l| l.len() + 1).sum();
        if approx_len < MIN_DUP_PARAGRAPH_CHARS {
            lines.clear();
            return;
        }
        let mut norm = String::with_capacity(approx_len);
        let mut words = 0usize;
        for line in lines.iter() {
            for word in line.split_whitespace() {
                if !norm.is_empty() {
                    norm.push(' ');
                }
                norm.push_str(word);
                words += 1;
            }
        }
        if norm.len() >= MIN_DUP_PARAGRAPH_CHARS && words >= MIN_DUP_PARAGRAPH_WORDS {
            out.push((start, norm));
        }
        lines.clear();
    };

    for line in prose {
        let contiguous = !current.is_empty() && line.section == prev_section && line.line == prev_line + 1;
        if !contiguous {
            flush(start_line, &mut current, &mut out);
            start_line = line.line;
        }
        current.push(line.text.trim());
        prev_line = line.line;
        prev_section = line.section;
    }
    flush(start_line, &mut current, &mut out);
    out
}

/// True when `a` and `b` are a skill's `SKILL.md` and its own sibling `AGENTS.md`
/// in the exact same directory.
fn is_skill_sibling_agents(a: &str, b: &str) -> bool {
    let (dir_a, name_a) = a.rsplit_once('/').unwrap_or(("", a));
    let (dir_b, name_b) = b.rsplit_once('/').unwrap_or(("", b));
    dir_a == dir_b
        && ((name_a == SKILL_FILE_NAME && name_b == "AGENTS.md")
            || (name_a == "AGENTS.md" && name_b == SKILL_FILE_NAME))
}

/// W107: exact duplicate instruction paragraphs across guidance files where at
/// least one file is always-loaded, or a skill's `SKILL.md` duplicates its own
/// sibling `AGENTS.md`. One diagnostic for each pair of files, at the first
/// paragraph they share: a `CLAUDE.md` kept as a copy of `AGENTS.md` is one
/// finding, not one for every paragraph.
pub(super) fn check_duplicate_paragraphs(group: &Group<'_>, paras_by_ptr: &BTreeMap<usize, &[(u32, String)]>) -> Vec<Diagnostic> {
    if group.files.len() < 2 {
        return Vec::new();
    }
    // A paragraph -> (file, always loaded, line).
    let mut seen: BTreeMap<&str, Vec<(&str, bool, u32)>> = BTreeMap::new();
    // (file, the file it repeats) -> (line here, line there, paragraphs).
    let mut pairs: BTreeMap<(&str, &str), (u32, u32, usize)> = BTreeMap::new();
    for lf in &group.files {
        if lf.rel.as_deref().is_some_and(is_specimen) {
            continue;
        }
        let Some(&paras) = paras_by_ptr.get(&(*lf as *const LintFile as usize)) else { continue };
        let cur_path = lf.file.path.as_str();
        let cur_always = is_always_loaded(lf);
        for (line, para) in paras {
            let entry = seen.entry(para.as_str()).or_default();
            if let Some(&(other_file, _, other_line)) = entry.iter().find(|&&(other_file, other_always, _)| {
                other_file != cur_path
                    && (cur_always || other_always || is_skill_sibling_agents(cur_path, other_file))
            }) {
                pairs.entry((cur_path, other_file)).or_insert((*line, other_line, 0)).2 += 1;
            }
            entry.push((cur_path, cur_always, *line));
        }
    }
    pairs
        .into_iter()
        .map(|((cur_path, other_file), (line, other_line, count))| {
            let message = if count == 1 {
                format!("duplicate instruction paragraph (also in {other_file}:{other_line})")
            } else {
                format!("{count} instruction paragraphs repeat {other_file} (the first is at {other_file}:{other_line})")
            };
            let d = Diagnostic::new(Code::W107, cur_path, Pos::new(line, 1), message);
            // Claude Code reads `@path` lines of CLAUDE.md as imports.
            match (cur_path.rsplit_once('/').unwrap_or(("", cur_path)), other_file.rsplit_once('/').unwrap_or(("", other_file))) {
                ((dir, "CLAUDE.md"), (other_dir, "AGENTS.md")) if dir == other_dir => {
                    d.with_hint("keep them in AGENTS.md and put the line `@AGENTS.md` in CLAUDE.md, so the two cannot drift apart")
                }
                _ => d,
            }
        })
        .collect()
}
