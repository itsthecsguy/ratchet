//! Artifact rules: line patterns and diff predicates over changed lines.
//! Pure: the change set is provided by `ratchet-io`.

use std::collections::BTreeMap;

use regex::Regex;

use crate::glob::{strip_dot_slash, FastGlob, GlobSet};
use crate::render::{render_template, sanitize, truncate_bytes};
use crate::types::{
    sort_findings, ArtifactCheck, ChangeSet, DiffCheck, DiffFixture, FileChange, FileStatus, Finding, Kind,
    Level, Plan, Rule, Scope,
};

/// Longest `Finding::observed` text of a line finding.
const MAX_OBSERVED_BYTES: usize = 160;

/// Compiles globs with `literal_separator(true)`; invalid globs are dropped
/// (they match nothing).
pub(crate) fn compile_globs(globs: &[String]) -> GlobSet {
    GlobSet::compile_lossy(globs)
}

fn normalise(path: &str) -> &str {
    strip_dot_slash(path)
}

/// A precompiled `Scope` matcher ready for repeated checks across many paths.
#[derive(Debug, Clone)]
pub struct ScopeMatcher {
    /// `None` when `paths` is empty: every path is included.
    include: Option<GlobSet>,
    exclude: GlobSet,
}

impl ScopeMatcher {
    pub fn new(paths: &[String], exclude: &[String]) -> ScopeMatcher {
        ScopeMatcher {
            include: if paths.is_empty() { None } else { Some(compile_globs(paths)) },
            exclude: compile_globs(exclude),
        }
    }

    /// Precompiles `scope` for repeated matching across multiple paths.
    pub fn from_scope(scope: &Scope) -> ScopeMatcher {
        ScopeMatcher::new(&scope.paths, &scope.exclude)
    }

    pub fn matches(&self, path: &str) -> bool {
        let path = normalise(path);
        self.include.as_ref().is_none_or(|set| set.is_match(path)) && !self.exclude.is_match(path)
    }
}

/// True when the repo-relative `path` is inside `scope`: matches any
/// `paths` glob (or `paths` is empty) and no `exclude` glob. Globs use
/// `literal_separator(true)`; an invalid glob matches nothing.
///
/// Short-circuits on include/exclude patterns without precompiling unused
/// globs; use [`ScopeMatcher::from_scope`] when checking many files against
/// the same scope.
pub fn scope_matches(scope: &Scope, path: &str) -> bool {
    let path = normalise(path);
    let included = scope.paths.is_empty() || scope.paths.iter().any(|g| FastGlob::matches_pattern(g, path));
    included && !scope.exclude.iter().any(|g| FastGlob::matches_pattern(g, path))
}

/// True when `path` matches any of `globs` (same glob semantics as
/// `scope_matches`; an empty list matches nothing).
pub fn any_glob_matches(globs: &[String], path: &str) -> bool {
    let path = normalise(path);
    globs.iter().any(|g| FastGlob::matches_pattern(g, path))
}

/// Extensions of languages where a line that starts with `#` is code: the C
/// preprocessor and its kind, a private field of JavaScript, an id selector
/// of CSS, a heading of Markdown.
const HASH_IS_CODE: &[&str] = &[
    "astro", "c", "cc", "cjs", "cpp", "cs", "css", "cts", "cxx", "dart", "fs", "fsx", "go", "h", "hh", "hpp", "htm", "html", "hxx",
    "java", "js", "jsx", "kt", "kts", "less", "m", "markdown", "md", "mdx", "mjs", "mm", "mts", "rs", "scala", "scss", "svelte",
    "swift", "ts", "tsx", "vue",
];

/// True when `#` starts a comment in the file at `path`, by its extension:
/// also for one that is not known, such as `Makefile`.
fn hash_comments(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    !name.rsplit_once('.').is_some_and(|(_, ext)| HASH_IS_CODE.iter().any(|known| known.eq_ignore_ascii_case(ext)))
}

/// `hash_comments` for an example, which has no path: false when every glob
/// of the rule's scope ends in an extension where `#` is code
/// (`**/*.ts`, `src/**/*.{js,ts}`).
fn hash_comments_in(scope: &Scope) -> bool {
    let is_code = |glob: &String| match glob.rsplit_once(".{").and_then(|(_, list)| list.strip_suffix('}')) {
        Some(list) => list.split(',').all(|ext| !hash_comments(&format!("x.{ext}"))),
        None => !hash_comments(glob),
    };
    scope.paths.is_empty() || !scope.paths.iter().all(is_code)
}

/// True when `line` is a pure comment line: `//`, `/*`, `*`, a `#!` line,
/// or, where `#` starts a comment (`hash`), `#` (excluding Rust attributes
/// `#[` / `#![`).
fn is_comment_line(line: &str, hash: bool) -> bool {
    let t = line.trim_start();
    t.starts_with("//")
        || t.starts_with("/*")
        || t == "*"
        || t.starts_with("* ")
        || t.starts_with("*\t")
        || t.starts_with("*/")
        || (t.starts_with('#') && (hash || t.starts_with("#!")) && !t.starts_with("#[") && !t.starts_with("#!["))
}

/// True when a line-check regex targets comment syntax or comment-resident
/// directives (suppressions, TODO/FIXME markers, pragmas). When false, pure
/// comment lines are skipped so code-symbol rules do not fire on doc comments.
pub fn pattern_targets_comments(pattern: &str) -> bool {
    let lower = pattern.to_ascii_lowercase();
    [
        "ts-ignore",
        "ts-expect-error",
        "ts-nocheck",
        "eslint-disable",
        "biome-ignore",
        "prettier-ignore",
        "noqa",
        "type:",
        "ignore",
        "nolint",
        "allow",
        "todo",
        "fixme",
        "hack",
        "xxx",
        "pragma",
        "pylint",
        "mypy",
        "rubocop",
        "shellcheck",
        "clippy",
        "suppress",
        "comment",
        "//",
        "/*",
        "#",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// True when the artifact LINE rule's pattern matches `text` (one line or a
/// multi-line snippet tested line by line). False for other rules or an
/// invalid regex. Pure comment lines are skipped unless the rule's pattern
/// targets comment syntax/directives. Used by `ratchet test` for `valid` /
/// `invalid` snippets.
pub fn line_rule_matches(rule: &Rule, text: &str) -> bool {
    LineMatcher::new(rule).is_some_and(|m| m.matches(text))
}

/// `line_rule_matches` for many texts: the pattern is compiled once.
pub struct LineMatcher {
    re: Regex,
    skip_comments: bool,
    /// `#` starts a comment in the files of the rule.
    hash: bool,
}

impl LineMatcher {
    /// `None` for a rule that is not an artifact LINE rule, or whose
    /// pattern does not compile: it matches nothing.
    pub fn new(rule: &Rule) -> Option<LineMatcher> {
        let Some(ArtifactCheck::Line(check)) = rule.artifact() else { return None };
        let re = Regex::new(&check.pattern).ok()?;
        Some(LineMatcher { re, skip_comments: !pattern_targets_comments(&check.pattern), hash: hash_comments_in(&rule.scope) })
    }

    /// True when a line of `text` matches.
    pub fn matches(&self, text: &str) -> bool {
        text.lines().any(|line| {
            let line = line.trim_end_matches('\r');
            (!self.skip_comments || !is_comment_line(line, self.hash)) && self.re.is_match(line)
        })
    }
}

/// The paths of one changed file that violate a diff predicate.
fn diff_hits<'a>(check: &DiffCheck, scope: &ScopeMatcher, file: &'a FileChange) -> Vec<&'a str> {
    let mut hits = Vec::new();
    if check.modified_or_deleted {
        match file.status {
            FileStatus::Modified | FileStatus::Deleted => {
                if scope.matches(&file.path) {
                    hits.push(file.path.as_str());
                }
            }
            FileStatus::Renamed => {
                if let Some(old) = file.old_path.as_deref().filter(|old| scope.matches(old)) {
                    hits.push(old);
                }
            }
            FileStatus::Added | FileStatus::Untracked => {}
        }
    }
    if check.added
        && matches!(file.status, FileStatus::Added | FileStatus::Untracked | FileStatus::Renamed)
        && scope.matches(&file.path)
        && !hits.contains(&file.path.as_str())
    {
        hits.push(file.path.as_str());
    }
    hits
}

/// True when the artifact DIFF rule reports a finding for the fixture (so
/// `Expect::Fail` is expected). Paths in `modified`/`deleted` exist at base;
/// `added` are new files. Used by `ratchet test`.
pub fn diff_rule_fails(rule: &Rule, fixture: &DiffFixture) -> bool {
    let Some(ArtifactCheck::Diff(check)) = rule.artifact() else { return false };
    let scope = ScopeMatcher::new(&rule.scope.paths, &rule.scope.exclude);
    let file = |path: &String, status: FileStatus| FileChange {
        path: path.clone(),
        status,
        old_path: None,
        lines: Vec::new(),
        change_hash: String::new(),
        pre_session: false,
        binary: false,
    };
    fixture
        .modified
        .iter()
        .map(|p| file(p, FileStatus::Modified))
        .chain(fixture.deleted.iter().map(|p| file(p, FileStatus::Deleted)))
        .chain(fixture.added.iter().map(|p| file(p, FileStatus::Added)))
        .any(|f| !diff_hits(check, &scope, &f).is_empty())
}

fn finding(rule: &Rule, path: &str, line: Option<u32>, observed: Option<String>, pre_session: bool) -> Finding {
    let mut vars: BTreeMap<&str, String> = BTreeMap::new();
    vars.insert("file", path.to_owned());
    if let Some(n) = line {
        vars.insert("line", n.to_string());
    }
    Finding {
        rule_id: rule.id.clone(),
        kind: Kind::Artifact,
        level: if pre_session { rule.level.min(Level::Warn) } else { rule.level },
        message: render_template(&rule.message, &vars),
        fix: rule.fix.as_deref().map(|fix| render_template(fix, &vars)),
        source: rule.from.source.clone(),
        source_line: rule.from.line,
        quote: rule.from.quote.clone(),
        path: Some(path.to_owned()),
        line,
        observed,
        heuristic: pre_session,
        hidden_write: false,
    }
}

#[derive(Clone)]
struct LinePattern {
    re: Regex,
    skip_comments: bool,
}

impl LinePattern {
    /// True when the changed line `text` is a finding. `comment` says whether
    /// it is a comment line.
    fn finds(&self, text: &str, comment: impl FnOnce() -> bool) -> bool {
        (!self.skip_comments || !comment()) && self.re.is_match(text)
    }
}

#[derive(Clone)]
enum CompiledCheck {
    Line(LinePattern),
    Diff(DiffCheck),
}

/// The line rules that read one file: see [`CompiledArtifactSet::line_filter`].
#[derive(Clone)]
pub struct LineFilter<'a> {
    set: &'a CompiledArtifactSet,
    /// The place of each rule in the set.
    rules: Vec<usize>,
    hash: bool,
}

impl LineFilter<'_> {
    /// Leaves of `lines`, changed lines of the file whose text `text` gives,
    /// those [`CompiledArtifactSet::evaluate_files`] has a finding for. One
    /// rule after the other goes over all of them: with many rules, taking
    /// turns at every line is slower.
    pub fn retain_found<T>(&self, lines: &mut Vec<T>, text: impl Fn(&T) -> &str) {
        // Of each line: whether it is a comment, and whether it is found.
        let mut state: Vec<(bool, bool)> = lines.iter().map(|line| (is_comment_line(text(line), self.hash), false)).collect();
        for i in &self.rules {
            let CompiledCheck::Line(pattern) = &self.set.rules[*i].check else { continue };
            for (line, (comment, found)) in lines.iter().zip(&mut state).filter(|(_, (_, found))| !found) {
                *found = pattern.finds(text(line), || *comment);
            }
        }
        let mut state = state.into_iter();
        lines.retain(|_| state.next().is_none_or(|(_, found)| found));
    }

    /// The same filter with the rules of `clone`, a clone of its set: threads
    /// that share a `Regex` wait for each other.
    pub fn on_clone<'b>(&self, clone: &'b CompiledArtifactSet) -> LineFilter<'b> {
        LineFilter { set: clone, rules: self.rules.clone(), hash: self.hash }
    }
}

#[derive(Clone)]
struct CompiledArtifactRule {
    rule: Rule,
    scope: ScopeMatcher,
    check: CompiledCheck,
}

/// Precompiled artifact rules (line regexes, diff checks, and scope `GlobSet`s)
/// ready for repeated evaluation across many commits without recompiling.
#[derive(Clone)]
pub struct CompiledArtifactSet {
    rules: Vec<CompiledArtifactRule>,
}

impl CompiledArtifactSet {
    /// Compiles every supported artifact rule in `plan` once.
    pub fn new(plan: &Plan) -> CompiledArtifactSet {
        let mut rules = Vec::new();
        for rule in plan.rules_of(Kind::Artifact) {
            let scope = ScopeMatcher::new(&rule.scope.paths, &rule.scope.exclude);
            match rule.artifact() {
                Some(ArtifactCheck::Line(check)) => {
                    let Ok(re) = Regex::new(&check.pattern) else { continue };
                    let skip_comments = !pattern_targets_comments(&check.pattern);
                    rules.push(CompiledArtifactRule {
                        rule: rule.clone(),
                        scope,
                        check: CompiledCheck::Line(LinePattern { re, skip_comments }),
                    });
                }
                Some(ArtifactCheck::Diff(check)) => {
                    rules.push(CompiledArtifactRule {
                        rule: rule.clone(),
                        scope,
                        check: CompiledCheck::Diff(check.clone()),
                    });
                }
                Some(ArtifactCheck::Command(_) | ArtifactCheck::Unsupported { .. }) | None => {}
            }
        }
        CompiledArtifactSet { rules }
    }

    /// True when no supported artifact rules were compiled.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    fn line_scopes(&self) -> impl Iterator<Item = &ScopeMatcher> {
        self.rules.iter().filter(|r| matches!(r.check, CompiledCheck::Line(_))).map(|r| &r.scope)
    }

    /// True when a rule reads the added lines of files, not only which files
    /// changed and how.
    pub fn reads_lines(&self) -> bool {
        self.line_scopes().next().is_some()
    }

    /// True when a line rule without `scope.paths` reads every changed file.
    pub fn reads_lines_everywhere(&self) -> bool {
        self.line_scopes().any(|scope| scope.include.is_none())
    }

    /// True when a line rule reads the added lines of the file at `path`.
    /// `FileChange::lines` of any other file is not looked at.
    pub fn reads_lines_of(&self, path: &str) -> bool {
        self.line_scopes().any(|scope| scope.matches(path))
    }

    /// The line rules that read the file at `path`, for a caller that keeps
    /// of its changed lines only those with a finding: `evaluate_files` says
    /// the same of these as of all of them. `None` when no line rule reads
    /// the file.
    pub fn line_filter(&self, path: &str) -> Option<LineFilter<'_>> {
        let reads = |r: &CompiledArtifactRule| matches!(r.check, CompiledCheck::Line(_)) && r.scope.matches(path);
        let rules: Vec<usize> = self.rules.iter().enumerate().filter(|(_, r)| reads(r)).map(|(i, _)| i).collect();
        (!rules.is_empty()).then(|| LineFilter { set: self, rules, hash: hash_comments(path) })
    }

    /// True when some line rule has no scope at all, and so reads every file.
    pub fn reads_every_file(&self) -> bool {
        self.line_scopes().any(|scope| scope.include.is_none() && scope.exclude.is_empty())
    }

    /// Evaluates all precompiled artifact rules against `files`.
    /// Produces the same sorted findings as [`evaluate_artifacts`].
    pub fn evaluate_files(&self, files: &[FileChange]) -> Vec<Finding> {
        let mut out = Vec::new();
        if files.is_empty() || self.rules.is_empty() {
            return out;
        }
        for entry in &self.rules {
            match &entry.check {
                CompiledCheck::Line(pattern) => {
                    for file in files {
                        if file.lines.is_empty()
                            || file.binary
                            || file.status == FileStatus::Deleted
                            || !entry.scope.matches(&file.path)
                        {
                            continue;
                        }
                        let hash = hash_comments(&file.path);
                        for line in file.lines.iter().filter(|l| pattern.finds(&l.text, || is_comment_line(&l.text, hash))) {
                            let observed = truncate_bytes(&sanitize(&line.text), MAX_OBSERVED_BYTES);
                            out.push(finding(&entry.rule, &file.path, Some(line.line), Some(observed), file.pre_session));
                        }
                    }
                }
                CompiledCheck::Diff(check) => {
                    for file in files {
                        for path in diff_hits(check, &entry.scope, file) {
                            let observed = Some(file.status.as_str().to_owned());
                            out.push(finding(&entry.rule, path, None, observed, file.pre_session));
                        }
                    }
                }
            }
        }
        sort_findings(&mut out);
        out
    }

    /// Convenience wrapper around [`Self::evaluate_files`] for a [`ChangeSet`].
    pub fn evaluate_changes(&self, changes: &ChangeSet) -> Vec<Finding> {
        self.evaluate_files(&changes.files)
    }
}

/// Evaluates every supported artifact rule (line and diff, all levels)
/// over the changed files.
///
/// - line: one finding per matching changed line of an in-scope, non-binary,
///   non-deleted file (`path`, `line`, `observed` = the line text, truncated);
///   pure comment lines are skipped unless the rule's pattern targets comment
///   syntax/directives;
/// - diff: one finding per in-scope file violating the predicate (see
///   `DiffCheck`); a rename counts as deleting `old_path`;
/// - a finding in a `pre_session` file is capped at `warn` and marked
///   `heuristic`;
/// - `{{file}}` and `{{line}}` are filled in `message` and `fix`;
/// - unsupported check types and rules that fail to compile are skipped.
///
/// Sorted with `sort_findings`.
pub fn evaluate_artifacts(plan: &Plan, changes: &ChangeSet) -> Vec<Finding> {
    let mut out = Vec::new();
    if changes.files.is_empty() {
        return out;
    }
    for rule in plan.rules_of(Kind::Artifact) {
        let scope = ScopeMatcher::new(&rule.scope.paths, &rule.scope.exclude);
        match rule.artifact() {
            Some(ArtifactCheck::Line(check)) => {
                let Ok(re) = Regex::new(&check.pattern) else { continue };
                let skip_comments = !pattern_targets_comments(&check.pattern);
                for file in &changes.files {
                    if file.binary || file.status == FileStatus::Deleted || !scope.matches(&file.path) {
                        continue;
                    }
                    let hash = hash_comments(&file.path);
                    for line in file
                        .lines
                        .iter()
                        .filter(|l| (!skip_comments || !is_comment_line(&l.text, hash)) && re.is_match(&l.text))
                    {
                        let observed = truncate_bytes(&sanitize(&line.text), MAX_OBSERVED_BYTES);
                        out.push(finding(rule, &file.path, Some(line.line), Some(observed), file.pre_session));
                    }
                }
            }
            Some(ArtifactCheck::Diff(check)) => {
                for file in &changes.files {
                    for path in diff_hits(check, &scope, file) {
                        let observed = Some(file.status.as_str().to_owned());
                        out.push(finding(rule, path, None, observed, file.pre_session));
                    }
                }
            }
            Some(ArtifactCheck::Command(_) | ArtifactCheck::Unsupported { .. }) | None => {}
        }
    }
    sort_findings(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ChangedLine, Expect, Fixtures, LineCheck, Provenance, RuleSpec};

    fn rule(id: &str, level: Level, paths: &[&str], exclude: &[&str], check: ArtifactCheck) -> Rule {
        Rule {
            id: id.into(),
            kind: Kind::Artifact,
            level,
            from: Provenance { source: "SKILL.md".into(), quote: "q".into(), line: Some(3) },
            scope: Scope {
                paths: paths.iter().map(|s| s.to_string()).collect(),
                exclude: exclude.iter().map(|s| s.to_string()).collect(),
            },
            message: "{{file}}:{{line}} is wrong.".into(),
            fix: Some("fix {{file}}".into()),
            spec: RuleSpec::Artifact(check),
            tests: Fixtures::None,
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: crate::types::OpaquePolicy::Allow,
            locked: false,
        }
    }

    fn line_rule(id: &str, level: Level, paths: &[&str], pattern: &str) -> Rule {
        rule(id, level, paths, &[], ArtifactCheck::Line(LineCheck { pattern: pattern.into() }))
    }

    fn file(path: &str, status: FileStatus, lines: &[(u32, &str)]) -> FileChange {
        FileChange {
            path: path.into(),
            status,
            old_path: None,
            lines: lines.iter().map(|(n, t)| ChangedLine { line: *n, text: t.to_string() }).collect(),
            change_hash: "h".into(),
            pre_session: false,
            binary: false,
        }
    }

    fn plan(rules: Vec<Rule>) -> Plan {
        Plan { version: 1, rules, source_hash: String::new(), replaces_personal: false }
    }

    #[test]
    fn scope_globs() {
        let scope = Scope { paths: vec!["services/**/src/**/*.ts".into()], exclude: vec!["**/*.test.ts".into()] };
        assert!(scope_matches(&scope, "services/billing/src/invoice.ts"));
        assert!(scope_matches(&scope, "./services/billing/src/deep/invoice.ts"));
        assert!(!scope_matches(&scope, "services/billing/src/invoice.test.ts"));
        assert!(!scope_matches(&scope, "web/src/a.ts"));
        assert!(scope_matches(&Scope::default(), "anything/at/all"));
        // `*` never crosses `/`.
        let one = Scope { paths: vec!["services/*/migrations/*.sql".into()], exclude: vec![] };
        assert!(scope_matches(&one, "services/api/migrations/0007_users.sql"));
        assert!(!scope_matches(&one, "services/api/x/migrations/0007_users.sql"));
        // An invalid glob matches nothing.
        let bad = Scope { paths: vec!["a/[".into()], exclude: vec![] };
        assert!(!scope_matches(&bad, "a/["));
        assert!(any_glob_matches(&["**/*.{ts,tsx}".into()], "a/b.tsx"));
        assert!(any_glob_matches(&["**/*.{ts,tsx}".into()], "b.ts"));
        assert!(!any_glob_matches(&[], "b.ts"));
    }

    #[test]
    fn line_rule_snippets() {
        let r = line_rule("no-mock", Level::Warn, &[], r"\b(vi|jest)\.mock\(");
        assert!(line_rule_matches(&r, "vi.mock('./db')"));
        assert!(line_rule_matches(&r, "const a = 1;\n  jest.mock('x')\r\n"));
        assert!(!line_rule_matches(&r, "const db = new FakeDb()"));
        let broken = line_rule("broken", Level::Warn, &[], "(");
        assert!(!line_rule_matches(&broken, "("));
    }

    #[test]
    fn line_findings_are_scoped_sorted_and_rendered() {
        let p = plan(vec![
            line_rule("b-rule", Level::Warn, &["src/**/*.ts"], "TODO"),
            line_rule("a-rule", Level::Enforce, &["src/**/*.ts"], "console\\.log"),
        ]);
        let mut binary = file("src/c.ts", FileStatus::Modified, &[(1, "TODO")]);
        binary.binary = true;
        let changes = ChangeSet {
            base: "b".into(),
            head: "h".into(),
            files: vec![
                file("src/b.ts", FileStatus::Modified, &[(9, "console.log(1) // TODO"), (2, "console.log(2)")]),
                file("src/a.ts", FileStatus::Untracked, &[(1, "// TODO later")]),
                file("docs/a.ts", FileStatus::Modified, &[(1, "TODO console.log")]),
                file("src/gone.ts", FileStatus::Deleted, &[(1, "TODO")]),
                binary,
            ],
        };
        let found = evaluate_artifacts(&p, &changes);
        let keys: Vec<(&str, &str, u32)> =
            found.iter().map(|f| (f.rule_id.as_str(), f.path.as_deref().unwrap(), f.line.unwrap())).collect();
        assert_eq!(
            keys,
            vec![("a-rule", "src/b.ts", 2), ("a-rule", "src/b.ts", 9), ("b-rule", "src/a.ts", 1), ("b-rule", "src/b.ts", 9)]
        );
        assert_eq!(found[0].message, "src/b.ts:2 is wrong.");
        assert_eq!(found[0].fix.as_deref(), Some("fix src/b.ts"));
        assert_eq!(found[0].observed.as_deref(), Some("console.log(2)"));
        assert_eq!((found[0].source.as_str(), found[0].source_line), ("SKILL.md", Some(3)));
        assert_eq!(evaluate_artifacts(&p, &changes), found);
    }

    /// The filter of a file and the evaluation agree on every line.
    #[test]
    fn a_line_filter_finds_what_the_rules_find() {
        let set = CompiledArtifactSet::new(&plan(vec![
            line_rule("log", Level::Warn, &["src/**"], "console\\.log"),
            line_rule("todo", Level::Warn, &["src/**/*.py", "docs/**"], "TODO"),
            rule("names", Level::Warn, &[], &[], ArtifactCheck::Diff(DiffCheck { added: true, ..DiffCheck::default() })),
        ]));
        let texts = ["console.log(1)", "// console.log(1)", "# console.log(1)", "#[console.log]", "# TODO", "* TODO", "a", ""];
        for path in ["src/a.ts", "./src/a.ts", "src/a.py", "docs/a.md", "docs/Makefile"] {
            let filter = set.line_filter(path).unwrap();
            let mut kept = texts.to_vec();
            filter.retain_found(&mut kept, |text| text);
            let found = |text: &str| !set.evaluate_files(&[file(path, FileStatus::Modified, &[(1, text)])]).is_empty();
            assert_eq!(kept, texts.into_iter().filter(|text| found(text)).collect::<Vec<_>>(), "{path}");
        }
        assert!(set.line_filter("lib/a.ts").is_none());
        assert_eq!(set.clone().evaluate_files(&[file("src/a.ts", FileStatus::Added, &[(1, texts[0])])]).len(), 2);
    }

    #[test]
    fn pre_session_files_are_capped_at_warn() {
        let p = plan(vec![line_rule("r", Level::Enforce, &[], "x")]);
        let mut old = file("a.ts", FileStatus::Modified, &[(1, "x")]);
        old.pre_session = true;
        let found = evaluate_artifacts(&p, &ChangeSet { files: vec![old], ..ChangeSet::default() });
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].level, Level::Warn);
        assert!(found[0].heuristic);
    }

    #[test]
    fn diff_rules() {
        let append_only = rule(
            "migrations-append-only",
            Level::Enforce,
            &["services/*/migrations/*.sql"],
            &[],
            ArtifactCheck::Diff(DiffCheck { modified_or_deleted: true, added: false, existed_at: None }),
        );
        let one_lockfile = rule(
            "one-lockfile",
            Level::Enforce,
            &["**/package-lock.json", "**/yarn.lock"],
            &[],
            ArtifactCheck::Diff(DiffCheck { modified_or_deleted: false, added: true, existed_at: None }),
        );
        let mut renamed = file("services/api/migrations/0009_new.sql", FileStatus::Renamed, &[]);
        renamed.old_path = Some("services/api/migrations/0003_old.sql".into());
        let changes = ChangeSet {
            base: "b".into(),
            head: "h".into(),
            files: vec![
                file("package-lock.json", FileStatus::Untracked, &[(1, "{}")]),
                file("services/api/migrations/0007_users.sql", FileStatus::Modified, &[(1, "x")]),
                file("services/api/migrations/0008_add_email.sql", FileStatus::Added, &[(1, "x")]),
                renamed,
                file("web/yarn.lock", FileStatus::Modified, &[(1, "x")]),
            ],
        };
        let found = evaluate_artifacts(&plan(vec![append_only.clone(), one_lockfile.clone()]), &changes);
        let keys: Vec<(&str, &str)> = found.iter().map(|f| (f.rule_id.as_str(), f.path.as_deref().unwrap())).collect();
        assert_eq!(
            keys,
            vec![
                ("migrations-append-only", "services/api/migrations/0003_old.sql"),
                ("migrations-append-only", "services/api/migrations/0007_users.sql"),
                ("one-lockfile", "package-lock.json"),
            ]
        );
        assert_eq!(found[1].message, "services/api/migrations/0007_users.sql:{{line}} is wrong.");

        let fixture = |modified: &[&str], deleted: &[&str], added: &[&str]| DiffFixture {
            base: modified.iter().chain(deleted).map(|s| s.to_string()).collect(),
            modified: modified.iter().map(|s| s.to_string()).collect(),
            deleted: deleted.iter().map(|s| s.to_string()).collect(),
            added: added.iter().map(|s| s.to_string()).collect(),
            expect: Expect::Pass,
        };
        assert!(diff_rule_fails(&append_only, &fixture(&["services/api/migrations/0007_users.sql"], &[], &[])));
        assert!(diff_rule_fails(&append_only, &fixture(&[], &["services/api/migrations/0007_users.sql"], &[])));
        assert!(!diff_rule_fails(&append_only, &fixture(&[], &[], &["services/api/migrations/0008_add_email.sql"])));
        assert!(!diff_rule_fails(&append_only, &fixture(&["README.md"], &[], &[])));
        assert!(diff_rule_fails(&one_lockfile, &fixture(&[], &[], &["yarn.lock"])));
        assert!(!diff_rule_fails(&one_lockfile, &fixture(&["yarn.lock"], &[], &[])));
    }

    #[test]
    fn unsupported_rules_are_skipped() {
        let r = rule("ast", Level::Enforce, &[], &[], ArtifactCheck::Unsupported { check_type: "ast".into() });
        let changes = ChangeSet { files: vec![file("a.ts", FileStatus::Modified, &[(1, "x")])], ..ChangeSet::default() };
        assert!(evaluate_artifacts(&plan(vec![r]), &changes).is_empty());
    }

    #[test]
    fn comment_lines_skipped_for_symbol_rules_but_matched_for_suppressions() {
        assert!(is_comment_line("  // hello", true));
        assert!(is_comment_line("/* block */", true));
        assert!(is_comment_line(" * `JSON.parse` is used deliberately", true));
        assert!(is_comment_line("# python comment", true));
        assert!(!is_comment_line("#[allow(dead_code)]", true));
        assert!(!is_comment_line("#![allow(unused)]", true));
        assert!(!is_comment_line("const x = JSON.parse(raw); // trailing", true));

        let no_json = line_rule("no-json-parse", Level::Warn, &["**/*.ts"], r"\bJSON\.parse\b");
        let no_ts = line_rule("no-ts-ignore", Level::Enforce, &["**/*.ts"], r"@ts-ignore|eslint-disable");
        let no_py = line_rule("no-noqa", Level::Warn, &["**/*.py"], r"#\s*(noqa|type:\s*ignore)");
        let no_allow = line_rule("no-allow", Level::Warn, &["**/*.rs"], r"#!?\[allow\(");

        assert!(!line_rule_matches(&no_json, " * `JSON.parse` is used deliberately"));
        assert!(!line_rule_matches(&no_json, "// Do not use JSON.parse"));
        assert!(line_rule_matches(&no_json, "const x = JSON.parse(raw);"));

        assert!(line_rule_matches(&no_ts, "// @ts-ignore"));
        assert!(line_rule_matches(&no_ts, "/* eslint-disable-next-line */"));
        assert!(line_rule_matches(&no_py, "# type: ignore"));
        assert!(line_rule_matches(&no_py, "# noqa: E501"));
        assert!(line_rule_matches(&no_allow, "#[allow(dead_code)]"));

        let p = plan(vec![no_json, no_ts]);
        let changes = ChangeSet {
            files: vec![file(
                "src/a.ts",
                FileStatus::Modified,
                &[
                    (1, " * `JSON.parse` is mentioned in doc"),
                    (2, "// @ts-ignore"),
                    (3, "const v = JSON.parse(s);"),
                ],
            )],
            ..ChangeSet::default()
        };
        let found = evaluate_artifacts(&p, &changes);
        let keys: Vec<(&str, u32)> = found.iter().map(|f| (f.rule_id.as_str(), f.line.unwrap())).collect();
        assert_eq!(keys, vec![("no-ts-ignore", 2), ("no-json-parse", 3)]);

        // CompiledArtifactSet matches evaluate_artifacts identically.
        let compiled = CompiledArtifactSet::new(&p);
        assert!(!compiled.is_empty());
        assert_eq!(compiled.evaluate_files(&changes.files), found);
        assert_eq!(compiled.evaluate_changes(&changes), found);
        assert!(CompiledArtifactSet::new(&plan(vec![])).is_empty());

        let every = CompiledArtifactSet::new(&plan(vec![line_rule("every", Level::Warn, &[], "x")]));
        assert!(every.reads_every_file() && every.reads_lines_of("any/file.lock"));
        // A scope of only `exclude`, a rule on names, and a pattern that does not compile.
        let not_docs = rule("not-docs", Level::Warn, &[], &["docs/**"], ArtifactCheck::Line(LineCheck { pattern: "x".into() }));
        let names = rule("names", Level::Warn, &[], &[], ArtifactCheck::Diff(DiffCheck { modified_or_deleted: true, added: true, existed_at: None }));
        let scoped = CompiledArtifactSet::new(&plan(vec![
            not_docs,
            names,
            line_rule("src", Level::Warn, &["docs/src/**"], "x"),
            line_rule("broken", Level::Warn, &[], "("),
        ]));
        assert!(!scoped.reads_every_file());
        assert!(scoped.reads_lines_of("a.lock") && scoped.reads_lines_of("docs/src/a.ts") && !scoped.reads_lines_of("docs/a.md"));
    }

    #[test]
    fn a_hash_is_a_comment_only_where_the_language_says_so() {
        let eval = line_rule("no-eval", Level::Warn, &["**/*"], r"\beval\(");
        let lines: &[(u32, &str)] = &[(1, "#!/usr/bin/env node eval("), (2, "  #run = eval(src);"), (3, "  run = eval(src);")];
        let found = |path: &str| -> Vec<u32> {
            let changes = ChangeSet { files: vec![file(path, FileStatus::Modified, lines)], ..ChangeSet::default() };
            let p = plan(vec![eval.clone()]);
            let found = evaluate_artifacts(&p, &changes);
            assert_eq!(CompiledArtifactSet::new(&p).evaluate_changes(&changes), found);
            found.iter().filter_map(|f| f.line).collect()
        };
        for path in ["a.js", "src/b.test.tsx", "lib/a.H", "x.css", "README.md"] {
            assert_eq!(found(path), [2, 3], "{path}");
        }
        for path in ["a.py", "run.sh", "ci.yml", "Makefile", ".env", "a.b/Dockerfile", "a.php", "x.unknown"] {
            assert_eq!(found(path), [3], "{path}");
        }

        // An example has no path: the rule's files say it, when they agree.
        for (scope, hit) in [
            (&["**/*.c", "include/**/*.h"][..], true),
            (&["src/**/*.{c,h}"], true),
            (&["**/*.c", "**/*.py"], false),
            (&["**/*.{c,py}"], false),
            (&["src/**"], false),
            (&[], false),
        ] {
            let r = line_rule("no-strings-h", Level::Warn, scope, r"<strings\.h>");
            assert_eq!(line_rule_matches(&r, "#include <strings.h>"), hit, "{scope:?}");
        }
    }

    #[test]
    fn a_set_says_whose_lines_it_reads() {
        let diff = rule("d", Level::Warn, &["db/**"], &[], ArtifactCheck::Diff(DiffCheck { added: true, ..DiffCheck::default() }));
        let mut scoped = line_rule("l", Level::Warn, &["src/**/*.ts"], "x");
        scoped.scope.exclude = vec!["src/gen/**".into()];
        let set = |rules: Vec<Rule>| CompiledArtifactSet::new(&plan(rules));
        let only_paths = set(vec![diff.clone()]);
        assert!(!only_paths.reads_lines() && !only_paths.reads_lines_everywhere() && !only_paths.reads_lines_of("db/a.sql"));
        let some = set(vec![diff.clone(), scoped.clone()]);
        assert!(some.reads_lines() && !some.reads_lines_everywhere());
        assert!(some.reads_lines_of("src/a.ts") && !some.reads_lines_of("src/gen/a.ts") && !some.reads_lines_of("db/a.sql"));
        let all = set(vec![scoped, line_rule("every", Level::Warn, &[], "x")]);
        assert!(all.reads_lines_everywhere() && all.reads_lines_of("db/a.sql"));
    }
}
