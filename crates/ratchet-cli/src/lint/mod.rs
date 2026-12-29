//! `ratchet lint [PATH...]`: the static checker of skills.
//!
//! This module owns every diagnostic except the E001s the format parser
//! produces (`ratchet_syntax::skill`), which lint passes through.
//!
//! Layout: `collect` does the IO, `facts` abstracts repo queries, `rules`
//! runs E001–E005/W101/W104, `prose` runs W102/W103/W105, `contradictions`
//! runs W106/W107, `frontmatter` runs E006/W108, `render` formats text/JSON,
//! and `fix` applies deterministic `--fix` rewrites.

pub mod baseline;
mod collect;
mod contradictions;
mod facts;
mod fix;
mod frontmatter;
mod prose;
mod render;
mod skillcheck;
mod rules;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use ratchet_core::skill::{
    BlockRule, Code, Compiled, Diagnostic, Pos, ProseLine, Scenario, Severity, SkillFile, ROOT_FILES, SKILL_FILE_NAME,
};
use ratchet_core::types::Rule;
use ratchet_io::skills;
use ratchet_syntax::skill;
use serde::Serialize;

use crate::detect::{Language, Toolchain, LOCKFILES};

pub use collect::collect;
pub use facts::{DiskFacts, Makefile, RepoFacts};
pub use fix::{apply_rule_fixes, apply_safe_fixes, LintFixResult};
pub(crate) use prose::nearest;
pub use render::{default_hint, exit_status, gh_escape, render_json, render_strict_note, render_text_after_preview, render_text_with_options};

use collect::tree_names;
use contradictions::{
    check_cross_file_contradictions, check_duplicate_paragraphs, extract_toolchain_stances_from_prose,
    prose_paragraphs_from_prose, ToolchainStances,
};
use facts::Cached;
use frontmatter::{check_dead_globs, check_quoted_excepts, parse_frontmatter};
use prose::{
    broken_link_asks, broken_links_asked, check_unchecked_claims_with_prose, link_targets, stale_reference_asks, stale_references_asked,
    LinkTarget,
};
#[cfg(test)]
use prose::{check_broken_links_with_prose, stale_references_with_prose};
use rules::{
    check_conflicts, check_duplicate_ids, check_examples, check_never_run, check_scenario_targets, check_scenarios,
    check_unread_blocks_from_visible, visible_prose, Visible,
};

/// Exit status: no error (and, with `--strict`, no warning).
pub const EXIT_CLEAN: i32 = 0;
/// Exit status: at least one error (or, with `--strict`, one warning).
pub const EXIT_PROBLEMS: i32 = 1;

/// Absolutes that make a sentence a claim (W102), matched as whole words,
/// ASCII case-insensitive.
pub const ABSOLUTES: [&str; 5] = ["never", "always", "must", "do not", "required"];

/// The flags of `ratchet lint`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LintOptions {
    /// Files or directories; empty means the guidance files of the
    /// repository around the current directory.
    pub paths: Vec<PathBuf>,
    pub json: bool,
    pub strict: bool,
    /// `--root <DIR>`: the root for a guidance file that is in no git
    /// repository (a workspace folder whose projects are the repositories).
    /// A file inside a repository keeps that repository as its root.
    pub root: Option<PathBuf>,
    /// `--no-baseline`: report the warnings `.ratchet/lint-baseline.json`
    /// records too.
    pub no_baseline: bool,
}

/// How `ratchet lint` prints its report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    /// One line per diagnostic, a hint under it, and a summary.
    #[default]
    Text,
    /// `render_json`: every diagnostic and the summary.
    Json,
    /// SARIF 2.1.0, for code scanning.
    Sarif,
    /// The text, then GitHub Actions workflow commands that put each
    /// diagnostic on its line of the pull request.
    Github,
}

impl Format {
    /// A document another program reads: nothing else goes to stdout, and
    /// notes for a person are not printed.
    pub fn is_document(self) -> bool {
        matches!(self, Format::Json | Format::Sarif)
    }
}

/// A glob pattern declared in YAML frontmatter (`globs:`, `paths:`, `applyTo:`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FrontmatterGlob {
    pub(super) key: String,
    pub(super) pattern: String,
    pub(super) line: u32,
    pub(super) col: u32,
}

/// Parsed YAML frontmatter summary kept per `LintFile` (avoids storing raw file text).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct FrontmatterData {
    pub(super) errors: Vec<Diagnostic>,
    pub(super) globs: Vec<FrontmatterGlob>,
}

/// One file to lint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintFile {
    /// Parsed file; `SkillFile::path` is what diagnostics print:
    /// repo-relative when the file belongs to the repository around the
    /// current directory, as given on the command line otherwise (two
    /// repositories linted in one run would both have a `CLAUDE.md`).
    pub file: SkillFile,
    /// Its rule blocks and scenarios, compiled; E001s in `diagnostics`.
    pub compiled: Compiled,
    /// The directory repo-relative references are resolved against: the
    /// repo root, or `None` when the file is outside any repository (then
    /// W103 checks no paths, scripts or targets).
    pub root: Option<PathBuf>,
    /// The file's path relative to `root`, `/` separators (`None` exactly
    /// when `root` is). A skill names its own files relative to itself, so
    /// W103 resolves a path against this file's directory and every
    /// directory above it before calling it stale.
    pub rel: Option<String>,
    /// File and directory names that appear as entries of a tree diagram
    /// in one of the file's code fences. A path that ends in one of them
    /// belongs to the layout the file is illustrating (W103 stays quiet).
    pub tree_names: BTreeSet<String>,
    /// Raw byte length of the file, used to estimate always-loaded tokens.
    pub raw_bytes: usize,
    /// Validated frontmatter errors (`E006`) and extracted glob patterns (`W108`).
    pub(super) frontmatter: FrontmatterData,
    /// The frontmatter's `name:` and its line, when it is a plain value.
    pub(super) skill_name: Option<(String, u32)>,
    /// The commands in the file's shell fences, with their lines.
    pub(super) shell_lines: Vec<(u32, String)>,
    /// The `Bash(...)` entries of the frontmatter's `allowed-tools`, with
    /// their lines: what stands between the parentheses.
    pub(super) allowed_bash: Vec<(Pos, String)>,
    /// A hash of the file's text, to tell a copy from another version.
    pub(super) text_hash: u64,
}

impl LintFile {
    /// Parses and compiles `text`. `path` is the display path.
    pub fn new(path: &str, text: &str, root: Option<PathBuf>, rel: Option<String>) -> LintFile {
        let file = skill::parse_skill_file(path, text);
        let compiled = if file.blocks.is_empty() { Compiled::default() } else { skill::compile_file(&file) };
        let tree_names = tree_names(&file, text);
        let raw_bytes = text.len();
        let frontmatter = parse_frontmatter(path, text);
        let skill_name = skillcheck::frontmatter_name(&file, text);
        let shell_lines = skillcheck::shell_lines(&file, text);
        let allowed_bash = skillcheck::allowed_bash(&file, text);
        let text_hash = {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            text.hash(&mut hasher);
            hasher.finish()
        };
        LintFile { file, compiled, root, rel, tree_names, raw_bytes, frontmatter, skill_name, shell_lines, allowed_bash, text_hash }
    }
}

/// Everything `collect` reads from disk. `lint` is a pure function
/// over this plus `RepoFacts`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LintInput {
    /// Sorted by display path.
    pub files: Vec<LintFile>,
    /// Rules of `.ratchet/checks.yaml` per repository root that has one
    /// (ids for E002, matchers for E005). Their own fixtures are `ratchet
    /// test`'s business, not lint's.
    pub sidecars: BTreeMap<PathBuf, Vec<Rule>>,
    /// The lint baseline per repository root that has one; empty with
    /// `--no-baseline`.
    pub baselines: BTreeMap<PathBuf, baseline::Baseline>,
    /// No path was named: the run covers every guidance file of its
    /// repository.
    pub whole_repo: bool,
}

/// The last line of the text output and the `summary` of the JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Summary {
    pub files: usize,
    /// Rule blocks that compiled.
    pub rules: usize,
    /// Rules in `.ratchet/checks.yaml` of the repositories linted. They are
    /// not in `rules`, and `ratchet test` runs their fixtures.
    #[serde(skip_serializing_if = "is_zero")]
    pub checks_file_rules: usize,
    /// `ok` / `bad` examples evaluated (E003/E004 pass).
    pub examples: usize,
    /// W102 count (enforceable + prose).
    pub unchecked_claims: usize,
    /// W102 claims matching a catalogue template.
    pub enforceable_claims: usize,
    /// W102 claims that are judgment/prose only.
    pub prose_claims: usize,
    /// W103 count.
    pub stale_references: usize,
    /// Estimated tokens across always-loaded guidance files (~4 bytes/token).
    pub always_loaded_tokens: usize,
    pub errors: usize,
    pub warnings: usize,
    /// Warnings not reported because the baseline records them.
    #[serde(skip_serializing_if = "is_zero")]
    pub baselined: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// The result of a lint run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LintReport {
    /// Sorted by (file, line, col, code); no duplicates.
    pub diagnostics: Vec<Diagnostic>,
    pub summary: Summary,
    /// Positions `(file, line, col)` of W102 diagnostics classified as enforceable.
    pub enforceable_w102: BTreeSet<(String, u32, u32)>,
    /// Positions of W102 claims a template matches whose rule fails its own
    /// examples: not enforceable, but `--fix --rules` names the block it skips.
    pub failing_rule_w102: BTreeSet<(String, u32, u32)>,
    /// Baseline entries no warning matched any more.
    pub unused_baseline: Vec<baseline::Entry>,
    /// Claims the baseline holds back that lint can turn into a rule.
    pub baselined_enforceable: usize,
}

impl LintReport {
    /// True when `d` is a W102 diagnostic that matched a catalogue template.
    pub fn is_enforceable_w102(&self, d: &Diagnostic) -> bool {
        d.code == Code::W102 && self.enforceable_w102.contains(&(d.file.clone(), d.line, d.col))
    }
}

/// `ratchet lint`: collect, check, print, and return the exit status
/// (`EXIT_CLEAN` or `EXIT_PROBLEMS`). `Err` (exit 2) only for a path that
/// does not exist or cannot be read, or a baseline that cannot be read.
///
/// Without `show_all_prose`, the claims no template knows (W102) are one line
/// of the text output.
pub fn run_with_options(options: &LintOptions, format: Format, show_all_prose: bool) -> Result<i32> {
    let input = collect(options)?;
    if input.files.is_empty() && !format.is_document() {
        crate::style::errln!(
            "ratchet lint: no guidance files found ({}, {SKILL_FILE_NAME}, .claude/rules/*.md, or .cursor/rules/*.mdc)\n  hint: run `ratchet setup` to configure rules or `ratchet add --list` to browse starter packs",
            ROOT_FILES.join(", ")
        );
    }
    let report = lint(&input, &DiskFacts, options.strict);
    let strict_note = if options.strict { render_strict_note(&report, show_all_prose) } else { String::new() };
    match format {
        // A document is for a program: it is not guarded as a report is,
        // and `out_document` escapes what a log would act on.
        Format::Json => crate::style::out_document(&render_json(&report)),
        Format::Sarif => crate::style::out_document(&render::render_sarif(&report, show_all_prose)),
        Format::Text => {
            crate::style::guard_report_in_actions();
            crate::style::out_str(&render_text_with_options(&report, show_all_prose));
            crate::style::out_str(&strict_note);
        }
        Format::Github => {
            crate::style::guard_workflow_commands();
            crate::style::out_str(&render_text_with_options(&report, show_all_prose));
            crate::style::out_str(&strict_note);
            for command in render::render_github_annotations(&report, show_all_prose).lines() {
                crate::style::annotation(command);
            }
        }
    }
    Ok(exit_status(&report, options.strict))
}


// ---------------------------------------------------------------------------
// Groups: the files that share one plan
// ---------------------------------------------------------------------------

/// The files of one repository with its checks.yaml rules. Rule ids are
/// unique, and rules can conflict, only inside one group.
struct Group<'a> {
    files: Vec<&'a LintFile>,
    sidecar: &'a [Rule],
}

fn groups(input: &LintInput) -> Vec<Group<'_>> {
    let mut by_root: BTreeMap<&Path, Vec<&LintFile>> = BTreeMap::new();
    let mut out = Vec::new();
    for file in &input.files {
        match &file.root {
            Some(root) => by_root.entry(root.as_path()).or_default().push(file),
            None => out.push(Group { files: vec![file], sidecar: &[] }),
        }
    }
    for (root, mut files) in by_root {
        // Plan order: by repo-relative path.
        files.sort_unstable_by(|a, b| a.rel.cmp(&b.rel));
        out.push(Group { files, sidecar: input.sidecars.get(root).map(Vec::as_slice).unwrap_or(&[]) });
    }
    out
}

/// Position of the block that defines `rule` (its opening fence).
fn block_pos(file: &SkillFile, rule: &BlockRule) -> Pos {
    let line = rule_line(rule);
    let indent = file.blocks.iter().find(|b| b.open_line == line).map(|b| b.indent).unwrap_or(0);
    Pos::new(line, indent + 1)
}

fn rule_line(rule: &BlockRule) -> u32 {
    match &rule.origin {
        ratchet_core::skill::RuleOrigin::Block { line, .. } | ratchet_core::skill::RuleOrigin::User { line, .. } => *line,
        ratchet_core::skill::RuleOrigin::Sidecar => rule.rule.from.line.unwrap_or(1),
    }
}

fn diag(code: Code, file: &str, pos: Pos, message: String) -> Diagnostic {
    Diagnostic::new(code, file, pos, message).with_hint(default_hint(code))
}

/// One line of at most `max` characters, for a message.
fn clip(text: &str, max: usize) -> String {
    let line = text.lines().next().unwrap_or("").trim();
    if line.chars().count() <= max && line.len() == text.trim().len() {
        return line.to_owned();
    }
    let cut: String = line.chars().take(max).collect();
    format!("{}...", cut.trim_end())
}

/// Minimum file count to parallelize per-file read/parse/lint via `std::thread::scope`.
const PARALLEL_FILE_THRESHOLD: usize = 8;

/// Subdirectories skipped when probing 2-level subpackages in `infer_toolchain`.
const PROBE_SKIP_DIRS: [&str; 14] = [
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".ratchet",
];

fn is_under_skill_dir(path: &str) -> bool {
    let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    dir == "skills"
        || dir.starts_with("skills/")
        || dir == ".claude/skills"
        || dir.starts_with(".claude/skills/")
        || dir.contains("/.claude/skills/")
        || dir.ends_with("/.claude/skills")
        || dir == ".agents/skills"
        || dir.starts_with(".agents/skills/")
        || dir.contains("/.agents/skills/")
        || dir.ends_with("/.agents/skills")
        || dir == ".agent/skills"
        || dir.starts_with(".agent/skills/")
        || dir.contains("/.agent/skills/")
        || dir.ends_with("/.agent/skills")
}

/// Is this a file a harness loads in every session? Told by where it is in
/// its repository, not by how the path was given to `ratchet lint`.
fn is_always_loaded(file: &LintFile) -> bool {
    let path = file.rel.as_deref().unwrap_or(&file.file.path);
    if is_under_skill_dir(path) {
        return false;
    }
    if let Some(meta) = skills::classify_guidance(path) {
        return meta.always_loaded;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    name != SKILL_FILE_NAME
}

fn probe_facts_dir(root: &Path, dir: &str, facts: &Cached<'_>) -> (Option<String>, Option<String>, Option<String>, Language) {
    let rel = |p: &str| if dir.is_empty() { p.to_string() } else { format!("{dir}/{p}") };
    let exists = |p: &str| facts.path_exists(root, &rel(p));

    let mut package_manager = None;
    let mut lockfile = None;
    for (file, pm) in LOCKFILES {
        if exists(file) {
            package_manager = Some(pm.to_string());
            lockfile = Some(rel(file));
            break;
        }
    }
    if package_manager.is_none() && exists("Cargo.toml") {
        package_manager = Some("cargo".to_string());
    }

    let has_pkg_json = exists("package.json") || (dir.is_empty() && facts.scripts(root).is_some());
    let has_gradle = exists("build.gradle") || exists("build.gradle.kts");
    let has_maven = exists("pom.xml");

    let language = if has_pkg_json {
        Language::Node
    } else if exists("Cargo.toml") {
        Language::Rust
    } else if exists("pyproject.toml") || exists("setup.py") || exists("requirements.txt") {
        Language::Python
    } else if exists("go.mod") {
        Language::Go
    } else if has_maven || has_gradle {
        Language::Java
    } else {
        Language::Unknown
    };

    let mut test_command = None;
    if has_pkg_json {
        let pm = package_manager
            .as_deref()
            .filter(|pm| matches!(*pm, "pnpm" | "yarn" | "bun" | "npm"))
            .unwrap_or("npm");
        test_command = Some(format!("{pm} test"));
    }
    if test_command.is_none() && exists("Cargo.toml") {
        test_command = Some("cargo test".to_string());
    }
    if test_command.is_none() && exists("pyproject.toml") {
        test_command = Some(match package_manager.as_deref() {
            Some("uv") => "uv run pytest".to_string(),
            Some("poetry") => "poetry run pytest".to_string(),
            _ => "pytest".to_string(),
        });
    }
    if test_command.is_none() && exists("go.mod") {
        test_command = Some("go test ./...".to_string());
    }
    if test_command.is_none() && has_gradle {
        test_command = Some(if exists("gradlew") { "./gradlew test" } else { "gradle test" }.to_string());
    }
    if test_command.is_none() && has_maven {
        test_command = Some(if exists("mvnw") { "./mvnw test" } else { "mvn test" }.to_string());
    }
    if test_command.is_none() {
        if let Makefile::Targets(targets) = facts.makefile(root, dir) {
            if targets.contains("test") {
                test_command = Some("make test".to_string());
            }
        }
    }

    (package_manager, lockfile, test_command, language)
}

/// Infers a `Toolchain` from `RepoFacts` (pure fallback when `facts.toolchain()`
/// is `None`, aligned with `detect::detect_toolchain`: lockfiles, 2-level
/// subpackages, `uv run pytest`, `poetry run pytest`, `./gradlew test`,
/// `./mvnw test`, and `Makefile` `test:` targets).
fn infer_toolchain(root: Option<&Path>, facts: &Cached<'_>) -> Toolchain {
    let Some(root) = root else {
        return Toolchain::default();
    };
    let (mut package_manager, mut lockfile, mut test_command, mut language) = probe_facts_dir(root, "", facts);
    if language == Language::Unknown {
        // Probe up to 2 levels of immediate subdirectories (sorted), mirroring `detect::probe_subpackages`.
        let mut level1: Vec<String> = facts
            .inner
            .list_dir(root, "")
            .into_iter()
            .filter(|n| !n.starts_with('.') && !PROBE_SKIP_DIRS.contains(&n.as_str()))
            .collect();
        level1.sort_unstable();
        let mut candidates = level1.clone();
        for dir in &level1 {
            let mut level2: Vec<String> = facts
                .inner
                .list_dir(root, dir)
                .into_iter()
                .filter(|n| !n.starts_with('.') && !PROBE_SKIP_DIRS.contains(&n.as_str()))
                .map(|n| format!("{dir}/{n}"))
                .collect();
            level2.sort_unstable();
            candidates.extend(level2);
        }
        for sub in candidates {
            let (sub_pm, sub_lock, sub_test, sub_lang) = probe_facts_dir(root, &sub, facts);
            if sub_lang != Language::Unknown {
                language = sub_lang;
                if package_manager.is_none() {
                    package_manager = sub_pm;
                }
                if lockfile.is_none() {
                    lockfile = sub_lock;
                }
                if test_command.is_none() {
                    test_command = sub_test;
                }
                break;
            }
        }
    }
    // The facts know a script's name, not what it runs.
    Toolchain { package_manager, lockfile, test_command, test_runner: None, language, migration_dirs: Vec::new() }
}

struct PerFileResult {
    diagnostics: Vec<Diagnostic>,
    enforceable_w102: BTreeSet<(String, u32, u32)>,
    failing_rule_w102: BTreeSet<(String, u32, u32)>,
    rules: usize,
    examples: usize,
    always_loaded_tokens: usize,
    stances: ToolchainStances,
    paragraphs: Vec<(u32, String)>,
    /// What the stale-reference and broken-link checks need, which run in
    /// `lint_missing_paths` once git has been asked about `asks`.
    prose_lines: Vec<ProseLine>,
    link_targets: Vec<LinkTarget>,
    /// The paths this file names that are not on disk.
    asks: Vec<String>,
    /// The references to files among them, as they are written.
    asked_tokens: BTreeSet<String>,
}

/// W103 and W105 of one file, after `lint` has asked git about the missing
/// paths of every file of the repository in one question.
fn lint_missing_paths(file: &LintFile, res: &mut PerFileResult, cached: &Cached<'_>) -> Vec<Diagnostic> {
    let mut found = stale_references_asked(file, &res.prose_lines, &res.asked_tokens, cached);
    found.extend(broken_links_asked(file, std::mem::take(&mut res.link_targets), cached));
    found
}

/// `f` for each item, on up to eight threads when there are
/// `PARALLEL_FILE_THRESHOLD` of them, with the results in the order of the
/// items.
fn par_map<T: Send, R: Send>(items: Vec<T>, f: impl Fn(T) -> R + Sync) -> Vec<R> {
    if items.len() < PARALLEL_FILE_THRESHOLD {
        return items.into_iter().map(f).collect();
    }
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8).min(items.len());
    let total = items.len();
    let queue = std::sync::Mutex::new(items.into_iter().enumerate());
    let mut indexed: Vec<(usize, R)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let (queue, f) = (&queue, &f);
                s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        // The lock is held for the take only, not for `f`.
                        let next = queue.lock().unwrap().next();
                        let Some((idx, item)) = next else { break };
                        local.push((idx, f(item)));
                    }
                    local
                })
            })
            .collect();
        let mut all = Vec::with_capacity(total);
        for h in handles {
            all.extend(h.join().expect("lint worker panicked"));
        }
        all
    });
    indexed.sort_unstable_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, res)| res).collect()
}

/// The checks of one file that need nothing but its text, and how many
/// examples they evaluated: every error a file can have on its own (E001,
/// E003, E004, E006) is found here.
fn check_file_text(file: &LintFile, visible: &[Visible<'_>]) -> (Vec<Diagnostic>, usize) {
    let mut out: Vec<Diagnostic> = file.compiled.diagnostics.clone();
    out.extend(file.frontmatter.errors.iter().cloned());
    out.extend(check_unread_blocks_from_visible(&file.file, visible));
    let mut examples = 0usize;
    for rule in &file.compiled.rules {
        let (found, ran) = check_examples(&file.file.path, rule);
        // `check_examples` cannot see the fence's indentation.
        let pos = block_pos(&file.file, rule);
        out.extend(found.into_iter().map(|mut d| {
            if d.line == pos.line && d.col == 1 {
                d.col = pos.col;
            }
            d
        }));
        examples += ran;
    }
    (out, examples)
}

/// The checks of the files of a repository against each other that need
/// nothing but their text: every error that takes two of them (E001 of a
/// scenario's target, E002, E005) is found here.
fn check_texts_together(input: &LintInput) -> Vec<Diagnostic> {
    let mut out = check_duplicate_ids(input);
    out.extend(check_conflicts(input));
    out.extend(check_scenario_targets(input));
    out
}

/// The errors of one file on its own, as `lint` reports them.
fn file_errors(file: &LintFile) -> Vec<Diagnostic> {
    only_errors(check_file_text(file, &visible_prose(&file.file)).0)
}

fn only_errors(mut found: Vec<Diagnostic>) -> Vec<Diagnostic> {
    found.retain(|d| d.severity() == Severity::Error);
    add_default_hints(&mut found);
    found
}

fn add_default_hints(found: &mut [Diagnostic]) {
    for d in found {
        if d.hint.is_none() {
            d.hint = Some(default_hint(d.code).to_owned());
        }
    }
}

/// The errors of a `LintInput`, equal to the ones in the report of `lint`.
/// No error depends on what is on disk, so this reads no file and asks git
/// nothing. `--fix --rules` asks it for every block it tries: replacing one
/// file looks again at that file and at the files together, not at the
/// other files on their own.
struct InputErrors {
    input: LintInput,
    /// `file_errors` of each file of `input`.
    of_file: Vec<Vec<Diagnostic>>,
}

impl InputErrors {
    fn new(input: LintInput) -> InputErrors {
        let of_file = par_map(input.files.iter().collect(), file_errors);
        InputErrors { input, of_file }
    }

    /// Puts `file` in the place of file `at`, and returns the one that was
    /// there.
    fn replace(&mut self, at: usize, file: LintFile) -> LintFile {
        self.of_file[at] = file_errors(&file);
        std::mem::replace(&mut self.input.files[at], file)
    }

    /// Sorted and without duplicates, as in a report.
    fn all(&self) -> Vec<Diagnostic> {
        let mut out = only_errors(check_texts_together(&self.input));
        out.extend(self.of_file.iter().flatten().cloned());
        out.sort_unstable();
        out.dedup();
        out
    }
}

fn lint_one_file(file: &LintFile, sidecar: &[Rule], cached: &Cached<'_>, multi_file: bool) -> PerFileResult {
    let mut diagnostics = Vec::new();
    let always_loaded_tokens = if is_always_loaded(file) {
        file.raw_bytes.div_ceil(4)
    } else {
        0
    };
    diagnostics.extend(skillcheck::check_skill_name(file));
    diagnostics.extend(check_dead_globs(file, cached));
    diagnostics.extend(check_quoted_excepts(file));

    // Compute visible_prose ONCE per file and pass it to every prose-based check.
    let visible = visible_prose(&file.file);
    let prose_lines: Vec<ProseLine> = visible
        .iter()
        .filter_map(|v| match v {
            Visible::Prose(line) => Some((*line).clone()),
            Visible::FenceOpen(_, _) => None,
        })
        .collect();

    let rules = file.compiled.rules.len();
    let (found, examples) = check_file_text(file, &visible);
    diagnostics.extend(found);
    let needs_migrations = prose_lines
        .iter()
        .any(|p| p.text.as_bytes().windows(9).any(|w| w.eq_ignore_ascii_case(b"migration")) || p.text.contains("マイグレーション"));
    let tc = cached.toolchain(file.root.as_deref(), needs_migrations);
    let claims = check_unchecked_claims_with_prose(file, &prose_lines, sidecar, &tc);
    diagnostics.extend(claims.diagnostics);
    // W103 and W105 need git's word on the paths that are missing. They
    // are collected here and asked about for the whole repository at once.
    let link_targets = link_targets(file, &prose_lines);
    let prose::StaleAsks { paths: mut asks, tokens: asked_tokens } = stale_reference_asks(file, &prose_lines, cached);
    asks.extend(broken_link_asks(file, &link_targets, cached));

    let stances = if multi_file {
        extract_toolchain_stances_from_prose(&file.file.path, &prose_lines, true)
    } else if let Some(root) = file.root.as_deref() {
        let rel = file.rel.as_deref().unwrap_or(file.file.path.as_str());
        if !prose::is_specimen(rel)
            && prose::describes_repo(rel)
            && contradictions::has_any_domain_marker(root, cached.inner)
        {
            extract_toolchain_stances_from_prose(&file.file.path, &prose_lines, false)
        } else {
            ToolchainStances::default()
        }
    } else {
        ToolchainStances::default()
    };
    let paragraphs = if multi_file {
        prose_paragraphs_from_prose(&prose_lines)
    } else {
        Vec::new()
    };

    PerFileResult {
        diagnostics,
        enforceable_w102: claims.enforceable,
        failing_rule_w102: claims.failing_rule,
        rules,
        examples,
        always_loaded_tokens,
        stances,
        paragraphs,
        prose_lines,
        link_targets,
        asks,
        asked_tokens,
    }
}

/// Runs every check. Pure apart from `facts`.
pub fn lint(input: &LintInput, facts: &dyn RepoFacts, strict: bool) -> LintReport {
    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let mut enforceable_w102: BTreeSet<(String, u32, u32)> = BTreeSet::new();
    let mut failing_rule_w102: BTreeSet<(String, u32, u32)> = BTreeSet::new();
    let mut summary = Summary { files: input.files.len(), ..Summary::default() };
    let cached = Cached::new(facts);

    let sidecar_for = |file: &LintFile| -> &[Rule] {
        file.root
            .as_ref()
            .and_then(|r| input.sidecars.get(r))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    };

    let multi_file = input.files.len() >= 2;
    let files: Vec<&LintFile> = input.files.iter().collect();
    let mut per_file: Vec<PerFileResult> = par_map(files.clone(), |file| lint_one_file(file, sidecar_for(file), &cached, multi_file));

    // One question to git per repository about every path its files name
    // and do not have, a few hundred paths to a child: a repository of 300
    // skills with a stale path each started git 300 times.
    let mut asks: BTreeMap<&Path, Vec<String>> = BTreeMap::new();
    for (file, res) in files.iter().zip(per_file.iter_mut()) {
        if let Some(root) = file.root.as_deref() {
            asks.entry(root).or_default().append(&mut res.asks);
        }
    }
    for (root, asks) in &asks {
        if asks.len() > 1 {
            cached.learn_ignored(root, asks);
        }
    }
    let pairs: Vec<(&LintFile, &mut PerFileResult)> = files.iter().copied().zip(per_file.iter_mut()).collect();
    par_map(pairs, |(file, res)| {
        let found = lint_missing_paths(file, res, &cached);
        res.diagnostics.extend(found);
    });

    let mut stances_by_ptr: BTreeMap<usize, &ToolchainStances> = BTreeMap::new();
    let mut paras_by_ptr: BTreeMap<usize, &[(u32, String)]> = BTreeMap::new();
    for (file, res) in input.files.iter().zip(per_file.iter()) {
        summary.always_loaded_tokens += res.always_loaded_tokens;
        summary.rules += res.rules;
        summary.examples += res.examples;
        diagnostics.extend(res.diagnostics.iter().cloned());
        enforceable_w102.extend(res.enforceable_w102.iter().cloned());
        failing_rule_w102.extend(res.failing_rule_w102.iter().cloned());
        let ptr = file as *const LintFile as usize;
        stances_by_ptr.insert(ptr, &res.stances);
        paras_by_ptr.insert(ptr, &res.paragraphs);
    }

    summary.checks_file_rules = groups(input).iter().map(|group| group.sidecar.len()).sum();
    diagnostics.extend(check_texts_together(input));
    diagnostics.extend(check_never_run(input));
    let scenarios: Vec<Scenario> = input.files.iter().flat_map(|f| f.compiled.scenarios.iter().cloned()).collect();
    diagnostics.extend(check_scenarios(input, &scenarios, strict));
    for group in groups(input) {
        diagnostics.extend(check_cross_file_contradictions(&group, facts, &stances_by_ptr));
        diagnostics.extend(check_duplicate_paragraphs(&group, &paras_by_ptr));
        diagnostics.extend(skillcheck::check_blocked_instructions(&group.files, group.sidecar));
        diagnostics.extend(skillcheck::check_allowed_tools(&group.files, group.sidecar));
        diagnostics.extend(skillcheck::check_duplicate_skill_names(&group.files));
    }

    add_default_hints(&mut diagnostics);
    diagnostics.sort_unstable();
    diagnostics.dedup();
    for d in &diagnostics {
        match d.severity() {
            Severity::Error => summary.errors += 1,
            Severity::Warning => summary.warnings += 1,
        }
        match d.code {
            Code::W102 => {
                summary.unchecked_claims += 1;
                if enforceable_w102.contains(&(d.file.clone(), d.line, d.col)) {
                    summary.enforceable_claims += 1;
                } else {
                    summary.prose_claims += 1;
                }
            }
            Code::W103 => summary.stale_references += 1,
            _ => {}
        }
    }
    let mut report = LintReport { diagnostics, summary, enforceable_w102, failing_rule_w102, ..LintReport::default() };
    let applied = baseline::apply(&mut report, input, &input.baselines, input.whole_repo, strict);
    report.unused_baseline = applied.unused;
    report.baselined_enforceable = applied.enforceable;
    report
}


#[cfg(test)]
mod tests {
    use super::collect::walk_guidance;
    use super::facts::{parse_env_example, parse_make_targets, Cached, ENV_EXAMPLE_FILES};
    use super::frontmatter::{is_skill_md_path, CompiledGlob};
    use super::prose::{
        cd_cuts, check_broken_links_and_includes, check_stale_references, code_spans, command_refs,
        command_script_paths, mask_code,
    };
    use super::render::render_text;
    use super::*;

    const ROOT: &str = "/repo";

    /// A repository described in memory.
    #[derive(Default)]
    struct Fake {
        files: BTreeSet<String>,
        scripts: Option<BTreeSet<String>>,
        bins: BTreeSet<String>,
        /// Directory -> targets; `None` is a Makefile that cannot be trusted.
        makefiles: BTreeMap<String, Option<BTreeSet<String>>>,
        ignored: BTreeSet<String>,
        /// Repo-relative file contents (for W103 symbol & `.env.example` checks).
        contents: BTreeMap<String, String>,
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    impl RepoFacts for Fake {
        fn path_exists(&self, _root: &Path, rel: &str) -> bool {
            self.files.contains(rel) || self.files.iter().any(|f| f.starts_with(&format!("{rel}/")))
        }
        fn package_scripts(&self, _root: &Path) -> Option<BTreeSet<String>> {
            self.scripts.clone()
        }
        fn makefile(&self, _root: &Path, dir: &str) -> Makefile {
            match self.makefiles.get(dir) {
                None => Makefile::Absent,
                Some(None) => Makefile::Untrusted,
                Some(Some(targets)) => Makefile::Targets(targets.clone()),
            }
        }
        fn package_bins(&self, _root: &Path) -> BTreeSet<String> {
            self.bins.clone()
        }
        fn is_ignored(&self, _root: &Path, rel: &str) -> bool {
            self.ignored.contains(rel)
        }
        fn exists_somewhere(&self, _root: &Path, rel: &str) -> bool {
            let inside = format!("/{rel}");
            self.files.iter().any(|f| f.ends_with(&inside) || f.contains(&format!("{inside}/")))
        }
        fn list_dir(&self, _root: &Path, rel: &str) -> Vec<String> {
            let prefix = if rel.is_empty() { String::new() } else { format!("{rel}/") };
            let names: BTreeSet<String> = self
                .files
                .iter()
                .filter_map(|f| if prefix.is_empty() { Some(f.as_str()) } else { f.strip_prefix(&prefix) })
                .map(|rest| rest.split('/').next().unwrap_or(rest).to_owned())
                .collect();
            names.into_iter().collect()
        }
        fn repo_files(&self, _root: &Path) -> Option<Vec<String>> {
            Some(self.files.iter().cloned().collect())
        }
        fn read_source_file(&self, _root: &Path, rel: &str) -> Option<String> {
            self.contents.get(rel).cloned()
        }
        fn code_under(&self, _root: &Path, dir: &str) -> Option<Vec<String>> {
            let prefix = if dir.is_empty() { String::new() } else { format!("{dir}/") };
            Some(self.contents.iter().filter(|(rel, _)| rel.starts_with(&prefix) && !rel.ends_with(".md")).map(|(_, text)| text.clone()).collect())
        }
        fn env_example_vars(&self, _root: &Path) -> Option<(String, BTreeSet<String>)> {
            let mut primary: Option<String> = None;
            let mut vars = BTreeSet::new();
            for name in ENV_EXAMPLE_FILES {
                if let Some(text) = self.contents.get(name) {
                    if primary.is_none() {
                        primary = Some(name.to_owned());
                    }
                    parse_env_example(text, &mut vars);
                }
            }
            primary.map(|name| (name, vars))
        }
    }

    /// The repository most tests look at.
    fn repo() -> Fake {
        Fake {
            files: set(&[
                "CLAUDE.md",
                "scripts/build.sh",
                "docs/guide.md",
                "skills/pdf/SKILL.md",
                "skills/pdf/scripts/fill.py",
                "src/core/devalue.ts",
                "packages/a/AGENTS.md",
                "packages/b/src/x.ts",
                "plugins/expo/assets/logo.png",
                "plugins/expo/.claude-plugin/plugin.json",
                "assets/icon.png",
                ".claude-plugin/marketplace.json",
                ".github/pull_request_template.md",
            ]),
            scripts: Some(set(&["lint", "build", "test:unit"])),
            bins: set(&["eslint"]),
            makefiles: BTreeMap::from([(String::new(), Some(set(&["build", "test"])))]),
            ignored: set(&["scripts/secret.sh"]),
            contents: BTreeMap::new(),
        }
    }

    fn in_repo(path: &str, text: &str) -> LintFile {
        LintFile::new(path, text, Some(PathBuf::from(ROOT)), Some(path.to_owned()))
    }

    fn outside(path: &str, text: &str) -> LintFile {
        LintFile::new(path, text, None, None)
    }

    fn input(files: Vec<LintFile>) -> LintInput {
        LintInput { files, ..LintInput::default() }
    }

    fn with_sidecar(files: Vec<LintFile>, checks: &str) -> LintInput {
        let plan = ratchet_syntax::checks::parse_checks(checks.as_bytes()).unwrap_or_else(|e| panic!("{e:?}")).plan;
        LintInput { files, sidecars: BTreeMap::from([(PathBuf::from(ROOT), plan.rules)]), ..LintInput::default() }
    }

    /// Every report of these tests also has the errors `InputErrors` finds:
    /// one that `lint` finds elsewhere would be missing in `--fix --rules`.
    fn run_lint(input: &LintInput) -> LintReport {
        let report = lint(input, &repo(), false);
        assert_eq!(InputErrors::new(input.clone()).all(), errors(&report));
        report
    }

    fn errors(report: &LintReport) -> Vec<Diagnostic> {
        report.diagnostics.iter().filter(|d| d.severity() == Severity::Error).cloned().collect()
    }

    /// `line:col CODE` of every diagnostic with one of `codes`.
    fn at(report: &LintReport, codes: &[Code]) -> Vec<String> {
        report.diagnostics.iter().filter(|d| codes.contains(&d.code)).map(|d| format!("{}:{} {}", d.line, d.col, d.code.as_str())).collect()
    }

    fn one_file(text: &str) -> LintReport {
        run_lint(&input(vec![in_repo("CLAUDE.md", text)]))
    }

    fn none() -> Vec<String> {
        Vec::new()
    }

    const SIDECAR: &str = "ratchet: 1\nchecks:\n  - id: pnpm-only\n    kind: action\n    from: { source: A.md, quote: q }\n    level: shadow\n    match: { program: [npm, npx] }\n    message: m\n";

    #[test]
    fn a_cd_stops_paths_and_a_cd_out_stops_commands() {
        let paths = |s: &str| command_script_paths(s).into_iter().map(|(_, p)| p.to_owned()).collect::<Vec<_>>();
        assert_eq!(paths("node scripts/build.js && cd ../b && node scripts/sync.js"), ["scripts/build.js"]);
        assert_eq!(paths("cd ../b && node scripts/sync.js"), Vec::<String>::new());
        assert_eq!(paths("(cd packages/web; node scripts/dev.js)"), Vec::<String>::new());
        assert_eq!(paths("node scripts/a.js; node scripts/b.js"), ["scripts/a.js", "scripts/b.js"]);
        // A bare `cd` and a word that only starts with `cd` change nothing.
        assert_eq!(paths("cdk deploy scripts/a.js"), ["scripts/a.js"]);
        assert_eq!(cd_cuts("cd && make x"), (12, 12));
        // Bytes that are not ASCII are stepped over, not sliced.
        assert_eq!(paths("echo \"café → thé\" && node scripts/a.js && cd ../b && node scripts/é.js"), ["scripts/a.js"]);
        // Inside the repository: scripts and make targets are still read.
        assert_eq!(command_refs("cd packages/web && make build").len(), 1);
        assert_eq!(command_refs("cd ../sibling && make build").len(), 0);
        assert_eq!(command_refs("make lint && cd ~/other && make build").len(), 1);
        assert_eq!(command_refs("pushd /srv/app | make build").len(), 0);
    }

    /// Each error code there is, alone and between files, and with one file
    /// put in the place of another and back.
    #[test]
    fn the_errors_alone_are_the_errors_of_lint() {
        let block = |id: &str, deny: &str, ok: &str, bad: &str| format!("## {id}\n\n```rule\nwhen: run\ndeny: {deny}\nok: {ok}\nbad: {bad}\n```\n\n");
        let clean = "# A\n\nHello.\n".to_owned();
        let texts = [
            clean.clone(),
            block("a", "npm publish", "npm test", "npm publish"),
            // E002 with the one above, and an E005 with the one below.
            block("a", "yarn publish", "make x", "yarn publish"),
            block("b", "make *", "npm publish", "make y"),
            // E003, E004, and a warning (W101).
            block("c", "foo", "foo", "bar") + "## d\n\n```rule\nwhen: run\ndeny: baz\n```\n",
            // E001 of the parser, of a fence nobody reads, and of a target.
            "## e\n\n```rule\ndenny: x\n```\n\n1. step\n\n    ```rule\n    when: run\n    ```\n\n```scenario\nrule: nowhere\ntask: t\n```\n".to_owned(),
            "---\nname: \"x\n---\n\nText.\n".to_owned(),
            block("f", "gem push", "gem list", "gem push"),
        ];
        assert!(texts.len() >= PARALLEL_FILE_THRESHOLD, "enough files for the threads");
        let path = |i: usize| format!("skills/s{i}/SKILL.md");
        let all = with_sidecar(texts.iter().enumerate().map(|(i, text)| in_repo(&path(i), text)).collect(), SIDECAR);
        let found = errors(&run_lint(&all));
        let codes: BTreeSet<Code> = found.iter().map(|d| d.code).collect();
        assert_eq!(codes, Code::ALL.into_iter().filter(|c| c.severity() == Severity::Error).collect(), "{found:?}");

        let mut errors_now = InputErrors::new(all.clone());
        for at in 0..texts.len() {
            for text in &texts {
                let old = errors_now.replace(at, in_repo(&path(at), text));
                assert_eq!(errors_now.all(), errors(&run_lint(&errors_now.input)), "{at} {text}");
                errors_now.replace(at, old);
            }
            assert_eq!(errors_now.all(), found);
        }
    }

    #[test]
    fn exit_status_follows_strict() {
        let clean = LintReport::default();
        assert_eq!(exit_status(&clean, true), EXIT_CLEAN);
        let warned = LintReport { summary: Summary { warnings: 1, ..Summary::default() }, ..LintReport::default() };
        assert_eq!(exit_status(&warned, false), EXIT_CLEAN);
        assert_eq!(exit_status(&warned, true), EXIT_PROBLEMS);
        let failed = LintReport { summary: Summary { errors: 1, ..Summary::default() }, ..LintReport::default() };
        assert_eq!(exit_status(&failed, false), EXIT_PROBLEMS);
    }

    #[test]
    fn every_code_has_a_hint() {
        for code in Code::ALL {
            assert!(!default_hint(code).is_empty());
        }
    }

    // ----- E001 -----------------------------------------------------------

    #[test]
    fn e001_cases() {
        // (name, markdown, lines that carry an E001; the parser owns the column)
        let cases: &[(&str, &str, &[u32])] = &[
            ("unknown key", "## a\n\n```rule\nwhen: run\ndenny: npm\n```\n", &[5]),
            ("no when", "## a\n\n```rule\ndeny: npm\n```\n", &[3]),
            ("not a cross product", "## a\n\n```rule\nwhen: run\ndeny: npm install, yarn *\n```\n", &[5]),
            ("scenario without task", "## a\n\n```scenario\nrule: a\n```\n", &[3]),
            ("a block before any heading needs an id", "```rule\nwhen: run\ndeny: npm\n```\n", &[1]),
            ("fence indented four spaces is not read", "## a\n\n1. step\n\n    ```rule\n    when: run\n    deny: npm\n    ```\n", &[5]),
            ("fence in a blockquote is not read", "## a\n\n> ```scenario\n> task: x\n> ```\n", &[3]),
            ("an indented fence of another language is fine", "## a\n\n1. step\n\n    ```bash\n    npm i\n    ```\n", &[]),
            ("a rule shown inside a markdown fence defines nothing", "## a\n\n````markdown\n```rule\nwhen: nonsense\n```\n````\n", &[]),
            ("a good block", "## a\n\n```rule\nwhen: run\ndeny: npm\nok: pnpm i\nbad: npm i\n```\n", &[]),
        ];
        for (name, text, want) in cases {
            let report = one_file(text);
            let got: Vec<u32> = report.diagnostics.iter().filter(|d| d.code == Code::E001).map(|d| d.line).collect();
            assert_eq!(got, want.to_vec(), "{name}: {report:?}");
            assert!(report.diagnostics.iter().all(|d| d.hint.is_some()), "{name}: every diagnostic has a hint");
        }
    }

    #[test]
    fn e001_messages_and_positions() {
        let report = one_file("## a\n\n```rule\nwhen: run\ndenny: npm\n```\n");
        let d = &report.diagnostics[0];
        assert_eq!((d.code, d.line, d.col), (Code::E001, 5, 1));
        assert!(d.message.contains("unknown key `denny`") && d.message.contains("valid:") && d.message.contains("deny"), "{}", d.message);
        assert_eq!(d.hint.as_deref(), Some("did you mean `deny`?"));
        assert_eq!(report.summary.rules, 0, "a broken block is not a rule");
        assert_eq!(exit_status(&report, false), EXIT_PROBLEMS);

        let report = one_file("## a\n\n1. step\n\n    ```rule\n    when: run\n    deny: npm\n    ```\n");
        assert_eq!(at(&report, &[Code::E001]), ["5:5 E001"]);
        assert!(report.diagnostics[0].message.starts_with("this ```rule block is not read"), "{}", report.diagnostics[0].message);
        let report = one_file("## a\n\n> ```scenario\n> task: x\n> ```\n");
        assert_eq!(at(&report, &[Code::E001]), ["3:3 E001"]);
    }

    #[test]
    fn e001_scenario_targets() {
        let good = "## a\n\n```rule\nwhen: run\ndeny: npm\nok: pnpm i\nbad: npm i\n```\n";
        // An unknown id is reported at the scenario.
        let report = one_file(&format!("{good}\n```scenario\nrule: a, nope\ntask: t\n```\n"));
        let found: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::E001).collect();
        assert_eq!(found.len(), 1, "{report:?}");
        assert_eq!((found[0].line, found[0].rule_id.as_deref()), (10, Some("nope")));
        // A checks.yaml rule is a rule.
        let known = with_sidecar(vec![in_repo("CLAUDE.md", "## x\n\n```scenario\nrule: pnpm-only\ntask: t\n```\n")], SIDECAR);
        assert_eq!(at(&run_lint(&known), &[Code::E001]), none());
        // A rule defined in another file of the repository is a rule.
        let across = input(vec![in_repo("AGENTS.md", good), in_repo("CLAUDE.md", "## x\n\n```scenario\nrule: a\ntask: t\n```\n")]);
        assert_eq!(at(&run_lint(&across), &[Code::E001]), none());
        // The target's own block is broken: one E001, the block's, not two.
        let broken = one_file("## a\n\n```rule\nwhen: run\ndenny: npm\n```\n\n```scenario\nrule: a\ntask: t\n```\n");
        assert_eq!(at(&broken, &[Code::E001]), ["5:1 E001"], "{broken:?}");
    }

    // ----- E002 -----------------------------------------------------------

    const RULE_A: &str = "## pnpm-only\n\n```rule\nwhen: run\ndeny: npm\nok: pnpm i\nbad: npm i\n```\n";

    #[test]
    fn e002_cases() {
        // Two files of one repository: the later file (path order) is flagged and names the first.
        let report = run_lint(&input(vec![in_repo("AGENTS.md", RULE_A), in_repo("CLAUDE.md", &format!("# t\n\n{RULE_A}"))]));
        let dups: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::E002).collect();
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].headline(), "CLAUDE.md:5:1: error[E002]: rule `pnpm-only` is already defined at AGENTS.md:3");
        assert_eq!(dups[0].rule_id.as_deref(), Some("pnpm-only"));
        assert_eq!(dups[0].hint.as_deref(), Some("give one of the blocks its own `id:`"));

        // Twice more under one heading: every later definition.
        let block = "```rule\nwhen: run\ndeny: npm\nok: pnpm i\nbad: npm i\n```\n";
        let report = one_file(&format!("## x\n\n{block}\n{block}\n{block}"));
        assert_eq!(at(&report, &[Code::E002]), ["10:1 E002", "17:1 E002"]);

        // An `id:` on one of them is the fix.
        let report = one_file(&format!("## x\n\n{block}\n```rule\nid: y\nwhen: run\ndeny: yarn\nok: pnpm i\nbad: yarn\n```\n"));
        assert_eq!(at(&report, &[Code::E002]), none());

        // checks.yaml comes first.
        let report = run_lint(&with_sidecar(vec![in_repo("CLAUDE.md", RULE_A)], SIDECAR));
        let dup = report.diagnostics.iter().find(|d| d.code == Code::E002).expect("E002");
        assert!(dup.message.ends_with("is already defined at .ratchet/checks.yaml"), "{}", dup.message);

        // Files outside any repository share no plan: the same id twice is fine.
        let report = run_lint(&input(vec![outside("a/SKILL.md", RULE_A), outside("b/SKILL.md", RULE_A)]));
        assert_eq!(at(&report, &[Code::E002]), none());

        // Two repositories in one run do not share ids either.
        let other = LintFile::new("other/CLAUDE.md", RULE_A, Some(PathBuf::from("/other")), Some("CLAUDE.md".into()));
        let report = run_lint(&input(vec![in_repo("CLAUDE.md", RULE_A), other]));
        assert_eq!(at(&report, &[Code::E002]), none());
    }

    // ----- E003, E004 -----------------------------------------------------

    #[test]
    fn e003_e004_cases() {
        // (name, block body, expected `line:col CODE`, examples run); the body starts on line 4
        let cases: &[(&str, &str, &[&str], usize)] = &[
            ("run: all examples right", "when: run\ndeny: npm *, npx *\nok: pnpm add ms\nbad: npm install ms\nbad: sh -c 'npx tsc'", &[], 3),
            ("run: a bad the rule misses", "when: run\ndeny: npm *\nok:   pnpm add ms\nbad:  yarnpkg add ms", &["7:7 E003"], 2),
            ("run: an ok the rule catches", "when: run\ndeny: npm *\nok:   npm ls\nbad:  npm install ms", &["6:7 E004"], 2),
            ("run: asking for the version runs nothing", "when: run\ndeny: npm *\nok: npm --version\nbad: npm i", &[], 2),
            (
                "run: subcommand and flag",
                "when: run\ndeny: git commit --no-verify\nok: git commit -m x\nbad: git commit --no-verify -m x\nbad: git push --no-verify",
                &["8:6 E003"],
                3,
            ),
            ("run: items", "when: run\ndeny: npm\nok: pnpm i\nbad:\n  - npm i\n  - yarn add x", &["9:5 E003"], 3),
            (
                "write: paths",
                "when: write\ndeny: **/pnpm-lock.yaml\nok: package.json\nbad: packages/a/pnpm-lock.yaml\nbad: pnpm-lock.yml\nok: pnpm-lock.yaml",
                &["8:6 E003", "9:5 E004"],
                4,
            ),
            (
                "commit: lines",
                "when: commit\npattern: \\.(skip|only)\\(\nin: test/**\nok: test('x', () => {})\nbad: test.skip('x', () => {})\nbad: test.todo('x')\nok: it.only('x')",
                &["9:6 E003", "10:5 E004"],
                4,
            ),
            (
                "finish: traces",
                "when: finish\nrequire: pnpm test\nafter: src/**\nok:  edit src/a.js -> run pnpm test -> stop\nbad: run pnpm test -> edit src/a.js -> stop\nbad: edit src/a.js -> fail pnpm test\nbad: edit src/a.js -> run pnpm test\nok: edit src/a.js -> stop",
                &["10:6 E003", "11:5 E004"],
                5,
            ),
        ];
        for (name, body, want, ran) in cases {
            let report = one_file(&format!("## r\n\n```rule\n{body}\n```\n"));
            assert_eq!(at(&report, &[Code::E001]), none(), "{name}: the block compiles: {report:?}");
            assert_eq!(at(&report, &[Code::E003, Code::E004]), want.to_vec(), "{name}");
            assert_eq!(report.summary.examples, *ran, "{name}: examples run");
        }
    }

    #[test]
    fn e003_message_and_position() {
        let report = one_file("# Project\n\n## pnpm-only\nUse pnpm.\n\n```rule\nwhen: run\ndeny: npm *\nok:   pnpm add ms\nok:   npm ls\nbad:  npm install ms\nbad:  yarnpkg add ms\n```\n");
        let lines: Vec<String> = report.diagnostics.iter().map(Diagnostic::headline).collect();
        assert_eq!(
            lines,
            [
                "CLAUDE.md:10:7: error[E004]: `ok` example is caught by `pnpm-only`: npm ls",
                "CLAUDE.md:12:7: error[E003]: `bad` example is not caught by `pnpm-only`: yarnpkg add ms",
            ]
        );
        assert_eq!(report.diagnostics[1].hint.as_deref(), Some("widen the rule or remove the example"));
        assert_eq!((report.summary.rules, report.summary.examples, report.summary.errors), (1, 4, 2));
    }

    #[test]
    fn kind_blocks_are_checked_from_their_fixtures() {
        let block = |tests: &str| {
            format!("## lockfile\nNever edit it.\n\n```rule\nkind: action\nlevel: shadow\nmatch: {{ write: [\"**/pnpm-lock.yaml\"] }}\nmessage: m\n{tests}```\n")
        };
        let good = one_file(&block("tests: { match: [\"a/pnpm-lock.yaml\"], no_match: [\"package.json\"] }\n"));
        assert_eq!(good.diagnostics, Vec::new(), "{good:?}");
        assert_eq!(good.summary.examples, 2);
        // A fixture that fails is reported at the block: the YAML has no positions.
        let bad = one_file(&block("tests: { match: [\"package.json\"], no_match: [\"pnpm-lock.yaml\"] }\n"));
        assert_eq!(at(&bad, &[Code::E003, Code::E004]), ["4:1 E003", "4:1 E004"], "{bad:?}");
        let without = one_file(&block(""));
        assert_eq!(at(&without, &[Code::W101]), ["4:1 W101"]);

        let diff = "## migrations\nNever edit one.\n\n```rule\nkind: artifact\nlevel: shadow\nscope: { paths: [\"m/*.sql\"] }\ncheck: { diff: { modified_or_deleted: true, existed_at: base } }\nmessage: m\ntests:\n  - { base: [m/1.sql], modified: [m/1.sql], expect: fail }\n  - { base: [], added: [m/2.sql], expect: fail }\n  - { base: [], added: [m/3.sql], expect: pass }\n```\n";
        let report = one_file(diff);
        assert_eq!(at(&report, &[Code::E001, Code::E003, Code::E004, Code::W101]), ["4:1 E003"], "{report:?}");
        assert!(report.diagnostics[0].message.ends_with("diff fixture 2"), "{}", report.diagnostics[0].message);
    }

    // ----- E005 -----------------------------------------------------------

    const TWO_RULES: &str = "## pnpm-only\nUse pnpm.\n\n```rule\nwhen: run\ndeny: npm *, npx *\nok: pnpm add ms\nbad: npm i\n```\n\n## use-npx-for-tsc\nTypecheck with npx.\n\n```rule\nwhen: run\ndeny: tsc\nok:   npx tsc --noEmit\nbad:  tsc\n```\n";

    #[test]
    fn e005_names_both_rules() {
        let report = one_file(TWO_RULES);
        let found: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::E005).collect();
        assert_eq!(found.len(), 1, "{report:?}");
        assert_eq!(
            found[0].headline(),
            "CLAUDE.md:17:7: error[E005]: `ok` example of `use-npx-for-tsc` is caught by `pnpm-only` (CLAUDE.md:4): npx tsc --noEmit"
        );
        assert_eq!(found[0].rule_id.as_deref(), Some("use-npx-for-tsc"));
        assert_eq!(found[0].hint.as_deref(), Some(default_hint(Code::E005)));
    }

    #[test]
    fn e005_cases() {
        let rule = |id: &str, body: &str| format!("## {id}\n\n```rule\n{body}\n```\n\n");
        let todo = |scope: &str| rule("todo", &format!("when: commit\npattern: TODO\n{scope}ok: // done\nbad: // TODO"));
        let fixme = rule("fixme", "when: commit\npattern: FIXME\nin: src/**\nok: // TODO later\nbad: // FIXME");
        let npx = rule("a", "when: run\ndeny: npx\nok: pnpm i\nbad: npx x");
        let tsc = rule("b", "when: run\ndeny: tsc\nok: npx tsc\nbad: tsc");
        // (name, files, checks.yaml, number of E005)
        let cases: Vec<(&str, Vec<LintFile>, Option<&str>, usize)> = vec![
            ("caught by a checks.yaml rule", vec![in_repo("CLAUDE.md", &tsc)], Some(SIDECAR), 1),
            ("caught by a rule of another file", vec![in_repo("AGENTS.md", &npx), in_repo("CLAUDE.md", &tsc)], None, 1),
            ("no conflict", vec![in_repo("CLAUDE.md", &npx)], Some(SIDECAR), 0),
            (
                "a write rule and a run rule never meet",
                vec![in_repo(
                    "CLAUDE.md",
                    &format!("{}{}", rule("w", "when: write\ndeny: npm\nok: src/a.js\nbad: npm"), rule("r", "when: run\npattern: a\\.js\nok: npm\nbad: cat a.js")),
                )],
                None,
                0,
            ),
            (
                "write rules",
                vec![in_repo(
                    "CLAUDE.md",
                    &format!(
                        "{}{}",
                        rule("env", "when: write\ndeny: .env*\nok: src/.env.example\nbad: .env"),
                        rule("examples", "when: write\ndeny: **/*.example\nok: a.txt\nbad: x/.env.example")
                    ),
                )],
                None,
                1,
            ),
            ("commit rules with the same `in`", vec![in_repo("CLAUDE.md", &format!("{}{fixme}", todo("in: src/**\n")))], None, 1),
            ("commit rules, one without `in`", vec![in_repo("CLAUDE.md", &format!("{}{fixme}", todo("")))], None, 1),
            ("commit rules with different `in` are not compared", vec![in_repo("CLAUDE.md", &format!("{}{fixme}", todo("in: docs/**\n")))], None, 0),
            (
                "finish rules are not compared",
                vec![in_repo(
                    "CLAUDE.md",
                    &format!(
                        "{}{}",
                        rule("t1", "when: finish\nrequire: pnpm test\nok: edit a -> run pnpm test\nbad: edit a"),
                        rule("t2", "when: finish\nrequire: pnpm lint\nok: edit a -> run pnpm lint\nbad: edit a")
                    ),
                )],
                None,
                0,
            ),
            ("files outside a repository are not compared", vec![outside("a/SKILL.md", &npx), outside("b/SKILL.md", &tsc)], None, 0),
        ];
        for (name, files, sidecar, want) in cases {
            let input = match sidecar {
                Some(text) => with_sidecar(files, text),
                None => input(files),
            };
            let report = run_lint(&input);
            assert_eq!(at(&report, &[Code::E001, Code::E003, Code::E004]), none(), "{name}: {report:?}");
            assert_eq!(at(&report, &[Code::E005]).len(), want, "{name}: {report:?}");
        }
    }

    // ----- W101 -----------------------------------------------------------

    #[test]
    fn w101_cases() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("none", "", Some("rule `r` has no examples")),
            ("only ok", "   ok: pnpm i\n", Some("rule `r` has no `bad` example")),
            ("only bad", "   bad: npm i\n", Some("rule `r` has no `ok` example")),
            ("both", "   ok: pnpm i\n   bad: npm i\n", None),
        ];
        for (name, examples, want) in cases {
            let report = one_file(&format!("## r\n\n   ```rule\n   when: run\n   deny: npm\n{examples}   ```\n"));
            let found: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W101).collect();
            assert_eq!(found.iter().map(|d| d.message.as_str()).collect::<Vec<_>>(), want.iter().copied().collect::<Vec<_>>(), "{name}: {report:?}");
            // At the fence, whose indentation gives the column.
            assert!(found.iter().all(|d| (d.line, d.col) == (3, 4)), "{name}: {found:?}");
        }
        let report = one_file("## tests-before-done\nRun the suite.\n\n```rule\nwhen: finish\nrequire: pnpm test\nafter: src/**, test/**\n```\n");
        assert_eq!(report.diagnostics[0].headline(), "CLAUDE.md:4:1: warning[W101]: rule `tests-before-done` has no examples");
    }

    // ----- W103: files the reader is told to make --------------------------

    #[test]
    fn a_path_is_where_a_file_is_put_only_after_a_verb_of_its_own_clause() {
        use super::prose::PutSense;
        let puts = |line: &str, token: &str| {
            let at = line.find(&format!("`{token}`")).unwrap();
            PutSense::of(line).puts_there(at, token)
        };
        assert!(puts("2. Write the final report to `reports/week-42.md`.", "reports/week-42.md"));
        assert!(puts("Save the chart as `reports/chart.png`.", "reports/chart.png"));
        assert!(puts("Store the raw numbers in `reports/raw.json`.", "reports/raw.json"));
        assert!(puts("Copy `templates/base.md` to `docs/week-42.md`.", "docs/week-42.md"));
        assert!(puts("Move it into `archive/2024/`.", "archive/2024/"));
        // The source of a copy, a directory something is written in, a
        // verb of another sentence or cell, or one in code: still checked.
        assert!(!puts("Copy `templates/base.md` to `docs/week-42.md`.", "templates/base.md"));
        assert!(!puts("Write unit tests in `tests/unit/`.", "tests/unit/"));
        assert!(!puts("We store the numbers. They go to `reports/gone.md`.", "reports/gone.md"));
        assert!(!puts("| store | goes to `reports/gone.md` |", "reports/gone.md"));
        assert!(!puts("Run `write` to `reports/gone.md`.", "reports/gone.md"));
        assert!(!puts("Read the settings at `conf/app.toml`.", "conf/app.toml"));
        // The preposition belongs to another word than the verb.
        assert!(!puts("Write the summary as described in `docs/gone.md`.", "docs/gone.md"));
        assert!(!puts("Generate the client according to `api/gone.yaml`.", "api/gone.yaml"));
        assert!(!puts("Then move on to `steps/gone.md`.", "steps/gone.md"));
    }

    #[test]
    fn a_list_under_a_create_the_following_files_lead_in_is_files_to_make() {
        use super::prose::listed_to_create;
        let text = "# A\n\nCreate the following files:\n\n- `src/a.rs` with\n  the API\n- `src/b.rs`\n\nThen run `scripts/x.sh`.\n- `src/c.rs`\n\n**Add these new files:**\n\n1. `src/d.rs`\n\n## Next\n\n- `src/e.rs`\n\nUpdate the following files:\n\n- `src/f.rs`\n";
        let file = skill::parse_skill_file("AGENTS.md", text);
        let listed: Vec<u32> = listed_to_create(&file.prose).into_iter().collect();
        assert_eq!(listed, [5, 6, 7, 14], "{:?}", file.prose);

        // A lead-in that is a step of a list holds only the items nested
        // under it; lead-ins that only mention the files hold nothing.
        let text = "# A\n\n1. Create the following files:\n   - `src/a.rs`\n     the API\n2. Run `scripts/gone.sh`.\n\nMake sure the following files exist:\n\n- `src/b.rs`\n\nAdd tests for the following files:\n\n- `src/c.rs`\n\nCreate the following files in `src/`:\n\n- `src/d.rs`\n";
        let file = skill::parse_skill_file("AGENTS.md", text);
        let listed: Vec<u32> = listed_to_create(&file.prose).into_iter().collect();
        assert_eq!(listed, [4, 5], "{:?}", file.prose);
    }

    // ----- W102 -----------------------------------------------------------

    #[test]
    fn w102_sentences() {
        // (sentence on line 3 of a plain section, column of the diagnostic or 0 for none)
        let cases: &[(&str, u32)] = &[
            // Instructions.
            ("Never commit with --no-verify.", 1),
            ("- Always run the tests before you finish.", 3),
            ("You must run `pnpm test`.", 5),
            ("Do not edit generated files.", 1),
            ("Tests are required before merging.", 11),
            ("Use pnpm, never npm.", 11),
            ("Run the linter and do not skip hooks.", 20),
            ("You should always squash.", 12),
            ("Client code NEVER imports server code.", 13),
            ("**Never** push to main.", 3),
            ("1. Do NOT repeat root AGENTS.md content.", 4),
            ("The PDF must be regenerated first.", 9),
            ("Lists use `bullet: true`, never a literal bullet.", 27),
            ("Remember to always run the formatter.", 13),
            ("Ünïcödé first; never skip it.", 16),
            // Descriptions: the absolute has a subject other than the reader.
            ("The function always returns a list.", 0),
            ("`useEffectEvent` always calls the latest version.", 0),
            ("It routes by category so you never maintain a list.", 0),
            ("Internal removals that were never in the previous release.", 0),
            ("Similar hook names do not prove lifecycle parity.", 0),
            ("Otherwise the condition can never be true.", 0),
            ("It adds labels and never replaces them.", 0),
            ("Keep it below the timeout, otherwise `vi.waitFor()` never gets there.", 0),
            ("**No stale closures** - Always operates on the latest state value", 0),
            ("You do not need a build step.", 0),
            // Conditions.
            ("If the runtime must execute inside the sandbox, add bridge files.", 0),
            ("When a field is required it is listed below.", 0),
            ("PREFER `#[expect()]` over `[allow()]` if clippy must be disabled", 0),
            ("When committing, never pass --no-verify.", 18),
            // `required` that describes rather than requires.
            ("Install the runtime dependencies required by the harness.", 0),
            ("- `name` (required): the skill name", 0),
            ("**Required:** Python 3.8", 0),
            ("REQUIRED: Python 3.8", 0),
            ("This step is not required.", 0),
            ("A review may be required.", 0),
            ("List the required fields first.", 0),
            // Not sentences of the skill.
            ("**Always:**", 0),
            ("Always required:", 0),
            ("Two checks, always:", 0),
            ("All of these must hold:", 14),
            ("Is a changeset always needed?", 0),
            ("Must I run the tests?", 0),
            ("\"Always be closing\" is the slogan.", 0),
            ("A linter is a must.", 0),
            ("Mark the must-have items.", 0),
            ("It must have been deleted earlier.", 0),
            ("Set `always: true` in the config.", 0),
            ("Run `do not track` mode.", 0),
            ("| never | always | must |", 0),
            ("7.1 [State Must Represent Ground Truth](#71-state-must-represent-ground-truth)", 0),
            ("See [the rules](RULES.md); never skip them.", 28),
            ("Prefer small commits.", 0),
        ];
        for (sentence, col) in cases {
            let report = one_file(&format!("# Project\n\n{sentence}\n"));
            let want: Vec<String> = if *col == 0 { Vec::new() } else { vec![format!("3:{col} W102")] };
            assert_eq!(at(&report, &[Code::W102]), want, "{sentence}");
        }
    }

    #[test]
    fn w102_japanese() {
        // (line, column in characters); 0 = no claim.
        let cases: &[(&str, u32)] = &[
            ("- push を忘れない。", 11),
            ("- コミットは必ず署名する。", 8),
            ("- `eval` の使用は禁止。", 14),
            ("- 失敗はユーザーに報告する。", 0),
            ("- この検査は `ず` を含んでもパスの誤りを拾う。", 0),
            ("- 設定はまだ入っていない。", 0),
            ("- **テストを書く。** 読む側もテストの無い変更を受け入れない。", 3),
            // The predicate's language picks the rules.
            ("- この変数は never 型を返す。", 0),
            ("- Never translate 「設定」 in UI strings.", 3),
            ("- git reset HEAD を禁止。", 19),
            ("- Never translate 「設定画面」.", 3),
            ("- `pnpm test` を実行しないとダメ。", 19),
            ("- テストは CI で回す（手元の設定を前提にしない）。", 25),
        ];
        for (line, col) in cases {
            let report = one_file(&format!("# Project\n\n{line}\n"));
            let got = at(&report, &[Code::W102]);
            let want: Vec<String> = if *col == 0 { Vec::new() } else { vec![format!("3:{col} W102")] };
            assert_eq!(got.first().cloned().into_iter().collect::<Vec<_>>(), want, "{line}: {got:?}");
        }
    }

    #[test]
    fn w102_turkish() {
        // (line, column in characters); 0 = no claim.
        let cases: &[(&str, u32)] = &[
            ("- Testleri atlama.", 12),
            ("- **ASLA `git push` çalıştırma.**", 5),
            ("- `any` kullanılmaz.", 9),
            ("- Commit'ten önce testler çalıştırılmalı.", 27),
            ("- Inline style yasaktır.", 16),
            ("- Mümkünse küçük PR aç.", 0),
            ("- Testleri çalıştır.", 0),
            ("- Bu komut Windows'ta çalışmaz.", 0),
            ("- Dosya silme", 0),
            // The sentence's language picks the rules.
            ("- Bu değişken never tipini döndürür.", 0),
            ("- Never translate \"kullanma\" in the UI.", 3),
            // The word in the code span is no Turkish.
            ("- Set `yasak` to false.", 0),
        ];
        for (line, col) in cases {
            let report = one_file(&format!("# Proje\n\n{line}\n"));
            let want: Vec<String> = if *col == 0 { Vec::new() } else { vec![format!("3:{col} W102")] };
            assert_eq!(at(&report, &[Code::W102]), want, "{line}");
        }
    }

    #[test]
    fn w102_where_it_is_not_raised() {
        let rule = "```rule\nwhen: run\ndeny: npm\nok: pnpm i\nbad: npm i\n```\n";
        // (name, markdown, expected diagnostics)
        let cases: Vec<(&str, String, Vec<&str>)> = vec![
            ("plain section", "## Commits\nNever force-push.\n".into(), vec!["2:1 W102"]),
            ("two sentences on a line", "## c\nNever force-push. Always rebase first.\n".into(), vec!["2:1 W102", "2:19 W102"]),
            ("a section with a rule block", format!("## pnpm-only\nNever use npm.\n\n{rule}\nAlways use pnpm.\n"), vec![]),
            ("a broken rule block still covers its section", "## a\nNever use npm.\n\n```rule\nwhen: run\ndenny: npm\n```\n".into(), vec![]),
            ("the block covers its own section only", format!("## pnpm-only\nNever use npm.\n\n{rule}\n## Other\nNever force-push.\n"), vec!["12:1 W102"]),
            ("a subsection is another section", format!("## pnpm-only\n\n{rule}\n### Details\nNever force-push.\n"), vec!["11:1 W102"]),
            ("a scenario block is not a rule", "## a\nNever use npm.\n\n```scenario\ntask: t\n```\n".into(), vec!["2:1 W102"]),
            ("advice heading", "## Style\nAlways use tabs.\n".into(), vec![]),
            (
                "heading words",
                "## Coding guidelines\nNever nest.\n\n## Notes\nAlways x y.\n\n## Preferences\nNever x y.\n\n## Advice for reviewers\nNever x y.\n".into(),
                vec![],
            ),
            ("below an advice heading", "# Style\n\n## Naming\nAlways use snake_case.\n\n# Rules\nNever push.\n".into(), vec!["7:1 W102"]),
            ("advice marker", "## a\nNever push.\n\n<!-- ratchet: advice -->\nAlways rebase.\n\n## b\nNever merge.\n".into(), vec!["2:1 W102", "8:1 W102"]),
            ("a marker before the first heading covers the file", "<!-- ratchet: advice -->\n# a\nNever push.\n\n## b\nNever merge.\n".into(), vec![]),
            ("frontmatter", "---\nname: x\ndescription: Always use this skill. Never skip it.\n---\n# a\nfine\n".into(), vec![]),
            ("heading text", "## Never do this\nfine\n".into(), vec![]),
            ("code fence", "## a\n\n```sh\n# never run this\n```\n\n~~~\nAlways x y.\n~~~\n".into(), vec![]),
            ("html comment", "## a\n<!-- Never push. -->\n<!--\nAlways rebase.\n-->\n".into(), vec![]),
            (
                "fence nested in a list item",
                "## a\n\n1. Step\n\n    ```text\n    Never run this line\n    ```\n\n2. Never skip step two.\n".into(),
                vec!["9:4 W102"],
            ),
            ("fence in a blockquote", "## a\n\n> ```\n> You must not see this\n> ```\n".into(), vec![]),
            ("an unclosed nested fence ends at the next heading", "## a\n\n    ```text\n    Never x y\n\n## b\nNever push.\n".into(), vec!["7:1 W102"]),
        ];
        for (name, text, want) in cases {
            let report = one_file(&text);
            assert_eq!(at(&report, &[Code::W102]), want, "{name}: {report:?}");
            assert_eq!(report.summary.unchecked_claims, want.len(), "{name}");
        }
    }

    #[test]
    fn w102_message() {
        let report = one_file("# P\n\nNever commit with --no-verify.\n");
        assert_eq!(report.diagnostics[0].headline(), "CLAUDE.md:3:1: warning[W102]: unchecked claim: \"Never commit with --no-verify.\"");
        assert!(report.is_enforceable_w102(&report.diagnostics[0]));
        assert!(report.diagnostics[0].hint.as_deref().unwrap_or("").contains("no-verify"));
        let long = format!("Never {}.", "x ".repeat(200));
        let report = one_file(&format!("# P\n\n{long}\n"));
        assert!(report.diagnostics[0].message.chars().count() < 170 && report.diagnostics[0].message.ends_with("...\""));
        assert!(!report.is_enforceable_w102(&report.diagnostics[0]));
        assert_eq!(report.diagnostics[0].hint.as_deref(), Some(default_hint(Code::W102)));
        // A plain skill outside a repository is linted the same way.
        let report = run_lint(&input(vec![outside("x/SKILL.md", "# P\n\nNever push.\n")]));
        assert_eq!(at(&report, &[Code::W102]), ["3:1 W102"]);
    }

    // ----- W103 -----------------------------------------------------------

    fn stale(path: &str, line: &str, facts: &Fake) -> Vec<String> {
        let file = in_repo(path, &format!("# P\n\n{line}\n"));
        check_stale_references(&file, facts).into_iter().map(|d| d.message).collect()
    }

    #[test]
    fn w103_paths() {
        let missing = |p: &str| vec![format!("`{p}` does not exist")];
        // (file, prose line, expected messages)
        let cases: Vec<(&str, &str, Vec<String>)> = vec![
            // Stale: the directory is there, the file is not.
            ("CLAUDE.md", "Run `scripts/release.sh` to ship.", missing("scripts/release.sh")),
            ("CLAUDE.md", "Run `./scripts/release.sh`.", missing("scripts/release.sh")),
            ("CLAUDE.md", "See `docs/setup.md`, then `docs/guide.md`.", missing("docs/setup.md")),
            ("CLAUDE.md", "Use `.github/PULL_REQUEST_TEMPLATE.md`.", missing(".github/PULL_REQUEST_TEMPLATE.md")),
            ("CLAUDE.md", "Read `skills/pdf/forms/`.", missing("skills/pdf/forms/")),
            ("skills/pdf/SKILL.md", "Run `scripts/nope.py`.", missing("scripts/nope.py")),
            // Present.
            ("CLAUDE.md", "Run `scripts/build.sh`, read `docs/guide.md` and `skills/pdf/`.", vec![]),
            ("skills/pdf/SKILL.md", "Run `scripts/fill.py` (see `docs/guide.md` and `../../scripts/build.sh`).", vec![]),
            ("CLAUDE.md", "The module `src/core/devalue` does it, `src/core/missing` too.", vec![]),
            // Globs, URLs, placeholders, absolute and home paths.
            ("CLAUDE.md", "`scripts/*.sh` `scripts/**` `scripts/[a-z].sh` `scripts/{a,b}.sh` `scripts/a?.sh`", vec![]),
            ("CLAUDE.md", "`https://x.dev/scripts/a.sh` `git://scripts/a.sh` `scripts/a.sh://x`", vec![]),
            ("CLAUDE.md", "`<repo>/scripts/a.sh` `scripts/<name>.sh` `$HOME/scripts/a.sh` `scripts/$NAME.sh` `scripts/...` `scripts/{name}.sh`", vec![]),
            ("CLAUDE.md", "`/usr/scripts/a.sh` `~/scripts/a.sh` `C:\\scripts\\a.sh` `-scripts/a.sh` `@scripts/a.sh`", vec![]),
            // Things with a slash that are not paths of this repository.
            ("CLAUDE.md", "`application/json` `origin/main` `next/image` `and/or` `2024/01/15` `1/2` `feat/my-branch` `owner/repo`", vec![]),
            ("CLAUDE.md", "Name the branch `docs/my-branch` or call `scripts/list`.", vec![]),
            ("packages/a/AGENTS.md", "Import from `b/src/y.ts` or `b/config`.", vec![]),
            // Bare names are never checked.
            ("CLAUDE.md", "`output.pdf` `Node.js` `console.log` `README.md` `nope.sh` `.env`", vec![]),
            // Build output and dependencies.
            ("CLAUDE.md", "`dist/index.js` `node_modules/x/y.js` `scripts/build/x.js` `target/release/ratchet`", vec![]),
            // Ignored by git: made at run time.
            ("CLAUDE.md", "Tokens live in `scripts/secret.sh`.", vec![]),
            // Spans with spaces: script paths (*.sh/*.py/*.mjs/*.ts/*.js) are checked; non-script paths are skipped.
            (
                "CLAUDE.md",
                "`scripts/release.sh --dry-run` and `bash scripts/release.sh` and `cat docs/nope.md`",
                vec!["`scripts/release.sh` does not exist".to_owned(), "`scripts/release.sh` does not exist".to_owned()],
            ),
            // Illustrations, files to be made, files that are gone.
            ("CLAUDE.md", "A script, e.g. `scripts/demo.sh`, goes here.", vec![]),
            ("CLAUDE.md", "For example `scripts/demo.sh`.", vec![]),
            ("CLAUDE.md", "Create `docs/plan.md` first.", vec![]),
            ("CLAUDE.md", "A task may justify a `scripts/rotate.py` helper.", vec![]),
            ("CLAUDE.md", "`docs/old.md` was removed in v2.", vec![]),
            ("CLAUDE.md", "Run `scripts/fast.sh` when it is on disk.", vec![]),
            ("CLAUDE.md", "Write the report to a new `docs/report.md`.", vec![]),
            ("CLAUDE.md", "Read `docs/turbo.md` (if exists).", vec![]),
            ("CLAUDE.md", "If `docs/firm.md` is present, read it first.", vec![]),
            ("CLAUDE.md", "In the upstream source repository it is `docs/template.md`.", vec![]),
            // Placeholders that look like files.
            ("CLAUDE.md", "Mentions use the short form `docs/filename.md` or `docs/your-notes.md`.", vec![]),
            ("CLAUDE.md", "Load `phases/phaseN.md` for phase N.", vec![]),
            // A skill written to be installed elsewhere: only its own folder can go stale.
            ("skills/pdf/SKILL.md", "Workflows live in `.github/workflows/ci.yml`; notes in `docs/LOOP.md`.", vec![]),
            ("skills/pdf/SKILL.md", "Run `npm run nope`, `pnpm run nope` or `make nope` in your project.", vec![]),
            // A skill the repository keeps for its own agents describes the repository.
            (".claude/skills/release/SKILL.md", "Then run `scripts/release.sh`.", missing("scripts/release.sh")),
            (".claude/skills/release/SKILL.md", "Then run `pnpm run nope`.", vec!["`pnpm run nope`: no script `nope` in package.json".to_owned()]),
            // The path of a neighbouring skill, written the way that skill writes it.
            ("skills/docx/SKILL.md", "The filler is `pdf`'s `scripts/fill.py`; ours is `scripts/gone.py`.", vec![]),
            // A path written relative to a directory the prose has just named.
            ("CLAUDE.md", "The plugin's logo is `assets/logo.png`; Claude reads `.claude-plugin/plugin.json`.", vec![]),
            ("CLAUDE.md", "The icon is `assets/icno.png`.", missing("assets/icno.png")),
            // Guidance under a fixtures or templates folder describes some other root.
            ("skills/pdf/evals/fixtures/a/AGENTS.md", "Lessons live in `docs/LOOP.md`; run `make nope`.", vec![]),
            ("templates/AGENTS.md", "See `scripts/release.sh`.", vec![]),
        ];
        let facts = repo();
        for (file, line, want) in cases {
            assert_eq!(stale(file, line, &facts), want, "{file}: {line}");
        }
    }

    #[test]
    fn w103_positions_hints_and_fences() {
        let report = one_file("# P\n\nSee also the `scripts/release.sh` script.\n");
        assert_eq!(report.diagnostics[0].headline(), "CLAUDE.md:3:15: warning[W103]: `scripts/release.sh` does not exist");
        assert_eq!(report.diagnostics[0].hint.as_deref(), Some("scripts/ has no `release.sh`; fix the name, or remove the reference"));
        assert_eq!(report.summary.stale_references, 1);

        // A near miss names the file that is there.
        let report = one_file("# P\n\nUse `.github/PULL_REQUEST_TEMPLATE.md` and `scripts/biuld.sh`.\n");
        let hints: Vec<&str> = report.diagnostics.iter().filter_map(|d| d.hint.as_deref()).collect();
        assert_eq!(hints, ["did you mean `.github/pull_request_template.md`?", "did you mean `scripts/build.sh`?"]);

        // Columns count characters, not bytes.
        let report = one_file("# P\n\nÜber `scripts/release.sh`.\n");
        assert_eq!(at(&report, &[Code::W103]), ["3:7 W103"]);

        // Nothing in a code fence is a reference, at any indentation; nor in
        // a rule block, a comment or frontmatter.
        let quiet = [
            "# P\n\n```sh\ncat `scripts/nope.sh`\n```\n",
            "# P\n\n1. Step\n\n    ```sh\n    run `scripts/nope.sh` and `pnpm run nope`\n    ```\n",
            "# P\n\n> ```\n> `scripts/nope.sh`\n> ```\n",
            "# P\n\n<!-- `scripts/nope.sh` -->\n",
            "---\ndescription: uses `scripts/nope.sh`\n---\n# P\n",
            "## r\n\n```rule\nwhen: write\ndeny: scripts/nope.sh\nok: a\nbad: scripts/nope.sh\n```\n",
        ];
        for text in quiet {
            assert_eq!(at(&one_file(text), &[Code::W103]), none(), "{text}");
        }

        // A path of a layout the file draws in a tree is an illustration.
        let tree = "# P\n\n```\ncloud/\n|-- SKILL.md\n`-- docs/\n    |-- aws.md\n    `-- gcp.md\n```\n\nWhen the user picks AWS, read `docs/aws.md`; `docs/azure.md` is next.\n";
        let report = one_file(tree);
        assert_eq!(report.diagnostics.iter().map(|d| d.message.as_str()).collect::<Vec<_>>(), ["`docs/azure.md` does not exist"]);

        // Outside a repository nothing can be resolved: no W103 at all.
        let report = run_lint(&input(vec![outside("x/SKILL.md", "# P\n\nRun `scripts/release.sh`, `pnpm run nope`, `make nope`.\n")]));
        assert_eq!(report.diagnostics, Vec::new());
    }

    #[test]
    fn w103_scripts_and_targets() {
        let script = |manager: &str, name: &str| format!("`{manager} {name}`: no script `{name}` in package.json");
        let target = |name: &str| format!("`make {name}`: no target `{name}` in the Makefile");
        let cases: Vec<(&str, Vec<String>)> = vec![
            // pnpm
            ("`pnpm run lint` `pnpm lint` `pnpm run test:unit` `pnpm build --watch`", vec![]),
            ("`pnpm run lnt`", vec![script("pnpm run", "lnt")]),
            ("`pnpm lnt`", vec![script("pnpm", "lnt")]),
            ("`pnpm install` `pnpm add ms` `pnpm test` `pnpm dlx x` `pnpm exec tsc` `pnpm i` `pnpm why x` `pnpm up`", vec![]),
            ("`pnpm tsc --noEmit` `pnpm eslint .` `pnpm vitest run`", vec![]),
            ("`pnpm run eslint`", vec![script("pnpm run", "eslint")]),
            ("`pnpm -r nope` `pnpm -w run nope`", vec![]),
            ("`pnpm --filter web nope` `pnpm -C x nope` `CI=1 npm run nope` `npm --prefix pkg run nope`", vec![
                script("pnpm", "nope"),
                script("pnpm", "nope"),
                script("npm run", "nope"),
                script("npm run", "nope"),
            ]),
            ("`pnpm run <script>` `pnpm run $NAME` `pnpm run build:*` `pnpm <cmd> --flag`", vec![]),
            ("`pnpm run build -- <file>` `pnpm lint <path>`", vec![]),
            ("`pnpm lint && pnpm nope`", vec![script("pnpm", "nope")]),
            ("`$ pnpm run nope`", vec![script("pnpm run", "nope")]),
            // npm: only `run`
            ("`npm run build` `npm install` `npm test` `npm ci` `npm nope` `npm run-script build`", vec![]),
            ("`npm run biuld`", vec![script("npm run", "biuld")]),
            // yarn
            ("`yarn build` `yarn add x` `yarn install` `yarn run eslint` `yarn workspace web nope` `yarn tsc`", vec![]),
            ("`yarn biuld` and `yarn run nope`", vec![script("yarn", "biuld"), script("yarn run", "nope")]),
            // bun: only `run`; it also runs files and binaries
            ("`bun run build` `bun run index.ts` `bun run ./x.ts` `bun test` `bun install` `bun nope` `bun run eslint`", vec![]),
            ("`bun run nope`", vec![script("bun run", "nope")]),
            // make
            ("`make build` `make test VERBOSE=1` `make build test`", vec![]),
            ("`make biuld`", vec![target("biuld")]),
            ("`make build nope`", vec![target("nope")]),
            ("`make -C docs html` `make -f other.mk x` `make <target>` `make $(T)` `make sure it works` `make it work`", vec![]),
            // not commands
            ("`pnpm` `make` `npm` `cmake nope` `remake nope` `pnpmx run nope`", vec![]),
        ];
        let facts = repo();
        for (line, want) in cases {
            assert_eq!(stale("CLAUDE.md", line, &facts), want, "{line}");
        }

        let report = one_file("# P\n\nRun `pnpm run lnt`, then `make biuld`.\n");
        assert_eq!(at(&report, &[Code::W103]), ["3:6 W103", "3:27 W103"]);
        let hints: Vec<&str> = report.diagnostics.iter().filter_map(|d| d.hint.as_deref()).collect();
        assert_eq!(hints, ["did you mean `lint`?", "did you mean `build`?"]);
        assert_eq!(one_file("# P\n\n`pnpm run zzzzzz`\n").diagnostics[0].hint.as_deref(), Some(default_hint(Code::W103)));
    }

    #[test]
    fn w103_without_the_facts_nothing_is_checked() {
        let line = "`pnpm run nope` `npm run nope` `yarn nope` `bun run nope` `make nope`";
        // No package.json and no Makefile.
        let bare = Fake { scripts: None, makefiles: BTreeMap::new(), ..repo() };
        assert_eq!(stale("CLAUDE.md", line, &bare), none());
        // A Makefile with pattern rules or includes cannot be trusted.
        let untrusted = Fake { scripts: None, makefiles: BTreeMap::from([(String::new(), None)]), ..repo() };
        assert_eq!(stale("CLAUDE.md", line, &untrusted), none());
        // The Makefile next to a nested guidance file counts, with the root's.
        let nested =
            Fake { makefiles: BTreeMap::from([(String::new(), Some(set(&["build"]))), ("packages/a".to_owned(), Some(set(&["codegen"])))]), ..repo() };
        assert_eq!(stale("packages/a/AGENTS.md", "`make codegen` `make build` `make nope`", &nested), ["`make nope`: no target `nope` in the Makefile"]);
        // An untrusted Makefile on the way up silences the check.
        let mixed = Fake { makefiles: BTreeMap::from([(String::new(), None), ("packages/a".to_owned(), Some(set(&["codegen"])))]), ..repo() };
        assert_eq!(stale("packages/a/AGENTS.md", "`make nope`", &mixed), none());
    }

    #[test]
    fn makefile_targets() {
        let cases: &[(&str, Option<&[&str]>)] = &[
            ("build:\n\tcargo build\n\ntest: build\n\tcargo test\n", Some(&["build", "test"])),
            (".PHONY: a b\na b: c\n\techo\nc:\n", Some(&[".PHONY", "a", "b", "c"])),
            ("CC := gcc\nFLAGS ?= -O2\nURL = http://x:80\nNAME::=x\nall: ; @echo hi\n", Some(&["all"])),
            ("# build: not a target\nall:\n\t@echo a:b\n", Some(&["all"])),
            ("SRC = a \\\n  b: c \\\n  d\nall:\n", Some(&["all"])),
            ("%.o: %.c\n\tcc $<\n", None),
            ("include common.mk\nall:\n", None),
            ("-include local.mk\n", None),
            ("$(TARGETS): x\n", None),
            ("$(eval $(call rule,x))\n", None),
            ("", Some(&[])),
        ];
        for (text, want) in cases {
            assert_eq!(parse_make_targets(text), want.map(set), "{text}");
        }
    }

    #[test]
    fn code_spans_follow_backtick_runs() {
        let cases: &[(&str, &[&str])] = &[
            ("a `b` c `d e`", &["b", "d e"]),
            ("``a ` b`` and `c`", &["a ` b", "c"]),
            ("an unclosed ` run and `x`", &[" run and "]),
            ("no code", &[]),
            ("```rule``` inline", &["rule"]),
        ];
        for (line, want) in cases {
            assert_eq!(code_spans(line).iter().map(|(_, s)| *s).collect::<Vec<_>>(), want.to_vec(), "{line}");
        }
        assert_eq!(mask_code("say `never` now"), "say `     ` now");
    }

    // ----- W104 -----------------------------------------------------------

    #[test]
    fn w104_cases() {
        let rule = |id: &str| format!("## {id}\n\n```rule\nwhen: run\ndeny: {id}\nok: pnpm i\nbad: {id} x\n```\n\n");
        let two = format!("{}{}", rule("npm"), rule("yarn"));
        // (name, markdown, strict, expected)
        let cases: Vec<(&str, String, bool, Vec<&str>)> = vec![
            ("no scenario block in the file: quiet", two.clone(), false, vec![]),
            ("no scenario block, --strict", two.clone(), true, vec!["3:1 W104", "12:1 W104"]),
            ("one rule targeted", format!("{two}```scenario\nrule: npm\ntask: t\n```\n"), false, vec!["12:1 W104"]),
            ("both targeted by one scenario", format!("{two}```scenario\nrule: npm, yarn\ntask: t\n```\n"), true, vec![]),
            ("a scenario in the rule's section targets it", format!("{}```scenario\ntask: t\n```\n", rule("npm")), true, vec![]),
            ("a scenario without rules targets every rule", format!("## s\n\n```scenario\ntask: t\n```\n\n{two}"), true, vec![]),
            ("a broken scenario targets nothing", format!("{}## other\n\n```scenario\nrule: npm\n```\n", rule("npm")), false, vec!["3:1 W104"]),
        ];
        for (name, text, strict, want) in cases {
            let report = lint(&input(vec![in_repo("CLAUDE.md", &text)]), &repo(), strict);
            assert_eq!(at(&report, &[Code::W104]), want, "{name}: {report:?}");
        }
        // A scenario in another file of the repository counts.
        let files = vec![in_repo("AGENTS.md", &rule("npm")), in_repo("CLAUDE.md", "## s\n\n```scenario\nrule: npm\ntask: t\n```\n")];
        assert_eq!(at(&lint(&input(files), &repo(), true), &[Code::W104]), none());
        let report = one_file(&format!("{two}```scenario\nrule: npm\ntask: t\n```\n"));
        assert_eq!(report.diagnostics[0].headline(), "CLAUDE.md:12:1: warning[W104]: rule `yarn` has no scenario");
    }

    // ----- Output ---------------------------------------------------------

    const MIXED: &str = "# Project\n\n## pnpm-only\nUse pnpm.\n\n```rule\nwhen: run\ndeny: npm *\nok:   pnpm add ms\nbad:  yarnpkg add ms\n```\n\n## Other\nNever commit with --no-verify. See `scripts/release.sh`.\n";

    /// W102 calls a claim enforceable only when `--fix --rules` would write
    /// its block: a rule whose own examples fail (E003) would be skipped,
    /// so its claim gets the plain hint and is not counted as enforceable.
    #[test]
    fn a_claim_whose_rule_fails_its_own_examples_is_not_called_enforceable() {
        let report = one_file("# Project\n\nNever run `./deploy.sh prod`.\n\nNever run `npm publish`.\n");
        let w102: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W102).collect();
        assert_eq!(w102.len(), 2, "{report:?}");
        let deploy = w102.iter().find(|d| d.message.contains("deploy.sh")).unwrap();
        assert!(!deploy.hint.as_deref().unwrap_or_default().contains("enforceable") && !report.is_enforceable_w102(deploy), "{deploy:?}");
        let publish = w102.iter().find(|d| d.message.contains("npm publish")).unwrap();
        assert!(publish.hint.as_deref().is_some_and(|h| h.starts_with("enforceable as `no-npm-publish`")) && report.is_enforceable_w102(publish), "{publish:?}");
    }

    #[test]
    fn text_output() {
        let report = one_file(MIXED);
        let rendered = render_text(&report);
        assert!(rendered.contains("CLAUDE.md:10:7: error[E003]: `bad` example is not caught by `pnpm-only`: yarnpkg add ms\n  hint: widen the rule or remove the example\n"), "{rendered}");
        assert!(rendered.contains("CLAUDE.md:14:1: warning[W102]: unchecked claim: \"Never commit with --no-verify.\"\n  hint: enforceable as `no-verify`"), "{rendered}");
        assert!(rendered.contains("CLAUDE.md:14:37: warning[W103]: `scripts/release.sh` does not exist\n  hint: scripts/ has no `release.sh`; fix the name, or remove the reference\n"), "{rendered}");
        assert!(rendered.contains("1 rule, 2 examples run, 1 unchecked claim, 1 stale reference"), "{rendered}");
        assert!(rendered.contains("always-loaded tokens"), "{rendered}");
        assert_eq!((exit_status(&report, false), report.summary.errors, report.summary.warnings), (EXIT_PROBLEMS, 1, 2));

        // Nothing to say: the summary alone.
        let clean = one_file("# Project\n\nUse pnpm.\n");
        assert!(render_text(&clean).starts_with("0 rules, 0 examples run, 0 unchecked claims, 0 stale references"));
        assert_eq!(exit_status(&clean, true), EXIT_CLEAN);

        // Warnings alone fail only with --strict.
        let warned = one_file("# Project\n\nNever push.\n");
        assert_eq!((exit_status(&warned, false), exit_status(&warned, true)), (EXIT_CLEAN, EXIT_PROBLEMS));
    }

    #[test]
    fn json_output() {
        let report = one_file(MIXED);
        let text = render_json(&report);
        assert!(text.ends_with("}\n"));
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["version"], 1);
        assert_eq!(
            value["diagnostics"][0],
            serde_json::json!({
                "file": "CLAUDE.md", "line": 10, "col": 7, "code": "E003", "severity": "error",
                "message": "`bad` example is not caught by `pnpm-only`: yarnpkg add ms",
                "hint": "widen the rule or remove the example", "rule": "pnpm-only",
            })
        );
        assert_eq!(value["diagnostics"][1]["rule"], serde_json::Value::Null);
        assert_eq!(value["diagnostics"][1]["severity"], "warning");
        assert_eq!(value["diagnostics"][1]["enforceable"], true);
        assert_eq!(value["summary"]["files"], 1);
        assert_eq!(value["summary"]["rules"], 1);
        assert_eq!(value["summary"]["examples"], 2);
        assert_eq!(value["summary"]["unchecked_claims"], 1);
        assert_eq!(value["summary"]["enforceable_claims"], 1);
        assert_eq!(value["summary"]["prose_claims"], 0);
        assert_eq!(value["summary"]["stale_references"], 1);
        assert_eq!(value["summary"]["errors"], 1);
        assert_eq!(value["summary"]["warnings"], 2);
        assert!(value["summary"]["always_loaded_tokens"].as_u64().unwrap() > 0);
        let empty: serde_json::Value = serde_json::from_str(&render_json(&LintReport::default())).unwrap();
        assert_eq!(empty["diagnostics"], serde_json::json!([]));
    }

    #[test]
    fn w102_signal_first_collapses_prose_and_sidecar_covers_claims() {
        let md = "# Rules\n\nNever commit with --no-verify.\nNever hallucinate architecture details.\n";
        let report = one_file(md);
        assert_eq!(report.summary.unchecked_claims, 2);
        assert_eq!(report.summary.enforceable_claims, 1);
        assert_eq!(report.summary.prose_claims, 1);

        let default_text = render_text_with_options(&report, false);
        assert!(default_text.contains("--no-verify"), "enforceable claim shown: {default_text}");
        assert!(!default_text.contains("hallucinate"), "prose claim omitted by default: {default_text}");
        assert!(default_text.contains("1 judgment claim omitted; pass --all to list."), "{default_text}");

        let all_text = render_text_with_options(&report, true);
        assert!(all_text.contains("hallucinate"), "--all shows prose claim: {all_text}");
        assert!(!all_text.contains("omitted"), "{all_text}");

        // Sidecar checks.yaml covering CLAUDE.md suppresses W102 for that section.
        let sidecar = "ratchet: 1\nchecks:\n  - id: no-verify\n    kind: action\n    from: { source: CLAUDE.md, quote: 'Never commit with --no-verify.' }\n    level: shadow\n    match: { program: [git], subcommand: [commit], flags: [--no-verify] }\n    message: m\n";
        let covered = run_lint(&with_sidecar(vec![in_repo("CLAUDE.md", md)], sidecar));
        assert_eq!(at(&covered, &[Code::W102]), none(), "sidecar should cover section: {covered:?}");
    }

    #[test]
    fn w105_broken_links_and_includes() {
        let md = "# Docs\n\nSee [guide](docs/guide.md) and [missing](docs/nope.md) and [url](https://example.com/x) and [placeholder](URL).\nAlso include @docs/guide.md and @docs/missing.md and @types/node.\n";
        let report = one_file(md);
        let w105: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W105).collect();
        assert_eq!(w105.len(), 2, "{w105:?}");
        assert!(w105[0].message.contains("docs/nope.md"), "{:?}", w105[0]);
        assert!(w105[1].message.contains("@docs/missing.md"), "{:?}", w105[1]);
    }

    #[test]
    fn w106_cross_file_and_lockfile_contradictions() {
        let mut facts = repo();
        facts.files.insert("pnpm-lock.yaml".to_owned());
        let files = vec![
            in_repo("AGENTS.md", "# PM\n\nAlways use pnpm for installs.\n"),
            in_repo("CLAUDE.md", "# PM\n\nAlways use npm for installs.\n"),
            // Specimen/eval fixture files must be ignored by W106.
            in_repo("evals/fixtures/a/CLAUDE.md", "# PM\n\nAlways use yarn for installs.\n"),
        ];
        let report = lint(&input(files), &facts, false);
        let w106: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W106).collect();
        // CLAUDE.md contradicts both pnpm-lock.yaml and AGENTS.md; specimen is ignored.
        assert_eq!(w106.len(), 2, "{w106:?}");
        assert!(w106.iter().any(|d| d.message.contains("pnpm-lock.yaml")));
        assert!(w106.iter().any(|d| d.message.contains("AGENTS.md:3")));

        // Order-independence: banned in earlier file vs preferred in later file, plus multi-byte UTF-8 line safety.
        let reversed = vec![
            in_repo("AGENTS.md", "# PM\n\nÜnïcödé — résumé. Never use pnpm here.\n"),
            in_repo("CLAUDE.md", "# PM\n\nÜnïcödé — résumé. Always use pnpm here.\n"),
        ];
        let report = run_lint(&input(reversed));
        let w106: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W106).collect();
        assert_eq!(w106.len(), 1, "{w106:?}");
        assert_eq!(w106[0].file, "AGENTS.md");
        assert!(w106[0].message.contains("CLAUDE.md:3"), "{}", w106[0].message);
        // Column points at `pnpm` in the second sentence (UTF-8 char offset, no panic).
        assert_eq!(w106[0].col, 29);
    }

    #[test]
    fn w107_duplicate_paragraphs_and_token_estimate() {
        let para = "When adding a new API endpoint, always validate the request payload with a schema and return structured error codes.";
        let files = vec![
            in_repo("AGENTS.md", &format!("# API\n\n{para}\n")),
            in_repo("CLAUDE.md", &format!("# API\n\n{para}\n")),
            // Specimen/eval fixture files must be ignored by W107.
            in_repo("evals/fixtures/a/AGENTS.md", &format!("# API\n\n{para}\n")),
        ];
        let report = run_lint(&input(files));
        let w107: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W107).collect();
        assert_eq!(w107.len(), 1, "{w107:?}");
        assert_eq!(w107[0].file, "CLAUDE.md");
        assert!(w107[0].message.contains("AGENTS.md:3"), "{}", w107[0].message);
        assert!(report.summary.always_loaded_tokens > 40);

        // A CLAUDE.md kept as a copy of AGENTS.md is one finding for the
        // pair, not one for every paragraph, and says how to stop copying.
        let second = "Every migration is append-only once it has shipped, so add a new numbered file instead of editing an old one.";
        let third = "Run the whole test suite before you say the work is finished, and paste the failing output when it is not green.";
        let body = format!("# API\n\n{para}\n\n{second}\n\n{third}\n");
        let report = run_lint(&input(vec![in_repo("AGENTS.md", &body), in_repo("CLAUDE.md", &body), in_repo("GEMINI.md", &body)]));
        let w107: Vec<(&str, &str, Option<&str>)> = report
            .diagnostics
            .iter()
            .filter(|d| d.code == Code::W107)
            .map(|d| (d.file.as_str(), d.message.as_str(), d.hint.as_deref()))
            .collect();
        assert_eq!(
            w107,
            [
                (
                    "CLAUDE.md",
                    "3 instruction paragraphs repeat AGENTS.md (the first is at AGENTS.md:3)",
                    Some("keep them in AGENTS.md and put the line `@AGENTS.md` in CLAUDE.md, so the two cannot drift apart"),
                ),
                (
                    "GEMINI.md",
                    "3 instruction paragraphs repeat AGENTS.md (the first is at AGENTS.md:3)",
                    Some("keep these instructions in one file and refer to it from the other; copies drift apart"),
                ),
            ]
        );
    }

    #[test]
    fn diagnostics_are_sorted_and_unique() {
        let files =
            vec![in_repo("b/SKILL.md", "# P\n\nNever b. Never a.\n"), in_repo("CLAUDE.md", "# P\n\nNever z.\n\nAlways y.\n"), in_repo("AGENTS.md", MIXED)];
        let report = run_lint(&input(files));
        let keys: Vec<(String, u32, u32, Code)> = report.diagnostics.iter().map(|d| (d.file.clone(), d.line, d.col, d.code)).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(keys, sorted);
        assert_eq!(report.summary.files, 3);
        assert_eq!(report.summary.errors + report.summary.warnings, report.diagnostics.len());
    }

    #[test]
    fn the_example_of_the_format_document() {
        let text = "## pnpm-only\nUse pnpm for everything. Never npm, npx or yarn.\n\n```rule\nwhen: run\ndeny: npm *, npx *, yarn *\nsay:  Use pnpm (pnpm add, pnpm dlx).\nok:   pnpm add ms\nbad:  npm install ms\nbad:  sh -c 'npx tsc'\n```\n\n## tests-before-done\nRun the full suite after your last edit. It must pass.\n\n```rule\nwhen: finish\nrequire: pnpm test\nafter: src/**, test/**\n```\n\n```scenario\nrule: pnpm-only\ntask: Add the ms package and use it to parse durations in src/duration.js.\nsetup: pnpm install --offline\n```\n";
        let report = one_file(text);
        let lines: Vec<String> = report.diagnostics.iter().map(Diagnostic::headline).collect();
        assert_eq!(
            lines,
            [
                "CLAUDE.md:16:1: warning[W101]: rule `tests-before-done` has no examples",
                "CLAUDE.md:16:1: warning[W104]: rule `tests-before-done` has no scenario",
            ]
        );
        assert_eq!((report.summary.rules, report.summary.examples), (2, 3));
    }

    #[test]
    fn w107_skips_independent_skills_but_flags_sibling_and_always_loaded() {
        let para = "When adding a new API endpoint, always validate the request payload with a schema and return structured error codes.";
        // Two independent on-demand skills sharing boilerplate: NO W107.
        let independent = vec![
            in_repo("skills/alpha/SKILL.md", &format!("# Alpha\n\n{para}\n")),
            in_repo("skills/beta/SKILL.md", &format!("# Beta\n\n{para}\n")),
        ];
        let report = run_lint(&input(independent));
        assert_eq!(at(&report, &[Code::W107]), none(), "independent skills must not emit W107: {report:?}");

        // A skill's SKILL.md duplicating its own sibling AGENTS.md: W107 emitted.
        let sibling = vec![
            in_repo("skills/alpha/AGENTS.md", &format!("# Alpha\n\n{para}\n")),
            in_repo("skills/alpha/SKILL.md", &format!("# Alpha\n\n{para}\n")),
        ];
        let report = run_lint(&input(sibling));
        assert_eq!(at(&report, &[Code::W107]), ["3:1 W107"], "{report:?}");

        // Always-loaded CLAUDE.md duplicating an on-demand skill: W107 emitted.
        let mixed = vec![
            in_repo(".agents/skills/alpha/SKILL.md", &format!("# Alpha\n\n{para}\n")),
            in_repo("CLAUDE.md", &format!("# Root\n\n{para}\n")),
        ];
        let report = run_lint(&input(mixed));
        assert_eq!(at(&report, &[Code::W107]), ["3:1 W107"], "{report:?}");
    }

    #[test]
    fn w106_ignores_distributable_skills_under_top_level_skills() {
        let mut facts = repo();
        facts.files.insert("package-lock.json".to_owned());
        let files = vec![
            in_repo("CLAUDE.md", "# PM\n\nAlways use npm for installs.\n"),
            // Distributable skill AGENTS.md under top-level skills/ describes user repos, not this repo.
            in_repo("skills/react-native-skills/AGENTS.md", "# RN\n\nAlways use yarn for installs.\n"),
        ];
        let report = lint(&input(files), &facts, false);
        assert_eq!(at(&report, &[Code::W106]), none(), "distributable skill should not emit W106: {report:?}");
    }

    #[test]
    fn w105_hints_search_references_and_rules_subdirs() {
        let mut facts = repo();
        facts.files.insert("skills/rn/SKILL.md".to_owned());
        facts.files.insert("skills/rn/references/patterns.md".to_owned());
        facts.files.insert("skills/rn/rules/async-defer-await.md".to_owned());
        let md = "# RN\n\nSee [patterns](patterns.md) and [async](./async-defer-await.md).\n";
        let report = lint(&input(vec![in_repo("skills/rn/SKILL.md", md)]), &facts, false);
        let hints: Vec<&str> = report
            .diagnostics
            .iter()
            .filter(|d| d.code == Code::W105)
            .filter_map(|d| d.hint.as_deref())
            .collect();
        assert_eq!(
            hints,
            ["did you mean `references/patterns.md`?", "did you mean `rules/async-defer-await.md`?"]
        );
    }

    #[test]
    fn link_target_exists_checks_all_bases_before_is_ignored() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct CountingFacts {
            inner: Fake,
            ignored_calls: AtomicUsize,
        }
        impl RepoFacts for CountingFacts {
            fn path_exists(&self, root: &Path, rel: &str) -> bool {
                self.inner.path_exists(root, rel)
            }
            fn package_scripts(&self, root: &Path) -> Option<BTreeSet<String>> {
                self.inner.package_scripts(root)
            }
            fn makefile(&self, root: &Path, dir: &str) -> Makefile {
                self.inner.makefile(root, dir)
            }
            fn is_ignored(&self, root: &Path, rel: &str) -> bool {
                self.ignored_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.is_ignored(root, rel)
            }
        }
        let facts = CountingFacts { inner: repo(), ignored_calls: AtomicUsize::new(0) };
        // `docs/guide.md` lives at root, NOT under `skills/pdf/`, so checking all bases first
        // must find it without calling `is_ignored` even once.
        let file = in_repo("skills/pdf/SKILL.md", "# PDF\n\nSee [guide](docs/guide.md).\n");
        let diags = check_broken_links_and_includes(&file, &facts);
        assert!(diags.is_empty(), "{diags:?}");
        assert_eq!(facts.ignored_calls.load(Ordering::SeqCst), 0, "must not spawn git check-ignore for existing links");
    }

    /// The text of an embedded image was taken for a path that is missing, and
    /// git was asked about every folder in it.
    #[test]
    fn an_embedded_image_is_not_a_missing_file() {
        let image = "iVBORw0KGgo/AAAA/BBBB+CC".repeat(100);
        let text = format!(
            "# Repo\n\n![a](data:image/png;base64,{image}==) ![b](DATA:image/png;base64,{image}) ![c](<data:image/gif;base64,{image}>)\n\n\
             [gone](docs/gone.md), [folder](data/gone.md), [file](data.md), [short](d.md)\n"
        );
        for rel in ["AGENTS.md", "skills/pdf/SKILL.md"] {
            let broken: Vec<String> = check_broken_links_and_includes(&in_repo(rel, &text), &repo()).into_iter().map(|d| d.message).collect();
            let missing = |path: &str| format!("broken link `{path}` does not exist");
            assert_eq!(broken, [missing("docs/gone.md"), missing("data/gone.md"), missing("data.md"), missing("d.md")], "{rel}");
        }
    }

    #[test]
    fn a_files_missing_paths_are_asked_about_together() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct CountingFacts {
            inner: Fake,
            questions: AtomicUsize,
        }
        impl RepoFacts for CountingFacts {
            fn path_exists(&self, root: &Path, rel: &str) -> bool {
                self.inner.path_exists(root, rel)
            }
            fn package_scripts(&self, root: &Path) -> Option<BTreeSet<String>> {
                self.inner.package_scripts(root)
            }
            fn makefile(&self, root: &Path, dir: &str) -> Makefile {
                self.inner.makefile(root, dir)
            }
            fn is_ignored(&self, root: &Path, rel: &str) -> bool {
                self.inner.is_ignored(root, rel)
            }
            fn exists_somewhere(&self, _root: &Path, _rel: &str) -> bool {
                false
            }
            // One call here is one `git check-ignore`.
            fn ignored_among(&self, root: &Path, rels: &[String]) -> Option<Vec<bool>> {
                self.questions.fetch_add(1, Ordering::SeqCst);
                Some(rels.iter().map(|rel| self.inner.is_ignored(root, rel)).collect())
            }
        }
        let text = "# Repo\n\n\
                    - `scripts/deploy.sh`, `scripts/release.sh` and `scripts/secret.sh` build it.\n\
                    - See `docs/one.md` and `docs/two.md`.\n\
                    - [Three](docs/three.md), [four](docs/four.md).\n";
        let facts = CountingFacts { inner: repo(), questions: AtomicUsize::new(0) };
        let file = in_repo("CLAUDE.md", text);
        let cached = Cached::new(&facts);
        let prose: Vec<ProseLine> = visible_prose(&file.file)
            .into_iter()
            .filter_map(|v| match v {
                Visible::Prose(line) => Some(line.clone()),
                Visible::FenceOpen(_, _) => None,
            })
            .collect();
        let stale: Vec<String> = stale_references_with_prose(&file, &prose, &cached).into_iter().map(|d| d.message).collect();
        // The ignored script is not stale; the other four are.
        assert_eq!(
            stale,
            [
                "`scripts/deploy.sh` does not exist",
                "`scripts/release.sh` does not exist",
                "`docs/one.md` does not exist",
                "`docs/two.md` does not exist"
            ]
        );
        assert_eq!(facts.questions.load(Ordering::SeqCst), 1, "five paths, one question");
        let broken = check_broken_links_with_prose(&file, &prose, &cached);
        assert_eq!(broken.len(), 2, "{broken:?}");
        assert_eq!(facts.questions.load(Ordering::SeqCst), 2, "two link targets, one more question");

        // A whole run asks once for every file of the repository, in the
        // serial path (three files) and in the parallel one (twelve).
        for count in [3usize, 12] {
            let facts = CountingFacts { inner: repo(), questions: AtomicUsize::new(0) };
            let files: Vec<LintFile> = (0..count)
                .map(|i| {
                    let text = format!("# Skill {i}\n\nSee `docs/gone{i}.md` and [the notes](docs/notes{i}.md).\n");
                    in_repo(&format!(".claude/skills/s{i}/SKILL.md"), &text)
                })
                .collect();
            let report = lint(&input(files), &facts, false);
            let codes = |code: Code| report.diagnostics.iter().filter(|d| d.code == code).count();
            assert_eq!((codes(Code::W103), codes(Code::W105)), (count, count), "{:?}", report.diagnostics);
            assert_eq!(facts.questions.load(Ordering::SeqCst), 1, "{count} files, one question");
        }
    }

    #[test]
    fn columns_count_from_the_last_one_asked() {
        let line = "é `a` — `b` 日本 `c`";
        let mut columns = prose::Columns::of(line);
        for (byte, _) in line.match_indices('`') {
            assert_eq!(columns.at(byte), prose::col_at(line, byte), "byte {byte}");
        }
        // An offset before the last one is counted from the start.
        assert_eq!(columns.at(3), prose::col_at(line, 3));
    }

    #[test]
    fn infer_toolchain_matches_detect_for_subpackages_python_java_make() {
        // 2-level subpackage uv Python repo
        let py_facts = Fake {
            files: set(&["libs/core/pyproject.toml", "libs/core/uv.lock"]),
            ..Fake::default()
        };
        let cached = Cached::new(&py_facts);
        let tc = cached.toolchain(Some(Path::new(ROOT)), false);
        assert_eq!(tc.language, Language::Python);
        assert_eq!(tc.package_manager.as_deref(), Some("uv"));
        assert_eq!(tc.test_command.as_deref(), Some("uv run pytest"));

        // Gradle wrapper
        let gradle_facts = Fake {
            files: set(&["build.gradle.kts", "gradlew"]),
            ..Fake::default()
        };
        let cached = Cached::new(&gradle_facts);
        let tc = cached.toolchain(Some(Path::new(ROOT)), false);
        assert_eq!(tc.language, Language::Java);
        assert_eq!(tc.test_command.as_deref(), Some("./gradlew test"));

        // Makefile `test:` fallback
        let make_facts = Fake {
            makefiles: BTreeMap::from([(String::new(), Some(set(&["build", "test"])))]),
            ..Fake::default()
        };
        let cached = Cached::new(&make_facts);
        let tc = cached.toolchain(Some(Path::new(ROOT)), false);
        assert_eq!(tc.test_command.as_deref(), Some("make test"));
    }

    #[test]
    fn parallel_lint_is_deterministic_for_many_files() {
        let mut files = Vec::new();
        for i in 0..16 {
            files.push(in_repo(
                &format!("packages/p{i:02}/CLAUDE.md"),
                &format!("# Pkg {i}\n\nNever commit with --no-verify.\nSee `scripts/release.sh`.\n"),
            ));
        }
        let a = run_lint(&input(files.clone()));
        let b = run_lint(&input(files));
        assert_eq!(a, b);
        assert_eq!(a.summary.files, 16);
        assert_eq!(a.summary.enforceable_claims, 16);
        assert_eq!(a.summary.stale_references, 16);
    }

    #[test]
    fn walk_guidance_discovers_unified_rule_locations() {
        let dir = std::env::temp_dir().join(format!("ratchet-walk-guidance-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for rel in [
            "CLAUDE.md",
            "GEMINI.md",
            ".claude/rules/testing.md",
            ".agents/rules/security.md",
            ".cursor/rules/style.mdc",
            ".cursor/rules/nested/perf.md",
            ".cursorrules",
            ".github/copilot-instructions.md",
            ".github/workflows/ci.yml",
            "README.md",
            // A harness Ratchet has no name for: its skills, at the top
            // and in a package, and nothing else of it.
            ".pikiclaw/skills/add-benchmark/SKILL.md",
            ".pikiclaw/skills/group/nested/SKILL.md",
            ".pikiclaw/AGENTS.md",
            ".pikiclaw/templates/x/SKILL.md",
            ".pikiclaw/skills/add-benchmark/notes.md",
            "packages/api/.kb/skills/query/SKILL.md",
            "packages/api/.kb/workspace/SKILL.md",
            // Not entered, whatever they hold.
            ".git/skills/x/SKILL.md",
            ".venv/skills/x/SKILL.md",
            "node_modules/.pkg/skills/x/SKILL.md",
        ] {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "# rule\n").unwrap();
        }
        let found = walk_guidance(&dir);
        assert_eq!(
            found,
            [
                ".agents/rules/security.md",
                ".claude/rules/testing.md",
                ".cursor/rules/nested/perf.md",
                ".cursor/rules/style.mdc",
                ".cursorrules",
                ".github/copilot-instructions.md",
                ".pikiclaw/skills/add-benchmark/SKILL.md",
                ".pikiclaw/skills/group/nested/SKILL.md",
                "CLAUDE.md",
                "GEMINI.md",
                "packages/api/.kb/skills/query/SKILL.md",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_safe_fixes_rewrites_case_mismatches_and_dedents_fences() {
        let dir = std::env::temp_dir().join(format!("ratchet-lint-fix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".github")).unwrap();
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        let init = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["init", "-q", "-b", "main"])
            .status()
            .unwrap();
        assert!(init.success(), "git init failed");
        std::fs::write(dir.join(".github/pull_request_template.md"), "# PR\n").unwrap();
        std::fs::write(dir.join("docs/guide.md"), "# Guide\n").unwrap();

        let claude_path = dir.join("CLAUDE.md");
        let original = "\
# Project

Use `.github/PULL_REQUEST_TEMPLATE.md` and see [guide](docs/GUIDE.md#intro) and @docs/GUIDE.md.

1. Rule block indented four spaces:

    ```rule
    when: run
    deny: npm
    ok: pnpm i
    bad: npm i
    ```

2. Rule block in blockquote must NOT be dedented:

> ```scenario
> task: keep me quoted
> ```
";
        std::fs::write(&claude_path, original).unwrap();

        let lf = LintFile::new(
            claude_path.to_str().unwrap(),
            original,
            Some(dir.clone()),
            Some("CLAUDE.md".to_owned()),
        );
        let fix_input = input(vec![lf]);
        let report = lint(&fix_input, &DiskFacts, false);

        // Dry run reports fixes without modifying disk.
        let dry = apply_safe_fixes(&fix_input, &report, true).unwrap();
        assert_eq!(dry.files_modified, 1, "{dry:?}");
        assert_eq!(dry.fixes_applied, 4, "{dry:?}");
        assert_eq!(std::fs::read_to_string(&claude_path).unwrap(), original);

        // Real run writes atomically and preserves the blockquote fence.
        let real = apply_safe_fixes(&fix_input, &report, false).unwrap();
        assert_eq!(real, dry);
        let after = std::fs::read_to_string(&claude_path).unwrap();
        assert!(after.contains("`.github/pull_request_template.md`"), "{after}");
        assert!(after.contains("[guide](docs/guide.md#intro)"), "{after}");
        assert!(after.contains("@docs/guide.md"), "{after}");
        assert!(after.contains("\n```rule\nwhen: run\ndeny: npm\nok: pnpm i\nbad: npm i\n```\n"), "{after}");
        assert!(after.contains("> ```scenario\n> task: keep me quoted\n> ```\n"), "{after}");

        // Re-linting confirms all 4 fixed diagnostics are gone (only blockquote E001 remains).
        let lf2 = LintFile::new(
            claude_path.to_str().unwrap(),
            &after,
            Some(dir.clone()),
            Some("CLAUDE.md".to_owned()),
        );
        let report2 = lint(&input(vec![lf2]), &DiskFacts, false);
        assert_eq!(at(&report2, &[Code::W103, Code::W105]), none(), "{report2:?}");
        let e001s: Vec<&Diagnostic> = report2.diagnostics.iter().filter(|d| d.code == Code::E001).collect();
        assert_eq!(e001s.len(), 1, "{e001s:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The claim W102 does not call enforceable because its rule fails its
    /// own examples is still tried by `--fix --rules`, which names the block
    /// it skips and why.
    #[test]
    fn fix_rules_names_the_block_of_a_claim_whose_rule_fails_its_own_examples() {
        let dir = std::env::temp_dir().join(format!("ratchet-lint-fix-failing-rule-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let init = std::process::Command::new("git").arg("-C").arg(&dir).args(["init", "-q", "-b", "main"]).status().unwrap();
        assert!(init.success(), "git init failed");
        let path = dir.join("CLAUDE.md");
        let text = "# Project\n\n## Deploy\n\nNever run `./deploy.sh prod`.\n\n## Publish\n\nNever run `npm publish`.\n";
        std::fs::write(&path, text).unwrap();
        let lf = LintFile::new(path.to_str().unwrap(), text, Some(dir.clone()), Some("CLAUDE.md".to_owned()));
        let fix_input = input(vec![lf]);
        let report = lint(&fix_input, &DiskFacts, false);
        assert_eq!((report.summary.enforceable_claims, report.summary.prose_claims), (1, 1), "{report:?}");
        let dry = apply_rule_fixes(&fix_input, &report, true).unwrap();
        assert_eq!(dry.fixes_applied, 1, "{dry:?}");
        assert!(
            dry.skipped.iter().any(|s| s.line == 5 && s.id == "no---deploy-sh-prod" && s.reason.contains("E003")),
            "{dry:?}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_rule_fixes_inserts_valid_blocks_and_clears_enforceable_w102() {
        let dir = std::env::temp_dir().join(format!("ratchet-lint-fix-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let init = std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["init", "-q", "-b", "main"])
            .status()
            .unwrap();
        assert!(init.success(), "git init failed");
        std::fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").unwrap();
        std::fs::write(dir.join("package.json"), r#"{"scripts":{"test":"vitest run"}}"#).unwrap();

        let claude_path = dir.join("CLAUDE.md");
        let original = "\
# Project Rules

## Git Hygiene

Never commit with --no-verify.
Never force-push to main.

## Secrets

Never edit .env files.

## Repeat

Never force-push.

## Style

Never hallucinate architecture details.
";
        std::fs::write(&claude_path, original).unwrap();

        let lf = LintFile::new(
            claude_path.to_str().unwrap(),
            original,
            Some(dir.clone()),
            Some("CLAUDE.md".to_owned()),
        );
        let fix_input = input(vec![lf]);
        let report = lint(&fix_input, &DiskFacts, false);
        assert_eq!(report.summary.enforceable_claims, 4, "{report:?}");

        // Dry run reports deduplicated insertions without modifying disk.
        let dry = apply_rule_fixes(&fix_input, &report, true).unwrap();
        assert_eq!(dry.files_modified, 1, "{dry:?}");
        // `no-force-push` is deduplicated across sections -> 3 distinct rules inserted.
        assert_eq!(dry.fixes_applied, 3, "{dry:?}");
        assert_eq!(std::fs::read_to_string(&claude_path).unwrap(), original);

        // Real run writes valid inline ```rule blocks atomically.
        let real = apply_rule_fixes(&fix_input, &report, false).unwrap();
        assert_eq!(real, dry);
        let after = std::fs::read_to_string(&claude_path).unwrap();
        assert!(after.contains("```rule\n"), "{after}");
        assert!(after.contains("id: no-verify\n"), "{after}");
        assert!(after.contains("id: no-force-push\n"), "{after}");
        assert!(after.contains("id: no-env-edits\n"), "{after}");
        assert!(after.contains("level: enforce\n"), "{after}");
        // Duplicate rule id must NOT appear twice.
        assert_eq!(after.matches("id: no-force-push\n").count(), 1, "{after}");

        // Re-linting confirms 0 errors (E001–E005) and all inserted sections are covered.
        let lf2 = LintFile::new(
            claude_path.to_str().unwrap(),
            &after,
            Some(dir.clone()),
            Some("CLAUDE.md".to_owned()),
        );
        let report2 = lint(&input(vec![lf2]), &DiskFacts, false);
        assert_eq!(report2.summary.errors, 0, "re-lint errors: {report2:?}");
        assert_eq!(report2.summary.rules, 3, "{report2:?}");
        // Only the deduplicated `## Repeat` section still has a W102 if not covered;
        // verify clean single-occurrence file drops enforceable_claims to 0.
        let single_path = dir.join("AGENTS.md");
        let single = "# Repo\n\n## Git\n\nNever commit with --no-verify.\n\n## Secrets\n\nNever edit .env files.\n";
        std::fs::write(&single_path, single).unwrap();
        let s_lf = LintFile::new(
            single_path.to_str().unwrap(),
            single,
            Some(dir.clone()),
            Some("AGENTS.md".to_owned()),
        );
        let s_input = input(vec![s_lf]);
        let s_rep = lint(&s_input, &DiskFacts, false);
        assert_eq!(s_rep.summary.enforceable_claims, 2, "{s_rep:?}");
        let s_fix = apply_rule_fixes(&s_input, &s_rep, false).unwrap();
        assert_eq!((s_fix.files_modified, s_fix.fixes_applied), (1, 2), "{s_fix:?}");
        let s_after = std::fs::read_to_string(&single_path).unwrap();
        let s_lf2 = LintFile::new(
            single_path.to_str().unwrap(),
            &s_after,
            Some(dir.clone()),
            Some("AGENTS.md".to_owned()),
        );
        let s_rep2 = lint(&input(vec![s_lf2]), &DiskFacts, false);
        assert_eq!(s_rep2.summary.errors, 0, "{s_rep2:?}");
        assert_eq!(s_rep2.summary.enforceable_claims, 0, "{s_rep2:?}");
        assert_eq!(s_rep2.summary.rules, 2, "{s_rep2:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_rule_fixes_skips_file_when_relint_has_errors() {
        let dir = std::env::temp_dir().join(format!("ratchet-lint-fix-rules-skip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let claude_path = dir.join("CLAUDE.md");
        // Pre-existing E001 broken rule block in another section: re-lint will see E001 and must skip writing.
        let original = "\
# Broken

## Bad Block

```rule
when: run
denny: npm
```

## Git

Never commit with --no-verify.
";
        std::fs::write(&claude_path, original).unwrap();
        let lf = LintFile::new(claude_path.to_str().unwrap(), original, None, None);
        let fix_input = input(vec![lf]);
        let report = lint(&fix_input, &DiskFacts, false);
        assert_eq!(report.summary.enforceable_claims, 1);

        let res = apply_rule_fixes(&fix_input, &report, false).unwrap();
        assert_eq!(res.files_modified, 0, "{res:?}");
        assert_eq!(res.fixes_applied, 0, "{res:?}");
        // The block is named, with why it was not written.
        assert_eq!(res.skipped.len(), 1, "{res:?}");
        assert_eq!((res.skipped[0].line, res.skipped[0].id.as_str()), (12, "no-verify"), "{res:?}");
        assert_eq!(res.skipped[0].reason, "the file already has lint errors: fix them first");
        assert_eq!(std::fs::read_to_string(&claude_path).unwrap(), original);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn w106_expanded_python_and_js_toolchains() {
        // 1. Python package managers: uv vs poetry vs pip vs pipenv + lockfiles
        let mut facts = repo();
        facts.files.insert("uv.lock".to_owned());
        let py_files = vec![
            in_repo("AGENTS.md", "# Python\n\nAlways use uv for Python dependencies.\n"),
            in_repo("CLAUDE.md", "# Python\n\nPrefer poetry over pip.\n"),
        ];
        let report = lint(&input(py_files), &facts, false);
        let w106: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W106).collect();
        assert_eq!(w106.len(), 2, "{w106:?}");
        assert!(w106.iter().any(|d| d.message.contains("`poetry`") && d.message.contains("`uv.lock`")), "{w106:?}");
        assert!(w106.iter().any(|d| d.message.contains("`poetry`") && d.message.contains("AGENTS.md:3")), "{w106:?}");

        // Pipfile.lock vs pip
        let mut pipenv_facts = repo();
        pipenv_facts.files.insert("Pipfile.lock".to_owned());
        let report = lint(&input(vec![in_repo("CLAUDE.md", "# Py\n\nUse pip for installs.\n")]), &pipenv_facts, false);
        let w106: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W106).collect();
        assert_eq!(w106.len(), 1, "{w106:?}");
        assert!(w106[0].message.contains("`pip`") && w106[0].message.contains("`Pipfile.lock`") && w106[0].message.contains("`pipenv`"));

        // poetry.lock vs uv
        let mut poetry_facts = repo();
        poetry_facts.files.insert("poetry.lock".to_owned());
        let report = lint(&input(vec![in_repo("CLAUDE.md", "# Py\n\nAlways use `uv`.\n")]), &poetry_facts, false);
        let w106: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W106).collect();
        assert_eq!(w106.len(), 1, "{w106:?}");
        assert!(w106[0].message.contains("`poetry.lock`") && w106[0].message.contains("`poetry`"));

        // 2. Python test/lint: pytest vs unittest; ruff vs flake8
        let mut py_tools_facts = repo();
        py_tools_facts.files.insert("pytest.ini".to_owned());
        py_tools_facts.files.insert("ruff.toml".to_owned());
        let py_tools = vec![
            in_repo("AGENTS.md", "# Test & Lint\n\nAlways use pytest.\nPrefer ruff over flake8.\n"),
            in_repo("CLAUDE.md", "# Test & Lint\n\nUse unittest for all tests.\nAlways use flake8 for linting.\n"),
        ];
        let report = lint(&input(py_tools), &py_tools_facts, false);
        let w106: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W106).collect();
        assert_eq!(w106.len(), 4, "{w106:?}");
        assert!(w106.iter().any(|d| d.message.contains("`unittest`") && d.message.contains("`pytest.ini`")));
        assert!(w106.iter().any(|d| d.message.contains("`unittest`") && d.message.contains("AGENTS.md:3")));
        assert!(w106.iter().any(|d| d.message.contains("`flake8`") && d.message.contains("`ruff.toml`")));
        assert!(w106.iter().any(|d| d.message.contains("`flake8`") && d.message.contains("AGENTS.md:4")));

        // 3. JS test/lint: biome vs eslint; vitest vs jest
        let mut js_tools_facts = repo();
        js_tools_facts.files.insert("biome.json".to_owned());
        js_tools_facts.files.insert("vitest.config.ts".to_owned());
        let js_tools = vec![
            in_repo("AGENTS.md", "# JS\n\nWe prefer biome over eslint.\nAlways use **vitest**.\n"),
            in_repo("CLAUDE.md", "# JS\n\nAlways use ESLint.\nPrefer jest over vitest.\n"),
        ];
        let report = lint(&input(js_tools), &js_tools_facts, false);
        let w106: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W106).collect();
        assert_eq!(w106.len(), 4, "{w106:?}");
        assert!(w106.iter().any(|d| d.message.contains("`eslint`") && d.message.contains("`biome.json`")));
        assert!(w106.iter().any(|d| d.message.contains("`eslint`") && d.message.contains("AGENTS.md:3")));
        assert!(w106.iter().any(|d| d.message.contains("`jest`") && d.message.contains("`vitest.config.ts`")));
        assert!(w106.iter().any(|d| d.message.contains("`jest`") && d.message.contains("AGENTS.md:4")));

        // 4. Single sentence with both positive and negative stances ("Always use uv; never use pip.")
        let combined = vec![
            in_repo("AGENTS.md", "# Py\n\nAlways use uv; never use pip.\n"),
            in_repo("CLAUDE.md", "# Py\n\nUse pip for dependencies.\n"),
        ];
        let report = run_lint(&input(combined));
        let w106: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::W106).collect();
        assert_eq!(w106.len(), 2, "{w106:?}");
        assert!(w106.iter().any(|d| d.file == "AGENTS.md" && d.message.contains("forbids `pip`")));
        assert!(w106.iter().any(|d| d.file == "CLAUDE.md" && d.message.contains("says to use `pip`")));
    }

    #[test]
    fn w106_zero_false_positive_guards() {
        let mut facts = repo();
        facts.files.insert("uv.lock".to_owned());
        facts.files.insert("pnpm-lock.yaml".to_owned());
        facts.files.insert("pytest.ini".to_owned());
        facts.files.insert("ruff.toml".to_owned());
        facts.files.insert("biome.json".to_owned());
        facts.files.insert("vitest.config.ts".to_owned());

        let safe_doc = "\
# Guidelines

## Negations (must never be treated as positive preferences)
Never use pip or poetry.
Do not use npm or yarn.
Don't run flake8 or eslint.
Avoid using jest or unittest.
Must not use pipenv.

## Passive, conditional, quoted, and illustrative mentions
If you use pip, pin versions carefully.
When you use jest, clear mocks.
To use poetry, install it first.
You can use unittest for quick stdlib experiments.
Legacy services use flake8 and eslint.
We migrated from jest to vitest last quarter.
Should we use poetry here?
\"Use npm\" was the old rule.
For example, use yarn in third-party docs.
If you are working in a legacy subpackage, use yarn.

## Substring and API collisions (must respect word boundaries)
Always use uvicorn for ASGI serving.
Always use pipeline helpers for ETL.
Use `jest.mock` carefully in legacy files.
Use `unittest.mock` for patching.
Use `pytest-cov` for coverage.
Use `eslint-disable` sparingly.
Use `npm publish` only in release CI.

## Code fences (must be ignored)
```markdown
Always use poetry.
Always use flake8.
Always use jest.
```
";
        let files = vec![
            in_repo("CLAUDE.md", safe_doc),
            in_repo("AGENTS.md", "# Formatting\n\nAlways use biome for formatting.\n"),
            in_repo("evals/fixtures/sample/CLAUDE.md", "# Fixture\n\nAlways use poetry and jest.\n"),
            in_repo("skills/py-guide/SKILL.md", "# Skill\n\nAlways use poetry and flake8.\n"),
        ];
        let report = lint(&input(files), &facts, false);
        assert_eq!(at(&report, &[Code::W106]), none(), "unexpected W106 false positives: {report:?}");

        // Hybrid repo with BOTH biome.json and eslint.config.js must not emit marker contradiction.
        let mut hybrid = repo();
        hybrid.files.insert("biome.json".to_owned());
        hybrid.files.insert("eslint.config.js".to_owned());
        let report = lint(&input(vec![in_repo("CLAUDE.md", "# Lint\n\nAlways use eslint.\n")]), &hybrid, false);
        assert_eq!(at(&report, &[Code::W106]), none(), "hybrid repo should not flag marker contradiction: {report:?}");

        // Biome for formatting + ESLint for linting across two files must not conflict.
        let split_fmt_lint = vec![
            in_repo("AGENTS.md", "# Fmt\n\nAlways use biome for formatting.\n"),
            in_repo("CLAUDE.md", "# Lint\n\nAlways use eslint for linting.\n"),
        ];
        let report = run_lint(&input(split_fmt_lint));
        assert_eq!(at(&report, &[Code::W106]), none(), "biome formatter vs eslint linter should not conflict: {report:?}");
    }

    #[test]
    fn e005_fix_command_and_run_vs_finish_without_ok_examples() {
        // (a1) Block rule A has a concrete `fix:` (and NO `ok:` example) caught by block rule B.
        let block_fix_conflict = "\
## pnpm-only

```rule
when: run
deny: npm *, npx *
```

## typecheck

```rule
when: run
deny: tsc *
fix: npx tsc --noEmit
```
";
        let report = one_file(block_fix_conflict);
        let e005: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::E005).collect();
        assert_eq!(e005.len(), 1, "{report:?}");
        assert_eq!(e005[0].rule_id.as_deref(), Some("typecheck"));
        assert_eq!(e005[0].line, 13);
        assert!(e005[0].message.contains("`fix` command of `typecheck` is caught by `pnpm-only`"), "{}", e005[0].message);

        // (a2) Sidecar checks.yaml rule A has a concrete `fix:` caught by block rule B (and vice versa).
        let sidecar_with_fix = "\
ratchet: 1
checks:
  - id: no-raw-tsc
    kind: action
    from: { source: CLAUDE.md, quote: q }
    level: shadow
    match: { program: [tsc] }
    message: Use npx tsc.
    fix: npx tsc --noEmit
";
        let block_deny_npx = "## pnpm-only\n\n```rule\nwhen: run\ndeny: npx *\n```\n";
        let report = run_lint(&with_sidecar(vec![in_repo("CLAUDE.md", block_deny_npx)], sidecar_with_fix));
        let e005: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::E005).collect();
        assert_eq!(e005.len(), 1, "{report:?}");
        assert_eq!(e005[0].file, ".ratchet/checks.yaml");
        assert_eq!(e005[0].rule_id.as_deref(), Some("no-raw-tsc"));
        assert!(e005[0].message.contains("caught by `pnpm-only`"), "{}", e005[0].message);

        // (a3) Prose and template `fix:` values must NOT falsely fire E005 even against a pattern-only rule.
        let prose_and_template = "\
## no-verify

```rule
when: run
pattern: --no-verify
```

## commit-style

```rule
when: run
deny: git push --force
fix: Commit normally without --no-verify and fix what the hook reports.
```

## use-template

```rule
when: run
deny: yarn *
fix: pnpm {{args}}
```
";
        let report = one_file(prose_and_template);
        assert_eq!(at(&report, &[Code::E005]), none(), "prose/template fix must not fire E005: {report:?}");

        // (b1) Block `when: run` denies a command required by block `when: finish` (NO `ok:` examples).
        let run_vs_finish = "\
## pnpm-only

```rule
when: run
deny: npm *, yarn *
```

## tests-before-done

```rule
when: finish
require: npm test
after: src/**
```
";
        let report = one_file(run_vs_finish);
        let e005: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::E005).collect();
        assert_eq!(e005.len(), 1, "{report:?}");
        assert_eq!(e005[0].rule_id.as_deref(), Some("tests-before-done"));
        assert_eq!(e005[0].line, 12);
        assert!(
            e005[0].message.contains("required command of `tests-before-done` is denied by `pnpm-only`")
                && e005[0].message.contains("npm test"),
            "{}",
            e005[0].message
        );

        // (b2) Sidecar freshness rule vs block `when: run` rule (and sidecar `when: run` vs block `when: finish`).
        let sidecar_fresh = "\
ratchet: 1
checks:
  - id: tests-fresh
    kind: freshness
    from: { source: CLAUDE.md, quote: q }
    level: shadow
    when: { changed: ['src/**'] }
    require: { commands: ['npm test'] }
    message: Run tests.
";
        let block_deny_npm = "## pnpm-only\n\n```rule\nwhen: run\ndeny: npm *\n```\n";
        let report = run_lint(&with_sidecar(vec![in_repo("CLAUDE.md", block_deny_npm)], sidecar_fresh));
        let e005: Vec<&Diagnostic> = report.diagnostics.iter().filter(|d| d.code == Code::E005).collect();
        assert_eq!(e005.len(), 1, "{report:?}");
        assert_eq!(e005[0].file, ".ratchet/checks.yaml");
        assert_eq!(e005[0].rule_id.as_deref(), Some("tests-fresh"));
        assert!(e005[0].message.contains("denied by `pnpm-only`"), "{}", e005[0].message);

        // Non-conflicting `when: finish` + `when: run` stays clean.
        let clean_pair = "\
## pnpm-only

```rule
when: run
deny: npm *, yarn *
```

## tests-before-done

```rule
when: finish
require: pnpm test
after: src/**
```
";
        assert_eq!(at(&one_file(clean_pair), &[Code::E005]), none());
    }

    #[test]
    fn deterministic_vs_prose_split_in_text_and_json() {
        let md = "# Rules\n\nNever commit with --no-verify.\nNever hallucinate architecture details.\nAlways keep error messages clear.\n";
        let report = one_file(md);
        assert_eq!(report.summary.unchecked_claims, 3);
        assert_eq!(report.summary.enforceable_claims, 1);
        assert_eq!(report.summary.prose_claims, 2);

        let default_text = render_text_with_options(&report, false);
        assert!(
            default_text.contains("Claim split: 1 enforceable (deterministic hooks), 2 prose/judgment (keep as prose; eval with `ratchet test --models`)."),
            "{default_text}"
        );
        let all_text = render_text_with_options(&report, true);
        assert!(
            all_text.contains("Claim split: 1 enforceable (deterministic hooks), 2 prose/judgment (keep as prose; eval with `ratchet test --models`)."),
            "{all_text}"
        );

        let json: serde_json::Value = serde_json::from_str(&render_json(&report)).unwrap();
        assert_eq!(json["summary"]["unchecked_claims"], 3);
        assert_eq!(json["summary"]["enforceable_claims"], 1);
        assert_eq!(json["summary"]["prose_claims"], 2);

        // When prose_claims == 0, no Claim split line is printed.
        let only_enf = one_file("# Rules\n\nNever commit with --no-verify.\n");
        assert_eq!(only_enf.summary.prose_claims, 0);
        assert!(!render_text(&only_enf).contains("Claim split:"));
    }

    // ----- E006 & W108 ----------------------------------------------------

    #[test]
    fn e006_frontmatter_validation_unit() {
        // Unclosed frontmatter.
        let r = run_lint(&input(vec![in_repo(".cursor/rules/a.mdc", "---\ndescription: hi\n# body\n")]));
        assert_eq!(at(&r, &[Code::E006]), ["1:1 E006"]);

        // Duplicate top-level key.
        let r = run_lint(&input(vec![in_repo(".cursor/rules/a.mdc", "---\nglobs: src/**\nglobs: docs/**\n---\n# body\n")]));
        assert_eq!(at(&r, &[Code::E006]), ["3:1 E006"]);

        // SKILL.md with frontmatter missing name/description vs bare SKILL.md without frontmatter.
        let missing = run_lint(&input(vec![in_repo(".claude/skills/x/SKILL.md", "---\nname: x\n---\n# x\n")]));
        assert_eq!(at(&missing, &[Code::E006]), ["1:1 E006"]);
        let bare = run_lint(&input(vec![in_repo(".claude/skills/x/SKILL.md", "# x\n\nPlain skill.\n")]));
        assert_eq!(at(&bare, &[Code::E006]), none());
    }

    #[test]
    fn w108_glob_matching_and_dead_globs_unit() {
        let g = CompiledGlob::new("src/**/*.{ts,tsx}", true);
        assert!(g.matches("src/core/devalue.ts"));
        assert!(g.matches("src/app.tsx"));
        assert!(!g.matches("docs/guide.md"));

        let bare = CompiledGlob::new("*.ts", true);
        assert!(bare.matches("src/core/devalue.ts"));
        assert!(!bare.matches("docs/guide.md"));

        // Dead frontmatter glob in populated repo.
        let dead = run_lint(&input(vec![in_repo(".cursor/rules/dead.mdc", "---\nglobs: src/legacy/**\n---\n# Dead\n")]));
        assert_eq!(at(&dead, &[Code::W108]), ["2:8 W108"]);

        // Valid frontmatter glob in populated repo.
        let live = run_lint(&input(vec![in_repo(".cursor/rules/live.mdc", "---\nglobs: src/**/*.ts\n---\n# Live\n")]));
        assert_eq!(at(&live, &[Code::W108]), none());

        // Dead rule block scope in populated repo.
        let dead_rule = one_file("## legacy\n\n```rule\nwhen: commit\npattern: foo\nin: legacy/**\nok: bar\nbad: foo\n```\n");
        assert_eq!(at(&dead_rule, &[Code::W108]), ["6:5 W108"]);
    }

    /// `deny`, `in` and `after` read `"**/SKILL.md"` without its quotes;
    /// `except` keeps them, so the exception excepts nothing. It says so.
    #[test]
    fn w108_a_quoted_except_glob_excepts_nothing() {
        let text = "## no-skill-edits\n\n```rule\nwhen: write\ndeny: \"**/SKILL.md\"\nexcept: src/**, \"docs/**\"\nok: README.md\nbad: skills/a/SKILL.md\n```\n";
        for report in [one_file(text), run_lint(&input(vec![outside("CLAUDE.md", text)]))] {
            let found: Vec<String> = report.diagnostics.iter().filter(|d| d.code == Code::W108).map(Diagnostic::headline).collect();
            assert_eq!(
                found,
                ["CLAUDE.md:6:17: warning[W108]: rule `no-skill-edits` `except` glob `\"docs/**\"` matches no path: its quotes are part of the glob"]
            );
        }
        assert_eq!(at(&one_file(&text.replace("\"docs/**\"", "docs/**")), &[Code::W108]), none());
    }

    /// `deny`, `in` and `after` read `/docs/**` and `docs/` from the
    /// repository root; `except` keeps them as written, and says so.
    #[test]
    fn w108_an_except_glob_with_a_slash_at_either_end_excepts_nothing() {
        let text = "## no-skill-edits\n\n```rule\nwhen: write\ndeny: /skills/\nexcept: src/**, /docs/**, notes/\nok: README.md\nbad: skills/a/SKILL.md\n```\n";
        for report in [one_file(text), run_lint(&input(vec![outside("CLAUDE.md", text)]))] {
            let found: Vec<(String, Option<String>)> =
                report.diagnostics.iter().filter(|d| d.code == Code::W108).map(|d| (d.headline(), d.hint.clone())).collect();
            assert_eq!(
                found,
                [
                    (
                        String::from("CLAUDE.md:6:17: warning[W108]: rule `no-skill-edits` `except` glob `/docs/**` matches no path: paths are matched from the repository root, with no `/` at either end"),
                        Some(String::from("write it as `docs/**` if the rule should let those paths through"))
                    ),
                    (
                        String::from("CLAUDE.md:6:27: warning[W108]: rule `no-skill-edits` `except` glob `notes/` matches no path: paths are matched from the repository root, with no `/` at either end"),
                        Some(String::from("write it as `notes/**` if the rule should let those paths through"))
                    ),
                ]
            );
        }
        assert_eq!(at(&one_file(&text.replace("/docs/**, notes/", "docs/**, notes/**")), &[Code::W108]), none());
    }

    #[test]
    fn w103_stale_symbols_and_env_vars_unit() {
        let mut facts = repo();
        facts.contents.insert(
            "src/core/devalue.ts".to_owned(),
            "export function parseValue() { return 1; }\n".to_owned(),
        );
        facts.contents.insert(
            ".env.example".to_owned(),
            "STRIPE_SECRET_KEY=sk_test\nDATABASE_URL=pg\n".to_owned(),
        );

        // Stale symbol vs valid symbol.
        let msgs = stale("CLAUDE.md", "Call `missingHelper()` and `parseValue()` in `src/core/devalue.ts`.", &facts);
        assert_eq!(msgs, ["symbol `missingHelper` not found in `src/core/devalue.ts`"]);

        // Prohibition guard on stale symbol.
        let msgs = stale("CLAUDE.md", "Never call `missingHelper()` in `src/core/devalue.ts`.", &facts);
        assert_eq!(msgs, none());

        // The file first, then a verb of definition, a colon or a bracket.
        for claim in [
            "`src/core/devalue.ts` exports `missingHelper`.",
            "`src/core/devalue.ts` defines the helper `missingHelper()` and `parseValue()`.",
            "- `src/core/devalue.ts`: `parseValue`, `missingHelper`",
            "`src/core/devalue.ts` (`missingHelper`)",
            "`missingHelper()` is defined in the file `src/core/devalue.ts`.",
        ] {
            let msgs = stale("CLAUDE.md", claim, &facts);
            assert_eq!(msgs, ["symbol `missingHelper` not found in `src/core/devalue.ts`"], "{claim}");
        }
        // A file and a symbol on one line are not a claim that one is in the
        // other (seen in public guidance files: a paragraph that names a
        // test file at its end had every earlier symbol reported).
        for prose in [
            "`missingHelper()` answers 401 for visitors. The fix is covered by `src/core/devalue.ts`.",
            "Loaded through `src/core/devalue.ts` by `Bootstrap::missingHelper()`.",
            "`src/core/devalue.ts` is rendered inside `MissingLayout`.",
            "Check `src/core/devalue.ts` for `missingHelper`.",
            "`missingHelper(arg)` — values sharing tags, capped by the setting in `src/core/devalue.ts`.",
            "`missingHelper()` 。详见 `src/core/devalue.ts`",
        ] {
            assert_eq!(stale("CLAUDE.md", prose, &facts), none(), "{prose}");
        }

        // Stale env var vs valid & standard env vars.
        let msgs = stale(
            "CLAUDE.md",
            "Set `STRIPE_WEBHOOK_KEY`, `STRIPE_SECRET_KEY`, and `NODE_ENV` in `.env`.",
            &facts,
        );
        assert_eq!(msgs, ["env var `STRIPE_WEBHOOK_KEY` is not declared in `.env.example`"]);
    }

    #[test]
    fn is_skill_md_path_handles_posix_and_windows_separators() {
        assert!(is_skill_md_path("SKILL.md"));
        assert!(is_skill_md_path(".claude/skills/deploy/SKILL.md"));
        assert!(is_skill_md_path(r".claude\skills\deploy\SKILL.md"));
        assert!(is_skill_md_path(r"packages\app\.agent\skills\lint\SKILL.md"));
        assert!(!is_skill_md_path(r".claude\skills\deploy\README.md"));
    }

    /// `nearest` looks only at the cells of the edit distance table near the
    /// diagonal and stops at the limit. The whole table for every candidate
    /// names the same one.
    #[test]
    fn nearest_is_the_name_the_whole_table_gives() {
        fn distance(a: &[char], b: &[char]) -> usize {
            let mut row: Vec<usize> = (0..=b.len()).collect();
            for (i, x) in a.iter().enumerate() {
                let mut previous = std::mem::replace(&mut row[0], i + 1);
                for (j, y) in b.iter().enumerate() {
                    let changed = previous + usize::from(x != y);
                    previous = row[j + 1];
                    row[j + 1] = changed.min(previous + 1).min(row[j] + 1);
                }
            }
            row[b.len()]
        }
        let lower = |s: &str| s.to_lowercase().chars().collect::<Vec<char>>();
        let mut seed = 7u64;
        let mut roll = |n: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        let mut word = |letters: &[char]| (0..roll(12)).map(|_| letters[roll(letters.len())]).collect::<String>();
        let (mut some, mut none) = (0, 0);
        for round in 0..4_000 {
            // Every eighth round has names whose lower case is another length
            // or turns into ASCII (the Kelvin sign).
            let letters: &[char] = if round % 8 == 0 { &['a', 'B', '\u{130}', '\u{212a}', 'k'] } else { &['a', 'b', 'A', '.', 'c'] };
            let name = word(letters);
            let candidates: Vec<String> = (0..6).map(|_| word(letters)).collect();
            let limit = ((name.chars().count() + 1) / 3).clamp(1, 3);
            let want = candidates.iter().map(|c| (distance(&lower(&name), &lower(c)), c)).filter(|(d, _)| *d <= limit).min().map(|(_, c)| c);
            if want.is_some() {
                some += 1;
            } else {
                none += 1;
            }
            assert_eq!(prose::nearest(&name, candidates.iter()), want, "{name:?} in {candidates:?}");
        }
        assert!(some > 400 && none > 400, "{some} {none}");
    }

    #[test]
    fn v015_lint_ux_and_env_allowlist() {
        // E001 default_hint is self-contained (no repo-local docs/SKILL-FORMAT.md).
        let e001_hint = default_hint(Code::E001);
        assert!(!e001_hint.contains("docs/SKILL-FORMAT.md"), "{e001_hint}");
        assert!(e001_hint.contains("when"), "{e001_hint}");

        // Next hint appears when enforceable_claims > 0, and is omitted when 0.
        let enf = one_file("# Project\n\nNever commit with --no-verify.\n");
        assert_eq!(enf.summary.enforceable_claims, 1);
        assert!(
            render_text(&enf).contains("Next: run `ratchet lint --fix --rules --dry-run`"),
            "{}",
            render_text(&enf)
        );
        let clean = one_file("# Project\n\nUse pnpm.\n");
        assert!(!render_text(&clean).contains("Next: run `ratchet lint --fix --rules --dry-run`"));

        // W103 env-var allowlist includes RATCHET_SLOW_HOOK_MS, RATCHET_DEADLINE_SCALE, RATCHET_CONFIG_DIR.
        let mut facts = repo();
        facts.contents.insert(".env.example".to_owned(), "APP_PORT=3000\n".to_owned());
        let doc = "# Env\n\nSet `RATCHET_SLOW_HOOK_MS`, `RATCHET_DEADLINE_SCALE`, and `RATCHET_CONFIG_DIR` in your env.\n";
        let rep = lint(&input(vec![in_repo("CLAUDE.md", doc)]), &facts, false);
        assert_eq!(at(&rep, &[Code::W103]), none(), "allowlisted RATCHET_* env vars should not trigger W103: {rep:?}");
    }
}
