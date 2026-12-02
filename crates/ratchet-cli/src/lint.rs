//! `ratchet lint [PATH...]`: the static checker of skills.
//!
//! Contract: docs/SKILL-FORMAT.md section 7 (codes, output, exit status).
//! This file owns every diagnostic except the E001s the format parser
//! produces (`ratchet_syntax::skill`), which lint passes through.
//!
//! What lint calls and does not reimplement:
//! - `ratchet_syntax::skill::{parse_skill_file, compile_file}`: headings,
//!   sections, prose lines, blocks with positions, compiled rules with
//!   their `examples`, scenarios;
//! - `ratchet_io::skills::discover` for the default file set, and
//!   `ratchet_io::plan::load_sidecar` for the checks.yaml rules (E002,
//!   E005); `load_plan` would fail on the broken blocks lint must report;
//! - `crate::commands::example_hit` for "does this rule catch this
//!   example" (the hooks' own matchers);
//! - `ratchet_syntax::guidance::split_sentences` for sentence boundaries.
//!
//! Lint never needs a git repository: with explicit paths outside a repo
//! it lints the blocks and the prose and skips what needs a root (W103,
//! checks.yaml).
//!
//! Layout: `collect` does the IO, `lint` is pure over `LintInput` and a
//! `RepoFacts`, `render_*` print. Rules are compared with each other
//! (E002, E005, W104) inside one repository; a file outside any repository
//! is compared only with itself.
//!
//! The two prose checks (W102, W103) are heuristics tuned across public
//! skill repositories to stay quiet when in doubt: every exclusion below
//! exists because a real file needed it, and the table tests at the end
//! of this file hold them in place.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{anyhow, Context, Result};
use regex::{Regex, RegexBuilder};
use ratchet_core::skill::{
    BlockKind, BlockRule, Code, Compiled, Diagnostic, Pos, ProseLine, Scenario, Severity, SkillFile, MAX_SKILL_BYTES,
    ROOT_FILES, RULE_INFO, SCENARIO_INFO, SKILL_FILE_NAME,
};
use ratchet_core::types::{ArtifactCheck, Expect, Fixtures, Level, Rule, RuleSpec};
use ratchet_core::{artifact, freshness};
use ratchet_io::{paths, plan as plan_io, skills};
use ratchet_syntax::{guidance, skill};
use serde::Serialize;

use crate::catalogue;
use crate::commands::example_hit;
use crate::detect::{self, Language, Toolchain, LOCKFILES};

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
}

/// Extended options for `ratchet lint`, including `--all` (`show_all_prose`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LintRunOptions {
    pub paths: Vec<PathBuf>,
    pub json: bool,
    pub strict: bool,
    /// See `LintOptions::root`.
    pub root: Option<PathBuf>,
    /// When false (the default), non-enforceable prose W102 warnings are
    /// collapsed into a summary line in text output.
    pub show_all_prose: bool,
}

/// A glob pattern declared in YAML frontmatter (`globs:`, `paths:`, `applyTo:`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct FrontmatterGlob {
    key: String,
    pattern: String,
    line: u32,
    col: u32,
}

/// Parsed YAML frontmatter summary kept per `LintFile` (avoids storing raw file text).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct FrontmatterData {
    errors: Vec<Diagnostic>,
    globs: Vec<FrontmatterGlob>,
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
    frontmatter: FrontmatterData,
}

impl LintFile {
    /// Parses and compiles `text`. `path` is the display path.
    pub fn new(path: &str, text: &str, root: Option<PathBuf>, rel: Option<String>) -> LintFile {
        let file = skill::parse_skill_file(path, text);
        let compiled = if file.blocks.is_empty() { Compiled::default() } else { skill::compile_file(&file) };
        let tree_names = tree_names(&file, text);
        let raw_bytes = text.len();
        let frontmatter = parse_frontmatter(path, text);
        LintFile { file, compiled, root, rel, tree_names, raw_bytes, frontmatter }
    }
}

/// The entries of the directory trees drawn in the file's code fences.
fn tree_names(file: &SkillFile, text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if file.fences.is_empty() {
        return out;
    }
    let lines: Vec<&str> = text.lines().collect();
    for fence in &file.fences {
        let (from, to) = (fence.open_line as usize, (fence.close_line as usize).saturating_sub(1));
        for line in lines.get(from..to.max(from)).unwrap_or(&[]) {
            let entry = line.trim_start_matches([' ', '\t', '|', '`', '-', '+', '\\', '\u{251c}', '\u{2500}', '\u{2514}', '\u{2502}']);
            let drawn = line.len() - entry.len();
            let branch = line[..drawn].contains(['|', '`', '+', '\u{251c}', '\u{2514}', '\u{2502}']);
            if let Some(name) = entry.split_whitespace().next().filter(|_| branch) {
                out.insert(name.trim_end_matches('/').to_owned());
            }
        }
    }
    out
}

/// Everything the checks read. Built by `collect` (IO); the checks are pure
/// over this plus `RepoFacts`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LintInput {
    /// Sorted by display path.
    pub files: Vec<LintFile>,
    /// Rules of `.ratchet/checks.yaml` per repository root that has one
    /// (ids for E002, matchers for E005). Their own fixtures are `ratchet
    /// test`'s business, not lint's.
    pub sidecars: BTreeMap<PathBuf, Vec<Rule>>,
}

/// What is known about the Makefile of one directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Makefile {
    /// The directory has none.
    Absent,
    /// One with explicit targets only: these.
    Targets(BTreeSet<String>),
    /// One that can define targets a scan cannot see (pattern rules,
    /// includes, computed names), or one that cannot be read.
    Untrusted,
}

/// What W103 asks about a repository. A trait so the checks can be tested
/// without a filesystem. The methods with a default answer "unknown", which
/// always means "do not flag".
pub trait RepoFacts: Sync {
    /// Does this repo-relative path exist (file or directory)?
    fn path_exists(&self, root: &Path, rel: &str) -> bool;
    /// Script names of the root `package.json` and of every `package.json`
    /// below it (a workspace script is run from its package); `None` when
    /// the root has no readable `package.json` (then no script reference
    /// is checked).
    fn package_scripts(&self, root: &Path) -> Option<BTreeSet<String>>;
    /// The Makefile of `dir` (repo-relative, `""` for the root).
    fn makefile(&self, root: &Path, dir: &str) -> Makefile;
    /// Names of the packages the repository's `package.json` files depend
    /// on. `pnpm <x>`, `yarn <x>` and `bun run <x>` also run an installed
    /// binary, and a binary is usually named like its package.
    fn package_bins(&self, _root: &Path) -> BTreeSet<String> {
        BTreeSet::new()
    }
    /// Combined `(package_scripts, package_bins)` fetched in a single pass
    /// over `package.json` files when supported.
    fn package_info(&self, root: &Path) -> (Option<BTreeSet<String>>, BTreeSet<String>) {
        (self.package_scripts(root), self.package_bins(root))
    }
    /// Fast single-file read of only the root `package.json` (`(scripts, bins)`).
    /// Returns `None` when the implementation does not distinguish root from workspace.
    fn root_package_info(&self, _root: &Path) -> Option<(Option<BTreeSet<String>>, BTreeSet<String>)> {
        None
    }
    /// Full detected toolchain when the implementation has direct filesystem
    /// access (`DiskFacts` delegates to `detect::detect_toolchain_fast`;
    /// `migration_dirs` are populated lazily only when prose mentions migrations).
    fn toolchain(&self, _root: &Path) -> Option<Toolchain> {
        None
    }
    /// Lazily resolves `migrations/` directories when a file's prose mentions
    /// migrations.
    fn migration_dirs(&self, _root: &Path) -> Vec<String> {
        Vec::new()
    }
    /// Is this repo-relative path ignored by git (a file made at run time
    /// is absent from a clean checkout without being stale)?
    fn is_ignored(&self, _root: &Path, _rel: &str) -> bool {
        false
    }
    /// Does some directory of the repository hold this relative path? A
    /// guidance file sometimes writes a path relative to a directory it
    /// has just named ("the plugin's `assets/logo.png`"); such a path
    /// exists, only not from the root. Unknown counts as yes.
    fn exists_somewhere(&self, _root: &Path, _rel: &str) -> bool {
        true
    }
    /// The entries of a directory, for "did you mean" hints.
    fn list_dir(&self, _root: &Path, _rel: &str) -> Vec<String> {
        Vec::new()
    }
    /// Repo-relative file paths (`/` separators) for W108 zero-match glob
    /// checks. `None` when unknown or too large to enumerate (skip W108).
    fn repo_files(&self, _root: &Path) -> Option<Vec<String>> {
        None
    }
    /// Reads a local source file (capped at 256 KiB) for W103 symbol checks.
    fn read_source_file(&self, _root: &Path, _rel: &str) -> Option<String> {
        None
    }
    /// Environment variable names declared in `.env.example`, `.env.sample`,
    /// or `.env.template` at `root`, paired with the primary template name.
    /// `None` when none of those template files exist.
    fn env_example_vars(&self, _root: &Path) -> Option<(String, BTreeSet<String>)> {
        None
    }
}

/// `RepoFacts` over the real filesystem.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiskFacts;

/// Maximum byte size of a local source file read for W103 symbol checks.
const MAX_SYMBOL_FILE_BYTES: u64 = 256 * 1024;
/// Maximum files enumerated for W108 glob matching before treating the repo as
/// too large to index exhaustively.
const MAX_REPO_INDEX_FILES: usize = 50_000;
/// Template filenames consulted for W103 env-var reference checking.
const ENV_EXAMPLE_FILES: [&str; 3] = [".env.example", ".env.sample", ".env.template"];
/// Directories skipped when indexing repository files for W108.
const REPO_INDEX_SKIP_DIRS: [&str; 17] = [
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    "vendor",
    "coverage",
    ".next",
    ".turbo",
    ".venv",
    "venv",
    "__pycache__",
    ".cache",
    ".ratchet",
];

/// Directories a repository walk never enters.
const WALK_SKIP_DIRS: [&str; 3] = ["node_modules", "target", ".git"];
/// Directories pruned when scanning workspace `package.json` files (non-workspace
/// test fixtures, examples, build outputs). Note: `docs` is intentionally NOT
/// pruned because monorepos often have workspace apps like `apps/docs/package.json`.
const PACKAGE_PRUNE_DIRS: [&str; 21] = [
    "node_modules",
    "target",
    ".git",
    "test",
    "tests",
    "examples",
    "example",
    "fixtures",
    "__fixtures__",
    "testdata",
    "evals",
    "bench",
    "dist",
    "build",
    "out",
    "vendor",
    ".next",
    ".turbo",
    "coverage",
    ".venv",
    "venv",
];
/// `package.json` files read below the root, at most.
const MAX_PACKAGE_FILES: usize = 200;
/// Directories visited, at most, to see whether a path exists under some
/// directory other than the ones a reference is resolved against.
const MAX_SEARCH_DIRS: usize = 50_000;
/// Directory levels below the root searched for workspace `package.json`.
const MAX_PACKAGE_DEPTH: usize = 4;

/// Joins a repo-relative path onto `root`; `None` when it is absolute or
/// leaves the root.
fn under_root(root: &Path, rel: &str) -> Option<PathBuf> {
    let path = Path::new(rel);
    if path.components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir)) {
        Some(root.join(path))
    } else {
        None
    }
}

fn read_package(path: &Path) -> Option<serde_json::Value> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SKILL_BYTES {
        return None;
    }
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// Every readable workspace `package.json` of the repository, the root's first;
/// empty when the root has none. Prunes test/fixture/example/build directories.
fn package_files(root: &Path) -> Vec<serde_json::Value> {
    let Some(first) = read_package(&root.join("package.json")) else { return Vec::new() };
    let mut out = vec![first];
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if out.len() >= MAX_PACKAGE_FILES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else { continue };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if kind.is_dir() {
                if depth < MAX_PACKAGE_DEPTH
                    && !name.starts_with('.')
                    && !PACKAGE_PRUNE_DIRS.contains(&name.as_ref())
                {
                    stack.push((entry.path(), depth + 1));
                }
            } else if kind.is_file() && name == "package.json" && depth > 0 && out.len() < MAX_PACKAGE_FILES {
                out.extend(read_package(&entry.path()));
            }
        }
    }
    out
}

fn collect_package_value(file: &serde_json::Value, scripts: &mut BTreeSet<String>, bins: &mut BTreeSet<String>) {
    object_keys(file, "scripts", scripts);
    for key in ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "bin"] {
        object_keys(file, key, bins);
    }
}

fn object_keys(value: &serde_json::Value, key: &str, out: &mut BTreeSet<String>) {
    if let Some(map) = value.get(key).and_then(|v| v.as_object()) {
        out.extend(map.keys().cloned());
    }
}

/// Case-exact existence check for `base.join(rel)`. On case-insensitive
/// filesystems (macOS APFS / Windows NTFS), verifies every path component
/// against the actual directory entries so case mismatches are still caught.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn path_exists_exact(base: &Path, rel: &str) -> bool {
    if base.join(rel).symlink_metadata().is_err() {
        return false;
    }
    let mut cur = base.to_path_buf();
    for comp in Path::new(rel).components() {
        let std::path::Component::Normal(seg) = comp else { continue };
        let Ok(entries) = std::fs::read_dir(&cur) else { return false };
        if !entries.flatten().any(|e| e.file_name() == seg) {
            return false;
        }
        cur.push(seg);
    }
    true
}

/// Case-exact existence check for `base.join(rel)` on case-sensitive Unix.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn path_exists_exact(base: &Path, rel: &str) -> bool {
    base.join(rel).symlink_metadata().is_ok()
}

impl RepoFacts for DiskFacts {
    fn path_exists(&self, root: &Path, rel: &str) -> bool {
        under_root(root, rel).is_some() && path_exists_exact(root, rel)
    }

    fn package_scripts(&self, root: &Path) -> Option<BTreeSet<String>> {
        let files = package_files(root);
        if files.is_empty() {
            return None;
        }
        let mut out = BTreeSet::new();
        for file in &files {
            object_keys(file, "scripts", &mut out);
        }
        Some(out)
    }

    fn makefile(&self, root: &Path, dir: &str) -> Makefile {
        let Some(base) = under_root(root, dir) else { return Makefile::Untrusted };
        for name in ["GNUmakefile", "makefile", "Makefile"] {
            let path = base.join(name);
            let Ok(meta) = std::fs::metadata(&path) else { continue };
            if !meta.is_file() {
                continue;
            }
            if meta.len() > MAX_SKILL_BYTES {
                return Makefile::Untrusted;
            }
            return match std::fs::read_to_string(&path).ok().and_then(|text| parse_make_targets(&text)) {
                Some(targets) => Makefile::Targets(targets),
                None => Makefile::Untrusted,
            };
        }
        Makefile::Absent
    }

    fn package_bins(&self, root: &Path) -> BTreeSet<String> {
        self.package_info(root).1
    }

    fn package_info(&self, root: &Path) -> (Option<BTreeSet<String>>, BTreeSet<String>) {
        let files = package_files(root);
        if files.is_empty() {
            return (None, BTreeSet::new());
        }
        let mut scripts = BTreeSet::new();
        let mut bins = BTreeSet::new();
        for file in &files {
            collect_package_value(file, &mut scripts, &mut bins);
        }
        (Some(scripts), bins)
    }

    fn root_package_info(&self, root: &Path) -> Option<(Option<BTreeSet<String>>, BTreeSet<String>)> {
        let Some(first) = read_package(&root.join("package.json")) else {
            return Some((None, BTreeSet::new()));
        };
        let mut scripts = BTreeSet::new();
        let mut bins = BTreeSet::new();
        collect_package_value(&first, &mut scripts, &mut bins);
        Some((Some(scripts), bins))
    }

    fn toolchain(&self, root: &Path) -> Option<Toolchain> {
        Some(detect::detect_toolchain_fast(root))
    }

    fn migration_dirs(&self, root: &Path) -> Vec<String> {
        detect::find_migration_dirs_for(root)
    }

    fn is_ignored(&self, root: &Path, rel: &str) -> bool {
        // Asked only for a path about to be reported, so the child process
        // is rare. When git cannot answer, the path counts as ignored:
        // quiet when in doubt.
        // A `--root` that is not a repository has no ignore rules to ask.
        if root.join(".git").symlink_metadata().is_err() {
            return false;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        ratchet_io::git::is_ignored(root, rel, deadline).unwrap_or(true)
    }

    fn exists_somewhere(&self, root: &Path, rel: &str) -> bool {
        if under_root(root, rel).is_none() {
            return true;
        }
        // Asked only for a path about to be reported: one stat per
        // directory of the repository, up to a limit past which the
        // answer is "cannot tell".
        let mut stack = vec![root.to_path_buf()];
        let mut seen = 0usize;
        while let Some(dir) = stack.pop() {
            seen += 1;
            if seen > MAX_SEARCH_DIRS {
                return true;
            }
            if path_exists_exact(&dir, rel) {
                return true;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                let name = entry.file_name();
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) && !WALK_SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) {
                    stack.push(entry.path());
                }
            }
        }
        false
    }

    fn list_dir(&self, root: &Path, rel: &str) -> Vec<String> {
        let Some(dir) = under_root(root, rel) else { return Vec::new() };
        let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
        let mut out: Vec<String> = entries.flatten().filter_map(|e| e.file_name().into_string().ok()).take(2000).collect();
        out.sort();
        out
    }

    fn repo_files(&self, root: &Path) -> Option<Vec<String>> {
        let mut out = Vec::new();
        let mut path = root.to_path_buf();
        let mut rel = String::new();
        if !walk_repo_files_dfs(&mut path, &mut rel, &mut out) {
            return None;
        }
        Some(out)
    }

    fn read_source_file(&self, root: &Path, rel: &str) -> Option<String> {
        let path = under_root(root, rel)?;
        let meta = std::fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > MAX_SYMBOL_FILE_BYTES {
            return None;
        }
        std::fs::read_to_string(path).ok()
    }

    fn env_example_vars(&self, root: &Path) -> Option<(String, BTreeSet<String>)> {
        let mut primary: Option<String> = None;
        let mut vars = BTreeSet::new();
        for name in ENV_EXAMPLE_FILES {
            let path = root.join(name);
            let Ok(meta) = std::fs::metadata(&path) else { continue };
            if !meta.is_file() || meta.len() > MAX_SKILL_BYTES {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            if primary.is_none() {
                primary = Some(name.to_owned());
            }
            parse_env_example(&text, &mut vars);
        }
        primary.map(|name| (name, vars))
    }
}

/// Depth-first repo file walk for W108. Returns `false` if `MAX_REPO_INDEX_FILES`
/// is exceeded.
fn walk_repo_files_dfs(path: &mut PathBuf, rel: &mut String, out: &mut Vec<String>) -> bool {
    let Ok(entries) = std::fs::read_dir(&*path) else { return true };
    let mut subdirs: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        let Ok(name) = entry.file_name().into_string() else { continue };
        if kind.is_dir() {
            if !REPO_INDEX_SKIP_DIRS.contains(&name.as_str()) {
                subdirs.push(name);
            }
        } else if kind.is_file() {
            if out.len() >= MAX_REPO_INDEX_FILES {
                return false;
            }
            let child = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            out.push(child);
        }
    }
    for name in subdirs {
        path.push(&name);
        let prev_len = rel.len();
        if !rel.is_empty() {
            rel.push('/');
        }
        rel.push_str(&name);
        let ok = walk_repo_files_dfs(path, rel, out);
        rel.truncate(prev_len);
        path.pop();
        if !ok {
            return false;
        }
    }
    true
}

/// Extracts `KEY=...` environment variable names from `.env.example` /
/// `.env.sample` / `.env.template` files (including `# OPTIONAL_KEY=...`
/// commented entries so documented optional variables do not false-positive).
fn parse_env_example(text: &str, out: &mut BTreeSet<String>) {
    for raw in text.lines() {
        let mut line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            line = comment.trim_start();
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start();
        }
        let Some((lhs, _)) = line.split_once('=') else { continue };
        let key = lhs.trim();
        if !key.is_empty()
            && key.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
            && key.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            out.insert(key.to_owned());
        }
    }
}

/// The explicit targets of a Makefile; `None` when the file can define
/// targets this scan cannot see (pattern rules, includes, computed names,
/// `$(eval ...)`).
pub fn parse_make_targets(text: &str) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let mut continued = false;
    for raw in text.lines() {
        let was_continued = continued;
        continued = raw.trim_end().ends_with('\\');
        if was_continued || raw.starts_with('\t') {
            continue;
        }
        let line = raw.trim_end();
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let first = trimmed.split_whitespace().next().unwrap_or("");
        if matches!(first, "include" | "-include" | "sinclude") || trimmed.starts_with("$(") || trimmed.starts_with("${") {
            return None;
        }
        let Some(colon) = line.find(':') else { continue };
        let head = &line[..colon];
        let after = &line[colon + 1..];
        // `NAME := value`, `NAME ::= value`, `NAME = a:b`, `NAME ?= a:b`.
        if after.starts_with('=') || after.starts_with(":=") || head.contains('=') {
            continue;
        }
        if head.contains('%') || head.contains('$') {
            return None;
        }
        out.extend(head.split_whitespace().map(str::to_owned));
    }
    Some(out)
}

type PackageInfo = (Option<BTreeSet<String>>, BTreeSet<String>);
type EnvExampleInfo = (String, BTreeSet<String>);
type SourceFileCache = BTreeMap<(PathBuf, String), Option<Arc<String>>>;

/// Cached file index for one repository (used by W108).
struct RepoFileIndex {
    files: Vec<String>,
    /// True when the repo contains at least one non-guidance/non-meta file.
    has_source_files: bool,
}

fn is_guidance_or_meta_file(rel: &str) -> bool {
    let rel = rel.strip_prefix("./").unwrap_or(rel);
    if skills::classify_guidance(rel).is_some() {
        return true;
    }
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name == SKILL_FILE_NAME
        || rel.starts_with(".ratchet/")
        || matches!(name, ".gitignore" | ".gitattributes" | ".gitkeep")
}

/// `RepoFacts` answers kept for the run: a guidance file asks the same
/// questions about its repository many times. Thread-safe so per-file checks
/// can run in parallel via `std::thread::scope`.
struct Cached<'a> {
    inner: &'a dyn RepoFacts,
    root_packages: Mutex<BTreeMap<PathBuf, Option<PackageInfo>>>,
    packages: Mutex<BTreeMap<PathBuf, PackageInfo>>,
    makefiles: Mutex<BTreeMap<(PathBuf, String), Makefile>>,
    toolchains: Mutex<BTreeMap<PathBuf, Toolchain>>,
    migration_dirs: Mutex<BTreeMap<PathBuf, Vec<String>>>,
    repo_files: Mutex<BTreeMap<PathBuf, Option<Arc<RepoFileIndex>>>>,
    source_files: Mutex<SourceFileCache>,
    env_examples: Mutex<BTreeMap<PathBuf, Option<Arc<EnvExampleInfo>>>>,
}

impl<'a> Cached<'a> {
    fn new(inner: &'a dyn RepoFacts) -> Cached<'a> {
        Cached {
            inner,
            root_packages: Mutex::default(),
            packages: Mutex::default(),
            makefiles: Mutex::default(),
            toolchains: Mutex::default(),
            migration_dirs: Mutex::default(),
            repo_files: Mutex::default(),
            source_files: Mutex::default(),
            env_examples: Mutex::default(),
        }
    }

    fn repo_files(&self, root: &Path) -> Option<Arc<RepoFileIndex>> {
        {
            let guard = self.repo_files.lock().unwrap();
            if let Some(hit) = guard.get(root) {
                return hit.clone();
            }
        }
        let computed = self.inner.repo_files(root).map(|files| {
            let has_source_files = files.iter().any(|f| !is_guidance_or_meta_file(f));
            Arc::new(RepoFileIndex { files, has_source_files })
        });
        let mut guard = self.repo_files.lock().unwrap();
        guard.entry(root.to_path_buf()).or_insert_with(|| computed).clone()
    }

    fn source_file(&self, root: &Path, rel: &str) -> Option<Arc<String>> {
        let key = (root.to_path_buf(), rel.to_owned());
        {
            let guard = self.source_files.lock().unwrap();
            if let Some(hit) = guard.get(&key) {
                return hit.clone();
            }
        }
        let computed = self.inner.read_source_file(root, rel).map(Arc::new);
        let mut guard = self.source_files.lock().unwrap();
        guard.entry(key).or_insert_with(|| computed).clone()
    }

    fn env_example(&self, root: &Path) -> Option<Arc<EnvExampleInfo>> {
        {
            let guard = self.env_examples.lock().unwrap();
            if let Some(hit) = guard.get(root) {
                return hit.clone();
            }
        }
        let computed = self.inner.env_example_vars(root).map(Arc::new);
        let mut guard = self.env_examples.lock().unwrap();
        guard.entry(root.to_path_buf()).or_insert_with(|| computed).clone()
    }

    fn root_package_info(&self, root: &Path) -> Option<(Option<BTreeSet<String>>, BTreeSet<String>)> {
        let mut guard = self.root_packages.lock().unwrap();
        if let Some(hit) = guard.get(root) {
            return hit.clone();
        }
        let computed = self.inner.root_package_info(root);
        guard.insert(root.to_path_buf(), computed.clone());
        computed
    }

    fn package_info(&self, root: &Path) -> (Option<BTreeSet<String>>, BTreeSet<String>) {
        let mut guard = self.packages.lock().unwrap();
        if let Some(hit) = guard.get(root) {
            return hit.clone();
        }
        let computed = self.inner.package_info(root);
        guard.insert(root.to_path_buf(), computed.clone());
        computed
    }

    fn scripts(&self, root: &Path) -> Option<BTreeSet<String>> {
        self.package_info(root).0
    }

    fn bins(&self, root: &Path) -> BTreeSet<String> {
        self.package_info(root).1
    }

    fn makefile(&self, root: &Path, dir: &str) -> Makefile {
        let key = (root.to_path_buf(), dir.to_owned());
        let mut guard = self.makefiles.lock().unwrap();
        if let Some(hit) = guard.get(&key) {
            return hit.clone();
        }
        let computed = self.inner.makefile(root, dir);
        guard.insert(key, computed.clone());
        computed
    }

    fn toolchain(&self, root: Option<&Path>, needs_migrations: bool) -> Toolchain {
        let Some(root) = root else {
            return Toolchain {
                package_manager: None,
                lockfile: None,
                test_command: None,
                language: Language::Unknown,
                migration_dirs: Vec::new(),
            };
        };
        let mut tc = {
            let guard = self.toolchains.lock().unwrap();
            if let Some(hit) = guard.get(root) {
                hit.clone()
            } else {
                drop(guard);
                let computed = self.inner.toolchain(root).unwrap_or_else(|| infer_toolchain(Some(root), self));
                let mut guard = self.toolchains.lock().unwrap();
                guard.entry(root.to_path_buf()).or_insert_with(|| computed).clone()
            }
        };
        if needs_migrations && tc.migration_dirs.is_empty() {
            let mut guard = self.migration_dirs.lock().unwrap();
            let dirs = if let Some(hit) = guard.get(root) {
                hit.clone()
            } else {
                let computed = self.inner.migration_dirs(root);
                guard.insert(root.to_path_buf(), computed.clone());
                computed
            };
            tc.migration_dirs = dirs;
        }
        tc
    }
}

/// The last line of the text output and the `summary` of the JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Summary {
    pub files: usize,
    /// Rule blocks that compiled.
    pub rules: usize,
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
}

/// The result of a lint run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LintReport {
    /// Sorted by (file, line, col, code); no duplicates.
    pub diagnostics: Vec<Diagnostic>,
    pub summary: Summary,
    /// Positions `(file, line, col)` of W102 diagnostics classified as enforceable.
    pub enforceable_w102: BTreeSet<(String, u32, u32)>,
}

impl LintReport {
    /// True when `d` is a W102 diagnostic that matched a catalogue template.
    pub fn is_enforceable_w102(&self, d: &Diagnostic) -> bool {
        d.code == Code::W102 && self.enforceable_w102.contains(&(d.file.clone(), d.line, d.col))
    }
}

fn write_stdout(text: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout.write_all(text.as_bytes()) {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
    }
}

/// `ratchet lint`: collect, check, print, and return the exit status
/// (`EXIT_CLEAN` or `EXIT_PROBLEMS`). `Err` (exit 2) only for a path that
/// does not exist or cannot be read.
pub fn run(options: &LintOptions) -> Result<i32> {
    run_with_options(&LintRunOptions {
        paths: options.paths.clone(),
        json: options.json,
        strict: options.strict,
        root: options.root.clone(),
        show_all_prose: false,
    })
}

/// `ratchet lint` with extended options (`--all` / `show_all_prose`).
pub fn run_with_options(options: &LintRunOptions) -> Result<i32> {
    let base = LintOptions { paths: options.paths.clone(), json: options.json, strict: options.strict, root: options.root.clone() };
    let input = collect(&base)?;
    if input.files.is_empty() && !options.json {
        eprintln!(
            "ratchet lint: no guidance files found ({}, {} or {SKILL_FILE_NAME})",
            ROOT_FILES[..2].join(", "),
            ROOT_FILES[2]
        );
    }
    let report = lint(&input, &DiskFacts, options.strict);
    write_stdout(&if options.json {
        render_json(&report)
    } else {
        render_text_with_options(&report, options.show_all_prose)
    });
    Ok(exit_status(&report, options.strict))
}

/// Hidden directories that may hold guidance files when walking a directory.
const WALK_HIDDEN_OK: [&str; 11] = [
    ".claude",
    ".agents",
    ".agent",
    ".cursor",
    ".github",
    ".gemini",
    ".amp",
    ".codex",
    ".opencode",
    ".windsurf",
    ".clinerules",
];

/// Matches guidance file paths when walking a directory argument, unified with
/// `ratchet_io::skills::classify_guidance` (plus standalone `SKILL.md` inside
/// explicitly linted skill directories). Fast-rejects non-guidance extensions
/// before formatting `dir_rel/name`.
#[inline]
fn is_guidance_file(dir_rel: &str, name: &str) -> bool {
    let bytes = name.as_bytes();
    let is_md = bytes.ends_with(b".md");
    let is_mdc = !is_md && bytes.ends_with(b".mdc");
    if !is_md && !is_mdc {
        return matches!(name, ".cursorrules" | ".windsurfrules" | ".clinerules") && dir_rel.is_empty();
    }
    if is_md && name == SKILL_FILE_NAME {
        return true;
    }
    if dir_rel.is_empty() {
        return skills::classify_guidance(name).is_some();
    }
    let rel = format!("{dir_rel}/{name}");
    skills::classify_guidance(&rel).is_some()
}

/// Build/cache directories never entered when walking a directory for guidance files.
const WALK_GUIDANCE_SKIP_DIRS: [&str; 15] = [
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    "vendor",
    "coverage",
    ".next",
    ".turbo",
    ".venv",
    "venv",
    "__pycache__",
    ".hg",
    ".svn",
    ".ratchet",
];

/// Maximum depth walked by `walk_guidance` (covers every real guidance file
/// while skipping deeply nested generated/e2e app trees).
const WALK_GUIDANCE_MAX_DEPTH: usize = 7;

/// Scans one directory for guidance files, returning child `(abs_path, rel)`
/// subdirectories to descend into. Avoids allocating paths for non-matching files.
fn scan_guidance_level(path: &Path, rel: &str, depth: usize, out: &mut Vec<String>) -> Vec<(PathBuf, String)> {
    let Ok(entries) = std::fs::read_dir(path) else { return Vec::new() };
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        // `file_type` does not follow symlinks: a linked file or
        // directory is left alone, as in discovery.
        let Ok(kind) = entry.file_type() else { continue };
        let Ok(name) = entry.file_name().into_string() else { continue };
        if kind.is_dir() {
            let hidden = name.starts_with('.') && !WALK_HIDDEN_OK.contains(&name.as_str());
            if !hidden && !WALK_GUIDANCE_SKIP_DIRS.contains(&name.as_str()) && depth < WALK_GUIDANCE_MAX_DEPTH {
                let child = if rel.is_empty() { name } else { format!("{rel}/{name}") };
                subdirs.push((entry.path(), child));
            }
        } else if kind.is_file() && is_guidance_file(rel, &name) {
            let child = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            out.push(child);
        }
    }
    subdirs
}

/// Depth-first walk that mutates `path` and `rel` in place (push/pop) so
/// subdirectory traversal does not allocate full `PathBuf`s or joined `rel`
/// strings at every directory.
fn walk_guidance_dfs(path: &mut PathBuf, rel: &mut String, depth: usize, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(&*path) else { return };
    let descend = depth < WALK_GUIDANCE_MAX_DEPTH;
    let mut subdirs: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        let Ok(name) = entry.file_name().into_string() else { continue };
        if kind.is_dir() {
            if descend {
                let hidden = name.starts_with('.') && !WALK_HIDDEN_OK.contains(&name.as_str());
                if !hidden && !WALK_GUIDANCE_SKIP_DIRS.contains(&name.as_str()) {
                    subdirs.push(name);
                }
            }
        } else if kind.is_file() && is_guidance_file(rel, &name) {
            let child = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            out.push(child);
        }
    }
    for name in subdirs {
        path.push(&name);
        let prev_len = rel.len();
        if !rel.is_empty() {
            rel.push('/');
        }
        rel.push_str(&name);
        walk_guidance_dfs(path, rel, depth + 1, out);
        rel.truncate(prev_len);
        path.pop();
    }
}

/// The guidance files under `dir`, as paths relative to it, sorted.
/// Expands depth-0 -> depth-1 -> depth-2, then runs BOTH depth-2 -> depth-3
/// expansion and depth-3+ DFS in parallel via `std::thread::scope`
/// (`available_parallelism().min(8)`), eliminating both serial expansion cost
/// and deep monorepo stragglers like `vercel-next.js`'s `test/e2e/`.
fn walk_guidance(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let level1 = scan_guidance_level(dir, "", 0, &mut out);
    if level1.is_empty() {
        out.sort();
        return out;
    }

    let mut level2: Vec<(PathBuf, String)> = Vec::new();
    for (p, rel) in level1 {
        level2.extend(scan_guidance_level(&p, &rel, 1, &mut out));
    }
    if level2.is_empty() {
        out.sort();
        return out;
    }

    let max_workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    if max_workers <= 1 || level2.len() < 8 {
        for (mut path, mut rel) in level2 {
            walk_guidance_dfs(&mut path, &mut rel, 2, &mut out);
        }
        out.sort();
        return out;
    }

    type ScanBatch = (Vec<String>, Vec<(PathBuf, String)>);
    // Phase 1: expand depth-2 directories into depth-3 work items in parallel.
    let worker_count = max_workers.min(level2.len());
    let next_l2 = AtomicUsize::new(0);
    let phase1: Vec<ScanBatch> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let work = &level2;
            let next_idx = &next_l2;
            handles.push(s.spawn(move || {
                let mut local_files = Vec::new();
                let mut local_l3 = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((path, rel)) = work.get(idx) else { break };
                    local_l3.extend(scan_guidance_level(path, rel, 2, &mut local_files));
                }
                (local_files, local_l3)
            }));
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut level3: Vec<(PathBuf, String)> = Vec::new();
    for (files, children) in phase1 {
        out.extend(files);
        level3.extend(children);
    }
    if level3.is_empty() {
        out.sort();
        return out;
    }

    // Phase 2: fan out depth-3+ subtrees in parallel with in-place DFS.
    let worker_count = max_workers.min(level3.len());
    let next_l3 = AtomicUsize::new(0);
    let locals: Vec<Vec<String>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let work = &level3;
            let next_idx = &next_l3;
            handles.push(s.spawn(move || {
                let mut local = Vec::new();
                let mut path_buf = PathBuf::new();
                let mut rel_buf = String::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((path, rel)) = work.get(idx) else { break };
                    path_buf.clear();
                    path_buf.push(path);
                    rel_buf.clear();
                    rel_buf.push_str(rel);
                    walk_guidance_dfs(&mut path_buf, &mut rel_buf, 3, &mut local);
                }
                local
            }));
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    for local in locals {
        out.extend(local);
    }
    out.sort();
    out
}

fn shown(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    text.strip_prefix("./").unwrap_or(&text).to_owned()
}

/// Reads a guidance file; `Err` says why it is left out.
fn read_guidance(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_SKILL_BYTES {
        return Err(format!("{} bytes; files over {MAX_SKILL_BYTES} bytes are not linted", meta.len()));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())
}

/// Resolves the paths to files and reads them.
///
/// - No path: the repository around the current directory
///   (`skills::discover`); outside a repository: `ROOT_FILES` and `SKILL.md`
///   files found from the current directory with the same rules.
/// - A file: that file, whatever its name.
/// - A directory: every file named like a guidance file under it
///   (`ROOT_FILES` names and `SKILL.md`), recursively, sorted; hidden
///   directories other than `.claude` and `.agents`, `node_modules` and
///   `target` are not entered.
///
/// Each file's `root` is the repository that contains it, if any. A file
/// named explicitly that cannot be read is an error; one found in a
/// directory is left out with a note on stderr.
pub fn collect(options: &LintOptions) -> Result<LintInput> {
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    let cwd_root = paths::repo_root(&cwd);
    let fallback_root = match &options.root {
        Some(dir) => {
            let abs = if dir.is_absolute() { dir.clone() } else { cwd.join(dir) };
            if !abs.is_dir() {
                return Err(anyhow!("--root {}: not a directory", dir.display()));
            }
            Some(abs)
        }
        None => None,
    };
    // (absolute path, path as the user would write it, named explicitly, known repo root if any)
    let mut found: Vec<(PathBuf, String, bool, Option<PathBuf>)> = Vec::new();
    if options.paths.is_empty() {
        match &cwd_root {
            Some(base) => {
                let discovery = skills::discover(base)?;
                for (path, why) in &discovery.skipped {
                    eprintln!("ratchet lint: {path} is not linted: {why}");
                }
                found.extend(
                    discovery
                        .files
                        .into_iter()
                        .map(|rel| (base.join(&rel), rel, false, Some(base.clone()))),
                );
            }
            // No repository, so no plan to mirror: the guidance names below
            // the current directory (a skill folder has its SKILL.md at
            // the top, which the scanned locations of a repository do not
            // include).
            None => found.extend(
                walk_guidance(&cwd)
                    .into_iter()
                    .map(|rel| (cwd.join(&rel), rel, false, None)),
            ),
        }
    } else {
        for arg in &options.paths {
            let abs = if arg.is_absolute() { arg.clone() } else { cwd.join(arg) };
            let meta = std::fs::metadata(&abs).map_err(|e| anyhow!("{}: {e}", arg.display()))?;
            if meta.is_dir() {
                let dir_root = paths::repo_root(&abs);
                for rel in walk_guidance(&abs) {
                    found.push((abs.join(&rel), shown(&arg.join(&rel)), false, dir_root.clone()));
                }
            } else {
                found.push((abs, shown(arg), true, None));
            }
        }
    }

    // A single discovery/walk already produces unique non-symlink paths; only
    // canonicalize to deduplicate when multiple CLI path arguments were given.
    let unique: Vec<(PathBuf, String, bool, Option<PathBuf>)> = if options.paths.len() > 1 {
        let mut out = Vec::with_capacity(found.len());
        let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
        for (abs, given, explicit, known_root) in found {
            let key = std::fs::canonicalize(&abs).unwrap_or_else(|_| abs.clone());
            if seen.insert(key) {
                out.push((abs, given, explicit, known_root));
            }
        }
        out
    } else {
        found
    };

    let load_one = |(abs, given, explicit, known_root): &(PathBuf, String, bool, Option<PathBuf>)| -> Result<Option<LintFile>, (String, String, bool)> {
        let text = match read_guidance(abs) {
            Ok(text) => text,
            Err(why) => return Err((given.clone(), why, *explicit)),
        };
        let root = known_root
            .clone()
            .or_else(|| abs.parent().and_then(paths::repo_root))
            .or_else(|| fallback_root.clone());
        let rel = root.as_deref().and_then(|r| paths::repo_relative(r, &cwd, &abs.to_string_lossy()));
        // A root without a usable relative path cannot resolve anything.
        let root = if rel.is_some() { root } else { None };
        let display = match (&rel, &root) {
            (Some(rel), Some(_)) if root == cwd_root => rel.clone(),
            _ => given.clone(),
        };
        Ok(Some(LintFile::new(&display, &text, root, rel)))
    };

    let mut input = LintInput::default();
    let outcomes: Vec<Result<Option<LintFile>, (String, String, bool)>> = if unique.len() >= PARALLEL_FILE_THRESHOLD {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(8)
            .min(unique.len());
        let next_idx = AtomicUsize::new(0);
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    let items = &unique;
                    let next_idx = &next_idx;
                    s.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                            let Some(item) = items.get(idx) else { break };
                            local.push(load_one(item));
                        }
                        local
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(unique.len());
            for h in handles {
                all.extend(h.join().expect("collect worker panicked"));
            }
            all
        })
    } else {
        unique.iter().map(load_one).collect()
    };

    for outcome in outcomes {
        match outcome {
            Ok(Some(lf)) => input.files.push(lf),
            Ok(None) => {}
            Err((given, why, true)) => return Err(anyhow!("{given}: {why}")),
            Err((given, why, false)) => eprintln!("ratchet lint: {given} is not linted: {why}"),
        }
    }
    input.files.sort_by(|a, b| a.file.path.cmp(&b.file.path));

    let roots: BTreeSet<&PathBuf> = input.files.iter().filter_map(|f| f.root.as_ref()).collect();
    for root in roots {
        match plan_io::load_sidecar(root) {
            Ok(Some(loaded)) => {
                input.sidecars.insert(root.clone(), loaded.plan.rules);
            }
            Ok(None) => {}
            // Lint is about the markdown; `ratchet status` reports a broken
            // checks.yaml. Its ids are simply not compared.
            Err(e) => eprintln!("ratchet lint: {} is not read: {e:#}", paths::checks_path(root).display()),
        }
    }
    Ok(input)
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
        files.sort_by(|a, b| a.rel.cmp(&b.rel));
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

fn is_always_loaded(path: &str) -> bool {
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
    let exists = |p: &str| facts.inner.path_exists(root, &rel(p));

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
        return Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: None,
            language: Language::Unknown,
            migration_dirs: Vec::new(),
        };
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
        level1.sort();
        let mut candidates = level1.clone();
        for dir in &level1 {
            let mut level2: Vec<String> = facts
                .inner
                .list_dir(root, dir)
                .into_iter()
                .filter(|n| !n.starts_with('.') && !PROBE_SKIP_DIRS.contains(&n.as_str()))
                .map(|n| format!("{dir}/{n}"))
                .collect();
            level2.sort();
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
    Toolchain { package_manager, lockfile, test_command, language, migration_dirs: Vec::new() }
}

struct PerFileResult {
    diagnostics: Vec<Diagnostic>,
    enforceable_w102: BTreeSet<(String, u32, u32)>,
    rules: usize,
    examples: usize,
    always_loaded_tokens: usize,
    stances: ToolchainStances,
    paragraphs: Vec<(u32, String)>,
}

fn lint_one_file(file: &LintFile, sidecar: &[Rule], cached: &Cached<'_>) -> PerFileResult {
    let mut diagnostics = Vec::new();
    let always_loaded_tokens = if is_always_loaded(&file.file.path) {
        file.raw_bytes.div_ceil(4)
    } else {
        0
    };
    diagnostics.extend(file.compiled.diagnostics.iter().cloned());
    diagnostics.extend(file.frontmatter.errors.iter().cloned());
    diagnostics.extend(check_dead_globs(file, cached));

    // Compute visible_prose ONCE per file and pass it to every prose-based check.
    let visible = visible_prose(&file.file);
    let prose_lines: Vec<ProseLine> = visible
        .iter()
        .filter_map(|v| match v {
            Visible::Prose(line) => Some((*line).clone()),
            Visible::FenceOpen(_, _) => None,
        })
        .collect();

    diagnostics.extend(check_unread_blocks_from_visible(&file.file, &visible));
    let rules = file.compiled.rules.len();
    let mut examples = 0usize;
    for rule in &file.compiled.rules {
        let (found, ran) = check_examples(&file.file.path, rule);
        // `check_examples` cannot see the fence's indentation.
        let pos = block_pos(&file.file, rule);
        diagnostics.extend(found.into_iter().map(|mut d| {
            if d.line == pos.line && d.col == 1 {
                d.col = pos.col;
            }
            d
        }));
        examples += ran;
    }
    let needs_migrations = prose_lines
        .iter()
        .any(|p| p.text.as_bytes().windows(9).any(|w| w.eq_ignore_ascii_case(b"migration")));
    let tc = cached.toolchain(file.root.as_deref(), needs_migrations);
    let (w102_diags, enforceable_w102) = check_unchecked_claims_with_prose(file, &prose_lines, sidecar, &tc);
    diagnostics.extend(w102_diags);
    diagnostics.extend(stale_references_with_prose(file, &prose_lines, cached));
    diagnostics.extend(check_broken_links_with_prose(file, &prose_lines, cached.inner));

    let stances = extract_toolchain_stances_from_prose(&file.file.path, &prose_lines);
    let paragraphs = prose_paragraphs_from_prose(&prose_lines);

    PerFileResult {
        diagnostics,
        enforceable_w102,
        rules,
        examples,
        always_loaded_tokens,
        stances,
        paragraphs,
    }
}

/// Runs every check. Pure apart from `facts`.
pub fn lint(input: &LintInput, facts: &dyn RepoFacts, strict: bool) -> LintReport {
    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let mut enforceable_w102: BTreeSet<(String, u32, u32)> = BTreeSet::new();
    let mut summary = Summary { files: input.files.len(), ..Summary::default() };
    let cached = Cached::new(facts);

    let sidecar_for = |file: &LintFile| -> &[Rule] {
        file.root
            .as_ref()
            .and_then(|r| input.sidecars.get(r))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    };

    let per_file: Vec<PerFileResult> = if input.files.len() >= PARALLEL_FILE_THRESHOLD {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(8)
            .min(input.files.len());
        let next_idx = AtomicUsize::new(0);
        let mut indexed: Vec<(usize, PerFileResult)> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    let files = &input.files;
                    let cached = &cached;
                    let next_idx = &next_idx;
                    s.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                            let Some(file) = files.get(idx) else { break };
                            local.push((idx, lint_one_file(file, sidecar_for(file), cached)));
                        }
                        local
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(input.files.len());
            for h in handles {
                all.extend(h.join().expect("lint worker panicked"));
            }
            all
        });
        indexed.sort_unstable_by_key(|(idx, _)| *idx);
        indexed.into_iter().map(|(_, res)| res).collect()
    } else {
        input.files.iter().map(|file| lint_one_file(file, sidecar_for(file), &cached)).collect()
    };

    let mut stances_by_ptr: BTreeMap<usize, &ToolchainStances> = BTreeMap::new();
    let mut paras_by_ptr: BTreeMap<usize, &[(u32, String)]> = BTreeMap::new();
    for (file, res) in input.files.iter().zip(per_file.iter()) {
        summary.always_loaded_tokens += res.always_loaded_tokens;
        summary.rules += res.rules;
        summary.examples += res.examples;
        diagnostics.extend(res.diagnostics.iter().cloned());
        enforceable_w102.extend(res.enforceable_w102.iter().cloned());
        let ptr = file as *const LintFile as usize;
        stances_by_ptr.insert(ptr, &res.stances);
        paras_by_ptr.insert(ptr, &res.paragraphs);
    }

    diagnostics.extend(check_duplicate_ids(input));
    diagnostics.extend(check_conflicts(input));
    diagnostics.extend(check_scenario_targets(input));
    let scenarios: Vec<Scenario> = input.files.iter().flat_map(|f| f.compiled.scenarios.iter().cloned()).collect();
    diagnostics.extend(check_scenarios(input, &scenarios, strict));
    for group in groups(input) {
        diagnostics.extend(check_cross_file_contradictions(&group, facts, &stances_by_ptr));
        diagnostics.extend(check_duplicate_paragraphs(&group, &paras_by_ptr));
    }

    for d in &mut diagnostics {
        if d.hint.is_none() {
            d.hint = Some(default_hint(d.code).to_owned());
        }
    }
    diagnostics.sort();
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
    LintReport { diagnostics, summary, enforceable_w102 }
}

// ---------------------------------------------------------------------------
// E001 additions: blocks the scanner does not read, scenario targets
// ---------------------------------------------------------------------------

/// The marker of a fence line: `(character, run length, rest)`.
fn fence_marker(text: &str) -> Option<(char, usize, &str)> {
    let ch = text.chars().next().filter(|c| *c == '`' || *c == '~')?;
    let run = text.chars().take_while(|c| *c == ch).count();
    if run < 3 {
        return None;
    }
    let rest = &text[run..];
    // A backtick fence whose info string has a backtick is inline code.
    if ch == '`' && rest.contains('`') {
        return None;
    }
    Some((ch, run, rest))
}

/// A prose line without its indentation, blockquote marks and one list
/// marker: where a fence the scanner did not recognise would start.
fn unquoted(text: &str) -> &str {
    let mut rest = text.trim_start_matches([' ', '\t']);
    while let Some(inner) = rest.strip_prefix('>') {
        rest = inner.trim_start_matches([' ', '\t']);
    }
    for marker in ["- ", "* ", "+ "] {
        if let Some(inner) = rest.strip_prefix(marker) {
            return inner.trim_start();
        }
    }
    // An ordered marker: one to nine digits, then `.` or `)`, then a space.
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if (1..=9).contains(&digits) {
        if let Some(inner) = rest[digits..].strip_prefix(". ").or_else(|| rest[digits..].strip_prefix(") ")) {
            return inner.trim_start();
        }
    }
    rest
}

/// What a prose line is once the code fences the scanner does not see are
/// taken into account. The scanner reads a fence only when it is indented
/// at most three spaces; a fence inside a list item or a blockquote leaves
/// its delimiters and its content as "prose", which is code to a reader.
enum Visible<'a> {
    /// Real prose.
    Prose(&'a ProseLine),
    /// The opening line of an indented or quoted fence, with its info string.
    FenceOpen(&'a ProseLine, &'a str),
}

fn visible_prose(file: &SkillFile) -> Vec<Visible<'_>> {
    let mut out = Vec::new();
    let mut open: Option<(char, usize, usize)> = None; // (character, run, section)
    for line in &file.prose {
        let text = unquoted(&line.text);
        // A heading ends the paragraph a nested fence belongs to: an
        // unclosed nested fence does not hide the rest of the file.
        if open.is_some_and(|(_, _, section)| section != line.section) {
            open = None;
        }
        match (open, fence_marker(text)) {
            (Some((ch, run, _)), Some((c, n, rest))) if c == ch && n >= run && rest.trim().is_empty() => open = None,
            (Some(_), _) => {}
            (None, Some((ch, run, rest))) => {
                open = Some((ch, run, line.section));
                out.push(Visible::FenceOpen(line, rest.trim()));
            }
            (None, None) => out.push(Visible::Prose(line)),
        }
    }
    out
}

/// E001 for a ```` ```rule ```` or ```` ```scenario ```` fence the scanner
/// treats as prose (indented four or more spaces, or with a tab, or in a
/// blockquote or list marker): it would silently define nothing.
#[allow(dead_code)]
pub fn check_unread_blocks(file: &SkillFile) -> Vec<Diagnostic> {
    let visible = visible_prose(file);
    check_unread_blocks_from_visible(file, &visible)
}

fn check_unread_blocks_from_visible(file: &SkillFile, visible: &[Visible<'_>]) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for item in visible {
        let Visible::FenceOpen(line, info) = item else { continue };
        let Some(word) = info.split_whitespace().next().filter(|w| *w == RULE_INFO || *w == SCENARIO_INFO) else { continue };
        let col = line.text.chars().take_while(|c| *c != '`' && *c != '~').count() as u32 + 1;
        out.push(
            Diagnostic::new(
                Code::E001,
                &file.path,
                Pos::new(line.line, col),
                format!("this ```{word} block is not read: its fence is indented four or more spaces, or sits in a list item or a blockquote"),
            )
            .with_hint("start the fence within three spaces of the left margin"),
        );
    }
    out
}

/// The id a rule block that did not compile was meant to have, as far as
/// it can be told: its `id:`, else the slug of its heading.
fn intended_id(file: &SkillFile, block: &ratchet_core::skill::Block) -> Option<String> {
    if let Some(entry) = block.first("id") {
        return Some(entry.value.clone());
    }
    let from_yaml = block.raw.lines().find_map(|l| l.strip_prefix("id:")).map(|v| v.trim().trim_matches(['"', '\'']).to_owned());
    from_yaml.or_else(|| file.heading_of(block.section).map(|h| h.slug.clone()).filter(|s| !s.is_empty()))
}

/// E001 for a scenario whose `rule:` names no rule of its repository. A
/// rule whose own block failed to compile already has its E001 and is not
/// reported a second time here.
pub fn check_scenario_targets(input: &LintInput) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for group in groups(input) {
        let mut known: BTreeSet<String> = group.sidecar.iter().map(|r| r.id.clone()).collect();
        let mut scenarios: Vec<Scenario> = Vec::new();
        for file in &group.files {
            known.extend(file.compiled.rules.iter().map(|r| r.rule.id.clone()));
            let compiled: BTreeSet<u32> = file.compiled.rules.iter().map(rule_line).collect();
            for block in file.file.blocks.iter().filter(|b| b.kind == BlockKind::Rule && !compiled.contains(&b.open_line)) {
                known.extend(intended_id(&file.file, block));
            }
            scenarios.extend(file.compiled.scenarios.iter().cloned());
        }
        out.extend(skill::unknown_scenario_rules(&scenarios, &|id| known.contains(id)));
    }
    out
}

// ---------------------------------------------------------------------------
// E002
// ---------------------------------------------------------------------------

/// E002: the same rule id defined twice, in blocks or in checks.yaml. One
/// diagnostic at each later definition, naming the first.
pub fn check_duplicate_ids(input: &LintInput) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for group in groups(input) {
        let mut first: BTreeMap<&str, String> = BTreeMap::new();
        for rule in group.sidecar {
            first.entry(rule.id.as_str()).or_insert_with(|| paths::CHECKS_FILE.to_owned());
        }
        for file in &group.files {
            for rule in &file.compiled.rules {
                let id = rule.rule.id.as_str();
                let pos = block_pos(&file.file, rule);
                match first.get(id) {
                    Some(place) => out.push(
                        diag(Code::E002, &file.file.path, pos, format!("rule `{id}` is already defined at {place}")).with_rule(id),
                    ),
                    None => {
                        first.insert(id, format!("{}:{}", file.file.path, pos.line));
                    }
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// E003, E004, W101
// ---------------------------------------------------------------------------

/// One example of a rule with where to point: the block's own `ok:` /
/// `bad:` entries, or the fixtures of a `kind:` block (at the block).
struct Probe {
    bad: bool,
    /// The text shown in the message.
    label: String,
    pos: Pos,
    /// `Some(true)` when the rule catches it; `None` when it cannot be
    /// evaluated.
    hit: Option<bool>,
    /// The example as a string other rules can be asked about (E005).
    text: Option<String>,
}

fn probes(rule: &BlockRule) -> Vec<Probe> {
    let r = &rule.rule;
    if matches!(r.spec, RuleSpec::Artifact(ArtifactCheck::Unsupported { .. })) {
        return Vec::new();
    }
    if !rule.examples.is_empty() || rule.when.is_some() {
        return rule
            .examples
            .iter()
            .map(|e| Probe { bad: e.bad, label: clip(&e.text, 100), pos: e.pos, hit: example_hit(r, &e.text), text: Some(e.text.clone()) })
            .collect();
    }
    // A `kind:` block: its fixtures are in `tests`, without positions.
    let pos = Pos::new(rule_line(rule), 1);
    let text_probe = |bad: bool, s: &String| Probe { bad, label: clip(s, 100), pos, hit: example_hit(r, s), text: Some(s.clone()) };
    match &r.tests {
        Fixtures::None => Vec::new(),
        Fixtures::Action { matching, no_match } => {
            matching.iter().map(|s| text_probe(true, s)).chain(no_match.iter().map(|s| text_probe(false, s))).collect()
        }
        Fixtures::Snippets { invalid, valid } => {
            invalid.iter().map(|s| text_probe(true, s)).chain(valid.iter().map(|s| text_probe(false, s))).collect()
        }
        Fixtures::Diff(fixtures) => fixtures
            .iter()
            .enumerate()
            .map(|(i, f)| Probe {
                bad: f.expect == Expect::Fail,
                label: format!("diff fixture {}", i + 1),
                pos,
                hit: matches!(r.spec, RuleSpec::Artifact(ArtifactCheck::Diff(_))).then(|| artifact::diff_rule_fails(r, f)),
                text: None,
            })
            .collect(),
        Fixtures::Trace(fixtures) => fixtures
            .iter()
            .enumerate()
            .map(|(i, f)| Probe {
                bad: f.expect == Expect::Fail,
                label: format!("trace fixture {}", i + 1),
                pos,
                hit: matches!(r.spec, RuleSpec::Freshness(_)).then(|| freshness::trace_fails(r, f, &|s| ratchet_shell::parse(s))),
                text: None,
            })
            .collect(),
    }
}

/// E003 (`bad` not caught), E004 (`ok` caught) and W101 (no examples) for
/// one block rule, positioned at the example (W101: at the block). Returns
/// the diagnostics and the number of examples evaluated.
pub fn check_examples(file: &str, rule: &BlockRule) -> (Vec<Diagnostic>, usize) {
    let id = rule.rule.id.as_str();
    let mut out = Vec::new();
    let mut ran = 0;
    let (mut oks, mut bads) = (0, 0);
    let unsupported = matches!(rule.rule.spec, RuleSpec::Artifact(ArtifactCheck::Unsupported { .. }));
    for probe in probes(rule) {
        if probe.bad {
            bads += 1;
        } else {
            oks += 1;
        }
        let Some(hit) = probe.hit else { continue };
        ran += 1;
        if probe.bad && !hit {
            out.push(diag(Code::E003, file, probe.pos, format!("`bad` example is not caught by `{id}`: {}", probe.label)).with_rule(id));
        } else if !probe.bad && hit {
            out.push(diag(Code::E004, file, probe.pos, format!("`ok` example is caught by `{id}`: {}", probe.label)).with_rule(id));
        }
    }
    if !unsupported && (oks == 0 || bads == 0) {
        let what = match (oks, bads) {
            (0, 0) => "no examples",
            (0, _) => "no `ok` example",
            _ => "no `bad` example",
        };
        out.push(diag(Code::W101, file, Pos::new(rule_line(rule), 1), format!("rule `{id}` has {what}")).with_rule(id));
    }
    (out, ran)
}

// ---------------------------------------------------------------------------
// E005
// ---------------------------------------------------------------------------

/// What a rule matches on; only rules of the same shape can conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Command,
    Write,
    Line,
}

fn shape(rule: &Rule) -> Option<Shape> {
    match &rule.spec {
        RuleSpec::Action(spec) if spec.matcher.is_path_write() => Some(Shape::Write),
        RuleSpec::Action(_) => Some(Shape::Command),
        RuleSpec::Artifact(ArtifactCheck::Line(_)) => Some(Shape::Line),
        _ => None,
    }
}

/// Two line rules can see the same line when their `in` lists are equal or
/// one of them has none.
fn scopes_meet(a: &Rule, b: &Rule) -> bool {
    let set = |r: &Rule| r.scope.paths.iter().cloned().collect::<BTreeSet<String>>();
    a.scope.paths.is_empty() || b.scope.paths.is_empty() || set(a) == set(b)
}

/// English prose verbs that open advice sentences in `fix:` rather than shell commands.
const PROSE_FIX_LEADS: &[&str] = &[
    "use", "run", "try", "pass", "add", "remove", "delete", "avoid", "never", "always",
    "do", "don't", "please", "replace", "switch", "instead", "prefer", "check", "commit",
    "push", "fix", "edit", "update", "keep", "let", "make", "write", "read", "create",
];

/// Returns the trimmed shell command when a `fix:` string is a concrete command
/// (rather than English prose advice or an uninstantiated `{{...}}` template).
fn concrete_fix_command(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains("{{") || trimmed.contains("}}") {
        return None;
    }
    let cmd = trimmed
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .filter(|s| !s.contains('`'))
        .unwrap_or(trimmed)
        .trim();
    if cmd.is_empty() || cmd.contains('`') || cmd.ends_with(['!', '?']) {
        return None;
    }
    if let Some(before_dot) = cmd.strip_suffix('.') {
        if before_dot.chars().next_back().is_some_and(|c| c.is_ascii_alphabetic() || c == ')') {
            return None;
        }
    }
    let parsed = ratchet_shell::parse(cmd);
    let first = parsed.first()?;
    let prog = first.program.as_str();
    if prog.is_empty() || prog.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
        return None;
    }
    if PROSE_FIX_LEADS.contains(&prog) {
        return None;
    }
    Some(cmd)
}

/// Position of a key's value inside a rule block, falling back to `block_pos`.
fn block_entry_pos(file: &SkillFile, rule: &BlockRule, key: &str) -> Pos {
    let line = rule_line(rule);
    file.blocks
        .iter()
        .find(|b| b.open_line == line)
        .and_then(|b| b.first(key))
        .map(|e| e.value_pos)
        .unwrap_or_else(|| block_pos(file, rule))
}

/// E005: concrete contradictions between rules of one repository (and its
/// checks.yaml):
/// - an `ok` example of one rule caught by another rule of the same shape;
/// - a concrete `fix:` command of a `when: run` rule caught by another
///   `when: run` rule;
/// - a command explicitly required by a `when: finish` freshness rule that is
///   denied by a `when: run` rule.
///
/// `when: commit` rules are compared only when their `in` globs are equal or
/// one of them has none.
pub fn check_conflicts(input: &LintInput) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for group in groups(input) {
        // (rule, where it is defined, its shape)
        let mut catchers: Vec<(&Rule, String, Shape)> = Vec::new();
        // (rule, diag_file, default_pos, fix_pos, require_pos, place)
        let mut all_rules: Vec<(&Rule, &str, Pos, Pos, Pos, String)> = Vec::new();

        for rule in group.sidecar {
            let place = paths::CHECKS_FILE.to_owned();
            if let Some(shape) = shape(rule) {
                catchers.push((rule, place.clone(), shape));
            }
            all_rules.push((rule, paths::CHECKS_FILE, Pos::new(1, 1), Pos::new(1, 1), Pos::new(1, 1), place));
        }
        for file in &group.files {
            for rule in &file.compiled.rules {
                let place = format!("{}:{}", file.file.path, rule_line(rule));
                if let Some(shape) = shape(&rule.rule) {
                    catchers.push((&rule.rule, place.clone(), shape));
                }
                let bpos = block_pos(&file.file, rule);
                let fix_pos = block_entry_pos(&file.file, rule, "fix");
                let req_pos = block_entry_pos(&file.file, rule, "require");
                all_rules.push((&rule.rule, &file.file.path, bpos, fix_pos, req_pos, place));
            }
        }

        // 1. `ok` examples against other rules of the same shape.
        for file in &group.files {
            for rule in &file.compiled.rules {
                let Some(own) = shape(&rule.rule) else { continue };
                let id = rule.rule.id.as_str();
                let here = format!("{}:{}", file.file.path, rule_line(rule));
                for probe in probes(rule).into_iter().filter(|p| !p.bad) {
                    let Some(text) = &probe.text else { continue };
                    for (other, place, other_shape) in &catchers {
                        // The rule itself is E004's business; a second
                        // definition of the same id is E002's.
                        if *other_shape != own || other.id == id || *place == here {
                            continue;
                        }
                        if own == Shape::Line && !scopes_meet(&rule.rule, other) {
                            continue;
                        }
                        if example_hit(other, text) == Some(true) {
                            let pos = if probe.pos.col == 1 && probe.pos.line == rule_line(rule) { block_pos(&file.file, rule) } else { probe.pos };
                            out.push(
                                diag(
                                    Code::E005,
                                    &file.file.path,
                                    pos,
                                    format!("`ok` example of `{id}` is caught by `{}` ({place}): {}", other.id, probe.label),
                                )
                                .with_rule(id),
                            );
                        }
                    }
                }
            }
        }

        // 2. Concrete `fix:` commands (`when: run` vs `when: run`) and
        //    `when: finish` required commands (`when: finish` vs `when: run`).
        for &(rule, diag_file, _bpos, fix_pos, req_pos, ref here) in &all_rules {
            let id = rule.id.as_str();
            if shape(rule) == Some(Shape::Command) {
                if let Some(fix_cmd) = rule.fix.as_deref().and_then(concrete_fix_command) {
                    for (other, place, other_shape) in &catchers {
                        if *other_shape != Shape::Command || other.id == id || place == here {
                            continue;
                        }
                        if example_hit(other, fix_cmd) == Some(true) {
                            out.push(
                                Diagnostic::new(
                                    Code::E005,
                                    diag_file,
                                    fix_pos,
                                    format!("`fix` command of `{id}` is caught by `{}` ({place}): {}", other.id, clip(fix_cmd, 100)),
                                )
                                .with_hint("update `fix:` or narrow one of the two rules")
                                .with_rule(id),
                            );
                        }
                    }
                }
            }
            if let RuleSpec::Freshness(fresh) = &rule.spec {
                for cmd in &fresh.commands {
                    let trimmed = cmd.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    for (other, place, other_shape) in &catchers {
                        if *other_shape != Shape::Command || other.id == id || place == here {
                            continue;
                        }
                        if example_hit(other, trimmed) == Some(true) {
                            out.push(
                                Diagnostic::new(
                                    Code::E005,
                                    diag_file,
                                    req_pos,
                                    format!("required command of `{id}` is denied by `{}` ({place}): {}", other.id, clip(trimmed, 100)),
                                )
                                .with_hint("align the `require:` command with the `when: run` rule, or narrow the deny rule")
                                .with_rule(id),
                            );
                        }
                    }
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// W104
// ---------------------------------------------------------------------------

/// W104: a rule no scenario targets. Raised only for a file that has at
/// least one scenario block, or everywhere with `--strict`. `scenarios`
/// are the compiled scenarios of the input; one without a `rule:` list
/// (and without a rule block in its section) targets every rule of its
/// repository.
pub fn check_scenarios(input: &LintInput, scenarios: &[Scenario], strict: bool) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for group in groups(input) {
        let mine: Vec<&Scenario> = scenarios
            .iter()
            .filter(|s| group.files.iter().any(|f| f.file.path == s.source && f.compiled.scenarios.iter().any(|own| own.line == s.line)))
            .collect();
        let everything = mine.iter().any(|s| s.rules.is_empty());
        let targeted: BTreeSet<&str> = mine.iter().flat_map(|s| s.rules.iter().map(String::as_str)).collect();
        for file in &group.files {
            let has_scenario = file.file.blocks.iter().any(|b| b.kind == BlockKind::Scenario);
            if everything || !(strict || has_scenario) {
                continue;
            }
            for rule in &file.compiled.rules {
                let id = rule.rule.id.as_str();
                if !targeted.contains(id) {
                    out.push(diag(Code::W104, &file.file.path, block_pos(&file.file, rule), format!("rule `{id}` has no scenario")).with_rule(id));
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Inline code spans
// ---------------------------------------------------------------------------

/// The inline code spans of a line: `(byte offset of the content, content)`.
/// A span opened by a run of n backticks closes at the next run of exactly
/// n; an unclosed run is literal text.
fn code_spans(line: &str) -> Vec<(usize, &str)> {
    let bytes = line.as_bytes();
    if !bytes.contains(&b'`') {
        return Vec::new();
    }
    let mut runs: Vec<(usize, usize)> = Vec::new(); // (start, length)
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            runs.push((start, i - start));
        } else {
            i += 1;
        }
    }
    let mut out = Vec::new();
    let mut k = 0;
    while k < runs.len() {
        let (start, len) = runs[k];
        match runs[k + 1..].iter().position(|(_, l)| *l == len) {
            Some(offset) => {
                let close = k + 1 + offset;
                out.push((start + len, &line[start + len..runs[close].0]));
                k = close + 1;
            }
            None => k += 1,
        }
    }
    out
}

/// `line` with the content of its code spans replaced by spaces (same
/// byte length), so words inside code are not read as prose.
fn mask_code(line: &str) -> String {
    let mut out = line.as_bytes().to_vec();
    for (at, content) in code_spans(line) {
        for b in &mut out[at..at + content.len()] {
            *b = b' ';
        }
    }
    // Only whole spans of valid UTF-8 were overwritten with ASCII.
    String::from_utf8(out).unwrap_or_else(|_| line.to_owned())
}

fn col_at(line: &str, byte: usize) -> u32 {
    line[..byte.min(line.len())].chars().count() as u32 + 1
}

// ---------------------------------------------------------------------------
// W102
// ---------------------------------------------------------------------------

/// A clause that opens with one of these states a condition or a reason,
/// not an instruction: "If the runtime must run in the sandbox, ...".
const CONDITION_OPENERS: &[&str] = &[
    "if", "when", "whenever", "unless", "once", "because", "since", "while", "although", "though", "whether", "where", "until",
    "before", "after", "why", "how", "what", "which", "who", "that",
];

/// The openers that start a condition wherever they stand in a clause.
const CONDITION_WORDS: &[&str] = &["if", "when", "whenever", "unless", "while", "whether", "because", "since", "until"];

/// Words after which `never`, `always` and `do not` still address the
/// reader: "and never ...", "you should always ...", "make sure to never".
const IMPERATIVE_LEADS: &[&str] = &[
    "and", "or", "but", "then", "so", "must", "should", "shall", "please", "also", "instead", "otherwise", "therefore", "thus",
    "yet", "just", "simply", "absolutely", "to", "we", "agents", "agent", "claude", "codex",
];

/// Words after which `required` states a requirement ("is required"),
/// as opposed to describing a thing ("the required fields", "required by").
const REQUIRED_LEADS: &[&str] = &["is", "are", "be", "it's", "absolutely", "strictly", "always", "still", "also"];

/// The words of the clause that ends at byte `at` of `sentence`
/// (lowercase): from the last clause break before `at`.
fn clause_before(lower: &str, at: usize) -> Vec<&str> {
    let before = &lower[..at];
    let start = before.rfind([',', ';', ':', '(', ')', '.', '!', '?', '\u{2014}', '\u{2013}']).map(|i| i + before[i..].chars().next().map_or(1, char::len_utf8));
    let start = match (start, before.rfind(" - ")) {
        (Some(a), Some(b)) => a.max(b + 3),
        (Some(a), None) => a,
        (None, Some(b)) => b + 3,
        (None, None) => 0,
    };
    // A code span counts as a word (its backticks survive the masking):
    // in "`vi.waitFor()` never gets there" the code is the subject.
    before[start..].split(|c: char| !c.is_ascii_alphanumeric() && c != '\'' && c != '`').filter(|w| !w.is_empty()).collect()
}

/// Is the absolute at `at..end` of `sentence` an instruction? The test is
/// positional: an instruction opens its clause ("Never push", "..., never
/// both") or follows a word that keeps addressing the reader ("and do
/// not", "should always"). After any other word it describes something
/// ("the function always returns", "names do not prove", "you never
/// maintain a list"), unless the author shouts it (`NEVER`, `Do NOT`).
fn is_instruction(sentence: &str, lower: &str, at: usize, absolute: &str) -> bool {
    let end = at + absolute.len();
    let clause = clause_before(lower, at);
    let previous = clause.last().copied();
    let written = &sentence[at..end];
    let shouted = written.split(' ').next_back().is_some_and(|w| w.chars().all(|c| c.is_ascii_uppercase()));
    // "If you must ...", "when a field is required ...", and the same
    // later in a clause: "prefer `expect` if clippy must be disabled".
    if clause.first().is_some_and(|w| CONDITION_OPENERS.contains(w)) || clause.iter().any(|w| CONDITION_WORDS.contains(w)) {
        return false;
    }
    // The word that directly follows, if a word does.
    let rest = lower[end..].trim_start_matches(' ');
    let next = &rest[..rest.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(rest.len())];
    match absolute {
        "required" => {
            let hedged = previous == Some("be")
                && clause.len() >= 2
                && matches!(clause[clause.len() - 2], "may" | "might" | "can" | "could" | "would" | "will" | "not" | "to");
            (shouted || previous.is_some_and(|w| REQUIRED_LEADS.contains(&w))) && !hedged
        }
        // "a must", "the must-haves", "must have been" (an inference).
        "must" => !matches!(previous, Some("a") | Some("the")) && !(next == "have" && lower[end..].trim_start().starts_with("have been")),
        _ => {
            // "and never proposes", "always returns": a verb in the third
            // person has a subject other than the reader.
            let third_person = next.len() > 3 && next.ends_with('s') && !["ss", "us", "is", "as", "ys"].iter().any(|e| next.ends_with(e));
            shouted || (previous.is_none_or(|w| IMPERATIVE_LEADS.contains(&w)) && !(third_person && absolute != "do not"))
        }
    }
}

/// The first absolute of `sentence` that reads as an instruction: `(byte
/// offset, absolute)`. `sentence` has its code spans masked.
fn find_absolute(sentence: &str) -> Option<(usize, &'static str)> {
    // The sentence's language picks the rules: in 「この変数は never 型を返す」
    // the English word is a term.
    if ratchet_syntax::ja::is_japanese_sentence(sentence) {
        return ratchet_syntax::ja::find_absolute(sentence);
    }
    let lower = sentence.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'\'';
    let mut best: Option<(usize, &'static str)> = None;
    for absolute in ABSOLUTES {
        let mut from = 0;
        while let Some(found) = lower[from..].find(absolute) {
            let at = from + found;
            let end = at + absolute.len();
            from = end;
            let bounded = (at == 0 || !is_word(bytes[at - 1])) && (end == bytes.len() || !is_word(bytes[end]));
            if !bounded || !is_instruction(sentence, &lower, at, absolute) || not_a_claim(sentence, at, absolute) {
                continue;
            }
            if best.is_none_or(|(b, _)| at < b) {
                best = Some((at, absolute));
            }
            break;
        }
    }
    best
}

/// Is this sentence something other than an instruction of the skill
/// itself: a question, a quoted utterance, a bare label ("**Always:**"),
/// a definition line (`- **field** (required): ...`)?
fn not_a_claim(sentence: &str, at: usize, absolute: &str) -> bool {
    let trimmed = sentence.trim();
    if trimmed.ends_with('?') {
        return true;
    }
    // A label, not a sentence: nothing but the absolute and punctuation.
    let words = trimmed.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).count();
    if words <= absolute.split(' ').count() {
        return true;
    }
    // A short lead-in to a list ("Always required:", "Two checks,
    // always:"): the claims are the items below it.
    if trimmed.trim_end_matches(['*', '_']).ends_with(':') && words <= 4 {
        return true;
    }
    if absolute == "required" {
        let before = sentence[..at].trim_end_matches(['*', '_', ' ']);
        let after = sentence[at + absolute.len()..].trim_start_matches(['*', '_']);
        let labelled = before.ends_with(['(', '[', ',', '-', ':', '|']);
        let label_end = after.starts_with([')', ']', ':', ',', '|']);
        if labelled || label_end || before.is_empty() {
            return true;
        }
    }
    // The text of a link (`[State Must Be Ground Truth](#71-state)`): a
    // title in a table of contents, not a sentence.
    let opened = sentence[..at].matches('[').count() > sentence[..at].matches(']').count();
    if opened && sentence[at..].contains("](") {
        return true;
    }
    // Inside a quotation: `"You must ..."`, `"always"`: text about what
    // someone says, not what the skill says.
    let quotes = |s: &str| s.chars().filter(|c| matches!(c, '"' | '\u{201c}' | '\u{201d}')).count();
    quotes(&sentence[..at]) % 2 == 1
}

/// W102: a prose sentence with an absolute (`ABSOLUTES`) in a section that
/// has no rule block, unless `SkillFile::is_advice` covers it. One
/// diagnostic per sentence, at the absolute.
#[allow(dead_code)]
pub fn check_unchecked_claims(file: &SkillFile) -> Vec<Diagnostic> {
    let lf = LintFile {
        file: file.clone(),
        compiled: Compiled::default(),
        root: None,
        rel: None,
        tree_names: BTreeSet::new(),
        raw_bytes: 0,
        frontmatter: FrontmatterData::default(),
    };
    let tc = Toolchain {
        package_manager: None,
        lockfile: None,
        test_command: None,
        language: Language::Unknown,
        migration_dirs: Vec::new(),
    };
    check_unchecked_claims_classified(&lf, &[], &tc).0
}

/// Checks W102 while honoring `.ratchet/checks.yaml` (`sidecar`) coverage and
/// classifying each claim as enforceable (matches a catalogue template) vs
/// prose/judgment only.
fn check_unchecked_claims_classified(
    lint_file: &LintFile,
    sidecar: &[Rule],
    tc: &Toolchain,
) -> (Vec<Diagnostic>, BTreeSet<(String, u32, u32)>) {
    let prose_lines: Vec<ProseLine> = visible_prose(&lint_file.file)
        .into_iter()
        .filter_map(|v| match v {
            Visible::Prose(line) => Some(line.clone()),
            Visible::FenceOpen(_, _) => None,
        })
        .collect();
    check_unchecked_claims_with_prose(lint_file, &prose_lines, sidecar, tc)
}

fn absolutes_prefilter_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(r"(?i)(?:never|always|must|do not|required)")
            .unicode(false)
            .build()
            .expect("valid absolutes prefilter regex")
    })
}

fn check_unchecked_claims_with_prose(
    lint_file: &LintFile,
    prose: &[ProseLine],
    sidecar: &[Rule],
    tc: &Toolchain,
) -> (Vec<Diagnostic>, BTreeSet<(String, u32, u32)>) {
    let file = &lint_file.file;
    let mut covered_sections: BTreeSet<usize> =
        file.blocks.iter().filter(|b| b.kind == BlockKind::Rule).map(|b| b.section).collect();
    let mut covered_quotes: BTreeSet<String> = BTreeSet::new();
    let mut whole_file_covered = false;

    for rule in sidecar {
        let matches_file = rule.from.source == file.path
            || lint_file.rel.as_deref().is_some_and(|r| rule.from.source == r);
        if !matches_file {
            continue;
        }
        let q = rule.from.quote.trim();
        if !q.is_empty() {
            covered_quotes.insert(q.to_owned());
        }
        if let Some(line) = rule.from.line {
            if let Some(sec_idx) = file.sections.iter().position(|s| s.start_line <= line && line <= s.end_line) {
                covered_sections.insert(sec_idx);
            }
        } else if !q.is_empty() {
            for pl in &file.prose {
                if pl.text.contains(q) {
                    covered_sections.insert(pl.section);
                }
            }
        } else {
            whole_file_covered = true;
        }
    }

    if whole_file_covered {
        return (Vec::new(), BTreeSet::new());
    }

    let mut out = Vec::new();
    let mut enforceable = BTreeSet::new();
    let abs_re = absolutes_prefilter_re();
    for line in prose {
        if covered_sections.contains(&line.section)
            || (!abs_re.is_match(&line.text) && !ratchet_syntax::ja::is_japanese(&line.text))
            || file.is_advice(line.section, line.line)
        {
            continue;
        }
        let mut from = 0;
        for sentence in guidance::split_sentences(&file.path, &line.text) {
            // Sentences are verbatim substrings, in order.
            let Some(found) = line.text[from..].find(&sentence.text) else { continue };
            let start = from + found;
            from = start + sentence.text.len();
            if covered_quotes.contains(sentence.text.trim()) {
                continue;
            }
            let masked = mask_code(&sentence.text);
            let Some((at, _)) = find_absolute(&masked) else { continue };
            let col = col_at(&line.text, start + at);
            let mut d = diag(
                Code::W102,
                &file.path,
                Pos::new(line.line, col),
                format!("unchecked claim: \"{}\"", clip(&sentence.text, 140)),
            );
            if let Some(prop) = catalogue::match_enforceable_sentence(&file.path, line.line, &sentence.text, tc) {
                d = d.with_hint(catalogue::format_rule_hint(&prop.rule));
                enforceable.insert((file.path.clone(), line.line, col));
            }
            out.push(d);
        }
    }
    (out, enforceable)
}

// ---------------------------------------------------------------------------
// W103
// ---------------------------------------------------------------------------

/// Directories that are build output or dependencies: a path under one is
/// absent from a clean checkout without being stale.
const GENERATED_DIRS: &[&str] = &[
    "node_modules", "dist", "build", "target", "out", "coverage", "tmp", "temp", ".next", ".turbo", ".cache", ".venv", "venv",
    "__pycache__", ".git", "vendor",
];

/// Subcommands of pnpm and yarn that are not scripts.
const PM_BUILTINS: &[&str] = &[
    "install", "i", "add", "remove", "rm", "uninstall", "un", "update", "up", "upgrade", "test", "t", "run", "run-script", "exec",
    "dlx", "create", "init", "link", "ln", "unlink", "publish", "pack", "audit", "outdated", "list", "ls", "ll", "la", "why", "prune",
    "rebuild", "rb", "store", "fetch", "dedupe", "import", "patch", "patch-commit", "patch-remove", "config", "c", "get", "set", "env",
    "setup", "server", "root", "bin", "start", "stop", "restart", "deploy", "licenses", "approve-builds", "self-update", "add-dist-tag",
    "doctor", "help", "completion", "login", "logout", "whoami", "version", "versions", "view", "info", "show", "search", "cache",
    "ci", "install-test", "it", "recursive", "multi", "m", "r", "catalog", "ignored-builds", "cat-file", "cat-index", "find-hash",
    "pkg", "node", "npx", "x", "workspace", "workspaces", "global", "policies", "plugin", "constraints", "npm", "tag", "owner", "team",
    "bugs",
];

/// Binaries commonly run through a package manager without being a
/// script or sharing their package's name.
const KNOWN_BINS: &[&str] = &[
    "tsc", "tsx", "ts-node", "eslint", "prettier", "vitest", "jest", "mocha", "next", "vite", "turbo", "nx", "lerna", "playwright",
    "cypress", "biome", "rollup", "webpack", "esbuild", "tsup", "changeset", "prisma", "drizzle-kit", "wrangler", "vercel", "expo",
    "astro", "nuxt", "svelte-kit", "remix", "storybook", "husky", "lint-staged", "knip", "oxlint", "rimraf", "nodemon", "concurrently",
    "typedoc", "node-gyp",
];

/// Edit distance, for "did you mean". Inputs are short names.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut previous = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { previous } else { previous + 1 };
            previous = row[j + 1];
            row[j + 1] = cost.min(previous + 1).min(row[j] + 1);
        }
    }
    row[b.len()]
}

/// The candidate closest to `name`, when it is close enough to be a typo.
fn nearest<'a>(name: &str, candidates: impl Iterator<Item = &'a String>) -> Option<&'a String> {
    let limit = ((name.chars().count() + 1) / 3).clamp(1, 3);
    let lower = name.to_lowercase();
    candidates.map(|c| (distance(&lower, &c.to_lowercase()), c)).filter(|(d, _)| *d <= limit).min().map(|(_, c)| c)
}

fn has_placeholder(token: &str) -> bool {
    token.contains(['*', '?', '[', ']', '{', '}', '<', '>', '$', '`']) || token.contains("...") || token.contains("://")
}

/// Joins `rest` onto the repo-relative directory `base` and resolves `.`
/// and `..`; `None` when the result leaves the repository.
fn join_rel(base: &str, rest: &str) -> Option<String> {
    let mut parts: Vec<&str> = base.split('/').filter(|p| !p.is_empty()).collect();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// The directory of a repo-relative file and every directory above it,
/// innermost first, ending with the root (`""`).
fn bases(rel: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    loop {
        out.push(dir.to_owned());
        match dir.rsplit_once('/') {
            Some((parent, _)) => dir = parent,
            None if dir.is_empty() => break,
            None => dir = "",
        }
    }
    out
}

/// A backticked single token that names a path worth checking: the token
/// cleaned of trailing punctuation, or `None` when it is not clearly a
/// repo-relative path.
fn path_token(span: &str) -> Option<&str> {
    let token = span.trim().trim_end_matches(['.', ',', ';', ':']);
    let token = token.strip_prefix("./").unwrap_or(token);
    if token.is_empty() || token.contains(char::is_whitespace) || has_placeholder(token) {
        return None;
    }
    if token.starts_with(['/', '~', '-', '@', '.']) && !token.starts_with("../") && !is_dotfile_path(token) {
        return None;
    }
    if !token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+')) {
        return None;
    }
    // Only a path with a directory part is checked: a bare `output.pdf`,
    // `Node.js` or `console.log` is far more often a name than a file of
    // this repository.
    let (dir, last) = token.trim_end_matches('/').rsplit_once('/')?;
    if dir.is_empty() || last.is_empty() || token.contains("//") {
        return None;
    }
    // Dates, ratios and versions: `2024/01/15`, `1/2`, `v1/v2`.
    if token.split('/').all(|p| p.chars().all(|c| c.is_ascii_digit() || c == '.')) {
        return None;
    }
    Some(token)
}

/// `.github/workflows/ci.yml`, `.claude/skills/x/SKILL.md`: a hidden
/// directory followed by more path.
fn is_dotfile_path(token: &str) -> bool {
    token.strip_prefix('.').is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_alphanumeric()) && rest.contains('/'))
}

/// Words on the line that make a path an illustration, a file that is
/// allowed to be absent, or a file that used to exist: not a reference
/// that went stale.
const NOT_A_REFERENCE: &[&str] = &[
    "e.g.", "example", "for instance", "such as", "hypothetical", "if present", "if it exists", "if one exists", "when it exists",
    "if available", "on disk", "may not exist", "does not exist", "doesn't exist", "no longer", "removed", "deleted", "renamed",
    "was moved", "used to", "instead of", "rather than", "something like", "legacy", "deprecated", "if exists", "is present",
    "when present", "if found", "if there is", "optional", "source repository", "installed package", "upstream", "another repo",
    "other repo", "external",
];

/// Directory names that hold specimens: a guidance file under one is a
/// fixture or a template for some other project, and its paths and
/// commands are not about this repository.
const SPECIMEN_DIRS: &[&str] =
    &["fixtures", "__fixtures__", "testdata", "test-data", "examples", "example", "samples", "sample", "templates", "template", "evals"];

/// File-name stems that stand for "your file here".
const PLACEHOLDER_STEMS: &[&str] = &["filename", "file", "name", "foo", "bar", "baz", "example", "sample", "xxx", "yyy", "path", "todo"];

/// Does this guidance file describe the repository it is in? `CLAUDE.md`,
/// `AGENTS.md` and `GEMINI.md` do, and so does a skill the repository
/// keeps for its own agents (`.claude/skills`, `.agents/skills`). Files
/// under top-level `skills/` (distributable skill bundles, including both
/// `SKILL.md` and compiled `AGENTS.md`) and `SKILL.md` outside `.claude`/`.agents`
/// are written to be installed into other projects: `.github/workflows/ci.yml`
/// or `npm run build` in them are about the reader's project, and only the
/// paths of their own folder can go stale.
fn describes_repo(rel: &str) -> bool {
    if rel.starts_with("skills/") {
        return false;
    }
    if let Some(meta) = skills::classify_guidance(rel) {
        return meta.describes_repo;
    }
    let name = rel.rsplit('/').next().unwrap_or(rel);
    if name != SKILL_FILE_NAME {
        return true;
    }
    rel.split('/').any(|part| part == ".claude" || part == ".agents" || part == ".agent")
}

fn is_specimen(rel: &str) -> bool {
    let mut parts: Vec<&str> = rel.split('/').collect();
    parts.pop();
    parts.iter().any(|part| SPECIMEN_DIRS.contains(part))
}

/// `phaseN.md` next to `phase1.md`, `phase2.md`: a pattern, not a file.
fn is_numbered_pattern(leaf: &str, siblings: &[String]) -> bool {
    ['N', 'X'].iter().any(|letter| {
        leaf.contains(*letter)
            && siblings.iter().any(|sibling| {
                let mut shape = String::new();
                let mut in_digits = false;
                for c in sibling.chars() {
                    if c.is_ascii_digit() {
                        if !in_digits {
                            shape.push(*letter);
                        }
                        in_digits = true;
                    } else {
                        shape.push(c);
                        in_digits = false;
                    }
                }
                shape == leaf && sibling != leaf
            })
    })
}

/// Words that, shortly before a path, say the path is to be made (`create
/// `docs/plan.md``) or is one of a kind (`a `scripts/x.py` helper`).
const MAKES_THE_PATH: &[&str] = &[
    "a", "an", "create", "creates", "created", "creating", "generate", "generates", "generated", "write", "writes", "written",
    "save", "saves", "saved", "output", "outputs", "produce", "produces", "emit", "emits", "add", "adds", "new", "named", "called",
];

/// Is the path at byte `at` of `line` mentioned as something other than a
/// file the reader is told exists?
fn illustrative(line: &str, at: usize) -> bool {
    let lower = line.to_ascii_lowercase();
    if NOT_A_REFERENCE.iter().any(|w| lower.contains(w)) {
        return true;
    }
    let before = &lower[..at.min(lower.len())];
    let mut words = before.split(|c: char| !c.is_ascii_alphanumeric() && c != '\'').filter(|w| !w.is_empty()).rev();
    words.by_ref().take(3).any(|w| MAKES_THE_PATH.contains(&w))
}

/// A stale path: no directory from the file's own up to the root resolves
/// it, yet the file's directory or the root holds its first directory.
/// Without that anchor the token is a path of some other project, an
/// import specifier (`next/image`), a MIME type, a branch (`origin/main`)
/// or an example, and lint stays quiet.
fn stale_path(file: &LintFile, facts: &dyn RepoFacts, token: &str) -> Option<Diagnostic> {
    let (root, rel) = (file.root.as_deref()?, file.rel.as_deref()?);
    let lead: Vec<&str> = token.trim_end_matches('/').split('/').collect();
    if lead.iter().any(|p| GENERATED_DIRS.contains(p)) {
        return None;
    }
    let all = bases(rel);
    if all.iter().any(|base| join_rel(base, token).is_some_and(|p| facts.path_exists(root, &p))) {
        return None;
    }
    // The deepest existing prefix, seen from the file's directory or the
    // root. A directory in between (`packages/` for a file in
    // `packages/a/`) is where a sibling package's import path would
    // falsely anchor.
    let mut anchor: Option<(usize, String, &String)> = None;
    let own = all.first()?;
    let anchors = if describes_repo(rel) { vec![own, all.last()?] } else { vec![own] };
    for base in anchors {
        for depth in (1..lead.len()).rev() {
            if lead[..depth].iter().all(|p| *p == "..") {
                break;
            }
            let Some(prefix) = join_rel(base, &lead[..depth].join("/")) else { continue };
            if !prefix.is_empty() && facts.path_exists(root, &prefix) {
                if anchor.as_ref().is_none_or(|(d, _, _)| depth > *d) {
                    anchor = Some((depth, prefix, base));
                }
                break;
            }
        }
    }
    let (depth, prefix, base) = anchor?;
    let missing = lead[depth];
    let leaf = lead[lead.len() - 1];
    let has_extension = leaf.trim_start_matches('.').contains('.');
    if file.tree_names.contains(leaf) {
        return None;
    }
    let siblings = facts.list_dir(root, &prefix);
    // `tools/list`, `docs/my-branch`, `core/devalue` (a module without
    // its extension), `packages/x/native` (where a build puts its output):
    // a name with a slash is a path only when it says so, with a file
    // extension or a closing slash.
    if !token.ends_with('/') && !has_extension {
        return None;
    }
    let stem = leaf.split('.').next().unwrap_or(leaf).to_ascii_lowercase();
    if PLACEHOLDER_STEMS.contains(&stem.as_str()) || stem.starts_with("your") || stem.starts_with("my-") || stem.starts_with("my_") {
        return None;
    }
    if depth == lead.len() - 1 && is_numbered_pattern(leaf, &siblings) {
        return None;
    }
    // "the catalog at `other-skill`'s `references/catalog.md`": the path
    // of a neighbouring skill, written the way that skill writes it.
    if let Some(parent) = join_rel(own, "..") {
        let neighbour = |name: &String| join_rel(&parent, &format!("{name}/{token}")).is_some_and(|p| facts.path_exists(root, &p));
        if facts.list_dir(root, &parent).iter().any(neighbour) {
            return None;
        }
    }
    if join_rel(base, token).is_some_and(|p| facts.is_ignored(root, &p)) {
        return None;
    }
    if !token.starts_with("../") && facts.exists_somewhere(root, token.trim_end_matches('/')) {
        return None;
    }
    let d = Diagnostic::new(Code::W103, &file.file.path, Pos::default(), format!("`{token}` does not exist"));
    Some(match nearest(missing, siblings.iter()) {
        Some(close) => d.with_hint(format!("did you mean `{}/{close}`?", lead[..depth].join("/"))),
        None => d.with_hint(format!("{prefix}/ has no `{missing}`; fix the name, or remove the reference")),
    })
}

/// A command reference found in a backticked span.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CommandRef {
    /// A package script: the manager as written (`pnpm run`), the script,
    /// and whether an installed binary of that name would also run.
    Script { manager: String, name: String, bins_run: bool },
    /// A make target.
    Target(String),
}

fn script_name(token: &str) -> Option<&str> {
    let ok = !token.is_empty()
        && !token.starts_with('-')
        && token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-' | '.' | '@' | '/'));
    ok.then_some(token)
}

/// Script file extensions checked inside multi-word command spans.
const SCRIPT_EXTENSIONS: &[&str] = &["sh", "py", "mjs", "ts", "js"];

fn is_env_assignment(token: &str) -> bool {
    let Some((lhs, _)) = token.split_once('=') else { return false };
    let mut chars = lhs.chars();
    let Some(first) = chars.next() else { return false };
    (first.is_ascii_alphabetic() || first == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_script_path(token: &str) -> bool {
    let Some((_, ext)) = token.rsplit_once('.') else { return false };
    SCRIPT_EXTENSIONS.iter().any(|&e| ext.eq_ignore_ascii_case(e))
}

/// Where a `cd` / `pushd` in a command span stops later words from being
/// read against this file's directory: `(any, leaves)`, each the byte offset
/// just past the first such command. `any` is the first `cd <dir>` of any
/// kind (a path after it is relative to `<dir>`); `leaves` is the first one
/// that goes above or outside the repository (`..`, `/`, `~`, a variable, `-`),
/// after which scripts and make targets belong to some other project. Either
/// is the span's length when there is none.
fn cd_cuts(span: &str) -> (usize, usize) {
    let bytes = span.as_bytes();
    let (mut any, mut leaves) = (span.len(), span.len());
    let mut start = 0;
    let mut i = 0;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let sep = if at_end {
            0
        } else if bytes[i..].starts_with(b"&&") || bytes[i..].starts_with(b"||") {
            2
        } else if matches!(bytes[i], b';' | b'|' | b'\n') {
            1
        } else {
            i += 1;
            continue;
        };
        let mut words = span[start..i].split_whitespace();
        let mut program = words.next().unwrap_or("");
        if program == "$" {
            program = words.next().unwrap_or("");
        }
        if matches!(program.trim_start_matches('('), "cd" | "pushd") {
            if let Some(dir) = words.next() {
                let dir = dir.trim_matches(['"', '\'']);
                any = any.min(i);
                if dir.starts_with("..") || dir.starts_with(['/', '~', '$', '-']) {
                    leaves = i;
                    break;
                }
            }
        }
        if at_end {
            break;
        }
        i += sep;
        start = i;
    }
    (any, leaves)
}

/// Extracts `(byte_offset_in_span, path_token)` for script-path arguments
/// (`*.sh`, `*.py`, `*.mjs`, `*.ts`, `*.js`) inside a multi-word command span.
/// Words after a `cd` are relative to another directory and are left out.
fn command_script_paths(span: &str) -> Vec<(usize, &str)> {
    let span = &span[..cd_cuts(span).0];
    let mut out = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut prev_output_flag = false;
    let bytes = span.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let raw = &span[start..i];
        let trimmed = raw.trim_matches(['"', '\'']);
        let lead_trim = raw.len() - raw.trim_start_matches(['"', '\'']).len();
        if matches!(trimmed, "-o" | "--output" | ">" | ">>") {
            prev_output_flag = true;
            continue;
        }
        if prev_output_flag {
            prev_output_flag = false;
            continue;
        }
        if let Some(tok) = path_token(trimmed) {
            if is_script_path(tok) && seen.insert(tok) {
                let offset = start + lead_trim;
                out.push((offset, tok));
            }
        }
    }
    out
}

/// The script and make-target references of a backticked span that holds
/// a command line. Anything it is not sure about gives nothing.
fn command_refs(span: &str) -> Vec<CommandRef> {
    // After a `cd` out of the repository, `npm run x` and `make y` are
    // another project's.
    let span = &span[..cd_cuts(span).1];
    let mut out = Vec::new();
    for segment in span.split("&&").flat_map(|s| s.split("||")).flat_map(|s| s.split([';', '|'])) {
        let mut tokens: Vec<&str> = segment.split_whitespace().collect();
        if tokens.first() == Some(&"$") {
            tokens.remove(0);
        }
        while tokens.first().is_some_and(|t| is_env_assignment(t)) {
            tokens.remove(0);
        }
        let Some(program) = tokens.first().copied() else { continue };
        // Skip leading package-manager scoping flags (`--filter`, `-C`, `--prefix`).
        let mut idx = 1usize;
        if matches!(program, "pnpm" | "yarn" | "npm" | "bun") {
            while idx < tokens.len() {
                let tok = tokens[idx];
                if matches!(tok, "--filter" | "-C" | "--prefix") {
                    idx += 2;
                } else if tok.starts_with("--filter=") || tok.starts_with("--prefix=") || tok.starts_with("-C=") {
                    idx += 1;
                } else {
                    break;
                }
            }
        }
        let arg = |offset: usize| tokens.get(idx + offset).copied();
        match program {
            "pnpm" | "yarn" => match arg(0) {
                Some("run") => {
                    if let Some(name) = arg(1).and_then(script_name) {
                        // `yarn run x` also runs a binary; `pnpm run x` does not.
                        out.push(CommandRef::Script { manager: format!("{program} run"), name: name.to_owned(), bins_run: program == "yarn" });
                    }
                }
                Some(word) if !PM_BUILTINS.contains(&word) => {
                    if let Some(name) = script_name(word) {
                        out.push(CommandRef::Script { manager: program.to_owned(), name: name.to_owned(), bins_run: true });
                    }
                }
                _ => {}
            },
            "npm" | "bun" => {
                if matches!(arg(0), Some("run") | Some("run-script")) && !(program == "bun" && arg(0) == Some("run-script")) {
                    if let Some(name) = arg(1).and_then(script_name) {
                        // `bun run` also runs files and binaries.
                        let bun = program == "bun";
                        if !(bun && (name.contains('.') || name.contains('/'))) {
                            out.push(CommandRef::Script { manager: format!("{program} run"), name: name.to_owned(), bins_run: bun });
                        }
                    }
                }
            }
            "make" => {
                let rest = &tokens[1..];
                let plain = |t: &&str| t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'));
                // A flag (`-C dir`, `-f file`) changes which Makefile is read.
                if rest.iter().any(|t| t.starts_with('-')) {
                    continue;
                }
                let targets: Vec<&&str> = rest.iter().filter(|t| !t.contains('=')).collect();
                // "`make sure ...`", "`make it work`": English, not a command.
                let english = targets.first().is_some_and(|t| ["sure", "it", "a", "an", "the", "sense", "use", "this", "that", "your"].contains(*t));
                if !english && targets.iter().all(|t| plain(t)) {
                    out.extend(targets.iter().map(|t| CommandRef::Target((**t).to_owned())));
                }
            }
            _ => {}
        }
    }
    out
}

fn stale_command(file: &LintFile, facts: &Cached<'_>, reference: &CommandRef) -> Option<Diagnostic> {
    let (root, rel) = (file.root.as_deref()?, file.rel.as_deref()?);
    match reference {
        CommandRef::Script { manager, name, bins_run } => {
            // Fast path: check root package.json first so repos whose referenced
            // scripts live at the root never walk workspace package.json files.
            if let Some((root_scripts, root_bins)) = facts.root_package_info(root) {
                let root_scripts = root_scripts?;
                if root_scripts.contains(name) {
                    return None;
                }
                if *bins_run && (KNOWN_BINS.contains(&name.as_str()) || root_bins.contains(name)) {
                    return None;
                }
            }
            let scripts = facts.scripts(root)?;
            if scripts.contains(name) {
                return None;
            }
            if *bins_run && (KNOWN_BINS.contains(&name.as_str()) || facts.bins(root).contains(name)) {
                return None;
            }
            let d = Diagnostic::new(Code::W103, &file.file.path, Pos::default(), format!("`{manager} {name}`: no script `{name}` in package.json"));
            Some(match nearest(name, scripts.iter()) {
                Some(close) => d.with_hint(format!("did you mean `{close}`?")),
                None => d,
            })
        }
        CommandRef::Target(name) => {
            // The Makefile of the file's directory or of one above it.
            let mut all: BTreeSet<String> = BTreeSet::new();
            let mut any = false;
            for base in bases(rel) {
                match facts.makefile(root, &base) {
                    Makefile::Untrusted => return None,
                    Makefile::Absent => {}
                    Makefile::Targets(targets) => {
                        any = true;
                        all.extend(targets);
                    }
                }
            }
            if !any || all.contains(name) {
                return None;
            }
            let d = Diagnostic::new(Code::W103, &file.file.path, Pos::default(), format!("`make {name}`: no target `{name}` in the Makefile"));
            Some(match nearest(name, all.iter()) {
                Some(close) => d.with_hint(format!("did you mean `{close}`?")),
                None => d,
            })
        }
    }
}

/// W103: stale references in prose (never inside a fence): a backticked
/// repo-relative path that does not exist, a `pnpm|npm run|yarn|bun run
/// <script>` whose script is not in package.json, a `make <target>` not in
/// the Makefile. Skips globs, URLs, placeholders, absolute and home paths,
/// multi-word spans that are not commands, and everything when `root` is
/// `None`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn check_stale_references(file: &LintFile, facts: &dyn RepoFacts) -> Vec<Diagnostic> {
    let prose_lines: Vec<ProseLine> = visible_prose(&file.file)
        .into_iter()
        .filter_map(|v| match v {
            Visible::Prose(line) => Some(line.clone()),
            Visible::FenceOpen(_, _) => None,
        })
        .collect();
    stale_references_with_prose(file, &prose_lines, &Cached::new(facts))
}

/// Source file extensions checked for stale symbol references (W103).
const SOURCE_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "py", "go", "java", "kt", "kts", "rb", "php", "cs",
    "cpp", "cc", "cxx", "c", "h", "hpp", "swift", "scala", "ex", "exs", "zig", "lua", "sh", "bash", "zsh",
];

/// Standard library / common external PascalCase types excluded from W103 symbol checks.
const COMMON_PASCAL_TYPES: &[&str] = &[
    "HashMap", "BTreeMap", "HashSet", "BTreeSet", "PathBuf", "OsString", "OsStr", "VecDeque", "RefCell", "OnceLock",
    "AtomicUsize", "AtomicBool", "AtomicU32", "AtomicU64", "AbortController", "EventEmitter", "FormData",
    "SearchParams", "URLSearchParams", "NextRequest", "NextResponse", "ReactNode", "ReactElement", "TypeError",
    "RangeError", "SyntaxError", "ReferenceError", "ErrorBoundary", "TypeScript", "JavaScript", "PostgreSQL",
    "GraphQL", "OpenAI", "GitHub", "GitLab", "MacOS", "WebSocket", "LocalStorage", "SessionStorage", "ReadOnly",
    "PartialEq", "PartialOrd", "DefaultHasher", "StringBuilder", "ArrayList", "LinkedList", "DateTime",
];

/// Generic single-word function names excluded even when written with `()`.
const COMMON_CALL_NAMES: &[&str] = &[
    "main", "init", "test", "lint", "build", "check", "start", "stop", "open", "read", "write", "save", "load",
    "send", "emit", "exec", "eval", "exit", "kill", "wait", "sleep", "fetch", "parse", "print", "panic", "todo",
    "drop", "clone", "copy", "push", "pop", "next", "prev", "keys", "values", "entries", "filter", "reduce", "slice",
    "splice", "split", "join", "trim", "match", "replace", "search", "sort", "find", "some", "every", "includes",
    "require", "import", "export", "return", "throw", "catch", "finally", "typeof", "sizeof", "unwrap", "expect",
    "default", "from", "into", "format", "assert", "debug", "info", "warn", "error", "trace", "super", "self",
    "this", "render", "close", "flush", "clear", "reset", "abort", "apply", "call", "bind", "then", "done", "fail",
    "pass", "skip", "only",
];

/// External module/crate namespaces excluded for `ns::symbol` lookups.
const EXTERNAL_NS: &[&str] = &[
    "std", "core", "alloc", "tokio", "serde", "serde_json", "anyhow", "clap", "regex", "tracing", "log", "axum",
    "actix", "sqlx", "diesel", "hyper", "reqwest", "futures", "chrono", "uuid", "itertools", "rand",
];

/// Common global/stdlib receivers excluded for `recv.method()` lookups.
const STDLIB_RECEIVERS: &[&str] = &[
    "console", "Math", "Object", "Array", "JSON", "Promise", "process", "window", "document", "fs", "path", "os",
    "sys", "std", "fmt", "http", "vi", "jest", "expect", "test", "it", "describe", "assert", "ctx", "req", "res",
    "app", "db", "git", "npm", "pnpm", "cargo", "str", "vec", "iter", "self", "this", "super",
];

/// Prohibition / migration words before a symbol that indicate it is forbidden
/// or being replaced (so its absence from the target file is expected).
const SYMBOL_PROHIBITION_WORDS: &[&str] = &[
    "never", "not", "don't", "doesn't", "mustn't", "shouldn't", "avoid", "forbid", "forbids", "forbidden", "ban",
    "bans", "banned", "prohibit", "prohibits", "prohibited", "disallow", "disallowed", "without", "instead",
    "rather", "replace", "replacing", "replaced", "remove", "removing", "removed", "drop", "dropping", "dropped",
    "migrate", "migrating", "migrated", "deprecate", "deprecated",
];

/// Well-known standard runtime / CI / Ratchet environment variables that never
/// need to appear in `.env.example`.
const STANDARD_ENV_VARS: &[&str] = &[
    "PATH", "HOME", "USER", "SHELL", "TERM", "LANG", "LC_ALL", "PWD", "OLDPWD", "TMPDIR", "EDITOR", "VISUAL",
    "CI", "DEBUG", "VERBOSE", "TZ", "PORT", "HOST", "HOSTNAME",
    "NODE_ENV", "NODE_OPTIONS", "NODE_PATH", "NPM_TOKEN", "PNPM_HOME",
    "RUST_LOG", "RUST_BACKTRACE", "RUSTFLAGS", "CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_MANIFEST_DIR",
    "GOPATH", "GOROOT", "GOBIN", "CGO_ENABLED", "GOOS", "GOARCH",
    "PYTHONPATH", "VIRTUAL_ENV", "PIP_INDEX_URL", "UV_CACHE_DIR",
    "JAVA_HOME", "ANDROID_HOME", "GRADLE_HOME",
    "GITHUB_ACTIONS", "GITHUB_TOKEN", "GITHUB_WORKSPACE", "GITHUB_SHA", "GITHUB_REF", "GITHUB_REPOSITORY",
    "GITHUB_ACTOR", "GITHUB_EVENT_NAME", "GITHUB_ENV", "GITHUB_OUTPUT", "GITHUB_PATH", "GITHUB_STEP_SUMMARY",
    "GITLAB_CI", "CIRCLECI", "TRAVIS", "BUILDKITE", "VERCEL", "VERCEL_ENV", "VERCEL_URL", "NETLIFY",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE",
    "GOOGLE_APPLICATION_CREDENTIALS", "GCP_PROJECT",
    "DOCKER_HOST", "DOCKER_BUILDKIT", "COMPOSE_PROJECT_NAME",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS",
    "NO_COLOR", "FORCE_COLOR", "CLICOLOR", "COLORTERM",
    "GIT_DIR", "GIT_WORK_TREE", "GIT_OPTIONAL_LOCKS", "GIT_TERMINAL_PROMPT", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
    "RATCHET_STATE_DIR", "RATCHET_BIN", "RATCHET_VERSION", "RATCHET_MODEL", "RATCHET_LOG",
    "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY",
];

/// Non-env ALL_CAPS tokens (HTTP statuses, SQL terms, encoding names, exit codes).
const NON_ENV_ALL_CAPS: &[&str] = &[
    "NOT_FOUND", "BAD_REQUEST", "INTERNAL_SERVER_ERROR", "TOO_MANY_REQUESTS", "SERVICE_UNAVAILABLE",
    "METHOD_NOT_ALLOWED", "NO_CONTENT", "PRIMARY_KEY", "FOREIGN_KEY", "UTF_8", "ISO_8601", "SHA_256",
    "HTTP_OK", "HTTP_STATUS", "EXIT_SUCCESS", "EXIT_FAILURE", "EXIT_CLEAN", "EXIT_PROBLEMS",
];

/// Generic prefixes too common to imply an env-var family by themselves.
const GENERIC_ENV_PREFIXES: &[&str] = &[
    "MAX", "MIN", "NEW", "OLD", "USE", "GET", "SET", "HAS", "RUN", "LOG", "APP", "API", "DEV", "ERR", "SQL",
    "URL", "KEY", "JWT", "SSL", "TLS", "TCP", "UDP", "DNS", "CLI", "GUI", "DOM", "CSS", "SVG", "PDF", "PNG",
    "JPG", "CSV", "XML", "TXT", "HTTP", "UTF", "ISO", "SHA", "EXIT",
];

fn is_source_file_path(token: &str) -> bool {
    let trimmed = token.trim_end_matches('/');
    let Some((_, ext)) = trimmed.rsplit_once('.') else { return false };
    SOURCE_EXTENSIONS.iter().any(|&e| ext.eq_ignore_ascii_case(e))
}

fn resolve_existing_source_file(file: &LintFile, facts: &dyn RepoFacts, token: &str) -> Option<String> {
    if !is_source_file_path(token) {
        return None;
    }
    let (root, rel) = (file.root.as_deref()?, file.rel.as_deref()?);
    let all = bases(rel);
    let search: &[String] = if describes_repo(rel) { &all } else { &all[..all.len().min(1)] };
    for base in search {
        if let Some(joined) = join_rel(base, token) {
            if !joined.is_empty() && facts.path_exists(root, &joined) {
                return Some(joined);
            }
        }
    }
    None
}

fn prohibited_symbol_context(line: &str, at: usize) -> bool {
    let clause = stance_clause_before(line, at.min(line.len())).to_ascii_lowercase();
    clause
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .any(|w| SYMBOL_PROHIBITION_WORDS.contains(&w))
}

/// Extracts `(search_ident, display_ident)` when `span` looks like a concrete
/// source-code symbol (`createBillingClient()`, `useAuthSession`, `parse_config`,
/// `BillingClient`, `BillingService::create_client()`).
fn extract_symbol_candidate(span: &str) -> Option<(&str, &str)> {
    let raw = span.trim().trim_end_matches(['.', ',', ';', ':']);
    if raw.is_empty() || raw.contains(['/', '\\']) {
        return None;
    }
    let (callee, is_call) = if let Some(paren) = raw.find('(') {
        if !raw.ends_with(')') || raw.contains('\n') {
            return None;
        }
        (&raw[..paren], true)
    } else {
        (raw, false)
    };
    if callee.is_empty() || callee.contains(char::is_whitespace) {
        return None;
    }
    let ident = if callee.contains("::") {
        let mut parts = callee.split("::");
        let first = parts.next()?;
        if EXTERNAL_NS.contains(&first) {
            return None;
        }
        let last = callee.rsplit("::").next()?;
        if !callee.split("::").all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
            return None;
        }
        last
    } else if let Some((recv, method)) = callee.rsplit_once('.') {
        if !is_call || recv.is_empty() || recv.contains('.') || STDLIB_RECEIVERS.contains(&recv) {
            return None;
        }
        if !recv.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        method
    } else {
        callee
    };

    if ident.len() < 4 || ident.starts_with("__") {
        return None;
    }
    let bytes = ident.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return None;
    }
    // Exclude ALL_CAPS constants/env vars/HTTP methods.
    if bytes.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_') {
        return None;
    }

    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let is_camel = bytes[0].is_ascii_lowercase() && has_upper;
    let is_snake = ident.contains('_') && has_lower && !ident.starts_with('_') && !ident.ends_with('_');
    let is_multi_pascal = bytes[0].is_ascii_uppercase()
        && has_lower
        && bytes
            .windows(2)
            .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
        && !COMMON_PASCAL_TYPES.contains(&ident);

    if is_camel || is_snake || is_multi_pascal {
        return Some((ident, ident));
    }
    if is_call && has_lower && !COMMON_CALL_NAMES.contains(&ident) {
        return Some((ident, ident));
    }
    None
}

/// Fast word-boundary identifier lookup in a source file.
fn contains_word(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut from = 0;
    while let Some(pos) = haystack[from..].find(needle) {
        let start = from + pos;
        let end = start + nb.len();
        let left_ok = start == 0 || !is_ident(hb[start - 1]);
        let right_ok = end == hb.len() || !is_ident(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn is_env_var_name(tok: &str) -> bool {
    if tok.len() < 5 || !tok.contains('_') || tok.starts_with('_') || tok.ends_with('_') {
        return false;
    }
    let bytes = tok.as_bytes();
    if !bytes[0].is_ascii_uppercase()
        || !bytes.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return false;
    }
    let mut segments = 0usize;
    let mut alpha_segments = 0usize;
    for (idx, seg) in tok.split('_').enumerate() {
        if seg.is_empty() {
            return false;
        }
        if idx == 0 && seg.len() < 2 {
            return false;
        }
        segments += 1;
        if seg.bytes().any(|b| b.is_ascii_uppercase()) {
            alpha_segments += 1;
        }
    }
    segments >= 2 && alpha_segments >= 2
}

fn is_placeholder_or_non_env(var: &str) -> bool {
    if STANDARD_ENV_VARS.contains(&var) || NON_ENV_ALL_CAPS.contains(&var) {
        return true;
    }
    ["YOUR_", "MY_", "EXAMPLE_", "SAMPLE_", "FAKE_", "DUMMY_", "FOO_", "BAR_", "PLACEHOLDER_", "XXX_"]
        .iter()
        .any(|p| var.starts_with(p))
}

/// Extracts `(var_name, explicit_env_syntax)` from a backticked span.
fn extract_env_var_candidate(span: &str) -> Option<(&str, bool)> {
    let trimmed = span.trim().trim_end_matches(['.', ',', ';', ':']);
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("export ") {
        let tok = rest.split_whitespace().next()?;
        let lhs = tok.split_once('=').map(|(l, _)| l).unwrap_or(tok);
        return is_env_var_name(lhs).then_some((lhs, true));
    }
    if trimmed.contains(char::is_whitespace) {
        return None;
    }
    let mut explicit = false;
    let mut tok = trimmed;
    if let Some(rest) = tok.strip_prefix('$') {
        explicit = true;
        tok = rest.strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(rest);
    } else if let Some((lhs, _)) = tok.split_once('=') {
        explicit = true;
        tok = lhs;
    }
    is_env_var_name(tok).then_some((tok, explicit))
}

fn line_has_env_context(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains(".env")
        || lower.contains("process.env")
        || lower.contains("std::env")
        || lower.contains("os.environ")
        || lower.contains("os.getenv")
        || lower.contains("dotenv")
        || lower.contains("env-var")
        || lower.contains("env_var")
        || lower.contains("envvar")
    {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| matches!(w, "env" | "environment" | "variable" | "variables" | "vars" | "export"))
}

fn shares_env_prefix(var: &str, catalog: &BTreeSet<String>) -> bool {
    let Some((prefix, _)) = var.split_once('_') else { return false };
    if prefix.len() < 3 || GENERIC_ENV_PREFIXES.contains(&prefix) {
        return false;
    }
    let with_sep = format!("{prefix}_");
    catalog.iter().any(|k| k.starts_with(&with_sep))
}

/// Extracts `(byte_offset, raw_target)` of markdown link targets on `line` for
/// local source-file association in W103 symbol checks.
fn markdown_link_source_files<'a>(
    line: &'a str,
    file: &LintFile,
    facts: &dyn RepoFacts,
) -> Vec<(usize, &'a str, String)> {
    let mut out = Vec::new();
    if !line.contains("](") {
        return out;
    }
    let masked = mask_code(line);
    let bytes = masked.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b']' && bytes.get(i + 1) == Some(&b'(') {
            let start = i + 2;
            if let Some(close_rel) = masked[start..].find(')') {
                let raw = line[start..start + close_rel].trim();
                let raw = raw.split_whitespace().next().unwrap_or("");
                let clean = raw.trim_matches(['<', '>']);
                let path_part = clean.split(['#', '?']).next().unwrap_or(clean);
                if let Some(tok) = path_token(path_part) {
                    if let Some(resolved) = resolve_existing_source_file(file, facts, tok) {
                        out.push((start, tok, resolved));
                    }
                }
                i = start + close_rel + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn stale_references_with_prose(file: &LintFile, prose: &[ProseLine], cached: &Cached<'_>) -> Vec<Diagnostic> {
    let (Some(root), Some(rel)) = (file.root.as_deref(), file.rel.as_deref()) else {
        return Vec::new();
    };
    let facts = cached.inner;
    if is_specimen(rel) {
        return Vec::new();
    }
    let commands = describes_repo(rel);
    let mut out = Vec::new();
    for line in prose {
        if !line.text.as_bytes().contains(&b'`') {
            continue;
        }
        let spans = code_spans(&line.text);
        let mut source_files: Vec<(usize, &str, String)> = Vec::new();
        let mut path_span_offsets: Vec<usize> = Vec::new();

        for &(at, span) in &spans {
            let lead = span.len() - span.trim_start().len();
            let pos = Pos::new(line.line, col_at(&line.text, at + lead));
            if span.trim().contains(char::is_whitespace) {
                if commands {
                    for mut d in command_refs(span).iter().filter_map(|r| stale_command(file, cached, r)) {
                        d.line = pos.line;
                        d.col = pos.col;
                        out.push(d);
                    }
                }
                if !illustrative(&line.text, at.saturating_sub(1)) {
                    for (tok_offset, token) in command_script_paths(span) {
                        if let Some(mut d) = stale_path(file, facts, token) {
                            d.line = line.line;
                            d.col = col_at(&line.text, at + tok_offset);
                            out.push(d);
                        }
                    }
                }
            } else if let Some(token) = path_token(span) {
                path_span_offsets.push(at);
                if let Some(resolved) = resolve_existing_source_file(file, facts, token) {
                    source_files.push((at, token, resolved));
                } else if !illustrative(&line.text, at.saturating_sub(1)) {
                    if let Some(mut d) = stale_path(file, facts, token) {
                        d.line = pos.line;
                        d.col = pos.col;
                        out.push(d);
                    }
                }
            }
        }

        // Also associate local source files referenced via markdown links on the same line.
        source_files.extend(markdown_link_source_files(&line.text, file, facts));

        let mut masked_line: Option<String> = None;

        // Gap 4a: Stale symbol in an existing local source file mentioned on the same line.
        if !source_files.is_empty() {
            let loaded: Vec<(usize, &str, Option<Arc<String>>)> = source_files
                .iter()
                .map(|(off, tok, resolved)| (*off, *tok, cached.source_file(root, resolved)))
                .collect();
            let all_readable = loaded.iter().all(|(_, _, content)| content.is_some());
            if all_readable {
                let masked = masked_line.get_or_insert_with(|| mask_code(&line.text)).as_str();
                for &(at, span) in &spans {
                    if path_span_offsets.contains(&at) {
                        continue;
                    }
                    if illustrative(masked, at.saturating_sub(1))
                        || prohibited_symbol_context(masked, at.saturating_sub(1))
                    {
                        continue;
                    }
                    let Some((search_ident, display_ident)) = extract_symbol_candidate(span) else {
                        continue;
                    };
                    let found_any = loaded
                        .iter()
                        .any(|(_, _, content)| content.as_deref().is_some_and(|text| contains_word(text, search_ident)));
                    if !found_any {
                        let nearest_file = loaded
                            .iter()
                            .min_by_key(|(off, _, _)| off.abs_diff(at))
                            .map(|(_, tok, _)| *tok)
                            .unwrap_or("");
                        let lead = span.len() - span.trim_start().len();
                        let pos = Pos::new(line.line, col_at(&line.text, at + lead));
                        out.push(
                            Diagnostic::new(
                                Code::W103,
                                &file.file.path,
                                pos,
                                format!("symbol `{display_ident}` not found in `{nearest_file}`"),
                            )
                            .with_hint(format!("update the symbol name or check `{nearest_file}`")),
                        );
                    }
                }
            }
        }

        // Gap 4b: Stale env-var reference against `.env.example` / `.env.sample` / `.env.template`.
        if commands {
            let mut env_ctx: Option<bool> = None;
            for &(at, span) in &spans {
                let Some((var, explicit)) = extract_env_var_candidate(span) else { continue };
                if is_placeholder_or_non_env(var) {
                    continue;
                }
                let masked = masked_line.get_or_insert_with(|| mask_code(&line.text)).as_str();
                if illustrative(masked, at.saturating_sub(1)) {
                    continue;
                }
                let Some(catalog_arc) = cached.env_example(root) else { break };
                let (template_name, catalog) = catalog_arc.as_ref();
                if catalog.is_empty() || catalog.contains(var) {
                    continue;
                }
                let has_ctx = explicit
                    || *env_ctx.get_or_insert_with(|| line_has_env_context(&line.text))
                    || shares_env_prefix(var, catalog);
                if !has_ctx {
                    continue;
                }
                let lead = span.len() - span.trim_start().len();
                let pos = Pos::new(line.line, col_at(&line.text, at + lead));
                let d = Diagnostic::new(
                    Code::W103,
                    &file.file.path,
                    pos,
                    format!("env var `{var}` is not declared in `{template_name}`"),
                );
                out.push(match nearest(var, catalog.iter()) {
                    Some(close) => d.with_hint(format!("did you mean `{close}`?")),
                    None => d.with_hint(format!("add `{var}` to `{template_name}` or update the reference")),
                });
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// W105: broken markdown links and `@file` includes
// ---------------------------------------------------------------------------

/// File extensions recognised on `@path/to/file.ext` includes (so `@scope/pkg`
/// npm packages and email addresses are never flagged).
const INCLUDE_EXTENSIONS: &[&str] = &[
    "md", "mdx", "mdc", "txt", "json", "yaml", "yml", "toml", "sh", "ts", "tsx", "js", "jsx", "py", "rs", "go", "java",
];

fn link_target_exists(file: &LintFile, facts: &dyn RepoFacts, target: &str) -> bool {
    let (Some(root), Some(rel)) = (file.root.as_deref(), file.rel.as_deref()) else {
        return true;
    };
    let clean = target.split(['#', '?']).next().unwrap_or(target).trim();
    if clean.is_empty() {
        return true;
    }
    let candidates: Vec<String> = bases(rel)
        .into_iter()
        .filter_map(|base| join_rel(&base, clean))
        .filter(|joined| !joined.is_empty())
        .collect();
    // Check `path_exists` across ALL candidate bases BEFORE calling `is_ignored`
    // so valid links never spawn `git check-ignore`.
    if candidates.iter().any(|joined| facts.path_exists(root, joined)) {
        return true;
    }
    candidates.iter().any(|joined| facts.is_ignored(root, joined))
}

fn broken_link_hint(root: &Path, own_dir: &str, rel: &str, path_part: &str, facts: &dyn RepoFacts) -> Option<String> {
    if let Some((dir, leaf)) = path_part.rsplit_once('/') {
        if let Some(joined_dir) = join_rel(own_dir, dir) {
            let siblings = facts.list_dir(root, &joined_dir);
            if let Some(close) = nearest(leaf, siblings.iter()) {
                return Some(format!("did you mean `{dir}/{close}`?"));
            }
        }
        // Also try root-relative directory if `own_dir` is nested and the file describes the repo.
        if !own_dir.is_empty() && dir != "." && describes_repo(rel) {
            if let Some(root_dir) = join_rel("", dir) {
                let siblings = facts.list_dir(root, &root_dir);
                if let Some(close) = nearest(leaf, siblings.iter()) {
                    return Some(format!("did you mean `{dir}/{close}`?"));
                }
            }
        }
    } else {
        let siblings = facts.list_dir(root, own_dir);
        if let Some(close) = nearest(path_part, siblings.iter()) {
            return Some(format!("did you mean `{close}`?"));
        }
    }

    // For bare filenames or `./filename`, also check immediate `references/` and `rules/` subdirs.
    let bare_leaf = path_part.strip_prefix("./").unwrap_or(path_part);
    if !bare_leaf.contains('/') && !bare_leaf.is_empty() {
        for sub in ["references", "rules"] {
            if let Some(sub_dir) = join_rel(own_dir, sub) {
                let entries = facts.list_dir(root, &sub_dir);
                if entries.iter().any(|e| e == bare_leaf) {
                    return Some(format!("did you mean `{sub}/{bare_leaf}`?"));
                }
                if let Some(close) = nearest(bare_leaf, entries.iter()) {
                    return Some(format!("did you mean `{sub}/{close}`?"));
                }
            }
        }
    }
    None
}

/// W105: broken markdown links `[label](path)` and `@file` includes pointing
/// to files that do not exist in the repository.
#[allow(dead_code)]
pub fn check_broken_links_and_includes(file: &LintFile, facts: &dyn RepoFacts) -> Vec<Diagnostic> {
    let prose_lines: Vec<ProseLine> = visible_prose(&file.file)
        .into_iter()
        .filter_map(|v| match v {
            Visible::Prose(line) => Some(line.clone()),
            Visible::FenceOpen(_, _) => None,
        })
        .collect();
    check_broken_links_with_prose(file, &prose_lines, facts)
}

fn check_broken_links_with_prose(file: &LintFile, prose: &[ProseLine], facts: &dyn RepoFacts) -> Vec<Diagnostic> {
    let (Some(root), Some(rel)) = (file.root.as_deref(), file.rel.as_deref()) else {
        return Vec::new();
    };
    if is_specimen(rel) {
        return Vec::new();
    }
    let own_dir = bases(rel).into_iter().next().unwrap_or_default();
    let mut out = Vec::new();

    for line in prose {
        if !line.text.contains("](") && !line.text.as_bytes().contains(&b'@') {
            continue;
        }
        let masked = mask_code(&line.text);

        // 1. Markdown links: `[...](target)` (excluding external URLs, anchors, placeholders).
        let bytes = masked.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b']' && bytes.get(i + 1) == Some(&b'(') {
                let target_start = i + 2;
                if let Some(close_rel) = masked[target_start..].find(')') {
                    let raw = line.text[target_start..target_start + close_rel].trim();
                    // Strip optional title: `(path "title")`.
                    let raw = raw.split_whitespace().next().unwrap_or("");
                    let clean = raw.trim_matches(['<', '>']);
                    let skip = clean.is_empty()
                        || clean.starts_with('#')
                        || clean.starts_with('/')
                        || clean.starts_with("mailto:")
                        || clean.starts_with("tel:")
                        || clean.contains("://")
                        || has_placeholder(clean);
                    if !skip {
                        let path_part = clean.split(['#', '?']).next().unwrap_or(clean);
                        let generated = path_part.split('/').any(|p| GENERATED_DIRS.contains(&p));
                        let bare_placeholder = (!path_part.contains('/') && !path_part.contains('.'))
                            || path_part.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c == '-');
                        if !path_part.is_empty() && !generated && !bare_placeholder && !link_target_exists(file, facts, path_part) {
                            let pos = Pos::new(line.line, col_at(&line.text, target_start));
                            let mut d = Diagnostic::new(
                                Code::W105,
                                &file.file.path,
                                pos,
                                format!("broken link `{clean}` does not exist"),
                            );
                            if let Some(hint) = broken_link_hint(root, &own_dir, rel, path_part, facts) {
                                d = d.with_hint(hint);
                            }
                            out.push(d);
                        }
                    }
                    i = target_start + close_rel + 1;
                    continue;
                }
            }
            i += 1;
        }

        // 2. `@file` includes: `@docs/arch.md`, `@./rules.md`, `@CLAUDE.md`.
        let mut idx = 0;
        while let Some(rel_at) = masked[idx..].find('@') {
            let at = idx + rel_at;
            idx = at + 1;
            let preceded_ok = at == 0 || {
                let prev = masked[..at].chars().next_back().unwrap_or(' ');
                prev.is_whitespace() || matches!(prev, '(' | '[' | '-' | '*' | '>' | ':')
            };
            if !preceded_ok {
                continue;
            }
            let rest = &masked[at + 1..];
            let len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | ',' | ';' | '"' | '\'' | '`'))
                .unwrap_or(rest.len());
            let token = line.text[at + 1..at + 1 + len].trim_end_matches(['.', ':', ';', ',']);
            if token.is_empty() || has_placeholder(token) || token.starts_with('/') || token.starts_with('~') {
                continue;
            }
            let explicit_rel = token.starts_with("./") || token.starts_with("../");
            let has_known_ext = token
                .rsplit_once('.')
                .is_some_and(|(_, ext)| INCLUDE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()));
            if !explicit_rel && !has_known_ext {
                continue;
            }
            if token.split('/').any(|p| GENERATED_DIRS.contains(&p)) {
                continue;
            }
            if !link_target_exists(file, facts, token) {
                let pos = Pos::new(line.line, col_at(&line.text, at));
                let mut d = Diagnostic::new(
                    Code::W105,
                    &file.file.path,
                    pos,
                    format!("broken include `@{token}` does not exist"),
                );
                if let Some(hint) = broken_link_hint(root, &own_dir, rel, token, facts) {
                    d = d.with_hint(hint);
                }
                out.push(d);
            }
        }
    }
    out
}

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

/// Explicit prohibitions: "never use X", "do not run X", "don't use X",
/// "must not use X", "should not use X", "avoid using X".
fn neg_stance_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(
            r"(?i)\b(?:(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't)\s+(?:ever\s+)?(?:use|run)|avoid\s+(?:using|running))\s+(?:`(?P<bt>pnpm|yarn|bun|npm|uv|poetry|pipenv|pip|pytest|unittest|ruff|flake8|biome|eslint|vitest|jest)`|\*\*(?P<bold>pnpm|yarn|bun|npm|uv|poetry|pipenv|pip|pytest|unittest|ruff|flake8|biome|eslint|vitest|jest)\*\*|(?P<bare>pnpm|yarn|bun|npm|uv|poetry|pipenv|pip|pytest|unittest|ruff|flake8|biome|eslint|vitest|jest))",
        )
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
        RegexBuilder::new(
            r"(?i)\b(?P<verb>use|prefer)\s+(?:`(?P<bt>pnpm|yarn|bun|npm|uv|poetry|pipenv|pip|pytest|unittest|ruff|flake8|biome|eslint|vitest|jest)`|\*\*(?P<bold>pnpm|yarn|bun|npm|uv|poetry|pipenv|pip|pytest|unittest|ruff|flake8|biome|eslint|vitest|jest)\*\*|(?P<bare>pnpm|yarn|bun|npm|uv|poetry|pipenv|pip|pytest|unittest|ruff|flake8|biome|eslint|vitest|jest))",
        )
        .unicode(false)
        .build()
        .expect("valid positive stance regex")
    })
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
fn stance_clause_before(sentence: &str, at: usize) -> &str {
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
struct ToolchainStances {
    by_domain: BTreeMap<ToolDomain, DomainStance>,
}

fn extract_toolchain_stances_from_prose(path: &str, prose: &[ProseLine]) -> ToolchainStances {
    let mut out = ToolchainStances::default();
    let mention_re = tool_mention_re();

    for line in prose {
        if !mention_re.is_match(&line.text) {
            continue;
        }
        let neg_re = neg_stance_re();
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

            // 1. Explicit negative stances (`banned`).
            for caps in neg_re.captures_iter(s) {
                let full = caps.get(0).unwrap();
                let (tool_m, is_bare) = if let Some(m) = caps.name("bt").or_else(|| caps.name("bold")) {
                    (m, false)
                } else if let Some(m) = caps.name("bare") {
                    (m, true)
                } else {
                    continue;
                };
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
                let before_lower = strip_list_and_emphasis(stance_clause_before(s, full.start())).to_ascii_lowercase();
                let before_words: Vec<&str> = before_lower
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
                    .filter(|w| !w.is_empty())
                    .collect();
                if before_words.iter().any(|w| STANCE_CONDITIONS.contains(w)) {
                    continue;
                }
                let Some((domain, tool)) = canonical_tool(tool_m.as_str()) else { continue };
                let col = col_at(&line.text, start + tool_m.start());
                out.by_domain.entry(domain).or_default().banned.push((tool, line.line, col));
            }

            // 2. Clear prescriptive positive stances (`preferred`).
            let sent_lead = strip_list_and_emphasis(s).to_ascii_lowercase();
            if sent_lead.starts_with("if ")
                || sent_lead.starts_with("unless ")
                || sent_lead.starts_with("whether ")
            {
                continue;
            }
            for caps in pos_re.captures_iter(s) {
                let full = caps.get(0).unwrap();
                let verb = caps.name("verb").map(|m| m.as_str()).unwrap_or("");
                let (tool_m, is_bare) = if let Some(m) = caps.name("bt").or_else(|| caps.name("bold")) {
                    (m, false)
                } else if let Some(m) = caps.name("bare") {
                    (m, true)
                } else {
                    continue;
                };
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
                let before_lower = strip_list_and_emphasis(stance_clause_before(s, full.start())).to_ascii_lowercase();
                let before_words: Vec<&str> = before_lower
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
                    .filter(|w| !w.is_empty())
                    .collect();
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
                            && over_re.is_match(&s[full.end()..])
                            && matches!(before_words.as_slice(), ["we"] | ["you"] | ["agents"] | ["claude"] | ["codex"]))
                };
                if !prescriptive {
                    continue;
                }

                let Some((domain, tool)) = canonical_tool(tool_m.as_str()) else { continue };
                // Biome is commonly used purely as a formatter alongside ESLint as linter.
                if tool == "biome" {
                    let after_lower = stance_clause_after(s, full.end()).to_ascii_lowercase();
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
fn check_cross_file_contradictions(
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
fn prose_paragraphs_from_prose(prose: &[ProseLine]) -> Vec<(u32, String)> {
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
/// sibling `AGENTS.md`.
fn check_duplicate_paragraphs(group: &Group<'_>, paras_by_ptr: &BTreeMap<usize, &[(u32, String)]>) -> Vec<Diagnostic> {
    if group.files.len() < 2 {
        return Vec::new();
    }
    let mut seen: BTreeMap<&str, Vec<(&str, u32)>> = BTreeMap::new();
    let mut out = Vec::new();
    for lf in &group.files {
        if lf.rel.as_deref().is_some_and(is_specimen) {
            continue;
        }
        let Some(&paras) = paras_by_ptr.get(&(*lf as *const LintFile as usize)) else { continue };
        let cur_path = lf.file.path.as_str();
        let cur_always = is_always_loaded(cur_path);
        for (line, para) in paras {
            let entry = seen.entry(para.as_str()).or_default();
            if let Some(&(other_file, other_line)) = entry.iter().find(|&&(other_file, _)| {
                other_file != cur_path
                    && (cur_always || is_always_loaded(other_file) || is_skill_sibling_agents(cur_path, other_file))
            }) {
                out.push(Diagnostic::new(
                    Code::W107,
                    cur_path,
                    Pos::new(*line, 1),
                    format!("duplicate instruction paragraph (also in {other_file}:{other_line})"),
                ));
            }
            entry.push((cur_path, *line));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// E006 & W108: YAML frontmatter validation and zero-match glob detection
// ---------------------------------------------------------------------------

fn is_skill_md_path(path: &str) -> bool {
    path.rsplit(['/', '\\']).next().unwrap_or(path) == SKILL_FILE_NAME
}

fn is_glob_frontmatter_key(key: &str) -> bool {
    matches!(key, "globs" | "paths" | "applyTo")
}

/// Strips a trailing `# comment` from a YAML value when preceded by whitespace
/// and outside single/double quotes.
fn strip_yaml_inline_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                    return raw[..i].trim_end();
                }
                _ => {}
            }
        }
        i += 1;
    }
    raw.trim_end()
}

/// Parses a YAML top-level mapping key (`key:` or `"key":` or `'key':`),
/// returning `(unquoted_key, rest_after_colon, value_byte_offset_in_line)`.
fn parse_yaml_top_key(line: &str) -> Option<(String, &str, usize)> {
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let quote = bytes[0];
        let mut i = 1;
        while i < bytes.len() {
            if quote == b'"' && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == quote {
                if quote == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                let key = &line[1..i];
                let after_q = &line[i + 1..];
                let ws = after_q.len() - after_q.trim_start_matches(' ').len();
                let rest = &after_q[ws..];
                if let Some(after_colon) = rest.strip_prefix(':') {
                    if after_colon.is_empty() || after_colon.starts_with([' ', '\t']) {
                        let key_str = key.trim();
                        if key_str.is_empty() {
                            return None;
                        }
                        let val_off = i + 1 + ws + 1;
                        return Some((key_str.to_owned(), after_colon, val_off));
                    }
                }
                return None;
            }
            i += 1;
        }
        return None;
    }

    // Plain key: find first `:` followed by whitespace or end-of-line.
    for (idx, b) in bytes.iter().enumerate() {
        if *b == b':' && (idx + 1 == bytes.len() || matches!(bytes[idx + 1], b' ' | b'\t')) {
            let key = line[..idx].trim_end();
            if key.is_empty() {
                return None;
            }
            // Plain frontmatter keys must be clean YAML key tokens (no spaces, no leading indicator chars).
            if !key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'/'))
                || matches!(key.as_bytes()[0], b'-' | b'.')
            {
                return None;
            }
            return Some((key.to_owned(), &line[idx + 1..], idx + 1));
        }
    }
    None
}

fn is_block_scalar_header(val: &str) -> bool {
    let mut chars = val.chars();
    let Some(first) = chars.next() else { return false };
    if first != '|' && first != '>' {
        return false;
    }
    let rest: String = chars.collect();
    if rest.is_empty() {
        return true;
    }
    // Optional chomping indicator (`-` or `+`) and/or single indent digit (`1`..=`9`).
    let mut saw_chomp = false;
    let mut saw_digit = false;
    for c in rest.chars() {
        if matches!(c, '-' | '+') && !saw_chomp {
            saw_chomp = true;
        } else if ('1'..='9').contains(&c) && !saw_digit {
            saw_digit = true;
        } else {
            return false;
        }
    }
    true
}

/// Inspects a quoted scalar starting with `quote` (`"` or `'`).
/// Returns `Ok(Some((unquoted, trailing)))` when closed on the same line,
/// `Ok(None)` when unclosed on this line (potential multi-line quoted scalar).
fn scan_quoted_scalar(val: &str, quote: char) -> Option<(String, &str)> {
    let bytes = val.as_bytes();
    let q = quote as u8;
    let mut i = 1;
    let mut out = String::new();
    while i < bytes.len() {
        if q == b'"' && bytes[i] == b'\\' {
            if let Some(&next) = bytes.get(i + 1) {
                match next {
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    _ => {
                        out.push('\\');
                        out.push(next as char);
                    }
                }
                i += 2;
                continue;
            }
            return None;
        }
        if bytes[i] == q {
            if q == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                out.push('\'');
                i += 2;
                continue;
            }
            return Some((out, &val[i + 1..]));
        }
        let ch = val[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

/// Updates flow collection bracket/brace nesting depth across `text` outside quotes.
/// Returns `Err(())` on unmatched closing `]` / `}`.
fn update_flow_depth(text: &str, mut depth: usize) -> Result<usize, ()> {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => break,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => {
                    depth = depth.checked_sub(1).ok_or(())?;
                }
                _ => {}
            }
        }
        i += 1;
    }
    Ok(depth)
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(first) = trimmed.chars().next().filter(|c| *c == '"' || *c == '\'') {
        if let Some((inner, trailing)) = scan_quoted_scalar(trimmed, first) {
            if trailing.trim().is_empty() {
                return inner;
            }
        }
    }
    trimmed.to_owned()
}

/// Splits a comma-separated glob list outside `{...}` brace groups and quotes.
fn split_glob_items(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || matches!(trimmed, "[]" | "null" | "~") {
        return Vec::new();
    }
    // Strip outer flow array brackets `[...]` or outer quotes around the full list.
    let inner = if let Some(s) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        s.to_owned()
    } else {
        unquote_yaml_scalar(trimmed)
    };
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut brace_depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                cur.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            } else {
                let ch = inner[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
                continue;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    cur.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
            } else {
                let ch = inner[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
                continue;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'{' => {
                    brace_depth += 1;
                    cur.push('{');
                }
                b'}' => {
                    brace_depth = brace_depth.saturating_sub(1);
                    cur.push('}');
                }
                b',' if brace_depth == 0 => {
                    let item = unquote_yaml_scalar(&cur);
                    if !item.is_empty() {
                        out.push(item);
                    }
                    cur.clear();
                }
                _ => {
                    let ch = inner[i..].chars().next().unwrap();
                    cur.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
            }
        }
        i += 1;
    }
    let item = unquote_yaml_scalar(&cur);
    if !item.is_empty() {
        out.push(item);
    }
    out
}

fn has_unquoted_colon_space(plain: &str) -> bool {
    let bytes = plain.as_bytes();
    if bytes.ends_with(b":") {
        return true;
    }
    bytes.windows(2).any(|w| w[0] == b':' && matches!(w[1], b' ' | b'\t'))
}

/// Validates YAML frontmatter (E006) and extracts `globs:` / `paths:` / `applyTo:`
/// patterns (for W108).
fn parse_frontmatter(path: &str, text: &str) -> FrontmatterData {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = text
        .split_inclusive('\n')
        .map(|l| l.strip_suffix('\n').unwrap_or(l).strip_suffix('\r').unwrap_or(l))
        .collect();
    let Some(first) = lines.first() else {
        return FrontmatterData::default();
    };
    if first.trim_end() != "---" {
        return FrontmatterData::default();
    }

    let close_idx = lines
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, l)| matches!(l.trim_end(), "---" | "..."))
        .map(|(i, _)| i);

    let Some(close_idx) = close_idx else {
        return FrontmatterData {
            errors: vec![Diagnostic::new(
                Code::E006,
                path,
                Pos::new(1, 1),
                "unclosed YAML frontmatter block (missing closing `---`)",
            )
            .with_hint("add a closing `---` line at the end of the frontmatter block")],
            globs: Vec::new(),
        };
    };

    let mut errors = Vec::new();
    let mut globs = Vec::new();
    let mut seen_keys: BTreeMap<String, u32> = BTreeMap::new();
    let mut key_has_value: BTreeMap<String, bool> = BTreeMap::new();
    let mut current_key: Option<(String, u32)> = None;
    let mut current_key_inline_empty = false;
    let mut in_block_scalar = false;
    let mut in_quoted_multiline: Option<(char, u32)> = None;
    let mut flow_depth = 0usize;
    let mut flow_open_line = 0u32;
    let mut flow_open_col = 1u32;
    let mut flow_accum = String::new();
    let mut has_parse_error = false;

    for (idx, &raw_line) in lines[1..close_idx].iter().enumerate() {
        let line_no = (idx + 2) as u32;
        if raw_line.starts_with('\t') {
            errors.push(
                Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(line_no, 1),
                    "invalid YAML frontmatter: tabs are not allowed for indentation",
                )
                .with_hint("replace leading tabs with spaces"),
            );
            has_parse_error = true;
            continue;
        }
        let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = raw_line[indent..].trim_end();

        if in_block_scalar {
            if trimmed.is_empty() {
                continue;
            }
            if indent > 0 {
                if let Some((ref k, _)) = current_key {
                    key_has_value.insert(k.clone(), true);
                }
                continue;
            }
            in_block_scalar = false;
        }

        if let Some((q, _open_line)) = in_quoted_multiline {
            // Look for matching closing quote on this continuation line.
            let fake = format!("{q}{trimmed}");
            if let Some((_, trailing)) = scan_quoted_scalar(&fake, q) {
                in_quoted_multiline = None;
                let rest = strip_yaml_inline_comment(trailing).trim();
                if !rest.is_empty() {
                    errors.push(Diagnostic::new(
                        Code::E006,
                        path,
                        Pos::new(line_no, indent as u32 + 1),
                        "malformed YAML frontmatter: unexpected content after closing quote",
                    ));
                    has_parse_error = true;
                }
                if let Some((ref k, _)) = current_key {
                    key_has_value.insert(k.clone(), true);
                }
            }
            continue;
        }

        if flow_depth > 0 {
            let clean = strip_yaml_inline_comment(trimmed);
            match update_flow_depth(clean, flow_depth) {
                Ok(next) => {
                    flow_depth = next;
                    if let Some((ref k, _)) = current_key {
                        if is_glob_frontmatter_key(k) {
                            flow_accum.push(' ');
                            flow_accum.push_str(clean);
                            if flow_depth == 0 {
                                for pat in split_glob_items(&flow_accum) {
                                    globs.push(FrontmatterGlob {
                                        key: k.clone(),
                                        pattern: pat,
                                        line: flow_open_line,
                                        col: flow_open_col,
                                    });
                                }
                                flow_accum.clear();
                            }
                        }
                        if !clean.trim_matches(['[', ']', '{', '}', ',', ' ']).is_empty() {
                            key_has_value.insert(k.clone(), true);
                        }
                    }
                }
                Err(()) => {
                    errors.push(Diagnostic::new(
                        Code::E006,
                        path,
                        Pos::new(line_no, indent as u32 + 1),
                        "malformed YAML frontmatter: unmatched closing bracket or brace",
                    ));
                    flow_depth = 0;
                    flow_accum.clear();
                    has_parse_error = true;
                }
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if indent == 0 {
            // YAML allows indent-0 block sequence items immediately under an empty-value key.
            if trimmed == "-" || trimmed.starts_with("- ") {
                if let Some((ref k, _)) = current_key {
                    if current_key_inline_empty {
                        let item_raw = trimmed.strip_prefix('-').unwrap_or("").trim_start();
                        let item = strip_yaml_inline_comment(item_raw).trim();
                        if !item.is_empty() {
                            if let Some(q) = item.chars().next().filter(|c| *c == '"' || *c == '\'') {
                                if scan_quoted_scalar(item, q).is_none() {
                                    errors.push(Diagnostic::new(
                                        Code::E006,
                                        path,
                                        Pos::new(line_no, 1),
                                        "malformed YAML frontmatter: unclosed quoted string",
                                    ));
                                    has_parse_error = true;
                                    continue;
                                }
                            }
                            key_has_value.insert(k.clone(), true);
                            if is_glob_frontmatter_key(k) {
                                let item_col = col_at(raw_line, raw_line.len() - item_raw.len());
                                for pat in split_glob_items(item) {
                                    globs.push(FrontmatterGlob {
                                        key: k.clone(),
                                        pattern: pat,
                                        line: line_no,
                                        col: item_col,
                                    });
                                }
                            }
                        }
                        continue;
                    }
                }
                errors.push(Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(line_no, 1),
                    "invalid YAML frontmatter: expected a `key: value` mapping entry, found sequence item",
                ));
                has_parse_error = true;
                continue;
            }

            let Some((key, after_colon, val_off)) = parse_yaml_top_key(trimmed) else {
                errors.push(Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(line_no, 1),
                    format!("malformed YAML frontmatter line: `{}`", clip(trimmed, 80)),
                ));
                has_parse_error = true;
                continue;
            };

            if let Some(&first_line) = seen_keys.get(&key) {
                errors.push(
                    Diagnostic::new(
                        Code::E006,
                        path,
                        Pos::new(line_no, 1),
                        format!("duplicate frontmatter key `{key}` (first defined at line {first_line})"),
                    )
                    .with_hint(format!("remove or merge the duplicate `{key}` key")),
                );
            } else {
                seen_keys.insert(key.clone(), line_no);
            }

            let after_trimmed_start = after_colon.trim_start();
            let val_col = col_at(raw_line, val_off + (after_colon.len() - after_trimmed_start.len()));
            let val = strip_yaml_inline_comment(after_trimmed_start).trim();

            current_key = Some((key.clone(), line_no));
            if val.is_empty() {
                current_key_inline_empty = true;
                key_has_value.entry(key).or_insert(false);
            } else if is_block_scalar_header(val) {
                current_key_inline_empty = false;
                in_block_scalar = true;
                key_has_value.entry(key).or_insert(false);
            } else {
                current_key_inline_empty = false;
                if let Some(q) = val.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    match scan_quoted_scalar(val, q) {
                        Some((inner, trailing)) => {
                            let rest = strip_yaml_inline_comment(trailing).trim();
                            if !rest.is_empty() {
                                errors.push(Diagnostic::new(
                                    Code::E006,
                                    path,
                                    Pos::new(line_no, val_col),
                                    "malformed YAML frontmatter: unexpected content after closing quote",
                                ));
                                has_parse_error = true;
                            } else {
                                if !inner.trim().is_empty() {
                                    key_has_value.insert(key.clone(), true);
                                } else {
                                    key_has_value.entry(key.clone()).or_insert(false);
                                }
                                if is_glob_frontmatter_key(&key) {
                                    for pat in split_glob_items(val) {
                                        globs.push(FrontmatterGlob {
                                            key: key.clone(),
                                            pattern: pat,
                                            line: line_no,
                                            col: val_col,
                                        });
                                    }
                                }
                            }
                        }
                        None => {
                            in_quoted_multiline = Some((q, line_no));
                            key_has_value.entry(key).or_insert(false);
                        }
                    }
                } else if val.starts_with(['[', '{']) {
                    match update_flow_depth(val, 0) {
                        Ok(0) => {
                            let non_empty = !matches!(val, "[]" | "{}");
                            if non_empty {
                                key_has_value.insert(key.clone(), true);
                            } else {
                                key_has_value.entry(key.clone()).or_insert(false);
                            }
                            if is_glob_frontmatter_key(&key) {
                                for pat in split_glob_items(val) {
                                    globs.push(FrontmatterGlob {
                                        key: key.clone(),
                                        pattern: pat,
                                        line: line_no,
                                        col: val_col,
                                    });
                                }
                            }
                        }
                        Ok(depth) => {
                            flow_depth = depth;
                            flow_open_line = line_no;
                            flow_open_col = val_col;
                            if is_glob_frontmatter_key(&key) {
                                flow_accum = val.to_owned();
                            }
                            key_has_value.entry(key).or_insert(false);
                        }
                        Err(()) => {
                            errors.push(Diagnostic::new(
                                Code::E006,
                                path,
                                Pos::new(line_no, val_col),
                                "malformed YAML frontmatter: unmatched closing bracket or brace",
                            ));
                            has_parse_error = true;
                        }
                    }
                } else {
                    if has_unquoted_colon_space(val) {
                        errors.push(
                            Diagnostic::new(
                                Code::E006,
                                path,
                                Pos::new(line_no, val_col),
                                format!("malformed YAML frontmatter: unquoted `:` in `{key}` value"),
                            )
                            .with_hint(format!("wrap the `{key}` value in double quotes")),
                        );
                        has_parse_error = true;
                        continue;
                    }
                    let is_null = matches!(val, "null" | "Null" | "NULL" | "~");
                    if !is_null {
                        key_has_value.insert(key.clone(), true);
                    } else {
                        key_has_value.entry(key.clone()).or_insert(false);
                    }
                    if is_glob_frontmatter_key(&key) && !is_null {
                        for pat in split_glob_items(val) {
                            globs.push(FrontmatterGlob {
                                key: key.clone(),
                                pattern: pat,
                                line: line_no,
                                col: val_col,
                            });
                        }
                    }
                }
            }
        } else {
            // Indented line (`indent > 0`): list item, nested mapping, or continuation.
            let Some((ref k, _)) = current_key else {
                errors.push(Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(line_no, indent as u32 + 1),
                    "invalid YAML frontmatter: unexpected indentation before any key",
                ));
                has_parse_error = true;
                continue;
            };
            if trimmed == "-" || trimmed.starts_with("- ") {
                let item_raw = trimmed.strip_prefix('-').unwrap_or("").trim_start();
                let item = strip_yaml_inline_comment(item_raw).trim();
                if !item.is_empty() {
                    if let Some(q) = item.chars().next().filter(|c| *c == '"' || *c == '\'') {
                        if scan_quoted_scalar(item, q).is_none() {
                            errors.push(Diagnostic::new(
                                Code::E006,
                                path,
                                Pos::new(line_no, indent as u32 + 1),
                                "malformed YAML frontmatter: unclosed quoted string",
                            ));
                            has_parse_error = true;
                            continue;
                        }
                    }
                    key_has_value.insert(k.clone(), true);
                    if is_glob_frontmatter_key(k) {
                        let item_col = col_at(raw_line, raw_line.len() - item_raw.len());
                        for pat in split_glob_items(item) {
                            globs.push(FrontmatterGlob {
                                key: k.clone(),
                                pattern: pat,
                                line: line_no,
                                col: item_col,
                            });
                        }
                    }
                }
            } else {
                // Nested key-value or folded continuation line.
                if let Some((_, after_colon, val_off)) = parse_yaml_top_key(trimmed) {
                    let sub_val = strip_yaml_inline_comment(after_colon.trim_start()).trim();
                    if let Some(q) = sub_val.chars().next().filter(|c| *c == '"' || *c == '\'') {
                        if scan_quoted_scalar(sub_val, q).is_none() {
                            let col = col_at(raw_line, indent + val_off);
                            errors.push(Diagnostic::new(
                                Code::E006,
                                path,
                                Pos::new(line_no, col),
                                "malformed YAML frontmatter: unclosed quoted string",
                            ));
                            has_parse_error = true;
                            continue;
                        }
                    }
                }
                key_has_value.insert(k.clone(), true);
            }
        }
    }

    if let Some((_, open_line)) = in_quoted_multiline {
        errors.push(Diagnostic::new(
            Code::E006,
            path,
            Pos::new(open_line, 1),
            "malformed YAML frontmatter: unclosed quoted string",
        ));
        has_parse_error = true;
    }
    if flow_depth > 0 {
        errors.push(Diagnostic::new(
            Code::E006,
            path,
            Pos::new(flow_open_line, flow_open_col),
            "malformed YAML frontmatter: unclosed flow collection",
        ));
        has_parse_error = true;
    }

    // `SKILL.md` with frontmatter must declare non-empty `name` and `description`.
    if is_skill_md_path(path) && !has_parse_error {
        if !key_has_value.get("name").copied().unwrap_or(false) {
            errors.push(
                Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(1, 1),
                    "SKILL.md frontmatter is missing required `name` field",
                )
                .with_hint("add a non-empty `name:` field to the YAML frontmatter"),
            );
        }
        if !key_has_value.get("description").copied().unwrap_or(false) {
            errors.push(
                Diagnostic::new(
                    Code::E006,
                    path,
                    Pos::new(1, 1),
                    "SKILL.md frontmatter is missing required `description` field",
                )
                .with_hint("add a non-empty `description:` field to the YAML frontmatter"),
            );
        }
    }

    FrontmatterData { errors, globs }
}

/// Expands up to `MAX_GLOB_EXPANSIONS` top-level `{a,b}` brace alternatives.
const MAX_GLOB_EXPANSIONS: usize = 32;

fn expand_glob_braces(pattern: &str) -> Vec<String> {
    let mut results = vec![pattern.to_owned()];
    let mut idx = 0;
    while idx < results.len() && results.len() < MAX_GLOB_EXPANSIONS {
        let cur = results[idx].clone();
        let Some((open, close)) = find_brace_group(&cur) else {
            idx += 1;
            continue;
        };
        let prefix = &cur[..open];
        let inner = &cur[open + 1..close];
        let suffix = &cur[close + 1..];
        let mut alts = Vec::new();
        let mut start = 0usize;
        let mut depth = 0usize;
        for (i, ch) in inner.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    alts.push(&inner[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        alts.push(&inner[start..]);
        if alts.len() <= 1 {
            idx += 1;
            continue;
        }
        results.remove(idx);
        for alt in alts {
            if results.len() >= MAX_GLOB_EXPANSIONS {
                break;
            }
            results.push(format!("{prefix}{alt}{suffix}"));
        }
    }
    results
}

fn find_brace_group(s: &str) -> Option<(usize, usize)> {
    let mut open = None;
    let mut depth = 0usize;
    let mut has_comma = false;
    for (i, ch) in s.char_indices() {
        match ch {
            '{' => {
                if depth == 0 {
                    open = Some(i);
                    has_comma = false;
                }
                depth += 1;
            }
            ',' if depth == 1 => has_comma = true,
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(o) = open {
                        if has_comma {
                            return Some((o, i));
                        }
                    }
                    open = None;
                }
            }
            _ => {}
        }
    }
    None
}

/// Matches one path segment against a single-segment glob (`*`, `?`, `[...]`).
fn glob_match_segment(pat: &str, seg: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let s: Vec<char> = seg.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p, pi, s[si]) {
                if matched {
                    pi = next_pi;
                    si += 1;
                    continue;
                }
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_si += 1;
                si = star_si;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negated = matches!(p[i], '!' | '^');
    if negated {
        i += 1;
    }
    let mut matched = false;
    let first = i;
    while i < p.len() {
        if p[i] == ']' && i > first {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if p[i] <= ch && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if p[i] == ch {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

/// Segment-level glob matching with `**` (zero or more segments), `*`, `?`, `[...]`.
fn glob_match_segments(pat_segs: &[&str], path_segs: &[&str]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < path_segs.len() {
        if pi < pat_segs.len() && pat_segs[pi] == "**" {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if pi < pat_segs.len() && glob_match_segment(pat_segs[pi], path_segs[si]) {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < pat_segs.len() && pat_segs[pi] == "**" {
        pi += 1;
    }
    pi == pat_segs.len()
}

/// Precompiled glob variants (brace-expanded) for fast matching against many files.
struct CompiledGlob {
    variants: Vec<Vec<String>>,
    /// Literal path when the normalized pattern has no glob metacharacters.
    literal: Option<String>,
}

impl CompiledGlob {
    fn new(raw: &str, bare_matches_anywhere: bool) -> CompiledGlob {
        let mut pat = raw.trim().trim_start_matches("./").trim_start_matches('/').to_owned();
        if pat.ends_with('/') {
            pat.push_str("**");
        }
        let is_literal = !pat.contains(['*', '?', '[', '{']);
        let literal = is_literal.then(|| pat.clone());
        let mut expanded = expand_glob_braces(&pat);
        if bare_matches_anywhere && !pat.contains('/') {
            let extra: Vec<String> = expanded.iter().map(|e| format!("**/{e}")).collect();
            expanded.extend(extra);
        }
        let variants = expanded
            .into_iter()
            .map(|e| e.split('/').filter(|s| !s.is_empty()).map(str::to_owned).collect())
            .collect();
        CompiledGlob { variants, literal }
    }

    fn matches(&self, path: &str) -> bool {
        let path = path.strip_prefix("./").unwrap_or(path);
        let path_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        self.variants.iter().any(|v| {
            let pat_segs: Vec<&str> = v.iter().map(String::as_str).collect();
            glob_match_segments(&pat_segs, &path_segs)
        })
    }
}

/// Extracts a concrete static directory prefix before the first wildcard, if any
/// (e.g. `src/legacy/**` -> `Some("src/legacy")`, `**/*.ts` -> `None`).
fn explicit_dir_prefix(raw: &str) -> Option<String> {
    let pat = raw.trim().trim_start_matches("./").trim_start_matches('/');
    let mut parts = Vec::new();
    for seg in pat.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.contains(['*', '?', '[', '{']) {
            break;
        }
        parts.push(seg);
    }
    // Require at least one `/` after the static prefix (or a trailing `/`) so
    // bare filenames like `Cargo.toml` aren't misread as directory prefixes,
    // while `src/legacy/**` -> `src/legacy` and `legacy/**` -> `legacy`.
    if parts.is_empty() {
        return None;
    }
    let prefix = parts.join("/");
    if pat.len() > prefix.len() && pat.as_bytes()[prefix.len()] == b'/' {
        Some(prefix)
    } else {
        None
    }
}

fn targets_skipped_dir(raw: &str) -> bool {
    let pat = raw.trim().trim_start_matches("./").trim_start_matches('/');
    pat.split('/').next().is_some_and(|first| REPO_INDEX_SKIP_DIRS.contains(&first))
}

fn format_glob_list(patterns: &[&str]) -> String {
    if patterns.len() == 1 {
        format!("pattern `{}`", patterns[0])
    } else {
        let joined: Vec<String> = patterns.iter().take(3).map(|p| format!("`{p}`")).collect();
        let suffix = if patterns.len() > 3 { ", ..." } else { "" };
        format!("patterns ({}{suffix})", joined.join(", "))
    }
}

/// W108: dead frontmatter `globs:`/`paths:`/`applyTo:` or ` ```rule ` block
/// `scope.paths` matching zero files in the repository.
fn check_dead_globs(file: &LintFile, cached: &Cached<'_>) -> Vec<Diagnostic> {
    let (Some(root), Some(rel)) = (file.root.as_deref(), file.rel.as_deref()) else {
        return Vec::new();
    };
    if is_specimen(rel) || !describes_repo(rel) {
        return Vec::new();
    }

    // Group non-negated frontmatter globs by key preserving order of appearance.
    let mut fm_groups: Vec<(&str, Vec<&FrontmatterGlob>)> = Vec::new();
    for g in &file.frontmatter.globs {
        let trimmed = g.pattern.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') {
            continue;
        }
        if let Some((_, list)) = fm_groups.iter_mut().find(|(k, _)| *k == g.key) {
            list.push(g);
        } else {
            fm_groups.push((g.key.as_str(), vec![g]));
        }
    }

    let scoped_rules: Vec<&BlockRule> = file
        .compiled
        .rules
        .iter()
        .filter(|r| !r.rule.scope.paths.is_empty())
        .collect();

    if fm_groups.is_empty() && scoped_rules.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let index = cached.repo_files(root);
    let facts = cached.inner;

    // 1. Frontmatter `globs:`, `paths:`, `applyTo:`.
    for (key, list) in fm_groups {
        let patterns: Vec<&str> = list.iter().map(|g| g.pattern.trim()).collect();
        if patterns.iter().any(|p| targets_skipped_dir(p)) {
            continue;
        }
        let compiled: Vec<CompiledGlob> = patterns.iter().map(|p| CompiledGlob::new(p, true)).collect();
        let first = list[0];

        let matched = match &index {
            Some(idx) => {
                idx.files.iter().any(|f| compiled.iter().any(|c| c.matches(f)))
                    || compiled
                        .iter()
                        .filter_map(|c| c.literal.as_deref())
                        .any(|lit| facts.path_exists(root, lit))
            }
            None => {
                // Repo too large to enumerate: only flag when every glob names
                // a concrete directory prefix that does not exist on disk.
                let all_missing_dir = patterns
                    .iter()
                    .all(|p| explicit_dir_prefix(p).is_some_and(|dir| !facts.path_exists(root, &dir)));
                !all_missing_dir
            }
        };

        if !matched {
            let has_source = index.as_ref().is_none_or(|i| i.has_source_files);
            let explicit_missing = patterns
                .iter()
                .all(|p| explicit_dir_prefix(p).is_some_and(|dir| !facts.path_exists(root, &dir)));
            if has_source || explicit_missing {
                let verb = if patterns.len() == 1 { "matches" } else { "match" };
                out.push(
                    Diagnostic::new(
                        Code::W108,
                        &file.file.path,
                        Pos::new(first.line, first.col),
                        format!(
                            "frontmatter `{key}` {} {verb} 0 files in this repository",
                            format_glob_list(&patterns)
                        ),
                    )
                    .with_hint("update the glob pattern to match existing files, or remove the dead rule"),
                );
            }
        }
    }

    // 2. ` ```rule ` block `scope.paths` (`in:` / `after:` / `scope: { paths: [...] }`).
    for rule in scoped_rules {
        let patterns: Vec<&str> = rule
            .rule
            .scope
            .paths
            .iter()
            .map(String::as_str)
            .filter(|p| !p.trim().is_empty() && !p.trim().starts_with('!'))
            .collect();
        if patterns.is_empty() || patterns.iter().any(|p| targets_skipped_dir(p)) {
            continue;
        }
        let Some(idx) = &index else {
            // Giant repo: only flag when every pattern names a non-existent dir prefix.
            let all_missing_dir = patterns
                .iter()
                .all(|p| explicit_dir_prefix(p).is_some_and(|dir| !facts.path_exists(root, &dir)));
            if all_missing_dir {
                let pos = rule_scope_pos(&file.file, rule);
                let id = rule.rule.id.as_str();
                let verb = if patterns.len() == 1 { "matches" } else { "match" };
                out.push(
                    Diagnostic::new(
                        Code::W108,
                        &file.file.path,
                        pos,
                        format!(
                            "rule `{id}` scope {} {verb} 0 files in this repository",
                            format_glob_list(&patterns)
                        ),
                    )
                    .with_hint("update `in:` / `after:` / `scope.paths` to match existing files, or remove the stale rule")
                    .with_rule(id),
                );
            }
            continue;
        };
        if !idx.has_source_files {
            continue;
        }
        let includes: Vec<CompiledGlob> = patterns.iter().map(|p| CompiledGlob::new(p, false)).collect();
        let excludes: Vec<CompiledGlob> = rule
            .rule
            .scope
            .exclude
            .iter()
            .map(|p| CompiledGlob::new(p, false))
            .collect();
        let matched = idx.files.iter().any(|f| {
            includes.iter().any(|inc| inc.matches(f)) && !excludes.iter().any(|exc| exc.matches(f))
        });
        if !matched {
            let pos = rule_scope_pos(&file.file, rule);
            let id = rule.rule.id.as_str();
            let verb = if patterns.len() == 1 { "matches" } else { "match" };
            out.push(
                Diagnostic::new(
                    Code::W108,
                    &file.file.path,
                    pos,
                    format!(
                        "rule `{id}` scope {} {verb} 0 files in this repository",
                        format_glob_list(&patterns)
                    ),
                )
                .with_hint("update `in:` / `after:` / `scope.paths` to match existing files, or remove the stale rule")
                .with_rule(id),
            );
        }
    }

    out
}

fn rule_scope_pos(file: &SkillFile, rule: &BlockRule) -> Pos {
    let line = rule_line(rule);
    if let Some(block) = file.blocks.iter().find(|b| b.open_line == line) {
        if let Some(entry) = block.first("in").or_else(|| block.first("after")) {
            return entry.value_pos;
        }
    }
    block_pos(file, rule)
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The text output with default options (enforceable W102s shown; prose-only
/// W102s collapsed into a summary line).
#[allow(dead_code)]
pub fn render_text(report: &LintReport) -> String {
    render_text_with_options(report, false)
}

/// The text output: per diagnostic `Diagnostic::headline()` and, when it
/// has one, `  hint: <hint>`; when `show_all_prose` is false, non-enforceable
/// W102 diagnostics are omitted and summarized; then one blank line and the
/// summary line.
pub fn render_text_with_options(report: &LintReport, show_all_prose: bool) -> String {
    let mut out = String::new();
    let mut printed = 0usize;
    let mut omitted_prose = 0usize;
    for d in &report.diagnostics {
        if !show_all_prose && d.code == Code::W102 && !report.is_enforceable_w102(d) {
            omitted_prose += 1;
            continue;
        }
        printed += 1;
        out.push_str(&d.headline());
        out.push('\n');
        if let Some(hint) = &d.hint {
            out.push_str("  hint: ");
            out.push_str(hint);
            out.push('\n');
        }
    }
    let s = &report.summary;
    if omitted_prose > 0 {
        if printed > 0 {
            out.push('\n');
        }
        out.push_str(&format!(
            "{} omitted; pass --all to list.\n",
            count(omitted_prose, "judgment claim", "judgment claims")
        ));
    } else if printed > 0 {
        out.push('\n');
    }
    if s.prose_claims > 0 {
        out.push_str(&format!(
            "Claim split: {} enforceable (deterministic hooks), {} prose/judgment (keep as prose; eval with `ratchet test --models`).\n",
            s.enforceable_claims, s.prose_claims,
        ));
    }
    let tokens_suffix = if s.always_loaded_tokens > 0 {
        format!(", ~{} always-loaded tokens", s.always_loaded_tokens)
    } else {
        String::new()
    };
    out.push_str(&format!(
        "{}, {} run, {}, {}{}.\n",
        count(s.rules, "rule", "rules"),
        count(s.examples, "example", "examples"),
        count(s.unchecked_claims, "unchecked claim", "unchecked claims"),
        count(s.stale_references, "stale reference", "stale references"),
        tokens_suffix,
    ));
    out
}

/// The `--json` output (pretty, trailing newline): `{"version": 1,
/// "diagnostics": [{"file", "line", "col", "code", "severity", "message",
/// "hint", "rule", ("enforceable" for W102)}], "summary": Summary}`.
pub fn render_json(report: &LintReport) -> String {
    let diagnostics: Vec<serde_json::Value> = report
        .diagnostics
        .iter()
        .map(|d| {
            let mut obj = serde_json::json!({
                "file": d.file,
                "line": d.line,
                "col": d.col,
                "code": d.code.as_str(),
                "severity": d.severity().as_str(),
                "message": d.message,
                "hint": d.hint,
                "rule": d.rule_id,
            });
            if d.code == Code::W102 {
                obj["enforceable"] = serde_json::json!(report.is_enforceable_w102(d));
            }
            obj
        })
        .collect();
    let value = serde_json::json!({ "version": 1, "diagnostics": diagnostics, "summary": report.summary });
    let mut text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_owned());
    text.push('\n');
    text
}

/// `EXIT_PROBLEMS` when there is an error, or a warning with `--strict`.
pub fn exit_status(report: &LintReport, strict: bool) -> i32 {
    let failing = report.summary.errors > 0 || (strict && report.summary.warnings > 0);
    if failing {
        EXIT_PROBLEMS
    } else {
        EXIT_CLEAN
    }
}

/// The one-line fix shown under a diagnostic when the check has nothing
/// more specific to say.
pub fn default_hint(code: Code) -> &'static str {
    match code {
        Code::E001 => "see docs/SKILL-FORMAT.md for the keys of a block",
        Code::E002 => "give one of the blocks its own `id:`",
        Code::E003 => "widen the rule or remove the example",
        Code::E004 => "narrow the rule or move the example to `bad:`",
        Code::E005 => "narrow one of the two rules, or drop the example if it should be denied",
        Code::E006 => "fix the YAML frontmatter syntax or add the missing required field",
        Code::W101 => "add one `ok:` and one `bad:` line; a rule without both cannot be promoted",
        Code::W102 => "add a ```rule block to this section, or mark it `<!-- ratchet: advice -->`",
        Code::W103 => "fix the name, or remove the reference",
        Code::W104 => "add a ```scenario block with `rule:` and `task:`",
        Code::W105 => "fix the path or remove the broken link/include",
        Code::W106 => "reconcile the conflicting guidance so every file agrees",
        Code::W107 => "keep this instruction in one file and reference it from the other to save context tokens",
        Code::W108 => "update the glob pattern to match existing files, or remove the dead rule",
    }
}

// ---------------------------------------------------------------------------
// Deterministic `ratchet lint --fix`
// ---------------------------------------------------------------------------

/// Result of applying strictly deterministic, zero-mangle lint fixes.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LintFixResult {
    pub files_modified: usize,
    pub fixes_applied: usize,
    pub details: Vec<String>,
}

fn resolve_fix_path(file: &str) -> Option<PathBuf> {
    let p = Path::new(file);
    if p.is_file() {
        return Some(p.to_path_buf());
    }
    if !p.is_absolute() {
        if let Ok(cwd) = std::env::current_dir() {
            if let Some(root) = paths::repo_root(&cwd) {
                let candidate = root.join(p);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn split_lines_preserving_eol(text: &str) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            if i > start && bytes[i - 1] == b'\r' {
                out.push((text[start..i - 1].to_owned(), "\r\n"));
            } else {
                out.push((text[start..i].to_owned(), "\n"));
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len() {
        out.push((text[start..].to_owned(), ""));
    }
    out
}

fn parse_did_you_mean(hint: &str) -> Option<&str> {
    hint.strip_prefix("did you mean `")?.strip_suffix("`?")
}

/// Extracts `(old_path, suggested_path, is_at_include)` for a W103 or W105
/// diagnostic when its hint proposes an ASCII case-only rename.
fn case_mismatch_candidate(d: &Diagnostic) -> Option<(&str, &str, bool)> {
    let suggested = parse_did_you_mean(d.hint.as_deref()?)?;
    let (old_path, is_at) = match d.code {
        Code::W103 => {
            let old = d.message.strip_prefix('`')?.strip_suffix("` does not exist")?;
            (old, false)
        }
        Code::W105 => {
            if let Some(rest) = d.message.strip_prefix("broken link `") {
                let clean = rest.strip_suffix("` does not exist")?;
                let path_part = clean.split(['#', '?']).next().unwrap_or(clean);
                (path_part, false)
            } else {
                let rest = d.message.strip_prefix("broken include `@")?;
                let tok = rest.strip_suffix("` does not exist")?;
                (tok, true)
            }
        }
        _ => return None,
    };
    if old_path != suggested && old_path.eq_ignore_ascii_case(suggested) {
        Some((old_path, suggested, is_at))
    } else {
        None
    }
}

/// Verifies that `suggested` resolves to an existing entry on disk and is the
/// unique ASCII case-insensitive match inside its parent directory.
fn is_unambiguous_case_target(file_path: &Path, suggested: &str) -> bool {
    let clean = suggested.trim_end_matches('/');
    let Some(file_dir) = file_path.parent() else { return false };
    let repo_root = paths::repo_root(file_dir);

    let mut bases: Vec<PathBuf> = Vec::new();
    let mut cur = Some(file_dir);
    while let Some(dir) = cur {
        bases.push(dir.to_path_buf());
        if repo_root.as_deref() == Some(dir) {
            break;
        }
        cur = dir.parent();
        if repo_root.is_none() {
            break;
        }
    }

    for base in bases {
        let candidate = base.join(clean);
        if candidate.symlink_metadata().is_err() {
            continue;
        }
        let Some(parent) = candidate.parent() else { return false };
        let Some(leaf) = candidate.file_name().and_then(|n| n.to_str()) else { return false };
        let Ok(entries) = std::fs::read_dir(parent) else { return false };
        let matches = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| name.eq_ignore_ascii_case(leaf))
            .count();
        return matches == 1;
    }
    false
}

fn byte_offset_for_col(line: &str, col_1based: u32) -> Option<usize> {
    let idx = col_1based.checked_sub(1)? as usize;
    line.char_indices().nth(idx).map(|(b, _)| b)
}

/// Applies strictly deterministic, zero-mangle fixes from `report`:
/// - W103 / W105 unambiguous ASCII case-mismatch path/link/include rewrites.
/// - E001 unread 4-space indented ```` ```rule ```` / ```` ```scenario ````
///   fence dedents (never inside a blockquote).
///
/// Writes modified files atomically via `ratchet_io::state::write_atomic`
/// unless `dry_run` is `true`.
#[allow(dead_code)]
pub fn apply_safe_fixes(report: &LintReport, dry_run: bool) -> Result<LintFixResult> {
    let mut by_file: BTreeMap<PathBuf, Vec<&Diagnostic>> = BTreeMap::new();
    for d in &report.diagnostics {
        if !matches!(d.code, Code::W103 | Code::W105 | Code::E001) {
            continue;
        }
        if let Some(resolved) = resolve_fix_path(&d.file) {
            by_file.entry(resolved).or_default().push(d);
        }
    }

    let mut result = LintFixResult::default();
    for (abs_path, diags) in by_file {
        let original = std::fs::read_to_string(&abs_path)
            .with_context(|| format!("failed to read {}", abs_path.display()))?;
        let mut lines = split_lines_preserving_eol(&original);

        // 1. Collect inline W103/W105 case-mismatch replacements.
        //    Tuple: (line_idx, byte_start, byte_len, replacement, detail)
        let mut inline_edits: Vec<(usize, usize, usize, String, String)> = Vec::new();
        // 2. Collect E001 indented fence dedents.
        //    Tuple: (open_idx, close_idx, indent_prefix, detail)
        let mut fence_edits: Vec<(usize, usize, String, String)> = Vec::new();

        for d in &diags {
            if let Some((old_path, suggested, is_at)) = case_mismatch_candidate(d) {
                let Some(line_idx) = (d.line as usize).checked_sub(1) else { continue };
                let Some((line_text, _)) = lines.get(line_idx) else { continue };
                if !is_unambiguous_case_target(&abs_path, suggested) {
                    continue;
                }
                let Some(mut byte_off) = byte_offset_for_col(line_text, d.col) else { continue };
                if is_at {
                    if !line_text[byte_off..].starts_with('@') {
                        continue;
                    }
                    byte_off += 1;
                } else if d.code == Code::W103
                    && line_text[byte_off..].starts_with("./")
                    && !old_path.starts_with("./")
                {
                    byte_off += 2;
                }
                if !line_text[byte_off..].starts_with(old_path) {
                    continue;
                }
                let detail = format!("{}:{}: `{old_path}` -> `{suggested}`", d.file, d.line);
                inline_edits.push((line_idx, byte_off, old_path.len(), suggested.to_owned(), detail));
            } else if d.code == Code::E001
                && d.message.starts_with("this ```")
                && d.message.contains("block is not read")
            {
                let Some(open_idx) = (d.line as usize).checked_sub(1) else { continue };
                let Some((open_line, _)) = lines.get(open_idx) else { continue };
                let trimmed = open_line.trim_start_matches([' ', '\t']);
                let indent = &open_line[..open_line.len() - trimmed.len()];
                // Only dedent plain whitespace-indented fences (>= 4 spaces or tab),
                // never fences inside blockquotes (`>`) or on list-marker lines (`- ```rule`).
                let is_indented = indent.len() >= 4 || indent.contains('\t');
                if !is_indented || trimmed.starts_with('>') {
                    continue;
                }
                let Some((ch, run, info)) = fence_marker(trimmed) else { continue };
                let Some(word) = info.split_whitespace().next().filter(|w| *w == RULE_INFO || *w == SCENARIO_INFO) else {
                    continue;
                };
                // Find the matching closing fence, aborting if any line is blockquoted or unclosed.
                let mut close_idx = None;
                let mut has_blockquote = false;
                for (idx, (body_line, _)) in lines.iter().enumerate().skip(open_idx + 1) {
                    let t = body_line.trim_start_matches([' ', '\t']);
                    if t.starts_with('>') {
                        has_blockquote = true;
                        break;
                    }
                    if let Some((c, n, rest)) = fence_marker(t) {
                        if c == ch && n >= run && rest.trim().is_empty() {
                            close_idx = Some(idx);
                            break;
                        }
                    }
                }
                if has_blockquote {
                    continue;
                }
                let Some(close_idx) = close_idx else { continue };
                let detail = format!("{}:{}: dedented ```{word} fence", d.file, d.line);
                fence_edits.push((open_idx, close_idx, indent.to_owned(), detail));
            }
        }

        if inline_edits.is_empty() && fence_edits.is_empty() {
            continue;
        }

        let mut file_details: Vec<(usize, String)> = Vec::new();

        // Apply inline edits right-to-left per line so byte offsets stay valid.
        inline_edits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        let mut last_applied: Option<(usize, usize)> = None; // (line_idx, start)
        for (line_idx, start, len, repl, detail) in inline_edits {
            if let Some((prev_line, prev_start)) = last_applied {
                if prev_line == line_idx && start + len > prev_start {
                    continue;
                }
            }
            lines[line_idx].0.replace_range(start..start + len, &repl);
            last_applied = Some((line_idx, start));
            file_details.push((line_idx, detail));
        }

        // Apply non-overlapping fence dedents.
        fence_edits.sort_by_key(|e| e.0);
        let mut last_close: Option<usize> = None;
        for (open_idx, close_idx, indent, detail) in fence_edits {
            if last_close.is_some_and(|c| open_idx <= c) {
                continue;
            }
            for (line, _) in &mut lines[open_idx..=close_idx] {
                if let Some(stripped) = line.strip_prefix(&indent) {
                    *line = stripped.to_owned();
                } else if line.trim().is_empty() {
                    line.clear();
                } else {
                    let strip_n = line
                        .bytes()
                        .take(indent.len())
                        .take_while(|b| *b == b' ' || *b == b'\t')
                        .count();
                    *line = line[strip_n..].to_owned();
                }
            }
            last_close = Some(close_idx);
            file_details.push((open_idx, detail));
        }

        if file_details.is_empty() {
            continue;
        }
        let mut updated = String::with_capacity(original.len());
        for (content, eol) in &lines {
            updated.push_str(content);
            updated.push_str(eol);
        }
        if updated == original {
            continue;
        }
        if !dry_run {
            ratchet_io::state::write_atomic(&abs_path, updated.as_bytes())
                .with_context(|| format!("failed to write {}", abs_path.display()))?;
        }
        file_details.sort_by_key(|(line_idx, _)| *line_idx);
        result.files_modified += 1;
        result.fixes_applied += file_details.len();
        result.details.extend(file_details.into_iter().map(|(_, d)| d));
    }

    Ok(result)
}

/// Turns enforceable `W102` prose claims in `report` into inline ```` ```rule ````
/// blocks (`level: shadow`) inserted safely at the end of each claim's section.
///
/// For each file with enforceable `W102` diagnostics:
/// - Matches each claim via `catalogue::match_enforceable_sentence` using the
///   repository's detected toolchain.
/// - Deduplicates rule IDs within the file (and against existing file / sidecar rules).
/// - Renders blocks with `ratchet_syntax::skill::render_rule_block` and inserts
///   them with `ratchet_syntax::skill::insert_rule_blocks`.
/// - Re-lints the resulting markdown in memory BEFORE writing; if any
///   `E001`–`E005` diagnostic appears, skips that file so user markdown is never
///   corrupted.
/// - Writes modified files atomically via `ratchet_io::state::write_atomic`
///   unless `dry_run` is `true`.
#[allow(dead_code)]
pub fn apply_rule_fixes(report: &LintReport, dry_run: bool) -> Result<LintFixResult> {
    let mut by_file: BTreeMap<PathBuf, (String, Vec<&Diagnostic>)> = BTreeMap::new();
    for d in &report.diagnostics {
        if !report.is_enforceable_w102(d) {
            continue;
        }
        if let Some(resolved) = resolve_fix_path(&d.file) {
            by_file
                .entry(resolved)
                .or_insert_with(|| (d.file.clone(), Vec::new()))
                .1
                .push(d);
        }
    }

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut toolchains: BTreeMap<PathBuf, Toolchain> = BTreeMap::new();
    let mut sidecars: BTreeMap<PathBuf, Vec<Rule>> = BTreeMap::new();
    let mut result = LintFixResult::default();

    for (abs_path, (display, mut diags)) in by_file {
        let original = std::fs::read_to_string(&abs_path)
            .with_context(|| format!("failed to read {}", abs_path.display()))?;
        let raw_root = abs_path.parent().and_then(paths::repo_root);
        let rel = raw_root
            .as_deref()
            .and_then(|r| paths::repo_relative(r, &cwd, &abs_path.to_string_lossy()));
        let root = if rel.is_some() { raw_root } else { None };

        let tc = match &root {
            Some(r) => toolchains
                .entry(r.clone())
                .or_insert_with(|| detect::detect_toolchain(r))
                .clone(),
            None => Toolchain {
                package_manager: None,
                lockfile: None,
                test_command: None,
                language: Language::Unknown,
                migration_dirs: Vec::new(),
            },
        };
        let sidecar: Vec<Rule> = match &root {
            Some(r) => sidecars
                .entry(r.clone())
                .or_insert_with(|| {
                    plan_io::load_sidecar(r)
                        .ok()
                        .flatten()
                        .map(|loaded| loaded.plan.rules)
                        .unwrap_or_default()
                })
                .clone(),
            None => Vec::new(),
        };

        let parsed = skill::parse_skill_file(&display, &original);
        let existing_compiled = skill::compile_file(&parsed);
        let mut used_ids: BTreeSet<String> = existing_compiled
            .rules
            .iter()
            .map(|r| r.rule.id.clone())
            .chain(sidecar.iter().map(|r| r.id.clone()))
            .collect();
        let covered_sections: BTreeSet<usize> = parsed
            .blocks
            .iter()
            .filter(|b| b.kind == BlockKind::Rule)
            .map(|b| b.section)
            .collect();

        let visible = visible_prose(&parsed);
        let prose_by_line: BTreeMap<u32, &ProseLine> = visible
            .iter()
            .filter_map(|v| match v {
                Visible::Prose(line) => Some((line.line, *line)),
                Visible::FenceOpen(_, _) => None,
            })
            .collect();

        diags.sort_by_key(|d| (d.line, d.col));
        let mut insertions: Vec<(u32, String)> = Vec::new();
        let mut file_details: Vec<String> = Vec::new();

        for d in diags {
            let Some(prose_line) = prose_by_line.get(&d.line).copied() else { continue };
            if covered_sections.contains(&prose_line.section) {
                continue;
            }
            let mut from = 0usize;
            let mut matched_proposal = None;
            let mut fallback_proposal = None;
            for sentence in guidance::split_sentences(&display, &prose_line.text) {
                let Some(found) = prose_line.text[from..].find(&sentence.text) else { continue };
                let start = from + found;
                from = start + sentence.text.len();
                let masked = mask_code(&sentence.text);
                let Some((at, _)) = find_absolute(&masked) else { continue };
                let col = col_at(&prose_line.text, start + at);
                if col == d.col {
                    matched_proposal = catalogue::match_enforceable_sentence(&display, d.line, &sentence.text, &tc);
                    break;
                }
                if fallback_proposal.is_none() {
                    fallback_proposal = catalogue::match_enforceable_sentence(&display, d.line, &sentence.text, &tc);
                }
            }
            let Some(prop) = matched_proposal.or(fallback_proposal) else { continue };
            let mut rule = prop.rule;
            rule.level = if rule.is_supported() && rule.tests.has_both_polarities() {
                rule.max_level.unwrap_or(Level::Enforce)
            } else {
                Level::Shadow
            };
            if !used_ids.insert(rule.id.clone()) {
                continue;
            }
            let heading_slug = parsed
                .heading_of(prose_line.section)
                .map(|h| h.slug.as_str())
                .filter(|s| !s.is_empty());
            let block = skill::render_rule_block(&rule, heading_slug);
            file_details.push(format!("{}:{}: inserted rule `{}`", display, d.line, rule.id));
            insertions.push((d.line, block));
        }

        if insertions.is_empty() {
            continue;
        }

        let Ok(updated) = skill::insert_rule_blocks(&original, &insertions) else {
            continue;
        };
        if updated == original {
            continue;
        }

        // Re-lint the resulting markdown in memory BEFORE writing; if any
        // E001–E005 diagnostic appears, skip this file so we never corrupt it.
        let check_lf = LintFile::new(&display, &updated, root.clone(), rel.clone());
        let mut check_input = LintInput { files: vec![check_lf], sidecars: BTreeMap::new() };
        if let Some(r) = &root {
            if !sidecar.is_empty() {
                check_input.sidecars.insert(r.clone(), sidecar.clone());
            }
        }
        let recheck = lint(&check_input, &DiskFacts, false);
        let has_errors = recheck.diagnostics.iter().any(|d| d.severity() == Severity::Error);
        if has_errors {
            continue;
        }

        if !dry_run {
            ratchet_io::state::write_atomic(&abs_path, updated.as_bytes())
                .with_context(|| format!("failed to write {}", abs_path.display()))?;
        }
        result.files_modified += 1;
        result.fixes_applied += file_details.len();
        result.details.extend(file_details);
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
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
        LintInput { files, sidecars: BTreeMap::new() }
    }

    fn with_sidecar(files: Vec<LintFile>, checks: &str) -> LintInput {
        let plan = ratchet_syntax::checks::parse_checks(checks.as_bytes()).unwrap_or_else(|e| panic!("{e:?}")).plan;
        LintInput { files, sidecars: BTreeMap::from([(PathBuf::from(ROOT), plan.rules)]) }
    }

    fn run_lint(input: &LintInput) -> LintReport {
        lint(input, &repo(), false)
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
                "CLAUDE.md",
                "GEMINI.md",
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
        let report = lint(&input(vec![lf]), &DiskFacts, false);

        // Dry run reports fixes without modifying disk.
        let dry = apply_safe_fixes(&report, true).unwrap();
        assert_eq!(dry.files_modified, 1, "{dry:?}");
        assert_eq!(dry.fixes_applied, 4, "{dry:?}");
        assert_eq!(std::fs::read_to_string(&claude_path).unwrap(), original);

        // Real run writes atomically and preserves the blockquote fence.
        let real = apply_safe_fixes(&report, false).unwrap();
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
        let report = lint(&input(vec![lf]), &DiskFacts, false);
        assert_eq!(report.summary.enforceable_claims, 4, "{report:?}");

        // Dry run reports deduplicated insertions without modifying disk.
        let dry = apply_rule_fixes(&report, true).unwrap();
        assert_eq!(dry.files_modified, 1, "{dry:?}");
        // `no-force-push` is deduplicated across sections -> 3 distinct rules inserted.
        assert_eq!(dry.fixes_applied, 3, "{dry:?}");
        assert_eq!(std::fs::read_to_string(&claude_path).unwrap(), original);

        // Real run writes valid inline ```rule blocks atomically.
        let real = apply_rule_fixes(&report, false).unwrap();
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
        let s_rep = lint(&input(vec![s_lf]), &DiskFacts, false);
        assert_eq!(s_rep.summary.enforceable_claims, 2, "{s_rep:?}");
        let s_fix = apply_rule_fixes(&s_rep, false).unwrap();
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
        let report = lint(&input(vec![lf]), &DiskFacts, false);
        assert_eq!(report.summary.enforceable_claims, 1);

        let res = apply_rule_fixes(&report, false).unwrap();
        assert_eq!(res.files_modified, 0, "{res:?}");
        assert_eq!(res.fixes_applied, 0, "{res:?}");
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
}
