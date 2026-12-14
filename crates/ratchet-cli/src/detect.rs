//! Read-only detection for `ratchet init`: guidance files and the toolchain.
//! No network, nothing outside the repo, deterministic (sorted) results.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Directories never descended into.
const SKIP_DIRS: [&str; 14] = [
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

/// Hidden directories that may hold guidance across all 9 harnesses.
const HIDDEN_OK: [&str; 11] = [
    ".claude",
    ".agents",
    ".agent",
    ".cursor",
    ".github",
    ".windsurf",
    ".clinerules",
    ".gemini",
    ".amp",
    ".codex",
    ".opencode",
];

const MAX_DEPTH: usize = 8;
const MAX_ENTRIES: usize = 50_000;
/// Guidance files larger than this are skipped.
pub const MAX_GUIDANCE_BYTES: u64 = 512 * 1024;

/// What kind of guidance a file is (used for the summary line).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuidanceKind {
    AgentsMd,
    ClaudeMd,
    GeminiMd,
    Skill,
    ClaudeRule,
    AgentsRule,
    CursorRule,
    CopilotRule,
    ClineRule,
    WindsurfRule,
    AmpRule,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GuidanceFile {
    /// Repo-relative path with `/` separators.
    pub path: String,
    pub kind: GuidanceKind,
}

/// Classifies a repo-relative path as a guidance file, delegating eligibility
/// to `ratchet_io::skills::classify_guidance` (the single source of truth
/// across all 9 harnesses).
pub fn classify_guidance(path: &str) -> Option<GuidanceKind> {
    ratchet_io::skills::classify_guidance(path)?;
    let path = path.trim_start_matches("./");
    let name = path.rsplit('/').next().unwrap_or(path);
    let dir = &path[..path.len() - name.len()];
    let dir = dir.trim_end_matches('/');
    let under = |marker: &str| {
        dir == marker
            || dir.starts_with(&format!("{marker}/"))
            || dir.contains(&format!("/{marker}/"))
            || dir.ends_with(&format!("/{marker}"))
    };

    if name == "SKILL.md" {
        return Some(GuidanceKind::Skill);
    }
    if name == "CLAUDE.md" || name == "CLAUDE.local.md" {
        return Some(GuidanceKind::ClaudeMd);
    }
    if name == "AGENTS.md" || name == "AGENT.md" || name == "AGENTS.override.md" {
        return Some(GuidanceKind::AgentsMd);
    }
    if name == "GEMINI.md" {
        return Some(GuidanceKind::GeminiMd);
    }
    if under(".claude/rules") {
        return Some(GuidanceKind::ClaudeRule);
    }
    if under(".agents/rules") || under(".agent/rules") {
        return Some(GuidanceKind::AgentsRule);
    }
    if path == ".cursorrules" || under(".cursor/rules") {
        return Some(GuidanceKind::CursorRule);
    }
    if path == ".github/copilot-instructions.md" || under(".github/instructions") {
        return Some(GuidanceKind::CopilotRule);
    }
    if path == ".clinerules" || under(".clinerules") {
        return Some(GuidanceKind::ClineRule);
    }
    if path == ".windsurfrules" || under(".windsurf/rules") {
        return Some(GuidanceKind::WindsurfRule);
    }
    if under(".amp/rules") {
        return Some(GuidanceKind::AmpRule);
    }
    Some(GuidanceKind::AgentsRule)
}

/// Finds guidance files under `root`, sorted by path. Symlinks are not
/// followed.
pub fn find_guidance(root: &Path) -> Vec<GuidanceFile> {
    let mut out = BTreeSet::new();
    let mut budget = WalkBudget::of(MAX_ENTRIES);

    let top_dirs = scan_guidance_dir(root, "", 0, &mut budget, &mut out);

    // Expand depth 1 -> depth 2 work items so large monorepos load-balance
    // cleanly across workers.
    let mut work_items: Vec<String> = Vec::new();
    for top in top_dirs {
        if !budget.left() {
            break;
        }
        let children = scan_guidance_dir(root, &top, 1, &mut budget, &mut out);
        for child in children {
            work_items.push(format!("{top}/{child}"));
        }
    }
    if work_items.is_empty() || !budget.left() {
        return out.into_iter().collect();
    }

    let max_workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    if max_workers <= 1 || work_items.len() < 8 {
        for rel in work_items {
            if !budget.left() {
                break;
            }
            walk(root, &rel, 2, &mut budget, &mut out);
        }
        return out.into_iter().collect();
    }

    let worker_count = max_workers.min(work_items.len());
    let shared_budget = AtomicUsize::new(budget.local);
    let next_idx = AtomicUsize::new(0);
    let results: Vec<BTreeSet<GuidanceFile>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let work = &work_items;
            let shared_budget = &shared_budget;
            let next_idx = &next_idx;
            handles.push(s.spawn(move || {
                let mut local_out = BTreeSet::new();
                let mut budget = WalkBudget::sharing(shared_budget);
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(rel) = work.get(idx) else { break };
                    if !budget.left() {
                        break;
                    }
                    walk(root, rel, 2, &mut budget, &mut local_out);
                }
                local_out
            }));
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    for local in results {
        out.extend(local);
    }
    out.into_iter().collect()
}

/// The directory entries a walk may still read.
///
/// A worker of the parallel walk holds a part of a count it shares with
/// the other workers, and draws the next part when its own is used up. A
/// directory is cut short only when the whole count is spent: a part that
/// runs out in the middle of a directory is not the end of the walk.
struct WalkBudget<'a> {
    local: usize,
    shared: Option<&'a AtomicUsize>,
}

impl<'a> WalkBudget<'a> {
    /// How much a worker draws from the shared count at a time.
    const CHUNK: usize = 256;

    fn of(entries: usize) -> Self {
        WalkBudget { local: entries, shared: None }
    }

    fn sharing(shared: &'a AtomicUsize) -> Self {
        WalkBudget { local: 0, shared: Some(shared) }
    }

    /// Whether an entry is left, drawing on the shared count if need be.
    fn left(&mut self) -> bool {
        if self.local > 0 {
            return true;
        }
        let Some(shared) = self.shared else { return false };
        let mut cur = shared.load(Ordering::Relaxed);
        while cur > 0 {
            let take = cur.min(Self::CHUNK);
            match shared.compare_exchange_weak(cur, cur - take, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => {
                    self.local = take;
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
        false
    }

    /// Counts one entry. False when none is left.
    fn take(&mut self) -> bool {
        if !self.left() {
            return false;
        }
        self.local -= 1;
        true
    }
}

fn scan_guidance_dir(
    root: &Path,
    rel: &str,
    depth: usize,
    budget: &mut WalkBudget<'_>,
    out: &mut BTreeSet<GuidanceFile>,
) -> Vec<String> {
    if depth > MAX_DEPTH {
        return Vec::new();
    }
    let dir = if rel.is_empty() { root.to_path_buf() } else { root.join(rel) };
    let Ok(read) = fs::read_dir(&dir) else { return Vec::new() };
    let mut entries: Vec<(String, fs::FileType)> = read
        .filter_map(|e| e.ok())
        .filter_map(|e| Some((e.file_name().to_str()?.to_string(), e.file_type().ok()?)))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut subdirs = Vec::new();
    for (name, ty) in entries {
        if !budget.take() {
            break;
        }
        let path = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
        if ty.is_symlink() {
            continue;
        }
        if ty.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            if name.starts_with('.') && !HIDDEN_OK.contains(&name.as_str()) {
                continue;
            }
            if depth < MAX_DEPTH {
                subdirs.push(name);
            }
        } else if ty.is_file() {
            if let Some(kind) = classify_guidance(&path) {
                let small = fs::metadata(root.join(&path)).map(|m| m.len() <= MAX_GUIDANCE_BYTES).unwrap_or(false);
                if small {
                    out.insert(GuidanceFile { path, kind });
                }
            }
        }
    }
    subdirs
}

fn walk(root: &Path, rel: &str, depth: usize, budget: &mut WalkBudget<'_>, out: &mut BTreeSet<GuidanceFile>) {
    let subdirs = scan_guidance_dir(root, rel, depth, budget, out);
    for name in subdirs {
        if !budget.left() {
            break;
        }
        let path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        walk(root, &path, depth + 1, budget, out);
    }
}

/// `AGENTS.md, CLAUDE.md, 3 skills, 1 cursor rule` for the summary line.
pub fn describe_guidance(files: &[GuidanceFile]) -> String {
    let count = |k: GuidanceKind| files.iter().filter(|f| f.kind == k).count();
    let mut parts: Vec<String> = Vec::new();
    for (kind, single_name, noun) in [
        (GuidanceKind::AgentsMd, "AGENTS.md", "AGENTS.md files"),
        (GuidanceKind::ClaudeMd, "CLAUDE.md", "CLAUDE.md files"),
        (GuidanceKind::GeminiMd, "GEMINI.md", "GEMINI.md files"),
    ] {
        match count(kind) {
            0 => {}
            1 => parts.push(single_name.to_string()),
            n => parts.push(format!("{n} {noun}")),
        }
    }
    for (kind, one, many) in [
        (GuidanceKind::Skill, "skill", "skills"),
        (GuidanceKind::ClaudeRule, "claude rule", "claude rules"),
        (GuidanceKind::AgentsRule, "agent rule", "agent rules"),
        (GuidanceKind::CursorRule, "cursor rule", "cursor rules"),
        (GuidanceKind::CopilotRule, "copilot rule", "copilot rules"),
        (GuidanceKind::ClineRule, "cline rule", "cline rules"),
        (GuidanceKind::WindsurfRule, "windsurf rule", "windsurf rules"),
        (GuidanceKind::AmpRule, "amp rule", "amp rules"),
    ] {
        match count(kind) {
            0 => {}
            1 => parts.push(format!("1 {one}")),
            n => parts.push(format!("{n} {many}")),
        }
    }
    parts.join(", ")
}

/// Main language of the repo, as far as the templates care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Node,
    Rust,
    Python,
    Go,
    Java,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolchain {
    /// From the lockfile: pnpm, yarn, bun, npm, uv, poetry, cargo.
    pub package_manager: Option<String>,
    /// The lockfile that decided it (repo-relative).
    pub lockfile: Option<String>,
    /// The test-command family head, e.g. `pnpm test`.
    pub test_command: Option<String>,
    /// The test runner that `test_command` runs, when package.json's
    /// `test` script says (`jest`, `vitest`, `mocha`, `ava`, `node --test`):
    /// a sentence that names it names the detected command.
    pub test_runner: Option<String>,
    pub language: Language,
    /// Directories named `migrations` (repo-relative, sorted, at most 8).
    pub migration_dirs: Vec<String>,
}

/// Lockfile -> package manager, in priority order.
pub const LOCKFILES: [(&str, &str); 8] = [
    ("pnpm-lock.yaml", "pnpm"),
    ("yarn.lock", "yarn"),
    ("bun.lockb", "bun"),
    ("bun.lock", "bun"),
    ("package-lock.json", "npm"),
    ("uv.lock", "uv"),
    ("poetry.lock", "poetry"),
    ("Cargo.lock", "cargo"),
];

/// The JS package managers whose lockfiles `exists` finds, each once, in
/// `LOCKFILES` order.
fn js_lockfile_managers(exists: &dyn Fn(&str) -> bool) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for (file, pm) in LOCKFILES {
        if ["pnpm", "yarn", "bun", "npm"].contains(&pm) && !out.contains(&pm) && exists(file) {
            out.push(pm);
        }
    }
    out
}

/// Lockfiles of two JS package managers (a stale `package-lock.json` next
/// to `bun.lockb`) say nothing about which one the repository uses: the
/// `packageManager` field of package.json decides, and without one no
/// manager is detected. `lockfile` then stays the first one found, so that
/// a template can tell this from a repository with no lockfile
/// ([`js_lockfiles_disagree`]).
pub(crate) fn settle_js_lockfiles(
    exists: &dyn Fn(&str) -> bool,
    rel: &dyn Fn(&str) -> String,
    package_json: Option<&serde_json::Value>,
    package_manager: &mut Option<String>,
    lockfile: &mut Option<String>,
) {
    let managers = js_lockfile_managers(exists);
    if managers.len() < 2 {
        return;
    }
    let field = package_json
        .and_then(|v| v.get("packageManager"))
        .and_then(|v| v.as_str())
        .and_then(|s| s.split('@').next())
        .and_then(|name| ["pnpm", "yarn", "bun", "npm"].into_iter().find(|pm| *pm == name));
    match field {
        Some(pm) => {
            *package_manager = Some(pm.to_string());
            *lockfile = LOCKFILES.iter().find(|(f, m)| *m == pm && exists(f)).map(|(f, _)| rel(f));
        }
        None => *package_manager = None,
    }
}

/// Does `tc` have a JS lockfile that is not its package manager's: two
/// lockfiles of different managers and no `packageManager` field?
pub fn js_lockfiles_disagree(tc: &Toolchain) -> bool {
    let Some(lockfile) = tc.lockfile.as_deref() else { return false };
    let name = lockfile.rsplit('/').next().unwrap_or(lockfile);
    LOCKFILES
        .iter()
        .find(|(f, m)| *f == name && ["pnpm", "yarn", "bun", "npm"].contains(m))
        .is_some_and(|(_, m)| tc.package_manager.as_deref() != Some(*m))
}

fn read_small(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn makefile_has_test_target(dir: &Path) -> bool {
    for makefile in ["Makefile", "makefile", "GNUmakefile"] {
        if let Some(text) = read_small(&dir.join(makefile)) {
            if text.lines().any(|l| {
                let t = l.trim_start();
                if t.starts_with('#') || l.starts_with('\t') {
                    return false;
                }
                let Some((head, after)) = t.split_once(':') else { return false };
                if after.starts_with('=') || head.contains('=') {
                    return false;
                }
                head.split_whitespace().any(|w| w == "test")
            }) {
                return true;
            }
        }
    }
    false
}

struct DirProbe {
    package_manager: Option<String>,
    lockfile: Option<String>,
    test_command: Option<String>,
    test_runner: Option<String>,
    language: Language,
}

/// The JavaScript test runners a `test` script can name, and a sentence
/// with them: what [`test_script_runner`] gives.
const SCRIPT_RUNNERS: [&str; 4] = ["jest", "vitest", "mocha", "ava"];

/// The test runner a package.json `test` script runs: its first command's
/// program after `VAR=value` words and the wrappers that run a package's
/// binary (`npx`, `bunx`, `pnpm exec`, `yarn`, ...), when that is one of
/// [`SCRIPT_RUNNERS`] or `node --test`. `jest --coverage` is `jest`,
/// `pnpm exec vitest run` is `vitest`, `tsc && jest` is none.
pub(crate) fn test_script_runner(script: &str) -> Option<String> {
    let mut words = script.split_whitespace().skip_while(|w| {
        w.split_once('=').is_some_and(|(name, _)| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    });
    let mut first = words.next()?;
    loop {
        let skip = match first {
            "npx" | "bunx" | "yarn" => 0,
            "pnpm" | "npm" | "bun" => match words.clone().next() {
                Some("exec" | "dlx" | "x") => 1,
                _ => return None,
            },
            _ => break,
        };
        for _ in 0..skip {
            words.next();
        }
        // `yarn exec jest`, `yarn dlx jest`.
        first = match words.next()? {
            "exec" | "dlx" if first == "yarn" => words.next()?,
            next => next,
        };
    }
    let program = first.rsplit('/').next().unwrap_or(first);
    if program == "node" {
        return words.any(|w| w == "--test").then(|| "node --test".to_string());
    }
    SCRIPT_RUNNERS.contains(&program).then(|| program.to_string())
}

fn probe_dir(dir: &Path, rel_prefix: &str) -> DirProbe {
    let exists = |p: &str| dir.join(p).is_file();
    let rel = |p: &str| {
        if rel_prefix.is_empty() {
            p.to_string()
        } else {
            format!("{rel_prefix}/{p}")
        }
    };

    let mut package_manager = None;
    let mut lockfile = None;
    for (file, pm) in LOCKFILES {
        if exists(file) {
            package_manager = Some(pm.to_string());
            lockfile = Some(rel(file));
            break;
        }
    }

    let package_json = read_small(&dir.join("package.json")).and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
    settle_js_lockfiles(&exists, &rel, package_json.as_ref(), &mut package_manager, &mut lockfile);
    let js_conflict = lockfile.is_some() && package_manager.is_none();
    if package_manager.is_none() && !js_conflict {
        // `"packageManager": "pnpm@9.1.0"` is as good as a lockfile.
        if let Some(pm) = package_json
            .as_ref()
            .and_then(|v| v.get("packageManager"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.split('@').next())
        {
            if ["pnpm", "yarn", "bun", "npm"].contains(&pm) {
                package_manager = Some(pm.to_string());
            }
        }
    }
    if package_manager.is_none() && !js_conflict && exists("Cargo.toml") {
        package_manager = Some("cargo".to_string());
    }

    let has_gradle = exists("build.gradle") || exists("build.gradle.kts");
    let has_maven = exists("pom.xml");

    let language = if package_json.is_some() {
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
    let mut test_runner = None;
    if let Some(script) = package_json
        .as_ref()
        .and_then(|v| v.get("scripts"))
        .and_then(|s| s.get("test"))
        .and_then(|t| t.as_str())
    {
        if !script.trim().is_empty() && !script.contains("no test specified") {
            let pm = package_manager
                .as_deref()
                .filter(|pm| matches!(*pm, "pnpm" | "yarn" | "bun" | "npm"))
                .unwrap_or("npm");
            test_command = Some(format!("{pm} test"));
            test_runner = test_script_runner(script);
        }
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
    if test_command.is_none() && makefile_has_test_target(dir) {
        test_command = Some("make test".to_string());
    }

    DirProbe { package_manager, lockfile, test_command, test_runner, language }
}

/// Scans up to 2 levels of immediate subdirectories (sorted) to detect a
/// workspace or sub-package toolchain when the repo root has no manifest.
fn probe_subpackages(root: &Path) -> Option<DirProbe> {
    let mut subdirs: Vec<(PathBuf, String)> = Vec::new();
    let collect_children = |parent: &Path, prefix: &str, out: &mut Vec<(PathBuf, String)>| {
        let Ok(read) = fs::read_dir(parent) else { return };
        let mut names: Vec<String> = read
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir() && !t.is_symlink()).unwrap_or(false))
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| !n.starts_with('.') && !SKIP_DIRS.contains(&n.as_str()))
            .collect();
        names.sort();
        for name in names {
            let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            out.push((parent.join(&name), rel));
        }
    };

    let mut level1 = Vec::new();
    collect_children(root, "", &mut level1);
    for (p, rel) in &level1 {
        subdirs.push((p.clone(), rel.clone()));
    }
    for (p, rel) in &level1 {
        collect_children(p, rel, &mut subdirs);
    }

    for (dir, rel) in subdirs {
        let probe = probe_dir(&dir, &rel);
        if probe.language != Language::Unknown {
            return Some(probe);
        }
    }
    None
}

/// Detects the toolchain from files at the repo root (falling back to
/// 2-level sub-package manifests when the root has none), without walking
/// the repository for `migrations/` directories.
pub fn detect_toolchain_fast(root: &Path) -> Toolchain {
    let mut probe = probe_dir(root, "");
    if probe.language == Language::Unknown {
        if let Some(sub) = probe_subpackages(root) {
            probe.language = sub.language;
            if probe.package_manager.is_none() {
                probe.package_manager = sub.package_manager;
            }
            if probe.lockfile.is_none() {
                probe.lockfile = sub.lockfile;
            }
            if probe.test_command.is_none() {
                probe.test_command = sub.test_command;
                probe.test_runner = sub.test_runner;
            }
        }
    }

    Toolchain {
        package_manager: probe.package_manager,
        lockfile: probe.lockfile,
        test_command: probe.test_command,
        test_runner: probe.test_runner,
        language: probe.language,
        migration_dirs: Vec::new(),
    }
}

/// Detects the toolchain from files at the repo root, falling back to
/// workspace/sub-package manifests when the root has none.
pub fn detect_toolchain(root: &Path) -> Toolchain {
    let mut tc = detect_toolchain_fast(root);
    tc.migration_dirs = find_migration_dirs(root);
    tc
}

/// Finds up to 8 directories named `migrations` under `root` (pruning test,
/// fixture, example, and build trees).
pub fn find_migration_dirs_for(root: &Path) -> Vec<String> {
    find_migration_dirs(root)
}

/// Extra non-production directories pruned when scanning for DB migration dirs.
const MIGRATION_PRUNE_DIRS: [&str; 12] = [
    "test",
    "tests",
    "examples",
    "example",
    "fixtures",
    "__fixtures__",
    "testdata",
    "evals",
    "bench",
    "docs",
    ".turbo",
    "coverage",
];

fn find_migration_dirs(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut budget = 20_000usize;
    migration_walk(root, "", 0, &mut budget, &mut out);
    out.sort();
    out.truncate(8);
    out
}

fn migration_walk(root: &Path, rel: &str, depth: usize, budget: &mut usize, out: &mut Vec<String>) {
    let dir = if rel.is_empty() { root.to_path_buf() } else { root.join(rel) };
    let Ok(read) = fs::read_dir(&dir) else { return };
    let mut names: Vec<String> = read
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();
    for name in names {
        if *budget == 0 || out.len() >= 8 {
            return;
        }
        *budget -= 1;
        if name.starts_with('.')
            || SKIP_DIRS.contains(&name.as_str())
            || MIGRATION_PRUNE_DIRS.contains(&name.as_str())
        {
            continue;
        }
        let path = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
        if name == "migrations" {
            // A skill that is about migrations (`skills/migrations/SKILL.md`)
            // is not a directory of them.
            if !root.join(&path).join("SKILL.md").is_file() {
                out.push(path);
            }
        } else if depth < 5 {
            migration_walk(root, &path, depth + 1, budget, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ratchet-cli-detect-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    #[test]
    fn classifies_guidance_paths() {
        use GuidanceKind::*;
        let cases = [
            (".claude/skills/ts/SKILL.md", Some(Skill)),
            (".agents/skills/x/SKILL.md", Some(Skill)),
            (".codex/skills/x/SKILL.md", Some(Skill)),
            (".gemini/skills/x/SKILL.md", Some(Skill)),
            (".amp/skills/x/SKILL.md", Some(Skill)),
            (".opencode/skills/x/SKILL.md", Some(Skill)),
            ("skills/pdf/SKILL.md", Some(Skill)),
            ("docs/SKILL.md", None),
            ("CLAUDE.md", Some(ClaudeMd)),
            ("CLAUDE.local.md", Some(ClaudeMd)),
            (".claude/CLAUDE.md", Some(ClaudeMd)),
            ("packages/api/CLAUDE.md", Some(ClaudeMd)),
            ("AGENTS.md", Some(AgentsMd)),
            ("AGENT.md", Some(AgentsMd)),
            ("AGENTS.override.md", Some(AgentsMd)),
            ("GEMINI.md", Some(GeminiMd)),
            (".gemini/GEMINI.md", Some(GeminiMd)),
            ("packages/api/GEMINI.md", Some(GeminiMd)),
            (".claude/rules/testing.md", Some(ClaudeRule)),
            ("apps/web/.claude/rules/a.md", Some(ClaudeRule)),
            (".agents/rules/security.md", Some(AgentsRule)),
            ("apps/web/.agents/rules/b.md", Some(AgentsRule)),
            (".cursorrules", Some(CursorRule)),
            (".cursor/rules/style.mdc", Some(CursorRule)),
            (".github/copilot-instructions.md", Some(CopilotRule)),
            (".github/instructions/ts.instructions.md", Some(CopilotRule)),
            (".github/instructions/nested/py.instructions.md", Some(CopilotRule)),
            (".clinerules", Some(ClineRule)),
            (".clinerules/sub/rule.md", Some(ClineRule)),
            (".windsurfrules", Some(WindsurfRule)),
            (".windsurf/rules/sub/style.md", Some(WindsurfRule)),
            (".amp/rules/sub/style.md", Some(AmpRule)),
            ("README.md", None),
            (".claude/settings.json", None),
        ];
        for (path, want) in cases {
            assert_eq!(classify_guidance(path), want, "{path}");
        }
    }

    #[test]
    fn finds_guidance_sorted_and_skips_vendored() {
        let root = tmp("guidance");
        write(&root, "CLAUDE.md", "x");
        write(&root, "AGENTS.md", "x");
        write(&root, ".claude/skills/b/SKILL.md", "x");
        write(&root, ".claude/skills/a/SKILL.md", "x");
        write(&root, "node_modules/pkg/AGENTS.md", "x");
        write(&root, ".cache/CLAUDE.md", "x");
        write(&root, "pkg/api/CLAUDE.md", "x");
        let found: Vec<String> = find_guidance(&root).into_iter().map(|f| f.path).collect();
        assert_eq!(
            found,
            [".claude/skills/a/SKILL.md", ".claude/skills/b/SKILL.md", "AGENTS.md", "CLAUDE.md", "pkg/api/CLAUDE.md"]
        );
        assert_eq!(describe_guidance(&find_guidance(&root)), "AGENTS.md, 2 CLAUDE.md files, 2 skills");
        let _ = fs::remove_dir_all(root);
    }

    /// The runner a `test` script runs, behind the wrappers that run a
    /// package's binary; a script that starts with something else has none.
    #[test]
    fn test_script_runner_names_the_runner_the_script_runs() {
        for (script, want) in [
            ("jest", Some("jest")),
            ("jest --coverage", Some("jest")),
            ("vitest run", Some("vitest")),
            ("npx jest", Some("jest")),
            ("bunx vitest run", Some("vitest")),
            ("pnpm exec vitest", Some("vitest")),
            ("pnpm dlx vitest", Some("vitest")),
            ("npm exec mocha", Some("mocha")),
            ("yarn jest", Some("jest")),
            ("yarn exec ava", Some("ava")),
            ("NODE_ENV=test jest --ci", Some("jest")),
            ("./node_modules/.bin/mocha test/", Some("mocha")),
            ("node --test", Some("node --test")),
            ("node --experimental-strip-types --test test/", Some("node --test")),
            ("node test/run.js", None),
            ("tsc && jest", None),
            ("npm run lint && jest", None),
            ("pnpm vitest", None),
            ("cross-env NODE_ENV=test jest", None),
            ("echo ok", None),
            ("", None),
        ] {
            assert_eq!(test_script_runner(script).as_deref(), want, "{script:?}");
        }
        let root = tmp("runner");
        write(&root, "package.json", r#"{"scripts":{"test":"npx jest --ci"}}"#);
        write(&root, "package-lock.json", "{}");
        let t = detect_toolchain(&root);
        assert_eq!((t.test_command.as_deref(), t.test_runner.as_deref()), (Some("npm test"), Some("jest")));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn detects_pnpm_and_test_script() {
        let root = tmp("pnpm");
        write(&root, "pnpm-lock.yaml", "");
        write(&root, "package.json", r#"{"scripts":{"test":"vitest run"}}"#);
        write(&root, "services/api/migrations/0001.sql", "");
        let t = detect_toolchain(&root);
        assert_eq!(t.package_manager.as_deref(), Some("pnpm"));
        assert_eq!(t.lockfile.as_deref(), Some("pnpm-lock.yaml"));
        assert_eq!(t.test_command.as_deref(), Some("pnpm test"));
        assert_eq!(t.language, Language::Node);
        assert_eq!(t.migration_dirs, ["services/api/migrations"]);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn detects_cargo_python_and_make() {
        let root = tmp("cargo");
        write(&root, "Cargo.toml", "[package]");
        let t = detect_toolchain(&root);
        assert_eq!(t.package_manager.as_deref(), Some("cargo"));
        assert_eq!(t.test_command.as_deref(), Some("cargo test"));
        assert_eq!(t.language, Language::Rust);
        let _ = fs::remove_dir_all(root);

        let root = tmp("py");
        write(&root, "pyproject.toml", "[project]");
        write(&root, "uv.lock", "");
        let t = detect_toolchain(&root);
        assert_eq!(t.package_manager.as_deref(), Some("uv"));
        assert_eq!(t.test_command.as_deref(), Some("uv run pytest"));
        assert_eq!(t.language, Language::Python);
        let _ = fs::remove_dir_all(root);

        let root = tmp("make");
        write(&root, "Makefile", "all:\n\ttrue\ntest:\n\ttrue\n");
        let t = detect_toolchain(&root);
        assert_eq!(t.package_manager, None);
        assert_eq!(t.test_command.as_deref(), Some("make test"));
        let _ = fs::remove_dir_all(root);

        let root = tmp("npm-default");
        write(&root, "package.json", r#"{"scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}"#);
        assert_eq!(detect_toolchain(&root).test_command, None);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn detects_go_java_and_monorepo_subpackages() {
        let root = tmp("go");
        write(&root, "go.mod", "module example.com/app\n");
        let t = detect_toolchain(&root);
        assert_eq!(t.language, Language::Go);
        assert_eq!(t.test_command.as_deref(), Some("go test ./..."));
        let _ = fs::remove_dir_all(root);

        let root = tmp("java-maven");
        write(&root, "pom.xml", "<project/>");
        let t = detect_toolchain(&root);
        assert_eq!(t.language, Language::Java);
        assert_eq!(t.test_command.as_deref(), Some("mvn test"));
        let _ = fs::remove_dir_all(root);

        let root = tmp("java-gradle");
        write(&root, "build.gradle.kts", "");
        write(&root, "gradlew", "");
        let t = detect_toolchain(&root);
        assert_eq!(t.language, Language::Java);
        assert_eq!(t.test_command.as_deref(), Some("./gradlew test"));
        let _ = fs::remove_dir_all(root);

        // Monorepo with no root manifest, only nested sub-package.
        let root = tmp("monorepo");
        write(&root, "packages/core/Cargo.toml", "[package]");
        let t = detect_toolchain(&root);
        assert_eq!(t.language, Language::Rust);
        assert_eq!(t.package_manager.as_deref(), Some("cargo"));
        assert_eq!(t.test_command.as_deref(), Some("cargo test"));
        let _ = fs::remove_dir_all(root);

        // Monorepo with root Makefile test target prefers root `make test`.
        let root = tmp("monorepo-make");
        write(&root, "Makefile", "build test:\n\tgo test ./...\n");
        write(&root, "services/api/go.mod", "module example.com/api\n");
        let t = detect_toolchain(&root);
        assert_eq!(t.language, Language::Go);
        assert_eq!(t.test_command.as_deref(), Some("make test"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn parallel_find_guidance_and_pruned_migration_dirs() {
        let root = tmp("parallel-guidance");
        // Create >= 12 depth-2 subdirs so the parallel worker path executes.
        for i in 0..12 {
            write(&root, &format!("packages/p{i:02}/CLAUDE.md"), "# pkg\n");
        }
        write(&root, "services/api/migrations/0001.sql", "");
        write(&root, "test/fixtures/migrations/0001.sql", "");
        write(&root, "examples/app/migrations/0001.sql", "");

        let a = find_guidance(&root);
        let b = find_guidance(&root);
        assert_eq!(a, b);
        assert_eq!(a.len(), 12);
        assert_eq!(a[0].path, "packages/p00/CLAUDE.md");
        assert_eq!(a[11].path, "packages/p11/CLAUDE.md");

        // A skill about migrations is not a directory of them.
        write(&root, "skills/migrations/SKILL.md", "---\nname: migrations\ndescription: Writing migrations.\n---\n");

        let migs = find_migration_dirs(&root);
        assert_eq!(migs, ["services/api/migrations"]);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_part_of_the_walk_budget_running_out_does_not_cut_a_directory_short() {
        let root = tmp("budget-refill");
        // Eight directories two levels down, so that the parallel walk
        // runs. One has more entries than a worker draws at a time, with
        // its guidance sorted after all of them.
        for n in 1..=8 {
            write(&root, &format!("a/{n}/keep"), "");
        }
        for i in 0..(2 * WalkBudget::CHUNK + 50) {
            write(&root, &format!("a/1/f{i:04}"), "");
        }
        write(&root, "a/1/zz/CLAUDE.md", "# nested\n");
        write(&root, "a/1/zz/deeper/AGENTS.md", "# nested\n");
        let found: Vec<String> = find_guidance(&root).into_iter().map(|f| f.path).collect();
        assert_eq!(found, ["a/1/zz/CLAUDE.md", "a/1/zz/deeper/AGENTS.md"]);
        let _ = fs::remove_dir_all(root);
    }

    /// Lockfiles of two JS package managers decide nothing: the
    /// `packageManager` field of package.json does, and without one no
    /// manager is detected (not the first by a fixed order).
    #[test]
    fn two_lockfiles_of_different_managers_name_no_manager_without_a_package_manager_field() {
        let root = tmp("two-lockfiles");
        write(&root, "package.json", "{\"name\":\"app\",\"scripts\":{\"test\":\"vitest\"}}");
        write(&root, "bun.lockb", "");
        write(&root, "package-lock.json", "{}");
        let tc = detect_toolchain_fast(&root);
        assert_eq!((tc.package_manager.as_deref(), tc.lockfile.as_deref()), (None, Some("bun.lockb")));
        assert!(js_lockfiles_disagree(&tc));
        // Not cargo either, in a repository with both.
        write(&root, "Cargo.toml", "[package]\nname = \"a\"\n");
        assert_eq!(detect_toolchain_fast(&root).package_manager, None);

        write(&root, "package.json", "{\"name\":\"app\",\"packageManager\":\"npm@10.8.0\"}");
        let tc = detect_toolchain_fast(&root);
        assert_eq!((tc.package_manager.as_deref(), tc.lockfile.as_deref()), (Some("npm"), Some("package-lock.json")));
        assert!(!js_lockfiles_disagree(&tc));

        // Two lockfiles of one manager are one manager.
        let root2 = tmp("two-bun-lockfiles");
        write(&root2, "package.json", "{\"name\":\"app\"}");
        write(&root2, "bun.lockb", "");
        write(&root2, "bun.lock", "");
        let tc = detect_toolchain_fast(&root2);
        assert_eq!(tc.package_manager.as_deref(), Some("bun"));
        assert!(!js_lockfiles_disagree(&tc));
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(root2);
    }
}
