//! Guidance file discovery and collection (`collect`, `walk_guidance`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{anyhow, Context, Result};
use ratchet_core::skill::{SkillFile, MAX_SKILL_BYTES, MAX_SKILL_DEPTH, SKILL_FILE_NAME};
use ratchet_io::{paths, plan as plan_io, skills};

use super::baseline::Baseline;
use super::{LintFile, LintInput, LintOptions, PARALLEL_FILE_THRESHOLD};

pub(super) fn tree_names(file: &SkillFile, text: &str) -> BTreeSet<String> {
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

/// A hidden directory that is none of `WALK_HIDDEN_OK` is some tool's own
/// (`.pikiclaw`, `.kb`), and only the `skills` directory directly in it is
/// walked: `.<name>/skills/**/SKILL.md` is where a harness Ratchet has no
/// name for keeps its skills, and where `skills::discover` reads them at
/// the root of a repository. Nothing else in such a directory is guidance.
const HIDDEN_SKILLS_DIR: &str = "skills";

/// `.git` holds no guidance. Before unknown hidden directories were
/// looked into it was left out as one of them.
const GIT_DIR: &str = ".git";

/// How the walk treats a directory named `name`.
enum Enter {
    /// Not entered.
    No,
    /// Entered and walked.
    Yes,
    /// A hidden directory of an unknown tool: only its `skills` directory.
    SkillsOnly,
}

fn enter(name: &str) -> Enter {
    if name == GIT_DIR || WALK_GUIDANCE_SKIP_DIRS.contains(&name) {
        Enter::No
    } else if !name.starts_with('.') || WALK_HIDDEN_OK.contains(&name) {
        Enter::Yes
    } else {
        Enter::SkillsOnly
    }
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

/// How many levels below the child `name` of the directory `rel` are walked,
/// when `left` are left at `rel`; `None` when it is not entered. Discovery
/// counts the levels of a skills or rules directory it reads from that
/// directory, however deep it is in the repository.
fn levels_below(rel: &str, name: &str, left: usize) -> Option<usize> {
    let file = match name {
        HIDDEN_SKILLS_DIR => SKILL_FILE_NAME,
        "rules" | "instructions" => "x.instructions.md",
        _ => return left.checked_sub(1),
    };
    let in_hidden = rel.rsplit('/').next().is_some_and(|parent| parent.starts_with('.'));
    if in_hidden && skills::classify_guidance(&format!("{rel}/{name}/{file}")).is_some() {
        return Some(MAX_SKILL_DEPTH);
    }
    left.checked_sub(1)
}

/// The same for the `skills` directory of `rel`, an unknown hidden directory
/// (`Enter::SkillsOnly`), when `left` are left at the parent of `rel`.
fn levels_below_hidden(rel: &str, left: usize) -> Option<usize> {
    left.checked_sub(1).map(|left| levels_below(rel, HIDDEN_SKILLS_DIR, left).unwrap_or(0))
}

/// A directory to walk: its path, its path from where the walk started, and
/// how many levels below it are walked.
type WalkDir = (PathBuf, String, usize);

/// Scans one directory for guidance files, returning the subdirectories to
/// descend into. Avoids allocating paths for non-matching files.
fn scan_guidance_level(path: &Path, rel: &str, left: usize, out: &mut Vec<String>) -> Vec<WalkDir> {
    let Ok(entries) = std::fs::read_dir(path) else { return Vec::new() };
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        // `file_type` does not follow symlinks: a linked file or
        // directory is left alone, as in discovery.
        let Ok(kind) = entry.file_type() else { continue };
        let Ok(name) = entry.file_name().into_string() else { continue };
        if kind.is_dir() {
            let child = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            match enter(&name) {
                Enter::No => {}
                Enter::Yes => {
                    if let Some(below) = levels_below(rel, &name, left) {
                        subdirs.push((entry.path(), child, below));
                    }
                }
                Enter::SkillsOnly => {
                    let Some(below) = levels_below_hidden(&child, left) else { continue };
                    // Not a link: `symlink_metadata`, as `file_type` above.
                    let skills = entry.path().join(HIDDEN_SKILLS_DIR);
                    if std::fs::symlink_metadata(&skills).is_ok_and(|meta| meta.is_dir()) {
                        subdirs.push((skills, format!("{child}/{HIDDEN_SKILLS_DIR}"), below));
                    }
                }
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
fn walk_guidance_dfs(path: &mut PathBuf, rel: &mut String, left: usize, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(&*path) else { return };
    let mut subdirs: Vec<(String, usize)> = Vec::new();
    let mut skills_only: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        let Ok(name) = entry.file_name().into_string() else { continue };
        if kind.is_dir() {
            match enter(&name) {
                Enter::No => {}
                Enter::Yes => {
                    if let Some(below) = levels_below(rel, &name, left) {
                        subdirs.push((name, below));
                    }
                }
                Enter::SkillsOnly => skills_only.push(name),
            }
        } else if kind.is_file() && is_guidance_file(rel, &name) {
            let child = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            out.push(child);
        }
    }
    for (name, below) in subdirs {
        path.push(&name);
        let prev_len = rel.len();
        if !rel.is_empty() {
            rel.push('/');
        }
        rel.push_str(&name);
        walk_guidance_dfs(path, rel, below, out);
        rel.truncate(prev_len);
        path.pop();
    }
    for name in skills_only {
        path.push(&name);
        path.push(HIDDEN_SKILLS_DIR);
        if std::fs::symlink_metadata(&*path).is_ok_and(|meta| meta.is_dir()) {
            let prev_len = rel.len();
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str(&name);
            let below = levels_below_hidden(rel, left);
            rel.push('/');
            rel.push_str(HIDDEN_SKILLS_DIR);
            if let Some(below) = below {
                walk_guidance_dfs(path, rel, below, out);
            }
            rel.truncate(prev_len);
        }
        path.pop();
        path.pop();
    }
}

/// The guidance files under `dir`, as paths relative to it, sorted.
/// Expands depth-0 -> depth-1 -> depth-2, then runs BOTH depth-2 -> depth-3
/// expansion and depth-3+ DFS in parallel via `std::thread::scope`
/// (`available_parallelism().min(8)`), eliminating both serial expansion cost
/// and deep monorepo stragglers like `vercel-next.js`'s `test/e2e/`.
pub(super) fn walk_guidance(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let level1 = scan_guidance_level(dir, "", WALK_GUIDANCE_MAX_DEPTH, &mut out);
    if level1.is_empty() {
        out.sort_unstable();
        return out;
    }

    let mut level2: Vec<WalkDir> = Vec::new();
    for (p, rel, left) in level1 {
        level2.extend(scan_guidance_level(&p, &rel, left, &mut out));
    }
    if level2.is_empty() {
        out.sort_unstable();
        return out;
    }

    let max_workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    if max_workers <= 1 || level2.len() < 8 {
        for (mut path, mut rel, left) in level2 {
            walk_guidance_dfs(&mut path, &mut rel, left, &mut out);
        }
        out.sort_unstable();
        return out;
    }

    type ScanBatch = (Vec<String>, Vec<WalkDir>);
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
                    let Some((path, rel, left)) = work.get(idx) else { break };
                    local_l3.extend(scan_guidance_level(path, rel, *left, &mut local_files));
                }
                (local_files, local_l3)
            }));
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut level3: Vec<WalkDir> = Vec::new();
    for (files, children) in phase1 {
        out.extend(files);
        level3.extend(children);
    }
    if level3.is_empty() {
        out.sort_unstable();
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
                    let Some((path, rel, left)) = work.get(idx) else { break };
                    path_buf.clear();
                    path_buf.push(path);
                    rel_buf.clear();
                    rel_buf.push_str(rel);
                    walk_guidance_dfs(&mut path_buf, &mut rel_buf, *left, &mut local);
                }
                local
            }));
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    for local in locals {
        out.extend(local);
    }
    out.sort_unstable();
    out
}

pub(super) fn shown(path: &Path) -> String {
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

/// The ignore file of the repository at `root`, with a note on stderr
/// (when `say`) for each line of it that is not a path.
fn repo_ignore(root: &Path, say: bool) -> skills::Ignore {
    let ignore = skills::Ignore::load(root);
    if say {
        for line in &ignore.unsupported {
            crate::style::errln!(
                "ratchet lint: {}: `{line}` is not a path below the repository root (one directory or file per line, no patterns); it leaves nothing out",
                skills::IGNORE_FILE
            );
        }
    }
    ignore
}

/// Resolves the paths to files and reads them.
///
/// - No path: the repository around the current directory
///   (`skills::discover`); outside a repository: `ROOT_FILES` and `SKILL.md`
///   files found from the current directory with the same rules.
/// - A file: that file, whatever its name.
/// - A directory: every file named like a guidance file under it
///   (`ROOT_FILES` names and `SKILL.md`), recursively, sorted. The hidden
///   directories of the harnesses are entered (`WALK_HIDDEN_OK`); of any
///   other hidden directory only `skills/` is (`.pikiclaw/skills/`), as in
///   discovery; `.git`, `.venv`, `node_modules` and `target` never are.
///
/// With no paths, a repository whose scanned locations hold nothing (its
/// only guidance is a `SKILL.md` at the top, say) is walked from its root
/// the same way, with a note on stderr.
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
                    if path == "." {
                        // Not a file: the walk for nested files was cut short.
                        crate::style::errln!("ratchet lint: {why}");
                    } else {
                        crate::style::errln!("ratchet lint: {path} is not linted: {why}");
                    }
                }
                let ignore = repo_ignore(base, !options.json);
                found.extend(
                    discovery
                        .files
                        .into_iter()
                        .map(|rel| (base.join(&rel), rel, false, Some(base.clone()))),
                );
                // A repository that is itself a skill keeps its SKILL.md at
                // the top, which is not a location hooks read rules from.
                // Finding nothing there, lint what `ratchet lint .` at the
                // root would, and say so.
                if found.is_empty() {
                    let elsewhere: Vec<String> = walk_guidance(base).into_iter().filter(|rel| !ignore.excludes(rel)).collect();
                    if !elsewhere.is_empty() {
                        let (count, s) = (elsewhere.len(), if elsewhere.len() == 1 { "" } else { "s" });
                        crate::style::errln!(
                            "ratchet lint: no guidance where hooks read rules from; linting the {count} guidance file{s} found in this repository (as `ratchet lint .` does)"
                        );
                    }
                    found.extend(elsewhere.into_iter().map(|rel| (base.join(&rel), rel, false, Some(base.clone()))));
                }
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
                // What `.ratchet/ignore` lists is left out of a walk that
                // starts above it. A walk that starts inside it was asked
                // for by name.
                let below_root = dir_root.as_ref().and_then(|root| {
                    let canonical = abs.canonicalize().ok()?;
                    let rel = canonical.strip_prefix(root.canonicalize().ok()?).ok()?.to_string_lossy().replace('\\', "/");
                    Some((repo_ignore(root, !options.json), rel))
                });
                let left_out = |rel: &str| {
                    below_root.as_ref().is_some_and(|(ignore, dir)| {
                        let from_root = if dir.is_empty() { rel.to_owned() } else { format!("{dir}/{rel}") };
                        !ignore.excludes(dir) && ignore.excludes(&from_root)
                    })
                };
                let mut rels = walk_guidance(&abs);
                // A file is guidance by where it is in its repository:
                // `ts.md` is nothing, `.claude/rules/ts.md` is a rule file.
                // The walk above names files from the directory it was
                // given, so below the root it is asked again from the root.
                if let Some((_, dir)) = below_root.as_ref().filter(|(_, dir)| !dir.is_empty()) {
                    let mut from_root = Vec::new();
                    walk_guidance_dfs(&mut abs.clone(), &mut dir.clone(), WALK_GUIDANCE_MAX_DEPTH, &mut from_root);
                    let prefix = format!("{dir}/");
                    rels.extend(from_root.into_iter().filter_map(|rel| rel.strip_prefix(&prefix).map(str::to_owned)));
                    rels.sort_unstable();
                    rels.dedup();
                }
                for rel in rels.into_iter().filter(|rel| !left_out(rel)) {
                    found.push((abs.join(&rel), shown(&arg.join(&rel)), false, dir_root.clone()));
                }
            } else {
                // checks.yaml holds rules, not guidance: linted as markdown
                // it is a page of prose with no rules in it.
                let is_checks_file = abs.parent().and_then(paths::repo_root).is_some_and(|root| {
                    matches!((abs.canonicalize(), paths::checks_path(&root).canonicalize()), (Ok(named), Ok(checks)) if named == checks)
                });
                if is_checks_file {
                    return Err(anyhow!(
                        "{} is not a guidance file. Its rules are read with the guidance files of the repository: run `ratchet lint`. `ratchet test` runs their fixtures.",
                        arg.display()
                    ));
                }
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

    let mut input = LintInput { whole_repo: options.paths.is_empty(), ..LintInput::default() };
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
            Err((given, why, false)) => crate::style::errln!("ratchet lint: {given} is not linted: {why}"),
        }
    }
    input.files.sort_unstable_by(|a, b| a.file.path.cmp(&b.file.path));

    let roots: BTreeSet<&PathBuf> = input.files.iter().filter_map(|f| f.root.as_ref()).collect();
    for root in roots {
        // A baseline that cannot be read is an error, not "no baseline":
        // every warning it records would come back without a word.
        if !options.no_baseline {
            if let Some(baseline) = Baseline::load(root)? {
                input.baselines.insert(root.clone(), baseline);
            }
        }
        match plan_io::load_sidecar(root) {
            Ok(Some(loaded)) => {
                input.sidecars.insert(root.clone(), loaded.plan.rules);
            }
            Ok(None) => {}
            // Lint is about the markdown; `ratchet status` reports a broken
            // checks.yaml. Its ids are simply not compared.
            Err(e) => crate::style::errln!("ratchet lint: {} is not read: {e:#}", paths::checks_path(root).display()),
        }
    }
    Ok(input)
}

