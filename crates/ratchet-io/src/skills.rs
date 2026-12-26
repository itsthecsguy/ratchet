//! Finding and reading the guidance files that may hold rule blocks.
//! Impure (reads the working tree or a git revision).
//!
//! Single source of truth (`classify_guidance`, `discover`, `discover_at`,
//! `is_guidance_path`) covering all 9 supported coding-agent harnesses:
//! - Root & nested `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `AGENT.md`,
//!   `AGENTS.override.md`, `GEMINI.md`, `.claude/CLAUDE.md`, `.gemini/GEMINI.md`;
//!   at the root also `.agents/AGENTS.md` and `.agent/AGENTS.md`
//! - Rules directories (recursive): `.claude/rules/**/*.md`,
//!   `.agents/rules/**/*.md`, `.agent/rules/**/*.md`, `.cursor/rules/**/*.{md,mdc}`,
//!   `.windsurf/rules/**/*.md`, `.clinerules/**/*.md`, `.amp/rules/**/*.md`,
//!   `.github/instructions/**/*.instructions.md`
//! - Single root rule files: `.cursorrules`, `.windsurfrules`, `.clinerules`,
//!   `.github/copilot-instructions.md`
//! - Skills: `skills/**/SKILL.md` and `.<harness>/skills/**/SKILL.md`

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use anyhow::{Context, Result};
use ratchet_core::skill::{
    BlockRule, Diagnostic, Scenario, SkillFile, MAX_SKILL_BYTES, MAX_SKILL_DEPTH, SKILL_FILE_NAME,
};
use ratchet_syntax::skill;

use crate::git;
use crate::plan::{self, InputStamp};
use crate::waits;

/// Classification metadata for a guidance file path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuidanceMeta {
    /// True when the harness loads this file unconditionally into context on
    /// every session (as opposed to on-demand skills or glob-scoped rules).
    pub always_loaded: bool,
    /// True when the file describes the current repository (used by lint to
    /// decide whether references/scripts check against repo facts).
    pub describes_repo: bool,
}

/// Filenames recognized as guidance at the repo root and in allowed nested
/// subdirectories.
const NESTED_GUIDANCE_FILES: [&str; 6] = [
    "AGENTS.md",
    "AGENT.md",
    "AGENTS.override.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "GEMINI.md",
];

/// Single-file guidance locations watched at repo root (in addition to
/// `NESTED_GUIDANCE_FILES` and `.clinerules`, which may be a file OR dir).
const EXTRA_ROOT_FILES: [&str; 7] = [
    ".agent/AGENTS.md",
    ".agents/AGENTS.md",
    ".claude/CLAUDE.md",
    ".cursorrules",
    ".gemini/GEMINI.md",
    ".github/copilot-instructions.md",
    ".windsurfrules",
];

/// Top-level skill directories watched at repo root.
const ALL_SKILL_DIRS: [&str; 11] = [
    ".agent/skills",
    ".agents/skills",
    ".amp/skills",
    ".claude/skills",
    ".codex/skills",
    ".cursor/skills",
    ".gemini/skills",
    ".github/skills",
    ".opencode/skills",
    ".windsurf/skills",
    "skills",
];

/// Top-level rules directories watched at repo root and their accepted file
/// suffixes (walked recursively up to `MAX_SKILL_DEPTH`).
const RULES_DIRS: [(&str, &[&str]); 8] = [
    (".agent/rules", &[".md"]),
    (".agents/rules", &[".md"]),
    (".amp/rules", &[".md"]),
    (".claude/rules", &[".md"]),
    (".cursor/rules", &[".md", ".mdc"]),
    (".github/instructions", &[".instructions.md"]),
    (".windsurf/rules", &[".md"]),
    (".clinerules", &[".md"]),
];

/// Maximum subdirectory depth for nested guidance files.
const MAX_NESTED_DEPTH: usize = 6;
/// Upper bound on directory entries visited during the nested repo walk.
const MAX_WALK_ENTRIES: usize = 50_000;

/// Directories never descended into when searching for nested guidance files.
const SKIP_DIRS: [&str; 17] = [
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
    "fixtures",
    "__fixtures__",
    "testdata",
];

/// The file that names what discovery leaves out, repo-relative.
pub const IGNORE_FILE: &str = ".ratchet/ignore";

/// The directories (and single files) a repository leaves out of discovery:
/// `.ratchet/ignore`, one repo-relative path per line, `#` for a comment.
/// A guidance file at or under a listed path gives the plan no rules and
/// is not linted unless it is named. Paths, not patterns: an example
/// project or a vendored tree is a directory, and a file that can remove
/// rules from the plan should say plainly which.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ignore {
    paths: Vec<String>,
    /// Lines that are not a path below the root (a glob, `..`, the root
    /// itself), as written: they exclude nothing.
    pub unsupported: Vec<String>,
}

impl Ignore {
    pub fn parse(text: &str) -> Ignore {
        let mut ignore = Ignore::default();
        // A byte order mark is no part of the first path.
        for line in text.trim_start_matches('\u{feff}').lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let path = line.replace('\\', "/");
            let path = path.trim_start_matches("./").trim_matches('/');
            let plain = !path.is_empty()
                && !path.contains(['*', '?', '[', '!'])
                && path.split('/').all(|part| !part.is_empty() && part != "." && part != "..");
            if plain {
                ignore.paths.push(path.to_owned());
            } else {
                ignore.unsupported.push(line.to_owned());
            }
        }
        ignore.paths.sort_unstable();
        ignore.paths.dedup();
        ignore
    }

    /// The ignore file of the working tree at `root`; empty without one.
    /// Bytes that are not UTF-8 spoil their own line only, as in
    /// `guidance_at`: the hooks and `ratchet check --ci` read the same list.
    pub fn load(root: &Path) -> Ignore {
        match std::fs::metadata(root.join(IGNORE_FILE)) {
            Ok(meta) if meta.is_file() && meta.len() <= MAX_SKILL_BYTES => {
                std::fs::read(root.join(IGNORE_FILE)).map(|bytes| Ignore::parse(&String::from_utf8_lossy(&bytes))).unwrap_or_default()
            }
            _ => Ignore::default(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// The listed paths, sorted, without a trailing slash.
    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    /// Is the repo-relative `rel` a listed path or below one?
    pub fn excludes(&self, rel: &str) -> bool {
        let rel = rel.trim_start_matches("./").trim_end_matches('/');
        self.paths.iter().any(|path| rel == path || rel.strip_prefix(path.as_str()).is_some_and(|rest| rest.starts_with('/')))
    }
}

/// What discovery looked at. The plan cache records exactly this, so a
/// hook can tell with a few `stat` calls whether a rescan is needed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Discovery {
    /// Repo-relative paths of the guidance files found, sorted, `/` separators.
    pub files: Vec<String>,
    /// Every watched guidance directory that was listed, repo-relative, sorted.
    pub dirs: Vec<String>,
    /// Watched files and directories that do not exist (their appearing must
    /// invalidate the plan cache).
    pub absent: Vec<String>,
    /// Files left out, with the reason (too large).
    pub skipped: Vec<(String, String)>,
    /// Guidance files left out because `.ratchet/ignore` lists them or a
    /// directory above them, sorted.
    pub ignored: Vec<String>,
    /// Directories below the root that hold a package manifest
    /// (`PACKAGE_MANIFESTS`), where a guidance file is likely to be added:
    /// `keep_listings` watches them ahead of the others of their depth.
    pub(crate) packages: BTreeSet<String>,
}

/// The files that make a directory a package of a monorepo.
const PACKAGE_MANIFESTS: [&str; 4] = ["package.json", "Cargo.toml", "go.mod", "pyproject.toml"];

fn too_large(size: u64) -> String {
    format!("{size} bytes; files over {MAX_SKILL_BYTES} bytes are not scanned")
}

fn nested_dir_allowed(dir_parts: &[&str]) -> bool {
    dir_parts.len() <= MAX_NESTED_DEPTH
        && dir_parts
            .iter()
            .all(|p| !p.is_empty() && !p.starts_with('.') && !SKIP_DIRS.contains(p))
}

fn sub_depth_ok(sub_parts: &[&str]) -> bool {
    sub_parts.len() <= MAX_SKILL_DEPTH
        && sub_parts
            .iter()
            .all(|p| !p.is_empty() && !SKIP_DIRS.contains(p))
}

fn has_suffix(name: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|s| name.ends_with(s))
}

/// Classifies a repo-relative path (`/` separators) across all 9 harnesses.
/// Returns `None` if the path is not a recognized guidance file.
pub fn classify_guidance(rel: &str) -> Option<GuidanceMeta> {
    let rel = rel.trim_start_matches("./");
    if rel.is_empty() || rel.ends_with('/') {
        return None;
    }

    // Single-file root guidance locations.
    if NESTED_GUIDANCE_FILES.contains(&rel)
        || EXTRA_ROOT_FILES.contains(&rel)
        || rel == ".clinerules"
    {
        return Some(GuidanceMeta { always_loaded: true, describes_repo: true });
    }

    let parts: Vec<&str> = rel.split('/').collect();
    let (&file, dir_parts) = parts.split_last()?;

    // Skills: `skills/**/SKILL.md` (portable skills -> describes_repo: false).
    if file == SKILL_FILE_NAME && dir_parts.first() == Some(&"skills") {
        if sub_depth_ok(&dir_parts[1..]) {
            return Some(GuidanceMeta { always_loaded: false, describes_repo: false });
        }
        return None;
    }

    // Harness skills: `.<harness>/skills/**/SKILL.md` at repo root
    // (or `<allowed-nested>/.<harness>/skills/**/SKILL.md` for `.claude`/`.agents`).
    if file == SKILL_FILE_NAME && dir_parts.len() >= 2 {
        let first = dir_parts[0];
        if first.starts_with('.')
            && !SKIP_DIRS.contains(&first)
            && dir_parts[1] == "skills"
            && sub_depth_ok(&dir_parts[2..])
        {
            return Some(GuidanceMeta { always_loaded: false, describes_repo: true });
        }
        // Nested `<prefix>/.claude/skills/**/SKILL.md` or `<prefix>/.agents/skills/**/SKILL.md` (also `.agent`).
        if let Some(pos) = dir_parts.windows(2).position(|w| matches!(w, [".claude", "skills"] | [".agents", "skills"] | [".agent", "skills"])) {
            if pos > 0 && nested_dir_allowed(&dir_parts[..pos]) && sub_depth_ok(&dir_parts[pos + 2..]) {
                return Some(GuidanceMeta { always_loaded: false, describes_repo: true });
            }
        }
    }

    // `.clinerules/**/*.md` (directory form).
    if dir_parts.first() == Some(&".clinerules")
        && file.ends_with(".md")
        && sub_depth_ok(&dir_parts[1..])
    {
        return Some(GuidanceMeta { always_loaded: true, describes_repo: true });
    }

    // `.cursor/rules/**/*.{md,mdc}` (glob/agent-scoped -> always_loaded: false).
    if dir_parts.len() >= 2
        && dir_parts[0] == ".cursor"
        && dir_parts[1] == "rules"
        && has_suffix(file, &[".md", ".mdc"])
        && sub_depth_ok(&dir_parts[2..])
    {
        return Some(GuidanceMeta { always_loaded: false, describes_repo: true });
    }

    // `.windsurf/rules/**/*.md` (scoped -> always_loaded: false).
    if dir_parts.len() >= 2
        && dir_parts[0] == ".windsurf"
        && dir_parts[1] == "rules"
        && file.ends_with(".md")
        && sub_depth_ok(&dir_parts[2..])
    {
        return Some(GuidanceMeta { always_loaded: false, describes_repo: true });
    }

    // `.github/instructions/**/*.instructions.md` (glob-scoped -> always_loaded: false).
    if dir_parts.len() >= 2
        && dir_parts[0] == ".github"
        && dir_parts[1] == "instructions"
        && file.ends_with(".instructions.md")
        && sub_depth_ok(&dir_parts[2..])
    {
        return Some(GuidanceMeta { always_loaded: false, describes_repo: true });
    }

    // `.amp/rules/**/*.md`.
    if dir_parts.len() >= 2
        && dir_parts[0] == ".amp"
        && dir_parts[1] == "rules"
        && file.ends_with(".md")
        && sub_depth_ok(&dir_parts[2..])
    {
        return Some(GuidanceMeta { always_loaded: true, describes_repo: true });
    }

    // `.claude/rules/**/*.md`, `.agents/rules/**/*.md` and `.agent/rules/**/*.md` at root or under an allowed nested directory.
    if file.ends_with(".md") && dir_parts.len() >= 2 {
        if let Some(pos) = dir_parts
            .windows(2)
            .position(|w| matches!(w, [".claude", "rules"] | [".agents", "rules"] | [".agent", "rules"]))
        {
            let prefix = &dir_parts[..pos];
            let sub = &dir_parts[pos + 2..];
            if nested_dir_allowed(prefix) && sub_depth_ok(sub) {
                return Some(GuidanceMeta { always_loaded: true, describes_repo: true });
            }
        }
    }

    // Nested `<dir>/.claude/CLAUDE.md` and `<dir>/.gemini/GEMINI.md`.
    if !dir_parts.is_empty() {
        let last_dir = *dir_parts.last().unwrap();
        let prefix = &dir_parts[..dir_parts.len() - 1];
        if ((last_dir == ".claude" && file == "CLAUDE.md")
            || (last_dir == ".gemini" && file == "GEMINI.md"))
            && nested_dir_allowed(prefix)
        {
            return Some(GuidanceMeta { always_loaded: true, describes_repo: true });
        }
    }

    // Nested `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `AGENT.md`, `AGENTS.override.md`, `GEMINI.md`.
    if !dir_parts.is_empty() && NESTED_GUIDANCE_FILES.contains(&file) && nested_dir_allowed(dir_parts) {
        return Some(GuidanceMeta { always_loaded: true, describes_repo: true });
    }

    None
}

fn record_stamp(stamps: &mut Option<&mut BTreeMap<String, InputStamp>>, rel: &str, stamp: InputStamp) {
    if let Some(map) = stamps.as_deref_mut() {
        map.insert(rel.to_owned(), stamp);
    }
}

/// Records a place discovery looked in and found nothing. Every one of them:
/// a hook spends a `stat` on each (about 30 in all, under a microsecond each
/// on a local disk), and a rule in the first file of a place left out would
/// not hold until something else had the plan compiled.
fn record_absent(
    root: &Path,
    rel: &str,
    place: &Place,
    out: &mut Discovery,
    stamps: &mut Option<&mut BTreeMap<String, InputStamp>>,
) {
    out.absent.push(rel.to_owned());
    if let Some(map) = stamps.as_deref_mut() {
        let stamp = match place {
            Place::Nothing => InputStamp::Absent,
            Place::Found(_) | Place::Outside => plan::stamp(root, rel),
        };
        map.insert(rel.to_owned(), stamp);
    }
}

/// Below this many entries of one directory a walk goes on alone.
const SHARED_ENTRIES: usize = 8;

/// What one part of a walk that is shared out has found.
struct Found {
    out: Discovery,
    stamps: Option<BTreeMap<String, InputStamp>>,
}

impl Found {
    fn new(stamped: bool) -> Found {
        Found { out: Discovery::default(), stamps: stamped.then(BTreeMap::new) }
    }

    /// Puts it with what the other parts have found. `discover_inner` sorts
    /// the lists, so the order of the parts does not show.
    fn add_to(self, out: &mut Discovery, stamps: &mut Option<&mut BTreeMap<String, InputStamp>>) {
        let Discovery { files, dirs, absent, skipped, ignored, packages } = self.out;
        out.files.extend(files);
        out.dirs.extend(dirs);
        out.absent.extend(absent);
        out.skipped.extend(skipped);
        out.ignored.extend(ignored);
        out.packages.extend(packages);
        if let (Some(all), Some(own)) = (stamps.as_deref_mut(), self.stamps) {
            all.extend(own);
        }
    }
}

/// Lists the directory `rel` and the ones below it (up to `MAX_SKILL_DEPTH`,
/// no symlink following) for files with a `wanted` name, on up to `threads`
/// threads. The caller has already recorded `rel`'s `InputStamp`.
///
/// A listed entry keeps its directory open, so a thread is done with all of
/// one directory before it goes into the next: it holds one open and not one
/// for each level, and many threads stay far below what a process may open.
fn walk_guides(
    root: &Path,
    rel: &str,
    wanted: &(dyn Fn(&str) -> bool + Sync),
    depth: usize,
    threads: usize,
    out: &mut Discovery,
    stamps: &mut Option<&mut BTreeMap<String, InputStamp>>,
) {
    let Ok(entries) = std::fs::read_dir(root.join(rel)) else { return };
    let mut entries = entries.flatten();
    out.dirs.push(rel.to_owned());
    // Records a guide, or stamps and returns a directory to go into.
    let look = |entry: &std::fs::DirEntry, out: &mut Discovery, stamps: &mut Option<&mut BTreeMap<String, InputStamp>>| {
        let kind = entry.file_type().ok()?;
        if kind.is_symlink() {
            return None;
        }
        let fname = entry.file_name();
        let name = fname.to_str()?;
        if kind.is_file() && wanted(name) {
            record_file(entry, format!("{rel}/{name}"), out, stamps);
        }
        if !kind.is_dir() || depth >= MAX_SKILL_DEPTH || SKIP_DIRS.contains(&name) {
            return None;
        }
        let path = format!("{rel}/{name}");
        if let Some(map) = stamps.as_deref_mut() {
            if let Ok(meta) = entry_meta(entry) {
                map.insert(path.clone(), plan::stamp_from_meta(&meta));
            }
        }
        Some(path)
    };
    let to_share: Vec<_> = if threads > 1 { entries.by_ref().collect() } else { Vec::new() };
    if to_share.len() >= SHARED_ENTRIES {
        let stamped = stamps.is_some();
        let parts = waits::side_by_side(threads, &to_share, |entry| {
            let mut found = Found::new(stamped);
            let mut own = found.stamps.as_mut();
            if let Some(below) = look(entry, &mut found.out, &mut own) {
                walk_guides(root, &below, wanted, depth + 1, 1, &mut found.out, &mut own);
            }
            found
        });
        for part in parts {
            part.add_to(out, stamps);
        }
        return;
    }
    let below: Vec<String> = to_share.into_iter().chain(entries).filter_map(|entry| look(&entry, out, stamps)).collect();
    for rel in below {
        walk_guides(root, &rel, wanted, depth + 1, threads, out, stamps);
    }
}

fn is_skill_file(name: &str) -> bool {
    name == SKILL_FILE_NAME
}

/// The metadata of a listed entry that is not a symlink, as a later `stat` of
/// the same path will report it. A Windows directory listing carries its own
/// copy of each entry's size and times, and NTFS brings that copy up to date
/// lazily: a stamp taken from it can disagree with the file a moment later,
/// and the cache that recorded it then looks stale without any change.
fn entry_meta(entry: &std::fs::DirEntry) -> std::io::Result<std::fs::Metadata> {
    #[cfg(windows)]
    {
        std::fs::symlink_metadata(entry.path())
    }
    #[cfg(not(windows))]
    {
        entry.metadata()
    }
}

fn record_file(
    entry: &std::fs::DirEntry,
    path: String,
    out: &mut Discovery,
    stamps: &mut Option<&mut BTreeMap<String, InputStamp>>,
) {
    if let Ok(meta) = entry_meta(entry) {
        if let Some(map) = stamps.as_deref_mut() {
            map.insert(path.clone(), plan::stamp_from_meta(&meta));
        }
        if meta.len() > MAX_SKILL_BYTES {
            out.skipped.push((path, too_large(meta.len())));
        } else {
            out.files.push(path);
        }
    }
}

fn record_direct_file(
    root: &Path,
    rel: &str,
    out: &mut Discovery,
    stamps: &mut Option<&mut BTreeMap<String, InputStamp>>,
) {
    match place(root, rel) {
        Place::Found(meta) if meta.is_file() => {
            record_stamp(stamps, rel, plan::stamp_from_meta(&meta));
            if meta.len() > MAX_SKILL_BYTES {
                out.skipped.push((rel.to_owned(), too_large(meta.len())));
            } else {
                out.files.push(rel.to_owned());
            }
        }
        other => record_absent(root, rel, &other, out, stamps),
    }
}

/// How many directories of the nested walk are watched for new entries
/// (`InputStamp::Listing`): the root, the directories one level down, those
/// that hold a nested guidance file, then those two levels down that hold a
/// package manifest (`Discovery::packages`), then the other ones two levels
/// down, in that order and by path. A guidance file added in a directory
/// past that (deeper, or past the count) is seen once something else
/// rebuilds the plan.
pub(crate) const MAX_LISTINGS: usize = 128;

/// A directory with more entries than this gets no `Listing`: a hook that
/// sees its mtime move would have to read all of them again.
pub(crate) const MAX_LISTED_ENTRIES: usize = 1024;

/// The entries one hook call reads again, over all the listed directories
/// whose mtime moved; past it the plan is rebuilt instead.
pub(crate) const MAX_RELISTED_ENTRIES: usize = 4096;

/// An entry of a directory `depth` levels below the root as it counts for
/// a `Listing` digest: one the nested walk acts on (`scan_nested_dir`), a
/// directory it goes into or reads rules and skills from, or a guidance
/// file. A source file is not one, and neither is a root directory such as
/// `.claude` whose skills are watched on their own.
fn listed_entry(name: &str, kind: &std::fs::FileType, depth: usize) -> Option<String> {
    if kind.is_symlink() {
        return None;
    }
    if kind.is_file() {
        return (depth > 0 && NESTED_GUIDANCE_FILES.contains(&name)).then(|| format!("f/{name}"));
    }
    if !kind.is_dir() || SKIP_DIRS.contains(&name) {
        return None;
    }
    let acted_on = if depth == 0 && name.starts_with('.') {
        !ALL_SKILL_DIRS.contains(&format!("{name}/skills").as_str())
    } else if name.starts_with('.') {
        matches!(name, ".claude" | ".agents" | ".agent" | ".gemini")
    } else {
        depth < MAX_NESTED_DEPTH
    };
    acted_on.then(|| format!("d/{name}"))
}

/// FNV-1a over the sorted entries: the same set gives the same digest,
/// whatever order the directory lists them in.
fn digest_of(mut entries: Vec<String>) -> u64 {
    entries.sort_unstable();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for entry in &entries {
        for byte in entry.bytes().chain(std::iter::once(0)) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

/// The `Listing` digest of `<root>/<rel>` (`.` for the root) as it is now:
/// one directory read, of at most `MAX_LISTED_ENTRIES` entries, each taken
/// from `entries_left`. `None` when it cannot be read within those.
pub(crate) fn listing_digest(root: &Path, rel: &str, entries_left: &mut usize) -> Option<u64> {
    let depth = if rel == "." { 0 } else { Path::new(rel).components().count() };
    let entries = std::fs::read_dir(root.join(rel)).ok()?;
    let mut listed = Vec::new();
    for (read, entry) in entries.flatten().enumerate() {
        if read >= MAX_LISTED_ENTRIES || *entries_left == 0 {
            return None;
        }
        *entries_left -= 1;
        let Ok(kind) = entry.file_type() else { continue };
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else { continue };
        listed.extend(listed_entry(name, &kind, depth));
    }
    Some(digest_of(listed))
}

/// Keeps the first `MAX_LISTINGS` `Listing` stamps (see there) and drops
/// the rest. `packages`: the directories that hold a package manifest.
fn keep_listings(stamps: &mut BTreeMap<String, InputStamp>, files: &[String], packages: &BTreeSet<String>) {
    let holders: BTreeSet<&str> = files.iter().filter_map(|f| f.rsplit_once('/').map(|(dir, _)| dir)).collect();
    let mut ranked: Vec<(u8, String)> = Vec::new();
    let mut dropped: Vec<String> = Vec::new();
    for (path, stamp) in stamps.iter() {
        if !matches!(stamp, InputStamp::Listing { .. }) {
            continue;
        }
        let depth = if path == "." { 0 } else { path.matches('/').count() + 1 };
        let rank = match depth {
            0 | 1 => depth as u8,
            _ if holders.contains(path.as_str()) => 2,
            2 if packages.contains(path) => 3,
            2 => 4,
            _ => {
                dropped.push(path.clone());
                continue;
            }
        };
        ranked.push((rank, path.clone()));
    }
    ranked.sort_unstable();
    dropped.extend(ranked.into_iter().skip(MAX_LISTINGS).map(|(_, path)| path));
    for path in dropped {
        stamps.remove(&path);
    }
}

/// Lists the `rules` or `skills` directory `rel` of a harness directory the
/// nested walk came upon. A missing one is watched: the directory it would
/// be in is there, and is no `Listing` of its own.
fn scan_guidance_dir(root: &Path, rel: &str, out: &mut Discovery, stamps: &mut Option<&mut BTreeMap<String, InputStamp>>) {
    match place(root, rel) {
        Place::Found(meta) if meta.is_dir() => {
            record_stamp(stamps, rel, plan::stamp_from_meta(&meta));
            if rel.ends_with("/skills") {
                walk_guides(root, rel, &is_skill_file, 0, 1, out, stamps);
            } else {
                walk_guides(root, rel, &|name| has_suffix(name, &[".md"]), 0, 1, out, stamps);
            }
        }
        other => record_absent(root, rel, &other, out, stamps),
    }
}

/// Scans a single directory during the nested walk, recording any matching
/// nested guidance files and `.claude/`/`.agents/`/`.agent/`/`.gemini/` rules or files,
/// and returning child subdirectory names to descend into (sorted).
fn scan_nested_dir(
    root: &Path,
    rel: &str,
    depth: usize,
    budget: &mut WalkBudget<'_>,
    out: &mut Discovery,
    stamps: &mut Option<&mut BTreeMap<String, InputStamp>>,
) -> Vec<String> {
    if depth > MAX_NESTED_DEPTH || !budget.left() {
        return Vec::new();
    }
    let dir = if rel.is_empty() { root.to_path_buf() } else { root.join(rel) };
    // Stamped before it is read, as every input: an entry added while the
    // walk reads it leaves a stale stamp.
    let before = stamps.as_ref().and_then(|_| std::fs::metadata(&dir).ok());
    let Ok(rd) = std::fs::read_dir(&dir) else { return Vec::new() };
    let mut subdirs: Vec<String> = Vec::new();
    let mut nested_claude = false;
    let mut nested_agents: Vec<&str> = Vec::new();
    let mut nested_gemini = false;
    let mut extra_dot_skill_dirs: Vec<String> = Vec::new();
    let mut listed: Option<Vec<String>> = before.as_ref().map(|_| Vec::new());

    for (read, entry) in rd.flatten().enumerate() {
        if !budget.take() {
            // Read in part: no digest of it.
            listed = None;
            break;
        }
        if read == MAX_LISTED_ENTRIES {
            listed = None;
        }
        let Ok(kind) = entry.file_type() else { continue };
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else { continue };
        if let Some(listed) = listed.as_mut() {
            listed.extend(listed_entry(name, &kind, depth));
        }
        if kind.is_symlink() {
            continue;
        }
        if kind.is_file() {
            if depth > 0 && NESTED_GUIDANCE_FILES.contains(&name) {
                record_file(&entry, format!("{rel}/{name}"), out, stamps);
            }
            if depth > 0 && PACKAGE_MANIFESTS.contains(&name) {
                out.packages.insert(rel.to_owned());
            }
        } else if kind.is_dir() {
            if SKIP_DIRS.contains(&name) {
                continue;
            }
            if rel.is_empty() && name.starts_with('.') {
                let candidate = format!("{name}/skills");
                if !ALL_SKILL_DIRS.contains(&candidate.as_str()) {
                    extra_dot_skill_dirs.push(candidate);
                }
                continue;
            }
            if !rel.is_empty() && name == ".claude" {
                nested_claude = true;
                continue;
            }
            if !rel.is_empty() && (name == ".agents" || name == ".agent") {
                nested_agents.push(if name == ".agents" { ".agents" } else { ".agent" });
                continue;
            }
            if !rel.is_empty() && name == ".gemini" {
                nested_gemini = true;
                continue;
            }
            if name.starts_with('.') {
                continue;
            }
            if depth < MAX_NESTED_DEPTH {
                subdirs.push(name.to_owned());
            }
        }
    }

    if let (Some(meta), Some(listed)) = (before, listed) {
        let key = if rel.is_empty() { "." } else { rel };
        let stamp = InputStamp::Listing { mtime_ns: plan::mtime_ns(&meta), digest: digest_of(listed) };
        record_stamp(stamps, key, stamp);
    }

    for skill_rel in extra_dot_skill_dirs {
        scan_guidance_dir(root, &skill_rel, out, stamps);
    }
    if nested_claude {
        record_direct_file(root, &format!("{rel}/.claude/CLAUDE.md"), out, stamps);
        scan_guidance_dir(root, &format!("{rel}/.claude/rules"), out, stamps);
        scan_guidance_dir(root, &format!("{rel}/.claude/skills"), out, stamps);
    }
    for agents in nested_agents {
        scan_guidance_dir(root, &format!("{rel}/{agents}/rules"), out, stamps);
        scan_guidance_dir(root, &format!("{rel}/{agents}/skills"), out, stamps);
    }
    if nested_gemini {
        record_direct_file(root, &format!("{rel}/.gemini/GEMINI.md"), out, stamps);
    }

    subdirs.sort_unstable();
    subdirs
}

/// The directory entries a walk may still read: a part of the count the whole
/// walk has. The next part is drawn when this one is used up, and what is
/// left of it at the end goes back. A directory is cut short only when the
/// whole count is spent: a part that runs out in the middle of a directory is
/// not the end of the walk.
struct WalkBudget<'a> {
    local: usize,
    shared: &'a AtomicUsize,
    /// An entry was asked for and there was none left.
    ran_out: bool,
}

impl<'a> WalkBudget<'a> {
    /// How much is drawn from the shared count at a time: little enough that
    /// `waits::THREADS` parts hold a small share of `MAX_WALK_ENTRIES`.
    const CHUNK: usize = 64;

    fn sharing(shared: &'a AtomicUsize) -> Self {
        WalkBudget { local: 0, shared, ran_out: false }
    }

    /// Whether an entry is left, drawing on the shared count if need be.
    fn left(&mut self) -> bool {
        if self.local > 0 {
            return true;
        }
        let mut cur = self.shared.load(Ordering::Relaxed);
        while cur > 0 {
            let take = cur.min(Self::CHUNK);
            match self.shared.compare_exchange_weak(cur, cur - take, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => {
                    self.local = take;
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
        self.ran_out = true;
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

impl Drop for WalkBudget<'_> {
    fn drop(&mut self) {
        self.shared.fetch_add(self.local, Ordering::Relaxed);
    }
}

fn walk_nested(
    root: &Path,
    rel: &str,
    depth: usize,
    budget: &mut WalkBudget<'_>,
    out: &mut Discovery,
    stamps: &mut Option<&mut BTreeMap<String, InputStamp>>,
) {
    let subdirs = scan_nested_dir(root, rel, depth, budget, out, stamps);
    for name in subdirs {
        if !budget.left() {
            break;
        }
        let path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        walk_nested(root, &path, depth + 1, budget, out, stamps);
    }
}

fn walk_nested_root(root: &Path, threads: usize, out: &mut Discovery, stamps: &mut Option<&mut BTreeMap<String, InputStamp>>) {
    if walk_nested_within(root, MAX_WALK_ENTRIES, threads, out, stamps) {
        out.skipped.push((
            String::from("."),
            format!(
                "the search for nested guidance files stopped after {MAX_WALK_ENTRIES} directory entries; a file deeper in the tree may not have been read"
            ),
        ));
    }
}

/// Walks the tree for nested guidance, reading at most `max_entries`
/// directory entries. True when that was not enough for the whole tree.
/// `threads` is 1 on a file system that answers at once: the top of the tree
/// is then read by this thread, and what is below by one for each processor.
fn walk_nested_within(
    root: &Path,
    max_entries: usize,
    threads: usize,
    out: &mut Discovery,
    stamps: &mut Option<&mut BTreeMap<String, InputStamp>>,
) -> bool {
    let entries_left = AtomicUsize::new(max_entries);
    let stamped = stamps.is_some();
    let (top_dirs, ran_out) = {
        let mut budget = WalkBudget::sharing(&entries_left);
        (scan_nested_dir(root, "", 0, &mut budget, out, stamps), budget.ran_out)
    };
    if ran_out {
        return true;
    }
    // `scan` of each directory, with a budget of its own, and what it found
    // put with the rest. Returns the directories to go on with, and whether
    // the count was spent.
    let mut each = |threads: usize, dirs: &[String], scan: &(dyn Fn(&str, &mut WalkBudget<'_>, &mut Found) -> Vec<String> + Sync)| {
        let scanned = waits::side_by_side(threads, dirs, |rel| {
            let mut found = Found::new(stamped);
            let mut budget = WalkBudget::sharing(&entries_left);
            let below = if budget.left() { scan(rel, &mut budget, &mut found) } else { Vec::new() };
            (found, below, budget.ran_out)
        });
        let (mut below, mut ran_out) = (Vec::new(), false);
        for (rel, (found, names, spent)) in dirs.iter().zip(scanned) {
            found.add_to(out, stamps);
            below.extend(names.into_iter().map(|name| format!("{rel}/{name}")));
            ran_out |= spent;
        }
        (below, ran_out)
    };
    let (work, ran_out) = each(threads, &top_dirs, &|rel, budget, found| {
        scan_nested_dir(root, rel, 1, budget, &mut found.out, &mut found.stamps.as_mut())
    });
    if ran_out {
        return true;
    }
    let workers = match threads {
        _ if work.len() < 8 => 1,
        1 => std::thread::available_parallelism().map_or(1, usize::from).min(8),
        threads => threads,
    };
    each(workers, &work, &|rel, budget, found| {
        walk_nested(root, rel, 2, budget, &mut found.out, &mut found.stamps.as_mut());
        Vec::new()
    })
    .1
}

/// What is at a place guidance is looked for.
enum Place {
    /// Its `symlink_metadata`.
    Found(std::fs::Metadata),
    /// It is reached through a link out of the repository
    /// (`paths::leaves_root`), which counts as not there: `.claude ->
    /// ../elsewhere` gives this repository no rules, and `ratchet lint
    /// --fix` nothing to rewrite outside it. A link to another place in the
    /// repository is followed.
    Outside,
    Nothing,
}

fn place(root: &Path, rel: &str) -> Place {
    match std::fs::symlink_metadata(root.join(rel)) {
        Err(_) => Place::Nothing,
        Ok(_) if crate::paths::leaves_root(root, rel).is_some() => Place::Outside,
        Ok(meta) => Place::Found(meta),
    }
}

/// `sample` times the first looks. They tell how many the others may be at a
/// time: `waits::THREADS` or 1. What is found is the same. Returned with it:
/// that number.
fn discover_inner(
    root: &Path,
    mut sample: waits::Sample,
    mut stamps: Option<&mut BTreeMap<String, InputStamp>>,
) -> Result<(Discovery, usize)> {
    let mut out = Discovery::default();
    // Stamped before it is read, present or not: the list appearing,
    // changing or going away is a different set of rules.
    record_stamp(&mut stamps, IGNORE_FILE, plan::stamp(root, IGNORE_FILE));
    let ignore = Ignore::load(root);
    for name in NESTED_GUIDANCE_FILES.iter().copied().chain(EXTRA_ROOT_FILES.iter().copied()) {
        sample.time(|| record_direct_file(root, name, &mut out, &mut stamps));
    }
    let threads = if sample.waits() { waits::THREADS } else { 1 };
    let dirs: Vec<&str> = ALL_SKILL_DIRS.into_iter().chain(RULES_DIRS.map(|(dir, _)| dir)).collect();
    let mut places = waits::side_by_side(threads, &dirs, |dir| place(root, dir)).into_iter();
    for (dir, place) in ALL_SKILL_DIRS.into_iter().zip(&mut places) {
        match place {
            Place::Found(meta) if meta.is_dir() => {
                record_stamp(&mut stamps, dir, plan::stamp_from_meta(&meta));
                walk_guides(root, dir, &is_skill_file, 0, threads, &mut out, &mut stamps);
            }
            other => record_absent(root, dir, &other, &mut out, &mut stamps),
        }
    }
    for ((dir, suffixes), place) in RULES_DIRS.into_iter().zip(places) {
        match place {
            Place::Found(meta) if meta.is_dir() => {
                record_stamp(&mut stamps, dir, plan::stamp_from_meta(&meta));
                walk_guides(root, dir, &|name| has_suffix(name, suffixes), 0, threads, &mut out, &mut stamps);
            }
            Place::Found(meta) if dir == ".clinerules" && meta.is_file() => {
                record_stamp(&mut stamps, dir, plan::stamp_from_meta(&meta));
                if meta.len() > MAX_SKILL_BYTES {
                    out.skipped.push((dir.to_owned(), too_large(meta.len())));
                } else {
                    out.files.push(dir.to_owned());
                }
            }
            other => record_absent(root, dir, &other, &mut out, &mut stamps),
        }
    }
    walk_nested_root(root, threads, &mut out, &mut stamps);
    if let Some(map) = stamps {
        keep_listings(map, &out.files, &out.packages);
    }

    if !ignore.is_empty() {
        let (ignored, kept) = std::mem::take(&mut out.files).into_iter().partition(|file| ignore.excludes(file));
        out.files = kept;
        out.ignored = ignored;
        out.skipped.retain(|(file, _)| !ignore.excludes(file));
    }
    out.ignored.sort_unstable();
    out.ignored.dedup();
    out.files.sort_unstable();
    out.files.dedup();
    out.dirs.sort_unstable();
    out.dirs.dedup();
    out.absent.sort_unstable();
    out.absent.dedup();
    out.skipped.sort_unstable();
    out.skipped.dedup();
    Ok((out, threads))
}

/// Lists the guidance files of the working tree at `root`. Missing
/// directories are not an error.
pub fn discover(root: &Path) -> Result<Discovery> {
    Ok(discover_inner(root, waits::Sample::default(), None)?.0)
}

/// Single-pass race-safe discovery that also records `InputStamp`s for every
/// discovered file, watched directory, absent entry, and skipped file. The
/// number is how many files to read at a time (`discover_inner`).
pub(crate) fn discover_with_stamps(root: &Path) -> Result<(Discovery, BTreeMap<String, InputStamp>, usize)> {
    let mut stamps = BTreeMap::new();
    let (found, threads) = discover_inner(root, waits::Sample::default(), Some(&mut stamps))?;
    Ok((found, stamps, threads))
}

/// True when `path` (repo-relative) is one of the scanned guidance locations.
pub fn is_guidance_path(path: &str) -> bool {
    classify_guidance(path).is_some()
}

/// Lists the guidance files as of commit `rev`: the names of `guidance_at`.
pub fn discover_at(root: &Path, rev: &str, deadline: Instant) -> Result<Vec<String>> {
    let tree = git::list_tree(root, rev, &[], deadline)?;
    Ok(guidance_at(root, rev, &tree, deadline)?.into_keys().collect())
}

/// The guidance files as of commit `rev` and their contents, by path:
/// `tree` (`git::list_tree` of `rev`, all of it) filtered with
/// `classify_guidance`, then read with `git cat-file`.
/// A file over `MAX_SKILL_BYTES` has no entry, as in the working tree. Used
/// by `ratchet check --ci`.
pub fn guidance_at(
    root: &Path,
    rev: &str,
    tree: &[git::TreeFile],
    deadline: Instant,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files: Vec<git::TreeFile> =
        tree.iter().filter(|f| !f.symlink && classify_guidance(&f.path).is_some()).cloned().collect();
    // With `.ratchet`, whose files are read one at a time.
    let mut wanted: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    wanted.push(".ratchet");
    git::fetch_missing(root, rev, &wanted, deadline);
    // The ignore file of that commit, not of the working tree: a commit
    // that lists a directory there removes its rules, and the comparison
    // of two commits has to see that.
    let ignore = match git::show_listed(root, tree, IGNORE_FILE, deadline)? {
        Some(bytes) => Ignore::parse(&String::from_utf8_lossy(&bytes)),
        None => Ignore::default(),
    };
    files.retain(|f| !ignore.excludes(&f.path));
    // One `git cat-file --batch` for the files, not a child for each. A
    // file that could not be read is not "a file without rules", so a
    // failure here is the failure of the whole.
    git::show_blobs(root, rev, &files, MAX_SKILL_BYTES, deadline).with_context(|| format!("reading the guidance files of {rev}"))
}

/// The block rules and scenarios of a set of guidance files.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SkillSet {
    /// One entry per file read, in `Discovery::files` order.
    pub files: Vec<SkillFile>,
    /// Compiled rule blocks in (file, line) order.
    pub rules: Vec<BlockRule>,
    /// Scenarios in (file, line) order, names not yet made unique.
    pub scenarios: Vec<Scenario>,
    /// E001 diagnostics of blocks that did not compile.
    pub diagnostics: Vec<Diagnostic>,
}

/// Reads and compiles `files` (repo-relative) through `read`.
pub fn load_skill_set(files: &[String], read: &dyn Fn(&str) -> Option<String>) -> SkillSet {
    let mut set = SkillSet::default();
    for path in files {
        let Some(text) = read(path) else { continue };
        let file = skill::parse_skill_file(path, &text);
        if !file.blocks.is_empty() {
            let compiled = skill::compile_file(&file);
            set.rules.extend(compiled.rules);
            set.scenarios.extend(compiled.scenarios);
            set.diagnostics.extend(compiled.diagnostics);
        }
        set.files.push(file);
    }
    set
}

/// Reads a guidance file of the working tree: a regular file inside the
/// size limit, valid UTF-8.
pub(crate) fn read_guidance(root: &Path, rel: &str) -> Option<String> {
    let path = root.join(rel);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SKILL_BYTES {
        return None;
    }
    String::from_utf8(std::fs::read(path).ok()?).ok()
}

/// `discover` + `load_skill_set` for the working tree.
pub fn load_working_tree(root: &Path) -> Result<SkillSet> {
    let found = discover(root)?;
    Ok(load_skill_set(&found.files, &|rel| read_guidance(root, rel)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ignore_file_lists_paths_and_nothing_cleverer() {
        let ignore = Ignore::parse("# examples\nexamples/\n./docs/archive\n\n  vendor/skills/  \nlegacy\\rules\nAGENTS.old.md\nexamples/*\n!keep\n../other\n/\n.\n");
        assert_eq!(ignore.paths(), ["AGENTS.old.md", "docs/archive", "examples", "legacy/rules", "vendor/skills"]);
        assert_eq!(ignore.unsupported, ["examples/*", "!keep", "../other", "/", "."]);
        for inside in ["examples/demo/AGENTS.md", "examples/a/.claude/skills/x/SKILL.md", "docs/archive/CLAUDE.md", "AGENTS.old.md", "examples"] {
            assert!(ignore.excludes(inside), "{inside}");
        }
        // A name that only starts the same way is another directory.
        for outside in ["AGENTS.md", "examples-old/AGENTS.md", "docs/AGENTS.md", "src/examples/AGENTS.md", "docs/archived/CLAUDE.md"] {
            assert!(!ignore.excludes(outside), "{outside}");
        }
        assert!(Ignore::parse("# nothing\n\n").is_empty());
        assert!(!Ignore::default().excludes("AGENTS.md"));
    }
    use crate::testutil::{git as run_git, temp_dir, write};
    use std::time::Duration;

    const RULE: &str = "# pnpm-only\nNever npm.\n\n```rule\nwhen: run\ndeny: npm\n```\n";

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    #[test]
    fn discovers_root_files_nested_rules_and_skills() {
        let root = temp_dir("skills-discover");
        write(&root, "CLAUDE.md", RULE);
        write(&root, "GEMINI.md", "plain\n");
        write(&root, "docs/AGENTS.md", RULE);
        write(&root, "packages/api/CLAUDE.md", RULE);
        write(&root, ".claude/rules/git.md", RULE);
        write(&root, ".claude/rules/notes.txt", RULE);
        write(&root, "node_modules/pkg/CLAUDE.md", RULE);
        write(&root, "target/debug/AGENTS.md", RULE);
        write(&root, "dist/CLAUDE.md", RULE);
        write(&root, "vendor/lib/AGENTS.md", RULE);
        write(&root, "fixtures/sample/CLAUDE.md", RULE);
        write(&root, ".claude/skills/release/SKILL.md", RULE);
        write(&root, ".claude/skills/release/notes.md", RULE);
        write(&root, ".agents/skills/a/b/SKILL.md", RULE);
        write(&root, "skills/SKILL.md", RULE);
        write(&root, "skills/1/2/3/4/5/6/SKILL.md", RULE);
        write(&root, "skills/1/2/3/4/5/6/7/SKILL.md", RULE);
        write(&root, "skills/skill.md", RULE);
        write(&root, "other/skills/x/SKILL.md", RULE);
        let found = discover(&root).unwrap();
        assert_eq!(
            found.files,
            [
                ".agents/skills/a/b/SKILL.md",
                ".claude/rules/git.md",
                ".claude/skills/release/SKILL.md",
                "CLAUDE.md",
                "GEMINI.md",
                "docs/AGENTS.md",
                "packages/api/CLAUDE.md",
                "skills/1/2/3/4/5/6/SKILL.md",
                "skills/SKILL.md"
            ]
        );
        assert!(found.absent.contains(&"AGENTS.md".to_string()));
        assert!(found.absent.contains(&".cursorrules".to_string()));
        assert!(found.dirs.contains(&".claude/rules".to_string()));
        assert!(found.dirs.contains(&".claude/skills/release".to_string()));
        assert!(found.dirs.contains(&"skills/1/2/3/4/5/6".to_string()));
        assert!(!found.dirs.contains(&"skills/1/2/3/4/5/6/7".to_string()), "past the depth limit");
        assert!(!found.dirs.contains(&"packages/api".to_string()), "arbitrary source dirs stay out of cache dirs");
        assert!(found.skipped.is_empty());

        let set = load_working_tree(&root).unwrap();
        assert_eq!(set.files.len(), 9);
        assert_eq!(set.rules.len(), 8, "GEMINI.md has no block");
        assert!(set.diagnostics.is_empty());
    }

    #[test]
    fn discovers_all_nine_harness_guidance_formats_and_matches_git_tree() {
        let root = temp_dir("skills-all-harnesses");
        write(&root, "CLAUDE.local.md", RULE);
        write(&root, "AGENT.md", RULE);
        write(&root, "AGENTS.override.md", RULE);
        write(&root, ".claude/CLAUDE.md", RULE);
        write(&root, ".gemini/GEMINI.md", RULE);
        write(&root, ".claude/rules/sub/deep.md", RULE);
        write(&root, ".agents/rules/style.md", RULE);
        write(&root, "packages/web/.agents/rules/web.md", RULE);
        write(&root, ".cursor/rules/ts.md", RULE);
        write(&root, ".cursor/rules/nested/react.mdc", RULE);
        write(&root, ".cursor/rules/ignore.txt", RULE);
        write(&root, ".cursorrules", RULE);
        write(&root, ".windsurf/rules/sub/wf.md", RULE);
        write(&root, ".windsurfrules", RULE);
        write(&root, ".clinerules/sub/cline.md", RULE);
        write(&root, ".amp/rules/amp.md", RULE);
        write(&root, ".github/copilot-instructions.md", RULE);
        write(&root, ".github/instructions/nested/api.instructions.md", RULE);
        write(&root, ".github/instructions/notes.md", RULE);
        write(&root, ".gemini/skills/deploy/SKILL.md", RULE);
        write(&root, ".codex/skills/lint/SKILL.md", RULE);
        write(&root, ".opencode/skills/test/SKILL.md", RULE);
        write(&root, ".amp/skills/ship/SKILL.md", RULE);

        let found = discover(&root).unwrap();
        assert_eq!(
            found.files,
            [
                ".agents/rules/style.md",
                ".amp/rules/amp.md",
                ".amp/skills/ship/SKILL.md",
                ".claude/CLAUDE.md",
                ".claude/rules/sub/deep.md",
                ".clinerules/sub/cline.md",
                ".codex/skills/lint/SKILL.md",
                ".cursor/rules/nested/react.mdc",
                ".cursor/rules/ts.md",
                ".cursorrules",
                ".gemini/GEMINI.md",
                ".gemini/skills/deploy/SKILL.md",
                ".github/copilot-instructions.md",
                ".github/instructions/nested/api.instructions.md",
                ".opencode/skills/test/SKILL.md",
                ".windsurf/rules/sub/wf.md",
                ".windsurfrules",
                "AGENT.md",
                "AGENTS.override.md",
                "CLAUDE.local.md",
                "packages/web/.agents/rules/web.md",
            ]
        );

        run_git(&root, &["init", "-q"]);
        run_git(&root, &["add", "-A"]);
        run_git(&root, &["commit", "-q", "-m", "init"]);
        assert_eq!(discover_at(&root, "HEAD", deadline()).unwrap(), found.files);
    }

    #[test]
    fn clinerules_works_as_single_file_too() {
        let root = temp_dir("skills-clinerules-file");
        write(&root, ".clinerules", RULE);
        let found = discover(&root).unwrap();
        assert_eq!(found.files, [".clinerules"]);
        assert_eq!(
            classify_guidance(".clinerules"),
            Some(GuidanceMeta { always_loaded: true, describes_repo: true })
        );
    }

    #[test]
    fn classify_guidance_metadata_semantics() {
        assert_eq!(
            classify_guidance("CLAUDE.md"),
            Some(GuidanceMeta { always_loaded: true, describes_repo: true })
        );
        assert_eq!(
            classify_guidance("CLAUDE.local.md"),
            Some(GuidanceMeta { always_loaded: true, describes_repo: true })
        );
        assert_eq!(
            classify_guidance("AGENTS.override.md"),
            Some(GuidanceMeta { always_loaded: true, describes_repo: true })
        );
        assert_eq!(
            classify_guidance(".gemini/GEMINI.md"),
            Some(GuidanceMeta { always_loaded: true, describes_repo: true })
        );
        assert_eq!(
            classify_guidance(".cursor/rules/nested/ts.mdc"),
            Some(GuidanceMeta { always_loaded: false, describes_repo: true })
        );
        assert_eq!(
            classify_guidance(".github/instructions/api.instructions.md"),
            Some(GuidanceMeta { always_loaded: false, describes_repo: true })
        );
        assert_eq!(
            classify_guidance(".windsurf/rules/style.md"),
            Some(GuidanceMeta { always_loaded: false, describes_repo: true })
        );
        assert_eq!(
            classify_guidance("skills/release/SKILL.md"),
            Some(GuidanceMeta { always_loaded: false, describes_repo: false })
        );
        assert_eq!(
            classify_guidance(".claude/skills/release/SKILL.md"),
            Some(GuidanceMeta { always_loaded: false, describes_repo: true })
        );
        assert_eq!(
            classify_guidance(".amp/skills/release/SKILL.md"),
            Some(GuidanceMeta { always_loaded: false, describes_repo: true })
        );
        assert_eq!(classify_guidance("node_modules/pkg/CLAUDE.md"), None);
        assert_eq!(classify_guidance("other/skills/x/SKILL.md"), None);
    }

    #[test]
    fn the_ignore_list_is_read_past_bytes_that_are_not_text() {
        let root = temp_dir("skills-ignore-bytes");
        std::fs::create_dir_all(root.join(".ratchet")).unwrap();
        for list in [&b"# caf\xe9\nexamples/\n"[..], b"\xef\xbb\xbfexamples/\n", b"\xef\xbb\xbf# note\r\nexamples/\r\n"] {
            std::fs::write(root.join(IGNORE_FILE), list).unwrap();
            let ignore = Ignore::load(&root);
            assert!(ignore.excludes("examples/AGENTS.md"), "{list:?}");
            assert_eq!(ignore.unsupported, Vec::<String>::new());
        }
    }

    #[test]
    fn an_empty_repo_has_nothing() {
        let root = temp_dir("skills-empty");
        let found = discover(&root).unwrap();
        assert!(found.files.is_empty() && found.dirs.is_empty());
        // Everything looked for at the root, each once.
        assert_eq!(found.absent.len(), NESTED_GUIDANCE_FILES.len() + EXTRA_ROOT_FILES.len() + ALL_SKILL_DIRS.len() + RULES_DIRS.len());
        assert_eq!(load_working_tree(&root).unwrap(), SkillSet::default());
    }

    #[test]
    fn large_files_non_utf8_and_symlinks_are_left_out() {
        let root = temp_dir("skills-odd");
        write(&root, "CLAUDE.md", &"x".repeat(MAX_SKILL_BYTES as usize + 1));
        std::fs::write(root.join("AGENTS.md"), [0xff, 0xfe, b'\n']).unwrap();
        write(&root, "real/SKILL.md", RULE);
        write(&root, "skills/keep/SKILL.md", RULE);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("real"), root.join("skills/linked")).unwrap();
            std::os::unix::fs::symlink(root.join("real/SKILL.md"), root.join("GEMINI.md")).unwrap();
        }
        let found = discover(&root).unwrap();
        assert_eq!(found.files, ["AGENTS.md", "skills/keep/SKILL.md"]);
        assert_eq!(found.skipped.len(), 1);
        assert_eq!(found.skipped[0].0, "CLAUDE.md");
        let set = load_working_tree(&root).unwrap();
        assert_eq!(set.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["skills/keep/SKILL.md"]);
    }

    #[test]
    fn discovery_at_a_revision_matches_the_working_tree() {
        let root = temp_dir("skills-rev");
        run_git(&root, &["init", "-q"]);
        write(&root, "CLAUDE.md", RULE);
        write(&root, "docs/CLAUDE.md", RULE);
        write(&root, ".claude/rules/style.md", RULE);
        write(&root, "node_modules/x/CLAUDE.md", RULE);
        write(&root, ".claude/skills/release/SKILL.md", RULE);
        write(&root, ".claude/skills/release/notes.md", RULE);
        write(&root, "skills/1/2/3/4/5/6/SKILL.md", RULE);
        write(&root, "skills/1/2/3/4/5/6/7/SKILL.md", RULE);
        write(&root, "skills/name with space/SKILL.md", RULE);
        run_git(&root, &["add", "-A"]);
        run_git(&root, &["commit", "-q", "-m", "one"]);
        let at_head = discover_at(&root, "HEAD", deadline()).unwrap();
        assert_eq!(at_head, discover(&root).unwrap().files);
        assert_eq!(at_head.len(), 6);
        assert!(at_head.contains(&"docs/CLAUDE.md".to_string()));
        assert!(at_head.contains(&".claude/rules/style.md".to_string()));
        assert!(at_head.contains(&"skills/name with space/SKILL.md".to_string()));

        std::fs::remove_file(root.join("CLAUDE.md")).unwrap();
        write(&root, "AGENTS.md", RULE);
        assert_eq!(discover_at(&root, "HEAD", deadline()).unwrap(), at_head);
        assert!(discover_at(&root, "no-such-rev", deadline()).is_err());
    }

    #[test]
    fn a_large_guide_at_a_revision_is_passed_over_and_the_rest_is_read() {
        let root = temp_dir("skills-rev-large");
        run_git(&root, &["init", "-q"]);
        let limit = MAX_SKILL_BYTES as usize;
        // More than a child may print. It is listed first, so the others
        // are read only when it has been passed over.
        write(&root, "AGENTS.md", &"x\n".repeat(35 * 1024 * 1024));
        write(&root, "CLAUDE.md", &"x".repeat(limit + 1));
        write(&root, "GEMINI.md", &"x".repeat(limit));
        write(&root, "skills/keep/SKILL.md", RULE);
        run_git(&root, &["add", "-A"]);
        run_git(&root, &["commit", "-q", "-m", "one"]);
        let tree = git::list_tree(&root, "HEAD", &[], deadline()).unwrap();
        let at_head = guidance_at(&root, "HEAD", &tree, deadline()).unwrap();
        assert_eq!(at_head.keys().collect::<Vec<_>>(), ["GEMINI.md", "skills/keep/SKILL.md"]);
        assert_eq!(at_head["GEMINI.md"].len(), limit);
        assert_eq!(at_head["skills/keep/SKILL.md"], RULE.as_bytes());
        assert_eq!(discover(&root).unwrap().files, ["GEMINI.md", "skills/keep/SKILL.md"]);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn guidance_paths() {
        assert!(is_guidance_path("CLAUDE.md"));
        assert!(is_guidance_path("CLAUDE.local.md"));
        assert!(is_guidance_path("AGENT.md"));
        assert!(is_guidance_path("AGENTS.override.md"));
        assert!(is_guidance_path(".gemini/GEMINI.md"));
        assert!(is_guidance_path("docs/CLAUDE.md"));
        assert!(is_guidance_path("packages/api/AGENTS.md"));
        assert!(is_guidance_path(".claude/rules/git.md"));
        assert!(is_guidance_path(".claude/rules/sub/git.md"));
        assert!(is_guidance_path("packages/api/.claude/rules/git.md"));
        assert!(is_guidance_path(".agents/rules/style.md"));
        assert!(is_guidance_path("packages/api/.agents/rules/style.md"));
        assert!(is_guidance_path(".cursor/rules/ts.md"));
        assert!(is_guidance_path(".cursor/rules/sub/react.mdc"));
        assert!(!is_guidance_path(".cursor/rules/notes.txt"));
        assert!(is_guidance_path(".cursorrules"));
        assert!(is_guidance_path(".windsurfrules"));
        assert!(is_guidance_path(".windsurf/rules/sec.md"));
        assert!(is_guidance_path(".clinerules"));
        assert!(is_guidance_path(".clinerules/sec.md"));
        assert!(is_guidance_path(".github/copilot-instructions.md"));
        assert!(is_guidance_path(".github/instructions/api.instructions.md"));
        assert!(!is_guidance_path(".github/instructions/README.md"));
        assert!(is_guidance_path("skills/SKILL.md"));
        assert!(is_guidance_path(".claude/skills/a/SKILL.md"));
        assert!(is_guidance_path(".gemini/skills/a/SKILL.md"));
        assert!(!is_guidance_path("node_modules/pkg/CLAUDE.md"));
        assert!(!is_guidance_path("target/CLAUDE.md"));
        assert!(!is_guidance_path("fixtures/CLAUDE.md"));
        assert!(!is_guidance_path(".hidden/CLAUDE.md"));
        assert!(!is_guidance_path("skills/a/README.md"));
        assert!(!is_guidance_path("skillsx/SKILL.md"));
        assert!(!is_guidance_path("skills"));
    }

    #[test]
    fn parallel_nested_walk_discovers_and_stamps_deterministically() {
        let root = temp_dir("skills-parallel-nested");
        for top in ["apps", "packages", "services", "tools"] {
            for sub in ["alpha", "beta", "gamma", "delta"] {
                write(&root, &format!("{top}/{sub}/src/index.ts"), "export const x = 1;\n");
            }
        }
        write(&root, "apps/alpha/CLAUDE.md", RULE);
        write(&root, "packages/beta/sub/AGENTS.md", RULE);
        write(&root, "services/gamma/.claude/rules/sec.md", RULE);
        write(&root, "tools/delta/.agents/rules/ops.md", RULE);

        let (found, stamps, _) = discover_with_stamps(&root).unwrap();
        assert_eq!(
            found.files,
            [
                "apps/alpha/CLAUDE.md",
                "packages/beta/sub/AGENTS.md",
                "services/gamma/.claude/rules/sec.md",
                "tools/delta/.agents/rules/ops.md",
            ]
        );
        for f in &found.files {
            assert!(
                matches!(stamps.get(f), Some(InputStamp::File { .. })),
                "missing file stamp for {f}"
            );
        }
    }

    /// On a file system that makes each call wait, many looks are under way at
    /// a time. What they find is what one after the other finds.
    #[test]
    fn many_threads_discover_what_one_does() {
        let root = temp_dir("skills-waits");
        write(&root, "CLAUDE.md", RULE);
        write(&root, ".clinerules/a.md", RULE);
        for i in 0..40 {
            write(&root, &format!(".claude/skills/s{i:02}/SKILL.md"), RULE);
            write(&root, &format!(".claude/skills/s{i:02}/references/more.md"), "x");
            write(&root, &format!(".cursor/rules/r{i:02}.mdc"), RULE);
            write(&root, &format!("skills/group/s{i:02}/SKILL.md"), RULE);
            write(&root, &format!("top{i:02}/AGENTS.md"), RULE);
            write(&root, &format!("packages/p{i:02}/package.json"), "{}");
            write(&root, &format!("packages/p{i:02}/a/b/CLAUDE.md"), RULE);
        }
        write(&root, ".cursor/rules/deep/er/r.md", RULE);
        write(&root, "packages/p03/.claude/rules/r.md", RULE);
        write(&root, "packages/p04/.agents/skills/s/SKILL.md", RULE);
        write(&root, "skills/group/node_modules/x/SKILL.md", RULE);
        write(&root, "skills/large/SKILL.md", &"x".repeat(MAX_SKILL_BYTES as usize + 1));
        write(&root, ".ratchet/ignore", "top07\n");
        #[cfg(unix)]
        {
            let elsewhere = temp_dir("skills-waits-elsewhere");
            write(&elsewhere, "skills/out/SKILL.md", RULE);
            std::os::unix::fs::symlink(&elsewhere, root.join(".gemini")).unwrap();
            std::os::unix::fs::symlink(root.join("skills/group/s01"), root.join("skills/linked")).unwrap();
        }
        let sample = |waits: bool| waits::Sample::slow_from(if waits { Duration::ZERO } else { Duration::MAX });
        let look = |threads: usize| {
            let mut stamps = BTreeMap::new();
            let (found, used) = discover_inner(&root, sample(threads > 1), Some(&mut stamps)).unwrap();
            assert_eq!(used, threads, "the first looks decide");
            (found, stamps)
        };
        let one = look(1);
        assert_eq!(one.0.files.len(), 5 * 40 + 5 - 1, "{:?}", one.0.files);
        assert_eq!((one.0.ignored.len(), one.0.skipped.len()), (1, 1));
        assert!(one.0.packages.len() == 40 && one.0.absent.iter().any(|path| path == ".amp/skills"));
        for _ in 0..3 {
            assert_eq!(look(waits::THREADS), one);
        }
        // The lists alone, as `discover` asks for them.
        assert_eq!(discover_inner(&root, sample(true), None).unwrap().0, one.0);

        // And a tree of too many entries is said to be one, wherever the
        // count ends: in the root, a level down, further down.
        for threads in [1, waits::THREADS] {
            for (entries, spent) in [(3, true), (60, true), (150, true), (10_000, false)] {
                assert_eq!(walk_nested_within(&root, entries, threads, &mut Discovery::default(), &mut None), spent, "{threads} {entries}");
            }
        }
    }

    /// Many threads may be in deep directories at once, and a process may have
    /// only so many files open.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_walk_holds_one_directory_open_for_each_thread() {
        use std::sync::Mutex;
        let root = temp_dir("skills-open");
        for i in 0..40 {
            write(&root, &format!("skills/s{i:02}/a/b/c/d/e/SKILL.md"), RULE);
        }
        write(&root, "few/a/b/c/d/e/f/SKILL.md", RULE);
        let walk = |rel: &str, threads: usize| {
            let (open, seen) = (AtomicUsize::new(0), Mutex::new(BTreeSet::new()));
            let wanted = |name: &str| {
                // Not the ones of the other tests of this process.
                let fds = std::fs::read_dir("/proc/self/fd").unwrap().flatten();
                let ours = fds.filter(|fd| std::fs::read_link(fd.path()).is_ok_and(|to| to.starts_with(&root))).count();
                open.fetch_max(ours, Ordering::Relaxed);
                seen.lock().unwrap().insert(format!("{:?}", std::thread::current().id()));
                std::thread::sleep(Duration::from_millis(2));
                is_skill_file(name)
            };
            let mut out = Discovery::default();
            walk_guides(&root, rel, &wanted, 0, threads, &mut out, &mut Some(&mut BTreeMap::new()));
            (out.files.len(), open.into_inner(), seen.into_inner().unwrap().len())
        };
        assert_eq!(walk("skills", 1), (40, 1, 1));
        assert_eq!(walk("few", waits::THREADS), (1, 1, 1));
        let (files, open, threads) = walk("skills", waits::THREADS);
        assert!(files == 40 && threads > 4 && open <= threads + 1, "{files} files, {open} open, {threads} threads");
    }

    #[test]
    fn a_part_of_the_walk_budget_running_out_does_not_cut_a_directory_short() {
        // One directory with more entries than a worker draws at a time.
        let root = temp_dir("skills-budget-refill");
        for i in 0..(2 * WalkBudget::CHUNK) {
            write(&root, &format!("a/b/f{i}"), "");
        }
        write(&root, "a/b/AGENTS.md", RULE);
        write(&root, "a/b/c/CLAUDE.md", RULE);
        let shared = AtomicUsize::new(10_000);
        let mut budget = WalkBudget::sharing(&shared);
        let mut out = Discovery::default();
        let subdirs = scan_nested_dir(&root, "a/b", 2, &mut budget, &mut out, &mut None);
        assert_eq!(out.files, ["a/b/AGENTS.md"]);
        assert_eq!(subdirs, ["c"]);
        assert!(!budget.ran_out);

        // The report of issue 24: the nested file is three directories down
        // in a tree wide enough for the parallel walk.
        let root = temp_dir("skills-budget-issue-24");
        write(&root, "AGENTS.md", RULE);
        for i in 0..250 {
            write(&root, &format!("a/1/f{i}"), "");
        }
        for i in 0..100 {
            write(&root, &format!("a/1/b/f{i}"), "");
        }
        write(&root, "a/1/b/AGENTS.md", RULE);
        for n in 2..=8 {
            // Each with a few directories of its own, every one with a file
            // that has to be found.
            for d in 0..6 {
                for i in 0..60 {
                    write(&root, &format!("a/{n}/d{d}/f{i}"), "");
                }
                write(&root, &format!("a/{n}/d{d}/AGENTS.md"), RULE);
            }
        }
        for _ in 0..3 {
            let (found, stamps, _) = discover_with_stamps(&root).unwrap();
            assert_eq!(found.files.len(), 2 + 7 * 6, "{:?}", found.files);
            assert!(found.files.iter().any(|f| f == "a/1/b/AGENTS.md"));
            assert!(found.skipped.is_empty(), "{:?}", found.skipped);
            assert!(found.files.iter().all(|f| stamps.contains_key(f)));
        }
    }

    #[test]
    fn a_walk_that_spends_its_whole_budget_says_so() {
        let root = temp_dir("skills-budget-spent");
        for n in 0..10 {
            for i in 0..20 {
                write(&root, &format!("a/{n}/f{i}"), "");
            }
            write(&root, &format!("a/{n}/AGENTS.md"), RULE);
        }
        let mut out = Discovery::default();
        assert!(walk_nested_within(&root, 60, 1, &mut out, &mut None));
        assert!(out.files.len() < 10, "{:?}", out.files);
        let mut out = Discovery::default();
        assert!(!walk_nested_within(&root, 10_000, 1, &mut out, &mut None));
        // Files only: there is no directory left to notice that it ended.
        let flat = temp_dir("skills-budget-flat");
        (0..9).for_each(|i| write(&flat, &format!("f{i}"), ""));
        assert!(walk_nested_within(&flat, 5, 1, &mut Discovery::default(), &mut None));
        assert!(!walk_nested_within(&flat, 9, 1, &mut Discovery::default(), &mut None));
        assert_eq!(out.files.len(), 10);
        // The real walk has room for this tree, and says nothing.
        assert!(discover(&root).unwrap().skipped.is_empty());
    }

    #[test]
    fn nested_skills_and_rules_dirs_are_recorded_in_stamps_and_dirs() {
        let root = temp_dir("skills-nested-stamps");
        write(&root, "packages/app/.agent/skills/s1/SKILL.md", RULE);
        write(&root, "packages/app/.claude/skills/s1/SKILL.md", RULE);
        write(&root, "packages/app/.agents/skills/s1/SKILL.md", RULE);
        write(&root, "packages/app/.agent/rules/r1.md", RULE);
        write(&root, "packages/app/.claude/rules/r1.md", RULE);
        write(&root, "packages/app/.agents/rules/r1.md", RULE);

        let (found, stamps, _) = discover_with_stamps(&root).unwrap();
        for dir in [
            "packages/app/.agent/skills",
            "packages/app/.claude/skills",
            "packages/app/.agents/skills",
            "packages/app/.agent/rules",
            "packages/app/.claude/rules",
            "packages/app/.agents/rules",
        ] {
            assert!(found.dirs.iter().any(|d| d == dir), "missing {dir} in dirs: {:?}", found.dirs);
            assert!(
                matches!(stamps.get(dir), Some(InputStamp::Dir { .. })),
                "missing dir stamp for {dir}: {stamps:?}"
            );
        }
    }
}
