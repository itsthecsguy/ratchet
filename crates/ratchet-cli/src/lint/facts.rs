//! Repository filesystem facts (`RepoFacts`, `DiskFacts`) and per-run cache (`Cached`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use ratchet_core::skill::{MAX_SKILL_BYTES, SKILL_FILE_NAME};
use ratchet_io::skills;

use crate::detect::{self, Language, Toolchain};

use super::infer_toolchain;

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
    /// `path_exists`, with what the earlier questions of this run found out
    /// (`KnownPaths`). The answer is the same.
    fn path_exists_knowing(&self, root: &Path, rel: &str, _known: &KnownPaths) -> bool {
        self.path_exists(root, rel)
    }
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
    /// `is_ignored` for several paths at once, in their order. One child
    /// process on disk, however many paths. `None` when git could not
    /// answer this time.
    fn ignored_among(&self, root: &Path, rels: &[String]) -> Option<Vec<bool>> {
        Some(rels.iter().map(|rel| self.is_ignored(root, rel)).collect())
    }
    /// Does some directory of the repository hold this relative path? A
    /// guidance file sometimes writes a path relative to a directory it
    /// has just named ("the plugin's `assets/logo.png`"); such a path
    /// exists, only not from the root. Unknown counts as yes.
    fn exists_somewhere(&self, _root: &Path, _rel: &str) -> bool {
        true
    }
    /// What `exists_somewhere` searches, listed once. `None` when it is
    /// unknown or too much to list; `exists_somewhere` is then asked for
    /// each path.
    fn search_index(&self, _root: &Path) -> Option<SearchIndex> {
        None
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
    /// Looks below `dir` (repo-relative, `""` for the root) for a file
    /// `wanted` accepts, among the files `repo_files` would list there, and
    /// reads at most `limit` file names doing so. `Some(true)` at the first
    /// one; `Some(false)` when every file below `dir` was seen and none
    /// was; `None` when the limit ran out or it cannot tell. W108 asks this
    /// before it pays for a list of every file in the repository.
    fn probe_files(&self, _root: &Path, _dir: &str, _limit: &mut usize, _wanted: &dyn Fn(&str) -> bool) -> Option<bool> {
        None
    }
    /// Reads a local source file (capped at 256 KiB) for W103 symbol checks.
    fn read_source_file(&self, _root: &Path, _rel: &str) -> Option<String> {
        None
    }
    /// The text of every file under `dir` that is not prose (a script, a
    /// config, a test), for asking whether a skill's own code names a path.
    /// `None` when there is more than a lint run should read.
    fn code_under(&self, _root: &Path, _dir: &str) -> Option<Vec<String>> {
        Some(Vec::new())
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
pub(super) const ENV_EXAMPLE_FILES: [&str; 3] = [".env.example", ".env.sample", ".env.template"];
/// Directories skipped when indexing repository files for W108.
pub(super) const REPO_INDEX_SKIP_DIRS: [&str; 17] = [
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
/// Files read, at most, to see whether a skill's own code names a path.
const MAX_CODE_SEARCH_FILES: usize = 400;
/// And their size together.
const MAX_CODE_SEARCH_BYTES: usize = 8 * 1024 * 1024;
/// Extensions of prose: a path named there is a reference like the one
/// being checked, not evidence that some code writes the file.
pub(super) const PROSE_EXTENSIONS: [&str; 6] = ["md", "mdx", "mdc", "markdown", "rst", "txt"];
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

/// Entry names `search_index` lists before it gives up: a repository of
/// more files than this is searched for each path as before.
const MAX_SEARCH_NAMES: usize = 400_000;

/// Paths `Cached::exists_somewhere` searches for one by one before it
/// lists the repository. Most runs have no such path or one. The list costs
/// a little more than one walk, so a repository with exactly two pays for
/// it, and it saves time from the third on. One of more than
/// `MAX_SEARCH_NAMES` names pays once for a list that is given up. A higher
/// number only moves the point where the list pays.
const WALKS_BEFORE_INDEX: usize = 1;

/// Paths `Cached::neighbours_with` and `Cached::neighbour_has` look for in
/// each entry of a directory before they list those entries.
const LOOKS_BEFORE_LISTING: usize = 8;

/// The entries of a repository by name (`RepoFacts::search_index`).
/// Directories are repo-relative, `""` for the root.
#[derive(Debug, Default)]
pub struct SearchIndex {
    /// For each entry name, the directories that have an entry of that name.
    dirs: BTreeMap<String, Vec<String>>,
    /// Names of the entries that may have something below them which is not
    /// listed: symlinks, the directories the walk never enters and `unread`.
    closed: BTreeSet<String>,
    /// The directories that could not be read.
    unread: Vec<String>,
}

impl SearchIndex {
    /// Is `rel`, plain names between slashes, below one of the directories?
    /// `on_disk` looks at one path, where the list does not say.
    fn holds(&self, rel: &str, on_disk: impl Fn(&str) -> bool) -> bool {
        let (above, leaf) = rel.rsplit_once('/').unwrap_or(("", rel));
        let ends_with_above =
            |dir: &String| above.is_empty() || dir.strip_suffix(above).is_some_and(|before| before.is_empty() || before.ends_with('/'));
        if self.dirs.get(leaf).is_some_and(|dirs| dirs.iter().any(ends_with_above)) {
            return true;
        }
        let below = |dir: &String| on_disk(&if dir.is_empty() { rel.to_owned() } else { format!("{dir}/{rel}") });
        if self.unread.iter().any(below) {
            return true;
        }
        let first = rel.split('/').next().unwrap_or(rel);
        above.split('/').any(|part| self.closed.contains(part)) && self.dirs.get(first).is_some_and(|dirs| dirs.iter().any(below))
    }
}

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

/// Whether a name counts only as its directory lists it. The file systems of
/// macOS and Windows find `readme.md` for `README.md`, and a reference in the
/// wrong case is broken everywhere else.
const EXACT_NAMES: bool = cfg!(any(target_os = "macos", target_os = "windows"));

/// Case-exact existence check for `base.join(rel)`.
fn path_exists_exact(base: &Path, rel: &str) -> bool {
    base.join(rel).symlink_metadata().is_ok() && (!EXACT_NAMES || listed_as_written(base, rel))
}

/// Is every component of `rel` in the list of the directory above it?
fn listed_as_written(base: &Path, rel: &str) -> bool {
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

/// Names kept of one directory. One that is not among them is asked for by
/// itself.
const MAX_KNOWN_NAMES: usize = 4096;

/// What one lint run knows of its repositories' directories. A guidance file
/// is checked against every directory above it, and most of the places it
/// could mean are not there: a repository of 300 guides asks 80,000 times
/// about 1,400 directories. Each is listed once here, and a path is looked
/// for on disk only when the lists do not rule it out.
///
/// For one run and no longer: `ratchet lint --fix` lints again after it has
/// changed the files.
#[derive(Default)]
pub struct KnownPaths {
    roots: RwLock<BTreeMap<OsString, Arc<KnownRoot>>>,
}

/// What a directory lists; `None` for one that is not there.
type Names = Option<Arc<Listed>>;

struct Listed {
    /// Up to `MAX_KNOWN_NAMES` of them, and none when it cannot be listed.
    names: HashSet<OsString>,
    /// There are more.
    more: bool,
}

/// By path: repo-relative, plain names between slashes, `""` for the root.
#[derive(Default)]
struct KnownRoot {
    dirs: RwLock<HashMap<String, Names>>,
    /// The paths looked for on disk, and whether they were there: listed as
    /// they are written, if that counts and the known names left it open.
    looked: RwLock<HashMap<String, bool>>,
}

/// Is `rel` one or more plain names between slashes? `under_root` takes more
/// (`./a`, `a//b`, `a/`), but the checks do not write a path like that.
fn is_plain(rel: &str) -> bool {
    let plain = |name: &str| !matches!(name, "" | "." | "..") && !(cfg!(windows) && name.contains(['\\', ':']));
    rel.split('/').all(plain)
}

impl KnownPaths {
    /// `path_exists_exact(root, rel)` for a plain path. The lists only ever
    /// say no: the last word on a yes is the disk's.
    fn exists(&self, root: &Path, rel: &str, exact: bool) -> bool {
        let known = self.roots.read().unwrap().get(root.as_os_str()).cloned();
        let known = known.unwrap_or_else(|| self.roots.write().unwrap().entry(root.into()).or_default().clone());
        known.may_have(root, rel, exact) && known.on_disk(root, rel, false)
    }
}

impl KnownRoot {
    /// False when `path` is not there.
    fn may_have(&self, root: &Path, path: &str, exact: bool) -> bool {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        self.names_in(root, dir, exact).is_some_and(|listed| self.has(root, &listed, name, path, exact))
    }

    /// Is `name`, the last one of `path`, in its directory, which has `listed`?
    /// One that is not listed may still be: a drive that takes `readme` for
    /// `README`, a directory too large to list or closed to it. The disk is
    /// asked about it, unless the name has to be `exact` and all are listed.
    fn has(&self, root: &Path, listed: &Listed, name: &str, path: &str, exact: bool) -> bool {
        listed.names.contains(OsStr::new(name)) || ((!exact || listed.more) && self.on_disk(root, path, exact))
    }

    fn names_in(&self, root: &Path, dir: &str, exact: bool) -> Names {
        if let Some(known) = self.dirs.read().unwrap().get(dir) {
            return known.clone();
        }
        let list = |dir: &str| {
            let mut entries = std::fs::read_dir(root.join(dir)).into_iter().flatten().flatten();
            let names = entries.by_ref().take(MAX_KNOWN_NAMES).map(|entry| entry.file_name()).collect();
            Some(Arc::new(Listed { names, more: entries.next().is_some() }))
        };
        if dir.is_empty() {
            return self.learn(dir, list(dir));
        }
        // From the root down, and no further than the first that is missing.
        let mut names = self.names_in(root, "", exact);
        let mut from = 0;
        for end in dir.match_indices('/').map(|(at, _)| at).chain([dir.len()]) {
            let Some(above) = names else { break };
            let (path, name) = (&dir[..end], &dir[from..end]);
            let known = self.dirs.read().unwrap().get(path).cloned();
            names = known.unwrap_or_else(|| self.learn(path, self.has(root, &above, name, path, exact).then(|| list(path)).flatten()));
            from = end + 1;
        }
        self.learn(dir, names)
    }

    /// Keeps what is known of `dir`; the first answer stands.
    fn learn(&self, dir: &str, names: Names) -> Names {
        self.dirs.write().unwrap().entry(dir.to_owned()).or_insert(names).clone()
    }

    /// `as_written`: its directory has to list it, too.
    fn on_disk(&self, root: &Path, path: &str, as_written: bool) -> bool {
        if let Some(there) = self.looked.read().unwrap().get(path) {
            return *there;
        }
        let there = root.join(path).symlink_metadata().is_ok() && (!as_written || listed_as_written(root, path));
        self.looked.write().unwrap().insert(path.to_owned(), there);
        there
    }
}

impl RepoFacts for DiskFacts {
    fn path_exists(&self, root: &Path, rel: &str) -> bool {
        under_root(root, rel).is_some() && path_exists_exact(root, rel)
    }

    fn path_exists_knowing(&self, root: &Path, rel: &str, known: &KnownPaths) -> bool {
        if is_plain(rel) { known.exists(root, rel, EXACT_NAMES) } else { self.path_exists(root, rel) }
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

    fn ignored_among(&self, root: &Path, rels: &[String]) -> Option<Vec<bool>> {
        if root.join(".git").symlink_metadata().is_err() {
            return Some(vec![false; rels.len()]);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let ignored = ratchet_io::git::ignored_among(root, rels, deadline).ok()?;
        Some(rels.iter().map(|rel| ignored.contains(rel)).collect())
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

    fn search_index(&self, root: &Path) -> Option<SearchIndex> {
        // The walk of `exists_somewhere`, with the names kept.
        let mut index = SearchIndex::default();
        let mut stack = vec![(root.to_path_buf(), String::new())];
        let (mut seen, mut names) = (0usize, 0usize);
        while let Some((dir, rel)) = stack.pop() {
            seen += 1;
            if seen > MAX_SEARCH_DIRS {
                return None;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                index.closed.extend(rel.rsplit('/').next().map(str::to_owned));
                index.unread.push(rel);
                continue;
            };
            for entry in entries.flatten() {
                // A name that is not Unicode is no part of any path asked
                // about, but the directory of that name may hold one.
                let name = entry.file_name().into_string().unwrap_or_else(|_| String::from("\0"));
                names += 1;
                if names > MAX_SEARCH_NAMES {
                    return None;
                }
                let kind = entry.file_type().ok();
                if kind.is_some_and(|kind| kind.is_dir()) && !WALK_SKIP_DIRS.contains(&name.as_str()) {
                    let below = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
                    stack.push((entry.path(), below));
                } else if !kind.is_some_and(|kind| kind.is_file()) && !index.closed.contains(&name) {
                    index.closed.insert(name.clone());
                }
                index.dirs.entry(name).or_default().push(rel.clone());
            }
        }
        Some(index)
    }

    fn list_dir(&self, root: &Path, rel: &str) -> Vec<String> {
        let Some(dir) = under_root(root, rel) else { return Vec::new() };
        let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
        let mut out: Vec<String> = entries.flatten().filter_map(|e| e.file_name().into_string().ok()).take(LIST_DIR_LIMIT).collect();
        out.sort_unstable();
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

    fn probe_files(&self, root: &Path, dir: &str, limit: &mut usize, wanted: &dyn Fn(&str) -> bool) -> Option<bool> {
        let dir = dir.trim_matches('/');
        let mut path = root.to_path_buf();
        let mut rel = String::new();
        if !dir.is_empty() {
            under_root(root, dir)?;
            // The index lists nothing below a directory it skips, and
            // nothing below one that is not there under this very name.
            if dir.split('/').any(|seg| REPO_INDEX_SKIP_DIRS.contains(&seg)) || !path_exists_exact(root, dir) {
                return Some(false);
            }
            // Below a symlink it lists nothing either, but a file of this
            // name is one it lists: leave both to the index.
            for seg in dir.split('/') {
                path.push(seg);
                if !path.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
                    return None;
                }
            }
            rel.push_str(dir);
        }
        probe_files_dfs(&mut path, &mut rel, limit, wanted)
    }

    fn read_source_file(&self, root: &Path, rel: &str) -> Option<String> {
        let path = under_root(root, rel)?;
        let meta = std::fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > MAX_SYMBOL_FILE_BYTES {
            return None;
        }
        std::fs::read_to_string(path).ok()
    }

    fn code_under(&self, root: &Path, dir: &str) -> Option<Vec<String>> {
        let mut dirs = std::collections::VecDeque::from([under_root(root, dir)?]);
        let mut texts = Vec::new();
        let (mut read, mut bytes) = (0usize, 0usize);
        while let Some(dir) = dirs.pop_front() {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                let Ok(kind) = entry.file_type() else { continue };
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if kind.is_dir() {
                    if !WALK_SKIP_DIRS.contains(&name.as_ref()) {
                        dirs.push_back(entry.path());
                    }
                    continue;
                }
                let prose = name.rsplit_once('.').is_some_and(|(_, ext)| PROSE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()));
                if !kind.is_file() || prose || entry.metadata().is_ok_and(|m| m.len() > MAX_SYMBOL_FILE_BYTES) {
                    continue;
                }
                read += 1;
                if read > MAX_CODE_SEARCH_FILES {
                    return None;
                }
                // A file that is not UTF-8 (an image, an archive) names nothing.
                let Ok(text) = std::fs::read_to_string(entry.path()) else { continue };
                bytes += text.len();
                if bytes > MAX_CODE_SEARCH_BYTES {
                    return None;
                }
                texts.push(text);
            }
        }
        Some(texts)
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

/// Is `leaf` in `text` as a whole path component? What stands before it is
/// not part of a name; what follows a directory is its slash or the quote
/// that closes it, and what follows a file is not more of the name.
fn names_path(text: &str, leaf: &str, is_dir: bool) -> bool {
    let part_of_a_name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.');
    text.match_indices(leaf).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + leaf.len()..].chars().next();
        if before.is_some_and(part_of_a_name) {
            return false;
        }
        if is_dir {
            matches!(after, Some('/' | '"' | '\'' | '`'))
        } else {
            !after.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
        }
    })
}

/// `walk_repo_files_dfs` that stops at the first file `wanted` accepts
/// (`Some(true)`), or when it has read `limit` file names (`None`).
fn probe_files_dfs(path: &mut PathBuf, rel: &mut String, limit: &mut usize, wanted: &dyn Fn(&str) -> bool) -> Option<bool> {
    let Ok(entries) = std::fs::read_dir(&*path) else { return Some(false) };
    let mut subdirs: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        let Ok(name) = entry.file_name().into_string() else { continue };
        if kind.is_dir() {
            if !REPO_INDEX_SKIP_DIRS.contains(&name.as_str()) {
                subdirs.push(name);
            }
        } else if kind.is_file() {
            if *limit == 0 {
                return None;
            }
            *limit -= 1;
            let child = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            if wanted(&child) {
                return Some(true);
            }
        }
    }
    for name in subdirs {
        path.push(&name);
        let prev_len = rel.len();
        if !rel.is_empty() {
            rel.push('/');
        }
        rel.push_str(&name);
        let found = probe_files_dfs(path, rel, limit, wanted);
        rel.truncate(prev_len);
        path.pop();
        if found != Some(false) {
            return found;
        }
    }
    Some(false)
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
pub(super) fn parse_env_example(text: &str, out: &mut BTreeSet<String>) {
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
/// Directory listings by `(root, repo-relative directory)`.
type DirCache = BTreeMap<(PathBuf, String), Arc<Vec<String>>>;
type SourceFileCache = BTreeMap<(PathBuf, String), Option<Arc<String>>>;

/// Cached file index for one repository (used by W108).
pub(super) struct RepoFileIndex {
    pub(super) files: Vec<String>,
    /// True when the repo contains at least one non-guidance/non-meta file.
    pub(super) has_source_files: bool,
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

/// File names `Cached::some_file` reads before it has the whole repository
/// listed instead.
const PROBE_FILES: usize = 512;

/// Paths in one `git check-ignore`, at most, and their length together.
const MAX_IGNORE_ASKS: usize = 200;
const MAX_IGNORE_ASK_BYTES: usize = 16 * 1024;
/// How many of them run at the same time, at most.
const IGNORE_CHILDREN: usize = 4;

/// What to ask git about a path: every directory above it, written with
/// the slash a directory pattern needs, and the path as it is written.
fn ignore_asks(rel: &str) -> Vec<String> {
    let trimmed = rel.trim_end_matches('/');
    let mut asks: Vec<String> = trimmed.match_indices('/').map(|(at, _)| format!("{}/", &trimmed[..at])).collect();
    asks.push(rel.to_owned());
    asks
}

/// What `Cached::exists_somewhere` knows of one root: how often it was
/// asked, and the list of the repository once it has been made (`None`
/// inside for a repository that cannot be listed).
#[derive(Default)]
struct Somewhere {
    asked: usize,
    index: Option<Option<Arc<SearchIndex>>>,
}

/// What `Cached::neighbours_with` knows of one directory: how often it
/// was asked, and once it has been listed, which of the directories below
/// it have an entry of a name, and the ones with more entries than
/// `list_dir` gives, which may have any.
#[derive(Default)]
struct Neighbours {
    asked: usize,
    listed: Option<Arc<NeighbourIndex>>,
}

#[derive(Default)]
struct NeighbourIndex {
    with: BTreeMap<String, Vec<String>>,
    unlisted: Vec<String>,
}

/// What `Cached::neighbour_has` knows of one directory name below the
/// entries of a directory (`references` below each skill): how often it was
/// asked, and once each of those directories has been listed, what is in
/// them.
#[derive(Default)]
struct NeighbourFiles {
    asked: usize,
    listed: Option<Arc<NeighbourNames>>,
}

#[derive(Default)]
struct NeighbourNames {
    names: BTreeSet<String>,
    /// The neighbours whose directory has more entries than `list_dir` gives,
    /// or cannot be listed: it may have any name.
    unlisted: Vec<String>,
}

/// Entries `DiskFacts::list_dir` gives for one directory, at most.
const LIST_DIR_LIMIT: usize = 2000;

/// The code under a directory of a root, or `None` for too much to read.
type CodeCache = BTreeMap<(PathBuf, String), Option<Arc<Vec<String>>>>;

/// `RepoFacts` answers kept for the run: a guidance file asks the same
/// questions about its repository many times. Thread-safe so per-file checks
/// can run in parallel via `std::thread::scope`.
pub(super) struct Cached<'a> {
    pub(super) inner: &'a dyn RepoFacts,
    known: KnownPaths,
    root_packages: Mutex<BTreeMap<PathBuf, Option<PackageInfo>>>,
    packages: Mutex<BTreeMap<PathBuf, PackageInfo>>,
    makefiles: Mutex<BTreeMap<(PathBuf, String), Makefile>>,
    toolchains: Mutex<BTreeMap<PathBuf, Toolchain>>,
    migration_dirs: Mutex<BTreeMap<PathBuf, Vec<String>>>,
    repo_files: Mutex<BTreeMap<PathBuf, Option<Arc<RepoFileIndex>>>>,
    /// Held while the files of a repository are listed (`repo_files`).
    listing_files: Mutex<()>,
    source_files: Mutex<SourceFileCache>,
    env_examples: Mutex<BTreeMap<PathBuf, Option<Arc<EnvExampleInfo>>>>,
    ignored: Mutex<BTreeMap<(PathBuf, String), bool>>,
    somewhere: Mutex<BTreeMap<PathBuf, Somewhere>>,
    neighbours: Mutex<BTreeMap<(PathBuf, String), Neighbours>>,
    neighbour_files: Mutex<BTreeMap<(PathBuf, String, String), NeighbourFiles>>,
    dirs: Mutex<DirCache>,
    code: Mutex<CodeCache>,
}

impl<'a> Cached<'a> {
    pub(super) fn new(inner: &'a dyn RepoFacts) -> Cached<'a> {
        Cached {
            inner,
            known: KnownPaths::default(),
            root_packages: Mutex::default(),
            packages: Mutex::default(),
            makefiles: Mutex::default(),
            toolchains: Mutex::default(),
            migration_dirs: Mutex::default(),
            repo_files: Mutex::default(),
            listing_files: Mutex::default(),
            source_files: Mutex::default(),
            env_examples: Mutex::default(),
            ignored: Mutex::default(),
            somewhere: Mutex::default(),
            neighbours: Mutex::default(),
            neighbour_files: Mutex::default(),
            dirs: Mutex::default(),
            code: Mutex::default(),
        }
    }

    /// `RepoFacts::path_exists`, with each directory listed once.
    pub(super) fn path_exists(&self, root: &Path, rel: &str) -> bool {
        self.inner.path_exists_knowing(root, rel, &self.known)
    }

    /// Does a file under `dir` that is not prose name `leaf`, as a whole
    /// file name (`manifest.json`, not the end of `old-manifest.json`) or,
    /// for a directory, as `leaf/` or a quoted `leaf`? A skill names the
    /// files its own scripts write at run time; those are absent from a
    /// clean checkout without being stale. More code than a run should read
    /// counts as yes: the check stays quiet when it cannot tell.
    pub(super) fn named_in_code(&self, root: &Path, dir: &str, leaf: &str, is_dir: bool) -> bool {
        let key = (root.to_path_buf(), dir.to_owned());
        let cached = self.code.lock().unwrap().get(&key).cloned();
        let texts = match cached {
            Some(texts) => texts,
            None => {
                let texts = self.inner.code_under(root, dir).map(Arc::new);
                self.code.lock().unwrap().insert(key, texts.clone());
                texts
            }
        };
        match texts {
            Some(texts) => texts.iter().any(|text| names_path(text, leaf, is_dir)),
            None => true,
        }
    }

    /// `RepoFacts::exists_somewhere`, which walks the repository for each
    /// path. At the second path the repository is listed once, and the list
    /// has the answer for that one and the ones after it: 300 skills that
    /// each name a file that is gone cost two walks and not 300.
    pub(super) fn exists_somewhere(&self, root: &Path, rel: &str) -> bool {
        let clean = rel.split('/').filter(|part| !part.is_empty() && *part != ".").collect::<Vec<_>>().join("/");
        if clean.is_empty() || under_root(root, rel).is_none() {
            return self.inner.exists_somewhere(root, rel);
        }
        let index = {
            let mut memo = self.somewhere.lock().unwrap();
            let known = memo.entry(root.to_path_buf()).or_default();
            known.asked += 1;
            if known.asked <= WALKS_BEFORE_INDEX {
                None
            } else {
                // Listed with the lock held: the other threads are about
                // to ask for the same list.
                known.index.get_or_insert_with(|| self.inner.search_index(root).map(Arc::new)).clone()
            }
        };
        match index {
            Some(index) => index.holds(&clean, |path| self.path_exists(root, path)),
            None => self.inner.exists_somewhere(root, rel),
        }
    }

    /// The entries of `parent` (repo-relative) that may have an entry named
    /// `first`: the places to look for a path that a neighbouring skill
    /// writes the way this one would. The first few questions about a
    /// directory are answered with all of its entries, which is what the
    /// caller would have tried anyway. After that each entry is listed
    /// once, and 300 skills side by side, each naming a file that is gone,
    /// cost 300 listings and not 90,000 looks.
    pub(super) fn neighbours_with(&self, root: &Path, parent: &str, first: &str) -> Vec<String> {
        let listed = {
            let mut memo = self.neighbours.lock().unwrap();
            let known = memo.entry((root.to_path_buf(), parent.to_owned())).or_default();
            known.asked += 1;
            if known.asked <= LOOKS_BEFORE_LISTING {
                None
            } else {
                Some(
                    known
                        .listed
                        .get_or_insert_with(|| {
                            let mut index = NeighbourIndex::default();
                            for name in self.list_dir(root, parent).iter() {
                                let below = if parent.is_empty() { name.clone() } else { format!("{parent}/{name}") };
                                let entries = self.inner.list_dir(root, &below);
                                if entries.len() >= LIST_DIR_LIMIT {
                                    index.unlisted.push(name.clone());
                                }
                                for entry in entries {
                                    index.with.entry(entry).or_default().push(name.clone());
                                }
                            }
                            Arc::new(index)
                        })
                        .clone(),
                )
            }
        };
        match listed {
            None => self.list_dir(root, parent).to_vec(),
            Some(index) => index.with.get(first).into_iter().flatten().chain(&index.unlisted).cloned().collect(),
        }
    }

    /// Does an entry of `parent` have `path` (plain names between slashes)?
    /// Skills side by side all have a `references/`, so `neighbours_with`
    /// rules none of them out. After a few questions about one directory name
    /// it is listed once for each neighbour, and 300 skills that each name a
    /// page that is gone cost 300 listings and not 90,000 looks.
    pub(super) fn neighbour_has(&self, root: &Path, parent: &str, path: &str) -> bool {
        let under = |name: &str, rel: &str| if parent.is_empty() { format!("{name}/{rel}") } else { format!("{parent}/{name}/{rel}") };
        let has = |name: &String| self.path_exists(root, &under(name, path));
        let first = path.split('/').next().unwrap_or(path);
        let Some((dir, leaf)) = path.rsplit_once('/') else {
            return self.neighbours_with(root, parent, first).iter().any(has);
        };
        let listed = {
            let mut memo = self.neighbour_files.lock().unwrap();
            let known = memo.entry((root.to_path_buf(), parent.to_owned(), dir.to_owned())).or_default();
            known.asked += 1;
            (known.asked > LOOKS_BEFORE_LISTING).then(|| {
                // Listed with the lock held: the other threads are about to
                // ask for the same names.
                let list = || {
                    let mut found = NeighbourNames::default();
                    for name in self.neighbours_with(root, parent, first) {
                        let dir = under(&name, dir);
                        let entries = self.inner.list_dir(root, &dir);
                        if entries.len() >= LIST_DIR_LIMIT || (entries.is_empty() && self.path_exists(root, &dir)) {
                            found.unlisted.push(name);
                        }
                        found.names.extend(entries);
                    }
                    Arc::new(found)
                };
                known.listed.get_or_insert_with(list).clone()
            })
        };
        match listed {
            None => self.neighbours_with(root, parent, first).iter().any(has),
            Some(found) => found.names.contains(leaf) || found.unlisted.iter().any(has),
        }
    }

    /// `RepoFacts::is_ignored`, remembered, and asked together with every
    /// directory above the path: a file that names a hundred paths under
    /// one ignored directory costs one `git check-ignore`, not a hundred.
    pub(super) fn is_ignored(&self, root: &Path, rel: &str) -> bool {
        let asks = ignore_asks(rel);
        let key = |ask: &String| (root.to_path_buf(), ask.clone());
        {
            let memo = self.ignored.lock().unwrap();
            let known: Vec<Option<bool>> = asks.iter().map(|ask| memo.get(&key(ask)).copied()).collect();
            if known.contains(&Some(true)) {
                return true;
            }
            if known.iter().all(Option::is_some) {
                return false;
            }
        }
        // Git could not answer (a timeout, say): the path counts as
        // ignored, quiet when in doubt, but only this once. Remembering
        // it would silence every path under the same directories.
        let Some(answers) = self.inner.ignored_among(root, &asks) else { return true };
        let mut memo = self.ignored.lock().unwrap();
        for (ask, answer) in asks.iter().zip(&answers) {
            memo.insert(key(ask), *answer);
        }
        answers.contains(&true)
    }

    /// Asks about every path in `rels` (and the directories above each)
    /// that is not known yet, a few hundred to a `git check-ignore`, so the
    /// `is_ignored` calls that follow are answered from memory. A file that
    /// names ninety paths under a directory that is not there would
    /// otherwise start git ninety times.
    pub(super) fn learn_ignored(&self, root: &Path, rels: &[String]) {
        let unknown: BTreeSet<String> = {
            let memo = self.ignored.lock().unwrap();
            rels.iter().flat_map(|rel| ignore_asks(rel)).filter(|ask| !memo.contains_key(&(root.to_path_buf(), ask.clone()))).collect()
        };
        let unknown: Vec<String> = unknown.into_iter().collect();
        // Short enough for the command line of every platform.
        let mut parts: Vec<&[String]> = Vec::new();
        let mut from = 0;
        while from < unknown.len() {
            let mut to = from;
            let mut bytes = 0;
            while to < unknown.len() && to - from < MAX_IGNORE_ASKS && bytes + unknown[to].len() < MAX_IGNORE_ASK_BYTES {
                bytes += unknown[to].len() + 1;
                to += 1;
            }
            let to = to.max(from + 1);
            parts.push(&unknown[from..to]);
            from = to;
        }
        let ask = |part: &[String]| {
            // No answer is not remembered: `is_ignored` will ask again.
            if let Some(answers) = self.inner.ignored_among(root, part) {
                let mut memo = self.ignored.lock().unwrap();
                for (ask, answer) in part.iter().zip(&answers) {
                    memo.insert((root.to_path_buf(), ask.clone()), *answer);
                }
            }
        };
        // Each part is a child process that reads the index of the repository
        // before it answers, so they run side by side.
        let queue = Mutex::new(parts.iter());
        std::thread::scope(|scope| {
            for _ in 0..parts.len().min(IGNORE_CHILDREN) {
                scope.spawn(|| loop {
                    let Some(part) = queue.lock().unwrap().next() else { break };
                    ask(part);
                });
            }
        });
    }

    /// `RepoFacts::list_dir`, remembered.
    pub(super) fn list_dir(&self, root: &Path, rel: &str) -> Arc<Vec<String>> {
        let key = (root.to_path_buf(), rel.to_owned());
        if let Some(hit) = self.dirs.lock().unwrap().get(&key) {
            return hit.clone();
        }
        let listed = Arc::new(self.inner.list_dir(root, rel));
        self.dirs.lock().unwrap().entry(key).or_insert(listed).clone()
    }

    /// `RepoFacts::repo_files`, remembered.
    pub(super) fn repo_files(&self, root: &Path) -> Option<Arc<RepoFileIndex>> {
        let known = || self.repo_files.lock().unwrap().get(root).cloned();
        if let Some(hit) = known() {
            return hit;
        }
        // One thread lists the files, and the others that need the list wait
        // for it. The lock is one of its own: `some_file` looks into
        // `repo_files` before its short look on disk, and a glob that this
        // look settles must not wait for the list and then search all of it.
        let _listing = self.listing_files.lock().unwrap();
        if let Some(hit) = known() {
            return hit;
        }
        let computed = self.inner.repo_files(root).map(|files| {
            let has_source_files = files.iter().any(|f| !is_guidance_or_meta_file(f));
            Arc::new(RepoFileIndex { files, has_source_files })
        });
        self.repo_files.lock().unwrap().insert(root.to_path_buf(), computed.clone());
        computed
    }

    /// Is there a file in the repository that `wanted` accepts? Every such
    /// file is below one of `below` (repo-relative directories; none means
    /// anywhere). `None` when the repository is too large to say.
    ///
    /// The answer is that of the file index. A glob that matches is usually
    /// matched by one of the first files below its directory, so a short
    /// look there comes first, and the index of the whole repository is
    /// built only when that look runs out: on a repository of 35,000 files
    /// the index is most of what `ratchet lint` spends.
    pub(super) fn some_file(&self, root: &Path, below: &[String], wanted: &dyn Fn(&str) -> bool) -> Option<bool> {
        let indexed = self.repo_files.lock().unwrap().get(root).cloned();
        if let Some(Some(index)) = indexed {
            return Some(index.files.iter().any(|f| wanted(f)));
        }
        let whole = [String::new()];
        let dirs = if below.is_empty() { &whole[..] } else { below };
        let mut limit = PROBE_FILES;
        let mut seen_all = true;
        for dir in dirs {
            match self.inner.probe_files(root, dir, &mut limit, wanted) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => {
                    seen_all = false;
                    break;
                }
            }
        }
        if seen_all {
            return Some(false);
        }
        let index = self.repo_files(root)?;
        Some(index.files.iter().any(|f| wanted(f)))
    }

    /// Does the repository hold a file that is not guidance or metadata?
    pub(super) fn has_source_files(&self, root: &Path) -> Option<bool> {
        let indexed = self.repo_files.lock().unwrap().get(root).cloned();
        if let Some(Some(index)) = indexed {
            return Some(index.has_source_files);
        }
        self.some_file(root, &[], &|f| !is_guidance_or_meta_file(f))
    }

    pub(super) fn source_file(&self, root: &Path, rel: &str) -> Option<Arc<String>> {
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

    pub(super) fn env_example(&self, root: &Path) -> Option<Arc<EnvExampleInfo>> {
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

    pub(super) fn root_package_info(&self, root: &Path) -> Option<(Option<BTreeSet<String>>, BTreeSet<String>)> {
        let mut guard = self.root_packages.lock().unwrap();
        if let Some(hit) = guard.get(root) {
            return hit.clone();
        }
        let computed = self.inner.root_package_info(root);
        guard.insert(root.to_path_buf(), computed.clone());
        computed
    }

    pub(super) fn package_info(&self, root: &Path) -> (Option<BTreeSet<String>>, BTreeSet<String>) {
        let mut guard = self.packages.lock().unwrap();
        if let Some(hit) = guard.get(root) {
            return hit.clone();
        }
        let computed = self.inner.package_info(root);
        guard.insert(root.to_path_buf(), computed.clone());
        computed
    }

    pub(super) fn scripts(&self, root: &Path) -> Option<BTreeSet<String>> {
        self.package_info(root).0
    }

    pub(super) fn bins(&self, root: &Path) -> BTreeSet<String> {
        self.package_info(root).1
    }

    pub(super) fn makefile(&self, root: &Path, dir: &str) -> Makefile {
        let key = (root.to_path_buf(), dir.to_owned());
        let mut guard = self.makefiles.lock().unwrap();
        if let Some(hit) = guard.get(&key) {
            return hit.clone();
        }
        let computed = self.inner.makefile(root, dir);
        guard.insert(key, computed.clone());
        computed
    }

    pub(super) fn toolchain(&self, root: Option<&Path>, needs_migrations: bool) -> Toolchain {
        let Some(root) = root else {
            return Toolchain {
                package_manager: None,
                lockfile: None,
                test_command: None,
                test_runner: None,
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


#[cfg(test)]
mod tests {
    use super::{
        is_plain, listed_as_written, names_path, Cached, DiskFacts, KnownPaths, RepoFacts, EXACT_NAMES, LIST_DIR_LIMIT, LOOKS_BEFORE_LISTING,
        MAX_KNOWN_NAMES, PROBE_FILES,
    };

    fn tree(name: &str, files: &[&str]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("ratchet-lint-facts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for rel in files {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x\n").unwrap();
        }
        root
    }

    /// What a run remembers of the directories changes no answer, whatever
    /// the path is written like and in whatever order it is asked.
    #[test]
    fn a_path_exists_as_it_does_without_the_lists() {
        let root = tree("known", &["README.md", "docs/guide.md", "docs/api/index.md", "src/a/b/c.ts", "shut/in/file.md", "seen/file.md"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            symlink("docs", root.join("linked")).unwrap();
            symlink("nowhere", root.join("dangling")).unwrap();
            symlink("loop", root.join("loop")).unwrap();
            // One can be entered and not listed, one listed and not entered.
            for (dir, mode) in [("shut", 0o311), ("seen", 0o644)] {
                std::fs::set_permissions(root.join(dir), std::fs::Permissions::from_mode(mode)).unwrap();
            }
        }
        let mut asks: Vec<String> = Vec::new();
        for path in [
            "", ".", "README.md", "readme.md", "README.md/x", "docs", "Docs", "docs/guide.md", "docs/Guide.md", "Docs/guide.md",
            "docs/none.md", "docs/none/deeper/still.md", "docs/api/index.md", "docs/guide.md/x/y", "src/a/b/c.ts", "src/a/x/c.ts",
            "linked", "linked/guide.md", "linked/api/index.md", "linked/none", "dangling", "dangling/x", "loop", "loop/x", "shut",
            "shut/in", "shut/in/file.md", "shut/none", "shut/none/x", "seen/file.md", "seen/none", "gone", "gone/a/b", "with space/é",
        ] {
            asks.push(path.to_owned());
            asks.extend([format!("{path}/"), format!("./{path}"), path.replace('/', "//"), path.replace('/', "/./"), format!("{path}/.")]);
        }
        asks.extend(["../x", "docs/../README.md", "/etc", "/"].map(str::to_owned));
        // As long as a line of a guide can be.
        asks.push("a/".repeat(100_000) + "b");
        let plain: Vec<bool> = asks.iter().map(|rel| DiskFacts.path_exists(&root, rel)).collect();
        assert!(plain.iter().filter(|there| **there).count() > 40 && plain.iter().filter(|there| !**there).count() > 40);
        let known = KnownPaths::default();
        for round in 0..2 {
            for (rel, there) in asks.iter().zip(&plain).rev() {
                assert_eq!(DiskFacts.path_exists_knowing(&root, rel, &known), *there, "round {round}: `{rel}`");
            }
        }
        // The other way of counting names, on this system too.
        let (listed, any) = (KnownPaths::default(), KnownPaths::default());
        for rel in asks.iter().filter(|rel| is_plain(rel)) {
            let there = root.join(rel).symlink_metadata().is_ok();
            assert_eq!(listed.exists(&root, rel, true), there && listed_as_written(&root, rel), "`{rel}` as it is written");
            assert_eq!(any.exists(&root, rel, false), there, "`{rel}` as the disk finds it");
        }
        assert!(!listed.exists(&root, "docs/Guide.md", true) && listed.exists(&root, "docs/guide.md", true));
        assert_eq!(any.exists(&root, "docs/Guide.md", false), root.join("docs/Guide.md").exists());
        #[cfg(unix)]
        for dir in ["shut", "seen"] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.join(dir), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A directory with more names than are kept has all of its files.
    #[test]
    fn a_directory_of_too_many_names_to_keep_has_them_all() {
        let root = tree("known-large", &["large/below/x.md"]);
        let names: Vec<String> = (0..MAX_KNOWN_NAMES + 20).map(|i| format!("large/f{i}")).collect();
        names.iter().for_each(|name| std::fs::write(root.join(name), "").unwrap());
        for exact in [false, true] {
            let known = KnownPaths::default();
            assert!(names.iter().all(|name| known.exists(&root, name, exact)), "{exact}");
            assert!(known.exists(&root, "large/below/x.md", exact) && !known.exists(&root, "large/g1", exact));
            let root = &known.roots.read().unwrap()[root.as_os_str()];
            assert_eq!(root.dirs.read().unwrap()["large"].as_ref().unwrap().names.len(), MAX_KNOWN_NAMES, "no more are kept");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A run lists a directory once and asks the disk no second time about a
    /// path. The next run starts from nothing: `lint --fix` changes files
    /// between two.
    #[test]
    fn a_run_remembers_and_the_next_one_looks_again() {
        let root = tree("known-once", &["docs/guide.md", "docs/old.md"]);
        let facts = DiskFacts;
        let cached = Cached::new(&facts);
        assert!(cached.path_exists(&root, "docs/old.md") && !cached.path_exists(&root, "docs/new.md"));
        assert!(!cached.path_exists(&root, "more/deep/page.md"));
        std::fs::remove_file(root.join("docs/old.md")).unwrap();
        for new in ["docs/new.md", "more/deep/page.md", "more/deep/other.md"] {
            std::fs::create_dir_all(root.join(new).parent().unwrap()).unwrap();
            std::fs::write(root.join(new), "x").unwrap();
        }
        assert!(cached.path_exists(&root, "docs/old.md") && !cached.path_exists(&root, "docs/new.md"));
        // Not asked before, but its directory was not there.
        assert!(!cached.path_exists(&root, "more/deep/other.md"));
        let next = Cached::new(&facts);
        assert!(!next.path_exists(&root, "docs/old.md"));
        assert!(["docs/new.md", "more/deep/page.md", "more/deep/other.md"].iter().all(|new| next.path_exists(&root, new)));
        assert!(next.path_exists(&root, "docs/New.md") != EXACT_NAMES || !root.join("docs/New.md").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Looking a path up in the list of the repository gives the answer
    /// of the walk it replaces, for each path and however often it is asked.
    #[test]
    fn a_listed_repository_answers_as_a_walk_of_it_would() {
        let root = tree(
            "somewhere",
            &[
                "README.md",
                "assets/logo.png",
                "plugins/one/assets/icon.png",
                "plugins/one/src/main.ts",
                "plugins/two/docs/guide.md",
                "node_modules/pkg/index.js",
                "plugins/one/node_modules/dep/lib.js",
                "target/debug/out",
                "deep/a/b/c/d/file.txt",
            ],
        );
        let asks = [
            "README.md",
            "assets/logo.png",
            "assets/icon.png",          // below plugins/one
            "src/main.ts",
            "docs/guide.md",
            "docs/missing.md",
            "guide.md",
            "c/d/file.txt",
            "d/file.txt",
            "pkg/index.js",             // only inside node_modules, which is not walked
            "node_modules/pkg/index.js", // found from the root
            "node_modules/dep/lib.js",  // found from plugins/one
            "dep/lib.js",
            "debug/out",
            "target/debug/out",
            "./assets/logo.png",
            "assets//icon.png",
            "nothing/like/this.rs",
            "Assets/logo.png",
            "one",
            "plugins",
            "../outside.md",
            "",
        ];
        let facts = DiskFacts;
        let cached = Cached::new(&facts);
        // The first path is answered by a walk and the later ones from the
        // list: every round has to agree with the walk.
        for round in 0..2 {
            for ask in asks {
                assert_eq!(cached.exists_somewhere(&root, ask), facts.exists_somewhere(&root, ask), "{ask:?} in round {round}");
            }
        }
        assert!(cached.somewhere.lock().unwrap().get(&root).is_some_and(|known| matches!(known.index, Some(Some(_)))), "the list was made");
        assert!(cached.exists_somewhere(&root, "assets/icon.png") && !cached.exists_somewhere(&root, "pkg/index.js"));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// What the list leaves out is looked for on disk: whatever is below a
    /// symlink, a directory that cannot be read or one whose name is not
    /// Unicode.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_listed_repository_looks_below_what_the_walk_did_not_list() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let root = tree("somewhere-closed", &["pkg/lib/src/a.ts", "pkg/shut/src/b.ts", "pkg/shut/c.ts", "README.md"]);
        std::os::unix::fs::symlink("lib", root.join("pkg/link")).unwrap();
        std::os::unix::fs::symlink("nowhere", root.join("pkg/dangling")).unwrap();
        let odd = root.join("pkg").join(std::ffi::OsStr::from_bytes(b"odd\xff"));
        std::fs::create_dir_all(odd.join("src")).unwrap();
        std::fs::write(odd.join("src/d.ts"), "x").unwrap();
        let shut = root.join("pkg/shut");
        // It can be entered and not listed. (Root can do both.)
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o311)).unwrap();
        let facts = DiskFacts;
        let cached = Cached::new(&facts);
        assert!(cached.exists_somewhere(&root, "README.md"), "the walk before the list");
        let asks = [
            ("link/src/a.ts", true),
            ("link/src/gone.ts", false),
            ("dangling", true),
            ("dangling/a.ts", false),
            ("shut/src/b.ts", true),
            ("src/b.ts", true),
            ("c.ts", true),
            ("shut/gone.ts", false),
            ("src/d.ts", true),
            ("src/gone.ts", false),
            ("b.ts", false),
        ];
        for (ask, there) in asks {
            // Root reads the directory that is shut, and finds this one.
            let there = there || (ask == "b.ts" && std::fs::read_dir(&shut).is_ok());
            assert_eq!(facts.exists_somewhere(&root, ask), there, "the walk for {ask}");
            assert_eq!(cached.exists_somewhere(&root, ask), there, "the list for {ask}");
        }
        assert!(cached.somewhere.lock().unwrap().get(&root).is_some_and(|known| matches!(known.index, Some(Some(_)))), "the list was made");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The neighbours that are tried for a path are, once they have been
    /// listed, the ones that can hold it: trying only those finds what
    /// trying each of them finds.
    #[test]
    fn listed_neighbours_hold_what_each_neighbour_was_tried_for() {
        let root = tree(
            "neighbours",
            &[
                "skills/a/SKILL.md",
                "skills/a/references/catalog.md",
                "skills/b/SKILL.md",
                "skills/b/scripts/run.sh",
                "skills/c/SKILL.md",
                "skills/c/references/other.md",
                "skills/notes.md",
            ],
        );
        let facts = DiskFacts;
        let cached = Cached::new(&facts);
        let tokens = ["references/catalog.md", "references/other.md", "references/none.md", "scripts/run.sh", "SKILL.md", "assets/x.png", "notes.md"];
        for round in 0..3 {
            for token in tokens {
                let holds = |name: &String| facts.path_exists(&root, &format!("skills/{name}/{token}"));
                let each = facts.list_dir(&root, "skills").iter().any(holds);
                let first = token.split('/').next().unwrap();
                let listed = cached.neighbours_with(&root, "skills", first).iter().any(holds);
                assert_eq!(listed, each, "{token} in round {round}");
            }
        }
        assert_eq!(cached.neighbours_with(&root, "skills", "references"), ["a", "c"]);
        assert!(cached.neighbours_with(&root, "skills", "assets").is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The names listed below the neighbours answer as a look at each of them
    /// does, also for what is deeper, behind a symlink, or in a directory too
    /// large or not allowed to be listed.
    #[test]
    fn what_a_neighbour_has_is_the_same_from_the_list() {
        let large: Vec<String> = (0..LIST_DIR_LIMIT + 5).map(|n| format!("skills/large/references/p{n}.md")).collect();
        let mut files = vec![
            "skills/a/references/catalog.md",
            "skills/a/references/deep/page.md",
            "skills/b/scripts/run.sh",
            "skills/c/references/other.md",
            "skills/shut/references/inside.md",
            "skills/notes.md",
        ];
        files.extend(large.iter().map(String::as_str));
        let root = tree("neighbour-files", &files);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::os::unix::fs::symlink("../a/references", root.join("skills/b/references")).unwrap();
            std::os::unix::fs::symlink("nowhere", root.join("skills/c/references/dangling.md")).unwrap();
            // It can be entered and not listed.
            std::fs::set_permissions(root.join("skills/shut/references"), std::fs::Permissions::from_mode(0o311)).unwrap();
        }
        let facts = DiskFacts;
        let cached = Cached::new(&facts);
        let last = format!("references/p{}.md", LIST_DIR_LIMIT + 4);
        let paths = [
            "references/catalog.md",
            "references/other.md",
            "references/dangling.md",
            "references/inside.md",
            "references/none.md",
            "references/deep",
            "references/deep/page.md",
            "references/deep/none.md",
            "references/gone/page.md",
            "scripts/run.sh",
            "scripts/none.sh",
            "assets/x.png",
            "references",
            "notes.md",
            "references/p0.md",
            last.as_str(),
        ];
        for round in 0..LOOKS_BEFORE_LISTING + 2 {
            for path in paths {
                let each = facts.list_dir(&root, "skills").iter().any(|name| facts.path_exists(&root, &format!("skills/{name}/{path}")));
                assert_eq!(cached.neighbour_has(&root, "skills", path), each, "{path} in round {round}");
            }
        }
        assert!(cached.neighbour_files.lock().unwrap().values().all(|known| known.listed.is_some()), "each was listed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.join("skills/shut/references"), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The look that comes before the index gives the index's answer, and
    /// says when it cannot.
    #[test]
    fn a_probe_answers_as_the_file_index_would() {
        let root = tree("probe", &["src/a.ts", "src/deep/b.ts", "src/node_modules/x/c.ts", "docs/guide.md", "dist/out.js", "README.md", "legacy"]);
        let facts = DiskFacts;
        let index = facts.repo_files(&root).unwrap();
        let ends = |suffix: &'static str| move |f: &str| f.ends_with(suffix);
        let cases: [(&str, &'static str); 9] = [
            ("", ".ts"),
            ("", ".rb"),
            ("src", ".ts"),
            ("src/deep", "b.ts"),
            ("src", "c.ts"),              // only below a directory the index skips
            ("docs", ".ts"),
            ("lib", ".ts"),               // no such directory
            ("dist", ".js"),              // a directory the index skips
            ("src/node_modules/x", ".ts"),
        ];
        for (dir, suffix) in cases {
            let wanted = ends(suffix);
            let prefix = if dir.is_empty() { String::new() } else { format!("{dir}/") };
            let indexed = index.iter().any(|f| f.starts_with(&prefix) && wanted(f));
            assert_eq!(facts.probe_files(&root, dir, &mut 100, &wanted), Some(indexed), "{dir} {suffix}");
        }
        // A file where a directory was expected is the index's to judge:
        // `legacy/**` matches a file named `legacy`.
        assert_eq!(facts.probe_files(&root, "legacy", &mut 100, &|_| true), None);
        // Out of file names before the end: no answer, and not "none".
        assert_eq!(facts.probe_files(&root, "", &mut 1, &ends(".rb")), None);
        let mut limit = 100;
        assert_eq!(facts.probe_files(&root, "docs", &mut limit, &ends(".rb")), Some(false));
        assert_eq!(limit, 99);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_glob_that_matches_early_does_not_list_the_repository() {
        let mut files: Vec<String> = (0..PROBE_FILES + 40).map(|n| format!("packages/p{:03}/src/m{n}.ts", n / 50)).collect();
        files.push("README.md".to_owned());
        let root = tree("probe-index", &files.iter().map(String::as_str).collect::<Vec<_>>());
        let facts = DiskFacts;
        let cached = Cached::new(&facts);
        let listed = |cached: &Cached<'_>| cached.repo_files.lock().unwrap().contains_key(&root);
        let packages = ["packages".to_owned()];
        assert_eq!(cached.some_file(&root, &packages, &|f| f.ends_with(".ts")), Some(true));
        assert_eq!(cached.some_file(&root, &["lib".to_owned()], &|f| f.ends_with(".rb")), Some(false));
        assert_eq!(cached.has_source_files(&root), Some(true));
        assert!(!listed(&cached), "none of these needs every file of the repository");
        // A glob nothing matches in a large directory does, and the answer
        // is the same from then on.
        assert_eq!(cached.some_file(&root, &packages, &|f| f.ends_with(".rb")), Some(false));
        assert!(listed(&cached));
        assert_eq!(cached.some_file(&root, &packages, &|f| f.ends_with(".ts")), Some(true));
        assert_eq!(cached.some_file(&root, &[], &|f| f == "README.md"), Some(true));
        let _ = std::fs::remove_dir_all(root);
    }

    /// Two threads need the list of the files at once and one makes it. A
    /// third, whose glob matches near the top, has its answer while the list
    /// is still being made.
    #[test]
    fn one_thread_lists_the_files_and_a_short_look_does_not_wait_for_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;
        struct Slow {
            lists: AtomicUsize,
            started: std::sync::Mutex<mpsc::Sender<()>>,
            go_on: std::sync::Mutex<mpsc::Receiver<()>>,
        }
        impl RepoFacts for Slow {
            fn path_exists(&self, _root: &std::path::Path, _rel: &str) -> bool {
                false
            }
            fn package_scripts(&self, _root: &std::path::Path) -> Option<std::collections::BTreeSet<String>> {
                None
            }
            fn makefile(&self, _root: &std::path::Path, _dir: &str) -> super::Makefile {
                super::Makefile::Absent
            }
            fn repo_files(&self, _root: &std::path::Path) -> Option<Vec<String>> {
                self.lists.fetch_add(1, Ordering::SeqCst);
                self.started.lock().unwrap().send(()).unwrap();
                self.go_on.lock().unwrap().recv_timeout(std::time::Duration::from_secs(60)).expect("the short look had to wait");
                Some(vec!["src/a.ts".to_owned()])
            }
            fn probe_files(&self, _root: &std::path::Path, _dir: &str, _limit: &mut usize, wanted: &dyn Fn(&str) -> bool) -> Option<bool> {
                wanted("src/a.ts").then_some(true)
            }
        }
        let (started, wait_for_start) = mpsc::channel();
        let (go_on, wait_to_go_on) = mpsc::channel();
        let facts = Slow { lists: AtomicUsize::new(0), started: started.into(), go_on: wait_to_go_on.into() };
        let cached = Cached::new(&facts);
        let root = std::path::Path::new("/repo");
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| assert_eq!(cached.some_file(root, &[], &|f| f.ends_with(".prisma")), Some(false)));
            }
            wait_for_start.recv().unwrap();
            assert_eq!(cached.some_file(root, &[], &|f| f.ends_with(".ts")), Some(true));
            go_on.send(()).unwrap();
        });
        assert_eq!(facts.lists.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_path_is_named_as_a_whole_component() {
        assert!(names_path("out = work / \"manifest.json\"", "manifest.json", false));
        assert!(names_path("cp build/manifest.json dist/", "manifest.json", false));
        assert!(!names_path("write(\"old-manifest.json\")", "manifest.json", false));
        assert!(!names_path("read tsconfig.json", "config.json", false));
        assert!(!names_path("read config.json5", "config.json", false));
        assert!(names_path("mkdir -p assets/comments/", "comments", true));
        assert!(names_path("out = work / 'comments'", "comments", true));
        assert!(!names_path("mkdir old-comments/", "comments", true));
        // The word alone, in a sentence or a variable, is not the directory.
        assert!(!names_path("# strip comments from the source", "comments", true));
    }
}
