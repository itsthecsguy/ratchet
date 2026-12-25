//! Where things live.

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

/// Repo-relative path of the committed rules file.
pub const CHECKS_FILE: &str = ".ratchet/checks.yaml";
/// Repo-relative path of the per-machine settings file with the hooks block.
pub const SETTINGS_LOCAL_FILE: &str = ".claude/settings.local.json";

/// Finds the repo root by walking up from `cwd` to the first directory that
/// contains `.git` (file or directory). No child process. `None` outside a
/// repo.
pub fn repo_root(cwd: &Path) -> Option<PathBuf> {
    let start = if cwd.is_absolute() {
        cwd.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(cwd)
    };
    let mut dir: Option<&Path> = Some(start.as_path());
    while let Some(d) = dir {
        if d.join(".git").symlink_metadata().is_ok() {
            return Some(d.to_path_buf());
        }
        dir = d.parent();
    }
    None
}

/// The repository root a hook call made in `cwd` belongs to: like
/// `repo_root`, except that a `.git` that holds no repository is passed
/// over: a directory without `HEAD`, and a file too short to say
/// `gitdir: <path>` (an empty one). One more `stat` than `repo_root` for a
/// repository with a `.git` directory, and no read.
pub fn hook_repo_root(cwd: &Path) -> Option<PathBuf> {
    let start = if cwd.is_absolute() {
        cwd.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(cwd)
    };
    let mut dir: Option<&Path> = Some(start.as_path());
    while let Some(d) = dir {
        if holds_a_repository(&d.join(".git")) {
            return Some(d.to_path_buf());
        }
        dir = d.parent();
    }
    None
}

/// The shortest `.git` file that can name a repository: `gitdir: x`.
const MIN_GITDIR_FILE: u64 = 9;

fn holds_a_repository(dot_git: &Path) -> bool {
    match std::fs::metadata(dot_git) {
        Ok(meta) if meta.is_dir() => dot_git.join("HEAD").symlink_metadata().is_ok(),
        Ok(meta) => meta.len() >= MIN_GITDIR_FILE,
        Err(_) => false,
    }
}

/// The repository around `root` whose rules a call in `root` falls under
/// when `root` has no plan of its own (a nested clone or submodule, or a
/// `.git` made to look like one): the next `hook_repo_root` above `root`
/// that Ratchet has a state directory for. `None` when there is none. One
/// or two `stat` calls per directory above `root`.
pub fn enclosing_hook_root(root: &Path) -> Option<PathBuf> {
    let mut from = root.parent()?.to_path_buf();
    loop {
        let outer = hook_repo_root(&from)?;
        if state_dir(&outer).is_dir() {
            return Some(outer);
        }
        from = outer.parent()?.to_path_buf();
    }
}

/// Lowercase hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Stable id of a repo on this machine: the first 16 hex characters of the
/// SHA-256 of the canonical root path.
pub fn repo_id(root: &Path) -> String {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let digest = Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    hex(&digest[..8])
}

fn env_path(name: &str) -> Option<PathBuf> {
    match std::env::var_os(name) {
        Some(v) if !v.is_empty() => Some(PathBuf::from(v)),
        _ => None,
    }
}

fn resolve_home_dir(
    home: Option<PathBuf>,
    userprofile: Option<PathBuf>,
    homedrive: Option<std::ffi::OsString>,
    homepath: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if let Some(dir) = home.filter(|h| !h.as_os_str().is_empty() && h.is_absolute()) {
        return Some(dir);
    }
    if let Some(dir) = userprofile.filter(|h| !h.as_os_str().is_empty() && h.is_absolute()) {
        return Some(dir);
    }
    if let (Some(drive), Some(path)) = (homedrive, homepath) {
        if !drive.is_empty() && !path.is_empty() {
            let mut combined = drive;
            combined.push(&path);
            let dir = PathBuf::from(combined);
            if dir.is_absolute() {
                return Some(dir);
            }
        }
    }
    None
}

/// The current user's home directory from environment variables:
/// `$HOME`, else `%USERPROFILE%`, else `%HOMEDRIVE%%HOMEPATH%`.
/// Relative values are ignored.
pub fn home_dir() -> Option<PathBuf> {
    resolve_home_dir(
        env_path("HOME"),
        env_path("USERPROFILE"),
        std::env::var_os("HOMEDRIVE"),
        std::env::var_os("HOMEPATH"),
    )
}

/// `$RATCHET_STATE_DIR/<repo-id>` if set (tests), else
/// `$XDG_STATE_HOME/ratchet/<repo-id>`, else on Windows
/// `%LOCALAPPDATA%/ratchet/<repo-id>` (falling back to `<home>/.local/state/ratchet/<repo-id>`),
/// else `~/.local/state/ratchet/<repo-id>`. Not created.
pub fn state_dir(root: &Path) -> PathBuf {
    let id = repo_id(root);
    if let Some(dir) = env_path("RATCHET_STATE_DIR") {
        return dir.join(id);
    }
    // The XDG spec says a relative value is invalid and must be ignored.
    if let Some(dir) = env_path("XDG_STATE_HOME").filter(|d| d.is_absolute()) {
        return dir.join("ratchet").join(id);
    }
    #[cfg(windows)]
    {
        if let Some(dir) = env_path("LOCALAPPDATA").filter(|d| d.is_absolute()) {
            return dir.join("ratchet").join(id);
        }
        if let Some(home) = home_dir() {
            return home.join(".local").join("state").join("ratchet").join(id);
        }
        std::env::temp_dir().join("ratchet-state").join(id)
    }
    #[cfg(not(windows))]
    {
        let home = home_dir().unwrap_or_else(|| PathBuf::from("/"));
        home.join(".local").join("state").join("ratchet").join(id)
    }
}

/// `<root>/.ratchet/checks.yaml`.
pub fn checks_path(root: &Path) -> PathBuf {
    root.join(CHECKS_FILE)
}

/// `<root>/.claude/settings.local.json`.
pub fn settings_local_path(root: &Path) -> PathBuf {
    root.join(SETTINGS_LOCAL_FILE)
}

/// True when `path` looks like an ephemeral build or temporary path
/// (`/target/debug/`, `/target/release/`, `/tmp/`) that can vanish on
/// `cargo clean` or reboot.
pub fn is_ephemeral_binary(path: &Path) -> bool {
    let text = path.to_string_lossy().replace('\\', "/");
    text.contains("/target/debug/")
        || text.contains("/target/release/")
        || text.starts_with("target/debug/")
        || text.starts_with("target/release/")
        || text.starts_with("/tmp/")
        || text.contains("/tmp/")
}

/// True when `a` and `b` refer to the same underlying file (by canonical path
/// or Unix device+inode).
fn same_file(a: &Path, b: &Path, b_canon: Option<&Path>) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ac), Some(bc)) = (a.canonicalize(), b_canon) {
        if ac == bc {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return true;
            }
        }
    }
    false
}

/// Resolves the hook binary path given `exe`, optional `PATH`, and optional
/// `argv[0]`, preserving symlinks when a stable `PATH` entry or `argv[0]`
/// points to the same file as `exe`.
fn resolve_hook_binary(
    exe: &Path,
    path_env: Option<&std::ffi::OsStr>,
    argv0: Option<&std::ffi::OsStr>,
) -> PathBuf {
    let exe_canon = exe.canonicalize().ok();
    let bin_name = if cfg!(windows) { "ratchet.exe" } else { "ratchet" };
    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            if !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join(bin_name);
            if candidate.exists() && same_file(&candidate, exe, exe_canon.as_deref()) {
                return candidate;
            }
        }
    }
    if let Some(a0) = argv0.filter(|s| !s.is_empty()) {
        let p = Path::new(a0);
        if p.is_absolute() && p.exists() && same_file(p, exe, exe_canon.as_deref()) {
            return p.to_path_buf();
        }
    }
    exe.to_path_buf()
}

/// The path hook entries name: `$RATCHET_BIN` if set; else a stable
/// un-canonicalized `ratchet` entry on `PATH` (or absolute `argv[0]`) pointing
/// to the same file as `current_exe()`; else un-canonicalized `current_exe()`.
pub fn hook_binary_path() -> PathBuf {
    if let Some(bin) = env_path("RATCHET_BIN") {
        return bin;
    }
    match std::env::current_exe() {
        Ok(exe) => resolve_hook_binary(
            &exe,
            std::env::var_os("PATH").as_deref(),
            std::env::args_os().next().as_deref(),
        ),
        Err(_) => PathBuf::from("ratchet"),
    }
}

/// Lexical normalisation: drops `.`, resolves `..` against earlier
/// components. In an absolute path `..` at the root stays at the root, as
/// in POSIX and in every path library a writing tool uses (`/a/../../b` is
/// `/b`). `None` only when a relative path would climb above its start.
fn normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    return None;
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    Some(out)
}

/// Makes a harness-supplied path (absolute, or relative to `cwd`)
/// repo-relative with `/` separators, without touching the filesystem.
/// `None` when it is outside the repo.
pub fn repo_relative(root: &Path, cwd: &Path, path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let p = Path::new(path);
    let abs = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
    let abs = normalize(&abs)?;
    let root = normalize(root)?;
    let rel = abs.strip_prefix(&root).ok()?;
    let parts: Vec<&str> = rel
        .components()
        .map(|c| c.as_os_str().to_str())
        .collect::<Option<Vec<_>>>()?;
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

/// How many symbolic links one resolution follows, one after the other,
/// before it gives up. 0.3.0 followed 40 by hand, each of which the kernel
/// could take up to 40 links further; a chain this long resolves here too.
const MAX_LINK_HOPS: usize = 80;

/// What one `Resolver` may spend: one unit per filesystem call, and one per
/// path component for a `canonicalize`, which costs a call per component.
/// A hook call shares one `Resolver` across every path it judges, so this
/// bounds the filesystem work a line can cause, whatever links and how many
/// paths it names. It does not bound the time: on a slow disk or a loaded
/// machine that is what `Resolver::until` is for.
pub const MAX_RESOLVE_COST: u32 = 16_384;

/// How many units a `Resolver` with a time limit spends between two looks
/// at the clock. A call that spends fewer never looks at it, so its answer
/// does not depend on how fast the machine is.
const UNITS_PER_CLOCK_CHECK: u32 = 256;

/// The extra units a filesystem call costs when it fails with anything but
/// "not there" or "not a directory": a symbolic link loop makes the kernel
/// follow 40 links before it says so.
const LOOP_COST: u32 = 40;

/// Prefixes deeper than this are not remembered: it keeps the memo small
/// whatever a line names.
const MAX_MEMO_DEPTH: usize = 32;

#[derive(Debug, Clone)]
enum Memo {
    /// Being resolved further up the stack: reaching it again is a loop.
    Busy,
    Done(Option<PathBuf>),
}

/// Resolves where writes and reads land, for the paths of one hook call.
///
/// A path is walked one component at a time from the root, as the kernel
/// does: a symbolic link on the way is followed (its target resolved the
/// same way), `..` climbs from where the walk is, and from the first
/// component that does not exist the rest is appended as typed: a new file
/// under a symlinked directory, and a symlink whose target does not exist
/// yet (`notes.txt -> .env.local`, which a write would create), resolve to
/// where the write would land.
///
/// Every answer is remembered for the rest of the call, for each directory
/// on the way as well: `loop/a/0 ... loop/a/99` resolve `loop/a` once. A
/// link met again while it is being resolved is a loop, which resolves to
/// nothing, as in the kernel, after one turn round it. All of it is bounded
/// by `MAX_RESOLVE_COST`, and by the instant given to `until` if any: past
/// either `gave_up` is set and every later path is judged as typed only.
#[derive(Debug)]
pub struct Resolver {
    root: PathBuf,
    canon_root: std::cell::OnceCell<Option<PathBuf>>,
    /// Keyed by the bytes of each path: every key is built by `key` or by
    /// pushing components, so its bytes are its one spelling, and comparing
    /// bytes costs far less than `Path`'s component-wise comparison, which a
    /// line of thousands of paths pays some tens of times for each.
    memo: std::cell::RefCell<std::collections::BTreeMap<std::ffi::OsString, Memo>>,
    budget: u32,
    left: std::cell::Cell<u32>,
    gave_up: std::cell::Cell<bool>,
    /// Past this instant the resolver gives up, as when its units run out.
    until: Option<std::time::Instant>,
    /// The units spent at which the clock is read next.
    next_clock_check: std::cell::Cell<u32>,
}

/// The cost of one look at `path`: the kernel walks every component of it,
/// so a path deeper than `MAX_MEMO_DEPTH` costs one more unit for each
/// `MAX_MEMO_DEPTH` components.
fn lookup_cost(path: &Path) -> u32 {
    u32::try_from(1 + path.components().count() / MAX_MEMO_DEPTH).unwrap_or(u32::MAX)
}

/// The memo key of a path: its components, so `a//b` and `a/./b` are `a/b`
/// (`..` is kept: it is the walk's to resolve).
fn key(path: &Path) -> PathBuf {
    path.components().collect()
}

impl Resolver {
    /// A resolver for paths of the repository at `root`, with the default
    /// budget. It touches the filesystem only when asked about a path.
    pub fn new(root: &Path) -> Resolver {
        Resolver::with_budget(root, MAX_RESOLVE_COST)
    }

    /// `new` with a budget of `budget` units.
    pub fn with_budget(root: &Path, budget: u32) -> Resolver {
        Resolver {
            root: root.to_path_buf(),
            canon_root: std::cell::OnceCell::new(),
            memo: std::cell::RefCell::new(std::collections::BTreeMap::new()),
            budget,
            left: std::cell::Cell::new(budget),
            gave_up: std::cell::Cell::new(false),
            until: None,
            next_clock_check: std::cell::Cell::new(UNITS_PER_CLOCK_CHECK),
        }
    }

    /// The same resolver, giving up at `deadline` as well: the hook's
    /// paths must not carry a call past its own deadline, where it would be
    /// let through. The clock is read once every `UNITS_PER_CLOCK_CHECK`
    /// units, so a call that spends fewer is never cut short, however late
    /// it started resolving.
    #[must_use]
    pub fn until(mut self, deadline: std::time::Instant) -> Resolver {
        self.until = Some(deadline);
        self
    }

    /// True once the budget ran out: some path was judged as typed only,
    /// without its links resolved.
    pub fn gave_up(&self) -> bool {
        self.gave_up.get()
    }

    /// The units spent so far.
    pub fn spent(&self) -> u32 {
        self.budget - self.left.get()
    }

    fn spend(&self, cost: u32) -> bool {
        if self.gave_up.get() {
            return false;
        }
        match self.left.get().checked_sub(cost) {
            Some(rest) => {
                self.left.set(rest);
                let spent = self.budget - rest;
                if let Some(until) = self.until.filter(|_| spent >= self.next_clock_check.get()) {
                    self.next_clock_check.set(spent.saturating_add(UNITS_PER_CLOCK_CHECK));
                    if std::time::Instant::now() >= until {
                        self.gave_up.set(true);
                        return false;
                    }
                }
                true
            }
            None => {
                self.left.set(0);
                self.gave_up.set(true);
                false
            }
        }
    }

    fn charge<T>(&self, result: std::io::Result<T>) -> std::io::Result<T> {
        if let Err(e) = &result {
            use std::io::ErrorKind;
            if !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::PermissionDenied) {
                let _ = self.spend(LOOP_COST);
            }
        }
        result
    }

    /// `None` when the budget is spent.
    fn canonicalize(&self, path: &Path) -> Option<std::io::Result<PathBuf>> {
        let cost = u32::try_from(path.components().count()).unwrap_or(u32::MAX).max(1);
        self.spend(cost).then(|| self.charge(std::fs::canonicalize(path)))
    }

    fn lstat(&self, path: &Path) -> Option<std::io::Result<std::fs::Metadata>> {
        self.spend(lookup_cost(path)).then(|| self.charge(std::fs::symlink_metadata(path)))
    }

    fn read_link(&self, path: &Path) -> Option<std::io::Result<PathBuf>> {
        self.spend(lookup_cost(path)).then(|| self.charge(std::fs::read_link(path)))
    }

    fn remember(&self, path: &Path, result: Option<PathBuf>) {
        let mut memo = self.memo.borrow_mut();
        if !matches!(memo.get(path.as_os_str()), Some(Memo::Busy)) {
            memo.insert(path.as_os_str().to_os_string(), Memo::Done(result));
        }
    }

    /// Where a write to the absolute path `abs` would land: `abs` with every
    /// symlink on the way resolved, including the last component. `None`
    /// when it cannot be resolved (a loop, a chain longer than
    /// `MAX_LINK_HOPS`, a link that cannot be read), or when the budget ran
    /// out (`gave_up`).
    pub fn resolve(&self, abs: &Path) -> Option<PathBuf> {
        self.resolve_at(&key(abs), 0)
    }

    fn resolve_at(&self, abs: &Path, hops: usize) -> Option<PathBuf> {
        match self.memo.borrow().get(abs.as_os_str()) {
            Some(Memo::Busy) => return None,
            Some(Memo::Done(r)) => return r.clone(),
            None => {}
        }
        if hops > MAX_LINK_HOPS || self.gave_up.get() {
            return None;
        }
        self.memo.borrow_mut().insert(abs.as_os_str().to_os_string(), Memo::Busy);
        let result = self.walk(abs, hops);
        self.memo.borrow_mut().insert(abs.as_os_str().to_os_string(), Memo::Done(result.clone()));
        result
    }

    fn walk(&self, abs: &Path, hops: usize) -> Option<PathBuf> {
        let comps: Vec<Component<'_>> = abs.components().collect();
        // Start from the deepest prefix already resolved in this call.
        // Nothing below one that resolves to nothing can be reached either.
        let mut start = 0;
        let mut resolved: Option<PathBuf> = None;
        {
            let memo = self.memo.borrow();
            let deepest = comps.len().saturating_sub(1).min(MAX_MEMO_DEPTH);
            let mut prefix: PathBuf = comps[..deepest].iter().collect();
            for i in (1..=deepest).rev() {
                match memo.get(prefix.as_os_str()) {
                    Some(Memo::Busy) | Some(Memo::Done(None)) => return None,
                    Some(Memo::Done(Some(p))) => {
                        start = i;
                        resolved = Some(p.clone());
                        break;
                    }
                    None => {}
                }
                prefix.pop();
            }
        }
        let mut literal: PathBuf = comps[..start].iter().collect();
        let mut resolved = match resolved {
            Some(resolved) => resolved,
            None => {
                // The root (and on Windows the drive): where every walk starts.
                let mut base = PathBuf::new();
                while let Some(comp @ (Component::Prefix(_) | Component::RootDir)) = comps.get(start) {
                    base.push(comp.as_os_str());
                    start += 1;
                }
                if base.as_os_str().is_empty() {
                    return None;
                }
                literal = base.clone();
                if cfg!(windows) {
                    self.canonicalize(&base)?.unwrap_or(base)
                } else {
                    base
                }
            }
        };
        // How deep `resolved` is where it stops existing: nothing below
        // that needs a look.
        let mut missing_from: Option<usize> = None;
        for (i, comp) in comps.iter().enumerate().skip(start) {
            literal.push(comp.as_os_str());
            match comp {
                Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
                // `resolved` has no link left in it: its parent is where
                // `..` goes, for the kernel too. Below a directory that
                // does not exist yet, it is where a writer that creates
                // the directories, or one that tidies the path first, ends
                // up.
                Component::ParentDir => {
                    if let Some(up) = resolved.parent() {
                        resolved = up.to_path_buf();
                    }
                    if missing_from.is_some_and(|depth| resolved.components().count() < depth) {
                        missing_from = None;
                    }
                }
                Component::Normal(name) if missing_from.is_some() => resolved.push(name),
                Component::Normal(name) => {
                    let next = resolved.join(name);
                    resolved = match self.lstat(&next)? {
                        // Not there (yet): a write creates it here.
                        Err(_) => {
                            missing_from = Some(next.components().count());
                            next
                        }
                        Ok(meta) if meta.file_type().is_symlink() => {
                            let followed = self.read_link(&next)?.ok().map(|target| resolved.join(target));
                            match followed.and_then(|f| self.resolve_at(&key(&f), hops + 1)) {
                                Some(target) => target,
                                None => {
                                    if i < MAX_MEMO_DEPTH {
                                        self.remember(&literal, None);
                                    }
                                    return None;
                                }
                            }
                        }
                        // What the kernel calls it: Windows and macOS
                        // answer with the name's case on disk.
                        Ok(_) if !cfg!(target_os = "linux") => self.canonicalize(&next)?.unwrap_or(next),
                        Ok(_) => next,
                    };
                }
            }
            if i + 1 < comps.len() && i < MAX_MEMO_DEPTH {
                self.remember(&literal, Some(resolved.clone()));
            }
        }
        Some(resolved)
    }

    fn canon_root(&self) -> Option<&Path> {
        self.canon_root
            .get_or_init(|| {
                let found = self.canonicalize(&self.root).and_then(Result::ok);
                found.or_else(|| normalize(&self.root))
            })
            .as_deref()
    }

    /// All repo-relative targets of a path a tool is about to write (or
    /// read): the lexical path (from `repo_relative`) plus, when symlink
    /// resolution maps the file or a directory on the way to a different
    /// path inside the canonical repo root, that resolved repo-relative path
    /// as well. Rules are evaluated against every entry, so a link to a
    /// protected file is judged as the file it points to. Hard links cannot
    /// be seen this way. Once the resolver has given up, the lexical path
    /// only, with no more work.
    pub fn targets(&self, cwd: &Path, path: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(rel) = repo_relative(&self.root, cwd, path) {
            out.push(rel);
        }
        if path.is_empty() || self.gave_up.get() {
            return out;
        }
        let p = Path::new(path);
        let abs = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
        let Some(canon_root) = self.canon_root().map(Path::to_path_buf) else {
            return out;
        };
        // Two readings of `a/../b` when `a` is a link: the kernel climbs from
        // the link's target, while a tool that tidies the path first (most
        // do) climbs from where the link sits. Either may be the one that
        // writes.
        let lexical = normalize(&abs);
        let readings = [Some(abs.clone()), lexical.filter(|l| *l != abs)];
        for reading in readings.into_iter().flatten() {
            let Some(target) = self.resolve(&reading) else { continue };
            let Ok(rel) = target.strip_prefix(&canon_root) else { continue };
            let Some(parts) = rel.components().map(|c| c.as_os_str().to_str()).collect::<Option<Vec<_>>>() else {
                continue;
            };
            if parts.is_empty() {
                continue;
            }
            let joined = parts.join("/");
            if !out.contains(&joined) {
                out.push(joined);
            }
        }
        out
    }

    /// `resolve` for the repo-relative path `rel`.
    pub fn resolve_rel(&self, rel: &str) -> Option<PathBuf> {
        self.resolve(&self.root.join(rel))
    }

    /// True when repo-relative paths `a` and `b` name the same file once
    /// symlinks are resolved (`cfg/new.json` and `secrets/new.json` with
    /// `cfg -> secrets`). Two readings of one typed path can name different
    /// files (`d/../.env` with `d` a link); those are not the same.
    pub fn same_target(&self, a: &str, b: &str) -> bool {
        if a == b {
            return true;
        }
        match (self.resolve_rel(a), self.resolve_rel(b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        }
    }
}

/// Where a write to `abs` would land (`Resolver::resolve`, for one path).
fn resolve_write_target(abs: &Path) -> Option<PathBuf> {
    Resolver::new(abs).resolve(abs)
}

/// Where `<root>/<rel>` really is, when a symbolic link on the way takes it
/// out of the repository; `None` when it stays inside `root` (links between
/// places in the repository included), or does not exist yet below a real
/// directory.
///
/// A repository is content: cloning one brings its links with it. Ratchet
/// reads guidance from fixed places under the root and writes hook files
/// and its own files there, and a link in one of those places would turn
/// that into a read or a write of whatever the link names. Callers refuse
/// such a path. A link Ratchet cannot resolve (a loop) counts as leaving.
///
/// Costs one `lstat` per component of `rel`, and nothing more unless one of
/// them is a link.
pub fn leaves_root(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut cur = root.to_path_buf();
    let mut linked = false;
    for comp in Path::new(rel).components() {
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                linked = true;
                break;
            }
            Ok(_) => {}
            // Nothing here yet: whatever is created lands below what exists.
            Err(_) => break,
        }
    }
    if !linked {
        return None;
    }
    let abs = root.join(rel);
    let Some(resolved) = resolve_write_target(&abs) else { return Some(abs) };
    let inside = canonical_root(root).is_some_and(|canon| resolved.starts_with(canon));
    (!inside).then_some(resolved)
}

/// `leaves_root` as an error for a file Ratchet is about to read or write.
pub fn refuse_link_out(root: &Path, rel: &str) -> anyhow::Result<()> {
    match leaves_root(root, rel) {
        None => Ok(()),
        Some(target) => anyhow::bail!(
            "{rel} is reached through a symbolic link out of this repository (it is {}); Ratchet does not read or write through it. Replace the link with a file or a directory of the repository.",
            target.display()
        ),
    }
}

/// `path` as git takes it in a variable or a URL. `canonicalize` gives a path
/// that starts with `\\?\` on Windows, which git does not open there.
pub(crate) fn for_git(path: &Path) -> Cow<'_, Path> {
    let Some(rest) = path.to_str().and_then(|p| p.strip_prefix(r"\\?\")) else { return Cow::Borrowed(path) };
    match rest.strip_prefix(r"UNC\") {
        Some(share) => Cow::Owned(PathBuf::from(format!(r"\\{share}"))),
        None => Cow::Borrowed(Path::new(rest)),
    }
}

/// Canonicalizes `root` once (falling back to lexical normalization) so callers
/// that check many paths against the same repo root avoid calling
/// `std::fs::canonicalize(root)` on every path.
pub fn canonical_root(root: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(root).ok().or_else(|| normalize(root))
}

/// `Resolver::targets` for one path, with a resolver of its own.
pub fn repo_relative_targets(root: &Path, cwd: &Path, path: &str) -> Vec<String> {
    Resolver::new(root).targets(cwd, path)
}

/// Same as [`repo_relative_targets`], reusing a pre-canonicalized `canon_root`
/// (from [`canonical_root`]).
pub fn repo_relative_targets_with_canon(
    root: &Path,
    canon_root: Option<&Path>,
    cwd: &Path,
    path: &str,
) -> Vec<String> {
    let resolver = Resolver::new(root);
    let _ = resolver.canon_root.set(canon_root.map(Path::to_path_buf));
    resolver.targets(cwd, path)
}

/// `Resolver::same_target`, with a resolver of its own.
pub fn same_write_target(root: &Path, a: &str, b: &str) -> bool {
    Resolver::new(root).same_target(a, b)
}

/// Where the test runs of a command line settle, for freshness evidence:
/// clears `dirs` of each command whose every directory is the repository
/// root or `cwd` (where the line starts), so that
/// `freshness::classify_test_run` takes a run behind a `cd` as narrowed
/// only when the `cd` went somewhere else (`cd crates/x && cargo test`).
/// Paths are compared as written, then through symlinks; the filesystem
/// is read only for a command that has `dirs`.
pub fn settle_run_dirs(root: &Path, cwd: &Path, commands: &mut [ratchet_core::types::SimpleCommand]) {
    if commands.iter().all(|c| c.dirs.is_empty()) {
        return;
    }
    let homes: Vec<PathBuf> = [root, cwd].iter().filter_map(|p| normalize(p)).collect();
    let canon_homes: std::cell::OnceCell<Vec<PathBuf>> = std::cell::OnceCell::new();
    let at_home = |dir: &str| -> bool {
        if dir.is_empty() {
            return true;
        }
        let p = Path::new(dir);
        let abs = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
        if normalize(&abs).is_some_and(|n| homes.contains(&n)) {
            return true;
        }
        let canon = canon_homes.get_or_init(|| [root, cwd].iter().filter_map(|p| std::fs::canonicalize(p).ok()).collect());
        std::fs::canonicalize(&abs).is_ok_and(|c| canon.contains(&c))
    };
    for command in commands.iter_mut() {
        if !command.dirs.is_empty() && command.dirs.iter().all(|d| at_home(d)) {
            command.dirs.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn git_gets_no_path_with_the_prefix_of_a_resolved_one() {
        for (path, given) in [
            (r"\\?\C:\Users\a b\state", r"C:\Users\a b\state"),
            (r"\\?\UNC\server\share\state", r"\\server\share\state"),
            (r"\\server\share\state", r"\\server\share\state"),
            (r"C:\Users", r"C:\Users"),
            ("/home/a/state", "/home/a/state"),
        ] {
            assert_eq!(for_git(Path::new(path)).to_str(), Some(given));
        }
    }

    #[test]
    fn a_run_behind_cd_settles_only_at_the_root_or_where_the_line_starts() {
        let root = std::env::temp_dir().join(format!("ratchet-settle-{}", std::process::id()));
        std::fs::create_dir_all(root.join("crates/x")).unwrap();
        let cmd = |dirs: &[&str]| ratchet_core::types::SimpleCommand {
            program: "cargo".into(),
            dirs: dirs.iter().map(|d| d.to_string()).collect(),
            ..Default::default()
        };
        let root_str = root.to_str().unwrap().to_owned();
        let mut commands = vec![
            cmd(&[]),
            cmd(&["."]),
            cmd(&[&root_str]),
            cmd(&["crates/x/../.."]),
            cmd(&["crates/x"]),
            cmd(&["crates/x", ""]),
            cmd(&["/elsewhere"]),
        ];
        settle_run_dirs(&root, &root, &mut commands);
        let left: Vec<bool> = commands.iter().map(|c| c.dirs.is_empty()).collect();
        assert_eq!(left, [true, true, true, true, false, false, false]);
        // Started in `crates/x`: `cd ../..` is the root, staying is fine too.
        let mut from_sub = vec![cmd(&["../.."]), cmd(&["."]), cmd(&["src"])];
        settle_run_dirs(&root, &root.join("crates/x"), &mut from_sub);
        assert_eq!(from_sub.iter().map(|c| c.dirs.is_empty()).collect::<Vec<_>>(), [true, true, false]);
        let _ = std::fs::remove_dir_all(&root);
    }

    use super::*;

    #[test]
    fn relative_paths() {
        let root = Path::new("/r/repo");
        assert_eq!(repo_relative(root, root, "/r/repo/src/a.ts").as_deref(), Some("src/a.ts"));
        assert_eq!(repo_relative(root, &root.join("src"), "a.ts").as_deref(), Some("src/a.ts"));
        assert_eq!(repo_relative(root, &root.join("src"), "../.env").as_deref(), Some(".env"));
        assert_eq!(repo_relative(root, root, "./x/./y/../z").as_deref(), Some("x/z"));
        assert_eq!(repo_relative(root, root, "/etc/passwd"), None);
        assert_eq!(repo_relative(root, root, "../other/x"), None);
        assert_eq!(repo_relative(root, root, "/r/repo"), None);
        assert_eq!(repo_relative(root, root, ""), None);
        // `..` at the filesystem root stays there, so a path that climbs
        // past it and comes back down still names the file in the repo.
        assert_eq!(repo_relative(root, root, "/nope/../../r/repo/secrets/new.json").as_deref(), Some("secrets/new.json"));
        assert_eq!(repo_relative(root, root, "nope/../../../../../../../r/repo/.env").as_deref(), Some(".env"));
        assert_eq!(normalize(Path::new("/../..")), Some(PathBuf::from("/")));
        assert_eq!(normalize(Path::new("a/../..")), None);
    }

    #[cfg(unix)]
    #[test]
    fn repo_relative_targets_resolves_symlink_to_protected_file() {
        let dir = crate::testutil::temp_dir("paths-write-symlink");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join(".env"), "SECRET=1\n").unwrap();
        std::os::unix::fs::symlink(dir.join(".env"), dir.join("src/alias.txt")).unwrap();
        let targets = repo_relative_targets(&dir, &dir, "src/alias.txt");
        assert_eq!(targets, vec!["src/alias.txt", ".env"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn repo_relative_targets_follows_dangling_chained_and_directory_links() {
        use std::os::unix::fs::symlink;
        let dir = crate::testutil::temp_dir("paths-write-links");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::create_dir_all(dir.join("secrets/deep")).unwrap();

        // A link to a protected file that does not exist yet: the write
        // would create `.env.local`.
        symlink("../.env.local", dir.join("src/dangling.txt")).unwrap();
        assert_eq!(repo_relative_targets(&dir, &dir, "src/dangling.txt"), vec!["src/dangling.txt", ".env.local"]);

        // A chain of links ending at a file that does not exist.
        symlink("b.txt", dir.join("src/a.txt")).unwrap();
        symlink("../secrets/new.json", dir.join("src/b.txt")).unwrap();
        assert_eq!(repo_relative_targets(&dir, &dir, "src/a.txt"), vec!["src/a.txt", "secrets/new.json"]);

        // A new file, in new directories, under a symlinked directory.
        symlink("secrets", dir.join("cfg")).unwrap();
        assert_eq!(repo_relative_targets(&dir, &dir, "cfg/new/dir/x.json"), vec!["cfg/new/dir/x.json", "secrets/new/dir/x.json"]);

        // `..` after a link is resolved as the kernel does (from the link's
        // target), not lexically.
        symlink("secrets/deep", dir.join("deep-link")).unwrap();
        assert_eq!(repo_relative_targets(&dir, &dir, "deep-link/../prod.json"), vec!["prod.json", "secrets/prod.json"]);

        // A missing component followed by `..`, then a link: both a writer
        // that creates parents and one that tidies the path land in `secrets`.
        assert_eq!(repo_relative_targets(&dir, &dir, "nope/../cfg/new.json"), vec!["cfg/new.json", "secrets/new.json"]);
        // `..` after a link, read both ways: from the link's target
        // (`secrets/cfg/...`, the kernel) and from where the link sits
        // (`cfg/...`, a tidied path), which is itself a link.
        assert_eq!(
            repo_relative_targets(&dir, &dir, "deep-link/../cfg/new.json"),
            vec!["cfg/new.json", "secrets/cfg/new.json", "secrets/new.json"]
        );

        // Climbing past the filesystem root and back into the repository,
        // through a component that does not exist.
        let climb = format!("nope/{}{}/secrets/new.json", "../".repeat(40), dir.strip_prefix("/").unwrap().display());
        assert_eq!(repo_relative_targets(&dir, &dir, &climb), vec!["secrets/new.json"]);
        let climb_link = format!("/nonexistent/../../{}/cfg/new.json", dir.strip_prefix("/").unwrap().display());
        assert_eq!(repo_relative_targets(&dir, &dir, &climb_link), vec!["cfg/new.json", "secrets/new.json"]);

        // Same file under two names, and two different files from one path.
        assert!(same_write_target(&dir, "cfg/new.json", "secrets/new.json"));
        assert!(same_write_target(&dir, "src/dangling.txt", ".env.local"));
        assert!(!same_write_target(&dir, "prod.json", "secrets/prod.json"));
        assert!(!same_write_target(&dir, "cfg/new.json", "secrets/other.json"));

        // A dangling directory link.
        symlink("secrets/not-yet", dir.join("later")).unwrap();
        assert_eq!(repo_relative_targets(&dir, &dir, "later/x.json"), vec!["later/x.json", "secrets/not-yet/x.json"]);

        // A loop ends, with the lexical path only.
        symlink("loop-b", dir.join("loop-a")).unwrap();
        symlink("loop-a", dir.join("loop-b")).unwrap();
        assert_eq!(repo_relative_targets(&dir, &dir, "loop-a"), vec!["loop-a"]);
        assert_eq!(repo_relative_targets(&dir, &dir, "loop-a/x"), vec!["loop-a/x"]);

        // A link that leaves the repository adds nothing; a link from
        // outside into it is judged as the file it reaches.
        let outside = crate::testutil::temp_dir("paths-write-links-outside");
        symlink(outside.join("elsewhere.txt"), dir.join("src/out.txt")).unwrap();
        assert_eq!(repo_relative_targets(&dir, &dir, "src/out.txt"), vec!["src/out.txt"]);
        std::fs::write(dir.join(".env"), "SECRET=1\n").unwrap();
        symlink(dir.join(".env"), outside.join("in.txt")).unwrap();
        assert_eq!(repo_relative_targets(&dir, &dir, outside.join("in.txt").to_str().unwrap()), vec![".env"]);

        // No link anywhere: one entry, existing file or not.
        std::fs::write(dir.join("src/plain.ts"), "x").unwrap();
        assert_eq!(repo_relative_targets(&dir, &dir, "src/plain.ts"), vec!["src/plain.ts"]);
        assert_eq!(repo_relative_targets(&dir, &dir, "src/new/plain.ts"), vec!["src/new/plain.ts"]);
        assert!(repo_relative_targets(&dir, &dir, "").is_empty());

        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_followed_however_many_paths_were_asked_about_before_it() {
        let dir = crate::testutil::temp_dir("paths-link-checks");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join(".env"), "x").unwrap();
        std::os::unix::fs::symlink("../.env", dir.join("src/alias.txt")).unwrap();
        let checks = Resolver::new(&dir);
        // The first 0.4.0 build followed the links of a line's first 256 reads only.
        for i in 0..1000 {
            assert_eq!(checks.targets(&dir, &format!("src/f{i}")), [format!("src/f{i}")]);
        }
        assert_eq!(checks.targets(&dir, "src/alias.txt"), ["src/alias.txt", ".env"]);
        assert_eq!(checks.targets(&dir, "./.env"), [".env"]);
        assert!(checks.targets(&dir, "/etc/passwd").is_empty());
        assert!(!checks.gave_up());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_loop_is_walked_once_per_call_whatever_the_number_of_paths_below_it() {
        use std::os::unix::fs::symlink;
        let dir = crate::testutil::temp_dir("paths-loops");
        std::fs::create_dir_all(dir.join("loop")).unwrap();
        symlink("z", dir.join("z")).unwrap();
        symlink("b", dir.join("loop/a")).unwrap();
        symlink("a", dir.join("loop/b")).unwrap();
        for i in 0..40 {
            symlink(format!("c{}", (i + 1) % 40), dir.join(format!("c{i}"))).unwrap();
        }
        let resolver = Resolver::new(&dir);
        for i in 0..2000 {
            for head in ["z", "loop/a", "c0", "c17"] {
                let typed = format!("{head}/{i}");
                assert_eq!(resolver.targets(&dir, &typed), std::slice::from_ref(&typed), "{typed}");
            }
            assert_eq!(resolver.targets(&dir, "z"), ["z"]);
        }
        // About one lstat and one readlink a link of each loop, once.
        assert!(resolver.spent() < 400, "spent {}", resolver.spent());
        assert!(!resolver.gave_up());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Linux only: elsewhere an entry that exists is also canonicalized, for
    // its case on disk, at a cost of one unit per component.
    #[cfg(target_os = "linux")]
    #[test]
    fn paths_under_a_directory_already_walked_cost_one_call_each() {
        let dir = crate::testutil::temp_dir("paths-memo");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        for i in 0..5000 {
            std::fs::write(dir.join(format!("src/f{i}")), "").unwrap();
        }
        let resolver = Resolver::new(&dir);
        for i in 0..5000 {
            assert_eq!(resolver.targets(&dir, &format!("m/t{i}")), [format!("m/t{i}")]);
        }
        for i in 0..5000 {
            assert_eq!(resolver.targets(&dir, &format!("src/f{i}")), [format!("src/f{i}")]);
        }
        // One lstat a path, and the walk down to the repository once.
        assert!(resolver.spent() < 10_100, "spent {} for 10,000 paths", resolver.spent());
        assert!(!resolver.gave_up());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Unix only: a 200-level path is past Windows' MAX_PATH.
    #[cfg(unix)]
    #[test]
    fn a_look_deep_in_the_tree_costs_more_than_one_near_the_root() {
        let dir = crate::testutil::temp_dir("paths-deep");
        let deep = vec!["a"; 200].join("/");
        std::fs::create_dir_all(dir.join(&deep)).unwrap();
        let resolver = Resolver::new(&dir);
        assert_eq!(resolver.targets(&dir, &format!("{deep}/f")), [format!("{deep}/f")]);
        // The kernel walks every component of every path it is given: the
        // 200 looks below the root cost what 200 components each cost.
        let base = dir.components().count();
        let expected: usize = (1..=200).map(|depth| 1 + (base + depth) / MAX_MEMO_DEPTH).sum();
        assert!(resolver.spent() as usize >= expected, "spent {} for {expected}", resolver.spent());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn past_its_budget_a_resolver_gives_up_and_judges_paths_as_typed() {
        let dir = crate::testutil::temp_dir("paths-budget");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join(".env"), "x").unwrap();
        std::os::unix::fs::symlink("../.env", dir.join("src/alias.txt")).unwrap();
        // The first walk includes the temp directory and, on macOS,
        // canonicalizes each component. Budget for exactly that walk.
        let probe = Resolver::new(&dir);
        assert_eq!(probe.targets(&dir, "src/alias.txt"), ["src/alias.txt", ".env"]);
        let budget = probe.spent();
        let resolver = Resolver::with_budget(&dir, budget);
        assert_eq!(resolver.targets(&dir, "src/alias.txt"), ["src/alias.txt", ".env"]);
        assert!(!resolver.gave_up());
        assert_eq!(resolver.targets(&dir, "new.txt"), ["new.txt"]);
        assert!(resolver.gave_up());
        // Even the previously resolved link is now judged as typed.
        assert_eq!(resolver.targets(&dir, "src/alias.txt"), ["src/alias.txt"]);
        assert_eq!(resolver.spent(), budget);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn past_its_time_a_resolver_gives_up_once_it_has_spent_enough_to_look_at_the_clock() {
        let dir = crate::testutil::temp_dir("paths-time");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join(".env"), "x").unwrap();
        std::os::unix::fs::symlink("../.env", dir.join("src/alias.txt")).unwrap();
        // Its time is up before it starts. A call that spends fewer units
        // than make it look at the clock is resolved in full all the same.
        let resolver = Resolver::new(&dir).until(std::time::Instant::now());
        assert_eq!(resolver.targets(&dir, "src/alias.txt"), ["src/alias.txt", ".env"]);
        for i in 0..32 {
            assert_eq!(resolver.targets(&dir, &format!("n{i}")), [format!("n{i}")]);
        }
        assert!(!resolver.gave_up());
        assert!(resolver.spent() < UNITS_PER_CLOCK_CHECK);
        // Past that it gives up at the first look, and judges paths as typed.
        let mut i = 32;
        while !resolver.gave_up() {
            assert_eq!(resolver.targets(&dir, &format!("n{i}")), [format!("n{i}")]);
            i += 1;
            assert!(i < 1000);
        }
        assert!(resolver.spent() >= UNITS_PER_CLOCK_CHECK && resolver.spent() < 2 * UNITS_PER_CLOCK_CHECK, "spent {}", resolver.spent());
        assert_eq!(resolver.targets(&dir, "src/other-alias.txt"), ["src/other-alias.txt"]);
        // With time left, the same paths are all resolved.
        let resolver = Resolver::new(&dir).until(std::time::Instant::now() + std::time::Duration::from_secs(3600));
        for i in 0..1000 {
            assert_eq!(resolver.targets(&dir, &format!("n{i}")), [format!("n{i}")]);
        }
        assert_eq!(resolver.targets(&dir, "src/alias.txt"), ["src/alias.txt", ".env"]);
        assert!(!resolver.gave_up());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 0.3.0's resolution, kept to check the resolver against.
    #[cfg(unix)]
    fn resolve_write_target_0_3(abs: &Path) -> Option<PathBuf> {
        let mut path = abs.to_path_buf();
        for _ in 0..=40 {
            if let Ok(canonical) = std::fs::canonicalize(&path) {
                return Some(canonical);
            }
            let comps: Vec<Component<'_>> = path.components().collect();
            let mut cur = PathBuf::new();
            let mut next: Option<PathBuf> = None;
            for (i, comp) in comps.iter().enumerate() {
                cur.push(comp.as_os_str());
                let Ok(meta) = std::fs::symlink_metadata(&cur) else {
                    let parent = cur.parent().filter(|p| !p.as_os_str().is_empty())?;
                    let mut base = std::fs::canonicalize(parent).ok()?;
                    for rest in &comps[i..] {
                        base.push(rest.as_os_str());
                    }
                    let tail_climbs = comps[i..].iter().any(|c| matches!(c, Component::ParentDir));
                    let normalized = normalize(&base)?;
                    if !tail_climbs {
                        return Some(normalized);
                    }
                    next = Some(normalized);
                    break;
                };
                if meta.file_type().is_symlink() && std::fs::canonicalize(&cur).is_err() {
                    let target = std::fs::read_link(&cur).ok()?;
                    let mut followed = match cur.parent() {
                        Some(parent) if !target.is_absolute() => parent.join(target),
                        _ => target,
                    };
                    for rest in &comps[i + 1..] {
                        followed.push(rest.as_os_str());
                    }
                    next = Some(followed);
                    break;
                }
            }
            path = next?;
        }
        None
    }

    #[cfg(unix)]
    fn targets_0_3(root: &Path, cwd: &Path, path: &str) -> Vec<String> {
        let mut out: Vec<String> = repo_relative(root, cwd, path).into_iter().collect();
        if path.is_empty() {
            return out;
        }
        let p = Path::new(path);
        let abs = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
        let canon_root = canonical_root(root).unwrap();
        let lexical = normalize(&abs);
        for reading in [Some(abs.clone()), lexical.filter(|l| *l != abs)].into_iter().flatten() {
            let Some(target) = resolve_write_target_0_3(&reading) else { continue };
            let Ok(rel) = target.strip_prefix(&canon_root) else { continue };
            let joined = rel.to_str().unwrap().to_owned();
            if !joined.is_empty() && !out.contains(&joined) {
                out.push(joined);
            }
        }
        out
    }

    #[cfg(unix)]
    #[test]
    fn the_resolver_finds_every_target_0_3_found() {
        use std::os::unix::fs::symlink;
        let dir = crate::testutil::temp_dir("paths-differential");
        let outside = crate::testutil::temp_dir("paths-differential-outside");
        for d in ["src/deep", "secrets/deep", "db/migrations", "real"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::fs::write(dir.join(".env"), "x").unwrap();
        std::fs::write(dir.join("src/a.ts"), "x").unwrap();
        std::fs::write(dir.join("db/migrations/001.sql"), "x").unwrap();
        let links: [(&str, &str); 16] = [
            ("src/alias.txt", "../.env"),
            ("src/dangling.txt", "../.env.local"),
            ("src/chain1", "chain2"),
            ("src/chain2", "../secrets/new.json"),
            ("cfg", "secrets"),
            ("deep-link", "secrets/deep"),
            ("later", "secrets/not-yet"),
            ("loop-a", "loop-b"),
            ("loop-b", "loop-a"),
            ("z", "z"),
            ("dblink", "db"),
            ("up", ".."),
            ("dot", "."),
            ("climb", "src/../secrets/deep/../../db"),
            ("viafile", "src/a.ts/../../.env"),
            ("real/back", "../cfg"),
        ];
        for (at, to) in links {
            symlink(to, dir.join(at)).unwrap();
        }
        symlink(dir.join("secrets"), dir.join("abs-secrets")).unwrap();
        symlink(&outside, dir.join("out")).unwrap();
        symlink(dir.join(".env"), outside.join("in.txt")).unwrap();
        let typed = [
            ".env", "src/a.ts", "src/new.ts", "src/new/dir/x", "src/alias.txt", "src/dangling.txt", "src/chain1",
            "cfg/new.json", "cfg/deep/x", "cfg/new/dir/x.json", "deep-link/../prod.json", "deep-link/../cfg/new.json",
            "nope/../cfg/new.json", "nope/../dblink/migrations/2.sql", "nope/../up/x", "later/x.json", "loop-a",
            "loop-a/x", "z", "z/0", "z/../.env", "dblink/migrations/001.sql", "dblink/../.env", "up", "dot/dot/.env",
            "dot/cfg/../.env", "climb/migrations/001.sql", "viafile", "real/back/x.json", "real/back/../.env",
            "abs-secrets/x", "out/in.txt", "out/../.env", "src/a.ts/../.env", "src/a.ts/x", "nope/../src/deep/../../.env",
            "./src/../cfg/./x", "missing/../dblink/..", "missing/../deep-link/..", "src/deep/../../cfg/x",
        ];
        let resolver = Resolver::new(&dir);
        for path in typed {
            for cwd in [dir.clone(), dir.join("src"), dir.join("real")] {
                let old = targets_0_3(&dir, &cwd, path);
                let new = resolver.targets(&cwd, path);
                for t in &old {
                    assert!(new.contains(t), "{path} from {}: 0.3.0 {old:?}, now {new:?}", cwd.display());
                }
                // Nothing new either, but for a link climbed out of with
                // `..`, which the kernel climbs from the link's target.
                let extra: Vec<&String> = new.iter().filter(|t| !old.contains(t)).collect();
                assert!(extra.is_empty() || path.contains(".."), "{path}: 0.3.0 {old:?}, now {new:?}");
            }
        }
        assert!(!resolver.gave_up());
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn repo_id_is_16_hex_and_stable() {
        let id = repo_id(Path::new("/definitely/not/here"));
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(id, repo_id(Path::new("/definitely/not/here")));
        assert_ne!(id, repo_id(Path::new("/definitely/not/there")));
    }

    #[test]
    fn root_is_found_from_a_subdirectory() {
        let dir = crate::testutil::temp_dir("paths-root");
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        assert_eq!(repo_root(&dir.join("a/b")).as_deref(), Some(dir.as_path()));
        assert_eq!(repo_root(&dir).as_deref(), Some(dir.as_path()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_git_entry_that_holds_no_repository_is_not_a_hook_root() {
        let dir = crate::testutil::temp_dir("paths-hook-root");
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::write(dir.join("a/.git"), "").unwrap();
        std::fs::create_dir_all(dir.join("c/.git")).unwrap();
        assert_eq!(hook_repo_root(&dir.join("a/b")).as_deref(), Some(dir.as_path()));
        assert_eq!(hook_repo_root(&dir.join("c")).as_deref(), Some(dir.as_path()));
        // The commands still take any `.git` for a root.
        assert_eq!(repo_root(&dir.join("a/b")).as_deref(), Some(dir.join("a").as_path()));
        // A worktree's or a submodule's `.git` file is a root.
        std::fs::write(dir.join("a/.git"), "gitdir: ../.git/worktrees/a\n").unwrap();
        assert_eq!(hook_repo_root(&dir.join("a/b")).as_deref(), Some(dir.join("a").as_path()));
        std::fs::write(dir.join("c/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        assert_eq!(hook_repo_root(&dir.join("c")).as_deref(), Some(dir.join("c").as_path()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ephemeral_binary_detection() {
        assert!(is_ephemeral_binary(Path::new("/home/u/ratchet/target/debug/ratchet")));
        assert!(is_ephemeral_binary(Path::new("/home/u/ratchet/target/release/ratchet")));
        assert!(is_ephemeral_binary(Path::new("target/debug/ratchet")));
        assert!(is_ephemeral_binary(Path::new("/tmp/ratchet")));
        assert!(is_ephemeral_binary(Path::new("/var/tmp/ratchet")));
        assert!(!is_ephemeral_binary(Path::new("/opt/homebrew/bin/ratchet")));
        assert!(!is_ephemeral_binary(Path::new("/home/u/.cargo/bin/ratchet")));
        assert!(!is_ephemeral_binary(Path::new("/home/u/.local/bin/ratchet")));
    }

    #[test]
    fn resolve_home_dir_checks_home_userprofile_and_homedrive_homepath() {
        let abs = |s: &str| PathBuf::from(s);
        let root_a = if cfg!(windows) { r"C:\Users\alice" } else { "/home/alice" };
        let root_b = if cfg!(windows) { r"C:\Users\bob" } else { "/home/bob" };
        assert_eq!(
            resolve_home_dir(Some(abs(root_a)), Some(abs(root_b)), None, None),
            Some(abs(root_a))
        );
        // Falls back to USERPROFILE when HOME is missing or relative.
        assert_eq!(
            resolve_home_dir(None, Some(abs(root_b)), None, None),
            Some(abs(root_b))
        );
        assert_eq!(
            resolve_home_dir(Some(abs("relative")), Some(abs(root_b)), None, None),
            Some(abs(root_b))
        );
        // Falls back to HOMEDRIVE + HOMEPATH.
        let (drive, tail, expected) = if cfg!(windows) {
            ("C:", r"\Users\carol", r"C:\Users\carol")
        } else {
            ("/", "home/carol", "/home/carol")
        };
        assert_eq!(
            resolve_home_dir(None, None, Some(drive.into()), Some(tail.into())),
            Some(abs(expected))
        );
        assert_eq!(resolve_home_dir(None, None, None, None), None);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_hook_binary_preserves_stable_path_symlink() {
        let dir = crate::testutil::temp_dir("paths-symlink");
        let cellar = dir.join("Cellar/ratchet/0.1.0/bin");
        let stable_bin_dir = dir.join("homebrew/bin");
        std::fs::create_dir_all(&cellar).unwrap();
        std::fs::create_dir_all(&stable_bin_dir).unwrap();
        let real_bin = cellar.join("ratchet");
        std::fs::write(&real_bin, b"#!/bin/sh\n").unwrap();
        let symlink_bin = stable_bin_dir.join("ratchet");
        std::os::unix::fs::symlink(&real_bin, &symlink_bin).unwrap();

        let path_env = std::env::join_paths([&stable_bin_dir]).unwrap();
        // Even when `exe` is already the resolved Cellar target (as `/proc/self/exe`
        // returns on Linux), matching `ratchet` on PATH returns the un-canonicalized symlink.
        assert_eq!(resolve_hook_binary(&real_bin, Some(&path_env), None), symlink_bin);

        // Without PATH match, an absolute symlink in argv[0] is preserved.
        assert_eq!(resolve_hook_binary(&real_bin, None, Some(symlink_bin.as_os_str())), symlink_bin);

        // Without PATH or argv[0] match, exe itself is returned un-canonicalized.
        assert_eq!(resolve_hook_binary(&symlink_bin, None, None), symlink_bin);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_repository_is_seen_and_a_link_inside_it_is_not() {
        use std::os::unix::fs::symlink;
        let base = crate::testutil::temp_dir("leaves-root");
        let root = base.join("repo");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("cfg")).unwrap();
        std::fs::create_dir_all(outside.join("dir")).unwrap();
        std::fs::write(outside.join("file.json"), "{}").unwrap();
        std::fs::write(root.join("cfg/real.json"), "{}").unwrap();

        // Nothing is a link, whether or not it exists.
        assert_eq!(leaves_root(&root, "cfg/real.json"), None);
        assert_eq!(leaves_root(&root, ".claude/settings.local.json"), None);

        // The file is a link out, or a directory on the way is.
        symlink(outside.join("file.json"), root.join("out.json")).unwrap();
        assert_eq!(leaves_root(&root, "out.json"), Some(outside.join("file.json")));
        symlink(outside.join("dir"), root.join(".ratchet")).unwrap();
        assert_eq!(leaves_root(&root, ".ratchet/checks.yaml"), Some(outside.join("dir/checks.yaml")));
        // A link to a file that does not exist yet: a write would make it.
        symlink(outside.join("new.txt"), root.join("dangling")).unwrap();
        assert_eq!(leaves_root(&root, "dangling"), Some(outside.join("new.txt")));
        // Relative, and through a second link.
        symlink("../outside/dir", root.join("rel")).unwrap();
        symlink("rel", root.join("hop")).unwrap();
        assert_eq!(leaves_root(&root, "hop/x"), Some(outside.join("dir/x")));
        // A loop resolves to nothing: that counts as leaving.
        symlink("loop-b", root.join("loop-a")).unwrap();
        symlink("loop-a", root.join("loop-b")).unwrap();
        assert!(leaves_root(&root, "loop-a/x").is_some());

        // Links between places in the repository stay inside it.
        symlink("cfg/real.json", root.join("in.json")).unwrap();
        assert_eq!(leaves_root(&root, "in.json"), None);
        symlink("cfg", root.join(".claude")).unwrap();
        assert_eq!(leaves_root(&root, ".claude/settings.local.json"), None);
        symlink(root.join("cfg"), root.join("abs")).unwrap();
        assert_eq!(leaves_root(&root, "abs/real.json"), None);

        let error = refuse_link_out(&root, ".ratchet/checks.yaml").unwrap_err().to_string();
        assert!(error.starts_with(".ratchet/checks.yaml is reached through a symbolic link out of this repository"), "{error}");
        assert!(refuse_link_out(&root, "in.json").is_ok());
    }
}
