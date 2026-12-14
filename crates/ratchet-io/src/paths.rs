//! Where things live.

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

/// How many symlinks `resolve_write_target` follows by hand before giving
/// up. The kernel's own limit is 40; a loop ends here instead of hanging
/// (a hook that hangs fails open).
const MAX_LINK_HOPS: usize = 40;

/// Where a write to `abs` would land: `abs` with every symlink on the way
/// resolved, including the last component.
///
/// `std::fs::canonicalize` answers this only when the whole path exists. A
/// new file under a symlinked directory, and a symlink whose target does not
/// exist yet (`notes.txt -> .env.local`, which a write would create), both
/// make it fail. So when it fails the path is walked one component at a
/// time: an existing symlink that cannot be canonicalised is followed one
/// hop by hand, and from the first component that does not exist the rest is
/// appended to its canonical parent. `None` when nothing can be resolved, or
/// after `MAX_LINK_HOPS` hand-followed links (a loop).
fn resolve_write_target(abs: &Path) -> Option<PathBuf> {
    let mut path = abs.to_path_buf();
    for _ in 0..=MAX_LINK_HOPS {
        if let Ok(canonical) = std::fs::canonicalize(&path) {
            return Some(canonical);
        }
        let comps: Vec<Component<'_>> = path.components().collect();
        let mut cur = PathBuf::new();
        let mut next: Option<PathBuf> = None;
        for (i, comp) in comps.iter().enumerate() {
            cur.push(comp.as_os_str());
            let Ok(meta) = std::fs::symlink_metadata(&cur) else {
                // `cur` does not exist: everything before it does, and has
                // no dangling link (those are handled below).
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
                // `missing/../cfg/x`: a writer that creates parents, or one
                // that tidies the path first, ends up at `cfg/x`, and `cfg`
                // may be a link. Resolve what is left.
                next = Some(normalized);
                break;
            };
            if meta.file_type().is_symlink() && std::fs::canonicalize(&cur).is_err() {
                // A link to something that does not exist (yet), or a loop.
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

/// Canonicalizes `root` once (falling back to lexical normalization) so callers
/// that check many paths against the same repo root avoid calling
/// `std::fs::canonicalize(root)` on every path.
pub fn canonical_root(root: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(root).ok().or_else(|| normalize(root))
}

/// Returns all repo-relative targets of a path a tool is about to write (or
/// read): the lexical path (from `repo_relative`) plus, when symlink
/// resolution maps the file or a directory on the way to a different path
/// inside the canonical repo root, that resolved repo-relative path as well.
/// Rules are evaluated against every entry, so a link to a protected file
/// is judged as the file it points to. Hard links cannot be seen this way.
pub fn repo_relative_targets(root: &Path, cwd: &Path, path: &str) -> Vec<String> {
    let canon_root = canonical_root(root);
    repo_relative_targets_with_canon(root, canon_root.as_deref(), cwd, path)
}

/// Same as [`repo_relative_targets`], reusing a pre-canonicalized `canon_root`
/// (from [`canonical_root`]) to avoid per-call `fs::canonicalize(root)`.
pub fn repo_relative_targets_with_canon(
    root: &Path,
    canon_root: Option<&Path>,
    cwd: &Path,
    path: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(rel) = repo_relative(root, cwd, path) {
        out.push(rel);
    }
    if path.is_empty() {
        return out;
    }
    let p = Path::new(path);
    let abs = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
    let Some(canon_root) = canon_root else {
        return out;
    };
    // Two readings of `a/../b` when `a` is a link: the kernel climbs from
    // the link's target, while a tool that tidies the path first (most do)
    // climbs from where the link sits. Either may be the one that writes.
    let lexical = normalize(&abs);
    let readings = [Some(abs.clone()), lexical.filter(|l| *l != abs)];
    for reading in readings.into_iter().flatten() {
        let Some(target) = resolve_write_target(&reading) else { continue };
        let Ok(rel) = target.strip_prefix(canon_root) else { continue };
        let Some(parts) = rel.components().map(|c| c.as_os_str().to_str()).collect::<Option<Vec<_>>>() else { continue };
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

/// How many of a shell line's file arguments have their symlinks resolved.
/// Resolving costs a handful of `stat` calls each, and a hook that runs long
/// is killed and fails open, so the number is bounded; every argument past
/// it is still judged as typed, which costs nothing.
pub const MAX_LINK_CHECKS: u32 = 256;

/// `repo_relative_targets` for the first `MAX_LINK_CHECKS` paths asked
/// about, and the path as typed (`repo_relative`) for the rest. One per
/// hook call.
pub struct LinkChecks {
    left: std::cell::Cell<u32>,
}

impl Default for LinkChecks {
    fn default() -> LinkChecks {
        LinkChecks { left: std::cell::Cell::new(MAX_LINK_CHECKS) }
    }
}

impl LinkChecks {
    pub fn targets(&self, root: &Path, cwd: &Path, path: &str) -> Vec<String> {
        match self.left.get().checked_sub(1) {
            Some(rest) => {
                self.left.set(rest);
                repo_relative_targets(root, cwd, path)
            }
            None => repo_relative(root, cwd, path).into_iter().collect(),
        }
    }
}

/// True when repo-relative paths `a` and `b` name the same file once
/// symlinks are resolved (`cfg/new.json` and `secrets/new.json` with
/// `cfg -> secrets`). Two readings of one typed path can name different
/// files (`d/../.env` with `d` a link); those are not the same.
pub fn same_write_target(root: &Path, a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (resolve_write_target(&root.join(a)), resolve_write_target(&root.join(b))) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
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
    fn link_checks_resolve_a_bounded_number_of_paths() {
        let dir = crate::testutil::temp_dir("paths-link-checks");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join(".env"), "x").unwrap();
        std::os::unix::fs::symlink("../.env", dir.join("src/alias.txt")).unwrap();
        let checks = LinkChecks::default();
        for _ in 0..MAX_LINK_CHECKS {
            assert_eq!(checks.targets(&dir, &dir, "src/alias.txt"), ["src/alias.txt", ".env"]);
        }
        // Past the bound a path is judged as typed only: a link is not
        // followed, a plain path is still named.
        assert_eq!(checks.targets(&dir, &dir, "src/alias.txt"), ["src/alias.txt"]);
        assert_eq!(checks.targets(&dir, &dir, "./.env"), [".env"]);
        assert!(checks.targets(&dir, &dir, "/etc/passwd").is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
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
