//! Opt-in user-wide guidance files: personal rule blocks that apply in
//! every repository on this machine, next to the repository's own rules.
//! Impure (reads `$HOME` and the files listed in the opt-in file).
//!
//! Nothing is loaded unless the user lists files in the opt-in file
//! `<config_dir>/user-guidance` (`config_dir`: `$RATCHET_CONFIG_DIR`, else
//! `$XDG_CONFIG_HOME/ratchet`, else `~/.config/ratchet`). One path per
//! line; blank lines and lines starting with `#` are ignored; `~/` is the
//! home directory and a relative path is relative to it:
//!
//! ```text
//! # ~/.config/ratchet/user-guidance
//! ~/.agents/AGENTS.md
//! ~/.claude/CLAUDE.md
//! ```
//!
//! A listed file is read like a repository guidance file (rule and
//! scenario blocks, 1 MiB, UTF-8), except that a symlink is followed:
//! dotfiles are often links into a dotfiles repository. Its source string
//! is `~/<path>` under the home directory, else the absolute path. The
//! listed files are compiled as a set of their own and their rules carry
//! `RuleOrigin::User`: where a rule comes from is a type, never read back
//! from the string (a repository may hold a directory named `~`). Lint and
//! CI (`load_plan_at`) never load them.

use std::path::{Path, PathBuf};

use ratchet_core::skill::MAX_SKILL_BYTES;

use crate::plan::{self, InputStamp};

/// File name of the opt-in list inside the config directory.
pub const USER_GUIDANCE_FILE: &str = "user-guidance";

/// The opt-in list and the files it names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserGuidance {
    /// The opt-in list itself, as a source string (`~/...` or absolute).
    /// `None` when no config directory can be found.
    pub config: Option<String>,
    /// The stamp of the opt-in list, taken before it was read, so a list
    /// that changes while it is read is seen as changed by the plan cache.
    pub config_stamp: Option<InputStamp>,
    /// Where the opt-in list was looked for (`list_path` when it came from
    /// `load`). The plan cache records it: a cache built from another list
    /// location (`$XDG_CONFIG_HOME` or `$RATCHET_CONFIG_DIR` changed) is
    /// stale even when no stamp changed.
    pub list: Option<PathBuf>,
    /// The home directory `~/` entries were resolved against (`home_dir`
    /// when it came from `load`). Recorded by the plan cache for the same
    /// reason as `list`: another `$HOME` points `~/` entries elsewhere.
    pub home: Option<PathBuf>,
    /// The listed files as source strings, in list order, duplicates
    /// removed. Files that do not exist are included (their appearing must
    /// be seen); `read` skips them.
    pub files: Vec<String>,
}

fn env_path(name: &str) -> Option<PathBuf> {
    match std::env::var_os(name) {
        Some(v) if !v.is_empty() => Some(PathBuf::from(v)),
        _ => None,
    }
}

/// `$HOME`, else `%USERPROFILE%`.
pub fn home_dir() -> Option<PathBuf> {
    env_path("HOME").or_else(|| env_path("USERPROFILE")).filter(|h| h.is_absolute())
}

/// `$RATCHET_CONFIG_DIR` (tests), else `$XDG_CONFIG_HOME/ratchet`, else
/// `~/.config/ratchet`. Not created. Always absolute: a relative
/// `$RATCHET_CONFIG_DIR` is taken from the current directory (the plan
/// cache stamps the list by this path), and without one there is no
/// config directory.
pub fn config_dir() -> Option<PathBuf> {
    if let Some(dir) = env_path("RATCHET_CONFIG_DIR") {
        if dir.is_absolute() {
            return Some(dir);
        }
        return std::env::current_dir().ok().filter(|cwd| cwd.is_absolute()).map(|cwd| cwd.join(dir));
    }
    // The XDG spec says a relative value is invalid and must be ignored.
    if let Some(dir) = env_path("XDG_CONFIG_HOME").filter(|d| d.is_absolute()) {
        return Some(dir.join("ratchet"));
    }
    Some(home_dir()?.join(".config").join("ratchet"))
}

/// The source string of `path`: `~/<rest>` (with `/`) when it is under
/// `home`, else the path as given.
fn to_source(path: &Path, home: Option<&Path>) -> String {
    if let Some(rest) = home.and_then(|h| path.strip_prefix(h).ok()) {
        let parts: Vec<String> = rest.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
        if !parts.is_empty() {
            return format!("~/{}", parts.join("/"));
        }
    }
    path.to_string_lossy().into_owned()
}

/// The file a source string names. `None` for a repo-relative path, or a
/// `~/` path without a home directory.
pub fn resolve(source: &str) -> Option<PathBuf> {
    resolve_with(source, home_dir().as_deref())
}

/// The file a source string names, resolving `~/` against `home`.
pub(crate) fn resolve_with(source: &str, home: Option<&Path>) -> Option<PathBuf> {
    if let Some(rest) = source.strip_prefix("~/") {
        return Some(home?.join(rest));
    }
    let path = Path::new(source);
    path.is_absolute().then(|| path.to_path_buf())
}

/// One line of the opt-in list as a file path. `None` for a blank line or a
/// comment.
fn parse_line(line: &str, home: Option<&Path>) -> Option<PathBuf> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    if line == "~" {
        return None;
    }
    if let Some(rest) = line.strip_prefix("~/") {
        return Some(home?.join(rest));
    }
    let path = Path::new(line);
    if path.is_absolute() {
        Some(path.to_path_buf())
    } else {
        Some(home?.join(path))
    }
}

/// The opt-in list of this machine (`config_dir`). Empty when there is no
/// list; never an error.
pub fn load() -> UserGuidance {
    let Some((list, home)) = location() else { return UserGuidance::default() };
    load_from(&list, home.as_deref())
}

/// Where `load` looks for the opt-in list and the home directory its `~/`
/// entries resolve against, from the environment only: no file is read.
/// `None` without a config directory, when `load` gives
/// `UserGuidance::default()`.
pub fn location() -> Option<(PathBuf, Option<PathBuf>)> {
    Some((list_path()?, home_dir()))
}

/// Where this machine's opt-in list is (`<config_dir>/user-guidance`),
/// from the environment only: no file is read. `None` without a config
/// directory.
pub fn list_path() -> Option<PathBuf> {
    Some(config_dir()?.join(USER_GUIDANCE_FILE))
}

/// The opt-in list at `config` with `home` for `~/`.
pub fn load_from(config: &Path, home: Option<&Path>) -> UserGuidance {
    let config_stamp = match std::fs::metadata(config) {
        Ok(meta) => plan::stamp_from_meta(&meta),
        Err(_) => InputStamp::Absent,
    };
    let mut out = UserGuidance {
        config: Some(to_source(config, home)),
        config_stamp: Some(config_stamp),
        list: Some(config.to_path_buf()),
        home: home.map(Path::to_path_buf),
        files: Vec::new(),
    };
    let Some(text) = read_limited(config) else { return out };
    for line in text.lines() {
        if let Some(path) = parse_line(line, home) {
            let source = to_source(&path, home);
            if !out.files.contains(&source) {
                out.files.push(source);
            }
        }
    }
    out
}

/// A regular file (symlinks followed) inside the size limit, valid UTF-8.
fn read_limited(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SKILL_BYTES {
        return None;
    }
    String::from_utf8(std::fs::read(path).ok()?).ok()
}

/// Reads a listed file by its source string.
pub fn read(source: &str) -> Option<String> {
    read_with(source, home_dir().as_deref())
}

/// Reads a listed file by its source string, resolving `~/` against `home`.
pub(crate) fn read_with(source: &str, home: Option<&Path>) -> Option<String> {
    read_limited(&resolve_with(source, home)?)
}

/// The stamp of a source string's file (one `stat`, symlinks followed).
pub(crate) fn stamp_with(source: &str, home: Option<&Path>) -> InputStamp {
    match resolve_with(source, home).and_then(|p| std::fs::metadata(p).ok()) {
        Some(meta) => plan::stamp_from_meta(&meta),
        None => InputStamp::Absent,
    }
}

impl UserGuidance {
    /// Every path whose change must invalidate the plan cache: the list and
    /// each listed file.
    pub fn inputs(&self) -> impl Iterator<Item = &str> {
        self.config.iter().chain(self.files.iter()).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{temp_dir, write};

    #[test]
    fn the_list_resolves_home_relative_and_absolute_paths() {
        let home = temp_dir("user-guidance-home");
        let elsewhere = temp_dir("user-guidance-elsewhere");
        let abs = elsewhere.join("RULES.md");
        write(
            &home,
            ".config/ratchet/user-guidance",
            &format!("# personal rules\n\n~/.agents/AGENTS.md\n  .claude/CLAUDE.md  \n~/.agents/AGENTS.md\n{}\n~\n", abs.display()),
        );
        let list = load_from(&home.join(".config/ratchet/user-guidance"), Some(&home));
        assert_eq!(list.config.as_deref(), Some("~/.config/ratchet/user-guidance"));
        assert_eq!(list.files, vec!["~/.agents/AGENTS.md".to_owned(), "~/.claude/CLAUDE.md".to_owned(), abs.to_string_lossy().into_owned()]);
        assert_eq!(resolve_with("~/.agents/AGENTS.md", Some(&home)), Some(home.join(".agents/AGENTS.md")));
        assert_eq!(resolve_with("CLAUDE.md", Some(&home)), None);
    }

    #[test]
    fn no_list_means_no_files() {
        let home = temp_dir("user-guidance-empty");
        let list = load_from(&home.join(".config/ratchet/user-guidance"), Some(&home));
        assert!(list.files.is_empty());
        assert_eq!(list.inputs().collect::<Vec<_>>(), vec!["~/.config/ratchet/user-guidance"]);
    }
}
