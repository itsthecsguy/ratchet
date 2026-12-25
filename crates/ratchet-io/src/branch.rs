//! What is checked out where a command runs, for `on_branch` rules: read from
//! the repository's own files, so that a hook starts no `git` for it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ratchet_core::branch::{parts_apart, places, Branches};
use ratchet_core::types::SimpleCommand;

use crate::{git, paths};

/// The checkouts a line started in `cwd` can reach.
pub struct Checkouts<'a> {
    cwd: &'a Path,
    /// For the one repository format whose refs are not files (reftable),
    /// where `git` is asked.
    deadline: Instant,
}

impl<'a> Checkouts<'a> {
    pub fn new(cwd: &'a Path, deadline: Instant) -> Self {
        Checkouts { cwd, deadline }
    }

    /// The worktree `dir` is in.
    fn top(&self, dir: &str) -> Option<PathBuf> {
        let at = match dir.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => paths::home_dir()?.join(rest.trim_start_matches('/')),
            Some(_) => return None,
            None => self.cwd.join(dir),
        };
        // `..` is taken as the shell takes it, through symbolic links too.
        let at = if at.is_dir() { at.canonicalize().unwrap_or(at) } else { return None };
        paths::hook_repo_root(&at)
    }

    /// False when every place `cmd` may act in is known, and none is in the
    /// worktree `root`: `git -C ../other commit`.
    pub fn may_act_in(&self, root: &Path, cmd: &SimpleCommand) -> bool {
        if cmd.dirs.is_empty() && !cmd.args.iter().any(|a| a == "-C") {
            return true;
        }
        let Some(dirs) = places(cmd) else { return true };
        let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        dirs.iter().any(|dir| self.top(dir).is_none_or(|top| top == root))
    }
}

/// True for a name that can be looked up as a file under `refs/`. `HEAD` is
/// no branch, though `git clone` writes a file `refs/remotes/origin/HEAD`:
/// `git checkout HEAD` stays where it is.
fn plain_ref_name(name: &str) -> bool {
    !name.is_empty()
        && name != "HEAD"
        && !name.starts_with('-')
        && !name.contains(['\\', ':'])
        && name.split('/').all(|part| !part.is_empty() && !part.starts_with('.') && part != "..")
}

/// The branch HEAD names in a reftable repository, which writes this in
/// `HEAD` for the tools that read files.
const REFTABLE_HEAD: &str = ".invalid";

impl Branches for Checkouts<'_> {
    fn current(&self, dir: &str) -> Option<String> {
        let top = self.top(dir)?;
        let head = std::fs::read_to_string(git::git_dir(&top)?.join("HEAD")).ok()?;
        let name = head.trim().strip_prefix("ref:")?.trim().strip_prefix("refs/heads/")?;
        if name == REFTABLE_HEAD {
            let out = git::run(&top, &["symbolic-ref", "--short", "-q", "HEAD"], self.deadline).ok()?;
            let born = git::head(&top, self.deadline).ok()?.is_some();
            return Some(out.text()).filter(|name| out.ok() && born && !name.is_empty());
        }
        // A branch with no commit yet: the first commit has to go somewhere.
        git::head_from_files(&top)?;
        Some(name.to_owned())
    }

    fn exists(&self, dir: &str, name: &str) -> bool {
        if !plain_ref_name(name) {
            return false;
        }
        let Some(top) = self.top(dir) else { return false };
        let Some(git_dir) = git::git_dir(&top) else { return false };
        let common = git::common_dir(&git_dir);
        if std::fs::read_to_string(git_dir.join("HEAD")).is_ok_and(|h| h.trim().ends_with(REFTABLE_HEAD)) {
            let full = format!("refs/heads/{name}");
            return git::run(&top, &["rev-parse", "--verify", "-q", &full], self.deadline).is_ok_and(|out| out.ok());
        }
        if common.join("refs/heads").join(name).is_file() {
            return true;
        }
        // `git checkout topic` makes `topic` from the remote's.
        let remotes = common.join("refs/remotes");
        if std::fs::read_dir(&remotes).is_ok_and(|entries| entries.flatten().any(|e| e.path().join(name).is_file())) {
            return true;
        }
        std::fs::read_to_string(common.join("packed-refs")).is_ok_and(|packed| {
            packed.lines().filter_map(|line| line.split_once(' ')).any(|(_, full)| {
                full.strip_prefix("refs/heads/") == Some(name)
                    || full.strip_prefix("refs/remotes/").and_then(|r| r.split_once('/')).is_some_and(|(_, r)| r == name)
            })
        })
    }

    fn in_the_way(&self, dir: &str, name: &str) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        if !plain_ref_name(name) {
            return found;
        }
        let Some(top) = self.top(dir) else { return found };
        let Some(git_dir) = git::git_dir(&top) else { return found };
        let bars = |branch: &&str| *branch == name || parts_apart(branch, name);
        if std::fs::read_to_string(git_dir.join("HEAD")).is_ok_and(|h| h.trim().ends_with(REFTABLE_HEAD)) {
            let list = ["for-each-ref", "--format=%(refname:lstrip=2)", "refs/heads"];
            if let Some(out) = git::run(&top, &list, self.deadline).ok().filter(|out| out.ok()) {
                found.extend(out.text().lines().filter(bars).map(str::to_owned));
            }
            return found;
        }
        let common = git::common_dir(&git_dir);
        let heads = common.join("refs/heads");
        add_refs(&heads.join(name), name, &mut found);
        let above = name.match_indices('/').map(|(at, _)| &name[..at]);
        found.extend(above.filter(|above| heads.join(above).is_file()).map(str::to_owned));
        if let Ok(packed) = std::fs::read_to_string(common.join("packed-refs")) {
            let branches = packed.lines().filter_map(|line| line.split_once(' ')?.1.strip_prefix("refs/heads/"));
            found.extend(branches.filter(bars).map(str::to_owned));
        }
        found
    }
}

/// Adds the branch `name` when `path` is its file, or those below it when it
/// is a directory. Git leaves empty directories behind.
fn add_refs(path: &Path, name: &str, found: &mut BTreeSet<String>) {
    if path.is_file() {
        found.insert(name.to_owned());
    } else if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            add_refs(&entry.path(), &format!("{name}/{}", entry.file_name().to_string_lossy()), found);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{git, temp_dir, write};
    use std::time::Duration;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    fn repo(name: &str) -> PathBuf {
        let dir = temp_dir(name);
        git(&dir, &["init", "-q", "-b", "main"]);
        dir
    }

    fn commit(dir: &Path) {
        write(dir, "a.txt", "a");
        git(dir, &["add", "."]);
        git(dir, &["commit", "-q", "-m", "a"]);
    }

    #[test]
    fn reads_the_branch_of_each_checkout() {
        let dir = repo("branch-read");
        let current = |at: &str| Checkouts::new(&dir, soon()).current(at);
        assert_eq!(current(""), None, "no commit yet");
        commit(&dir);
        assert_eq!(current("").as_deref(), Some("main"));
        std::fs::create_dir_all(dir.join("sub/deep")).unwrap();
        assert_eq!(current("sub/deep").as_deref(), Some("main"));
        assert_eq!(current("missing"), None);
        git(&dir, &["worktree", "add", "-q", "-b", "fix/one", "../branch-read-wt"]);
        assert_eq!(current("../branch-read-wt").as_deref(), Some("fix/one"));
        assert_eq!(current("").as_deref(), Some("main"));
        git(&dir, &["pack-refs", "--all"]);
        assert_eq!(current("").as_deref(), Some("main"));
        assert_eq!(current("../branch-read-wt").as_deref(), Some("fix/one"));
        git(&dir, &["checkout", "-q", "--detach"]);
        assert_eq!(current(""), None);
        let _ = std::fs::remove_dir_all(dir.join("../branch-read-wt"));
    }

    #[test]
    fn knows_branches_from_files() {
        let dir = repo("branch-exists");
        commit(&dir);
        git(&dir, &["branch", "topic/a"]);
        git(&dir, &["update-ref", "refs/remotes/origin/theirs", "HEAD"]);
        // As `git clone` leaves it.
        git(&dir, &["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/theirs"]);
        let check = || {
            let at = Checkouts::new(&dir, soon());
            for (name, want) in [
                ("main", true),
                ("topic/a", true),
                ("theirs", true),
                ("topic", false),
                ("HEAD", false),
                ("a.txt", false),
                ("../HEAD", false),
                ("", false),
                ("-", false),
            ] {
                assert_eq!(at.exists("", name), want, "{name}");
            }
        };
        check();
        git(&dir, &["pack-refs", "--all"]);
        check();
    }

    /// Against git itself: `git branch name` fails when one is in the way.
    #[test]
    fn knows_when_a_branch_cannot_be_made() {
        for format in ["files", "reftable"] {
            let dir = repo(&format!("branch-taken-{format}"));
            if format == "reftable" {
                std::fs::remove_dir_all(dir.join(".git")).unwrap();
                let made = std::process::Command::new("git")
                    .args(["init", "-q", "-b", "main", "--ref-format=reftable"])
                    .current_dir(&dir)
                    .output()
                    .unwrap();
                // Git before 2.45.
                if !made.status.success() {
                    continue;
                }
            }
            commit(&dir);
            git(&dir, &["branch", "topic/a"]);
            git(&dir, &["branch", "gone/b"]);
            git(&dir, &["branch", "-D", "gone/b"]);
            git(&dir, &["update-ref", "refs/remotes/origin/theirs", "HEAD"]);
            for packed in [false, true] {
                for name in ["main", "topic/a", "topic", "topic/a/b", "main/x", "topic/b", "topic/ab", "gone", "gone/b", "theirs", "new"] {
                    let made = std::process::Command::new("git").args(["branch", name]).current_dir(&dir).output().unwrap();
                    if made.status.success() {
                        git(&dir, &["branch", "-D", name]);
                    }
                    let there = Checkouts::new(&dir, soon()).in_the_way("", name);
                    assert_eq!(!there.is_empty(), !made.status.success(), "{format}, packed {packed}: {name}");
                }
                let there = Checkouts::new(&dir, soon()).in_the_way("", "topic");
                assert_eq!(there, BTreeSet::from(["topic/a".to_owned()]), "{format}, packed {packed}");
                git(&dir, &["pack-refs", "--all"]);
            }
        }
    }

    #[test]
    fn a_command_in_another_repository_is_not_here() {
        let dir = repo("branch-here");
        commit(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let other = repo("branch-other");
        let at = Checkouts::new(&dir, soon());
        let commit = |dirs: &[&str], args: &[&str]| SimpleCommand {
            program: "git".into(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            dirs: dirs.iter().map(|d| (*d).to_owned()).collect(),
            ..SimpleCommand::default()
        };
        let away = other.to_str().unwrap();
        assert!(at.may_act_in(&dir, &commit(&[], &["commit"])));
        assert!(at.may_act_in(&dir, &commit(&["sub"], &["commit"])));
        assert!(!at.may_act_in(&dir, &commit(&[away], &["commit"])));
        assert!(!at.may_act_in(&dir, &commit(&[], &["-C", away, "commit"])));
        // Not known, so taken to be here.
        assert!(at.may_act_in(&dir, &commit(&[], &["-C", "$DIR", "commit"])));
        assert!(at.may_act_in(&dir, &commit(&["missing"], &["commit"])));
    }
}
