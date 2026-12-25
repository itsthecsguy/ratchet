//! `on_branch:`: which branch a git command of a line acts on. Pure: the
//! caller says what is checked out, and which names are branches.

use crate::action::subcommand;
use crate::types::{Finding, Plan, Rule, SimpleCommand};

/// What the caller knows about the repositories a line may touch. `dir` is
/// where a git command runs, relative to where the line starts (`""` is
/// that place; an absolute one is kept as written).
pub trait Branches {
    /// The branch checked out at `dir` before the line runs. `None` for a
    /// detached head, a branch with no commit yet, no repository, or one
    /// that could not be read.
    fn current(&self, dir: &str) -> Option<String>;
    /// True when `name` is a branch there, local or of a remote: what tells
    /// `git checkout topic` from `git checkout file`.
    fn exists(&self, dir: &str, name: &str) -> bool;
}

/// What one command does to the branch.
enum Move {
    Stays,
    To(String),
    /// `git branch -m [from] to`: another name for the branch `from`, or for
    /// the one checked out.
    Renamed { from: Option<String>, to: String },
    /// Off to somewhere the line does not name (`git switch -`,
    /// `git checkout --detach`, `gh pr checkout 12`).
    Away,
}

/// The directories a git command may act in: where the shell is by then,
/// with `-C` applied. `None` when the line does not say.
pub fn places(cmd: &SimpleCommand) -> Option<Vec<String>> {
    let mut moved = String::new();
    let mut args = cmd.args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-C" => {
                let dir = args.next()?;
                if dir.contains('$') {
                    return None;
                }
                moved = join(&moved, dir);
            }
            // Another repository, or a work tree of its own.
            "--git-dir" | "--work-tree" => return None,
            "-c" | "--namespace" | "--exec-path" => {
                args.next();
            }
            _ if arg.starts_with("--git-dir=") || arg.starts_with("--work-tree=") => return None,
            _ if arg.starts_with('-') => {}
            _ => break,
        }
    }
    if cmd.env.iter().any(|(name, _)| name == "GIT_DIR" || name == "GIT_WORK_TREE") {
        return None;
    }
    if cmd.place_unknown_for(if moved.is_empty() { "." } else { &moved }) {
        return None;
    }
    if cmd.dirs.is_empty() {
        return Some(vec![moved]);
    }
    Some(cmd.dirs.iter().map(|dir| join(dir, &moved)).collect())
}

fn join(base: &str, dir: &str) -> String {
    let dir = if dir == "." { "" } else { dir };
    if dir.starts_with(['/', '~']) || base.is_empty() {
        dir.to_owned()
    } else if dir.is_empty() {
        base.to_owned()
    } else {
        format!("{}/{dir}", base.trim_end_matches('/'))
    }
}

/// The words after a git command's subcommand.
fn operands<'a>(cmd: &'a SimpleCommand, sub: &str) -> &'a [String] {
    let at = cmd.args.iter().position(|a| a == sub).map_or(cmd.args.len(), |i| i + 1);
    &cmd.args[at..]
}

/// What `git branch <words>` does to the branch checked out: a rename may
/// give it another name.
fn rename(words: &[String]) -> Move {
    let (options, names): (Vec<&str>, Vec<&str>) =
        words.iter().map(String::as_str).filter(|w| *w != "--").partition(|w| w.starts_with('-'));
    // Only with the letters that may stand beside it: `--sort -committerdate`
    // is no rename.
    let renames = |o: &&str| {
        *o == "--move" || (o.contains(['m', 'M']) && o[1..].chars().all(|c| matches!(c, 'f' | 'm' | 'M' | 'q')))
    };
    if !options.iter().any(renames) {
        return Move::Stays;
    }
    match names.as_slice() {
        [to] => Move::Renamed { from: None, to: (*to).to_owned() },
        [from, to] => Move::Renamed { from: Some((*from).to_owned()), to: (*to).to_owned() },
        _ => Move::Stays,
    }
}

fn movement(cmd: &SimpleCommand, dir: &str, branches: &dyn Branches) -> Move {
    if cmd.program == "gh" {
        let checkout = cmd.args.iter().take(3).any(|a| a == "checkout") || cmd.args.iter().any(|a| a == "--checkout")
            || (cmd.args.iter().any(|a| a == "develop") && cmd.args.iter().any(|a| a == "-c"));
        return if checkout { Move::Away } else { Move::Stays };
    }
    if cmd.program != "git" {
        return Move::Stays;
    }
    let Some(sub @ ("switch" | "checkout" | "branch")) = subcommand(cmd) else { return Move::Stays };
    let words = operands(cmd, sub);
    if sub == "branch" {
        return rename(words);
    }
    let (create, create_letters): (&[&str], [char; 2]) =
        if sub == "switch" { (&["--create", "--force-create", "--orphan"], ['c', 'C']) } else { (&["--orphan"], ['b', 'B']) };
    let mut names: Vec<&str> = Vec::new();
    let mut tracks = false;
    let mut i = 0;
    while let Some(word) = words.get(i).map(String::as_str) {
        if create.contains(&word) {
            return words.get(i + 1).map_or(Move::Away, |name| Move::To(name.clone()));
        }
        if let Some(name) = create.iter().find_map(|o| word.strip_prefix(o)?.strip_prefix('=')) {
            return Move::To(name.to_owned());
        }
        match word {
            "--detach" | "-" => return Move::Away,
            // `git checkout <branch> --` says that the name is no file, and
            // `git switch` takes no files at all.
            "--" if sub == "switch" || i + 1 == words.len() => {}
            // What follows are files.
            "--" | "--patch" | "--ours" | "--theirs" => return Move::Stays,
            "--conflict" | "--pathspec-from-file" => i += 1,
            _ if word.starts_with("--") => tracks |= word == "--track" || word.starts_with("--track="),
            _ if word.starts_with('-') => {
                // One option or several in one word: `-b name`, `-bname`,
                // `-qb name`.
                for (at, letter) in word.char_indices().skip(1) {
                    if create_letters.contains(&letter) {
                        let attached = &word[at + 1..];
                        let name = if attached.is_empty() { words.get(i + 1).map(String::as_str) } else { Some(attached) };
                        return name.map_or(Move::Away, |name| Move::To(name.to_owned()));
                    }
                    match letter {
                        'd' => return Move::Away,
                        'p' => return Move::Stays,
                        // The rest of the word is how it tracks.
                        't' => {
                            tracks = true;
                            break;
                        }
                        _ => {}
                    }
                }
            }
            _ => names.push(word),
        }
        i += 1;
    }
    match names.as_slice() {
        // `git switch -t origin/topic` makes and enters `topic`.
        [name] if tracks => Move::To(name.split_once('/').map_or(*name, |(_, branch)| branch).to_owned()),
        [name] if sub == "switch" || branches.exists(dir, name) => Move::To((*name).to_owned()),
        // `git checkout HEAD~2`, a tag or a commit: detached. A file stays.
        // Neither is told apart from the other here, and a commit made on a
        // detached head is on no branch, so the branch is taken to stay.
        _ => Move::Stays,
    }
}

/// True when `commands[index]` may act on a branch that one of `globs`
/// names: what is checked out where it runs, after the switches the line
/// makes first. A switch is taken to succeed.
pub fn on_branch(globs: &[String], commands: &[SimpleCommand], index: usize, branches: &dyn Branches) -> bool {
    let Some(dirs) = places(&commands[index]) else { return false };
    dirs.iter().any(|dir| {
        let mut now: Option<Option<String>> = None;
        for earlier in &commands[..index] {
            // A switch in another directory is one of another checkout.
            if !places(earlier).is_some_and(|there| there.contains(dir)) {
                continue;
            }
            match movement(earlier, dir, branches) {
                Move::Stays => {}
                Move::To(name) => now = Some(Some(name)),
                Move::Renamed { from, to } => {
                    let at = now.clone().unwrap_or_else(|| branches.current(dir));
                    if at.is_some_and(|at| from.is_none_or(|from| from == at)) {
                        now = Some(Some(to));
                    }
                }
                Move::Away => now = Some(None),
            }
        }
        let branch = match now {
            Some(moved) => moved,
            None => branches.current(dir),
        };
        branch.is_some_and(|name| globs.iter().any(|g| names_branch(g, &name)))
    })
}

/// True when the branch pattern `glob` names `branch`. `*` stands for any
/// run of characters but `/`, `**` for any at all.
pub fn names_branch(glob: &str, branch: &str) -> bool {
    glob == branch || (glob.contains(['*', '?', '[', '{']) && crate::glob::FastGlob::new(glob).is_ok_and(|g| g.is_match(branch)))
}

/// The `on_branch` patterns of a rule; empty for one that applies on every
/// branch.
pub fn branches_of(rule: &Rule) -> &[String] {
    rule.action().map_or(&[], |a| &a.matcher.on_branch)
}

/// Drops the findings of `on_branch` rules whose command acts on another
/// branch. Nothing is asked of `branches` when no finding is of such a rule.
pub fn retain_on_branch(plan: &Plan, findings: &mut Vec<Finding>, commands: &[SimpleCommand], branches: &dyn Branches) {
    findings.retain_mut(|f| {
        let Some(rule) = plan.rule(&f.rule_id) else { return true };
        let globs = branches_of(rule);
        if globs.is_empty() {
            return true;
        }
        // The rule may match several commands of the line, each on a branch
        // of its own; the finding names the first.
        let mut seen = false;
        for (index, cmd) in commands.iter().enumerate() {
            let matched = f.observed.as_deref() == Some(cmd.text.as_str())
                || rule.action().is_some_and(|a| crate::action::match_holds(&a.matcher, cmd));
            if matched {
                seen = true;
                if on_branch(globs, commands, index, branches) {
                    f.observed = Some(cmd.text.clone());
                    return true;
                }
            }
        }
        // Found behind a program that is not read through: judged by what
        // is checked out where the line starts.
        !seen && branches.current("").is_some_and(|name| globs.iter().any(|g| names_branch(g, &name)))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Repo(&'static str);
    impl Branches for Repo {
        fn current(&self, dir: &str) -> Option<String> {
            match dir {
                "" => Some(self.0.to_owned()).filter(|name| !name.is_empty()),
                "wt" => Some("topic".to_owned()),
                _ => None,
            }
        }
        fn exists(&self, _: &str, name: &str) -> bool {
            ["main", "topic", "fix/a"].contains(&name)
        }
    }

    fn cmd(line: &str) -> SimpleCommand {
        let words: Vec<String> = line.split(' ').map(str::to_owned).collect();
        SimpleCommand {
            program: words[0].clone(),
            program_raw: words[0].clone(),
            args: words[1..].to_vec(),
            text: line.to_owned(),
            ..SimpleCommand::default()
        }
    }

    #[test]
    fn the_branch_is_the_one_the_line_is_on_by_then() {
        // (checked out, line, the last command acts on `main`)
        let cases = [
            ("main", "git commit -m x", true),
            ("topic", "git commit -m x", false),
            ("main", "git switch -c new;git commit -m x", false),
            ("main", "git checkout -b new;git add .;git commit -m x", false),
            ("main", "git checkout -bnew;git commit -m x", false),
            ("main", "git switch --create=new;git commit -m x", false),
            ("main", "git switch topic;git commit -m x", false),
            ("main", "git checkout fix/a;git commit -m x", false),
            ("topic", "git switch main;git commit -m x", true),
            ("topic", "git checkout main;git commit -m x", true),
            ("main", "git switch topic;git switch main;git commit -m x", true),
            // A branch made after the remote's.
            ("topic", "git switch -t origin/main;git commit -m x", true),
            ("topic", "git checkout -qt origin/main;git commit -m x", true),
            ("topic", "git checkout --track=direct origin/main;git commit -m x", true),
            ("main", "git checkout --track origin/other;git commit -m x", false),
            ("topic", "git switch -c new -t origin/main;git commit -m x", false),
            // `--` after the name: a branch, and no file.
            ("topic", "git checkout main --;git commit -m x", true),
            ("main", "git checkout topic --;git commit -m x", false),
            ("main", "git checkout topic -q --;git commit -m x", false),
            ("main", "git switch -- topic;git commit -m x", false),
            ("topic", "git switch main --;git commit -m x", true),
            // Several short options in one word.
            ("main", "git checkout -qb new;git commit -m x", false),
            ("main", "git checkout -fBnew;git commit -m x", false),
            ("topic", "git checkout -qB main;git commit -m x", true),
            ("topic", "git switch -qC main;git commit -m x", true),
            ("main", "git checkout -qd;git commit -m x", false),
            ("topic", "git checkout -qf main;git commit -m x", true),
            ("topic", "git checkout -tdirect origin/main;git commit -m x", true),
            // The branch gets another name.
            ("topic", "git branch -M main;git commit -m x", true),
            ("main", "git branch -m new;git commit -m x", false),
            ("main", "git branch -qf --move new;git commit -m x", false),
            ("main", "git branch -m main new;git commit -m x", false),
            ("main", "git branch -m topic new;git commit -m x", true),
            ("topic", "git branch -m fix/a main;git commit -m x", false),
            ("topic", "git switch -c new;git branch -M main;git commit -m x", true),
            ("main", "git branch --sort -committerdate --list new;git commit -m x", true),
            ("main", "git branch new;git commit -m x", true),
            ("main", "git branch --merged topic;git commit -m x", true),
            ("main", "git branch -D topic;git commit -m x", true),
            // No branch to rename: detached, or no commit yet.
            ("", "git branch -M main;git commit -m x", false),
            // Files, not branches.
            ("main", "git checkout topic -- a;git commit -m x", true),
            ("main", "git checkout -qp topic;git commit -m x", true),
            ("main", "git checkout src/a.ts;git commit -m x", true),
            ("main", "git checkout -- topic;git commit -m x", true),
            ("topic", "git checkout main src/a.ts;git commit -m x", false),
            ("main", "git switch -;git commit -m x", false),
            ("main", "git checkout --detach;git commit -m x", false),
            ("main", "gh pr checkout 12;git commit -m x", false),
            ("main", "gh pr view 12;git commit -m x", true),
            // Another checkout.
            ("main", "git -C wt commit -m x", false),
            ("main", "git -C . commit -m x", true),
            ("main", "git -C elsewhere commit -m x", false),
            ("main", "git -C wt switch main;git commit -m x", true),
            ("topic", "git -C wt switch main;git -C wt commit -m x", true),
            ("main", "git --git-dir=/o/.git commit -m x", false),
        ];
        for (at, line, want) in cases {
            let commands: Vec<SimpleCommand> = line.split(';').map(cmd).collect();
            let got = on_branch(&["main".to_owned()], &commands, commands.len() - 1, &Repo(at));
            assert_eq!(got, want, "on {at}: {line}");
        }
    }

    #[test]
    fn a_cd_moves_the_command_to_another_checkout() {
        let mut commit = cmd("git commit -m x");
        commit.dirs = vec!["wt".to_owned()];
        assert!(!on_branch(&["main".to_owned()], &[commit.clone()], 0, &Repo("main")));
        // It may still be where the line starts.
        commit.dirs = vec!["wt".to_owned(), String::new()];
        assert!(on_branch(&["main".to_owned()], &[commit.clone()], 0, &Repo("main")));
        commit.dir_unknown = true;
        assert!(!on_branch(&["main".to_owned()], &[commit], 0, &Repo("main")));
    }

    #[test]
    fn patterns_name_branches() {
        for (glob, branch, want) in [
            ("main", "main", true),
            ("main", "main2", false),
            ("release/*", "release/1.2", true),
            ("release/*", "release/1/2", false),
            ("release/**", "release/1/2", true),
            ("{main,master}", "master", true),
        ] {
            assert_eq!(names_branch(glob, branch), want, "{glob} {branch}");
        }
    }
}
