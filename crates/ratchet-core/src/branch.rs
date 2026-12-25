//! `on_branch:`: which branch a git command of a line acts on. Pure: the
//! caller says what is checked out, and which names are branches.

use std::collections::{BTreeMap, BTreeSet};

use crate::action::subcommand;
use crate::types::{Finding, Operator, Plan, Rule, SimpleCommand};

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
    /// The local branches there that are in the way of a new one called
    /// `name`: `name` itself, and those that differ from it by whole parts
    /// (`a` and `a/b`). `git checkout -b name` then stays where it was.
    fn in_the_way(&self, dir: &str, name: &str) -> BTreeSet<String> {
        BTreeSet::from([name]).into_iter().filter(|name| self.exists(dir, name)).map(str::to_owned).collect()
    }
}

/// What one command does to the branch.
enum Move {
    Stays,
    To(String),
    /// Makes the branch and goes to it: not when another is in the way. The
    /// `forced` forms take one of the same name.
    Created { name: String, forced: bool },
    /// `git branch name`, which stays.
    Named(String),
    /// `git branch -d name...`; `None` for names the line does not say.
    Deleted(Option<Vec<String>>),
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

/// What `git branch <words>` does to the branch checked out, to which a rename
/// may give another name, and to the names in use.
fn branch_command(words: &[String]) -> Move {
    let (options, names): (Vec<&str>, Vec<&str>) =
        words.iter().map(String::as_str).filter(|w| *w != "--").partition(|w| w.starts_with('-'));
    // Only with the letters that may stand beside it: `--sort -committerdate`
    // is no rename.
    let renames = |o: &&str| {
        *o == "--move" || (o.contains(['m', 'M']) && o[1..].chars().all(|c| matches!(c, 'f' | 'm' | 'M' | 'q')))
    };
    let deletes = |o: &&str| *o == "--delete" || (o.contains(['d', 'D']) && o[1..].chars().all(|c| matches!(c, 'd' | 'D' | 'f' | 'q')));
    if options.iter().any(deletes) {
        // None at all: they come from a pipe (`xargs git branch -D`). The
        // shell puts others in place of `fix-{1,2}`.
        let said = !names.is_empty() && names.iter().all(|name| literal(name) && !name.contains(['{', '*', '?', '[']));
        return Move::Deleted(said.then(|| names.into_iter().map(str::to_owned).collect()));
    }
    if !options.iter().any(renames) {
        return names.first().filter(|_| options.is_empty()).map_or(Move::Stays, |name| Move::Named((*name).to_owned()));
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
        return branch_command(words);
    }
    let (create, create_letters): (&[&str], [char; 2]) =
        if sub == "switch" { (&["--create", "--force-create", "--orphan"], ['c', 'C']) } else { (&["--orphan"], ['b', 'B']) };
    let made = |name: String, forced: bool| Move::Created { name, forced };
    let mut names: Vec<&str> = Vec::new();
    let mut tracks = false;
    let mut i = 0;
    while let Some(word) = words.get(i).map(String::as_str) {
        if create.contains(&word) {
            return words.get(i + 1).map_or(Move::Away, |name| made(name.clone(), word == "--force-create"));
        }
        if let Some(name) = create.iter().find_map(|o| word.strip_prefix(o)?.strip_prefix('=')) {
            return made(name.to_owned(), word.starts_with("--force-create"));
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
                        return name.map_or(Move::Away, |name| made(name.to_owned(), letter.is_ascii_uppercase()));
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
        [name] if tracks => made(name.split_once('/').map_or(*name, |(_, branch)| branch).to_owned(), false),
        // Another way to write `HEAD`, which is no branch: `git switch` fails.
        ["@" | "HEAD"] => Move::Stays,
        [name] if sub == "switch" || branches.exists(dir, name) => Move::To((*name).to_owned()),
        // `git checkout HEAD~2`, a tag or a commit: detached. A file stays.
        // Neither is told apart from the other here, and a commit made on a
        // detached head is on no branch, so the branch is taken to stay.
        _ => Move::Stays,
    }
}

/// False for a name with a variable or a substitution in it.
fn literal(name: &str) -> bool {
    !name.contains(['$', '`'])
}

/// Is `name` one that git refuses to give a branch?
fn refused(name: &str) -> bool {
    literal(name)
        && (matches!(name, "" | "@" | "HEAD")
            || name.starts_with(['-', '/'])
            || name.ends_with(['/', '.'])
            || ["..", "@{", "//", "/."].iter().any(|bad| name.contains(bad))
            || name.contains(|c: char| c.is_ascii_control() || " ~^:?*[\\".contains(c))
            || name.split('/').any(|part| part.starts_with('.') || part.ends_with(".lock")))
}

/// The names that a line has put to use, or out of it, on its way.
#[derive(Default)]
struct Names {
    in_use: BTreeMap<String, bool>,
    /// The line has freed names that it does not say.
    others_freed: bool,
}

impl Names {
    fn used(&mut self, name: String) {
        if literal(&name) {
            self.in_use.insert(name, true);
        }
    }

    fn free(&mut self, name: &str) {
        if literal(name) {
            self.in_use.insert(name.to_owned(), false);
        } else {
            self.free_unsaid();
        }
    }

    /// Any name may be free by now, until the line uses it again.
    fn free_unsaid(&mut self) {
        self.in_use.clear();
        self.others_freed = true;
    }

    /// Does making the branch `name` fail for a branch that is there?
    fn hold(&self, name: &str, forced: bool, dir: &str, branches: &dyn Branches) -> bool {
        let bars = |other: &str| if other == name { !forced } else { parts_apart(other, name) };
        self.in_use.iter().any(|(other, used)| *used && bars(other))
            || (!self.others_freed
                && branches.in_the_way(dir, name).iter().any(|other| bars(other) && !self.in_use.contains_key(other)))
    }
}

/// True for `a` and `a/b`, either way round: git keeps no two such branches.
pub fn parts_apart(a: &str, b: &str) -> bool {
    let below = |whole: &str, part: &str| whole.strip_prefix(part).is_some_and(|rest| rest.starts_with('/'));
    below(a, b) || below(b, a)
}

/// The branches that may be checked out at `dir` when `commands[index]` runs;
/// `None` in it for no branch. A switch to a branch is taken to succeed. One
/// that makes the branch is not when another is in the way, and a rename may
/// always fail: only what `&&` joins to it is sure of the new name, and only
/// where the line cannot have skipped it.
fn branches_at(commands: &[SimpleCommand], index: usize, dir: &str, branches: &dyn Branches) -> BTreeSet<Option<String>> {
    let mut now = BTreeSet::from([branches.current(dir)]);
    // Where the shell still is if a command of the running `&&` list failed.
    let mut if_failed: BTreeSet<Option<String>> = BTreeSet::new();
    let mut names = Names::default();
    let mut after_or = false;
    for earlier in &commands[..index] {
        // A switch in another directory is one of another checkout.
        if places(earlier).is_some_and(|there| there.iter().any(|d| d == dir)) {
            // In `a || b && c`, `c` runs without `b` when `a` succeeds. When
            // `c` may be skipped too it can also be `a || { b && c; }`, where
            // it does not.
            let skipped = earlier.conditional && !commands[index].conditional;
            match movement(earlier, dir, branches) {
                Move::Stays => {}
                Move::To(name) => now = BTreeSet::from([Some(name)]),
                Move::Away => now = BTreeSet::from([None]),
                Move::Created { name, forced } => {
                    let before = std::mem::replace(&mut now, BTreeSet::from([Some(name.clone())]));
                    if refused(&name) || names.hold(&name, forced, dir, branches) {
                        if skipped {
                            now.extend(before.iter().cloned());
                        }
                        if_failed.extend(before);
                    }
                    names.used(name);
                }
                Move::Renamed { from, to } => {
                    if_failed.extend(now.iter().cloned());
                    let stays = |at: &Option<String>| at.is_none() || (from.is_some() && *at != from);
                    let before = std::mem::take(&mut now);
                    for at in &before {
                        now.insert(if stays(at) { at.clone() } else { Some(to.clone()) });
                    }
                    for old in before.iter().filter(|at| !stays(at)).flatten().chain(&from) {
                        names.free(old);
                    }
                    if skipped || after_or {
                        now.extend(before);
                    }
                    names.used(to);
                }
                Move::Named(name) => names.used(name),
                Move::Deleted(Some(gone)) => gone.iter().for_each(|name| names.free(name)),
                Move::Deleted(None) => names.free_unsaid(),
            }
        }
        if earlier.operator_after != Some(Operator::And) {
            now.append(&mut if_failed);
        }
        after_or = earlier.operator_after == Some(Operator::Or);
    }
    now
}

/// True when `commands[index]` may act on a branch that one of `globs`
/// names: what is checked out where it runs, after the switches the line
/// makes first.
pub fn on_branch(globs: &[String], commands: &[SimpleCommand], index: usize, branches: &dyn Branches) -> bool {
    let Some(dirs) = places(&commands[index]) else { return false };
    dirs.iter().any(|dir| {
        let at = branches_at(commands, index, dir, branches);
        at.iter().flatten().any(|name| globs.iter().any(|g| names_branch(g, name)))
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
        fn in_the_way(&self, _: &str, name: &str) -> BTreeSet<String> {
            let there = ["main", "topic", "fix/a"].into_iter();
            there.filter(|other| *other == name || parts_apart(other, name)).map(str::to_owned).collect()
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

    /// A line of commands joined by `;`, ` && ` and ` || `.
    fn line_of(line: &str) -> Vec<SimpleCommand> {
        let mut out = Vec::new();
        for list in line.split(';') {
            for (n, any) in list.split(" || ").enumerate() {
                let mut all: Vec<SimpleCommand> = any.split(" && ").map(cmd).collect();
                all[0].conditional = n > 0;
                let last = all.len() - 1;
                all[..last].iter_mut().for_each(|c| c.operator_after = Some(Operator::And));
                all[last].operator_after = Some(Operator::Or);
                out.append(&mut all);
            }
            out.last_mut().unwrap().operator_after = Some(Operator::Seq);
        }
        out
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
            ("main", "git branch -m new && git commit -m x", false),
            ("main", "git branch -qf --move new && git commit -m x", false),
            ("main", "git branch -m main new && git commit -m x", false),
            ("main", "git branch -m topic new;git commit -m x", true),
            ("topic", "git branch -m fix/a main;git commit -m x", false),
            ("topic", "git switch -c new;git branch -M main;git commit -m x", true),
            ("main", "git branch --sort -committerdate --list new;git commit -m x", true),
            ("main", "git branch new;git commit -m x", true),
            ("main", "git branch --merged topic;git commit -m x", true),
            ("main", "git branch -D topic;git commit -m x", true),
            // It may keep its name.
            ("main", "git branch -m new;git commit -m x", true),
            ("main", "git branch -m topic || true;git commit -m x", true),
            ("main", "git branch -M main new;git push", true),
            ("main", "git branch -M new && git push;git commit -m x", true),
            ("main", "git branch -m new;git switch topic;git commit -m x", false),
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
            // The branch is there already, so the line may go on where it was.
            ("main", "git checkout -b topic;git commit -m x", true),
            ("main", "git checkout -fbtopic;git commit -m x", true),
            ("main", "git switch -qc topic;git add .;git commit -m x", true),
            ("main", "git switch --create=topic;git commit -m x", true),
            ("main", "git checkout --orphan topic;git commit -m x", true),
            ("main", "git switch -t origin/topic;git commit -m x", true),
            ("main", "git checkout -b topic || true;git commit -m x", true),
            ("main", "git checkout -b topic && git add .;git commit -m x", true),
            ("topic", "git checkout -b main;git commit -m x", true),
            ("topic", "git checkout -b fix/a;git commit -m x", false),
            // What `&&` joins to it does not run then.
            ("main", "git checkout -b topic && git commit -m x", false),
            ("main", "git checkout -b topic && git add . && git commit -m x", false),
            // `a || b && c` runs `c` without `b` when `a` succeeds.
            ("main", "git show-ref topic || git checkout -b topic && git commit -m x", true),
            ("main", "git show-ref topic || git switch -c topic && git add . && git commit -m x", true),
            ("main", "git show-ref topic || git branch -m topic && git commit -m x", true),
            ("main", "git show-ref topic || git branch -M topic && git add . && git commit -m x", true),
            ("main", "test -d sub || git branch -m new && git commit -m x", true),
            ("main", "test -d a || test -d b || git branch -m new && git commit -m x", true),
            ("main", "git diff --quiet || git checkout -b fresh && git commit -m x", false),
            ("main", "git switch topic || git switch -c topic && git commit -m x", false),
            ("main", "git switch topic || git branch -m topic && git commit -m x", false),
            ("main", "git checkout -b topic || git checkout topic && git commit -m x", false),
            ("main", "test -d sub || true && git branch -m new && git commit -m x", false),
            // Made anew, or gone to.
            ("main", "git checkout -B topic;git commit -m x", false),
            ("main", "git switch --force-create topic;git commit -m x", false),
            ("main", "git checkout -b topic || git checkout topic;git commit -m x", false),
            ("main", "git switch topic || git switch -c topic;git commit -m x", false),
            ("main", "git branch -D topic;git checkout -b topic;git commit -m x", false),
            ("main", "git branch --delete -f fix/a topic;git checkout -b topic;git commit -m x", false),
            ("main", "git branch -m topic old;git checkout -b topic;git commit -m x", false),
            ("main", "git branch new;git checkout -b new;git commit -m x", true),
            ("main", "git branch new;git checkout -b new/a;git commit -m x", true),
            ("main", "git branch -D fix/a;git checkout -b fix;git commit -m x", false),
            // Names that the line does not say may be free too.
            ("main", "git branch -D $B;git checkout -b topic;git commit -m x", false),
            ("main", "git branch -D fix/a $(cat gone);git checkout -b topic;git commit -m x", false),
            ("main", "git branch -D {topic,other};git checkout -b topic;git commit -m x", false),
            ("main", "git branch -D;git checkout -b topic;git commit -m x", false),
            ("main", "git branch -m $B old;git checkout -b topic;git commit -m x", false),
            ("main", "git branch -D $B;git branch topic;git checkout -b topic;git commit -m x", true),
            ("main", "git branch -D $B;git checkout -b a..b;git commit -m x", true),
            ("main", "git checkout -b $B;git switch main;git checkout -b $B;git commit -m x", false),
            ("main", "git branch new;git switch new;git commit -m x", false),
            // No branch can have such a name; what a variable holds is not known.
            ("main", "git checkout -b @;git commit -m x", true),
            ("main", "git switch -c a..b;git commit -m x", true),
            ("main", "git checkout -b HEAD;git commit -m x", true),
            // The forced forms take a branch that is there, and no more.
            ("main", "git switch -C a..b;git commit -m x", true),
            ("main", "git switch -C fix;git commit -m x", true),
            ("main", "git checkout -B topic/a;git commit -m x", true),
            ("main", "git checkout -B topic/a && git commit -m x", false),
            ("main", "git branch -D fix/a;git switch -C fix;git commit -m x", false),
            ("main", "git switch -C $NAME;git commit -m x", false),
            ("main", "git checkout -b $NAME;git commit -m x", false),
            ("main", "git checkout -b fix-$(date +%s);git commit -m x", false),
            // `@` is where the shell is, and no branch.
            ("main", "git switch @;git commit -m x", true),
            ("main", "git switch @ --;git commit -m x", true),
            ("main", "git switch @ && git commit -m x", true),
            ("main", "git switch HEAD;git commit -m x", true),
            ("main", "git checkout @ --;git commit -m x", true),
            ("main", "git switch @;git switch -c new;git commit -m x", false),
        ];
        for (at, line, want) in cases {
            let commands = line_of(line);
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
