//! Action rules: matching tool calls before they run.
//!
//! Pure. The hook passes the Bash command already lexed by `ratchet-shell`
//! and write paths already made repo-relative.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use memchr::{memchr2_iter, memchr_iter, memmem};

use crate::glob::{strip_dot_slash, FastGlob, GlobSet};
use crate::pattern::{self, Pattern};
use crate::render;
use crate::types::{
    ActionMatch, ActionSpec, Decision, Finding, HandlerSpec, HookEventName, Kind, Level, Plan, Rule, SimpleCommand,
    READ_TOOLS, SEARCH_TOOLS, WRITE_TOOLS,
};

/// A tool gets one handler per pattern up to this many, then a single
/// handler with no `if`.
const MAX_HANDLERS_PER_TOOL: usize = 40;

/// Programs that run another command line. The harness `if` filter matches
/// only the first word of a Bash call, so `sh -c 'npm i'` or `env X=1 npm i`
/// would never start Ratchet from a `Bash(npm *)` filter alone. When any
/// program rule exists, one handler per wrapper is registered as well; those
/// handlers do the full match (no `--pattern`). Found in a live session.
pub const WRAPPER_PROGRAMS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "eval",
    "find",
    "env",
    "sudo",
    "doas",
    "xargs",
    "command",
    "exec",
    "nohup",
    "time",
    "timeout",
    "nice",
    "ionice",
    "stdbuf",
    "setsid",
    "builtin",
    "watch",
    "chronic",
    "caffeinate",
    "cmd",
    "powershell",
    "pwsh",
    "wsl",
];

/// Global options that take a separate value, per program: they are skipped
/// when looking for the subcommand (`git -c k=v commit` -> `commit`).
const VALUE_OPTIONS: &[(&str, &[&str])] = &[
    ("cargo", &["--color", "--config", "-C", "-Z"]),
    ("docker", &["--config", "--context", "--host", "--log-level", "-H", "-c", "-l"]),
    ("git", &["--attr-source", "--config-env", "--exec-path", "--git-dir", "--namespace", "--super-prefix", "--work-tree", "-C", "-c"]),
    ("kubectl", &["--cluster", "--context", "--kubeconfig", "--namespace", "--user", "-n", "-s"]),
    ("npm", &["--prefix", "--registry", "--userconfig", "--workspace", "-w"]),
    ("pnpm", &["--dir", "--filter", "-C", "-F"]),
    ("yarn", &["--cwd"]),
];

/// Index of the subcommand in `cmd.args`: the first argument that is neither
/// an option nor the value of a known global option.
fn subcommand_index(cmd: &SimpleCommand) -> Option<usize> {
    let value_opts: &[&str] =
        VALUE_OPTIONS.iter().find(|(p, _)| *p == cmd.program).map(|(_, opts)| *opts).unwrap_or(&[]);
    let mut i = 0;
    while i < cmd.args.len() {
        let arg = cmd.args[i].as_str();
        if arg == "--" {
            return (i + 1 < cmd.args.len()).then_some(i + 1);
        }
        if arg.len() > 1 && arg.starts_with('-') {
            if value_opts.contains(&arg) {
                i += 2;
                continue;
            }
            // Combined short git global flags ending in `-C` or `-c` (`git -pC repo push`).
            if cmd.program == "git" && !arg.starts_with("--") && arg.len() > 2 {
                let letters = &arg[1..];
                let mut takes_next = false;
                for (at, c) in letters.char_indices() {
                    if matches!(c, 'C' | 'c') {
                        takes_next = at + c.len_utf8() == letters.len();
                        break;
                    }
                }
                if takes_next {
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        // `cargo +nightly build`
        if cmd.program == "cargo" && arg.starts_with('+') {
            i += 1;
            continue;
        }
        return Some(i);
    }
    None
}

/// The subcommand of a simple command: its first argument that is neither an
/// option nor the value of a known global option. `None` when there is none
/// (`npm --version`).
pub fn subcommand(cmd: &SimpleCommand) -> Option<&str> {
    subcommand_index(cmd).map(|i| cmd.args[i].as_str())
}

/// Known boolean global flags accepted by `git` before the subcommand.
const GIT_GLOBAL_BOOL_FLAGS: &[&str] = &[
    "-p",
    "-P",
    "--paginate",
    "--no-pager",
    "--bare",
    "--no-replace-objects",
    "--literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
    "--no-optional-locks",
    "--no-lazy-fetch",
    "--no-advice",
];

/// Known value-taking global flags accepted by `git` before the subcommand.
const GIT_GLOBAL_VALUE_FLAGS: &[&str] = &[
    "-C",
    "-c",
    "--attr-source",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--exec-path",
    "--config-env",
];

/// Returns a view of a `git` command with known global flags before the
/// subcommand removed (e.g. `git -C repo --no-pager push origin main` ->
/// `git push origin main`), or `None` when no global flags precede it.
fn strip_git_global_flags(cmd: &SimpleCommand) -> Option<SimpleCommand> {
    if cmd.program != "git" {
        return None;
    }
    let idx = subcommand_index(cmd)?;
    if idx == 0 {
        return None;
    }
    let mut i = 0;
    while i < idx {
        let arg = cmd.args[i].as_str();
        if arg == "--" {
            i += 1;
            continue;
        }
        if GIT_GLOBAL_VALUE_FLAGS.contains(&arg) {
            i += 2;
            continue;
        }
        if GIT_GLOBAL_BOOL_FLAGS.contains(&arg) {
            i += 1;
            continue;
        }
        if let Some((flag, _)) = arg.split_once('=') {
            if GIT_GLOBAL_VALUE_FLAGS.contains(&flag) {
                i += 1;
                continue;
            }
        }
        if arg.len() > 2 && arg.starts_with('-') && !arg.starts_with("--") {
            let letters = &arg[1..];
            let mut ok = true;
            let mut takes_next = false;
            for (at, c) in letters.char_indices() {
                if matches!(c, 'C' | 'c') {
                    takes_next = at + c.len_utf8() == letters.len();
                    break;
                }
                if !matches!(c, 'p' | 'P') {
                    ok = false;
                    break;
                }
            }
            if ok {
                i += if takes_next { 2 } else { 1 };
                continue;
            }
        }
        return None;
    }
    let args: Vec<String> = cmd.args[idx..].to_vec();
    let mut text = String::from("git");
    for a in &args {
        text.push(' ');
        text.push_str(a);
    }
    Some(SimpleCommand {
        program: cmd.program.clone(),
        program_raw: cmd.program_raw.clone(),
        args,
        env: cmd.env.clone(),
        text,
        ..SimpleCommand::default()
    })
}

/// Options of one program and subcommand that take a value. A value is
/// never read as a flag: `git commit -mnew` has no `-n`, and in
/// `git commit -m -n` the `-n` is the message.
struct ValueOptions {
    /// Short options whose value is the rest of the word or the next word.
    required: &'static str,
    /// Short options whose value, if any, is the rest of the word
    /// (`git commit -uno`).
    attached: &'static str,
    /// Long options whose value is the next word (unless given with `=`).
    long: &'static [&'static str],
}

const NO_VALUE_OPTIONS: ValueOptions = ValueOptions { required: "", attached: "", long: &[] };

fn value_options(program: &str, subcommand: Option<&str>) -> ValueOptions {
    match (program, subcommand) {
        ("git", Some("commit")) => ValueOptions {
            required: "mFCct",
            attached: "uS",
            long: &[
                "--attr-source",
                "--author",
                "--cleanup",
                "--config-env",
                "--date",
                "--exec-path",
                "--file",
                "--fixup",
                "--git-dir",
                "--message",
                "--namespace",
                "--pathspec-from-file",
                "--reedit-message",
                "--reuse-message",
                "--squash",
                "--super-prefix",
                "--template",
                "--trailer",
                "--work-tree",
            ],
        },
        ("git", Some("push")) => ValueOptions {
            required: "Cco",
            attached: "",
            long: &[
                "--attr-source",
                "--config-env",
                "--exec",
                "--exec-path",
                "--git-dir",
                "--namespace",
                "--push-option",
                "--receive-pack",
                "--repo",
                "--super-prefix",
                "--work-tree",
            ],
        },
        // `git -C dir -c k=v <subcommand>`
        ("git", _) => ValueOptions {
            required: "Cc",
            attached: "",
            long: &["--attr-source", "--config-env", "--exec-path", "--git-dir", "--namespace", "--super-prefix", "--work-tree"],
        },
        _ => NO_VALUE_OPTIONS,
    }
}

/// Matches one short option letter for `rm`, including its GNU long equivalent
/// (and `-R` as a synonym for `-r`).
fn rm_short_flag_present(letter: char, cmd: &SimpleCommand) -> bool {
    match letter {
        'r' | 'R' => {
            flag_present_raw("-r", cmd) || flag_present_raw("-R", cmd) || flag_present_raw("--recursive", cmd)
        }
        'f' => flag_present_raw("-f", cmd) || flag_present_raw("--force", cmd),
        'd' => flag_present_raw("-d", cmd) || flag_present_raw("--dir", cmd),
        'v' => flag_present_raw("-v", cmd) || flag_present_raw("--verbose", cmd),
        c if c.is_ascii() => {
            let buf = [b'-', c as u8];
            let s = std::str::from_utf8(&buf).unwrap_or("");
            flag_present_raw(s, cmd)
        }
        _ => false,
    }
}

/// Flag matching for `rm`: combined short flags (e.g. `-rf`) match when every
/// constituent flag is present in any form — combined (`-rf`, `-fr`, `-Rf`,
/// `-rfv`), split (`-r -f`, `-f -r`), or GNU long (`--recursive`, `--force`).
fn rm_flag_present(flag: &str, cmd: &SimpleCommand) -> bool {
    match flag {
        "--recursive" => rm_short_flag_present('r', cmd),
        "--force" => rm_short_flag_present('f', cmd),
        "--dir" => rm_short_flag_present('d', cmd),
        "--verbose" => rm_short_flag_present('v', cmd),
        _ if flag.len() >= 2
            && flag.starts_with('-')
            && !flag.starts_with("--")
            && flag[1..].bytes().all(|b| b.is_ascii_alphabetic()) =>
        {
            flag[1..].chars().all(|c| rm_short_flag_present(c, cmd))
        }
        _ => flag_present_raw(flag, cmd),
    }
}

/// True when `flag` is present in the command's arguments (before a bare
/// `--`).
///
/// - a long flag matches itself, `--flag=value`, and an abbreviation of at
///   least five characters (`--no-verif` for `--no-verify`, as getopt
///   accepts), unless that start is an option of its own
///   (`COMPLETE_OPTIONS`);
/// - a single-letter flag (`-n`) matches itself and inside a cluster of
///   short options (`-anm`), up to the first option that takes a value
///   (`-mnew` is `-m new`, not `-m -n -e -w`);
/// - for `rm`, combined short flags (e.g. `-rf`) also match split short flags
///   (`-r -f`) and GNU long equivalents (`--recursive`, `--force`);
/// - for a subcommand in `SWITCHES` (`git clean`, `git rm`), a flag made of
///   its switches (`-fd`) also matches each of them in any order, apart and
///   in other clusters (`-df`, `-f -d`, `-fdx`), and by its long name
///   (`--force -d`);
/// - the word after an option that takes a value is that value, not a flag
///   (`git commit -m -n`, `git commit --message -n`);
/// - anything else must be equal.
///
/// Which options take a value is known for `git commit` and `git push`
/// (and, for the switches, `git clean` and `git rm`); other commands are
/// read as plain clusters.
fn flag_present(flag: &str, cmd: &SimpleCommand) -> bool {
    if cmd.program == "rm" {
        return rm_flag_present(flag, cmd);
    }
    flag_present_raw(flag, cmd) || switches_present(flag, cmd)
}

/// A subcommand whose short options are switches that may be written
/// together or apart: `git clean -fdx` is `git clean -f -d -x`. Taken from
/// the subcommand's own `-h`.
struct Switches {
    program: &'static str,
    subcommand: &'static str,
    /// The letters that are switches. A letter of an option that takes a
    /// value is not here.
    letters: &'static str,
    /// The long name of a switch.
    long: &'static [(char, &'static str)],
    /// Every long option of the subcommand, so that a start of a long name
    /// (`--fo` for `--force`) is known to be one git takes for it: git
    /// takes any start that no other option has.
    long_options: &'static [&'static str],
    /// The options that take a value, so that a value is not read as
    /// switches (`git clean -fed` excludes `d`).
    values: ValueOptions,
}

/// Subcommands that read `-fd` as `-f -d`. A rule flag is split into its
/// letters only for these, so `go test -race` stays one flag.
const SWITCHES: &[Switches] = &[
    Switches {
        program: "git",
        subcommand: "clean",
        letters: "dfinqxX",
        long: &[('f', "--force"), ('i', "--interactive"), ('n', "--dry-run"), ('q', "--quiet")],
        long_options: &["--dry-run", "--exclude", "--force", "--interactive", "--quiet"],
        values: ValueOptions {
            required: "Cce",
            attached: "",
            long: &["--attr-source", "--config-env", "--exclude", "--exec-path", "--git-dir", "--namespace", "--super-prefix", "--work-tree"],
        },
    },
    Switches {
        program: "git",
        subcommand: "rm",
        letters: "fnqr",
        long: &[('f', "--force"), ('n', "--dry-run"), ('q', "--quiet")],
        long_options: &[
            "--cached",
            "--dry-run",
            "--force",
            "--ignore-unmatch",
            "--pathspec-file-nul",
            "--pathspec-from-file",
            "--quiet",
            "--sparse",
        ],
        values: ValueOptions {
            required: "Cc",
            attached: "",
            long: &["--attr-source", "--config-env", "--exec-path", "--git-dir", "--namespace", "--pathspec-from-file", "--super-prefix", "--work-tree"],
        },
    },
];

/// True when `flag` names switches of the command's subcommand (`-fd`,
/// `-f`, `--force` for `git clean`) and each one is present in some
/// spelling. False for any other flag or subcommand.
fn switches_present(flag: &str, cmd: &SimpleCommand) -> bool {
    if !SWITCHES.iter().any(|s| s.program == cmd.program) {
        return false;
    }
    let Some(sub) = subcommand(cmd) else { return false };
    let Some(switches) = SWITCHES.iter().find(|s| s.program == cmd.program && s.subcommand == sub) else {
        return false;
    };
    if flag.starts_with("--") {
        return switches
            .long
            .iter()
            .find(|(_, name)| *name == flag)
            .is_some_and(|(letter, _)| switch_present(*letter, cmd, switches));
    }
    let Some(letters) = flag.strip_prefix('-') else { return false };
    !letters.is_empty()
        && letters.chars().all(|c| switches.letters.contains(c))
        && letters.chars().all(|c| switch_present(c, cmd, switches))
}

/// One switch, as `-x`, inside a cluster or by its long name, also
/// abbreviated to any start no other long option of the subcommand has
/// (`git clean --fo`). `-f` of `git clean` is also given by setting
/// `clean.requireForce` to false on the line (`clean_force_off`).
fn switch_present(letter: char, cmd: &SimpleCommand, switches: &Switches) -> bool {
    if !letter.is_ascii() {
        return false;
    }
    let buf = [b'-', letter as u8];
    let short = std::str::from_utf8(&buf).unwrap_or("");
    flag_in(short, cmd, &switches.values)
        || switches.long.iter().any(|(c, name)| {
            // Never longer than the five characters `flag_in` takes, so
            // that a start read before is still read.
            *c == letter && flag_in_abbreviated(name, cmd, &switches.values, unique_start(name, switches.long_options).min(5))
        })
        || (letter == 'f' && switches.subcommand == "clean" && clean_force_off(cmd))
}

/// The length of the shortest start of the long option `name` that no
/// other of `options` has (`--f` for `--force` among `git clean`'s), and
/// never less than `--` and a letter. O(options × length).
fn unique_start(name: &str, options: &[&str]) -> usize {
    let mut len = 3.min(name.len());
    for other in options.iter().filter(|o| **o != name) {
        let shared = name.bytes().zip(other.bytes()).take_while(|(a, b)| a == b).count();
        len = len.max(shared + 1);
    }
    len.min(name.len())
}

/// True when the line tells git not to ask `git clean` for `-f`: the last
/// value it gives `clean.requireForce` is false (`-c
/// clean.requireForce=false` before the subcommand, `--config-env`, or in
/// `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>` or
/// `GIT_CONFIG_PARAMETERS`). Then `git clean -d` deletes what `git clean
/// -fd` deletes. Read in the order git reads them: the environment's, then
/// the words'. O(assignments and arguments).
fn clean_force_off(cmd: &SimpleCommand) -> bool {
    let is_key = |k: &str| k.eq_ignore_ascii_case("clean.requireForce");
    let env = |name: &str| cmd.env.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
    let mut off: Option<bool> = None;
    let mut set = |entry: &str| match entry.split_once('=') {
        Some((k, v)) if is_key(k) => off = Some(is_git_false(v)),
        None if is_key(entry) => off = Some(false),
        _ => {}
    };
    if let Some(count) = env("GIT_CONFIG_COUNT").and_then(|c| c.parse::<usize>().ok()) {
        for n in 0..count.min(cmd.env.len()) {
            if let Some(key) = env(&format!("GIT_CONFIG_KEY_{n}")) {
                set(&format!("{key}={}", env(&format!("GIT_CONFIG_VALUE_{n}")).unwrap_or("")));
            }
        }
    }
    for entry in env("GIT_CONFIG_PARAMETERS").map(git_config_parameters).unwrap_or_default() {
        set(&entry);
    }
    let end = subcommand_index(cmd).unwrap_or(cmd.args.len());
    let mut i = 0;
    while i < end {
        let arg = cmd.args[i].as_str();
        match arg {
            "-c" => {
                i += 1;
                cmd.args.get(i).into_iter().for_each(|e| set(e));
            }
            "--config-env" => {
                i += 1;
                if let Some((k, var)) = cmd.args.get(i).and_then(|s| s.split_once('=')) {
                    set(&format!("{k}={}", env(var).unwrap_or("")));
                }
            }
            _ => {
                if let Some((k, var)) = arg.strip_prefix("--config-env=").and_then(|s| s.split_once('=')) {
                    set(&format!("{k}={}", env(var).unwrap_or("")));
                }
            }
        }
        i += 1;
    }
    off == Some(true)
}

/// A value git reads as false: `false`, `no`, `off` (in any case), empty,
/// or a number that is 0 (`0`, `00`, `0k`).
fn is_git_false(value: &str) -> bool {
    let number = value.trim_start_matches(['+', '-']).trim_end_matches(['k', 'K', 'm', 'M', 'g', 'G']);
    value.is_empty()
        || ["false", "no", "off"].iter().any(|f| value.eq_ignore_ascii_case(f))
        || (!number.is_empty() && number.bytes().all(|b| b == b'0'))
}

fn flag_present_raw(flag: &str, cmd: &SimpleCommand) -> bool {
    flag_in(flag, cmd, &value_options(&cmd.program, subcommand(cmd)))
}

/// `flag_present_raw`, with `opts` saying which options take a value.
fn flag_in(flag: &str, cmd: &SimpleCommand, opts: &ValueOptions) -> bool {
    flag_in_abbreviated(flag, cmd, opts, 5)
}

/// Long options that are complete although a longer one starts with them.
/// An option written in full is that option and never a short form of the
/// longer one: `git push --force` is not `--force-with-lease`. Only pairs
/// where a program that has the longer one has the shorter one too, so that
/// `pip install --force` still is `--force-reinstall`.
const COMPLETE_OPTIONS: &[(&str, &[&str])] = &[
    // cargo, kubectl
    ("--all", &["--all-features", "--all-namespaces", "--all-targets"]),
    // rsync
    ("--delete", &["--delete-after", "--delete-before", "--delete-delay", "--delete-during", "--delete-excluded"]),
    // git push
    ("--force", &["--force-if-includes", "--force-with-lease"]),
    // npm, pnpm
    ("--save", &["--save-bundle", "--save-dev", "--save-exact", "--save-optional", "--save-peer", "--save-prod"]),
    // npm
    ("--workspace", &["--workspaces"]),
];

/// True when `name`, a start of the long option `flag`, stands for it.
fn abbreviates(name: &str, flag: &str) -> bool {
    flag.starts_with(name) && !COMPLETE_OPTIONS.iter().any(|(short, longer)| *short == name && longer.contains(&flag))
}

/// `flag_in`, where a long flag also matches a start of it at least
/// `shortest` bytes long (`--no-verif` for `--no-verify` at 5).
fn flag_in_abbreviated(flag: &str, cmd: &SimpleCommand, opts: &ValueOptions, shortest: usize) -> bool {
    let short = match flag.as_bytes() {
        [b'-', c] if *c != b'-' => Some(*c as char),
        _ => None,
    };
    let long = flag.starts_with("--");
    let args = &cmd.args;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        i += 1;
        if arg == "--" {
            return false;
        }
        if arg == flag {
            return true;
        }
        if arg.starts_with("--") {
            if long {
                let name = arg.split('=').next().unwrap_or(arg);
                if name == flag || (name.len() >= shortest && abbreviates(name, flag)) {
                    return true;
                }
            }
            if opts.long.contains(&arg) {
                i += 1; // its value
            }
            continue;
        }
        if arg.len() < 2 || !arg.starts_with('-') {
            continue;
        }
        // A cluster of short options, cut at the first one that takes a value.
        let letters = &arg[1..];
        let mut cluster_end = letters.len();
        for (at, c) in letters.char_indices() {
            let required = opts.required.contains(c);
            if required || opts.attached.contains(c) {
                if short == Some(c) {
                    return true;
                }
                cluster_end = at;
                if required && at + c.len_utf8() == letters.len() {
                    i += 1; // the next word is its value
                }
                break;
            }
        }
        if let Some(letter) = short {
            let cluster = &letters[..cluster_end];
            let is_cluster = arg.len() > 2 && !cluster.is_empty() && cluster.chars().all(|c| c.is_ascii_alphanumeric());
            if is_cluster && cluster.contains(letter) {
                return true;
            }
        }
    }
    false
}

/// Arguments that only ask a program about itself.
const INFO_FLAGS: [&str; 5] = ["--help", "--version", "-V", "-h", "-v"];

/// Programs that do their work with no other argument, and where this one
/// makes them say more while they do it: `pytest -v` runs every test.
const VERBOSE_RUNS: &[(&str, &str)] = &[
    ("behave", "-v"),
    ("ctest", "-V"),
    ("ninja", "-v"),
    ("nosetests", "-v"),
    ("nox", "-v"),
    ("phpunit", "-v"),
    ("py.test", "-v"),
    ("pytest", "-v"),
    ("rake", "-v"),
    ("tox", "-v"),
];

/// `npm --version`, `terraform apply --help`: nothing is run.
fn info_only(cmd: &SimpleCommand) -> bool {
    let asks = |a: &String| INFO_FLAGS.contains(&a.as_str()) && !VERBOSE_RUNS.contains(&(cmd.program.as_str(), a.as_str()));
    asks_for_help(cmd) || (cmd.args.iter().any(asks) && cmd.args.iter().all(|a| INFO_FLAGS.contains(&a.as_str())))
}

/// True for a `--help` that the program itself reads: not one after `--`
/// (`cargo run -- --help` runs the program), not the value of an option
/// (`git commit -m --help`), and not one of the command a container is told
/// to run (`docker run alpine cat --help`).
fn asks_for_help(cmd: &SimpleCommand) -> bool {
    let Some(at) = cmd.args.iter().position(|a| a == "--help") else { return false };
    flag_in_abbreviated("--help", cmd, &value_options(&cmd.program, subcommand(cmd)), usize::MAX) && !in_container(cmd, at)
}

/// True when the word at `at` belongs to the command that `docker run` or
/// `docker exec` starts: a plain word, the image or the container, stands
/// before it. A word right after an option may be its value (`--name x`)
/// and says nothing.
fn in_container(cmd: &SimpleCommand, at: usize) -> bool {
    if !matches!(cmd.program.as_str(), "docker" | "podman") || !matches!(subcommand(cmd), Some("exec" | "run")) {
        return false;
    }
    let Some(sub) = subcommand_index(cmd) else { return false };
    (sub + 1..at).any(|i| !cmd.args[i].starts_with('-') && (i == sub + 1 || !cmd.args[i - 1].starts_with('-')))
}

/// Programs that print their arguments; a rule with only a `pattern` does
/// not read them as the command they mention.
const PRINTERS: [&str; 2] = ["echo", "printf"];

/// Flags whose values are human-written prose (commit messages, PR bodies,
/// titles, notes) rather than executable syntax or config arguments.
const PROSE_VALUE_FLAGS: &[&str] = &[
    "-m",
    "--message",
    "--body",
    "--title",
    "--notes",
    "--description",
    "--comment",
];

/// `python3` of `/usr/bin/python3`.
fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// True for a Python interpreter by name (`python`, `python3.12`, `pypy3`, `py`).
fn is_python(word: &str) -> bool {
    let name = basename(word).trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    matches!(name, "py" | "pypy" | "python")
}

/// Options with a value in the next word, for a program that runs a module
/// with `-m`: an interpreter, or the `run` of `uv run` and `coverage run`,
/// where `before` is the word before it. `None` for any other word.
fn module_runner(before: &str, word: &str) -> Option<&'static [&'static str]> {
    if is_python(word) {
        return Some(&["--check-hash-based-pycs", "-Q", "-W", "-X"]);
    }
    match (basename(before), basename(word)) {
        ("coverage" | "coverage3", "run") => {
            Some(&["--concurrency", "--context", "--data-file", "--debug", "--include", "--omit", "--rcfile", "--source"])
        }
        (_, "java") => Some(&[
            "--add-exports", "--add-modules", "--add-opens", "--add-reads", "--class-path", "--module-path", "-classpath", "-cp", "-p",
        ]),
        ("uv", "run") => Some(&[
            "--directory", "--env-file", "--extra", "--group", "--index", "--package", "--project", "--python", "--with",
            "--with-editable", "--with-requirements", "-p",
        ]),
        _ => None,
    }
}

/// True when the `-m` at `args[at]` names a module to run, not a message:
/// `python -m pip install x`, `uv run python -m pytest`, `coverage run -m
/// pytest`. Only the program's own `-m` does, before any script, module or
/// command it runs: in `python manage.py makemigrations -m x`, `python -m
/// alembic revision -m x` and `uv run cz commit -m x` it is a message. So is
/// a value with a blank in it, which names no module.
fn is_module_flag(cmd: &SimpleCommand, at: usize) -> bool {
    if cmd.args[at] != "-m" || cmd.args.get(at + 1).is_none_or(|value| value.contains(char::is_whitespace)) {
        return false;
    }
    // An earlier `-m` has its own value and whatever that runs.
    let earlier = cmd.args[..at].iter().rposition(|a| a == "-m");
    let program = earlier.is_none().then_some(cmd.program.as_str());
    let mut words = program.into_iter().chain(cmd.args[earlier.map_or(0, |i| i + 1)..at].iter().map(String::as_str));
    // The options with a value of the program whose arguments these are,
    // until the first word that is not one of its options.
    let mut runner: Option<&[&str]> = None;
    let mut before = "";
    while let Some(word) = words.next() {
        // `git commit python -m x`: a file, and a message.
        if matches!(word, "git" | "hg" | "jj" | "svn") {
            return false;
        }
        if let Some(options) = module_runner(before, word) {
            runner = Some(options);
        } else if word.len() < 2 || word == "--" || !word.starts_with('-') {
            runner = None;
        } else if runner.is_some_and(|options| options.contains(&word)) {
            words.next();
        }
        before = word;
    }
    runner.is_some()
}

/// True when `prev` is a flag whose next argument is human-written prose.
fn is_prose_value_flag(program: &str, prev: &str) -> bool {
    if PROSE_VALUE_FLAGS.contains(&prev) {
        return true;
    }
    // Short option clusters ending in `m` for `git` (e.g. `git commit -am "msg"`),
    // excluding clusters that already consume a value before `m` (e.g. `-cm`).
    program == "git"
        && prev.len() > 2
        && prev.starts_with('-')
        && !prev.starts_with("--")
        && prev.ends_with('m')
        && prev[1..prev.len() - 1]
            .chars()
            .all(|c| c.is_ascii_alphabetic() && !matches!(c, 'c' | 'C' | 'F' | 't'))
}

/// Byte offset within `arg` where an attached prose value begins (`--message=...`,
/// `git commit -m...` / `-am...`), if `arg` carries one.
fn attached_prose_value_offset(program: &str, arg: &str) -> Option<usize> {
    if arg.starts_with("--") {
        let (flag, _) = arg.split_once('=')?;
        if PROSE_VALUE_FLAGS.contains(&flag) {
            return Some(flag.len() + 1);
        }
        return None;
    }
    if program == "git" && arg.len() > 2 && arg.starts_with('-') {
        let letters = &arg[1..];
        for (at, c) in letters.char_indices() {
            if c == 'm' {
                let value_start = 1 + at + 1;
                return (value_start < arg.len()).then_some(value_start);
            }
            if !c.is_ascii_alphabetic() || matches!(c, 'c' | 'C' | 'F' | 't') {
                return None;
            }
        }
    }
    None
}

/// How many candidate matches of a pattern are examined per command.
const MAX_PATTERN_CANDIDATES: usize = 64;

/// True when `re` matches the command text at a place that is not inside a
/// known prose argument (commit message `-m`/`--message`, PR `--body`, or
/// `echo`/`printf` arguments). `prefix` is text put before `cmd.text` (the
/// `NAME=value` assignments).
fn pattern_hits(pattern: &Pattern, raw: &str, cmd: &SimpleCommand, prefix: &str) -> bool {
    let mut prose: Vec<(usize, usize)> = Vec::new();
    let is_printer = PRINTERS.contains(&cmd.program.as_str());
    let mut offset = cmd.program.len();
    for (idx, arg) in cmd.args.iter().enumerate() {
        let start = offset + 1;
        offset = start + arg.len();
        if is_printer || (idx > 0 && is_prose_value_flag(&cmd.program, &cmd.args[idx - 1]) && !is_module_flag(cmd, idx - 1)) {
            prose.push((prefix.len() + start, prefix.len() + offset));
        } else if let Some(val_off) = attached_prose_value_offset(&cmd.program, arg) {
            prose.push((prefix.len() + start + val_off, prefix.len() + offset));
        }
    }
    if offset != cmd.text.len() {
        // The text was not built from program and args: no spans known.
        prose.clear();
    }
    let owned;
    let text: &str = if prefix.is_empty() {
        &cmd.text
    } else {
        owned = format!("{prefix}{}", cmd.text);
        &owned
    };
    let mut from = 0;
    for _ in 0..MAX_PATTERN_CANDIDATES {
        let Some(found) = pattern.find_at(raw, text, from) else { return false };
        let at = found.start;
        match prose.iter().find(|(s, e)| *s <= at && at < *e) {
            None => return true,
            // Nothing valid can start before the end of this argument.
            Some((_, end)) => from = *end,
        }
        if from > text.len() {
            return false;
        }
    }
    false
}

/// Maximum number of prefilter literals kept for a pattern. Above this cap,
/// `extract_required_literals` returns `None` to fall back to regex compilation.
const MAX_PREFILTER_LITERALS: usize = 32;
/// Maximum group nesting depth parsed by the literal prefilter extractor.
const MAX_PREFILTER_DEPTH: usize = 32;
/// Minimum length (in ASCII bytes) of a required literal to act as a prefilter.
const MIN_PREFILTER_LITERAL_LEN: usize = 2;

/// Extracts a 100% sound (zero false negatives) set of lowercase ASCII literal
/// substrings from `pattern` such that any string matched by `pattern` MUST
/// contain at least one returned literal (ASCII case-insensitively) or one of
/// the two characters that `folds_to_ascii` looks for. `no_literal_in` asks
/// both.
///
/// Returns `None` whenever any top-level alternation branch has no guaranteed
/// ASCII literal of length >= 2 (e.g. `.*`, `[a-z]+`, `\d+`, `a?`, `(foo)?`),
/// or when unsupported/complex syntax (such as `(?x)` verbose mode) is present,
/// signalling the caller to compile and run the regex directly.
pub fn extract_required_literals(pattern: &str) -> Option<Vec<String>> {
    let mut parser = PrefilterParser { src: pattern, pos: 0, depth: 0 };
    parser.parse_alternation(false).ok().flatten()
}

struct PrefilterParser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> PrefilterParser<'a> {
    fn peek_char(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.peek_char()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn parse_alternation(&mut self, stop_at_rparen: bool) -> Result<Option<Vec<String>>, ()> {
        let mut all_lits: Vec<String> = Vec::new();
        let mut any_branch_none = false;

        loop {
            match self.parse_branch()? {
                Some(lits) if !any_branch_none => all_lits.extend(lits),
                Some(_) => {}
                None => any_branch_none = true,
            }
            match self.peek_char() {
                Some('|') => {
                    self.next_char();
                }
                Some(')') => {
                    if stop_at_rparen {
                        self.next_char();
                        break;
                    }
                    return Err(());
                }
                None => {
                    if stop_at_rparen {
                        return Err(());
                    }
                    break;
                }
                Some(_) => return Err(()),
            }
        }

        if any_branch_none || all_lits.is_empty() {
            return Ok(None);
        }

        // Deduplicate and drop any literal that already contains a shorter
        // literal in the same disjunction (e.g. `--force-with-lease` is
        // subsumed by `--force`).
        all_lits.sort_unstable_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        all_lits.dedup();
        let mut kept: Vec<String> = Vec::with_capacity(all_lits.len());
        for lit in all_lits {
            if !kept.iter().any(|shorter| lit.contains(shorter.as_str())) {
                // Here and not after the loop: a list of thousands of words
                // would be compared word by word to be dropped at the end.
                if kept.len() == MAX_PREFILTER_LITERALS {
                    return Ok(None);
                }
                kept.push(lit);
            }
        }
        Ok(Some(kept))
    }

    fn parse_branch(&mut self) -> Result<Option<Vec<String>>, ()> {
        let mut candidates: Vec<Vec<String>> = Vec::new();
        let mut run = String::new();

        while let Some(ch) = self.peek_char() {
            if matches!(ch, '|' | ')') {
                break;
            }
            match ch {
                '^' | '$' => {
                    self.next_char();
                }
                '.' => {
                    self.next_char();
                    flush_run(&mut run, &mut candidates);
                    let _ = self.parse_quantifier()?;
                }
                '?' | '*' | '+' => return Err(()),
                '[' => {
                    flush_run(&mut run, &mut candidates);
                    self.skip_char_class()?;
                    let _ = self.parse_quantifier()?;
                }
                '(' => {
                    self.next_char();
                    if self.peek_char() == Some('?') {
                        self.next_char();
                        match self.parse_group_header()? {
                            GroupHeader::InlineFlags => {
                                // Standalone flag modifier like `(?i)`: zero-width.
                                continue;
                            }
                            GroupHeader::Scoped => {}
                        }
                    }
                    flush_run(&mut run, &mut candidates);
                    if self.depth >= MAX_PREFILTER_DEPTH {
                        return Err(());
                    }
                    self.depth += 1;
                    let inner = self.parse_alternation(true)?;
                    self.depth -= 1;
                    let (min_rep, _) = self.parse_quantifier()?;
                    if min_rep >= 1 {
                        if let Some(lits) = inner {
                            candidates.push(lits);
                        }
                    }
                }
                '\\' => {
                    self.next_char();
                    let Some(esc) = self.next_char() else {
                        return Err(());
                    };
                    match esc {
                        // Zero-width, `\<` and `\>` (start and end of a word) too.
                        'b' | 'B' | 'A' | 'z' | '<' | '>' => {
                            if esc == 'b' && self.peek_char() == Some('{') {
                                self.skip_braced()?;
                            }
                        }
                        'd' | 'D' | 's' | 'S' | 'w' | 'W' => {
                            flush_run(&mut run, &mut candidates);
                            let _ = self.parse_quantifier()?;
                        }
                        'p' | 'P' => {
                            flush_run(&mut run, &mut candidates);
                            if self.peek_char() == Some('{') {
                                self.skip_braced()?;
                            } else {
                                self.next_char().ok_or(())?;
                            }
                            let _ = self.parse_quantifier()?;
                        }
                        'n' | 'r' | 't' | 'f' | 'v' | 'a' => {
                            flush_run(&mut run, &mut candidates);
                            let _ = self.parse_quantifier()?;
                        }
                        'x' | 'u' | 'U' | 'Q' | 'E' => return Err(()),
                        c if c.is_ascii_punctuation() => {
                            self.push_literal_char(c, &mut run, &mut candidates)?;
                        }
                        _ => return Err(()),
                    }
                }
                // A repetition `parse_quantifier` does not read (`a{ 0 }`), or
                // one of what has just been repeated (`a{2}{0}`): what is
                // before it may not occur at all.
                '{' => return Err(()),
                c => {
                    self.next_char();
                    if c.is_ascii() {
                        self.push_literal_char(c, &mut run, &mut candidates)?;
                    } else {
                        flush_run(&mut run, &mut candidates);
                        let _ = self.parse_quantifier()?;
                    }
                }
            }
        }

        flush_run(&mut run, &mut candidates);
        Ok(candidates.into_iter().max_by_key(|c| candidate_score(c)))
    }

    fn push_literal_char(
        &mut self,
        c: char,
        run: &mut String,
        candidates: &mut Vec<Vec<String>>,
    ) -> Result<(), ()> {
        let (min_rep, max_rep) = self.parse_quantifier()?;
        let lower = c.to_ascii_lowercase();
        if min_rep == 0 {
            flush_run(run, candidates);
        } else if max_rep == Some(min_rep) {
            let copies = min_rep.min(8);
            for _ in 0..copies {
                run.push(lower);
            }
            if min_rep > 8 {
                flush_run(run, candidates);
            }
        } else {
            // Variable repetition with min >= 1 (e.g. `fo+bar` -> `"fo"` and `"obar"`):
            // `copies` repetitions immediately follow the preceding literal and
            // `copies` repetitions immediately precede the following literal.
            let copies = min_rep.min(8);
            for _ in 0..copies {
                run.push(lower);
            }
            flush_run(run, candidates);
            for _ in 0..copies {
                run.push(lower);
            }
        }
        Ok(())
    }

    fn parse_group_header(&mut self) -> Result<GroupHeader, ()> {
        match self.peek_char() {
            Some(':') => {
                self.next_char();
                Ok(GroupHeader::Scoped)
            }
            Some('P') => {
                self.next_char();
                if self.next_char() != Some('<') {
                    return Err(());
                }
                self.skip_angle_name()?;
                Ok(GroupHeader::Scoped)
            }
            Some('<') => {
                self.next_char();
                self.skip_angle_name()?;
                Ok(GroupHeader::Scoped)
            }
            Some(_) => {
                let mut negated = false;
                let mut saw_flag = false;
                loop {
                    match self.next_char() {
                        Some(':') => return Ok(GroupHeader::Scoped),
                        Some(')') if saw_flag => return Ok(GroupHeader::InlineFlags),
                        Some('-') if !negated => negated = true,
                        Some('x') if !negated => return Err(()),
                        Some('i' | 'm' | 's' | 'u' | 'U' | 'R' | 'x') => saw_flag = true,
                        _ => return Err(()),
                    }
                }
            }
            None => Err(()),
        }
    }

    fn skip_angle_name(&mut self) -> Result<(), ()> {
        let mut len = 0;
        while let Some(c) = self.next_char() {
            if c == '>' {
                return if len > 0 { Ok(()) } else { Err(()) };
            }
            len += 1;
        }
        Err(())
    }

    fn skip_braced(&mut self) -> Result<(), ()> {
        if self.next_char() != Some('{') {
            return Err(());
        }
        while let Some(c) = self.next_char() {
            if c == '}' {
                return Ok(());
            }
        }
        Err(())
    }

    fn skip_char_class(&mut self) -> Result<(), ()> {
        if self.next_char() != Some('[') {
            return Err(());
        }
        let mut depth = 1usize;
        let mut at_class_start = true;
        let mut seen_caret = false;
        while let Some(ch) = self.next_char() {
            match ch {
                '\\' => {
                    self.next_char().ok_or(())?;
                    at_class_start = false;
                }
                '^' if at_class_start && !seen_caret => {
                    seen_caret = true;
                }
                '[' => {
                    depth += 1;
                    at_class_start = true;
                    seen_caret = false;
                }
                ']' if !at_class_start => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                _ => {
                    at_class_start = false;
                }
            }
        }
        Err(())
    }

    fn parse_quantifier(&mut self) -> Result<(usize, Option<usize>), ()> {
        match self.peek_char() {
            Some('?') => {
                self.next_char();
                if self.peek_char() == Some('?') {
                    self.next_char();
                }
                Ok((0, Some(1)))
            }
            Some('*') => {
                self.next_char();
                if self.peek_char() == Some('?') {
                    self.next_char();
                }
                Ok((0, None))
            }
            Some('+') => {
                self.next_char();
                if self.peek_char() == Some('?') {
                    self.next_char();
                }
                Ok((1, None))
            }
            Some('{') => {
                let saved = self.pos;
                self.next_char();
                let Some(min) = self.parse_digits() else {
                    self.pos = saved;
                    return Ok((1, Some(1)));
                };
                match self.peek_char() {
                    Some('}') => {
                        self.next_char();
                        if self.peek_char() == Some('?') {
                            self.next_char();
                        }
                        Ok((min, Some(min)))
                    }
                    Some(',') => {
                        self.next_char();
                        if self.peek_char() == Some('}') {
                            self.next_char();
                            if self.peek_char() == Some('?') {
                                self.next_char();
                            }
                            return Ok((min, None));
                        }
                        let Some(max) = self.parse_digits() else {
                            self.pos = saved;
                            return Ok((1, Some(1)));
                        };
                        if self.peek_char() != Some('}') {
                            self.pos = saved;
                            return Ok((1, Some(1)));
                        }
                        if max < min {
                            return Err(());
                        }
                        self.next_char();
                        if self.peek_char() == Some('?') {
                            self.next_char();
                        }
                        Ok((min, Some(max)))
                    }
                    _ => {
                        self.pos = saved;
                        Ok((1, Some(1)))
                    }
                }
            }
            _ => Ok((1, Some(1))),
        }
    }

    fn parse_digits(&mut self) -> Option<usize> {
        let start = self.pos;
        while let Some(c) = self.peek_char() {
            if c.is_ascii_digit() {
                self.next_char();
            } else {
                break;
            }
        }
        if self.pos == start {
            return None;
        }
        self.src[start..self.pos].parse::<usize>().ok().or(Some(usize::MAX))
    }
}

enum GroupHeader {
    InlineFlags,
    Scoped,
}

fn flush_run(run: &mut String, candidates: &mut Vec<Vec<String>>) {
    if run.len() >= MIN_PREFILTER_LITERAL_LEN {
        candidates.push(vec![std::mem::take(run)]);
    } else {
        run.clear();
    }
}

/// Scores a branch's required-literal candidate for selectivity:
/// prefers literals of length >= 4 (so `husky`/`lefthook` beat `=0` and
/// `commit` beats `git`), then fewer alternatives (1 is best), then longer
/// minimum literal length.
fn candidate_score(lits: &[String]) -> (bool, std::cmp::Reverse<usize>, usize, usize) {
    let min_len = lits.iter().map(String::len).min().unwrap_or(0);
    let total_len: usize = lits.iter().map(String::len).sum();
    (min_len >= 4, std::cmp::Reverse(lits.len()), min_len, total_len)
}

/// How common a byte is in prose and code, roughly: 0 for one that is rare.
const COMMONNESS: [u8; 256] = {
    let most_common_first = b" etaoinsrlcdupmfhg.(\"'/-_=byv,w:k)xj;01{}qz";
    let mut table = [0; 256];
    let mut i = 0;
    while i < most_common_first.len() {
        table[most_common_first[i] as usize] = (most_common_first.len() - i) as u8;
        i += 1;
    }
    table
};

/// True when `haystack` has `needle_lower` in it, in any ASCII case.
fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    // Go from one place of the needle's rarest byte to the next, and compare
    // the whole needle there. Which byte it is changes the speed only.
    let at = (0..n.len()).min_by_key(|&i| COMMONNESS[n[i] as usize]).unwrap_or(0);
    let area = &h[at..=h.len() - n.len() + at];
    let is_here = |i: usize| h[i..i + n.len()].eq_ignore_ascii_case(n);
    let (lower, upper) = (n[at], n[at].to_ascii_uppercase());
    if lower == upper {
        memchr_iter(lower, area).any(is_here)
    } else {
        memchr2_iter(lower, upper, area).any(is_here)
    }
}

/// True when `text` holds one of the two characters outside ASCII that a
/// letter of a pattern matches under `(?i)`: U+017F for `s`, U+212A for `k`.
fn folds_to_ascii(text: &str) -> bool {
    !text.is_ascii() && ["\u{17F}", "\u{212A}"].iter().any(|c| memmem::find(text.as_bytes(), c.as_bytes()).is_some())
}

/// True when the pattern that `lits` were extracted from cannot match in
/// `text`, whatever the characters around: it is not worth a regex.
pub(crate) fn no_literal_in(lits: &[String], text: &str) -> bool {
    !lits.iter().any(|lit| contains_ascii_case_insensitive(text, lit)) && !folds_to_ascii(text)
}

/// Returns `true` if `cmd` could possibly match a pattern with the given
/// `prefilter` literals, with or without its leading assignments.
fn prefilter_matches(prefilter: &[String], cmd: &SimpleCommand) -> bool {
    !no_literal_in(prefilter, &cmd.text)
        || (!cmd.env.is_empty() && !no_literal_in(prefilter, &format!("{}{}", env_prefix(cmd), cmd.text)))
}

fn command_matches(
    m: &ActionMatch,
    prefilter: Option<&[String]>,
    pattern_cell: &Pattern,
    cmd: &SimpleCommand,
) -> bool {
    if !m.program.is_empty() && !m.program.contains(&cmd.program) {
        return false;
    }
    if !m.subcommand.is_empty() {
        match subcommand(cmd) {
            Some(sub) if m.subcommand.iter().any(|s| s == sub) => {}
            _ => return false,
        }
    }
    if !m.flags.is_empty() && !m.flags.iter().any(|f| flag_present(f, cmd)) {
        return false;
    }
    if m.unless.iter().any(|f| flag_present(f, cmd)) {
        return false;
    }
    match &m.pattern {
        Some(raw_pat) => {
            if m.program.is_empty() && PRINTERS.contains(&cmd.program.as_str()) {
                return false;
            }
            let try_cmd = |candidate: &SimpleCommand| -> bool {
                if let Some(lits) = prefilter {
                    if !prefilter_matches(lits, candidate) {
                        return false;
                    }
                }
                pattern_hits(pattern_cell, raw_pat, candidate, "")
                    || (!candidate.env.is_empty()
                        && pattern_hits(pattern_cell, raw_pat, candidate, &env_prefix(candidate)))
            };
            if !try_cmd(cmd) && !strip_git_global_flags(cmd).is_some_and(|norm| try_cmd(&norm)) {
                return false;
            }
        }
        // A rule that names only the program (and subcommand) is about
        // running it, not about asking for its version or help.
        None if m.flags.is_empty() && info_only(cmd) => return false,
        None => {}
    }
    true
}

/// A command rule whose regex pattern is compiled lazily on first prefilter hit.
struct CommandMatcher<'a> {
    m: &'a ActionMatch,
    prefilter: Option<Vec<String>>,
    pattern: Pattern,
}

impl<'a> CommandMatcher<'a> {
    /// `None` for path-write, path-read, tool rules and rules with an empty `match`.
    /// Regex compilation is deferred until `program`, `subcommand`, `flags`,
    /// and literal `prefilter` checks pass in `matches()`.
    fn new(m: &'a ActionMatch) -> Option<CommandMatcher<'a>> {
        if m.is_path_write() || m.is_path_read() || m.is_tool_match() {
            return None;
        }
        if m.program.is_empty() && m.subcommand.is_empty() && m.flags.is_empty() && m.pattern.is_none() {
            return None;
        }
        let prefilter = m.pattern.as_deref().and_then(extract_required_literals);
        Some(CommandMatcher { m, prefilter, pattern: Pattern::new() })
    }

    /// Validates that `m` is a non-empty command rule and its regex (if any) compiles.
    fn validate(m: &ActionMatch) -> bool {
        if m.is_path_write() || m.is_path_read() || m.is_tool_match() {
            return false;
        }
        if m.program.is_empty() && m.subcommand.is_empty() && m.flags.is_empty() && m.pattern.is_none() {
            return false;
        }
        m.pattern.as_deref().is_none_or(pattern::usable)
    }

    fn matches(&self, cmd: &SimpleCommand) -> bool {
        command_matches(self.m, self.prefilter.as_deref(), &self.pattern, cmd)
    }
}

/// `NAME=value ... ` before the command text: lets a pattern see leading
/// assignments (`HUSKY=0 git commit`), which `SimpleCommand::text` leaves out.
fn env_prefix(cmd: &SimpleCommand) -> String {
    let mut s = String::new();
    for (k, v) in &cmd.env {
        s.push_str(k);
        s.push('=');
        s.push_str(v);
        s.push(' ');
    }
    s
}

fn glob(pattern: &str) -> Option<FastGlob> {
    let pattern = pattern.strip_prefix("./").unwrap_or(pattern);
    FastGlob::new(pattern).ok()
}

fn normalize_path(path: &str) -> &str {
    strip_dot_slash(path)
}

/// Compiled glob collection backed by zero-dep [`FastGlob`] matchers.
struct GlobList {
    set: GlobSet,
}

impl GlobList {
    /// Compiles every glob; `None` when any glob is invalid.
    fn new(patterns: &[String]) -> Option<GlobList> {
        let mut globs = Vec::with_capacity(patterns.len());
        for raw in patterns {
            let p = raw.strip_prefix("./").unwrap_or(raw);
            globs.push(FastGlob::new(p).ok()?);
        }
        Some(GlobList { set: GlobSet::from_globs(globs) })
    }

    fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    fn is_match(&self, path: &str) -> bool {
        self.set.is_match(path)
    }
}

/// A path-write rule with its globs compiled once into fast checks + `GlobSet`.
struct WriteMatcher {
    write: GlobList,
    scope: GlobList,
    exclude: GlobList,
}

impl WriteMatcher {
    /// `None` for non-write rules and rules with a glob that does not compile.
    fn new(rule: &Rule, spec: &ActionSpec) -> Option<WriteMatcher> {
        if !spec.matcher.is_path_write() {
            return None;
        }
        Some(WriteMatcher {
            write: GlobList::new(&spec.matcher.write)?,
            scope: GlobList::new(&rule.scope.paths)?,
            exclude: GlobList::new(&rule.scope.exclude)?,
        })
    }

    fn matches(&self, path: &str) -> bool {
        let path = normalize_path(path);
        self.write.is_match(path)
            && (self.scope.is_empty() || self.scope.is_match(path))
            && !self.exclude.is_match(path)
    }

    /// True when the rule is about files beneath the directory `dir`, as
    /// far as its globs say so: `rm -r db` reaches `db/migrations/**` by
    /// the glob's leading names, and `rm -r apps/web/migrations` reaches
    /// `**/migrations/**` because the glob takes any file directly in
    /// that directory. A glob that starts with a wildcard and names a
    /// file (`**/SKILL.md`) says nothing about a directory above it:
    /// whether one of its files lies beneath `dir` is not known without
    /// listing `dir`, and it does not count here.
    fn reaches(&self, rule: &Rule, spec: &ActionSpec, dir: &str) -> bool {
        let dir: Vec<&str> = normalize_path(dir).split('/').filter(|c| !c.is_empty() && *c != ".").collect();
        let by_name = spec.matcher.write.iter().any(|glob| glob_lies_beneath(glob, &dir))
            && (rule.scope.paths.is_empty() || rule.scope.paths.iter().any(|glob| !glob_lies_apart(glob, &dir)));
        by_name || self.matches(&format!("{}/{ANY_FILE_NAME}", dir.join("/")))
    }
}

/// A file name no glob spells out, for asking whether a rule takes every
/// file directly in a directory.
const ANY_FILE_NAME: &str = "_";

/// The leading path components of `glob` that are plain names, and how
/// many components it has in all.
fn glob_literal_prefix(glob: &str) -> (Vec<&str>, usize) {
    let glob = strip_dot_slash(glob);
    let parts: Vec<&str> = glob.split('/').filter(|c| !c.is_empty()).collect();
    let plain = parts.iter().take_while(|c| !c.contains(['*', '?', '[', '{', '!'])).count();
    (parts[..plain].to_vec(), parts.len())
}

/// `glob` names, by its leading plain components, a path beneath `dir`.
fn glob_lies_beneath(glob: &str, dir: &[&str]) -> bool {
    let (plain, parts) = glob_literal_prefix(glob);
    !plain.is_empty() && parts > dir.len() && plain.len() >= dir.len() && plain[..dir.len()] == *dir
}

/// `glob` names, by its leading plain components, a path that is neither
/// `dir` nor above nor beneath it.
fn glob_lies_apart(glob: &str, dir: &[&str]) -> bool {
    let (plain, _) = glob_literal_prefix(glob);
    plain.iter().zip(dir).any(|(a, b)| a != b)
}

/// A path-read rule with its globs compiled once into fast checks + `GlobSet`.
struct ReadMatcher {
    read: GlobList,
    scope: GlobList,
    exclude: GlobList,
}

impl ReadMatcher {
    /// `None` for non-read rules and rules with a glob that does not compile.
    fn new(rule: &Rule, spec: &ActionSpec) -> Option<ReadMatcher> {
        if !spec.matcher.is_path_read() {
            return None;
        }
        Some(ReadMatcher {
            read: GlobList::new(&spec.matcher.read)?,
            scope: GlobList::new(&rule.scope.paths)?,
            exclude: GlobList::new(&rule.scope.exclude)?,
        })
    }

    fn matches(&self, path: &str) -> bool {
        let path = normalize_path(path);
        self.read.is_match(path)
            && (self.scope.is_empty() || self.scope.is_match(path))
            && !self.exclude.is_match(path)
    }
}

/// An MCP/tool rule matching `tool` globs and an optional `pattern` regex
/// against the raw JSON arguments.
struct ToolMatcher<'a> {
    tool: GlobList,
    raw_pattern: Option<&'a str>,
    prefilter: Option<Vec<String>>,
    pattern: Pattern,
}

impl<'a> ToolMatcher<'a> {
    fn new(m: &'a ActionMatch) -> Option<ToolMatcher<'a>> {
        if !m.is_tool_match() {
            return None;
        }
        let tool = GlobList::new(&m.tool)?;
        let prefilter = m.pattern.as_deref().and_then(extract_required_literals);
        Some(ToolMatcher {
            tool,
            raw_pattern: m.pattern.as_deref(),
            prefilter,
            pattern: Pattern::new(),
        })
    }

    fn validate(m: &ActionMatch) -> bool {
        if !m.is_tool_match() {
            return false;
        }
        GlobList::new(&m.tool).is_some() && m.pattern.as_deref().is_none_or(pattern::usable)
    }

    fn matches(&self, tool_name: &str, raw_args_json: &str) -> bool {
        if !self.tool.is_match(tool_name) {
            return false;
        }
        let Some(raw_pat) = self.raw_pattern else {
            return true;
        };
        if let Some(lits) = self.prefilter.as_deref() {
            if no_literal_in(lits, raw_args_json) {
                return false;
            }
        }
        self.pattern.is_match(raw_pat, raw_args_json)
    }
}

struct CompiledCommandRule {
    rule: Rule,
    spec: ActionSpec,
    prefilter: Option<Vec<String>>,
    pattern: Pattern,
}

struct CompiledWriteRule {
    rule: Rule,
    spec: ActionSpec,
    matcher: WriteMatcher,
}

/// Precompiled action rules (`when: run` and `when: write`) ready for
/// repeated evaluation (e.g. `backtest.rs`) without recompiling regexes or
/// `GlobSet`s on every tool call.
pub struct CompiledActionSet {
    commands: Vec<CompiledCommandRule>,
    writes: Vec<CompiledWriteRule>,
}

impl CompiledActionSet {
    /// Builds a compiled action rule set from `plan`. Command regexes are
    /// compiled lazily on first prefilter hit; write globs are compiled once
    /// into fast matchers / `GlobSet`s.
    pub fn new(plan: &Plan) -> CompiledActionSet {
        let mut commands = Vec::new();
        let mut writes = Vec::new();
        for rule in plan.rules_of(Kind::Action) {
            let Some(spec) = rule.action() else { continue };
            if spec.matcher.is_path_write() {
                if spec.matcher.content_pattern.is_none() {
                    if let Some(matcher) = WriteMatcher::new(rule, spec) {
                        writes.push(CompiledWriteRule { rule: rule.clone(), spec: spec.clone(), matcher });
                    }
                }
            } else if let Some(cm) = CommandMatcher::new(&spec.matcher) {
                commands.push(CompiledCommandRule {
                    rule: rule.clone(),
                    spec: spec.clone(),
                    prefilter: cm.prefilter,
                    pattern: Pattern::new(),
                });
            }
        }
        CompiledActionSet { commands, writes }
    }

    /// True when the compiled set contains neither command nor write rules.
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty() && self.writes.is_empty()
    }

    /// Evaluates every precompiled command action rule against `commands`.
    /// Produces the same sorted findings as [`evaluate_command`].
    pub fn evaluate_command(&self, commands: &[SimpleCommand]) -> Vec<Finding> {
        let mut findings = Vec::new();
        if commands.is_empty() || self.commands.is_empty() {
            return findings;
        }
        for entry in &self.commands {
            for cmd in commands
                .iter()
                .filter(|c| command_matches(&entry.spec.matcher, entry.prefilter.as_deref(), &entry.pattern, c))
            {
                findings.push(command_finding(&entry.rule, &entry.spec, cmd));
            }
        }
        crate::types::sort_findings(&mut findings);
        findings
    }

    /// Evaluates every precompiled path-write action rule against one write
    /// tool call (`tool` must be in `WRITE_TOOLS`, `path` repo-relative).
    /// Produces the same sorted findings as [`evaluate_write`].
    pub fn evaluate_write(&self, tool: &str, path: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !WRITE_TOOLS.contains(&tool) || self.writes.is_empty() {
            return findings;
        }
        let path = normalize_path(path);
        for entry in &self.writes {
            if !entry.matcher.matches(path) {
                continue;
            }
            findings.push(write_finding(&entry.rule, &entry.spec, tool, path));
        }
        crate::types::sort_findings(&mut findings);
        findings
    }
}

/// True when the action COMMAND rule matches at least one of `commands`
/// (see `ActionMatch` for the exact semantics). False for path-write rules
/// and non-action rules. Used by `evaluate_command` and by `ratchet test`.
///
/// Beyond the `ActionMatch` contract: `subcommand` skips the values of the
/// well-known global options of git, npm, pnpm, yarn, cargo, docker and
/// kubectl; `flags` stop at a bare `--` and accept getopt abbreviations of
/// long flags; `pattern` is also tried against the text prefixed with the
/// command's `NAME=value` assignments. A rule whose `match` is empty or
/// whose regex does not compile matches nothing.
pub fn rule_matches_commands(rule: &Rule, commands: &[SimpleCommand]) -> bool {
    let Some(spec) = rule.action() else { return false };
    let Some(matcher) = CommandMatcher::new(&spec.matcher) else { return false };
    commands.iter().any(|c| matcher.matches(c))
}

/// True when `m`, a command match, holds for `cmd`.
pub(crate) fn match_holds(m: &ActionMatch, cmd: &SimpleCommand) -> bool {
    CommandMatcher::new(m).is_some_and(|matcher| matcher.matches(cmd))
}

/// `rule_matches_commands` for many command lines: the pattern is compiled
/// at most once.
pub struct CommandRuleMatcher<'a>(CommandMatcher<'a>);

impl<'a> CommandRuleMatcher<'a> {
    /// `None` for a rule that matches no command.
    pub fn new(rule: &'a Rule) -> Option<CommandRuleMatcher<'a>> {
        CommandMatcher::new(&rule.action()?.matcher).map(CommandRuleMatcher)
    }

    /// True when the rule matches one of `commands`.
    pub fn matches(&self, commands: &[SimpleCommand]) -> bool {
        commands.iter().any(|c| self.0.matches(c))
    }
}

/// `rule_matches_write` for many paths: the globs are compiled once.
pub struct WriteRuleMatcher(WriteMatcher);

impl WriteRuleMatcher {
    /// `None` for a rule that matches no path.
    pub fn new(rule: &Rule) -> Option<WriteRuleMatcher> {
        WriteMatcher::new(rule, rule.action()?).map(WriteRuleMatcher)
    }

    /// True when the rule matches the repo-relative `path`.
    pub fn matches(&self, path: &str) -> bool {
        self.0.matches(path)
    }
}

/// True when the action PATH-WRITE rule matches the repo-relative `path`
/// (`ActionMatch::write` globs, minus `scope.exclude`; `*` never crosses
/// `/`). False for command rules and non-action rules.
///
/// A non-empty `scope.paths` narrows the rule further. A rule with a glob
/// that does not compile matches nothing.
pub fn rule_matches_write(rule: &Rule, path: &str) -> bool {
    let Some(spec) = rule.action() else { return false };
    let Some(matcher) = WriteMatcher::new(rule, spec) else { return false };
    matcher.matches(path)
}

/// True when the action PATH-WRITE rule with a `content_pattern` matches both
/// `path` and `content`.
pub fn rule_matches_write_content(rule: &Rule, path: &str, content: &str) -> bool {
    let Some(spec) = rule.action() else { return false };
    let Some(raw_pat) = spec.matcher.content_pattern.as_deref() else { return false };
    let Some(matcher) = WriteMatcher::new(rule, spec) else { return false };
    if !matcher.matches(path) {
        return false;
    }
    if extract_required_literals(raw_pat).is_some_and(|lits| no_literal_in(&lits, content)) {
        return false;
    }
    Pattern::new().is_match(raw_pat, content)
}

/// True when the action PATH-READ rule matches the repo-relative `path`.
pub fn rule_matches_read(rule: &Rule, path: &str) -> bool {
    let Some(spec) = rule.action() else { return false };
    let Some(matcher) = ReadMatcher::new(rule, spec) else { return false };
    matcher.matches(path)
}

/// True when the action TOOL rule matches `tool_name` and `raw_args_json`.
pub fn rule_matches_tool(rule: &Rule, tool_name: &str, raw_args_json: &str) -> bool {
    let Some(spec) = rule.action() else { return false };
    let Some(matcher) = ToolMatcher::new(&spec.matcher) else { return false };
    matcher.matches(tool_name, raw_args_json)
}

fn finding(
    rule: &Rule,
    spec: &ActionSpec,
    vars: &BTreeMap<&str, String>,
    program: Option<&str>,
    sub: Option<&str>,
) -> Finding {
    // `suggest` keys, most specific first: `"npm ci"`, `npm`, `*`.
    let by_subcommand = match (program, sub) {
        (Some(p), Some(s)) => spec.suggest.get(&format!("{p} {s}")),
        _ => None,
    };
    let fix_template = rule
        .fix
        .as_deref()
        .or(by_subcommand.map(String::as_str))
        .or_else(|| program.and_then(|p| spec.suggest.get(p)).map(String::as_str))
        .or_else(|| spec.suggest.get("*").map(String::as_str));
    Finding {
        rule_id: rule.id.clone(),
        kind: Kind::Action,
        level: rule.level,
        message: render::render_template(&rule.message, vars),
        fix: fix_template.map(|t| render::render_template(t, vars)),
        source: rule.from.source.clone(),
        source_line: rule.from.line,
        quote: rule.from.quote.clone(),
        path: None,
        line: None,
        observed: None,
        heuristic: false,
        hidden_write: false,
    }
}

fn command_finding(rule: &Rule, spec: &ActionSpec, cmd: &SimpleCommand) -> Finding {
    let mut vars: BTreeMap<&str, String> = BTreeMap::new();
    vars.insert("program", cmd.program.clone());
    vars.insert("args", cmd.args.join(" "));
    vars.insert("command", cmd.text.clone());
    let mut f = finding(rule, spec, &vars, Some(&cmd.program), subcommand(cmd));
    f.observed = Some(cmd.text.clone());
    f
}

fn write_finding(rule: &Rule, spec: &ActionSpec, tool: &str, path: &str) -> Finding {
    let observed = format!("{tool} {path}");
    let mut vars: BTreeMap<&str, String> = BTreeMap::new();
    vars.insert("file", path.to_owned());
    vars.insert("program", tool.to_owned());
    vars.insert("args", path.to_owned());
    vars.insert("command", observed.clone());
    let mut f = finding(rule, spec, &vars, Some(tool), None);
    f.path = Some(path.to_owned());
    f.observed = Some(observed);
    f
}

fn read_finding(rule: &Rule, spec: &ActionSpec, tool: &str, path: &str) -> Finding {
    let observed = format!("{tool} {path}");
    let mut vars: BTreeMap<&str, String> = BTreeMap::new();
    vars.insert("file", path.to_owned());
    vars.insert("program", tool.to_owned());
    vars.insert("args", path.to_owned());
    vars.insert("command", observed.clone());
    let mut f = finding(rule, spec, &vars, Some(tool), None);
    f.path = Some(path.to_owned());
    f.observed = Some(observed);
    f
}

fn tool_finding(rule: &Rule, spec: &ActionSpec, tool_name: &str, raw_args_json: &str) -> Finding {
    let mut vars: BTreeMap<&str, String> = BTreeMap::new();
    vars.insert("tool", tool_name.to_owned());
    vars.insert("program", tool_name.to_owned());
    vars.insert("command", tool_name.to_owned());
    vars.insert("args", raw_args_json.to_owned());
    let mut f = finding(rule, spec, &vars, Some(tool_name), None);
    f.observed = Some(format!("tool:{tool_name}"));
    f
}

/// Builds a finding for an opaque shell command under `on_opaque: ask|deny`.
pub fn opaque_finding(level: Level, command: &str, reasons: &str) -> Finding {
    Finding {
        rule_id: String::from("opaque-command"),
        kind: Kind::Action,
        level,
        message: format!("Shell command could not be fully parsed ({reasons})."),
        fix: None,
        source: String::from("ratchet"),
        source_line: None,
        quote: String::new(),
        path: None,
        line: None,
        observed: Some(format!("opaque:{command}")),
        heuristic: false,
        hidden_write: false,
    }
}

/// The highest level of the plan's `when: write` and `when: read` path
/// rules (with `content_pattern` ones when `with_content`), if above shadow.
fn path_rule_level(plan: &Plan, with_content: bool) -> Option<Level> {
    plan.rules_of(Kind::Action)
        .filter(|rule| {
            rule.action().is_some_and(|spec| {
                (spec.matcher.is_path_write() && (with_content || spec.matcher.content_pattern.is_none()))
                    || spec.matcher.is_path_read()
            })
        })
        .map(|rule| rule.level)
        .max()
        .filter(|level| *level > Level::Shadow)
}

/// The finding for a shell line whose paths could not all be resolved
/// through their symbolic links within one hook call's budget: past it,
/// paths were judged as typed only, and one of them may be a link to a
/// file a rule protects. It reads as an opaque command, at the highest
/// level of the plan's `when: write` and `when: read` path rules (the rules
/// that were asked), so the default policy denies it under an enforced
/// rule. `None` when none of those rules is above shadow.
pub fn unresolved_paths_finding(plan: &Plan, command: &str) -> Option<Finding> {
    let level = path_rule_level(plan, false)?;
    Some(opaque_finding(
        level,
        command,
        "it names more paths through symbolic links than one hook call resolves; split it into shorter commands",
    ))
}

/// `unresolved_paths_finding` for the one path of a file tool's call (a
/// write or a read) that leads through more symbolic links than one hook
/// call resolves. Its content rules were not asked either, so they count.
pub fn unresolved_path_finding(plan: &Plan, path: &str) -> Option<Finding> {
    let level = path_rule_level(plan, true)?;
    let mut finding = opaque_finding(level, path, "");
    finding.message = String::from(
        "The path leads through more symbolic links than one hook call resolves, so the file it reaches is not known.",
    );
    Some(finding)
}

/// Programs that are given words and do not run them. A rule's program
/// after one of these is a word, not a command: `which npm`, `ls
/// node_modules/.bin/npm`, `grep npm package.json`.
///
/// Only programs with no option that names a command to run are here
/// (`rg --pre`, `sort --compress-program` and `man -P` keep those out).
const NOT_LAUNCHERS: [&str; 34] = [
    "[", "basename", "cat", "cd", "chmod", "chown", "cp", "cut", "dirname", "du", "echo", "egrep", "fgrep", "file",
    "grep", "head", "ln", "ls", "mkdir", "mv", "printf", "pwd", "readlink", "realpath", "rm", "rmdir", "stat", "tail",
    "test", "touch", "type", "wc", "whereis", "which",
];

/// Search programs that run a command only when asked to with one of
/// these options: without it, `rg npm src/` and `fd npm` are searches.
const WORDS_UNLESS: [(&str, &[&str]); 3] = [
    ("fd", &["-x", "--exec", "-X", "--exec-batch"]),
    ("fdfind", &["-x", "--exec", "-X", "--exec-batch"]),
    ("rg", &["--pre", "--hostname-bin"]),
];

/// `git` subcommands whose words are paths, revisions and patterns. The
/// ones that start a command (`bisect run`, `rebase --exec`, `submodule
/// foreach`, an alias) are not here.
const GIT_WORD_SUBCOMMANDS: [&str; 16] = [
    "add", "blame", "branch", "checkout", "commit", "diff", "grep", "log", "ls-files", "mv", "restore", "rm", "show",
    "status", "switch", "tag",
];

/// `gh` subcommands whose words are text for GitHub: a title, a body, a
/// comment. `gh pr create --body 'run `pnpm install`, not `npm install`'`
/// starts nothing. (`gh alias`, `gh extension exec` and `gh codespace ssh`
/// do, and are not here.)
const GH_WORD_SUBCOMMANDS: [(&str, &[&str]); 3] = [
    ("issue", &["close", "comment", "create", "edit", "list", "reopen", "status", "view"]),
    ("pr", &["close", "comment", "create", "edit", "list", "ready", "reopen", "review", "status", "view"]),
    ("release", &["create", "edit", "list", "view"]),
];

/// Whether `cmd` is a program that is given words and does not run them.
fn only_takes_words(cmd: &SimpleCommand) -> bool {
    let program = cmd.program.as_str();
    if NOT_LAUNCHERS.contains(&program) {
        return true;
    }
    if let Some((_, options)) = WORDS_UNLESS.iter().find(|(name, _)| *name == program) {
        return !cmd.args.iter().any(|arg| options.contains(&arg.as_str()));
    }
    if program == "gh" {
        return match cmd.args.as_slice() {
            [group, sub, ..] => {
                GH_WORD_SUBCOMMANDS.iter().any(|(g, subs)| g == group && subs.contains(&sub.as_str()))
            }
            _ => false,
        };
    }
    // `kubectl annotate` and `kubectl label` set text on a resource.
    if program == "kubectl" {
        return subcommand(cmd).is_some_and(|sub| matches!(sub, "annotate" | "label"));
    }
    program == "git" && subcommand(cmd).is_some_and(|sub| GIT_WORD_SUBCOMMANDS.contains(&sub))
}

/// The words of `cmd` that are data a program sends and does not run: the
/// values of curl's `-d`, `--data*`, `-F`, `--form*` and `--json`, and of
/// `gh api`'s `-f`, `-F`, `--field` and `--raw-field` (`-f title='npm ci
/// fails'`). Their text is not read as a script, as the text of `git
/// commit -m` is not. Empty for any other program; O(arguments) for these.
fn data_words(cmd: &SimpleCommand) -> Vec<usize> {
    let (short, long): (&str, &[&str]) = match cmd.program.as_str() {
        "curl" => (
            "dF",
            &["--data", "--data-ascii", "--data-binary", "--data-raw", "--data-urlencode", "--form", "--form-string", "--json"],
        ),
        "gh" if cmd.args.first().is_some_and(|a| a == "api") => ("fF", &["--field", "--raw-field"]),
        _ => return Vec::new(),
    };
    // curl's options that take a value, so that a value is not read as
    // options; gh's take theirs after `=` or as the next word.
    let takes = if cmd.program == "curl" { "AbcCdDeEFHKmoPQrtTuUwxXyYz" } else { "fFHpqtX" };
    let mut data = Vec::new();
    let mut i = 0;
    while i < cmd.args.len() {
        let arg = cmd.args[i].as_str();
        i += 1;
        if arg == "--" {
            break;
        }
        if let Some(name) = arg.strip_prefix("--") {
            match name.split_once('=') {
                Some((name, _)) if long.iter().any(|l| l[2..] == *name) => data.push(i - 1),
                None if long.contains(&arg) => {
                    data.push(i);
                    i += 1;
                }
                _ => {}
            }
            continue;
        }
        if arg.len() < 2 || !arg.starts_with('-') {
            continue;
        }
        // A cluster of short options; the first that takes a value ends it.
        for (at, c) in arg[1..].char_indices() {
            if takes.contains(c) {
                let attached = at + c.len_utf8() + 1 < arg.len();
                let at_word = if attached { i - 1 } else { i };
                if short.contains(c) {
                    data.push(at_word);
                }
                if !attached {
                    i += 1;
                }
                break;
            }
        }
    }
    data
}

/// What git takes as config from its environment and not from its words:
/// the values of `GIT_CONFIG_VALUE_<n>`, the `name=value` entries of
/// `GIT_CONFIG_PARAMETERS`, and `name=value` for each `--config-env
/// name=VAR` before the subcommand whose `VAR` the line sets. Read as `git
/// -c name=value` is by a strict rule (`scripts_in`). O(assignments and
/// arguments).
fn git_env_config(cmd: &SimpleCommand) -> Vec<String> {
    let mut words = Vec::new();
    for (k, v) in &cmd.env {
        if k.starts_with("GIT_CONFIG_VALUE_") {
            words.push(v.clone());
        } else if k == "GIT_CONFIG_PARAMETERS" {
            words.extend(git_config_parameters(v));
        }
    }
    let end = subcommand_index(cmd).unwrap_or(cmd.args.len());
    let mut i = 0;
    while i < end {
        let arg = cmd.args[i].as_str();
        let spec = match arg.strip_prefix("--config-env") {
            Some("") => {
                i += 1;
                cmd.args.get(i).map(String::as_str)
            }
            Some(rest) => rest.strip_prefix('='),
            None => None,
        };
        if let Some((name, var)) = spec.and_then(|s| s.split_once('=')) {
            if let Some((_, value)) = cmd.env.iter().rev().find(|(k, _)| k == var) {
                words.push(format!("{name}={value}"));
            }
        }
        i += 1;
    }
    words
}

/// The entries of `GIT_CONFIG_PARAMETERS`: words quoted the way git quotes
/// them (`'alias.p=!npm i'`, `'alias.p'='!npm i'`), unquoted. O(length).
fn git_config_parameters(value: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut cur: Option<String> = None;
    let mut chars = value.chars();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                quoted = !quoted;
                cur.get_or_insert_with(String::new);
            }
            '\\' if !quoted => cur.get_or_insert_with(String::new).extend(chars.next()),
            c if c.is_whitespace() && !quoted => entries.extend(cur.take()),
            c => cur.get_or_insert_with(String::new).push(c),
        }
    }
    entries.extend(cur);
    entries
}

/// How many words of one command are read as the possible start of another.
const BEHIND_WORDS: usize = 256;

/// How many bytes of quoted text in one command are read as scripts.
const BEHIND_SCRIPT_BYTES: usize = 64 * 1024;

/// What the lexer made of a quoted script (`evaluate_behind_unknown_scripts`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptRead {
    /// The simple commands of the script.
    pub commands: Vec<SimpleCommand>,
    /// False when the lexer could not follow all of it: too many commands,
    /// a quote that does not close, syntax it only skims.
    pub complete: bool,
}

/// How many words after a program name are taken as its arguments when a
/// script is read word by word.
const WORD_SCAN_ARGS: usize = 32;

/// The command a rule matches in the words of a script the lexer could not
/// read in full: the text is cut at blanks and at the characters that end
/// a word in a shell, and each word that names the rule's program is tried
/// with the words after it.
fn command_in_script_words(
    script: &str,
    spec: &ActionSpec,
    matcher: &CommandMatcher<'_>,
    program_of: &dyn Fn(&str) -> String,
) -> Option<SimpleCommand> {
    let words: Vec<&str> = script
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '{' | '}' | '<' | '>' | '"' | '\'' | '`'))
        .filter(|w| !w.is_empty())
        .collect();
    for (i, word) in words.iter().enumerate() {
        let program = program_of(word);
        if !spec.matcher.program.contains(&program) {
            continue;
        }
        let args: Vec<String> = words[i + 1..].iter().take(WORD_SCAN_ARGS).map(|w| (*w).to_owned()).collect();
        let mut text = program.clone();
        for arg in &args {
            text.push(' ');
            text.push_str(arg);
        }
        let inner = SimpleCommand { program, program_raw: (*word).to_owned(), args, text, ..SimpleCommand::default() };
        if matcher.matches(&inner) {
            return Some(inner);
        }
    }
    None
}

/// The part of `word` that may be a script of its own: text with a blank
/// in it (`tmux new 'npm install'`), which for an option written with `=`
/// is its value (`--run='npm install'`). One word is a name or a value
/// and not a script: `--registry=npm` starts nothing.
fn script_in(word: &str) -> Option<&str> {
    let text = match word.split_once('=') {
        Some((option, value)) if option.starts_with('-') => value,
        _ => word,
    };
    text.contains(char::is_whitespace).then_some(text)
}

/// How many readings of one word `scripts_in` gives.
const READINGS: usize = 4;

/// The parts of `word` that may be scripts of their own. The first is the
/// reading `script_in` gives; the others are read beside it, never in its
/// place:
///
/// - the value of a name that is not an option, when it has a blank in it
///   (`alias.p=!npm i`, as `git -c` and `git config` take an alias;
///   `X='npm i'`);
/// - text that starts with `!`, without the `!`, blank or not: git runs an
///   alias written so (`alias.p='!npm i'`, `alias.n='!npm'`) through the
///   shell.
fn scripts_in(word: &str) -> [Option<&str>; READINGS] {
    fn bang(text: &str) -> Option<&str> {
        text.strip_prefix('!').filter(|rest| !rest.trim().is_empty())
    }
    let (own, named) = match word.split_once('=') {
        Some((option, value)) if option.starts_with('-') => (value, None),
        Some((name, value)) if !name.is_empty() => (word, Some(value)),
        _ => (word, None),
    };
    [
        script_in(word),
        named.filter(|value| value.contains(char::is_whitespace)),
        bang(own),
        named.and_then(bang),
    ]
}

/// What a rule with `on_opaque: ask` or `deny` may be missing behind a
/// program Ratchet does not read through: `mytool run npm install`, for a
/// rule that denies `npm *`.
///
/// This reads the words of such a command and not a quoted script among
/// them; `evaluate_behind_unknown_scripts` reads both.
pub fn evaluate_behind_unknown(
    plan: &Plan,
    commands: &[SimpleCommand],
    reads_through: &dyn Fn(&str) -> bool,
    program_of: &dyn Fn(&str) -> String,
) -> Vec<Finding> {
    evaluate_behind_unknown_scripts(plan, commands, reads_through, program_of, &|_| ScriptRead {
        commands: Vec::new(),
        complete: true,
    })
}

/// What a rule with `on_opaque: ask` or `deny` may be missing behind a
/// program Ratchet does not read through: `mytool run npm install` and
/// `tmux new 'npm install'`, for a rule that denies `npm *`.
///
/// The list of launchers and shells the lexer follows is finite. For a rule
/// that asks to be strict about what cannot be read, a command counts as
/// unread when the program in front is neither one the lexer follows
/// (`reads_through`) nor one that only takes words (`only_takes_words`),
/// and either
///
/// - its words, from one of them on, are a command the rule matches, or
/// - one of its words is text with a blank in it (for an option written
///   with `=`, its value; see `scripts_in` for the other readings: the
///   value of `name=value`, a git `!` alias), and a command of that text
///   read as a script (`commands_of`, the lexer) is one the rule matches. The words of such
///   a command are not read a second time: a sentence that names the
///   program (`--note 'we moved from npm to pnpm'`) is not a command.
///   Where the lexer could not read the text in full (`ScriptRead::complete`
///   is false: thousands of commands, a quote that does not close, a
///   `case`), the text is read word by word instead, and the rule's
///   program anywhere in it counts.
///
/// `program_of` gives the program a word names
/// (`ratchet_shell::normalize_program`).
///
/// Only the rule's own `on_opaque` counts here, not the strictest of the
/// plan: one strict rule does not make every other rule's program name a
/// reason to stop. A rule with no program (a bare `pattern:`) is matched
/// against the whole text of a command already. At most `BEHIND_WORDS`
/// words and `BEHIND_SCRIPT_BYTES` of quoted text are read per command, and
/// as much again for each reading `scripts_in` adds.
///
/// One finding per rule and command, at `ask` or `enforce` by the rule's
/// `on_opaque`. A plan with no such rule costs one pass over its rules.
pub fn evaluate_behind_unknown_scripts(
    plan: &Plan,
    commands: &[SimpleCommand],
    reads_through: &dyn Fn(&str) -> bool,
    program_of: &dyn Fn(&str) -> String,
    commands_of: &dyn Fn(&str) -> ScriptRead,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let strict: Vec<(&Rule, &ActionSpec, CommandMatcher<'_>)> = plan
        .rules_of(Kind::Action)
        .filter(|r| r.is_supported() && r.level > Level::Shadow && r.on_opaque != crate::types::OpaquePolicy::Allow)
        .filter_map(|r| {
            let spec = r.action()?;
            if spec.matcher.program.is_empty() {
                return None;
            }
            Some((r, spec, CommandMatcher::new(&spec.matcher)?))
        })
        .collect();
    if strict.is_empty() {
        return findings;
    }
    for cmd in commands {
        if only_takes_words(cmd) || reads_through(&cmd.program) {
            continue;
        }
        // The scripts among the words of this command (`scripts_in`), lexed
        // once for every rule and only when a rule gets that far. Each
        // reading has a budget of its own: the first has the one it had in
        // 0.3.0, and no reading takes another's place. The readings of one
        // kind are parts of different words, so a line the lexer reads in
        // full never uses one up.
        let mut scripts: Vec<[Option<ScriptRead>; READINGS]> = Vec::new();
        let mut budgets = [BEHIND_SCRIPT_BYTES; READINGS];
        // Data a program sends is not a script; what git takes as config
        // from its environment is read as its `-c` words are.
        let data = data_words(cmd);
        let config = if cmd.program == "git" { git_env_config(cmd) } else { Vec::new() };
        for (rule, spec, matcher) in &strict {
            // The rule reads this command itself.
            if spec.matcher.program.contains(&cmd.program) {
                continue;
            }
            let mut found = command_in_words(cmd, spec, matcher, program_of);
            if found.is_none() {
                let words = cmd.args.iter().enumerate().take(BEHIND_WORDS).filter(|(i, _)| !data.contains(i));
                let words = words.chain(config.iter().enumerate().map(|(j, w)| (cmd.args.len() + j, w)));
                'words: for (i, word) in words {
                    for (k, script) in scripts_in(word).into_iter().enumerate() {
                        let Some(script) = script else { continue };
                        if scripts.len() <= i {
                            scripts.resize(i + 1, Default::default());
                        }
                        if scripts[i][k].is_none() {
                            if script.len() > budgets[k] {
                                continue;
                            }
                            budgets[k] -= script.len();
                            scripts[i][k] = Some(commands_of(script));
                        }
                        let Some(read) = &scripts[i][k] else { continue };
                        found = read.commands.iter().find(|inner| matcher.matches(inner)).cloned();
                        if found.is_none() && !read.complete {
                            found = command_in_script_words(script, spec, matcher, program_of);
                        }
                        if found.is_some() {
                            break 'words;
                        }
                    }
                }
            }
            if let Some(inner) = found {
                findings.push(behind_unknown_finding(rule, cmd, &inner));
            }
        }
    }
    crate::types::sort_findings(&mut findings);
    findings
}

/// The command a rule matches among the words of `cmd`, from one of them
/// on: `npm install` in `mytool run npm install`.
fn command_in_words(
    cmd: &SimpleCommand,
    spec: &ActionSpec,
    matcher: &CommandMatcher<'_>,
    program_of: &dyn Fn(&str) -> String,
) -> Option<SimpleCommand> {
    for (i, word) in cmd.args.iter().enumerate().take(BEHIND_WORDS) {
        let program = program_of(word);
        if !spec.matcher.program.contains(&program) {
            continue;
        }
        let args = cmd.args[i + 1..].to_vec();
        let mut text = program.clone();
        for arg in &args {
            text.push(' ');
            text.push_str(arg);
        }
        let inner = SimpleCommand {
            program,
            program_raw: word.clone(),
            args,
            env: cmd.env.clone(),
            text,
            depth: cmd.depth,
            ..SimpleCommand::default()
        };
        if matcher.matches(&inner) {
            return Some(inner);
        }
    }
    None
}

/// The start of a command, for a message that has to say more after it.
fn clipped(text: &str) -> Cow<'_, str> {
    const MAX: usize = 80;
    if text.len() <= MAX {
        return Cow::Borrowed(text);
    }
    let mut end = MAX;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Cow::Owned(format!("{}…", &text[..end]))
}

fn behind_unknown_finding(rule: &Rule, outer: &SimpleCommand, inner: &SimpleCommand) -> Finding {
    let (level, policy) = match rule.on_opaque {
        crate::types::OpaquePolicy::Deny => (Level::Enforce, "deny"),
        _ => (Level::Ask, "ask"),
    };
    Finding {
        rule_id: rule.id.clone(),
        kind: Kind::Action,
        level,
        message: format!(
            "`{}` may run `{}`, which this rule is about. Ratchet does not read through `{}`, and the rule sets `on_opaque: {policy}`.",
            clipped(&outer.text),
            clipped(&inner.text),
            outer.program
        ),
        fix: None,
        source: rule.from.source.clone(),
        source_line: rule.from.line,
        quote: rule.from.quote.clone(),
        path: None,
        line: None,
        observed: Some(format!("opaque:{}", outer.text)),
        heuristic: false,
        hidden_write: false,
    }
}

/// Evaluates every supported action command rule (all levels, shadow
/// included) against the simple commands of one Bash call.
///
/// One finding per (rule, matching simple command). `Finding::observed` is
/// the command's `text`; `message` and `fix` are rendered with `{{program}}`,
/// `{{args}}`, `{{command}}` (fix from `rule.fix`, else `suggest[program]`,
/// else `suggest["*"]`). The result is sorted with `sort_findings`.
/// A rule whose regex or glob fails to compile is skipped (never a panic).
pub fn evaluate_command(plan: &Plan, commands: &[SimpleCommand]) -> Vec<Finding> {
    let mut findings = Vec::new();
    if commands.is_empty() {
        return findings;
    }
    for rule in plan.rules_of(Kind::Action) {
        let Some(spec) = rule.action() else { continue };
        let Some(matcher) = CommandMatcher::new(&spec.matcher) else { continue };
        for cmd in commands.iter().filter(|c| matcher.matches(c)) {
            findings.push(command_finding(rule, spec, cmd));
        }
    }
    crate::types::sort_findings(&mut findings);
    findings
}

/// How far into a command its file has to stand to be seen in a message,
/// where a long command is cut. In bytes.
const SHOWN_BYTES: usize = 100;

/// True when the text of `cmd` shows that it writes `target`: near its start
/// a word is that path, alone or as the value of an option (`of=x`, `-ox`).
/// `cat drafts/x > x` names another file. O(the first `SHOWN_BYTES`).
fn shows_target(cmd: &SimpleCommand, target: &str) -> bool {
    let mut end = cmd.program.len();
    cmd.args.iter().any(|arg| {
        end += 1 + arg.len();
        end <= SHOWN_BYTES
            && arg.strip_suffix(target).is_some_and(|option| {
                option.is_empty() || option == "./" || option.ends_with('=') || (option.starts_with('-') && !option.contains('/'))
            })
    })
}

/// How many write targets of a command 0.3.0 kept (and resolved through
/// symlinks); it dropped the rest. Every target is now kept and resolved,
/// within the budget of the caller's resolver. `ratchet-shell` still
/// counts to this many where 0.3.0 did: a redirect after a group whose last
/// command has this many targets goes on a command of its own, and a path
/// named through a variable past it makes the line opaque.
pub const RESOLVED_WRITE_TARGETS: usize = 64;

/// At most this many findings of one rule for one command. One is enough
/// to stop the call; the bound keeps a command that names thousands of
/// protected files from copying its text into each of thousands of
/// findings.
pub const MAX_WRITE_FINDINGS: usize = 64;

/// Evaluates every supported unconditional `when: write` rule against the
/// `write_targets` extracted from Bash `commands` by `ratchet-shell`.
///
/// `normalize_path` turns each raw shell target into its repo-relative paths:
/// as typed and as resolved through symlinks (`paths::Resolver::targets`),
/// empty if outside the repo. It is asked about every target of every
/// command; what bounds the work is the caller's resolver, which judges
/// paths as typed once its budget is spent. A rule reports one finding per
/// target, at most [`MAX_WRITE_FINDINGS`] for one command.
/// Zero-alloc on commands that have no `write_targets`.
pub fn evaluate_command_writes(
    plan: &Plan,
    commands: &[SimpleCommand],
    normalize_path: impl Fn(&str) -> Vec<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if commands.is_empty() || !commands.iter().any(|c| !c.write_targets.is_empty()) {
        return findings;
    }
    let write_rules: Vec<(&Rule, &ActionSpec, WriteMatcher)> = plan
        .rules_of(Kind::Action)
        .filter_map(|rule| {
            let spec = rule.action()?;
            if !spec.matcher.is_path_write() || spec.matcher.content_pattern.is_some() {
                return None;
            }
            let matcher = WriteMatcher::new(rule, spec)?;
            Some((rule, spec, matcher))
        })
        .collect();
    if write_rules.is_empty() {
        return findings;
    }
    // How many findings each rule has in the command at hand.
    let mut hits: Vec<usize> = vec![0; write_rules.len()];
    for cmd in commands {
        hits.fill(0);
        let mut placed: Vec<String> = Vec::new();
        let trees: BTreeSet<&str> = cmd.write_trees.iter().map(String::as_str).collect();
        for raw_target in &cmd.write_targets {
            let tree = trees.contains(raw_target.as_str());
            let mut seen_rules: Vec<usize> = Vec::new();
            // The target as it reads from each directory the command may
            // run in (`cd sub && rm x` removes `sub/x`), then as the
            // caller resolves it.
            placed.clear();
            cmd.each_place(raw_target, |p| placed.extend(normalize_path(p)));
            for rel_owned in &placed {
                let rel = crate::action::normalize_path(rel_owned);
                let prog = if cmd.program.is_empty() { "Bash" } else { cmd.program.as_str() };
                for (i, (rule, spec, matcher)) in write_rules.iter().enumerate() {
                    if hits[i] >= MAX_WRITE_FINDINGS || seen_rules.contains(&i) {
                        continue;
                    }
                    if !(matcher.matches(rel) || (tree && matcher.reaches(rule, spec, rel))) {
                        continue;
                    }
                    seen_rules.push(i);
                    hits[i] += 1;
                    let observed = if cmd.text.is_empty() { format!("> {rel}") } else { cmd.text.clone() };
                    let mut vars: BTreeMap<&str, String> = BTreeMap::new();
                    vars.insert("file", rel.to_owned());
                    vars.insert("program", prog.to_owned());
                    vars.insert("args", rel.to_owned());
                    vars.insert("command", observed.clone());
                    let mut f = finding(rule, spec, &vars, Some(prog), None);
                    f.path = Some(rel.to_owned());
                    f.observed = Some(observed);
                    f.hidden_write = !cmd.text.is_empty() && !shows_target(cmd, raw_target);
                    findings.push(f);
                }
            }
        }
        // After `cd "$DIR"` a relative target is somewhere the line does
        // not say. A rule that sets `on_opaque` is asked about it; the
        // others judged it from the starting directory above, as a guess.
        if cmd.write_targets.iter().any(|t| cmd.place_unknown_for(t)) {
            for (i, (rule, _, _)) in write_rules.iter().enumerate() {
                let strict = rule.is_supported()
                    && rule.level > Level::Shadow
                    && rule.on_opaque != crate::types::OpaquePolicy::Allow;
                if strict && hits[i] == 0 {
                    findings.push(unknown_dir_finding(rule, cmd));
                }
            }
        }
    }
    crate::types::sort_findings(&mut findings);
    findings
}

fn unknown_dir_finding(rule: &Rule, cmd: &SimpleCommand) -> Finding {
    let (level, policy) = match rule.on_opaque {
        crate::types::OpaquePolicy::Deny => (Level::Enforce, "deny"),
        _ => (Level::Ask, "ask"),
    };
    let text = if cmd.text.is_empty() { cmd.write_targets.join(" ") } else { cmd.text.clone() };
    Finding {
        rule_id: rule.id.clone(),
        kind: Kind::Action,
        level,
        message: format!(
            "`{}` writes a file in a directory Ratchet could not follow the line to (a `cd` to a variable, `cd -`, `popd`), so it may be one this rule is about, and the rule sets `on_opaque: {policy}`. Name the file by its path from the repository root.",
            clipped(&text),
        ),
        fix: None,
        source: rule.from.source.clone(),
        source_line: rule.from.line,
        quote: rule.from.quote.clone(),
        path: None,
        line: None,
        observed: Some(format!("opaque:{text}")),
        heuristic: false,
        hidden_write: false,
    }
}

/// Evaluates every supported unconditional action path-write rule against one
/// write-tool call. `path` is repo-relative with `/` separators. `Finding::path`
/// is the path, `observed` is `"<tool> <path>"`, `{{file}}` is available to the
/// templates. Sorted with `sort_findings`.
///
/// Write rules with a `content_pattern` are skipped here and checked by
/// [`evaluate_write_content`]. `tool` must be one of `WRITE_TOOLS`.
pub fn evaluate_write(plan: &Plan, tool: &str, path: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !WRITE_TOOLS.contains(&tool) {
        return findings;
    }
    let path = normalize_path(path);
    for rule in plan.rules_of(Kind::Action) {
        let Some(spec) = rule.action() else { continue };
        if spec.matcher.content_pattern.is_some() {
            continue;
        }
        let Some(matcher) = WriteMatcher::new(rule, spec) else { continue };
        if !matcher.matches(path) {
            continue;
        }
        findings.push(write_finding(rule, spec, tool, path));
    }
    crate::types::sort_findings(&mut findings);
    findings
}

/// Evaluates every supported `when: write` rule that has a `content_pattern`
/// against the content about to be written to `rel_path`.
pub fn evaluate_write_content(plan: &Plan, tool: &str, rel_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !WRITE_TOOLS.contains(&tool) || content.is_empty() {
        return findings;
    }
    let rel_path = normalize_path(rel_path);
    for rule in plan.rules_of(Kind::Action) {
        let Some(spec) = rule.action() else { continue };
        let Some(raw_pat) = spec.matcher.content_pattern.as_deref() else { continue };
        let Some(matcher) = WriteMatcher::new(rule, spec) else { continue };
        if !matcher.matches(rel_path) {
            continue;
        }
        if extract_required_literals(raw_pat).is_some_and(|lits| no_literal_in(&lits, content)) {
            continue;
        }
        let Some(found) = Pattern::new().find(raw_pat, content) else { continue };
        let line_num = u32::try_from(content[..found.start].bytes().filter(|&b| b == b'\n').count() + 1)
            .unwrap_or(u32::MAX);
        let observed = format!("{tool} {rel_path}");
        let mut vars: BTreeMap<&str, String> = BTreeMap::new();
        vars.insert("file", rel_path.to_owned());
        vars.insert("line", line_num.to_string());
        vars.insert("program", tool.to_owned());
        vars.insert("args", rel_path.to_owned());
        vars.insert("command", observed.clone());
        let mut f = finding(rule, spec, &vars, Some(tool), None);
        f.path = Some(rel_path.to_owned());
        f.line = Some(line_num);
        f.observed = Some(observed);
        findings.push(f);
    }
    crate::types::sort_findings(&mut findings);
    findings
}

/// The `(subject, tool kind)` a one-shot approval is stored and looked up
/// under for `finding`, raised by a call of `tool_kind` (`"bash"`, `"write"`,
/// `"read"`, `"tool"`). The hook and `ratchet approve <command>` both use
/// this, so what is approved is what will be asked for.
///
/// A finding with a path is keyed by the path. Raised from a shell command,
/// it is a `"write"` or a `"read"` according to its rule, so approving a
/// write of `.env` does not approve `cat .env`, or the reverse.
pub fn approval_key<'a>(plan: &Plan, finding: &'a Finding, tool_kind: &'static str) -> (&'a str, &'static str) {
    let subject = finding.path.as_deref().or(finding.observed.as_deref()).unwrap_or("");
    let kind = if tool_kind == "bash" && finding.path.is_some() {
        let reads = plan.rule(&finding.rule_id).and_then(Rule::action).is_some_and(|a| a.matcher.is_path_read());
        if reads {
            "read"
        } else {
            "write"
        }
    } else {
        tool_kind
    };
    (subject, kind)
}

/// The tool kind an approval of a call blocked by rule `rule_id` is stored
/// under (see `approval_key`): `"read"`, `"write"`, `"tool"` or `"bash"`.
/// `None` for a rule that is not an action rule of this plan.
pub fn approval_kind_of_rule(plan: &Plan, rule_id: &str) -> Option<&'static str> {
    if rule_id == "opaque-command" {
        return Some("bash");
    }
    let rule = plan.rule(rule_id)?;
    // A finish rule stops a command only through its `before`.
    if rule.freshness().is_some_and(|spec| !spec.before.is_empty()) {
        return Some("bash");
    }
    let m = &rule.action()?.matcher;
    Some(if m.is_path_read() {
        "read"
    } else if m.is_path_write() {
        "write"
    } else if m.is_tool_match() {
        "tool"
    } else {
        "bash"
    })
}

/// Programs whose file arguments are read and shown: the ordinary ways an
/// agent looks at a file from its shell. Not a complete list of programs
/// that can read a file: an interpreter (`python -c`), `git show`, a
/// recursive search over a directory, or any tool not named here is not
/// followed.
const SHELL_READERS: &[&str] = &[
    "cat", "tac", "nl", "head", "tail", "less", "more", "bat", "batcat", "grep", "egrep", "fgrep", "rg", "ag", "ack", "sed",
    "awk", "gawk", "cut", "sort", "uniq", "wc", "strings", "xxd", "od", "hexdump", "base64", "base32", "diff", "cmp", "comm",
    "paste", "jq", "yq", "source", ".", "cp", "scp", "rsync", "dd",
];

/// How a reader program's arguments divide into flags, flag values, an
/// expression and files.
#[derive(Default, Clone, Copy)]
struct ReaderArgs {
    /// Short flags that take a value (`-A 5`, `-A5`).
    value_shorts: &'static str,
    /// Long flags that take the next word as their value.
    value_longs: &'static [&'static str],
    /// Long flags that take the next two words (`jq --arg name value`).
    two_value_longs: &'static [&'static str],
    /// Flags whose (last) value is a file the program reads
    /// (`grep -f patterns.txt`, `jq --slurpfile name file`).
    file_shorts: &'static str,
    file_longs: &'static [&'static str],
    /// Flags that carry the expression; without one the first plain
    /// argument is it (`grep .env README.md`, `jq .env file.json`).
    expression_shorts: &'static str,
    expression_longs: &'static [&'static str],
    /// Long flags without a value that are the start of one above: written
    /// in full, they are themselves (`grep --binary`, not `--binary-files`).
    bare_longs: &'static [&'static str],
    first_plain_is_expression: bool,
    /// `cp -t DIR SRC...`: with it, every plain argument is a source.
    target_dir_short: Option<char>,
    target_dir_long: Option<&'static str>,
    /// Without a target-directory flag, the last plain argument is the
    /// destination.
    last_plain_is_destination: bool,
}

fn reader_args(program: &str) -> ReaderArgs {
    const GREP: ReaderArgs = ReaderArgs {
        value_shorts: "efmABCdD",
        value_longs: &[
            "--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context", "--include", "--exclude",
            "--exclude-dir", "--exclude-from", "--label", "--binary-files", "--devices", "--directories",
        ],
        two_value_longs: &[],
        file_shorts: "f",
        file_longs: &["--file", "--exclude-from"],
        expression_shorts: "ef",
        expression_longs: &["--regexp", "--file"],
        bare_longs: &["--binary"],
        first_plain_is_expression: true,
        target_dir_short: None,
        target_dir_long: None,
        last_plain_is_destination: false,
    };
    match program {
        "grep" | "egrep" | "fgrep" => GREP,
        "rg" => ReaderArgs {
            value_shorts: "efgtTmABCjMrEd",
            value_longs: &[
                "--regexp", "--file", "--glob", "--iglob", "--type", "--type-not", "--type-add", "--max-count", "--after-context",
                "--before-context", "--context", "--threads", "--max-columns", "--replace", "--encoding", "--max-depth",
                "--max-filesize", "--sort", "--sortr", "--color", "--colors", "--pre", "--pre-glob", "--ignore-file", "--engine",
                "--path-separator", "--field-match-separator", "--context-separator",
            ],
            file_longs: &["--file", "--ignore-file"],
            ..GREP
        },
        "ag" | "ack" => ReaderArgs {
            value_shorts: "GmABC",
            value_longs: &["--ignore", "--ignore-dir", "--depth", "--max-count", "--after", "--before", "--context", "--file-search-regex", "--type"],
            file_shorts: "",
            file_longs: &[],
            expression_shorts: "",
            expression_longs: &[],
            ..GREP
        },
        "sed" => ReaderArgs {
            value_shorts: "efl",
            value_longs: &["--expression", "--file", "--line-length"],
            file_longs: &["--file"],
            expression_longs: &["--expression", "--file"],
            ..GREP
        },
        "awk" | "gawk" => ReaderArgs {
            value_shorts: "fvFiE",
            value_longs: &["--file", "--assign", "--field-separator", "--include", "--exec"],
            file_shorts: "fiE",
            file_longs: &["--file", "--include", "--exec"],
            expression_shorts: "fE",
            expression_longs: &["--file", "--exec"],
            ..GREP
        },
        "jq" | "yq" => ReaderArgs {
            value_shorts: "fL",
            value_longs: &["--from-file", "--indent"],
            two_value_longs: &["--arg", "--argjson", "--slurpfile", "--rawfile"],
            file_longs: &["--from-file", "--slurpfile", "--rawfile"],
            expression_shorts: "f",
            expression_longs: &["--from-file"],
            ..GREP
        },
        "cp" => ReaderArgs {
            value_shorts: "tS",
            value_longs: &["--target-directory", "--suffix"],
            target_dir_short: Some('t'),
            target_dir_long: Some("--target-directory"),
            last_plain_is_destination: true,
            ..ReaderArgs::default()
        },
        "rsync" => ReaderArgs {
            value_shorts: "efBTM",
            value_longs: &[
                "--exclude", "--include", "--exclude-from", "--include-from", "--files-from", "--filter", "--rsh", "--rsync-path",
                "--port", "--log-file", "--password-file", "--bwlimit", "--timeout", "--contimeout", "--max-size", "--min-size",
                "--temp-dir", "--backup-dir", "--suffix", "--compare-dest", "--copy-dest", "--link-dest", "--chmod", "--chown",
                "--out-format", "--partial-dir", "--block-size", "--info", "--debug", "--remote-option",
            ],
            file_longs: &["--exclude-from", "--include-from", "--files-from", "--password-file"],
            last_plain_is_destination: true,
            ..ReaderArgs::default()
        },
        "scp" => ReaderArgs { value_shorts: "ciFJloPSD", last_plain_is_destination: true, ..ReaderArgs::default() },
        // `-o FILE` is where the result goes, not something read.
        "sort" => ReaderArgs {
            value_shorts: "okStT",
            value_longs: &["--output", "--key", "--field-separator", "--temporary-directory", "--buffer-size", "--parallel", "--batch-size", "--files0-from"],
            file_longs: &["--files0-from"],
            ..ReaderArgs::default()
        },
        // Everything else: every plain argument is a candidate file. A number
        // after `-n` or a separator after `-d` names no protected file.
        _ => ReaderArgs::default(),
    }
}

/// Programs that take any start of a long option which no other option has
/// (GNU getopt): `sed --expr=p` is `sed --expression=p`.
const ABBREVIATING_READERS: &[&str] = &["awk", "cp", "egrep", "fgrep", "gawk", "grep", "sed", "sort"];

impl ReaderArgs {
    /// The full name of the long option `name`, when it is written as the
    /// start of exactly one that this table knows.
    fn full_name<'a>(&self, program: &str, name: &'a str) -> &'a str {
        let known = || {
            [self.value_longs, self.two_value_longs, self.file_longs, self.expression_longs, self.bare_longs]
                .into_iter()
                .flatten()
                .copied()
                .chain(self.target_dir_long)
        };
        if name.len() < 3 || !ABBREVIATING_READERS.contains(&program) || known().any(|long| long == name) {
            return name;
        }
        let mut full: Option<&'static str> = None;
        for long in known().filter(|long| long.starts_with(name)) {
            if full.is_some_and(|other| other != long) {
                return name;
            }
            full = Some(long);
        }
        full.unwrap_or(name)
    }
}

/// Most candidate files taken from one command: more than a command line
/// of the lexer's maximum length can hold, so nothing is cut off here. What
/// bounds the work is the caller's path budget, which reports a line it
/// could not finish.
const MAX_READ_TARGETS: usize = 32_768;

/// The files a shell command reads, as written: `< file` sources and, for
/// the programs in `SHELL_READERS`, their file arguments. A search pattern,
/// a script or a filter is not a file, and neither is the value of a flag
/// unless that flag names a file to read (`grep -f patterns.txt`). For `cp`,
/// `scp` and `rsync` the destination is left out; for `dd` only `if=` counts.
/// Then `SimpleCommand::bound_reads`: the files those arguments name
/// through the line's variables.
pub fn shell_read_targets(cmd: &SimpleCommand) -> Vec<String> {
    let program = cmd.program.as_str();
    let mut out: Vec<String> = cmd.input_files.clone();
    let mut seen: BTreeSet<String> = out.iter().cloned().collect();
    let mut push = |raw: &str| {
        if !raw.is_empty() && raw != "-" && out.len() < MAX_READ_TARGETS && seen.insert(raw.to_owned()) {
            out.push(raw.to_owned());
        }
    };
    if program.eq_ignore_ascii_case("get-content") {
        let mut explicit_path = false;
        let mut positionals: Vec<&str> = Vec::new();
        let mut i = 0;
        while i < cmd.args.len() {
            let arg = cmd.args[i].as_str();
            if arg == "--" {
                positionals.extend(cmd.args[i + 1..].iter().map(String::as_str));
                break;
            }
            if let Some(rest) = arg.strip_prefix('-') {
                let (flag, attached) = match rest.split_once(':') {
                    Some((f, v)) => (f, Some(v)),
                    None => (rest, None),
                };
                if flag.eq_ignore_ascii_case("path") || flag.eq_ignore_ascii_case("literalpath") {
                    explicit_path = true;
                    if let Some(val) = attached {
                        push(val);
                    } else if let Some(val) = cmd.args.get(i + 1) {
                        push(val);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                let takes_val = attached.is_none()
                    && (flag.eq_ignore_ascii_case("readcount")
                        || flag.eq_ignore_ascii_case("totalcount")
                        || flag.eq_ignore_ascii_case("head")
                        || flag.eq_ignore_ascii_case("first")
                        || flag.eq_ignore_ascii_case("tail")
                        || flag.eq_ignore_ascii_case("last")
                        || flag.eq_ignore_ascii_case("delimiter")
                        || flag.eq_ignore_ascii_case("encoding")
                        || flag.eq_ignore_ascii_case("filter")
                        || flag.eq_ignore_ascii_case("include")
                        || flag.eq_ignore_ascii_case("exclude")
                        || flag.eq_ignore_ascii_case("credential")
                        || flag.eq_ignore_ascii_case("stream"));
                i += if takes_val { 2 } else { 1 };
                continue;
            }
            positionals.push(arg);
            i += 1;
        }
        if !explicit_path {
            for p in positionals {
                push(p);
            }
        }
        for p in &cmd.bound_reads {
            push(p);
        }
        return out;
    }
    if !SHELL_READERS.contains(&program) {
        return out;
    }
    if program == "dd" {
        for arg in &cmd.args {
            if let Some(path) = arg.strip_prefix("if=") {
                push(path);
            }
        }
        for p in &cmd.bound_reads {
            push(p);
        }
        return out;
    }
    let spec = reader_args(program);
    let mut plain: Vec<&str> = Vec::new();
    let mut files: Vec<&str> = Vec::new();
    let mut has_expression_flag = false;
    let mut has_target_dir = false;
    let mut literal = false;
    let mut i = 0;
    while i < cmd.args.len() {
        let arg = cmd.args[i].as_str();
        i += 1;
        if literal || arg.len() < 2 || !arg.starts_with('-') {
            plain.push(arg);
            continue;
        }
        if arg == "--" {
            literal = true;
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v)),
                None => (arg.to_owned(), None),
            };
            let name = spec.full_name(program, &name);
            has_expression_flag |= spec.expression_longs.contains(&name);
            has_target_dir |= spec.target_dir_long == Some(name);
            let is_file = spec.file_longs.contains(&name);
            if spec.two_value_longs.contains(&name) {
                // name, then value: only the value can be a file.
                if let Some(value) = cmd.args.get(i + 1) {
                    if is_file {
                        files.push(value);
                    }
                }
                i += 2;
            } else if let Some(value) = inline {
                if is_file {
                    files.push(value);
                }
            } else if spec.value_longs.contains(&name) {
                if let Some(value) = cmd.args.get(i) {
                    if is_file {
                        files.push(value);
                    }
                }
                i += 1;
            }
            continue;
        }
        // A cluster of short flags; the first one that takes a value ends it.
        let cluster = &arg[1..];
        for (at, c) in cluster.char_indices() {
            has_expression_flag |= spec.expression_shorts.contains(c);
            has_target_dir |= spec.target_dir_short == Some(c);
            if spec.value_shorts.contains(c) {
                let attached = &cluster[at + c.len_utf8()..];
                let value = if attached.is_empty() {
                    let next = cmd.args.get(i).map(String::as_str);
                    i += 1;
                    next
                } else {
                    Some(attached)
                };
                if let (true, Some(value)) = (spec.file_shorts.contains(c), value) {
                    files.push(value);
                }
                break;
            }
        }
    }
    // `yq eval <expression> file` (and `e`, `eval-all`, `ea`): the word
    // before the expression is a subcommand.
    if program == "yq" && matches!(plain.first(), Some(&("eval" | "e" | "eval-all" | "ea"))) {
        plain.remove(0);
    }
    if spec.first_plain_is_expression && !has_expression_flag && !plain.is_empty() {
        plain.remove(0);
    }
    if spec.last_plain_is_destination && !has_target_dir && plain.len() > 1 {
        plain.pop();
    }
    for f in files.into_iter().chain(plain) {
        push(f);
    }
    for p in &cmd.bound_reads {
        push(p);
    }
    out
}

/// Evaluates every supported `when: read` rule against the files the Bash
/// `commands` read (`shell_read_targets`).
///
/// `normalize_path` turns each raw shell argument into its repo-relative
/// paths: as typed and as resolved through symlinks
/// (`paths::repo_relative_targets`), empty if outside the repo. The path is
/// read from the directory the command line starts in: an earlier `cd` on
/// the line is not followed, and the shell's own expansions (`*`, `{a,b}`)
/// are judged as the text they are. A rule reports one finding per argument.
/// Call only when the plan has a read rule.
pub fn evaluate_command_reads(
    plan: &Plan,
    commands: &[SimpleCommand],
    normalize_path: impl Fn(&str) -> Vec<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let read_rules: Vec<(&Rule, &ActionSpec, ReadMatcher)> = plan
        .rules_of(Kind::Action)
        .filter_map(|rule| {
            let spec = rule.action()?;
            let matcher = ReadMatcher::new(rule, spec)?;
            Some((rule, spec, matcher))
        })
        .collect();
    if read_rules.is_empty() {
        return findings;
    }
    for cmd in commands {
        for raw in shell_read_targets(cmd) {
            let mut seen_rules: Vec<&str> = Vec::new();
            // As it reads from each directory the command may run in:
            // `cd config && cat .env` reads `config/.env`.
            let mut placed: Vec<String> = Vec::new();
            cmd.each_place(&raw, |p| placed.extend(normalize_path(p)));
            for rel_owned in placed {
                let rel = crate::action::normalize_path(&rel_owned);
                for (rule, spec, matcher) in &read_rules {
                    if seen_rules.contains(&rule.id.as_str()) || !matcher.matches(rel) {
                        continue;
                    }
                    seen_rules.push(rule.id.as_str());
                    let prog = if cmd.program.is_empty() { "Bash" } else { cmd.program.as_str() };
                    let observed = if cmd.text.is_empty() { format!("< {rel}") } else { cmd.text.clone() };
                    let mut vars: BTreeMap<&str, String> = BTreeMap::new();
                    vars.insert("file", rel.to_owned());
                    vars.insert("program", prog.to_owned());
                    vars.insert("args", rel.to_owned());
                    vars.insert("command", observed.clone());
                    let mut f = finding(rule, spec, &vars, Some(prog), None);
                    f.path = Some(rel.to_owned());
                    f.observed = Some(observed);
                    findings.push(f);
                }
            }
        }
    }
    crate::types::sort_findings(&mut findings);
    findings
}

/// Evaluates every supported action path-read rule (`when: read`) against one
/// read-tool call (`tool` in `READ_TOOLS` or `SEARCH_TOOLS`, `rel_path`
/// repo-relative).
pub fn evaluate_read(plan: &Plan, tool: &str, rel_path: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !READ_TOOLS.contains(&tool) && !SEARCH_TOOLS.contains(&tool) {
        return findings;
    }
    let rel_path = normalize_path(rel_path);
    for rule in plan.rules_of(Kind::Action) {
        let Some(spec) = rule.action() else { continue };
        let Some(matcher) = ReadMatcher::new(rule, spec) else { continue };
        if !matcher.matches(rel_path) {
            continue;
        }
        findings.push(read_finding(rule, spec, tool, rel_path));
    }
    crate::types::sort_findings(&mut findings);
    findings
}

/// Evaluates every supported action tool rule (`when: tool`) against an MCP
/// or generic tool call (`tool_name` matched against `match.tool` globs, plus
/// optional `match.pattern` regex against `raw_args_json`).
pub fn evaluate_tool(plan: &Plan, tool_name: &str, raw_args_json: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if tool_name.is_empty() {
        return findings;
    }
    for rule in plan.rules_of(Kind::Action) {
        let Some(spec) = rule.action() else { continue };
        let Some(matcher) = ToolMatcher::new(&spec.matcher) else { continue };
        if !matcher.matches(tool_name, raw_args_json) {
            continue;
        }
        findings.push(tool_finding(rule, spec, tool_name, raw_args_json));
    }
    crate::types::sort_findings(&mut findings);
    findings
}

/// The first glob of a path-read rule's `match.read` that matches `path`
/// (after `scope`), if any.
pub fn first_read_glob<'a>(rule: &'a Rule, path: &str) -> Option<&'a str> {
    if !rule_matches_read(rule, path) {
        return None;
    }
    let path = normalize_path(path);
    let spec = rule.action()?;
    spec.matcher.read.iter().find(|g| glob(g).is_some_and(|m| m.is_match(path))).map(String::as_str)
}

/// The first glob of a path-write rule's `match.write` that matches `path`
/// (after `scope`), if any. With one handler per glob, the handler of this
/// glob is the one that reports the rule.
pub fn first_write_glob<'a>(rule: &'a Rule, path: &str) -> Option<&'a str> {
    if !rule_matches_write(rule, path) {
        return None;
    }
    let path = normalize_path(path);
    let spec = rule.action()?;
    spec.matcher.write.iter().find(|g| glob(g).is_some_and(|m| m.is_match(path))).map(String::as_str)
}

/// Turns the findings of one call into the PreToolUse decision.
///
/// - any `enforce` finding: `Deny` with `render::render_deny_all` of all of
///   them, in the total order;
/// - else `warn` findings whose rule id is not in `already_warned`:
///   `Warn` with one `render::render_warn_line` per rule;
/// - else `Allow`. Shadow findings never affect the decision.
pub fn decide_action(findings: &[Finding], already_warned: &BTreeSet<String>) -> Decision {
    decide_command_action(findings, already_warned, &[])
}

/// `decide_action` for a Bash call: the `enforce` findings are reported in
/// the order their commands appear in `commands`, so the deny starts with
/// the first forbidden command and names the others on one line.
pub fn decide_command_action(
    findings: &[Finding],
    already_warned: &BTreeSet<String>,
    commands: &[SimpleCommand],
) -> Decision {
    let position = |f: &Finding| {
        f.observed
            .as_deref()
            .and_then(|o| commands.iter().position(|c| c.text == o))
            .unwrap_or(usize::MAX)
    };
    let mut enforce: Vec<&Finding> = findings.iter().filter(|f| f.level == Level::Enforce).collect();
    enforce.sort_unstable_by(|a, b| (position(a), a.sort_key()).cmp(&(position(b), b.sort_key())));
    enforce.dedup_by(|b, a| a.rule_id == b.rule_id && a.observed == b.observed && a.path == b.path);
    if !enforce.is_empty() {
        return Decision::Deny { reason: render::render_deny_all(&enforce) };
    }
    let mut ask: Vec<&Finding> = findings.iter().filter(|f| f.level == Level::Ask).collect();
    ask.sort_unstable_by(|a, b| (position(a), a.sort_key()).cmp(&(position(b), b.sort_key())));
    ask.dedup_by(|b, a| a.rule_id == b.rule_id && a.observed == b.observed && a.path == b.path);
    if !ask.is_empty() {
        return Decision::Ask { reason: render::render_ask_all(&ask) };
    }
    // One line per rule: the first finding of each rule in the total order.
    let mut per_rule: BTreeMap<&str, &Finding> = BTreeMap::new();
    for f in findings.iter().filter(|f| f.level == Level::Warn && !already_warned.contains(&f.rule_id)) {
        let slot = per_rule.entry(f.rule_id.as_str()).or_insert(f);
        if f.sort_key() < slot.sort_key() {
            *slot = f;
        }
    }
    if per_rule.is_empty() {
        return Decision::Allow;
    }
    Decision::Warn { lines: per_rule.values().map(|f| render::render_warn_line(f)).collect() }
}

/// The `PreToolUse` handlers the hooks block needs for this plan, sorted and
/// deduplicated.
///
/// Whenever the plan has any valid command action rule, a single unfiltered
/// `Bash` handler (`if_filter: None`) is emitted — matching `PostToolUse` and
/// eliminating compound (`cd && npm`), env-prefixed (`HUSKY=0 git`), piped,
/// subshell, and multi-line bypasses.
///
/// Path-write rules emit one unfiltered handler (`if_filter: None`) per write
/// tool. A harness `if` filter such as `Edit(**/.env*)` compares the glob with
/// the path the agent typed, so a write that reaches a protected file through
/// a symlinked directory or any other alias never started the hook. The hook
/// has to see every write and resolve the path itself
/// (`paths::repo_relative_targets`). `is_async` is true only when every rule
/// sharing the handler is `shadow`. `timeout_secs` is 1.
///
/// Whenever any supported rule of any kind is `ask` or `enforce`, a sync
/// `Bash` handler is emitted even if the plan has no command rule, so the
/// hook can refuse the agent running `ratchet approve`, `off`, `wrong`,
/// `demote`, `uninstall` or `git-hook uninstall` itself. Without it a plan
/// with only finish or commit rules had no `Bash` pre-hook, and the agent
/// could mute the rule that was holding it.
///
/// When a tool has a handler with no `if`, its filtered handlers are dropped
/// (the unfiltered one already sees every call), so a tool never has both.
pub fn pre_tool_use_handlers(plan: &Plan) -> Vec<HandlerSpec> {
    // Some(tool) or None (wildcard tool matcher) -> (pattern or None for "every call") -> every rule is shadow
    let mut by_tool: BTreeMap<Option<&'static str>, BTreeMap<Option<String>, bool>> = BTreeMap::new();
    let mut add = |tool: Option<&'static str>, filter: Option<String>, shadow: bool| {
        let all_shadow = by_tool.entry(tool).or_default().entry(filter).or_insert(true);
        *all_shadow &= shadow;
    };
    let mut gated = false;
    for rule in plan.rules_of(Kind::Action) {
        let Some(spec) = rule.action() else { continue };
        let shadow = rule.level == Level::Shadow;
        let m = &spec.matcher;
        if m.is_path_write() {
            if WriteMatcher::new(rule, spec).is_none() {
                continue;
            }
            if let Some(pat) = &m.content_pattern {
                if !pattern::usable(pat) {
                    continue;
                }
            }
            // Never filtered by glob: the filter sees the typed path, not
            // the file it resolves to.
            for tool in WRITE_TOOLS {
                add(Some(tool), None, shadow);
            }
        } else if m.is_path_read() {
            if ReadMatcher::new(rule, spec).is_none() {
                continue;
            }
            // Unfiltered for the same reason: a read through a symlink
            // names the link, not the protected file. A search names the
            // file it reads in its `path`.
            add(Some("Read"), None, shadow);
            for tool in SEARCH_TOOLS {
                add(Some(tool), None, shadow);
            }
            // `cat .env` is a read too: the shell hook has to run at every
            // level, so that a shadow rule records it.
            add(Some("Bash"), None, shadow);
        } else if m.is_tool_match() {
            if !ToolMatcher::validate(m) {
                continue;
            }
            add(None, None, shadow);
        } else if CommandMatcher::validate(m) {
            add(Some("Bash"), None, shadow);
        } else {
            continue;
        }
        gated |= matches!(rule.level, Level::Ask | Level::Enforce);
    }
    // A finish rule that also stops a command (`before: git commit`).
    for rule in plan.rules_of(Kind::Freshness) {
        if rule.freshness().is_some_and(|spec| !spec.before.is_empty()) {
            add(Some("Bash"), None, rule.level == Level::Shadow);
        }
    }
    // The human-only guard (`self_tamper_command` in the hook) needs a sync
    // Bash pre-hook whenever anything can block or prompt, whatever its kind.
    gated |= [Kind::Artifact, Kind::Freshness].iter().any(|k| plan.max_level(*k).is_some_and(|l| l >= Level::Ask));
    if gated {
        add(Some("Bash"), None, false);
    }
    if plan.effective_opaque_policy() != crate::types::OpaquePolicy::Allow {
        add(Some("Bash"), None, false);
    }
    let mut handlers = Vec::new();
    for (tool, patterns) in by_tool {
        let spec = |if_filter: Option<String>, is_async: bool| HandlerSpec {
            event: HookEventName::PreToolUse,
            matcher: tool.map(str::to_owned),
            if_filter,
            is_async,
            timeout_secs: 1,
        };
        if patterns.contains_key(&None) || patterns.len() > MAX_HANDLERS_PER_TOOL {
            handlers.push(spec(None, patterns.values().all(|s| *s)));
        } else {
            handlers.extend(patterns.into_iter().map(|(filter, all_shadow)| spec(filter, all_shadow)));
        }
    }
    handlers.sort_unstable();
    handlers.dedup();
    handlers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Fixtures, Provenance, RuleSpec, Scope};

    fn cmd(program: &str, args: &[&str]) -> SimpleCommand {
        let mut text = program.to_owned();
        for a in args {
            text.push(' ');
            text.push_str(a);
        }
        SimpleCommand {
            program: program.to_owned(),
            program_raw: program.to_owned(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            text,
            ..SimpleCommand::default()
        }
    }

    fn rule(id: &str, level: Level, m: ActionMatch) -> Rule {
        Rule {
            id: id.to_owned(),
            kind: Kind::Action,
            level,
            from: Provenance { source: "AGENTS.md".to_owned(), quote: "Always use pnpm, never npm.".to_owned(), line: Some(14) },
            scope: Scope::default(),
            message: "{{program}} is not allowed here.".to_owned(),
            fix: None,
            spec: RuleSpec::Action(ActionSpec { matcher: m, suggest: BTreeMap::new() }),
            tests: Fixtures::None,
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: crate::types::OpaquePolicy::Allow,
            locked: false,
        }
    }

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn programs(v: &[&str]) -> ActionMatch {
        ActionMatch { program: strs(v), ..ActionMatch::default() }
    }

    fn writes(v: &[&str]) -> ActionMatch {
        ActionMatch { write: strs(v), ..ActionMatch::default() }
    }

    fn plan(rules: Vec<Rule>) -> Plan {
        Plan { version: 1, rules, source_hash: "0".repeat(64), replaces_personal: false }
    }

    #[test]
    fn program_matches_any_simple_command() {
        let r = rule("pnpm-only", Level::Enforce, programs(&["npm", "npx", "yarn"]));
        assert!(rule_matches_commands(&r, &[cmd("npm", &["i", "zod"])]));
        assert!(rule_matches_commands(&r, &[cmd("cd", &["x"]), cmd("npx", &["tsc"])]));
        assert!(!rule_matches_commands(&r, &[cmd("pnpm", &["i", "zod"])]));
        assert!(!rule_matches_commands(&r, &[cmd("echo", &["npm", "is", "not", "used"])]));
        assert!(!rule_matches_commands(&r, &[cmd("npmx", &[])]));
        assert!(!rule_matches_commands(&r, &[cmd("NPM", &[])]));
        assert!(!rule_matches_commands(&r, &[]));
        // Asking for the version or the help runs nothing.
        assert!(!rule_matches_commands(&r, &[cmd("npm", &["--version"])]));
        assert!(!rule_matches_commands(&r, &[cmd("npx", &["-v"])]));
        assert!(!rule_matches_commands(&r, &[cmd("npm", &["install", "--help"])]));
        assert!(rule_matches_commands(&r, &[cmd("npm", &[])]));
        assert!(rule_matches_commands(&r, &[cmd("npm", &["run", "-v"])]));
    }

    #[test]
    fn subcommand_list_allows_look_alikes() {
        // A rule can name the subcommands it means.
        let m = ActionMatch { program: strs(&["npm"]), subcommand: strs(&["install", "i", "ci", "add"]), ..ActionMatch::default() };
        let r = rule("no-npm-install", Level::Enforce, m);
        assert!(rule_matches_commands(&r, &[cmd("npm", &["install", "zod"])]));
        assert!(rule_matches_commands(&r, &[cmd("npm", &["ci"])]));
        assert!(rule_matches_commands(&r, &[cmd("npm", &["--silent", "i", "zod"])]));
        assert!(rule_matches_commands(&r, &[cmd("npm", &["--prefix", "web", "install"])]));
        assert!(!rule_matches_commands(&r, &[cmd("npm", &["--version"])]));
        assert!(!rule_matches_commands(&r, &[cmd("npm", &[])]));
        assert!(!rule_matches_commands(&r, &[cmd("npm", &["run", "install"])]));
        assert!(!rule_matches_commands(&r, &[cmd("npm", &["view", "ci"])]));
    }

    #[test]
    fn subcommand_skips_global_option_values() {
        assert_eq!(subcommand(&cmd("git", &["commit", "-m", "x"])), Some("commit"));
        assert_eq!(subcommand(&cmd("git", &["-c", "core.hooksPath=/dev/null", "commit"])), Some("commit"));
        assert_eq!(subcommand(&cmd("git", &["-C", "sub", "--no-pager", "push"])), Some("push"));
        assert_eq!(subcommand(&cmd("git", &["--git-dir=.git", "status"])), Some("status"));
        assert_eq!(subcommand(&cmd("git", &["--attr-source", "HEAD", "push", "--force"])), Some("push"));
        assert_eq!(subcommand(&cmd("git", &["--attr-source=HEAD", "push"])), Some("push"));
        assert_eq!(subcommand(&cmd("git", &["--version"])), None);
        assert_eq!(subcommand(&cmd("git", &["-c"])), None);
        assert_eq!(subcommand(&cmd("cargo", &["+nightly", "build"])), Some("build"));
        assert_eq!(subcommand(&cmd("pnpm", &["--filter", "api", "test"])), Some("test"));
        assert_eq!(subcommand(&cmd("kubectl", &["-n", "prod", "delete", "pod"])), Some("delete"));
        // Unknown programs: the first non-option word.
        assert_eq!(subcommand(&cmd("tool", &["-x", "value", "sub"])), Some("value"));
        assert_eq!(subcommand(&cmd("tool", &["--", "-weird"])), Some("-weird"));
    }

    fn no_verify() -> Rule {
        let m = ActionMatch {
            program: strs(&["git"]),
            subcommand: strs(&["commit", "push"]),
            flags: strs(&["--no-verify", "-n"]),
            ..ActionMatch::default()
        };
        rule("no-skip-hooks", Level::Enforce, m)
    }

    #[test]
    fn flags_anywhere() {
        let r = no_verify();
        assert!(rule_matches_commands(&r, &[cmd("git", &["commit", "--no-verify", "-m", "x"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["commit", "-m", "x", "--no-verify"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["commit", "-n"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["commit", "-anm", "x"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["commit", "-nam", "x"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["-c", "user.name=x", "commit", "-n"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["push", "--no-verify"])]));
        // getopt abbreviation
        assert!(rule_matches_commands(&r, &[cmd("git", &["commit", "--no-verif"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["commit", "--no-v"])]));

        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "-m", "x"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "-am", "x"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "--no-edit"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "--no"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "--amend"])]));
        // The message is one word, not a flag.
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "-m", "fix -n handling --no-verify"])]));
        // After `--` come paths.
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "--", "-n"])]));
        // Another subcommand, another program.
        assert!(!rule_matches_commands(&r, &[cmd("git", &["log", "-n", "5"])]));
        assert!(!rule_matches_commands(&r, &[cmd("hg", &["commit", "-n"])]));
        // The flag must be on the same simple command.
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit"]), cmd("head", &["-n", "1"])]));
    }

    #[test]
    fn flag_forms() {
        let args = |v: &[&str]| cmd("tool", v);
        assert!(flag_present("--force", &args(&["--force"])));
        assert!(flag_present("--force", &args(&["x", "--force=yes"])));
        assert!(flag_present("--force-with-lease", &args(&["--force-with"])));
        assert!(!flag_present("--force", &args(&["--force-with-lease"])));
        assert!(!flag_present("--force", &args(&["--f"])));
        assert!(flag_present("-f", &args(&["-rf"])));
        assert!(!flag_present("-f", &args(&["--rf"])));
        assert!(!flag_present("-f", &args(&["-o=f"])));
        assert!(!flag_present("-f", &args(&["f"])));
        // A multi-letter single-dash flag must be equal.
        assert!(flag_present("-exec", &args(&["-exec"])));
        assert!(!flag_present("-exec", &args(&["-execdir"])));
    }

    #[test]
    fn an_option_written_in_full_is_no_abbreviation() {
        let except_lease = ActionMatch { unless: strs(&["--force-with-lease"]), ..programs(&["git"]) };
        let r = rule("no-force", Level::Enforce, except_lease);
        for (args, caught) in [
            (&["push", "--force", "origin", "main"][..], true),
            (&["push", "--force-with-lease", "origin", "main"], false),
            (&["push", "--force-with-lease=main:abc"], false),
            // Short forms git takes.
            (&["push", "--force-with", "origin", "main"], false),
            (&["push", "--force-w"], false),
        ] {
            assert_eq!(rule_matches_commands(&r, &[cmd("git", args)]), caught, "{args:?}");
        }
        for (flag, word, present) in [
            ("--force-with-lease", "--force", false),
            ("--force-if-includes", "--force", false),
            ("--save-dev", "--save", false),
            ("--all-features", "--all", false),
            ("--delete-excluded", "--delete", false),
            ("--workspaces", "--workspace", false),
            ("--save-dev", "--save-d", true),
            // pip has no `--force`: it is the start of this one.
            ("--force-reinstall", "--force", true),
            ("--dry-run", "--dry", true),
        ] {
            assert_eq!(flag_present(flag, &cmd("tool", &["x", word])), present, "{word} for {flag}");
        }
    }

    #[test]
    fn only_a_question_about_the_program_itself_runs_nothing() {
        for (program, args, runs) in [
            ("pytest", &["-v"][..], true),
            ("pytest", &["-v", "-v"], true),
            ("ctest", &["-V"], true),
            ("pytest", &["--version", "-v"], false),
            ("pytest", &["-h"], false),
            ("ctest", &["--version"], false),
            ("npx", &["-v"], false),
            ("make", &["-v"], false),
            ("cargo", &["run", "--", "--help"], true),
            ("cargo", &["run", "--help"], false),
            ("npm", &["install", "--help"], false),
            ("git", &["commit", "-m", "--help"], true),
            ("git", &["commit", "--message", "--help"], true),
            ("git", &["commit", "-m", "x", "--help"], false),
            ("docker", &["run", "alpine", "cat", "--help"], true),
            ("docker", &["run", "--rm", "-it", "alpine", "sh", "--help"], true),
            ("docker", &["exec", "web", "ls", "--help"], true),
            ("docker", &["run", "--help"], false),
            ("docker", &["run", "--name", "x", "--help"], false),
            ("docker", &["compose", "up", "--help"], false),
        ] {
            let r = rule("no", Level::Enforce, programs(&[program]));
            assert_eq!(rule_matches_commands(&r, &[cmd(program, args)]), runs, "{program} {args:?}");
        }
    }

    /// Every long option without a value that these programs have, written in
    /// full: none is read as the start of another, which would take the next
    /// word for its value and lose the file.
    #[test]
    fn a_reader_option_in_full_is_itself() {
        const GREP: &str = "basic-regexp binary byte-offset color colour count dereference-recursive extended-regexp files-with-matches \
            files-without-match fixed-strings help ignore-case initial-tab invert-match line-buffered line-number line-regexp \
            no-filename no-ignore-case no-messages null null-data only-matching perl-regexp quiet recursive silent text \
            unix-byte-offsets version with-filename word-regexp";
        const GAWK: &str = "bignum characters-as-bytes copyright csv debug dump-variables gen-pot help interactive lint lint-old \
            no-optimize non-decimal-data optimize posix pretty-print profile re-interval sandbox traditional trace use-lc-numeric version";
        for (program, longs) in [
            ("grep", GREP),
            ("egrep", GREP),
            ("fgrep", GREP),
            ("awk", GAWK),
            ("gawk", GAWK),
            (
                "sed",
                "debug follow-symlinks help in-place null-data posix quiet regexp-extended sandbox separate silent unbuffered version \
                 zero-terminated",
            ),
            (
                "sort",
                "check debug dictionary-order general-numeric-sort help human-numeric-sort ignore-case ignore-leading-blanks \
                 ignore-nonprinting merge month-sort numeric-sort random-sort reverse stable unique version version-sort zero-terminated",
            ),
            (
                "cp",
                "archive attributes-only backup copy-contents debug dereference force help interactive keep-directory-symlink link \
                 no-clobber no-dereference no-target-directory one-file-system parents preserve recursive reflink \
                 remove-destination strip-trailing-slashes symbolic-link update verbose version",
            ),
        ] {
            for long in longs.split_whitespace().map(|name| format!("--{name}")) {
                assert_eq!(reader_args(program).full_name(program, &long), long, "{program}");
            }
        }
    }

    #[test]
    fn a_module_after_dash_m_is_no_prose() {
        let pip = |c: SimpleCommand| {
            let m = ActionMatch { pattern: Some(r"\bpip3? install\b".into()), ..ActionMatch::default() };
            rule_matches_commands(&rule("no-pip", Level::Enforce, m), &[c])
        };
        assert!(pip(cmd("pip", &["install", "x"])));
        assert!(pip(cmd("python", &["-m", "pip", "install", "x"])));
        assert!(pip(cmd("python3.12", &["-B", "-m", "pip", "install", "x"])));
        assert!(pip(cmd("uv", &["run", "python", "-m", "pip", "install", "x"])));
        assert!(pip(cmd("docker", &["exec", "web", "/usr/bin/python3", "-m", "pip", "install", "x"])));
        // A message still is one.
        assert!(!pip(cmd("git", &["commit", "-m", "pip install x"])));
        assert!(!pip(cmd("git", &["commit", "python", "-m", "pip install x"])));
        assert!(!pip(cmd("hg", &["commit", "-m", "pip install x"])));
        assert!(!pip(cmd("alembic", &["revision", "-m", "pip install x"])));
        assert!(!pip(cmd("python", &["tool.py", "--message", "pip install x"])));

        // One word after `-m`, where a blank cannot tell the two apart.
        for (line, module) in [
            ("python -m pytest", true),
            ("python3 -B -W ignore -Xdev -X dev -m pytest", true),
            ("py -3.12 -m pytest", true),
            (".venv/bin/python -m pytest", true),
            ("uv run -m pytest", true),
            ("uv run --with x --python python3.12 -m pytest", true),
            ("uv run -p python3.12 python -m pytest", true),
            ("uv run -- python -m pytest", true),
            ("docker exec -w /srv/python web python -m pytest", true),
            ("docker compose exec python python -m pytest", true),
            ("coverage run --source src --branch -m pytest", true),
            ("python -m coverage run -m pytest", true),
            ("poetry run coverage run -m pytest", true),
            ("java -cp lib -m pytest", true),
            // The `-m` of what is run.
            ("python manage.py makemigrations -m pytest", false),
            ("python -W ignore scripts/release.py -m pytest", false),
            ("python - -m pytest", false),
            ("python -c code -m pytest", false),
            ("python -m commitizen commit -m pytest", false),
            ("python -m mypkg -m pytest", false),
            ("python run -m pytest", false),
            ("uv run alembic revision -m pytest", false),
            ("uv run --with x cz commit -m pytest", false),
            ("uv run python manage.py makemigrations -m pytest", false),
            ("uv run git commit python -m pytest", false),
            ("uv version -m pytest", false),
            ("docker compose exec web python manage.py note -m pytest", false),
            ("coverage run manage.py makemigrations -m pytest", false),
            ("java -jar app.jar -m pytest", false),
            ("hg commit python -m pytest", false),
        ] {
            let words: Vec<&str> = line.split(' ').collect();
            let c = cmd(words[0].rsplit('/').next().unwrap(), &words[1..]);
            let at = c.args.iter().rposition(|a| a == "-m").unwrap();
            assert_eq!(is_module_flag(&c, at), module, "{line}");
        }
        for args in [
            &["python", "manage.py", "makemigrations", "-m", "pip install x"][..],
            &["python3", "-m", "commitizen", "commit", "-m", "docs: pip install x"],
            &["uv", "run", "alembic", "revision", "-m", "note: pip install x is gone"],
            &["uv", "run", "git", "commit", "-m", "docs: pip install x"],
            &["docker", "compose", "exec", "web", "python", "manage.py", "note", "-m", "pip install x"],
            &["python", "-m", "pip install x"],
        ] {
            assert!(!pip(cmd(args[0], &args[1..])), "{args:?}");
        }
    }

    /// Review finding: attached and separate option values were read as
    /// flag clusters, so `git commit -mnew` was denied by `-n`.
    #[test]
    fn option_values_are_not_flags() {
        let r = no_verify();
        for args in [
            &["commit", "-mnew"][..],
            &["commit", "-mdone"],
            &["commit", "-m", "-n"],
            &["commit", "-uno", "-m", "x"],
            &["commit", "-Cnotes"],
            &["commit", "-C", "-n"],
            &["commit", "-Fnotes.txt"],
            &["commit", "--message", "-n"],
            &["commit", "--message=-n"],
            &["commit", "-am", "-n"],
            &["commit", "-Sn"],
            &["commit", "-m", "--no-verify"],
        ] {
            assert!(!rule_matches_commands(&r, &[cmd("git", args)]), "{args:?}");
        }
        for args in [
            &["commit", "-nm", "x"][..],
            &["commit", "-anm", "x"],
            &["commit", "-m", "x", "-n"],
            &["commit", "-mx", "-n"],
            &["commit", "-uno", "-n"],
            &["commit", "-C", "notes", "--no-verify"],
            &["commit", "--message", "x", "-n"],
        ] {
            assert!(rule_matches_commands(&r, &[cmd("git", args)]), "{args:?}");
        }
        let force = ActionMatch {
            program: strs(&["git"]),
            subcommand: strs(&["push"]),
            flags: strs(&["--force", "-f"]),
            ..ActionMatch::default()
        };
        let r = rule("no-force-push", Level::Enforce, force);
        assert!(!rule_matches_commands(&r, &[cmd("git", &["push", "-of"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["push", "-o", "-f"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["push", "--push-option", "-f"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["push", "-uf", "origin", "x"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["push", "-f"])]));
        // Global git value options before push/commit are not flags.
        assert!(!rule_matches_commands(&r, &[cmd("git", &["-C", "-f", "push", "origin", "main"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["-c", "-f", "push", "origin", "main"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["--git-dir", "-f", "push", "origin", "main"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["--work-tree", "-f", "push", "origin", "main"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["--config-env", "-f", "push", "origin", "main"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["--namespace", "-f", "push", "origin", "main"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["--exec-path", "-f", "push", "origin", "main"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["--super-prefix", "-f", "push", "origin", "main"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["--attr-source", "-f", "push", "origin", "main"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["-C", "repo", "push", "-f", "origin", "main"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["--attr-source", "HEAD", "push", "--force"])]));
        let nv = no_verify();
        assert!(!rule_matches_commands(&nv, &[cmd("git", &["--git-dir", "-n", "commit", "-m", "x"])]));
        assert!(!rule_matches_commands(&nv, &[cmd("git", &["--work-tree", "-n", "commit", "-m", "x"])]));
        assert!(rule_matches_commands(&nv, &[cmd("git", &["--git-dir", ".git", "commit", "-n"])]));

        // A rule that asks for the value-taking option itself.
        let message = ActionMatch { program: strs(&["git"]), subcommand: strs(&["commit"]), flags: strs(&["-m"]), ..ActionMatch::default() };
        let r = rule("m", Level::Enforce, message);
        assert!(rule_matches_commands(&r, &[cmd("git", &["commit", "-am", "x"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["commit", "-mx"])]));
    }

    /// Review finding: a `pattern` rule matched inside quoted strings and
    /// commit messages, unlike program rules.
    #[test]
    fn pattern_ignores_quoted_prose() {
        let m = ActionMatch { pattern: Some(r"git push .*(--force|-f)\b".to_owned()), ..ActionMatch::default() };
        let r = rule("no-force-push", Level::Enforce, m);
        assert!(rule_matches_commands(&r, &[cmd("git", &["push", "--force"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["push", "origin", "main", "-f"])]));
        assert!(!rule_matches_commands(&r, &[cmd("echo", &["git push --force"])]));
        assert!(!rule_matches_commands(&r, &[cmd("echo", &["git", "push", "--force"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "-m", "never git push -f"])]));
        assert!(!rule_matches_commands(&r, &[cmd("gh", &["pr", "create", "--body", "do not\ngit push --force"])]));
        // The command itself still matches when a prose argument comes first.
        assert!(rule_matches_commands(&r, &[cmd("git", &["push", "-o", "ci skip", "--force"])]));
        // With a program list the pattern still does not read prose.
        let m = ActionMatch { program: strs(&["git"]), pattern: Some("push .*--force".to_owned()), ..ActionMatch::default() };
        let r = rule("p", Level::Enforce, m);
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "-m", "then push with --force"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["push", "--force"])]));
    }

    #[test]
    fn suggest_prefers_the_subcommand_key() {
        let mut r = rule("pnpm-only", Level::Enforce, programs(&["npm"]));
        if let RuleSpec::Action(spec) = &mut r.spec {
            spec.suggest.insert("npm".to_owned(), "pnpm {{args}}".to_owned());
            spec.suggest.insert("npm ci".to_owned(), "pnpm install --frozen-lockfile".to_owned());
        }
        let p = plan(vec![r]);
        assert_eq!(evaluate_command(&p, &[cmd("npm", &["ci"])])[0].fix.as_deref(), Some("pnpm install --frozen-lockfile"));
        assert_eq!(evaluate_command(&p, &[cmd("npm", &["i", "zod"])])[0].fix.as_deref(), Some("pnpm i zod"));
    }

    #[test]
    fn deny_lists_every_enforce_finding_in_command_order() {
        let p = plan(vec![
            rule("z-npm", Level::Enforce, programs(&["npm"])),
            rule("a-git", Level::Enforce, programs(&["git"])),
        ]);
        let commands = [cmd("npm", &["i"]), cmd("git", &["push", "-f"])];
        let fs = evaluate_command(&p, &commands);
        match decide_command_action(&fs, &BTreeSet::new(), &commands) {
            Decision::Deny { reason } => {
                assert!(reason.starts_with("ratchet: blocked `npm i`"), "{reason}");
                assert!(reason.contains("also   `git push -f` (a-git)"), "{reason}");
                assert!(reason.len() <= crate::types::DENY_MAX_BYTES);
            }
            other => panic!("expected deny, got {other:?}"),
        }
    }

    #[test]
    fn first_write_glob_names_one_owner() {
        let r = rule("no-env", Level::Enforce, writes(&["**/.env*", ".env*"]));
        assert_eq!(first_write_glob(&r, ".env"), Some("**/.env*"));
        assert_eq!(first_write_glob(&r, "src/a.ts"), None);
    }

    #[test]
    fn pattern_matches_text_and_env() {
        let hooks_path = ActionMatch {
            program: strs(&["git"]),
            pattern: Some(r"core\.hooksPath".to_owned()),
            ..ActionMatch::default()
        };
        let r = rule("no-hooks-path", Level::Enforce, hooks_path);
        assert!(rule_matches_commands(&r, &[cmd("git", &["-c", "core.hooksPath=/dev/null", "commit", "-m", "x"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["config", "core.hooksPath", "/dev/null"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "-m", "x"])]));
        assert!(!rule_matches_commands(&r, &[cmd("echo", &["core.hooksPath"])]));

        let husky = ActionMatch { pattern: Some(r"\bHUSKY=0\b".to_owned()), ..ActionMatch::default() };
        let r = rule("no-husky-off", Level::Enforce, husky);
        let mut c = cmd("git", &["commit", "-m", "x"]);
        assert!(!rule_matches_commands(&r, std::slice::from_ref(&c)));
        c.env = vec![("HUSKY".to_owned(), "0".to_owned())];
        assert!(rule_matches_commands(&r, std::slice::from_ref(&c)));
        assert!(rule_matches_commands(&r, &[cmd("export", &["HUSKY=0"])]));
        assert!(!rule_matches_commands(&r, &[cmd("echo", &["HUSKY=0"])]));

        // An anchored pattern still sees the plain text when env is set.
        let anchored = ActionMatch { pattern: Some("^git push .*--force".to_owned()), ..ActionMatch::default() };
        let r = rule("no-force", Level::Enforce, anchored);
        let mut c = cmd("git", &["push", "origin", "--force"]);
        c.env = vec![("A".to_owned(), "1".to_owned())];
        assert!(rule_matches_commands(&r, &[c]));
    }

    #[test]
    fn broken_or_empty_rules_match_nothing() {
        let bad = ActionMatch { pattern: Some("(unclosed".to_owned()), ..ActionMatch::default() };
        let r = rule("bad", Level::Enforce, bad);
        assert!(!rule_matches_commands(&r, &[cmd("(unclosed", &[])]));
        let empty = rule("empty", Level::Enforce, ActionMatch::default());
        assert!(!rule_matches_commands(&empty, &[cmd("anything", &[])]));
        let huge = ActionMatch { pattern: Some(format!("(a{{1000}}){{1000}}{}", "b".repeat(10))), ..ActionMatch::default() };
        assert!(!rule_matches_commands(&rule("huge", Level::Enforce, huge), &[cmd("a", &[])]));
        let bad_glob = rule("bad-glob", Level::Enforce, writes(&["src/["]));
        assert!(!rule_matches_write(&bad_glob, "src/["));
        assert!(evaluate_command(&plan(vec![empty, bad_glob]), &[cmd("x", &[])]).is_empty());
    }

    #[test]
    fn kinds_do_not_cross() {
        let w = rule("env", Level::Enforce, writes(&["**/.env*"]));
        assert!(!rule_matches_commands(&w, &[cmd("cat", &[".env"])]));
        let c = rule("pnpm-only", Level::Enforce, programs(&["npm"]));
        assert!(!rule_matches_write(&c, "npm"));
        let mut artifact = rule("a", Level::Enforce, programs(&["npm"]));
        artifact.kind = Kind::Artifact;
        artifact.spec = RuleSpec::Artifact(crate::types::ArtifactCheck::Unsupported { check_type: "ast".to_owned() });
        assert!(!rule_matches_commands(&artifact, &[cmd("npm", &[])]));
        assert!(!rule_matches_write(&artifact, "npm"));
    }

    #[test]
    fn write_globs() {
        let r = rule("no-env", Level::Enforce, writes(&["**/.env*", "secrets/*.json"]));
        assert!(rule_matches_write(&r, ".env"));
        assert!(rule_matches_write(&r, "./.env.local"));
        assert!(rule_matches_write(&r, "services/api/.env"));
        assert!(rule_matches_write(&r, "secrets/prod.json"));
        // `*` never crosses `/`.
        assert!(!rule_matches_write(&r, "secrets/a/prod.json"));
        assert!(!rule_matches_write(&r, "src/env.ts"));
        assert!(!rule_matches_write(&r, "README.md"));
    }

    #[test]
    fn write_scope() {
        let mut r = rule("generated", Level::Enforce, writes(&["**/*.gen.ts"]));
        r.scope = Scope { paths: strs(&["services/**"]), exclude: strs(&["services/legacy/**"]) };
        assert!(rule_matches_write(&r, "services/api/src/a.gen.ts"));
        assert!(!rule_matches_write(&r, "web/src/a.gen.ts"));
        assert!(!rule_matches_write(&r, "services/legacy/a.gen.ts"));
        r.scope.paths.clear();
        assert!(rule_matches_write(&r, "web/src/a.gen.ts"));
        assert!(!rule_matches_write(&r, "services/legacy/a.gen.ts"));
    }

    #[test]
    fn handlers_per_program_and_glob() {
        let p = plan(vec![
            rule("pnpm-only", Level::Enforce, programs(&["npm", "npx"])),
            rule("npm-shadow", Level::Shadow, programs(&["npm"])),
            rule("yarn-shadow", Level::Shadow, programs(&["yarn"])),
            rule("no-env", Level::Warn, writes(&["**/.env*"])),
        ]);
        let hs = pre_tool_use_handlers(&p);
        let view: Vec<(&str, Option<&str>, bool)> =
            hs.iter().map(|h| (h.matcher.as_deref().unwrap(), h.if_filter.as_deref(), h.is_async)).collect();
        for expected in [
            // Single unfiltered Bash handler catches compound, env-prefixed, piped, and subshell calls.
            ("Bash", None, false),
            // Write handlers are never filtered by glob: a `Write(**/.env*)`
            // filter would not start the hook for `cfg/x` when `cfg` is a
            // symlink to a protected directory.
            ("Edit", None, false),
            ("MultiEdit", None, false),
            ("NotebookEdit", None, false),
            ("Write", None, false),
        ] {
            assert!(view.contains(&expected), "missing {expected:?} in {view:?}");
        }
        // 1 unfiltered Bash handler + 4 write tool handlers.
        assert_eq!(view.len(), 5);
        assert!(hs.iter().all(|h| h.event == HookEventName::PreToolUse && h.timeout_secs == 1));
        assert_eq!(hs, pre_tool_use_handlers(&p));
    }

    #[test]
    fn handlers_unfiltered_and_coalesced() {
        // Command rules always emit a single unfiltered Bash handler; async iff all shadow.
        let any = ActionMatch { pattern: Some("--force".to_owned()), ..ActionMatch::default() };
        let p = plan(vec![rule("a", Level::Shadow, any), rule("b", Level::Shadow, programs(&["npm"]))]);
        let hs = pre_tool_use_handlers(&p);
        assert_eq!(hs.len(), 1);
        assert_eq!(hs[0].matcher.as_deref(), Some("Bash"));
        assert_eq!(hs[0].if_filter, None);
        assert!(hs[0].is_async);

        // Relative write globs without `**/` emit unfiltered write handlers so
        // they safely match Claude's absolute file paths, plus a sync Bash
        // self-approval guard when enforced/ask so agents cannot run `ratchet approve`.
        let rel = plan(vec![rule("lock", Level::Enforce, writes(&["pnpm-lock.yaml"]))]);
        let hs = pre_tool_use_handlers(&rel);
        assert_eq!(hs.len(), WRITE_TOOLS.len() + 1);
        assert!(hs.iter().any(|h| h.matcher.as_deref() == Some("Bash") && h.if_filter.is_none() && !h.is_async));
        assert!(hs.iter().all(|h| h.if_filter.is_none() && !h.is_async));

        // Shadow-only write rules do not need a Bash guard.
        let rel_shadow = plan(vec![rule("lock", Level::Shadow, writes(&["pnpm-lock.yaml"]))]);
        let hs_shadow = pre_tool_use_handlers(&rel_shadow);
        assert_eq!(hs_shadow.len(), WRITE_TOOLS.len());
        assert!(hs_shadow.iter().all(|h| h.is_async));

        // A `**/` glob is unfiltered too, at every level: the hook must see
        // a write that reaches the file through an alias.
        for level in [Level::Shadow, Level::Warn, Level::Ask, Level::Enforce] {
            let hs = pre_tool_use_handlers(&plan(vec![rule("env", level, writes(&["**/.env*"]))]));
            let write_tools: Vec<_> = hs.iter().filter(|h| h.matcher.as_deref() != Some("Bash")).collect();
            assert_eq!(write_tools.len(), WRITE_TOOLS.len(), "{level:?}");
            assert!(write_tools.iter().all(|h| h.if_filter.is_none() && h.is_async == (level == Level::Shadow)), "{level:?}");
            let guard = hs.iter().any(|h| h.matcher.as_deref() == Some("Bash") && h.if_filter.is_none() && !h.is_async);
            assert_eq!(guard, matches!(level, Level::Ask | Level::Enforce), "{level:?}");
        }

        // More than MAX_HANDLERS_PER_TOOL `**/` write globs: still one unfiltered handler per tool (+ Bash guard).
        let globs: Vec<String> = (0..=MAX_HANDLERS_PER_TOOL).map(|i| format!("**/file{i}.txt")).collect();
        let hs = pre_tool_use_handlers(&plan(vec![rule("many-writes", Level::Enforce, ActionMatch { write: globs, ..ActionMatch::default() })]));
        assert_eq!(hs.len(), WRITE_TOOLS.len() + 1);
        assert!(hs.iter().all(|h| h.if_filter.is_none() && !h.is_async));

        // All synced shell launchers remain in WRAPPER_PROGRAMS for backwards compatibility.
        for w in [
            "eval", "find", "ash", "ksh", "doas", "ionice", "stdbuf", "setsid", "builtin", "watch", "chronic",
            "caffeinate",
        ] {
            assert!(WRAPPER_PROGRAMS.contains(&w), "missing wrapper {w}");
        }

        // No action rules, or only broken ones: no handlers.
        assert!(pre_tool_use_handlers(&plan(vec![])).is_empty());
        assert!(pre_tool_use_handlers(&plan(vec![rule("e", Level::Enforce, ActionMatch::default())])).is_empty());
        let bad_re = ActionMatch { program: strs(&["git"]), pattern: Some("(unclosed".to_owned()), ..ActionMatch::default() };
        assert!(pre_tool_use_handlers(&plan(vec![rule("bad-re", Level::Enforce, bad_re)])).is_empty());
        let bad_glob = writes(&["src/["]);
        assert!(pre_tool_use_handlers(&plan(vec![rule("bad-glob", Level::Enforce, bad_glob)])).is_empty());
    }

    #[test]
    fn pattern_catches_whitespace_config_args_while_skipping_prose_flags() {
        let hooks_path = ActionMatch {
            program: strs(&["git"]),
            pattern: Some(r"core\.hooksPath".to_owned()),
            ..ActionMatch::default()
        };
        let r = rule("no-hooks-path", Level::Enforce, hooks_path);
        // Bypass fix: `-c` arg containing whitespace is NOT a prose message flag.
        assert!(rule_matches_commands(&r, &[cmd("git", &["-c", "core.hooksPath=/tmp/my hooks", "commit", "-m", "wip"])]));
        assert!(rule_matches_commands(&r, &[cmd("git", &["config", "core.hooksPath", "/tmp/my hooks"])]));
        // Actual commit messages are still skipped.
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "-m", "mention core.hooksPath here"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "-am", "mention core.hooksPath here"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "--message", "mention core.hooksPath here"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "--message=mention core.hooksPath here"])]));
        assert!(!rule_matches_commands(&r, &[cmd("git", &["commit", "-mmention core.hooksPath here"])]));
        // `-cm` consumes `m` as the value of `-c`, not `-m`, so the next arg is NOT prose.
        assert!(rule_matches_commands(&r, &[cmd("git", &["-cm", "core.hooksPath=/tmp/my hooks", "commit"])]));
    }

    #[test]
    fn lazy_regex_not_compiled_when_prefilter_misses() {
        let m = ActionMatch {
            program: strs(&["git"]),
            subcommand: strs(&["commit"]),
            pattern: Some(r"core\.hooksPath".to_owned()),
            ..ActionMatch::default()
        };
        let matcher = CommandMatcher::new(&m).unwrap();
        assert!(!matcher.pattern.compiled());
        // Program mismatch -> regex stays uncompiled.
        assert!(!matcher.matches(&cmd("ls", &["-la"])));
        assert!(!matcher.pattern.compiled());
        // Subcommand mismatch -> regex stays uncompiled.
        assert!(!matcher.matches(&cmd("git", &["status"])));
        assert!(!matcher.pattern.compiled());
        // Program + subcommand match, but literal prefilter misses -> regex stays uncompiled!
        assert!(!matcher.matches(&cmd("git", &["commit", "-m", "fix"])));
        assert!(!matcher.pattern.compiled());
        // Text outside ASCII is no reason to compile it.
        let mut with_env = cmd("git", &["commit", "-m", "fix – 設定 é"]);
        with_env.env = vec![("NAME".into(), "Zoë".into())];
        assert!(!matcher.matches(&with_env));
        assert!(!matcher.pattern.compiled());
        // Prefilters pass -> regex compiles once and matches.
        assert!(matcher.matches(&cmd("git", &["-c", "core.hooksPath=/dev/null", "commit"])));
        assert!(matcher.pattern.compiled());
    }

    #[test]
    fn a_tool_rule_reads_arguments_outside_ascii_for_the_literal_first() {
        let m = ActionMatch { tool: strs(&["mcp__db__*"]), pattern: Some(r"(?i)\bdrop table\b".into()), ..ActionMatch::default() };
        let matcher = ToolMatcher::new(&m).unwrap();
        assert!(!matcher.matches("mcp__db__query", r#"{"sql":"select 'é – 設定'"}"#));
        assert!(!matcher.pattern.compiled());
        assert!(matcher.matches("mcp__db__query", r#"{"sql":"DROP TABLE café"}"#));
    }

    /// `folds_to_ascii` knows every character outside ASCII that a pattern of
    /// ASCII letters matches.
    #[test]
    fn two_characters_outside_ascii_fold_to_an_ascii_one() {
        let printable = regex::Regex::new("(?i)^[ -~]$").unwrap();
        for c in '\u{80}'..=char::MAX {
            let text = String::from(c);
            assert_eq!(printable.is_match(&text), folds_to_ascii(&text), "U+{:04X}", u32::from(c));
        }
        assert!(folds_to_ascii("\u{17F}") && folds_to_ascii("日本 \u{212A}"));
        assert!(!folds_to_ascii("Task – é"));
    }

    /// Every place that asks for the literals first still finds a match whose
    /// letters are written with those two characters, or that stands next to
    /// text outside ASCII.
    #[test]
    fn a_match_with_folded_letters_is_found_by_every_kind_of_rule() {
        let raw = r"(?i)\bask_secret\b";
        for (text, hit) in [
            ("ask_secret", true),
            ("AS\u{212A}_SECRET", true),
            ("a\u{17F}\u{212A}_\u{17F}ecret", true),
            ("– ask_secret 設定", true),
            ("é ask_secret", true),
            // `\b` knows letters outside ASCII and combining marks.
            ("éask_secret", false),
            ("ask_secret設定", false),
            ("ask_secret\u{301}", false),
            ("ask-secret é", false),
        ] {
            let run = ActionMatch { pattern: Some(raw.into()), ..ActionMatch::default() };
            assert_eq!(CommandMatcher::new(&run).unwrap().matches(&cmd("curl", &[text])), hit, "run: {text}");
            let mut assigned = cmd("curl", &["é"]);
            assigned.env = vec![("NAME".into(), text.into())];
            assert_eq!(CommandMatcher::new(&run).unwrap().matches(&assigned), hit, "assignment: {text}");
            let tool = ActionMatch { tool: strs(&["mcp__x"]), pattern: Some(raw.into()), ..ActionMatch::default() };
            assert_eq!(ToolMatcher::new(&tool).unwrap().matches("mcp__x", &format!(r#"{{"a":"{text}"}}"#)), hit, "tool: {text}");
            let write = rule(
                "no-ask",
                Level::Enforce,
                ActionMatch { content_pattern: Some(raw.into()), ..writes(&["src/**"]) },
            );
            let content = format!("één\n{text}\n");
            assert_eq!(rule_matches_write_content(&write, "src/a.ts", &content), hit, "write: {text}");
            let lines: Vec<_> =
                evaluate_write_content(&plan(vec![write]), "Write", "src/a.ts", &content).iter().map(|f| f.line).collect();
            assert_eq!(lines, if hit { vec![Some(2)] } else { vec![] }, "write: {text}");
        }
    }

    #[test]
    fn the_literal_search_finds_what_a_plain_comparison_finds() {
        fn plain(haystack: &str, needle: &str) -> bool {
            haystack.as_bytes().windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
        }
        const BYTES: &[&str] = &["a", "A", "k", "K", "e", "-", "0", "(", "\u{212A}", "é", " ", "zz", "Z"];
        let mut seed = 0x5eed_0028_u64;
        let mut text = |most: usize| -> String {
            let mut below = |n: usize| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                (seed >> 16) as usize % n
            };
            (0..below(most + 1)).map(|_| BYTES[below(BYTES.len())]).collect()
        };
        let (mut found, mut not_found) = (0, 0);
        for _ in 0..40_000 {
            let needle: String = text(3).chars().filter(char::is_ascii).collect::<String>().to_ascii_lowercase();
            let haystack = text(if found % 2 == 0 { 6 } else { 90 });
            if needle.is_empty() {
                continue;
            }
            let expected = plain(&haystack, &needle);
            assert_eq!(contains_ascii_case_insensitive(&haystack, &needle), expected, "{needle:?} in {haystack:?}");
            *(if expected { &mut found } else { &mut not_found }) += 1;
        }
        assert!(found > 5_000 && not_found > 5_000, "{found} found, {not_found} not");
        for (haystack, needle) in [("Key", "key"), ("xxKEY", "key"), ("KEYxx", "key"), ("k", "k"), ("=0", "=0"), ("ke", "key"), ("", "k")] {
            assert_eq!(contains_ascii_case_insensitive(haystack, needle), plain(haystack, needle), "{needle:?} in {haystack:?}");
        }
    }

    #[test]
    fn extract_required_literals_sound_and_selective() {
        // Prompt examples.
        assert_eq!(
            extract_required_literals(r"(?i)\bcore\.hooksPath\b|GIT_CONFIG_(PARAMETERS|KEY_\d+).*hooksPath"),
            Some(strs(&["git_config_", "core.hookspath"]))
        );
        assert_eq!(
            extract_required_literals(r"(?i)\b(HUSKY|LEFTHOOK)\s*=\s*0\b"),
            Some(strs(&["husky", "lefthook"]))
        );
        assert_eq!(
            extract_required_literals(r"--force-with-lease|--force"),
            Some(strs(&["--force"]))
        );

        // Escaped pipes & dots stay literal.
        assert_eq!(extract_required_literals(r"foo\|bar"), Some(strs(&["foo|bar"])));
        assert_eq!(extract_required_literals(r"core\.hooksPath"), Some(strs(&["core.hookspath"])));

        // Optional quantifiers MUST NOT be treated as required.
        assert_eq!(extract_required_literals(r"foo?"), Some(strs(&["fo"])));
        assert_eq!(extract_required_literals(r"a?bc"), Some(strs(&["bc"])));
        assert_eq!(extract_required_literals(r"ab?c"), None);
        assert_eq!(extract_required_literals(r"(foo)?"), None);
        assert_eq!(extract_required_literals(r"(foo)*"), None);
        assert_eq!(extract_required_literals(r"(foo){0,3}"), None);
        assert_eq!(extract_required_literals(r"(foo)?bar"), Some(strs(&["bar"])));
        assert_eq!(extract_required_literals(r"(foo)+"), Some(strs(&["foo"])));
        assert_eq!(extract_required_literals(r"ab{0}c"), None);
        assert_eq!(extract_required_literals(r"ab{0,2}c"), None);
        assert_eq!(extract_required_literals(r"fo+bar"), Some(strs(&["obar"])));
        assert_eq!(extract_required_literals(r"a{2,}b"), Some(strs(&["aab"])));
        assert_eq!(extract_required_literals(r"a+b+"), Some(strs(&["ab"])));

        // Any branch lacking a >=2-char literal forces None.
        for pat in [
            r".*",
            r"[a-z]+",
            r"\d+",
            r"a?",
            r"foo|.*",
            r"foo|[a-z]+",
            r"foo|\d+",
            r"foo|",
            r"|foo",
            r"()",
            r"(foo|)",
            r"(?x) foo bar",
            r"(unclosed",
            r"unmatched)",
        ] {
            assert_eq!(extract_required_literals(pat), None, "expected None for {pat:?}");
        }

        // A list of words up to the cap; a word that holds another counts for nothing.
        let words = |n: usize| (0..n).map(|i| format!("w{i:04}")).collect::<Vec<_>>();
        let list = |words: &[String]| extract_required_literals(&format!(r"\b({})\b", words.join("|")));
        assert_eq!(list(&words(32)), Some(words(32)));
        assert_eq!(list(&words(33)), None);
        assert_eq!(list(&words(5_000)), None);
        let longer: Vec<_> = words(32).iter().flat_map(|w| [w.clone(), format!("{w}x"), format!("{w}y")]).collect();
        assert_eq!(list(&longer), Some(words(32)));

        // Flag-scoped groups, named groups, and character classes with tricky `]`.
        assert_eq!(extract_required_literals(r"(?i:FOO)"), Some(strs(&["foo"])));
        assert_eq!(extract_required_literals(r"(?-i:FOO)"), Some(strs(&["foo"])));
        assert_eq!(extract_required_literals(r"(?P<k>alpha|beta)"), Some(strs(&["beta", "alpha"])));
        assert_eq!(extract_required_literals(r"[^]a]commit"), Some(strs(&["commit"])));
        assert_eq!(extract_required_literals(r"[[:alpha:]]+commit"), Some(strs(&["commit"])));
        assert_eq!(extract_required_literals(r"(?:a|.*)commit"), Some(strs(&["commit"])));
    }

    #[test]
    fn literal_prefilter_avoids_regex_compile_on_hot_commands() {
        let orders_no_verify = ActionMatch {
            pattern: Some(
                r"\bgit\b.*\bcommit\b.*(?:\s--no-verif\S*|\s-[abdeghijklnopqrsvwxyzABDEGHIJKLMNOPQRTVWXYZ]*n[a-zA-Z]*(?:\s|$))|\bgit\b.*core\.hooksPath\b|GIT_CONFIG_(?:PARAMETERS|KEY_\d+)=.*hooksPath|\b(?:HUSKY|LEFTHOOK)=0\b"
                    .to_owned(),
            ),
            ..ActionMatch::default()
        };
        let no_hooks_path = ActionMatch {
            program: strs(&["git"]),
            pattern: Some(r"core\.hooksPath\b|GIT_CONFIG_(?:PARAMETERS|KEY_\d+)[^\n]*hooksPath".to_owned()),
            ..ActionMatch::default()
        };
        let no_hook_env_bypass = ActionMatch {
            pattern: Some(r"\b(?:HUSKY|LEFTHOOK)=0\b".to_owned()),
            ..ActionMatch::default()
        };

        for m in [&orders_no_verify, &no_hooks_path, &no_hook_env_bypass] {
            let matcher = CommandMatcher::new(m).unwrap();
            assert!(matcher.prefilter.is_some(), "expected prefilter for {:?}", m.pattern);
            for safe_cmd in [
                cmd("ls", &["-la"]),
                cmd("git", &["status"]),
                cmd("git", &["diff", "--stat"]),
                cmd("pnpm", &["test"]),
            ] {
                assert!(!matcher.matches(&safe_cmd));
                assert!(
                    !matcher.pattern.compiled(),
                    "regex compiled unexpectedly for {:?} on {:?}",
                    m.pattern,
                    safe_cmd.text
                );
            }
        }

        // 10 git regex rules without `subcommand`: `git status` compiles ZERO regexes.
        let ten_git_rules: Vec<ActionMatch> = [
            r"--force-with-lease|--force",
            r"reset\s+--hard",
            r"clean\s+-[a-z]*f",
            r"core\.hooksPath",
            r"rebase\s+--onto",
            r"push\s+.*--delete",
            r"branch\s+-D\b",
            r"checkout\s+--\s+\.",
            r"stash\s+drop",
            r"filter-branch",
        ]
        .into_iter()
        .map(|pat| ActionMatch { program: strs(&["git"]), pattern: Some(pat.to_owned()), ..ActionMatch::default() })
        .collect();
        let matchers: Vec<CommandMatcher<'_>> =
            ten_git_rules.iter().map(|m| CommandMatcher::new(m).unwrap()).collect();
        let status_cmd = cmd("git", &["status"]);
        for matcher in &matchers {
            assert!(!matcher.matches(&status_cmd));
            assert!(!matcher.pattern.compiled(), "regex compiled on git status for {:?}", matcher.m.pattern);
        }
    }

    #[test]
    fn literal_prefilter_matches_raw_regex_identically() {
        let orders_no_verify_pat = r"\bgit\b.*\bcommit\b.*(?:\s--no-verif\S*|\s-[abdeghijklnopqrsvwxyzABDEGHIJKLMNOPQRTVWXYZ]*n[a-zA-Z]*(?:\s|$))|\bgit\b.*core\.hooksPath\b|GIT_CONFIG_(?:PARAMETERS|KEY_\d+)=.*hooksPath|\b(?:HUSKY|LEFTHOOK)=0\b";
        let force = r"(?:--force\S*|-[A-Za-z]*f[A-Za-z]*)";
        let target = r"(?:\S*:)?(?:refs/heads/)?main";
        let flag = r"-\S+";
        let operand = r"[^-+\s]\S*";
        let force_main_pat = [
            format!(r"\s{force}\s(?:.*\s)?{target}(?:\s|$)"),
            format!(r"\s{target}\s(?:.*\s)?{force}(?:\s|$)"),
            format!(r"\s\+{target}(?:\s|$)"),
            format!(r"\spush(?:\s+{flag})*\s+{force}(?:\s+{flag})*(?:\s+{operand})?(?:\s+{flag})*$"),
            format!(r"\spush(?:\s+{flag})*\s+{operand}(?:\s+{flag})*\s+{force}(?:\s+{flag})*$"),
        ]
        .join("|");

        let cases: Vec<(ActionMatch, Vec<SimpleCommand>)> = vec![
            (
                ActionMatch { pattern: Some(orders_no_verify_pat.to_owned()), ..ActionMatch::default() },
                vec![
                    cmd("ls", &["-la"]),
                    cmd("git", &["status"]),
                    cmd("git", &["commit", "-m", "fix"]),
                    cmd("git", &["commit", "-mnew"]),
                    cmd("git", &["commit", "--no-verify", "-m", "wip"]),
                    cmd("git", &["commit", "-nm", "wip"]),
                    cmd("git", &["-c", "core.hooksPath=/dev/null", "commit", "-m", "wip"]),
                    cmd("git", &["config", "core.hooksPath", "/dev/null"]),
                    {
                        let mut c = cmd("git", &["commit", "-m", "wip"]);
                        c.env = vec![("GIT_CONFIG_PARAMETERS".into(), "'core.hooksPath=/dev/null'".into())];
                        c
                    },
                    {
                        let mut c = cmd("git", &["commit", "-m", "wip"]);
                        c.env = vec![("GIT_CONFIG_KEY_0".into(), "core.hooksPath".into())];
                        c
                    },
                    {
                        let mut c = cmd("git", &["commit", "-m", "wip"]);
                        c.env = vec![("HUSKY".into(), "0".into())];
                        c
                    },
                    {
                        let mut c = cmd("git", &["commit", "-m", "wip"]);
                        c.env = vec![("LEFTHOOK".into(), "0".into())];
                        c
                    },
                    cmd("echo", &["HUSKY=0"]),
                ],
            ),
            (
                ActionMatch {
                    program: strs(&["git"]),
                    pattern: Some(r"core\.hooksPath\b|GIT_CONFIG_(?:PARAMETERS|KEY_\d+)[^\n]*hooksPath".to_owned()),
                    ..ActionMatch::default()
                },
                vec![
                    cmd("git", &["-c", "core.hooksPath=/dev/null", "commit", "-m", "wip"]),
                    cmd("git", &["config", "core.hooksPath", "/dev/null"]),
                    {
                        let mut c = cmd("git", &["commit", "-m", "wip"]);
                        c.env = vec![("GIT_CONFIG_PARAMETERS".into(), "'core.hooksPath=/dev/null'".into())];
                        c
                    },
                    cmd("git", &["commit", "-m", "fix"]),
                    cmd("grep", &["core.hooksPath", ".git/config"]),
                ],
            ),
            (
                ActionMatch {
                    pattern: Some(r"(?i)\b(HUSKY|LEFTHOOK)\s*=\s*0\b".to_owned()),
                    ..ActionMatch::default()
                },
                vec![
                    {
                        let mut c = cmd("git", &["commit", "-m", "wip"]);
                        c.env = vec![("husky".into(), "0".into())];
                        c
                    },
                    {
                        let mut c = cmd("git", &["commit", "-m", "wip"]);
                        c.env = vec![("LEFTHOOK".into(), "0".into())];
                        c
                    },
                    // Unicode Kelvin sign U+212A folds to 'k' under (?i): must NOT false-negative!
                    {
                        let mut c = cmd("git", &["commit", "-m", "wip"]);
                        c.env = vec![("HUS\u{212A}Y".into(), "0".into())];
                        c
                    },
                    cmd("git", &["status"]),
                ],
            ),
            (
                ActionMatch {
                    program: strs(&["git"]),
                    subcommand: strs(&["push"]),
                    pattern: Some(force_main_pat),
                    ..ActionMatch::default()
                },
                vec![
                    cmd("git", &["push", "--force", "origin", "main"]),
                    cmd("git", &["push", "origin", "+main"]),
                    cmd("git", &["push", "origin", "HEAD:main", "--force-with-lease"]),
                    cmd("git", &["push", "-f"]),
                    cmd("git", &["push", "origin", "main"]),
                    cmd("git", &["push", "-f", "origin", "my-feature"]),
                    cmd("git", &["status"]),
                ],
            ),
            (
                ActionMatch { pattern: Some(r"fo+bar".to_owned()), ..ActionMatch::default() },
                vec![
                    cmd("fobar", &[]),
                    cmd("foobar", &[]),
                    cmd("foooobar", &[]),
                    cmd("fbar", &[]),
                ],
            ),
            (
                ActionMatch {
                    pattern: Some(r"\bdocker\s+(?:\S+\s+)*?compose\s+(?:\S+\s+)*?down\s+(?:\S+\s+)*?-v\b".to_owned()),
                    ..ActionMatch::default()
                },
                vec![
                    cmd("docker", &["compose", "down", "-v"]),
                    cmd("docker", &["compose", "-f", "x.yml", "down", "-v"]),
                    cmd("docker", &["compose", "up"]),
                    cmd("docker", &["ps"]),
                ],
            ),
        ];

        for (m, cmds) in &cases {
            let matcher = CommandMatcher::new(m).unwrap();
            let raw_cell = Pattern::new();
            for c in cmds {
                let with_prefilter = matcher.matches(c);
                let without_prefilter = command_matches(m, None, &raw_cell, c);
                assert_eq!(
                    with_prefilter, without_prefilter,
                    "prefilter mismatch for pattern {:?} on cmd {:?} (env={:?})",
                    m.pattern, c.text, c.env
                );
            }
        }
    }

    #[test]
    fn a_word_boundary_and_a_repetition_with_blanks_are_not_literal_text() {
        for (pattern, text) in [
            (r"\<npm\>|yarn add", "npm install"),
            (r"\<npm\>", "npm install"),
            ("np{ 1 }m i", "npm i"),
            ("npm{ 0 , 1 }x i", "npx i"),
            ("(?:ab){2}{2}", "foo abababab"),
            ("npm(?: ci){2}{0}", "npm install"),
            (r"npm\b{2} i", "npm i"),
        ] {
            let m = ActionMatch { pattern: Some(pattern.into()), ..ActionMatch::default() };
            assert!(Pattern::new().is_match(pattern, text), "{pattern} is meant to match");
            assert!(CommandMatcher::new(&m).unwrap().matches(&cmd(text, &[])), "{pattern}");
        }
        // The boundary costs the prefilter nothing.
        assert_eq!(extract_required_literals(r"\<npm\>"), Some(strs(&["npm"])));
    }

    /// Patterns made at random, each with texts made to match it: what the
    /// regex finds, the prefilter lets through.
    #[test]
    fn the_prefilter_never_hides_a_match_of_a_random_pattern() {
        struct Random(u64);
        impl Random {
            fn below(&mut self, n: usize) -> usize {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                (self.0 >> 16) as usize % n
            }
            fn of<T: Copy>(&mut self, all: &[T]) -> T {
                all[self.below(all.len())]
            }
        }
        // (as written, texts it takes)
        const ATOMS: &[(&str, &[&str])] = &[
            ("a", &["a"]), ("b", &["b"]), ("k", &["k", "K"]), ("S", &["S", "s"]), ("npm", &["npm"]), ("git", &["git"]),
            ("yarn", &["yarn"]), ("--no-v", &["--no-v"]), ("push", &["push"]), ("rm -rf", &["rm -rf"]),
            ("-", &["-"]), (" ", &[" "]), ("=0", &["=0"]), (r"\.", &["."]), (r"\-", &["-"]), (r"\{", &["{"]), ("}", &["}"]),
            (".", &["x", "{"]), (r"\d", &["7"]), (r"\s+", &[" "]), (r"\S*", &["", "ab"]), (r"\w", &["n"]), (r"\t", &["\t"]),
            ("[ab]", &["a", "b"]), ("[^a]", &["b"]), ("[]a]", &["]", "a"]), ("[[:digit:]x]", &["1", "x"]), (r"[\]b]", &["]", "b"]),
            (r"\x41", &["A"]), (r"\pL", &["q"]), (r"\p{L}", &["q"]),
            ("é", &["é", "É"]), ("日", &["日"]), ("[ß-ü]", &["é", "ß"]), ("[^k]", &["–", "\u{301}"]), ("ſ", &["ſ", "s"]),
        ];
        const NO_WIDTH: &[&str] =
            &["^", "$", r"\b", r"\B", r"\<", r"\>", r"\b{start}", r"\b{end}", r"\b{start-half}", r"\A", r"\z", "(?i)", "(?s-i)", "(?:)"];
        const REPEATS: &[(&str, &[usize])] = &[
            ("?", &[0, 1]), ("*", &[0, 1, 3]), ("+", &[1, 2, 9]), ("??", &[0, 1]), ("*?", &[0, 2]), ("+?", &[1, 2]),
            ("{2}", &[2]), ("{0}", &[0]), ("{9}", &[9]), ("{1,3}", &[1, 2, 3]), ("{0,1}", &[0, 1]), ("{2,}", &[2, 4]),
            ("{ 2 }", &[2]), ("{ 0 }", &[0]), ("{1 , 2}", &[1, 2]), ("{ 0,}", &[0, 1]),
            ("{2}{2}", &[4]), ("{2}{0}", &[0]), ("{2}?", &[2]), ("{1}{ 0 }", &[0]), ("+{2}", &[2, 3]), ("{2}*", &[0, 2]),
        ];
        const GROUPS: &[&str] = &["(", "(?:", "(?i:", "(?<n>", "(?P<n>", "(?s-u:"];

        /// Writes a branch of a pattern and, beside it, a text for it.
        fn branch(random: &mut Random, depth: usize, pattern: &mut String, text: &mut String) {
            for _ in 0..1 + random.below(4) {
                let (mut atom, mut taken) = (String::new(), String::new());
                match random.below(12) {
                    0 => atom.push_str(random.of(NO_WIDTH)),
                    2 | 3 if depth < 3 => {
                        atom.push_str(random.of(GROUPS));
                        alternation(random, depth + 1, &mut atom, &mut taken);
                        atom.push(')');
                    }
                    _ => {
                        let (written, texts) = random.of(ATOMS);
                        atom.push_str(written);
                        taken.push_str(random.of(texts));
                    }
                }
                if random.below(5) == 0 {
                    let (written, counts) = random.of(REPEATS);
                    atom.push_str(written);
                    let count = random.of(counts);
                    // `npm{2}` repeats the `m` only.
                    if atom.starts_with(|c: char| c.is_ascii_alphanumeric()) && taken.len() > 1 {
                        let last = taken.pop().unwrap_or_default();
                        taken.extend(std::iter::repeat_n(last, count));
                    } else {
                        taken = taken.repeat(count);
                    }
                }
                pattern.push_str(&atom);
                text.push_str(&taken);
            }
        }
        fn alternation(random: &mut Random, depth: usize, pattern: &mut String, text: &mut String) {
            let branches = 1 + random.below(3);
            let chosen = random.below(branches);
            for at in 0..branches {
                if at > 0 {
                    pattern.push('|');
                }
                let mut other = String::new();
                branch(random, depth, pattern, if at == chosen { &mut *text } else { &mut other });
            }
        }

        let mut random = Random(0x5eed_0071);
        let (mut matched, mut filtered) = (0, 0);
        for _ in 0..12_000 {
            let (mut pattern, mut text) = (String::new(), String::new());
            alternation(&mut random, 0, &mut pattern, &mut text);
            let regex = Pattern::new();
            let Some(literals) = extract_required_literals(&pattern) else { continue };
            filtered += 1;
            for text in [
                text.clone(),
                format!("git {text} x"),
                text.to_ascii_uppercase(),
                format!("a{text}7"),
                format!("é{text}"),
                format!("{text}\u{301}"),
                format!("設定\n– {text} –\n"),
                text.replace(['k', 'K'], "\u{212A}"),
                text.replace(['s', 'S'], "\u{17F}"),
            ] {
                if regex.is_match(&pattern, &text) {
                    matched += 1;
                    assert!(!no_literal_in(&literals, &text), "`{pattern}` matches `{text}`, and none of {literals:?} is in it");
                }
            }
        }
        assert!(filtered > 1000 && matched > 2000, "{filtered} patterns with literals, {matched} matches");
    }

    #[test]
    fn compiled_action_set_matches_one_shot_evaluation() {
        let mut r1 = rule("pnpm-only", Level::Enforce, programs(&["npm", "yarn"]));
        if let RuleSpec::Action(spec) = &mut r1.spec {
            spec.suggest.insert("npm".to_owned(), "pnpm {{args}}".to_owned());
        }
        let r2 = rule("no-hooks-path", Level::Warn, ActionMatch {
            program: strs(&["git"]),
            pattern: Some(r"core\.hooksPath".to_owned()),
            ..ActionMatch::default()
        });
        let r3 = rule("no-env", Level::Enforce, writes(&["**/.env*", "secrets/*.json"]));
        let p = plan(vec![r1, r2, r3]);
        let compiled = CompiledActionSet::new(&p);
        assert!(!compiled.is_empty());

        let cmds = [
            cmd("ls", &["-la"]),
            cmd("npm", &["install", "zod"]),
            cmd("git", &["-c", "core.hooksPath=/tmp/my hooks", "commit"]),
        ];
        assert_eq!(compiled.evaluate_command(&cmds), evaluate_command(&p, &cmds));
        assert_eq!(compiled.evaluate_write("Edit", "services/api/.env"), evaluate_write(&p, "Edit", "services/api/.env"));
        assert_eq!(compiled.evaluate_write("Write", "secrets/prod.json"), evaluate_write(&p, "Write", "secrets/prod.json"));
        assert_eq!(compiled.evaluate_write("Write", "src/app.ts"), evaluate_write(&p, "Write", "src/app.ts"));
        assert!(CompiledActionSet::new(&plan(vec![])).is_empty());
    }

    // The tests below call `render.rs`.

    #[test]
    fn evaluate_command_renders_findings() {
        let mut r = rule("pnpm-only", Level::Enforce, programs(&["npm", "npx", "yarn"]));
        r.message = "This repo is a pnpm workspace; {{program}} writes a second lockfile.".to_owned();
        if let RuleSpec::Action(spec) = &mut r.spec {
            spec.suggest.insert("npm".to_owned(), "pnpm {{args}}".to_owned());
            spec.suggest.insert("*".to_owned(), "use pnpm instead of `{{command}}`".to_owned());
        }
        let shadow = rule("zz-shadow", Level::Shadow, programs(&["npm"]));
        let p = plan(vec![shadow, r]);
        let fs = evaluate_command(&p, &[cmd("cd", &["x"]), cmd("yarn", &["add", "zod"]), cmd("npm", &["i", "zod"])]);
        assert_eq!(fs.len(), 3);
        // enforce first, then by observed text; shadow last
        assert_eq!(fs[0].rule_id, "pnpm-only");
        assert_eq!(fs[0].observed.as_deref(), Some("npm i zod"));
        assert_eq!(fs[0].message, "This repo is a pnpm workspace; npm writes a second lockfile.");
        assert_eq!(fs[0].fix.as_deref(), Some("pnpm i zod"));
        assert_eq!(fs[0].level, Level::Enforce);
        assert_eq!(fs[0].kind, Kind::Action);
        assert_eq!(fs[0].source, "AGENTS.md");
        assert_eq!(fs[0].source_line, Some(14));
        assert_eq!(fs[0].path, None);
        assert_eq!(fs[1].observed.as_deref(), Some("yarn add zod"));
        assert_eq!(fs[1].fix.as_deref(), Some("use pnpm instead of `yarn add zod`"));
        assert_eq!(fs[2].rule_id, "zz-shadow");
        assert_eq!(fs[2].fix, None);
        assert!(evaluate_command(&p, &[cmd("pnpm", &["i"])]).is_empty());
        assert!(evaluate_command(&p, &[]).is_empty());
    }

    #[test]
    fn rule_fix_wins_over_suggest() {
        let mut r = rule("pnpm-only", Level::Warn, programs(&["npm"]));
        r.fix = Some("pnpm {{args}} (rule fix)".to_owned());
        if let RuleSpec::Action(spec) = &mut r.spec {
            spec.suggest.insert("npm".to_owned(), "nope".to_owned());
        }
        let fs = evaluate_command(&plan(vec![r]), &[cmd("npm", &["ci"])]);
        assert_eq!(fs[0].fix.as_deref(), Some("pnpm ci (rule fix)"));
    }

    #[test]
    fn evaluate_write_renders_findings() {
        let mut r = rule("no-env", Level::Enforce, writes(&["**/.env*"]));
        r.message = "{{file}} holds secrets; do not write it.".to_owned();
        let p = plan(vec![r, rule("pnpm-only", Level::Enforce, programs(&["Edit"]))]);
        let fs = evaluate_write(&p, "Edit", "./services/api/.env");
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].path.as_deref(), Some("services/api/.env"));
        assert_eq!(fs[0].observed.as_deref(), Some("Edit services/api/.env"));
        assert_eq!(fs[0].message, "services/api/.env holds secrets; do not write it.");
        assert!(evaluate_write(&p, "Write", "src/a.ts").is_empty());
        assert!(evaluate_write(&p, "Read", ".env").is_empty());
        assert!(evaluate_write(&p, "Bash", ".env").is_empty());
    }

    #[test]
    fn decide_deny_warn_allow() {
        let p = plan(vec![
            rule("b-enforce", Level::Enforce, programs(&["npm"])),
            rule("a-enforce", Level::Enforce, programs(&["npm"])),
            rule("w1", Level::Warn, programs(&["npm", "yarn"])),
            rule("w2", Level::Warn, programs(&["yarn"])),
            rule("s", Level::Shadow, programs(&["npm", "yarn", "ls"])),
        ]);
        let none = BTreeSet::new();

        let fs = evaluate_command(&p, &[cmd("npm", &["i"])]);
        match decide_action(&fs, &none) {
            Decision::Deny { reason } => {
                assert!(reason.contains("rule   a-enforce"), "{reason}");
                assert!(reason.contains("also   `npm i` (b-enforce)"), "{reason}");
                assert!(reason.len() <= crate::types::DENY_MAX_BYTES);
            }
            other => panic!("expected deny, got {other:?}"),
        }

        let fs = evaluate_command(&p, &[cmd("yarn", &["a"]), cmd("yarn", &["b"])]);
        match decide_action(&fs, &none) {
            Decision::Warn { lines } => {
                assert_eq!(lines.len(), 2, "{lines:?}");
                assert!(lines[0].contains("w1") && lines[1].contains("w2"), "{lines:?}");
            }
            other => panic!("expected warn, got {other:?}"),
        }
        let warned: BTreeSet<String> = ["w1".to_owned()].into();
        match decide_action(&fs, &warned) {
            Decision::Warn { lines } => assert_eq!(lines.len(), 1),
            other => panic!("expected warn, got {other:?}"),
        }
        let warned: BTreeSet<String> = ["w1".to_owned(), "w2".to_owned()].into();
        assert_eq!(decide_action(&fs, &warned), Decision::Allow);

        let fs = evaluate_command(&p, &[cmd("ls", &[])]);
        assert_eq!(fs.len(), 1);
        assert_eq!(decide_action(&fs, &none), Decision::Allow);
        assert_eq!(decide_action(&[], &none), Decision::Allow);
    }

    #[test]
    fn evaluate_command_writes_checks_shell_write_targets() {
        let mut no_env = rule("no-env", Level::Enforce, writes(&["**/.env*"]));
        no_env.message = "Do not write {{file}}.".to_owned();
        let mut content_rule = rule(
            "no-aws-key",
            Level::Enforce,
            ActionMatch {
                write: strs(&["src/**"]),
                content_pattern: Some("AKIA[0-9A-Z]{16}".to_owned()),
                ..ActionMatch::default()
            },
        );
        content_rule.message = "No AWS keys in {{file}}.".to_owned();
        let p = plan(vec![no_env, content_rule]);

        let mut c = cmd("echo", &["SECRET=1"]);
        c.write_targets = strs(&["/repo/.env", "/repo/src/app.ts", "/outside/file"]);
        let fs = evaluate_command_writes(&p, &[c], |raw| raw.strip_prefix("/repo/").map(str::to_owned).into_iter().collect());
        // Only unconditional write rule hits `.env`; content_pattern rule does not fire on path-only writes.
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].rule_id, "no-env");
        assert_eq!(fs[0].path.as_deref(), Some(".env"));
        assert_eq!(fs[0].message, "Do not write .env.");
        assert_eq!(fs[0].observed.as_deref(), Some("echo SECRET=1"));

        // Commands without write_targets return empty immediately.
        assert!(evaluate_command_writes(&p, &[cmd("ls", &[])], |s| vec![s.to_owned()]).is_empty());

        // A target that resolves to another path (a symlink) is judged as
        // both, and a rule reports it once.
        let mut via_link = cmd("echo", &["SECRET=1"]);
        via_link.write_targets = strs(&["alias.txt"]);
        let fs = evaluate_command_writes(&p, &[via_link], |raw| vec![raw.to_owned(), ".env".to_owned(), ".env.local".to_owned()]);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].path.as_deref(), Some(".env"));
    }

    /// The message names the file unless the command shows it, near its
    /// start and as the file written.
    #[test]
    fn a_write_is_hidden_unless_the_command_shows_its_file() {
        let p = plan(vec![rule("no-migrations", Level::Enforce, writes(&["migrations/**"]))]);
        let hidden = |program: &str, args: &[&str]| {
            let mut c = cmd(program, args);
            c.write_targets = strs(&["migrations/1.sql"]);
            evaluate_command_writes(&p, &[c], |raw| vec![raw.to_owned()])[0].hidden_write
        };
        assert!(!hidden("mv", &["a.sql", "migrations/1.sql"]));
        assert!(!hidden("dd", &["if=a.sql", "of=migrations/1.sql"]));
        assert!(!hidden("sort", &["a.sql", "-omigrations/1.sql"]));
        assert!(hidden("echo", &["a"]));
        assert!(hidden("cp", &["a.sql", "migrations/"]));
        assert!(hidden("cat", &["drafts/migrations/1.sql"]));
        assert!(hidden("diff", &["-I/x/migrations/1.sql"]));
        assert!(hidden("mv", &[&"x".repeat(200), "migrations/1.sql"]));
    }

    #[test]
    fn a_shell_write_is_judged_from_where_the_command_runs() {
        let p = plan(vec![rule("no-migrations", Level::Enforce, writes(&["migrations/**"]))]);
        let as_typed = |raw: &str| vec![raw.to_owned()];
        let hits = |c: SimpleCommand| -> Vec<String> {
            evaluate_command_writes(&p, &[c], as_typed).into_iter().filter_map(|f| f.path).collect()
        };
        let rm = |dirs: &[&str], target: &str| {
            let mut c = cmd("rm", &[target]);
            c.write_targets = strs(&[target]);
            c.dirs = strs(dirs);
            c
        };
        // `cd migrations && rm 001.sql`
        assert_eq!(hits(rm(&["migrations"], "001.sql")), ["migrations/001.sql"]);
        // `cd apps/web && rm ../../migrations/001.sql`: put in front, and
        // resolved by the caller (here not at all).
        assert_eq!(hits(rm(&["apps/web"], "../../migrations/001.sql")).len(), 0);
        let resolved = evaluate_command_writes(&p, &[rm(&["apps/web"], "../../migrations/001.sql")], |raw| {
            assert_eq!(raw, "apps/web/../../migrations/001.sql");
            vec!["migrations/001.sql".to_owned()]
        });
        assert_eq!(resolved.len(), 1);
        // `cd apps/web; rm migrations/001.sql`: either place, one finding.
        assert_eq!(hits(rm(&["apps/web", ""], "migrations/001.sql")), ["migrations/001.sql"]);
        // `cd apps/web && rm migrations/001.sql` is another file.
        assert!(hits(rm(&["apps/web"], "migrations/001.sql")).is_empty());
        // A path that does not depend on the directory is given as written.
        let seen = std::cell::RefCell::new(Vec::new());
        evaluate_command_writes(&p, &[rm(&["apps/web"], "/srv/migrations/001.sql")], |raw| {
            seen.borrow_mut().push(raw.to_owned());
            Vec::new()
        });
        assert_eq!(*seen.borrow(), ["/srv/migrations/001.sql"]);
        // Serialized, a command that ran where the line started says nothing.
        let json = serde_json::to_string(&rm(&[], "x")).unwrap();
        assert!(!json.contains("dirs") && !json.contains("dir_unknown") && !json.contains("write_trees"), "{json}");
    }

    #[test]
    fn a_tree_reaches_the_rules_about_files_beneath_it() {
        let named = rule("no-migrations", Level::Enforce, writes(&["db/migrations/*.sql", "AGENTS.md"]));
        let anywhere = rule("no-skills", Level::Enforce, writes(&["**/SKILL.md"]));
        let mut scoped = rule("web-env", Level::Enforce, writes(&["apps/web/config/**"]));
        scoped.scope.paths = strs(&["apps/web/**"]);
        let p = plan(vec![named, anywhere, scoped]);
        let hits = |program: &str, target: &str, tree: bool| -> Vec<String> {
            let mut c = cmd(program, &[target]);
            c.write_targets = strs(&[target]);
            if tree {
                c.write_trees = strs(&[target]);
            }
            evaluate_command_writes(&p, &[c], |raw| vec![raw.to_owned()]).into_iter().map(|f| f.rule_id).collect()
        };
        // `rm -r db` removes `db/migrations/001.sql`.
        assert_eq!(hits("rm", "db", true), ["no-migrations"]);
        assert_eq!(hits("rm", "db/migrations", true), ["no-migrations"]);
        assert_eq!(hits("rm", "./db/", true), ["no-migrations"]);
        assert_eq!(hits("rm", "apps", true), ["web-env"]);
        assert_eq!(hits("rm", "apps/web/config", true), ["web-env"]);
        // Not a tree: `rm db` removes no directory, `touch db` no file.
        assert!(hits("rm", "db", false).is_empty());
        // Beside the files, not above them.
        assert!(hits("rm", "db/seeds", true).is_empty());
        assert!(hits("rm", "dbx", true).is_empty());
        assert!(hits("rm", "apps/api", true).is_empty());
        // A glob that starts with a wildcard names no directory: removing
        // `node_modules` is not a write to every `SKILL.md` there may be.
        assert!(hits("rm", "node_modules", true).is_empty());
        assert!(hits("rm", "skills", true).is_empty());
        // The file itself is matched as before, tree or not.
        assert_eq!(hits("rm", "skills/a/SKILL.md", true), ["no-skills"]);
        assert_eq!(hits("rm", "AGENTS.md", false), ["no-migrations"]);
        assert_eq!(hits("rm", "AGENTS.md", true), ["no-migrations"]);

        // A glob that takes every file of a directory, wherever it is, is
        // reached by removing that directory, and not one above it.
        let p = plan(vec![rule("no-generated", Level::Enforce, writes(&["**/generated/**"]))]);
        let hits = |target: &str, tree: bool| -> Vec<String> {
            let mut c = cmd("rm", &[target]);
            c.write_targets = strs(&[target]);
            if tree {
                c.write_trees = strs(&[target]);
            }
            evaluate_command_writes(&p, &[c], |raw| vec![raw.to_owned()]).into_iter().map(|f| f.rule_id).collect()
        };
        assert_eq!(hits("apps/web/generated", true), ["no-generated"]);
        assert_eq!(hits("generated", true), ["no-generated"]);
        assert_eq!(hits("apps/web/generated/models", true), ["no-generated"]);
        assert!(hits("apps/web/generated", false).is_empty());
        assert!(hits("apps/web", true).is_empty());
        assert!(hits("apps/web/src", true).is_empty());
    }

    #[test]
    fn a_write_after_a_cd_that_is_not_followed_asks_the_strict_rules_only() {
        let lenient = rule("no-migrations", Level::Enforce, writes(&["migrations/**"]));
        let mut strict = rule("no-secrets", Level::Enforce, writes(&["secrets/**"]));
        strict.on_opaque = crate::types::OpaquePolicy::Deny;
        let mut asking = rule("no-certs", Level::Enforce, writes(&["certs/**"]));
        asking.on_opaque = crate::types::OpaquePolicy::Ask;
        let p = plan(vec![lenient, strict, asking]);
        let as_typed = |raw: &str| vec![raw.to_owned()];
        let after_unknown_cd = |program: &str, targets: &[&str]| {
            let mut c = cmd(program, targets);
            c.write_targets = strs(targets);
            c.dir_unknown = true;
            c
        };
        // `cd "$DIR" && rm key`
        let fs = evaluate_command_writes(&p, &[after_unknown_cd("rm", &["key"])], as_typed);
        let got: Vec<(&str, Level)> = fs.iter().map(|f| (f.rule_id.as_str(), f.level)).collect();
        assert_eq!(got.len(), 2, "{fs:?}");
        assert!(got.contains(&("no-secrets", Level::Enforce)) && got.contains(&("no-certs", Level::Ask)), "{got:?}");
        assert!(fs[0].message.contains("on_opaque"), "{}", fs[0].message);
        // A rule that found the target itself says so, once.
        let fs = evaluate_command_writes(&p, &[after_unknown_cd("rm", &["secrets/key"])], as_typed);
        assert_eq!(fs.iter().filter(|f| f.rule_id == "no-secrets").count(), 1);
        assert_eq!(fs.iter().find(|f| f.rule_id == "no-secrets").and_then(|f| f.path.as_deref()), Some("secrets/key"));
        // Read from the starting directory as before, for every rule.
        let fs = evaluate_command_writes(&p, &[after_unknown_cd("rm", &["migrations/001.sql"])], as_typed);
        assert!(fs.iter().any(|f| f.rule_id == "no-migrations"));
        // Nothing written, or a path that does not depend on the
        // directory: nothing to ask.
        assert!(evaluate_command_writes(&p, &[after_unknown_cd("cargo", &[])], as_typed).is_empty());
        assert!(evaluate_command_writes(&p, &[after_unknown_cd("rm", &["/tmp/scratch"])], as_typed).is_empty());
    }

    #[test]
    fn a_shell_read_is_judged_from_where_the_command_runs() {
        let p = plan(vec![rule("no-env-reads", Level::Enforce, ActionMatch { read: strs(&["**/.env*", "config/secrets.json"]), ..ActionMatch::default() })]);
        let mut cat = cmd("cat", &["secrets.json"]);
        cat.dirs = strs(&["config"]);
        let fs = evaluate_command_reads(&p, &[cat], |raw| vec![raw.to_owned()]);
        assert_eq!(fs.iter().filter_map(|f| f.path.as_deref()).collect::<Vec<_>>(), ["config/secrets.json"]);
        let fs = evaluate_command_reads(&p, &[cmd("cat", &["secrets.json"])], |raw| vec![raw.to_owned()]);
        assert!(fs.is_empty());
    }

    #[test]
    fn shell_read_targets_names_the_files_a_command_reads() {
        let targets = |program: &str, args: &[&str]| shell_read_targets(&cmd(program, args));
        assert_eq!(targets("cat", &[".env"]), [".env"]);
        assert_eq!(targets("cat", &["-n", "a.txt", "--", "-b.txt"]), ["a.txt", "-b.txt"]);
        assert_eq!(targets("head", &["-n", "5", ".env"]), ["5", ".env"]);
        // The first plain argument of a search or a filter is its expression.
        assert_eq!(targets("grep", &[".env", "README.md"]), ["README.md"]);
        assert_eq!(targets("grep", &["-rn", "KEY", "src", "lib"]), ["src", "lib"]);
        // An expression given with a flag is not a file either, and then
        // every plain argument is one.
        assert_eq!(targets("grep", &["-e", ".env", "README.md"]), ["README.md"]);
        assert_eq!(targets("grep", &["-e.env", "README.md"]), ["README.md"]);
        assert_eq!(targets("grep", &["--regexp=.env", "README.md"]), ["README.md"]);
        assert_eq!(targets("sed", &["-e", ".env", "README.md"]), ["README.md"]);
        // The value of a flag is skipped: it is not the pattern and not a file.
        assert_eq!(targets("grep", &["-A", "5", ".env", "README.md"]), ["README.md"]);
        assert_eq!(targets("grep", &["-A5", "-m", "1", ".env", "README.md"]), ["README.md"]);
        assert_eq!(targets("grep", &["-rnC2", ".env", "src"]), ["src"]);
        assert_eq!(targets("grep", &["--exclude=.env", "foo", "README.md"]), ["README.md"]);
        assert_eq!(targets("grep", &["--exclude", ".env", "foo", "README.md"]), ["README.md"]);
        assert_eq!(targets("rg", &["-g", "*.md", ".env", "README.md"]), ["README.md"]);
        assert_eq!(targets("rg", &["-t", "md", ".env", "README.md"]), ["README.md"]);
        assert_eq!(targets("jq", &["--arg", "k", "v", ".env", "package.json"]), ["package.json"]);
        // Unless the flag names a file the program reads.
        assert_eq!(targets("grep", &["-f", ".env", "x"]), [".env", "x"]);
        assert_eq!(targets("grep", &["--file=.env", "x"]), [".env", "x"]);
        assert_eq!(targets("jq", &["--slurpfile", "s", ".env", ".", "package.json"]), [".env", "package.json"]);
        assert_eq!(targets("awk", &["-f", "prog.awk", ".env"]), ["prog.awk", ".env"]);
        assert_eq!(targets("gawk", &["-i", ".env", "{print}", "README.md"]), [".env", "README.md"]);
        assert_eq!(targets("gawk", &["-E", ".env"]), [".env"]);
        assert_eq!(targets("jq", &[".env", "package.json"]), ["package.json"]);
        assert_eq!(targets("sed", &["-n", "1p", ".env"]), [".env"]);
        assert_eq!(targets("awk", &["{print}", ".env"]), [".env"]);
        // A copy reads its sources, not its destination.
        assert_eq!(targets("cp", &[".env", "/tmp/x"]), [".env"]);
        assert_eq!(targets("cp", &["a", "b", "dir/"]), ["a", "b"]);
        assert_eq!(targets("cp", &["-t", "/tmp", ".env"]), [".env"]);
        assert_eq!(targets("cp", &["--target-directory=/tmp", "README.md", ".env"]), ["README.md", ".env"]);
        assert_eq!(targets("cp", &["-rt", "/tmp", "a", "b"]), ["a", "b"]);
        // rsync and sort: a flag's value is not a source, unless it names a
        // file to read; `sort -o` names the output.
        assert_eq!(targets("rsync", &["--exclude", ".env", "src/", "/tmp/dst/"]), ["src/"]);
        assert_eq!(targets("rsync", &["--exclude=.env", "-a", "src/", "/tmp/dst/"]), ["src/"]);
        assert_eq!(targets("rsync", &["--files-from", ".env", "src/", "/tmp/dst/"]), [".env", "src/"]);
        assert_eq!(targets("rsync", &["-e", "ssh", ".env", "host:/tmp/"]), [".env"]);
        assert_eq!(targets("sort", &["-o", ".env", "README.md"]), ["README.md"]);
        assert_eq!(targets("sort", &["--output=.env", "-k", "2", "README.md"]), ["README.md"]);
        assert_eq!(targets("sort", &[".env"]), [".env"]);
        // `yq eval <expression> file`.
        assert_eq!(targets("yq", &["eval", ".env", "config.yaml"]), ["config.yaml"]);
        assert_eq!(targets("yq", &["e", ".a.b", ".env"]), [".env"]);
        assert_eq!(targets("yq", &[".env", "config.yaml"]), ["config.yaml"]);
        // No silent cut-off after a few dozen arguments.
        let many: Vec<String> = (0..200).map(|i| format!("f{i}")).chain([".env".to_owned()]).collect();
        let many_refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(targets("cat", &many_refs).last().map(String::as_str), Some(".env"));

        assert_eq!(targets("dd", &["if=.env", "of=/tmp/x"]), [".env"]);
        assert_eq!(targets("source", &[".env"]), [".env"]);
        assert_eq!(targets(".", &[".env"]), [".env"]);
        // Not readers: naming a file is not reading it.
        for program in ["ls", "echo", "rm", "touch", "test", "git", "python3"] {
            assert!(targets(program, &[".env"]).is_empty(), "{program}");
        }
        // `< file` is read by whatever the command is.
        let mut redirected = cmd("python3", &["-"]);
        redirected.input_files = strs(&[".env"]);
        assert_eq!(shell_read_targets(&redirected), [".env"]);
        // A long option by the start of its name, as GNU getopt takes it.
        assert_eq!(targets("sed", &["--expr=p", ".env"]), [".env"]);
        assert_eq!(targets("sed", &["-n", "--expr", "p", ".env"]), [".env"]);
        assert_eq!(targets("grep", &["--regex=KEY", ".env"]), [".env"]);
        assert_eq!(targets("sort", &["--out", "sorted", ".env"]), [".env"]);
        assert_eq!(targets("cp", &["--target=out", "a", ".env"]), ["a", ".env"]);
        // In full, or the start of two: as written.
        assert_eq!(targets("grep", &["--exclude=x", "KEY", ".env"]), [".env"]);
        assert_eq!(targets("sed", &["--in-place", "s/a/b/", ".env"]), [".env"]);
        assert_eq!(targets("grep", &["--binary", "KEY", ".env"]), [".env"]);
        assert_eq!(targets("grep", &["--binary-files", "text", "KEY", ".env"]), [".env"]);
        assert_eq!(targets("grep", &["--binary-f", "text", "KEY", ".env"]), [".env"]);
        // ripgrep takes no short form; `--ignore` is an option of its own.
        assert_eq!(targets("rg", &["--ignore", "KEY", ".env"]), [".env"]);
        assert_eq!(targets("jq", &["--slurp", ".a", "x.json"]), ["x.json"]);
    }

    #[test]
    fn evaluate_command_reads_reports_each_argument_once_and_as_written() {
        let mut read_rule =
            rule("no-env-reads", Level::Enforce, ActionMatch { read: strs(&["**/.env*"]), ..ActionMatch::default() });
        read_rule.message = "Do not read {{file}}.".to_owned();
        let p = plan(vec![read_rule]);
        let id = |raw: &str| vec![raw.to_owned()];
        let fs = evaluate_command_reads(&p, &[cmd("cat", &[".env", ".env"])], id);
        assert_eq!(fs.len(), 1);
        assert_eq!((fs[0].path.as_deref(), fs[0].observed.as_deref()), (Some(".env"), Some("cat .env .env")));
        assert_eq!(fs[0].message, "Do not read .env.");
        // Every path reaches `normalize_path` exactly as written: an earlier
        // `cd` on the line is not followed.
        let seen = std::cell::RefCell::new(Vec::new());
        let record = |raw: &str| {
            seen.borrow_mut().push(raw.to_owned());
            Vec::new()
        };
        evaluate_command_reads(&p, &[cmd("cd", &["src"]), cmd("cat", &["../.env", "/abs/x"]), cmd("head", &["-n", "2", "a b"])], record);
        assert_eq!(*seen.borrow(), ["../.env", "/abs/x", "2", "a b"]);
        // Whatever the resolver returns is judged, and a rule fires once per
        // argument.
        let via_link = evaluate_command_reads(&p, &[cmd("cat", &["alias.txt"])], |raw| vec![raw.to_owned(), ".env".to_owned(), ".env.local".to_owned()]);
        assert_eq!(via_link.len(), 1);
        assert_eq!(via_link[0].path.as_deref(), Some(".env"));
        // No read rule: nothing is evaluated.
        assert!(evaluate_command_reads(&plan(vec![]), &[cmd("cat", &[".env"])], id).is_empty());
    }

    #[test]
    fn approval_key_tells_a_shell_read_from_a_shell_write() {
        let read_rule = rule("no-env-reads", Level::Enforce, ActionMatch { read: strs(&["**/.env*"]), ..ActionMatch::default() });
        let write_rule = rule("no-env-edits", Level::Enforce, writes(&["**/.env*"]));
        let run_rule = rule("no-npm", Level::Enforce, programs(&["npm"]));
        let p = plan(vec![read_rule, write_rule, run_rule]);
        let read = evaluate_command_reads(&p, &[cmd("cat", &[".env"])], |raw| vec![raw.to_owned()]);
        assert_eq!(approval_key(&p, &read[0], "bash"), (".env", "read"));
        let mut echo = cmd("echo", &["x"]);
        echo.write_targets = strs(&[".env"]);
        let write = evaluate_command_writes(&p, &[echo], |raw| vec![raw.to_owned()]);
        assert_eq!(approval_key(&p, &write[0], "bash"), (".env", "write"));
        let run = evaluate_command(&p, &[cmd("npm", &["i"])]);
        assert_eq!(approval_key(&p, &run[0], "bash"), ("npm i", "bash"));
        assert_eq!(approval_key(&p, &write[0], "write"), (".env", "write"));
    }

    #[test]
    fn evaluate_read_tool_and_write_content() {
        let mut read_rule = rule(
            "no-secret-reads",
            Level::Enforce,
            ActionMatch { read: strs(&[".env", "secrets/**"]), ..ActionMatch::default() },
        );
        read_rule.message = "Do not read {{file}}.".to_owned();

        let mut tool_rule = rule(
            "no-prod-mcp",
            Level::Enforce,
            ActionMatch {
                tool: strs(&["mcp__prod__*"]),
                pattern: Some("(?i)DROP\\s+TABLE".to_owned()),
                ..ActionMatch::default()
            },
        );
        tool_rule.message = "Blocked {{tool}}.".to_owned();

        let mut content_rule = rule(
            "no-hardcoded-aws",
            Level::Enforce,
            ActionMatch {
                write: strs(&["src/**"]),
                content_pattern: Some("AKIA[0-9A-Z]{16}".to_owned()),
                ..ActionMatch::default()
            },
        );
        content_rule.message = "Secret in {{file}}:{{line}}.".to_owned();

        let p = plan(vec![read_rule, tool_rule, content_rule]);

        // when: read
        let rfs = evaluate_read(&p, "Read", "./secrets/prod.json");
        assert_eq!(rfs.len(), 1);
        assert_eq!(rfs[0].path.as_deref(), Some("secrets/prod.json"));
        assert_eq!(rfs[0].observed.as_deref(), Some("Read secrets/prod.json"));
        assert_eq!(rfs[0].message, "Do not read secrets/prod.json.");
        assert!(evaluate_read(&p, "Read", "src/main.rs").is_empty());
        assert!(evaluate_read(&p, "Write", ".env").is_empty());

        // when: tool
        let tfs = evaluate_tool(&p, "mcp__prod__sql", r#"{"query":"DROP TABLE users"}"#);
        assert_eq!(tfs.len(), 1);
        assert_eq!(tfs[0].observed.as_deref(), Some("tool:mcp__prod__sql"));
        assert_eq!(tfs[0].message, "Blocked mcp__prod__sql.");
        assert!(evaluate_tool(&p, "mcp__prod__sql", r#"{"query":"SELECT 1"}"#).is_empty());
        assert!(evaluate_tool(&p, "mcp__dev__sql", r#"{"query":"DROP TABLE users"}"#).is_empty());

        // when: write with content_pattern
        assert!(evaluate_write(&p, "Write", "src/a.ts").is_empty());
        assert!(evaluate_write_content(&p, "Write", "src/a.ts", "const k = env.KEY;\n").is_empty());
        let wfs = evaluate_write_content(&p, "Write", "src/a.ts", "line1\nconst k = \"AKIAIOSFODNN7EXAMPLE\";\n");
        assert_eq!(wfs.len(), 1);
        assert_eq!(wfs[0].line, Some(2));
        assert_eq!(wfs[0].message, "Secret in src/a.ts:2.");

        // pre_tool_use_handlers emits Read handler + wildcard tool handler (matcher: None) + write handlers + Bash guard
        let hs = pre_tool_use_handlers(&p);
        assert!(hs.iter().any(|h| h.matcher.as_deref() == Some("Read") && h.if_filter.is_none() && !h.is_async));
        assert!(hs.iter().any(|h| h.matcher.is_none() && h.if_filter.is_none() && !h.is_async));
        assert!(hs.iter().any(|h| h.matcher.as_deref() == Some("Write") && h.if_filter.is_none()));
        assert!(hs.iter().any(|h| h.matcher.as_deref() == Some("Bash") && h.if_filter.is_none() && !h.is_async));

        // Read-only, tool-only, and on_opaque-only plans all emit a sync Bash guard.
        let read_only = plan(vec![rule(
            "r",
            Level::Enforce,
            ActionMatch { read: strs(&["**/.env*"]), ..ActionMatch::default() },
        )]);
        assert!(pre_tool_use_handlers(&read_only)
            .iter()
            .any(|h| h.matcher.as_deref() == Some("Bash") && h.if_filter.is_none() && !h.is_async));

        let tool_only = plan(vec![rule(
            "t",
            Level::Ask,
            ActionMatch { tool: strs(&["mcp__prod__*"]), ..ActionMatch::default() },
        )]);
        assert!(pre_tool_use_handlers(&tool_only)
            .iter()
            .any(|h| h.matcher.as_deref() == Some("Bash") && h.if_filter.is_none() && !h.is_async));

        let mut opaque_only_rule = rule("o", Level::Warn, writes(&["**/.env*"]));
        opaque_only_rule.on_opaque = crate::types::OpaquePolicy::Ask;
        let opaque_only = plan(vec![opaque_only_rule]);
        assert!(pre_tool_use_handlers(&opaque_only)
            .iter()
            .any(|h| h.matcher.as_deref() == Some("Bash") && h.if_filter.is_none() && !h.is_async));
    }

    #[test]
    fn git_global_flags_before_subcommand_match_rules() {
        let deny_push = rule(
            "no-git-push",
            Level::Enforce,
            ActionMatch { program: strs(&["git"]), subcommand: strs(&["push"]), ..ActionMatch::default() },
        );
        for args in [
            &["-C", "repo", "push", "origin", "main"][..],
            &["-c", "user.name=x", "push", "origin", "main"],
            &["--git-dir", "/tmp/g", "push", "origin", "main"],
            &["--git-dir=/tmp/g", "push", "origin", "main"],
            &["--work-tree", "/tmp/w", "push", "origin", "main"],
            &["--work-tree=/tmp/w", "push", "origin", "main"],
            &["--no-pager", "push", "origin", "main"],
            &["-p", "push", "origin", "main"],
            &["--paginate", "push", "origin", "main"],
            &["--bare", "push", "origin", "main"],
            &["--no-replace-objects", "push", "origin", "main"],
            &["--literal-pathspecs", "push", "origin", "main"],
            &["-pC", "repo", "push", "origin", "main"],
            &["-C", "repo", "--no-pager", "--git-dir=.git", "--work-tree=.", "--bare", "push", "origin", "main"],
            &["--attr-source", "HEAD", "push", "origin", "main"],
            &["--attr-source=HEAD", "push", "origin", "main"],
        ] {
            assert!(rule_matches_commands(&deny_push, &[cmd("git", args)]), "subcommand should match: {args:?}");
        }
        for args in [
            &["-C", "repo", "status"][..],
            &["-C", "push", "status"],
            &["--git-dir", "push", "status"],
            &["--work-tree", "push", "log"],
            &["-pC", "push", "status"],
            &["--attr-source", "push", "status"],
        ] {
            assert!(!rule_matches_commands(&deny_push, &[cmd("git", args)]), "should not match: {args:?}");
        }

        // Pattern rules like `git push` also match through known global flags without
        // breaking commit-message prose ignoring or global-flag pattern rules.
        let pat_push = rule(
            "pat-git-push",
            Level::Enforce,
            ActionMatch { pattern: Some(r"\bgit push\b".to_owned()), ..ActionMatch::default() },
        );
        assert!(rule_matches_commands(&pat_push, &[cmd("git", &["-C", "repo", "push", "origin", "main"])]));
        assert!(rule_matches_commands(
            &pat_push,
            &[cmd("git", &["--no-pager", "--git-dir=/tmp/g", "--work-tree=/tmp/w", "push", "origin", "main"])]
        ));
        assert!(rule_matches_commands(&pat_push, &[cmd("git", &["--attr-source", "HEAD", "push", "--force"])]));
        assert!(rule_matches_commands(&pat_push, &[cmd("git", &["--attr-source=HEAD", "push", "--force"])]));
        assert!(!rule_matches_commands(&pat_push, &[cmd("git", &["-C", "repo", "commit", "-m", "never git push"])]));
        assert!(!rule_matches_commands(&pat_push, &[cmd("git", &["-C", "repo", "status"])]));

        let hooks_path = rule(
            "no-hooks-path",
            Level::Enforce,
            ActionMatch { program: strs(&["git"]), pattern: Some(r"core\.hooksPath".to_owned()), ..ActionMatch::default() },
        );
        assert!(rule_matches_commands(&hooks_path, &[cmd("git", &["-c", "core.hooksPath=/dev/null", "commit"])]));
    }

    #[test]
    fn rm_split_and_long_flag_equivalence() {
        let rm_rf = rule(
            "no-rm-rf",
            Level::Enforce,
            ActionMatch { program: strs(&["rm"]), flags: strs(&["-rf"]), ..ActionMatch::default() },
        );
        for args in [
            &["-rf", "/tmp/x"][..],
            &["-fr", "/tmp/x"],
            &["-Rf", "/tmp/x"],
            &["-rfv", "/tmp/x"],
            &["-r", "-f", "/tmp/x"],
            &["-f", "-r", "/tmp/x"],
            &["-R", "-f", "/tmp/x"],
            &["--recursive", "--force", "/tmp/x"],
            &["--force", "--recursive", "/tmp/x"],
            &["--recursive", "-f", "/tmp/x"],
            &["-r", "--force", "/tmp/x"],
            &["-f", "--recursive", "/tmp/x"],
        ] {
            assert!(rule_matches_commands(&rm_rf, &[cmd("rm", args)]), "should match rm -rf: {args:?}");
        }
        for args in [
            &["-r", "/tmp/x"][..],
            &["-f", "/tmp/x"],
            &["--recursive", "/tmp/x"],
            &["--force", "/tmp/x"],
            &["/tmp/x"],
            &["--", "-rf"],
            &["-r", "--", "-f"],
            &["-r", "--", "--force"],
            &["-i", "/tmp/x"],
        ] {
            assert!(!rule_matches_commands(&rm_rf, &[cmd("rm", args)]), "should NOT match rm -rf: {args:?}");
        }

        // Single-flag long <-> short equivalence for `rm`.
        let rm_rec = rule(
            "no-rm-r",
            Level::Enforce,
            ActionMatch { program: strs(&["rm"]), flags: strs(&["--recursive"]), ..ActionMatch::default() },
        );
        assert!(rule_matches_commands(&rm_rec, &[cmd("rm", &["-r", "dir"])]));
        assert!(rule_matches_commands(&rm_rec, &[cmd("rm", &["-R", "dir"])]));
        assert!(rule_matches_commands(&rm_rec, &[cmd("rm", &["-rf", "dir"])]));
        assert!(!rule_matches_commands(&rm_rec, &[cmd("rm", &["-f", "file"])]));

        let rm_force = rule(
            "no-rm-f",
            Level::Enforce,
            ActionMatch { program: strs(&["rm"]), flags: strs(&["--force"]), ..ActionMatch::default() },
        );
        assert!(rule_matches_commands(&rm_force, &[cmd("rm", &["-f", "file"])]));
        assert!(rule_matches_commands(&rm_force, &[cmd("rm", &["-rf", "dir"])]));
        assert!(!rule_matches_commands(&rm_force, &[cmd("rm", &["-r", "dir"])]));

        // Non-`rm` multi-letter single-dash flags are NOT split.
        let find_exec = rule(
            "no-find-exec",
            Level::Enforce,
            ActionMatch { program: strs(&["find"]), flags: strs(&["-exec"]), ..ActionMatch::default() },
        );
        assert!(rule_matches_commands(&find_exec, &[cmd("find", &[".", "-exec", "ls", ";"])]));
        assert!(!rule_matches_commands(&find_exec, &[cmd("find", &[".", "-e", "-x", "-c"])]));
    }

    /// Audit finding (accuracy-1): a rule on `git clean -fd` matched only
    /// that spelling, so `-df`, `-fdx` and `-f -d` ran.
    #[test]
    fn a_cluster_of_switches_matches_them_in_any_spelling() {
        let flags = |sub: &str, f: &[&str]| {
            let m = ActionMatch { program: strs(&["git"]), subcommand: strs(&[sub]), flags: strs(f), ..ActionMatch::default() };
            rule("no-clean", Level::Enforce, m)
        };
        let clean_fd = flags("clean", &["-fd"]);
        for args in [
            &["clean", "-fd"][..],
            &["clean", "-df"],
            &["clean", "-fdx"],
            &["clean", "-xdf"],
            &["clean", "-dxf"],
            &["clean", "-f", "-d"],
            &["clean", "-d", "-f"],
            &["clean", "-d", "-x", "-f", "build"],
            &["clean", "--force", "-d"],
            &["clean", "-d", "--forc"],
            &["clean", "-d", "-e", "keep", "-f"],
            &["clean", "-d", "--exclude=-f", "-f"],
            // Another switch beside them does not make it a different command.
            &["clean", "-fdn"],
        ] {
            assert!(rule_matches_commands(&clean_fd, &[cmd("git", args)]), "should match git clean -fd: {args:?}");
        }
        assert!(rule_matches_commands(&clean_fd, &[cmd("git", &["-C", "repo", "clean", "-d", "-f"])]));
        for args in [
            &["clean", "-f"][..],
            &["clean", "-d"],
            &["clean", "-dn"],
            &["clean", "-x", "-f"],
            &["clean", "--force"],
            // After `--` come paths.
            &["clean", "-f", "--", "-d"],
            // The value of `-e` is a pattern, not switches.
            &["clean", "-fed"],
            &["clean", "-f", "-e", "-d"],
            &["clean", "-f", "--exclude", "-d"],
        ] {
            assert!(!rule_matches_commands(&clean_fd, &[cmd("git", args)]), "should NOT match git clean -fd: {args:?}");
        }
        // Each letter counts, and the case of a letter is its own switch.
        let clean_fdx = flags("clean", &["-fdx"]);
        assert!(rule_matches_commands(&clean_fdx, &[cmd("git", &["clean", "-x", "-df"])]));
        assert!(!rule_matches_commands(&clean_fdx, &[cmd("git", &["clean", "-fd"])]));
        assert!(!rule_matches_commands(&clean_fdx, &[cmd("git", &["clean", "-fdX"])]));
        // One switch and its long name are one flag.
        let clean_f = flags("clean", &["-f"]);
        assert!(rule_matches_commands(&clean_f, &[cmd("git", &["clean", "--force"])]));
        let clean_force = flags("clean", &["--force"]);
        assert!(rule_matches_commands(&clean_force, &[cmd("git", &["clean", "-fd"])]));
        assert!(!rule_matches_commands(&clean_force, &[cmd("git", &["clean", "-d"])]));
        // A cluster with an option that takes a value is matched as written.
        let clean_fe = flags("clean", &["-fe"]);
        assert!(rule_matches_commands(&clean_fe, &[cmd("git", &["clean", "-fe"])]));
        assert!(!rule_matches_commands(&clean_fe, &[cmd("git", &["clean", "-f", "-e", "x"])]));

        let rm_rf = flags("rm", &["-rf"]);
        for args in [&["rm", "-fr", "dir"][..], &["rm", "-r", "-f", "dir"], &["rm", "--force", "-r", "dir"], &["rm", "-rfq", "dir"]] {
            assert!(rule_matches_commands(&rm_rf, &[cmd("git", args)]), "should match git rm -rf: {args:?}");
        }
        for args in [&["rm", "-r", "dir"][..], &["rm", "--cached", "-r", "dir"], &["rm", "-f", "--pathspec-from-file", "-r"]] {
            assert!(!rule_matches_commands(&rm_rf, &[cmd("git", args)]), "should NOT match git rm -rf: {args:?}");
        }

        // A subcommand not known to take switches only is matched as written.
        let branch_df = flags("branch", &["-df"]);
        assert!(rule_matches_commands(&branch_df, &[cmd("git", &["branch", "-df", "x"])]));
        assert!(!rule_matches_commands(&branch_df, &[cmd("git", &["branch", "-d", "-f", "x"])]));
        // Single-dash long options of other programs are not split.
        let race = ActionMatch { program: strs(&["go"]), flags: strs(&["-race"]), ..ActionMatch::default() };
        let race = rule("race", Level::Enforce, race);
        assert!(rule_matches_commands(&race, &[cmd("go", &["test", "-race", "./..."])]));
        assert!(!rule_matches_commands(&race, &[cmd("go", &["test", "-run", "X", "-tags", "y", "-cover"])]));
    }

    /// Audit finding (unwrap-12): a git shell alias behind `git -c` or
    /// `git config` was lexed as the program `alias.p=!npm`.
    #[test]
    fn a_strict_rule_reads_the_value_of_a_name_and_a_bang_alias() {
        assert_eq!(scripts_in("alias.p=!npm i"), [Some("alias.p=!npm i"), Some("!npm i"), None, Some("npm i")]);
        assert_eq!(scripts_in("!npm i"), [Some("!npm i"), None, Some("npm i"), None]);
        assert_eq!(scripts_in("!npm"), [None, None, Some("npm"), None]);
        assert_eq!(scripts_in("--run=!npm i"), [Some("!npm i"), None, Some("npm i"), None]);
        assert_eq!(scripts_in("X=npm i"), [Some("X=npm i"), Some("npm i"), None, None]);
        assert_eq!(scripts_in("--registry=npm"), [None; READINGS]);
        assert_eq!(scripts_in("core.editor=vim"), [None; READINGS]);
        assert_eq!(scripts_in("!"), [None; READINGS]);
        assert_eq!(scripts_in("=npm i"), [Some("=npm i"), None, None, None]);

        // A stand-in for the lexer: `;` ends a command, blanks part words.
        let lex = |script: &str| ScriptRead {
            commands: script
                .split(';')
                .filter_map(|part| {
                    let mut words = part.split_whitespace();
                    let program = words.next()?.to_owned();
                    Some(SimpleCommand { program, args: words.map(str::to_owned).collect(), ..SimpleCommand::default() })
                })
                .collect(),
            complete: true,
        };
        let mut strict = rule("no-npm", Level::Enforce, programs(&["npm"]));
        strict.on_opaque = crate::types::OpaquePolicy::Deny;
        let p = plan(vec![strict]);
        let behind = |c: SimpleCommand| evaluate_behind_unknown_scripts(&p, &[c], &|_| false, &|w| w.to_owned(), &lex);
        assert_eq!(behind(cmd("git", &["-c", "alias.p=!npm i", "p"])).len(), 1);
        assert_eq!(behind(cmd("git", &["config", "alias.n", "!npm"])).len(), 1);
        assert!(behind(cmd("git", &["-c", "alias.p=!pnpm i", "p"])).is_empty());
        // The readings added here have a budget of their own: the script
        // that 0.3.0 read after a long `name=value` word is still read.
        let long = format!("k={}", "a ".repeat(15_000));
        let script = format!("{}; npm i", "b ".repeat(15_000));
        assert!(long.len() + script.len() <= BEHIND_SCRIPT_BYTES && 2 * long.len() + script.len() > BEHIND_SCRIPT_BYTES);
        assert_eq!(behind(cmd("mytool", &[&long, &script])).len(), 1);
        // Each added reading has a budget of its own: long `name=!value`
        // words ahead of an alias do not use up what reads the alias.
        let padded = format!("k=!{}", "a ".repeat(16_383));
        assert!(padded.len() + "alias.p=!npm i".len() < BEHIND_SCRIPT_BYTES);
        assert_eq!(behind(cmd("git", &["-c", &padded, "-c", "alias.p=!npm i", "p"])).len(), 1);
    }

    /// Audit finding (paths-7): the `Grep` tool is judged as a read of its
    /// `path`, and a read rule registers a `Grep` handler.
    #[test]
    fn a_read_rule_judges_the_grep_tool_and_registers_its_handler() {
        let r = rule("no-env", Level::Enforce, ActionMatch { read: strs(&[".env", "secrets/**"]), ..ActionMatch::default() });
        let p = plan(vec![r]);
        let fs = evaluate_read(&p, "Grep", ".env");
        assert_eq!(fs.len(), 1);
        assert_eq!((fs[0].path.as_deref(), fs[0].observed.as_deref()), (Some(".env"), Some("Grep .env")));
        assert!(render::render_deny_all(&[&fs[0]]).starts_with("ratchet: blocked read of `.env`"));
        assert!(evaluate_read(&p, "Grep", "src").is_empty());
        assert!(evaluate_read(&p, "Glob", ".env").is_empty());
        let hs = pre_tool_use_handlers(&p);
        for tool in ["Read", "Grep", "Bash"] {
            assert!(
                hs.iter().any(|h| h.matcher.as_deref() == Some(tool) && h.if_filter.is_none() && !h.is_async),
                "{tool}: {hs:?}"
            );
        }
        // A plan with no read rule starts no hook for a search.
        let bash_only = plan(vec![rule("no-npm", Level::Enforce, programs(&["npm"]))]);
        assert!(!pre_tool_use_handlers(&bash_only).iter().any(|h| h.matcher.as_deref() == Some("Grep")));
    }

    #[test]
    fn powershell_get_content_read_targets() {
        assert_eq!(shell_read_targets(&cmd("Get-Content", &[".env"])), [".env"]);
        assert_eq!(shell_read_targets(&cmd("get-content", &["-Path", ".env"])), [".env"]);
        assert_eq!(shell_read_targets(&cmd("GET-CONTENT", &["-LiteralPath", "secrets/prod.env"])), ["secrets/prod.env"]);
        assert_eq!(shell_read_targets(&cmd("Get-Content", &["-Raw", "-TotalCount", "10", ".env"])), [".env"]);
        assert_eq!(shell_read_targets(&cmd("Get-Content", &["-Encoding", "utf8", "-Path:.env"])), [".env"]);
        assert_eq!(shell_read_targets(&cmd("Get-Content", &["-Path", ".env", "-Filter", "*.env"])), [".env"]);

        let p = plan(vec![rule(
            "no-env-read",
            Level::Enforce,
            ActionMatch { read: strs(&["**/.env*"]), ..ActionMatch::default() },
        )]);
        let fs = evaluate_command_reads(&p, &[cmd("Get-Content", &["-LiteralPath", ".env"])], |raw| vec![raw.to_owned()]);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].path.as_deref(), Some(".env"));
    }
}

#[cfg(test)]
#[path = "action_r2_tests.rs"]
mod r2_tests;
