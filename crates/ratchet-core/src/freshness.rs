//! Freshness: "tests passed after the last in-scope change", decided from
//! recorded evidence. Pure.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::action;
use crate::artifact::ScopeMatcher;
use crate::render::{render_template, sanitize};
use crate::testoutput::{printed_status, recognise, Capture, OutputVerdict};
use crate::types::{
    sort_findings, ActionMatch, ChangeSet, FileChange, FileStatus, Finding, FreshnessSpec, HandlerSpec, HookEventName, Kind, Plan, Rule,
    Operator, SimpleCommand, TestEvidence, TraceFixture, TraceStep,
};

/// A detected test run inside one command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRun {
    /// The family head that matched, e.g. `pnpm test`.
    pub family: String,
    /// The simple command's normalised text.
    pub command: String,
    /// Narrowed: a filter flag (`-t`, `-k`, `--filter`, `--grep`, ...) or a
    /// path/pattern operand after the family words.
    pub scoped: bool,
    /// `SimpleCommand::status_masked || SimpleCommand::conditional`: the exit
    /// status of the command line does not prove that this run passed. The
    /// last stage of a pipeline is not masked (its status is the
    /// pipeline's), and neither is any stage after `set -o pipefail`.
    pub masked: bool,
    /// Masked as a non-last member of a pipeline (for the message).
    pub piped: bool,
    /// `SimpleCommand::conditional`: the command line can exit 0 without
    /// this run having started, so its output is not read either.
    pub may_not_run: bool,
    /// What the rest of the pipeline lets through of this run's output:
    /// `Tail` when there is no pipe or every later stage keeps the end
    /// (`tail`, `cat`, `tee`), `Filtered` otherwise.
    pub capture: Capture,
    /// The next command prints this run's exit status (`cargo test > log;
    /// echo "exit=$?"`): the text it puts before and after the number.
    pub printed: Option<(String, String)>,
}

/// Pipeline stages that pass the end of their input through unchanged.
const END_KEEPING: [&str; 3] = ["cat", "tail", "tee"];

/// What reaches the captured output of `commands[index]`.
fn capture_of(commands: &[SimpleCommand], index: usize) -> Capture {
    let command = &commands[index];
    if !command.piped {
        if command.operator_after == Some(Operator::Seq) && index + 1 < commands.len() {
            return Capture::Filtered;
        }
        return Capture::Tail;
    }
    let mut at = index;
    let mut depth = command.depth;
    while commands[at].operator_after == Some(Operator::Pipe) {
        at += 1;
        let Some(next) = commands.get(at) else { return Capture::Filtered };
        // `tail -f`, `tail -c`, `tail +N` and the like are not plain tails.
        let plain = next.args.iter().all(|a| {
            let digits = a.strip_prefix("-n").or_else(|| a.strip_prefix('-')).unwrap_or(a);
            a == "-n" || a == "-a" || (!digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()))
                || (next.program == "tee" && !a.starts_with('-'))
        });
        if next.depth > depth || !END_KEEPING.contains(&next.program.as_str()) || !plain {
            return Capture::Filtered;
        }
        depth = next.depth;
    }
    // Wrapped (`timeout 60 pnpm test | ...`) or the last stage: the
    // pipeline could not be followed from here.
    if at == index {
        return Capture::Filtered;
    }
    // A trailing `; <cmd>` appends output after the pipe (`pnpm test | tail -20; echo ok`).
    if commands[at].operator_after == Some(Operator::Seq) && at + 1 < commands.len() {
        return Capture::Filtered;
    }
    Capture::Tail
}

/// The text around the exit status of `commands[index]` in the `echo` right
/// after it (`TestRun::printed`). `None` without a text before the number to
/// know it by, when the shell would change the text, when another command of
/// the line has that text too, and so may print it, and when one before it
/// may keep the text from the output (`may_silence`).
fn status_label(commands: &[SimpleCommand], index: usize) -> Option<(String, String)> {
    let (run, echo) = (&commands[index], commands.get(index + 1)?);
    let one_after_the_other = echo.echoes_status && run.operator_after == Some(Operator::Seq) && run.depth == echo.depth;
    if !one_after_the_other || run.conditional || run.piped || echo.piped || echo.args.first()?.starts_with('-') {
        return None;
    }
    let text = echo.args.join(" ");
    let (before, after) = text.split_once("$?")?;
    let as_written = |s: &str| !s.contains(['$', '`', '\\']) && !s.contains(char::is_control);
    let elsewhere = commands.iter().enumerate().any(|(i, c)| i != index + 1 && c.text.contains(before));
    let known_by = before.contains(|c: char| c.is_alphanumeric());
    let silenced = commands[..=index].iter().any(may_silence);
    (known_by && !elsewhere && !silenced && as_written(before) && as_written(after)).then(|| (before.to_owned(), after.to_owned()))
}

/// After `command`, an `echo` later on the line may print nothing, or
/// something else: `exec > log` sends the output elsewhere, `exit 0` ends the
/// line as a success, and `alias echo=...` gives the name another meaning. A
/// line that ends at `exit 1` is a failed call and proves nothing anyway.
/// `time` and `coproc` may open a group or a loop, which the lexer reads as
/// their words (`time { ...; } > log`).
fn may_silence(command: &SimpleCommand) -> bool {
    match command.program.as_str() {
        "alias" | "exec" => true,
        "coproc" | "time" => {
            command.args.iter().any(|arg| matches!(arg.as_str(), "{" | "case" | "for" | "if" | "select" | "until" | "while"))
        }
        "exit" | "return" => !command.args.first().is_some_and(|code| code.parse::<u8>().is_ok_and(|code| code != 0)),
        _ => false,
    }
}

/// Package managers whose scripts may be run as `<pm> run <script>`.
const PACKAGE_MANAGERS: [&str; 4] = ["bun", "npm", "pnpm", "yarn"];

/// Flags that narrow a run and take a value.
const SCOPE_VALUE_FLAGS: &[&str] = &[
    "--cwd",
    "--deselect",
    "--dir",
    "--example",
    "--exclude",
    "--filter",
    "--findRelatedTests",
    "--grep",
    "--ignore",
    "--package",
    "--prefix",
    "--project",
    "--shard",
    "--since",
    "--skip",
    "--test",
    "--test-name-pattern",
    "--testNamePattern",
    "--testPathPattern",
    "--testPathPatterns",
    "--bin",
    "-C",
    "-F",
    "-g",
    "-k",
    "-m",
    "-p",
    "-run",
    "-skip",
    "-t",
];

/// Flags that narrow a run and take no value.
const SCOPE_BARE_FLAGS: &[&str] = &[
    "--bins",
    "--changed",
    "--doc",
    "--last-failed",
    "--lf",
    "--lib",
    "--only",
    "--only-failures",
    "--onlyChanged",
    "--related",
];

/// Flags that take a value and do not narrow the run. Their value is not an
/// operand.
const NEUTRAL_VALUE_FLAGS: &[&str] = &[
    "--bail",
    "--color",
    "--colour",
    "--config",
    "--count",
    "--cov",
    "--cov-report",
    "--coverageDirectory",
    "--durations",
    "--env",
    "--environment",
    "--extra",
    "--features",
    "--group",
    "--hookTimeout",
    "--jobs",
    "--junitxml",
    "--log-level",
    "--loglevel",
    "--manifest-path",
    "--max-workers",
    "--maxWorkers",
    "--message-format",
    "--outputFile",
    "--parallel",
    "--pool",
    "--profile",
    "--python",
    "--reporter",
    "--reporters",
    "--retries",
    "--retry",
    "--seed",
    "--target",
    "--target-dir",
    "--tb",
    "--test-threads",
    "--testTimeout",
    "--timeout",
    "--with",
    "-c",
    "-count",
    "-coverprofile",
    "-j",
    "-n",
    "-o",
    "-parallel",
    "-tags",
    "-timeout",
];

fn program_of(word: &str) -> &str {
    word.rsplit('/').find(|part| !part.is_empty()).unwrap_or(word)
}

/// What a flag means for the program that received it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FlagClass {
    ScopeValue,
    ScopeBare,
    NeutralValue,
    Other,
}

fn classify_flag(program: &str, name: &str) -> FlagClass {
    let package_manager = PACKAGE_MANAGERS.contains(&program);
    match name {
        // `--workspace <name>` narrows for package managers; for cargo it is
        // the whole workspace.
        "--workspace" | "-w" => {
            if package_manager {
                FlagClass::ScopeValue
            } else {
                FlagClass::Other
            }
        }
        // cargo: `-F` is `--features`.
        "-F" if program == "cargo" => FlagClass::NeutralValue,
        // go: how many packages at once.
        "-p" if program == "go" => FlagClass::NeutralValue,
        // libtest: `cargo test -- --ignored` runs only the ignored tests.
        "--ignored" if program == "cargo" => FlagClass::ScopeBare,
        _ if SCOPE_VALUE_FLAGS.contains(&name) => FlagClass::ScopeValue,
        _ if SCOPE_BARE_FLAGS.contains(&name) => FlagClass::ScopeBare,
        _ if NEUTRAL_VALUE_FLAGS.contains(&name) => FlagClass::NeutralValue,
        _ => FlagClass::Other,
    }
}

/// Operands that still mean "the whole suite".
fn whole_suite_operand(program: &str, arg: &str) -> bool {
    matches!(arg, "." | "./" | "./...") || (program == "vitest" && arg == "run")
}

/// A flag the family requires after its subcommand words, with the value
/// the family gives it (`--fail-on warning`), if any.
struct RequiredFlag<'a> {
    name: &'a str,
    value: Option<&'a str>,
    seen: bool,
}

/// Splits the words of a family after the program into the words matched
/// in order and the flags required anywhere after them. Only flags that
/// follow a subcommand word are free of order: in `go test -race` the
/// `-race` may stand before or after the packages, while in
/// `python -m pytest` the `-m pytest` opens the family and stays in place.
fn split_family<'a>(words: &[&'a str]) -> (Vec<&'a str>, Vec<RequiredFlag<'a>>) {
    let Some(first_word) = words.iter().position(|w| !w.starts_with('-')) else {
        return (words.to_vec(), Vec::new());
    };
    let Some(offset) = words[first_word..].iter().position(|w| w.starts_with('-')) else {
        return (words.to_vec(), Vec::new());
    };
    let (head, tail) = words.split_at(first_word + offset);
    let mut required: Vec<RequiredFlag<'a>> = Vec::new();
    for word in tail {
        match required.last_mut() {
            Some(last) if !word.starts_with('-') && last.value.is_none() => last.value = Some(word),
            // A second bare word after a flag has no reading as a value:
            // keep the whole family in order, as before.
            _ if !word.starts_with('-') => return (words.to_vec(), Vec::new()),
            _ => required.push(RequiredFlag { name: word, value: None, seen: false }),
        }
    }
    (head.to_vec(), required)
}

/// Marks the required flag at `args[i]`, if it is one; returns how many
/// words it takes (0 when `args[i]` is not a required flag).
fn take_required(required: &mut [RequiredFlag<'_>], args: &[String], i: usize) -> usize {
    let arg = args[i].as_str();
    for flag in required.iter_mut() {
        match flag.value {
            None if arg == flag.name => {
                flag.seen = true;
                return 1;
            }
            Some(value) if arg == flag.name && args.get(i + 1).is_some_and(|next| next == value) => {
                flag.seen = true;
                return 2;
            }
            Some(value) if arg.strip_prefix(flag.name).and_then(|rest| rest.strip_prefix('=')) == Some(value) => {
                flag.seen = true;
                return 1;
            }
            _ => {}
        }
    }
    0
}

/// A flag after which the runner builds or lists the tests and runs none:
/// `cargo test --no-run`, `cargo test -- --list`, `pytest --collect-only`,
/// `jest --listTests`, `go test -list`. Read before and after `--`, since
/// a package manager hands the words after it to the runner. `go test -c`
/// only compiles and `-n` only prints the commands; `pytest --fixtures`,
/// `--markers` and `--setup-plan` print, and `--setup-only` runs only the
/// fixtures.
fn runs_no_tests(command: &SimpleCommand) -> bool {
    let names = command.args.iter().map(|arg| arg.split_once('=').map_or(arg.as_str(), |(name, _)| name));
    let any = |wanted: &[&str]| names.clone().any(|name| wanted.contains(&name));
    any(&["--no-run", "--list", "--collect-only", "--co", "--listTests"])
        // What follows `-args` is for the tests' own program.
        || (command.program == "go"
            && any(&["test"])
            && names.clone().map(go_flag).take_while(|name| *name != "-args").any(|name| matches!(name, "-c" | "-list" | "-n")))
        || (pytest_args(command).is_some() && any(&["--fixtures", "--fixtures-per-test", "--markers", "--setup-only", "--setup-plan"]))
}

/// A flag of `go` with one dash: it takes `--run` for `-run`.
fn go_flag(name: &str) -> &str {
    if name.starts_with("--") { &name[1..] } else { name }
}

/// Where in `args` the words for `pytest` begin, when the command runs it: as
/// `pytest`, `python -m pytest` or `uv run pytest`. The value of another option
/// is not it (`cargo test -p pytest`, `uv run --with pytest`).
fn pytest_args(command: &SimpleCommand) -> Option<usize> {
    let named = |word: &str| matches!(program_of(word), "py.test" | "pytest");
    if named(&command.program) {
        return Some(0);
    }
    let value = |before: &str| before != "-m" && (SCOPE_VALUE_FLAGS.contains(&before) || NEUTRAL_VALUE_FLAGS.contains(&before));
    let at = (0..command.args.len()).find(|&i| named(&command.args[i]) && !(i > 0 && value(&command.args[i - 1])))?;
    Some(at + 1)
}

/// True for a word that carries a short option and its value at once, where
/// that option narrows the run: `cargo test -pfoo`, `pytest -xkclock`.
fn attached_scope(command: &SimpleCommand, word: &str) -> bool {
    // (options without a value that may stand before it, options that narrow)
    let (bare, narrowing) = if command.program == "cargo" {
        ("qrv", "p")
    } else if pytest_args(command).is_some() {
        ("lqsvx", "km")
    } else {
        return false;
    };
    let Some(letters) = word.strip_prefix('-').filter(|rest| !rest.starts_with('-')) else { return false };
    let rest = letters.trim_start_matches(|c| bare.contains(c));
    rest.chars().next().is_some_and(|c| narrowing.contains(c)) && rest.len() > 1
}

/// Whether `command` belongs to `family`; `Some(scoped)` when it does.
/// A command that only asks for help or the version is not a run, and
/// neither is one that only builds or lists the tests (`runs_no_tests`).
fn match_family(command: &SimpleCommand, family: &str) -> Option<bool> {
    let mut words = family.split_whitespace();
    let program = program_of(words.next()?);
    if command.program != program {
        return None;
    }
    // After `--` as well: `cargo test -- --help` prints the help of the test
    // program and runs no test.
    if command.args.iter().any(|a| matches!(a.as_str(), "--help" | "-h" | "--version")) {
        return None;
    }
    if runs_no_tests(command) {
        return None;
    }
    let mut all_words: Vec<&str> = words.collect();
    // Normalise `go test ./...` to family head `go test` (`./...` is still a
    // whole-suite operand when present in the invocation).
    if program == "go" && all_words.last() == Some(&"./...") {
        all_words.pop();
    }
    let (family_words, mut required) = split_family(&all_words);
    let package_manager = PACKAGE_MANAGERS.contains(&program);
    let args = &command.args;
    let mut scoped = false;
    let mut i = 0;
    let mut j = 0;

    // The family words, in order, with flags (and `run` / `+toolchain`) allowed before them.
    while j < family_words.len() {
        let arg = args.get(i)?.as_str();
        let alias = package_manager && family_words[j] == "test" && matches!(arg, "t" | "tst");
        if arg == family_words[j] || alias {
            i += 1;
            j += 1;
        } else if (package_manager && j == 0 && matches!(arg, "run" | "run-script"))
            || (program == "cargo" && j == 0 && arg.starts_with('+'))
        {
            i += 1;
        } else if arg.starts_with('-') && arg != "--" {
            i += consume_flag(command, i, &mut scoped);
        } else {
            return None;
        }
    }

    // Everything after: the flags the family requires, in any position
    // before `--`; filter flags and operands narrow the run.
    let mut forwarded = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            forwarded = true;
            i += 1;
        } else if arg.starts_with('-') {
            let taken = if forwarded { 0 } else { take_required(&mut required, args, i) };
            i += if taken > 0 { taken } else { consume_flag(command, i, &mut scoped) };
        } else {
            if !whole_suite_operand(program, arg) {
                scoped = true;
            }
            i += 1;
        }
    }
    required.iter().all(|flag| flag.seen).then_some(scoped)
}

/// Classifies the flag at `args[i]`; returns how many words it takes.
fn consume_flag(command: &SimpleCommand, i: usize, scoped: &mut bool) -> usize {
    let (program, args) = (command.program.as_str(), &command.args);
    let arg = args[i].as_str();
    let (name, has_value) = match arg.split_once('=') {
        Some((name, _)) => (name, true),
        None => (arg, false),
    };
    // `cargo test --manifest-path other/Cargo.toml` tests another package
    // (or another project): the whole suite only when it names the
    // manifest where the run starts.
    if program == "cargo" && name == "--manifest-path" {
        let (value, taken) = match arg.split_once('=') {
            Some((_, value)) => (Some(value), 1),
            None => (args.get(i + 1).map(String::as_str), 2),
        };
        if !matches!(value, Some("Cargo.toml" | "./Cargo.toml")) {
            *scoped = true;
        }
        return taken.min(args.len() - i);
    }
    if attached_scope(command, arg) {
        *scoped = true;
        return 1;
    }
    // Only those targets, unless a flag beside it takes in the others. The
    // benches are with the library and the binaries, so they are all that
    // `cargo bench` runs and no less than `cargo clippy` looks at.
    if program == "cargo" && matches!(name, "--benches" | "--examples") {
        let subcommand = args.iter().find(|a| !a.starts_with(['-', '+'])).map(String::as_str);
        let benches_are_all = matches!(subcommand, Some("bench" | "build" | "check" | "clippy"));
        *scoped |= !args.iter().any(|a| match a.as_str() {
            "--all-targets" | "--tests" => true,
            "--benches" => benches_are_all,
            _ => false,
        });
        return 1;
    }
    let class = if name == "-p" && pytest_args(command).is_some_and(|from| i >= from) {
        // A plugin to load.
        FlagClass::NeutralValue
    } else {
        classify_flag(program, if program == "go" { go_flag(name) } else { name })
    };
    if matches!(class, FlagClass::ScopeValue | FlagClass::ScopeBare) {
        *scoped = true;
    }
    let takes_next = matches!(class, FlagClass::ScopeValue | FlagClass::NeutralValue)
        && !has_value
        && args.get(i + 1).is_some_and(|next| !next.starts_with('-'));
    if takes_next {
        2
    } else {
        1
    }
}

/// Fast pre-parse string check: returns `false` when `cmd` cannot possibly
/// match any supported `Freshness` rule in `plan` (avoiding both full shell
/// lexing and `tool_response` allocation on non-test commands like `ls` or
/// `git status`).
///
/// Returns `false` immediately when `plan` has no supported `Freshness` rules;
/// otherwise checks whether any freshness rule's command program basename
/// appears as a standalone token/path basename inside `cmd`.
pub fn could_match_any_freshness_command(plan: &Plan, cmd: &str) -> bool {
    if cmd.is_empty() {
        return false;
    }
    for rule in plan.rules_of(Kind::Freshness) {
        let Some(spec) = rule.freshness() else { continue };
        for family in &spec.commands {
            let Some(first) = family.split_whitespace().next() else { continue };
            let prog = program_of(first);
            if prog.is_empty() {
                continue;
            }
            if contains_program_word(cmd, prog) {
                return true;
            }
        }
    }
    false
}

fn is_program_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn contains_program_word(cmd: &str, prog: &str) -> bool {
    let bytes = cmd.as_bytes();
    let plen = prog.len();
    let mut start = 0;
    while let Some(rel) = cmd[start..].find(prog) {
        let idx = start + rel;
        let end = idx + plen;
        let before_ok = idx == 0 || !is_program_word_byte(bytes[idx - 1]);
        let after_ok = end == bytes.len() || !is_program_word_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
        while start < bytes.len() && !cmd.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

/// Finds the simple command that belongs to one of the test-command
/// `families` (each a head such as `pnpm test`; `pnpm run test`,
/// `pnpm -r test`, `npm test`, `cargo test`, `pytest` style variants of the
/// same manager and script count as the same family).
///
/// When several commands match, the strongest evidence wins: an unmasked
/// full run before an unmasked scoped run before a masked one; ties go to
/// the first in source order.
///
/// A line that sets a trap (`trap 'exit 0' EXIT; cargo test`) masks its
/// runs: the trap's action runs when the shell exits, errs or gets a
/// signal, and can set the status the line ends with, so the status does
/// not prove a run passed and its output decides (`sets_trap`).
pub fn classify_test_run(commands: &[SimpleCommand], families: &[String]) -> Option<TestRun> {
    let mut best: Option<TestRun> = None;
    // `git stash` earlier on the line: the run tests the code without the
    // changes, until `git stash pop` (or `apply`) brings them back.
    let mut stashed = false;
    let mut runs = 0;
    for (index, command) in commands.iter().enumerate() {
        match stash_effect(command) {
            Some(on) => stashed = on,
            None if stashed => continue,
            None => {}
        }
        for family in families {
            let Some(scoped) = match_family(command, family) else { continue };
            let run = TestRun {
                family: family.split_whitespace().collect::<Vec<_>>().join(" "),
                command: command.text.clone(),
                // A `cd` earlier on the line moved the run elsewhere (the
                // caller clears `dirs` when that is the repository root).
                scoped: scoped || !command.dirs.is_empty(),
                masked: command.status_masked || command.conditional,
                piped: command.piped && command.status_masked,
                may_not_run: command.conditional,
                capture: capture_of(commands, index),
                printed: status_label(commands, index),
            };
            runs += 1;
            let better = best.as_ref().is_none_or(|b| (run.masked, run.scoped) < (b.masked, b.scoped));
            if better {
                best = Some(run);
            }
            break;
        }
    }
    if let Some(run) = best.as_mut() {
        if commands.iter().any(sets_trap) {
            run.masked = true;
            run.printed = None;
        }
        // The printed status is that of one run, and another may have failed.
        if runs > 1 {
            run.printed = None;
        }
    }
    best
}

/// A `trap` that gives some signal or condition (`EXIT`, `ERR`, `DEBUG`,
/// `CHLD`, ...) an action to run. Printing (`trap -p`, `trap -l`), resetting
/// (`trap - EXIT`, a first operand that is a number) and ignoring
/// (`trap '' INT`) set none.
fn sets_trap(command: &SimpleCommand) -> bool {
    if command.program != "trap" {
        return false;
    }
    let mut operands = command.args.as_slice();
    match operands.first().map(String::as_str) {
        Some("--") => operands = &operands[1..],
        Some(option) if option.len() > 1 && option.starts_with('-') => return false,
        _ => {}
    }
    let [action, _signal, ..] = operands else { return false };
    !action.is_empty() && action != "-" && action.parse::<u32>().is_err()
}

/// `Some(true)` for a `git stash` that sets the changes aside (`push`,
/// `save`, or no subcommand), `Some(false)` for one that brings them back
/// (`pop`, `apply`), `None` for any other command.
fn stash_effect(command: &SimpleCommand) -> Option<bool> {
    if command.program != "git" {
        return None;
    }
    let mut args = command.args.iter().map(String::as_str);
    // Global options before the subcommand; these take a value.
    let sub = loop {
        let arg = args.next()?;
        match arg {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path" => {
                args.next();
            }
            _ if arg.starts_with('-') => {}
            _ => break arg,
        }
    };
    if sub != "stash" {
        return None;
    }
    match args.next() {
        None | Some("push" | "save") => Some(true),
        // `git stash -u`, `git stash -m msg`: `push` with options.
        Some(option) if option.starts_with('-') => Some(true),
        Some("pop" | "apply") => Some(false),
        Some(_) => None,
    }
}

/// True when `line` defines a function or an alias named after the program
/// of one of `families` (`cargo() { :; }; cargo test`): the run on that
/// line may not be the program at all, so it is no evidence.
pub fn redefines_family_program(line: &str, families: &[String]) -> bool {
    families.iter().any(|family| {
        let Some(first) = family.split_whitespace().next() else { return false };
        let prog = program_of(first);
        !prog.is_empty() && contains_program_word(line, prog) && redefines(line, prog)
    })
}

fn redefines(line: &str, prog: &str) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0;
    while let Some(rel) = line[start..].find(prog) {
        let idx = start + rel;
        let end = idx + prog.len();
        let before_ok = idx == 0 || !is_program_word_byte(bytes[idx - 1]);
        let after_ok = end == bytes.len() || !is_program_word_byte(bytes[end]);
        if before_ok && after_ok {
            let after = line[end..].trim_start();
            let before = line[..idx].trim_end();
            let function = after.strip_prefix('(').is_some_and(|rest| rest.trim_start().starts_with(')'))
                || (before.ends_with("function")
                    && before.len().checked_sub("function".len() + 1).is_none_or(|i| !is_program_word_byte(before.as_bytes()[i])));
            let alias = line[end..].starts_with('=') && contains_program_word(before, "alias");
            if function || alias {
                return true;
            }
        }
        start = idx + 1;
        while start < bytes.len() && !line.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

fn digest_of<'a>(files: impl Iterator<Item = &'a FileChange>) -> String {
    let mut sorted: Vec<&FileChange> = files.collect();
    if sorted.is_empty() {
        return String::new();
    }
    sorted.sort_unstable_by(|a, b| a.path.cmp(&b.path).then_with(|| a.change_hash.cmp(&b.change_hash)));
    let mut hasher = Sha256::new();
    for file in sorted {
        hasher.update(file.path.as_bytes());
        hasher.update([0]);
        // An untracked file and the same file once added hash alike, so
        // staging or committing after a passing test run keeps the evidence.
        let status = match file.status {
            FileStatus::Untracked => FileStatus::Added,
            other => other,
        };
        hasher.update(status.as_str().as_bytes());
        hasher.update([0]);
        hasher.update(file.change_hash.as_bytes());
        hasher.update(b"\n");
    }
    let mut out = String::with_capacity(64);
    for byte in hasher.finalize() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Content digest of the changes inside the given globs: lowercase hex
/// SHA-256 over, for each in-scope file in path order, its path, status and
/// `change_hash`. Empty `include` means every file. Returns the empty string
/// when no changed file is in scope.
pub fn scope_digest(changes: &ChangeSet, include: &[String], exclude: &[String]) -> String {
    let scope = ScopeMatcher::new(include, exclude);
    digest_of(changes.files.iter().filter(|f| scope.matches(&f.path)))
}

/// Builds the evidence record for a finished Bash call, or `None` when the
/// command line contains no test command of any freshness rule's family.
/// The exit status alone decides: a masked run proves nothing. See
/// `evidence_with_output`.
pub fn evidence_for(
    plan: &Plan,
    commands: &[SimpleCommand],
    success: bool,
    changes: &ChangeSet,
    ts: u64,
) -> Option<TestEvidence> {
    evidence_with_output(plan, commands, success, &[], changes, ts)
}

/// `evidence_for`, with the captured output `streams` (stdout, stderr) of
/// the call.
///
/// `success` is true for `PostToolUse`, false for `PostToolUseFailure`.
/// `digests` gets one entry per supported freshness rule whose family
/// matched, computed with `scope_digest(changes, rule.when.changed, [])`.
/// When rules match different commands of the line, the record describes
/// the first rule's run and is `scoped` / `masked` if any of them is.
///
/// A run whose exit status was seen is decided by `success`, as before. For
/// a masked run that did start (piped, `|| true`, `;`, `&`) on a command
/// line that exited 0, the output decides (`testoutput::recognise`):
/// - `Pass`: the record is `inferred_from_output` and counts as a pass;
/// - `Fail`: the record is a failed run (`success: false`);
/// - `Unknown`: the record stays masked and proves nothing.
///
/// A status the line prints right after the run (`TestRun::printed`) goes
/// before that: 0 is a pass unless the output shows a failure, anything
/// else is a failed run.
///
/// A run that may not have started (`SimpleCommand::conditional`) is never
/// inferred: the summary could be another command's.
pub fn evidence_with_output(
    plan: &Plan,
    commands: &[SimpleCommand],
    success: bool,
    streams: &[&str],
    changes: &ChangeSet,
    ts: u64,
) -> Option<TestEvidence> {
    evidence_inner(plan, commands, success, streams, changes, ts, ExitSeen::Reported)
}

/// `evidence_with_output` for a call whose exit status the harness did not
/// report (Codex sends a Bash `PostToolUse` after a failing command too, and
/// its `tool_response` may be output text with no status). Nothing was seen
/// that says the run passed, so every run of the line is treated as masked
/// and the output decides, exactly as for a piped run: a passing summary
/// counts, a failure marker is a failed run, anything else proves nothing.
/// `success` is false only when the call was interrupted.
pub fn evidence_with_unknown_exit(
    plan: &Plan,
    commands: &[SimpleCommand],
    success: bool,
    streams: &[&str],
    changes: &ChangeSet,
    ts: u64,
) -> Option<TestEvidence> {
    evidence_inner(plan, commands, success, streams, changes, ts, ExitSeen::Unknown)
}

/// `evidence_with_output` for a call whose exit status Ratchet read itself
/// (`capture_exit`: the wrapper prints it on the last line of the output).
/// The command could print that line too, so a status of 0 does not
/// outweigh the output: a failure summary in it is a failed run, masked or
/// not. A masked run (a trap on the line among them) is decided by its
/// output, as without the status.
pub fn evidence_with_captured_exit(
    plan: &Plan,
    commands: &[SimpleCommand],
    success: bool,
    streams: &[&str],
    changes: &ChangeSet,
    ts: u64,
) -> Option<TestEvidence> {
    evidence_inner(plan, commands, success, streams, changes, ts, ExitSeen::Captured)
}

/// How the exit status of a call was learned.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExitSeen {
    /// The harness reported it.
    Reported,
    /// Nobody reported it.
    Unknown,
    /// The `capture_exit` wrapper printed it.
    Captured,
}

fn evidence_inner(
    plan: &Plan,
    commands: &[SimpleCommand],
    success: bool,
    streams: &[&str],
    changes: &ChangeSet,
    ts: u64,
    exit: ExitSeen,
) -> Option<TestEvidence> {
    let exit_unknown = exit == ExitSeen::Unknown;
    let mut evidence: Option<TestEvidence> = None;
    // Every masked run was inferred as a pass / some masked run was not.
    let mut inferred = false;
    let mut unproven = false;
    for rule in plan.rules_of(Kind::Freshness) {
        let Some(spec) = rule.freshness() else { continue };
        let Some(run) = classify_test_run(commands, &spec.commands) else { continue };
        let digest = scope_digest(changes, &spec.changed, &[]);
        let mut failed = false;
        let masked = run.masked || exit_unknown;
        if masked {
            let verdict = if success && !run.may_not_run && !streams.is_empty() {
                let shown = recognise(streams, run.capture);
                match run.printed.as_ref().and_then(|(before, after)| printed_status(streams, before, after)) {
                    Some(0) if shown != OutputVerdict::Fail => OutputVerdict::Pass,
                    Some(_) => OutputVerdict::Fail,
                    None => shown,
                }
            } else {
                OutputVerdict::Unknown
            };
            match verdict {
                OutputVerdict::Pass => inferred = true,
                OutputVerdict::Fail => failed = true,
                OutputVerdict::Unknown => unproven = true,
            }
        } else if exit == ExitSeen::Captured
            && success
            && !streams.is_empty()
            && recognise(streams, run.capture) == OutputVerdict::Fail
        {
            failed = true;
        }
        match &mut evidence {
            Some(e) => {
                e.scoped |= run.scoped;
                e.masked |= masked;
                e.piped |= run.piped;
                e.success &= !failed;
                e.digests.insert(rule.id.clone(), digest);
            }
            None => {
                let mut digests = BTreeMap::new();
                digests.insert(rule.id.clone(), digest);
                evidence = Some(TestEvidence {
                    ts,
                    command: run.command,
                    family: run.family,
                    success: success && !failed,
                    scoped: run.scoped,
                    masked,
                    piped: run.piped,
                    inferred_from_output: false,
                    exit_unknown,
                    head: changes.head.clone(),
                    digests,
                });
            }
        }
    }
    if let Some(e) = &mut evidence {
        e.inferred_from_output = inferred && !unproven && e.success;
    }
    evidence
}

/// Up to 3 paths, the session's own files first, then `and N more`.
fn stale_files(in_scope: &[&FileChange]) -> String {
    let mut ordered: Vec<&FileChange> = in_scope.to_vec();
    ordered.sort_unstable_by(|a, b| (a.pre_session, &a.path).cmp(&(b.pre_session, &b.path)));
    let mut names: Vec<String> = ordered.iter().take(3).map(|f| f.path.clone()).collect();
    if ordered.len() > names.len() {
        names.push(format!("and {} more", ordered.len() - names.len()));
    }
    names.join(", ")
}

/// Evaluates every supported freshness rule (all levels).
///
/// A rule yields a finding when in-scope files changed (digest non-empty)
/// and no evidence with `proves(accept_scoped)` carries the same digest for
/// that rule. Changes that are only `pre_session` files yield nothing.
/// `{{stale_files}}` lists up to 3 in-scope changed paths. When the latest
/// evidence for the rule was a passing scoped run of the current changes,
/// the message is the plan's scoped form: "the last run was `<cmd>`, which
/// ran only part of the suite. Run `<family>`." Sorted with `sort_findings`.
pub fn evaluate_freshness(plan: &Plan, changes: &ChangeSet, evidence: &[TestEvidence]) -> Vec<Finding> {
    let mut out: Vec<Finding> =
        plan.rules_of(Kind::Freshness).filter_map(|rule| stale_finding(rule, changes, evidence)).collect();
    sort_findings(&mut out);
    out
}

/// The finding of one freshness rule, or `None` when it holds.
fn stale_finding(rule: &Rule, changes: &ChangeSet, evidence: &[TestEvidence]) -> Option<Finding> {
    let spec = rule.freshness()?;
    let scope = ScopeMatcher::new(&spec.changed, &[]);
    let in_scope: Vec<&FileChange> = changes.files.iter().filter(|f| scope.matches(&f.path)).collect();
    if in_scope.is_empty() || in_scope.iter().all(|f| f.pre_session) {
        return None;
    }
    let digest = digest_of(in_scope.iter().copied());
    let current = |e: &&TestEvidence| e.digests.get(&rule.id) == Some(&digest);
    if evidence.iter().filter(current).any(|e| e.proves(spec.accept_scoped)) {
        return None;
    }

    let files = stale_files(&in_scope);
    let family = spec.commands.first().cloned().unwrap_or_default();
    let latest = evidence.iter().rev().find(|e| e.digests.contains_key(&rule.id));
    // The agent did run the tests on this content, and either they failed
    // or the form proves nothing: say which, rather than claiming files
    // changed after the last passing run.
    let failed_current = latest.filter(current).filter(|e| !e.success);
    let unproven = latest.filter(current).filter(|e| e.success && !e.proves(spec.accept_scoped));
    let (message, fix) = match (failed_current, unproven) {
        (Some(run), _) => {
            let full = if run.family.is_empty() { family.clone() } else { run.family.clone() };
            let ran = sanitize(&run.command).replace('`', "'");
            let full = sanitize(&full).replace('`', "'");
            let message = format!(
                "the last `{ran}` run failed. Fix the failing tests and re-run `{full}` until it passes."
            );
            (message, None)
        }
        (None, Some(run)) => {
            let full = if run.family.is_empty() { family.clone() } else { run.family.clone() };
            let ran = sanitize(&run.command).replace('`', "'");
            let full = sanitize(&full).replace('`', "'");
            let masked = run.masked && !run.inferred_from_output;
            let message = if masked && run.piped {
                format!(
                    "the last `{ran}` run was piped into another command, so its exit status was not seen, and the output that came through did not show a complete passing summary. Run `{full}` on its own, or keep the whole summary line with its failure count (`{full} 2>&1 | tail -20`)."
                )
            } else if masked && run.exit_unknown {
                format!(
                    "the harness reported no exit status for the last `{ran}` run, and its output did not show a complete passing summary, so the run proves nothing. Re-run `{full}` so that its summary line with the failure count is in the output."
                )
            } else if masked {
                format!(
                    "the last `{ran}` run did not decide the exit status of its command line (`|| true`, `;`, `&`, a `trap` or a conditional), and its output did not show a complete passing summary. Run `{full}` on its own, as the last command of the line."
                )
            } else {
                format!("the last run was `{ran}`, which ran only part of the suite. Run `{full}`.")
            };
            (message, None)
        }
        (None, None) => {
            let mut vars: BTreeMap<&str, String> = BTreeMap::new();
            vars.insert("stale_files", files.clone());
            vars.insert("command", family);
            if let Some(first) = in_scope.first() {
                vars.insert("file", first.path.clone());
            }
            (
                render_template(&rule.message, &vars),
                rule.fix.as_deref().map(|fix| render_template(fix, &vars)),
            )
        }
    };
    Some(Finding {
        rule_id: rule.id.clone(),
        kind: Kind::Freshness,
        level: rule.level,
        message,
        fix,
        source: rule.from.source.clone(),
        source_line: rule.from.line,
        quote: rule.from.quote.clone(),
        path: None,
        line: None,
        observed: Some(files),
        heuristic: false,
        hidden_write: false,
    })
}

/// One `before` item: `PROGRAM [WORD]... [FLAG]...`, as `git push --force`
/// or `gh pr create`.
struct BeforeItem {
    /// The program, its first word and the flags.
    first: ActionMatch,
    /// The words after the first, which follow it in this order.
    rest: Vec<String>,
}

impl BeforeItem {
    fn new(item: &str) -> Self {
        let mut words = item.split_whitespace().filter(|w| *w != "*");
        let mut first =
            ActionMatch { program: words.next().map(str::to_owned).into_iter().collect(), ..ActionMatch::default() };
        let mut rest = Vec::new();
        for word in words {
            if word.starts_with('-') {
                first.flags.push(word.to_owned());
            } else if first.subcommand.is_empty() {
                first.subcommand.push(word.to_owned());
            } else {
                rest.push(word.to_owned());
            }
        }
        BeforeItem { first, rest }
    }

    fn matches(&self, cmd: &SimpleCommand) -> bool {
        if !action::match_holds(&self.first, cmd) {
            return false;
        }
        if self.rest.is_empty() {
            return true;
        }
        let Some(at) = cmd.args.iter().position(|a| Some(a) == self.first.subcommand.first()) else { return false };
        // `gh pr -R owner/repo create`: the one option of `gh` that takes a
        // value between its words.
        let mut args = cmd.args[at + 1..].iter();
        self.rest.iter().all(|want| {
            while let Some(arg) = args.next() {
                if arg == "-R" || arg == "--repo" {
                    args.next();
                } else if !arg.starts_with('-') {
                    return arg == want;
                }
            }
            false
        })
    }
}

/// The commands of a line that a freshness rule has to come `before`: the
/// rule and the command's index, for the first such command of each rule.
/// A command the line itself runs only after a full passing run
/// (`cargo test && git commit`) is left out, and so is one that `here` says
/// acts on another repository. Empty, and cheap, for a plan without a
/// `before`.
pub fn gated_commands<'a>(
    plan: &'a Plan,
    commands: &[SimpleCommand],
    here: &dyn Fn(&SimpleCommand) -> bool,
) -> Vec<(&'a Rule, usize)> {
    let mut out = Vec::new();
    for rule in plan.rules_of(Kind::Freshness) {
        let Some(spec) = rule.freshness().filter(|s| !s.before.is_empty()) else { continue };
        let items: Vec<BeforeItem> = spec.before.iter().map(|item| BeforeItem::new(item)).collect();
        let gated = (0..commands.len()).find(|&i| {
            items.iter().any(|item| item.matches(&commands[i]))
                && !proven_on_the_line(commands, i, spec)
                && here(&commands[i])
        });
        if let Some(index) = gated {
            out.push((rule, index));
        }
    }
    out
}

/// True when `commands[index]` is reached only after a full run of one of
/// the rule's test commands exited 0, all of it joined by `&&`.
fn proven_on_the_line(commands: &[SimpleCommand], index: usize, spec: &FreshnessSpec) -> bool {
    let depth = commands[index].depth;
    // The commands joined to this one by `&&`, on its own level.
    let mut from = index;
    for i in (0..index).rev() {
        let c = &commands[i];
        if c.depth < depth || (c.depth == depth && (c.operator_after != Some(Operator::And) || c.piped)) {
            break;
        }
        from = i;
    }
    let joined = &commands[from..index];
    if joined.iter().any(|c| sets_trap(c) || stash_effect(c).is_some()) {
        return false;
    }
    joined.iter().any(|c| {
        // A command inside a launcher (`timeout 60 cargo test`) has the
        // launcher's operator; one inside a script has its own.
        let plain = !c.piped && !c.conditional && c.dirs.is_empty() && matches!(c.operator_after, None | Some(Operator::And));
        plain && spec.commands.iter().any(|f| match_family(c, f).is_some_and(|scoped| !scoped || spec.accept_scoped))
    })
}

/// Findings of the rules `gated_commands` named, one per rule that has no
/// fresh passing run: about the command (`observed`), not the finish.
pub fn evaluate_gated(
    gated: &[(&Rule, usize)],
    commands: &[SimpleCommand],
    changes: &ChangeSet,
    evidence: &[TestEvidence],
) -> Vec<Finding> {
    let mut out = Vec::new();
    for (rule, index) in gated {
        let Some(mut found) = stale_finding(rule, changes, evidence) else { continue };
        let family = rule.freshness().and_then(|s| s.commands.first()).cloned().unwrap_or_default();
        if found.fix.is_none() {
            found.fix = Some(format!("run `{}` until it passes, then this command again.", sanitize(&family).replace('`', "'")));
        }
        found.observed = Some(commands[*index].text.clone());
        out.push(found);
    }
    sort_findings(&mut out);
    out
}

/// Runs one trace fixture against a freshness rule with a simulated change
/// set (each `edit` changes the file's `change_hash`; each `run` is lexed by
/// the caller-provided `lex` function). Returns true when the final `stop`
/// reports a finding (so `Expect::Fail` is expected). A trace without a
/// `stop` step is evaluated at its end. A `run` that the rule's `before`
/// stops is a finding too, whatever comes after it. Used by `ratchet test`.
pub fn trace_fails(
    rule: &Rule,
    fixture: &TraceFixture,
    lex: &dyn Fn(&str) -> Vec<SimpleCommand>,
) -> bool {
    let plan = Plan { version: crate::types::SCHEMA_VERSION, rules: vec![rule.clone()], source_hash: String::new(), replaces_personal: false };
    let mut edits: BTreeMap<String, u64> = BTreeMap::new();
    let mut evidence: Vec<TestEvidence> = Vec::new();
    let mut verdict: Option<bool> = None;
    let snapshot = |edits: &BTreeMap<String, u64>| ChangeSet {
        base: String::from("base"),
        head: String::from("base"),
        files: edits
            .iter()
            .map(|(path, n)| FileChange {
                path: path.clone(),
                status: FileStatus::Modified,
                old_path: None,
                lines: Vec::new(),
                change_hash: n.to_string(),
                pre_session: false,
                binary: false,
            })
            .collect(),
        ..ChangeSet::default()
    };
    for (ts, step) in fixture.trace.iter().enumerate() {
        match step {
            TraceStep::Edit { path } => {
                *edits.entry(path.clone()).or_insert(0) += 1;
                verdict = None;
            }
            TraceStep::Run { command, exit } => {
                let commands = lex(command);
                let gated = gated_commands(&plan, &commands, &|_| true);
                if !evaluate_gated(&gated, &commands, &snapshot(&edits), &evidence).is_empty() {
                    return true;
                }
                if let Some(e) = evidence_for(&plan, &commands, *exit == 0, &snapshot(&edits), ts as u64) {
                    evidence.push(e);
                }
                verdict = None;
            }
            TraceStep::Stop => {
                verdict = Some(!evaluate_freshness(&plan, &snapshot(&edits), &evidence).is_empty());
            }
        }
    }
    verdict.unwrap_or_else(|| !evaluate_freshness(&plan, &snapshot(&edits), &evidence).is_empty())
}

/// The evidence handlers the hooks block needs: when the plan has any
/// supported freshness rule with a command family, one unfiltered
/// `PostToolUse` and one unfiltered `PostToolUseFailure` handler with
/// `matcher: "Bash"`, `if_filter: None`, `timeout_secs` 2, `is_async` false.
/// Unfiltered so compound, env-prefixed, `cd &&`, and wrapper-launched test
/// runs always record evidence (`record_evidence` fast-paths without
/// spawning `git` when no test family matches).
/// Empty when the plan has no freshness rule. Sorted and deduplicated.
pub fn evidence_handlers(plan: &Plan) -> Vec<HandlerSpec> {
    let has_commands = plan
        .rules_of(Kind::Freshness)
        .filter_map(|r| r.freshness())
        .any(|spec| spec.commands.iter().any(|f| f.split_whitespace().next().is_some()));
    if !has_commands {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2);
    for event in [HookEventName::PostToolUse, HookEventName::PostToolUseFailure] {
        out.push(HandlerSpec {
            event,
            matcher: Some(String::from("Bash")),
            if_filter: None,
            is_async: false,
            timeout_secs: 2,
        });
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Expect, Fixtures, FreshnessSpec, Level, Provenance, RuleSpec, Scope};

    /// A stand-in for the shell lexer: whitespace words, `&&`, `||`, `;`
    /// and `|` between simple commands.
    fn lex(line: &str) -> Vec<SimpleCommand> {
        let mut out: Vec<SimpleCommand> = Vec::new();
        let mut words: Vec<&str> = Vec::new();
        let mut tokens: Vec<&str> = line.split_whitespace().collect();
        tokens.push(";");
        let last = tokens.len() - 1;
        for (n, token) in tokens.iter().enumerate() {
            if !matches!(*token, "&&" | "||" | ";" | "|") {
                words.push(token);
                continue;
            }
            if let Some((program, args)) = words.split_first() {
                out.push(SimpleCommand {
                    program: program_of(program).to_owned(),
                    program_raw: program.to_string(),
                    args: args.iter().map(|s| s.to_string()).collect(),
                    text: words.join(" "),
                    piped: *token == "|",
                    operator_after: match *token {
                        "|" => Some(Operator::Pipe),
                        "||" => Some(Operator::Or),
                        "&&" => Some(Operator::And),
                        _ if n != last => Some(Operator::Seq),
                        _ => None,
                    },
                    status_masked: n != last && *token != "&&",
                    ..SimpleCommand::default()
                });
            }
            words.clear();
        }
        // The command after a pipe reads a pipe.
        for i in 1..out.len() {
            if out[i - 1].piped {
                out[i].piped = true;
            }
        }
        out
    }

    fn families(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn classify(line: &str, list: &[&str]) -> Option<TestRun> {
        classify_test_run(&lex(line), &families(list))
    }

    fn rule(id: &str, level: Level, accept_scoped: bool) -> Rule {
        Rule {
            id: id.into(),
            kind: Kind::Freshness,
            level,
            from: Provenance { source: "SKILL.md".into(), quote: "tests must pass".into(), line: Some(19) },
            scope: Scope { paths: vec!["services/**/*.ts".into()], exclude: vec![] },
            message: "services/ changed after the last passing `pnpm test` ({{stale_files}}). Run `pnpm test`, fix failures, then finish.".into(),
            fix: None,
            spec: RuleSpec::Freshness(FreshnessSpec {
                changed: vec!["services/**/*.ts".into()],
                commands: vec!["pnpm test".into()],
                accept_scoped,
                ..FreshnessSpec::default()
            }),
            tests: Fixtures::None,
            demote_reason: None,
            max_level: None,
            fail_closed: false,
            on_opaque: crate::types::OpaquePolicy::Allow,
            locked: false,
        }
    }

    /// The label of a printed status counts only while nothing before the
    /// `echo` can keep it from the output.
    #[test]
    fn a_printed_status_needs_an_echo_that_prints() {
        let label = |before: &str| {
            let mut commands = lex(&format!("{before} cargo test ; echo exit=$? ; cat old"));
            for c in commands.iter_mut().filter(|c| c.program == "echo") {
                c.echoes_status = true;
            }
            classify_test_run(&commands, &families(&["cargo test"])).unwrap().printed
        };
        let read = Some(("exit=".to_owned(), String::new()));
        for before in ["", "time make ;", "mkdir -p a ;", "cd a || exit 1 ;", "test -d a || return 2 ;"] {
            assert_eq!(label(before), read, "{before}");
        }
        for before in [
            "exec ;",
            "test -t 1 && exec ;",
            "cat old ; exit 0 ;",
            "exit ;",
            "test -d a && return ;",
            "alias echo=true ;",
            "time -p { true ;",
            "time if true ;",
            "coproc { true &&",
        ] {
            assert_eq!(label(before), None, "{before}");
        }
    }

    fn plan(rules: Vec<Rule>) -> Plan {
        Plan { version: 1, rules, source_hash: String::new(), replaces_personal: false }
    }

    fn file(path: &str, hash: &str) -> FileChange {
        FileChange {
            path: path.into(),
            status: FileStatus::Modified,
            old_path: None,
            lines: vec![],
            change_hash: hash.into(),
            pre_session: false,
            binary: false,
        }
    }

    fn changes(files: Vec<FileChange>) -> ChangeSet {
        ChangeSet { base: "b".into(), head: "h".into(), files, ..ChangeSet::default() }
    }

    #[test]
    fn family_variants() {
        for line in ["pnpm test", "pnpm run test", "pnpm -r test", "/usr/local/bin/pnpm t", "cd x && pnpm test", "pnpm test --reporter dot"] {
            let run = classify(line, &["pnpm test"]).unwrap_or_else(|| panic!("{line}"));
            assert_eq!((run.family.as_str(), run.scoped, run.masked), ("pnpm test", false, false), "{line}");
        }
        for line in ["npm test", "pnpm install", "pnpm test:unit", "echo pnpm test", "pnpm exec vitest", "pnpm"] {
            assert_eq!(classify(line, &["pnpm test"]), None, "{line}");
        }
        assert!(classify("cargo test --workspace -j 2", &["cargo test"]).is_some_and(|r| !r.scoped));
        assert!(classify("go test ./...", &["go test"]).is_some_and(|r| !r.scoped));
        assert!(classify("pytest -q", &["pytest"]).is_some_and(|r| !r.scoped));
        assert!(classify("vitest run", &["vitest"]).is_some_and(|r| !r.scoped));
        assert!(classify("python -m pytest", &["python -m pytest"]).is_some_and(|r| !r.scoped));
        assert_eq!(classify("pnpm test", &["pnpm test"]).unwrap().command, "pnpm test");
    }

    #[test]
    fn required_flags_match_after_operands() {
        // A flag the family requires counts wherever it stands after the
        // subcommand: `go test ./... -race` is as much a race run as
        // `go test -race ./...`.
        for line in ["go test -race ./...", "go test ./... -race", "go test -v -race ./...", "go test -race"] {
            let run = classify(line, &["go test -race"]).unwrap_or_else(|| panic!("{line}"));
            assert!(!run.scoped, "{line}");
        }
        assert_eq!(classify("go test ./...", &["go test -race"]), None);
        assert!(classify("cargo test parser --all-features", &["cargo test --all-features"]).is_some_and(|r| r.scoped));
        assert!(classify("cargo test --workspace --all-features", &["cargo test --all-features"]).is_some_and(|r| !r.scoped));
        assert_eq!(classify("cargo test parser", &["cargo test --all-features"]), None);
        // A required flag with a value: the value must follow it (or `=`).
        let family = ["mylint check --fail-on warning"];
        for line in [
            "mylint check --fail-on warning docs/a.md",
            "mylint check docs/a.md --fail-on warning",
            "mylint check docs/a.md --fail-on=warning",
        ] {
            assert!(classify(line, &family).is_some(), "{line}");
        }
        for line in ["mylint check docs/a.md", "mylint check docs/a.md --fail-on error", "mylint check docs/a.md --fail-on"] {
            assert_eq!(classify(line, &family), None, "{line}");
        }
        // A family that opens with a flag keeps its order: `-m pytest` is
        // the module to run, not a flag of the script.
        assert_eq!(classify("python tool.py -m pytest", &["python -m pytest"]), None);
    }

    #[test]
    fn scoped_runs() {
        for (line, family) in [
            ("pnpm test -t invoice", "pnpm test"),
            ("pnpm test src/a.test.ts", "pnpm test"),
            ("pnpm --filter api test", "pnpm test"),
            ("pnpm -C services/api test", "pnpm test"),
            ("pnpm test -- --grep=clock", "pnpm test"),
            ("cargo test -p ratchet-core", "cargo test"),
            ("cargo test parses_checks", "cargo test"),
            ("pytest tests/test_a.py", "pytest"),
            ("pytest -k clock", "pytest"),
            ("go test ./pkg/a", "go test"),
            ("go test -run TestA ./...", "go test"),
            ("npm test --workspace api", "npm test"),
            // Some targets only.
            ("cargo test --examples", "cargo test"),
            ("cargo test --benches", "cargo test"),
            ("cargo test --benches --examples", "cargo test"),
            ("go test -skip=TestA ./...", "go test"),
            ("go test -skip TestA ./...", "go test"),
            ("go test --run=TestA ./...", "go test"),
            // The value in the same word.
            ("cargo test -pfoo", "cargo test"),
            ("cargo test -qpfoo", "cargo test"),
            ("pytest -kclock", "pytest"),
            ("pytest -xkclock", "pytest"),
            ("pytest -mslow", "pytest"),
            ("python -m pytest -kclock", "python -m pytest"),
            // `-p` of something else than pytest.
            ("cargo test -p pytest", "cargo test"),
            ("cargo test --features pytest -p foo", "cargo test"),
            ("pdm run -p other pytest", "pdm run pytest"),
            ("cargo bench --examples", "cargo bench"),
            ("cargo clippy --examples", "cargo clippy"),
        ] {
            let run = classify(line, &[family]).unwrap_or_else(|| panic!("{line}"));
            assert!(run.scoped, "{line}");
        }
    }

    #[test]
    fn flags_that_leave_no_test_out() {
        for (line, family) in [
            ("cargo test --tests", "cargo test"),
            ("cargo test --all-targets --examples", "cargo test"),
            ("cargo test --tests --benches --examples", "cargo test"),
            ("cargo test -j4 -q", "cargo test"),
            ("cargo test --examples", "cargo test --examples"),
            ("go test -p 1 ./...", "go test"),
            ("go test --count=1 --tags integration ./...", "go test"),
            ("go test ./... -args -c conf -n 3", "go test"),
            ("pytest -p no:cacheprovider", "pytest"),
            ("python -m pytest -p no:cacheprovider", "python -m pytest"),
            ("uv run pytest -p xdist -n 4", "uv run pytest"),
            ("cargo bench --benches", "cargo bench"),
            ("cargo bench --benches --examples", "cargo bench"),
            ("cargo clippy --benches", "cargo clippy"),
            ("pytest -pno:cacheprovider -vsx -n4 -rfEk", "pytest"),
        ] {
            let run = classify(line, &[family]).unwrap_or_else(|| panic!("{line}"));
            assert!(!run.scoped || line.contains("-args"), "{line}");
        }
    }

    /// Audit finding: these each recorded a full passing run of the
    /// current changes, and none of them tested those changes.
    #[test]
    fn runs_that_test_nothing_or_other_code_are_not_full_runs() {
        let cargo = ["cargo test"];
        // Build or list only: not a run at all.
        for line in [
            "cargo test --no-run",
            "cargo test --no-run && echo ok",
            "cargo test -- --list",
            "cargo test --workspace -- --list --format terse",
            // The help of the test program, and no test.
            "cargo test -- --help",
            "cargo test --workspace -- -h",
        ] {
            assert_eq!(classify(line, &cargo), None, "{line}");
        }
        assert_eq!(classify("pytest --collect-only -q", &["pytest"]), None);
        assert_eq!(classify("pnpm test -- --listTests", &["pnpm test"]), None);
        assert_eq!(classify("go test -list . ./...", &["go test"]), None);
        for line in ["go test -c ./...", "go test -n ./...", "go test --n ./..."] {
            assert_eq!(classify(line, &["go test"]), None, "{line}");
        }
        for flag in ["--fixtures", "--markers", "--setup-plan", "--setup-only"] {
            assert_eq!(classify(&format!("pytest {flag}"), &["pytest"]), None, "{flag}");
            assert_eq!(classify(&format!("python -m pytest {flag}"), &["python -m pytest"]), None, "{flag}");
        }
        // Another program's option of that name, and `go vet -c`.
        assert!(classify("npm test -- --fixtures=dir", &["npm test"]).is_some());
        assert!(classify("go vet -c 3", &["go vet"]).is_some());
        // A later full run on the line still counts.
        assert!(classify("cargo test --no-run && cargo test", &cargo).is_some_and(|r| !r.scoped));

        // Narrowed: the ignored tests only, another manifest.
        for line in [
            "cargo test -- --ignored",
            "cargo test --manifest-path other/Cargo.toml",
            "cargo test --manifest-path=/tmp/other/Cargo.toml",
        ] {
            assert!(classify(line, &cargo).is_some_and(|r| r.scoped), "{line}");
        }
        for line in ["cargo test --manifest-path Cargo.toml", "cargo test --manifest-path=./Cargo.toml -- --include-ignored"] {
            assert!(classify(line, &cargo).is_some_and(|r| !r.scoped), "{line}");
        }

        // A stash before the run tests the code without the changes, up to
        // the `pop` that brings them back.
        for line in [
            "git stash -q && cargo test && git stash pop -q",
            "git stash push -m wip && cargo test",
            "git -C . stash -u && cargo test",
        ] {
            assert_eq!(classify(line, &cargo), None, "{line}");
        }
        assert!(classify("git stash pop && cargo test", &cargo).is_some_and(|r| !r.scoped));
        assert!(classify("git stash list && cargo test", &cargo).is_some_and(|r| !r.scoped));
        let run = classify("git stash && cargo test -p a && git stash pop && cargo test", &cargo).unwrap();
        assert!(!run.scoped && run.command == "cargo test");

        // A `cd` that the caller did not settle at the root narrows the run.
        let mut moved = lex("cargo test");
        moved[0].dirs = vec!["crates/x".into()];
        assert!(classify_test_run(&moved, &families(&cargo)).unwrap().scoped);

        // A function or alias named after the program: no evidence.
        let fam = families(&cargo);
        for line in [
            "cargo() { :; }; cargo test",
            "cargo () { true; }\ncargo test",
            "function cargo { :; }; cargo test",
            "alias cargo=true\ncargo test",
        ] {
            assert!(redefines_family_program(line, &fam), "{line}");
        }
        for line in ["cargo test", "mycargo() { :; }; cargo test", "echo function; cargo test", "cargo test -- --exact 'parse()'"] {
            assert!(!redefines_family_program(line, &fam), "{line}");
        }
    }

    #[test]
    fn masked_runs_and_strongest_wins() {
        assert!(classify("pnpm test || true", &["pnpm test"]).unwrap().masked);
        assert!(classify("pnpm test ; true", &["pnpm test"]).unwrap().masked);
        assert!(classify("pnpm test | tee out.log", &["pnpm test"]).unwrap().masked);
        assert!(!classify("pnpm build && pnpm test", &["pnpm test"]).unwrap().masked);
        let run = classify("pnpm test -t a && pnpm test", &["pnpm test"]).unwrap();
        assert!(!run.scoped && !run.masked);
        let run = classify("pnpm test || true && pnpm test -t a", &["pnpm test"]).unwrap();
        assert!(run.scoped && !run.masked);
    }

    #[test]
    fn digest_depends_on_scope_and_content() {
        let a = changes(vec![file("services/a.ts", "1"), file("README.md", "1")]);
        let globs = families(&["services/**/*.ts"]);
        let d = scope_digest(&a, &globs, &[]);
        assert_eq!(d.len(), 64);
        assert_eq!(scope_digest(&a, &families(&["web/**"]), &[]), "");
        assert_eq!(scope_digest(&a, &globs, &globs), "");
        assert_ne!(scope_digest(&a, &[], &[]), d);
        // Out-of-scope edits do not move the digest; in-scope edits do.
        let b = changes(vec![file("services/a.ts", "1"), file("README.md", "2")]);
        assert_eq!(scope_digest(&b, &globs, &[]), d);
        let c = changes(vec![file("services/a.ts", "2"), file("README.md", "1")]);
        assert_ne!(scope_digest(&c, &globs, &[]), d);
        // File order does not matter.
        let reversed = changes(vec![file("README.md", "1"), file("services/a.ts", "1")]);
        assert_eq!(scope_digest(&reversed, &[], &[]), scope_digest(&a, &[], &[]));
        assert_eq!(scope_digest(&ChangeSet::default(), &[], &[]), "");
    }

    #[test]
    fn fresh_stale_and_not_proven() {
        let p = plan(vec![rule("tests-fresh", Level::Enforce, false)]);
        let before = changes(vec![file("services/api/src/a.ts", "1")]);

        // Not proven: no evidence at all.
        let found = evaluate_freshness(&p, &before, &[]);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].message,
            "services/ changed after the last passing `pnpm test` (services/api/src/a.ts). Run `pnpm test`, fix failures, then finish."
        );
        assert_eq!((found[0].kind, found[0].level), (Kind::Freshness, Level::Enforce));

        // Fresh: a passing full run of the current content.
        let pass = evidence_for(&p, &lex("pnpm test"), true, &before, 1).unwrap();
        assert_eq!(pass.head, "h");
        assert!(pass.digests.contains_key("tests-fresh"));
        assert!(evaluate_freshness(&p, &before, std::slice::from_ref(&pass)).is_empty());

        // Stale: an in-scope edit after the run.
        let after = changes(vec![file("services/api/src/a.ts", "2")]);
        assert_eq!(evaluate_freshness(&p, &after, std::slice::from_ref(&pass)).len(), 1);

        // Not proven: failed, masked or piped runs.
        let failed = evidence_for(&p, &lex("pnpm test"), false, &before, 2).unwrap();
        assert_eq!(evaluate_freshness(&p, &before, &[failed]).len(), 1);
        let masked = evidence_for(&p, &lex("pnpm test || true"), true, &before, 3).unwrap();
        assert!(masked.masked);
        assert_eq!(evaluate_freshness(&p, &before, &[masked]).len(), 1);

        // Nothing in scope changed, or only pre-session work: nothing to say.
        assert!(evaluate_freshness(&p, &changes(vec![file("README.md", "1")]), &[]).is_empty());
        let mut old = file("services/api/src/a.ts", "1");
        old.pre_session = true;
        assert!(evaluate_freshness(&p, &changes(vec![old]), &[]).is_empty());

        // A command line without a test command leaves no evidence.
        assert_eq!(evidence_for(&p, &lex("pnpm build"), true, &before, 4), None);
    }

    #[test]
    fn scoped_run_has_its_own_message() {
        let strict = plan(vec![rule("tests-fresh", Level::Enforce, false)]);
        let current = changes(vec![file("services/api/src/a.ts", "1")]);
        let scoped = evidence_for(&strict, &lex("pnpm test -t invoice"), true, &current, 1).unwrap();
        assert!(scoped.scoped);
        let found = evaluate_freshness(&strict, &current, std::slice::from_ref(&scoped));
        assert_eq!(
            found[0].message,
            "the last run was `pnpm test -t invoice`, which ran only part of the suite. Run `pnpm test`."
        );
        let lenient = plan(vec![rule("tests-fresh", Level::Enforce, true)]);
        assert!(evaluate_freshness(&lenient, &current, &[scoped]).is_empty());
    }

    /// Review finding: a piped run blocked with the generic "files changed"
    /// text right after the agent had run the tests.
    #[test]
    fn masked_run_has_its_own_message() {
        let p = plan(vec![rule("tests-fresh", Level::Enforce, false)]);
        let current = changes(vec![file("services/api/src/a.ts", "1")]);
        let piped = evidence_for(&p, &lex("pnpm test | tail -5"), true, &current, 1).unwrap();
        assert!(piped.masked && piped.piped);
        let found = evaluate_freshness(&p, &current, std::slice::from_ref(&piped));
        assert_eq!(
            found[0].message,
            "the last `pnpm test` run was piped into another command, so its exit status was not seen, and the output that came through did not show a complete passing summary. Run `pnpm test` on its own, or keep the whole summary line with its failure count (`pnpm test 2>&1 | tail -20`)."
        );
        let masked = evidence_for(&p, &lex("pnpm test || true"), true, &current, 2).unwrap();
        assert!(masked.masked && !masked.piped);
        let found = evaluate_freshness(&p, &current, &[piped, masked]);
        assert!(found[0].message.contains("did not decide the exit status"), "{}", found[0].message);
        // After another edit the old run says nothing about the new content.
        let later = changes(vec![file("services/api/src/a.ts", "2")]);
        let piped = evidence_for(&p, &lex("pnpm test | tail -5"), true, &current, 1).unwrap();
        assert!(evaluate_freshness(&p, &later, &[piped])[0].message.starts_with("services/ changed after"));
    }

    const NODE_PASS: &str = "ℹ tests 9\nℹ suites 0\nℹ pass 9\nℹ fail 0\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 71\n";

    /// Review finding: a trap on the line can set the status the line ends
    /// with (`trap 'exit 0' EXIT; cargo test`), so its runs are masked and
    /// their output decides. Printing, resetting or ignoring a signal sets
    /// no action and masks nothing.
    #[test]
    fn a_trap_on_the_line_masks_its_test_runs() {
        for line in [
            "trap cleanup EXIT ; pnpm test",
            "trap -- f ERR ; pnpm test",
            "trap f 0 ; pnpm test",
            "trap f CHLD ; pnpm test",
            "pnpm test && trap f DEBUG",
        ] {
            let run = classify(line, &["pnpm test"]).unwrap();
            assert!(run.masked && !run.may_not_run && !run.piped, "{line}");
        }
        for line in ["trap -p ; pnpm test", "trap -l ; pnpm test", "trap - EXIT ; pnpm test", "trap 0 EXIT ; pnpm test", "trap EXIT ; pnpm test"] {
            assert!(!classify(line, &["pnpm test"]).unwrap().masked, "{line}");
        }
        let mut ignored = lex("trap x INT ; pnpm test");
        ignored[0].args[0].clear();
        assert!(!classify_test_run(&ignored, &families(&["pnpm test"])).unwrap().masked);
        let p = plan(vec![rule("tests-fresh", Level::Enforce, false)]);
        let current = changes(vec![file("services/api/src/a.ts", "1")]);
        let trapped = evidence_for(&p, &lex("trap f EXIT ; pnpm test"), true, &current, 1).unwrap();
        assert!(trapped.masked && !trapped.proves(false));
        let found = evaluate_freshness(&p, &current, &[trapped]);
        assert!(found[0].message.contains("a `trap`"), "{}", found[0].message);
    }

    /// Review finding: under `capture_exit` the command can print the
    /// status line itself, or set the status with a trap, and a failing run
    /// was recorded as a pass. A captured 0 does not outweigh a failure
    /// summary, and a masked run is decided by its output as without it.
    #[test]
    fn a_captured_status_of_zero_does_not_outweigh_a_failure_summary() {
        let p = plan(vec![rule("tests-fresh", Level::Enforce, false)]);
        let current = changes(vec![file("services/api/src/a.ts", "1")]);
        let failing = "ℹ pass 8\nℹ fail 1\n";
        let captured = |line: &str, ok: bool, out: &str| {
            evidence_with_captured_exit(&p, &lex(line), ok, &[out, ""], &current, 1).unwrap()
        };
        let run = captured("pnpm test", true, failing);
        assert!(!run.success && !run.masked && !run.exit_unknown, "{run:?}");
        // The status decides when the output shows no failure.
        for out in [NODE_PASS, "done\n", ""] {
            let run = captured("pnpm test", true, out);
            assert!(run.success && run.proves(false) && !run.inferred_from_output, "{out:?}");
        }
        assert!(!captured("pnpm test", false, NODE_PASS).success);
        // A trap masks the run: only a passing summary proves it.
        assert!(!captured("trap f EXIT ; pnpm test", true, "done\n").proves(false));
        assert!(!captured("trap f EXIT ; pnpm test", true, failing).success);
        let inferred = captured("trap f EXIT ; pnpm test", true, NODE_PASS);
        assert!(inferred.proves(false) && inferred.inferred_from_output);
        // A status the harness reported is taken as before.
        assert!(evidence_with_output(&p, &lex("pnpm test"), true, &[failing], &current, 1).unwrap().success);
    }

    /// A harness that reports no exit status (Codex, output text only) used
    /// to count every finished test command as a pass, failing ones included.
    #[test]
    fn a_run_without_an_exit_status_is_decided_by_its_output() {
        let p = plan(vec![rule("tests-fresh", Level::Enforce, false)]);
        let current = changes(vec![file("services/api/src/a.ts", "1")]);
        let with = |line: &str, ok: bool, streams: &[&str]| {
            evidence_with_unknown_exit(&p, &lex(line), ok, streams, &current, 1).unwrap()
        };
        let findings = |e: &TestEvidence| evaluate_freshness(&p, &current, std::slice::from_ref(e));

        // A passing summary is evidence, recorded as inferred.
        let pass = with("pnpm test", true, &[NODE_PASS, ""]);
        assert!(pass.success && pass.masked && pass.exit_unknown && pass.inferred_from_output && !pass.piped);
        assert!(pass.proves(false) && findings(&pass).is_empty());

        // A failure marker is a failed run.
        let fail = with("pnpm test", true, &["ℹ pass 8\nℹ fail 1\n"]);
        assert!(!fail.success && !fail.proves(true));
        assert_eq!(
            findings(&fail)[0].message,
            "the last `pnpm test` run failed. Fix the failing tests and re-run `pnpm test` until it passes."
        );

        // Output that shows neither proves nothing, and the message says why.
        for streams in [&["done\n"][..], &[][..], &["", ""][..]] {
            let unknown = with("pnpm test", true, streams);
            assert!(unknown.success && unknown.masked && unknown.exit_unknown && !unknown.inferred_from_output);
            assert!(!unknown.proves(true));
            let message = &findings(&unknown)[0].message;
            assert!(message.starts_with("the harness reported no exit status for the last `pnpm test` run"), "{message}");
        }

        // An interrupted call is a failed run, and a pipe keeps its own message.
        assert!(!with("pnpm test", false, &[NODE_PASS]).proves(true));
        let piped = with("pnpm test | grep ok", true, &["ok"]);
        assert!(findings(&piped)[0].message.contains("was piped into another command"));

        // Where the exit status was seen, nothing changes.
        let seen = evidence_with_output(&p, &lex("pnpm test"), true, &[], &current, 1).unwrap();
        assert!(!seen.masked && !seen.exit_unknown && seen.proves(false));
        assert!(!serde_json::to_string(&seen).unwrap().contains("exit_unknown"));
    }

    /// Live finding: 8 of 8 sessions were blocked after `pnpm test 2>&1 |
    /// tail -15` had shown a passing summary.
    #[test]
    fn a_piped_run_is_decided_by_its_output() {
        let p = plan(vec![rule("tests-fresh", Level::Enforce, false)]);
        let current = changes(vec![file("services/api/src/a.ts", "1")]);
        let with = |line: &str, ok: bool, streams: &[&str]| {
            evidence_with_output(&p, &lex(line), ok, streams, &current, 1).unwrap()
        };
        let open = |e: &TestEvidence| !evaluate_freshness(&p, &current, std::slice::from_ref(e)).is_empty();

        // Pass: evidence, recorded as inferred.
        let pass = with("pnpm test | tail -15", true, &[NODE_PASS, ""]);
        assert!(pass.success && pass.masked && pass.piped && pass.inferred_from_output);
        assert!(pass.proves(false) && !open(&pass));
        assert!(!open(&with("pnpm test | grep -E pass|fail", true, &["ℹ pass 9\nℹ fail 0"])));
        assert!(!open(&with("pnpm test || true", true, &[NODE_PASS])));
        assert!(!open(&with("pnpm test ; echo done", true, &[NODE_PASS, ""])));

        // Fail: a failed run, with the tailored failure message.
        let failed = with("pnpm test | tail -15", true, &["ℹ pass 8\nℹ fail 1\n"]);
        assert!(!failed.success && !failed.inferred_from_output && !failed.proves(true));
        let msg = &evaluate_freshness(&p, &current, &[failed])[0].message;
        assert!(msg.starts_with("the last `pnpm test` run failed."), "{msg}");
        assert!(open(&with("pnpm test || true", true, &[NODE_PASS, " ELIFECYCLE  Test failed."])));

        // Unknown: as before, with the reason and the way out.
        let unknown = with("pnpm test | grep pass", true, &["ℹ pass 9\n"]);
        assert!(unknown.success && unknown.masked && !unknown.inferred_from_output && !unknown.proves(true));
        let message = &evaluate_freshness(&p, &current, &[unknown])[0].message;
        assert!(message.contains("did not show a complete passing summary. Run `pnpm test` on its own"), "{message}");
        assert!(open(&with("pnpm test | tail -5", true, &["ok", ""])));
        assert!(open(&with("pnpm test | tail -5", true, &[])));
        assert!(open(&with("pnpm test || true", true, &["ok"])));

        // What the filter lets through matters for runners that print a
        // failure on another line than a pass.
        let cargo = plan(vec![{
            let mut r = rule("tests-fresh", Level::Enforce, false);
            r.spec = RuleSpec::Freshness(FreshnessSpec {
                changed: vec!["services/**".into()],
                commands: vec!["cargo test".into()],
                accept_scoped: false,
                ..FreshnessSpec::default()
            });
            r
        }]);
        let result = "test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s";
        let cargo_run = |line: &str| evidence_with_output(&cargo, &lex(line), true, &[result], &current, 1).unwrap();
        assert!(cargo_run("cargo test | tail -3").inferred_from_output);
        assert!(cargo_run("cargo test | tee out.log | tail -n 3").inferred_from_output);
        assert!(!cargo_run("cargo test | grep ok").inferred_from_output);
        assert!(!cargo_run("cargo test | head -3").inferred_from_output);
        assert!(!cargo_run("cargo test | tail -f").inferred_from_output);
        assert!(!cargo_run("cargo test | tail -3 | grep ok").inferred_from_output);

        // The exit status still decides wherever it was seen.
        let plain = with("pnpm test", true, &["ℹ pass 8\nℹ fail 1\n"]);
        assert!(plain.proves(false) && !plain.inferred_from_output);
        assert!(!with("pnpm test | tail -15", false, &[NODE_PASS]).proves(true));
        // A run that may not have started is not inferred, and a filtered
        // run stays scoped.
        let mut commands = lex("pnpm test | tail -15");
        commands[0].conditional = true;
        assert!(!evidence_with_output(&p, &commands, true, &[NODE_PASS], &current, 1).unwrap().proves(true));
        let scoped = with("pnpm test --test-name-pattern invoice | tail -15", true, &[NODE_PASS]);
        assert!(scoped.scoped && scoped.inferred_from_output && !scoped.proves(false) && scoped.proves(true));
        assert_eq!(
            evaluate_freshness(&p, &current, &[scoped])[0].message,
            "the last run was `pnpm test --test-name-pattern invoice`, which ran only part of the suite. Run `pnpm test`."
        );
    }

    #[test]
    fn last_pipeline_stage_and_conditionals() {
        // The last stage decides the pipeline's status.
        let run = classify("yes | pnpm test", &["pnpm test"]).unwrap();
        assert!(!run.masked);
        // A conditional command may not have run at all.
        let mut commands = lex("pnpm test");
        commands[0].conditional = true;
        assert!(classify_test_run(&commands, &families(&["pnpm test"])).unwrap().masked);
        // Help and version output is not a run.
        assert_eq!(classify("pnpm test --help", &["pnpm test"]), None);
        assert_eq!(classify("cargo test -h", &["cargo test"]), None);
        assert_eq!(classify("pytest --version", &["pytest"]), None);
        // `--bail 1` is a flag value, not a path operand.
        assert!(!classify("pnpm test --bail 1", &["pnpm test"]).unwrap().scoped);
    }

    #[test]
    fn stale_files_are_listed_up_to_three() {
        let p = plan(vec![rule("tests-fresh", Level::Warn, false)]);
        let many = changes((0..5).map(|i| file(&format!("services/f{i}.ts"), "1")).collect());
        let found = evaluate_freshness(&p, &many, &[]);
        assert!(found[0].message.contains("(services/f0.ts, services/f1.ts, services/f2.ts, and 2 more)"));
    }

    #[test]
    fn trace_fixtures() {
        let r = rule("tests-fresh", Level::Warn, false);
        let edit = || TraceStep::Edit { path: "services/api/src/a.ts".into() };
        let run = |command: &str, exit: i32| TraceStep::Run { command: command.into(), exit };
        let fails = |trace: Vec<TraceStep>| trace_fails(&r, &TraceFixture { trace, expect: Expect::Pass }, &lex);
        assert!(!fails(vec![edit(), run("pnpm test", 0), TraceStep::Stop]));
        assert!(fails(vec![run("pnpm test", 0), edit(), TraceStep::Stop]));
        assert!(fails(vec![edit(), run("pnpm test || true", 0), TraceStep::Stop]));
        assert!(fails(vec![edit(), run("pnpm test", 1), TraceStep::Stop]));
        assert!(fails(vec![edit(), run("pnpm test", 0), edit(), TraceStep::Stop]));
        assert!(!fails(vec![TraceStep::Edit { path: "README.md".into() }, TraceStep::Stop]));
        assert!(fails(vec![edit()]));
    }

    #[test]
    fn a_before_rule_stops_the_command_until_the_tests_pass() {
        let mut r = rule("tests-fresh", Level::Enforce, false);
        let RuleSpec::Freshness(spec) = &mut r.spec else { unreachable!() };
        spec.before = vec!["git commit".into(), "git push --force".into(), "gh pr create".into()];
        let p = plan(vec![r.clone()]);
        // (line, the command that is held)
        for (line, held) in [
            ("git commit -m x", Some("git commit -m x")),
            ("git add . && git commit -m x", Some("git commit -m x")),
            ("git push", None),
            ("git push origin x --force", Some("git push origin x --force")),
            ("gh pr create --fill", Some("gh pr create --fill")),
            ("gh pr -R o/r create", Some("gh pr -R o/r create")),
            ("gh pr view create", None),
            ("gh pr list", None),
            ("gh issue create", None),
            // The line runs the tests itself, and stops when they fail.
            ("pnpm test && git commit -m x", None),
            ("pnpm test && git add . && git commit -m x", None),
            ("pnpm test ; git commit -m x", Some("git commit -m x")),
            ("pnpm test || git commit -m x", Some("git commit -m x")),
            ("pnpm test | tail && git commit -m x", Some("git commit -m x")),
            ("pnpm test && git status ; git commit -m x", Some("git commit -m x")),
            ("git commit -m x && pnpm test", Some("git commit -m x")),
            // Part of the suite.
            ("pnpm test a.test.ts && git commit -m x", Some("git commit -m x")),
        ] {
            let commands = lex(line);
            let gated = gated_commands(&p, &commands, &|_| true);
            assert_eq!(gated.first().map(|(_, i)| commands[*i].text.as_str()), held, "{line}");
        }
        let commit = lex("git commit -m x");
        assert!(gated_commands(&p, &commit, &|_| false).is_empty());
        let gated = gated_commands(&p, &commit, &|_| true);
        let now = changes(vec![file("services/api/src/a.ts", "1")]);
        let found = evaluate_gated(&gated, &commit, &now, &[]);
        assert_eq!(found[0].observed.as_deref(), Some("git commit -m x"));
        assert_eq!(found[0].fix.as_deref(), Some("run `pnpm test` until it passes, then this command again."));
        let passed = evidence_for(&p, &lex("pnpm test"), true, &now, 1).unwrap();
        assert!(evaluate_gated(&gated, &commit, &now, &[passed]).is_empty());
        assert!(evaluate_gated(&gated, &commit, &changes(vec![file("README.md", "1")]), &[]).is_empty());

        let edit = || TraceStep::Edit { path: "services/api/src/a.ts".into() };
        let run = |command: &str| TraceStep::Run { command: command.into(), exit: 0 };
        let fails = |trace: Vec<TraceStep>| trace_fails(&r, &TraceFixture { trace, expect: Expect::Pass }, &lex);
        assert!(!fails(vec![edit(), run("pnpm test"), run("git commit -m x"), TraceStep::Stop]));
        assert!(fails(vec![edit(), run("git commit -m x"), run("pnpm test"), TraceStep::Stop]));
        assert!(fails(vec![edit(), run("pnpm test"), edit(), run("git commit -m x")]));
    }

    #[test]
    fn failed_run_has_tailored_message() {
        let p = plan(vec![rule("tests-fresh", Level::Enforce, false)]);
        let current = changes(vec![file("services/api/src/a.ts", "1")]);
        let failed = evidence_for(&p, &lex("pnpm test"), false, &current, 1).unwrap();
        let found = evaluate_freshness(&p, &current, std::slice::from_ref(&failed));
        assert_eq!(
            found[0].message,
            "the last `pnpm test` run failed. Fix the failing tests and re-run `pnpm test` until it passes."
        );
        // After a subsequent edit, the message reverts to the stale-files form.
        let later = changes(vec![file("services/api/src/a.ts", "2")]);
        assert!(evaluate_freshness(&p, &later, &[failed])[0].message.starts_with("services/ changed after"));
    }

    #[test]
    fn handlers_unfiltered_for_freshness_rules() {
        let mut second = rule("py-fresh", Level::Shadow, false);
        second.spec = RuleSpec::Freshness(FreshnessSpec {
            changed: vec!["**/*.py".into()],
            commands: vec!["pytest".into(), "pnpm run test".into()],
            accept_scoped: false,
            ..FreshnessSpec::default()
        });
        let handlers = evidence_handlers(&plan(vec![rule("tests-fresh", Level::Warn, false), second]));
        let got: Vec<(HookEventName, Option<&str>)> =
            handlers.iter().map(|h| (h.event, h.if_filter.as_deref())).collect();
        assert_eq!(
            got,
            vec![
                (HookEventName::PostToolUse, None),
                (HookEventName::PostToolUseFailure, None),
            ]
        );
        assert!(handlers.iter().all(|h| h.matcher.as_deref() == Some("Bash") && !h.is_async && h.timeout_secs == 2));
        assert!(evidence_handlers(&Plan::default()).is_empty());
    }

    #[test]
    fn go_cargo_toolchain_uv_flags_and_trailing_seq_capture() {
        // `go test ./...` family normalises head to `go test`.
        assert!(classify("go test ./...", &["go test ./..."]).is_some_and(|r| !r.scoped));
        assert!(classify("go test", &["go test ./..."]).is_some_and(|r| !r.scoped));
        assert!(classify("go test ./pkg/a", &["go test ./..."]).is_some_and(|r| r.scoped));
        assert!(classify("go test -count 1 ./...", &["go test ./..."]).is_some_and(|r| !r.scoped));
        assert!(classify("go test -tags integration -parallel 4 -coverprofile cov.out ./...", &["go test ./..."]).is_some_and(|r| !r.scoped));

        // `cargo +toolchain test` skips `+toolchain`.
        assert!(classify("cargo +nightly test", &["cargo test"]).is_some_and(|r| !r.scoped));
        assert!(classify("cargo +nightly test -p ratchet-core", &["cargo test"]).is_some_and(|r| r.scoped));

        // `uv run <flags> pytest` recognises uv neutral value flags.
        for line in [
            "uv run --extra dev pytest",
            "uv run --group test pytest",
            "uv run --python 3.12 pytest",
            "uv run --with pytest-cov pytest",
        ] {
            let run = classify(line, &["uv run pytest"]).unwrap_or_else(|| panic!("{line}"));
            assert!(!run.scoped, "{line}");
        }

        // `pnpm test | tail -20; echo ok` has trailing `;` so capture is Filtered, not Tail.
        let run = classify("pnpm test | tail -20 ; echo ok", &["pnpm test"]).unwrap();
        assert_eq!(run.capture, Capture::Filtered);
        let run = classify("pnpm test | tail -20", &["pnpm test"]).unwrap();
        assert_eq!(run.capture, Capture::Tail);
    }

    #[test]
    fn could_match_any_freshness_command_fast_prefilter() {
        // Empty plan -> always false.
        assert!(!could_match_any_freshness_command(&Plan::default(), "pnpm test"));

        let pnpm_plan = plan(vec![rule("tests-fresh", Level::Enforce, false)]);
        for hit in [
            "pnpm test",
            "pnpm run test",
            "pnpm -r test",
            "/usr/local/bin/pnpm t",
            "cd x && pnpm test | tail -20",
            "sh -c 'pnpm test'",
            "HUSKY=0 pnpm test",
            "pnpm install",
        ] {
            assert!(could_match_any_freshness_command(&pnpm_plan, hit), "expected true for {hit:?}");
        }
        for miss in ["", "ls -la", "git status", "npm test", "mypnpm test", "pnpmx test", "echo hello"] {
            assert!(!could_match_any_freshness_command(&pnpm_plan, miss), "expected false for {miss:?}");
        }

        // Short program name (`go`) must not false-hit inside words like `cargo`, `good`, `mongo`, `log`.
        let mut go_rule = rule("go-fresh", Level::Enforce, false);
        go_rule.spec = RuleSpec::Freshness(FreshnessSpec {
            changed: vec!["**/*.go".into()],
            commands: vec!["go test ./...".into()],
            accept_scoped: false,
            ..FreshnessSpec::default()
        });
        let go_plan = plan(vec![go_rule]);
        for hit in ["go test ./...", "/usr/local/go/bin/go test", "cd pkg && go test", "sh -c 'go test'"] {
            assert!(could_match_any_freshness_command(&go_plan, hit), "expected true for {hit:?}");
        }
        for miss in ["cargo test", "git log -n 5", "echo good", "mongodb"] {
            assert!(!could_match_any_freshness_command(&go_plan, miss), "expected false for {miss:?}");
        }

        // Path-prefixed family head extracts basename (`pytest`).
        let mut py_rule = rule("py-fresh", Level::Warn, false);
        py_rule.spec = RuleSpec::Freshness(FreshnessSpec {
            changed: vec!["**/*.py".into()],
            commands: vec!["/usr/local/bin/pytest".into()],
            accept_scoped: false,
            ..FreshnessSpec::default()
        });
        let py_plan = plan(vec![py_rule]);
        assert!(could_match_any_freshness_command(&py_plan, "pytest -q"));
        assert!(!could_match_any_freshness_command(&py_plan, "ls -la"));
    }
}
