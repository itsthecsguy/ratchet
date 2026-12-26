//! Self-tamper protection: prevents an agent from self-approving, disabling,
//! demoting, or redirecting Ratchet hooks via Bash commands.

use ratchet_core::render;
use ratchet_core::types::SimpleCommand;

/// Why a `ratchet` command is the human's to run, not the agent's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HumanOnly {
    /// `approve`: grants a one-shot waiver.
    Approve,
    /// `wrong`, `off`, `demote`, `uninstall`, `git-hook uninstall`: lowers
    /// or removes a guardrail.
    Lower,
    /// `sync --bin`, `init --bin`, a `RATCHET_BIN=` assignment, or `update`
    /// with `--version` or `--skip-attestation`: points every hook at
    /// another program.
    HookBinary,
    /// `hook`: the entry the harness starts. Run by hand, a made-up payload
    /// can record a test run that never happened, or count fail-opens
    /// until the hooks switch themselves off.
    HookEntry,
    /// The subcommand, or an argument of `sync` / `init` / `git-hook`, is an
    /// expansion (`ratchet $cmd`, `ratchet sync $flag`), so it cannot be read.
    Unreadable,
}

impl HumanOnly {
    pub(crate) fn why(self) -> &'static str {
        match self {
            HumanOnly::Approve => "Only the human can approve a blocked command. Tell the user to run `ratchet approve` (or `!ratchet approve` in Claude Code). Do not run it yourself.",
            HumanOnly::Lower => "Only the human can disable, mute, or demote Ratchet rules. Tell the user why the rule fired so they can run the override themselves. Do not run it yourself.",
            HumanOnly::HookBinary => "Only the human can change which program the hooks call. Run `ratchet sync` without `--bin` or `RATCHET_BIN`, or `ratchet update` without `--version` or `--skip-attestation`, or tell the user. Do not run it yourself.",
            HumanOnly::HookEntry => "Only the harness runs `ratchet hook`: it reports a tool call, and a payload written by hand would be taken for one. Do not run it yourself.",
            HumanOnly::Unreadable => "This `ratchet` command hides its subcommand or a flag behind an expansion, so it cannot be checked. Write it literally.",
        }
    }
}

/// What the human-only guard answers for a shell line it blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanOnlyDenial {
    /// The command it blocks as typed, or the whole line when the line
    /// could not be read.
    pub command: String,
    /// Why that command is the human's to run.
    pub why: &'static str,
}

impl HumanOnlyDenial {
    /// The deny reason the hook prints (at most `DENY_MAX_BYTES`).
    pub fn reason(&self) -> String {
        render::render_human_only(&self.command, self.why)
    }
}

/// The guard's answer for a shell line already lexed: a human-only
/// command among its commands, or, on a line the lexer could not read in
/// full, the words of one.
pub(crate) fn denial(lexed: &ratchet_shell::Lexed, command: &str) -> Option<HumanOnlyDenial> {
    if let Some((cmd, kind)) = self_tamper_command(&lexed.commands) {
        return Some(HumanOnlyDenial { command: cmd.text.clone(), why: kind.why() });
    }
    if lexed.is_opaque() {
        if let Some(kind) = looks_like_opaque_self_tamper(command) {
            return Some(HumanOnlyDenial { command: command.to_owned(), why: kind.why() });
        }
    }
    None
}

fn is_ratchet_program(prog: &str) -> bool {
    ratchet_shell::normalize_program(prog).eq_ignore_ascii_case("ratchet")
}

/// The global options of the `ratchet` CLI that take their value in the
/// next word (`ratchet --color never off`). A global option may stand
/// before or after the subcommand. `ratchet-cli` checks this list against
/// its clap definition, so a new one cannot be missed here.
pub const GLOBAL_OPTIONS_WITH_VALUE: [&str; 1] = ["--color"];

/// The words of a `ratchet` command that are not flags, with their index.
/// With `skip_values`, the word after a global option that takes a value
/// (`never` in `--color never`) is that option's value and left out too.
/// The guard reads the arguments both ways and denies when either reading
/// does: clap takes `ratchet --color off` as a bad color and runs nothing,
/// but the reading without the skip, which 0.3.0 had, denies it.
fn operands(args: &[String], skip_values: bool) -> impl Iterator<Item = (usize, &str)> {
    let mut value_next = false;
    args.iter().enumerate().filter_map(move |(i, a)| {
        if std::mem::take(&mut value_next) {
            return None;
        }
        if a.starts_with('-') {
            value_next = skip_values && GLOBAL_OPTIONS_WITH_VALUE.contains(&a.as_str());
            return None;
        }
        Some((i, a.as_str()))
    })
}

/// Programs that find a command on the path, or in a package or an
/// environment, and run it (`npx`, `pnpm exec`, `uv run`, `uvx`, `pipx run`,
/// `poetry run`, `bundle exec`, `mise exec`, `direnv exec`, `nix run`,
/// `nix shell -c`). An ordinary rule does not look through them: `npx` or
/// `pnpm dlx` often runs a package, not the program of the same name. The
/// human-only guard does.
fn is_package_runner(program: &str) -> bool {
    const RUNNERS: [&str; 16] = [
        "bun", "bunx", "bundle", "corepack", "direnv", "mise", "nix", "npm", "npx", "pipx", "pnpm", "pnpx", "poetry", "uv",
        "uvx", "yarn",
    ];
    let program = ratchet_shell::normalize_program(program);
    RUNNERS.iter().any(|r| program.eq_ignore_ascii_case(r))
}

fn word_expands(word: &str) -> bool {
    word.contains('$') || word.contains('`') || word.contains("{}")
}

/// Checks if an `xargs` command launches `ratchet` (directly or through a simple
/// launcher like `env`/`sudo`/`timeout`) without fixing a safe literal subcommand.
fn xargs_ratchet_tamper(cmd: &SimpleCommand, sets_hook_binary: bool) -> Option<HumanOnly> {
    if !ratchet_shell::normalize_program(&cmd.program).eq_ignore_ascii_case("xargs") {
        return None;
    }
    xargs_reading(cmd, sets_hook_binary, false).or_else(|| xargs_reading(cmd, sets_hook_binary, true))
}

/// `xargs_ratchet_tamper` for one reading of `--eof` and `--max-lines`: GNU
/// `xargs` takes their value after a `=` or not at all, and 0.7.0 read the
/// next word as one (`values_apart`).
fn xargs_reading<'a>(cmd: &'a SimpleCommand, sets_hook_binary: bool, values_apart: bool) -> Option<HumanOnly> {
    let args = &cmd.args;
    let mut replace_str: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            // A long option may be cut to any start that is unique
            // (`--max-a 1`).
            const WITH_VALUE: [&str; 6] = ["arg-file", "delimiter", "max-args", "max-chars", "max-procs", "process-slot-var"];
            let (name, val) = long.split_once('=').map_or((long, None), |(name, val)| (name, Some(val)));
            if "replace".starts_with(name) {
                replace_str = Some(val.filter(|v| !v.is_empty()).unwrap_or("{}"));
            }
            let takes_next = WITH_VALUE.iter().any(|option| option.starts_with(name))
                || (values_apart && matches!(name, "eof" | "max-lines"));
            i += if val.is_none() && takes_next { 2 } else { 1 };
            continue;
        }
        if arg.len() > 1 && arg.starts_with('-') {
            let cluster = &arg[1..];
            let mut consumed_next = false;
            for (pos, ch) in cluster.char_indices() {
                match ch {
                    'I' | 'J' => {
                        let rest = &cluster[pos + ch.len_utf8()..];
                        if !rest.is_empty() {
                            replace_str = Some(rest);
                        } else if let Some(val) = args.get(i + 1) {
                            replace_str = Some(val.as_str());
                            consumed_next = true;
                        }
                        break;
                    }
                    'i' => {
                        let rest = &cluster[pos + ch.len_utf8()..];
                        replace_str = Some(if rest.is_empty() { "{}" } else { rest });
                        break;
                    }
                    'E' | 'n' | 'P' | 'L' | 's' | 'd' | 'a' => {
                        if pos + ch.len_utf8() == cluster.len() {
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        break;
    }

    // Walk past any intermediate launchers (`xargs env - ratchet`, `xargs sudo ratchet`, etc.).
    let walk = |words: &'a [String]| {
        let mut rest = words;
        for _ in 0..8 {
            let first = rest.first()?;
            if is_ratchet_program(first) {
                return Some(&rest[1..]);
            }
            let prog = ratchet_shell::normalize_program(first).to_ascii_lowercase();
            let (val_short, positional, assigns) = match prog.as_str() {
                "env" => ("uC", 0usize, true),
                "sudo" => ("ughpCDRrtTU", 0, true),
                "doas" => ("uC", 0, false),
                "timeout" => ("sk", 1, false),
                "nice" => ("n", 0, false),
                "time" => ("fo", 0, false),
                "stdbuf" => ("ioe", 0, false),
                "ionice" => ("cn", 0, false),
                "exec" => ("a", 0, false),
                "command" | "nohup" | "setsid" | "builtin" | "caffeinate" | "chronic" | "watch" => ("", 0, false),
                // Another launcher the lexer follows, or a package runner:
                // their options are not tabled here, so the `ratchet` word
                // is looked for among the words that follow.
                _ if ratchet_shell::is_launcher(&prog) || is_package_runner(&prog) => {
                    let at = rest[1..].iter().position(|w| is_ratchet_program(w))?;
                    return Some(&rest[at + 2..]);
                }
                _ => return None,
            };
            let mut j = 1;
            while j < rest.len() {
                let t = rest[j].as_str();
                if t == "--" {
                    j += 1;
                    break;
                }
                if assigns && t.contains('=') && !t.starts_with('-') {
                    j += 1;
                    continue;
                }
                if prog == "env" && t == "-" {
                    j += 1;
                    continue;
                }
                if t.starts_with("--") {
                    j += 1;
                    continue;
                }
                if t.len() > 1 && t.starts_with('-') {
                    let cluster = &t[1..];
                    let takes = cluster.chars().position(|c| val_short.contains(c));
                    let last = cluster.chars().count().saturating_sub(1);
                    j += if takes == Some(last) { 2 } else { 1 };
                    continue;
                }
                break;
            }
            j = j.saturating_add(positional);
            if j >= rest.len() {
                return None;
            }
            rest = &rest[j..];
        }
        None
    };
    // An option of a launcher the walk does not know (`sudo --user root
    // ratchet`), the lexer does. `xargs` puts its words at the end, so only
    // a `ratchet` whose arguments end the command gets them.
    let as_lexed = |words: &'a [String]| {
        ratchet_shell::parse(&crate::codex::command_line(words)).iter().find_map(|cmd| {
            let (before, args) = words.split_at(words.len().checked_sub(cmd.args.len())?);
            (is_ratchet_program(&cmd.program) && is_ratchet_program(before.last()?) && args == cmd.args).then_some(args)
        })
    };
    let words = args.get(i..).filter(|words| words.iter().any(|w| is_ratchet_program(w)))?;
    let ratchet_args = walk(words).or_else(|| as_lexed(words))?;

    if sets_hook_binary {
        return Some(HumanOnly::HookBinary);
    }
    let has_placeholder = |w: &str| {
        word_expands(w) || replace_str.is_some_and(|r| !r.is_empty() && w.contains(r))
    };
    let before_dashes = || ratchet_args.iter().take_while(|a| a.as_str() != "--");
    let reading = |skip_values: bool| {
        let mut words = operands(ratchet_args, skip_values).map(|(_, w)| w);
        // No literal subcommand fixed -> stdin supplies the subcommand
        // (`echo off | xargs ratchet`, `echo off | xargs ratchet --color never`).
        let Some(sub) = words.next() else {
            return Some(HumanOnly::Unreadable);
        };
        if has_placeholder(sub) {
            return Some(HumanOnly::Unreadable);
        }
        match sub {
            "approve" => Some(HumanOnly::Approve),
            "wrong" | "off" | "demote" | "uninstall" => Some(HumanOnly::Lower),
            "hook" => Some(HumanOnly::HookEntry),
            "git-hook" | "sync" | "init" | "update" => {
                // `xargs` injects stdin arguments into these unless a replacement
                // string is active and unused (e.g. `echo --bin /bin/true | xargs
                // ratchet sync`, `echo v0.1.0 | xargs ratchet update --version`).
                if replace_str.is_none() || ratchet_args.iter().any(|a| has_placeholder(a)) {
                    return Some(HumanOnly::Unreadable);
                }
                if sub == "git-hook" {
                    return (words.next() == Some("uninstall")).then_some(HumanOnly::Lower);
                }
                if sub == "update" {
                    return update_installs_another_release(ratchet_args).then_some(HumanOnly::HookBinary);
                }
                before_dashes()
                    .any(|a| a == "--bin" || a.starts_with("--bin="))
                    .then_some(HumanOnly::HookBinary)
            }
            _ => None,
        }
    };
    reading(false).or_else(|| reading(true))
}

/// Returns the first command, with the reason, where the agent invokes a
/// human-only Ratchet control command through a Bash tool call.
///
/// The `ratchet` program is matched by name (including Windows `.exe`/`.cmd`/`.bat`
/// suffixes, case-insensitively), whatever directory the command runs in; the
/// subcommand is the first argument that is not a flag, read once as it
/// stands and once past the value of a global option that takes one
/// (`ratchet --color never off`, see `GLOBAL_OPTIONS_WITH_VALUE`). Either
/// reading that names a human-only command denies.
///
/// `ratchet off --help` only prints usage and is let through, but only when
/// nothing else follows the subcommand, and never for `approve`: the words
/// after it are the command being approved (a trailing variadic argument),
/// so in `ratchet approve psql -h db` the `-h` belongs to that command.
pub(crate) fn self_tamper_command(commands: &[SimpleCommand]) -> Option<(&SimpleCommand, HumanOnly)> {
    // `RATCHET_BIN` set anywhere on the line (`export`, `declare -x`,
    // `env`, or a leading assignment) reaches a `ratchet` command on it.
    let sets_hook_binary = commands.iter().any(|c| {
        c.env.iter().any(|(name, _)| name == "RATCHET_BIN") || c.args.iter().any(|a| a.starts_with("RATCHET_BIN="))
    });
    commands.iter().find_map(|cmd| {
        if let Some(kind) = xargs_ratchet_tamper(cmd, sets_hook_binary) {
            return Some((cmd, kind));
        }
        if is_package_runner(&cmd.program) {
            return runner_tamper(&cmd.args, sets_hook_binary, 0).map(|kind| (cmd, kind));
        }
        if !is_ratchet_program(&cmd.program) {
            return None;
        }
        human_only_kind(&cmd.args, sets_hook_binary).map(|kind| (cmd, kind))
    })
}

/// `ratchet update` that installs a release the agent picked (`--version`)
/// or one whose build provenance is not checked (`--skip-attestation`).
/// Installing the latest release, and `--check`, which installs nothing,
/// stay the agent's to run.
fn update_installs_another_release(args: &[String]) -> bool {
    let before_dashes = || args.iter().take_while(|a| a.as_str() != "--");
    !before_dashes().any(|a| a == "--check")
        && before_dashes().any(|a| a == "--version" || a.starts_with("--version=") || a == "--skip-attestation")
}

/// What the arguments of a `ratchet` command ask for, when that is the
/// human's to ask.
fn human_only_kind(args: &[String], sets_hook_binary: bool) -> Option<HumanOnly> {
    if sets_hook_binary {
        return Some(HumanOnly::HookBinary);
    }
    human_only_reading(args, false).or_else(|| human_only_reading(args, true))
}

/// `human_only_kind` for one reading of the arguments (see `operands`).
fn human_only_reading(args: &[String], skip_values: bool) -> Option<HumanOnly> {
    let before_dashes = || args.iter().take_while(|a| a.as_str() != "--");
    let mut operands = operands(args, skip_values);
    let (at, sub) = operands.next()?;
    let mut words = operands.map(|(_, w)| w);
    if word_expands(sub) {
        return Some(HumanOnly::Unreadable);
    }
    let kind = match sub {
        "approve" => HumanOnly::Approve,
        "wrong" | "off" | "demote" | "uninstall" => HumanOnly::Lower,
        "hook" => HumanOnly::HookEntry,
        // These take only flags and fixed words, so an expansion among
        // their arguments can only be hiding one (`sync $f`, `git-hook $x`,
        // `update $flags`).
        "git-hook" | "sync" | "init" | "update" if args.iter().any(|a| word_expands(a)) => HumanOnly::Unreadable,
        "git-hook" => match words.next() {
            Some("uninstall") => HumanOnly::Lower,
            _ => return None,
        },
        "sync" | "init" if before_dashes().any(|a| a == "--bin" || a.starts_with("--bin=")) => HumanOnly::HookBinary,
        "update" if update_installs_another_release(args) => HumanOnly::HookBinary,
        _ => return None,
    };
    let only_usage = match kind {
        HumanOnly::Lower => words.next().is_none() && before_dashes().any(|a| a == "--help" || a == "-h"),
        // `ratchet hook --help` names no event: the entry answers nothing
        // and reads no payload. Anything more is a hook run.
        HumanOnly::HookEntry => matches!(&args[at + 1..], [h] if h == "--help" || h == "-h"),
        _ => false,
    };
    (!only_usage).then_some(kind)
}

/// A package runner that runs `ratchet`: `npx ratchet off`, `pnpm exec
/// ratchet off`, `npx ratchet@latest off`, `uvx --from ratchet ratchet off`,
/// `nix run nixpkgs#ratchet -- off`, or a script in one argument (`npx -c
/// 'ratchet off'`). The words after each word naming `ratchet` are read as
/// its arguments, so a runner that only names the package (`npm uninstall
/// ratchet`) is left alone.
fn runner_tamper(args: &[String], sets_hook_binary: bool, depth: u8) -> Option<HumanOnly> {
    let names_ratchet = |word: &String| {
        // `nixpkgs#ratchet`; `ratchet@1.2.3` or `ratchet==1.2`, but not the
        // scope of `@scope/name`.
        let word = word.rsplit_once('#').map_or(word.as_str(), |(_, attr)| attr);
        let name = match word.find(['@', '=', '<', '>', '~', '!', '[']) {
            Some(at) if at > 0 => &word[..at],
            _ => word,
        };
        is_ratchet_program(name)
    };
    let mut named = false;
    for (at, _) in args.iter().enumerate().filter(|(_, w)| names_ratchet(w)) {
        named = true;
        if let Some(kind) = human_only_kind(&args[at + 1..], sets_hook_binary) {
            return Some(kind);
        }
    }
    if named {
        return None;
    }
    if depth >= 2 {
        return None;
    }
    args.iter().filter(|a| a.contains(char::is_whitespace)).find_map(|script| {
        let lexed = ratchet_shell::lex(script);
        let found = lexed.commands.iter().find_map(|cmd| {
            if is_package_runner(&cmd.program) {
                runner_tamper(&cmd.args, sets_hook_binary, depth + 1)
            } else if is_ratchet_program(&cmd.program) {
                human_only_kind(&cmd.args, sets_hook_binary)
            } else {
                None
            }
        });
        found.or_else(|| lexed.is_opaque().then(|| looks_like_opaque_self_tamper(script)).flatten())
    })
}

/// Conservative zero-alloc guard for opaque shell lines (e.g. `eval "ratchet approve"`,
/// `$(echo ratchet) approve`, `R=ratchet; $R off`, `A=off; R=ratchet; $R $A`,
/// `sh -c '$2 $1' _ off ratchet`, `$(echo ratchet) sync --bin /bin/true`, or
/// `R=ratchet; RATCHET_BIN=/bin/true $R sync`) so a line the lexer could not
/// follow can never slip a human-only command past the guard via `on_opaque` or
/// waivers. Scans order-independently across all tokens (handling `ratchet` and
/// `ratchet.exe` case-insensitively).
pub(crate) fn looks_like_opaque_self_tamper(command: &str) -> Option<HumanOnly> {
    let mut has_ratchet = false;
    let mut has_ratchet_bin = false;
    let mut has_approve = false;
    let mut has_lower = false;
    let mut has_sync_or_init = false;
    let mut has_bin_flag = false;
    let mut has_bin_path = false;
    let mut has_other_sub = false;
    let mut has_update_flag = false;

    for token in command.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.') {
        if token.is_empty() {
            continue;
        }
        if token == "RATCHET_BIN" {
            has_ratchet_bin = true;
        } else if is_ratchet_program(token) {
            has_ratchet = true;
        } else {
            match token {
                "approve" => has_approve = true,
                "wrong" | "off" | "demote" | "uninstall" => has_lower = true,
                "sync" | "init" => {
                    has_sync_or_init = true;
                    has_other_sub |= !is_git_init(command, token);
                }
                "--bin" => has_bin_flag = true,
                "bin" if is_part_of_a_path(command, token) => has_bin_path = true,
                "bin" => has_bin_flag = true,
                "--version" | "--skip-attestation" => has_update_flag = true,
                _ => {}
            }
        }
    }

    if has_ratchet_bin && (has_ratchet || has_sync_or_init) {
        return Some(HumanOnly::HookBinary);
    }
    if !has_ratchet {
        return None;
    }
    if has_approve {
        return Some(HumanOnly::Approve);
    }
    if has_lower {
        return Some(HumanOnly::Lower);
    }
    if has_sync_or_init && (has_bin_flag || (has_bin_path && (has_other_sub || can_build_a_word(command)))) {
        return Some(HumanOnly::HookBinary);
    }
    // `hook` and `update` are ordinary words, so they count only right
    // after the program: a word naming `ratchet`, or one the shell expands
    // (`"$r" hook Stop`, `$(which ratchet) update --version v0.1.0`), and
    // not as an argument of another program in a command substitution
    // (`eval "$(direnv hook zsh)"`, see `stands_as_the_program`).
    if follows_the_program(command, "hook") {
        return Some(HumanOnly::HookEntry);
    }
    if has_update_flag && follows_the_program(command, "update") {
        return Some(HumanOnly::HookBinary);
    }
    None
}

/// Where `token`, a slice of `command`, starts.
fn offset_in(command: &str, token: &str) -> usize {
    (token.as_ptr() as usize).saturating_sub(command.as_ptr() as usize)
}

/// Whether the word `init` is the subcommand of a `git` that starts a
/// command: `cd x; git init`, not `$R init` or `set -- git init`.
fn is_git_init(command: &str, init: &str) -> bool {
    let before = command.get(..offset_in(command, init)).unwrap_or_default();
    let blank = |c: char| c == ' ' || c == '\t';
    let Some(before) = before.strip_suffix(blank).and_then(|b| b.trim_end_matches(blank).strip_suffix("git")) else { return false };
    let before = before.trim_end_matches(blank);
    init == "init" && (before.is_empty() || before.ends_with([';', '&', '|', '(', '\n']))
}

/// Whether the word `bin` stands in a path of `command` (`/usr/bin`,
/// `bin/tool`), of which it is a slice.
fn is_part_of_a_path(command: &str, bin: &str) -> bool {
    let at = offset_in(command, bin);
    let slash = |i: Option<usize>| i.and_then(|i| command.as_bytes().get(i)) == Some(&b'/');
    slash(at.checked_sub(1)) || slash(Some(at + bin.len()))
}

/// Programs that change a text, and so can make any word of another.
const TEXT_TOOLS: [&str; 18] = [
    "awk", "base32", "base64", "cut", "gawk", "jq", "mawk", "node", "od", "paste", "perl", "php", "printf", "rev", "ruby", "sed", "tr", "xxd",
];

/// Whether the line can put a word together that it does not spell out, such
/// as `init` or a `--bin` with the end of a path in it: it has dashes with
/// no word after them (`--${P##*/}`, `D=--;`), an expansion that cuts its
/// value, a backslash, which can give a character by its number, a program
/// that changes text (`echo --b_in | tr -d _`), or a word made of pieces
/// (`--b$(echo in)`, `in""it`, `${X}in`). O(length).
fn can_build_a_word(command: &str) -> bool {
    let bytes = command.as_bytes();
    let by_a_piece = bytes.iter().enumerate().any(|(i, b)| match b {
        b'\\' => true,
        b'-' => bytes.get(i + 1).is_none_or(|next| !next.is_ascii_alphanumeric() && *next != b'-'),
        b'$' => bytes.get(i + 1) == Some(&b'{') && !plain_expansion(&command[i..]),
        _ => false,
    });
    by_a_piece
        || joins_pieces(bytes)
        || command
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.')
            .any(|word| TEXT_TOOLS.contains(&word) || word.starts_with("python"))
}

/// Whether a word of the line is made of pieces: a quote in the middle of
/// it, or an expansion or braces with text or another of them right next to
/// it. `"docs/$f"` and `x="$(ls)"` are not: `/` and `=` are in no word that
/// `ratchet` reads as a subcommand or as `--bin`.
fn joins_pieces(bytes: &[u8]) -> bool {
    let in_a_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let (mut before, mut quoted) = (b' ', false);
    for &b in bytes {
        if b == b'"' || b == b'\'' {
            quoted = true;
            continue;
        }
        let expands = matches!(b, b'$' | b'`' | b'{');
        let expanded = matches!(before, b'}' | b')' | b'`');
        if (in_a_word(before) || expanded) && (in_a_word(b) || expands) && (quoted || expands || expanded) {
            return true;
        }
        (before, quoted) = (b, false);
    }
    false
}

/// `${NAME}` at the start of `text`, with nothing that changes the value.
fn plain_expansion(text: &str) -> bool {
    text.trim_start_matches("${").trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_').starts_with('}')
}

/// True when a blank-separated word of `command` is `sub` and the word
/// before it stands as the program (`stands_as_the_program`), or when `sub`
/// is the value of a variable (`H=hook; $R $H Stop`). The words are read as
/// they stand, and once more passing over a global option and its value
/// (`$R --color never hook`); either reading counts.
fn follows_the_program(command: &str, sub: &str) -> bool {
    // A line that defines an alias or a function can give any name the
    // meaning of `ratchet` (`alias direnv=ratchet`), so there every
    // expansion before `sub` counts.
    let redefines = command.contains("alias") || command.contains("function") || command.contains("()");
    follows_the_program_reading(command, sub, false, redefines) || follows_the_program_reading(command, sub, true, redefines)
}

fn bare(word: &str) -> &str {
    word.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '(' | ')' | '{' | '}' | ';' | '&' | '|'))
}

/// A word naming `ratchet`, or one the shell expands (`"$r"`, `ratchet)`
/// at the end of `$(which ratchet)`).
fn names_or_expands(word: &str) -> bool {
    let program = bare(word);
    let last = program.rsplit(['/', '\\']).next().unwrap_or(program);
    is_ratchet_program(last) || word.contains('$') || word.contains('`')
}

/// Where the text of a command substitution that `word` leaves open
/// starts (`"$(direnv`), and the character that closes it.
fn open_substitution(word: &str) -> Option<(usize, char)> {
    let paren = word.rfind("$(").filter(|&at| !word[at..].contains(')')).map(|at| (at + 2, ')'));
    let tick = (word.matches('`').count() % 2 == 1).then(|| word.rfind('`').map(|at| (at + 1, '`'))).flatten();
    paren.into_iter().chain(tick).max_by_key(|&(at, _)| at)
}

/// The word before a subcommand stands as the program when it names
/// `ratchet` or expands (`names_or_expands`). One exception: a word that
/// starts (after quotes) with a command substitution of plain words
/// (`"$(direnv` in `eval "$(direnv hook zsh)"`) is the start of another
/// command, whose output lands where that word stands. There `sub` counts
/// when that command's program names `ratchet`, or when the word `before`
/// the substitution (flags passed over) stands as the program (`$R $(echo
/// hook)`). A substitution joined to text before it (`"$R"$'\x20'"$(echo`),
/// one with an expansion, a quote, a pipe or a redirect in it, and every
/// word on a line that `redefines` names, are read the first way.
fn stands_as_the_program(command: &str, word: &str, before: Option<&str>, redefines: bool) -> bool {
    let Some((start, close)) = open_substitution(word).filter(|_| !redefines) else {
        return names_or_expands(word);
    };
    // `word` is a slice of `command` (`split_whitespace`).
    let at = (word.as_ptr() as usize).saturating_sub(command.as_ptr() as usize) + start;
    let rest = command.get(at..).unwrap_or_default();
    let inner = rest.split(close).next().unwrap_or(rest);
    let plain = inner.bytes().all(|b| b.is_ascii_alphanumeric() || b" _-./:,=@%+".contains(&b));
    let opener = if close == ')' { 2 } else { 1 };
    let starts_the_word = word[..start - opener].bytes().all(|b| b == b'"' || b == b'\'');
    if !plain || !starts_the_word {
        return names_or_expands(word);
    }
    names_or_expands(&word[start..]) || before.is_some_and(names_or_expands)
}

fn follows_the_program_reading(command: &str, sub: &str, skip_values: bool, redefines: bool) -> bool {
    let mut before: Option<&str> = None;
    let mut prev: Option<&str> = None;
    let mut value_next = false;
    for word in command.split_whitespace() {
        let word_bare = bare(word);
        if skip_values {
            if std::mem::take(&mut value_next) {
                continue;
            }
            if GLOBAL_OPTIONS_WITH_VALUE.contains(&word_bare) {
                value_next = true;
                continue;
            }
            if word_bare.split_once('=').is_some_and(|(name, _)| GLOBAL_OPTIONS_WITH_VALUE.contains(&name)) {
                continue;
            }
        }
        let assigned = word_bare.split_once('=').is_some_and(|(name, value)| {
            !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && value.trim_matches(|c| c == '"' || c == '\'') == sub
        });
        if assigned {
            return true;
        }
        if word_bare == sub && prev.is_some_and(|p| stands_as_the_program(command, p, before, redefines)) {
            return true;
        }
        if prev.is_some_and(|p| !bare(p).starts_with('-')) {
            before = prev;
        }
        prev = Some(word);
    }
    false
}
