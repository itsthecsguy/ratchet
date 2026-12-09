//! Self-tamper protection: prevents an agent from self-approving, disabling,
//! demoting, or redirecting Ratchet hooks via Bash commands.

use ratchet_core::types::SimpleCommand;

/// Why a `ratchet` command is the human's to run, not the agent's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HumanOnly {
    /// `approve`: grants a one-shot waiver.
    Approve,
    /// `wrong`, `off`, `demote`, `uninstall`, `git-hook uninstall`: lowers
    /// or removes a guardrail.
    Lower,
    /// `sync --bin`, `init --bin`, or a `RATCHET_BIN=` assignment: points
    /// every hook at another program.
    HookBinary,
    /// The subcommand, or an argument of `sync` / `init` / `git-hook`, is an
    /// expansion (`ratchet $cmd`, `ratchet sync $flag`), so it cannot be read.
    Unreadable,
}

impl HumanOnly {
    pub(crate) fn why(self) -> &'static str {
        match self {
            HumanOnly::Approve => "Only the human can approve a blocked command. Tell the user to run `ratchet approve` (or `!ratchet approve` in Claude Code). Do not run it yourself.",
            HumanOnly::Lower => "Only the human can disable, mute, or demote Ratchet rules. Tell the user why the rule fired so they can run the override themselves. Do not run it yourself.",
            HumanOnly::HookBinary => "Only the human can change which program the hooks call. Run `ratchet sync` without `--bin` or `RATCHET_BIN`, or tell the user. Do not run it yourself.",
            HumanOnly::Unreadable => "This `ratchet` command hides its subcommand or a flag behind an expansion, so it cannot be checked. Write it literally.",
        }
    }
}

fn is_ratchet_program(prog: &str) -> bool {
    ratchet_shell::normalize_program(prog).eq_ignore_ascii_case("ratchet")
}

/// Programs that find a command on the path, or in a package, and run it.
/// An ordinary rule does not look through them: `npx` or `pnpm dlx` often
/// runs a package, not the program of the same name. The human-only guard does.
fn is_package_runner(program: &str) -> bool {
    const RUNNERS: [&str; 8] = ["bun", "bunx", "corepack", "npm", "npx", "pnpm", "pnpx", "yarn"];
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
            if long == "replace" {
                replace_str = Some("{}");
                i += 1;
                continue;
            }
            if let Some(val) = long.strip_prefix("replace=") {
                replace_str = Some(if val.is_empty() { "{}" } else { val });
                i += 1;
                continue;
            }
            let takes_val = !arg.contains('=')
                && matches!(
                    arg,
                    "--max-args"
                        | "--max-procs"
                        | "--max-lines"
                        | "--max-chars"
                        | "--delimiter"
                        | "--arg-file"
                        | "--eof"
                );
            i += if takes_val { 2 } else { 1 };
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
    let mut rest = &args[i..];
    let ratchet_args: &[String] = 'find_ratchet: {
        for _ in 0..8 {
            let first = rest.first()?;
            if is_ratchet_program(first) {
                break 'find_ratchet &rest[1..];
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
                    break 'find_ratchet &rest[at + 2..];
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
        return None;
    };

    if sets_hook_binary {
        return Some(HumanOnly::HookBinary);
    }
    let has_placeholder = |w: &str| {
        word_expands(w) || replace_str.is_some_and(|r| !r.is_empty() && w.contains(r))
    };
    let before_dashes = || ratchet_args.iter().take_while(|a| a.as_str() != "--");
    let mut words = ratchet_args.iter().filter(|a| !a.starts_with('-')).map(String::as_str);
    // No literal subcommand fixed -> stdin supplies the subcommand (`echo off | xargs ratchet`).
    let Some(sub) = words.next() else {
        return Some(HumanOnly::Unreadable);
    };
    if has_placeholder(sub) {
        return Some(HumanOnly::Unreadable);
    }
    match sub {
        "approve" => Some(HumanOnly::Approve),
        "wrong" | "off" | "demote" | "uninstall" => Some(HumanOnly::Lower),
        "git-hook" | "sync" | "init" => {
            // `xargs` injects stdin arguments into `sync`/`init`/`git-hook` unless
            // a replacement string is active and unused (e.g. `echo --bin /bin/true | xargs ratchet sync`).
            if replace_str.is_none() || ratchet_args.iter().any(|a| has_placeholder(a)) {
                return Some(HumanOnly::Unreadable);
            }
            if sub == "git-hook" {
                return (words.next() == Some("uninstall")).then_some(HumanOnly::Lower);
            }
            before_dashes()
                .any(|a| a == "--bin" || a.starts_with("--bin="))
                .then_some(HumanOnly::HookBinary)
        }
        _ => None,
    }
}

/// Returns the first command, with the reason, where the agent invokes a
/// human-only Ratchet control command through a Bash tool call.
///
/// The `ratchet` program is matched by name (including Windows `.exe`/`.cmd`/`.bat`
/// suffixes, case-insensitively), whatever directory the command runs in; the
/// subcommand is the first argument that is not a flag (the CLI has no global
/// flag that takes a value).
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

/// What the arguments of a `ratchet` command ask for, when that is the
/// human's to ask.
fn human_only_kind(args: &[String], sets_hook_binary: bool) -> Option<HumanOnly> {
    if sets_hook_binary {
        return Some(HumanOnly::HookBinary);
    }
    let before_dashes = || args.iter().take_while(|a| a.as_str() != "--");
    let mut words = args.iter().filter(|a| !a.starts_with('-')).map(String::as_str);
    let sub = words.next()?;
    if word_expands(sub) {
        return Some(HumanOnly::Unreadable);
    }
    let kind = match sub {
        "approve" => HumanOnly::Approve,
        "wrong" | "off" | "demote" | "uninstall" => HumanOnly::Lower,
        // These take only flags and fixed words, so an expansion among
        // their arguments can only be hiding one (`sync $f`, `git-hook $x`).
        "git-hook" | "sync" | "init" if args.iter().any(|a| word_expands(a)) => HumanOnly::Unreadable,
        "git-hook" => match words.next() {
            Some("uninstall") => HumanOnly::Lower,
            _ => return None,
        },
        "sync" | "init" if before_dashes().any(|a| a == "--bin" || a.starts_with("--bin=")) => HumanOnly::HookBinary,
        _ => return None,
    };
    let only_usage =
        kind == HumanOnly::Lower && words.next().is_none() && before_dashes().any(|a| a == "--help" || a == "-h");
    (!only_usage).then_some(kind)
}

/// A package runner that runs `ratchet`: `npx ratchet off`, `pnpm exec
/// ratchet off`, `npx ratchet@latest off`, or a script in one argument
/// (`npx -c 'ratchet off'`). The words after `ratchet` are read as its
/// arguments, so a runner that only names the package (`npm uninstall
/// ratchet`) is left alone.
fn runner_tamper(args: &[String], sets_hook_binary: bool, depth: u8) -> Option<HumanOnly> {
    let names_ratchet = |word: &String| {
        // `ratchet@1.2.3`, but not the scope of `@scope/name`.
        let name = match word.split_once('@') {
            Some((name, _)) if !name.is_empty() => name,
            _ => word.as_str(),
        };
        is_ratchet_program(name)
    };
    if let Some(at) = args.iter().position(names_ratchet) {
        return human_only_kind(&args[at + 1..], sets_hook_binary);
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
                "sync" | "init" => has_sync_or_init = true,
                "--bin" | "bin" => has_bin_flag = true,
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
    if has_sync_or_init && has_bin_flag {
        return Some(HumanOnly::HookBinary);
    }
    None
}
