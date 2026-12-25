//! What a command writes or reads, and what a variable holds: the fixes
//! made to the first 0.4.0 build after its review.

use super::*;

fn targets(line: &str, program: &str) -> Vec<String> {
    let cmds = parse(line);
    let cmd = cmds.iter().find(|c| c.program == program).unwrap_or_else(|| panic!("{line}: no {program} in {cmds:?}"));
    cmd.write_targets.clone()
}

fn writes(line: &str, program: &str, path: &str) -> bool {
    targets(line, program).iter().any(|t| t == path)
}

#[test]
fn an_abbreviated_negation_turns_the_index_only_and_spider_exemptions_off() {
    // git takes a long option, or its negation, by any unique start; the
    // last of `--cached` and `--no-cached` counts.
    for line in [
        "git rm --cached --no-cach .env",
        "git rm --cached --no-cache .env",
        "git rm --cached --no-c .env",
        "git rm --cached --no- .env",
        "git rm --cached --no-cached .env",
    ] {
        assert!(writes(line, "git", ".env"), "{line}");
    }
    assert!(!writes("git rm --cached .env", "git", ".env"));
    assert!(!writes("git rm --no-cach --cached .env", "git", ".env"));
    // getopt_long does the same for wget; `--spider=off` turns it off too.
    for line in [
        "wget --spider --no-spi https://x/.env",
        "wget --spider --no-s https://x/.env",
        "wget --spider --no-spider https://x/.env",
        "wget --spider --spider=off https://x/.env",
        "wget --spider --spider=no https://x/.env",
        "wget --spider --spi=0 https://x/.env",
        // `-p` saves what a page needs, as `-r` and `-m` save the pages.
        "wget --spider -p https://x/.env",
        "wget --spider --page-requisites https://x/.env",
        "wget --spider --page-req https://x/.env",
    ] {
        assert!(writes(line, "wget", ".env"), "{line}");
    }
    assert!(!writes("wget --spider https://x/.env", "wget", ".env"));
    assert!(!writes("wget --no-spider --spider https://x/.env", "wget", ".env"));
    // `-np` is `--no-parent`.
    assert!(!writes("wget --spider -np https://x/.env", "wget", ".env"));
    // curl's `-p` is a proxy tunnel, and saves nothing.
    assert!(targets("curl -p https://x/.env", "curl").is_empty());
}

#[test]
fn git_checkout_takes_ours_and_theirs_by_a_unique_start() {
    for line in ["git checkout --their a.lock", "git checkout --th a.lock", "git checkout --our a.lock", "git checkout --ou a.lock"] {
        assert!(writes(line, "git", "a.lock"), "{line}");
    }
    // One operand alone is a branch or a file: not followed, as before.
    assert!(targets("git checkout a.lock", "git").is_empty());
    assert!(targets("git checkout --o a.lock", "git").is_empty());
}

fn place(line: &str, program: &str) -> Vec<String> {
    let cmds = parse(line);
    let c = cmds.iter().rev().find(|c| c.program == program).unwrap_or_else(|| panic!("{program} in {cmds:?}"));
    c.dirs.clone()
}

fn programs(line: &str) -> Vec<String> {
    parse(line).into_iter().map(|c| c.program).collect()
}

#[test]
fn env_and_sudo_take_a_long_option_by_a_unique_start() {
    for line in [
        "env --ch=migrations rm 001.sql",
        "env --chd=migrations rm 001.sql",
        "env --ch migrations rm 001.sql",
        "env --c migrations rm 001.sql",
        "sudo --chd migrations rm 001.sql",
        "sudo --chdi=migrations rm 001.sql",
    ] {
        assert_eq!(place(line, "rm"), ["", "migrations"], "{line}");
    }
    // A value-taking option, abbreviated, takes its value with it.
    assert!(programs("env --uns X npm i").contains(&"npm".to_owned()));
    assert!(programs("sudo --us root npm i").contains(&"npm".to_owned()));
    assert!(programs("env --sp='npm i'").contains(&"npm".to_owned()));
    // What was read before is still read, as a command that may not run:
    // `env --u npm i` runs `i`, and the first 0.4.0 build read `npm i`.
    let cmds = parse("env --u npm i");
    assert!(cmds.iter().any(|c| c.program == "npm" && c.conditional), "{cmds:?}");
    assert!(cmds.iter().any(|c| c.program == "i" && !c.conditional), "{cmds:?}");
    // `--ch` is `--chdir` or `--chroot` for sudo: refused, read as before.
    assert_eq!(programs("sudo --ch migrations rm 001.sql"), ["sudo", "migrations"]);
    // A start no option has, and the options in full, are as they were.
    assert_eq!(full_long_option("env", &[], "--zz"), "--zz");
    assert_eq!(full_long_option("env", &[], "--chdir=a"), "--chdir=a");
    assert_eq!(full_long_option("env", &[], "--i"), "--i");
    assert_eq!(full_long_option("env", &[], "--ch=a=b"), "--chdir=a=b");
    assert_eq!(full_long_option("nice", &[], "--adj"), "--adj");
}

#[test]
fn powershell_reads_a_switch_written_with_two_dashes() {
    let syntax = |s: &str| lex(s).opaque.contains(&Opaque::Syntax);
    for line in ["pwsh --EncodedCommand bgBwAG0AIABpAA==", "pwsh --enc bgBwAG0AIABpAA==", "powershell --e x", "pwsh --ec:x"] {
        assert!(syntax(line), "{line}");
    }
    assert!(programs("pwsh --command 'npm i'").contains(&"npm".to_owned()));
    assert!(programs("pwsh --c 'npm i'").contains(&"npm".to_owned()));
    assert!(programs("pwsh --NoProfile --ExecutionPolicy Bypass --Command 'npm i'").contains(&"npm".to_owned()));
    // `--` alone still ends the options, and `--File` runs a file.
    assert!(!lex("pwsh -- x").is_opaque());
    assert_eq!(programs("pwsh --File 'npm i'"), ["pwsh"]);
}

#[test]
fn the_names_util_linux_links_to_setarch_are_read_as_it() {
    for line in ["x86_64 npm i", "i386 npm i", "uname26 npm i", "x86_64 -R npm i", "ppc64 --uname-2.6 -B npm i", "s390x npm i"] {
        assert_eq!(programs(line).last().map(String::as_str), Some("npm"), "{line}");
    }
    assert_eq!(programs("x86_64 --list"), ["x86_64"]);
    // Through `setarch` itself: the architecture is the link again.
    assert!(programs("setarch -v x86_64 npm i").contains(&"npm".to_owned()));
    // A strict rule still reads the words after them one by one.
    assert!(!reads_through("x86_64") && !reads_through("uname26") && reads_through("linux64"));
}

fn dynamic(line: &str) -> bool {
    lex(line).opaque.contains(&Opaque::DynamicTarget)
}

#[test]
fn a_variable_takes_the_value_the_shell_gives_it_where_it_is_assigned() {
    // `+=` adds to the value.
    assert!(writes("F=.en; F+=v; echo x > \"$F\"", "echo", ".env"));
    assert!(writes("F=.en\nF+=v\necho x > \"$F\"", "echo", ".env"));
    assert!(writes("for f in a b; do f+=.sql; rm \"$f\"; done", "rm", "b.sql"));
    // A variable is put in when it is assigned: a later assignment of it
    // does not change the value.
    assert!(writes("D=migrations; F=$D/001.sql; D=src; rm \"$F\"", "rm", "migrations/001.sql"));
    assert!(writes("F=.env; G=$F; F=src/x; echo x > \"$G\"", "echo", ".env"));
    assert!(writes("for d in migrations; do F=$d/001.sql; done; d=src; rm \"$F\"", "rm", "migrations/001.sql"));
    // The value as typed is still read where the path is, as before.
    assert!(writes("D=src; F=$D/x; D=migrations; rm \"$F\"", "rm", "migrations/x"));
    assert!(writes("F=x; F+=.env; rm \"$F\"", "rm", ".env"));
    // `declare` and its kind set a value as `export` does.
    for line in [
        "declare F=.env; echo x > \"$F\"",
        "local F=.env; echo x > \"$F\"",
        "readonly F=.env; echo x > \"$F\"",
        "typeset F=.env; echo x > \"$F\"",
        "declare -x F=.env; echo x > \"$F\"",
        "declare -g -r F=.env; echo x > \"$F\"",
        "export -n F=.env; echo x > \"$F\"",
    ] {
        assert!(writes(line, "echo", ".env"), "{line}");
        assert!(!dynamic(line), "{line}");
    }
    // The environment of the commands after it is as the first 0.4.0 build read it.
    assert!(parse("declare -x HUSKY=0; git commit")[1].env.is_empty());
    assert!(writes("F=migrations/x; declare F=src/y; rm \"$F\"", "rm", "migrations/x"));
    // A value the line does not spell out: judged as typed, and opaque.
    for line in [
        "printf -v F %s .env; echo x > \"$F\"",
        "printf -vF %s .env; echo x > \"$F\"",
        "read F; echo x > \"$F\"",
        "read -r -p 'file? ' F; echo x > \"$F\"",
        "read; echo x > \"$REPLY\"",
        "read -a A; echo x > \"${A}\"",
        "mapfile -t L < list; rm \"$L\"",
        "readarray; rm \"$MAPFILE\"",
        "echo .env | while read -r f; do rm \"$f\"; done",
        "F=.env; read F; echo x > \"$F\"",
        "declare -n F=G; echo x > \"$F\"",
        "declare -u F=.env; echo x > \"$F\"",
        "local -a F=(.env); rm \"$F\"",
        "G+=.env; echo x > \"$G\"",
        "F=$(echo .env); G=$F; echo x > \"$G\"",
        "D=a; F=$D/$(ls); rm \"$F\"",
    ] {
        assert!(dynamic(line), "{line}: {:?}", lex(line));
    }
    // What it held before is still judged, as the first 0.4.0 build judged it.
    for line in [
        "F=.env; read F; echo x > \"$F\"",
        "F=.env; read -t 0 F; echo x > \"$F\"",
        "F=.env; printf -v F %s x; echo x > \"$F\"",
        "F=.env; declare -n F=G; echo x > \"$F\"",
        "F=.env; mapfile F < x; echo x > \"$F\"",
        "export F=.env; read F; echo x > \"$F\"",
        "for F in .env; do read F; echo x > \"$F\"; done",
    ] {
        assert!(writes(line, "echo", ".env") && dynamic(line), "{line}: {:?}", lex(line));
    }
    assert!(reads("F=.env; read F; cat \"$F\"", "cat").contains(&".env".to_owned()));
    // Until it is assigned again.
    assert!(!dynamic("read F; F=.env; echo x > \"$F\""));
    assert!(writes("read F; F=.env; echo x > \"$F\"", "echo", ".env"));
    // Nothing is opaque until such a variable names a path.
    assert!(!lex("read F; echo \"$F\"").is_opaque());
    assert!(!lex("X=$(date); Y=\"$X-x\"; echo \"$Y\"").is_opaque());
    // Not bound on the line, and not read: as typed and not opaque.
    assert_eq!(targets("F=$HOME/x; rm \"$F\"", "rm"), ["$F", "$HOME/x"]);
    assert_eq!(targets("printf '%s' x > \"$F\"", "printf"), ["$F"]);
    assert!(!dynamic("printf '%s' x > \"$F\""));
    // A value that names itself still stops.
    assert!(lex("F='$F/x'; rm \"$F\"").opaque.contains(&Opaque::TooDeep));
    assert!(writes("F=a; F=$F/b; rm \"$F\"", "rm", "a/b"));
}

fn reads(line: &str, program: &str) -> Vec<String> {
    let cmds = parse(line);
    let cmd = cmds.iter().find(|c| c.program == program).unwrap_or_else(|| panic!("{line}: no {program} in {cmds:?}"));
    ratchet_core::action::shell_read_targets(cmd)
}

#[test]
fn a_file_a_command_reads_through_a_variable_the_line_sets_is_its_value() {
    for (line, program) in [
        ("F=.env; cat \"$F\"", "cat"),
        ("F=.env; cat $F", "cat"),
        ("F=.env; grep KEY \"$F\"", "grep"),
        ("F=.env; head -1 \"$F\"", "head"),
        ("F=.env; source \"$F\"", "source"),
        ("F=.env; cp \"$F\" /tmp/x", "cp"),
        ("F=.env; dd if=\"$F\" of=/tmp/x", "dd"),
        ("F=.env; Get-Content \"$F\"", "Get-Content"),
        ("for f in .env .env.local; do cat \"$f\"; done", "cat"),
        ("for f in .env; do grep -n KEY \"$f\"; done", "grep"),
        ("for f in .env; do\n  cat \"$f\"\ndone", "cat"),
        ("D=.; cat \"$D/.env\"", "cat"),
        ("F=.env; sudo cat \"$F\"", "cat"),
        ("F=.env; sh -c 'cat \"$F\"'", "cat"),
    ] {
        let r = reads(line, program);
        assert!(r.iter().any(|p| p == ".env" || p == "./.env"), "{line}: {r:?}");
        assert!(!lex(line).is_opaque(), "{line}");
    }
    // The argument as typed is kept.
    assert_eq!(reads("F=src/a.ts; cat \"$F\"", "cat"), ["$F", "src/a.ts"]);
    // A pattern, a script or a flag's value is not a file, through a
    // variable either.
    assert_eq!(reads("P=.env; grep \"$P\" README.md", "grep"), ["README.md"]);
    assert_eq!(reads("P=.env; echo \"$P\"", "echo"), Vec::<String>::new());
    assert!(!lex("P=$(cat x); grep \"$P\" README.md").is_opaque());
    // A variable that holds a command's output makes the line opaque.
    for line in [
        "F=$(echo .env); cat \"$F\"",
        "f=$(ls); cat \"$f\"",
        "for f in $(ls -a); do cat \"$f\"; done",
        "git ls-files | while read -r f; do grep KEY \"$f\"; done",
    ] {
        assert!(dynamic(line), "{line}: {:?}", lex(line));
    }
    // Not when it names no file, or holds a new temporary path.
    assert!(!dynamic("for f in $(ls); do echo \"$f\"; done"));
    assert!(!dynamic("f=$(mktemp); cat \"$f\""));
    // `/dev/null` through a variable reads nothing.
    assert_eq!(reads("F=/dev/null; cat \"$F\"", "cat"), ["$F"]);
}

const PATCH: &str = "*** Begin Patch\n*** Update File: db/migrations/001.sql\n@@\n-a\n+b\n*** End Patch";

#[test]
fn apply_patch_reads_a_fixed_patch_piped_into_it() {
    for line in [
        format!("cat <<'EOF' | apply_patch\n{PATCH}\nEOF\n"),
        format!("cat <<EOF | apply_patch\n{PATCH}\nEOF\n"),
        format!("printf '%s' '{PATCH}' | apply_patch"),
        format!("printf '{PATCH}' | apply_patch"),
        format!("echo '{PATCH}' | applypatch"),
        "printf '%s\\n' '*** Begin Patch' '*** Update File: db/migrations/001.sql' | apply_patch".to_owned(),
        format!("echo -e '{}' | apply_patch", PATCH.replace('\n', "\\n")),
        format!("cat <<< '{PATCH}' | apply_patch"),
    ] {
        let program = if line.contains("applypatch") { "applypatch" } else { "apply_patch" };
        assert!(writes(&line, program, "db/migrations/001.sql"), "{line}: {:?}", parse(&line));
        assert!(!lex(&line).is_opaque(), "{line}");
    }
    // A patch from anywhere else is not on the line.
    for line in ["cat p.patch | apply_patch", "git diff | apply_patch", "apply_patch < p.patch", "echo hi | apply_patch"] {
        assert!(dynamic(line), "{line}");
    }
    // Nor is one that a group or subshell reading the pipe hands on.
    for line in [
        "echo hi | { apply_patch; }".to_owned(),
        "cat p.patch | ( apply_patch )".to_owned(),
        "git diff | { { apply_patch; }; }".to_owned(),
        format!("printf '%s' '{PATCH}' | {{ apply_patch; }}"),
    ] {
        assert!(dynamic(&line), "{line}");
    }
    // The documented forms are read as before.
    assert!(writes(&format!("apply_patch <<'EOF'\n{PATCH}\nEOF\n"), "apply_patch", "db/migrations/001.sql"));
    assert!(writes(&format!("apply_patch '{PATCH}'"), "apply_patch", "db/migrations/001.sql"));
    assert!(!lex("apply_patch").is_opaque());
    // Text piped past another command is not the patch.
    let line = format!("printf '%s' '{PATCH}' | tee x | apply_patch");
    assert!(!writes(&line, "apply_patch", "db/migrations/001.sql") && dynamic(&line));
}

/// What the assignments and the like bind is judged apart from what
/// the first 0.4.0 build bound, with a budget and a limit of its own: a path it found
/// is still found, however many of them the line has.
#[test]
fn a_path_read_as_before_is_found_whatever_the_assignments_bind() {
    let words: Vec<String> = (0..60).map(|i| format!("w{i}")).collect();
    let words = words.join(" ");
    // Sixty values put in each of thirty assignments, and each used.
    let sets: Vec<String> = (0..30).map(|i| format!("X{i}=$f")).collect();
    let uses: Vec<String> = (0..30).map(|i| format!("\"$X{i}\"")).collect();
    let line = format!("for f in {words}; do {}; cat {}; done; D=migrations; rm \"$D/x\"", sets.join("; "), uses.join(" "));
    assert!(writes(&line, "rm", "migrations/x"), "{:?}", lex(&line).opaque);
    // Sixty-five names `declare` sets, then a loop.
    let names: Vec<String> = (0..65).map(|i| format!("X{i}=$D")).collect();
    let line = format!("D=a; declare {}; for f in .env; do echo x > \"$f\"; done", names.join(" "));
    assert!(writes(&line, "echo", ".env"), "{:?}", lex(&line).opaque);
    // `+=` many times over a long loop stops at `MAX_ASSIGNED_VALUES` values.
    let adds = vec!["G+=$f"; 200].join("; ");
    let line = format!("for f in {words}; do {adds}; rm \"migrations/$G\"; done");
    let l = lex(&line);
    let rm = l.commands.iter().find(|c| c.program == "rm").unwrap();
    assert!(rm.write_targets.iter().any(|t| t.starts_with("migrations/")) && l.opaque.contains(&Opaque::DynamicTarget));
}

/// What the assignments and the like bind is kept where the loop
/// variables are: by the scope that starts the shell. A brace group shares
/// it, at any depth; a subshell has a copy of its own.
#[test]
fn what_the_assignments_bind_is_kept_by_the_shell_and_its_brace_groups() {
    for (line, program, path) in [
        ("{ F=.en; F+=v; echo x > \"$F\"; }", "echo", ".env"),
        ("( F=.en; F+=v; echo x > \"$F\" )", "echo", ".env"),
        ("{ ( F=.en; F+=v; echo x > \"$F\" ); }", "echo", ".env"),
        ("( { F=.en; F+=v; }; echo x > \"$F\" )", "echo", ".env"),
        ("{ { F=.en; F+=v; }; }; echo x > \"$F\"", "echo", ".env"),
        ("{ D=migrations; F=$D/001.sql; D=src; }; rm \"$F\"", "rm", "migrations/001.sql"),
        ("{ { declare F=.env; }; }; echo x > \"$F\"", "echo", ".env"),
        ("F=.en; { { F+=v; }; }; ( echo x > \"$F\" )", "echo", ".env"),
    ] {
        assert!(writes(line, program, path), "{line}: {:?}", parse(line));
    }
    for line in ["{ F=.env; { cat \"$F\"; }; }", "{ for f in .env; do { cat \"$f\"; }; done; }", "{ declare F=.env; }; cat \"$F\""] {
        assert!(reads(line, "cat").contains(&".env".to_owned()), "{line}");
    }
    // A subshell's bindings do not leave it.
    assert!(!writes("( F=.en; F+=v ); echo x > \"$F\"", "echo", ".env"));
    assert!(!writes("( declare F=.env ); echo x > \"$F\"", "echo", ".env"));
    assert!(!reads("( F=.env ); cat \"$F\"", "cat").contains(&".env".to_owned()));
    // A name a brace group reads into is unknown after it; one a subshell
    // reads into is not.
    assert!(dynamic("{ read F; }; echo x > \"$F\""));
    assert!(dynamic("{ { read F; }; }; echo x > \"$F\""));
    assert!(!dynamic("( read F ); echo x > \"$F\""));
}

/// The allowance for what the assignments bind is the line's: once an
/// assignment's value spends it, the line is opaque, and a read through a
/// variable after it is not silently left out.
#[test]
fn a_spent_allowance_for_assigned_values_makes_the_line_opaque() {
    let words: String = (0..100).map(|i| format!("w{i} ")).collect();
    let line = format!("for f in .env {words}; do X=$f$f; cat \"$f\"; done");
    assert!(lex(&line).opaque.contains(&Opaque::CarryLimit), "{:?}", lex(&line).opaque);
    // Within it, it is not.
    assert!(!lex("for f in .env a b; do X=$f$f; cat \"$f\"; done").opaque.contains(&Opaque::CarryLimit));
}

/// A name `read` sets keeps what it held, as far as `MAX_ASSIGNED_VALUES`
/// values: a long loop's list is not copied at each `read`.
#[test]
fn reads_into_a_loop_variable_of_a_long_list_are_cheap() {
    let list = "a ".repeat(10_000);
    let line = format!("for f in .env {list}; do {}cat \"$f\"; rm \"$f\"; done", "read f; ".repeat(2000));
    let started = std::time::Instant::now();
    let lexed = lex(&line);
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    // The first reading still has every word.
    let rm = lexed.commands.iter().find(|c| c.program == "rm").unwrap();
    assert!(rm.write_targets.iter().any(|t| t == ".env") && lexed.opaque.contains(&Opaque::DynamicTarget));
}
