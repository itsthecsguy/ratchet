//! What a command writes or reads, and what a variable holds: the fixes
//! made to 0.4.0-rc.1 after its review.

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
    // `env --u npm i` runs `i`, and 0.4.0-rc.1 read `npm i`.
    let cmds = parse("env --u npm i");
    assert!(cmds.iter().any(|c| c.program == "npm" && c.conditional), "{cmds:?}");
    assert!(cmds.iter().any(|c| c.program == "i" && !c.conditional), "{cmds:?}");
    // `--ch` is `--chdir` or `--chroot` for sudo: refused, read as before.
    assert_eq!(programs("sudo --ch migrations rm 001.sql"), ["sudo", "migrations"]);
    // A start no option has, and the options in full, are as they were.
    assert_eq!(full_long_option("env", "--zz"), "--zz");
    assert_eq!(full_long_option("env", "--chdir=a"), "--chdir=a");
    assert_eq!(full_long_option("env", "--i"), "--i");
    assert_eq!(full_long_option("env", "--ch=a=b"), "--chdir=a=b");
    assert_eq!(full_long_option("nice", "--adj"), "--adj");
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
