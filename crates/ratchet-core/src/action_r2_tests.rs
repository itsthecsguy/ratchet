//! Fixes made to the first 0.4.0 build after its review: what a rule that sets
//! `on_opaque` reads behind a program, and the switches of `git clean` and
//! `git rm` by any unique start.

use super::*;
use crate::types::{Fixtures, OpaquePolicy, Provenance, RuleSpec, Scope};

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

fn with_env(mut c: SimpleCommand, env: &[(&str, &str)]) -> SimpleCommand {
    c.env = env.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
    c
}

fn rule(id: &str, m: ActionMatch) -> Rule {
    Rule {
        id: id.to_owned(),
        kind: Kind::Action,
        level: Level::Enforce,
        from: Provenance { source: "AGENTS.md".to_owned(), quote: "q".to_owned(), line: None },
        scope: Scope::default(),
        message: "{{program}} is not allowed here.".to_owned(),
        fix: None,
        spec: RuleSpec::Action(ActionSpec { matcher: m, suggest: BTreeMap::new() }),
        tests: Fixtures::None,
        demote_reason: None,
        max_level: None,
        fail_closed: false,
        on_opaque: OpaquePolicy::Allow,
        locked: false,
    }
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// A stand-in for the lexer: `;` ends a command, blanks part words.
fn lex(script: &str) -> ScriptRead {
    ScriptRead {
        commands: script
            .split(';')
            .filter_map(|part| {
                let mut words = part.split_whitespace();
                let program = words.next()?.to_owned();
                Some(SimpleCommand { program, args: words.map(str::to_owned).collect(), ..SimpleCommand::default() })
            })
            .collect(),
        complete: true,
    }
}

fn strict_npm() -> Plan {
    let mut strict = rule("no-npm", ActionMatch { program: strs(&["npm"]), ..ActionMatch::default() });
    strict.on_opaque = OpaquePolicy::Deny;
    Plan { version: 1, rules: vec![strict], source_hash: String::new(), replaces_personal: false }
}

fn behind(c: SimpleCommand) -> usize {
    evaluate_behind_unknown_scripts(&strict_npm(), &[c], &|_| false, &|w| w.to_owned(), &lex).len()
}

#[test]
fn a_strict_rule_reads_the_git_config_given_in_the_environment() {
    let env_alias = [("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "alias.p"), ("GIT_CONFIG_VALUE_0", "!npm i")];
    assert_eq!(behind(with_env(cmd("git", &["p"]), &env_alias)), 1);
    assert_eq!(behind(with_env(cmd("git", &["p"]), &[("GIT_CONFIG_VALUE_3", "!npm")])), 1);
    for parameters in ["'alias.p=!npm i'", "'alias.p'='!npm i'", "'core.x=y' 'alias.p=!npm i'", "'alias.p=!npm i'\\''x'"] {
        assert_eq!(behind(with_env(cmd("git", &["p"]), &[("GIT_CONFIG_PARAMETERS", parameters)])), 1, "{parameters}");
    }
    let config_env = with_env(cmd("git", &["--config-env", "alias.p=NPMCMD", "p"]), &[("NPMCMD", "!npm i")]);
    assert_eq!(behind(config_env), 1);
    let config_env = with_env(cmd("git", &["--config-env=alias.p=NPMCMD", "p"]), &[("NPMCMD", "!npm i")]);
    assert_eq!(behind(config_env), 1);
    // Not when it runs something else, and not for another program.
    assert_eq!(behind(with_env(cmd("git", &["p"]), &[("GIT_CONFIG_VALUE_0", "!pnpm i")])), 0);
    assert_eq!(behind(with_env(cmd("git", &["--config-env", "alias.p=UNSET", "p"]), &[])), 0);
    assert_eq!(behind(with_env(cmd("mytool", &["p"]), &[("GIT_CONFIG_VALUE_0", "!npm i")])), 0);
    assert_eq!(git_config_parameters("'a=b' 'c'='d e'"), ["a=b", "c=d e"]);
    assert_eq!(git_config_parameters("'it'\\''s'"), ["it's"]);
}

#[test]
fn a_strict_rule_does_not_read_the_data_a_program_sends_as_a_script() {
    for c in [
        cmd("gh", &["api", "repos/o/r/issues", "-f", "title=npm ci fails on node 20"]),
        cmd("gh", &["api", "repos/o/r/issues", "-F", "body=run npm i first", "-f", "title=x"]),
        cmd("gh", &["api", "repos/o/r/issues", "--raw-field", "title=npm ci fails"]),
        cmd("gh", &["api", "repos/o/r/issues", "--field=title=npm ci fails"]),
        cmd("gh", &["api", "repos/o/r/issues", "-ftitle=npm ci fails"]),
        cmd("curl", &["-d", "text=npm install is broken", "https://x"]),
        cmd("curl", &["-sSd", "text=npm install is broken", "https://x"]),
        cmd("curl", &["--data-urlencode", "text=npm install is broken", "https://x"]),
        cmd("curl", &["-F", "note=npm i was slow", "https://x"]),
        cmd("curl", &["--json", "{\"a\": \"npm i\"}", "https://x"]),
        cmd("curl", &["-dtext=npm i was slow", "https://x"]),
        cmd("kubectl", &["annotate", "pod", "web", "note=npm i was slow"]),
        cmd("kubectl", &["-n", "prod", "label", "pod", "web", "note=npm i"]),
    ] {
        assert_eq!(behind(c.clone()), 0, "{}", c.text);
    }
    // What is not their data is read as before.
    assert_eq!(behind(cmd("curl", &["-H", "X=npm i", "https://x"])), 1);
    assert_eq!(behind(cmd("gh", &["workflow", "run", "x", "-f", "reason=npm i"])), 1);
    assert_eq!(behind(cmd("gh", &["api", "-H", "X=npm i", "repos/o/r"])), 1);
    assert_eq!(behind(cmd("kubectl", &["exec", "web", "--", "sh", "-c", "npm i"])), 1);
    assert_eq!(behind(cmd("docker", &["build", "--build-arg", "CMD=npm run start", "."])), 1);
    // `-o` takes a value, so the `-d` after it is curl's.
    assert_eq!(data_words(&cmd("curl", &["-o", "-d", "x=npm i"])), Vec::<usize>::new());
    assert_eq!(data_words(&cmd("curl", &["-o", "out", "-d", "x=npm i"])), [3]);
}

fn switch_rule(flags: &[&str]) -> Rule {
    rule("no-clean", ActionMatch { program: strs(&["git"]), flags: strs(flags), ..ActionMatch::default() })
}

#[test]
fn git_clean_and_git_rm_take_a_switch_by_a_unique_start() {
    let fd = switch_rule(&["-fd"]);
    for args in [&["clean", "--fo", "-d"][..], &["clean", "--f", "-d"], &["clean", "--forc", "-d"], &["clean", "-d", "--fo"]] {
        assert!(rule_matches_commands(&fd, &[cmd("git", args)]), "{args:?}");
    }
    let rf = switch_rule(&["-rf"]);
    assert!(rule_matches_commands(&rf, &[cmd("git", &["rm", "--fo", "-r", "src"])]));
    assert!(rule_matches_commands(&switch_rule(&["--force"]), &[cmd("git", &["rm", "--fo", "src"])]));
    // `--d` is `--dry-run`, and not `-d`.
    assert!(!rule_matches_commands(&fd, &[cmd("git", &["clean", "--f", "--d"])]));
    assert_eq!(unique_start("--force", &["--dry-run", "--exclude", "--force"]), 3);
    assert_eq!(unique_start("--cached", &["--cached", "--check"]), 4);
    // An option of another program is not abbreviated so far.
    assert!(!rule_matches_commands(&switch_rule(&["--force"]), &[cmd("git", &["push", "--fo"])]));
}

#[test]
fn git_clean_told_not_to_require_force_has_its_force() {
    let fd = switch_rule(&["-fd"]);
    let init = rule("no-clean", ActionMatch {
        program: strs(&["git"]),
        flags: strs(&["-f", "--force"]),
        subcommand: strs(&["clean"]),
        ..ActionMatch::default()
    });
    for c in [
        cmd("git", &["-c", "clean.requireForce=false", "clean", "-d"]),
        cmd("git", &["-c", "clean.requireforce=no", "clean", "-d"]),
        cmd("git", &["-c", "CLEAN.REQUIREFORCE=0", "clean", "-d"]),
        cmd("git", &["-c", "clean.requireForce=", "clean", "-d"]),
        cmd("git", &["-c", "clean.requireForce=true", "-c", "clean.requireForce=off", "clean", "-d"]),
        with_env(cmd("git", &["clean", "-d"]), &[("GIT_CONFIG_PARAMETERS", "'clean.requireForce=false'")]),
        with_env(
            cmd("git", &["clean", "-d"]),
            &[("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "clean.requireForce"), ("GIT_CONFIG_VALUE_0", "false")],
        ),
        with_env(cmd("git", &["--config-env", "clean.requireForce=NO", "clean", "-d"]), &[("NO", "false")]),
    ] {
        assert!(rule_matches_commands(&fd, std::slice::from_ref(&c)), "{}", c.text);
        assert!(rule_matches_commands(&init, std::slice::from_ref(&c)), "{}", c.text);
    }
    for c in [
        cmd("git", &["clean", "-d"]),
        cmd("git", &["-c", "clean.requireForce=true", "clean", "-d"]),
        cmd("git", &["-c", "clean.requireForce", "clean", "-d"]),
        cmd("git", &["-c", "clean.requireForce=false", "-c", "clean.requireForce=yes", "clean", "-d"]),
        cmd("git", &["-c", "clean.requireForce=false", "rm", "-r", "x"]),
        // Without `GIT_CONFIG_COUNT`, git reads no key of that kind.
        with_env(cmd("git", &["clean", "-d"]), &[("GIT_CONFIG_KEY_0", "clean.requireForce"), ("GIT_CONFIG_VALUE_0", "false")]),
    ] {
        assert!(!rule_matches_commands(&fd, std::slice::from_ref(&c)), "{}", c.text);
    }
    assert!(!rule_matches_commands(&switch_rule(&["-rf"]), &[cmd("git", &["-c", "clean.requireForce=false", "rm", "-r", "x"])]));
}
