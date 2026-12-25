//! 0.7.1: what the commands print, and what they leave alone.

use std::fs;

use crate::common::TestRepo;

fn repo(tag: &str) -> TestRepo {
    TestRepo::new("v071", tag)
}

/// A checks.yaml of `line` rules: `(id, the pattern, more keys)`.
fn line_rules(rules: &[(&str, &str, &str)]) -> String {
    let mut out = String::from("ratchet: 1\nchecks:\n");
    for (id, pattern, more) in rules {
        out.push_str(&format!(
            "  - id: {id}\n    kind: artifact\n    from: {{ source: \"pack:x\", quote: \"x\" }}\n{more}    \
             check: {{ line: {{ pattern: \"{pattern}\" }} }}\n    message: \"no {id}\"\n    \
             tests: {{ invalid: [\"{pattern}\"], valid: [\"other\"] }}\n"
        ));
    }
    out
}

const BLOCK: &str = "when: run\nlevel: enforce\ndeny: npm *\nok: ls\nbad: npm i\n";

/// The opener is the parser's to judge: it takes a space before `rule`.
#[test]
fn audit_reads_every_rule_block_the_parser_reads() {
    for (n, fence) in ["```rule", "``` rule", "~~~ rule"].into_iter().enumerate() {
        let repo = repo(&format!("audit-{n}"));
        repo.write("AGENTS.md", &format!("# Guide\n\n## no-npm\n\nNot here.\n\n{fence}\n{BLOCK}{}\n", &fence[..3]));
        repo.commit("init");
        let audit = repo.run(&["audit", "--no-sessions", "--json"]).json();
        assert_eq!((&audit["configured"], &audit["rules_checked"]), (&true.into(), &1.into()), "{fence}: {audit}");
    }
    // Too long to look for sentences in, and read for its rules all the same.
    let long = repo("audit-long");
    long.write("AGENTS.md", &format!("# Guide\n\n{}\n## no-npm\n\nNot here.\n\n```rule\n{BLOCK}```\n", "Some text.\n".repeat(60_000)));
    long.commit("init");
    let audit = long.run(&["audit", "--no-sessions", "--json"]).json();
    assert_eq!(&audit["configured"], &true, "{audit}");
    // A block that cannot be used is an error, not a repository without rules.
    let broken = repo("audit-broken");
    broken.write("AGENTS.md", "# Guide\n\n```rule\nnonsense: 1\n```\n");
    broken.commit("init");
    assert_ne!(broken.run(&["audit", "--no-sessions"]).code, 0);
    let bare = repo("audit-none");
    bare.write("AGENTS.md", "# Guide\n\nKeep it short.\n");
    bare.commit("init");
    let audit = bare.run(&["audit", "--no-sessions", "--json"]).json();
    assert_eq!((&audit["configured"], &audit["rules_checked"]), (&false.into(), &0.into()), "{audit}");
}

/// The command `audit` ends with is one that works.
#[test]
fn audit_names_a_promotion_that_can_be_made() {
    let repo = repo("audit-next");
    let capped = "    level: warn\n    max_level: warn\n";
    repo.write("a.rs", "fn a() {}\n");
    repo.commit("init");
    repo.write("a.rs", "dbg_x\ndbg_x\ntodo_x\n");
    repo.commit("change");
    let next = |rules: &[(&str, &str, &str)]| {
        repo.write(".ratchet/checks.yaml", &line_rules(rules));
        let out = repo.ok(&["audit", "--no-sessions"]);
        out.lines().find(|l| l.starts_with("Next:")).map(str::to_owned)
    };
    let of_todo = "Next: `ratchet promote no-todo --to enforce`.";
    let both = [("no-dbg", "dbg_x", capped), ("no-todo", "todo_x", "    level: warn\n")];
    assert_eq!(next(&both).as_deref(), Some(of_todo));
    repo.ok(&["promote", "no-todo", "--to", "enforce"]);
    // A cap above the level is still a step.
    let to_warn = [("no-dbg", "dbg_x", "    level: shadow\n    max_level: warn\n")];
    assert_eq!(next(&to_warn).as_deref(), Some("Next: `ratchet promote no-dbg --to warn`."));
    assert_eq!(next(&both[..1]), None);
}

#[test]
fn an_odd_duration_is_an_argument_error() {
    let repo = repo("duration");
    repo.write(".ratchet/checks.yaml", &line_rules(&[("no-dbg", "dbg_x", "    level: warn\n")]));
    for args in [&["log", "--since", "7é"][..], &["status", "--since", "7é"], &["approve", "--ttl", "é", "ls"]] {
        let out = repo.run(args);
        assert!(out.code == 2 && out.stderr.contains("invalid duration"), "{args:?}: {} {}", out.code, out.stderr);
    }
}

/// `add`, `init --merge` and `propose` put rules into a file someone wrote
/// comments in.
#[test]
fn rules_are_added_to_checks_yaml_and_its_comments_stay() {
    let repo = repo("comments");
    let own = "# Why: ask @team first.\nratchet: 1\nchecks: # ours\n  # the one rule\n  - id: no-dbg\n    kind: artifact   # not a command\n    \
               from: { source: \"pack:x\", quote: \"x\" }\n    level: warn\n    check: { line: { pattern: \"dbg_x\" } }\n    message: |\n      no\n      # dbg\n    \
               tests: { invalid: [\"dbg_x\"], valid: [\"other\"] }\n    # keep this one\n\n# Left as prose (no check): \"Be kind.\"\n";
    repo.write(".ratchet/checks.yaml", own);
    let (head, tail) = own.split_once("\n# Left").unwrap();
    let kept = |after: &str| {
        let text = repo.read(".ratchet/checks.yaml");
        assert!(text.starts_with(head) && text.ends_with(&format!("\n# Left{tail}")), "{after}: {text}");
        assert!(!repo.dir.join(".ratchet/checks.yaml.bak").exists());
        let out = repo.ok(&["test"]);
        assert!(out.contains("no-dbg") && out.contains(" 0 failed"), "{after}: {out}");
        out.lines().count()
    };
    let one = kept("nothing");
    let said = repo.ok(&["add", "secrets", "--no-hooks"]);
    assert!(said.contains("Added 2 checks"), "{said}");
    assert_eq!(kept("add"), one + 2);
    repo.write("AGENTS.md", "# Guide\n\nNever run `terraform apply`.\n");
    let said = repo.ok(&["init", "--merge", "--dry-run", "--no-hooks"]);
    assert!(said.contains("Writes: .ratchet/checks.yaml (updated, commit this)"), "{said}");
    repo.ok(&["init", "--merge", "--yes", "--no-hooks"]);
    assert_eq!(kept("init"), one + 3);
    let out = repo.run_stdin(&["propose", "--stdin", "--no-hooks"], &format!("## no-npm\n\nUse pnpm.\n\n```rule\n{BLOCK}```\n"));
    assert_eq!(out.code, 0, "{}", out.combined());
    assert_eq!(kept("propose"), one + 4);
}

/// A layout no line can be put into is written anew, as before, and the
/// output says where the comments are.
#[test]
fn a_checks_yaml_that_is_written_anew_leaves_a_copy() {
    let repo = repo("anew");
    let empty = "# Rules go here.\nratchet: 1\nchecks: []\n";
    repo.write(".ratchet/checks.yaml", empty);
    let said = repo.ok(&["add", "secrets", "--no-hooks"]);
    assert!(said.contains(".ratchet/checks.yaml.bak is the file as it was"), "{said}");
    assert_eq!(repo.read(".ratchet/checks.yaml.bak"), empty);
    assert!(repo.ok(&["test"]).contains("no-env-edits"));
    // A copy that is there stays: it may be all that is left of a file.
    for (n, name) in [(2, "checks.yaml.bak.2"), (3, "checks.yaml.bak.3")] {
        let old = format!("# {n}\n{empty}");
        repo.write(".ratchet/checks.yaml", &old);
        let said = repo.ok(&["add", "secrets", "--no-hooks"]);
        assert!(said.contains(&format!(".ratchet/{name} is the file as it was")), "{said}");
        assert_eq!(repo.read(&format!(".ratchet/{name}")), old);
    }
    assert_eq!(repo.read(".ratchet/checks.yaml.bak"), empty);
}

#[test]
fn init_says_new_only_of_a_file_that_is() {
    let repo = repo("new");
    repo.write("AGENTS.md", &format!("# Guide\n\nNever run `terraform apply`.\n\n## no-npm\n\nUse pnpm.\n\n```rule\n{BLOCK}```\n"));
    for args in [&["init", "--merge", "--dry-run", "--no-hooks"][..], &["setup", "--dry-run", "--yes"]] {
        assert!(repo.ok(args).contains(".ratchet/checks.yaml (new, commit this)"), "{args:?}");
    }
    repo.write(".ratchet/checks.yaml", &line_rules(&[("no-dbg", "dbg_x", "    level: warn\n")]));
    for args in [&["init", "--merge", "--dry-run", "--no-hooks"][..], &["setup", "--dry-run", "--yes"]] {
        assert!(repo.ok(args).contains(".ratchet/checks.yaml (updated, commit this)"), "{args:?}");
    }
}

/// A quote in the prompt is a sentence of the file, whole and once: a rule
/// that quotes it is accepted.
#[test]
fn the_prompt_quotes_a_long_sentence_whole() {
    let repo = repo("prompt");
    let long = "Never merge a pull request that has not been carefully reviewed by the person who owns the module it changes, \
                whatever the size of the change and however urgent the release is.";
    let wrapped = "Never call the billing service from a request handler of the public site, since a slow answer there\n\
                   holds the whole page back and every one of our customers has to wait for it.";
    repo.write("CLAUDE.md", &format!("# Guide\n\n{long}\n\n{wrapped}\n\n- Never wait...\n"));
    let prompt = repo.ok(&["propose", "--prompt"]);
    let quotes: Vec<&str> = prompt
        .lines()
        .filter(|l| l.starts_with("- CLAUDE.md:"))
        .map(|l| l.split_once(": \"").unwrap().1.strip_suffix('"').unwrap())
        .collect();
    let file = repo.read("CLAUDE.md").replace('\n', " ");
    for (n, quote) in quotes.iter().enumerate() {
        assert!(file.contains(quote), "not in the file: {quote}");
        assert!(!quotes[..n].contains(quote), "twice: {prompt}");
    }
    assert!(quotes.contains(&long) && quotes.contains(&"Never wait..."), "{prompt}");
}

/// Also in a file that lint reads and `init` does not. What the prompt quotes
/// makes a rule that `propose` takes.
#[test]
fn a_whole_quote_of_any_linted_file_is_accepted() {
    let repo = repo("prompt-skill");
    let long = "Never write the generated report to a folder outside of the output directory that was given on the command line, \
                not even when the user names one in passing, `path/to/it.md` included.";
    let text = format!("---\nname: report\ndescription: Writes a report.\n---\n\n# Report\n\nIntro. {long} Then stop.\n\n- {long}\n");
    repo.write("SKILL.md", &text);
    let prompt = repo.ok(&["propose", "--prompt"]);
    for line in [8, 10] {
        assert!(prompt.contains(&format!("- SKILL.md:{line}: \"{long}\"\n")), "{prompt}");
    }
    let rule = format!(
        "ratchet: 1\nchecks:\n  - id: no-report\n    kind: action\n    level: enforce\n    from: {{ source: SKILL.md, quote: {} }}\n    \
         match: {{ write: [\"report.md\"] }}\n    message: m\n    tests: {{ match: [\"report.md\"], no_match: [\"a.md\"] }}\n",
        serde_json::Value::from(long)
    );
    let out = repo.run_stdin(&["propose", "--stdin", "--dry-run"], &rule);
    assert!(out.code == 0 && out.stdout.contains("no-report"), "{out:?}");
}

/// The prompt takes time in proportion to the guide, whether its sentences
/// have lines of their own or share one: it split the file, and then the line,
/// once for each long claim.
#[test]
fn a_prompt_for_a_long_guide_is_made_at_once() {
    let repo = repo("prompt-long");
    let claim = |n: u32| {
        format!(
            "Never merge the branch {n} into the release line of module M{n} before the owner of that module has looked at every \
             file it changes and has said so in writing."
        )
    };
    for (before, between) in [("- ", "\n- "), ("", " ")] {
        let claims: Vec<String> = (0..3000).map(claim).collect();
        repo.write("AGENTS.md", &format!("# Guide\n\n{before}{}\n", claims.join(between)));
        let started = std::time::Instant::now();
        let prompt = repo.ok(&["propose", "--prompt"]);
        assert!(prompt.contains(&format!("- AGENTS.md:3: \"{}\"\n", claim(0))), "{prompt}");
        assert!(!prompt.contains("...\""), "{prompt}");
        // About a second in a debug build, and minutes before.
        assert!(started.elapsed().as_secs() < 30, "{between:?}: {:?}", started.elapsed());
    }
    // Two sentences of one line that begin alike are both quoted.
    let start = "Never write the generated report to a folder outside of the output directory that was given on the command line, not even when it is asked for";
    repo.write("AGENTS.md", &format!("# Guide\n\n{start} once. {start} twice.\n"));
    let prompt = repo.ok(&["propose", "--prompt"]);
    for end in ["once", "twice"] {
        assert!(prompt.contains(&format!("- AGENTS.md:3: \"{start} {end}.\"\n")), "{prompt}");
    }
}

/// A log that is there and cannot be read is not an empty one.
#[test]
fn an_unreadable_event_log_is_told() {
    let repo = repo("events");
    repo.write(".ratchet/checks.yaml", &line_rules(&[("no-dbg", "dbg_x", "    level: warn\n")]));
    // No file at all is no error.
    for args in [&["log"][..], &["status"], &["show", "no-dbg"], &["promote", "--suggested"]] {
        let out = repo.run(args);
        assert!(out.code == 0 && out.stderr.is_empty(), "{args:?}: {} {}", out.code, out.stderr);
    }
    assert!(repo.run(&["doctor"]).stdout.contains("no slow-hook events recorded"));
    repo.ok(&["wrong", "no-dbg"]);
    let log = repo.state_subdir().join("events.jsonl");
    fs::remove_file(&log).unwrap();
    fs::create_dir(&log).unwrap();
    for args in [&["log"][..], &["log", "--json"], &["promote", "--suggested"]] {
        let out = repo.run(args);
        assert!(out.code == 2 && out.stdout.is_empty() && out.stderr.contains("cannot read the recorded events"), "{args:?}: {}", out.combined());
    }
    // These have more to say, and say it.
    for args in [&["status"][..], &["show", "no-dbg"]] {
        let out = repo.run(args);
        assert!(out.code == 0 && out.stdout.contains("no-dbg") && out.stderr.contains("cannot be read, so none are counted"), "{args:?}: {}", out.combined());
    }
    assert_eq!(repo.run(&["status", "--json"]).json()["version"], 1);
    let doctor = repo.run(&["doctor"]).stdout;
    assert!(doctor.contains("the recorded events cannot be read") && !doctor.contains("events recorded"), "{doctor}");
}

/// What `try` and `approve` make of a command given as words is the command
/// the shell would run.
#[test]
fn a_command_given_as_words_means_the_same_words() {
    let repo = repo("words");
    let rule = |id: &str, deny: &str, ok: &str, bad: &str| format!("## {id}\n\nNever.\n\n```rule\nwhen: run\nlevel: enforce\ndeny: {deny}\nok: {ok}\nbad: {bad}\n```\n\n");
    repo.write(
        "AGENTS.md",
        &format!(
            "# Guide\n\n{}{}",
            rule("no-verify", "git commit --no-verify *", "git commit", "git commit --no-verify"),
            rule("no-npm", "npm *", "ls", "npm i")
        ),
    );
    for denied in [
        &["git", "commit", "-m", "#12", "--no-verify"][..],
        &["git", "commit", "-m", "fix (all) & more", "--no-verify"],
        &["git", "commit", "-m", "a(b)<c>&d", "--no-verify"],
        &["git", "status", "&&", "git", "commit", "--no-verify"],
        &["ls", "|", "npm", "i"],
        &["(", "npm", "i", ")"],
        &["ls", ">", "out", "2>&1", "||", "npm", "i"],
        &["URL=http://h/?a=1&b=2", "npm", "i"],
        &["A=x y", "npm", "i"],
        &["git status && npm i"],
    ] {
        let out = repo.run(&[&["try"], denied].concat());
        assert!(out.code == 1 && out.stdout.contains("deny"), "{denied:?}: {}", out.combined());
    }
    for allowed in [
        &["grep", "-E", "a|npm", "f"][..],
        &["grep", "-E", "a|npm i", "f"],
        &["echo", "a&npm"],
        &["echo", "&npm", "i"],
        &["find", ".", "-exec", "ls", "{}", ";"],
        &["echo", "x=(npm)"],
    ] {
        let out = repo.run(&[&["try"], allowed].concat());
        assert!(out.code == 0 && out.stdout.starts_with("allow"), "{allowed:?}: {}", out.combined());
    }
    let out = repo.ok(&["approve", "git", "commit", "-m", "#12", "--no-verify"]);
    assert!(!out.contains("no rule blocks"), "{out}");
    let hook = repo.pre_bash("git commit -m '#12' --no-verify", "t1");
    assert_eq!(hook.denied(), None);
}

#[test]
fn every_try_answer_has_the_same_keys() {
    let repo = repo("held");
    repo.write(".ratchet/checks.yaml", &line_rules(&[("no-dbg", "dbg_x", "    level: warn\n")]));
    let keys = |args: &[&str]| -> Vec<String> { repo.run(args).json().as_object().unwrap().keys().cloned().collect() };
    assert_eq!(keys(&["try", "--json", "ratchet", "off"]), keys(&["try", "--json", "ls"]));
}

/// Guidance the repository leaves out gives init, setup and propose nothing,
/// and a skill of a harness without a name here is read, as lint does.
#[test]
fn init_reads_the_guidance_the_hooks_read() {
    let repo = repo("guidance");
    repo.write(".ratchet/ignore", "sample\n");
    repo.write("sample/AGENTS.md", "Never run `terraform apply`.\n");
    repo.write(".foo/skills/a/SKILL.md", "---\nname: a\ndescription: Use for a.\n---\n\nNever run `terraform destroy`.\n");
    for args in [&["init", "--dry-run", "--no-hooks"][..], &["setup", "--dry-run", "--yes"]] {
        let out = repo.ok(args);
        assert!(out.contains(".foo/skills/a/SKILL.md:6") && !out.contains("sample/AGENTS.md"), "{args:?}: {out}");
    }
    let rule = format!("## no-npm\n\nNever run `terraform apply`.\n\n```rule\n{BLOCK}```\n");
    repo.run_stdin(&["propose", "--stdin", "--no-hooks"], &rule);
    let checks = repo.read(".ratchet/checks.yaml");
    assert!(checks.contains("pack:proposed") && !checks.contains("sample"), "{checks}");
}

/// The source `init` writes down is a file git has, so that `check --ci` can
/// compare the quote with it.
#[cfg(unix)]
#[test]
fn init_names_a_file_behind_a_link_by_its_own_path() {
    let repo = repo("linked");
    repo.write("docs/claude/CLAUDE.md", "# Guide\n\nNever run `terraform apply`.\n\nNever be rude.\n");
    std::os::unix::fs::symlink("docs/claude", repo.dir.join(".claude")).unwrap();
    repo.commit("guide");
    repo.ok(&["init", "--yes", "--no-hooks"]);
    let checks = repo.read(".ratchet/checks.yaml");
    assert!(checks.contains("source: docs/claude/CLAUDE.md") && !checks.contains(".claude/CLAUDE.md"), "{checks}");
    assert_eq!(checks.matches("Never be rude.").count(), 1, "{checks}");
    repo.commit("rules");
    let ci = repo.run(&["check", "--ci", "--base", "HEAD~1"]);
    assert!(ci.code == 0 && !ci.combined().contains("was not found"), "{}", ci.combined());
}

/// A report that did not get out whole is no success; a reader that has
/// closed the pipe has all it wanted.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_write_to_stdout_fails_the_command() {
    use crate::common::{isolate, BIN};
    use std::process::{Command, Stdio};

    let repo = repo("full");
    repo.write("AGENTS.md", "# Guide\n\nKeep it short.\n");
    for args in [&["lint", "--json"][..], &["lint", "--format", "sarif"], &["lint"], &["completions", "bash"]] {
        for actions in [false, true] {
            let mut cmd = repo.cmd(args);
            if actions {
                cmd.env("GITHUB_ACTIONS", "true");
            }
            assert_eq!(cmd.output().unwrap().status.code(), Some(0), "{args:?}");
            let full = fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
            let out = cmd.stdout(full).output().unwrap();
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!((out.status.code(), said.matches("cannot write the output").count()), (Some(2), 1), "{args:?}: {said}");
        }
    }
    let mut sh = Command::new("sh");
    sh.args(["-c", "read go; exec \"$0\" lint --json", BIN]).current_dir(&repo.dir);
    let mut child =
        isolate(&mut sh, &repo.base).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // The pipe is closed before the shell goes on to `ratchet`.
    drop(child.stdout.take());
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!((out.status.code(), out.stderr.len()), (Some(0), 0), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn the_messages_of_check_stand_in_one_column() {
    let repo = repo("column");
    repo.write(".ratchet/checks.yaml", &line_rules(&[("no-dbg", "dbg_x", "    level: enforce\n")]));
    repo.commit("rules");
    repo.write("src/aaaa.rs", "dbg_x\n");
    repo.write("src/éééé.rs", "dbg_x\n");
    repo.git(&["add", "-A"]);
    let out = repo.run(&["check", "--staged"]).stdout;
    for file in ["aaaa", "éééé"] {
        assert!(out.contains(&format!("\n  enforce  no-dbg  src/{file}.rs:1  no no-dbg\n")), "{file}: {out}");
    }
}

/// The release `--version` names is not said to be the latest, and one that
/// is older than this binary is not said to be installed.
#[test]
fn update_check_of_a_named_version_speaks_of_that_version() {
    let repo = repo("update");
    let current = concat!("v", env!("CARGO_PKG_VERSION"));
    for (tag, text, newer, installed) in [
        ("v0.0.9", "Run `ratchet update --version v0.0.9` to go back to it.", false, false),
        (current, "is already installed.", false, true),
        ("v999.0.0", "Run `ratchet update --version v999.0.0` to install.", true, false),
    ] {
        let out = repo.ok(&["update", "--check", "--version", tag]);
        assert!(out.contains(text) && !out.contains("latest"), "{tag}: {out}");
        let json = repo.run(&["update", "--check", "--json", "--version", tag]).json();
        assert_eq!(json["target_version"], tag);
        assert!(json["latest"].is_null(), "{json}");
        assert_eq!((&json["update_available"], &json["up_to_date"]), (&newer.into(), &installed.into()), "{json}");
    }
}

/// The first `doctor` after an upgrade finds the plan of the version before.
#[test]
fn doctor_tells_the_plan_of_another_version_from_a_damaged_one() {
    let repo = repo("doctor-upgrade");
    repo.write("AGENTS.md", &format!("# Guide\n\n## no-npm\n\nNot here.\n\n```rule\n{BLOCK}```\n"));
    repo.commit("init");
    repo.ok(&["sync", "--harness", "claude"]);
    let path = repo.state_subdir().join("plan.cache.json");
    let written = fs::read_to_string(&path).unwrap();
    let cache: serde_json::Value = serde_json::from_str(&written).unwrap();
    let other = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut cache = cache.clone();
        change(&mut cache);
        cache.to_string()
    };
    for (by, text) in [
        ("another build", other(&|c| c["binary"] = "0.7.0+1.2".into())),
        ("another format", other(&|c| (c["v"], c["result"]) = (1.into(), "old".into()))),
    ] {
        fs::write(&path, text).unwrap();
        let out = repo.run(&["doctor"]);
        assert!(out.code == 0 && out.stdout.contains("plan cache rebuilt"), "{by}: {}", out.combined());
        assert!(repo.ok(&["doctor"]).contains("plan cache is fresh"), "{by}");
        assert_eq!(fs::read_to_string(&path).unwrap(), written, "{by}");
    }
    for (what, text) in [("cut short", &written[..written.len() / 2]), ("not a cache", "{}"), ("empty", "")] {
        fs::write(&path, text).unwrap();
        let out = repo.run(&["doctor"]);
        assert!(out.code == 1 && out.stdout.contains("missing or corrupt"), "{what}: {}", out.combined());
        assert!(repo.ok(&["doctor"]).contains("plan cache is fresh"), "{what}");
    }
}
