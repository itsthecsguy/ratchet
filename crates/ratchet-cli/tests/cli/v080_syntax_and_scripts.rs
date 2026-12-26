//! 0.8.0: what the parsers of `ratchet-syntax` make of a checks file and a
//! guidance file, what counts as a weakening, and the scripts of `scripts/`.

use crate::common::{is_deny, TestRepo};
use std::fs;
use std::path::PathBuf;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn pnpm_repo(tag: &str, guide: &str) -> TestRepo {
    let repo = TestRepo::new("v080", tag);
    repo.write("package.json", "{\"name\":\"x\",\"packageManager\":\"pnpm@9.0.0\"}\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("AGENTS.md", guide);
    repo.commit("init");
    repo
}

/// The text of an example that holds fences of its own gives no rule.
#[test]
fn init_makes_no_rule_from_an_example_with_a_fence_in_it() {
    let example = "```text\nNever run `yarn publish`.\nAlways use pnpm, never npm.\n```\n";
    let repo = pnpm_repo("nested-fence", &format!("# Guide\n\n````markdown\n{example}````\n\nNever run `terraform apply`.\n"));
    let out = repo.ok(&["init", "--dry-run"]);
    assert!(!out.contains("yarn publish") && !out.contains("pnpm-only"), "{out}");
    assert!(out.contains("no-terraform-apply"), "{out}");
}

/// A checks file that YAML accepts is in force: neither a text that goes on
/// over a line starting with `*` nor a list item `- |` is an alias.
#[test]
fn a_text_over_several_lines_leaves_the_checks_in_force() {
    let repo = pnpm_repo("continuation", "# Guide\n\nUse pnpm.\n");
    let text = "ratchet: 1\nchecks:\n  - id: pnpm-only\n    kind: action\n    from: { source: AGENTS.md, quote: \"Use pnpm.\" }\n    level: enforce\n    match: { program: [npm] }\n    message: Use pnpm and\n      *never* npm\n    tests:\n      match:\n        - |\n          npm i\n      no_match: [pnpm i]\n";
    repo.write(".ratchet/checks.yaml", text);
    repo.ok(&["test"]);
    let out = repo.pre_bash("npm install zod", "t1");
    assert!(is_deny(&out), "{}", out.combined());
    assert!(out.stdout.contains("Use pnpm and *never* npm"), "{}", out.stdout);
    repo.write(".ratchet/checks.yaml", &text.replace("[npm]", "[*npm]"));
    let out = repo.run(&["test"]);
    assert_eq!(out.code, 2, "{}", out.combined());
    assert!(out.combined().contains("line 7: YAML aliases are not allowed"), "{}", out.combined());
}

#[test]
fn a_rule_with_an_apostrophe_in_its_quoted_reason_can_be_demoted() {
    let repo = pnpm_repo("apostrophe", "# Guide\n\nUse pnpm.\n");
    repo.write(
        ".ratchet/checks.yaml",
        "ratchet: 1\nchecks:\n  - id: a\n    kind: action\n    from: { source: AGENTS.md, quote: \"Use pnpm.\" }\n    level: warn\n    reason: 'it''s noisy'\n    match: { program: [npm] }\n    message: m\n    tests: { match: [npm i], no_match: [pnpm i] }\n",
    );
    repo.ok(&["demote", "a", "--to", "shadow", "--reason", "why"]);
    let after = repo.read(".ratchet/checks.yaml");
    assert!(after.contains("    level: shadow\n    reason: \"why\"\n    match:"), "{after}");
}

/// `check --ci` compares the globs of read and tool rules and the
/// `pattern:` of a write rule as it does the rest of a rule.
#[test]
fn check_ci_reports_a_read_tool_or_write_rule_that_covers_less() {
    let weakenings = |tag: &str, base: &str, head: &str| {
        let guide = |rule: &str| format!("# Guide\n\n## a-rule\n\nKeep out.\n\n```rule\nlevel: enforce\n{rule}\n```\n");
        let repo = pnpm_repo(tag, &guide(base));
        repo.git(&["checkout", "-q", "-b", "change"]);
        repo.write("AGENTS.md", &guide(head));
        repo.commit("change the rule");
        let out = repo.run(&["check", "--ci", "--base", "main"]);
        (out.code, out.combined())
    };
    let read = "when: read\nok: README.md\nbad: .env\ndeny: ";
    let tool = "when: tool\nok: mcp__docs__read\nbad: mcp__prod__drop\ndeny: ";
    let write = "when: write\nok: docs/a.ts\nbad: src/a.ts\ndeny: src/**";
    for (tag, base, head) in [
        ("read", format!("{read}.env, secrets/**"), format!("{read}.env")),
        ("tool", format!("{tool}mcp__prod__*, mcp__billing__*"), format!("{tool}mcp__prod__*")),
        ("write", write.to_owned(), format!("{}\npattern: AKIA", write.replace("src/a.ts", "src/a.ts <- AKIA"))),
    ] {
        let (code, out) = weakenings(tag, &base, &head);
        assert!(code == 1 && out.contains("a-rule") && out.contains("scope narrowed"), "{tag}: {code}\n{out}");
    }
    for (tag, base, head) in [
        ("read-more", format!("{read}.env"), format!("{read}.env, secrets/**")),
        ("read-wider", format!("{read}.env"), format!("{read}**/.env*")),
        ("read-wider-anywhere", format!("{read}**/.env, **/secrets/*"), format!("{read}**/.env*, **/secrets/**")),
        ("tool-braces", format!("{tool}mcp__prod__*, mcp__billing__*"), format!("{tool}mcp__{{prod,billing}}__*")),
        ("tool-wider", format!("{tool}mcp__prod__*"), format!("{tool}mcp__*").replace("mcp__docs__read", "Read")),
    ] {
        let (code, out) = weakenings(tag, &base, &head);
        assert!(code == 0 && out.contains("0 undeclared weakenings"), "{tag}: {code}\n{out}");
    }
}

/// A guide that ends inside an HTML comment takes no rule block: the rule
/// goes where it is read, and holds.
#[test]
fn init_inline_writes_no_block_into_a_comment_left_open() {
    let guide = "# Guide\n\n- Always use pnpm, never npm.\n\n<!--\nnotes to self\n";
    let repo = pnpm_repo("open-comment", guide);
    let out = repo.ok(&["init", "--inline", "--yes", "--no-hooks"]);
    assert!(out.contains("could not insert inline rule blocks into AGENTS.md") && out.contains("HTML comment"), "{out}");
    assert_eq!(repo.read("AGENTS.md"), guide);
    let denied = repo.pre_bash("npm install zod", "t1");
    assert!(is_deny(&denied), "{}", denied.combined());
}

// ---------------------------------------------------------------------------
// scripts/

/// `corpus.sh update` replaces the snapshot by counts of the whole corpus,
/// or leaves it alone.
#[cfg(unix)]
#[test]
fn corpus_update_keeps_the_snapshot_when_a_repository_is_missing() {
    use crate::common::{git, isolate, Out, ScratchDir, BIN};
    let scratch = ScratchDir::new("v080", "corpus");
    let script = scratch.write("scripts/corpus.sh", &fs::read_to_string(workspace_root().join("scripts/corpus.sh")).unwrap());
    scratch.write("tests/corpus/manifest.tsv", "# comment\no/one\tabc\no/two\tdef\n");
    let snapshot = scratch.write("tests/corpus/snapshot.tsv", "o/one\tW103\t7\n");
    let update = || {
        let mut cmd = std::process::Command::new("bash");
        cmd.arg(&script).args(["update", BIN]).env("RATCHET_CORPUS_DIR", scratch.path.join("corpus"));
        Out::from_output(isolate(&mut cmd, &scratch.path).output().unwrap())
    };
    let clone = |name: &str| {
        scratch.write(&format!("corpus/repos/{name}/AGENTS.md"), "# Guide\n\nSee `src/gone.rs`.\n");
        scratch.write(&format!("corpus/repos/{name}/src/here.rs"), "");
        let dir = scratch.path.join("corpus/repos").join(name);
        git(&dir, &["init", "-q"]);
        git(&dir, &["add", "-A"]);
    };

    clone("o__one");
    let out = update();
    assert!(out.code == 1 && out.stderr.contains("missing o/two"), "{}", out.combined());
    assert_eq!(fs::read_to_string(&snapshot).unwrap(), "o/one\tW103\t7\n");

    clone("o__two");
    let out = update();
    assert_eq!(out.code, 0, "{}", out.combined());
    assert_eq!(fs::read_to_string(&snapshot).unwrap(), "o/one\tW103\t1\no/two\tW103\t1\n");
}

/// `attested` of install.sh, for a tag with a prerelease, with build
/// metadata and with both. install.ps1 cuts the same characters off.
#[test]
fn the_installers_read_the_version_before_a_prerelease_or_build_metadata() {
    let ps1 = fs::read_to_string(workspace_root().join("scripts/install.ps1")).unwrap();
    assert!(ps1.contains("$Version.TrimStart('v')) -replace '[-+].*$', '')) -ge ([version]\"0.2.1\")"));
    #[cfg(unix)]
    {
        let sh = fs::read_to_string(workspace_root().join("scripts/install.sh")).unwrap();
        let start = sh.find("attested() {").expect("the function");
        let function = &sh[start..start + sh[start..].find("\n}\n").unwrap() + 3];
        for (tag, want) in [
            ("v0.2.1", true),
            ("v0.7.0", true),
            ("v0.7.0-rc.1", true),
            ("v0.7.0+build.1", true),
            ("v0.7.0+build-1", true),
            ("v0.7.0-rc.1+build", true),
            ("v0.2.0", false),
            ("v0.2.0+build.9", false),
            ("v0.1.9-rc.1", false),
            ("main", false),
        ] {
            let status = std::process::Command::new("sh").args(["-c", &format!("{function}attested")]).env("VERSION", tag).status().unwrap();
            assert_eq!(status.success(), want, "{tag}");
        }
    }
}

/// One entry of the user PATH comes out of a PowerShell pipeline as a
/// string, to which `+` would join the install directory without a `;`.
/// (No PowerShell runs here: ci.yml runs the script on Windows.)
#[test]
fn install_ps1_keeps_the_entries_of_the_user_path_a_list() {
    let ps1 = fs::read_to_string(workspace_root().join("scripts/install.ps1")).unwrap();
    let set: Vec<&str> = ps1.lines().map(str::trim).filter(|l| l.starts_with("$UserEntries = ")).collect();
    assert_eq!(set.len(), 2, "{set:?}");
    assert!(set.iter().all(|l| l.starts_with("$UserEntries = @(") && l.ends_with(')')), "{set:?}");
}

/// Also where the git configuration of the developer has a hook that refuses
/// every commit.
#[cfg(unix)]
#[test]
fn timing_takes_a_small_number_of_runs() {
    use crate::common::{isolate, Out, ScratchDir, BIN};
    use std::os::unix::fs::PermissionsExt;
    let scratch = ScratchDir::new("v080", "timing");
    let hook = scratch.write("hooks/pre-commit", "#!/bin/sh\nexit 1\n");
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let config = scratch.write("gitconfig", &format!("[core]\n\thooksPath = \"{}\"\n", scratch.path.join("hooks").display()));
    let mut cmd = std::process::Command::new("python3");
    cmd.arg(workspace_root().join("scripts/timing.py")).args([BIN, "--runs", "3", "--only", "lint example"]);
    isolate(&mut cmd, &scratch.path).env("GIT_CONFIG_GLOBAL", config);
    let out = match cmd.output() {
        Ok(out) => Out::from_output(out),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return, // a machine without Python
        Err(e) => panic!("{e}"),
    };
    assert_eq!(out.code, 0, "{}", out.combined());
    assert!(out.stdout.lines().any(|l| l.starts_with("lint example ")), "{}", out.stdout);
}
