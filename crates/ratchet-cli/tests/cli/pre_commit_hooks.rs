//! `.pre-commit-hooks.yaml`, the hooks of `pre-commit` and `prek`: the two that
//! compile stay as they are, and the two that run the installed `ratchet`
//! answer as it does, or fail with a reason when there is none to rely on.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::common::{isolate, write_executable, Out, TestRepo, BIN};

const SCRIPT: &str = "scripts/pre-commit-installed.sh";

/// The hooks that build Ratchet, which existing configurations name.
const COMPILED: &str = "\
- id: ratchet-check
  name: ratchet check
  description: Evaluate Ratchet artifact and command rules against staged changes (or --ci)
  entry: ratchet-pre-commit check
  args: [--staged]
  language: rust
  pass_filenames: false

- id: ratchet-lint
  name: ratchet lint
  description: Typecheck AI coding-agent guidance and skill files (CLAUDE.md, AGENTS.md, SKILL.md)
  entry: ratchet-pre-commit lint
  language: rust
  pass_filenames: false
";

fn workspace_file(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(rel)
}

/// What `.pre-commit-hooks.yaml` says of the hook `id`, by key.
fn hook(id: &str) -> BTreeMap<String, String> {
    let yaml = fs::read_to_string(workspace_file(".pre-commit-hooks.yaml")).unwrap();
    let entry = yaml.split("- id: ").find(|e| e.lines().next() == Some(id)).unwrap_or_else(|| panic!("no hook {id}"));
    let keys = entry.lines().skip(1).map_while(|l| l.strip_prefix("  ")?.split_once(": "));
    keys.map(|(key, value)| (key.to_owned(), value.to_owned())).collect()
}

/// A repository with one rule, and the hook's clone at version `rev` beside it.
/// `bin` is all of PATH: the tools the script uses, and no `ratchet` yet.
fn repo(tag: &str, rev: &str) -> TestRepo {
    let repo = TestRepo::new("pre-commit-hooks", tag);
    let clone = repo.base.join("clone");
    write_executable(&clone.join(SCRIPT), &fs::read_to_string(workspace_file(SCRIPT)).unwrap());
    let manifest = fs::read_to_string(workspace_file("Cargo.toml")).unwrap();
    let own = format!("\nversion = \"{}\"\n", env!("CARGO_PKG_VERSION"));
    assert!(manifest.contains(&own), "{manifest}");
    fs::write(clone.join("Cargo.toml"), manifest.replace(&own, &format!("\nversion = \"{rev}\"\n"))).unwrap();

    let bin = repo.base.join("bin");
    for tool in ["sh", "sed", "dirname", "git"] {
        let found = std::env::split_paths(&std::env::var_os("PATH").unwrap()).map(|d| d.join(tool)).find(|p| p.is_file());
        let found = found.unwrap_or_else(|| panic!("no {tool}"));
        write_executable(&bin.join(tool), &format!("#!/bin/sh\nexec '{}' \"$@\"\n", found.display()));
    }
    repo.write(
        "AGENTS.md",
        "# Guide\n\n## no-fixme\n\nNever commit a FIXME.\n\n```rule\nwhen: commit\nlevel: enforce\nin: src/**\npattern: FIXME\nok: let a = 1;\nbad: let a = FIXME;\n```\n",
    );
    repo.commit("base");
    repo
}

/// An installed `ratchet` that prints `line` for `--version` and notes the
/// arguments of any other call, one to a line.
fn install_fake(repo: &TestRepo, line: &str) {
    let _ = fs::remove_file(repo.base.join("ran"));
    let text = format!("#!/bin/sh\n[ \"$1\" = --version ] && {{ echo '{line}'; exit; }}\nprintf '%s\\n' \"$@\" > '{}'\n", repo.base.join("ran").display());
    write_executable(&repo.base.join("bin/ratchet"), &text);
}

/// Runs a hook as the framework does: its entry from the clone, in the
/// repository, with the arguments after it.
fn run(repo: &TestRepo, id: &str, args: Option<&[&str]>) -> Out {
    let hook = hook(id);
    let mut words = hook["entry"].split(' ');
    let mut cmd = Command::new(repo.base.join("clone").join(words.next().unwrap()));
    cmd.args(words).current_dir(&repo.dir);
    match args {
        Some(args) => cmd.args(args),
        None => cmd.args(hook.get("args").map(|a| a.trim_matches(['[', ']']))),
    };
    isolate(&mut cmd, &repo.base).env("PATH", repo.base.join("bin"));
    Out::from_output(cmd.output().unwrap())
}

#[test]
fn the_hooks_that_compile_are_unchanged_and_each_has_an_installed_twin() {
    let yaml = fs::read_to_string(workspace_file(".pre-commit-hooks.yaml")).unwrap();
    assert!(yaml.starts_with(COMPILED), "{yaml}");
    for id in ["ratchet-check", "ratchet-lint"] {
        let (compiled, mut twin) = (hook(id), hook(&format!("{id}-installed")));
        // `script` is a file of the clone, started with nothing built or installed.
        assert_eq!(twin["language"], "script");
        assert_eq!(twin["entry"], compiled["entry"].replace("ratchet-pre-commit", SCRIPT));
        for key in ["description", "entry", "language"] {
            twin.insert(key.to_owned(), compiled[key].clone());
        }
        assert_eq!(twin, compiled);
    }
    let mode = fs::metadata(workspace_file(SCRIPT)).unwrap().permissions().mode();
    assert_eq!(mode & 0o111, 0o111, "the frameworks start the script itself");
}

#[test]
fn an_installed_hook_answers_as_ratchet_does() {
    let repo = repo("same", env!("CARGO_PKG_VERSION"));
    symlink(BIN, repo.base.join("bin/ratchet")).unwrap();
    let same = |id: &str, args: Option<&[&str]>, direct: &[&str], code: i32| {
        let (hook, direct) = (run(&repo, id, args), repo.run(direct));
        assert_eq!((hook.code, &hook.stdout, &hook.stderr), (direct.code, &direct.stdout, &direct.stderr));
        assert_eq!(hook.code, code, "{}", hook.combined());
        hook.combined()
    };

    repo.write("src/a.rs", "let a = 1;\n");
    repo.git(&["add", "-A"]);
    same("ratchet-check-installed", None, &["check", "--staged"], 0);
    same("ratchet-lint-installed", None, &["lint"], 0);

    repo.write("src/a.rs", "let a = FIXME;\n");
    repo.git(&["add", "-A"]);
    let found = same("ratchet-check-installed", None, &["check", "--staged"], 1);
    assert!(found.contains("src/a.rs:1"), "{found}");
    same("ratchet-check-installed", Some(&["--staged", "--json"]), &["check", "--staged", "--json"], 1);

    repo.write("AGENTS.md", "## broken\n\n```rule\nwhen: run\n```\n");
    let found = same("ratchet-lint-installed", Some(&["--strict"]), &["lint", "--strict"], 1);
    assert!(found.contains("E001"), "{found}");
}

#[test]
fn an_installed_hook_fails_without_a_ratchet_of_its_version() {
    let repo = repo("refused", "0.10.2");
    let refused = |why: &str| {
        for id in ["ratchet-check-installed", "ratchet-lint-installed"] {
            let out = run(&repo, id, None);
            assert_eq!(out.code, 1, "{why}: {}", out.combined());
            assert!(out.stderr.contains(why) && out.stderr.contains("Nothing was checked"), "{why}: {}", out.stderr);
            assert!(!repo.base.join("ran").exists(), "{why}");
        }
    };
    refused("there is no `ratchet` on PATH");

    for old in ["0.10.1", "0.9.9", "0.2.30", "0.0.0"] {
        install_fake(&repo, &format!("ratchet {old}"));
        refused(&format!("is {old}, and the `rev` of this hook needs 0.10.2 or newer"));
    }
    for other in ["", "3.1.4", "ratchet", "ratchet 1.0", "ratchet 1.0.0-rc.1", "ratchets 1.0.0", "ratchet x.y.z", "a wrench\nratchet 1.0.0"] {
        install_fake(&repo, other);
        refused("does not name a version of Ratchet");
    }
    // More digits than a shell counts with.
    install_fake(&repo, "ratchet 99999999999999999999999.0.0");
    assert_eq!(run(&repo, "ratchet-check-installed", None).code, 1);

    // An older major version, whatever stands after it.
    fs::write(repo.base.join("clone/Cargo.toml"), "version = \"1.2.0\"\n").unwrap();
    install_fake(&repo, "ratchet 0.99.9");
    refused("is 0.99.9, and the `rev` of this hook needs 1.2.0 or newer");

    install_fake(&repo, "ratchet 1.0.0");
    for manifest in [None, Some(""), Some("version = \"new\"\n")] {
        let path = repo.base.join("clone/Cargo.toml");
        match manifest {
            Some(text) => fs::write(path, text).unwrap(),
            None => fs::remove_file(path).unwrap(),
        }
        refused("cannot read the version this hook needs");
    }
}

#[test]
fn an_installed_hook_takes_its_version_and_every_newer_one() {
    let repo = repo("newer", "0.10.2");
    for version in ["0.10.2", "0.10.3", "0.11.0", "1.0.0", "10.9.1"] {
        install_fake(&repo, &format!("ratchet {version}"));
        let out = run(&repo, "ratchet-check-installed", Some(&["--ci", "--base", "a b"]));
        assert_eq!((out.code, out.combined()), (0, String::new()), "{version}");
        assert_eq!(fs::read_to_string(repo.base.join("ran")).unwrap(), "check\n--ci\n--base\na b\n", "{version}");
    }
}
