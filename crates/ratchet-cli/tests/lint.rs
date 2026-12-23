//! `ratchet lint` as a user runs it: the built binary on real directories,
//! inside and outside a git repository.
//!
//! The checks themselves are table-tested in `src/lint.rs` against an
//! in-memory repository; these tests cover what only the binary has: file
//! discovery, path arguments, the filesystem facts behind W103, the two
//! output formats and the exit status.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

const CLAUDE_MD: &str = "# Project\n\n## pnpm-only\nUse pnpm for everything. Never npm, npx or yarn.\n\n```rule\nwhen: run\ndeny: npm *, npx *, yarn *\nsay:  Use pnpm (pnpm add, pnpm dlx).\nok:   pnpm add ms\nbad:  npm install ms\nbad:  sh -c 'npx tsc'\n```\n\n```scenario\nrule: pnpm-only\ntask: Add the ms package.\n```\n";

struct Dir {
    path: PathBuf,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Dir {
    /// A fresh directory under the system temp directory (which is not
    /// inside a git repository).
    fn new(name: &str) -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!("ratchet-lint-{name}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Dir { path }
    }

    /// The same, as a git repository.
    fn repo(name: &str) -> Dir {
        let dir = Dir::new(name);
        dir.git(&["init", "-q", "-b", "main"]);
        dir
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git").arg("-C").arg(&self.path).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn lint(&self, args: &[&str]) -> Out {
        lint_in(&self.path, args)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn lint_in(cwd: &Path, args: &[&str]) -> Out {
    let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
        .arg("lint")
        .args(args)
        .current_dir(cwd)
        // A state directory that does not exist: lint must not need one.
        .env("RATCHET_STATE_DIR", cwd.join("no-such-state"))
        // A report is the same wherever the tests run.
        .env_remove("GITHUB_ACTIONS")
        .output()
        .unwrap();
    Out {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn headlines(out: &Out) -> Vec<&str> {
    out.stdout.lines().filter(|l| l.contains(": error[") || l.contains(": warning[")).collect()
}

#[test]
fn a_clean_repository_exits_zero() {
    let dir = Dir::repo("clean");
    dir.write("CLAUDE.md", CLAUDE_MD);
    let out = dir.lint(&[]);
    assert!(
        out.stdout.starts_with("1 rule, 3 examples run, 0 unchecked claims, 0 stale references, ~")
            && out.stdout.ends_with(" always-loaded tokens.\n"),
        "unexpected stdout: {:?} (stderr: {})",
        out.stdout,
        out.stderr
    );
    assert_eq!((out.code, out.stderr.as_str()), (0, ""));
    assert_eq!(dir.lint(&["--strict"]).code, 0);
    assert!(!dir.path.join("no-such-state").exists(), "lint writes no state");
    assert!(!dir.path.join(".ratchet").exists(), "lint writes nothing into the repository");
}

#[test]
fn every_code_through_the_binary() {
    let dir = Dir::repo("codes");
    dir.write(
        "CLAUDE.md",
        "# Project\n\n## pnpm-only\nUse pnpm.\n\n```rule\nwhen: run\ndeny: npm *, npx *\nok:   pnpm add ms\nok:   npm ls\nbad:  npm install ms\nbad:  yarnpkg add ms\n```\n\n## use-npx-for-tsc\nTypecheck with npx.\n\n```rule\nwhen: run\ndeny: tsc\nok:  npx tsc --noEmit\nbad: tsc\n```\n\n## tests-before-done\nRun the suite.\n\n```rule\nwhen: finish\nrequire: pnpm test\n```\n\n```scenario\nrule: pnpm-only\ntask: Add the ms package.\n```\n\n## Broken\n\n```rule\nwhen: run\ndenny: npm\n```\n\n## Other\nNever commit with --no-verify. See `scripts/release.sh` and `scripts/build.sh`; run `pnpm run lnt` or `make relase`.\n",
    );
    dir.write("AGENTS.md", "## pnpm-only\n\n```rule\nwhen: run\ndeny: npm\nok: pnpm i\nbad: npm i\n```\n");
    dir.write("scripts/build.sh", "echo\n");
    dir.write("package.json", "{\"scripts\":{\"lint\":\"x\",\"build\":\"y\"}}\n");
    dir.write("Makefile", "release:\n\techo\n");

    let out = dir.lint(&[]);
    assert_eq!(
        headlines(&out),
        [
            "CLAUDE.md:6:1: error[E002]: rule `pnpm-only` is already defined at AGENTS.md:3",
            "CLAUDE.md:10:7: error[E004]: `ok` example is caught by `pnpm-only`: npm ls",
            "CLAUDE.md:12:7: error[E003]: `bad` example is not caught by `pnpm-only`: yarnpkg add ms",
            "CLAUDE.md:18:1: warning[W104]: rule `use-npx-for-tsc` has no scenario",
            "CLAUDE.md:21:6: error[E005]: `ok` example of `use-npx-for-tsc` is caught by `pnpm-only` (CLAUDE.md:6): npx tsc --noEmit",
            "CLAUDE.md:28:1: warning[W101]: rule `tests-before-done` has no examples",
            "CLAUDE.md:28:1: warning[W104]: rule `tests-before-done` has no scenario",
            "CLAUDE.md:42:1: error[E001]: unknown key `denny` in a `when: run` rule (valid: id, when, level, say, fix, ok, bad, reason, max_level, on_opaque, fail_closed, locked, deny, pattern, unless, on_branch, use)",
            "CLAUDE.md:46:1: warning[W102]: unchecked claim: \"Never commit with --no-verify.\"",
            "CLAUDE.md:46:37: warning[W103]: `scripts/release.sh` does not exist",
            "CLAUDE.md:46:86: warning[W103]: `pnpm run lnt`: no script `lnt` in package.json",
            "CLAUDE.md:46:104: warning[W103]: `make relase`: no target `relase` in the Makefile",
        ],
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    assert_eq!(out.code, 1);
    // Every diagnostic is followed by its hint line, and the summary is last.
    let lines: Vec<&str> = out.stdout.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.contains(": error[") || line.contains(": warning[") {
            assert!(lines[i + 1].starts_with("  hint: "), "no hint after {line}");
        }
    }
    assert!(out.stdout.contains("  hint: did you mean `deny`?\n"));
    assert!(out.stdout.contains("  hint: did you mean `lint`?\n"));
    assert!(out.stdout.contains("  hint: did you mean `release`?\n"));
    assert!(
        out.stdout.contains("\n\n4 rules, 8 examples run, 1 unchecked claim, 3 stale references, ~")
            && out.stdout.ends_with(" always-loaded tokens.\n"),
        "{}",
        out.stdout
    );
}

#[test]
fn json_and_strict() {
    let dir = Dir::repo("json");
    dir.write("CLAUDE.md", "# Project\n\nNever commit with --no-verify.\n");
    let out = dir.lint(&["--json"]);
    assert_eq!(out.code, 0, "warnings do not fail");
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", out.stdout));
    assert_eq!(value["version"], 1);
    let diags = value["diagnostics"].as_array().unwrap();
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0]["file"], "CLAUDE.md");
    assert_eq!(diags[0]["line"], 3);
    assert_eq!(diags[0]["col"], 1);
    assert_eq!(diags[0]["code"], "W102");
    assert_eq!(diags[0]["severity"], "warning");
    assert_eq!(diags[0]["message"], "unchecked claim: \"Never commit with --no-verify.\"");
    assert_eq!(diags[0]["enforceable"], true);
    assert!(diags[0]["hint"].as_str().unwrap().contains("no-verify"));
    assert_eq!(value["summary"]["files"], 1);
    assert_eq!(value["summary"]["rules"], 0);
    assert_eq!(value["summary"]["examples"], 0);
    assert_eq!(value["summary"]["unchecked_claims"], 1);
    assert_eq!(value["summary"]["enforceable_claims"], 1);
    assert_eq!(value["summary"]["prose_claims"], 0);
    assert_eq!(value["summary"]["stale_references"], 0);
    assert_eq!(value["summary"]["errors"], 0);
    assert_eq!(value["summary"]["warnings"], 1);
    assert!(value["summary"]["always_loaded_tokens"].as_u64().unwrap() > 0);

    let strict = dir.lint(&["--strict"]);
    assert_eq!(strict.code, 1, "--strict: warnings fail");
    assert_eq!(dir.lint(&["--strict", "--json"]).code, 1);

    // The advice marker is the documented way to quiet it.
    dir.write("CLAUDE.md", "<!-- ratchet: advice -->\n# Project\n\nNever commit with --no-verify.\n");
    assert_eq!(dir.lint(&["--strict"]).code, 0);
}

#[test]
fn default_files_are_the_scanned_locations() {
    let dir = Dir::repo("discovery");
    dir.write("CLAUDE.md", "# a\nNever one.\n");
    dir.write("AGENTS.md", "# a\nNever two.\n");
    dir.write("GEMINI.md", "# a\nNever three.\n");
    dir.write(".claude/skills/x/SKILL.md", "# a\nNever four.\n");
    dir.write(".agents/skills/y/deep/SKILL.md", "# a\nNever five.\n");
    dir.write("skills/z/SKILL.md", "# a\nNever six.\n");
    dir.write("sub/CLAUDE.md", "# a\nNever seven.\n");
    // Not scanned: other names, other places.
    dir.write("README.md", "# a\nNever eight.\n");
    dir.write("docs/SKILL.md", "# a\nNever nine.\n");
    dir.write("skills/z/NOTES.md", "# a\nNever ten.\n");

    // Default signal-first output collapses judgment/prose claims.
    let collapsed = dir.lint(&[]);
    assert!(collapsed.stdout.contains("7 judgment claims omitted; pass --all to list."), "{}", collapsed.stdout);

    // `--all` lists every scanned file's prose W102.
    let out = dir.lint(&["--all"]);
    let files: Vec<&str> = headlines(&out).iter().map(|l| l.split(':').next().unwrap()).collect();
    assert_eq!(files, [".agents/skills/y/deep/SKILL.md", ".claude/skills/x/SKILL.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md", "skills/z/SKILL.md", "sub/CLAUDE.md"]);

    // From a subdirectory: the same repository, the same repo-relative paths.
    let sub = lint_in(&dir.path.join("skills/z"), &["--all"]);
    assert_eq!(sub.stdout, out.stdout);
}

#[test]
fn explicit_files_and_directories() {
    let dir = Dir::repo("args");
    dir.write("CLAUDE.md", "# a\nNever one.\n");
    dir.write("docs/guide.md", "# a\nNever two.\n");
    dir.write("pkg/AGENTS.md", "# a\nNever three.\n");
    dir.write("pkg/sub/SKILL.md", "# a\nNever four.\n");
    dir.write("pkg/README.md", "# a\nNever five.\n");
    dir.write("pkg/node_modules/dep/SKILL.md", "# a\nNever six.\n");
    dir.write("pkg/target/SKILL.md", "# a\nNever seven.\n");
    dir.write("pkg/.hidden/SKILL.md", "# a\nNever eight.\n");
    dir.write("pkg/.claude/skills/s/SKILL.md", "# a\nNever nine.\n");

    // A file is linted whatever its name.
    let out = dir.lint(&["--all", "docs/guide.md"]);
    assert_eq!(headlines(&out), ["docs/guide.md:2:1: warning[W102]: unchecked claim: \"Never two.\""]);

    // A directory: the guidance names below it, sorted; not node_modules,
    // target or hidden directories other than .claude and .agents.
    let out = dir.lint(&["--all", "pkg"]);
    let files: Vec<&str> = headlines(&out).iter().map(|l| l.split(':').next().unwrap()).collect();
    assert_eq!(files, ["pkg/.claude/skills/s/SKILL.md", "pkg/AGENTS.md", "pkg/sub/SKILL.md"]);

    // Several arguments, one of them twice: each file once.
    let out = dir.lint(&["--all", "CLAUDE.md", "pkg/AGENTS.md", "./CLAUDE.md", "pkg"]);
    assert_eq!(headlines(&out).len(), 4, "{}", out.stdout);
    assert!(out.stdout.contains("0 rules, 0 examples run, 4 unchecked claims, 0 stale references"), "{}", out.stdout);

    // An absolute path, from another directory: the path as given.
    let elsewhere = Dir::new("elsewhere");
    let absolute = dir.path.join("docs/guide.md");
    let out = lint_in(&elsewhere.path, &["--all", absolute.to_str().unwrap()]);
    assert_eq!(
        headlines(&out),
        [format!(
            "{}:2:1: warning[W102]: unchecked claim: \"Never two.\"",
            absolute.display().to_string().replace('\\', "/")
        )]
    );

    // A path that does not exist is a usage error.
    let out = dir.lint(&["nope.md"]);
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(out.stderr.contains("nope.md") && out.stdout.is_empty(), "{out:?}", out = out.stderr);
    // A file that is not text, named explicitly, too.
    std::fs::write(dir.path.join("bin.md"), [0xff, 0xfe, 0x00]).unwrap();
    assert_eq!(dir.lint(&["bin.md"]).code, 2);
}

#[test]
fn outside_a_git_repository() {
    let dir = Dir::new("norepo");
    // A plain skill folder: no blocks, no repository.
    dir.write("SKILL.md", "---\nname: pdf\ndescription: Always use for PDFs.\n---\n# PDF\n\nAlways run `scripts/fill.py` first. See `scripts/nope.py` and run `make nope`.\n\n## Style\nNever shout.\n");
    dir.write("scripts/fill.py", "print()\n");
    dir.write("nested/skills/a/SKILL.md", "## r\n\n```rule\nwhen: run\ndeny: npm\nok: pnpm i\nbad: yarn\n```\n");
    dir.write("Makefile", "all:\n");

    // Default signal-first output omits prose W102 and prints the omission line.
    let out = dir.lint(&[]);
    assert_eq!(
        headlines(&out),
        ["nested/skills/a/SKILL.md:7:6: error[E003]: `bad` example is not caught by `r`: yarn"],
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    assert!(out.stdout.contains("1 judgment claim omitted; pass --all to list."), "{}", out.stdout);
    assert_eq!(out.code, 1);

    // `--all` shows the prose W102 as well.
    let all = dir.lint(&["--all"]);
    assert_eq!(
        headlines(&all),
        [
            "SKILL.md:7:1: warning[W102]: unchecked claim: \"Always run `scripts/fill.py` first.\"",
            "nested/skills/a/SKILL.md:7:6: error[E003]: `bad` example is not caught by `r`: yarn",
        ],
        "{}\n{}",
        all.stdout,
        all.stderr
    );
    assert_eq!(all.code, 1);
    assert!(all.stdout.ends_with("1 rule, 2 examples run, 1 unchecked claim, 0 stale references.\n"), "no W103 without a repository: {}", all.stdout);

    // An explicit file and an explicit directory work the same way.
    let out = dir.lint(&["--all", "SKILL.md"]);
    assert_eq!((out.code, headlines(&out).len()), (0, 1), "{}", out.stdout);
    let out = dir.lint(&["nested"]);
    assert_eq!((out.code, headlines(&out).len()), (1, 1), "{}", out.stdout);

    // Nothing to lint is not an error.
    let empty = Dir::new("empty");
    let out = empty.lint(&[]);
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout, "0 rules, 0 examples run, 0 unchecked claims, 0 stale references.\n");
    assert!(out.stderr.contains("no guidance files found"), "{}", out.stderr);
}

#[test]
fn stale_references_read_the_real_repository() {
    let dir = Dir::repo("facts");
    dir.write(".gitignore", "local/*.md\n");
    dir.write("local/keep.txt", "\n");
    dir.write("docs/guide.md", "\n");
    dir.write("plugins/a/assets/logo.png", "\n");
    dir.write("assets/icon.png", "\n");
    dir.write("package.json", "{\"scripts\":{\"build\":\"x\"},\"devDependencies\":{\"eslint\":\"1\"}}\n");
    dir.write("packages/web/package.json", "{\"scripts\":{\"dev\":\"x\"}}\n");
    dir.write("packages/web/Makefile", "codegen:\n\techo\n");
    dir.write("Makefile", "build: \n\techo\n");
    dir.write(
        "CLAUDE.md",
        "# P\n\n- `docs/guide.md` exists; `docs/gone.md` does not.\n- `local/notes.md` is ignored by git.\n- The plugin logo is `assets/logo.png`.\n- `pnpm build`, `pnpm dev` (a workspace script), `pnpm eslint .` and `pnpm nope`.\n- `make build` and `make nope`.\n- `../outside/x.md` and `docs/../../x.md` leave the repository.\n",
    );
    dir.write("packages/web/AGENTS.md", "# P\n\n`make codegen`, `make build`, `make nope`, `docs/guide.md`, `docs/gone.md`.\n");
    // A skill meant to be installed elsewhere, and a fixture.
    dir.write("skills/s/SKILL.md", "# P\n\n`docs/gone.md`, `npm run nope`, `make nope`, `references/gone.md`.\n");
    dir.write("skills/s/references/real.md", "\n");
    dir.write("skills/s/evals/fixtures/f/AGENTS.md", "# P\n\n`docs/gone.md` and `make nope`.\n");

    let out = dir.lint(&["CLAUDE.md", "packages", "skills"]);
    assert_eq!(
        headlines(&out),
        [
            "CLAUDE.md:3:28: warning[W103]: `docs/gone.md` does not exist",
            "CLAUDE.md:6:71: warning[W103]: `pnpm nope`: no script `nope` in package.json",
            "CLAUDE.md:7:21: warning[W103]: `make nope`: no target `nope` in the Makefile",
            "packages/web/AGENTS.md:3:32: warning[W103]: `make nope`: no target `nope` in the Makefile",
            "packages/web/AGENTS.md:3:62: warning[W103]: `docs/gone.md` does not exist",
            "skills/s/SKILL.md:3:47: warning[W103]: `references/gone.md` does not exist",
        ],
        "{}\n{}",
        out.stdout,
        out.stderr
    );
    assert_eq!(out.code, 0);

    // A Makefile with a pattern rule cannot be trusted: no target is flagged.
    dir.write("Makefile", "build:\n\techo\n%.o: %.c\n\tcc\n");
    let out = dir.lint(&["CLAUDE.md"]);
    assert!(!out.stdout.contains("make nope"), "{}", out.stdout);
    // Without a package.json no script is flagged.
    std::fs::remove_file(dir.path.join("package.json")).unwrap();
    let out = dir.lint(&["CLAUDE.md"]);
    assert_eq!(headlines(&out), ["CLAUDE.md:3:28: warning[W103]: `docs/gone.md` does not exist"], "{}", out.stdout);
}

#[test]
fn checks_yaml_rules_take_part() {
    let dir = Dir::repo("sidecar");
    dir.write(
        ".ratchet/checks.yaml",
        "ratchet: 1\nchecks:\n  - id: pnpm-only\n    kind: action\n    from: { source: CLAUDE.md, quote: Use pnpm. }\n    level: shadow\n    match: { program: [npm, npx] }\n    message: Use pnpm.\n",
    );
    dir.write(
        "CLAUDE.md",
        "# P\nUse pnpm.\n\n## pnpm-only\n\n```rule\nwhen: run\ndeny: yarn\nok: pnpm i\nbad: yarn\n```\n\n## tsc\n\n```rule\nwhen: run\ndeny: tsc\nok: npx tsc\nbad: tsc\n```\n\n```scenario\nrule: pnpm-only, tsc\ntask: t\n```\n",
    );
    let out = dir.lint(&[]);
    assert_eq!(
        headlines(&out),
        [
            "CLAUDE.md:6:1: error[E002]: rule `pnpm-only` is already defined at .ratchet/checks.yaml",
            "CLAUDE.md:18:5: error[E005]: `ok` example of `tsc` is caught by `pnpm-only` (.ratchet/checks.yaml): npx tsc",
        ],
        "{}\n{}",
        out.stdout,
        out.stderr
    );

    // A checks.yaml that does not parse is `ratchet status`'s to report:
    // lint says so on stderr and still lints the markdown.
    dir.write(".ratchet/checks.yaml", "ratchet: 1\nchecks: [\n");
    let out = dir.lint(&[]);
    assert!(out.stderr.contains("checks.yaml is not read"), "{}", out.stderr);
    assert_eq!(headlines(&out), Vec::<&str>::new(), "{}", out.stdout);
    assert_eq!(out.code, 0);
}

#[test]
fn signal_first_all_flag_and_w105_w106_w107() {
    let dir = Dir::repo("signal-and-new-codes");
    dir.write("pnpm-lock.yaml", "lockfileVersion: 9\n");
    let shared_para = "Always keep error messages clear, actionable, and easy for engineers to diagnose in production logs.";
    dir.write(
        "CLAUDE.md",
        &format!(
            "# Project\n\nAlways use yarn for packages.\nNever commit with --no-verify.\nSee [the architecture guide](docs/missing.md) and @docs/nope.md.\n\n{shared_para}\n"
        ),
    );
    dir.write(
        "AGENTS.md",
        &format!("# Agents\n\nAlways use pnpm for packages.\n\n{shared_para}\n"),
    );

    // Default output shows enforceable W102 + W105 + W106 + W107, and collapses prose W102.
    let out = dir.lint(&[]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("warning[W102]: unchecked claim: \"Never commit with --no-verify.\""), "{}", out.stdout);
    assert!(out.stdout.contains("warning[W105]:"), "expected W105 broken link/include:\n{}", out.stdout);
    assert!(out.stdout.contains("warning[W106]:"), "expected W106 package-manager contradiction:\n{}", out.stdout);
    assert!(out.stdout.contains("warning[W107]:"), "expected W107 duplicate paragraph:\n{}", out.stdout);
    assert!(out.stdout.contains("judgment claim"), "expected collapsed prose summary:\n{}", out.stdout);
    assert!(!out.stdout.contains("error messages clear"), "prose claim should be omitted without --all:\n{}", out.stdout);

    // With `--all`, the prose W102 is shown too.
    let all = dir.lint(&["--all"]);
    assert_eq!(all.code, 0, "{}", all.stderr);
    assert!(all.stdout.contains("error messages clear"), "prose claim should be listed with --all:\n{}", all.stdout);
    assert!(!all.stdout.contains("omitted; pass --all"), "{}", all.stdout);
}

#[test]
fn expanded_w106_toolchains_and_false_positive_guards() {
    let dir = Dir::repo("w106-toolchains");
    dir.write("uv.lock", "version = 1\n");
    dir.write("ruff.toml", "line-length = 100\n");
    dir.write("vitest.config.ts", "export default {};\n");
    dir.write(
        "CLAUDE.md",
        "# Toolchain\n\nAlways use poetry for Python packages.\nPrefer flake8 over ruff.\nAlways use jest for unit tests.\nNever use pip.\nUse `uvicorn` for the server.\n",
    );
    dir.write(
        "AGENTS.md",
        "# Agents\n\nAlways use uv for Python packages.\nAlways use ruff.\nPrefer vitest over jest.\n",
    );
    dir.write("evals/fixtures/sample/CLAUDE.md", "# Fixture\n\nAlways use pipenv and unittest.\n");

    let out = dir.lint(&[]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let w106_lines: Vec<&str> = headlines(&out).into_iter().filter(|l| l.contains("warning[W106]")).collect();
    assert!(w106_lines.iter().any(|l| l.contains("`poetry`") && l.contains("`uv.lock`")), "{w106_lines:?}");
    assert!(w106_lines.iter().any(|l| l.contains("`poetry`") && l.contains("AGENTS.md:3")), "{w106_lines:?}");
    assert!(w106_lines.iter().any(|l| l.contains("`flake8`") && l.contains("`ruff.toml`")), "{w106_lines:?}");
    assert!(w106_lines.iter().any(|l| l.contains("`jest`") && l.contains("`vitest.config.ts`")), "{w106_lines:?}");
    // Zero false positives on negation (`Never use pip`), substring (`uvicorn`), or specimen fixture.
    assert!(!w106_lines.iter().any(|l| l.contains("`pip`") || l.contains("`pipenv`") || l.contains("`unittest`")), "{w106_lines:?}");
}

#[test]
fn e005_fix_command_and_run_vs_finish_through_binary() {
    let dir = Dir::repo("e005-expanded");
    dir.write(
        "CLAUDE.md",
        "\
# Rules

## pnpm-only

```rule
when: run
deny: npm *, npx *
```

## no-raw-tsc

```rule
when: run
deny: tsc *
fix: npx tsc --noEmit
```

## tests-before-done

```rule
when: finish
require: npm test
after: src/**
```
",
    );

    let out = dir.lint(&[]);
    assert_eq!(out.code, 1, "E005 must exit 1:\n{}", out.stdout);
    let e005_lines: Vec<&str> = headlines(&out).into_iter().filter(|l| l.contains("error[E005]")).collect();
    assert_eq!(e005_lines.len(), 2, "{e005_lines:?}");
    assert!(
        e005_lines.iter().any(|l| l.contains("`fix` command of `no-raw-tsc` is caught by `pnpm-only`")),
        "{e005_lines:?}"
    );
    assert!(
        e005_lines.iter().any(|l| l.contains("required command of `tests-before-done` is denied by `pnpm-only`")),
        "{e005_lines:?}"
    );
}

#[test]
fn deterministic_vs_prose_split_text_and_json() {
    let dir = Dir::repo("claim-split");
    dir.write(
        "CLAUDE.md",
        "# Project\n\nNever commit with --no-verify.\nNever invent undocumented APIs.\nAlways keep error messages actionable.\n",
    );

    let out = dir.lint(&[]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(
        out.stdout.contains("Claim split: 1 enforceable (deterministic hooks), 2 prose/judgment (keep as prose; eval with `ratchet test --models`)."),
        "{}",
        out.stdout
    );

    let all = dir.lint(&["--all"]);
    assert_eq!(all.code, 0, "{}", all.stderr);
    assert!(
        all.stdout.contains("Claim split: 1 enforceable (deterministic hooks), 2 prose/judgment (keep as prose; eval with `ratchet test --models`)."),
        "{}",
        all.stdout
    );

    let json_out = dir.lint(&["--json"]);
    assert_eq!(json_out.code, 0, "{}", json_out.stderr);
    let v: serde_json::Value = serde_json::from_str(&json_out.stdout).unwrap();
    assert_eq!(v["summary"]["unchecked_claims"], 3);
    assert_eq!(v["summary"]["enforceable_claims"], 1);
    assert_eq!(v["summary"]["prose_claims"], 2);
}

/// A rule that one other block contradicts.
const NO_YARN_PUBLISH: &str = "```rule\nid: no-yarn-publish\nwhen: run\ndeny: yarn publish\nok: npm publish --dry-run\nbad: yarn publish\n```\n";

/// One claim whose block would fail lint used to cancel every insertion
/// in its file, and `--fix --rules` said there was nothing to do.
#[test]
fn fix_rules_writes_the_blocks_that_pass_and_names_the_one_it_skips() {
    let dir = Dir::repo("fix-rules-skip");
    dir.write(
        "CLAUDE.md",
        &format!("# App\n\n## Git\n\nNever commit with --no-verify.\n\n## Release\n\nNever run `npm publish`.\n\n## Yarn\n\n{NO_YARN_PUBLISH}"),
    );
    let json = dir.lint(&["--fix", "--rules", "--dry-run", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&json.stdout).unwrap();
    assert_eq!(v["rule_fixes"]["rules_inserted"], 1, "{}", json.stdout);
    assert_eq!(v["rule_fixes"]["skipped"][0]["id"], "no-npm-publish", "{}", json.stdout);
    assert_eq!(v["rule_fixes"]["skipped"][0]["file"], "CLAUDE.md", "{}", json.stdout);
    assert_eq!(v["rule_fixes"]["skipped"][0]["line"], 9, "{}", json.stdout);
    assert!(v["rule_fixes"]["skipped"][0]["reason"].as_str().unwrap().starts_with("error[E005]: "), "{}", json.stdout);

    let out = dir.lint(&["--fix", "--rules"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.starts_with("Inserted 1 rule block across 1 file:\n  CLAUDE.md:5: inserted rule `no-verify`\n\n"), "{}", out.stdout);
    assert!(
        out.stdout.contains(
            "Skipped 1 rule block:\n  CLAUDE.md:9: rule `no-npm-publish`: error[E005]: `ok` example of `no-yarn-publish` is caught by `no-npm-publish`"
        ),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("No automatic fixes"), "{}", out.stdout);
    let md = std::fs::read_to_string(dir.path.join("CLAUDE.md")).unwrap();
    assert!(md.contains("id: no-verify\n") && !md.contains("id: no-npm-publish"), "{md}");
    assert_eq!(dir.lint(&[]).code, 0);
}

/// Each file was re-linted alone, so a block that conflicts with a rule of
/// another file was written and the repository then failed lint.
#[test]
fn fix_rules_does_not_write_a_block_that_conflicts_with_another_file() {
    let dir = Dir::repo("fix-rules-cross");
    dir.write("CLAUDE.md", "# App\n\n## Git\n\nNever commit with --no-verify.\n\n## Release\n\nNever run `npm publish`.\n");
    dir.write("AGENTS.md", &format!("# Agents\n\n## Yarn\n\n{NO_YARN_PUBLISH}"));
    let out = dir.lint(&["--fix", "--rules"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("  CLAUDE.md:5: inserted rule `no-verify`\n"), "{}", out.stdout);
    assert!(out.stdout.contains("  CLAUDE.md:9: rule `no-npm-publish`: error[E005]: "), "{}", out.stdout);
    let after = dir.lint(&[]);
    assert_eq!(after.code, 0, "{}", after.stdout);
    assert!(!after.stdout.contains("error["), "{}", after.stdout);
}

/// Two skills with the same claim each got a `no-npm-publish` block, and
/// lint then failed with E002, as did every command that loads the plan.
#[test]
fn fix_rules_gives_each_block_an_id_no_other_file_of_the_repository_has() {
    let dir = Dir::repo("fix-rules-ids");
    let skill = |name: &str, claim: &str| format!("---\nname: {name}\ndescription: Cut a {name}.\n---\n\n# {name}\n\n{claim}\n");
    dir.write(".claude/skills/release/SKILL.md", &skill("release", "Never run `npm publish` by hand."));
    dir.write(".claude/skills/deploy/SKILL.md", &skill("deploy", "Never run `npm publish` from this skill."));
    dir.write(
        "AGENTS.md",
        "# Agents\n\n## no-verify\n\nNever commit with --no-verify.\n\n```rule\nwhen: run\ndeny: git commit --no-verify\nok: git commit -m x\nbad: git commit --no-verify\n```\n",
    );
    dir.write(".claude/skills/hooks/SKILL.md", &skill("hooks", "Never commit with --no-verify."));
    // Naming one file still sees the ids of the others.
    let named = dir.lint(&["--fix", "--rules", "--dry-run", ".claude/skills/hooks/SKILL.md"]);
    assert!(named.stdout.contains("rule `no-verify-2`"), "{}", named.stdout);

    let out = dir.lint(&["--fix", "--rules"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    let read = |rel: &str| std::fs::read_to_string(dir.path.join(rel)).unwrap();
    assert!(read(".claude/skills/deploy/SKILL.md").contains("id: no-npm-publish\n"), "{}", out.stdout);
    assert!(read(".claude/skills/release/SKILL.md").contains("id: no-npm-publish-2\n"), "{}", out.stdout);
    assert!(read(".claude/skills/hooks/SKILL.md").contains("id: no-verify-2\n"), "{}", out.stdout);
    let after = dir.lint(&[]);
    assert_eq!(after.code, 0, "{}", after.stdout);
    assert!(!after.stdout.contains("E002"), "{}", after.stdout);
}
