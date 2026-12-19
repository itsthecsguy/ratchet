//! False positives found by running `ratchet lint` over public guidance
//! files (`scripts/corpus.sh`), each reduced to the smallest repository
//! that shows it, next to a reference of the same shape that is stale.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

struct Dir {
    path: PathBuf,
}

impl Dir {
    fn repo(name: &str) -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "ratchet-v020-precision-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let dir = Dir { path };
        let out = Command::new("git").arg("-C").arg(&dir.path).args(["init", "-q", "-b", "main"]).output().unwrap();
        assert!(out.status.success(), "git init: {}", String::from_utf8_lossy(&out.stderr));
        dir
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// The W103 messages of `ratchet lint .`.
    fn stale(&self) -> Vec<String> {
        stale_in(&self.path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn stale_in(cwd: &Path) -> Vec<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
        .args(["lint", "--json", "."])
        .current_dir(cwd)
        .env("RATCHET_STATE_DIR", cwd.join("no-such-state"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON ({e}): {stdout:?} {:?}", String::from_utf8_lossy(&out.stderr)));
    json["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "W103")
        .map(|d| d["message"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_directory_ignored_by_a_directory_pattern_is_not_stale() {
    let dir = Dir::repo("ignored-dir");
    dir.write(".gitignore", ".kb/workspace/\n/src/data/\n");
    dir.write(".kb/config.toml", "");
    dir.write("src/lib/main.ts", "");
    dir.write(
        "AGENTS.md",
        "# Notes\n\n\
         - Documents are materialized to `.kb/workspace/` for editing.\n\
         - Do not edit the `src/data/` exports directly.\n\
         - Shared helpers are in `src/helpers/`.\n",
    );
    assert_eq!(dir.stale(), ["`src/helpers/` does not exist"]);
}

#[test]
fn a_path_pattern_is_not_a_file() {
    let dir = Dir::repo("pattern");
    dir.write("docs/Chap01/1.1.md", "");
    dir.write("logs/2026-01-01.md", "");
    dir.write(
        "AGENTS.md",
        "# Layout\n\n\
         - `docs/ChapXX/XX.Y.md`: exercises of section XX.Y.\n\
         - `docs/ChapXX/Problems/XX-Z.md`: end-of-chapter problems.\n\
         - `logs/YYYY-MM-DD.md`: one file a day.\n\
         - `docs/Chap02/2.1.md`: the next section.\n",
    );
    assert_eq!(dir.stale(), ["`docs/Chap02/2.1.md` does not exist"]);
}

#[test]
fn a_file_the_skills_own_script_writes_is_not_stale() {
    let dir = Dir::repo("skill-output");
    dir.write("assets/logo.png", "");
    dir.write(
        "scripts/make_assets.py",
        "man_path = work / \"assets\" / \"manifest.json\"\nout = work / \"assets\" / \"comments\"\n",
    );
    dir.write(
        "SKILL.md",
        "---\nname: deck\ndescription: Builds a slide deck from an outline.\n---\n\n# Deck\n\n\
         - When a picture fails, `assets/manifest.json` records the error.\n\
         - Fetched comments are archived under `assets/comments/`.\n\
         - Then read `assets/outline.json` and `scripts/render.py`.\n",
    );
    assert_eq!(dir.stale(), ["`assets/outline.json` does not exist", "`scripts/render.py` does not exist"]);
}

#[test]
fn a_script_naming_a_missing_script_or_page_does_not_vouch_for_it() {
    let dir = Dir::repo("skill-own-files");
    dir.write("references/layout.md", "");
    dir.write(
        "scripts/build.py",
        "# See charts.md for the rules.\nimport subprocess\nsubprocess.run([\"python\", \"scripts/verify.py\"])\n\
         open(\"work/notes/summary.md\", \"w\")\n",
    );
    dir.write(
        "SKILL.md",
        "---\nname: deck\ndescription: Builds a slide deck from an outline.\n---\n\n# Deck\n\n\
         - Read `references/charts.md` first.\n\
         - Then run `scripts/verify.py`.\n\
         - The run leaves `work/notes/summary.md` behind.\n",
    );
    // `references/` and `scripts/` are there and the files are not: stale.
    // `work/notes/` is not there either: the script makes it.
    assert_eq!(dir.stale(), ["`references/charts.md` does not exist", "`scripts/verify.py` does not exist"]);
}

#[test]
fn a_longer_name_in_the_script_does_not_vouch_for_a_shorter_one() {
    let dir = Dir::repo("skill-output-names");
    dir.write("assets/logo.png", "");
    // `tsconfig.json` ends in `config.json`; `old-reports/` ends in `reports/`.
    dir.write("scripts/build.py", "cfg = root / \"tsconfig.json\"\nout = \"assets/old-reports/\"\n");
    dir.write(
        "SKILL.md",
        "---\nname: deck\ndescription: Builds a slide deck from an outline.\n---\n\n# Deck\n\n\
         - Settings are read from `assets/config.json`.\n\
         - Reports land in `assets/reports/`.\n",
    );
    assert_eq!(dir.stale(), ["`assets/config.json` does not exist", "`assets/reports/` does not exist"]);
}

#[test]
fn a_variable_the_build_files_set_is_not_an_env_var() {
    let dir = Dir::repo("build-var");
    dir.write(".env.example", "ACME_API_KEY=\nACME_BASE_URL=\n");
    dir.write("Makefile", "GO_VERSION ?= 1.24\n\nbuild:\n\tgo build ./...\n");
    dir.write(".github/workflows/ci.yml", "env:\n  NODE_MAJOR: 22\n");
    dir.write(
        "AGENTS.md",
        "# Versions\n\n\
         - `GO_VERSION=<major.minor>` style values should use the latest minor.\n\
         - `NODE_MAJOR=22` is what CI installs.\n\
         - Set `ACME_SECRET_KEY=...` in your `.env` before running.\n",
    );
    assert_eq!(dir.stale(), ["env var `ACME_SECRET_KEY` is not declared in `.env.example`"]);
}

#[test]
fn a_line_about_another_repository_is_not_checked_against_this_one() {
    let dir = Dir::repo("other-repo");
    dir.write("package.json", "{ \"scripts\": { \"build\": \"tsc\" } }\n");
    dir.write("scripts/release.ts", "");
    dir.write(
        "AGENTS.md",
        "# Catalog\n\n\
         - When a tool lands, run `npm run build:catalog` in the website repo (`scripts/build-catalog.ts`).\n\
         - After that, run `npm run build:docs` here (`scripts/build-docs.ts`).\n",
    );
    assert_eq!(dir.stale(), ["`npm run build:docs`: no script `build:docs` in package.json", "`scripts/build-docs.ts` does not exist"]);
}

fn lint(cwd: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
        .arg("lint")
        .args(args)
        .current_dir(cwd)
        .env("RATCHET_STATE_DIR", cwd.join("no-such-state"))
        .env("NO_COLOR", "1")
        // A report is the same wherever the tests run.
        .env_remove("GITHUB_ACTIONS")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// 29 of the 80 corpus repositories are a skill with its `SKILL.md` at the
/// top; `ratchet lint` there said "no guidance files found".
#[test]
fn a_repository_that_is_a_skill_is_linted_without_a_path() {
    let dir = Dir::repo("root-skill");
    dir.write("scripts/run.py", "print('ok')\n");
    dir.write(
        "SKILL.md",
        "---\nname: deck\ndescription: Builds a slide deck from an outline.\n---\n\n# Deck\n\nRun `scripts/render.py` first.\n",
    );
    let (code, stdout, stderr) = lint(&dir.path, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("SKILL.md:8:6: warning[W103]: `scripts/render.py` does not exist"), "{stdout}");
    assert!(stderr.contains("linting the 1 guidance file found in this repository"), "{stderr}");
    assert!(!stderr.contains("no guidance files found"), "{stderr}");
    // The same findings as naming the directory.
    assert_eq!(lint(&dir.path, &["."]).1, stdout);

    // A repository with guidance where hooks read it is linted as before:
    // the files of the plan, without the note.
    dir.write("AGENTS.md", "# Notes\n\nKeep changes small.\n");
    let (code, stdout, stderr) = lint(&dir.path, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(!stdout.contains("W103") && !stderr.contains("linting the"), "{stdout}{stderr}");
}

/// `src/main.rs:42`, `docs/setup.md#install` and
/// `tests/test_x.py::test_y` name a file with a line, an anchor or a test
/// in it. The span was skipped whole, so a stale one was never reported.
#[test]
fn a_path_with_a_line_an_anchor_or_a_test_after_it_is_checked() {
    let dir = Dir::repo("suffix");
    dir.write("src/main.rs", "fn main() {}\n");
    dir.write("docs/a.md", "# A\n");
    dir.write("tests/t.py", "def test_y(): pass\n");
    dir.write(
        "AGENTS.md",
        "# A\n\n## Map\n\n\
         - Entry: `src/gone.rs:42`.\n\
         - Setup: `docs/gone.md#install`.\n\
         - Test: `tests/test_gone.py::test_x`.\n\
         - Plain: `src/gone.rs`.\n\
         - Here: `src/main.rs:42`, `src/main.rs:10:5`, `src/main.rs:10-20`, `src/main.rs#L10-L20`, `docs/a.md#top`, `tests/t.py::test_y[1-2]`.\n\
         - The `parse` function is in `src/main.rs:1`.\n\
         - Not paths: `localhost:3000`, `std::io::Read`, `owner/repo#12`, `HEAD:src/gone.rs`.\n",
    );
    let (_, stdout, stderr) = lint(&dir.path, &["AGENTS.md"]);
    let w103: Vec<&str> = stdout.lines().filter(|l| l.contains("[W103]")).collect();
    assert_eq!(
        w103,
        [
            "AGENTS.md:5:11: warning[W103]: `src/gone.rs` does not exist",
            "AGENTS.md:6:11: warning[W103]: `docs/gone.md` does not exist",
            "AGENTS.md:7:10: warning[W103]: `tests/test_gone.py` does not exist",
            "AGENTS.md:8:11: warning[W103]: `src/gone.rs` does not exist",
        ],
        "{stdout}{stderr}"
    );
}

/// Report-writing and scaffolding skills name the files they tell the
/// reader to make: "Write the final report to `reports/week-42.md`",
/// "Copy `a` to `b`", a list under "Create the following files:". Only the
/// three words before a path were read, so these were reported as stale.
#[test]
fn a_file_the_reader_is_told_to_write_copy_or_create_is_not_stale() {
    let dir = Dir::repo("told-to-create");
    dir.write(".claude/skills/weekly/templates/base.md", "# Base\n");
    dir.write("docs/index.md", "# Docs\n");
    dir.write("reports/.gitkeep", "");
    dir.write("src/old.rs", "\n");
    dir.write("tests/existing.test.ts", "\n");
    dir.write("scripts/ok.sh", "\n");
    dir.write(
        ".claude/skills/weekly/SKILL.md",
        "---\nname: weekly\ndescription: Write the weekly status report.\n---\n\n# Weekly report\n\n\
         1. Copy `templates/base.md` to `docs/week-42.md`.\n\
         2. Write the final report to `reports/week-42.md`.\n\
         3. Save the chart as `reports/chart.png`.\n\
         4. Rename `src/old.rs` to `src/new.rs`.\n\
         5. Store the raw numbers in `reports/raw.json`.\n\
         6. Results are saved to `reports/weekly.md`.\n\n\
         Create the following files:\n\n\
         - `src/billing.rs` with the public API\n\
         - `tests/billing.test.ts` with one failing test\n\n\
         Then check these:\n\n\
         - Copy `templates/gone.md` to `docs/week-43.md`.\n\
         - Run `scripts/gone.sh`.\n\
         - We store the numbers. They go to `reports/gone.md`.\n\
         - Write unit tests in `tests/unit/`.\n",
    );
    let (_, stdout, stderr) = lint(&dir.path, &["."]);
    let w103: Vec<&str> = stdout.lines().filter(|l| l.contains("[W103]")).collect();
    assert_eq!(
        w103,
        [
            ".claude/skills/weekly/SKILL.md:22:9: warning[W103]: `templates/gone.md` does not exist",
            ".claude/skills/weekly/SKILL.md:23:8: warning[W103]: `scripts/gone.sh` does not exist",
            ".claude/skills/weekly/SKILL.md:24:37: warning[W103]: `reports/gone.md` does not exist",
            ".claude/skills/weekly/SKILL.md:25:24: warning[W103]: `tests/unit/` does not exist",
        ],
        "{stdout}{stderr}"
    );
}
