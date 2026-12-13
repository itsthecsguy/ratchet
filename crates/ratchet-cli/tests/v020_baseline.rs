//! `ratchet baseline`: record today's warnings, fail only on new ones, and
//! let `ratchet check --ci` see a baseline that grew.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

struct Dir {
    path: PathBuf,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Dir {
    fn repo(name: &str) -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "ratchet-v020-baseline-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let dir = Dir { path };
        dir.git(&["init", "-q", "-b", "main"]);
        dir.git(&["config", "user.email", "t@example.com"]);
        dir.git(&["config", "user.name", "T"]);
        dir.git(&["config", "commit.gpgsign", "false"]);
        dir
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git").arg("-C").arg(&self.path).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn commit(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.path.join(rel)).unwrap()
    }

    fn ratchet(&self, args: &[&str]) -> Out {
        let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
            .args(args)
            .current_dir(&self.path)
            .env("RATCHET_STATE_DIR", self.path.join("no-such-state"))
            .env("NO_COLOR", "1")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("GITHUB_BASE_REF")
            .output()
            .unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

const BASELINE: &str = ".ratchet/lint-baseline.json";

const GUIDANCE: &str = "# Rules\n\n\
- Never force push to main.\n\
- The parser lives in `src/parser/old.rs`.\n\
- Reviews must be kind.\n";

fn repo(name: &str) -> Dir {
    let dir = Dir::repo(name);
    dir.write("src/parser/new.rs", "");
    dir.write("AGENTS.md", GUIDANCE);
    dir
}

#[test]
fn recorded_warnings_stop_failing_and_new_ones_still_fail() {
    let dir = repo("record");
    let before = dir.ratchet(&["lint", "--strict"]);
    assert_eq!(before.code, 1, "{}", before.stdout);

    let out = dir.ratchet(&["baseline"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.starts_with("Recorded 3 warnings in .ratchet/lint-baseline.json. Commit this file.\n"), "{}", out.stdout);
    let file = dir.read(BASELINE);
    assert_eq!(
        file,
        "{\n  \"version\": 1,\n  \"entries\": [\n    \
         {\"file\":\"AGENTS.md\",\"code\":\"W102\",\"message\":\"unchecked claim: \\\"Never force push to main.\\\"\"},\n    \
         {\"file\":\"AGENTS.md\",\"code\":\"W102\",\"message\":\"unchecked claim: \\\"Reviews must be kind.\\\"\"},\n    \
         {\"file\":\"AGENTS.md\",\"code\":\"W103\",\"message\":\"`src/parser/old.rs` does not exist\"}\n  ]\n}\n"
    );

    let after = dir.ratchet(&["lint", "--strict"]);
    assert_eq!(after.code, 0, "{}", after.stdout);
    assert!(!after.stdout.contains("warning["), "{}", after.stdout);
    assert!(after.stdout.contains("3 known warnings in .ratchet/lint-baseline.json not shown; pass --no-baseline to list."), "{}", after.stdout);
    assert!(after.stdout.contains("\n0 rules, 0 examples run, 0 unchecked claims, 0 stale references, "), "{}", after.stdout);

    // Lines move; the entries are not positions.
    dir.write("AGENTS.md", &GUIDANCE.replace("# Rules\n", "# Rules\n\nThis file is for coding agents.\n\nIt is short on purpose.\n"));
    assert_eq!(dir.ratchet(&["lint", "--strict"]).code, 0);

    // A warning that is not recorded is reported, alone.
    dir.write("AGENTS.md", &format!("{GUIDANCE}- Fixtures are in `src/parser/fixtures/`.\n"));
    let new = dir.ratchet(&["lint", "--strict"]);
    assert_eq!(new.code, 1, "{}", new.stdout);
    assert_eq!(new.stdout.matches("warning[").count(), 1, "{}", new.stdout);
    assert!(new.stdout.contains("AGENTS.md:6:20: warning[W103]: `src/parser/fixtures/` does not exist"), "{}", new.stdout);

    // The whole list is one flag away, and the JSON says what was held back.
    let all = dir.ratchet(&["lint", "--all", "--no-baseline"]);
    assert_eq!(all.stdout.matches("warning[").count(), 4, "{}", all.stdout);
    let json: serde_json::Value = serde_json::from_str(&dir.ratchet(&["lint", "--json"]).stdout).unwrap();
    assert_eq!(json["diagnostics"].as_array().unwrap().len(), 1);
    assert_eq!(json["summary"]["baselined"], 3);
    assert_eq!(json["summary"]["warnings"], 1);
    assert_eq!(json["baseline"]["suppressed"], 3);
    assert_eq!(json["baseline"]["file"], BASELINE);
}

#[test]
fn a_fixed_warning_is_reported_and_pruned_and_pruning_never_adds() {
    let dir = repo("prune");
    assert_eq!(dir.ratchet(&["baseline"]).code, 0);

    // Fix the stale path, and add a new stale one.
    dir.write("AGENTS.md", &GUIDANCE.replace("old.rs", "new.rs").replace("# Rules\n", "# Rules\n\nSee `src/lexer/mod.rs`.\n"));
    dir.write("src/lexer/README", "");
    let out = dir.ratchet(&["lint"]);
    assert_eq!(out.code, 0, "{}", out.stdout);
    assert!(out.stdout.contains("Fixed: 1 warning in .ratchet/lint-baseline.json no longer fires; run `ratchet baseline --prune` to drop it."), "{}", out.stdout);

    let out = dir.ratchet(&["baseline", "--prune"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("Updated .ratchet/lint-baseline.json: 2 warnings recorded (0 added, 1 removed)."), "{}", out.stdout);
    assert!(out.stdout.contains("1 new warning is not recorded: --prune only removes."), "{}", out.stdout);
    let file = dir.read(BASELINE);
    assert!(!file.contains("old.rs") && !file.contains("lexer"), "{file}");
    assert_eq!(dir.ratchet(&["lint", "--strict"]).code, 1, "the new warning still fails");

    // Without --prune the new warning is recorded, with the reason given.
    let out = dir.ratchet(&["baseline", "--reason", "the lexer moves next week"]);
    assert!(out.stdout.contains("(1 added, 0 removed)"), "{}", out.stdout);
    assert!(dir.read(BASELINE).contains("\"reason\":\"the lexer moves next week\""), "{}", dir.read(BASELINE));
    assert_eq!(dir.ratchet(&["lint", "--strict"]).code, 0);
    assert!(dir.ratchet(&["baseline"]).stdout.contains("is up to date: 3 warnings recorded."));

    // Everything fixed: the file goes away.
    dir.write("AGENTS.md", "# Rules\n\nKeep changes small.\n");
    let out = dir.ratchet(&["baseline", "--prune"]);
    assert!(out.stdout.contains("Every recorded warning is fixed; removed .ratchet/lint-baseline.json."), "{}", out.stdout);
    assert!(!dir.path.join(BASELINE).exists());
    assert!(dir.ratchet(&["baseline"]).stdout.contains("No warnings to record"));
}

#[test]
fn errors_are_never_recorded_and_a_broken_baseline_is_an_error() {
    let dir = repo("errors");
    dir.write("AGENTS.md", &format!("{GUIDANCE}\n```rule\nwhen: run\ndeny: rm -rf *\nbogus: 1\n```\n"));
    let out = dir.ratchet(&["baseline"]);
    assert!(out.stdout.contains("1 error is not recorded: a baseline holds warnings only."), "{}", out.stdout);
    assert!(!dir.read(BASELINE).contains("E001"));
    let out = dir.ratchet(&["lint"]);
    assert_eq!(out.code, 1, "{}", out.stdout);
    assert!(out.stdout.contains("error[E001]"), "{}", out.stdout);

    dir.write(BASELINE, "{ not json");
    let out = dir.ratchet(&["lint"]);
    assert_eq!(out.code, 2, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("lint-baseline.json"), "{}", out.stderr);
    // `--no-baseline` does not read it.
    assert_eq!(dir.ratchet(&["lint", "--no-baseline"]).code, 1);
}

#[test]
fn check_ci_reports_a_baseline_that_grew() {
    let dir = repo("ci");
    dir.commit("guidance");

    // Adopting a baseline is shown for review and passes.
    assert_eq!(dir.ratchet(&["baseline"]).code, 0);
    dir.commit("baseline");
    let out = dir.ratchet(&["check", "--ci", "--base", "HEAD~1"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("no-weaken: lint baseline is added, recording 3 warnings (for human review)"), "{}", out.stdout);

    // Recording a new warning instead of fixing it fails.
    dir.write("AGENTS.md", &format!("{GUIDANCE}- Fixtures are in `src/parser/fixtures/`.\n"));
    assert_eq!(dir.ratchet(&["baseline"]).code, 0);
    dir.commit("hide a warning");
    let out = dir.ratchet(&["check", "--ci", "--base", "HEAD~1"]);
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(
        out.stdout.contains("no-weaken: lint baseline records a new W103 in AGENTS.md: `src/parser/fixtures/` does not exist without a recorded reason"),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("1 undeclared weakening"), "{}", out.stdout);
    let json: serde_json::Value = serde_json::from_str(&dir.ratchet(&["check", "--ci", "--base", "HEAD~1", "--json"]).stdout).unwrap();
    assert_eq!(json["summary"]["undeclared_weakenings"], 1);
    assert_eq!(json["weakenings"][0]["file"], BASELINE);
    assert_eq!(json["weakenings"][0]["declared"], false);

    // With a reason it is declared, and passes.
    dir.git(&["reset", "-q", "--hard", "HEAD~1"]);
    dir.write("AGENTS.md", &format!("{GUIDANCE}- Fixtures are in `src/parser/fixtures/`.\n"));
    assert_eq!(dir.ratchet(&["baseline", "--reason", "fixtures land in the next change"]).code, 0);
    dir.commit("record with a reason");
    let out = dir.ratchet(&["check", "--ci", "--base", "HEAD~1"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("(reason: fixtures land in the next change) (for human review)"), "{}", out.stdout);

    // A baseline that shrank says nothing.
    dir.write("AGENTS.md", "# Rules\n\nKeep changes small.\n");
    assert_eq!(dir.ratchet(&["baseline", "--prune"]).code, 0);
    dir.commit("fix everything");
    let out = dir.ratchet(&["check", "--ci", "--base", "HEAD~1"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(!out.stdout.contains("no-weaken"), "{}", out.stdout);
}

#[test]
fn a_recorded_claim_can_still_become_a_rule() {
    let dir = repo("fix");
    assert_eq!(dir.ratchet(&["baseline"]).code, 0);

    // The claim is held back from the report, and the way to a rule is not.
    let quiet = dir.ratchet(&["lint"]);
    assert!(quiet.stdout.contains("3 known warnings in .ratchet/lint-baseline.json not shown"), "{}", quiet.stdout);
    assert!(quiet.stdout.contains("1 of them can become a rule: run `ratchet lint --fix --rules --dry-run`."), "{}", quiet.stdout);
    assert!(!quiet.stdout.contains("Never force push"), "{}", quiet.stdout);

    let preview = dir.ratchet(&["lint", "--fix", "--rules", "--dry-run"]);
    // The preview shows the block it would write, and its next step is
    // to write it, not to preview it again.
    assert!(preview.stdout.contains("\n  AGENTS.md:3: rule `no-force-push`\n      ```rule\n"), "{}", preview.stdout);
    assert!(preview.stdout.contains("\n      bad: git push --force origin main\n"), "{}", preview.stdout);
    assert!(preview.stdout.contains("1 of them can become a rule: run `ratchet lint --fix --rules`."), "{}", preview.stdout);
    assert!(!preview.stdout.contains("--dry-run`"), "{}", preview.stdout);
    assert!(!dir.read("AGENTS.md").contains("```rule"));

    let fixed = dir.ratchet(&["lint", "--fix", "--rules"]);
    assert_eq!(fixed.code, 0, "{}{}", fixed.stdout, fixed.stderr);
    assert!(dir.read("AGENTS.md").contains("```rule"), "{}", fixed.stdout);
    // The report after the fix is the one `ratchet lint` prints. The section
    // has a rule now, so neither of its two claims is unchecked; the stale
    // path is still recorded.
    assert!(fixed.stdout.contains("1 known warning in .ratchet/lint-baseline.json not shown"), "{}", fixed.stdout);
    assert!(fixed.stdout.contains("Fixed: 2 warnings in .ratchet/lint-baseline.json no longer fire"), "{}", fixed.stdout);
}

#[test]
fn fewer_repeated_paragraphs_is_not_a_new_warning() {
    let dir = Dir::repo("duplicates");
    let first = "Run the whole test suite before you say a task is finished, and read the output.";
    let second = "Keep every change small enough that one person can review it in one sitting.";
    dir.write("AGENTS.md", &format!("# Working here\n\n{first}\n\n{second}\n"));
    dir.write("CLAUDE.md", &format!("# Working here\n\n{first}\n\n{second}\n"));
    let before = dir.ratchet(&["lint", "--strict"]);
    assert_eq!(before.code, 1, "{}", before.stdout);
    assert!(before.stdout.contains("2 instruction paragraphs repeat AGENTS.md"), "{}", before.stdout);
    assert_eq!(dir.ratchet(&["baseline"]).code, 0);
    assert!(dir.read(BASELINE).contains("\"code\":\"W107\",\"message\":\"repeats AGENTS.md\""), "{}", dir.read(BASELINE));

    // One of the two copies goes: the message changes shape, the entry holds.
    dir.write("CLAUDE.md", &format!("# Working here\n\n{first}\n"));
    let after = dir.ratchet(&["lint", "--strict"]);
    assert_eq!(after.code, 0, "{}", after.stdout);
    assert!(!after.stdout.contains("Fixed:"), "{}", after.stdout);
}

/// One warning of every code, as `.ratchet/lint-baseline.json` records it.
///
/// A committed baseline holds these messages. Reword one and every warning
/// of that code a repository has recorded is new again, and its `lint
/// --strict` in CI fails on an upgrade. A change here is a change to a file
/// format: keep matching what older versions wrote.
#[test]
fn the_recorded_form_of_every_warning_code_is_pinned() {
    let dir = repo_of_every_warning();
    let recorded = dir.ratchet(&["baseline"]);
    assert_eq!(recorded.code, 0, "{}{}", recorded.stdout, recorded.stderr);
    let want = r#"{
  "version": 1,
  "entries": [
    {"file":".agents/skills/release/SKILL.md","code":"W113","message":"skill `release` has another version"},
    {"file":".claude/rules/ruby.md","code":"W108","message":"frontmatter `paths` pattern `lib/**/*.rb` matches 0 files in this repository"},
    {"file":".claude/skills/pdf-tools/SKILL.md","code":"W109","message":"skill name `PDF Tools` has characters other than lowercase letters, digits and hyphens"},
    {"file":".claude/skills/release/SKILL.md","code":"W112","message":"permissions denied by rule `no-publish`"},
    {"file":".claude/skills/release/SKILL.md","code":"W113","message":"skill `release` has another version"},
    {"file":".ratchet/checks.yaml","code":"W111","message":"rule `inject-clock` never runs: this build does not evaluate `ast` checks"},
    {"file":"AGENTS.md","code":"W101","message":"rule `no-docker-push` has no examples"},
    {"file":"AGENTS.md","code":"W102","message":"unchecked claim: \"Always use npm for installs in this repository, never anything else at all.\""},
    {"file":"AGENTS.md","code":"W103","message":"`src/main.ts` does not exist"},
    {"file":"AGENTS.md","code":"W104","message":"rule `no-docker-push` has no scenario"},
    {"file":"AGENTS.md","code":"W104","message":"rule `no-publish` has no scenario"},
    {"file":"AGENTS.md","code":"W105","message":"broken link `docs/guide.md` does not exist"},
    {"file":"AGENTS.md","code":"W106","message":"contradiction: `AGENTS.md` says to use `npm`, but `pnpm-lock.yaml` implies `pnpm`"},
    {"file":"AGENTS.md","code":"W110","message":"commands denied by rule `no-publish`"},
    {"file":"CLAUDE.md","code":"W102","message":"unchecked claim: \"Always use pnpm for installs in this repository, never anything else at all.\""},
    {"file":"CLAUDE.md","code":"W106","message":"contradiction: `CLAUDE.md` says to use `pnpm`, but `AGENTS.md` says `npm`"},
    {"file":"CLAUDE.md","code":"W107","message":"repeats AGENTS.md"}
  ]
}
"#;
    assert_eq!(dir.read(BASELINE), want);
    // Every warning code lint has is in it (the SARIF output lists them
    // all): a new code has to be added to the fixture.
    let pinned: std::collections::BTreeSet<&str> = want.match_indices("\"code\":\"").map(|(at, pat)| &want[at + pat.len()..at + pat.len() + 4]).collect();
    let sarif: serde_json::Value = serde_json::from_str(&dir.ratchet(&["lint", "--format", "sarif"]).stdout).unwrap();
    let warnings: std::collections::BTreeSet<&str> = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|rule| rule["id"].as_str())
        .filter(|id| id.starts_with('W'))
        .collect();
    assert!(warnings.len() >= 11, "{warnings:?}");
    assert_eq!(pinned, warnings);

    // And what is recorded is held back, the checks.yaml warning included:
    // it is reported against a file that is no guidance file.
    let strict = dir.ratchet(&["lint", "--strict"]);
    assert_eq!(strict.code, 0, "{}{}", strict.stdout, strict.stderr);
    assert!(strict.stdout.contains("17 known warnings in .ratchet/lint-baseline.json not shown"), "{}", strict.stdout);
    let named = dir.ratchet(&["lint", "--strict", "AGENTS.md"]);
    assert_eq!(named.code, 0, "{}{}", named.stdout, named.stderr);
    assert!(!named.stdout.contains("W111"), "{}", named.stdout);
    let all = dir.ratchet(&["lint", "--strict", "--no-baseline"]);
    assert_eq!(all.code, 1, "{}", all.stdout);
    assert!(all.stdout.contains(".ratchet/checks.yaml:1:1: warning[W111]"), "{}", all.stdout);

    // The rule is rewritten as a check that runs: its entry is unused.
    let checks = dir.read(".ratchet/checks.yaml").replace("check: { ast: { language: typescript, rule: { pattern: \"Date.now()\" } } }", "check: { line: { pattern: 'Date\\.now\\(\\)' } }");
    dir.write(".ratchet/checks.yaml", &checks);
    let fixed = dir.ratchet(&["lint", "--strict"]);
    assert!(fixed.stdout.contains("Fixed: 1 warning in .ratchet/lint-baseline.json no longer fires"), "{}", fixed.stdout);
}

fn repo_of_every_warning() -> Dir {
    let dir = Dir::repo("every-code");
    dir.write("src/a.ts", "export const a = 1;\n");
    dir.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    let shared = "This paragraph is long enough to be an instruction that two files carry word for word, and it says to keep generated files out of commits.";
    dir.write(
        "AGENTS.md",
        &format!(
            "# Project\n\n## Tooling\n\nAlways use npm for installs in this repository, never anything else at all.\n\n\
             ## Style\n\nAlways write small functions.\n\n\
             ## Layout\n\nThe entry point is `src/main.ts`. See [the guide](docs/guide.md).\n\n\
             ## Publishing\n\nTo cut a release, run `npm publish --access public`.\n\n\
             ```rule\nid: no-publish\nwhen: run\nlevel: enforce\ndeny: npm publish *\nok: npm test\nbad: npm publish --tag next\n```\n\n\
             ## Docker\n\nNever push images from a laptop.\n\n\
             ```rule\nid: no-docker-push\nwhen: run\ndeny: docker push *\n```\n\n\
             ## Shared\n\n{shared}\n"
        ),
    );
    dir.write(
        "CLAUDE.md",
        &format!("# Project\n\n## Tooling\n\nAlways use pnpm for installs in this repository, never anything else at all.\n\n## Shared\n\n{shared}\n"),
    );
    dir.write(
        ".claude/skills/pdf-tools/SKILL.md",
        "---\nname: PDF Tools\ndescription: Fills PDF forms. Use when a PDF form has to be filled.\n---\n# PDF\n\nFill the form.\n",
    );
    dir.write(".claude/rules/ruby.md", "---\npaths: [\"lib/**/*.rb\"]\n---\n# Ruby\n\nKeep methods short.\n");
    // One skill in two versions; one of them is given leave to publish.
    dir.write(
        ".claude/skills/release/SKILL.md",
        "---\nname: release\ndescription: Cuts a release. Use when a version is to be tagged.\nallowed-tools: Read, Bash(npm publish:*)\n---\n# Release\n\nTag the version.\n",
    );
    dir.write(
        ".agents/skills/release/SKILL.md",
        "---\nname: release\ndescription: Cuts a release. Use when a version is to be tagged.\n---\n# Release\n\nTag the version and push the tag.\n",
    );
    dir.write(
        ".ratchet/checks.yaml",
        "ratchet: 1\nchecks:\n  - id: inject-clock\n    kind: artifact\n    from: { source: AGENTS.md, quote: \"Always write small functions.\" }\n    level: enforce\n    scope: { paths: [\"src/**/*.ts\"] }\n    check: { ast: { language: typescript, rule: { pattern: \"Date.now()\" } } }\n    message: \"{{file}}:{{line}} reads the system clock.\"\n",
    );
    dir
}
