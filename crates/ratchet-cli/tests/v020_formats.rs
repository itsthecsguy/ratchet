//! `ratchet lint --format sarif` and `--format github`: the same report as
//! the text, in the two shapes a pull request can show on its lines.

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
            "ratchet-v020-formats-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let out = Command::new("git").arg("-C").arg(&path).args(["init", "-q", "-b", "main"]).output().unwrap();
        assert!(out.status.success(), "git init: {}", String::from_utf8_lossy(&out.stderr));
        Dir { path }
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn ratchet(&self, args: &[&str]) -> Out {
        let out = Command::new(env!("CARGO_BIN_EXE_ratchet"))
            .args(args)
            .current_dir(&self.path)
            .env("RATCHET_STATE_DIR", self.path.join("no-such-state"))
            .env("NO_COLOR", "1")
            .env_remove("GITHUB_ACTIONS")
            .output()
            .unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn sarif(&self, args: &[&str]) -> serde_json::Value {
        let mut all = vec!["lint", "--format", "sarif"];
        all.extend(args);
        let out = self.ratchet(&all);
        serde_json::from_str(&out.stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {}{}", out.stdout, out.stderr))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

const GUIDANCE: &str = "# Rules\n\n\
- Never force push to main.\n\
- The parser lives in `src/parser/old.rs`.\n\
- Reviews must be kind.\n\
- Café notes are in [the guide](docs/guide.md).\n";

fn repo(name: &str) -> Dir {
    let dir = Dir::repo(name);
    dir.write("src/parser/new.rs", "");
    dir.write("AGENTS.md", GUIDANCE);
    dir
}

/// `(ruleId, line, column, fingerprint)` of every result.
fn results(sarif: &serde_json::Value) -> Vec<(String, u64, u64, String)> {
    sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let region = &r["locations"][0]["physicalLocation"]["region"];
            (
                r["ruleId"].as_str().unwrap().to_owned(),
                region["startLine"].as_u64().unwrap(),
                region["startColumn"].as_u64().unwrap(),
                r["partialFingerprints"]["ratchetFinding/v1"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn sarif_is_one_run_with_every_code_as_a_rule() {
    let dir = repo("sarif");
    let sarif = dir.sarif(&[]);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json");
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "ratchet");
    assert_eq!(run["tool"]["driver"]["version"], env!("CARGO_PKG_VERSION"));
    // Columns count characters, as the text output does: the link is at
    // column 33 of a line with an `é` before it, and at byte 34.
    assert_eq!(run["columnKind"], "unicodeCodePoints");
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["E001", "E002", "E003", "E004", "E005", "E006", "W101", "W102", "W103", "W104", "W105", "W106", "W107", "W108", "W109", "W110", "W111", "W112", "W113"]);
    for rule in rules {
        assert!(!rule["shortDescription"]["text"].as_str().unwrap().is_empty());
        assert!(!rule["help"]["text"].as_str().unwrap().is_empty());
    }

    let found = results(&sarif);
    let shape: Vec<(&str, u64, u64)> = found.iter().map(|(id, line, col, _)| (id.as_str(), *line, *col)).collect();
    // The claim no rule can check ("Reviews must be kind") is not an alert.
    assert_eq!(shape, [("W102", 3, 3), ("W103", 4, 24), ("W105", 6, 33)]);
    let first = &run["results"][0];
    assert_eq!(first["level"], "warning");
    assert_eq!(first["ruleIndex"], 7);
    assert_eq!(first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "AGENTS.md");
    assert_eq!(first["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"], "%SRCROOT%");
    assert!(first["message"]["text"].as_str().unwrap().starts_with("unchecked claim: \"Never force push to main.\"\nhint: "));

    // `--all` adds the judgment claim.
    assert_eq!(results(&dir.sarif(&["--all"])).len(), 4);
}

#[test]
fn a_sarif_fingerprint_outlives_the_lines_above_it() {
    let dir = repo("sarif-fingerprint");
    let before = results(&dir.sarif(&[]));
    dir.write("AGENTS.md", &GUIDANCE.replace("# Rules\n", "# Rules\n\nRead this first.\n"));
    let after = results(&dir.sarif(&[]));
    assert_eq!(after.iter().map(|r| r.1).collect::<Vec<_>>(), [5, 6, 8]);
    let prints = |found: &[(String, u64, u64, String)]| found.iter().map(|r| r.3.clone()).collect::<Vec<_>>();
    assert_eq!(prints(&before), prints(&after));
    // Three findings, three fingerprints.
    let mut distinct = prints(&after);
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), 3);
}

#[test]
fn sarif_reports_what_lint_reports_and_exits_as_lint_does() {
    let dir = repo("sarif-exit");
    assert_eq!(dir.ratchet(&["lint", "--format", "sarif"]).code, 0);
    let strict = dir.ratchet(&["lint", "--format", "sarif", "--strict"]);
    assert_eq!(strict.code, 1);
    assert!(strict.stdout.starts_with('{') && strict.stderr.is_empty(), "{}{}", strict.stdout, strict.stderr);

    // What the baseline records is not an alert.
    assert_eq!(dir.ratchet(&["baseline"]).code, 0);
    assert!(results(&dir.sarif(&["--strict"])).is_empty());
    assert_eq!(dir.ratchet(&["lint", "--format", "sarif", "--strict"]).code, 0);

    // A fix has something to say before the report; a document has no room.
    let fix = dir.ratchet(&["lint", "--fix", "--format", "sarif"]);
    assert_eq!(fix.code, 2);
    assert!(fix.stderr.contains("--fix prints text or JSON"), "{}", fix.stderr);
    assert!(fix.stdout.is_empty());
}

#[test]
fn github_prints_the_report_and_then_an_annotation_for_each_line() {
    let dir = repo("github");
    let text = dir.ratchet(&["lint"]).stdout;
    let out = dir.ratchet(&["lint", "--format", "github"]);
    assert_eq!(out.code, 0);
    // The report stands between a line that stops workflow commands and
    // the line that starts them again; the annotations come after it.
    let (stop, rest) = out.stdout.split_once('\n').unwrap();
    let token = stop.strip_prefix("::stop-commands::").expect("the report is guarded");
    let rest = rest.strip_prefix(text.as_str()).expect("the text report comes first");
    let annotations = rest.strip_prefix(&format!("::{token}::\n")).expect("commands start again after the report");
    let lines: Vec<&str> = annotations.lines().collect();
    assert_eq!(lines.len(), 3, "{annotations}");
    assert!(lines[0].starts_with("::warning file=AGENTS.md,line=3,col=3,title=ratchet W102::unchecked claim: \"Never force push to main.\"%0Ahint: "));
    assert_eq!(
        lines[1],
        "::warning file=AGENTS.md,line=4,col=24,title=ratchet W103::`src/parser/old.rs` does not exist%0Ahint: src/parser/ has no `old.rs`; fix the name, or remove the reference"
    );
    assert!(lines[2].starts_with("::warning file=AGENTS.md,line=6,col=33,title=ratchet W105::broken link `docs/guide.md` does not exist%0A"));
}

#[test]
fn github_keeps_to_ten_annotations_of_a_level_and_says_so() {
    let dir = Dir::repo("github-cap");
    dir.write("src/a.rs", "");
    let mut text = String::from("# Rules\n\n");
    for n in 0..12 {
        text.push_str(&format!("- Module {n} lives in `src/gone_{n}.rs`.\n"));
    }
    // One error, after the warnings in the file and before them in the output.
    text.push_str("\n```rule\nwhen: run\ndeny: rm -rf *\nbogus: 1\nok: ls\nbad: rm -rf build\n```\n");
    dir.write("AGENTS.md", &text);
    let out = dir.ratchet(&["lint", "--format", "github"]);
    assert_eq!(out.code, 1, "{}", out.stdout);
    let annotations: Vec<&str> =
        out.stdout.lines().filter(|line| line.starts_with("::error") || line.starts_with("::warning")).collect();
    assert_eq!(annotations.len(), 11, "{}", out.stdout);
    assert!(annotations[0].starts_with("::error file=AGENTS.md,line="), "{}", annotations[0]);
    assert!(annotations[1].contains("src/gone_0.rs") && annotations[9].contains("src/gone_8.rs"));
    assert_eq!(
        annotations[10],
        "::warning title=ratchet lint::3 warnings more are in the log of this step; GitHub shows ten annotations of a level."
    );
    // The log has all twelve.
    assert_eq!(out.stdout.lines().filter(|line| line.contains("warning[W103]")).count(), 12);
}
