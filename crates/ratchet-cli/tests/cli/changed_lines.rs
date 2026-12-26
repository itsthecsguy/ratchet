//! What `ratchet check` and the finish check say about changed lines does not
//! depend on how many other changed lines there are.

use crate::common::TestRepo;
use serde_json::{json, Value};

const RULES: &str = "# Rules

## no-forbidden

Never commit FORBIDDEN in the sources.

```rule
when: commit
level: enforce
pattern: FORBIDDEN
in: \"src/**\"
ok: fine
bad: FORBIDDEN
```

## no-new-lockfile

Never add a second lockfile.

```rule
id: no-new-lockfile
kind: artifact
level: warn
scope: { paths: [\"**/yarn.lock\"] }
check: { diff: { added: true } }
message: \"{{file}} is a second lockfile.\"
tests:
  - { base: [], added: [web/yarn.lock], expect: fail }
  - { base: [], added: [web/package.json], expect: pass }
```

## no-conflict-marker

Never commit a conflict marker.

```rule
when: commit
level: enforce
pattern: ^<{7} HEAD
ok: x
bad: <<<<<<< HEAD
```
";

#[test]
fn findings_do_not_depend_on_the_other_changed_lines() {
    let dir = TestRepo::new("changed-lines", "same");
    dir.write("AGENTS.md", RULES);
    dir.write("src/tracked.ts", "one\ntwo\n");
    dir.commit("base");
    dir.hook("SessionStart", &[], &json!({ "source": "startup" }));

    dir.write("src/tracked.ts", "one\nFORBIDDEN\n// FORBIDDEN\n");
    dir.write("src/new.ts", "fine\nfine\nFORBIDDEN\n");
    dir.write("web/yarn.lock", "FORBIDDEN\n");
    dir.write("data/merged.csv", "1\n<<<<<<< HEAD\n");
    let check = |args: &[&str]| -> (Value, Vec<Value>) {
        let out = dir.run(args);
        assert_eq!(out.code, 1, "{}", out.combined());
        let doc = out.json();
        let findings = doc["findings"].as_array().unwrap().clone();
        (doc["files_changed"].clone(), findings)
    };
    let (files, few) = check(&["check", "--json"]);
    assert_eq!(files, 4);
    let mut places: Vec<(&str, &str, Option<u64>)> = few
        .iter()
        .map(|f| (f["rule_id"].as_str().unwrap(), f["path"].as_str().unwrap(), f["line"].as_u64()))
        .collect();
    places.sort_unstable();
    assert_eq!(
        places,
        [
            ("no-conflict-marker", "data/merged.csv", Some(2)),
            ("no-forbidden", "src/new.ts", Some(3)),
            ("no-forbidden", "src/tracked.ts", Some(2)),
            ("no-new-lockfile", "web/yarn.lock", None),
        ]
    );

    // Much more text, in enough files for several threads.
    for i in 0..70 {
        dir.write(&format!("data/{i}.csv"), &"1,2,FORBIDDEN\n".repeat(5_000));
    }
    let (files, many) = check(&["check", "--json"]);
    assert_eq!(files, 74);
    assert_eq!(many, few);
    let stop = json!({ "stop_hook_active": false, "last_assistant_message": "Done." });
    let out = dir.hook("Stop", &[], &stop);
    assert_eq!(out.code, 2, "{}", out.combined());
    assert!(out.stderr.contains("3 issues to fix"), "{}", out.stderr);

    dir.git(&["add", "."]);
    let (files, staged) = check(&["check", "--staged", "--json"]);
    assert_eq!(files, 74);
    let without_status = |findings: &[Value]| -> Vec<Value> {
        findings.iter().map(|f| json!([f["rule_id"], f["path"], f["line"], f["message"]])).collect()
    };
    assert_eq!(without_status(&staged), without_status(&few));
}

/// Every line rule has a scope, so most changed files are read by none. They
/// are changed files all the same, to the rules about files and commands too.
#[test]
fn a_file_no_line_rule_reads_is_still_a_changed_file() {
    let dir = TestRepo::new("changed-lines", "scoped");
    let (scoped, _) = RULES.split_once("## no-conflict-marker").unwrap();
    let command = "## data-is-valid

The data is validated.

```rule
id: data-is-valid
kind: artifact
level: warn
scope: { paths: [\"data/**\"] }
check: { command: \"exit 7\" }
message: \"The data does not validate.\"
```
";
    dir.write("AGENTS.md", &format!("{scoped}{command}"));
    let rows = "1,2,FORBIDDEN\n".repeat(2_000);
    dir.write("data/tracked.csv", "1\n");
    dir.write("old/moved.ts", "one\ntwo\nthree\nfour\nfive\nsix\n");
    dir.commit("base");

    dir.write("data/tracked.csv", &rows);
    dir.write("data/new.csv", &rows);
    dir.write("web/yarn.lock", &rows);
    dir.write("src/new.ts", "fine\nFORBIDDEN\n");
    // Out of the scope before, in it now.
    dir.write("src/.keep", "");
    dir.git(&["mv", "old/moved.ts", "src/moved.ts"]);
    dir.write("src/moved.ts", "one\ntwo\nthree\nfour\nfive\nsix\nFORBIDDEN\n");

    let out = dir.run(&["check", "--json"]);
    assert_eq!(out.code, 1, "{}", out.combined());
    let doc = out.json();
    assert_eq!(doc["files_changed"], 6);
    let mut places: Vec<(&str, Option<&str>, Option<u64>)> = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["rule_id"].as_str().unwrap(), f["path"].as_str(), f["line"].as_u64()))
        .collect();
    places.sort_unstable();
    assert_eq!(
        places,
        [
            ("data-is-valid", None, None),
            ("no-forbidden", Some("src/moved.ts"), Some(7)),
            ("no-forbidden", Some("src/new.ts"), Some(2)),
            ("no-new-lockfile", Some("web/yarn.lock"), None),
        ]
    );
}

/// A file that was moved into a sparse checkout and edited is one changed
/// file, and only its new lines are looked at.
#[cfg(unix)]
#[test]
fn check_tells_a_file_moved_into_a_sparse_checkout() {
    use crate::common::{git, Out};

    let dir = TestRepo::new("changed-lines", "sparse");
    let (scoped, _) = RULES.split_once("## no-new-lockfile").unwrap();
    dir.write("AGENTS.md", scoped);
    dir.write("src/a.ts", "fine\n");
    let old = "a line of the page\n".repeat(30) + "FORBIDDEN\n";
    dir.write("docs/page.md", &old);
    dir.commit("base");
    let base = dir.git(&["rev-parse", "HEAD"]);
    dir.git(&["config", "uploadpack.allowFilter", "true"]);
    dir.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
    let clone = dir.base.join("clone");
    let url = format!("file://{}", dir.dir.display());
    git(&dir.base, &["clone", "-q", "--filter=blob:none", "--sparse", &url, clone.to_str().unwrap()]);
    git(&clone, &["sparse-checkout", "set", "src"]);

    dir.git(&["mv", "docs/page.md", "src/page.md"]);
    dir.write("src/page.md", &format!("{old}FORBIDDEN too\n"));
    dir.commit("moved");
    git(&clone, &["pull", "-q", "--ff-only"]);
    let out = Out::from_output(dir.cmd_in(&clone, &["check", "--base", base.trim(), "--json"]).output().unwrap());
    let doc = out.json();
    assert_eq!(doc["files_changed"], 1, "{}", out.combined());
    let findings = doc["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{}", out.combined());
    assert_eq!((&findings[0]["path"], &findings[0]["line"]), (&json!("src/page.md"), &json!(32)));
}
