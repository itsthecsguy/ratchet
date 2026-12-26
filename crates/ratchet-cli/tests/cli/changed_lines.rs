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
