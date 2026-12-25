//! 0.7.1: what the hook missed, and one thing it blocked for nothing.

use serde_json::{json, Value};

use crate::common::TestRepo;

const NO_DROP: &str =
    "# no-drop\n\n```rule\nwhen: write\nlevel: enforce\ndeny: db/**\npattern: DROP TABLE\nok: SELECT 1;\nbad: DROP TABLE t;\n```\n";

fn repo(tag: &str, agents: &str) -> TestRepo {
    let repo = TestRepo::resolved("v071-hook", tag);
    repo.write("AGENTS.md", agents);
    repo.write("src/a.ts", "export const a = 1;\n");
    repo.commit("init");
    repo
}

/// Whether the answer to a tool call says no, in the words of each harness.
fn blocked(repo: &TestRepo, harness: &str, event: &str, payload: Value) -> bool {
    let out = repo.hook(event, &["--harness", harness], &payload);
    assert_eq!(out.code, 0, "{out:?}");
    out.stdout.contains(r#""deny""#) || out.stdout.contains("reject-and-continue")
}

/// A rule about the text of `db/**` is asked about the lines added there.
#[test]
fn each_file_of_a_patch_is_checked_against_its_own_added_lines() {
    let repo = repo("patch-content", NO_DROP);
    let denied = |patch: &str| {
        let input = json!({ "command": format!("*** Begin Patch\n{patch}\n*** End Patch") });
        blocked(&repo, "codex", "PreToolUse", json!({ "session_id": "s", "cwd": repo.dir, "tool_name": "apply_patch", "tool_input": input }))
    };
    let sql = "*** Update File: db/a.sql\n@@\n";
    assert!(!denied(&format!("{sql}+SELECT 1;\n*** Add File: notes.md\n+never DROP TABLE by hand")));
    assert!(!denied("*** Add File: notes.md\n+never DROP TABLE by hand\n*** Delete File: db/old.sql"));
    assert!(denied(&format!("*** Add File: notes.md\n+SELECT 1;\n{sql}+DROP TABLE t;")));
    assert!(denied("*** Update File: x.sql\n*** Move to: db/x.sql\n@@\n+DROP TABLE t;"));
    // A line that starts with `++` itself is an added line too.
    assert!(denied(&format!("{sql}+++DROP TABLE t;")));
    // A line of the file that looks like a header does not end its section.
    assert!(denied(&format!("{sql} *** Update File: notes.md\n+DROP TABLE t;")));
}
