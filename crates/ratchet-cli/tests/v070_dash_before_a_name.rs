//! 0.7.0: a dash or a Japanese comma before the name of a package manager or
//! a lockfile ended `init` and `lint` with an internal error.

mod common;

use common::TestRepo;

#[test]
fn punctuation_of_several_bytes_before_a_name_is_read() {
    for (n, sentence) in [
        "Always update packages \u{2014} `npm install` does it.",
        "Always check first \u{2013} then use `npm install`.",
        "Always use pnpm \u{2014} never npm.",
        "Never edit it\u{3001}`yarn.lock` is generated.",
        "`pnpm` を必ず使う\u{3001}`npm` は禁止\u{3002}`package-lock.json` をコミットしない\u{3002}",
    ]
    .into_iter()
    .enumerate()
    {
        let repo = TestRepo::new("v070", &format!("dash-{n}"));
        repo.write("package.json", "{\"name\":\"x\"}\n");
        repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        repo.write("AGENTS.md", &format!("# Guide\n\n- {sentence}\n"));
        repo.commit("init");
        for args in [&["init", "--dry-run"][..], &["lint", "--all"]] {
            let out = repo.run(args);
            assert!(!out.combined().contains("internal error"), "{sentence} {args:?}: {}", out.combined());
        }
    }
    // The clause after the dash is the one that counts.
    let repo = TestRepo::new("v070", "clause");
    repo.write("package.json", "{\"name\":\"x\"}\n");
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    repo.write("AGENTS.md", "# Guide\n\n- Always use pnpm \u{2014} never npm.\n");
    repo.commit("init");
    assert!(repo.ok(&["init", "--dry-run"]).contains("pnpm-only"));
}
