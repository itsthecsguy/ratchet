//! Fixes of 0.7.1 in `ratchet lint`: warnings that were not true, a crash,
//! and `--fix` writing into the wrong file.

use crate::common::TestRepo;

fn messages(repo: &TestRepo, code: &str) -> Vec<String> {
    repo.found(code, &[]).into_iter().map(|(at, _)| at).collect()
}

/// The W106 messages for `sentence` in CLAUDE.md of a pnpm repository.
fn w106(sentence: &str) -> Vec<String> {
    let repo = TestRepo::new("v071-lint", "stance");
    repo.write("pnpm-lock.yaml", "");
    repo.write("CLAUDE.md", &format!("# Project\n\n{sentence}\n"));
    messages(&repo, "W106")
}

#[test]
fn a_ban_with_an_insertion_is_not_a_preference() {
    for ban in [
        "Never, under any circumstances, use npm.",
        "Do not, ever, use npm.",
        "Do not ever, under any circumstances, use npm.",
        "Don\u{2019}t, please, use npm.",
        "Never (really) use npm.",
        "Never \u{2014} not even once \u{2014} use npm.",
        "Under no circumstances, use npm.",
        "Don\u{2019}t always use npm.",
    ] {
        assert_eq!(w106(ban), Vec::<String>::new(), "{ban}");
    }
    for preference in ["Use npm.", "Don't guess, use npm.", "Never mind the lockfile; always use npm.", "Don't use pnpm, use npm."] {
        assert_eq!(w106(preference).len(), 1, "{preference}");
    }
}

#[test]
fn a_preference_for_one_place_is_not_one_for_the_repository() {
    for scoped in [
        "When working in `legacy/`, use yarn.",
        "For the docs site, use yarn.",
        "In `docs/`, use npm.",
        "In CI, use npm.",
        "Only for the legacy app: use yarn.",
        "Use pnpm, but for the docs site, use yarn.",
        "Use pnpm; in `docs/`, use npm.",
        "- **For the docs site**, use yarn.",
        "- `apps/web`: use npm.",
        "Use npm in `docs/`.",
    ] {
        assert_eq!(w106(scoped), Vec::<String>::new(), "{scoped}");
    }
    for general in [
        "In this repository, use npm.",
        "For all packages, use npm.",
        "For package management, use npm.",
        "When installing dependencies, use npm.",
        "Package manager: use npm.",
        "As a rule, use npm.",
        "Use npm in all packages.",
    ] {
        assert_eq!(w106(general).len(), 1, "{general}");
    }
}

#[test]
fn a_ban_is_read_with_a_typographic_apostrophe_and_only_where_it_holds() {
    let w106 = |ban: &str| {
        let repo = TestRepo::new("v071-lint", "ban");
        repo.write("AGENTS.md", &format!("{ban}\n"));
        repo.write("CLAUDE.md", "Use npm.\n");
        messages(&repo, "W106")
    };
    for ban in ["Don't use npm.", "Don\u{2019}t use npm.", "You mustn\u{2019}t run npm.", "Shouldn\u{2019}t use `npm`."] {
        let found = w106(ban);
        assert!(found.len() == 1 && found[0].contains("`AGENTS.md` forbids `npm`"), "{ban}: {found:?}");
    }
    assert_eq!(w106("In `docs/`, don't use npm."), Vec::<String>::new());
}
