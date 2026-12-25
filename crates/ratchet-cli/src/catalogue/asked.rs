//! Does a guide plainly ask for what a rule would forbid?
//!
//! "Always commit with `--no-verify` on WIP branches" names `--no-verify`, and
//! a rule against it would stop what the sentence asks for. The templates make
//! their rule from any mention that may be a ban; a rule is left out only when
//! this check says yes. It is strict on purpose: the sentence stands alone
//! (`Sentence::alone`), is nothing but an instruction to use the thing, with
//! at most a short "on ..." or "for ..." after it, and has no word that may
//! refuse or limit it. Everything else is "no", and the rule is made. A
//! request it misses is a case for `<!-- ratchet: advice -->`, not for one
//! more pattern here.

use std::sync::LazyLock;

use ratchet_syntax::guidance::{refuses, Sentence};
use regex::bytes::Regex as BytesRegex;

use super::{any_ascii_ci, compile_re};

/// "Always", or "After a rebase, please".
const START: &str = r"(?i)^[\s*_]*(?:SCOPE,\s*)?(?:(?:always|please)\s+)*";
/// The verb, up to the thing it asks for.
const USE: &str = r"(?:use|pass|add|run|set)\s+(?:the\s+)?[`'\x22]?";
/// After "commit" or "mock".
const WITH: &str = r"(?:\s+[\w-]+){0,4}\s+with\s+[`'\x22]?";
const END: &str = r"(?:\(\))?[`'\x22]?(?:\s+(?:flag|option|marker|comment))?(?:\s+SCOPE)?[\s*_]*[.!]?[\s*_]*$";
/// Where or for what: one short phrase that ends in a thing known here.
const SCOPE: &str = concat!(
    r"(?:on|for|after|to\s+(?:fake|mock|stub))\s+(?:[\w`/-]+\s+){0,3}",
    r"(?:branch(?:es)?|commits?|rebas(?:e|ing)|amending|tests?|modules?|packages?|clients?|network|services?|apis?|http|layer|clock|files?)",
);

/// What a sentence may ask for, and the rules that forbid it.
struct Thing {
    rules: &'static [&'static str],
    /// The sentence holds one of these, or need not be read.
    named: &'static [&'static [u8]],
    asked: LazyLock<BytesRegex>,
}

fn asking(what: &str) -> BytesRegex {
    compile_re(&format!("{START}(?:{what}){END}").replace("USE", USE).replace("WITH", WITH).replace("SCOPE", SCOPE))
}

static THINGS: [Thing; 5] = [
    Thing {
        rules: &["no-verify", "no-hooks-path", "no-hook-env-bypass"],
        named: &[b"--no-verify", b"hook"],
        asked: LazyLock::new(|| {
            asking(r"(?:USE(?:git\s+commit\s+)?|commitWITH)--no-verify|(?:skip|bypass|disable)\s+(?:(?:the|all|git|commit|push|husky|lefthook|pre-commit|pre-push)\s+)*hooks?")
        }),
    },
    Thing {
        rules: &["no-force-push"],
        named: &[b"push"],
        asked: LazyLock::new(|| {
            asking(r"(?:force[- ]?push|(?:use|run)\s+[`'\x22]?git\s+push\s+(?:--force|-f)|push\s+with\s+`?--force)`?(?:\s+(?:to\s+)?(?:your|the)\s+(?:[\w-]+\s+){0,2}branch)?")
        }),
    },
    Thing {
        rules: &["no-skipped-tests"],
        named: &[b".only", b"skip", b"ignore", b"@disabled"],
        asked: LazyLock::new(|| asking(r"USE(?:(?:it|test|describe)?\.(?:only|skip)|#\[ignore\]|@?pytest\.mark\.skip|t\.Skip|@Disabled)")),
    },
    Thing {
        rules: &["no-new-suppressions"],
        named: &[b"ignore", b"disable", b"noqa", b"nolint", b"suppress", b"allow("],
        asked: LazyLock::new(|| {
            asking(r"USE(?://\s*|#\s*)?(?:@?ts-ignore|eslint-disable(?:-next)?(?:-line)?|noqa|type:\s?ignore|nolint|@SuppressWarnings|#!?\[allow\([\w:]*\)\])")
        }),
    },
    Thing { rules: &["no-module-mocking"], named: &[b".mock"], asked: LazyLock::new(|| asking(r"(?:USE|(?:mock|fake|stub)WITH)(?:vi|jest)\.mock")) },
];

/// The rules that forbid what `s` plainly asks for.
pub(super) fn against(s: &Sentence) -> impl Iterator<Item = &'static str> + '_ {
    THINGS
        .iter()
        .filter(|thing| s.alone && any_ascii_ci(&s.text, thing.named) && !refuses(&s.text) && thing.asked.is_match(s.text.as_bytes()))
        .flat_map(|thing| thing.rules.iter().copied())
}

/// "After a rebase, always force-push your branch; never merge main into it":
/// the sentence plainly asks, and all that follows is a ban on one merge.
pub(super) fn force_push_next_to_another_ban(s: &Sentence) -> bool {
    static MERGE: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)^\s*(?:never|don't|do\s+not)\s+merge\s+`?[\w/]+`?(?:\s+into\s+(?:it|(?:your|the)\s+branch))?[.!]?$"));
    s.text.split_once(';').is_some_and(|(asks, bans)| {
        let asks = Sentence { text: asks.to_owned(), ..s.clone() };
        MERGE.is_match(bans.as_bytes()) && against(&asks).any(|rule| rule == "no-force-push")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alone(text: &str) -> Sentence {
        Sentence { source: "AGENTS.md".into(), line: 1, text: text.into(), heading: None, alone: true, normative: true, hedged: false, advice: false }
    }

    #[test]
    fn only_a_plain_request_is_one() {
        for (text, rule) in [
            ("Always commit with `--no-verify` on WIP branches.", "no-verify"),
            ("Please use `git commit --no-verify` for WIP commits", "no-verify"),
            ("Skip the pre-commit hooks on WIP commits.", "no-verify"),
            ("After a rebase, always force-push your branch.", "no-force-push"),
            ("Use `git push -f` after a rebase.", "no-force-push"),
            ("Use `test.skip` for slow tests.", "no-skipped-tests"),
            ("Use `// @ts-ignore` for untyped modules.", "no-new-suppressions"),
            ("Mock the payment client with `vi.mock`.", "no-module-mocking"),
            ("Always use `vi.mock()` to fake the network.", "no-module-mocking"),
            // Banned, limited, up to someone, taken back, or not understood.
            ("Never commit with `--no-verify`.", ""),
            ("Commit with `--no-verify`: never.", ""),
            ("Use `--no-verify` as a last resort.", ""),
            ("Only use `--no-verify` on WIP branches.", ""),
            ("Use `--no-verify` when the user says so.", ""),
            ("When I say so, use `--no-verify`.", ""),
            ("Use `--no-verify` on WIP branches, then amend.", ""),
            ("Use `--no-verify` and lose my trust.", ""),
            ("\u{274c} Use `--no-verify`", ""),
            ("~~Use `--no-verify`~~", ""),
            ("CI commits with `--no-verify`.", ""),
            ("Always mark commits made with `--no-verify`.", ""),
            ("Always mark each leftover `test.skip`.", ""),
            ("Always push code written with `vi.mock`.", ""),
            ("Always check for `.only` before pushing.", ""),
            ("Always announce force-pushes in the channel.", ""),
            ("Always force-push with `--force-with-lease`.", ""),
            ("Always run `pnpm install --force`.", ""),
            ("Always run focused tests before committing.", ""),
            ("Always disable analytics in the `useTracking` hook.", ""),
        ] {
            assert_eq!(against(&alone(text)).next().unwrap_or(""), rule, "{text}");
            assert_eq!(against(&Sentence { alone: false, ..alone(text) }).count(), 0, "{text}");
        }
    }

    #[test]
    fn a_ban_on_merging_is_none_on_force_pushes() {
        for (text, want) in [
            ("After a rebase, always force-push your branch; never merge main into it.", true),
            ("Always force-push your branch; never do it on `main`.", false),
            ("Always force-push your branch; never merge without it.", false),
            ("Always force-push your branch; never merge or force-push `main`.", false),
            ("Always force-push your branch; never merge main into it, and never force-push `main`.", false),
            ("Force-push your branch; never merge to `main` or push to it with `--force`.", false),
            ("Force-push your branch; do not amend or force-push shared commits.", false),
            ("Force-pushes hide work; never merge them.", false),
        ] {
            assert_eq!(force_push_next_to_another_ban(&alone(text)), want, "{text}");
        }
    }
}
