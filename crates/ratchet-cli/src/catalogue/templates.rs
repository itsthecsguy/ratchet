//! Built-in check template builders and Japanese/English sentence matchers.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use ratchet_core::types::{
    ActionMatch, ActionSpec, ArtifactCheck, DiffCheck, DiffFixture, ExistedAt, Expect, Fixtures, FreshnessSpec, Kind,
    Level, LineCheck, Provenance, Rule, RuleSpec, Scope, TraceFixture, TraceStep,
};
use ratchet_syntax::guidance::Sentence;
use ratchet_syntax::ja;
use regex::bytes::Regex as BytesRegex;

use crate::detect::{js_lockfiles_disagree, Language, Toolchain, LOCKFILES};

use super::pm::{
    is_pm_policy_sentence, manager_negated, manager_table, names_manager_itself, pm_banned_re, pm_negated_in_sentence,
};
use super::polarity::{asks_for, asks_plainly, below, forbids, said_at, said_of, same_object, without_what_is_asked, Said};
use super::{any_ascii_ci, compile_re, contains_ascii_ci, strs, LeftAsProse, Pairs, Proposal, Proposals};

/// Default exclude globs for generated/vendored/fixture paths on artifact line rules.
const ARTIFACT_EXCLUDES: &[&str] = &[
    "**/dist/**",
    "**/build/**",
    "**/vendor/**",
    "**/fixtures/**",
    "**/__fixtures__/**",
];

/// Default exclude globs for `never_use_symbol` rules so they target production code.
const PROD_CODE_EXCLUDES: &[&str] = &[
    "**/dist/**",
    "**/build/**",
    "**/vendor/**",
    "**/fixtures/**",
    "**/examples/**",
    "**/__fixtures__/**",
    "**/*.test.*",
    "**/*.spec.*",
    "**/__tests__/**",
    "**/tests/**",
];

/// Default exclude globs for `no-env-edits` (example/fixture/playground `.env` files).
const ENV_EXCLUDES: &[&str] = &[
    "**/examples/**",
    "**/fixtures/**",
    "**/playground/**",
    "**/testdata/**",
];

/// Short and long spellings of one flag: (program, subcommand, short, long).
const FLAG_ALIASES: &[(&str, &str, &str, &str)] = &[
    ("git", "add", "-A", "--all"),
    ("git", "checkout", "-f", "--force"),
    ("git", "clean", "-f", "--force"),
    ("git", "commit", "-n", "--no-verify"),
    ("git", "push", "-f", "--force"),
];

/// Programs whose short options are switches that may be combined in any
/// order: `git clean -fd` is `git clean -df`, `-f -d` and `-fdx`. Not `go`,
/// `find` or `java`, where `-race`, `-name` and `-jar` are one word. `rm`
/// is left out because the matcher already reads its clusters.
const CLUSTER_PROGRAMS: &[&str] = &["git", "docker", "podman", "cp", "mv", "chmod", "chown", "ln", "rsync"];

/// The letters of a quoted short-option cluster (`-fd` -> `f`, `d`) of a
/// program in `CLUSTER_PROGRAMS`, each once, in order. `None` for a single
/// letter, a long option, or any other program.
fn short_cluster(program: &str, flag: &str) -> Option<Vec<char>> {
    let letters = flag.strip_prefix('-').filter(|l| !l.starts_with('-'))?;
    if !CLUSTER_PROGRAMS.contains(&program) || !letters.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let mut out: Vec<char> = Vec::new();
    for c in letters.chars() {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    (out.len() >= 2).then_some(out)
}

/// The other spellings of a short switch in a cluster of `CLUSTER_PROGRAMS`,
/// where each is that same switch: (program, the last word before the
/// flag or "" for any, letter, spellings). `cp -r` is `cp -R` and `cp
/// --recursive`; `chmod -r` takes read permission away and has none.
const CLUSTER_SPELLINGS: &[(&str, &str, char, &[&str])] = &[
    ("chmod", "", 'R', &["--recursive"]),
    ("chown", "", 'R', &["--recursive"]),
    ("cp", "", 'R', &["-r", "--recursive"]),
    ("cp", "", 'f', &["--force"]),
    ("cp", "", 'r', &["-R", "--recursive"]),
    ("docker", "prune", 'a', &["--all"]),
    ("docker", "prune", 'f', &["--force"]),
    ("mv", "", 'f', &["--force"]),
    ("podman", "prune", 'a', &["--all"]),
    ("podman", "prune", 'f', &["--force"]),
];

/// The other spellings of `-<letter>` for `program` with the words
/// `positional` (`docker system prune`), from `FLAG_ALIASES` (by
/// subcommand) and `CLUSTER_SPELLINGS`: another short letter or a long
/// option.
fn spellings(program: &str, positional: &[&str], letter: char) -> Vec<&'static str> {
    let short = format!("-{letter}");
    let sub = (positional.len() == 1).then(|| positional[0]);
    let mut out: Vec<&'static str> = FLAG_ALIASES
        .iter()
        .filter(|(p, s, sh, _)| *p == program && Some(*s) == sub && *sh == short)
        .map(|(_, _, _, long)| *long)
        .collect();
    for (p, last, l, other) in CLUSTER_SPELLINGS {
        if *p == program && *l == letter && (last.is_empty() || positional.last() == Some(last)) {
            out.extend(other.iter().copied());
        }
    }
    out
}

/// A regex for one word that passes `-<letter>`: inside a cluster of short
/// options (with another letter that is the same switch), or as a long
/// spelling of it.
fn letter_word(letter: char, spelled: &[&str]) -> String {
    let class = letter_class(letter, spelled);
    let mut alternatives = vec![format!(r"-[A-Za-z]*{class}[A-Za-z]*")];
    alternatives.extend(spelled.iter().filter(|s| s.starts_with("--")).map(|long| format!(r"{}(?:=\S*)?", regex::escape(long))));
    format!("(?:{})", alternatives.join("|"))
}

/// `-<letter>` and the other short letters that are the same switch, as a
/// character class (`[rR]`), or the letter alone.
fn letter_class(letter: char, spelled: &[&str]) -> String {
    let others: String = spelled
        .iter()
        .filter_map(|s| s.strip_prefix('-').filter(|l| l.len() == 1 && !l.starts_with('-')))
        .collect();
    if others.is_empty() {
        letter.to_string()
    } else {
        format!("[{letter}{others}]")
    }
}

/// A regex over a command line that passes every one of `letters` (one or
/// two), combined in one cluster or in separate words, in either order,
/// each in any of its spellings. It starts at the space before the first
/// word and ends at a space or the end of the line.
fn letters_passed(letters: &[(char, Vec<&str>)]) -> String {
    match letters {
        [(l, l_spelled)] => format!(r"\s{}(?:\s|$)", letter_word(*l, l_spelled)),
        [(l, l_spelled), (m, m_spelled)] => {
            let (lw, mw) = (letter_word(*l, l_spelled), letter_word(*m, m_spelled));
            let (lc, mc) = (letter_class(*l, l_spelled), letter_class(*m, m_spelled));
            format!(r"\s(?:-[A-Za-z]*(?:{lc}[A-Za-z]*{mc}|{mc}[A-Za-z]*{lc})[A-Za-z]*|{lw}\s(?:\S+\s)*?{mw}|{mw}\s(?:\S+\s)*?{lw})(?:\s|$)")
        }
        _ => String::new(),
    }
}

const JS_LOCKFILES: [&str; 5] = ["pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock", "package-lock.json"];

fn source_globs(language: Language) -> Vec<String> {
    match language {
        Language::Node => strs(&["**/*.ts", "**/*.tsx", "**/*.js", "**/*.jsx", "**/*.mjs", "**/*.cjs"]),
        Language::Rust => strs(&["**/*.rs"]),
        Language::Python => strs(&["**/*.py"]),
        Language::Go => strs(&["**/*.go"]),
        Language::Java => strs(&["**/*.java"]),
        Language::Unknown => strs(&["**/*"]),
    }
}

fn sample_source(language: Language) -> &'static str {
    match language {
        Language::Node => "src/a.ts",
        Language::Rust => "src/a.rs",
        Language::Python => "src/a.py",
        Language::Go => "pkg/a.go",
        Language::Java => "src/Main.java",
        Language::Unknown => "src/a.txt",
    }
}

/// Typographic apostrophes that text pasted from an editor puts in `Don’t`.
const APOSTROPHES: [char; 3] = ['\u{2019}', '\u{2018}', '\u{2BC}'];

/// `text` with the apostrophes in [`APOSTROPHES`] made ASCII outside code
/// spans, where they are part of a command.
pub(super) fn ascii_apostrophes(text: &str) -> String {
    let mut in_code = false;
    text.chars()
        .map(|c| {
            if c == '`' {
                in_code = !in_code;
            }
            if !in_code && APOSTROPHES.contains(&c) {
                '\''
            } else {
                c
            }
        })
        .collect()
}

/// Why a sentence that reads as a rule is not an instruction: a question
/// (「Why do we never run `docker compose down -v`?」) or reported speech
/// (「The old README said to never run `make deploy`」). The present
/// 「the style guide says to never ...」 cites a rule in force and counts.
fn not_an_instruction(text: &str) -> Option<&'static str> {
    static REPORTED: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(
            r"(?i)\b(?:said|used\s+to\s+say|would\s+say|told\s+(?:us|me|them|you|people|everyone|agents?))\s+(?:to|that|not\s+to)\b",
        )
    });
    let end = text.trim_end_matches(['*', '_', '"', '\'', '\u{201D}', '\u{2019}', ' ']);
    if end.ends_with('?') || end.ends_with('？') {
        return Some("a question, not an instruction");
    }
    REPORTED.is_match(text.as_bytes()).then_some("reported speech, not an instruction")
}

/// `text` with each double-quoted instruction that an example introduces
/// (「For example, a file might say "Never run `make deploy`".」) blanked to
/// spaces of the same length, or `None` when there is none. Quotes in code
/// spans are part of a command.
fn blank_quoted_examples(text: &str) -> Option<String> {
    static LEAD: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?i)\b(?:for\s+example|for\s+instance|e\.g\.|such\s+as|like|an?\s+example|(?:might|may|could|would)\s+(?:say|read|write))\b")
    });
    static NORMATIVE: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:never|always|don't|do\s+not|must|mustn't|avoid)\b"));
    if !text.contains(['"', '\u{201C}']) {
        return None;
    }
    let mut spans = Vec::new();
    let mut in_code = false;
    let mut open: Option<usize> = None;
    for (i, c) in text.char_indices() {
        match c {
            '`' => in_code = !in_code,
            '"' if !in_code => match open {
                Some(start) => {
                    spans.push((start, i + 1));
                    open = None;
                }
                None => open = Some(i),
            },
            '\u{201C}' if !in_code => open = Some(i),
            '\u{201D}' if !in_code => {
                if let Some(start) = open.take() {
                    spans.push((start, i + c.len_utf8()));
                }
            }
            _ => {}
        }
    }
    let mut out = text.to_string();
    let mut any = false;
    for (start, end) in spans {
        if NORMATIVE.is_match(&text.as_bytes()[start..end]) && LEAD.is_match(&text.as_bytes()[..start]) {
            out.replace_range(start..end, &" ".repeat(end - start));
            any = true;
        }
    }
    any.then_some(out)
}

/// The words of a test command without the wrappers that run the same tool:
/// `uv run pytest -x` is `pytest -x`, `npm run test` is `npm test`,
/// `./vendor/bin/phpunit` is `phpunit`.
fn runner_words(command: &str) -> Vec<&str> {
    let mut words: Vec<&str> = command.split_whitespace().collect();
    loop {
        let wrapper = match words.as_slice() {
            ["uv" | "poetry" | "pdm" | "hatch", "run", ..] | ["python" | "python3", "-m", ..] | ["bundle", "exec", ..] => 2,
            ["npx" | "bunx", ..] => 1,
            _ => break,
        };
        words.drain(..wrapper);
    }
    if let ["npm" | "pnpm" | "yarn" | "bun", "run", ..] = words.as_slice() {
        words.remove(1);
    }
    if let Some(first) = words.first().copied() {
        words[0] = first.trim_start_matches("./").trim_start_matches("vendor/bin/");
    }
    words
}

/// Why tests-fresh left a sentence that names another runner as prose.
fn other_runner_reason(named: &str, cmd: &str) -> String {
    format!("the sentence names `{named}`; {OTHER_RUNNER}`{cmd}`")
}

const OTHER_RUNNER: &str = "the detected test command is ";

/// Is `reason` the one [`other_runner_reason`] gives?
pub(super) fn is_other_runner_reason(reason: &str) -> bool {
    reason.starts_with("the sentence names `") && reason.contains(OTHER_RUNNER)
}

/// `words` without a package manager in front of a package's binary:
/// `pnpm vitest`, `pnpm exec vitest`, `yarn jest`, `npm exec jest`,
/// `bun x vitest` are `vitest` or `jest`. (`npx` and `bunx` are gone
/// already, see [`runner_words`].)
fn without_package_runner<'w>(words: &'w [&'w str]) -> &'w [&'w str] {
    match words {
        ["pnpm" | "yarn" | "npm" | "bun", "exec" | "dlx" | "x", rest @ ..] if !rest.is_empty() => rest,
        ["pnpm" | "yarn", rest @ ..] if !rest.is_empty() => rest,
        _ => words,
    }
}

/// A test runner in backticks that is not `cmd` (compared on its first two
/// words, so `go test ./internal/...` is `go test ./...`), when the sentence
/// does not also name `cmd`. `runner` is what `cmd` runs, from the `test`
/// script (`jest`): a span that names it, however wrapped, names `cmd`.
fn other_test_runner(text: &str, cmd: &str, runner: Option<&str>) -> Option<String> {
    static CODE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"`([^`\n]+)`"));
    static RUNNER: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(
            r"^(?:(?:uv|poetry|pdm|hatch)\s+run\s+|python3?\s+-m\s+|bundle\s+exec\s+|npx\s+|bunx\s+|pnpm\s+(?:exec\s+)?|yarn\s+)?(?:\./)?(?:vendor/bin/)?(?:pytest|phpunit|pest|jest|vitest|rspec|mocha|ava|tox|nox)\b|^(?:\./)?(?:npm|pnpm|yarn|bun|deno|cargo|go|mix|dotnet|gradlew|gradle|mvnw|mvn|composer|make|swift|flutter|dart)\s+(?:run\s+)?(?:test|tests|nextest|spec)\b",
        )
    });
    if text.contains(cmd) {
        return None;
    }
    let want = runner_words(cmd);
    let n = want.len().min(2);
    let script_runner: Vec<&str> = runner.map(|r| r.split_whitespace().collect()).unwrap_or_default();
    let mut named = None;
    for caps in CODE.captures_iter(text.as_bytes()) {
        let Ok(span) = std::str::from_utf8(&caps[1]) else { continue };
        let span = span.trim();
        let words = runner_words(span);
        if n > 0 && words.len() >= n && words[..n] == want[..n] {
            return None;
        }
        if !script_runner.is_empty() && without_package_runner(&words).starts_with(&script_runner) {
            return None;
        }
        if named.is_none() && RUNNER.is_match(span.as_bytes()) {
            named = Some(span.to_string());
        }
    }
    named
}

// Japanese guidance puts the object first and the negation in the verb
// ending (「ロックファイルは編集しない」), so a template's English
// "negation, verb, target" reads "target, verb, prohibitive ending" here.
// The grammar is in `ratchet_syntax::ja`; the verbs of each template are here.
static JA_EDIT: LazyLock<Vec<String>> = LazyLock::new(|| {
    ja::verb_stems(&[
        "編集", "変更", "修正", "更新", "上書き", "改変", "削除", "書き換える:1", "変える:1", "いじる:5", "触る:5", "触れる:1",
        "直す:5", "消す:5", "手を加える:1", "手を入れる:1",
    ])
});
// As English `secrets`: writing, not deleting or reading, and not
// committing either (`JA_COMMIT`).
static JA_WRITE: LazyLock<Vec<String>> = LazyLock::new(|| {
    ja::verb_stems(&[
        "編集", "変更", "修正", "更新", "上書き", "改変", "書き換える:1", "変える:1", "いじる:5", "触る:5", "触れる:1", "直す:5",
        "手を加える:1", "手を入れる:1", "書き込む:5", "書く:5", "作成", "作る:5", "追加", "add",
    ])
});
// 「`.env` はコミットしない」: the file stays out of the repository. That
// says nothing about editing it.
static JA_COMMIT: LazyLock<Vec<String>> = LazyLock::new(|| ja::verb_stems(&["コミット", "commit", "ステージ", "プッシュ", "push"]));
// 「`.env` をリポジトリに含めない」, not 「`.env` の値をログに含めない」.
static JA_INCLUDE: LazyLock<Vec<String>> = LazyLock::new(|| ja::verb_stems(&["含める:1"]));
static JA_REPO: LazyLock<BytesRegex> =
    LazyLock::new(|| compile_re(r"(?:リポジトリ|レポジトリ|ソース管理|バージョン管理|(?i:\bgit\b))\s*(?:に|へ)"));
static JA_SKIP_HOOKS: LazyLock<Vec<String>> = LazyLock::new(|| {
    ja::verb_stems(&["スキップ", "skip", "無効化", "無効に", "回避", "迂回", "バイパス", "飛ばす:5", "外す:5", "切る:5", "止める:1"])
});
static JA_SKIP_TESTS: LazyLock<Vec<String>> = LazyLock::new(|| {
    ja::verb_stems(&["スキップ", "skip", "無効化", "無効に", "削除", "コメントアウト", "省略", "消す:5", "外す:5", "飛ばす:5"])
});
static JA_SUPPRESS: LazyLock<Vec<String>> =
    LazyLock::new(|| ja::verb_stems(&["抑制", "無視", "無効化", "無効に", "黙らせる:1", "握りつぶす:5", "消す:5"]));
static JA_USE_SYMBOL: LazyLock<Vec<String>> =
    LazyLock::new(|| ja::verb_stems(&["使う:5", "使用", "呼ぶ:5", "呼び出す:5", "import", "インポート"]));

/// Does a Japanese prohibition follow byte offset `from` in the same clause
/// (「ロックファイルは手で編集しない」)? With `verbs`, the forbidden verb
/// must be one of them.
fn ja_forbids_after(text: &str, from: usize, verbs: Option<&[String]>) -> bool {
    match verbs {
        Some(stems) => ja::prohibited_verbs(text, stems, true).iter().any(|&at| at >= from && ja::same_clause(text, from, at)),
        None => ja::prohibitions(text, true).iter().any(|&at| at >= from && ja::same_clause(text, from, at)),
    }
}

/// Does `text` have at least one Japanese prohibition not preceded by a conditional?
fn ja_has_unconditional_prohibition(text: &str) -> bool {
    !ja::is_non_instruction(text)
        && ja::prohibitions(text, true).iter().any(|&at| !ja::conditional_governs(text, at))
}

/// Does `keyword` stand in `text` with a Japanese prohibition after it in
/// the same clause, not governed by a preceding conditional or non-instruction?
fn ja_keyword_forbidden(text: &str, keyword: &BytesRegex, verbs: Option<&[String]>) -> bool {
    // The prohibition is in kana or kanji.
    if text.is_ascii() || ja::is_non_instruction(text) {
        return false;
    }
    // 「ロックファイル以外は編集しない」 is about everything but the lockfile.
    static OTHERS: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"^[`*_\s]*以外"));
    // A match can span a contrastive comma (「`git push` してもよいが、
    // `git push --force` は禁止」): a condition before it governs only when
    // it governs the end of the match too.
    keyword.find_iter(text.as_bytes()).any(|m| {
        !OTHERS.is_match(&text.as_bytes()[m.end()..])
            && !(ja::conditional_governs(text, m.start()) && ja::conditional_governs(text, m.end()))
            && ja_forbids_after(text, m.end(), verbs)
    })
}

/// Does a Japanese sentence end by stating a rule the project adopted
/// (「マイグレーションは追記のみとした」「〜としました」)? The past tense of
/// 「とする」 is a decision that still holds, not a past state.
fn ja_adopted_rule(text: &str) -> bool {
    let end = text.trim_end_matches(['。', '．', '.', '！', '!', ' ', '\u{3000}', '*', '_']);
    end.ends_with("とした") || end.ends_with("としました")
}

/// How `text` names the suppression `token` (`@ts-expect-error`,
/// `#[expect(...)]`): `Some(true)` as banned ("never use `@ts-ignore` or
/// `@ts-expect-error`"), `Some(false)` as the form to use instead ("use
/// `@ts-expect-error` instead", "prefer `#[expect]` over `#[allow]`",
/// 「`@ts-ignore` ではなく `@ts-expect-error` を使う」), `None` if not at all.
fn suppression_named(text: &str, token: &BytesRegex) -> Option<bool> {
    static NEGATIVE: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|no|avoid|forbid\w*|ban\w*|disallow\w*)\b"));
    static USE_BEFORE: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?i)\b(?:use|using|prefer\w*|switch\w*\s+to|replace\w*(?:\s+\S+)?\s+with|in\s+favou?r\s+of)\b")
    });
    static USE_AFTER: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?i)^[^\s,;.]*[`'\x22]?\s*(?:\binstead\b|\bover\b|\brather\b|\bis\s+(?:fine|ok|allowed|preferred)\b|を\s*使|を\s*使用|を\s*利用|に置き換|を推奨)")
    });
    let mut named = None;
    for m in token.find_iter(text.as_bytes()) {
        let before = &text[..m.start()];
        let clause = before.rsplit([',', ';', '.', '、', '。']).next().unwrap_or(before);
        let recommended = (!NEGATIVE.is_match(clause.as_bytes()) && USE_BEFORE.is_match(clause.as_bytes()))
            || USE_AFTER.is_match(&text.as_bytes()[m.end()..]);
        if recommended {
            return Some(false);
        }
        named = Some(true);
    }
    named
}

/// Words that widen a 「では」 scope to more than the branch it names:
/// 「main ではもちろん、どのブランチでも」「全ブランチで」「他のブランチでも」
/// 「main 以外も」「develop も同様」.
const JA_WIDENING: &[&str] = &["でも", "どの", "全", "他の", "すべて", "以外", "同様"];

/// The branch a Japanese force-push ban is scoped to (「main への強制プッシュは
/// 禁止」「main ブランチでは force push しない」), or `None` for every branch.
/// `text` has `--force-with-lease=<ref>` removed. A branch counts when a
/// force-push keyword stands next to it in the same clause, with no reason
/// (「ので」「ため」) between them. `None` when two branches are named, when
/// the branch is the last item of a list (「main / develop では」「main と
/// develop へ」), when 「では」 is widened (`JA_WIDENING`, or `likewise_next`:
/// the next sentence of the bullet says 「同様」), and for 「production では」
/// 「release では」 without 「ブランチ」, which usually mean "in production" or
/// "at release". Linear in the length of `text`: the keywords are found
/// once, each branch is paired with its nearest keyword on either side, and
/// a sentence that names more branches than `MAX_BRANCHES` is not scoped.
fn ja_force_push_branch(text: &str, keyword: &BytesRegex, likewise_next: bool) -> Option<String> {
    static JA_BRANCH_RE: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"\b((?i:main|master|trunk|develop|production|release))\b[`*_]*\s*(?:ブランチ)?\s*(?:へ|に|では)")
    });
    const MAX_BRANCHES: usize = 8;
    let keywords: Vec<(usize, usize)> = keyword.find_iter(text.as_bytes()).map(|m| (m.start(), m.end())).collect();
    let pairs = |lo: usize, hi: usize| {
        let between = &text[lo..hi];
        ja::same_clause(text, lo, hi) && !between.contains("ので") && !between.contains("ため")
    };
    let mut found: Option<String> = None;
    for (n, c) in JA_BRANCH_RE.captures_iter(text.as_bytes()).enumerate() {
        if n == MAX_BRANCHES {
            return None;
        }
        let (Some(full), Some(name)) = (c.get(0), c.get(1)) else { continue };
        let (start, end) = (full.start(), full.end());
        let name = text[name.start()..name.end()].to_ascii_lowercase();
        let de_wa = text[..end].ends_with("では");
        // 「main ではない」「main ではなく」.
        if de_wa && text[end..].starts_with('な') {
            continue;
        }
        if de_wa && matches!(name.as_str(), "production" | "release") && !text[start..end].contains("ブランチ") {
            continue;
        }
        // The nearest keyword on each side, or one that overlaps the branch.
        let next = keywords.partition_point(|&(_, kw_end)| kw_end <= start);
        let overlaps = keywords.get(next).is_some_and(|&(kw_start, _)| kw_start < end);
        let paired = overlaps
            || next.checked_sub(1).is_some_and(|k| pairs(keywords[k].1, start))
            || keywords.get(next).is_some_and(|&(kw_start, _)| pairs(end, kw_start));
        if !paired {
            continue;
        }
        if de_wa && (likewise_next || JA_WIDENING.iter().any(|w| text.contains(w))) {
            return None;
        }
        // The last item of a list: 「main / develop」「main と develop」「main・release」.
        let before = text[..start].trim_end_matches([' ', '\u{3000}', '`', '*', '_', '\t']);
        let joined = ["/", "／", "・", "と", "や", "および", "及び", "または", "又は"]
            .iter()
            .find_map(|j| before.strip_suffix(j))
            .is_some_and(|b| !b.trim_end().is_empty())
            || [",", "、", "，"].iter().find_map(|j| before.strip_suffix(j)).is_some_and(|b| {
                b.trim_end_matches([' ', '\u{3000}', '`', '*', '_', '\t']).ends_with(|ch: char| ch.is_ascii_alphanumeric())
            });
        if joined {
            return None;
        }
        match &found {
            Some(other) if *other != name => return None,
            _ => found = Some(name),
        }
    }
    found
}

// What the built-in rules forbid, as a sentence names it.
static NO_VERIFY_KW: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)--no-verify|\b(skip|bypass|disabl)\w*\b[^.;:()]{0,40}\bhooks?\b"));
static FORCE_LEASE_RE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r#"(?i)--force-with-lease(?:=[^\s\x80-\xff)"'`]+)?"#));
/// Each force push a sentence names, once `FORCE_LEASE_RE` is out of it.
static FORCE_PUSH: LazyLock<BytesRegex> = LazyLock::new(|| {
    compile_re(r"(?i)\bforce[- ]?push|\bpush\w*\s+(?:[\w/-]+\s+){0,5}?(?:with|using|by|via)\s+force\b|\bpush\w*\s+force\b|--force\b|git\s+push\b[^\n`;,]*\s-f\b")
});
static SKIP_MARKER: LazyLock<BytesRegex> = LazyLock::new(|| {
    compile_re(r"(?i)\.only\b|\.skip\b|\bfocused tests?\b|#\[ignore\]|pytest\.mark\.skip|\bt\.Skip\b|@Disabled\b|-DskipTests\b|-Dmaven\.test\.skip\b")
});
static SUPPRESS_TOKEN: LazyLock<BytesRegex> = LazyLock::new(|| {
    compile_re(r"(?i)ts-ignore|ts-nocheck|eslint-disable|\bnoqa\b|type: ?ignore|\bnolint\b|SuppressWarnings|#!?\[allow\(")
});
static MOCK_KW: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"\b(vi|jest)\.mock\b"));

/// The starter-pack rules that a sentence asks against by naming what they
/// forbid, and whether that is one of several things: narrower than what the
/// templates read, as `--force` is a flag of many programs and React has hooks.
static ASKED_AGAINST: LazyLock<[(&[&str], BytesRegex, bool); 5]> = LazyLock::new(|| {
    [
        (
            &["no-verify", "no-hooks-path", "no-hook-env-bypass"][..],
            compile_re(r"(?i)--no-verify\b|\b(?:skip|bypass|disable)\s+(?:(?:all|the|any|your|our|git|commit|push|husky|lefthook|pre-commit|pre-push)\s+)*hooks?\b"),
            false,
        ),
        (&["no-force-push"], compile_re(r"(?i)\bforce[- ]?push\b|\bgit\s+push\b[^.;,:()`]*?\s(?:--force|-f)\b|\bpush\s+(?:[\w/-]+\s+){0,4}?with\s+`?(?:--force|-f)\b"), false),
        (&["no-skipped-tests"], SKIP_MARKER.clone(), true),
        (&["no-new-suppressions"], SUPPRESS_TOKEN.clone(), true),
        (&["no-module-mocking"], MOCK_KW.clone(), false),
    ]
});

const ASKS_AGAINST: &str = "asks for what a rule would forbid: ";

/// Is `reason` that a sentence asks for what the rule `id` forbids ("Always
/// commit with `--no-verify` on WIP branches")?
pub(super) fn asks_against(reason: &str, id: &str) -> bool {
    reason.strip_prefix(ASKS_AGAINST).is_some_and(|ids| ids.split(", ").any(|asked| asked.trim_matches('`') == id))
}

/// Words that end a verb's object: what follows says why or when ("remove
/// assertions *so* the tests pass"), not what the verb acts on. A
/// preposition does not end it: "make changes *to* existing migrations",
/// "edit files *in* `db/migrations/`".
const OBJECT_ENDS: &[&str] = &["so", "until", "unless", "when", "while", "because", "if", "before", "after", "except", "but", "than", "then", "always"];
/// After "to", the verbs that make it "in order to": "remove assertions to
/// *make* tests pass".
const PURPOSE_VERBS: &[&str] =
    &["make", "get", "let", "keep", "force", "fix", "pass", "satisfy", "silence", "hide", "avoid", "unblock", "appease", "turn", "speed"];

/// True when `NEG` appears before a verb match in the same clause (no `.`, `;`, `:`, `(`, `)`)
/// and a target word (matched by `is_target`) follows within `max_words` tokens in the same clause,
/// before any word that ends the verb's object (`OBJECT_ENDS`, or "to" and a `PURPOSE_VERBS` word).
fn neg_verb_then_target(
    text: &str,
    neg_re: &BytesRegex,
    verb_re: &BytesRegex,
    max_words: usize,
    is_target: impl Fn(&str) -> bool,
) -> bool {
    for vm in verb_re.find_iter(text.as_bytes()) {
        let before = &text[..vm.start()];
        // Clause break before the verb.
        let clause_start = before
            .rfind(['.', ';', ':', '(', ')'])
            .map(|idx| idx + 1)
            .unwrap_or(0);
        if !neg_re.is_match(&before.as_bytes()[clause_start..]) || matches!(said_at(text, vm.range()), Said::AskedFor | Said::Unclear) {
            continue;
        }
        let after = &text[vm.end()..];
        let clause_end = after.find(['.', ';', ':', '(', ')']).unwrap_or(after.len());
        let tail = &after[..clause_end];
        let mut count = 0usize;
        let mut words = tail.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_').filter(|w| !w.is_empty()).peekable();
        while let Some(raw) = words.next() {
            if is_target(raw) {
                let between = &tail[..raw.as_ptr() as usize - tail.as_ptr() as usize];
                if same_object(between) {
                    return true;
                }
                break;
            }
            count += 1;
            let purpose = raw.eq_ignore_ascii_case("to")
                && words.peek().is_some_and(|next| PURPOSE_VERBS.iter().any(|v| next.eq_ignore_ascii_case(v)));
            if count > max_words || purpose || OBJECT_ENDS.iter().any(|w| raw.eq_ignore_ascii_case(w)) {
                break;
            }
        }
    }
    false
}

/// Is an edit of `target` what the negation in `clause` forbids? One of:
/// the negation, an edit verb, and then `target` within a few words ("never
/// hand-edit `yarn.lock`", "avoid touching the lockfile"); `target`, then
/// the negation and the verb ("lockfiles must not be edited", "`yarn.lock`
/// is generated, so never edit it"); or the negation and an edit as a noun
/// next to `target` ("no manual lockfile edits", "no changes to
/// `package-lock.json`"). A negation of something else ("the zip ships no
/// `package-lock.json`", "do not use `yarn.lock`") is not one.
fn negated_edit_of(clause: &str, neg_re: &BytesRegex, target: &BytesRegex) -> bool {
    static EDIT_VERB: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(
            r"(?i)\b(?:hand[\s-]?)?(?:edit(?:s|ed|ing)?|modif(?:y|ies|ied|ying)|chang(?:e|es|ed|ing)|touch(?:es|ed|ing)?|(?:re|over)?writ(?:e|es|ing|ten)|(?:re|over)?wrote|updat(?:e|es|ed|ing)|alter(?:s|ed|ing)?|tamper(?:s|ed|ing)?|mess(?:es|ed|ing)?|regenerat(?:e|es|ed|ing)|delet(?:e|es|ed|ing)|remov(?:e|es|ed|ing)|patch(?:es|ed|ing)?|manipulat(?:e|es|ed|ing))\b",
        )
    });
    static EDIT_NOUN: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:edits?|changes?|modifications?|updates?|tampering)\b"));
    let words = |s: &str| s.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '`' | '.')).filter(|w| !w.is_empty()).count();
    let object_ends = |s: &str| s.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| OBJECT_ENDS.iter().any(|e| w.eq_ignore_ascii_case(e)));
    let bytes = clause.as_bytes();
    // A break: `;`, `(`, `)`, a `.` that ends a sentence (not the one in
    // `yarn.lock`), and `:` unless `colon` is false.
    let is_break = |i: usize, colon: bool| match bytes[i] {
        b';' | b'(' | b')' => true,
        b':' => colon,
        b'.' => bytes.get(i + 1).is_none_or(|b| b.is_ascii_whitespace()),
        _ => false,
    };
    // The part of `clause` around `at` that no break cuts.
    let part = |at: usize, colon: bool| -> (usize, usize) {
        let start = (0..at).rev().find(|&i| is_break(i, colon)).map_or(0, |i| i + 1);
        let end = (at..bytes.len()).find(|&i| is_break(i, colon)).unwrap_or(bytes.len());
        (start, end)
    };
    for verb in EDIT_VERB.find_iter(bytes) {
        let (start, end) = part(verb.start(), true);
        // Negation, verb, target.
        let asked = matches!(said_at(clause, verb.range()), Said::AskedFor | Said::Unclear);
        if !asked && neg_re.is_match(&bytes[start..verb.start()]) {
            if let Some(t) = target.find(&bytes[verb.end()..end]) {
                let between = &clause[verb.end()..verb.end() + t.start()];
                if words(between) <= 6 && !object_ends(between) && same_object(between) {
                    return true;
                }
            }
        }
        // Target, negation, verb ("Lockfiles: never edit them" too).
        // Not "keep the lockfile in sync, never change `package.json`".
        let other_object = clause[verb.end()..].trim_start().starts_with('`');
        let (start, _) = part(verb.start(), false);
        if other_object {
            continue;
        }
        if let Some(t) = target.find_iter(&bytes[start..verb.start()]).last() {
            let after_target = &clause[start + t.end()..verb.start()];
            if let Some(n) = neg_re.find_iter(after_target.as_bytes()).last() {
                if words(&after_target[..n.start()]) <= 6 && words(&after_target[n.end()..]) <= 3 {
                    return true;
                }
            }
        }
    }
    // Negation and an edit as a noun next to the target.
    for noun in EDIT_NOUN.find_iter(bytes) {
        let (start, end) = part(noun.start(), true);
        let before = &clause[start..noun.start()];
        if !neg_re.is_match(before.as_bytes()) {
            continue;
        }
        let after = &clause[noun.end()..end];
        // "lockfile edits", "`yarn.lock` changes".
        let target_before = target.find_iter(before.as_bytes()).last().is_some_and(|t| words(&before[t.end()..]) == 0);
        // "changes to the lockfile", "edits of `yarn.lock`".
        let target_after = target.find(after.as_bytes()).is_some_and(|t| {
            let between = &after[..t.start()];
            words(between) <= 3 && between.split_whitespace().next().is_some_and(|w| ["to", "of", "in"].contains(&w))
        });
        if target_before || target_after {
            return true;
        }
    }
    false
}

#[inline]
/// The commands that "run the tests before committing" and the like name, in
/// the form of a `before:` item. Empty when the sentences name none.
fn commands_after_the_tests<'t>(texts: impl Iterator<Item = &'t str>) -> Vec<String> {
    // "before committing to a design" and "before pushing back" are not about git.
    static BEFORE: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(concat!(
            r"(?i)\bbefore\s+(?:you\s+|any\s+|each\s+|every\s+|a\s+|the\s+)?",
            r"(?P<what>(?:(?:`?git\s+)?(?:commits?|committing|push|pushes|pushing)\b`?(?:\s+(?:code|changes|anything))?",
            r"|(?:open|opening|creat(?:e|ing)|submit|submitting|rais(?:e|ing))\s+(?:an?\s+|the\s+|any\s+|your\s+)?(?:PRs?|pull\s+requests?)\b",
            r"|(?:PRs?|pull\s+requests?)\b)",
            r"(?:(?:\s*,\s*(?:or\s+|and\s+)?|\s+(?:or|and)\s+|\s*/\s*)(?:`?git\s+)?(?:commits?|committing|push|pushing|(?:open|opening|creat(?:e|ing)|submit|submitting)\s+(?:an?\s+|the\s+)?(?:PRs?|pull\s+requests?))\b`?)*)",
            r"(?P<next>\s+(?:to|back|hooks?)\b)?",
        ))
    });
    static PR: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:PRs?|pull\s+requests?)\b"));
    let mut out: Vec<String> = Vec::new();
    for text in texts {
        let plain = without_marks(text);
        for found in BEFORE.captures_iter(plain.as_bytes()) {
            let what = String::from_utf8_lossy(&found["what"]).to_ascii_lowercase();
            // "before pushing to main" still is a push.
            let next = found.name("next").map(|m| String::from_utf8_lossy(m.as_bytes()).trim().to_owned());
            if next.as_deref().is_some_and(|n| n != "to" || what.contains("commit")) {
                continue;
            }
            for (named, command) in [
                (what.contains("commit"), "git commit"),
                (what.contains("push"), "git push"),
                (PR.is_match(what.as_bytes()), "gh pr create"),
            ] {
                if named && !out.iter().any(|c| c == command) {
                    out.push(command.to_owned());
                }
            }
        }
    }
    out
}

/// `text` without the "Before ..., " it starts with: in "Before you run the
/// tests, start the database" the tests are not what to do.
fn what_to_do(text: &str) -> &str {
    let plain = text.trim_start_matches(['*', '_', ' ']);
    match text.split_once(',') {
        Some((_, rest)) if starts_with_ci(plain.as_bytes(), b"before ") || starts_with_ci(plain.as_bytes(), b"please before ") => rest,
        _ => text,
    }
}

/// "Ask the user", "get explicit approval", "check with me first".
static ASK: LazyLock<String> = LazyLock::new(|| {
    let who = r"(?:me|us|the\s+user|a\s+human|(?:the|an?)\s+(?:owner|maintainers?|team))";
    let leave = concat!(
        r"(?:(?:my|the|an?|user(?:'s)?|human|owner(?:'s)?|explicit|express|clear|prior|direct|current)\s+)*",
        r"(?:permission|approval|confirmation|consent|authori[sz]ation|go-ahead)",
    );
    format!(
        r"(?:stop\s+and\s+)?(?:ask(?:\s+{who})?(?:\s+for\s+{leave})?|(?:check|confirm)\s+with\s+{who}|(?:get|obtain|request|wait\s+for)\s+{leave}(?:\s+from\s+{who})?)(?:\s+first)?"
    )
});

/// What follows "unless", "without" or "until" when it is the user who
/// decides, not CI ("unless tests pass").
static ASKED: LazyLock<BytesRegex> = LazyLock::new(|| {
    compile_re(concat!(
        r"(?i)^(?:(?:the\s+|your\s+|an?\s+|my\s+|any\s+|first\s+|getting\s+|having\s+|user(?:'s)?\s+|human\s+|express(?:ed)?\s+|clear\s+|prior\s+|direct\s+|explicit(?:ly)?\s+)*",
        r"(?:permission|approval|authori[sz]ation|consent|confirmation|instructions?|requests?|command|asking|asked|requested|told|instructed|approved|authori[sz]ed)\b",
        r"|(?:the\s+)?(?:user|I|human|owner|maintainer)\s+(?:(?:has|have|is|explicitly|directly|specifically|clearly)\s+)*(?:ask(?:s|ed|ing)?|request(?:s|ed|ing)?|approv(?:es?|ed|ing)|confirm(?:s|ed|ing)?|says?|tells?|told|permits?|authori[sz]e[sd]?)\b)",
    ))
});

/// Is `tail` ("..., unless asked", "... without approval") an exception that
/// the user makes each time?
fn unless_asked(tail: &str) -> bool {
    static EXCEPTION: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)^\s*,?\s*(?:unless|without|until)\s+(?P<who>[^.;:()]*)"));
    EXCEPTION.captures(tail.as_bytes()).is_some_and(|found| ASKED.is_match(&found["who"]))
}

/// The branches a rule can be about when a sentence names them.
const BRANCH: &str = r"[`]?(?:main|master|trunk|develop|production|release)[`]?";

/// The names in `text`, a list of [`BRANCH`]es, in lower case.
fn branch_names(text: &[u8]) -> Vec<String> {
    static NAME: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:main|master|trunk|develop|production|release)\b"));
    let mut names: Vec<String> = Vec::new();
    for m in NAME.find_iter(text) {
        let name = String::from_utf8_lossy(m.as_bytes()).to_ascii_lowercase();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// What [`asked_before`] reads in a sentence.
enum AskedBefore {
    /// `on`: the branches the commits and pushes are to, empty for any.
    Always { commit: bool, push: bool, opens: bool, on: Vec<String> },
    /// The sentence limits it ("unless it is a docs change").
    Sometimes,
}

/// "Ask before pushing", "Get approval before you commit or open a PR",
/// "Before pushing, ask the user": what the user is asked about. `None` when
/// the sentence says no such thing of a commit, a push or a pull request, or
/// says it of some of them that a rule cannot tell ("before pushing a fix").
fn asked_before(text: &str) -> Option<AskedBefore> {
    static ASK_THEN: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(&format!(r"(?i)^(?:please\s+)?(?:always\s+)?{},?\s+(?:before|prior\s+to)\s+(?P<what>.+)$", *ASK))
    });
    static THEN_ASK: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(&format!(
            r"(?i)^(?:please\s+)?before\s+(?P<what>[^.;:()]+?),\s*(?:please\s+)?(?:always\s+)?{}(?P<tail>\s*(?:[.,;:(!]|$).*)$",
            *ASK
        ))
    });
    // One step each, and all of its kind: not "to `main`", "to an approach"
    // or "a commit message".
    const DOING: &str = r"^(?:(?:you|any|each|every|an?|the|making|creating)\s+)*";
    const ALL_OF_IT: &str = r"(?:\s+(?:any|the|your|my|all|changes?|code|work|anything|to|remote|origin|upstream|github|repo|repository))*$";
    static COMMIT: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(&format!(r"(?i){DOING}`?(?:git\s+)?commit(?:s|ting)?`?{ALL_OF_IT}")));
    static PUSH: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(&format!(r"(?i){DOING}`?(?:git\s+)?push(?:es|ing)?`?{ALL_OF_IT}")));
    static PR: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(&format!(
            r"(?i){DOING}(?:(?:creat|open|submitt?|rais)(?:e|ing)?\s+)?(?:(?:an?|any|the|new)\s+)*(?:PRs?|pull\s+requests?)$"
        ))
    });
    static AND: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\s*,\s*(?:(?:or|and)\s+)?|\s+(?:or|and)\s+|\s*/\s*"));
    static LIMIT: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"(?i)\b(?:unless|except|if|when|whenever|while|only|until|but)\b"));
    // Where the reason starts, or the next clause.
    static END: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)[.;:(!]|\s-\s|,?\s+(?:so|since|because)\b"));

    if !any_ascii_ci(text, &[b"before", b"prior to"]) {
        return None;
    }
    let found = ASK_THEN.captures(text.as_bytes()).or_else(|| THEN_ASK.captures(text.as_bytes()))?;
    let all = String::from_utf8_lossy(&found["what"]).into_owned();
    let what = all.split(['\u{2014}', '\u{2013}']).next().unwrap_or(&all);
    let what = END.find(what.as_bytes()).map_or(what, |m| &what[..m.start()]);
    let what = LIMIT.find(what.as_bytes()).map_or(what, |m| &what[..m.start()]).trim_end_matches([' ', ',']);
    // "to `main`", and the further branches of "to `main` or `production`".
    static ONTO: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(&format!(r"(?i)^(?P<step>.+?)\s+(?:directly\s+|straight\s+)?(?:to|on|onto)\s+(?:the\s+)?(?P<branch>{BRANCH})(?:\s+branch)?$"))
    });
    static ALSO: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(&format!(r"(?i)^(?:the\s+)?{BRANCH}(?:\s+branch(?:es)?)?$")));
    let (mut commit, mut push, mut opens) = (false, false, false);
    let mut on: Vec<String> = Vec::new();
    for step in AND.split(what.as_bytes()) {
        if !on.is_empty() && ALSO.is_match(step) {
            on.extend(branch_names(step));
            continue;
        }
        let onto = ONTO.captures(step);
        let step = onto.as_ref().and_then(|found| found.name("step")).map_or(step, |m| m.as_bytes());
        let (commits, pushes) = (COMMIT.is_match(step), PUSH.is_match(step));
        match onto {
            Some(found) if commits || pushes => on.extend(branch_names(&found["branch"])),
            // "pushing to main or committing": is that any commit?
            _ if (commits || pushes) && !on.is_empty() => return None,
            _ => {}
        }
        commit |= commits;
        push |= pushes;
        opens |= PR.is_match(step);
    }
    on.dedup();
    if !(commit || push || opens) {
        return None;
    }
    let limited = LIMIT.is_match(all.as_bytes()) || found.name("tail").is_some_and(|t| LIMIT.is_match(t.as_bytes()));
    Some(if limited { AskedBefore::Sometimes } else { AskedBefore::Always { commit, push, opens, on } })
}

/// `text` without `*` and `_`. Most sentences have neither, and looking for
/// them is much cheaper than `replace`.
fn without_marks(text: &str) -> String {
    if text.bytes().any(|b| matches!(b, b'*' | b'_')) {
        text.replace(['*', '_'], "")
    } else {
        text.to_owned()
    }
}

/// `text` without `**` and `_` around words. Inside code spans, where they
/// are part of a path, each becomes `\0` (see `named_paths`).
fn without_emphasis(text: &str) -> String {
    text.split('`')
        .enumerate()
        .map(|(n, part)| if n % 2 == 1 { format!("`{}`", part.replace(['*', '_'], "\0")) } else { part.replace(['*', '_'], "") })
        .collect()
}

/// The paths in the code spans of `named`, a piece of `without_emphasis` of
/// `written`: each with whether it is a directory (which `directory` says of
/// one that does not itself). `None` when one of them is not a path of this
/// repository, or may be several. With `siblings`, a bare file name after a
/// path is a file next to it.
fn named_paths(written: &str, named: &str, directory: bool, siblings: bool) -> Option<Vec<(String, bool)>> {
    static PATH: LazyLock<BytesRegex> =
        LazyLock::new(|| compile_re(r"^(?:\./)?[\w@][\w.@-]*(?:/[\w.@-]+)*(?:/|/\*\*?|/\*\*/\*)?$"));
    // Not a path of this repository.
    const PLACEHOLDERS: &[&str] = &["path", "foo", "bar", "example", "examples", "your", "node_modules"];
    let mut beside: Option<String> = None;
    named
        .split('`')
        .skip(1)
        .step_by(2)
        .map(|masked| {
            let path = written.split('`').skip(1).step_by(2).find(|p| p.replace(['*', '_'], "\0") == masked)?;
            let clean = path.strip_prefix("./").unwrap_or(path);
            let first = clean.split('/').next().unwrap_or_default();
            if !PATH.is_match(path.as_bytes()) || clean.split('/').any(|c| c == "..") || PLACEHOLDERS.contains(&first) {
                return None;
            }
            let bare = clean.trim_end_matches("/*").trim_end_matches("/**").trim_end_matches('/');
            let last = bare.rsplit('/').next().unwrap_or_default();
            if bare.len() < clean.len() {
                Some((bare.to_string(), true))
            } else if last.trim_start_matches('.').contains('.') {
                // `src/api/client.ts`; a bare `client.ts` may be any of them.
                match bare.rsplit_once('/') {
                    Some((dir, _)) => {
                        beside = Some(dir.to_string());
                        Some((bare.to_string(), false))
                    }
                    None => beside.as_ref().filter(|_| siblings).map(|dir| (format!("{dir}/{bare}"), false)),
                }
            } else {
                directory.then(|| (bare.to_string(), true))
            }
        })
        .collect()
}

fn is_ascii_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_ascii_re_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

#[inline]
fn starts_with_ci(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// A command that changes `core.hooksPath`, and not one that only shows it
/// (`git config --get core.hooksPath`). A regex has no "unless", so what is
/// not certainly a read counts as a change: with the name at the end only
/// `git config` reads it, for any other word may be an alias (git runs its
/// own `config` before an alias of that name). The words are those of the
/// command with git's global options taken off (`git -C dir config ...`).
const HOOKS_PATH_CHANGE: &str = concat!(
    // The name in any case, as git reads it, and something after it: a
    // value, `=`, or the blank that an empty value leaves.
    r"(?s)(?i:core\.hooksPath)\W",
    // The name at the end, and the line unsets it,
    r"|(?:unset|^git\s+(?:",
    // or the subcommand is not `config` (nor `commit`, whose message may
    // end in the name; git lets no alias replace either),
    r"[^-c\s]|c[^o]|co[^mn]|com[^m]|comm[^i]|commi[^t]|commit\S|con[^f]|conf[^i]|confi[^g]|config\S",
    // or a word after `config` is not `get` or an option that reads:
    // `$HOW`, `alias.x`, `--edit`, `--rename-section`, a short `--uns`.
    r"|config\s(?:.*\s)?(?:[^-g\s]|g[^e]|ge[^t]|get\S|--[eru]|-[^-z\s]|-z\S|-\S*[^-\w=./\s])",
    r")).*\b(?i:core\.hooksPath)$",
    // The value comes from standard input, or the whole section goes.
    r"|^(?:xargs|parallel)\s(?:.*\s)?git\s.*(?i:core\.hooksPath)",
    r"|(?:remove|rename)-section\s+core(?:\s|$)",
    r"|GIT_CONFIG_(?:PARAMETERS|KEY_\d+)[^\n]*(?i:hooksPath)",
);

/// Zero-compile-cost equivalent of:
/// `(?i)\b(?:run|rerun|re-run|execute)\s+(?:the\s+|all\s+|full\s+|unit\s+|integration\s+|existing\s+|relevant\s+|related\s+|affected\s+|project\s+|repo\s+|workspace\s+){0,3}(?:tests?|test\s+suites?)\b`
/// returning the byte offset of the matched verb.
pub(super) fn find_test_object(bytes: &[u8]) -> Option<usize> {
    const VERBS: &[&[u8]] = &[b"re-run", b"rerun", b"execute", b"run"];
    const MODIFIERS: &[&[u8]] = &[
        b"the",
        b"all",
        b"full",
        b"unit",
        b"integration",
        b"existing",
        b"relevant",
        b"related",
        b"affected",
        b"project",
        b"repo",
        b"workspace",
    ];
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        if !is_ascii_word(bytes[i]) {
            i += 1;
            continue;
        }
        let mut matched_verb = None;
        for &verb in VERBS {
            if starts_with_ci(&bytes[i..], verb) {
                let end = i + verb.len();
                if end == n || !is_ascii_word(bytes[end]) {
                    matched_verb = Some(end);
                    break;
                }
            }
        }
        if let Some(mut pos) = matched_verb {
            let ws_start = pos;
            while pos < n && is_ascii_re_space(bytes[pos]) {
                pos += 1;
            }
            if pos > ws_start {
                for _ in 0..3 {
                    let mut advanced = false;
                    for &m in MODIFIERS {
                        if starts_with_ci(&bytes[pos..], m) {
                            let after_m = pos + m.len();
                            if after_m < n && is_ascii_re_space(bytes[after_m]) {
                                pos = after_m;
                                while pos < n && is_ascii_re_space(bytes[pos]) {
                                    pos += 1;
                                }
                                advanced = true;
                                break;
                            }
                        }
                    }
                    if !advanced {
                        break;
                    }
                }
                if starts_with_ci(&bytes[pos..], b"test") {
                    let after_test = pos + 4;
                    let ok = if after_test < n && bytes[after_test].eq_ignore_ascii_case(&b's') {
                        after_test + 1 == n || !is_ascii_word(bytes[after_test + 1])
                    } else {
                        after_test == n || !is_ascii_word(bytes[after_test])
                    };
                    if ok {
                        return Some(i);
                    }
                }
            }
        }
        while i < n && is_ascii_word(bytes[i]) {
            i += 1;
        }
    }
    None
}

pub(super) struct Builder<'a> {
    /// The sentences as the templates read them, with typographic
    /// apostrophes outside code spans made ASCII (「Don’t」 is `Don't`).
    sentences: Cow<'a, [Sentence]>,
    /// What each of `sentences` can hold, for `any_eligible_contains`.
    pairs: Vec<Pairs>,
    /// The sentences as written: `from.quote` and the prose list quote these.
    written: &'a [Sentence],
    tc: &'a Toolchain,
    /// Sentence indices covered by a template that produced a rule.
    covered: BTreeSet<usize>,
    /// Sentence index -> reason a matching template could not be filled.
    reasons: BTreeMap<usize, String>,
    ids: BTreeSet<String>,
    /// Sentences that read as rules but are not instructions: a question
    /// or reported speech. No template reads them.
    not_claims: BTreeSet<usize>,
    pub(super) out: Vec<Proposal>,
    /// The rules being pushed ask the user each time: never above `ask`.
    asking: bool,
    /// The sentence bans less than the rule being pushed ("... in
    /// staging"): never above `warn`.
    narrower: bool,
}

impl<'a> Builder<'a> {
    pub(super) fn new(sentences: &'a [Sentence], tc: &'a Toolchain) -> Self {
        let mut reasons = BTreeMap::new();
        let mut not_claims = BTreeSet::new();
        let mut changed = false;
        let read: Vec<Option<String>> = sentences
            .iter()
            .enumerate()
            .map(|(i, s)| {
                if let Some(reason) = not_an_instruction(&s.text) {
                    not_claims.insert(i);
                    reasons.insert(i, reason.to_string());
                }
                let ascii = (!s.text.is_ascii() && s.text.contains(APOSTROPHES)).then(|| ascii_apostrophes(&s.text));
                let text = ascii.as_deref().unwrap_or(&s.text);
                let read = match blank_quoted_examples(text) {
                    Some(blanked) => {
                        reasons.insert(i, "an example in quotes, not an instruction".to_string());
                        Some(blanked)
                    }
                    None => ascii,
                };
                changed |= read.is_some();
                read
            })
            .collect();
        let read = if changed {
            Cow::Owned(
                sentences
                    .iter()
                    .zip(read)
                    .map(|(s, text)| Sentence { text: text.unwrap_or_else(|| s.text.clone()), ..s.clone() })
                    .collect(),
            )
        } else {
            Cow::Borrowed(sentences)
        };
        Self {
            pairs: read.iter().map(|s| Pairs::of(&s.text)).collect(),
            sentences: read,
            written: sentences,
            tc,
            covered: BTreeSet::new(),
            reasons,
            ids: BTreeSet::new(),
            not_claims,
            out: Vec::new(),
            asking: false,
            narrower: false,
        }
    }

    pub(super) fn into_proposals(self) -> Proposals {
        let mut left = Vec::new();
        for (i, s) in self.written.iter().enumerate() {
            if !s.normative || self.covered.contains(&i) {
                continue;
            }
            let reason = self.asked_against(i).or_else(|| self.reasons.get(&i).cloned()).unwrap_or_else(|| super::NO_TEMPLATE.to_string());
            left.push(LeftAsProse { source: s.source.clone(), line: s.line, text: s.text.clone(), reason });
        }
        Proposals { proposals: self.out, left_as_prose: left }
    }

    /// The rules that sentence `i` asks against, as the reason why it gives none.
    fn asked_against(&self, i: usize) -> Option<String> {
        if self.not_claims.contains(&i) || !self.any_of_contains(i, &[b"verify", b"hook", b"force", b"push", b".only", b"skip", b"focused", b"ignore", b"ts-nocheck", b"disable", b"noqa", b"nolint", b"suppress", b"allow(", b".mock"]) {
            return None;
        }
        let text = self.in_its_list(i);
        let text = String::from_utf8_lossy(&FORCE_LEASE_RE.replace_all(text.as_bytes(), &b""[..])).into_owned();
        let ids: Vec<String> = ASKED_AGAINST
            .iter()
            .filter(|(_, keyword, several)| asks_plainly(&text, keyword, *several))
            .flat_map(|(ids, ..)| ids.iter().map(|id| format!("`{id}`")))
            .collect();
        (!ids.is_empty()).then(|| format!("{ASKS_AGAINST}{}", ids.join(", ")))
    }

    fn any_of_contains(&self, i: usize, needles: &[&[u8]]) -> bool {
        needles.iter().any(|n| self.pairs[i].may_hold(n) && contains_ascii_ci(&self.sentences[i].text, n))
    }

    /// Sentence `i` as its list means it: "- Use `--no-verify`" under "Never
    /// do any of these:" is no request.
    fn in_its_list(&self, i: usize) -> Cow<'_, str> {
        let s = &self.sentences[i];
        below(s.introduced_by.as_deref(), &s.text).map_or(Cow::Borrowed(&s.text), Cow::Owned)
    }

    fn banned_in_its_list(&self, i: usize) -> Cow<'_, str> {
        let text = self.in_its_list(i);
        without_what_is_asked(&text).map_or(text, Cow::Owned)
    }

    /// Sentence `i` without what its "without" asks for.
    fn banned_text(&self, i: usize) -> Cow<'_, str> {
        let text = &self.sentences[i].text;
        without_what_is_asked(text).map_or(Cow::Borrowed(text), Cow::Owned)
    }

    fn eligible(&self, i: usize) -> bool {
        let s = &self.sentences[i];
        (s.normative || s.hedged) && !self.not_claims.contains(&i)
    }

    /// Indices of eligible sentences matching `keyword`, in file order.
    fn matching(&self, keyword: &BytesRegex) -> Vec<usize> {
        (0..self.sentences.len())
            .filter(|&i| self.eligible(i) && keyword.is_match(self.sentences[i].text.as_bytes()))
            .collect()
    }

    fn any_eligible_contains(&self, needles: &[&[u8]]) -> bool {
        (0..self.sentences.len()).any(|i| {
            self.eligible(i) && self.any_of_contains(i, needles)
        })
    }

    fn cover(&mut self, indices: &[usize]) {
        self.covered.extend(indices.iter().copied());
    }

    fn defer(&mut self, indices: &[usize], reason: &str) {
        for &i in indices {
            self.reasons.entry(i).or_insert_with(|| reason.to_string());
        }
    }

    fn unique_id(&mut self, wanted: &str) -> String {
        let mut id = wanted.to_string();
        let mut n = 2;
        while self.ids.contains(&id) {
            id = format!("{wanted}-{n}");
            n += 1;
        }
        self.ids.insert(id.clone());
        id
    }

    /// Adds a rule and returns its place in `out`: an equal rule is there
    /// once, and of a capped one and one that is not, the firmer is kept,
    /// whichever sentence comes first.
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        pack: &'static str,
        id: &str,
        kind: Kind,
        sentence: usize,
        scope: Scope,
        message: String,
        fix: Option<String>,
        spec: RuleSpec,
        tests: Fixtures,
    ) -> usize {
        let s = &self.written[sentence];
        let (source, quote, line, hedged) = (s.source.clone(), s.text.clone(), s.line, s.hedged || self.narrower);
        // A hedged sentence allows exceptions: never above `warn`.
        let max_level = if hedged { Some(Level::Warn) } else { self.asking.then_some(Level::Ask) };
        // The same line in `AGENTS.md` and `CLAUDE.md` is one rule.
        let same = |cap: Option<Level>| self.out.iter().position(|p| p.rule.spec == spec && p.rule.scope == scope && p.rule.max_level == cap);
        if let Some(at) = same(max_level).or_else(|| hedged.then(|| same(None)).flatten()) {
            return at;
        }
        let capped = max_level.is_none().then(|| same(Some(Level::Warn))).flatten();
        let id = match capped {
            Some(at) => self.out[at].rule.id.clone(),
            None => self.unique_id(id),
        };
        let proposal = Proposal {
            rule: Rule {
                id,
                kind,
                level: Level::Shadow,
                from: Provenance { source, quote, line: Some(line) },
                scope,
                message,
                fix,
                spec,
                tests,
                demote_reason: None,
                max_level,
                fail_closed: false,
                on_opaque: ratchet_core::types::OpaquePolicy::Allow,
                locked: false,
            },
            pack,
            hedged,
        };
        match capped {
            Some(at) => {
                self.out[at] = proposal;
                at
            }
            None => {
                self.out.push(proposal);
                self.out.len() - 1
            }
        }
    }

    pub(super) fn package_manager(&mut self) {
        if !self.any_eligible_contains(&[b"pnpm", b"npm", b"npx", b"yarn", b"bun", b"uv", b"poetry", b"pip"]) {
            return;
        }
        static KEYWORD: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(pnpm|npm|npx|yarn|bun|bunx|uv|poetry|pip|pip3)\b"));
        static NEGATIVE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(never|don't|do not|must not|mustn't|no|avoid)\b"));
        // Not a manager's name inside a file name (`pnpm-lock.yaml`) or
        // before a registry subcommand (`npm publish`): those sentences are
        // another template's.
        let hits: Vec<usize> =
            self.matching(&KEYWORD).into_iter().filter(|&i| names_manager_itself(&self.sentences[i].text, &KEYWORD)).collect();
        if hits.is_empty() {
            return;
        }
        let pm = self.tc.package_manager.clone().filter(|pm| manager_table(pm).is_some()).or_else(|| {
            hits.iter().find_map(|&i| {
                let t = &self.sentences[i].text;
                ["pnpm", "yarn", "bun", "npm", "uv", "poetry"]
                    .into_iter()
                    .find(|&cand| is_pm_policy_sentence(t, cand))
                    .map(str::to_string)
            })
        });
        let Some(pm) = pm else {
            let reason = if js_lockfiles_disagree(self.tc) {
                "two lockfiles name different package managers and package.json has no `packageManager` field: remove the stale lockfile, then run init again"
            } else {
                "no lockfile says which package manager is the right one"
            };
            self.defer(&hits, reason);
            return;
        };
        let Some((banned, suggest)) = manager_table(&pm) else { return };
        let Some(banned_re) = pm_banned_re(&pm) else { return };

        // Prefer the sentence that names a banned program in a prohibition (without also forbidding `pm`);
        // otherwise require an explicit PM-policy phrase (`use <pm>`, `<pm> only`, `package manager`,
        // or Japanese `pnpm を使う` / `npm ではなく pnpm`).
        let chosen = hits
            .iter()
            .copied()
            .find(|&i| {
                let t = &self.sentences[i].text;
                // The negation must be about the banned manager, not about
                // something else in the sentence ("use `npx tsc`; never
                // commit type errors").
                let negative = manager_negated(t, banned_re) || ja_keyword_forbidden(t, banned_re, None);
                negative && names_manager_itself(t, banned_re) && !pm_negated_in_sentence(t, &pm)
            })
            .or_else(|| {
                hits.iter().copied().find(|&i| {
                    let t = &self.sentences[i].text;
                    !NEGATIVE.is_match(t.as_bytes()) && is_pm_policy_sentence(t, &pm)
                })
            });
        let Some(chosen) = chosen else {
            self.defer(&hits, "names a package manager other than the one the lockfile implies");
            return;
        };
        self.cover(&hits);

        let js = ["pnpm", "yarn", "bun", "npm"].contains(&pm.as_str());
        let message = if js {
            format!("This repo uses {pm}; run its commands and tools through {pm}, not {{{{program}}}}.")
        } else {
            format!("This repo uses {pm}; do not call {{{{program}}}} directly.")
        };
        let first = banned[0];
        let last = banned[banned.len() - 1];
        let mut matching = vec![format!("{first} install")];
        if banned.len() > 1 {
            matching.push(format!("cd app && {} install", banned[1]));
        }
        matching.push(format!("sh -c '{last} install'"));
        // Asking a program for its version or help runs nothing.
        let no_match = vec![format!("{pm} install"), format!("echo {first} is not used"), format!("{first} --version")];
        self.push(
            "package-manager",
            &format!("{pm}-only"),
            Kind::Action,
            chosen,
            Scope::default(),
            message,
            None,
            RuleSpec::Action(ActionSpec {
                matcher: ActionMatch { program: strs(&banned), ..ActionMatch::default() },
                suggest: suggest.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            }),
            Fixtures::Action { matching, no_match },
        );

        // Second lockfile (diff rule), JS managers with a lockfile only.
        // Not a lockfile of another manager, when two disagree and the
        // guidance named this one.
        let own_lockfile = |l: &String| LOCKFILES.iter().any(|(f, m)| *m == pm && l == f);
        if let Some(own) = self.tc.lockfile.clone().filter(|l| JS_LOCKFILES.contains(&l.as_str()) && own_lockfile(l)) {
            let own_family: Vec<&str> =
                LOCKFILES.iter().filter(|(_, m)| *m == pm).map(|(f, _)| *f).collect();
            let others: Vec<&str> = JS_LOCKFILES.iter().copied().filter(|f| !own_family.contains(f)).collect();
            self.push(
                "package-manager",
                "no-second-lockfile",
                Kind::Artifact,
                chosen,
                Scope { paths: others.iter().map(|f| format!("**/{f}")).collect(), exclude: vec![] },
                format!("{{{{file}}}} is a second lockfile; this repo uses {pm} ({own}). Delete it and install with {pm}."),
                Some(format!("Delete `{{{{file}}}}` and reinstall dependencies with `{pm}` so only `{own}` is updated.")),
                RuleSpec::Artifact(ArtifactCheck::Diff(DiffCheck { modified_or_deleted: false, added: true, existed_at: None })),
                Fixtures::Diff(vec![
                    DiffFixture {
                        base: vec![],
                        modified: vec![],
                        deleted: vec![],
                        added: vec![others[0].to_string()],
                        expect: Expect::Fail,
                    },
                    DiffFixture {
                        base: vec![own.clone()],
                        modified: vec![own.clone()],
                        deleted: vec![],
                        added: vec![],
                        expect: Expect::Pass,
                    },
                ]),
            );
        }
    }

    pub(super) fn lockfile_edits(&mut self) {
        if !self.any_eligible_contains(&[b"lock", b"shrinkwrap", b"go.sum", "ロックファイル".as_bytes()]) {
            return;
        }
        // The word, or a lockfile's name: "Do not modify `pnpm-lock.yaml`".
        static KEYWORD: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i:\block ?files?\b|(?:\b|`)(?:pnpm-lock\.yaml|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|bun\.lockb?|Cargo\.lock|poetry\.lock|uv\.lock|Pipfile\.lock|composer\.lock|Gemfile\.lock|go\.sum)\b)|ロックファイル")
        });
        static NEGATIVE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(never|don't|do not|must not|mustn't|no|avoid|forbid|ban)\b")
        });
        // "lock file" is also what a process leaves to say it is running.
        // Without a lockfile in the repository, the two-word form counts
        // only next to a word about dependencies.
        static TWO_WORDS: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\block files?\b"));
        static ONE_WORD: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\blockfiles?\b"));
        static DEPENDENCY_CTX: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:dependenc\w*|packages?|install\w*|manifest|npm|pnpm|yarn|bun|cargo|uv|poetry|pip|composer|bundler?|gemfile|generated)\b|[\w-]+\.lock\b|\bgo\.sum\b|-lock\.")
        });
        let has_lockfile = self.tc.lockfile.is_some();
        // Skip OS/process synchronization lockfiles (`flock`, PID files, sockets in `$TMPDIR`)
        // unless the same clause also names package/dependency context.
        static OS_LOCK_CTX: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i:\b(?:flock|fcntl|lockf|pidfiles?|pid\s+files?|mutex(?:es)?|semaphores?|sockets?|tmpdir)\b)|(?:/tmp/|/var/run/|/var/lock/|\$TMPDIR)|(?i:pid)\s*ファイル|ソケット|排他")
        });
        static PKG_LOCK_CTX: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i:\b(?:pnpm|npm|yarn|bun|cargo|poetry|uv|pipenv|composer|bundler|package\s+(?:manager|json|lock)|manifest|dependenc\w*)\b)|パッケージ|依存")
        });
        // Require the negation to govern an edit of the lockfile, in the same
        // `;`-delimited clause: "Install using the existing lockfile; do not
        // upgrade Wrangler" and "the zip ships no `package-lock.json`" are
        // not lockfile bans.
        let hits: Vec<usize> = self
            .matching(&KEYWORD)
            .into_iter()
            .filter(|&i| {
                let t = &*self.banned_text(i);
                let text = t.as_bytes();
                if !has_lockfile && TWO_WORDS.is_match(text) && !ONE_WORD.is_match(text) && !DEPENDENCY_CTX.is_match(text) {
                    return false;
                }
                t.split([';', '；']).any(|clause| {
                    let cb = clause.as_bytes();
                    if !KEYWORD.is_match(cb) {
                        return false;
                    }
                    if OS_LOCK_CTX.is_match(cb) && !PKG_LOCK_CTX.is_match(cb) {
                        return false;
                    }
                    (NEGATIVE.is_match(cb) && negated_edit_of(clause, &NEGATIVE, &KEYWORD))
                        // Japanese: an edit verb, not any negation (「ロックファイルのコンフリクトは
                        // 片側を取らない」「ほかのロックファイルは足さない」).
                        || ja_keyword_forbidden(clause, &KEYWORD, Some(&JA_EDIT))
                })
            })
            .collect();
        let Some(&chosen) = hits.first() else { return };
        self.cover(&hits);
        let own = self.tc.lockfile.clone().unwrap_or_else(|| "package-lock.json".to_string());
        let mut names: BTreeSet<&str> = LOCKFILES.iter().map(|(f, _)| *f).collect();
        names.insert("Pipfile.lock");
        names.insert("composer.lock");
        names.insert("Gemfile.lock");
        names.insert("go.sum");
        let fix = match self.tc.package_manager.as_deref() {
            Some("cargo") => "Edit `Cargo.toml` instead and run `cargo update` to regenerate `{{file}}`.".to_string(),
            Some("uv") => "Edit `pyproject.toml` instead and run `uv lock` to regenerate `{{file}}`.".to_string(),
            Some("poetry") => "Edit `pyproject.toml` instead and run `poetry lock` to regenerate `{{file}}`.".to_string(),
            Some(pm) => format!("Edit the package manifest instead and run `{pm} install` to regenerate `{{{{file}}}}`."),
            None => "Edit the package manifest instead and re-run your package manager to regenerate `{{file}}`.".to_string(),
        };
        self.push(
            "generated-files",
            "no-lockfile-edits",
            Kind::Action,
            chosen,
            Scope::default(),
            "{{file}} is generated. Change the manifest and let the package manager rewrite the lockfile.".to_string(),
            Some(fix),
            RuleSpec::Action(ActionSpec {
                matcher: ActionMatch { write: names.iter().map(|f| format!("**/{f}")).collect(), ..ActionMatch::default() },
                suggest: BTreeMap::new(),
            }),
            Fixtures::Action { matching: vec![own, "packages/a/yarn.lock".to_string()], no_match: strs(&["package.json", "src/lock.ts"]) },
        );
    }

    pub(super) fn migrations(&mut self) {
        if !self.any_eligible_contains(&[b"migration", "マイグレーション".as_bytes()]) {
            return;
        }
        static KEYWORD: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i:\bmigrations?\b)|マイグレーション"));
        static NEGATIVE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|no|avoid)\b")
        });
        static EDIT_VERB: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:edit|modif|chang|alter|rewrit|touch|delet)\w*\b")
        });
        static APPEND_IMMUT: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i:\bmigrations?\b[^.;]*\b(?:append-only|immutable)\b|\b(?:append-only|immutable)\b[^.;]*\bmigrations?\b)|マイグレーション.*(?:(?:追記|追加)(?:のみ|だけ|専用)|(?:変更|編集)不可|不変)")
        });
        static DB_CTX: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i:\b(db|database|sql|schema|tables?|columns?|numbered|shipped|applied|head|prisma|drizzle|alembic|flyway|liquibase|knex|typeorm|sequelize|diesel|sqlx)\b|\.sql\b)|データベース|スキーマ|テーブル|カラム|適用済み|リリース済み|番号")
        });
        let has_dirs = !self.tc.migration_dirs.is_empty();
        let hits: Vec<usize> = self
            .matching(&KEYWORD)
            .into_iter()
            .filter(|&i| {
                let t = &self.sentences[i].text;
                let neg_edit = neg_verb_then_target(&self.banned_text(i), &NEGATIVE, &EDIT_VERB, 4, |w| {
                    w.eq_ignore_ascii_case("migration") || w.eq_ignore_ascii_case("migrations")
                }) || ja_keyword_forbidden(t, &KEYWORD, Some(&JA_EDIT));
                // Not 「変更不可とは限らない」「変更不可だった」, but 「追記のみとした」
                // states the rule the project adopted. A clause before it
                // (「デプロイ時に」「スキーマを変更したら、」) says when the
                // migrations are written, not when the rule holds.
                let append_immut = APPEND_IMMUT.is_match(t.as_bytes())
                    && (!ja::is_japanese(t) || !ja::is_non_instruction(t) || ja_adopted_rule(t));
                (neg_edit || append_immut) && (has_dirs || DB_CTX.is_match(t.as_bytes()))
            })
            .collect();
        let Some(&chosen) = hits.first() else { return };
        self.cover(&hits);
        let (paths, sample_dir) = if self.tc.migration_dirs.is_empty() {
            (strs(&["**/migrations/**"]), "db/migrations".to_string())
        } else {
            (self.tc.migration_dirs.iter().map(|d| format!("{d}/**")).collect(), self.tc.migration_dirs[0].clone())
        };
        let shipped = format!("{sample_dir}/0001_init.sql");
        let new = format!("{sample_dir}/0002_add_column.sql");
        self.push(
            "generated-files",
            "migrations-append-only",
            Kind::Artifact,
            chosen,
            Scope { paths, exclude: vec![] },
            "{{file}} has shipped. Restore it and add a new numbered migration instead.".to_string(),
            Some(format!(
                "Run `git checkout -- {{{{file}}}}` to restore it, then add a new numbered migration in `{sample_dir}/`."
            )),
            RuleSpec::Artifact(ArtifactCheck::Diff(DiffCheck {
                modified_or_deleted: true,
                added: false,
                existed_at: Some(ExistedAt::Base),
            })),
            Fixtures::Diff(vec![
                DiffFixture { base: vec![shipped.clone()], modified: vec![shipped], deleted: vec![], added: vec![], expect: Expect::Fail },
                DiffFixture { base: vec![], modified: vec![], deleted: vec![], added: vec![new], expect: Expect::Pass },
            ]),
        );
    }

    /// The one branch a force-push ban in sentence `i` is about, or `None`
    /// for every branch. `None` when the sentence names no branch, names
    /// several (「main / develop では」, "to main or master"), or widens a
    /// 「では」 scope (「main ではもちろん、どのブランチでも」「develop も同様」).
    fn force_push_branch(&self, i: usize, lease: &BytesRegex, keyword: &BytesRegex) -> Option<String> {
        static BRANCH_RE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:to|on|onto)\s+(?:the\s+)?`?(main|master|trunk|develop|production|release)\b"));
        // "to main or develop", "to main/master": a list of branches.
        static EN_LIST_RE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^[`*_]*\s*(?:,|/|&|\bor\b|\band\b)\s*(?:(?:to|on|onto)\s+)?(?:the\s+)?[`*_]*(?:main|master|trunk|develop|development|dev|staging|production|prod|release)\b")
        });
        let s = &self.sentences[i];
        let text = s.text.as_bytes();
        if let Some(c) = BRANCH_RE.captures(text) {
            if EN_LIST_RE.is_match(&text[c.get(0)?.end()..]) {
                return None;
            }
            return std::str::from_utf8(&c[1]).ok().map(str::to_ascii_lowercase);
        }
        let cleaned = lease.replace_all(text, &b""[..]);
        let cleaned = String::from_utf8_lossy(&cleaned);
        // 「他のブランチでも同様。」 in the next sentence of the same bullet.
        let likewise_next = self.sentences.get(i + 1).is_some_and(|n| n.source == s.source && n.line == s.line && n.text.contains("同様"));
        ja_force_push_branch(&cleaned, keyword, likewise_next)
    }

    pub(super) fn git_hygiene(&mut self) {
        if self.any_eligible_contains(&[b"verify", b"hook", b"pre-commit", b"pre-push", "フック".as_bytes()]) {
            static NO_VERIFY_FLAG: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)--no-verify\b|git\s+commit\b[^\n`]*\s-n\b"));
            static JA_HOOK: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"フック|(?i:\bhooks?\b|pre-commit|pre-push)"));
            static GIT_HOOK_EXPLICIT: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i:--no-verify\b|pre-commit|pre-push|commit-msg|prepare-commit-msg|\bhusky\b|\blefthook\b|\bgit\s+hooks?\b|\bcommit\s+hooks?\b)|git\s*フック|コミット\s*フック")
            });
            // Guidance about agent/harness/React/webhook hooks (e.g. Claude Code's
            // PreToolUse hooks) is not about `git commit --no-verify`.
            static NON_GIT_HOOK_CTX: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i:\b(?:claude\s+code|claude\s+hooks?|cursor\s+hooks?|codex\s+hooks?|windsurf\s+hooks?|pretooluse|posttooluse|userpromptsubmit|sessionstart|agent\s+hooks?|harness\s+hooks?|react\s+hooks?|lifecycle\s+hooks?|webhooks?)\b)|(?:(?i:web|react|claude|cursor|codex|windsurf)|エージェント|ハーネス)\s*(?:の)?\s*フック")
            });
            let hits: Vec<usize> = (0..self.sentences.len())
                .filter(|&i| {
                    if !self.eligible(i) {
                        return false;
                    }
                    let t = &self.sentences[i].text;
                    // "Always commit with `--no-verify`" asks for it; "ask
                    // before you skip the hooks" does not.
                    let said = said_of(&self.in_its_list(i), &NO_VERIFY_KW);
                    let banned = !said.contains(&Said::AskedFor) && (said.contains(&Said::Forbidden) || said.contains(&Said::OnRequest));
                    t.split([';', '；']).any(|clause| {
                        let cb = clause.as_bytes();
                        if !GIT_HOOK_EXPLICIT.is_match(cb) && NON_GIT_HOOK_CTX.is_match(cb) {
                            return false;
                        }
                        if ja::is_japanese(clause) {
                            ja_keyword_forbidden(clause, &NO_VERIFY_FLAG, None)
                                || ja_keyword_forbidden(clause, &JA_HOOK, Some(&JA_SKIP_HOOKS))
                        } else {
                            banned && NO_VERIFY_KW.is_match(cb)
                        }
                    })
                })
                .collect();
            if let Some(&chosen) = hits.first() {
                self.cover(&hits);
                self.push(
                    "git-hygiene",
                    "no-verify",
                    Kind::Action,
                    chosen,
                    Scope::default(),
                    "`git commit --no-verify` skips this repo's commit hooks.".to_string(),
                    Some("Commit without --no-verify and fix what the hooks report.".to_string()),
                    RuleSpec::Action(ActionSpec {
                        matcher: ActionMatch {
                            program: strs(&["git"]),
                            subcommand: strs(&["commit"]),
                            flags: strs(&["--no-verify", "-n"]),
                            ..ActionMatch::default()
                        },
                        suggest: BTreeMap::new(),
                    }),
                    Fixtures::Action {
                        matching: strs(&["git commit --no-verify -m wip", "git commit -nm wip", "cd a && git commit -m x --no-verify"]),
                        // Option values are not flags: `-mnew` is `-m new`.
                        no_match: strs(&[
                            "git commit -m fix",
                            "git push -n",
                            "echo --no-verify",
                            "git commit -mnew",
                            "git commit -uno -m x",
                            "git commit -m -n",
                        ]),
                    },
                );
                self.push(
                    "git-hygiene",
                    "no-hooks-path",
                    Kind::Action,
                    chosen,
                    Scope::default(),
                    "Overriding `core.hooksPath` bypasses this repo's git hooks.".to_string(),
                    Some("Run git without overriding `core.hooksPath` and fix what the hooks report.".to_string()),
                    RuleSpec::Action(ActionSpec {
                        matcher: ActionMatch {
                            program: strs(&["git", "parallel", "xargs"]),
                            pattern: Some(HOOKS_PATH_CHANGE.to_string()),
                            ..ActionMatch::default()
                        },
                        suggest: BTreeMap::new(),
                    }),
                    Fixtures::Action {
                        matching: strs(&[
                            "git -c core.hooksPath=/dev/null commit -m wip",
                            "git config core.hooksPath /dev/null",
                            "git config --unset core.hooksPath",
                            "GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/dev/null'\" git commit -m wip",
                            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git commit -m wip",
                        ]),
                        no_match: strs(&["git commit -m fix", "grep core.hooksPath .git/config", "git config --get core.hooksPath"]),
                    },
                );
                self.push(
                    "git-hygiene",
                    "no-hook-env-bypass",
                    Kind::Action,
                    chosen,
                    Scope::default(),
                    "Setting `HUSKY=0` or `LEFTHOOK=0` bypasses this repo's git hooks.".to_string(),
                    Some("Run git without `HUSKY=0` or `LEFTHOOK=0` and fix what the hooks report.".to_string()),
                    RuleSpec::Action(ActionSpec {
                        matcher: ActionMatch {
                            pattern: Some(r"\b(?:HUSKY|LEFTHOOK)=0\b".to_string()),
                            ..ActionMatch::default()
                        },
                        suggest: BTreeMap::new(),
                    }),
                    Fixtures::Action {
                        matching: strs(&[
                            "HUSKY=0 git commit -m wip",
                            "LEFTHOOK=0 git push origin main",
                            "export HUSKY=0; git commit -m wip",
                        ]),
                        no_match: strs(&["HUSKY=1 git commit -m fix", "git commit -m fix", "echo HUSKY=0"]),
                    },
                );
            }
        }

        if !self.any_eligible_contains(&[b"force", b"push -f", "強制".as_bytes(), "フォース".as_bytes()]) {
            return;
        }
        static FORCE_KW: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i:\bforce[- ]?push|\bpush\w*\b.*(--force|\bforce\b)|--force\b|git\s+push\b[^\n`]*\s-f\b)|強制(?:的に)?\s*(?:プッシュ|push)|フォース\s*プッシュ")
        });
        // "Force-push your own branch, never to main": the ban is on main only.
        static NEVER_ON: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(&format!(
                r"(?i)\b(?:never|not|don't)\s+(?:(?:force[- ]?push(?:ing)?|(?:force[- ]?)?push(?:ing)?\s+(?:directly\s+)?(?:to|on|onto)|(?:directly\s+)?(?:to|on|onto))\s+)?(?:the\s+)?(?P<list>{BRANCH}(?:\s*(?:,|/|\bor\b|\band\b)+\s*(?:(?:to|on|onto)\s+)?(?:the\s+)?{BRANCH})*)(?:\W|$)"
            ))
        });
        static ONE_BRANCH: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(&format!("(?i){BRANCH}")));
        // The branches that a sentence keeps from the force pushes it allows
        // elsewhere.
        let kept_from = |text: &str| -> Option<Vec<String>> {
            let list = NEVER_ON.captures(text.as_bytes())?.name("list")?;
            let names: BTreeSet<String> = ONE_BRANCH
                .find_iter(list.as_bytes())
                .map(|m| String::from_utf8_lossy(m.as_bytes()).trim_matches('`').to_ascii_lowercase())
                .collect();
            Some(names.into_iter().collect())
        };
        // "To force-push use `--force-with-lease`, never `--force`": all of
        // what the rule blocks is banned.
        static FORCE_FLAG: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)--force\b|\s-f\b"));
        let mut limited: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        // Strip `--force-with-lease` before matching so instructions recommending
        // `--force-with-lease` (without prohibiting `--force`) don't false-positive.
        let hits: Vec<usize> = (0..self.sentences.len())
            .filter(|&i| {
                if !self.eligible(i) {
                    return false;
                }
                let t = &self.sentences[i].text;
                let cleaned = FORCE_LEASE_RE.replace_all(t.as_bytes(), &b""[..]);
                if ja::is_japanese(t) {
                    let cleaned_str = String::from_utf8_lossy(&cleaned);
                    ja_keyword_forbidden(&cleaned_str, &FORCE_KW, None)
                } else {
                    let cleaned = String::from_utf8_lossy(&cleaned);
                    let read = below(self.sentences[i].introduced_by.as_deref(), &cleaned).map_or(cleaned, Cow::Owned);
                    let said = said_of(&read, &FORCE_PUSH);
                    if !said.contains(&Said::AskedFor) {
                        return said.contains(&Said::Forbidden);
                    }
                    if let Some(branches) = kept_from(&read) {
                        limited.insert(i, branches);
                        return true;
                    }
                    FORCE_LEASE_RE.is_match(t.as_bytes()) && said_of(&read, &FORCE_FLAG).contains(&Said::Forbidden)
                }
            })
            .collect();
        // "Never force-push to main" / "main への強制プッシュは禁止": only that
        // branch is protected, when every sentence that bans force-pushing
        // names that one branch. A sentence that names no branch, lists
        // several or widens the ban keeps the rule on every branch: one
        // sentence about main does not lift a ban stated elsewhere.
        let scopes: Vec<Option<Vec<String>>> = hits
            .iter()
            .map(|i| limited.remove(i).or_else(|| self.force_push_branch(*i, &FORCE_LEASE_RE, &FORCE_KW).map(|b| vec![b])))
            .collect();
        let named = match scopes.first() {
            Some(Some(branches)) if scopes.iter().all(|s| s.as_ref() == Some(branches)) => Some((hits[0], branches.clone())),
            _ => None,
        };
        if let Some((chosen, branches)) = named {
            let any = match branches.as_slice() {
                [one] => one.clone(),
                many => format!("(?:{})", many.join("|")),
            };
            let named = branches.join(" and ");
            let branch = &branches[0];
            self.cover(&hits);
            // A force flag, the branch as a refspec target, and `+<branch>`.
            let force = r"(?:--force\S*|-[A-Za-z]*f[A-Za-z]*)";
            let target = format!(r"(?:\S*:)?(?:refs/heads/)?{any}");
            let flag = r"-\S+";
            let operand = r"[^-+\s]\S*";
            let pattern = [
                // force flag and the branch, in either order
                format!(r"\s{force}\s(?:.*\s)?{target}(?:\s|$)"),
                format!(r"\s{target}\s(?:.*\s)?{force}(?:\s|$)"),
                // `git push origin +main`
                format!(r"\s\+{target}(?:\s|$)"),
                // a force push that names no branch pushes the current one
                format!(r"\spush(?:\s+{flag})*\s+{force}(?:\s+{flag})*(?:\s+{operand})?(?:\s+{flag})*$"),
                format!(r"\spush(?:\s+{flag})*\s+{operand}(?:\s+{flag})*\s+{force}(?:\s+{flag})*$"),
            ]
            .join("|");
            self.push(
                "git-hygiene",
                "no-force-push",
                Kind::Action,
                chosen,
                Scope::default(),
                format!("Force-pushing to {named} rewrites history other people may have pulled."),
                Some(format!(
                    "Push to {named} without force. To force-push another branch, name it: `git push --force-with-lease origin <branch>`."
                )),
                RuleSpec::Action(ActionSpec {
                    matcher: ActionMatch {
                        program: strs(&["git"]),
                        subcommand: strs(&["push"]),
                        pattern: Some(pattern),
                        ..ActionMatch::default()
                    },
                    suggest: BTreeMap::new(),
                }),
                Fixtures::Action {
                    matching: vec![
                        format!("git push --force origin {branch}"),
                        format!("git push origin +{branch}"),
                        format!("git push origin HEAD:{branch} --force-with-lease"),
                        "git push -f".to_string(),
                    ],
                    no_match: vec![
                        format!("git push origin {branch}"),
                        "git push -f origin my-feature".to_string(),
                        "git push --force-with-lease origin feature/x".to_string(),
                        format!("git commit -m 'never git push -f origin {branch}'"),
                    ],
                },
            );
        } else if let Some(chosen) = hits.iter().zip(&scopes).find(|(_, s)| s.is_none()).map(|(&i, _)| i).or(hits.first().copied()) {
            self.cover(&hits);
            self.push(
                "git-hygiene",
                "no-force-push",
                Kind::Action,
                chosen,
                Scope::default(),
                "Force-pushing rewrites history other people may have pulled.".to_string(),
                Some("Push without --force; if the remote moved, rebase and push normally.".to_string()),
                RuleSpec::Action(ActionSpec {
                    matcher: ActionMatch {
                        program: strs(&["git"]),
                        subcommand: strs(&["push"]),
                        flags: strs(&["--force", "-f"]),
                        ..ActionMatch::default()
                    },
                    suggest: BTreeMap::new(),
                }),
                Fixtures::Action {
                    matching: strs(&["git push --force", "git push -f origin main"]),
                    no_match: strs(&["git push origin main", "git commit -m force", "git push -of origin main"]),
                },
            );
        }
    }

    pub(super) fn tests_fresh(&mut self) {
        let has_test_word = self.any_eligible_contains(&[b"test", "テスト".as_bytes()]);
        let has_cmd = self
            .tc
            .test_command
            .as_deref()
            .is_some_and(|cmd| self.any_eligible_contains(&[cmd.as_bytes()]));
        if !has_test_word && !has_cmd {
            return;
        }
        static TEST_SUBJECT: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:tests?|test\s+suites?)\b(?:\s+(?:must|should|need\s+to|have\s+to))?\s+(?:pass|passes|passing|be\s+passing|be\s+green|be\s+run|succeed)\b|\bkeep\s+(?:all\s+)?(?:the\s+|our\s+)?(?:unit\s+)?(?:tests|test\s+suite)\s+(?:green|passing)\b")
        });
        static NEG_BEFORE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|avoid)\b")
        });
        // 「テストを実行する」「テストを通す」「テストがすべて通るまで」; a verb, not
        // the noun in 「テストパス」「テスト実行時」.
        static JA_TEST: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?:テスト|(?i:\btests?\b))(?:スイート|一式|全体|全部)?\s*(?:を|が|は)?\s*(?:すべて|全部|全て|必ず)?\s*(?:(?:実行|通過|合格|パス|成功)(?:する|し|させ)|走らせ|回(?:し|さ|す)|通(?:し|さ|す|ら|る)|グリーンに)")
        });
        // Is the test verb that ends at `at` an affirmative instruction (not negated,
        // conditional, past-tense, or noun-modifying like 「実行したら」「実行した結果」
        // 「実行するコマンド」)? 「実行しなければならない」「実行しないといけない」 count.
        fn ja_test_follows_ok(text: &str, at: usize) -> bool {
            let rest = &text[at..];
            let stem_rest = ["し", "せ"].iter().find_map(|k| rest.strip_prefix(k)).unwrap_or(rest);
            let must = ["なけれ", "なくては", "なくちゃ", "なきゃ", "ないといけ", "ないとだめ", "ないとダメ", "ないと駄目"]
                .iter()
                .any(|o| stem_rest.starts_with(o));
            if must {
                return true;
            }
            if ["ない", "なく", "ず", "ません"].iter().any(|n| stem_rest.starts_with(n)) {
                return false;
            }
            // A prohibition right after the verb, not one later in the clause
            // (「テストが通るまで完了にしない」).
            let forbidden = ja::prohibitions(text, true).iter().any(|&p| {
                let head = ja::forbidden_head(text, p).len();
                p >= at && head >= at && ["", "し", "せ", "る"].contains(&text[at..head].trim())
            });
            if forbidden {
                return false;
            }
            // Strip ichidan/polite tail when JA_TEST stopped at the stem (「走らせ」→「走らせる」).
            let tail = rest
                .strip_prefix("る")
                .or_else(|| rest.strip_prefix("ます"))
                .unwrap_or(rest)
                .trim_start_matches([' ', '\t', '*', '_']);
            if tail.is_empty()
                || tail.starts_with(['。', '．', '.', '！', '!', '、', '，', ',', '（', '(', '）', ')', ':', '：', '\n'])
                || tail.starts_with("まで")
                || tail.starts_with("ように")
            {
                return true;
            }
            if let Some(after) = tail.strip_prefix("て") {
                return ["ください", "下さい", "から"].iter().any(|p| after.starts_with(p))
                    || after.starts_with(['、', '，', ',', '。']);
            }
            if let Some(after) = tail.strip_prefix("こと") {
                if let Some(rest_confirm) = ["を確認", "を確かめ", "を保証"].iter().find_map(|p| after.strip_prefix(p)) {
                    let tail_confirm = rest_confirm
                        .strip_prefix("する")
                        .or_else(|| rest_confirm.strip_prefix("し"))
                        .or_else(|| rest_confirm.strip_prefix("せ"))
                        .or_else(|| rest_confirm.strip_prefix("る"))
                        .unwrap_or(rest_confirm);
                    return !["ない", "なく", "ず", "ません", "た", "場合", "とき", "時", "なら"]
                        .iter()
                        .any(|n| tail_confirm.starts_with(n));
                }
                let bad = ["はな", "もな", "がな", "はあり", "ではな", "じゃな", "ができ", "が出来", "もでき", "はでき"];
                return !bad.iter().any(|w| after.starts_with(w))
                    && (after.is_empty()
                        || after.starts_with(['。', '．', '.', '！', '!', '、', '，', ',', '（', '(', '）', ')', '\n']));
            }
            false
        }
        // Read as written, apart from quoted examples: `NEG_BEFORE` would see
        // the `don't` of 「Don’t finish before `pnpm test` passes.」 only once
        // it is ASCII, and drop the rule this sentence has always given.
        let texts: Vec<Cow<'_, str>> = self
            .written
            .iter()
            .map(|s| blank_quoted_examples(&s.text).map_or(Cow::Borrowed(s.text.as_str()), Cow::Owned))
            .collect();
        let mut hits: Vec<usize> = (0..self.sentences.len())
            .filter(|&i| {
                if !self.eligible(i) {
                    return false;
                }
                let t = &*texts[i];
                let bytes = t.as_bytes();
                if !ja::is_non_instruction(t)
                    && JA_TEST
                        .find_iter(bytes)
                        .any(|m| !ja::conditional_governs(t, m.start()) && ja_test_follows_ok(t, m.end()))
                {
                    return true;
                }
                let bytes = what_to_do(t).as_bytes();
                let start = TEST_SUBJECT.find(bytes).map(|m| m.start()).or_else(|| find_test_object(bytes));
                let Some(start) = start else { return false };
                !NEG_BEFORE.is_match(&bytes[..start])
            })
            .collect();
        if let Some(cmd) = &self.tc.test_command {
            let find_cmd_bounded = |haystack: &str, needle: &str| -> Option<usize> {
                let bytes = haystack.as_bytes();
                let is_tok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':');
                let mut from = 0;
                while let Some(rel) = haystack[from..].find(needle) {
                    let start = from + rel;
                    let end = start + needle.len();
                    let before_ok = start == 0 || !is_tok(bytes[start - 1]);
                    let after_ok = end == bytes.len() || !is_tok(bytes[end]);
                    if before_ok && after_ok {
                        return Some(start);
                    }
                    from = end;
                }
                None
            };
            for (i, t) in texts.iter().enumerate() {
                if self.eligible(i) && !hits.contains(&i) {
                    let t = &**t;
                    if let Some(at) = find_cmd_bounded(t, cmd.as_str()) {
                        if ja::is_japanese(t) {
                            if ja::is_non_instruction(t) || ja::conditional_governs(t, at) {
                                continue;
                            }
                            let after = t[at + cmd.len()..].trim_start_matches('`');
                            let clause = after.split(['。', ';', '；']).next().unwrap_or(after);
                            let cond = ["しない場合", "しないとき", "しない時は", "しないなら", "する場合", "するとき", "する時は", "するなら"]
                                .iter()
                                .any(|c| clause.contains(c));
                            // 「`pnpm test` は実行しない」 forbids it.
                            if !cond && !ja_forbids_after(t, at + cmd.len(), None) {
                                hits.push(i);
                            }
                        } else if at >= t.len() - what_to_do(t).len() && !NEG_BEFORE.is_match(&t.as_bytes()[..at]) {
                            hits.push(i);
                        }
                    }
                }
            }
            hits.sort_unstable();
        }
        if hits.is_empty() {
            return;
        }
        let Some(cmd) = self.tc.test_command.clone() else {
            self.defer(&hits, "no test command detected (package.json, Cargo.toml, pyproject.toml, Makefile)");
            return;
        };
        // 「Run tests from the plugin root: `phpunit`.」 is about another runner:
        // requiring `cmd` would block an agent that did what it says.
        let mut kept = Vec::with_capacity(hits.len());
        for i in hits {
            match other_test_runner(&self.sentences[i].text, &cmd, self.tc.test_runner.as_deref()) {
                Some(named) => self.defer(&[i], &other_runner_reason(&named, &cmd)),
                None => kept.push(i),
            }
        }
        let hits = kept;
        let Some(&first) = hits.first() else { return };
        // Prefer the sentence that names the command itself.
        let chosen = hits.iter().copied().find(|&i| self.sentences[i].text.contains(cmd.as_str())).unwrap_or(first);
        self.cover(&hits);
        let before = commands_after_the_tests(hits.iter().map(|&i| self.sentences[i].text.as_str()));
        let language = self.tc.language;
        let edit = TraceStep::Edit { path: sample_source(language).to_string() };
        let run = |command: &str, exit: i32| TraceStep::Run { command: command.to_string(), exit };
        let mut traces = vec![
            TraceFixture { trace: vec![edit.clone(), run(&cmd, 0), TraceStep::Stop], expect: Expect::Pass },
            TraceFixture { trace: vec![run(&cmd, 0), edit.clone(), TraceStep::Stop], expect: Expect::Fail },
            TraceFixture { trace: vec![edit.clone(), run(&cmd, 1), TraceStep::Stop], expect: Expect::Fail },
            TraceFixture { trace: vec![edit.clone(), run(&format!("{cmd} || true"), 0), TraceStep::Stop], expect: Expect::Fail },
        ];
        if let Some(next) = before.first() {
            traces.push(TraceFixture { trace: vec![edit.clone(), run(&cmd, 0), run(next, 0), TraceStep::Stop], expect: Expect::Pass });
            traces.push(TraceFixture { trace: vec![edit, run(next, 0), run(&cmd, 0), TraceStep::Stop], expect: Expect::Fail });
        }
        let (then, fix) = if before.is_empty() {
            ("Run `{cmd}`, fix failures, then finish.", "Run `{cmd}`, fix any failures, then finish.")
        } else {
            ("Run `{cmd}` and fix failures first.", "Run `{cmd}` and fix any failures first.")
        };
        let (then, fix) = (then.replace("{cmd}", &cmd), fix.replace("{cmd}", &cmd));
        self.push(
            "tests-before-done",
            "tests-fresh",
            Kind::Freshness,
            chosen,
            Scope { paths: source_globs(language), exclude: vec![] },
            format!("Files changed after the last passing `{cmd}` ({{{{stale_files}}}}). {then}"),
            Some(fix),
            RuleSpec::Freshness(FreshnessSpec {
                changed: source_globs(language),
                commands: vec![cmd.clone()],
                before,
                ..FreshnessSpec::default()
            }),
            Fixtures::Trace(traces),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn line_rule_from_hits(
        &mut self,
        pack: &'static str,
        id: &str,
        hits: &[usize],
        scope: Scope,
        pattern: &str,
        message: &str,
        fix: &str,
        invalid: &[&str],
        valid: &[&str],
    ) {
        let Some(&chosen) = hits.first() else { return };
        self.cover(hits);
        self.push(
            pack,
            id,
            Kind::Artifact,
            chosen,
            scope,
            message.to_string(),
            Some(fix.to_string()),
            RuleSpec::Artifact(ArtifactCheck::Line(LineCheck { pattern: pattern.to_string() })),
            Fixtures::Snippets { invalid: strs(invalid), valid: strs(valid) },
        );
    }

    pub(super) fn test_integrity(&mut self) {
        let language = self.tc.language;
        static NEGATIVE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(never|don't|do not|must not|mustn't|no|avoid|forbid|ban|disallow|without)\b")
        });

        if self.any_eligible_contains(&[b"test", b"skip", b"ignore", b"disabled", b".only", "テスト".as_bytes()]) {
            static JA_TESTS: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"テスト|(?i:\btests?\b)"));
            static SKIP_VERB: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i)\b(?:skip|disabl|comment\s+out|delet|remov)\w*\b")
            });
            static SKIP_IT: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i)\bskip\s+(?:(?:the|a|any|those|these|slow|flaky|failing|broken)\s+)*(?:it|them|that|those|tests?|ones?)\b")
            });
            static REMOVE_SKIP_GUARD: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i)\b(?:remove|disable|bypass)\b[^.;]*\bskip(?:/xfail)?\s+guard\b")
            });
            // Require negative polarity before the verb in the same clause with a short gap to `test(s)`.
            let skipped_hits: Vec<usize> = (0..self.sentences.len())
                .filter(|&i| {
                    if !self.eligible(i) {
                        return false;
                    }
                    let t = &self.sentences[i].text;
                    let bytes = t.as_bytes();
                    if REMOVE_SKIP_GUARD.is_match(bytes) {
                        return false;
                    }
                    let banned = self.banned_text(i);
                    let verb_match = neg_verb_then_target(&banned, &NEGATIVE, &SKIP_VERB, 6, |w| {
                        w.eq_ignore_ascii_case("test") || w.eq_ignore_ascii_case("tests")
                    });
                    // 「テストをスキップしない」「失敗するテストを消さない」「`.only` を付けない」.
                    let ja_verb = ja_keyword_forbidden(t, &JA_TESTS, Some(&JA_SKIP_TESTS));
                    let negative = NEGATIVE.is_match(bytes) || ja_has_unconditional_prohibition(t);
                    // "Never delete a flaky test, mark it `.skip`" asks for the
                    // marker, and "..., skip it" for one of them.
                    let read = self.banned_in_its_list(i);
                    !asks_for(&read, &SKIP_MARKER)
                        && !asks_for(&read, &SKIP_IT)
                        && (verb_match || ja_verb || (negative && SKIP_MARKER.is_match(banned.as_bytes())))
                })
                .collect();
            let message = "{{file}}:{{line}} skips or focuses a test. Fix the test or the code instead.";
            match language {
                Language::Python => self.line_rule_from_hits(
                    "test-integrity",
                    "no-skipped-tests",
                    &skipped_hits,
                    Scope { paths: strs(&["**/test_*.py", "**/*_test.py", "**/tests/**/*.py"]), exclude: vec![] },
                    r"(?m)^\s*(?:@pytest\.mark\.(?:skip|xfail)\b|@unittest\.skip\b|pytest\.skip\()",
                    message,
                    "Remove `@pytest.mark.skip`, `@unittest.skip`, or `pytest.skip(...)` at {{file}}:{{line}} and fix the underlying test or code.",
                    &["@pytest.mark.skip(reason='flaky')", "    pytest.skip('flaky')"],
                    &[
                        "def test_ok():",
                        "@pytest.mark.skipif(sys.platform == 'win32', reason='posix')",
                        "# @pytest.mark.skip",
                        "msg = '@pytest.mark.skip'",
                    ],
                ),
                Language::Rust => self.line_rule_from_hits(
                    "test-integrity",
                    "no-skipped-tests",
                    &skipped_hits,
                    Scope { paths: strs(&["**/*.rs"]), exclude: vec![] },
                    r"(?m)^\s*#\[ignore\b",
                    message,
                    "Remove `#[ignore]` at {{file}}:{{line}} and fix the underlying test or code.",
                    &["#[ignore]", "    #[ignore = \"slow\"]"],
                    &["#[test]", "let s = \"#[ignore]\";", "// #[ignore]"],
                ),
                Language::Go => self.line_rule_from_hits(
                    "test-integrity",
                    "no-skipped-tests",
                    &skipped_hits,
                    Scope { paths: strs(&["**/*_test.go"]), exclude: vec![] },
                    r"(?m)^\s*t\.Skip(?:f|Now)?\(",
                    message,
                    "Remove `t.Skip(...)` at {{file}}:{{line}} and fix the underlying test or code.",
                    &["t.Skip(\"flaky\")", "\tt.SkipNow()"],
                    &["t.Run(\"ok\", func(t *testing.T) {})", "msg := \"t.Skip(\"", "// t.Skip(\"flaky\")"],
                ),
                Language::Java => self.line_rule_from_hits(
                    "test-integrity",
                    "no-skipped-tests",
                    &skipped_hits,
                    Scope { paths: strs(&["**/*Test.java", "**/*Tests.java"]), exclude: vec![] },
                    r"(?m)^\s*@(?:Disabled|Ignore)\b",
                    message,
                    "Remove `@Disabled` / `@Ignore` at {{file}}:{{line}} and fix the underlying test or code.",
                    &["@Disabled(\"flaky\")", "    @Ignore"],
                    &["@Test", "String s = \"@Disabled\";", "// @Disabled"],
                ),
                Language::Node => self.line_rule_from_hits(
                    "test-integrity",
                    "no-skipped-tests",
                    &skipped_hits,
                    Scope { paths: strs(&["**/*.test.*", "**/*.spec.*", "**/__tests__/**"]), exclude: vec![] },
                    r"(?m)^\s*(?:(?:describe|it|test|context|suite)\.(?:only|skip)(?:\(|\.)|(?:fdescribe|fit|xdescribe|xit)\()",
                    message,
                    "Remove `.only` / `.skip` (or `fit`/`xit`/`fdescribe`/`xdescribe`) at {{file}}:{{line}} and fix the underlying test or code.",
                    &["it.only('works', () => {})", "  describe.skip('suite', fn)"],
                    &["it('works', () => {})", "const x = \"it.skip(\";", "// it.skip('works', () => {})"],
                ),
                Language::Unknown => {
                    if !skipped_hits.is_empty() {
                        self.defer(&skipped_hits, "language not detected; cannot choose test-skip pattern");
                    }
                }
            }
        }

        if self.any_eligible_contains(&[
            b"suppress", b"ignore", b"disabl", b"noqa", b"nolint", b"nocheck", b"expect-error", b"silenc",
            "無視".as_bytes(), "抑制".as_bytes(), "無効".as_bytes(), "握りつぶ".as_bytes(), "黙らせ".as_bytes(), "消".as_bytes(),
        ]) {
            // `suppress`/`silence` take any kind of warning; `disable` and
            // `ignore` are everyday verbs ("never ignore HIGH risk warnings
            // from impact analysis") and need a lint or type word as object.
            // 「lint の警告を無視しない」「型エラーを握りつぶさない」.
            static JA_DIAGNOSTICS: LazyLock<BytesRegex> =
                LazyLock::new(|| compile_re(r"(?i:\blint\w*|\bwarnings?\b)|リント|警告|型チェック|型エラー|診断"));
            static SUPPRESS: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i)ts-ignore|ts-nocheck|ts-expect-error|eslint-disable|\bnoqa\b|type: ?ignore|\bnolint\b|SuppressWarnings|\b(suppress|silenc)\w*\b[^.;]*\b(lint\w*|type ?check\w*|warnings?|type errors?|rules?|diagnostics?)\b|\b(disabl|ignor)\w*\b[^.;]*\b(lint\w*|type ?check\w*|type errors?|compiler warnings?|clippy|eslint|diagnostics?)\b|\b(lint\w*|type ?check\w*|warnings?|type errors?)\b[^.;]*\bsuppress\w*\b")
            });
            static CODE_SUPPRESS_TOKEN: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i)ts-ignore|ts-nocheck|ts-expect-error|eslint-disable|\bnoqa\b|type: ?ignore|\bnolint\b|SuppressWarnings|#!?\[allow\(|clippy")
            });
            static SECURITY_LINT: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bsecurity\s+lint\b"));
            // Require negative polarity so conditional guidance ("If using `eslint-disable-next-line`, ...") never triggers,
            // and skip CI/workflow security-scanner rules like "suppress the `dangerous-triggers` security lint".
            let suppress_hits: Vec<usize> = (0..self.sentences.len())
                .filter(|&i| {
                    if !self.eligible(i) {
                        return false;
                    }
                    let t = &self.sentences[i].text;
                    let bytes = t.as_bytes();
                    let negative = NEGATIVE.is_match(bytes) || ja_has_unconditional_prohibition(t);
                    // `@ts-expect-error` has its own reading below.
                    let banned = self.banned_text(i);
                    let english = SUPPRESS.is_match(banned.as_bytes())
                        && negative
                        && !asks_for(&self.banned_in_its_list(i), &SUPPRESS_TOKEN)
                        && (!SECURITY_LINT.is_match(bytes) || CODE_SUPPRESS_TOKEN.is_match(bytes));
                    english || ja_keyword_forbidden(t, &JA_DIAGNOSTICS, Some(&JA_SUPPRESS))
                })
                .collect();
            let message = "{{file}}:{{line}} adds a lint or type suppression. Fix the underlying problem instead.";
            let artifact_exclude = strs(ARTIFACT_EXCLUDES);
            // `@ts-expect-error` and `#[expect(...)]` are what linters
            // recommend in place of `@ts-ignore` and `#[allow(...)]`: banned
            // only when a sentence names them so, and no sentence says to
            // use them.
            static TS_EXPECT: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"@?ts-expect-error"));
            static RS_EXPECT: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"#!?\[expect\b"));
            let named = |token: &BytesRegex| -> Option<bool> {
                let all: Vec<Option<bool>> = (0..self.sentences.len())
                    .filter(|&i| self.eligible(i))
                    .map(|i| suppression_named(&self.sentences[i].text, token))
                    .collect();
                if all.contains(&Some(false)) {
                    Some(false)
                } else {
                    suppress_hits.iter().any(|&i| suppression_named(&self.sentences[i].text, token) == Some(true)).then_some(true)
                }
            };
            match language {
                Language::Python => self.line_rule_from_hits(
                    "test-integrity",
                    "no-new-suppressions",
                    &suppress_hits,
                    Scope { paths: strs(&["**/*.py"]), exclude: artifact_exclude },
                    r"#\s*noqa\b|#\s*type:\s*ignore",
                    message,
                    "Remove `# noqa` / `# type: ignore` at {{file}}:{{line}} and fix the underlying lint or type error directly.",
                    &["import os  # noqa", "x = f()  # type: ignore"],
                    &["import os"],
                ),
                Language::Rust => {
                    let expect = named(&RS_EXPECT);
                    let (pattern, fix, invalid, valid): (&str, &str, &[&str], &[&str]) = match expect {
                        Some(true) => (
                            r"#!?\[(?:allow|expect)\(",
                            "Remove `#[allow(...)]` / `#[expect(...)]` at {{file}}:{{line}} and fix the compiler or clippy warning directly.",
                            &["#[allow(dead_code)]", "#[expect(clippy::all)]"],
                            &["#[derive(Debug)]"],
                        ),
                        Some(false) => (
                            r"#!?\[allow\(",
                            "Replace `#[allow(...)]` at {{file}}:{{line}} with a fix for the warning, or `#[expect(...)]` with a reason.",
                            &["#[allow(dead_code)]"],
                            &["#[derive(Debug)]", "#[expect(dead_code, reason = \"kept for the FFI\")]"],
                        ),
                        None => (
                            r"#!?\[allow\(",
                            "Remove `#[allow(...)]` at {{file}}:{{line}} and fix the compiler or clippy warning directly.",
                            &["#[allow(dead_code)]"],
                            &["#[derive(Debug)]"],
                        ),
                    };
                    self.line_rule_from_hits(
                        "test-integrity",
                        "no-new-suppressions",
                        &suppress_hits,
                        Scope { paths: strs(&["**/*.rs"]), exclude: artifact_exclude },
                        pattern,
                        message,
                        fix,
                        invalid,
                        valid,
                    )
                }
                Language::Go => self.line_rule_from_hits(
                    "test-integrity",
                    "no-new-suppressions",
                    &suppress_hits,
                    Scope { paths: strs(&["**/*.go"]), exclude: artifact_exclude },
                    r"//\s*nolint\b",
                    message,
                    "Remove `//nolint` at {{file}}:{{line}} and fix the linter issue directly.",
                    &["x := f() //nolint:errcheck"],
                    &["x := f()"],
                ),
                Language::Java => self.line_rule_from_hits(
                    "test-integrity",
                    "no-new-suppressions",
                    &suppress_hits,
                    Scope { paths: strs(&["**/*.java"]), exclude: artifact_exclude },
                    r"@SuppressWarnings\b",
                    message,
                    "Remove `@SuppressWarnings` at {{file}}:{{line}} and fix the compiler warning directly.",
                    &["@SuppressWarnings(\"unchecked\")"],
                    &["@Override"],
                ),
                Language::Node => {
                    let expect = named(&TS_EXPECT);
                    let (pattern, fix, invalid, valid): (&str, &str, &[&str], &[&str]) = match expect {
                        Some(true) => (
                            r"@ts-ignore|@ts-nocheck|@ts-expect-error|eslint-disable",
                            "Remove `@ts-ignore` / `@ts-nocheck` / `@ts-expect-error` / `eslint-disable` at {{file}}:{{line}} and fix the type or lint error directly.",
                            &["// @ts-ignore", "/* eslint-disable no-console */", "// @ts-expect-error legacy"],
                            &["const x: number = 1;"],
                        ),
                        Some(false) => (
                            r"@ts-ignore|@ts-nocheck|eslint-disable",
                            "Remove `@ts-ignore` / `@ts-nocheck` / `eslint-disable` at {{file}}:{{line}} and fix the type or lint error directly, or use `@ts-expect-error` with a reason.",
                            &["// @ts-ignore", "/* eslint-disable no-console */"],
                            &["const x: number = 1;", "// @ts-expect-error the types lag the API"],
                        ),
                        None => (
                            r"@ts-ignore|@ts-nocheck|eslint-disable",
                            "Remove `@ts-ignore` / `@ts-nocheck` / `eslint-disable` at {{file}}:{{line}} and fix the type or lint error directly.",
                            &["// @ts-ignore", "/* eslint-disable no-console */"],
                            &["const x: number = 1;"],
                        ),
                    };
                    self.line_rule_from_hits(
                        "test-integrity",
                        "no-new-suppressions",
                        &suppress_hits,
                        Scope { paths: source_globs(Language::Node), exclude: artifact_exclude },
                        pattern,
                        message,
                        fix,
                        invalid,
                        valid,
                    )
                }
                Language::Unknown => {
                    if !suppress_hits.is_empty() {
                        self.defer(&suppress_hits, "language not detected; cannot choose suppression pattern");
                    }
                }
            }
        }

        if self.any_eligible_contains(&[b".mock"]) {
            // "Always fake the network with `vi.mock`" asks for it.
            let hits: Vec<usize> = self
                .matching(&MOCK_KW)
                .into_iter()
                .filter(|&i| {
                    let t = &self.sentences[i].text;
                    if ja::is_japanese(t) { ja_keyword_forbidden(t, &MOCK_KW, None) } else { forbids(&self.in_its_list(i), &MOCK_KW) }
                })
                .collect();
            self.line_rule_from_hits(
                "test-integrity",
                "no-module-mocking",
                &hits,
                Scope { paths: strs(&["**/*.test.*", "**/*.spec.*"]), exclude: vec![] },
                r"\b(vi|jest)\.mock\(",
                "{{file}}:{{line}} uses a module mock. Pass a fake through the constructor instead.",
                "Remove `vi.mock` / `jest.mock` at {{file}}:{{line}} and pass a fake or test double through the constructor instead.",
                &["vi.mock('./db')"],
                &["const db = new FakeDb()"],
            );
        }
    }

    pub(super) fn secrets(&mut self) {
        if !self.any_eligible_contains(&[
            b"env",
            b"secret",
            b"credential",
            b"key",
            "環境変数".as_bytes(),
            "秘密".as_bytes(),
            "シークレット".as_bytes(),
            "認証情報".as_bytes(),
            "機密".as_bytes(),
            "キー".as_bytes(),
        ]) {
            return;
        }
        static DOT_ENV: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)(?:^|[^\w.])\.env(\.[a-z0-9_.-]+)?\b"));
        // Negative polarity must precede an edit/write verb in the same clause:
        // "Never read `.env`" or "never include raw `.env` values" are NOT write rules.
        static NEG_EDIT: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|no|avoid|forbid|ban|disallow)\b[^.;]*\b(?:edit|modif|touch|writ|chang|alter|overwrit|creat|updat)\w*\b")
        });
        static EDIT_VERB: LazyLock<BytesRegex> =
            LazyLock::new(|| compile_re(r"(?i)\b(?:edit|modif|touch|writ|chang|alter|overwrit|creat|updat)\w*\b"));
        // "Never commit `.env`" keeps the file out of the repository. The
        // agent may still have to write it ("defined in `.env`, do not
        // commit"), so this is not a rule about writes.
        static NEG_COMMIT: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|no|avoid|forbid|ban|disallow)\b[^.;]*\b(?:commit|stag(?:e|ed|es|ing)|check(?:ed|ing)?[ -]in|push(?:ed|es|ing)?)\b")
        });
        // Sentences that positively tell the agent to create or use `.env` (e.g.
        // "Create a `.env` file (never commit)") conflict with blocking writes to `.env`.
        static POS_USE_DOTENV: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:create|recreate|use)\s+(?:a\s+|an\s+|the\s+)?`?\.env\b")
        });
        static SECRET_FILE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i:\b(?:env(?:ironment)?|secrets?|credentials?|api[- ]keys?)\s+(?:files?|configs?)\b)|(?:環境変数|シークレット|秘密情報|秘密|認証情報|機密|API\s*キー)\s*(?:の)?\s*(?:設定)?ファイル|秘密鍵")
        });
        // 「`.env` を作成する」「`.env` を使って」: a positive instruction about `.env`.
        static JA_POS_DOTENV: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"\.env`?\s*(?:ファイル)?\s*(?:を|は)?\s*(?:作成し|作成する|作っ|作る|作り|用意し|用意する|使う|使っ|使用し|使用する)")
        });
        // 「`.env` の値を README に書かない」「`.env` の内容をログに書き込まない」:
        // writing the values elsewhere, not editing `.env` itself. Nor is
        // 「`.env` 以外は編集しない」 about it.
        static JA_DOTENV_VALUE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"^[`*_]*\s*(?:の\s*(?:値|内容|中身|変数|キー)|以外)")
        });
        let names_secret_file = |bytes: &[u8]| {
            let has_real_dotenv = DOT_ENV.captures_iter(bytes).any(|c| {
                let suffix =
                    c.get(1).and_then(|m| std::str::from_utf8(m.as_bytes()).ok()).map(|s| s.to_ascii_lowercase());
                !matches!(suffix.as_deref(), Some(".example" | ".sample" | ".template"))
            });
            has_real_dotenv || SECRET_FILE.is_match(bytes)
        };
        // Is a secret file what a forbidden edit acts on? Not in "do not edit
        // `compose.yml`, edit `.env`" or "never set the port in code, only in
        // `.env`".
        static ITSELF: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^\s*(?:$|[.,;:!)]|(?:(?:(?:in)?to|in)\s+)?(?:it|them|this|these|those|that\s+file|the\s+files?|by|directly|manually|yourself|without|under|ever|or|and|in|on|for|unless|if|when|except)\b)")
        });
        static ANOTHER_SUBJECT: LazyLock<BytesRegex> =
            LazyLock::new(|| compile_re(r"(?i)[,;.:]\s+(?:(?:the|your|all|any)\s+)?(?:`[^`]+`|[\w./-]*[A-Za-z][\w./-]*)\s+(?:must|should|may|can|cannot|can't|mustn't|is|are)\b"));
        static NEVER: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:never|not|\w+n't|no|avoid\w*|forbid|ban|disallow)\b"));
        let bans_edit_of = |text: &str| {
            let bytes = text.as_bytes();
            // The match may start with the byte before the dot, which can be the
            // last one of a longer character.
            let files: Vec<std::ops::Range<usize>> = DOT_ENV
                .find_iter(bytes)
                .map(|m| m.start() + usize::from(bytes[m.start()] != b'.')..m.end())
                .chain(SECRET_FILE.find_iter(bytes).map(|m| m.range()))
                .filter(|m| names_secret_file(&bytes[m.start..bytes.len().min(m.end + 1)]))
                .collect();
            let verbs: Vec<std::ops::Range<usize>> =
                EDIT_VERB.find_iter(bytes).map(|m| m.range()).filter(|m| said_at(text, m.clone()) == Said::Forbidden).collect();
            let ends = |s: &str| {
                let mut words = s.split(|c: char| !c.is_ascii_alphanumeric());
                words.any(|w| OBJECT_ENDS.iter().chain(&["that", "which", "whose"]).any(|e| w.eq_ignore_ascii_case(e)))
            };
            // "Never change the code when a change to `.env` is enough".
            let condition = |verb: usize| {
                let before = &text[..verb];
                let not = NEVER.find_iter(before.as_bytes()).last().map_or(0, |m| m.end());
                before[not..].split(|c: char| !c.is_ascii_alphanumeric()).any(|w| ["when", "if", "because", "while"].iter().any(|e| w.eq_ignore_ascii_case(e)))
            };
            let clause_ends = |s: &str| s.contains(';') || s.contains(". ");
            files.iter().any(|file| {
                verbs.iter().any(|verb| {
                    if verb.end <= file.start {
                        let between = &text[verb.end..file.start];
                        return !condition(verb.start) && !clause_ends(between) && !ends(between) && same_object(between);
                    }
                    if file.end > verb.start {
                        return false;
                    }
                    let between = &text[file.end..verb.start];
                    ITSELF.is_match(&bytes[verb.end..]) && !ANOTHER_SUBJECT.is_match(between.as_bytes())
                })
            })
        };
        let mut commit_only: Vec<usize> = Vec::new();
        let hits: Vec<usize> = (0..self.sentences.len())
            .filter(|&i| {
                if !self.eligible(i) {
                    return false;
                }
                let t = &self.sentences[i].text;
                let bytes = t.as_bytes();
                let ja_pos = JA_POS_DOTENV.find_iter(bytes).any(|m| {
                    let rest = &t[m.end()..];
                    !["ない", "ず", "ません"].iter().any(|n| rest.starts_with(n))
                        && !ja::prohibitions(t, true).iter().any(|&p| {
                            p >= m.end() && ja::forbidden_head(t, p).len() <= m.end() && ja::same_clause(t, m.end(), p)
                        })
                });
                let ja_repo = JA_REPO.is_match(bytes);
                // Japanese: `.env` (or a secrets file) is the object, before the verb.
                let ja_dotenv = |verbs: &[String]| {
                    !ja::is_non_instruction(t)
                        && DOT_ENV.find_iter(bytes).any(|m| {
                            let start = m.start() + usize::from(bytes[m.start()] != b'.');
                            !ja::conditional_governs(t, start)
                                && !JA_DOTENV_VALUE.is_match(&bytes[m.end()..])
                                && ja_forbids_after(t, m.end(), Some(verbs))
                        })
                };
                // "Never hardcode a key, write it to `.env`" and "never add one
                // without updating `.env`" ask for the edit.
                let banned = self.banned_text(i);
                let neg_edit = (NEG_EDIT.is_match(banned.as_bytes()) && bans_edit_of(&banned))
                    || ja_dotenv(&JA_WRITE)
                    || ja_keyword_forbidden(t, &SECRET_FILE, Some(&JA_WRITE));
                if !neg_edit {
                    // 「`.env` はコミットしない」「`.env` をリポジトリに含めない」
                    let neg_commit = NEG_COMMIT.is_match(bytes)
                        || ja_dotenv(&JA_COMMIT)
                        || ja_keyword_forbidden(t, &SECRET_FILE, Some(&JA_COMMIT))
                        || (ja_repo && (ja_dotenv(&JA_INCLUDE) || ja_keyword_forbidden(t, &SECRET_FILE, Some(&JA_INCLUDE))));
                    if neg_commit && names_secret_file(bytes) {
                        commit_only.push(i);
                    }
                    return false;
                }
                if POS_USE_DOTENV.is_match(bytes) || ja_pos {
                    return false;
                }
                names_secret_file(bytes)
            })
            .collect();
        self.defer(
            &commit_only,
            "forbids committing the file, not editing it: a rule that blocks writes to `.env` would stop the agent from creating it; keep it out of the repository with `.gitignore`",
        );
        let Some(&chosen) = hits.first() else { return };
        self.cover(&hits);
        self.push(
            "secrets",
            "no-env-edits",
            Kind::Action,
            chosen,
            Scope { paths: vec![], exclude: strs(ENV_EXCLUDES) },
            "{{file}} holds local secrets. Leave it to the user and describe the change instead.".to_string(),
            Some("Leave `{{file}}` untouched; update `.env.example` with placeholder values if needed and tell the user which env var to set locally.".to_string()),
            RuleSpec::Action(ActionSpec {
                matcher: ActionMatch {
                    write: strs(&[
                        "**/.env",
                        "**/.env.local",
                        "**/.env.*.local",
                        "**/.env.development",
                        "**/.env.production",
                        "**/.env.staging",
                        "**/.env.test",
                    ]),
                    ..ActionMatch::default()
                },
                suggest: BTreeMap::new(),
            }),
            Fixtures::Action {
                matching: strs(&[".env", "apps/web/.env.local"]),
                no_match: strs(&[".env.example", "src/env.ts", "examples/app/.env", "fixtures/a/.env"]),
            },
        );
    }

    /// "Never read `.env`": a read rule on the files the sentence names. Only
    /// a ban that opens its sentence, with nothing that limits it, and only
    /// of files that hold secrets by their name.
    pub(super) fn secret_reads(&mut self) {
        if !self.any_eligible_contains(&[b".env"]) {
            return;
        }
        static BAN: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(concat!(
                r"(?i)^(?:please\s+)?(?:never|do\s+not|don't|must\s+not)\s+(?:ever\s+)?(?:read|open|view|cat|print)",
                r"(?:\s+or\s+(?:read|open|view|cat|print|edit|modify|change|touch|write))?\s+(?:(?:any|the|your)\s+)?",
                r"(?P<paths>`[^`]+`(?:(?:,\s*(?:or\s+|and\s+)?|\s+(?:or|and)\s+)`[^`]+`)*)(?:\s+files?)?",
                r"(?P<tail>(?:\s*(?:[.,;:(!]|\x{2014}|\x{2013})|\s+-\s|\s*$|\s+(?:if|when|while|unless|except|without|until|before|after|because|since|as)\b).*)$",
            ))
        });
        static DOT_ENV: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)^\.env(?:\.[a-z0-9_-]+)*$"));
        for i in 0..self.sentences.len() {
            if !self.eligible(i) {
                continue;
            }
            let written = self.sentences[i].text.trim();
            let Some(found) = BAN.captures(written.as_bytes()) else { continue };
            let group = |name: &str| found.name(name).map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned()).unwrap_or_default();
            let names: Vec<String> = group("paths").split('`').skip(1).step_by(2).map(str::to_owned).collect();
            let holds_secrets = |name: &String| {
                let example = [".example", ".sample", ".template"].iter().any(|e| name.to_ascii_lowercase().ends_with(e));
                DOT_ENV.is_match(name.as_bytes()) && !example
            };
            if !names.iter().all(holds_secrets) {
                continue;
            }
            if Self::takes_back(&group("tail")) {
                self.defer(&[i], "the ban on reading holds only sometimes: a rule would block the reads the sentence allows");
                continue;
            }
            self.cover(&[i]);
            self.push(
                "secrets",
                "no-env-reads",
                Kind::Action,
                i,
                Scope { paths: vec![], exclude: strs(ENV_EXCLUDES) },
                "{{file}} holds local secrets, and this repo's guidance says not to read it.".to_string(),
                Some("Leave `{{file}}` closed. For the names of the settings read `.env.example` or the code that uses them, and ask the user for the rest.".to_string()),
                RuleSpec::Action(ActionSpec {
                    matcher: ActionMatch { read: names.iter().map(|name| format!("**/{name}")).collect(), ..ActionMatch::default() },
                    suggest: BTreeMap::new(),
                }),
                Fixtures::Action {
                    matching: names.iter().flat_map(|name| [name.clone(), format!("apps/web/{name}")]).collect(),
                    no_match: strs(&[".env.example", "src/env.ts", "examples/app/.env"]),
                },
            );
        }
    }

    /// Build hygiene: `no-release-builds` catches Rust/Cargo release-profile build prohibitions
    /// (e.g. "NEVER perform builds with the release profile" or "Never run `cargo build --release`").
    pub(super) fn build_hygiene(&mut self) {
        if !self.any_eligible_contains(&[b"release", b"cargo", "リリース".as_bytes()]) {
            return;
        }
        // 「リリースビルドはしない」「`--release` を付けてビルドしない」.
        static JA_RELEASE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"リリース\s*(?:プロファイル)?\s*(?:で|の)?\s*ビルド|(?i:--release\b|--profile(?:=|\s+)release\b)")
        });
        const RELEASE_BUILD: &str = r"\b(?:builds?\b[^.;]*\brelease\s+profile|release\s+(?:profile\s+)?builds?|cargo\s+(?:build|run|test|check|bench)\b[^.;`]*\s(?:--release|-r|--profile(?:=|\s+)release))\b";
        static RELEASE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(&format!("(?i){RELEASE_BUILD}")));
        static RELEASE_PROHIBITION: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(&format!(r"(?i)\b(?:never|don't|do not|must not|mustn't|avoid)\b[^.;]*{RELEASE_BUILD}"))
        });
        static CARGO_RE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bcargo\b"));
        let is_rust_repo =
            self.tc.language == Language::Rust || self.tc.package_manager.as_deref() == Some("cargo");
        let hits: Vec<usize> = (0..self.sentences.len())
            .filter(|&i| {
                if !self.eligible(i) || self.covered.contains(&i) {
                    return false;
                }
                let t = &self.sentences[i].text;
                let bytes = t.as_bytes();
                let banned = self.banned_text(i);
                (is_rust_repo || CARGO_RE.is_match(bytes))
                    && ((RELEASE_PROHIBITION.is_match(banned.as_bytes()) && forbids(&banned, &RELEASE)) || ja_keyword_forbidden(t, &JA_RELEASE, None))
            })
            .collect();
        let Some(&chosen) = hits.first() else { return };
        self.cover(&hits);
        self.push(
            "build-hygiene",
            "no-release-builds",
            Kind::Action,
            chosen,
            Scope::default(),
            "Release-profile Cargo builds are slow and forbidden by this repo's guidance; use the default debug profile unless explicitly asked."
                .to_string(),
            Some("Drop `--release` / `--profile release` and run a debug build instead.".to_string()),
            RuleSpec::Action(ActionSpec {
                matcher: ActionMatch {
                    program: strs(&["cargo"]),
                    subcommand: strs(&["build", "run", "test", "check"]),
                    pattern: Some(r"(?:^|\s)(?:--release|-r|--profile(?:=|\s+)release)(?:\s|$)".to_string()),
                    ..ActionMatch::default()
                },
                suggest: BTreeMap::new(),
            }),
            Fixtures::Action {
                matching: strs(&[
                    "cargo build --release",
                    "cargo build --profile release",
                    "cargo test --profile=release",
                    "cargo run -r",
                ]),
                no_match: strs(&[
                    "cargo build",
                    "cargo test",
                    "cargo build --profile dev",
                    "echo --release",
                ]),
            },
        );
    }

    /// Generic template: a prohibition that quotes one or more commands in backticks.
    pub(super) fn never_run(&mut self) {
        if !self.any_eligible_contains(&[b"`"]) {
            return;
        }
        // Common subcommands that are not standalone programs when quoted alone
        // (e.g. "never run `push`" or "never run `submit`" in a git-stack guide).
        const BARE_SUBCOMMANDS: &[&str] = &[
            "push", "pull", "commit", "merge", "rebase", "checkout", "switch", "reset", "revert", "cherry-pick",
            "stash", "branch", "tag", "fetch", "clone", "init", "add", "status", "diff", "log", "install",
            "update", "upgrade", "build", "test", "run", "start", "stop", "restart", "deploy", "publish",
            "clean", "lint", "format", "check", "apply", "plan", "destroy", "up", "down", "exec", "migrate",
            "seed", "submit", "sync", "link", "unlink", "serve", "preview", "watch",
        ];
        // Reject JS/TS code snippets like `export const instant = false` or `export default ...`.
        const JS_EXPORT_KEYWORDS: &[&str] = &[
            "const", "let", "var", "default", "function", "class", "type", "interface", "async", "enum",
        ];
        // TypeScript operators that start an expression, not a command.
        const TS_OPERATORS: &[&str] =
            &["as", "typeof", "keyof", "satisfies", "instanceof", "infer", "readonly", "new", "await", "yield", "void", "delete"];
        // Reject ALL-CAPS SQL verbs like `TRUNCATE TABLE` or `DROP TABLE`.
        const SQL_UPPER_WORDS: &[&str] = &[
            "SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "TRUNCATE", "ALTER", "CREATE", "MERGE", "GRANT", "REVOKE",
        ];
        // Known dangerous single-word commands permitted with verb `use` (e.g. "Never use `sudo`").
        const DANGEROUS_SINGLE_COMMANDS: &[&str] = &["sudo", "rm", "gh"];
        // Programs a prohibition may quote without a verb ("Never `git push
        // --force`"). Without a verb, two lowercase words in backticks are as
        // often a phrase to avoid in writing ("Never `lat msec`, write
        // latency") as a command.
        const KNOWN_PROGRAMS: &[&str] = &[
            "git", "gh", "npm", "npx", "pnpm", "yarn", "bun", "bunx", "node", "deno", "cargo", "rustup", "go", "python",
            "python3", "pip", "pip3", "uv", "poetry", "pytest", "ruby", "bundle", "rake", "rails", "php", "composer",
            "mvn", "gradle", "dotnet", "swift", "xcodebuild", "flutter", "dart", "mix", "make", "just", "task", "nx",
            "turbo", "bazel", "cmake", "docker", "podman", "kubectl", "helm", "terraform", "tofu", "pulumi", "aws",
            "gcloud", "az", "rm", "mv", "cp", "chmod", "chown", "sudo", "curl", "wget", "ssh", "scp", "rsync", "sed",
            "kill", "pkill", "killall", "psql", "mysql", "sqlite3", "redis-cli", "brew", "apt", "apt-get", "yum", "dnf",
            "pacman", "systemctl", "wrangler", "vercel", "netlify", "supabase", "prisma", "drizzle-kit", "alembic",
        ];

        static TEMPLATE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|do not|don't|must not|mustn't)[*_]*\s+(?:ever\s+)?(?:(run|use|call|invoke|execute|start)\s+)?`([^`]+)`")
        });
        // Japanese puts the verb after the command: 「`git push -f` は使わない」
        // 「`npm` を実行しないこと」「`rm -rf` は禁止」. Group 1 the command,
        // groups 2-5 the verb (none: a bare 「禁止」, read as "use").
        static JA_TEMPLATE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(
                r"`([^`]+)`\s*(?:は|を|も)?\s*(?:(?:絶対に|絶対|決して|一切)\s*)?(?:(使わ|使用し|実行し|走らせ|呼ば|叩か|打た|流さ)(?:ない|ず)|(使い|使用し|実行し)ません|(使っ|使用し|実行し)(?:て(?:は)?|ちゃ)(?:いけない|ならない|だめ|ダメ)|(の使用|の実行|使うの|使用するの|実行するの)?(?:は)?(?:(?:絶対に|絶対|決して|一切)\s*)?(?:禁止|厳禁|不可))",
            )
        });
        static CONT: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^(?:\s*,\s*(?:or\s+|and\s+)?|\s+(?:or|and)\s+)`([^`]+)`")
        });
        static WORD_RE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"^[A-Za-z0-9_./:=@+-]+$"));
        static PROGRAM_RE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"^(?:\./[A-Za-z0-9_./+-]+|[A-Za-z0-9_][A-Za-z0-9_+-]*)$"));
        static POSIX_PROGRAM_RE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"^(?:\./[A-Za-z0-9_./+-]+|[a-z][a-z0-9_-]*)$"));

        static ALT_CMD: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:use|run|prefer)\s+`([^`]+)`")
        });
        // Right after the quoted command: a condition under which the ban
        // holds. Group 1 is the rest of the clause.
        static RUN_CONDITION: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^[\s)*_,]*(?:inside|within|outside(?:\s+of)?|when|whenever|while|during|unless|except|if|until|till|before|after|without|once)\b([^.;]*)")
        });
        // "without asking", "unless explicitly told to": the rule's block is
        // the point.
        static ASKING: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:ask\w*|the\s+user|a\s+human|explicit\w*|approv\w*|permission|confirm\w*|instruct\w*|told|request\w*|sign-?off|consent|authori[sz]\w*)\b")
        });
        static RUN_WEAK_SCOPE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^[\s)*_]*(?:in|for|on|with|from|at|across|under)\s+(?:[`\w-])")
        });
        static RUN_NO_SCOPE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^[\s)*_]*(?:in|for|on|across)\s+(?:(?:this|the|our|any|all|new)\s+)?(?:repo(?:sitory)?|codebase|project|code|source|files?|places?|cases?|circumstances?|reason|situations?)\b|^[\s)*_]*(?:for|under)\s+any\b|^\W*$")
        });
        static RUN_LEADING_SCOPE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^\W*(?:in|inside|within|for|when|while|during|on)\s+[^,;:.]{2,60}[,:]?\s")
        });
        // Right after the command list (`a` / `b`): the ban is on the
        // commands run together, not on each alone.
        static RUN_PAIRED: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^(?:\s*(?:/|,|\+|&&|and|then|or)\s*`[^`]+`)*[\s)*_,]*(?:as\s+a\s+pair|in\s+pairs?|together|in\s+combination|in\s+tandem|back[\s-]to[\s-]back|one\s+after\s+the\s+other)\b")
        });
        // Anywhere in the clause: the ban holds in the main checkout, and a
        // rule would hold in every worktree too.
        static RUN_MAIN_TREE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\bin\s+the\s+main\s+(?:repo(?:sitory)?|work(?:ing)?[\s-]?tree|checkout|clone)\b")
        });
        // The clause starts with what its subject must do: "smoke scripts
        // must filter ..., never `tail -1`" is about the scripts. Group 1
        // is the subject; the agent as the subject is no limit.
        static RUN_SUBJECT: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^\W*(?:(?:the|all|any|our|each|every|these|those|this|that|its|their|your)\s+)?([\w`./-]+(?:\s+[\w`./-]+){0,3}?)\s+(?:must|should|shall|needs?\s+to|ha(?:ve|s)\s+to|(?:are|is)\s+to)\b")
        });
        // The last word of a subject that names the agent, its harness or
        // a person it may act for: the ban stays whole ("Claude Code must
        // never run ...", "Subagents must ...", "Users must ...").
        const AGENT_SUBJECTS: &[&str] = &[
            "you", "we", "i", "one", "agent", "agents", "subagent", "subagents", "sub-agent", "sub-agents", "assistant",
            "assistants", "ai", "claude", "code", "codex", "gemini", "cli", "copilot", "cursor", "windsurf", "opencode", "amp",
            "antigravity", "agy", "kiro", "aider", "cline", "roo", "goose", "devin", "junie", "harness", "harnesses", "tool",
            "tools", "llm", "llms", "model", "models", "bot", "bots", "contributor", "contributors", "developer", "developers",
            "dev", "devs", "engineer", "engineers", "maintainer", "maintainers", "user", "users", "human", "humans", "person",
            "member", "members", "teammate", "teammates", "team", "staff", "operator", "operators", "people", "everyone",
            "everybody", "everything", "anyone", "anybody", "nobody",
        ];
        // 「テストが通るまで `git commit` は実行しない」「リリース前に」
        // 「CI 以外で」「本番の場合は」.
        static JA_RUN_CONDITION: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?:まで|前に|前は|以外|の場合|のとき|の時|の際|の中|内)(?:で|では|には|は|に|も)?(?:、|,)?\s*$")
        });
        for i in 0..self.sentences.len() {
            if !self.eligible(i) || self.covered.contains(&i) {
                continue;
            }
            let text = self.sentences[i].text.clone();
            let bytes = text.as_bytes();
            // Each prohibition in the sentence, with the commands it lists:
            // "Never run `a` or `b`, and never run `c`" is two.
            // (verb, commands, where the prohibition starts, where its
            // command list ends, where the next one starts).
            type Ban = (Option<String>, Vec<String>, usize, usize, usize);
            let mut bans: Vec<Ban> = Vec::new();
            let english = TEMPLATE.is_match(bytes);
            if english {
                for caps in TEMPLATE.captures_iter(bytes).take(4) {
                    let whole = caps.get(0).unwrap();
                    let verb = caps.get(1).and_then(|m| std::str::from_utf8(m.as_bytes()).ok()).map(|s| s.to_ascii_lowercase());
                    let Some(first_cmd) = caps.get(2).and_then(|m| std::str::from_utf8(m.as_bytes()).ok()) else { continue };
                    let mut commands: Vec<String> = vec![first_cmd.trim().to_string()];
                    let mut cursor = whole.end();
                    while let Some(next_caps) = CONT.captures(&bytes[cursor..]) {
                        if let Ok(next_cmd) = std::str::from_utf8(&next_caps[1]) {
                            commands.push(next_cmd.trim().to_string());
                        }
                        cursor += next_caps.get(0).unwrap().end();
                    }
                    if let Some(last) = bans.last_mut() {
                        last.4 = whole.start();
                    }
                    bans.push((verb, commands, whole.start(), cursor, bytes.len()));
                }
            } else if let Some(caps) = JA_TEMPLATE.captures(bytes) {
                let start = caps.get(0).unwrap().start();
                let end = caps.get(0).unwrap().end();
                if ja::is_non_instruction(&text)
                    || ja::conditional_governs(&text, start)
                    || !ja::forbids_before(&text[end..], text[..end].ends_with('ず'), false)
                {
                    continue;
                }
                let verb = (2..=5).find_map(|g| caps.get(g)).map_or("use", |m| {
                    let v = m.as_bytes();
                    if v.starts_with("使".as_bytes()) || v.starts_with("の使".as_bytes()) {
                        "use"
                    } else if v.starts_with("呼".as_bytes()) {
                        "call"
                    } else {
                        "run"
                    }
                });
                let Some(first_cmd) = caps.get(1).and_then(|m| std::str::from_utf8(m.as_bytes()).ok()) else { continue };
                bans.push((Some(verb.to_string()), vec![first_cmd.trim().to_string()], start, end, bytes.len()));
            }
            let mut any_proposed = false;
            let mut last_defer: Option<&'static str> = None;
            for (verb, commands, match_start, cursor, next_ban) in bans {
                let after = &bytes[cursor..next_ban];
                let inline_alt: Option<String> = ALT_CMD
                    .captures(after)
                    .and_then(|c| c.get(1))
                    .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|alt| !alt.is_empty() && !commands.iter().any(|c| c == alt));

                // Where the ban holds, as far as the sentence says. "before
                // `pnpm test` passes", "without `-d`", "except when ...",
                // 「テストが通るまで」: the command is allowed otherwise, so a rule
                // that blocks it is not what the sentence says. "Without asking"
                // and "unless told to" are what a blocking rule does. "in watch
                // mode", "in this package": the rule would block more than the
                // sentence, so it stays below enforce.
                let (only_sometimes, narrower) = if english {
                    let before = &bytes[..match_start];
                    let conditional = RUN_CONDITION.captures(after).is_some_and(|c| !c.get(1).is_some_and(|rest| ASKING.is_match(rest.as_bytes())));
                    let scoped = (RUN_WEAK_SCOPE.is_match(after) && !RUN_NO_SCOPE.is_match(after))
                        || (RUN_LEADING_SCOPE.is_match(before) && !RUN_NO_SCOPE.is_match(before));
                    // The clause of the ban: from the last `;`, `:` or
                    // sentence end before it to the first one after.
                    let is_break = |s: &[u8], i: usize| match s[i] {
                        b';' | b':' => true,
                        b'.' => s.get(i + 1).is_none_or(|b| b.is_ascii_whitespace()),
                        _ => false,
                    };
                    let clause_before = &before[(0..before.len()).rev().find(|&i| is_break(before, i)).map_or(0, |i| i + 1)..];
                    let clause_after = &after[..(0..after.len()).find(|&i| is_break(after, i)).unwrap_or(after.len())];
                    let paired = RUN_PAIRED.is_match(after);
                    let main_tree = RUN_MAIN_TREE.is_match(clause_after) || RUN_MAIN_TREE.is_match(clause_before);
                    let subject = RUN_SUBJECT.captures(clause_before).and_then(|c| c.get(1)).is_some_and(|m| {
                        let head = m.as_bytes().rsplit(|b| b.is_ascii_whitespace()).next().unwrap_or_default();
                        let head = String::from_utf8_lossy(head).trim_matches('`').to_ascii_lowercase();
                        !AGENT_SUBJECTS.contains(&head.as_str())
                    });
                    (conditional, scoped || paired || main_tree || subject)
                } else {
                    (JA_RUN_CONDITION.is_match(&bytes[..match_start]), false)
                };
                for code in commands {
                    if only_sometimes {
                        last_defer = Some("the ban holds only sometimes (\"before ...\", \"without `-x`\", \"except when ...\", 「〜まで」): a rule would block the command when the sentence allows it");
                        continue;
                    }
                    if code.contains("...") {
                        last_defer = Some("quoted command contains a placeholder ellipsis");
                        continue;
                    }
                    // `--` ends the options: it is no flag, a command may pass
                    // it or not, and what follows it is an argument however
                    // it looks (`npm run build -- --prod`).
                    let mut words: Vec<&str> = code.split_whitespace().collect();
                    let dashes = words.iter().position(|w| *w == "--");
                    if let Some(at) = dashes {
                        words.remove(at);
                    }
                    let options_end = dashes.unwrap_or(words.len());
                    if options_end == 0 {
                        last_defer = Some("the quoted text is not a plain command");
                        continue;
                    }
                    if words.is_empty() {
                        last_defer = Some("the quoted text is not a plain command");
                        continue;
                    }
                    // Japanese guides drop the program as often as not: 「`add -A` は使わない」.
                    if (words.len() == 1 || !english) && BARE_SUBCOMMANDS.contains(&words[0].to_ascii_lowercase().as_str()) {
                        last_defer = Some("bare subcommand without a program name");
                        continue;
                    }
                    if words.first() == Some(&"export")
                        && words.get(1).is_some_and(|w| JS_EXPORT_KEYWORDS.contains(w))
                    {
                        last_defer = Some("quoted text looks like code, not a shell command");
                        continue;
                    }
                    // `as any`, `typeof x`, `new Date()`: TypeScript, not a program.
                    if words.len() > 1 && words.first().is_some_and(|w| TS_OPERATORS.contains(w)) {
                        last_defer = Some("quoted text looks like code, not a shell command");
                        continue;
                    }
                    if words.first().is_some_and(|w| SQL_UPPER_WORDS.contains(w)) {
                        last_defer = Some("quoted text looks like SQL, not a shell command");
                        continue;
                    }
                    let prog_ok = match verb.as_deref() {
                        // Verbless prohibition (`Never `git push``): require a multi-word lowercase POSIX
                        // command whose program is a known one, or which passes a flag.
                        None => {
                            words.len() > 1
                                && POSIX_PROGRAM_RE.is_match(words[0].as_bytes())
                                && (KNOWN_PROGRAMS.contains(&words[0]) || words[1..].iter().any(|w| w.starts_with('-')))
                        }
                        // `use`/`call`/`invoke`: require lowercase POSIX program name; single-word allowed only for dangerous commands
                        // (prevents MCP/agent tool names like `ask_user` or `create_goal` from becoming shell rules).
                        Some("use" | "call" | "invoke") => {
                            POSIX_PROGRAM_RE.is_match(words[0].as_bytes())
                                && (words.len() > 1 || DANGEROUS_SINGLE_COMMANDS.contains(&words[0]))
                        }
                        Some(_) => PROGRAM_RE.is_match(words[0].as_bytes()),
                    };
                    let shape_ok = !words.is_empty()
                        && words.len() <= 6
                        && words.iter().all(|w| WORD_RE.is_match(w.as_bytes()))
                        && prog_ok;
                    if !shape_ok {
                        last_defer = Some("the quoted text is not a plain command");
                        continue;
                    }
                    let program = words[0].to_string();
                    let mut flags: Vec<String> =
                        words[1..options_end].iter().filter(|w| w.starts_with('-')).map(|w| w.to_string()).collect();
                    // A rule matches when any one of its flags is passed, so
                    // "do not call `claude -p --resume`" would also block
                    // `claude -p`, which the sentence does not forbid.
                    if flags.len() > 1 {
                        last_defer = Some("quotes several flags together; a rule would block each of them alone");
                        continue;
                    }
                    let positional: Vec<&str> = words[1..options_end]
                        .iter()
                        .copied()
                        .filter(|w| !w.starts_with('-'))
                        .chain(words[options_end..].iter().copied())
                        .collect();
                    // The other spelling of a quoted flag means the same thing:
                    // "never use `git add -A`" also covers `git add --all`.
                    let mut alias_fixture = None;
                    if let [sub] = positional[..] {
                        for (p, s, short, long) in FLAG_ALIASES {
                            if *p != program || *s != sub {
                                continue;
                            }
                            for (have, other) in [(short, long), (long, short)] {
                                if flags.iter().any(|f| f.as_str() == *have) && !flags.iter().any(|f| f.as_str() == *other) {
                                    flags.push(other.to_string());
                                    alias_fixture = Some(format!("{program} {sub} {other}"));
                                }
                            }
                        }
                    }
                    // A cluster of switches (`git clean -fd`) is every letter in
                    // it, combined or split and in any order: the first letter is
                    // the rule's flag, the pattern requires the others. A rule on
                    // the literal word would pass `-df`, `-f -d` and `-fdx`.
                    let sub = (positional.len() == 1).then(|| positional[0]);
                    let cluster = flags.first().and_then(|f| short_cluster(&program, f));
                    let mut others = String::new();
                    if let Some(letters) = &cluster {
                        if letters.len() > 3 {
                            last_defer = Some("quotes a cluster of more than three short flags");
                            continue;
                        }
                        let spelled = |c: char| spellings(&program, &positional, c);
                        flags = std::iter::once(format!("-{}", letters[0]))
                            .chain(spelled(letters[0]).into_iter().map(str::to_string))
                            .collect();
                        others = letters_passed(&letters[1..].iter().map(|&c| (c, spelled(c))).collect::<Vec<_>>());
                    }
                    let mut matcher = ActionMatch { program: vec![program.clone()], flags, ..ActionMatch::default() };
                    match positional.len() {
                        0 | 1 => {
                            matcher.subcommand = sub.map(|s| vec![s.to_string()]).unwrap_or_default();
                            matcher.pattern = (!others.is_empty()).then(|| others.clone());
                        }
                        _ => {
                            let mut parts = vec![regex::escape(&program)];
                            parts.extend(positional.iter().map(|w| regex::escape(w)));
                            // The last word ends at a space or the end of the line:
                            // `npm run build` is not `npm run build:web`, and `git
                            // add .` must still match its own `.`.
                            let words = parts.join(r"\s+(?:\S+\s+)*?");
                            matcher.pattern = Some(if others.is_empty() {
                                format!(r"\b{words}(?:\s|$)")
                            } else {
                                format!(r"\b{words}(?:\s\S+)*?{others}")
                            });
                        }
                    }
                    let narrowed = words.len() > 1;
                    let slug: String = words
                        .iter()
                        .map(|w| {
                            w.trim_start_matches('-')
                                .chars()
                                .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
                                .collect::<String>()
                        })
                        .filter(|w| !w.is_empty())
                        .collect::<Vec<_>>()
                        .join("-");
                    let mut id = format!("no-{slug}");
                    id.truncate(40);
                    let id = id.trim_end_matches('-').to_string();
                    let mut no_match = strs(&["echo ok"]);
                    if narrowed {
                        no_match.push(format!("{program} --help"));
                    }
                    let mut matching = vec![code.clone(), format!("cd sub && {code}")];
                    if dashes.is_some() {
                        matching.push(words.join(" "));
                    }
                    matching.extend(alias_fixture);
                    let mut split_flags = String::new();
                    if let Some(letters) = &cluster {
                        // The same cluster reversed, split, and with one more
                        // letter; without its last letter it is another command.
                        let with = |word: String| {
                            words.iter().map(|w| if w.starts_with('-') { word.as_str() } else { w }).collect::<Vec<_>>().join(" ")
                        };
                        let all: String = letters.iter().collect();
                        let extra = ['x', 'q', 'z'].into_iter().find(|c| !letters.contains(c)).unwrap_or('x');
                        split_flags = letters.iter().map(|c| format!("-{c}")).collect::<Vec<_>>().join(" ");
                        matching.push(with(format!("-{}", all.chars().rev().collect::<String>())));
                        matching.push(with(split_flags.clone()));
                        matching.push(with(format!("-{all}{extra}")));
                        // Each letter in its long spelling, where it has one.
                        let long: Vec<String> = letters
                            .iter()
                            .map(|&c| {
                                let spelled = spellings(&program, &positional, c);
                                spelled.iter().find(|s| s.starts_with("--")).map_or_else(|| format!("-{c}"), |s| (*s).to_owned())
                            })
                            .collect();
                        if long.iter().any(|w| w.starts_with("--")) {
                            matching.push(with(long.join(" ")));
                        }
                        no_match.push(with(format!("-{}", &all[..all.len() - 1])));
                    }
                    no_match.extend(inline_alt.clone());
                    let fix = if let Some(alt) = &inline_alt {
                        format!("Use `{alt}` instead.")
                    } else if cluster.is_some() {
                        format!(
                            "Re-run without {} (the same as {split_flags}, in any order or spelling) or use a non-destructive alternative (see {}).",
                            words.iter().find(|w| w.starts_with('-')).copied().unwrap_or_default(),
                            self.sentences[i].source
                        )
                    } else if !matcher.flags.is_empty() {
                        format!(
                            "Re-run without {} or use a non-destructive alternative (see {}).",
                            matcher.flags.join("/"),
                            self.sentences[i].source
                        )
                    } else {
                        format!(
                            "Skip running {code}; follow the approved workflow in {} or ask the user to run it.",
                            self.sentences[i].source
                        )
                    };
                    let undo = inline_alt.is_some().then(|| (self.out.clone(), self.ids.clone()));
                    self.narrower = narrower;
                    let at = self.push(
                        "prose",
                        &id,
                        Kind::Action,
                        i,
                        Scope::default(),
                        format!("This repo's guidance says not to run `{code}`."),
                        Some(fix),
                        RuleSpec::Action(ActionSpec { matcher, suggest: BTreeMap::new() }),
                        Fixtures::Action { matching, no_match },
                    );
                    self.narrower = false;
                    // "Never run `vitest` in watch mode; use `vitest run`": a rule
                    // on `vitest` blocks the alternative the sentence gives.
                    if let (Some(alt), Some((out, ids))) = (&inline_alt, undo) {
                        let rule = Rule { level: Level::Enforce, ..self.out[at].rule.clone() };
                        if ratchet_core::action::rule_matches_commands(&rule, &ratchet_shell::parse(alt)) {
                            (self.out, self.ids) = (out, ids);
                            last_defer = Some("a rule on the command would also block the alternative the sentence gives");
                            continue;
                        }
                    }
                    any_proposed = true;
                }
            }
            if any_proposed {
                self.cover(&[i]);
            } else if let Some(reason) = last_defer {
                self.defer(&[i], reason);
            }
        }
    }

    /// What stands after a ban that opens its sentence: `true` when it says
    /// the ban holds only sometimes ("unless ...", "without a review",
    /// "while the server runs"). What follows a break (`;`, `:`, `(`, a dash)
    /// gives a reason as often as not, and there only the words that take
    /// something back count ("(except in tests)").
    fn takes_back(tail: &str) -> bool {
        static EXCEPT: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:unless|except|excepting|excluding|without|until|only|other than|apart from|but)\b")
        });
        static WHEN: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:if|when|whenever|while|before|after|during|once|as part of|in the same|for|from|in|on|with|yourself)\b")
        });
        let clause = tail.split([';', ':', '(', '\u{2014}', '\u{2013}']).next().unwrap_or(tail);
        let clause = clause.split(" - ").next().unwrap_or(clause);
        EXCEPT.is_match(tail.as_bytes()) || WHEN.is_match(clause.as_bytes())
    }

    /// "Do not edit files in `src/generated/`": a write rule on the
    /// directory or file. Only a ban that opens its sentence, with nothing
    /// that limits it, and only a path that says by itself whether it is a
    /// directory: a wrong rule here blocks every edit under it.
    /// "Ask before editing `db/`" and "unless asked" make one that asks.
    pub(super) fn never_edit(&mut self) {
        const WHAT: &str = concat!(
            r"(?:(?:any|the|all|files?|anything|code|contents?|(?:auto-?)?generated)\s+)*",
            r"(?P<within>(?:in|under|inside|within|of)\s+(?:the\s+)?)?",
            r"(?P<paths>`[^`]+`(?:(?:,\s*(?:or\s+|and\s+)?|\s+(?:or|and)\s+)`[^`]+`)*)",
            r"(?P<noun>\s+(?:directory|directories|folders?|dir))?",
            r"(?:\s+(?:files?|by\s+hand|manually|directly))*",
        );
        const TAIL: &str =
            r"(?P<tail>(?:\s*(?:[.,;:(!]|\x{2014}|\x{2013})|\s+-\s|\s*$|\s+(?:if|when|while|unless|except|without|until|before|after|because|since|as)\b).*)$";
        const EDITING: &str =
            r"(?:you\s+)?(?:(?:mak(?:e|ing)\s+)?(?:any\s+)?changes\s+(?:to|in)|edit(?:ing)?|modify(?:ing)?|chang(?:e|ing)|touch(?:ing)?|updat(?:e|ing))\s+";
        static BAN: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(&format!(
                concat!(
                    r"(?i)^(?:please\s+)?(?:never|do\s+not|don't|must\s+not)\s+(?:ever\s+)?(?:manually\s+|directly\s+)?",
                    r"(?:hand[\s-]?edit|edit|modify|touch)\s+{}{}",
                ),
                WHAT, TAIL
            ))
        });
        static ASK_THEN: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(&format!(r"(?i)^(?:please\s+)?(?:always\s+)?{},?\s+(?:before|prior\s+to)\s+{EDITING}{WHAT}{TAIL}", *ASK))
        });
        static THEN_ASK: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(&format!(r"(?i)^(?:please\s+)?before\s+{EDITING}{WHAT}\s*,\s*(?:please\s+)?(?:always\s+)?{}{TAIL}", *ASK))
        });
        for i in 0..self.sentences.len() {
            // A template that knows what the path is (a lockfile, migrations,
            // `.env`) has been here. In a nested file a path may be relative
            // to its directory or to the root.
            let nested = self.sentences[i].source.contains('/') && !self.sentences[i].source.starts_with('.');
            // Every form has the path in backticks.
            if !self.eligible(i) || self.covered.contains(&i) || nested || !self.sentences[i].text.contains('`') {
                continue;
            }
            let text = without_emphasis(&self.sentences[i].text);
            let text = text.trim().as_bytes();
            let mut ask = false;
            let mut asks = |found| {
                ask = true;
                found
            };
            let found = BAN.captures(text).or_else(|| ASK_THEN.captures(text).or_else(|| THEN_ASK.captures(text)).map(&mut asks));
            let Some(found) = found else { continue };
            let group = |name: &str| found.name(name).map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned());
            let tail = group("tail").unwrap_or_default();
            let by_the_user = !ask && unless_asked(&tail);
            if !by_the_user && Self::takes_back(&tail) {
                self.defer(&[i], "the ban on editing holds only sometimes: a rule would block the edits the sentence allows");
                continue;
            }
            let directory = found.name("within").is_some() || found.name("noun").is_some();
            let Some(globs) = named_paths(&self.sentences[i].text, &group("paths").unwrap_or_default(), directory, false) else {
                continue;
            };
            self.no_edit(i, &globs, ask || by_the_user);
        }
    }

    /// "`src/api.ts` and `src/types.ts` are generated, never edit directly":
    /// the ban comes after the paths it is about, in the same sentence or in
    /// the next one on the line ("`src/api.ts` is generated. Do not edit.").
    pub(super) fn generated_paths(&mut self) {
        static SAID: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(concat!(
                r"(?i)^(?:[\w][\w\s-]{0,40}:\s*)?(?:(?:the\s+)?files?\s+)?",
                r"(?P<paths>`[^`]+`(?:(?:,\s*(?:or\s+|and\s+)?|\s+(?:or|and)\s+)`[^`]+`)*)",
                r"(?P<noun>\s+(?:directory|directories|folders?|dir))?(?:\s+files?)?",
                r"\s+(?:is|are)\s+(?:all\s+|fully\s+)?(?:auto(?:matically)?[\s-]*)?(?:re)?generated(?:\s+(?:output|files?|code|by\s+`[^`]+`|from\s+`[^`]+`))?",
                r"\s*(?:[,;.:(]|—|–|-)?\s*(?:and\s+|so\s+)?(?:please\s+)?(?:never|do\s+not|don't|must\s+not)\s+(?:be\s+)?(?:hand[\s-]?|manually\s+|directly\s+)?",
                r"(?:edit(?:ed)?|modify|modified|touch(?:ed)?)(?:\s+(?:it|them|(?:these|this|those|the)(?:\s+files?)?))?(?:\s+(?:directly|manually|by\s+hand))*(?P<tail>(?:\s*(?:[.,;:(!)]|—|–)|\s+-\s|\s*$|\s+(?:if|when|while|unless|except|without|until|before|after|because|since|as)\b).*)$",
            ))
        });
        for i in 0..self.sentences.len() {
            let nested = self.sentences[i].source.contains('/') && !self.sentences[i].source.starts_with('.');
            if self.covered.contains(&i) || self.not_claims.contains(&i) || nested {
                continue;
            }
            // The sentence with the ban: this one, or the one after it.
            let mut ban = i;
            let next = self.sentences.get(i + 1);
            if !self.sentences[i].text.contains('`') && !next.is_some_and(|next| next.text.contains('`')) {
                continue;
            }
            let mut written = self.sentences[i].text.clone();
            if !self.eligible(i) {
                let here = &self.sentences[i];
                let Some(there) = next else { continue };
                if (&here.source, here.line) != (&there.source, there.line)
                    || !any_ascii_ci(&here.text, &[b"generated"])
                    || !self.eligible(i + 1)
                    || self.covered.contains(&(i + 1))
                {
                    continue;
                }
                ban = i + 1;
                written = format!("{} {}", here.text, there.text);
            }
            let text = without_emphasis(&written);
            let Some(found) = SAID.captures(text.trim().as_bytes()) else { continue };
            let group = |name: &str| found.name(name).map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned());
            let tail = group("tail").unwrap_or_default();
            let ask = unless_asked(&tail);
            if !ask && Self::takes_back(&tail) {
                self.defer(&[ban], "the ban on editing holds only sometimes: a rule would block the edits the sentence allows");
                continue;
            }
            let directory = found.name("noun").is_some();
            let Some(globs) = named_paths(&written, &group("paths").unwrap_or_default(), directory, true) else {
                continue;
            };
            self.cover(&[ban]);
            self.no_edit(i, &globs, ask);
        }
    }

    /// The write rule on `globs`: `(path, it is a directory)`. With `ask` it
    /// leaves each edit to the user.
    fn no_edit(&mut self, i: usize, globs: &[(String, bool)], ask: bool) {
        self.cover(&[i]);
        // The end of a long path says more than its start.
        let mut named = globs[0].0.as_str();
        while named.len() > 32 {
            let Some((_, rest)) = named.split_once('/') else { break };
            named = rest;
        }
        let slug: String = named.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
        let mut id = format!("{}-{}", if ask { "ask-before-edit" } else { "no-edit" }, slug.split('-').filter(|w| !w.is_empty()).collect::<Vec<_>>().join("-"));
        id.truncate(40);
        let source = self.sentences[i].source.clone();
        let inside = |(path, dir): &(String, bool)| if *dir { format!("{path}/x") } else { path.clone() };
        self.asking = ask;
        self.push(
            "generated-files",
            id.trim_end_matches('-'),
            Kind::Action,
            i,
            Scope::default(),
            if ask { "This repo's guidance leaves edits of {{file}} to the user." } else { "This repo's guidance says not to edit {{file}}." }.to_string(),
            Some(if ask {
                "Say what you would change, and wait for the user to agree.".to_string()
            } else {
                format!("Leave {{{{file}}}} as it is and change what it is made from (see {source}).")
            }),
            RuleSpec::Action(ActionSpec {
                matcher: ActionMatch {
                    write: globs.iter().map(|(path, dir)| if *dir { format!("{path}/**") } else { path.clone() }).collect(),
                    ..ActionMatch::default()
                },
                suggest: BTreeMap::new(),
            }),
            Fixtures::Action {
                matching: globs.iter().map(inside).collect(),
                no_match: globs.iter().map(|g| format!("{}-other/x", g.0)).collect(),
            },
        );
        self.asking = false;
    }

    /// "Never push directly to `main`": `git push` with that branch as its
    /// target, and one that names no branch while it is checked out. "Never
    /// commit to `main`": `git commit` while it is.
    pub(super) fn never_push_to(&mut self) {
        static BAN: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(&format!(
                concat!(
                    r"(?i)^(?:please\s+)?(?:never|do\s+not|don't|must\s+not)\s+(?:ever\s+)?(?:directly\s+)?",
                    r"(?P<what>`?(?:git\s+)?(?:commit|push)`?(?:(?:\s+(?:or|and)\s+|\s*/\s*)`?(?:git\s+)?(?:commit|push)`?)?)",
                    r"\s+(?:(?:commits?|changes|code|anything|work)\s+)?(?:directly\s+|straight\s+)?(?:to|on|onto)\s+(?:the\s+)?",
                    r"(?P<branches>{b}(?:(?:\s*/\s*|,\s*(?:or\s+|and\s+)?|\s+(?:or|and)\s+){b})*)",
                    r"(?:\s+(?:branch|branches|directly))*",
                    r"(?P<tail>(?:\s*(?:[.,;:(!]|—|–)|\s+-\s|\s*$|\s+(?:if|when|while|unless|except|without|until|before|after|because|since|as)\b).*)$",
                ),
                b = BRANCH
            ))
        });
        for i in 0..self.sentences.len() {
            if !self.eligible(i) || self.covered.contains(&i) {
                continue;
            }
            let text = without_marks(&self.sentences[i].text);
            let Some(found) = BAN.captures(text.trim().as_bytes()) else {
                // "Ask before pushing to production".
                if let Some(AskedBefore::Always { commit, push, opens, on }) = asked_before(text.trim()) {
                    if !on.is_empty() && (commit || push) {
                        // `ask_first` still has the pull request to read.
                        if !opens {
                            self.cover(&[i]);
                        }
                        self.branch_rules(i, (commit, push), &on, true);
                    }
                }
                continue;
            };
            let tail = String::from_utf8_lossy(&found["tail"]).into_owned();
            let ask = unless_asked(&tail);
            if !ask && Self::takes_back(&tail) {
                self.defer(&[i], "the ban on pushing holds only sometimes: a rule would block the pushes the sentence allows");
                continue;
            }
            self.cover(&[i]);
            let what = String::from_utf8_lossy(&found["what"]).to_ascii_lowercase();
            let branches = branch_names(&found["branches"]);
            self.branch_rules(i, (what.contains("commit"), what.contains("push")), &branches, ask);
        }
    }

    /// The rules on committing on and pushing to `branches`: a ban, or with
    /// `ask` a question to the user each time.
    fn branch_rules(&mut self, i: usize, (commit, push): (bool, bool), branches: &[String], ask: bool) {
        let first = branches[0].clone();
        let list = branches.join(", ");
        let own_branch = "Work on a branch of your own (`git switch -c <branch>`) and open a pull request.";
        let wait = "Say what you would run, and wait for the user to agree.";
        let own_branch = if ask { wait } else { own_branch };
        let id = |ban: &str, asks: &str| format!("{}-{first}", if ask { asks } else { ban });
        self.asking = ask;
        if commit {
            self.push(
                "git-hygiene",
                &id("no-commit-on", "ask-before-commit-on"),
                Kind::Action,
                i,
                Scope::default(),
                if ask { format!("This repo's guidance leaves each commit on {list} to the user.") } else { format!("This repo's guidance says not to commit on {list}.") },
                Some(own_branch.to_string()),
                RuleSpec::Action(ActionSpec {
                    matcher: ActionMatch {
                        program: strs(&["git"]),
                        subcommand: strs(&["commit"]),
                        on_branch: branches.to_vec(),
                        ..ActionMatch::default()
                    },
                    suggest: BTreeMap::new(),
                }),
                Fixtures::Action {
                    matching: strs(&["git commit -m x", "git commit --amend --no-edit"]),
                    no_match: strs(&["git status", "git log --grep commit"]),
                },
            );
        }
        if !push {
            self.asking = false;
            return;
        }
        self.push(
            "git-hygiene",
            &id("no-push-to", "ask-before-push-to"),
            Kind::Action,
            i,
            Scope::default(),
            if ask { format!("This repo's guidance leaves each push to {list} to the user.") } else { format!("This repo's guidance says not to push to {list}.") },
            Some(if ask { wait } else { "Push a branch of your own (`git push -u origin <branch>`) and open a pull request." }.to_string()),
            RuleSpec::Action(ActionSpec {
                matcher: ActionMatch {
                    program: strs(&["git"]),
                    subcommand: strs(&["push"]),
                    pattern: Some(format!(r"\spush\s(?:.*\s)?\+?(?:\S+:)?(?:refs/heads/)?(?:{})(?:\s|$)", branches.join("|"))),
                    ..ActionMatch::default()
                },
                suggest: BTreeMap::new(),
            }),
            Fixtures::Action {
                matching: branches
                    .iter()
                    .flat_map(|b| [format!("git push origin {b}"), format!("git push -u origin HEAD:{b}"), format!("git push origin +refs/heads/{b}")])
                    .collect(),
                no_match: vec![
                    format!("git push origin fix/{first}"),
                    format!("git push origin {first}-fix"),
                    format!("git push origin {first}:backup"),
                    format!("git pull origin {first}"),
                ],
            },
        );
        self.push(
            "git-hygiene",
            &id("no-push-on", "ask-before-push-on"),
            Kind::Action,
            i,
            Scope::default(),
            if ask {
                format!("`git push` pushes {list} while it is checked out, and this repo's guidance leaves that to the user.")
            } else {
                format!("`git push` pushes {list} while it is checked out, and this repo's guidance says not to.")
            },
            Some(own_branch.to_string()),
            RuleSpec::Action(ActionSpec {
                matcher: ActionMatch {
                    program: strs(&["git"]),
                    subcommand: strs(&["push"]),
                    // No branch, or `HEAD`, is what is checked out.
                    pattern: Some(r"\spush(?:\s+-\S+)*(?:\s+[^\s-]\S*(?:\s+-\S+)*(?:\s+HEAD)?)?\s*$".to_string()),
                    unless: strs(&["--tags", "--dry-run", "-n"]),
                    on_branch: branches.to_vec(),
                    ..ActionMatch::default()
                },
                suggest: BTreeMap::new(),
            }),
            Fixtures::Action {
                matching: strs(&["git push", "git push origin", "git push -u origin HEAD"]),
                no_match: strs(&["git push origin fix/a", "git push --tags", "git push -n", "git pull"]),
            },
        );
        self.asking = false;
    }

    /// "Always sign off commits with `-s`": `git commit` without the flag.
    pub(super) fn sign_off(&mut self) {
        static SAID: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(concat!(
                r"(?i)^(?:please\s+)?(?:(?:always|must|you\s+must)\s+)?sign[\s-]?off\s+(?:on\s+)?(?:(?:all|every|each|your|any|the)\s+)*commits?\b",
                r"|^(?:all\s+|every\s+|your\s+)?commits?\s+(?:must|have\s+to|need\s+to)\s+(?:all\s+)?be\s+signed[\s-]?off\b",
            ))
        });
        for i in 0..self.sentences.len() {
            if !self.eligible(i) || self.covered.contains(&i) {
                continue;
            }
            let text = without_marks(&self.sentences[i].text);
            let Some(found) = SAID.find(text.trim().as_bytes()) else { continue };
            let tail = &text.trim()[found.end()..];
            static LIMIT: LazyLock<BytesRegex> =
                LazyLock::new(|| compile_re(r"(?i)\b(?:unless|except|only|if|when|where)\b"));
            if LIMIT.is_match(tail.as_bytes()) {
                self.defer(&[i], "commits are signed off only sometimes: a rule would stop the ones that need no sign-off");
                continue;
            }
            self.cover(&[i]);
            self.push(
                "git-hygiene",
                "sign-off-commits",
                Kind::Action,
                i,
                Scope::default(),
                "This repo's commits are signed off (`Signed-off-by:`).".to_string(),
                Some("Add `-s` (`git commit -s`).".to_string()),
                RuleSpec::Action(ActionSpec {
                    matcher: ActionMatch {
                        program: strs(&["git"]),
                        subcommand: strs(&["commit"]),
                        // An amended commit keeps its trailer.
                        unless: strs(&["-s", "--signoff", "--amend"]),
                        ..ActionMatch::default()
                    },
                    suggest: BTreeMap::new(),
                }),
                Fixtures::Action {
                    matching: strs(&["git commit -m 'fix: a'", "git commit -m '-s'"]),
                    no_match: strs(&["git commit -s -m 'fix: a'", "git commit --signoff -am x", "git commit --amend --no-edit", "git status"]),
                },
            );
            return;
        }
    }

    /// "Never push without explicit permission", "Do not commit unless
    /// asked", "Ask before pushing": the user decides each time, which is what `ask` is for. The
    /// rule never goes above it: at `enforce` it would stop the very commits
    /// the user has asked for. A command in backticks ("never `git push`
    /// without asking") is `never_run`'s, whose rule blocks.
    pub(super) fn ask_first(&mut self) {
        static BAN: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(concat!(
                r"(?i)^(?:please\s+)?(?:never|do\s+not|don't|must\s+not)\s+(?:ever\s+)?(?:automatically\s+)?",
                r"(?P<what>(?:git\s+)?(?:commit|push|(?:create|open|submit|raise)\s+(?:an?\s+|any\s+|the\s+)?(?:PRs?|pull\s+requests?))\b[^.;:()]*?)",
                r"[\s,]+(?:unless|without|until)\s+(?P<who>[^.;:()]*)(?P<tail>.*)$",
            ))
        });
        static COMMIT: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)(?:^|,\s*|\bor\s+|\band\s+|/\s*)`?(?:git\s+)?commit\b"));
        static PUSH: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)(?:^|,\s*|\bor\s+|\band\s+|/\s*)`?(?:git\s+)?push\b"));
        static PR: LazyLock<BytesRegex> =
            LazyLock::new(|| compile_re(r"(?i)\b(?:create|open|submit|raise)\s+(?:an?\s+|any\s+|the\s+)?(?:PRs?|pull\s+requests?)\b"));
        // Some pushes, commits or files, not all of them.
        static SOME: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:that|which|with|if|when|while|secrets?|files?|directly|force|main|master|trunk|develop|production|release|amend|to\s+an?)\b|--|`")
        });
        // The sentence to quote: a ban says it more plainly than "ask before",
        // which is often one step of a skill's procedure.
        let mut git: Option<(bool, usize)> = None;
        let mut verbs: BTreeSet<&'static str> = BTreeSet::new();
        let mut pr: Option<(bool, usize)> = None;
        let first = |have: Option<(bool, usize)>, this| Some(have.map_or(this, |have| have.min(this)));
        for i in 0..self.sentences.len() {
            if !self.eligible(i) || self.covered.contains(&i) {
                continue;
            }
            let text = without_marks(&self.sentences[i].text);
            let mut asks = false;
            let (commit, push, opens) = match BAN.captures(text.trim().as_bytes()) {
                Some(found) => {
                    if !ASKED.is_match(&found["who"]) || SOME.is_match(&found["what"]) {
                        continue;
                    }
                    let what = &found["what"];
                    (COMMIT.is_match(what), PUSH.is_match(what), PR.is_match(what))
                }
                None => match asked_before(text.trim()) {
                    Some(AskedBefore::Always { commit, push, opens, on }) => {
                        asks = true;
                        // `never_push_to` has made the rules for a branch.
                        (commit && on.is_empty(), push && on.is_empty(), opens)
                    }
                    Some(AskedBefore::Sometimes) => {
                        self.defer(&[i], "the user is asked only sometimes: a rule would ask each time");
                        continue;
                    }
                    None => continue,
                },
            };
            if commit || push {
                git = first(git, (asks, i));
                verbs.extend(commit.then_some("commit"));
                verbs.extend(push.then_some("push"));
            }
            if opens {
                pr = first(pr, (asks, i));
            }
            if commit || push || opens {
                self.cover(&[i]);
            }
        }
        if let Some((_, i)) = git {
            let verbs: Vec<&str> = verbs.into_iter().collect();
            self.asking = true;
            self.push(
                "git-hygiene",
                &format!("ask-before-{}", verbs.join("-or-")),
                Kind::Action,
                i,
                Scope::default(),
                format!("This repo's guidance leaves each {} to the user.", verbs.join(" and ")),
                Some("Say what you would run, and wait for the user to agree.".to_string()),
                RuleSpec::Action(ActionSpec {
                    matcher: ActionMatch { program: strs(&["git"]), subcommand: strs(&verbs), ..ActionMatch::default() },
                    suggest: BTreeMap::new(),
                }),
                Fixtures::Action {
                    matching: verbs.iter().map(|v| if *v == "commit" { "git commit -m x".to_string() } else { "git push origin fix/a".to_string() }).collect(),
                    no_match: strs(&["git status", "git diff", "git stash push"]),
                },
            );
            self.asking = false;
        }
        if let Some((_, i)) = pr {
            self.asking = true;
            self.push(
                "git-hygiene",
                "ask-before-pull-request",
                Kind::Action,
                i,
                Scope::default(),
                "This repo's guidance leaves opening a pull request to the user.".to_string(),
                Some("Say what the pull request would hold, and wait for the user to agree.".to_string()),
                RuleSpec::Action(ActionSpec {
                    matcher: ActionMatch {
                        program: strs(&["gh"]),
                        subcommand: strs(&["pr"]),
                        pattern: Some(r"\spr\s(?:.*\s)?(?:create|new)(?:\s|$)".to_string()),
                        ..ActionMatch::default()
                    },
                    suggest: BTreeMap::new(),
                }),
                Fixtures::Action {
                    matching: strs(&["gh pr create --fill", "gh pr -R o/r create"]),
                    no_match: strs(&["gh pr view 12", "gh pr list", "gh issue create"]),
                },
            );
            self.asking = false;
        }
    }

    /// Generic template: `Never use <symbol>` -> `when: commit` line-pattern rule
    /// (e.g., "Never use `JSON.parse` directly", "Don't use `Date.now()`").
    pub(super) fn never_use_symbol(&mut self) {
        if !self.any_eligible_contains(&[b"`"]) {
            return;
        }
        // Built-in LLM/agent tool names (PascalCase) are never source-code symbols.
        const AGENT_TOOL_NAMES: &[&str] = &[
            "AskUserQuestion",
            "WebFetch",
            "WebSearch",
            "TodoWrite",
            "TodoRead",
            "NotebookEdit",
            "EnterPlanMode",
            "ExitPlanMode",
            "MultiEdit",
            "BashOutput",
            "KillShell",
        ];
        static TEMPLATE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|do not|don't|must not|mustn't)\s+(?:ever\s+)?(?:use|call|invoke|import)\s+`([^`\s]+)`")
        });
        static SYM_RE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"^[A-Za-z_$][A-Za-z0-9_$.:]*(\(\))?$"));
        static ALT_SYM: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i:\b(?:use|prefer|call|import)\s+`([^`\s]+)`)|`([^`\s]+)`\s*を\s*(?:使う|使って|使い|使用)")
        });
        // 「`JSON.parse` は使わない」「`eval` を呼ばない」: the verb right after the quote.
        static JA_SYM: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"`([^`\s]+)`\s*(?:は|を|も)?\s*(?:(?:絶対に|絶対|決して|一切)\s*)?"));
        // The other symbols of the same ban: "`A` or `B`", "`A`, `B` and `C`",
        // "`A`/`B`", 「`A` や `B`」. In English they follow the first one, in
        // Japanese they stand before the one next to the verb.
        const JOIN: &str = r"(?:\s*,\s*(?:(?:or|and|nor)\s+)?|\s+(?:or|and|nor)\s+|\s*(?:/|&|、|・|や|と|または|および|もしくは)\s*)";
        static MORE_AFTER: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(&format!(r"^{JOIN}`([^`\s]+)`")));
        static MORE_BEFORE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(&format!(r"`([^`\s]+)`{JOIN}$")));
        // A name that ends like a file's (`wrangler.deploy.json`) is a file.
        // `process.env` and `module.exports` are not.
        const FILE_EXTENSIONS: &[&str] = &[
            "json", "jsonc", "json5", "yaml", "yml", "toml", "lock", "md", "mdx", "txt", "xml", "html", "css", "scss", "csv",
            "ini", "cfg", "conf", "js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "py", "rb", "rs", "go", "java", "kt",
            "swift", "php", "cs", "sh", "bash", "zsh", "ps1", "sql", "tf", "tfvars", "proto", "graphql", "gradle", "plist",
            "png", "jpg", "svg", "log", "pem",
        ];
        // A ban that holds in one context only: "never use `X` inside Server
        // Actions". A line check sees every use of `X`, the allowed ones too.
        static STRONG_SCOPE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^[\s)*_]*(?:inside|within|outside(?:\s+of)?|when|while|during|unless|except|if|until)\b")
        });
        static WEAK_SCOPE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^[\s)*_]*(?:in|for|on|with|from|at|across|under)\s+(?:[`\w-])")
        });
        static NO_SCOPE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^[\s)*_]*(?:in|for|on|across)\s+(?:(?:this|the|our|any|all|new)\s+)?(?:repo(?:sitory)?|codebase|project|code|source|files?|places?|cases?)\b|^[\s)*_]*(?:for|under)\s+any\b")
        });
        static LEADING_SCOPE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)^\W*(?:in|inside|within|for|when|while|during|on)\s+[^,;:.]{2,60}[,:]?\s")
        });
        // 「Server Actions の中で `X` を使わない」「〜の場合は」
        static JA_STRONG_SCOPE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?:の中|内|以外|の場合|のとき|の時|の際)(?:で|では|には|は|に)?(?:、|,)?\s*$")
        });
        // 「コンポーネントでは `X` を使わない」「音楽同期には〜」
        static JA_WEAK_SCOPE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?:では|には|においては?)(?:、|,)?\s*"));
        for i in 0..self.sentences.len() {
            if !self.eligible(i) || self.covered.contains(&i) {
                continue;
            }
            let text = self.sentences[i].text.clone();
            let forbidden = if ja::is_non_instruction(&text) {
                Vec::new()
            } else {
                ja::prohibited_verbs(&text, &JA_USE_SYMBOL, false)
            };
            let caps = TEMPLATE.captures(text.as_bytes()).or_else(|| {
                if forbidden.is_empty() {
                    return None;
                }
                JA_SYM.captures_iter(text.as_bytes()).find(|c| {
                    let m = c.get(0).unwrap();
                    !ja::conditional_governs(&text, m.start())
                        && forbidden.contains(&m.end())
                })
            });
            let Some(caps) = caps else { continue };
            let english = caps.get(0).is_some_and(|m| text.as_bytes()[m.start()] != b'`');
            let Some(first) = caps.get(1) else { continue };
            // Every symbol the ban names, in the order they are written.
            let mut raws: Vec<String> = Vec::new();
            let mut list_start = first.start().saturating_sub(1);
            while let Some(more) = MORE_BEFORE.captures(&text.as_bytes()[..list_start]) {
                let Some(m) = more.get(0) else { break };
                raws.insert(0, String::from_utf8_lossy(&more[1]).trim().to_owned());
                list_start = m.start();
                if raws.len() >= 8 {
                    break;
                }
            }
            raws.push(String::from_utf8_lossy(first.as_bytes()).trim().to_owned());
            let mut list_end = first.end() + 1;
            while let Some(more) = MORE_AFTER.captures(&text.as_bytes()[list_end.min(text.len())..]) {
                let Some(m) = more.get(0) else { break };
                raws.push(String::from_utf8_lossy(&more[1]).trim().to_owned());
                list_end += m.end();
                if raws.len() >= 8 {
                    break;
                }
            }
            let after_match = if english { list_end.min(text.len()) } else { caps.get(0).map_or(text.len(), |m| m.end()) };
            // Where the ban holds, as far as the sentence says.
            let before = &text.as_bytes()[..list_start];
            let after = &text.as_bytes()[list_end.min(text.len())..];
            let strong_scope = (english && STRONG_SCOPE.is_match(after)) || (!english && JA_STRONG_SCOPE.is_match(before));
            let weak_scope = if english {
                (WEAK_SCOPE.is_match(after) && !NO_SCOPE.is_match(after))
                    || (LEADING_SCOPE.is_match(before) && !NO_SCOPE.is_match(before))
            } else {
                JA_WEAK_SCOPE.is_match(before)
            };
            let mut proposed = false;
            for raw in &raws {
                let raw = raw.as_str();
                if !SYM_RE.is_match(raw.as_bytes()) {
                    continue;
                }
                let has_call = raw.ends_with("()");
                let base = raw.strip_suffix("()").unwrap_or(raw);
                if AGENT_TOOL_NAMES.contains(&base) {
                    continue;
                }
                // Require a distinctive code symbol even when `()` is present:
                // qualified (`JSON.parse`, `Date.now`, `std::mem::transmute`) OR
                // length >= 8 camelCase/PascalCase (`innerHTML`, `dangerouslySetInnerHTML`).
                // Stops generic calls (`check()`, `print()`, `login()`) and snake_case MCP
                // tool names (`ask_user`, `create_goal`) from becoming noisy regexes.
                let is_qualified = base
                    .split_once('.')
                    .or_else(|| base.split_once("::"))
                    .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty());
                let is_camel_long = base.len() >= 8
                    && !base.contains('_')
                    && base.chars().any(|c| c.is_ascii_lowercase())
                    && base.chars().any(|c| c.is_ascii_uppercase());
                if !(is_qualified || is_camel_long) {
                    continue;
                }
                let is_file = !has_call
                    && !base.contains("::")
                    && base.rsplit_once('.').is_some_and(|(_, ext)| FILE_EXTENSIONS.contains(&ext));
                if is_file {
                    // Said in place of what an earlier template made of the quote.
                    self.reasons.insert(
                        i,
                        "names a file, not a symbol in code: a line check for the name would not check how the file is used".to_string(),
                    );
                    continue;
                }
                if strong_scope {
                    self.reasons.insert(
                        i,
                        "the ban holds in one context only (\"inside ...\", \"when ...\"): a line check would flag every use of the symbol, the allowed ones too".to_string(),
                    );
                    continue;
                }
                let escaped = regex::escape(base);
                // `$` is no word character: before `$queryRaw` and after
                // `user$` the edge of the name is where `\b` does not hold.
                let edge = |dollar: bool| if dollar { r"\B" } else { r"\b" };
                let from = edge(base.starts_with('$'));
                let pattern = if has_call {
                    format!(r"{from}{escaped}\(")
                } else {
                    format!("{from}{escaped}{}", edge(base.ends_with('$')))
                };
                let slug: String = base
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
                    .collect::<String>()
                    .split('-')
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
                    .join("-");
                let mut id = format!("no-{slug}");
                id.truncate(40);
                let id = id.trim_end_matches('-').to_string();
                let invalid_line = if has_call {
                    format!("const result = {base}();")
                } else {
                    format!("const result = {base}(input);")
                };
                let sym_alt = ALT_SYM
                    .captures(&text.as_bytes()[after_match..])
                    .and_then(|c| c.get(1).or_else(|| c.get(2)))
                    .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|alt| !alt.is_empty() && !raws.iter().any(|r| r == alt));
                let fix = match sym_alt {
                    Some(alt) => format!("Replace `{raw}` at {{{{file}}}}:{{{{line}}}} with `{alt}`."),
                    None => format!(
                        "Remove `{raw}` at {{{{file}}}}:{{{{line}}}} and use the approved helper from {}.",
                        self.sentences[i].source
                    ),
                };
                proposed = true;
                // "never use `X` in components": the sentence allows the
                // symbol elsewhere, so the rule stays below `enforce`.
                self.narrower = weak_scope;
                self.push(
                    "prose",
                    &id,
                    Kind::Artifact,
                    i,
                    Scope { paths: source_globs(self.tc.language), exclude: strs(PROD_CODE_EXCLUDES) },
                    format!("{{{{file}}}}:{{{{line}}}} uses `{raw}`, which this repo's guidance forbids."),
                    Some(fix),
                    RuleSpec::Artifact(ArtifactCheck::Line(LineCheck { pattern })),
                    Fixtures::Snippets {
                        invalid: vec![invalid_line],
                        valid: vec!["const result = safeHelper(input);".to_string()],
                    },
                );
                self.narrower = false;
            }
            if proposed {
                self.cover(&[i]);
            }
        }
    }
}

#[cfg(test)]
#[path = "tests_r2_clusters.rs"]
mod tests_r2_clusters;
