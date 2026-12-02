//! The closed catalogue of check templates and the built-in packs.
//!
//! `propose` is stage 2 of the plan's onboarding: normative sentences are
//! matched against templates by keyword and parameters are filled from the
//! detected toolchain. It is pure and deterministic: the same sentences and
//! toolchain give the same rules in the same order. Every rule is proposed
//! at `shadow` and carries fixtures of both polarities, so it can be
//! promoted later.
//!
//! Packs (a pack is offered only when a sentence matches it by keyword):
//! - `package-manager`: `<pm>-only`, `no-second-lockfile`
//! - `generated-files`: `no-lockfile-edits`, `migrations-append-only`
//! - `git-hygiene`: `no-verify`, `no-force-push`
//! - `tests-before-done`: `tests-fresh`
//! - `test-integrity`: `no-skipped-tests`, `no-new-suppressions`, `no-module-mocking`
//! - `secrets`: `no-env-edits`
//! - generic template: `Never run `<command>`` -> an action rule
//!
//! TODO(slice): importers (stage 1), the transcript/commit backtest, the
//! `/ratchet-draft` stage 3, `ts-hygiene` / `py-hygiene` (AST).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use ratchet_core::types::{
    ActionMatch, ActionSpec, ArtifactCheck, DiffCheck, DiffFixture, ExistedAt, Expect, Fixtures, FreshnessSpec, Kind,
    Level, LineCheck, Provenance, Rule, RuleSpec, Scope, TraceFixture, TraceStep,
};
use ratchet_syntax::guidance::Sentence;
use ratchet_syntax::ja;
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use regex::Regex as UnicodeRegex;

use crate::detect::{Language, Toolchain, LOCKFILES};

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

/// A normative sentence that produced no check, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftAsProse {
    pub source: String,
    pub line: u32,
    pub text: String,
    pub reason: String,
}

/// One proposed rule and the pack it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub rule: Rule,
    pub pack: &'static str,
    /// The sentence was hedged ("prefer", "usually"): suggested cap `warn`.
    pub hedged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Proposals {
    pub proposals: Vec<Proposal>,
    pub left_as_prose: Vec<LeftAsProse>,
}

/// Compiles an ASCII-mode byte regex. Every catalogue pattern matches ASCII
/// keywords, flags, or identifiers; disabling Unicode tables makes first-use
/// compilation ~30× faster (~28ms -> <1ms) and speeds up matching on every lint run.
fn compile_re(pattern: &str) -> BytesRegex {
    BytesRegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .expect("catalogue regex compiles")
}

/// Fast ASCII case-insensitive substring check used as a zero-compile prefilter
/// so `LazyLock<Regex>` statics are never compiled or invoked unless a sentence
/// actually contains a relevant keyword.
#[inline]
fn contains_ascii_ci(haystack: &str, needle: &[u8]) -> bool {
    let h = haystack.as_bytes();
    if needle.len() > h.len() {
        return false;
    }
    h.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

#[inline]
fn any_ascii_ci(haystack: &str, needles: &[&[u8]]) -> bool {
    needles.iter().any(|n| contains_ascii_ci(haystack, n))
}

/// A Japanese negation prohibits only where the sentence ends or a prohibitive
/// form follows (`〜しないこと`, `〜しないでください`, `〜しないように`).
/// Anything else makes it part of a larger phrase: a noun modifier
/// (`使わない理由`), a condition (`使わない場合`), a double negative
/// (`使わないとダメ`, `使わないわけにはいかない`), a modal (`使わないほうがよい`,
/// `使わないだろう`), or `不可欠`.
fn ja_prohibits(rest: &str, zu: bool) -> bool {
    let rest = rest.trim_start_matches([' ', '*', '_']);
    if zu {
        // 「使わず `pnpm` を使う」, not 「使わずとも」「使わずに済む」.
        return !rest.starts_with("とも") && !rest.starts_with("に済");
    }
    if let Some(after) = rest.strip_prefix('で') {
        // 「ないでください」「ないでおく」「禁止です」, not 「ないでいい」「ないでも
        // 構わない」「禁止ではない」「禁止でない」「禁止でした」「禁止でしょう」.
        return after.is_empty()
            || after.starts_with(['く', '下', 'お', '。', '、', '！', '!'])
            || (after.starts_with('す') && !after.starts_with("すか"));
    }
    if let Some(after) = rest.strip_prefix("こと") {
        return !["はな", "もな", "がな", "はあり", "ではな", "じゃな"]
            .iter()
            .any(|w| after.starts_with(w));
    }
    if let Some(after) = rest.strip_prefix("されて") {
        return !after.contains("いな") && !after.contains("いません");
    }
    rest.is_empty()
        || rest.starts_with(['。', '．', '.', '！', '!', '、', '，', ',', '（', '(', '）', ')', ':', '：', '\n'])
        || ["ように", "し、", "し,", "とし", "とする"].iter().any(|w| rest.starts_with(w))
}

/// True when a Japanese sentence is hedged, descriptive, a question, or
/// negated in scope (e.g. `〜とは限らない`, `〜わけではない`, `〜禁止ではない`,
/// `〜する必要はない`, `〜できない`, `なるべく`, `推奨`).
fn ja_disqualified(text: &str) -> bool {
    if !ja::is_japanese(text) {
        return false;
    }
    let trimmed = text.trim().trim_end_matches([' ', '\t', '。', '．', '.', '！', '!', '*', '_']);
    if trimmed.ends_with(['？', '?', 'か', '」', '』'])
        || trimmed.ends_with("だった")
        || trimmed.ends_with("でした")
    {
        return true;
    }
    // Reuse `ratchet_syntax::ja::classify` for the authoritative Japanese hedge list.
    if ja::classify(text).1 {
        return true;
    }
    const HEDGES: &[&str] = &[
        "なるべく", "できるだけ", "出来るだけ", "できれば", "推奨", "望ましい",
        "ほうがよい", "方がよい", "ほうが良い", "方が良い", "ほうがいい", "方がいい",
    ];
    const DISQUALIFIERS: &[&str] = &[
        "とは限らない",
        "とは限りません",
        "必ずしも",
        "わけではない",
        "わけじゃない",
        "わけではありません",
        "とは言えない",
        "とはいえない",
        "とは言えません",
        "必要はない",
        "必要はありません",
        "必要ない",
        "禁止ではない",
        "禁止でない",
        "禁止じゃない",
        "禁止でした",
        "禁止でしょう",
        "禁止らしい",
        "できない",
        "出来ない",
        "できません",
        "出来ません",
        "使えない",
        "使えません",
        "かもしれない",
        "かもしれません",
        "だろう",
        "でしょう",
        "らしい",
        "ようだ",
        "そうだ",
    ];
    HEDGES.iter().any(|h| text.contains(h)) || DISQUALIFIERS.iter().any(|d| text.contains(d))
}

/// True when `rest` (immediately following a positive Japanese instruction predicate)
/// closes an instruction rather than a condition (`場合`, `とき`, `なら`) or hedge.
fn ja_positive_ok(rest: &str) -> bool {
    let rest = rest.trim_start_matches([' ', '\t', '*', '_']);
    if rest.is_empty()
        || rest.starts_with(['。', '．', '.', '！', '!', '、', '，', ',', '（', '(', '）', ')', ':', '：', '\n'])
    {
        return true;
    }
    if let Some(after) = rest.strip_prefix("こと") {
        let bad = ["はな", "もな", "がな", "はあり", "ではな", "じゃな", "ができ", "が出来", "もでき", "はでき"];
        return !bad.iter().any(|w| after.starts_with(w))
            && (after.is_empty()
                || after.starts_with(['。', '．', '.', '！', '!', '、', '，', ',', '（', '(', '）', ')', '\n']));
    }
    if let Some(after) = rest.strip_prefix("ように") {
        return after.is_empty()
            || after.starts_with(['。', '．', '.', '！', '!', '、', '，', ',', 'す', 'し', '心']);
    }
    false
}

/// True when `after_target` contains a Japanese prohibition matched by `pred_re`
/// in the same clause (not across `。`/`;`/`；` or a conditional like `場合`/`なら`)
/// and `ja_prohibits` accepts what follows the match.
fn ja_clause_prohibits(after_target: &str, pred_re: &UnicodeRegex) -> bool {
    let clause = after_target.split(['。', ';', '；']).next().unwrap_or(after_target);
    pred_re.find_iter(clause).any(|m| {
        let between = &clause[..m.start()];
        if ["場合", "とき", "時は", "なら"].iter().any(|c| between.contains(c)) {
            return false;
        }
        ja_prohibits(&clause[m.end()..], m.as_str().ends_with('ず'))
    })
}

/// True when a preceding clause in the same Japanese sentence introduces a
/// condition (`〜場合は`, `〜ときは`, `〜時は`, `〜なら`, `〜れば`, `〜たら`),
/// making a following instruction conditional rather than unconditional.
fn ja_has_preceding_conditional(before: &str) -> bool {
    let sent_before = before.rsplit(['。', ';', '；']).next().unwrap_or(before);
    const COND: &[&str] = &[
        "場合は",
        "場合に",
        "場合、",
        "場合,",
        "ときは",
        "ときに",
        "とき、",
        "とき,",
        "時は",
        "時に",
        "時、",
        "時,",
        "ならば",
        "なら",
        "すれば",
        "あれば",
        "いれば",
        "なければ",
        "ければ",
        "たら",
    ];
    COND.iter().any(|c| sent_before.contains(c))
}

fn ja_pm_prohibition_re() -> &'static UnicodeRegex {
    static RE: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(
            r"(?:使わ|使用し|利用し|実行し|呼ば|叩か|打た|に(?:は)?し|選ば|採用し)(?:ない|ず)|(?:使い|使用し|利用し|実行し|に(?:は)?し|選び|採用し)ません|(?:使っ|使用し|利用し|実行し|に(?:は)?し|選ん|採用し)(?:て(?:は)?|で(?:は)?|ちゃ)(?:いけない|ならない|だめ|ダメ)|に(?:は)?しないで(?:ください|下さい)?|(?:使う|使用する|利用する|実行する|にする|選ぶ|採用する)(?:な|べきではな|べきでな)|(?:は|を)?避け(?:る|ます|て(?:ください|下さい)?|ろ)|(?:の?(?:使用|利用|実行)|(?:使う|使用する|利用する|実行する)の)?(?:は|を|も)?(?:禁止|厳禁|不可)",
        )
        .expect("ja pm prohibition regex")
    });
    &RE
}

/// True when `pm` appears in a Japanese prohibition or `ではなく` exclusion
/// (e.g. `npm は使わない`, `npm、yarn は禁止`, `npm ではなく pnpm`, `` `pnpm dev` は使わない ``).
fn ja_pm_negated_in_sentence(text: &str, pm: &str) -> bool {
    if !ja::is_japanese(text) || !contains_ascii_ci(text, pm.as_bytes()) {
        return false;
    }
    let Some(own_re) = pm_own_re(pm) else { return false };
    static DEWANAKU: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(r"^(?:`|\s|コマンド|など|等)*(?:ではなく|じゃなく|ではなくて|の代わりに|じゃなくて|以外)")
            .expect("ja dewanaku regex")
    });
    for m in own_re.find_iter(text.as_bytes()) {
        let after = &text[m.end()..];
        let after_span = if text[..m.start()].matches('`').count() % 2 == 1 {
            after.split_once('`').map(|(_, r)| r).unwrap_or(after)
        } else {
            after
        };
        if DEWANAKU.is_match(after_span) {
            return true;
        }
        let clause = after_span.split(['。', ';', '；']).next().unwrap_or(after_span);
        if let Some(pm_match) = ja_pm_prohibition_re().find(clause) {
            let between = &clause[..pm_match.start()];
            let crosses_other_pred = [
                "使う", "使い", "使用す", "利用す", "採用", "統一", "ではなく", "じゃなく", "場合", "とき", "時は",
                "なら",
            ]
            .iter()
            .any(|w| between.contains(w));
            if !crosses_other_pred
                && ja_prohibits(&clause[pm_match.end()..], pm_match.as_str().ends_with('ず'))
            {
                return true;
            }
        }
    }
    false
}

/// True when a Japanese sentence expresses a positive package-manager policy for `pm`
/// (e.g. `` `pnpm` を使う ``, `pnpm を使用`, `npm ではなく pnpm`, `uv を使う`).
fn is_ja_pm_policy_sentence(text: &str, pm: &str) -> bool {
    if !ja::is_japanese(text) || ja_disqualified(text) || !contains_ascii_ci(text, pm.as_bytes()) {
        return false;
    }
    if ja_pm_negated_in_sentence(text, pm) {
        return false;
    }
    let Some(own_re) = pm_own_re(pm) else { return false };
    if text.contains("パッケージマネージャ")
        && !ja_has_preceding_conditional(text)
        && ![
            "不要",
            "避け",
            "以外",
            "にしない",
            "にはしない",
            "にしません",
            "にしないで",
            "でない",
            "ではない",
            "じゃない",
            "禁止",
            "厳禁",
            "不可",
            "使わない",
            "使いません",
            "使用しない",
            "使用しません",
            "利用しない",
            "利用しません",
        ]
        .iter()
        .any(|w| text.contains(w))
        && own_re.is_match(text.as_bytes())
    {
        return true;
    }
    static CORE_SUBCMD: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(r"^(?:\s+(?:add|remove|install|sync|lock))?`").expect("core subcmd")
    });
    static POS_PRED: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(
            r"^(?:\s|を|は|が|で|のみ|だけ|だけを使用|だけを|のみを|を常に|を必ず|で統一|で管理|として)*(?:使う|使います|使って(?:ください|下さい)?|使用する|使用します|使用して(?:ください|下さい)?|使用|利用する|利用します|利用して(?:ください|下さい)?|利用|採用する|採用|統一する|統一|のみ|だけ)",
        )
        .expect("ja pm positive pred")
    });
    static AFTER_DEWANAKU: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(r"(?:ではなく|じゃなく|ではなくて|の代わりに|じゃなくて)[、,\s`]*$")
            .expect("ja after dewanaku")
    });
    for m in own_re.find_iter(text.as_bytes()) {
        let before = &text[..m.start()];
        let after = &text[m.end()..];
        let in_backticks = before.matches('`').count() % 2 == 1;
        let after_token = if in_backticks {
            let Some(sub) = CORE_SUBCMD.find(after) else {
                continue;
            };
            &after[sub.end()..]
        } else {
            after
        };
        if let Some(pm_pred) = POS_PRED.find(after_token) {
            if ja_positive_ok(&after_token[pm_pred.end()..]) {
                return true;
            }
        }
        if AFTER_DEWANAKU.is_match(before) && ja_positive_ok(after_token) {
            return true;
        }
    }
    false
}

fn ja_no_verify_match(text: &str) -> bool {
    if !ja::is_japanese(text) || ja_disqualified(text) {
        return false;
    }
    static JA_NO_VERIFY_FLAG: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(r"(?i)--no-verify\b|git\s+commit\b[^\n。`]*\s-n\b").expect("ja no-verify flag")
    });
    static JA_FLAG_PROHIB: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(
            r"(?:は|を|も)?(?:禁止|厳禁|不可)|(?:付け|つけ|指定し|使わ|使用し|実行し|コミットし|し)(?:ない|ず)|(?:付け|つけ|指定し|使い|使用し|実行し|コミットし|し)ません|(?:付け|つけ|指定し|使っ|使用し|実行し|コミットし|し)(?:て(?:は)?|ちゃ)(?:いけない|ならない|だめ|ダメ)|(?:付ける|つける|指定する|使う|使用する|実行する|コミットする|する)(?:な|の(?:は)?(?:禁止|厳禁|不可)|べきではな|べきでな)",
        )
        .expect("ja flag prohib")
    });
    for m in JA_NO_VERIFY_FLAG.find_iter(text) {
        if ja_has_preceding_conditional(&text[..m.start()]) {
            continue;
        }
        let after = text[m.end()..].trim_start_matches('`');
        if ja_clause_prohibits(after, &JA_FLAG_PROHIB) {
            return true;
        }
    }
    static JA_HOOK_KW: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(r"(?i)(?:フック|pre-commit|pre-push|\bhooks?\b)").expect("ja hook kw")
    });
    static JA_HOOK_SKIP_PROHIB: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(
            r"(?:スキップ|skip|無効化|回避|バイパス|無視)(?:は|を|も)?(?:禁止|厳禁|不可)|(?:(?:スキップ|skip|無効化|回避|バイパス|無視)し|飛ばさ)(?:ない|ず)|(?:(?:スキップ|skip|無効化|回避|バイパス|無視)し|飛ばし)ません|(?:(?:スキップ|skip|無効化|回避|バイパス|無視)し|飛ばし)(?:て(?:は)?|ちゃ)(?:いけない|ならない|だめ|ダメ)|(?:(?:スキップ|skip|無効化|回避|バイパス|無視)する|飛ばす)(?:な|の(?:は)?(?:禁止|厳禁|不可)|べきではな|べきでな)",
        )
        .expect("ja hook skip prohib")
    });
    for m in JA_HOOK_KW.find_iter(text) {
        if ja_has_preceding_conditional(&text[..m.start()]) {
            continue;
        }
        let after = text[m.end()..].trim_start_matches('`');
        if ja_clause_prohibits(after, &JA_HOOK_SKIP_PROHIB) {
            return true;
        }
    }
    false
}

fn ja_force_push_match(cleaned: &str) -> bool {
    if !ja::is_japanese(cleaned) || ja_disqualified(cleaned) {
        return false;
    }
    static JA_FORCE_KW: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(
            r"(?i)(?:force[- ]?push|強制\s*(?:プッシュ|push)|git\s+push\b[^\n。`]*?(?:--force\b|\s-f\b))",
        )
        .expect("ja force push kw")
    });
    static JA_FORCE_PROHIB: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(
            r"(?:は|を|も)?(?:禁止|厳禁|不可)|(?:し|行わ|使わ|使用し|実行し)(?:ない|ず)|(?:し|行い|使い|使用し|実行し)ません|(?:し|行っ|使っ|使用し|実行し)(?:て(?:は)?|ちゃ)(?:いけない|ならない|だめ|ダメ)|(?:する|行う|使う|使用する|実行する)(?:な|の(?:は)?(?:禁止|厳禁|不可)|べきではな|べきでな)",
        )
        .expect("ja force push prohib")
    });
    for m in JA_FORCE_KW.find_iter(cleaned) {
        if ja_has_preceding_conditional(&cleaned[..m.start()]) {
            continue;
        }
        let after = cleaned[m.end()..].trim_start_matches('`');
        if ja_clause_prohibits(after, &JA_FORCE_PROHIB) {
            return true;
        }
    }
    false
}

fn ja_tests_fresh_match(text: &str) -> bool {
    if !ja::is_japanese(text) || ja_disqualified(text) {
        return false;
    }
    static JA_TEST_RE: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(
            r"(?i)(?:テスト(?:スイート)?|\btests?\b)`?\s*(?:を|は|が)\s*(?:必ず|常に|すべて|全て|全部|一度|一通り|しっかり)?\s*(?:(?:実行|実施)(?:する|します|して(?:ください|下さい)?|し(?:ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ)|なくては(?:ならない|なりません)|ねばならない|なきゃ(?:ダメ|だめ)))|回(?:す|します|して(?:ください|下さい)?|さ(?:ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ)|なくては(?:ならない|なりません)|なきゃ(?:ダメ|だめ)))|走らせ(?:る|ます|て(?:ください|下さい)?|ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ))|通(?:す|します|して(?:ください|下さい)?|る|ります|さ(?:ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ))|ら(?:ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ)))|(?:パス|成功)(?:させる|させます|する|します|(?:させ|し)(?:ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ))))|テスト(?:の)?(?:実行|実施|通過|パス)(?:は|が)?(?:必須|不可欠)",
        )
        .expect("ja tests fresh")
    });
    for m in JA_TEST_RE.find_iter(text) {
        if ja_has_preceding_conditional(&text[..m.start()]) {
            continue;
        }
        let rest = &text[m.end()..];
        if ja_positive_ok(rest) {
            return true;
        }
        if m.as_str().ends_with('て') && rest.starts_with("から") {
            let clause = rest.split(['。', ';', '；']).next().unwrap_or(rest);
            if !["場合", "とき", "時は", "なら"].iter().any(|c| clause.contains(c)) {
                return true;
            }
        }
    }
    false
}

fn ja_secrets_match(text: &str, has_real_dotenv: bool) -> bool {
    if !ja::is_japanese(text) || ja_disqualified(text) {
        return false;
    }
    static JA_POS_CREATE: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(r"(?i)\.env(?:\.[a-z0-9_.-]+)?`?\s*(?:ファイル)?(?:を|の)(?:作成|生成|用意|コピー|使用)する")
            .expect("ja pos create dotenv")
    });
    if JA_POS_CREATE.is_match(text) {
        return false;
    }
    static JA_TARGET: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(
            r"(?i)(?:(?:^|[^\w.])\.env(?:\.[a-z0-9_.-]+)?\b|秘密鍵|シークレットファイル|認証情報ファイル|環境変数ファイル|機密(?:情報)?ファイル)",
        )
        .expect("ja secrets target")
    });
    static JA_EDIT_PROHIB: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(
            r"(?:直接)?(?:編集|変更|修正|書き換え|書換え|書換|書き込み|書込み|書込|上書き|更新|作成|削除|コミット|commit|追加|ステージ)(?:は|を|も)?(?:禁止|厳禁|不可)|(?:(?:編集|変更|修正|上書き|更新|作成|削除|コミット|commit|追加|ステージ)し|書き換え|書換え|書き込ま|書込ま|触ら|触れ|いじら)(?:ない|ず)|(?:(?:編集|変更|修正|上書き|更新|作成|削除|コミット|commit|追加|ステージ)し|書き換え|書換え|書き込み|書込み|触り|触れ|いじり)ません|(?:(?:編集|変更|修正|上書き|更新|作成|削除|コミット|commit|追加|ステージ)し|書き換え|書換え|書き込ん|書込ん|触っ|触れ|いじっ)(?:て(?:は)?|で(?:は)?|ちゃ)(?:いけない|ならない|だめ|ダメ)|(?:(?:編集|変更|修正|上書き|更新|作成|削除|コミット|commit|追加|ステージ)する|書き換える|書き込む|触る|触れる|いじる)(?:な|の(?:は)?(?:禁止|厳禁|不可)|べきではな|べきでな)|(?:の)?(?:直接)?(?:編集|変更|修正|書き換え|書き込み|上書き|コミット|commit|操作)(?:は|を)?(?:行わ|し)(?:ない|ず)",
        )
        .expect("ja secrets edit prohib")
    });
    for m in JA_TARGET.find_iter(text) {
        if ja_has_preceding_conditional(&text[..m.start()]) {
            continue;
        }
        let matched = m.as_str();
        if matched.to_ascii_lowercase().contains(".env") && !has_real_dotenv {
            continue;
        }
        let after = text[m.end()..].trim_start_matches('`');
        if ja_clause_prohibits(after, &JA_EDIT_PROHIB) {
            return true;
        }
    }
    false
}

/// True when `NEG` appears before a verb match in the same clause (no `.`, `;`, `:`, `(`, `)`)
/// and a target word (matched by `is_target`) follows within `max_words` tokens in the same clause.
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
        if !neg_re.is_match(&before.as_bytes()[clause_start..]) {
            continue;
        }
        let after = &text[vm.end()..];
        let clause_end = after.find(['.', ';', ':', '(', ')']).unwrap_or(after.len());
        let tail = &after[..clause_end];
        let mut count = 0usize;
        for raw in tail.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_') {
            if raw.is_empty() {
                continue;
            }
            if is_target(raw) {
                return true;
            }
            count += 1;
            if count > max_words {
                break;
            }
        }
    }
    false
}

fn pm_banned_re(pm: &str) -> Option<&'static BytesRegex> {
    static PNPM: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(npm|npx|yarn)\b"));
    static YARN: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(npm|npx|pnpm)\b"));
    static BUN: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(npm|npx|pnpm|yarn)\b"));
    static NPM: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(pnpm|yarn|bun)\b"));
    static UV: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(pip|pip3|poetry)\b"));
    static POETRY: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(pip|pip3)\b"));
    match pm {
        "pnpm" => Some(&PNPM),
        "yarn" => Some(&YARN),
        "bun" => Some(&BUN),
        "npm" => Some(&NPM),
        "uv" => Some(&UV),
        "poetry" => Some(&POETRY),
        _ => None,
    }
}

fn pm_own_re(pm: &str) -> Option<&'static BytesRegex> {
    static PNPM: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bpnpm\b"));
    static YARN: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\byarn\b"));
    static BUN: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bbun\b"));
    static NPM: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bnpm\b"));
    static NPX: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bnpx\b"));
    static UV: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\buv\b"));
    static POETRY: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bpoetry\b"));
    static PIP: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bpip\b"));
    static PIP3: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bpip3\b"));
    match pm {
        "pnpm" => Some(&PNPM),
        "yarn" => Some(&YARN),
        "bun" => Some(&BUN),
        "npm" => Some(&NPM),
        "npx" => Some(&NPX),
        "uv" => Some(&UV),
        "poetry" => Some(&POETRY),
        "pip" => Some(&PIP),
        "pip3" => Some(&PIP3),
        _ => None,
    }
}

/// Cached regex matching explicit PM-policy phrases (`use <pm>`, `prefer <pm>`,
/// `<pm> only`, `only use <pm>`, or core dependency subcommands like `use \`uv add\``)
/// — NOT task-specific commands like "Always test edge changes with `pnpm test-start-webpack`".
fn pm_policy_re(pm: &str) -> Option<&'static BytesRegex> {
    macro_rules! pm_pat {
        ($p:literal) => {
            compile_re(concat!(
                r"(?i)\b(?:use|prefer|stick\s+to)\s+(?:`",
                $p,
                r"(?:\s+(?:add|remove|install|sync|lock))?`|",
                $p,
                r"(?:[.,;:!?\)\]]|\s+(?:\(|for|over|instead|only|exclusively|everywhere|here|as|to|rather|when|in|with|and|or|not|never|add|remove|install|sync|lock)\b|$))|\b`?",
                $p,
                r"`?\s+only\b|\bonly\s+(?:use\s+)?`?",
                $p,
                r"`?\b"
            ))
        };
    }
    static PNPM: LazyLock<BytesRegex> = LazyLock::new(|| pm_pat!("pnpm"));
    static YARN: LazyLock<BytesRegex> = LazyLock::new(|| pm_pat!("yarn"));
    static BUN: LazyLock<BytesRegex> = LazyLock::new(|| pm_pat!("bun"));
    static NPM: LazyLock<BytesRegex> = LazyLock::new(|| pm_pat!("npm"));
    static UV: LazyLock<BytesRegex> = LazyLock::new(|| pm_pat!("uv"));
    static POETRY: LazyLock<BytesRegex> = LazyLock::new(|| pm_pat!("poetry"));
    match pm {
        "pnpm" => Some(&PNPM),
        "yarn" => Some(&YARN),
        "bun" => Some(&BUN),
        "npm" => Some(&NPM),
        "uv" => Some(&UV),
        "poetry" => Some(&POETRY),
        _ => None,
    }
}

fn pm_neg_own_re(pm: &str) -> Option<&'static BytesRegex> {
    macro_rules! neg_pat {
        ($p:literal) => {
            compile_re(concat!(
                r"(?i)\b(?:never|don't|do not|must not|mustn't|not|avoid)\s+(?:ever\s+)?(?:use|prefer|run|call)\s+`?",
                $p,
                r"\b"
            ))
        };
    }
    static PNPM: LazyLock<BytesRegex> = LazyLock::new(|| neg_pat!("pnpm"));
    static YARN: LazyLock<BytesRegex> = LazyLock::new(|| neg_pat!("yarn"));
    static BUN: LazyLock<BytesRegex> = LazyLock::new(|| neg_pat!("bun"));
    static NPM: LazyLock<BytesRegex> = LazyLock::new(|| neg_pat!("npm"));
    static UV: LazyLock<BytesRegex> = LazyLock::new(|| neg_pat!("uv"));
    static POETRY: LazyLock<BytesRegex> = LazyLock::new(|| neg_pat!("poetry"));
    match pm {
        "pnpm" => Some(&PNPM),
        "yarn" => Some(&YARN),
        "bun" => Some(&BUN),
        "npm" => Some(&NPM),
        "uv" => Some(&UV),
        "poetry" => Some(&POETRY),
        _ => None,
    }
}

/// True when `text` explicitly prohibits running/using `pm` itself
/// (including as a 2nd+ item in a prohibition list like "Do NOT run `pip install`, `uv pip install`").
fn pm_negated_in_sentence(text: &str, pm: &str) -> bool {
    if !contains_ascii_ci(text, pm.as_bytes()) {
        return false;
    }
    if ja_pm_negated_in_sentence(text, pm) {
        return true;
    }
    let bytes = text.as_bytes();
    if pm_neg_own_re(pm).is_some_and(|r| r.is_match(bytes)) {
        return true;
    }
    static NEG_LIST: LazyLock<BytesRegex> = LazyLock::new(|| {
        compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|avoid)\s+(?:ever\s+)?(?:run|use|call|invoke|execute|start)\s+`[^`]+`(?:\s*,\s*(?:or\s+|and\s+)?|\s+(?:or|and)\s+)`([^`]+)`")
    });
    let Some(own_re) = pm_own_re(pm) else { return false };
    NEG_LIST
        .captures_iter(bytes)
        .filter_map(|c| c.get(1))
        .any(|m| own_re.is_match(m.as_bytes()))
}

fn is_pm_policy_sentence(text: &str, pm: &str) -> bool {
    if !contains_ascii_ci(text, pm.as_bytes()) {
        return false;
    }
    if ja::is_japanese(text) {
        return is_ja_pm_policy_sentence(text, pm);
    }
    static PM_MGR: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bpackage\s+managers?\b"));
    let Some(own_re) = pm_own_re(pm) else { return false };
    if pm_negated_in_sentence(text, pm) {
        return false;
    }
    let bytes = text.as_bytes();
    if pm_policy_re(pm).is_some_and(|r| r.is_match(bytes)) {
        return true;
    }
    PM_MGR.is_match(bytes) && own_re.is_match(bytes)
}

fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

type ManagerRules = (Vec<&'static str>, Vec<(&'static str, &'static str)>);

/// Package managers this catalogue knows: (banned programs, suggestions).
fn manager_table(pm: &str) -> Option<ManagerRules> {
    Some(match pm {
        "pnpm" => (
            vec!["npm", "npx", "yarn"],
            vec![
                ("npm", "pnpm {{args}}"),
                // `pnpm ci` does not exist.
                ("npm ci", "pnpm install --frozen-lockfile"),
                ("npx", "pnpm dlx {{args}}"),
                ("yarn", "pnpm {{args}}"),
                ("*", "pnpm {{args}}"),
            ],
        ),
        "yarn" => (
            vec!["npm", "npx", "pnpm"],
            vec![
                ("npm", "yarn {{args}}"),
                ("npm ci", "yarn install --immutable"),
                ("npx", "yarn dlx {{args}}"),
                ("pnpm", "yarn {{args}}"),
                ("*", "yarn {{args}}"),
            ],
        ),
        "bun" => (
            vec!["npm", "npx", "pnpm", "yarn"],
            vec![
                ("npm", "bun {{args}}"),
                ("npm ci", "bun install --frozen-lockfile"),
                ("npx", "bunx {{args}}"),
                ("pnpm", "bun {{args}}"),
                ("yarn", "bun {{args}}"),
                ("*", "bun {{args}}"),
            ],
        ),
        "npm" => (
            vec!["pnpm", "yarn", "bun"],
            vec![
                ("pnpm", "npm {{args}}"),
                ("yarn", "npm {{args}}"),
                ("bun", "npm {{args}}"),
                ("*", "npm {{args}}"),
            ],
        ),
        "uv" => (
            vec!["pip", "pip3", "poetry"],
            vec![
                ("pip", "uv pip {{args}}"),
                ("pip3", "uv pip {{args}}"),
                ("poetry", "uv {{args}}"),
                ("*", "uv {{args}}"),
            ],
        ),
        "poetry" => (
            vec!["pip", "pip3"],
            vec![
                ("pip install", "poetry install (or `poetry add <pkg>`)"),
                ("pip3 install", "poetry install (or `poetry add <pkg>`)"),
                ("pip", "poetry add <pkg> (or `poetry install`)"),
                ("pip3", "poetry add <pkg> (or `poetry install`)"),
                ("*", "Run `poetry add <pkg>` or `poetry install` instead."),
            ],
        ),
        _ => return None,
    })
}

/// Short and long spellings of one flag: (program, subcommand, short, long).
const FLAG_ALIASES: &[(&str, &str, &str, &str)] = &[
    ("git", "add", "-A", "--all"),
    ("git", "checkout", "-f", "--force"),
    ("git", "clean", "-f", "--force"),
    ("git", "commit", "-n", "--no-verify"),
    ("git", "push", "-f", "--force"),
];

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

struct Builder<'a> {
    sentences: &'a [Sentence],
    tc: &'a Toolchain,
    /// Sentence indices covered by a template that produced a rule.
    covered: BTreeSet<usize>,
    /// Sentence index -> reason a matching template could not be filled.
    reasons: BTreeMap<usize, String>,
    ids: BTreeSet<String>,
    out: Vec<Proposal>,
}

impl<'a> Builder<'a> {
    fn eligible(&self, i: usize) -> bool {
        let s = &self.sentences[i];
        s.normative || s.hedged
    }

    /// Indices of eligible sentences matching `keyword`, in file order.
    fn matching(&self, keyword: &BytesRegex) -> Vec<usize> {
        (0..self.sentences.len())
            .filter(|&i| self.eligible(i) && keyword.is_match(self.sentences[i].text.as_bytes()))
            .collect()
    }

    fn any_eligible_contains(&self, needles: &[&[u8]]) -> bool {
        (0..self.sentences.len()).any(|i| self.eligible(i) && any_ascii_ci(&self.sentences[i].text, needles))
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
    ) {
        let s = &self.sentences[sentence];
        let (source, quote, line, hedged) = (s.source.clone(), s.text.clone(), s.line, s.hedged);
        let id = self.unique_id(id);
        self.out.push(Proposal {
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
                // A hedged sentence allows exceptions: never above `warn`.
                max_level: hedged.then_some(Level::Warn),
                fail_closed: false,
                on_opaque: ratchet_core::types::OpaquePolicy::Allow,
                locked: false,
            },
            pack,
            hedged,
        });
    }

    fn package_manager(&mut self) {
        if !self.any_eligible_contains(&[b"pnpm", b"npm", b"npx", b"yarn", b"bun", b"uv", b"poetry", b"pip"]) {
            return;
        }
        static KEYWORD: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(pnpm|npm|npx|yarn|bun|bunx|uv|poetry|pip|pip3)\b"));
        static NEGATIVE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(never|don't|do not|must not|mustn't|no|avoid)\b"));
        let hits = self.matching(&KEYWORD);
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
            self.defer(&hits, "no lockfile says which package manager is the right one");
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
                if ja::is_japanese(t) {
                    !ja_disqualified(t)
                        && banned.iter().any(|b| ja_pm_negated_in_sentence(t, b))
                        && !ja_pm_negated_in_sentence(t, &pm)
                } else {
                    NEGATIVE.is_match(t.as_bytes())
                        && banned_re.is_match(t.as_bytes())
                        && !pm_negated_in_sentence(t, &pm)
                }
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
            format!("This repo uses {pm}; {{{{program}}}} would write a second lockfile.")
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
        if let Some(own) = self.tc.lockfile.clone().filter(|l| JS_LOCKFILES.contains(&l.as_str())) {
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

    fn lockfile_edits(&mut self) {
        if !self.any_eligible_contains(&[b"lock"]) {
            return;
        }
        static KEYWORD: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\block ?files?\b"));
        static NEGATIVE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(never|don't|do not|must not|mustn't|no|avoid|forbid|ban)\b")
        });
        // Require the negation and `lockfile` to appear in the same `;`-delimited clause,
        // avoiding FPs like "Install using the existing lockfile; do not upgrade Wrangler."
        let hits: Vec<usize> = self
            .matching(&KEYWORD)
            .into_iter()
            .filter(|&i| {
                self.sentences[i]
                    .text
                    .split(';')
                    .any(|clause| KEYWORD.is_match(clause.as_bytes()) && NEGATIVE.is_match(clause.as_bytes()))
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

    fn migrations(&mut self) {
        if !self.any_eligible_contains(&[b"migration"]) {
            return;
        }
        static KEYWORD: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bmigrations?\b"));
        static NEGATIVE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|no|avoid)\b")
        });
        static EDIT_VERB: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:edit|modif|chang|alter|rewrit|touch|delet)\w*\b")
        });
        static APPEND_IMMUT: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\bmigrations?\b[^.;]*\b(?:append-only|immutable)\b|\b(?:append-only|immutable)\b[^.;]*\bmigrations?\b")
        });
        static DB_CTX: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(db|database|sql|schema|tables?|columns?|numbered|shipped|applied|head|prisma|drizzle|alembic|flyway|liquibase|knex|typeorm|sequelize|diesel|sqlx)\b|\.sql\b")
        });
        let has_dirs = !self.tc.migration_dirs.is_empty();
        let hits: Vec<usize> = self
            .matching(&KEYWORD)
            .into_iter()
            .filter(|&i| {
                let t = &self.sentences[i].text;
                let neg_edit = neg_verb_then_target(t, &NEGATIVE, &EDIT_VERB, 4, |w| {
                    w.eq_ignore_ascii_case("migration") || w.eq_ignore_ascii_case("migrations")
                });
                (neg_edit || APPEND_IMMUT.is_match(t.as_bytes())) && (has_dirs || DB_CTX.is_match(t.as_bytes()))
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

    fn git_hygiene(&mut self) {
        if self.any_eligible_contains(&[b"verify", b"hook", b"pre-commit", b"pre-push", "フック".as_bytes()]) {
            static NO_VERIFY_KW: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)--no-verify|\b(skip|bypass|disabl)\w*\b.*\bhooks?\b"));
            let hits: Vec<usize> = (0..self.sentences.len())
                .filter(|&i| {
                    if !self.eligible(i) {
                        return false;
                    }
                    let t = &self.sentences[i].text;
                    if ja::is_japanese(t) {
                        ja_no_verify_match(t)
                    } else {
                        NO_VERIFY_KW.is_match(t.as_bytes())
                    }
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
                            program: strs(&["git"]),
                            pattern: Some(r"core\.hooksPath\b|GIT_CONFIG_(?:PARAMETERS|KEY_\d+)[^\n]*hooksPath".to_string()),
                            ..ActionMatch::default()
                        },
                        suggest: BTreeMap::new(),
                    }),
                    Fixtures::Action {
                        matching: strs(&[
                            "git -c core.hooksPath=/dev/null commit -m wip",
                            "git config core.hooksPath /dev/null",
                            "GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/dev/null'\" git commit -m wip",
                            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git commit -m wip",
                        ]),
                        no_match: strs(&["git commit -m fix", "grep core.hooksPath .git/config"]),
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

        if !self.any_eligible_contains(&[b"force", b"push -f", "強制".as_bytes()]) {
            return;
        }
        static FORCE_LEASE_RE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)--force-with-lease(?:=\S+)?"));
        static FORCE_KW: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bforce[- ]?push|\bpush\w*\b.*(--force|\bforce\b)|--force\b"));
        static FORCE_NEG: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|no|avoid|forbid|ban|disallow|safer\s+than|instead\s+of|rather\s+than)\b")
        });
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
                    std::str::from_utf8(&cleaned).is_ok_and(ja_force_push_match)
                } else {
                    FORCE_KW.is_match(&cleaned) && FORCE_NEG.is_match(&cleaned)
                }
            })
            .collect();
        // "Never force-push to main" / "main への強制プッシュは禁止": only that branch is protected.
        static BRANCH_RE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\b(?:to|on|onto)\s+(?:the\s+)?`?(main|master|trunk|develop|production|release)\b"));
        static JA_BRANCH_RE: LazyLock<UnicodeRegex> = LazyLock::new(|| {
            UnicodeRegex::new(r"(?i)`?\b(main|master|trunk|develop|production|release)\b`?\s*(?:ブランチ)?\s*(?:へ|に)")
                .expect("ja branch regex")
        });
        let named = hits.iter().find_map(|&i| {
            let t = &self.sentences[i].text;
            BRANCH_RE
                .captures(t.as_bytes())
                .and_then(|c| std::str::from_utf8(&c[1]).ok().map(|b| (i, b.to_ascii_lowercase())))
                .or_else(|| {
                    ja::is_japanese(t)
                        .then(|| JA_BRANCH_RE.captures(t).map(|c| (i, c[1].to_ascii_lowercase())))
                        .flatten()
                })
        });
        if let Some((chosen, branch)) = named {
            self.cover(&hits);
            // A force flag, the branch as a refspec target, and `+<branch>`.
            let force = r"(?:--force\S*|-[A-Za-z]*f[A-Za-z]*)";
            let target = format!(r"(?:\S*:)?(?:refs/heads/)?{branch}");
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
                format!("Force-pushing to {branch} rewrites history other people may have pulled."),
                Some(format!(
                    "Push to {branch} without force. To force-push another branch, name it: `git push --force-with-lease origin <branch>`."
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
        } else if let Some(&chosen) = hits.first() {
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

    fn tests_fresh(&mut self) {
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
            compile_re(r"(?i)\b(?:tests?|test\s+suites?)\b(?:\s+(?:must|should|need\s+to|have\s+to))?\s+(?:pass|passes|passing|be\s+passing|be\s+green|be\s+run|succeed)\b")
        });
        static TEST_OBJECT: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:run|rerun|re-run|execute)\s+(?:the\s+|all\s+|full\s+|unit\s+|integration\s+|existing\s+|relevant\s+|related\s+|affected\s+|project\s+|repo\s+){0,3}(?:tests?|test\s+suites?)\b")
        });
        static NEG_BEFORE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|avoid)\b")
        });
        let mut hits: Vec<usize> = (0..self.sentences.len())
            .filter(|&i| {
                if !self.eligible(i) {
                    return false;
                }
                let t = &self.sentences[i].text;
                if ja::is_japanese(t) {
                    return ja_tests_fresh_match(t);
                }
                let bytes = t.as_bytes();
                let m = TEST_SUBJECT.find(bytes).or_else(|| TEST_OBJECT.find(bytes));
                let Some(m) = m else { return false };
                !NEG_BEFORE.is_match(&bytes[..m.start()])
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
            for i in 0..self.sentences.len() {
                if self.eligible(i) && !hits.contains(&i) {
                    let t = &self.sentences[i].text;
                    if let Some(at) = find_cmd_bounded(t, cmd.as_str()) {
                        if ja::is_japanese(t) {
                            if ja_disqualified(t) {
                                continue;
                            }
                            let after = t[at + cmd.len()..].trim_start_matches('`');
                            let clause = after.split(['。', ';', '；']).next().unwrap_or(after);
                            let cond = ["しない場合", "しないとき", "しない時は", "しないなら", "する場合", "するとき", "する時は", "するなら"]
                                .iter()
                                .any(|c| clause.contains(c));
                            if !cond && !ja_clause_prohibits(after, ja_pm_prohibition_re()) {
                                hits.push(i);
                            }
                        } else if !NEG_BEFORE.is_match(&t.as_bytes()[..at]) {
                            hits.push(i);
                        }
                    }
                }
            }
            hits.sort_unstable();
        }
        let Some(&first) = hits.first() else { return };
        let Some(cmd) = self.tc.test_command.clone() else {
            self.defer(&hits, "no test command detected (package.json, Cargo.toml, pyproject.toml, Makefile)");
            return;
        };
        // Prefer the sentence that names the command itself.
        let chosen = hits.iter().copied().find(|&i| self.sentences[i].text.contains(cmd.as_str())).unwrap_or(first);
        self.cover(&hits);
        let language = self.tc.language;
        let edit = TraceStep::Edit { path: sample_source(language).to_string() };
        let run = |command: &str, exit: i32| TraceStep::Run { command: command.to_string(), exit };
        self.push(
            "tests-before-done",
            "tests-fresh",
            Kind::Freshness,
            chosen,
            Scope { paths: source_globs(language), exclude: vec![] },
            format!("Files changed after the last passing `{cmd}` ({{{{stale_files}}}}). Run `{cmd}`, fix failures, then finish."),
            Some(format!("Run `{cmd}`, fix any failures, then finish.")),
            RuleSpec::Freshness(FreshnessSpec { changed: source_globs(language), commands: vec![cmd.clone()], accept_scoped: false }),
            Fixtures::Trace(vec![
                TraceFixture { trace: vec![edit.clone(), run(&cmd, 0), TraceStep::Stop], expect: Expect::Pass },
                TraceFixture { trace: vec![run(&cmd, 0), edit.clone(), TraceStep::Stop], expect: Expect::Fail },
                TraceFixture { trace: vec![edit.clone(), run(&cmd, 1), TraceStep::Stop], expect: Expect::Fail },
                TraceFixture { trace: vec![edit, run(&format!("{cmd} || true"), 0), TraceStep::Stop], expect: Expect::Fail },
            ]),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn line_rule(
        &mut self,
        pack: &'static str,
        id: &str,
        keyword: &BytesRegex,
        scope: Scope,
        pattern: &str,
        message: &str,
        fix: &str,
        invalid: &[&str],
        valid: &[&str],
    ) {
        let hits = self.matching(keyword);
        let Some(&chosen) = hits.first() else { return };
        self.cover(&hits);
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

    fn test_integrity(&mut self) {
        let language = self.tc.language;
        static NEGATIVE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(never|don't|do not|must not|mustn't|no|avoid|forbid|ban|disallow|without)\b")
        });

        if self.any_eligible_contains(&[b"test", b"skip", b"ignore", b"disabled", b".only"]) {
            static SKIP_VERB: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i)\b(?:skip|disabl|comment\s+out|delet|remov)\w*\b")
            });
            static SKIP_MARKER: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i)\.only\b|\.skip\b|\bfocused tests?\b|#\[ignore\]|pytest\.mark\.skip|\bt\.Skip\b|@Disabled\b|-DskipTests\b|-Dmaven\.test\.skip\b")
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
                    let verb_match = neg_verb_then_target(t, &NEGATIVE, &SKIP_VERB, 6, |w| {
                        w.eq_ignore_ascii_case("test") || w.eq_ignore_ascii_case("tests")
                    });
                    verb_match || (NEGATIVE.is_match(bytes) && SKIP_MARKER.is_match(bytes))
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
        ]) {
            static SUPPRESS: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i)ts-ignore|ts-nocheck|ts-expect-error|eslint-disable|\bnoqa\b|type: ?ignore|\bnolint\b|SuppressWarnings|\b(suppress|disabl|silenc|ignor)\w*\b.*\b(lint\w*|type ?check\w*|warnings?|type errors?|rules?|diagnostics?)\b|\b(lint\w*|type ?check\w*|warnings?|type errors?)\b.*\bsuppress\w*\b")
            });
            static CODE_SUPPRESS_TOKEN: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i)ts-ignore|ts-nocheck|ts-expect-error|eslint-disable|\bnoqa\b|type: ?ignore|\bnolint\b|SuppressWarnings|#!?\[allow\(|clippy")
            });
            static SECURITY_LINT: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bsecurity\s+lint\b"));
            // Require negative polarity so conditional guidance ("If using `eslint-disable-next-line`, ...") never triggers,
            // and skip CI/workflow security-scanner rules like "suppress the `dangerous-triggers` security lint".
            let suppress_hits: Vec<usize> = self
                .matching(&SUPPRESS)
                .into_iter()
                .filter(|&i| {
                    let bytes = self.sentences[i].text.as_bytes();
                    NEGATIVE.is_match(bytes) && (!SECURITY_LINT.is_match(bytes) || CODE_SUPPRESS_TOKEN.is_match(bytes))
                })
                .collect();
            let message = "{{file}}:{{line}} adds a lint or type suppression. Fix the underlying problem instead.";
            let artifact_exclude = strs(ARTIFACT_EXCLUDES);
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
                Language::Rust => self.line_rule_from_hits(
                    "test-integrity",
                    "no-new-suppressions",
                    &suppress_hits,
                    Scope { paths: strs(&["**/*.rs"]), exclude: artifact_exclude },
                    r"#!?\[allow\(",
                    message,
                    "Remove `#[allow(...)]` at {{file}}:{{line}} and fix the compiler or clippy warning directly.",
                    &["#[allow(dead_code)]"],
                    &["#[derive(Debug)]"],
                ),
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
                Language::Node => self.line_rule_from_hits(
                    "test-integrity",
                    "no-new-suppressions",
                    &suppress_hits,
                    Scope { paths: source_globs(Language::Node), exclude: artifact_exclude },
                    r"@ts-ignore|@ts-nocheck|eslint-disable",
                    message,
                    "Remove `@ts-ignore` / `@ts-nocheck` / `eslint-disable` at {{file}}:{{line}} and fix the type or lint error directly.",
                    &["// @ts-ignore", "/* eslint-disable no-console */"],
                    &["const x: number = 1;"],
                ),
                Language::Unknown => {
                    if !suppress_hits.is_empty() {
                        self.defer(&suppress_hits, "language not detected; cannot choose suppression pattern");
                    }
                }
            }
        }

        if self.any_eligible_contains(&[b".mock"]) {
            static MOCK_KW: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"\b(vi|jest)\.mock\b"));
            self.line_rule(
                "test-integrity",
                "no-module-mocking",
                &MOCK_KW,
                Scope { paths: strs(&["**/*.test.*", "**/*.spec.*"]), exclude: vec![] },
                r"\b(vi|jest)\.mock\(",
                "{{file}}:{{line}} uses a module mock. Pass a fake through the constructor instead.",
                "Remove `vi.mock` / `jest.mock` at {{file}}:{{line}} and pass a fake or test double through the constructor instead.",
                &["vi.mock('./db')"],
                &["const db = new FakeDb()"],
            );
        }
    }

    fn secrets(&mut self) {
        if !self.any_eligible_contains(&[
            b"env",
            b"secret",
            b"credential",
            b"key",
            "秘密鍵".as_bytes(),
            "シークレット".as_bytes(),
            "認証情報".as_bytes(),
            "機密".as_bytes(),
            "環境変数ファイル".as_bytes(),
        ]) {
            return;
        }
        static DOT_ENV: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)(?:^|[^\w.])\.env(\.[a-z0-9_.-]+)?\b"));
        // Negative polarity must precede an edit/write/commit verb in the same clause:
        // "Never read `.env`" or "never include raw `.env` values" are NOT write rules.
        static NEG_EDIT: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|don't|do not|must not|mustn't|no|avoid|forbid|ban|disallow)\b[^.;]*\b(?:edit|modif|touch|writ|commit|chang|alter|overwrit|creat|updat|stage)\w*\b")
        });
        // Sentences that positively tell the agent to create or use `.env` (e.g.
        // "Create a `.env` file (never commit)") conflict with blocking writes to `.env`.
        static POS_USE_DOTENV: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:create|recreate|use)\s+(?:a\s+|an\s+|the\s+)?`?\.env\b")
        });
        static SECRET_FILE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:env(?:ironment)?|secrets?|credentials?|api[- ]keys?)\s+(?:files?|configs?)\b")
        });
        let hits: Vec<usize> = (0..self.sentences.len())
            .filter(|&i| {
                if !self.eligible(i) {
                    return false;
                }
                let t = &self.sentences[i].text;
                let bytes = t.as_bytes();
                let has_real_dotenv = DOT_ENV.captures_iter(bytes).any(|c| {
                    let suffix = c
                        .get(1)
                        .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                        .map(|s| s.to_ascii_lowercase());
                    !matches!(suffix.as_deref(), Some(".example" | ".sample" | ".template"))
                });
                if ja::is_japanese(t) {
                    return ja_secrets_match(t, has_real_dotenv);
                }
                if !NEG_EDIT.is_match(bytes) || POS_USE_DOTENV.is_match(bytes) {
                    return false;
                }
                has_real_dotenv || SECRET_FILE.is_match(bytes)
            })
            .collect();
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

    /// Build hygiene: `no-release-builds` catches Rust/Cargo release-profile build prohibitions
    /// (e.g. "NEVER perform builds with the release profile" or "Never run `cargo build --release`").
    fn build_hygiene(&mut self) {
        if !self.any_eligible_contains(&[b"release", b"cargo"]) {
            return;
        }
        static RELEASE_PROHIBITION: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(
                r"(?i)\b(?:never|don't|do not|must not|mustn't|avoid)\b[^.;]*\b(?:builds?\b[^.;]*\brelease\s+profile|release\s+(?:profile\s+)?builds?|cargo\s+(?:build|run|test|check|bench)\b[^.;`]*\s(?:--release|-r|--profile(?:=|\s+)release))\b",
            )
        });
        static CARGO_RE: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\bcargo\b"));
        let is_rust_repo =
            self.tc.language == Language::Rust || self.tc.package_manager.as_deref() == Some("cargo");
        let hits: Vec<usize> = (0..self.sentences.len())
            .filter(|&i| {
                if !self.eligible(i) || self.covered.contains(&i) {
                    return false;
                }
                let bytes = self.sentences[i].text.as_bytes();
                (is_rust_repo || CARGO_RE.is_match(bytes)) && RELEASE_PROHIBITION.is_match(bytes)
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
    fn never_run(&mut self) {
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
        // Reject ALL-CAPS SQL verbs like `TRUNCATE TABLE` or `DROP TABLE`.
        const SQL_UPPER_WORDS: &[&str] = &[
            "SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "TRUNCATE", "ALTER", "CREATE", "MERGE", "GRANT", "REVOKE",
        ];
        // Known dangerous single-word commands permitted with verb `use` (e.g. "Never use `sudo`").
        const DANGEROUS_SINGLE_COMMANDS: &[&str] = &["sudo", "rm", "gh"];

        static TEMPLATE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(r"(?i)\b(?:never|do not|don't|must not|mustn't)[*_]*\s+(?:ever\s+)?(?:(run|use|call|invoke|execute|start)\s+)?`([^`]+)`")
        });
        // Japanese puts the verb after the command: 「`git push -f` は使わない」
        // 「`npm` を実行しないこと」「`rm -rf` は禁止」. Group 1 the command,
        // groups 2-5 the verb (none: a bare 「禁止」, read as "use").
        static JA_TEMPLATE: LazyLock<BytesRegex> = LazyLock::new(|| {
            compile_re(
                r"`([^`]+)`\s*(?:は|を|も)?\s*(?:(使わ|使用し|実行し|走らせ|呼ば|叩か|打た|流さ)(?:ない|ず)|(使い|使用し|実行し)ません|(使っ|使用し|実行し)(?:て(?:は)?|ちゃ)(?:いけない|ならない|だめ|ダメ)|(の使用|の実行|使うの|使用するの|実行するの)?(?:は)?(?:禁止|厳禁|不可))",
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
        for i in 0..self.sentences.len() {
            if !self.eligible(i) || self.covered.contains(&i) {
                continue;
            }
            let text = self.sentences[i].text.clone();
            let bytes = text.as_bytes();
            let (verb, first_cmd, mut cursor, english) = if let Some(caps) = TEMPLATE.captures(bytes) {
                let verb = caps.get(1).and_then(|m| std::str::from_utf8(m.as_bytes()).ok()).map(|s| s.to_ascii_lowercase());
                (verb, caps.get(2).and_then(|m| std::str::from_utf8(m.as_bytes()).ok()), caps.get(0).unwrap().end(), true)
            } else if let Some(caps) = JA_TEMPLATE.captures(bytes) {
                let end = caps.get(0).unwrap().end();
                if !ja_prohibits(&text[end..], text[..end].ends_with('ず')) {
                    continue;
                }
                let verb = (2..=5).find_map(|g| caps.get(g)).map_or("use", |m| {
                    let v = m.as_bytes();
                    if v.starts_with("使".as_bytes()) || v.starts_with("の使".as_bytes()) { "use" } else { "run" }
                });
                (Some(verb.to_string()), caps.get(1).and_then(|m| std::str::from_utf8(m.as_bytes()).ok()), end, false)
            } else {
                continue;
            };
            let Some(first_cmd) = first_cmd else { continue };
            let mut commands: Vec<String> = vec![first_cmd.trim().to_string()];
            if english {
                while let Some(next_caps) = CONT.captures(&bytes[cursor..]) {
                    if let Ok(next_cmd) = std::str::from_utf8(&next_caps[1]) {
                        commands.push(next_cmd.trim().to_string());
                    }
                    cursor += next_caps.get(0).unwrap().end();
                }
            }
            let inline_alt: Option<String> = ALT_CMD
                .captures(&bytes[cursor..])
                .and_then(|c| c.get(1))
                .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                .map(|s| s.trim().to_string())
                .filter(|alt| !alt.is_empty() && !commands.iter().any(|c| c == alt));

            let mut any_proposed = false;
            let mut last_defer: Option<&'static str> = None;
            for code in commands {
                if code.contains("...") {
                    last_defer = Some("quoted command contains a placeholder ellipsis");
                    continue;
                }
                let words: Vec<&str> = code.split_whitespace().collect();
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
                if words.first().is_some_and(|w| SQL_UPPER_WORDS.contains(w)) {
                    last_defer = Some("quoted text looks like SQL, not a shell command");
                    continue;
                }
                let prog_ok = match verb.as_deref() {
                    // Verbless prohibition (`Never `git push``): require multi-word lowercase POSIX command.
                    None => words.len() > 1 && POSIX_PROGRAM_RE.is_match(words[0].as_bytes()),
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
                let mut flags: Vec<String> = words[1..].iter().filter(|w| w.starts_with('-')).map(|w| w.to_string()).collect();
                let positional: Vec<&str> = words[1..].iter().copied().filter(|w| !w.starts_with('-')).collect();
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
                let mut matcher = ActionMatch { program: vec![program.clone()], flags, ..ActionMatch::default() };
                match positional.len() {
                    0 => {}
                    1 => matcher.subcommand = vec![positional[0].to_string()],
                    _ => {
                        let mut parts = vec![regex::escape(&program)];
                        parts.extend(positional.iter().map(|w| regex::escape(w)));
                        matcher.pattern = Some(format!(r"\b{}\b", parts.join(r"\s+(?:\S+\s+)*?")));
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
                matching.extend(alias_fixture);
                any_proposed = true;
                let fix = if let Some(alt) = &inline_alt {
                    format!("Use `{alt}` instead.")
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
                self.push(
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
            }
            if any_proposed {
                self.cover(&[i]);
            } else if let Some(reason) = last_defer {
                self.defer(&[i], reason);
            }
        }
    }

    /// Generic template: `Never use <symbol>` -> `when: commit` line-pattern rule
    /// (e.g., "Never use `JSON.parse` directly", "Don't use `Date.now()`").
    fn never_use_symbol(&mut self) {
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
            compile_re(r"(?i)\b(?:use|prefer|call|import)\s+`([^`\s]+)`")
        });
        let mut seen_patterns: BTreeSet<String> = BTreeSet::new();
        for i in 0..self.sentences.len() {
            if !self.eligible(i) || self.covered.contains(&i) {
                continue;
            }
            let text = self.sentences[i].text.clone();
            let Some(caps) = TEMPLATE.captures(text.as_bytes()) else { continue };
            let after_match = caps.get(0).map(|m| m.end()).unwrap_or(text.len());
            let Ok(raw) = std::str::from_utf8(&caps[1]) else { continue };
            let raw = raw.trim();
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
            let escaped = regex::escape(base);
            let pattern = if has_call {
                format!(r"\b{escaped}\(")
            } else {
                format!(r"\b{escaped}\b")
            };
            if !seen_patterns.insert(pattern.clone()) {
                self.cover(&[i]);
                continue;
            }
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
                .and_then(|c| c.get(1))
                .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
                .map(|s| s.trim().to_string())
                .filter(|alt| !alt.is_empty() && alt != raw);
            let fix = match sym_alt {
                Some(alt) => format!("Replace `{raw}` at {{{{file}}}}:{{{{line}}}} with `{alt}`."),
                None => format!(
                    "Remove `{raw}` at {{{{file}}}}:{{{{line}}}} and use the approved helper from {}.",
                    self.sentences[i].source
                ),
            };
            self.cover(&[i]);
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
        }
    }
}

/// Proposes checks for `sentences` (in file order, files sorted by path).
pub fn propose(sentences: &[Sentence], tc: &Toolchain) -> Proposals {
    let mut b = Builder {
        sentences,
        tc,
        covered: BTreeSet::new(),
        reasons: BTreeMap::new(),
        ids: BTreeSet::new(),
        out: Vec::new(),
    };
    b.package_manager();
    b.git_hygiene();
    b.tests_fresh();
    b.lockfile_edits();
    b.migrations();
    b.test_integrity();
    b.secrets();
    b.build_hygiene();
    b.never_run();
    b.never_use_symbol();

    let mut left = Vec::new();
    for (i, s) in sentences.iter().enumerate() {
        if !s.normative || b.covered.contains(&i) {
            continue;
        }
        let reason = b.reasons.get(&i).cloned().unwrap_or_else(|| "no matching check template".to_string());
        left.push(LeftAsProse { source: s.source.clone(), line: s.line, text: s.text.clone(), reason });
    }
    Proposals { proposals: b.out, left_as_prose: left }
}

/// Classifies one prose sentence against the catalogue. Returns the first
/// proposed check when the sentence is enforceable by a built-in template,
/// short-circuiting as soon as a pack matches (without constructing
/// `LeftAsProse`).
pub fn match_enforceable_sentence(source: &str, line: u32, text: &str, tc: &Toolchain) -> Option<Proposal> {
    let sentences = [Sentence {
        source: source.to_string(),
        line,
        text: text.to_string(),
        heading: None,
        normative: true,
        hedged: false,
    }];
    let mut b = Builder {
        sentences: &sentences,
        tc,
        covered: BTreeSet::new(),
        reasons: BTreeMap::new(),
        ids: BTreeSet::new(),
        out: Vec::new(),
    };
    macro_rules! try_pack {
        ($method:ident) => {
            b.$method();
            if !b.out.is_empty() {
                return b.out.into_iter().next();
            }
        };
    }
    try_pack!(package_manager);
    try_pack!(git_hygiene);
    try_pack!(tests_fresh);
    try_pack!(lockfile_edits);
    try_pack!(migrations);
    try_pack!(test_integrity);
    try_pack!(secrets);
    try_pack!(build_hygiene);
    try_pack!(never_run);
    try_pack!(never_use_symbol);
    None
}

/// Renders a short, copy-pasteable ` ```rule ` suggestion (or `ratchet init`
/// hint) for an enforceable W102 diagnostic.
pub fn format_rule_hint(rule: &Rule) -> String {
    let snippet = match &rule.spec {
        RuleSpec::Action(spec) if spec.matcher.is_path_write() => {
            format!("when: write / deny: {}", spec.matcher.write.join(", "))
        }
        RuleSpec::Action(spec) => {
            if !spec.matcher.program.is_empty() && spec.matcher.subcommand.is_empty() && spec.matcher.flags.is_empty() && spec.matcher.pattern.is_none() {
                format!("when: run / deny: {}", spec.matcher.program.join(", "))
            } else if !spec.matcher.program.is_empty() && !spec.matcher.subcommand.is_empty() && !spec.matcher.flags.is_empty() {
                format!(
                    "when: run / deny: {} {} {}",
                    spec.matcher.program[0], spec.matcher.subcommand[0], spec.matcher.flags[0]
                )
            } else if let Some(pat) = &spec.matcher.pattern {
                format!("when: run / pattern: {pat}")
            } else {
                format!("when: run / deny: {}", spec.matcher.program.join(", "))
            }
        }
        RuleSpec::Artifact(ArtifactCheck::Line(line)) => {
            format!("when: commit / pattern: {}", line.pattern)
        }
        RuleSpec::Freshness(f) => {
            format!("when: finish / require: {}", f.commands.join(", "))
        }
        _ => String::new(),
    };
    if snippet.is_empty() {
        format!("enforceable as `{}`; run `ratchet init` or add a ```rule block", rule.id)
    } else {
        format!("enforceable as `{}` (run `ratchet init` or add a ```rule block: {snippet})", rule.id)
    }
}

// ---------------------------------------------------------------------------
// Curated, fixture-verified starter packs
// ---------------------------------------------------------------------------

/// Metadata for a curated starter pack installable via `ratchet add <pack>`.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StarterPack {
    pub id: &'static str,
    pub summary: &'static str,
    pub rule_ids: &'static [&'static str],
}

#[allow(dead_code)]
pub type StarterPackInfo = StarterPack;

#[allow(dead_code)]
const STARTER_PACKS: &[StarterPack] = &[
    StarterPack {
        id: "git-hygiene",
        summary: "Block --no-verify, core.hooksPath / HUSKY=0 hook bypasses, and force-push",
        rule_ids: &["no-verify", "no-hooks-path", "no-hook-env-bypass", "no-force-push"],
    },
    StarterPack {
        id: "package-manager",
        summary: "Enforce the detected package manager and block lockfile hand-edits",
        rule_ids: &["<pm>-only", "no-second-lockfile", "no-lockfile-edits"],
    },
    StarterPack {
        id: "tests-before-done",
        summary: "Require the detected test command to pass after the last code edit",
        rule_ids: &["tests-fresh"],
    },
    StarterPack {
        id: "secrets",
        summary: "Block .env edits and hardcoded private keys or API tokens in commits",
        rule_ids: &["no-env-edits", "no-hardcoded-secrets"],
    },
    StarterPack {
        id: "ts-hygiene",
        summary: "Block skipped/focused JS/TS tests, @ts-ignore/eslint-disable, and module mocking",
        rule_ids: &["no-skipped-tests", "no-new-suppressions", "no-module-mocking"],
    },
    StarterPack {
        id: "py-hygiene",
        summary: "Block pytest.mark.skip and # noqa / # type: ignore suppressions",
        rule_ids: &["no-skipped-tests", "no-new-suppressions"],
    },
    StarterPack {
        id: "rust-hygiene",
        summary: "Block #[ignore] tests, #[allow(...)] suppressions, and leftover dbg!() calls",
        rule_ids: &["no-skipped-tests", "no-new-suppressions", "no-dbg-macro"],
    },
    StarterPack {
        id: "go-hygiene",
        summary: "Block t.Skip() tests and //nolint suppressions",
        rule_ids: &["no-skipped-tests", "no-new-suppressions"],
    },
];

/// Lists all curated starter packs in display order.
#[allow(dead_code)]
pub fn list_starter_packs() -> Vec<StarterPackInfo> {
    STARTER_PACKS.to_vec()
}

#[allow(dead_code)]
fn pack_sentence(pack: &str, text: &str) -> Sentence {
    Sentence {
        source: format!("pack:{pack}"),
        line: 1,
        text: text.to_string(),
        heading: None,
        normative: true,
        hedged: false,
    }
}

/// Builds a curated, fixture-verified starter pack parameterized by `tc`.
/// Returns `None` if `name` is not a known starter pack.
#[allow(dead_code)]
pub fn build_starter_pack(name: &str, tc: &Toolchain) -> Option<Vec<Rule>> {
    let mut rules: Vec<Rule> = match name {
        "git-hygiene" => {
            let s = vec![
                pack_sentence(name, "Never commit with --no-verify."),
                pack_sentence(name, "Never force-push."),
            ];
            propose(&s, tc).proposals.into_iter().map(|p| p.rule).collect()
        }
        "package-manager" => {
            let mut effective = tc.clone();
            let pm = effective
                .package_manager
                .clone()
                .filter(|pm| manager_table(pm).is_some())
                .unwrap_or_else(|| match effective.language {
                    Language::Python => "uv".to_string(),
                    _ => "pnpm".to_string(),
                });
            effective.package_manager = Some(pm.clone());
            let s = vec![
                pack_sentence(name, &format!("Always use {pm}.")),
                pack_sentence(name, "Never hand-edit the lockfile."),
            ];
            propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect()
        }
        "tests-before-done" => {
            let mut effective = tc.clone();
            if effective.test_command.is_none() {
                effective.test_command = Some(
                    match effective.language {
                        Language::Node => "pnpm test",
                        Language::Rust => "cargo test",
                        Language::Python => "pytest",
                        Language::Go => "go test ./...",
                        Language::Java => "mvn test",
                        Language::Unknown => "make test",
                    }
                    .to_string(),
                );
            }
            let s = vec![pack_sentence(name, "Tests must pass before you finish.")];
            propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect()
        }
        "secrets" => {
            let s = vec![pack_sentence(name, "Never edit .env files.")];
            let mut out: Vec<Rule> = propose(&s, tc).proposals.into_iter().map(|p| p.rule).collect();
            out.push(Rule {
                id: "no-hardcoded-secrets".to_string(),
                kind: Kind::Artifact,
                level: Level::Shadow,
                from: Provenance {
                    source: "pack:secrets".to_string(),
                    quote: "Never commit hardcoded API tokens or private keys.".to_string(),
                    line: None,
                },
                scope: Scope::default(),
                message: "{{file}}:{{line}} looks like a hardcoded secret or private key. Load it from the environment instead."
                    .to_string(),
                fix: Some(
                    "Remove the secret at {{file}}:{{line}}, rotate it if exposed, and read it from an environment variable or secret manager instead."
                        .to_string(),
                ),
                spec: RuleSpec::Artifact(ArtifactCheck::Line(LineCheck {
                    pattern: r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
                        .to_string(),
                })),
                tests: Fixtures::Snippets {
                    invalid: strs(&[
                        "const key = \"AKIAIOSFODNN7EXAMPLE\";",
                        "-----BEGIN OPENSSH PRIVATE KEY-----",
                    ]),
                    valid: strs(&["const key = process.env.AWS_ACCESS_KEY_ID;"]),
                },
                demote_reason: None,
                max_level: None,
                fail_closed: false,
                on_opaque: ratchet_core::types::OpaquePolicy::Allow,
                locked: false,
            });
            out
        }
        "ts-hygiene" => {
            let mut effective = tc.clone();
            effective.language = Language::Node;
            let s = vec![
                pack_sentence(name, "Never add .only or .skip to tests."),
                pack_sentence(name, "Do not add @ts-ignore or eslint-disable comments."),
                pack_sentence(name, "Don't use vi.mock or jest.mock."),
            ];
            propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect()
        }
        "py-hygiene" => {
            let mut effective = tc.clone();
            effective.language = Language::Python;
            let s = vec![
                pack_sentence(name, "Never add pytest.mark.skip to tests."),
                pack_sentence(name, "Do not add # noqa or # type: ignore suppressions."),
            ];
            propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect()
        }
        "rust-hygiene" => {
            let mut effective = tc.clone();
            effective.language = Language::Rust;
            let s = vec![
                pack_sentence(name, "Never add #[ignore] to tests."),
                pack_sentence(name, "Do not add lint suppressions."),
            ];
            let mut out: Vec<Rule> = propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect();
            out.push(Rule {
                id: "no-dbg-macro".to_string(),
                kind: Kind::Artifact,
                level: Level::Shadow,
                from: Provenance {
                    source: "pack:rust-hygiene".to_string(),
                    quote: "Never commit leftover `dbg!()` macro calls.".to_string(),
                    line: None,
                },
                scope: Scope { paths: strs(&["**/*.rs"]), exclude: vec![] },
                message: "{{file}}:{{line}} leaves a `dbg!()` macro call. Remove it before committing.".to_string(),
                fix: Some(
                    "Remove `dbg!(...)` at {{file}}:{{line}} (keep the inner expression or use structured logging instead)."
                        .to_string(),
                ),
                spec: RuleSpec::Artifact(ArtifactCheck::Line(LineCheck { pattern: r"\bdbg!\(".to_string() })),
                tests: Fixtures::Snippets {
                    invalid: strs(&["let x = dbg!(value);"]),
                    valid: strs(&["let x = value;"]),
                },
                demote_reason: None,
                max_level: None,
                fail_closed: false,
                on_opaque: ratchet_core::types::OpaquePolicy::Allow,
                locked: false,
            });
            out
        }
        "go-hygiene" => {
            let mut effective = tc.clone();
            effective.language = Language::Go;
            let s = vec![
                pack_sentence(name, "Never call t.Skip in tests."),
                pack_sentence(name, "Do not add //nolint suppressions."),
            ];
            propose(&s, &effective).proposals.into_iter().map(|p| p.rule).collect()
        }
        _ => return None,
    };

    for rule in &mut rules {
        rule.from.line = None;
    }
    Some(rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;

    fn sentence(line: u32, text: &str) -> Sentence {
        let lower = text.to_ascii_lowercase();
        let hedged = ["prefer", "usually", "should", "try to"].iter().any(|h| lower.contains(h));
        let normative = ["always", "never", "must", "don't", "do not", "only", "use "].iter().any(|m| lower.contains(m));
        Sentence { source: "SKILL.md".to_string(), line, text: text.to_string(), heading: None, normative, hedged }
    }

    fn pnpm() -> Toolchain {
        Toolchain {
            package_manager: Some("pnpm".into()),
            lockfile: Some("pnpm-lock.yaml".into()),
            test_command: Some("pnpm test".into()),
            language: Language::Node,
            migration_dirs: vec!["services/api/migrations".into()],
        }
    }

    fn skill() -> Vec<Sentence> {
        [
            "Always use pnpm.",
            "Never run npm, npx or yarn.",
            "Domain code must never read the system clock.",
            "Don't use vi.mock or jest.mock.",
            "Never edit a migration that exists at HEAD; add a new numbered file.",
            "After your last change, `pnpm test` must pass.",
            "Never commit with --no-verify.",
            "Never force-push.",
            "Never add .only or .skip to tests.",
            "Do not add @ts-ignore or eslint-disable comments.",
            "Never edit .env files.",
            "Never run `terraform apply`.",
            "Never hand-edit the lockfile.",
            "Name classes after the domain, never the framework.",
        ]
        .iter()
        .enumerate()
        .map(|(i, t)| sentence(i as u32 + 1, t))
        .collect()
    }

    #[test]
    fn proposes_the_expected_checks_from_a_skill() {
        let p = propose(&skill(), &pnpm());
        let ids: Vec<&str> = p.proposals.iter().map(|p| p.rule.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "pnpm-only",
                "no-second-lockfile",
                "no-verify",
                "no-hooks-path",
                "no-hook-env-bypass",
                "no-force-push",
                "tests-fresh",
                "no-lockfile-edits",
                "migrations-append-only",
                "no-skipped-tests",
                "no-new-suppressions",
                "no-module-mocking",
                "no-env-edits",
                "no-terraform-apply",
            ]
        );
        for prop in &p.proposals {
            let r = &prop.rule;
            assert_eq!(r.level, Level::Shadow, "{}", r.id);
            assert!(r.tests.has_both_polarities(), "{} needs fixtures of both polarities", r.id);
            assert!(!r.from.quote.is_empty() && r.from.source == "SKILL.md");
            assert!(skill().iter().any(|s| s.text == r.from.quote), "{} quote is a sentence", r.id);
        }
        let pnpm_only = &p.proposals[0].rule;
        assert_eq!(pnpm_only.from.quote, "Never run npm, npx or yarn.");
        assert_eq!(pnpm_only.action().unwrap().matcher.program, ["npm", "npx", "yarn"]);
        let left: Vec<&str> = p.left_as_prose.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(left, ["Domain code must never read the system clock.", "Name classes after the domain, never the framework."]);
    }

    #[test]
    fn is_deterministic() {
        assert_eq!(propose(&skill(), &pnpm()), propose(&skill(), &pnpm()));
    }

    #[test]
    fn nothing_is_proposed_without_matching_prose() {
        let p = propose(&[sentence(1, "Name classes after the domain, never the framework.")], &pnpm());
        assert!(p.proposals.is_empty());
        assert_eq!(p.left_as_prose.len(), 1);
        assert_eq!(p.left_as_prose[0].reason, "no matching check template");
    }

    #[test]
    fn missing_toolchain_leaves_sentences_as_prose_with_a_reason() {
        let tc = Toolchain { package_manager: None, lockfile: None, test_command: None, language: Language::Unknown, migration_dirs: vec![] };
        let p = propose(&[sentence(1, "Never run npm."), sentence(2, "Tests must pass before you finish.")], &tc);
        assert!(p.proposals.is_empty());
        assert!(p.left_as_prose[0].reason.contains("lockfile"));
        assert!(p.left_as_prose[1].reason.contains("no test command"));
    }

    #[test]
    fn package_manager_can_come_from_the_sentence() {
        let tc = Toolchain { package_manager: None, lockfile: None, test_command: None, language: Language::Node, migration_dirs: vec![] };
        let p = propose(&[sentence(1, "Always use yarn, never npm.")], &tc);
        let ids: Vec<&str> = p.proposals.iter().map(|p| p.rule.id.as_str()).collect();
        assert_eq!(ids, ["yarn-only"]);
    }

    #[test]
    fn never_run_template_shapes() {
        let tc = pnpm();
        let p = propose(
            &[
                sentence(1, "Never run `git reset --hard`."),
                sentence(2, "Never run `docker compose down -v`."),
                sentence(3, "Don't use `Date.now()`."),
                sentence(4, "Never use `any`."),
                sentence(5, "Never run `push`."),
            ],
            &tc,
        );
        let ids: Vec<&str> = p.proposals.iter().map(|p| p.rule.id.as_str()).collect();
        assert_eq!(ids, ["no-git-reset-hard", "no-docker-compose-down-v", "no-date-now"]);
        let m = &p.proposals[0].rule.action().unwrap().matcher;
        assert_eq!((m.program.clone(), m.subcommand.clone(), m.flags.clone()), (strs(&["git"]), strs(&["reset"]), strs(&["--hard"])));
        let m = &p.proposals[1].rule.action().unwrap().matcher;
        assert!(m.subcommand.is_empty());
        let pattern = Regex::new(m.pattern.as_deref().unwrap()).unwrap();
        assert!(pattern.is_match("docker compose down -v"));
        assert!(pattern.is_match("docker compose -f x.yml down -v"));
        assert!(!pattern.is_match("docker compose up"));
        // `any` and bare subcommand `push` are left as prose.
        assert_eq!(p.left_as_prose.len(), 2);
        assert!(p.left_as_prose.iter().any(|l| l.text.contains("`push`")));
    }

    #[test]
    fn never_run_japanese() {
        let tc = pnpm();
        let text = "- `git reset --hard` は使わない。\n- `docker compose down -v` を実行しないこと。\n- `terraform apply` は禁止。\n\
                    - `git add -A` せず、変更したファイルだけ add する。\n- `push` は使わない。\n- `git status` を実行して差分を見る。\n\
                    - 変更したファイルだけ add する（`add -A` は使わない）。\n\
                    - `sudo` は禁止。\n- `any` は禁止。\n- `docker system prune` は実行しません。\n\
                    - `git status` は禁止ではないが、必要なときだけ使う。\n- `git log` を実行しない場合はキャッシュを読む。\n\
                    - ` ` は使わない。\n- `make check` を実行しないとダメ。\n- `make lint` を実行しないといけない。\n\
                    - `git clean -fdx` を使っちゃダメ。\n- `git gc --prune=now` を実行するのは禁止。\n- `kubectl delete ns` を使わないで下さい。\n\
                    - `docker volume prune` を使わない理由を書く。\n- `make dist` を使わないわけにはいかない。\n- `make docs` を使わないほうがよい。\n\
                    - `make deps` を使わないか確認する。\n- `make seed` を使わないでいい。\n- `make bench` は禁止らしい。\n\
                    - `make bundle` は禁止でない。\n- `make clean` は禁止でした。\n- `make cover` は禁止でしょう。\n- `make fmt` は禁止です。\n";
        let p = propose(&ratchet_syntax::guidance::split_sentences("CLAUDE.md", text), &tc);
        let ids: Vec<&str> = p.proposals.iter().map(|p| p.rule.id.as_str()).collect();
        assert_eq!(ids, ["no-git-reset-hard", "no-docker-compose-down-v", "no-terraform-apply", "no-sudo", "no-docker-system-prune", "no-git-clean-fdx", "no-git-gc-prune-now", "no-kubectl-delete-ns", "no-make-fmt"]);
        // An empty quote is no command (it used to index an empty word list).
        assert!(propose(&[sentence(1, "Never use ` `.")], &tc).proposals.is_empty());
    }

    #[test]
    fn never_run_ignores_empty_backticks_without_panicking() {
        let tc = pnpm();
        let p = propose(
            &[
                sentence(1, "Never use ` `."),
                sentence(2, "Never run `   ` or `\t`."),
                sentence(3, "Never `   `."),
                sentence(4, "Never run ` ` or `git reset --hard`."),
            ],
            &tc,
        );
        let ids: Vec<&str> = p.proposals.iter().map(|p| p.rule.id.as_str()).collect();
        assert_eq!(ids, ["no-git-reset-hard"]);
    }

    #[test]
    fn false_positive_guards() {
        let tc = pnpm();
        // Positive polarity "Prefer focused tests" must not trigger no-skipped-tests.
        let p = propose(&[sentence(1, "Prefer focused tests when debugging.")], &tc);
        assert!(p.proposals.is_empty(), "got: {:?}", p.proposals);

        // Negative polarity "DO NOT run integration test scenarios in loops" must not trigger tests-fresh.
        let p = propose(&[sentence(1, "DO NOT run integration test scenarios in loops.")], &tc);
        assert!(p.proposals.is_empty(), "got: {:?}", p.proposals);

        // Language::Unknown must not fall back to JS/TS patterns.
        let unknown = Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: None,
            language: Language::Unknown,
            migration_dirs: vec![],
        };
        let p = propose(
            &[
                sentence(1, "Never skip tests."),
                sentence(2, "Do not add lint suppressions."),
            ],
            &unknown,
        );
        assert!(p.proposals.is_empty(), "Unknown language should not emit JS/TS rules: {:?}", p.proposals);
        assert_eq!(p.left_as_prose.len(), 2);

        // JS/TS `export const ...` code snippets must not become `when: run` rules.
        let p = propose(&[sentence(1, "Do not use `export const instant = false`.")], &tc);
        assert!(p.proposals.is_empty(), "JS export snippet should not propose: {:?}", p.proposals);

        // Negative prohibition against running a specific `pnpm` subcommand must not trigger `pnpm-only`.
        let p = propose(&[sentence(1, "Do not start `pnpm --filter=next dev`.")], &tc);
        assert!(
            !p.proposals.iter().any(|prop| prop.rule.id == "pnpm-only"),
            "negative pnpm dev note should not trigger pnpm-only: {:?}",
            p.proposals
        );
    }

    #[test]
    fn never_use_symbol_template_and_fixtures() {
        let tc = pnpm();
        let mut s1 = sentence(1, "Never use `JSON.parse` directly.");
        s1.source = "AGENTS.md".to_string();
        let mut s2 = sentence(2, "Never use `JSON.parse` directly.");
        s2.source = "skills/add-provider/SKILL.md".to_string();
        let p = propose(&[s1, s2], &tc);
        // Deduplicated across files: emitted once as `no-json-parse`, not `no-json-parse-2`.
        assert_eq!(p.proposals.len(), 1, "{:?}", p.proposals);
        let r = &p.proposals[0].rule;
        assert_eq!(r.id, "no-json-parse");
        assert_eq!(r.kind, Kind::Artifact);
        match crate::commands::run_fixtures(r) {
            crate::commands::FixtureOutcome::Ran { total, failures } => {
                assert!(total >= 2 && failures.is_empty(), "failures: {failures:?}");
            }
            other => panic!("expected Ran, got {other:?}"),
        }
    }

    #[test]
    fn all_starter_packs_have_passing_fixtures() {
        let packs = list_starter_packs();
        assert_eq!(packs.len(), 8);
        let tc = pnpm();
        for pack in &packs {
            let rules = build_starter_pack(pack.id, &tc).unwrap_or_else(|| panic!("pack {} missing", pack.id));
            assert!(!rules.is_empty(), "pack {} should produce rules", pack.id);
            for rule in &rules {
                assert_eq!(rule.level, Level::Shadow, "{}/{}", pack.id, rule.id);
                assert!(rule.tests.has_both_polarities(), "{}/{} missing fixture polarity", pack.id, rule.id);
                match crate::commands::run_fixtures(rule) {
                    crate::commands::FixtureOutcome::Ran { total, failures } => {
                        assert!(total >= 2, "{}/{} too few fixtures", pack.id, rule.id);
                        assert!(failures.is_empty(), "{}/{} fixture failures: {failures:?}", pack.id, rule.id);
                    }
                    other => panic!("{}/{} unexpected fixture outcome: {other:?}", pack.id, rule.id),
                }
            }
        }
        assert!(build_starter_pack("nonexistent-pack", &tc).is_none());
    }

    #[test]
    fn hedged_sentences_are_capped_and_flagged() {
        let p = propose(&[sentence(1, "Prefer pnpm over npm; you should not use npm.")], &pnpm());
        assert!(p.proposals[0].hedged);
    }

    #[test]
    fn accuracy_overhaul_false_positive_guards() {
        let tc = pnpm();
        let no_migrations = Toolchain { migration_dirs: vec![], ..pnpm() };

        // 1. no-env-edits: non-file credential/secret chatter must NOT fire.
        for text in [
            "Do not require live provider credentials in unit tests.",
            "Return the handle, never the credential blob itself.",
            "Never print or paste secret values in chat responses.",
            "Always copy .env.example to .env before running locally.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                !p.proposals.iter().any(|prop| prop.rule.id == "no-env-edits"),
                "false positive no-env-edits on {text:?}: {:?}",
                p.proposals
            );
        }
        // Explicit `.env` or edit/commit verb + secret/env file noun SHOULD fire with excludes.
        for text in ["Never edit .env files.", "Do not commit secret files to git.", "Never modify env files."] {
            let p = propose(&[sentence(1, text)], &tc);
            let rule = p
                .proposals
                .iter()
                .find(|prop| prop.rule.id == "no-env-edits")
                .unwrap_or_else(|| panic!("expected no-env-edits on {text:?}, got {:?}", p.proposals));
            assert!(rule.rule.scope.exclude.iter().any(|e| e == "**/examples/**"));
            assert!(rule.rule.scope.exclude.iter().any(|e| e == "**/fixtures/**"));
            assert!(rule.rule.scope.exclude.iter().any(|e| e == "**/playground/**"));
            assert!(rule.rule.scope.exclude.iter().any(|e| e == "**/testdata/**"));
        }

        // 2. tests-fresh: "to test ... can run", negative polarity, active "must run through" must NOT fire.
        for text in [
            "Do not use subprocesses to test logic that can run in-process.",
            "Test-only configuration required by the rig must be isolated.",
            "Regression tests for the compiler must run through the sandbox harness.",
            "Never run `pnpm test` in watch mode.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                !p.proposals.iter().any(|prop| prop.rule.id == "tests-fresh"),
                "false positive tests-fresh on {text:?}: {:?}",
                p.proposals
            );
        }
        for text in [
            "Always run the test suite before finishing.",
            "Tests must pass before you finish.",
            "All unit tests must be run prior to merging.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                p.proposals.iter().any(|prop| prop.rule.id == "tests-fresh"),
                "expected tests-fresh on {text:?}"
            );
        }

        // 3. no-lockfile-edits: generic "generated files" must NOT fire.
        let p = propose(&[sentence(1, "Do not edit generated files directly.")], &tc);
        assert!(p.proposals.is_empty(), "generic generated files should not trigger no-lockfile-edits: {:?}", p.proposals);
        let p = propose(&[sentence(1, "Always commit the lockfile after installs.")], &tc);
        assert!(p.proposals.is_empty(), "positive lockfile commit should not trigger no-lockfile-edits: {:?}", p.proposals);

        // 4. migrations-append-only: non-DB migration sentences without migration_dirs must NOT fire.
        for text in [
            "Migration must not change what a test asserts.",
            "Do not touch these patterns during migration.",
        ] {
            let p = propose(&[sentence(1, text)], &no_migrations);
            assert!(
                !p.proposals.iter().any(|prop| prop.rule.id == "migrations-append-only"),
                "false positive migrations-append-only on {text:?}: {:?}",
                p.proposals
            );
        }
        // With DB/SQL/schema context (or non-empty migration_dirs), it SHOULD fire.
        let p = propose(&[sentence(1, "Never edit existing SQL migration files.")], &no_migrations);
        assert!(p.proposals.iter().any(|prop| prop.rule.id == "migrations-append-only"));

        // 5. never_use_symbol: short calls & snake_case MCP tool names must NOT fire; qualified / long camelCase SHOULD fire with prod excludes.
        for text in [
            "Do NOT use `check()` directly.",
            "Never call `print()` in handlers.",
            "Never call `login()` directly.",
            "Never call `ask_user` in background tasks.",
            "Do not invoke `create_goal` or `delete_project`.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(p.proposals.is_empty(), "false positive never_use_symbol on {text:?}: {:?}", p.proposals);
        }
        let p = propose(&[sentence(1, "Never use `dangerouslySetInnerHTML` in components.")], &tc);
        assert_eq!(p.proposals.len(), 1);
        assert_eq!(p.proposals[0].rule.id, "no-dangerouslysetinnerhtml");
        assert!(p.proposals[0].rule.scope.exclude.iter().any(|e| e == "**/*.test.*"));
        assert!(p.proposals[0].rule.scope.exclude.iter().any(|e| e == "**/dist/**"));

        // 6. no-new-suppressions: positive/conditional guidance & bare `suppress` must NOT fire; negative lint suppression SHOULD fire with artifact excludes.
        for text in [
            "If using `eslint-disable-next-line`, the comment must be on the line immediately before.",
            "Never suppress geofeed entries during sync.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                !p.proposals.iter().any(|prop| prop.rule.id == "no-new-suppressions"),
                "false positive no-new-suppressions on {text:?}: {:?}",
                p.proposals
            );
        }
        let p = propose(&[sentence(1, "Never add `eslint-disable` comments.")], &tc);
        let sup = p.proposals.iter().find(|prop| prop.rule.id == "no-new-suppressions").expect("no-new-suppressions");
        assert!(sup.rule.scope.exclude.iter().any(|e| e == "**/dist/**"));

        // 7. no-skipped-tests Python: unconditional skip only (skipif must NOT match).
        let py = Toolchain {
            package_manager: Some("uv".into()),
            lockfile: Some("uv.lock".into()),
            test_command: Some("uv run pytest".into()),
            language: Language::Python,
            migration_dirs: vec![],
        };
        let p = propose(&[sentence(1, "Never skip tests.")], &py);
        let skip_rule = p.proposals.iter().find(|prop| prop.rule.id == "no-skipped-tests").expect("py no-skipped-tests");
        if let RuleSpec::Artifact(ArtifactCheck::Line(line)) = &skip_rule.rule.spec {
            let pat = Regex::new(&line.pattern).unwrap();
            assert!(pat.is_match("@pytest.mark.skip(reason='flaky')"));
            assert!(!pat.is_match("@pytest.mark.skipif(shutil.which('jq') is None, reason='no jq')"));
            assert!(!pat.is_match("@unittest.skipIf(True, 'cond')"));
            assert!(pat.is_match("@unittest.skip('flaky')"));
        } else {
            panic!("expected line rule");
        }

        // 8. package_manager: task-specific commands must NOT trigger `<pm>-only`.
        let p = propose(&[sentence(1, "Always test edge changes with `pnpm test-start-webpack`.")], &tc);
        assert!(
            !p.proposals.iter().any(|prop| prop.rule.id == "pnpm-only"),
            "task-specific pnpm command should not trigger pnpm-only: {:?}",
            p.proposals
        );
        let p = propose(&[sentence(1, "Always run `uv run release_check.py` before tagging.")], &py);
        assert!(
            !p.proposals.iter().any(|prop| prop.rule.id == "uv-only"),
            "task-specific uv command should not trigger uv-only: {:?}",
            p.proposals
        );
        for text in [
            "Always use pnpm.",
            "This repo must treat pnpm as its package manager.",
            "Use pnpm only.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                p.proposals.iter().any(|prop| prop.rule.id == "pnpm-only"),
                "expected pnpm-only on {text:?}"
            );
        }
    }

    #[test]
    fn never_run_precision_and_recall() {
        let tc = pnpm();
        let no_pm = Toolchain { package_manager: None, lockfile: None, ..pnpm() };

        // Precision: reject SQL, prose headings, and PowerShell cmdlets with `use`.
        for text in [
            "Never use `TRUNCATE TABLE` in tests.",
            "Never use `Current Project` as the label.",
            "Do not use `Get-Command python` here.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(p.proposals.is_empty(), "false positive never_run on {text:?}: {:?}", p.proposals);
        }

        // Recall 1: verbless prohibition with multi-word command.
        let p = propose(&[sentence(1, "**Never `git push` without an explicit instruction to push.**")], &tc);
        assert_eq!(p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(), ["no-git-push"]);

        // Recall 2: `start` verb.
        let p = propose(&[sentence(1, "Do not start `pnpm --filter=next dev`.")], &tc);
        assert_eq!(p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(), ["no-pnpm-filter-next-dev"]);

        // Recall 3: dangerous single-word commands (`sudo`, `rm`, `gh`) with `use`.
        for (cmd, id) in [("sudo", "no-sudo"), ("rm", "no-rm"), ("gh", "no-gh")] {
            let p = propose(&[sentence(1, &format!("Never use `{cmd}` in automation."))], &tc);
            assert_eq!(p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(), [id]);
        }

        // Recall 4: comma/`or`-separated backticked commands in the same prohibition clause.
        let p = propose(&[sentence(1, "Do NOT run `npm ci` or `npm install`.")], &no_pm);
        assert_eq!(
            p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(),
            ["no-npm-ci", "no-npm-install"]
        );
        let p = propose(&[sentence(1, "Do not run `cf dev`, `cf build`, or `cf deploy`.")], &tc);
        assert_eq!(
            p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(),
            ["no-cf-dev", "no-cf-build", "no-cf-deploy"]
        );
        // Every proposed rule's fixtures must pass.
        for prop in &p.proposals {
            match crate::commands::run_fixtures(&prop.rule) {
                crate::commands::FixtureOutcome::Ran { total, failures } => {
                    assert!(total >= 2 && failures.is_empty(), "{}: {failures:?}", prop.rule.id);
                }
                other => panic!("{}: {other:?}", prop.rule.id),
            }
        }
    }

    #[test]
    fn round2_accuracy_and_no_release_builds() {
        let tc = pnpm();
        let rust_tc = Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: Some("Cargo.lock".into()),
            test_command: Some("cargo test".into()),
            language: Language::Rust,
            migration_dirs: vec![],
        };
        let py_tc = Toolchain {
            package_manager: Some("uv".into()),
            lockfile: Some("uv.lock".into()),
            test_command: Some("uv run pytest".into()),
            language: Language::Python,
            migration_dirs: vec![],
        };

        // 1. no-release-builds template (fixture-verified + Rust-scoped).
        for text in [
            "NEVER perform builds with the release profile, unless asked or reproducing performance issues",
            "Never run `cargo build --release` locally.",
            "Do not run `cargo test --profile release`.",
        ] {
            let p = propose(&[sentence(1, text)], &rust_tc);
            let prop = p
                .proposals
                .iter()
                .find(|prop| prop.rule.id == "no-release-builds")
                .unwrap_or_else(|| panic!("expected no-release-builds on {text:?}, got {:?}", p.proposals));
            match crate::commands::run_fixtures(&prop.rule) {
                crate::commands::FixtureOutcome::Ran { total, failures } => {
                    assert!(total >= 4 && failures.is_empty(), "fixtures failed: {failures:?}");
                }
                other => panic!("unexpected fixture outcome: {other:?}"),
            }
        }
        // Non-Rust release build prose must NOT propose cargo `no-release-builds`.
        let p = propose(&[sentence(1, "Never install a release build when iterating live.")], &tc);
        assert!(!p.proposals.iter().any(|prop| prop.rule.id == "no-release-builds"), "{:?}", p.proposals);

        // 2. Remaining no-env-edits FPs eliminated (read/print/include/create/use .env).
        for text in [
            "**Security:** Never read `.env` files or search the filesystem for credentials.",
            "Never read or print secrets (`.env`, credentials, tokens).",
            "Keep user notes, update matching lessons, and never include secrets, raw `.env` values or payloads.",
            "**Local**: Create `.env` file (never commit)",
            "Create a `.env` file for local development (never commit this):",
            "**Never commit secrets** - Use `.env` files (gitignored) or secret managers",
            "**Recreate env vars** from the example's `.env` shape — it holds placeholders, never working secrets.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                !p.proposals.iter().any(|prop| prop.rule.id == "no-env-edits"),
                "FP no-env-edits on {text:?}: {:?}",
                p.proposals
            );
        }
        // Genuine edit/commit `.env` prohibitions still fire.
        for text in [
            "Never commit `.azure`, environment `.env` files, credentials, or local Terraform state.",
            "Do not commit secrets, for example `.env` files, `credentials.json`, or private keys.",
            "Never commit local secret files; if documenting env setup, use placeholder-only examples.",
        ] {
            let p = propose(&[sentence(1, text)], &tc);
            assert!(
                p.proposals.iter().any(|prop| prop.rule.id == "no-env-edits"),
                "expected no-env-edits on {text:?}"
            );
        }

        // 3. Remaining FPs in no-skipped-tests, migrations, no-force-push, tests-fresh,
        //    no-lockfile-edits, no-new-suppressions, uv-only, never_run, never_use_symbol.
        let fp_cases: &[(&str, &Toolchain)] = &[
            ("Never disable security (`csrf.disable()`) just to make a test pass.", &tc),
            ("**Never skip RED**: Always write failing tests first", &tc),
            ("Do NOT create, modify, or delete any file outside `quality/` — this includes source code, or test files.", &tc),
            ("**Red phase (NEVER SKIPPED):** Remove or disable the skip/xfail guard, then run the test.", &py_tc),
            ("**Never modify `CHANGELOG.md` files of `packages/codemod`**: Changelog files are historical records, codemods are migration scripts.", &tc),
            ("Never run destructive migrations (DROP COLUMN, ALTER NOT NULL).", &tc),
            ("Because this skill never mutates GitHub, provide the exact `git push --force-with-lease=refs/heads/release/v1:abc` command; never run it.", &py_tc),
            ("Always test edge changes with `pnpm test-start-webpack`.", &tc),
            ("Before running `pnpm test-rspack`, you must build `@next/rspack-core`.", &tc),
            ("Install dependencies using the existing lockfile when needed; do not silently upgrade Wrangler.", &tc),
            ("NEVER suppress the `dangerous-triggers` security lint; extend the automation dispatcher.", &rust_tc),
            ("**Multiple remotes:** never run `push`, `submit`, `sync`, `rebase`, or `link` without a remote.", &tc),
            ("Probes must not use `cat quality/mechanical/...` as sole evidence.", &tc),
            ("**Do NOT call `AskUserQuestion` for database selection if intent is clear.**", &tc),
        ];
        for (text, toolchain) in fp_cases {
            let p = propose(&[sentence(1, text)], toolchain);
            assert!(p.proposals.is_empty(), "FP on {text:?}: {:?}", p.proposals);
        }

        // 4. `Do NOT run `pip install`, `uv pip install`` must NOT trigger `uv-only` (it bans uv too!);
        //    instead `never_run` catches both concrete commands.
        let p = propose(&[sentence(1, "Do NOT run `pip install`, `uv pip install`.")], &py_tc);
        assert!(
            !p.proposals.iter().any(|prop| prop.rule.id == "uv-only"),
            "must not emit uv-only when uv itself is banned: {:?}",
            p.proposals
        );
        assert_eq!(
            p.proposals.iter().map(|x| x.rule.id.as_str()).collect::<Vec<_>>(),
            ["no-pip-install", "no-uv-pip-install"]
        );

        // 5. `uv-only` / `bun-only` recall for core dependency subcommands.
        let p = propose(&[sentence(1, "Always use `uv add` and `uv remove` to manage dependencies.")], &py_tc);
        assert!(p.proposals.iter().any(|prop| prop.rule.id == "uv-only"), "{:?}", p.proposals);
        let bun_tc = Toolchain {
            package_manager: Some("bun".into()),
            lockfile: Some("bun.lock".into()),
            test_command: Some("bun test".into()),
            language: Language::Node,
            migration_dirs: vec![],
        };
        let p = propose(&[sentence(1, "Always use `bun add` to install packages.")], &bun_tc);
        assert!(p.proposals.iter().any(|prop| prop.rule.id == "bun-only"), "{:?}", p.proposals);
    }

    #[test]
    fn every_built_in_and_proposed_rule_provides_a_concrete_fix() {
        let assert_actionable_fix = |rule: &Rule, origin: &str| {
            let has_fix = rule.fix.as_deref().map(str::trim).is_some_and(|f| !f.is_empty());
            if let Some(action) = rule.action() {
                if !action.suggest.is_empty() {
                    // Package-manager rules supply per-program `suggest` templates (plus `*`)
                    // so `action::evaluate_command` renders a concrete `finding.fix` per command.
                    assert!(
                        action.suggest.get("*").map(|s| s.trim()).is_some_and(|s| !s.is_empty()),
                        "{origin}/{} missing wildcard suggest fallback",
                        rule.id
                    );
                    for prog in &action.matcher.program {
                        assert!(
                            action.suggest.get(prog).map(|s| s.trim()).is_some_and(|s| !s.is_empty()),
                            "{origin}/{} missing suggest entry for banned program `{prog}`",
                            rule.id
                        );
                    }
                    let mut enforced = rule.clone();
                    enforced.level = Level::Enforce;
                    let plan = ratchet_core::types::Plan {
                        version: 1,
                        rules: vec![enforced],
                        source_hash: String::new(),
                        replaces_personal: false,
                    };
                    if let Fixtures::Action { matching, .. } = &rule.tests {
                        for cmd in matching {
                            let lexed = ratchet_shell::parse(cmd);
                            let findings = ratchet_core::action::evaluate_command(&plan, &lexed);
                            assert!(!findings.is_empty(), "{origin}/{} fixture `{cmd}` did not match", rule.id);
                            for f in &findings {
                                assert!(
                                    f.fix.as_deref().map(str::trim).is_some_and(|s| !s.is_empty()),
                                    "{origin}/{} finding for `{cmd}` had no concrete fix",
                                    rule.id
                                );
                            }
                        }
                    }
                    return;
                }
            }
            assert!(has_fix, "{origin}/{} must have a concrete non-empty `fix:` string", rule.id);
        };

        // 1. All 8 curated starter packs across representative toolchains.
        let toolchains = [
            ("node-pnpm", pnpm()),
            (
                "py-uv",
                Toolchain {
                    package_manager: Some("uv".into()),
                    lockfile: Some("uv.lock".into()),
                    test_command: Some("uv run pytest".into()),
                    language: Language::Python,
                    migration_dirs: vec![],
                },
            ),
            (
                "py-poetry",
                Toolchain {
                    package_manager: Some("poetry".into()),
                    lockfile: Some("poetry.lock".into()),
                    test_command: Some("poetry run pytest".into()),
                    language: Language::Python,
                    migration_dirs: vec![],
                },
            ),
            (
                "rust-cargo",
                Toolchain {
                    package_manager: Some("cargo".into()),
                    lockfile: Some("Cargo.lock".into()),
                    test_command: Some("cargo test".into()),
                    language: Language::Rust,
                    migration_dirs: vec![],
                },
            ),
            (
                "go",
                Toolchain {
                    package_manager: None,
                    lockfile: None,
                    test_command: Some("go test ./...".into()),
                    language: Language::Go,
                    migration_dirs: vec![],
                },
            ),
            (
                "java",
                Toolchain {
                    package_manager: None,
                    lockfile: None,
                    test_command: Some("mvn test".into()),
                    language: Language::Java,
                    migration_dirs: vec![],
                },
            ),
        ];
        for (tc_name, tc) in &toolchains {
            for pack in list_starter_packs() {
                let rules = build_starter_pack(pack.id, tc).unwrap();
                for rule in &rules {
                    assert_actionable_fix(rule, &format!("{tc_name}/pack:{}", pack.id));
                }
            }
        }

        // 2. All 6 package manager tables (`pnpm`, `yarn`, `bun`, `npm`, `uv`, `poetry`).
        for (pm, lock) in [
            ("pnpm", "pnpm-lock.yaml"),
            ("yarn", "yarn.lock"),
            ("bun", "bun.lock"),
            ("npm", "package-lock.json"),
            ("uv", "uv.lock"),
            ("poetry", "poetry.lock"),
        ] {
            let tc = Toolchain {
                package_manager: Some(pm.into()),
                lockfile: Some(lock.into()),
                test_command: None,
                language: if matches!(pm, "uv" | "poetry") { Language::Python } else { Language::Node },
                migration_dirs: vec![],
            };
            let p = propose(&[sentence(1, &format!("Always use {pm}."))], &tc);
            assert!(!p.proposals.is_empty(), "expected proposal for {pm}");
            for prop in &p.proposals {
                assert_actionable_fix(&prop.rule, &format!("pm:{pm}"));
            }
        }

        // 3. Full skill + prose-extracted rules (`never_run`, `never_use_symbol`, `no-release-builds`, named-branch force-push).
        let mut all_sentences = skill();
        all_sentences.push(sentence(20, "Never force-push to main."));
        all_sentences.push(sentence(21, "Never run `git reset --hard`; use `git revert` instead."));
        all_sentences.push(sentence(22, "Never use `Date.now()`; use `clock.now()` instead."));
        all_sentences.push(sentence(23, "Never use `JSON.parse` directly."));
        let p = propose(&all_sentences, &pnpm());
        for prop in &p.proposals {
            assert_actionable_fix(&prop.rule, "propose-node");
        }
        let git_reset = p.proposals.iter().find(|x| x.rule.id == "no-git-reset-hard").unwrap();
        assert_eq!(git_reset.rule.fix.as_deref(), Some("Use `git revert` instead."));
        let date_now = p.proposals.iter().find(|x| x.rule.id == "no-date-now").unwrap();
        assert!(
            date_now.rule.fix.as_deref().unwrap().contains("`clock.now()`"),
            "{:?}",
            date_now.rule.fix
        );

        let rust_tc = Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: Some("Cargo.lock".into()),
            test_command: Some("cargo test".into()),
            language: Language::Rust,
            migration_dirs: vec![],
        };
        let rust_p = propose(
            &[
                sentence(1, "Never run `cargo build --release`."),
                sentence(2, "Never skip tests."),
                sentence(3, "Do not add lint suppressions."),
            ],
            &rust_tc,
        );
        for prop in &rust_p.proposals {
            assert_actionable_fix(&prop.rule, "propose-rust");
        }
    }

    #[test]
    fn no_skipped_tests_ignores_string_literals_and_comments() {
        let assert_line_rule = |rule: &Rule, bad: &[&str], ok: &[&str]| {
            let Some(ArtifactCheck::Line(line)) = rule.artifact() else {
                panic!("expected ArtifactCheck::Line for {}", rule.id);
            };
            let pat = Regex::new(&line.pattern).unwrap();
            for snippet in bad {
                assert!(
                    ratchet_core::artifact::line_rule_matches(rule, snippet),
                    "{}: line_rule_matches should catch {snippet:?} (pattern: {})",
                    rule.id,
                    line.pattern
                );
                assert!(
                    pat.is_match(snippet),
                    "{}: regex should catch {snippet:?} (pattern: {})",
                    rule.id,
                    line.pattern
                );
            }
            for snippet in ok {
                assert!(
                    !ratchet_core::artifact::line_rule_matches(rule, snippet),
                    "{}: line_rule_matches false positive on {snippet:?} (pattern: {})",
                    rule.id,
                    line.pattern
                );
                assert!(
                    !pat.is_match(snippet),
                    "{}: regex false positive on {snippet:?} (pattern: {})",
                    rule.id,
                    line.pattern
                );
            }
        };

        // Rust (`rust-hygiene` starter pack and prose proposal)
        let rust_tc = Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: Some("Cargo.lock".into()),
            test_command: Some("cargo test".into()),
            language: Language::Rust,
            migration_dirs: vec![],
        };
        let rust_pack = build_starter_pack("rust-hygiene", &rust_tc).unwrap();
        let rust_rule = rust_pack.iter().find(|r| r.id == "no-skipped-tests").unwrap();
        assert_line_rule(
            rust_rule,
            &["#[ignore]", "    #[ignore = \"slow\"]", "#[test]\n    #[ignore]\nfn slow() {}"],
            &[
                "#[test]",
                "let s = \"#[ignore]\";",
                "r\"#\\[ignore\\b\"",
                "// #[ignore]",
                "/* #[ignore] */",
                "    &[\"#[ignore]\"],",
            ],
        );
        // Zero false positives on Ratchet's own `catalogue.rs` source.
        let this_file = include_str!("catalogue.rs");
        for (idx, line) in this_file.lines().enumerate() {
            assert!(
                !ratchet_core::artifact::line_rule_matches(rust_rule, line),
                "rust no-skipped-tests falsely matched catalogue.rs:{}: {line:?}",
                idx + 1
            );
        }

        // JS/TS (`ts-hygiene`)
        let node_pack = build_starter_pack("ts-hygiene", &pnpm()).unwrap();
        let node_rule = node_pack.iter().find(|r| r.id == "no-skipped-tests").unwrap();
        assert_line_rule(
            node_rule,
            &[
                "  it.skip(\"foo\", () => {})",
                "describe.only('suite', () => {})",
                "test.skip('bar', fn)",
                "  fit('focused', fn)",
                "test.skip.each([1])('x', fn)",
            ],
            &[
                "it('works', () => {})",
                "const x = \"it.skip(\";",
                "const y = 'describe.only(';",
                "// it.skip(\"foo\", () => {})",
                "// describe.only('suite', () => {})",
            ],
        );

        // Python (`py-hygiene`)
        let py_tc = Toolchain {
            package_manager: Some("uv".into()),
            lockfile: Some("uv.lock".into()),
            test_command: Some("uv run pytest".into()),
            language: Language::Python,
            migration_dirs: vec![],
        };
        let py_pack = build_starter_pack("py-hygiene", &py_tc).unwrap();
        let py_rule = py_pack.iter().find(|r| r.id == "no-skipped-tests").unwrap();
        assert_line_rule(
            py_rule,
            &[
                "@pytest.mark.skip",
                "    @pytest.mark.skip(reason='flaky')",
                "@unittest.skip('flaky')",
                "    pytest.skip('flaky')",
            ],
            &[
                "def test_ok():",
                "@pytest.mark.skipif(sys.platform == 'win32', reason='posix')",
                "@unittest.skipIf(True, 'cond')",
                "# @pytest.mark.skip",
                "s = \"@pytest.mark.skip\"",
                "msg = '@unittest.skip'",
            ],
        );

        // Go (`go-hygiene`)
        let go_tc = Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: Some("go test ./...".into()),
            language: Language::Go,
            migration_dirs: vec![],
        };
        let go_pack = build_starter_pack("go-hygiene", &go_tc).unwrap();
        let go_rule = go_pack.iter().find(|r| r.id == "no-skipped-tests").unwrap();
        assert_line_rule(
            go_rule,
            &["t.Skip(\"flaky\")", "\tt.SkipNow()"],
            &["t.Run(\"ok\", func(t *testing.T) {})", "s := \"t.Skip(\"", "// t.Skip(\"flaky\")"],
        );

        // Java
        let java_tc = Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: Some("mvn test".into()),
            language: Language::Java,
            migration_dirs: vec![],
        };
        let java_p = propose(&[sentence(1, "Never skip tests.")], &java_tc);
        let java_rule = &java_p.proposals.iter().find(|p| p.rule.id == "no-skipped-tests").unwrap().rule;
        assert_line_rule(
            java_rule,
            &["@Disabled(\"flaky\")", "    @Ignore"],
            &["@Test", "String s = \"@Disabled\";", "// @Disabled"],
        );
    }

    #[test]
    fn japanese_builtin_template_triggers_and_guards() {
        let node_pnpm = pnpm();
        let no_pm = Toolchain {
            package_manager: None,
            lockfile: None,
            test_command: Some("pnpm test".into()),
            language: Language::Node,
            migration_dirs: vec![],
        };
        let py_uv = Toolchain {
            package_manager: Some("uv".into()),
            lockfile: Some("uv.lock".into()),
            test_command: Some("uv run pytest".into()),
            language: Language::Python,
            migration_dirs: vec![],
        };
        let rust_tc = Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: Some("Cargo.lock".into()),
            test_command: Some("cargo test".into()),
            language: Language::Rust,
            migration_dirs: vec![],
        };

        let assert_ja_proposes = |text: &str, tc: &Toolchain, expected_id: &str| {
            let sents = ratchet_syntax::guidance::split_sentences("CLAUDE.md", text);
            let p = propose(&sents, tc);
            let prop = p
                .proposals
                .iter()
                .find(|prop| prop.rule.id == expected_id)
                .unwrap_or_else(|| panic!("expected `{expected_id}` on {text:?} via propose, got {:?}", p.proposals));
            match crate::commands::run_fixtures(&prop.rule) {
                crate::commands::FixtureOutcome::Ran { total, failures } => {
                    assert!(total >= 2 && failures.is_empty(), "{expected_id} fixtures failed: {failures:?}");
                }
                other => panic!("{expected_id} unexpected fixture outcome: {other:?}"),
            }
            let direct = match_enforceable_sentence("CLAUDE.md", 1, text, tc)
                .unwrap_or_else(|| panic!("expected match_enforceable_sentence on {text:?}"));
            assert_eq!(direct.rule.id, expected_id, "on {text:?}");
        };

        // 1. Package manager preference (`pnpm` / `uv` / `bun` / `yarn`)
        for text in ["`pnpm` を使う。", "pnpm を使用する。", "npm は使わない。", "npm ではなく pnpm を使う。"] {
            assert_ja_proposes(text, &node_pnpm, "pnpm-only");
        }
        // Short noun-ending bullets work via `match_enforceable_sentence` too.
        for (text, tc, expected) in [
            ("pnpm を使用", &no_pm, "pnpm-only"),
            ("npm ではなく pnpm", &no_pm, "pnpm-only"),
            ("uv を使う", &no_pm, "uv-only"),
            ("bun を使う", &no_pm, "bun-only"),
            ("yarn を使う", &no_pm, "yarn-only"),
        ] {
            let direct = match_enforceable_sentence("CLAUDE.md", 1, text, tc)
                .unwrap_or_else(|| panic!("expected `{expected}` on {text:?}"));
            assert_eq!(direct.rule.id, expected, "on {text:?}");
        }
        assert_ja_proposes("uv を使う。", &no_pm, "uv-only");
        assert_ja_proposes("pip は使わない。", &py_uv, "uv-only");
        assert_ja_proposes("bun を使う。", &no_pm, "bun-only");
        assert_ja_proposes("yarn を使う。", &no_pm, "yarn-only");

        // 2. Protected `.env` / secrets file edits (`no-env-edits`)
        for text in [
            ".env は編集しない。",
            ".env ファイルを変更しないこと。",
            ".env への直接編集は禁止。",
            ".env は編集禁止。",
            "秘密鍵には触らないこと。",
            "秘密鍵はコミットしない。",
            "秘密鍵や .env には触らないでください。",
        ] {
            assert_ja_proposes(text, &node_pnpm, "no-env-edits");
        }

        // 3. `no-force-push`
        for text in [
            "force push 禁止。",
            "強制プッシュは禁止。",
            "強制 push しない。",
            "`git push --force` は禁止。",
            "`git push -f` は使わない。",
            "main への強制プッシュは禁止。",
        ] {
            assert_ja_proposes(text, &node_pnpm, "no-force-push");
        }
        let branch_prop = match_enforceable_sentence("CLAUDE.md", 1, "main への強制プッシュは禁止。", &node_pnpm).unwrap();
        assert!(branch_prop.rule.message.contains("main"), "{}", branch_prop.rule.message);

        // 4. `no-verify` / skipping hooks
        for text in [
            "--no-verify は禁止。",
            "`--no-verify` を付けてコミットしない。",
            "フックをスキップしない。",
            "pre-commit をスキップしない。",
            "pre-commit フックのスキップは禁止。",
        ] {
            assert_ja_proposes(text, &node_pnpm, "no-verify");
        }

        // 5. `tests-fresh` (respecting toolchain test command)
        for text in [
            "必ずテストを実行する。",
            "完了前にテストを回す。",
            "テストを実行しないとダメ。",
            "テストを実行しないといけない。",
            "コミット前にテストを通す。",
        ] {
            assert_ja_proposes(text, &rust_tc, "tests-fresh");
            let prop = match_enforceable_sentence("CLAUDE.md", 1, text, &rust_tc).unwrap();
            assert_eq!(prop.rule.freshness().unwrap().commands, ["cargo test"]);
            let py_prop = match_enforceable_sentence("CLAUDE.md", 1, text, &py_uv).unwrap();
            assert_eq!(py_prop.rule.freshness().unwrap().commands, ["uv run pytest"]);
        }

        // 6. False-positive guards: negative/hedged/descriptive/conditional Japanese MUST NOT trigger!
        let guard_cases: &[(&str, &Toolchain)] = &[
            // 〜とは限らない
            ("必ずしもテストを実行するとは限らない。", &rust_tc),
            ("pnpm を使うとは限らない。", &node_pnpm),
            // 〜わけではない
            ("テストを実行するわけではない。", &rust_tc),
            ("pnpm を使うわけではない。", &node_pnpm),
            (".env を編集しないわけではない。", &node_pnpm),
            // 〜禁止ではない
            ("force push は禁止ではない。", &node_pnpm),
            ("--no-verify は禁止ではない。", &node_pnpm),
            (".env は編集禁止ではない。", &node_pnpm),
            ("npm は禁止ではない。", &node_pnpm),
            // 〜する必要はない
            ("毎回テストを実行する必要はない。", &rust_tc),
            ("pnpm を使用する必要はない。", &node_pnpm),
            (".env を編集する必要はない。", &node_pnpm),
            // 〜しない場合は
            ("テストを実行しない場合はキャッシュを読む。", &rust_tc),
            (".env を編集しない場合はそのままでよい。", &node_pnpm),
            ("フックをスキップしない場合は自動で走る。", &node_pnpm),
            ("強制プッシュしない場合はそのまま push する。", &node_pnpm),
            ("npm を使わない場合はスキップする。", &node_pnpm),
            // 〜できない
            (".env は編集できない。", &node_pnpm),
            ("テストを実行できない。", &rust_tc),
            ("強制プッシュはできない。", &node_pnpm),
            ("pre-commit をスキップできない。", &node_pnpm),
            // なるべく / 推奨 (hedged)
            ("なるべく pnpm を使う。", &node_pnpm),
            ("なるべくテストを実行する。", &rust_tc),
            ("なるべく .env は編集しない。", &node_pnpm),
            ("なるべくフックをスキップしない。", &node_pnpm),
            ("pnpm の使用を推奨。", &node_pnpm),
            ("pnpm を推奨する。", &node_pnpm),
            ("テストの実行を推奨する。", &rust_tc),
            // Precision guards
            (".env.example は編集しない。", &node_pnpm),
            (".env の中身を表示しない。", &node_pnpm),
            ("git push --force-with-lease を使う。", &node_pnpm),
            ("テストを実行しない。", &rust_tc),
            ("cargo test は実行しない。", &rust_tc),
            ("テストを実行する場合は事前にビルドする。", &rust_tc),
            // Polarity inversions & preceding conditional clauses
            ("パッケージマネージャーは npm にしないこと。", &no_pm),
            ("パッケージマネージャーは npm 以外を使うこと。", &no_pm),
            ("パッケージマネージャーは npm は避けてください。", &no_pm),
            ("パッケージマネージャには npm を選ばないこと。", &no_pm),
            ("バグを修正した場合はテストを実行する。", &rust_tc),
            ("エラーが出たらテストを実行してください。", &rust_tc),
            ("本番環境の場合は .env を編集しない。", &node_pnpm),
            ("リリース時は .env を変更しないこと。", &node_pnpm),
            ("緊急時なら --no-verify は禁止。", &node_pnpm),
            ("本番ブランチであれば強制プッシュは禁止。", &node_pnpm),
        ];
        for (text, tc) in guard_cases {
            let sents = ratchet_syntax::guidance::split_sentences("CLAUDE.md", text);
            let p = propose(&sents, tc);
            assert!(p.proposals.is_empty(), "FP via propose on {text:?}: {:?}", p.proposals);
            let direct = match_enforceable_sentence("CLAUDE.md", 1, text, tc);
            assert!(direct.is_none(), "FP via match_enforceable_sentence on {text:?}: {direct:?}");
        }

        // Prohibiting a backticked `cargo test` must NOT emit `tests-fresh` (it falls through to `never_run`).
        let no_cargo_test = propose(
            &ratchet_syntax::guidance::split_sentences("CLAUDE.md", "`cargo test` は実行しない。"),
            &rust_tc,
        );
        assert!(
            !no_cargo_test.proposals.iter().any(|p| p.rule.id == "tests-fresh"),
            "banning `cargo test` must not trigger tests-fresh: {:?}",
            no_cargo_test.proposals
        );
        assert!(no_cargo_test.proposals.iter().any(|p| p.rule.id == "no-cargo-test"), "{:?}", no_cargo_test.proposals);

        // Prohibiting a specific `pnpm` subcommand must NOT emit `pnpm-only` (it falls through to `never_run`).
        let sub_p = propose(
            &ratchet_syntax::guidance::split_sentences("CLAUDE.md", "`pnpm dev` は使わない。"),
            &node_pnpm,
        );
        assert!(
            !sub_p.proposals.iter().any(|p| p.rule.id == "pnpm-only"),
            "banning `pnpm dev` must not trigger pnpm-only: {:?}",
            sub_p.proposals
        );
        assert!(sub_p.proposals.iter().any(|p| p.rule.id == "no-pnpm-dev"), "{:?}", sub_p.proposals);
    }
}
