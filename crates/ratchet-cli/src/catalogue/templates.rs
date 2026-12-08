//! Built-in check template builders and Japanese/English sentence matchers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use ratchet_core::types::{
    ActionMatch, ActionSpec, ArtifactCheck, DiffCheck, DiffFixture, ExistedAt, Expect, Fixtures, FreshnessSpec, Kind,
    Level, LineCheck, Provenance, Rule, RuleSpec, Scope, TraceFixture, TraceStep,
};
use ratchet_syntax::guidance::Sentence;
use ratchet_syntax::ja;
use regex::bytes::Regex as BytesRegex;
use regex::Regex as UnicodeRegex;

use crate::detect::{Language, Toolchain, LOCKFILES};

use super::pm::{
    is_pm_policy_sentence, ja_pm_negated_in_sentence, ja_pm_prohibition_re, manager_table, names_manager_itself,
    pm_banned_re, pm_negated_in_sentence,
};
use super::{any_ascii_ci, compile_re, strs, LeftAsProse, Proposal, Proposals};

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

fn ja_no_verify_match(text: &str) -> bool {
    if !ja::is_japanese(text) || ja::is_disqualified(text) {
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
        if ja::has_preceding_conditional(&text[..m.start()]) {
            continue;
        }
        let after = text[m.end()..].trim_start_matches('`');
        if ja::clause_prohibits(after, &JA_FLAG_PROHIB) {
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
        if ja::has_preceding_conditional(&text[..m.start()]) {
            continue;
        }
        let after = text[m.end()..].trim_start_matches('`');
        if ja::clause_prohibits(after, &JA_HOOK_SKIP_PROHIB) {
            return true;
        }
    }
    false
}

fn ja_force_push_match(cleaned: &str) -> bool {
    if !ja::is_japanese(cleaned) || ja::is_disqualified(cleaned) {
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
        if ja::has_preceding_conditional(&cleaned[..m.start()]) {
            continue;
        }
        let after = cleaned[m.end()..].trim_start_matches('`');
        if ja::clause_prohibits(after, &JA_FORCE_PROHIB) {
            return true;
        }
    }
    false
}

fn ja_tests_fresh_match(text: &str) -> bool {
    if !ja::is_japanese(text) || ja::is_disqualified(text) {
        return false;
    }
    static JA_TEST_RE: LazyLock<UnicodeRegex> = LazyLock::new(|| {
        UnicodeRegex::new(
            r"(?i)(?:テスト(?:スイート)?|\btests?\b)`?\s*(?:を|は|が)\s*(?:必ず|常に|すべて|全て|全部|一度|一通り|しっかり)?\s*(?:(?:実行|実施)(?:する|します|して(?:ください|下さい)?|し(?:ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ)|なくては(?:ならない|なりません)|ねばならない|なきゃ(?:ダメ|だめ)))|回(?:す|します|して(?:ください|下さい)?|さ(?:ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ)|なくては(?:ならない|なりません)|なきゃ(?:ダメ|だめ)))|走らせ(?:る|ます|て(?:ください|下さい)?|ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ))|通(?:す|します|して(?:ください|下さい)?|る|ります|さ(?:ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ))|ら(?:ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ)))|(?:パス|成功)(?:させる|させます|する|します|(?:させ|し)(?:ないと(?:ダメ|だめ|いけない|いけません)|なければ(?:ならない|なりません|だめ|ダメ))))|テスト(?:の)?(?:実行|実施|通過|パス)(?:は|が)?(?:必須|不可欠)",
        )
        .expect("ja tests fresh")
    });
    for m in JA_TEST_RE.find_iter(text) {
        if ja::has_preceding_conditional(&text[..m.start()]) {
            continue;
        }
        let rest = &text[m.end()..];
        if ja::positive_follows_ok(rest) {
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
    if !ja::is_japanese(text) || ja::is_disqualified(text) {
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
        if ja::has_preceding_conditional(&text[..m.start()]) {
            continue;
        }
        let matched = m.as_str();
        if matched.to_ascii_lowercase().contains(".env") && !has_real_dotenv {
            continue;
        }
        let after = text[m.end()..].trim_start_matches('`');
        if ja::clause_prohibits(after, &JA_EDIT_PROHIB) {
            return true;
        }
    }
    false
}

/// Words that end a verb's object: what follows says why or when ("remove
/// assertions *so* the tests pass"), not what the verb acts on. A
/// preposition does not end it: "make changes *to* existing migrations",
/// "edit files *in* `db/migrations/`".
const OBJECT_ENDS: &[&str] = &["so", "until", "unless", "when", "while", "because", "if"];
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
        if !neg_re.is_match(&before.as_bytes()[clause_start..]) {
            continue;
        }
        let after = &text[vm.end()..];
        let clause_end = after.find(['.', ';', ':', '(', ')']).unwrap_or(after.len());
        let tail = &after[..clause_end];
        let mut count = 0usize;
        let mut words = tail.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_').filter(|w| !w.is_empty()).peekable();
        while let Some(raw) = words.next() {
            if is_target(raw) {
                return true;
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

#[inline]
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

/// Zero-compile-cost equivalent of:
/// `(?i)\b(?:run|rerun|re-run|execute)\s+(?:the\s+|all\s+|full\s+|unit\s+|integration\s+|existing\s+|relevant\s+|related\s+|affected\s+|project\s+|repo\s+){0,3}(?:tests?|test\s+suites?)\b`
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
    sentences: &'a [Sentence],
    tc: &'a Toolchain,
    /// Sentence indices covered by a template that produced a rule.
    covered: BTreeSet<usize>,
    /// Sentence index -> reason a matching template could not be filled.
    reasons: BTreeMap<usize, String>,
    ids: BTreeSet<String>,
    pub(super) out: Vec<Proposal>,
}

impl<'a> Builder<'a> {
    pub(super) fn new(sentences: &'a [Sentence], tc: &'a Toolchain) -> Self {
        Self {
            sentences,
            tc,
            covered: BTreeSet::new(),
            reasons: BTreeMap::new(),
            ids: BTreeSet::new(),
            out: Vec::new(),
        }
    }

    pub(super) fn into_proposals(self) -> Proposals {
        let mut left = Vec::new();
        for (i, s) in self.sentences.iter().enumerate() {
            if !s.normative || self.covered.contains(&i) {
                continue;
            }
            let reason = self.reasons.get(&i).cloned().unwrap_or_else(|| "no matching check template".to_string());
            left.push(LeftAsProse { source: s.source.clone(), line: s.line, text: s.text.clone(), reason });
        }
        Proposals { proposals: self.out, left_as_prose: left }
    }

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

    pub(super) fn package_manager(&mut self) {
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
                    !ja::is_disqualified(t)
                        && banned.iter().any(|b| ja_pm_negated_in_sentence(t, b))
                        && !ja_pm_negated_in_sentence(t, &pm)
                } else {
                    NEGATIVE.is_match(t.as_bytes())
                        && names_manager_itself(t, banned_re)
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

    pub(super) fn lockfile_edits(&mut self) {
        if !self.any_eligible_contains(&[b"lock"]) {
            return;
        }
        static KEYWORD: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)\block ?files?\b"));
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
        // Require the negation and `lockfile` to appear in the same `;`-delimited clause,
        // avoiding FPs like "Install using the existing lockfile; do not upgrade Wrangler."
        let hits: Vec<usize> = self
            .matching(&KEYWORD)
            .into_iter()
            .filter(|&i| {
                let text = self.sentences[i].text.as_bytes();
                if !has_lockfile && TWO_WORDS.is_match(text) && !ONE_WORD.is_match(text) && !DEPENDENCY_CTX.is_match(text) {
                    return false;
                }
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

    pub(super) fn migrations(&mut self) {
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

    pub(super) fn git_hygiene(&mut self) {
        if self.any_eligible_contains(&[b"verify", b"hook", b"pre-commit", b"pre-push", "フック".as_bytes()]) {
            static NO_VERIFY_KW: LazyLock<BytesRegex> = LazyLock::new(|| compile_re(r"(?i)--no-verify|\b(skip|bypass|disabl)\w*\b[^.;:()]{0,40}\bhooks?\b"));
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
            compile_re(r"(?i)\b(?:tests?|test\s+suites?)\b(?:\s+(?:must|should|need\s+to|have\s+to))?\s+(?:pass|passes|passing|be\s+passing|be\s+green|be\s+run|succeed)\b")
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
            for i in 0..self.sentences.len() {
                if self.eligible(i) && !hits.contains(&i) {
                    let t = &self.sentences[i].text;
                    if let Some(at) = find_cmd_bounded(t, cmd.as_str()) {
                        if ja::is_japanese(t) {
                            if ja::is_disqualified(t) {
                                continue;
                            }
                            let after = t[at + cmd.len()..].trim_start_matches('`');
                            let clause = after.split(['。', ';', '；']).next().unwrap_or(after);
                            let cond = ["しない場合", "しないとき", "しない時は", "しないなら", "する場合", "するとき", "する時は", "するなら"]
                                .iter()
                                .any(|c| clause.contains(c));
                            if !cond && !ja::clause_prohibits(after, ja_pm_prohibition_re()) {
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

    pub(super) fn test_integrity(&mut self) {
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
            // `suppress`/`silence` take any kind of warning; `disable` and
            // `ignore` are everyday verbs ("never ignore HIGH risk warnings
            // from impact analysis") and need a lint or type word as object.
            static SUPPRESS: LazyLock<BytesRegex> = LazyLock::new(|| {
                compile_re(r"(?i)ts-ignore|ts-nocheck|ts-expect-error|eslint-disable|\bnoqa\b|type: ?ignore|\bnolint\b|SuppressWarnings|\b(suppress|silenc)\w*\b[^.;]*\b(lint\w*|type ?check\w*|warnings?|type errors?|rules?|diagnostics?)\b|\b(disabl|ignor)\w*\b[^.;]*\b(lint\w*|type ?check\w*|type errors?|compiler warnings?|clippy|eslint|diagnostics?)\b|\b(lint\w*|type ?check\w*|warnings?|type errors?)\b[^.;]*\bsuppress\w*\b")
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

    pub(super) fn secrets(&mut self) {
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
    pub(super) fn build_hygiene(&mut self) {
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
                if !ja::prohibits_following(&text[end..], text[..end].ends_with('ず')) {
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
                let mut flags: Vec<String> = words[1..].iter().filter(|w| w.starts_with('-')).map(|w| w.to_string()).collect();
                // A rule matches when any one of its flags is passed, so
                // "do not call `claude -p --resume`" would also block
                // `claude -p`, which the sentence does not forbid.
                if flags.len() > 1 {
                    last_defer = Some("quotes several flags together; a rule would block each of them alone");
                    continue;
                }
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
